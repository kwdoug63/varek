// SPDX-License-Identifier: MIT
// warden_hwkey.inc.c — v1.49 step 1 (docs/security/v1.49-hardware-roots.md,
// decisions A1 to A4 and A7): the run's signing key held in a device.
//
// --sign-key takes, besides a PEM key file (as before):
//   * a TSS2 key file (a TPM 2.0 key: "-----BEGIN TSS2 PRIVATE KEY-----"),
//     with the same file checks as a PEM key; the TPM signs, and the file
//     holds only the key wrapped by the TPM;
//   * a pkcs11: URI (an HSM or smart card), with the token's module named in
//     the URI's query (module-path=, RFC 7512) and its PIN from a file
//     (pin-source=file:PATH). A PIN in the URI (pin-value=) is refused: it
//     would be on the command line, in the process list and in shell history.
// --sign-key-pin FILE gives a TPM key's auth value (or a token's PIN) the
// same way. A PIN file is checked as a file store's credential (v1.43's
// cf_open: an absolute path; the file and each directory above it root's,
// writable by no other user; the file readable by no group or other user;
// not a link), must be closed to the agent under the policy, and is refused
// to the agent by identity during the run, as the key file is.
// --require-hardware-key refuses to start with a file key, or with none.
//
// The keys are loaded through varek_fips.c, which loads OpenSSL's pkcs11 or
// tpm2 provider for that key only; VAREK still implements no cryptography.
// run_start's "sign_key" says where the key is held and names the code that
// holds it, with SHA-256 hashes taken at the start: the provider's module
// and, for PKCS#11, the token's module and the token itself.
//
// In FIPS mode (the Defense build, or the core on a FIPS host) a device key
// is refused (A7), in varek_fips.c.

static vfips_key_where g_key_where = { .store = VFIPS_STORE_FILE };
static char g_key_provider_sha[65], g_key_token_module_sha[65];
static char g_key_tcti[256];
static bool g_require_hw;                   /* --require-hardware-key */
/* v1.49 step 3 (A9): --key-handover FILE, the hand-over to this run's key */
static vks_handover g_handover;
static char g_handover_sha[65];
static bool g_handover_on;

/* A module loaded into the Warden is code it runs as root: root's, in
 * directories root's, and writable by no one else. 0, or -1 with why. */
static int hwkey_code_file_ok(const char *path, char *why, size_t wn) {
    char real[PATH_MAX];
    if (!realpath(path, real)) { snprintf(why, wn, "%.300s cannot be resolved", path); return -1; }
    struct stat st;
    if (stat(real, &st) < 0 || !S_ISREG(st.st_mode)) {
        snprintf(why, wn, "%.300s is not a regular file", real);
        return -1;
    }
    if (st.st_uid != 0 || (st.st_mode & 022)) {
        snprintf(why, wn, "%.300s must be root's and writable by no group or other user", real);
        return -1;
    }
    for (char *c = real + strlen(real); ; ) {
        while (c > real && *c != '/') c--;
        *c = '\0';
        const char *d = real[0] ? real : "/";
        if (stat(d, &st) < 0 || st.st_uid != 0 || (st.st_mode & 022)) {
            snprintf(why, wn, "the directory %.300s must be root's and writable by no group or other user", d);
            return -1;
        }
        if (!real[0]) break;
    }
    return 0;
}

/* Read a PIN or auth value from its file into buf (at most cap bytes, one
 * trailing newline dropped). 0, or -1 with the reason printed. */
static int hwkey_read_secret(const char *path, const struct policy *p, char *buf, size_t cap, size_t *len) {
    char why[300] = {0};
    struct stat st;
    int fd = cf_open(path, &st, why, sizeof why);
    if (fd < 0) {
        fprintf(stderr, "[warden] the signing key's PIN file %s: %s. Refusing to start.\n", path, why);
        return -1;
    }
    if (refuse_if_agent_can_open(p, fd, path, "signing key's PIN file") < 0) { close(fd); return -1; }
    protect_fd(fd, "signing key's PIN file");
    size_t n = 0;
    ssize_t r = 0;
    while (n < cap) {
        r = read(fd, buf + n, cap - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        n += (size_t)r;
    }
    close(fd);
    if (r < 0 || n == cap) {
        vfips_memzero(buf, cap);
        fprintf(stderr, "[warden] the signing key's PIN file %s: %s. Refusing to start.\n", path,
                r < 0 ? strerror(errno) : "longer than a PIN or auth value can be");
        return -1;
    }
    if (n && buf[n - 1] == '\n') n--;
    if (n && buf[n - 1] == '\r') n--;
    if (n == 0) {
        fprintf(stderr, "[warden] the signing key's PIN file %s is empty. Refusing to start.\n", path);
        return -1;
    }
    *len = n;
    return 0;
}

/* After a device key is loaded: check and hash the code that holds it. */
static int hwkey_hash_modules(void) {
    char why[400] = {0};
    if (hwkey_code_file_ok(g_key_where.provider_module, why, sizeof why) < 0 ||
        (g_key_where.token_module[0] && hwkey_code_file_ok(g_key_where.token_module, why, sizeof why) < 0)) {
        fprintf(stderr, "[warden] the signing key's module: %s. Refusing to start.\n", why);
        return -1;
    }
    if (sha256_file_hex(g_key_where.provider_module, g_key_provider_sha) < 0 ||
        (g_key_where.token_module[0] && sha256_file_hex(g_key_where.token_module, g_key_token_module_sha) < 0)) {
        fprintf(stderr, "[warden] the signing key's module cannot be hashed. Refusing to start.\n");
        return -1;
    }
    return 0;
}

static int hwkey_load_pkcs11(const char *uri, const struct policy *p, const char *pin_path) {
    char base[2100], module[PATH_MAX], src[PATH_MAX], why[512] = {0};
    if (vks_uri_split(uri, base, sizeof base, module, sizeof module, src, sizeof src, why, sizeof why) < 0) {
        fprintf(stderr, "[warden] signing key %.200s...: %s. Refusing to start.\n", "pkcs11:", why);
        return -1;
    }
    if (src[0] && pin_path) {
        fprintf(stderr, "[warden] signing key: the PIN is named twice (pin-source= and --sign-key-pin); name it once. "
                "Refusing to start.\n");
        return -1;
    }
    if (hwkey_code_file_ok(module, why, sizeof why) < 0) {
        fprintf(stderr, "[warden] the token's module: %s. Refusing to start.\n", why);
        return -1;
    }
    const char *pp = src[0] ? src : pin_path;
    char pin[256];
    size_t pinl = 0;
    if (pp && hwkey_read_secret(pp, p, pin, sizeof pin, &pinl) < 0) return -1;
    g_key = vfips_key_load_pkcs11(base, module, pp ? pin : NULL, pinl, &g_key_where, why, sizeof why);
    vfips_memzero(pin, sizeof pin);
    if (!g_key) {
        fprintf(stderr, "[warden] signing key %s: %s. Refusing to start.\n", base, why);
        return -1;
    }
    return hwkey_hash_modules();
}

static int hwkey_load_tss2(const char *path, const char *pem, size_t pem_len, const struct policy *p,
                           const char *auth_path) {
    char auth[256], why[512] = {0};
    size_t al = 0;
    if (auth_path && hwkey_read_secret(auth_path, p, auth, sizeof auth, &al) < 0) return -1;
    /* v1.49 step 2: the TPM software stack logs its errors to stderr, which
     * is the verdict stream, from whichever thread called it (the signing
     * thread's lines could split a record): kept quiet unless the operator
     * asks for its log. A failure is in sign_error, as the provider says it. */
    if (!getenv("TSS2_LOG")) setenv("TSS2_LOG", "all+NONE", 1);
    g_key = vfips_key_load_tss2(pem, pem_len, auth_path ? auth : NULL, al, &g_key_where, why, sizeof why);
    vfips_memzero(auth, sizeof auth);
    if (!g_key) {
        fprintf(stderr, "[warden] signing key %s (a TPM key): %s. Refusing to start.\n", path, why);
        return -1;
    }
    const char *t = getenv("TPM2OPENSSL_TCTI");
    snprintf(g_key_tcti, sizeof g_key_tcti, "%s", t && *t ? t : "default");
    return hwkey_hash_modules();
}

/* v1.49 step 3 (A9): --key-handover FILE. The hand-over that gave this run
 * its key (varek_keygen --rotate): both its signatures verify, it hands over
 * to the key that signs this run, and it was made before now. run_start
 * names it (key_handover), so the audit can follow the chain of hand-overs
 * from the key it trusts (varek_audit.py --key-chain). It is public: no
 * secret is in it, and a changed one no longer verifies. */
static int hwkey_load_handover(const char *path) {
    char buf[VKS_HANDOVER_MAX + 1], why[300] = {0};
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    struct stat st;
    ssize_t n = -1;
    if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        size_t got = 0;
        ssize_t r;
        while (got < sizeof buf && (r = read(fd, buf + got, sizeof buf - got)) > 0) got += (size_t)r;
        n = (ssize_t)got;
    }
    if (fd >= 0) close(fd);
    if (n < 0) {
        fprintf(stderr, "[warden] --key-handover %s: %s. Refusing to start.\n", path,
                fd < 0 ? strerror(errno) : "not a regular file");
        return -1;
    }
    if (vks_handover_check(buf, (size_t)n, &g_handover, why, sizeof why) < 0) {
        fprintf(stderr, "[warden] --key-handover %s: %s. Refusing to start.\n", path, why);
        return -1;
    }
    if (strcmp(g_handover.new_key, g_pub_hex) != 0) {
        fprintf(stderr, "[warden] --key-handover %s hands over to another key, not the one that signs this run "
                "(--sign-key). Refusing to start.\n", path);
        return -1;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (g_handover.time_ns > (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec) {
        fprintf(stderr, "[warden] --key-handover %s is dated after now (this host's clock, or the hand-over's, is "
                "wrong). Refusing to start.\n", path);
        return -1;
    }
    unsigned char d[VFIPS_SHA256_LEN];
    if (vfips_sha256(buf, (size_t)n, d) != 0) {
        fprintf(stderr, "[warden] --key-handover %s cannot be hashed. Refusing to start.\n", path);
        return -1;
    }
    vfips_bin2hex(g_handover_sha, sizeof g_handover_sha, d, sizeof d);
    g_handover_on = true;
    return 0;
}

/* run_start's "sign_key" (A3), just before "log_pubkey". */
static void hwkey_run_start(FILE *f) {
    static const char *const stores[] = { "file", "pkcs11", "tpm2" };
    int s = g_key_where.store;
    fprintf(f, "\"sign_key\":{\"store\":\"%s\"", stores[s >= 0 && s <= 2 ? s : 0]);
    if (s != VFIPS_STORE_FILE) {
        fputs(",\"provider_module\":\"", f);
        json_escape(f, g_key_where.provider_module);
        fprintf(f, "\",\"provider_module_sha256\":\"%s\"", g_key_provider_sha);
    }
    if (s == VFIPS_STORE_PKCS11) {
        fputs(",\"token_module\":\"", f);
        json_escape(f, g_key_where.token_module);
        fprintf(f, "\",\"token_module_sha256\":\"%s\"", g_key_token_module_sha);
        if (g_key_where.token_known) {
            fputs(",\"token\":{\"label\":\"", f);
            json_escape(f, g_key_where.token_label);
            fputs("\",\"manufacturer\":\"", f);
            json_escape(f, g_key_where.token_manufacturer);
            fputs("\",\"model\":\"", f);
            json_escape(f, g_key_where.token_model);
            fputs("\",\"serial\":\"", f);
            json_escape(f, g_key_where.token_serial);
            fputs("\"}", f);
        }
    }
    if (s == VFIPS_STORE_TPM2) {
        fputs(",\"tcti\":\"", f);
        json_escape(f, g_key_tcti);
        fputc('"', f);
    }
    fprintf(f, ",\"hardware_required\":%s},", g_require_hw ? "true" : "false");
    /* v1.49 step 3 (A9): the hand-over that gave this run its key */
    if (g_handover_on)
        fprintf(f, "\"key_handover\":{\"sha256\":\"%s\",\"old_key\":\"%s\",\"time_ns\":%lld},",
                g_handover_sha, g_handover.old_key, g_handover.time_ns);
    /* v1.49 step 2 (A5): a device key's checkpoints may be signed in a
     * checkpoint_sig record of their own (warden_signer.inc.c) */
    if (s != VFIPS_STORE_FILE) fputs("\"checkpoint_sig\":\"separate\",", f);
}
