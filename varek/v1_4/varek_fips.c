// SPDX-License-Identifier: MIT
// varek_fips.c — VAREK's single cryptographic backend (v1.41). See varek_fips.h.
//
// This file contains no cryptographic algorithm of its own. Every primitive is
// fetched from and executed by the host OpenSSL 3 provider. Algorithms are
// fetched with a NULL property query, so the library context's default
// properties decide the implementation: fips=yes once the FIPS provider is
// active, which makes the FIPS 140-3 validated module perform all of VAREK's
// hashing, signing and random generation.

#include "varek_fips.h"

#include <string.h>
#include <stdio.h>
#include <stdint.h>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/store.h>
#include <openssl/ui.h>
#include <openssl/encoder.h>

#include <dlfcn.h>
#include <limits.h>
#include <stdlib.h>

struct vfips_md  { EVP_MD_CTX *ctx; EVP_MD *md; };
struct vfips_key { EVP_PKEY *pkey; int store; };

static int nyb(int c);

static void why_set(char *why, size_t wn, const char *msg) {
    if (why && wn) snprintf(why, wn, "%s", msg);
}

// ---- init / provider selection / FIPS gate ---------------------------------

static bool provider_is_fips(const OSSL_PROVIDER *p) {
    return p && strcmp(OSSL_PROVIDER_get0_name(p), "fips") == 0;
}

bool vfips_fips_active(void) {
    // The default fetch path is the one VAREK uses everywhere: check it for a
    // digest and for the signature algorithm.
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA-384", NULL);
    EVP_SIGNATURE *sig = EVP_SIGNATURE_fetch(NULL, "ECDSA", NULL);
    bool ok = md && sig && provider_is_fips(EVP_MD_get0_provider(md)) &&
              provider_is_fips(EVP_SIGNATURE_get0_provider(sig));
    EVP_SIGNATURE_free(sig);
    EVP_MD_free(md);
    return ok;
}

const char *vfips_provider_label(void) {
    return vfips_fips_active() ? "fips" : "default";
}

static bool kernel_fips_mode(void) {
    FILE *f = fopen("/proc/sys/crypto/fips_enabled", "re");
    if (!f) return false;
    int c = fgetc(f);
    fclose(f);
    return c == '1';
}

// Load the FIPS provider (and base, for encoders/decoders) and make fips=yes
// the default property. 0 if the FIPS provider then services VAREK's crypto.
static int activate_fips(void) {
    if (!OSSL_PROVIDER_available(NULL, "fips") && !OSSL_PROVIDER_load(NULL, "fips"))
        return -1;
    if (!OSSL_PROVIDER_available(NULL, "base")) (void)OSSL_PROVIDER_load(NULL, "base");
    if (EVP_default_properties_enable_fips(NULL, 1) != 1) return -1;
    return vfips_fips_active() ? 0 : -1;
}

static int  g_init_done;
static int  g_init_rc;
static char g_init_why[256];

int vfips_init(int flags, char *why, size_t wn) {
    if (g_init_done) {
        if (g_init_rc) why_set(why, wn, g_init_why);
        return g_init_rc;
    }
    g_init_done = 1;
    uint64_t opts = (flags & VFIPS_INIT_NO_CONFIG) ? OPENSSL_INIT_NO_LOAD_CONFIG
                                                   : OPENSSL_INIT_LOAD_CONFIG;
    if (OPENSSL_init_crypto(opts, NULL) != 1) {
        snprintf(g_init_why, sizeof g_init_why, "libcrypto failed to initialise");
        g_init_rc = -1;
        goto out;
    }
    // Best-effort secure heap for private-key material, for the callers that
    // hold a private key (VFIPS_INIT_SECURE_HEAP); unsupported is fine.
    if (flags & VFIPS_INIT_SECURE_HEAP)
        (void)CRYPTO_secure_malloc_init((size_t)1 << 17, (size_t)1 << 5);

    // Activate the FIPS provider before anything is fetched: an explicit load
    // turns off OpenSSL's fallback, so the default (non-validated) provider is
    // never loaded into a FIPS run. activate_fips() then checks that the
    // validated module is what VAREK's default fetches resolve to.
#ifdef VAREK_REQUIRE_FIPS
    // The host in FIPS mode first: RHEL's FIPS provider loads, and services
    // every fetch, whether or not the host is in FIPS mode, but it is the
    // validated module only on a host in FIPS mode (its security policy).
    // Off FIPS mode nothing is loaded and init refuses.
    if (!kernel_fips_mode() || activate_fips() != 0) {
        snprintf(g_init_why, sizeof g_init_why,
                 "the FIPS provider is not active%s; this Defense build runs only "
                 "with the host's FIPS 140-3 validated OpenSSL module",
                 kernel_fips_mode() ? "" : " (the host is not in FIPS mode)");
        g_init_rc = -1;
        goto out;
    }
#else
    if (kernel_fips_mode() && activate_fips() != 0)
        // The core build on a FIPS-mode host whose FIPS provider cannot be
        // activated: say so. (Refusing is the Defense build's behaviour.)
        fprintf(stderr, "varek: warning: the host is in FIPS mode but its FIPS provider "
                        "could not be activated; using the default provider\n");
#endif
    g_init_rc = 0;
out:
    if (g_init_rc) why_set(why, wn, g_init_why);
    return g_init_rc;
}

// ---- digests ---------------------------------------------------------------

vfips_md *vfips_md_new(int bits) {
    const char *name = bits == 384 ? "SHA-384" : bits == 256 ? "SHA-256" : NULL;
    if (!name) return NULL;
    vfips_md *m = OPENSSL_zalloc(sizeof *m);
    if (!m) return NULL;
    m->md = EVP_MD_fetch(NULL, name, NULL);
    m->ctx = EVP_MD_CTX_new();
    if (!m->md || !m->ctx || EVP_DigestInit_ex2(m->ctx, m->md, NULL) != 1) {
        vfips_md_free(m);
        return NULL;
    }
    return m;
}

int vfips_md_update(vfips_md *m, const void *d, size_t n) {
    return (m && EVP_DigestUpdate(m->ctx, d, n) == 1) ? 0 : -1;
}

int vfips_md_final(vfips_md *m, unsigned char *out) {
    unsigned int outl = 0;
    return (m && EVP_DigestFinal_ex(m->ctx, out, &outl) == 1) ? 0 : -1;
}

void vfips_md_free(vfips_md *m) {
    if (!m) return;
    EVP_MD_CTX_free(m->ctx);
    EVP_MD_free(m->md);
    OPENSSL_free(m);
}

static int one_shot(const char *name, const void *d, size_t n, unsigned char *out) {
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int outl = 0;
    int ok = md && c && EVP_DigestInit_ex2(c, md, NULL) == 1 &&
             EVP_DigestUpdate(c, d, n) == 1 && EVP_DigestFinal_ex(c, out, &outl) == 1;
    EVP_MD_CTX_free(c);
    EVP_MD_free(md);
    return ok ? 0 : -1;
}

int vfips_sha256(const void *d, size_t n, unsigned char out[VFIPS_SHA256_LEN]) {
    return one_shot("SHA-256", d, n, out);
}
int vfips_sha384(const void *d, size_t n, unsigned char out[VFIPS_SHA384_LEN]) {
    return one_shot("SHA-384", d, n, out);
}

// ---- signing key -----------------------------------------------------------

static bool is_p384(EVP_PKEY *pkey) {
    char g[64] = {0};
    size_t gl = 0;
    if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                       g, sizeof g, &gl) != 1)
        return false;
    return strcmp(g, "secp384r1") == 0 || strcmp(g, "P-384") == 0;
}

// The public key as the uncompressed point 0x04 || X || Y (97 bytes for
// P-384), built from the key's coordinates. OSSL_PKEY_PARAM_PUB_KEY gives the
// point in the key's conversion form, which is not fixed: RHEL 9.8's OpenSSL
// 3.5 with its FIPS provider gives the compressed form (49 bytes), so the
// encoding VAREK records is built here, whatever the library's default.
static int pub_octets_of(EVP_PKEY *pkey, unsigned char *buf, size_t cap, size_t *len) {
    BIGNUM *x = NULL, *y = NULL;
    int rc = -1;
    if (cap >= 97 &&
        EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x) == 1 &&
        EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y) == 1 &&
        BN_bn2binpad(x, buf + 1, 48) == 48 && BN_bn2binpad(y, buf + 49, 48) == 48) {
        buf[0] = 0x04;
        *len = 97;
        rc = 0;
    }
    BN_free(x);
    BN_free(y);
    return rc;
}

static int pub_octets(EVP_PKEY *pkey, unsigned char *buf, size_t cap, size_t *len) {
    if (pub_octets_of(pkey, buf, cap, len) == 0) return 0;
    // v1.49: a PKCS#11 private-key handle may not answer for its public
    // point; its provider encodes the public key (SubjectPublicKeyInfo),
    // which is decoded here into an ordinary public key to read the point.
    unsigned char *der = NULL;
    int dl = i2d_PUBKEY(pkey, &der);
    int rc = -1;
    if (dl > 0) {
        const unsigned char *q = der;
        EVP_PKEY *pub = d2i_PUBKEY(NULL, &q, dl);
        if (pub && EVP_PKEY_get_base_id(pub) == EVP_PKEY_EC && is_p384(pub))
            rc = pub_octets_of(pub, buf, cap, len);
        EVP_PKEY_free(pub);
    }
    OPENSSL_free(der);
    ERR_clear_error();
    return rc;
}

int vfips_keygen_pem(char *pem, size_t pemn, char *pub_hex, size_t pubn) {
    EVP_PKEY *pkey = EVP_EC_gen("P-384");
    if (!pkey) return -1;
    BIO *b = BIO_new(BIO_s_mem());
    unsigned char pub[160];
    size_t pl = 0;
    int rc = -1;
    if (b && PEM_write_bio_PrivateKey(b, pkey, NULL, NULL, 0, NULL, NULL) == 1) {
        BUF_MEM *bm = NULL;
        BIO_get_mem_ptr(b, &bm);
        if (bm && bm->length + 1 <= pemn &&
            pub_octets(pkey, pub, sizeof pub, &pl) == 0 && pubn >= 2 * pl + 1) {
            memcpy(pem, bm->data, bm->length);
            pem[bm->length] = '\0';
            vfips_bin2hex(pub_hex, pubn, pub, pl);
            rc = 0;
        }
        if (bm && bm->data) OPENSSL_cleanse(bm->data, bm->length);
    }
    BIO_free(b);
    EVP_PKEY_free(pkey);
    return rc;
}

vfips_key *vfips_key_load_pem(const char *pem, size_t pem_len, char *why, size_t wn) {
    BIO *b = BIO_new_mem_buf(pem, (int)pem_len);
    if (!b) { why_set(why, wn, "out of memory"); return NULL; }
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    BIO_free(b);
    if (!pkey) {
        why_set(why, wn, "not a PEM private key (a PKCS#8 EC P-384 key is expected)");
        ERR_clear_error();
        return NULL;
    }
    if (EVP_PKEY_get_base_id(pkey) != EVP_PKEY_EC || !is_p384(pkey)) {
        why_set(why, wn, "the signing key is not on curve P-384");
        EVP_PKEY_free(pkey);
        return NULL;
    }
    vfips_key *k = OPENSSL_zalloc(sizeof *k);
    if (!k) { EVP_PKEY_free(pkey); why_set(why, wn, "out of memory"); return NULL; }
    k->pkey = pkey;
    k->store = VFIPS_STORE_FILE;
    return k;
}

// ---- v1.49: a signing key held in a device ---------------------------------
//
// Nothing here is cryptography: the providers below do the signing, and this
// code loads them, finds the key, and reads what identifies the device.

int vfips_key_store(const vfips_key *k) { return k ? k->store : -1; }

bool vfips_is_tss2(const char *pem, size_t pem_len) {
    static const char hdr[] = "-----BEGIN TSS2 PRIVATE KEY-----";
    size_t i = 0;
    while (i < pem_len && (pem[i] == ' ' || pem[i] == '\t' || pem[i] == '\r' || pem[i] == '\n')) i++;
    return pem_len - i >= sizeof hdr - 1 && memcmp(pem + i, hdr, sizeof hdr - 1) == 0;
}

// A device key is never used with the FIPS provider (decision A7).
static int device_keys_allowed(const char *kind, char *why, size_t wn) {
#ifdef VAREK_REQUIRE_FIPS
    snprintf(why, wn, "this Defense build signs only with a key its FIPS 140-3 validated module holds; "
             "a %s key is signed by a provider that is not a FIPS provider (use a PEM key from "
             "tools/varek_keygen)", kind);
    return -1;
#else
    if (vfips_fips_active()) {
        snprintf(why, wn, "the FIPS provider signs this run's stream, and a %s key would be signed by a "
                 "provider that is not a FIPS provider; use a PEM key from tools/varek_keygen", kind);
        return -1;
    }
    return 0;
#endif
}

// The path of a shared object mapped into this process whose name is base
// (from /proc/self/maps): the provider module OpenSSL actually loaded.
static int mapped_path(const char *base, char *out, size_t outn) {
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return -1;
    char line[PATH_MAX + 256];
    int rc = -1;
    size_t bl = strlen(base);
    while (rc < 0 && fgets(line, sizeof line, f)) {
        char *path = strchr(line, '/');
        if (!path) continue;
        size_t n = strcspn(path, "\n");
        path[n] = '\0';
        const char *b = strrchr(path, '/') + 1;
        if (strlen(b) == bl && memcmp(b, base, bl) == 0 && n < outn) {
            memcpy(out, path, n + 1);
            rc = 0;
        }
    }
    fclose(f);
    return rc;
}

// Load a provider by name, the default provider beside it (an explicit load
// turns off OpenSSL's fallback to the default provider, which VAREK's
// hashing uses), and record its shared object.
static int load_device_provider(const char *name, const char *so, vfips_key_where *w,
                                char *why, size_t wn) {
    if (!OSSL_PROVIDER_available(NULL, "default") && !OSSL_PROVIDER_load(NULL, "default")) {
        snprintf(why, wn, "OpenSSL's default provider cannot be loaded");
        ERR_clear_error();
        return -1;
    }
    if (!OSSL_PROVIDER_available(NULL, name) && !OSSL_PROVIDER_load(NULL, name)) {
        snprintf(why, wn, "OpenSSL's %s provider (%s) cannot be loaded; install it (%s)", name, so,
                 !strcmp(name, "pkcs11") ? "the pkcs11-provider package" : "the tpm2-openssl package");
        ERR_clear_error();
        return -1;
    }
    if (mapped_path(so, w->provider_module, sizeof w->provider_module) < 0) {
        snprintf(why, wn, "the %s provider is loaded but its module (%s) is not found in this process", name, so);
        return -1;
    }
    return 0;
}

// Sign a test message and verify it under the public key alone, so a key
// that cannot sign (a wrong auth value, a device that refuses) is refused at
// the start, not at the first checkpoint.
static int key_self_test(vfips_key *k, char *why, size_t wn) {
    static const char msg[] = "VAREK-KEY-CHECK-1";
    char pub[VFIPS_PUB_HEX_MAX], sig[VFIPS_SIG_HEX_MAX];
    if (vfips_pubkey_hex(k, pub, sizeof pub) < 0) {
        snprintf(why, wn, "the key's public point cannot be read");
        return -1;
    }
    if (vfips_sign(k, msg, sizeof msg - 1, sig, sizeof sig) < 0) {
        snprintf(why, wn, "the device did not sign a test message (a wrong PIN or auth value, or the "
                 "device refused)");
        ERR_clear_error();
        return -1;
    }
    if (vfips_verify(pub, msg, sizeof msg - 1, sig) != 1) {
        snprintf(why, wn, "the device's test signature does not verify under the key's public point");
        return -1;
    }
    return 0;
}

static vfips_key *wrap_device_key(EVP_PKEY *pkey, int store, char *why, size_t wn) {
    if (EVP_PKEY_get_base_id(pkey) != EVP_PKEY_EC && !EVP_PKEY_is_a(pkey, "EC")) {
        why_set(why, wn, "the device's key is not an EC key (a P-384 key is expected)");
        EVP_PKEY_free(pkey);
        return NULL;
    }
    if (!is_p384(pkey)) {
        why_set(why, wn, "the device's key is not on curve P-384");
        EVP_PKEY_free(pkey);
        return NULL;
    }
    vfips_key *k = OPENSSL_zalloc(sizeof *k);
    if (!k) { EVP_PKEY_free(pkey); why_set(why, wn, "out of memory"); return NULL; }
    k->pkey = pkey;
    k->store = store;
    if (key_self_test(k, why, wn) < 0) {
        vfips_key_free(k);
        return NULL;
    }
    return k;
}

// The PIN or auth value, handed to the provider through OpenSSL's
// passphrase callback, never through a URI, a file name or the environment.
// No secret: the callback answers "none", so the provider never prompts.
struct secret { const char *v; size_t n; };

// For OSSL_STORE (PKCS#11): a UI method that answers a prompt with the
// secret, or fails it, and never writes a prompt anywhere.
static int ui_reader(UI *ui, UI_STRING *uis) {
    enum UI_string_types t = UI_get_string_type(uis);
    if (t != UIT_PROMPT && t != UIT_VERIFY) return 1;
    const struct secret *s = UI_get0_user_data(ui);
    if (!s || !s->v || s->n == 0 || s->n > INT32_MAX) return 0;
    return UI_set_result_ex(ui, uis, s->v, (int)s->n) == 0 ? 1 : 0;
}
static int ui_writer(UI *ui, UI_STRING *uis) { (void)ui; (void)uis; return 1; }

static UI_METHOD *secret_ui(void) {
    UI_METHOD *m = UI_create_method("varek-secret");
    if (m && (UI_method_set_reader(m, ui_reader) < 0 || UI_method_set_writer(m, ui_writer) < 0)) {
        UI_destroy_method(m);
        return NULL;
    }
    return m;
}

static int secret_cb(char *buf, int size, int rwflag, void *u) {
    (void)rwflag;
    const struct secret *s = u;
    if (!s || !s->v || s->n == 0 || s->n > (size_t)size) return -1;
    memcpy(buf, s->v, s->n);
    return (int)s->n;
}

// ---- PKCS#11: what token holds the key ----
//
// The token's label, manufacturer, model and serial number, from the token's
// module (C_GetTokenInfo), for run_start. Only the few PKCS#11 types this
// needs are declared here (PKCS#11 v2.40 on Unix: CK_ULONG is unsigned long,
// default alignment). The module is the one the provider already initialised,
// so C_Initialize answers "already initialised" and is never finalised here.

typedef unsigned long  p11_ulong;
typedef unsigned char  p11_byte;
typedef struct { p11_byte major, minor; } p11_version;
typedef struct {
    p11_byte label[32], manufacturerID[32], model[16], serialNumber[16];
    p11_ulong flags, ulMaxSessionCount, ulSessionCount, ulMaxRwSessionCount, ulRwSessionCount,
              ulMaxPinLen, ulMinPinLen, ulTotalPublicMemory, ulFreePublicMemory,
              ulTotalPrivateMemory, ulFreePrivateMemory;
    p11_version hardwareVersion, firmwareVersion;
    p11_byte utcTime[16];
} p11_token_info;
typedef struct p11_functions {
    p11_version version;
    p11_ulong (*C_Initialize)(void *);
    p11_ulong (*C_Finalize)(void *);
    p11_ulong (*C_GetInfo)(void *);
    p11_ulong (*C_GetFunctionList)(struct p11_functions **);
    p11_ulong (*C_GetSlotList)(p11_byte, p11_ulong *, p11_ulong *);
    p11_ulong (*C_GetSlotInfo)(p11_ulong, void *);
    p11_ulong (*C_GetTokenInfo)(p11_ulong, p11_token_info *);
} p11_functions;
#define P11_OK                  0x000UL
#define P11_ALREADY_INITIALIZED 0x191UL

// A blank-padded PKCS#11 field, trimmed, into out (NUL-terminated).
static void p11_field(char *out, size_t outn, const p11_byte *f, size_t fl) {
    while (fl && (f[fl - 1] == ' ' || f[fl - 1] == '\0')) fl--;
    if (fl >= outn) fl = outn - 1;
    for (size_t i = 0; i < fl; i++) out[i] = (f[i] >= 0x20 && f[i] < 0x7f) ? (char)f[i] : '?';
    out[fl] = '\0';
}

// Percent-decode the value of attribute name in the URI's path part (after
// "pkcs11:", up to any '?'). 1 found, 0 absent, -1 malformed.
static int uri_attr(const char *uri, const char *name, char *out, size_t outn) {
    const char *p = uri + 7;                          // "pkcs11:"
    size_t nl = strlen(name);
    while (*p && *p != '?') {
        size_t al = strcspn(p, ";?");
        if (al > nl && p[nl] == '=' && strncmp(p, name, nl) == 0) {
            size_t o = 0;
            for (size_t i = nl + 1; i < al; i++) {
                int c = (unsigned char)p[i];
                if (c == '%') {
                    if (i + 2 >= al) return -1;
                    int hi = nyb((unsigned char)p[i + 1]), lo = nyb((unsigned char)p[i + 2]);
                    if (hi < 0 || lo < 0) return -1;
                    c = (hi << 4) | lo;
                    i += 2;
                }
                if (o + 1 >= outn) return -1;
                out[o++] = (char)c;
            }
            out[o] = '\0';
            return 1;
        }
        p += al;
        if (*p == ';') p++;
    }
    return 0;
}

static void p11_token(const char *uri, const char *module_path, vfips_key_where *w) {
    void *h = dlopen(module_path, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    if (!h) return;                                    // not the module the provider loaded
    p11_ulong (*gfl)(p11_functions **) = NULL;
    void *sym = dlsym(h, "C_GetFunctionList");
    memcpy(&gfl, &sym, sizeof gfl);                    // POSIX: a dlsym result is the function's address
    p11_functions *fl = NULL;
    if (!gfl || gfl(&fl) != P11_OK || !fl || (fl->version.major != 2 && fl->version.major != 3)) goto out;
    p11_ulong r = fl->C_Initialize(NULL);
    if (r != P11_OK && r != P11_ALREADY_INITIALIZED) goto out;
    p11_ulong slots[64], n = 64;
    if (fl->C_GetSlotList(1, slots, &n) != P11_OK) goto out;
    static const char *const names[4] = { "token", "manufacturer", "model", "serial" };
    char want[4][65];
    int have[4];
    for (int a = 0; a < 4; a++) {
        have[a] = uri_attr(uri, names[a], want[a], sizeof want[a]);
        if (have[a] < 0) goto out;
    }
    int matches = 0;
    p11_token_info ti, hit;
    for (p11_ulong i = 0; i < n; i++) {
        memset(&ti, 0, sizeof ti);
        if (fl->C_GetTokenInfo(slots[i], &ti) != P11_OK) continue;
        char got[4][65];
        p11_field(got[0], sizeof got[0], ti.label, sizeof ti.label);
        p11_field(got[1], sizeof got[1], ti.manufacturerID, sizeof ti.manufacturerID);
        p11_field(got[2], sizeof got[2], ti.model, sizeof ti.model);
        p11_field(got[3], sizeof got[3], ti.serialNumber, sizeof ti.serialNumber);
        bool ok = true;
        for (int a = 0; a < 4; a++) if (have[a] == 1 && strcmp(want[a], got[a])) ok = false;
        if (ok) { matches++; hit = ti; }
    }
    if (matches == 1) {
        p11_field(w->token_label, sizeof w->token_label, hit.label, sizeof hit.label);
        p11_field(w->token_manufacturer, sizeof w->token_manufacturer, hit.manufacturerID, sizeof hit.manufacturerID);
        p11_field(w->token_model, sizeof w->token_model, hit.model, sizeof hit.model);
        p11_field(w->token_serial, sizeof w->token_serial, hit.serialNumber, sizeof hit.serialNumber);
        w->token_known = true;
    }
out:
    dlclose(h);                                        // RTLD_NOLOAD: only drops the reference taken here
}

vfips_key *vfips_key_load_pkcs11(const char *uri, const char *module_path,
                                 const char *pin, size_t pin_len,
                                 vfips_key_where *w, char *why, size_t wn) {
    memset(w, 0, sizeof *w);
    w->store = VFIPS_STORE_PKCS11;
    if (strncmp(uri, "pkcs11:", 7) != 0 || strchr(uri, '?')) {
        why_set(why, wn, "not a pkcs11: URI without a query");
        return NULL;
    }
    if (device_keys_allowed("PKCS#11", why, wn) < 0) return NULL;
    // A token's private key is used after a login with its PIN. Without one
    // the provider would ask on the terminal: refused instead.
    if (!pin || pin_len == 0) {
        why_set(why, wn, "a PKCS#11 key needs its token's PIN, from a file (pin-source=file:PATH)");
        return NULL;
    }
    if (module_path[0] != '/' || !realpath(module_path, w->token_module)) {
        snprintf(why, wn, "the token's module %.300s cannot be resolved", module_path);
        return NULL;
    }
    // The provider reads its module's path from PKCS11_PROVIDER_MODULE when
    // it is loaded (the Warden reads no OpenSSL configuration file).
    if (setenv("PKCS11_PROVIDER_MODULE", w->token_module, 1) != 0) {
        why_set(why, wn, "cannot name the token's module to the provider");
        return NULL;
    }
    if (load_device_provider("pkcs11", "pkcs11.so", w, why, wn) < 0) return NULL;

    struct secret sec = { pin, pin_len };
    UI_METHOD *ui = secret_ui();
    if (!ui) { why_set(why, wn, "out of memory"); return NULL; }
    OSSL_STORE_CTX *st = OSSL_STORE_open_ex(uri, NULL, "provider=pkcs11", ui, &sec, NULL, NULL, NULL);
    EVP_PKEY *pkey = NULL;
    int keys = 0;
    if (st) {
        // Ask for private keys only; a token's public keys and certificates
        // under the same URI are not candidates.
        (void)OSSL_STORE_expect(st, OSSL_STORE_INFO_PKEY);
        while (!OSSL_STORE_eof(st)) {
            OSSL_STORE_INFO *i = OSSL_STORE_load(st);
            if (!i) { if (OSSL_STORE_error(st)) break; continue; }
            if (OSSL_STORE_INFO_get_type(i) == OSSL_STORE_INFO_PKEY) {
                keys++;
                if (!pkey) pkey = OSSL_STORE_INFO_get1_PKEY(i);
            }
            OSSL_STORE_INFO_free(i);
        }
        OSSL_STORE_close(st);
    }
    UI_destroy_method(ui);
    ERR_clear_error();
    if (keys != 1) {
        EVP_PKEY_free(pkey);
        if (keys == 0)
            snprintf(why, wn, "no private key on a token matches the URI, or the PIN is wrong");
        else
            snprintf(why, wn, "%d private keys match the URI; name one (object= or id=)", keys);
        return NULL;
    }
    p11_token(uri, w->token_module, w);
    vfips_key *k = wrap_device_key(pkey, VFIPS_STORE_PKCS11, why, wn);
    return k;
}

vfips_key *vfips_key_load_tss2(const char *pem, size_t pem_len,
                               const char *auth, size_t auth_len,
                               vfips_key_where *w, char *why, size_t wn) {
    memset(w, 0, sizeof *w);
    w->store = VFIPS_STORE_TPM2;
    if (!vfips_is_tss2(pem, pem_len)) { why_set(why, wn, "not a TSS2 key file"); return NULL; }
    if (device_keys_allowed("TPM", why, wn) < 0) return NULL;
    if (load_device_provider("tpm2", "tpm2.so", w, why, wn) < 0) return NULL;
    BIO *b = BIO_new_mem_buf(pem, (int)pem_len);
    if (!b) { why_set(why, wn, "out of memory"); return NULL; }
    struct secret sec = { auth, auth_len };
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey_ex(b, NULL, secret_cb, &sec, NULL, "provider=tpm2");
    BIO_free(b);
    if (!pkey) {
        why_set(why, wn, "the TPM did not load the key (another TPM's key, a TPM that cannot be reached, "
                "or one with no room for it)");
        ERR_clear_error();
        return NULL;
    }
    return wrap_device_key(pkey, VFIPS_STORE_TPM2, why, wn);
}

// ---- v1.49 step 3 (A8): a key made in the device ----
//
// The provider asks the device to make the key, so its private half never
// exists outside the device. Each new key is then loaded back as the Warden
// loads it (the loaders above: the test signature, verified under the public
// key alone), and its public point returned.

// How many private keys on the token match uri (a pkcs11: URI without a
// query), after a login with the PIN; -1 if the token cannot be opened. The
// login stays for the process (PKCS#11 logs in an application, not a session).
static int p11_count_keys(const char *uri, const char *pin, size_t pin_len) {
    struct secret sec = { pin, pin_len };
    UI_METHOD *ui = secret_ui();
    if (!ui) return -1;
    OSSL_STORE_CTX *st = OSSL_STORE_open_ex(uri, NULL, "provider=pkcs11", ui, &sec, NULL, NULL, NULL);
    int keys = st ? 0 : -1;
    if (st) {
        (void)OSSL_STORE_expect(st, OSSL_STORE_INFO_PKEY);
        while (!OSSL_STORE_eof(st)) {
            OSSL_STORE_INFO *i = OSSL_STORE_load(st);
            if (!i) { if (OSSL_STORE_error(st)) break; continue; }
            if (OSSL_STORE_INFO_get_type(i) == OSSL_STORE_INFO_PKEY) keys++;
            OSSL_STORE_INFO_free(i);
        }
        OSSL_STORE_close(st);
    }
    UI_destroy_method(ui);
    ERR_clear_error();
    return keys;
}

int vfips_keygen_pkcs11(const char *uri, const char *module_path,
                        const char *pin, size_t pin_len,
                        char *pub_hex, size_t pubn, vfips_key_where *w,
                        char *why, size_t wn) {
    memset(w, 0, sizeof *w);
    w->store = VFIPS_STORE_PKCS11;
    char label[129];
    if (strncmp(uri, "pkcs11:", 7) != 0 || strchr(uri, '?')) {
        why_set(why, wn, "not a pkcs11: URI without a query");
        return -1;
    }
    if (uri_attr(uri, "object", label, sizeof label) != 1 || !label[0]) {
        why_set(why, wn, "the URI must name the new key (object=NAME), so the Warden can find it");
        return -1;
    }
    if (device_keys_allowed("PKCS#11", why, wn) < 0) return -1;
    if (!pin || pin_len == 0) {
        why_set(why, wn, "making a key on a token needs its PIN, from a file (pin-source=file:PATH)");
        return -1;
    }
    if (module_path[0] != '/' || !realpath(module_path, w->token_module)) {
        snprintf(why, wn, "the token's module %.300s cannot be resolved", module_path);
        return -1;
    }
    if (setenv("PKCS11_PROVIDER_MODULE", w->token_module, 1) != 0) {
        why_set(why, wn, "cannot name the token's module to the provider");
        return -1;
    }
    if (load_device_provider("pkcs11", "pkcs11.so", w, why, wn) < 0) return -1;
    // Log in, and refuse a name a private key already has: the Warden takes
    // a URI only if exactly one key matches it.
    int have = p11_count_keys(uri, pin, pin_len);
    if (have < 0) {
        why_set(why, wn, "the token cannot be opened, or the PIN is wrong");
        return -1;
    }
    if (have > 0) {
        snprintf(why, wn, "a private key on the token already matches the URI (%d); name the new key "
                 "differently (object=)", have);
        return -1;
    }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", "provider=pkcs11");
    EVP_PKEY *pkey = NULL;
    // pkcs11-provider reads pkcs11_uri by its length: give it
    OSSL_PARAM ps[] = { OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"P-384", 5),
                        OSSL_PARAM_utf8_string("pkcs11_uri", (char *)uri, strlen(uri)),
                        OSSL_PARAM_END };
    int ok = c && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_params(c, ps) == 1 &&
             EVP_PKEY_generate(c, &pkey) == 1;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(pkey);                // the token keeps the key; it is loaded back below
    if (!ok) {
        char e[200];
        vfips_err_text(e, sizeof e);
        snprintf(why, wn, "the token did not make the key (%.180s)", e);
        return -1;
    }
    vfips_key_where w2;
    vfips_key *k = vfips_key_load_pkcs11(uri, w->token_module, pin, pin_len, &w2, why, wn);
    if (!k) return -1;
    *w = w2;
    int rc = vfips_pubkey_hex(k, pub_hex, pubn) < 0 ? -1 : 0;
    if (rc < 0) why_set(why, wn, "the new key's public point cannot be read");
    vfips_key_free(k);
    return rc;
}

int vfips_keygen_tss2(const char *auth, size_t auth_len,
                      char *pem, size_t pemn, char *pub_hex, size_t pubn,
                      vfips_key_where *w, char *why, size_t wn) {
    memset(w, 0, sizeof *w);
    w->store = VFIPS_STORE_TPM2;
    if (device_keys_allowed("TPM", why, wn) < 0) return -1;
    if (auth && auth_len && memchr(auth, '\0', auth_len)) {
        why_set(why, wn, "an auth value may not hold a NUL byte");
        return -1;
    }
    if (load_device_provider("tpm2", "tpm2.so", w, why, wn) < 0) return -1;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", "provider=tpm2");
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM ps[3], *pp = ps;
    *pp++ = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"P-384", 5);
    // tpm2-openssl takes the auth value as a UTF-8 string
    if (auth && auth_len) *pp++ = OSSL_PARAM_construct_utf8_string("user-auth", (char *)auth, auth_len);
    *pp = OSSL_PARAM_construct_end();
    int ok = c && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_params(c, ps) == 1 &&
             EVP_PKEY_generate(c, &pkey) == 1;
    EVP_PKEY_CTX_free(c);
    if (!ok) {
        char e[200];
        vfips_err_text(e, sizeof e);
        snprintf(why, wn, "the TPM did not make the key (%.180s)", e);
        EVP_PKEY_free(pkey);
        return -1;
    }
    // The key file: the key as the TPM wrapped it, which only that TPM can load
    BIO *b = BIO_new(BIO_s_mem());
    OSSL_ENCODER_CTX *ec = OSSL_ENCODER_CTX_new_for_pkey(pkey, OSSL_KEYMGMT_SELECT_ALL, "PEM", NULL,
                                                         "provider=tpm2");
    char *data = NULL;
    long dl = 0;
    ok = b && ec && OSSL_ENCODER_CTX_get_num_encoders(ec) > 0 && OSSL_ENCODER_to_bio(ec, b) == 1 &&
         (dl = BIO_get_mem_data(b, &data)) > 0 && (size_t)dl < pemn;
    if (ok) {
        memcpy(pem, data, (size_t)dl);
        pem[dl] = '\0';
    }
    OSSL_ENCODER_CTX_free(ec);
    BIO_free(b);
    EVP_PKEY_free(pkey);
    if (!ok || !vfips_is_tss2(pem, (size_t)dl)) {
        why_set(why, wn, "the TPM's new key could not be written as a TSS2 key file");
        ERR_clear_error();
        return -1;
    }
    vfips_key_where w2;
    vfips_key *k = vfips_key_load_tss2(pem, (size_t)dl, auth, auth_len, &w2, why, wn);
    if (!k) return -1;
    *w = w2;
    int rc = vfips_pubkey_hex(k, pub_hex, pubn) < 0 ? -1 : 0;
    if (rc < 0) why_set(why, wn, "the new key's public point cannot be read");
    vfips_key_free(k);
    return rc;
}

void vfips_key_free(vfips_key *k) {
    if (!k) return;
    EVP_PKEY_free(k->pkey);
    OPENSSL_free(k);
}

int vfips_pubkey_hex(const vfips_key *k, char *out, size_t outn) {
    unsigned char pub[160];
    size_t pl = 0;
    if (!k || pub_octets(k->pkey, pub, sizeof pub, &pl) != 0) return -1;
    if (outn < 2 * pl + 1) return -1;
    vfips_bin2hex(out, outn, pub, pl);
    return (int)(2 * pl);
}

int vfips_sign(const vfips_key *k, const void *msg, size_t n,
               char *sig_hex, size_t sn) {
    if (!k) return -1;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char der[160];
    size_t dl = sizeof der;
    int rc = -1;
    if (ctx &&
        EVP_DigestSignInit_ex(ctx, NULL, "SHA-384", NULL, NULL, k->pkey, NULL) == 1 &&
        EVP_DigestSign(ctx, der, &dl, msg, n) == 1 &&
        sn >= 2 * dl + 1) {
        vfips_bin2hex(sig_hex, sn, der, dl);
        rc = (int)(2 * dl);
    }
    EVP_MD_CTX_free(ctx);
    return rc;
}

void vfips_err_text(char *buf, size_t n) {
    if (!buf || n == 0) return;
    unsigned long e = ERR_peek_last_error();
    if (e) ERR_error_string_n(e, buf, n);
    else snprintf(buf, n, "the provider gave no reason");
    ERR_clear_error();
}

int vfips_verify(const char *pub_hex, const void *msg, size_t n, const char *sig_hex) {
    size_t hl = strlen(pub_hex), sl = strlen(sig_hex);
    unsigned char pub[160], der[160];
    if (hl == 0 || sl == 0 || hl > 2 * sizeof pub || sl > 2 * sizeof der || (hl | sl) & 1)
        return -1;
    size_t pl = hl / 2, dl = sl / 2;
    if (vfips_hex2bin(pub, pl, pub_hex, hl) != 0 ||
        vfips_hex2bin(der, dl, sig_hex, sl) != 0) return -1;

    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_MD_CTX *mctx = NULL;
    int rc = -1;
    if (!pctx || !bld) goto done;
    if (OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-384", 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, pl) != 1)
        goto done;
    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params) goto done;
    if (EVP_PKEY_fromdata_init(pctx) != 1 ||
        EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1)
        goto done;
    mctx = EVP_MD_CTX_new();
    if (!mctx) goto done;
    if (EVP_DigestVerifyInit_ex(mctx, NULL, "SHA-384", NULL, NULL, pkey, NULL) != 1)
        goto done;
    rc = EVP_DigestVerify(mctx, der, dl, msg, n);    // 1 ok, 0 bad, <0 error
    if (rc < 0) rc = -1;
done:
    if (rc != 1) ERR_clear_error();
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(pctx);
    return rc;
}

// ---- encoding and memory helpers (not cryptography) ------------------------

void vfips_bin2hex(char *hex, size_t hexn, const unsigned char *b, size_t bn) {
    static const char d[] = "0123456789abcdef";
    if (!hexn) return;
    size_t i = 0;
    for (; i < bn && 2 * i + 2 < hexn; i++) {
        hex[2 * i]     = d[b[i] >> 4];
        hex[2 * i + 1] = d[b[i] & 15];
    }
    hex[2 * i] = '\0';
}

static int nyb(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int vfips_hex2bin(unsigned char *b, size_t bn, const char *hex, size_t hexn) {
    if (hexn != 2 * bn) return -1;
    for (size_t i = 0; i < bn; i++) {
        int hi = nyb((unsigned char)hex[2 * i]), lo = nyb((unsigned char)hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        b[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

void vfips_memzero(void *p, size_t n) { OPENSSL_cleanse(p, n); }

int vfips_rand(void *buf, size_t n) {
    return n <= INT32_MAX && RAND_bytes(buf, (int)n) == 1 ? 0 : -1;
}

int vfips_b64url(char *out, size_t outn, const unsigned char *b, size_t bn) {
    size_t need = 4 * ((bn + 2) / 3) + 1;
    if (outn < need || bn > INT32_MAX / 2) return -1;
    int w = EVP_EncodeBlock((unsigned char *)out, b, (int)bn);
    if (w < 0) return -1;
    for (int i = 0; i < w; i++) {
        if (out[i] == '+') out[i] = '-';
        else if (out[i] == '/') out[i] = '_';
    }
    while (w > 0 && out[w - 1] == '=') w--;
    out[w] = '\0';
    return 0;
}

int vfips_b64decode(unsigned char *out, size_t cap, const char *in, size_t inlen,
                    size_t *outlen) {
    // OpenSSL's PEM base64 decoder: newlines are skipped, anything else that
    // is not base64 is an error. The output is at most 3/4 of the input.
    if (inlen > INT32_MAX || cap < (inlen / 4 + 1) * 3) return -1;
    EVP_ENCODE_CTX *c = EVP_ENCODE_CTX_new();
    if (!c) return -1;
    int a = 0, f = 0, rc = -1;
    EVP_DecodeInit(c);
    if (EVP_DecodeUpdate(c, out, &a, (const unsigned char *)in, (int)inlen) >= 0 &&
        EVP_DecodeFinal(c, out + a, &f) == 1) {
        *outlen = (size_t)a + (size_t)f;
        rc = 0;
    }
    EVP_ENCODE_CTX_free(c);
    return rc;
}
