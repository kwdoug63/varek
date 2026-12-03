// SPDX-License-Identifier: MIT
// varek_keyspec.c — v1.49 step 3: how a signing key is named (varek_keyspec.h).
// No cryptography: varek_fips.c loads each key through the host's OpenSSL.
#include "varek_keyspec.h"

#include <ctype.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int pct_decode(const char *s, size_t n, char *out, size_t outn) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        int c = (unsigned char)s[i];
        if (c == '%') {
            if (i + 2 >= n || !isxdigit((unsigned char)s[i + 1]) || !isxdigit((unsigned char)s[i + 2])) return -1;
            char hx[3] = { s[i + 1], s[i + 2], 0 };
            c = (int)strtol(hx, NULL, 16);
            i += 2;
        }
        if (c == 0 || o + 1 >= outn) return -1;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return 0;
}

int vks_uri_split(const char *uri, char *base, size_t bn, char *module, size_t mn,
                  char *pin_src, size_t pn, char *why, size_t wn) {
    size_t ul = strlen(uri);
    module[0] = pin_src[0] = '\0';
    if (ul >= bn || ul > 2048) { snprintf(why, wn, "the URI is too long"); return -1; }
    for (size_t i = 0; i < ul; i++)
        if (uri[i] <= ' ' || uri[i] > '~') { snprintf(why, wn, "the URI has a space or a character that is not printable ASCII (percent-encode it)"); return -1; }
    if (strstr(uri, "pin-value")) {
        snprintf(why, wn, "a PIN in the URI (pin-value=) would be on the command line; put it in a root-only file and "
                 "name it with pin-source=file:PATH");
        return -1;
    }
    const char *q = strchr(uri, '?');
    size_t pl = q ? (size_t)(q - uri) : ul;
    memcpy(base, uri, pl);
    base[pl] = '\0';
    if (strstr(base, "pin-source") || strstr(base, "module-path") || strstr(base, "module-name")) {
        snprintf(why, wn, "module-path and pin-source belong in the URI's query (after '?')");
        return -1;
    }
    for (const char *a = q ? q + 1 : NULL; a && *a; ) {
        size_t al = strcspn(a, "&");
        const char *eq = memchr(a, '=', al);
        if (!eq) { snprintf(why, wn, "a query attribute without a value"); return -1; }
        size_t nl = (size_t)(eq - a);
        const char *v = eq + 1;
        size_t vl = al - nl - 1;
        if (nl == 11 && !strncmp(a, "module-path", nl)) {
            if (module[0] || pct_decode(v, vl, module, mn) < 0) { snprintf(why, wn, "module-path is given twice or malformed"); return -1; }
        } else if (nl == 10 && !strncmp(a, "pin-source", nl)) {
            char src[PATH_MAX + 8];
            if (pin_src[0] || pct_decode(v, vl, src, sizeof src) < 0) { snprintf(why, wn, "pin-source is given twice or malformed"); return -1; }
            const char *path = !strncmp(src, "file:", 5) ? src + 5 : src;
            if (path[0] != '/' || strlen(path) >= pn) { snprintf(why, wn, "pin-source must name a file by its absolute path (pin-source=file:/PATH)"); return -1; }
            snprintf(pin_src, pn, "%s", path);
        } else if (nl == 11 && !strncmp(a, "module-name", nl)) {
            snprintf(why, wn, "name the token's module by its path (module-path=), not by name");
            return -1;
        } else {
            snprintf(why, wn, "the URI's query may hold only module-path and pin-source");
            return -1;
        }
        a += al;
        if (*a == '&') a++;
    }
    if (!module[0]) {
        snprintf(why, wn, "the URI must name the token's module (module-path=/path/to/the-module.so)");
        return -1;
    }
    if (module[0] != '/') { snprintf(why, wn, "module-path must be an absolute path"); return -1; }
    return 0;
}

int vks_secret_open(const char *path, char *why, size_t wn) {
    if (path[0] != '/') { snprintf(why, wn, "it is not an absolute path"); return -1; }
    char dir[PATH_MAX], real[PATH_MAX];
    snprintf(dir, sizeof dir, "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl == dir) dir[1] = '\0'; else *sl = '\0';
    if (!realpath(dir, real)) { snprintf(why, wn, "its directory cannot be resolved"); return -1; }
    /* v1.49 step 4 (A10): an approver who is not root signs with a PIN file of
     * their own; root's are still accepted (and are all root accepts) */
    uid_t me = geteuid();
    const char *whose = me ? "root's or yours" : "root's";
    for (char *c = real + strlen(real); ; ) {
        struct stat ds;
        if (stat(real[0] ? real : "/", &ds) < 0 || (ds.st_uid != 0 && ds.st_uid != me) ||
                ((ds.st_mode & 022) && !(ds.st_mode & S_ISVTX))) {
            snprintf(why, wn, "the directory %.200s must be %s and writable by no other user", real[0] ? real : "/", whose);
            return -1;
        }
        if (!real[0]) break;
        while (c > real && *c != '/') c--;
        *c = '\0';
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) { snprintf(why, wn, "it cannot be opened (%s)", strerror(errno)); return -1; }
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) snprintf(why, wn, "it is not a regular file");
    else if (st.st_uid != 0 && st.st_uid != me) snprintf(why, wn, "it is not %s", whose);
    else if (st.st_mode & 077) snprintf(why, wn, "a group or other user can read or write it");
    else return fd;
    close(fd);
    return -1;
}

int vks_secret_read(int fd, char *buf, size_t cap, size_t *len, char *why, size_t wn) {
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
        snprintf(why, wn, "%s", r < 0 ? strerror(errno) : "longer than a PIN or auth value can be");
        return -1;
    }
    if (n && buf[n - 1] == '\n') n--;
    if (n && buf[n - 1] == '\r') n--;
    if (n == 0) { snprintf(why, wn, "it is empty"); return -1; }
    *len = n;
    return 0;
}

static int read_secret(const char *path, char *buf, size_t cap, size_t *len, char *why, size_t wn) {
    char w[300] = {0};
    int fd = vks_secret_open(path, w, sizeof w);
    if (fd < 0 || vks_secret_read(fd, buf, cap, len, w, sizeof w) < 0) {
        snprintf(why, wn, "the PIN or auth value's file %.300s: %s", path, w);
        return -1;
    }
    return 0;
}

vfips_key *vks_load(const char *spec, const char *pin_path, vfips_key_where *w, char *why, size_t wn) {
    char pin[256];
    size_t pinl = 0;
    vfips_key *k = NULL;
    memset(w, 0, sizeof *w);
    if (!strncmp(spec, "pkcs11:", 7)) {
        char base[2100], module[PATH_MAX], src[PATH_MAX];
        if (vks_uri_split(spec, base, sizeof base, module, sizeof module, src, sizeof src, why, wn) < 0) return NULL;
        if (src[0] && pin_path) { snprintf(why, wn, "the PIN is named twice (pin-source= and a PIN file); name it once"); return NULL; }
        const char *pp = src[0] ? src : pin_path;
        if (pp && read_secret(pp, pin, sizeof pin, &pinl, why, wn) < 0) return NULL;
        k = vfips_key_load_pkcs11(base, module, pp ? pin : NULL, pinl, w, why, wn);
        vfips_memzero(pin, sizeof pin);
        return k;
    }
    int fd = open(spec, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) { snprintf(why, wn, "%.300s: %s", spec, strerror(errno)); return NULL; }
    char *pem = malloc(16385);
    size_t n = 0;
    ssize_t r = 0;
    while (pem && n < 16384 && (r = read(fd, pem + n, 16384 - n)) > 0) n += (size_t)r;
    close(fd);
    if (!pem || r < 0 || n == 16384) {
        snprintf(why, wn, "%.300s: %s", spec, !pem ? "out of memory" : r < 0 ? strerror(errno) : "too large for a key file");
        free(pem);
        return NULL;
    }
    if (vfips_is_tss2(pem, n)) {
        if (!pin_path || read_secret(pin_path, pin, sizeof pin, &pinl, why, wn) == 0)
            k = vfips_key_load_tss2(pem, n, pin_path ? pin : NULL, pinl, w, why, wn);
        vfips_memzero(pin, sizeof pin);
    } else if (pin_path) {
        snprintf(why, wn, "a PIN or auth value is for a token's or a TPM's key, not a PEM key file");
    } else {
        k = vfips_key_load_pem(pem, n, why, wn);
        w->store = VFIPS_STORE_FILE;
    }
    vfips_memzero(pem, n);
    free(pem);
    return k;
}

// ---- A9: a key hand-over ----

static bool reason_ok(const char *r) {
    size_t n = strlen(r);
    if (n == 0 || n > 200) return false;
    for (size_t i = 0; i < n; i++) if (r[i] < ' ' || r[i] > '~') return false;
    return true;
}

static bool hex_ok(const char *h, size_t max) {
    size_t n = strlen(h);
    if (n == 0 || n > max || (n & 1)) return false;
    for (size_t i = 0; i < n; i++) if (!((h[i] >= '0' && h[i] <= '9') || (h[i] >= 'a' && h[i] <= 'f'))) return false;
    return true;
}

int vks_handover_body(char *out, size_t n, const char *old_key, const char *new_key,
                      long long time_ns, const char *reason) {
    if (!reason_ok(reason) || !hex_ok(old_key, VFIPS_PUB_HEX_MAX) || !hex_ok(new_key, VFIPS_PUB_HEX_MAX) || time_ns <= 0)
        return -1;
    int l = snprintf(out, n, "VAREK-KEY-HANDOVER-1\nold_key %s\nnew_key %s\ntime_ns %lld\nreason %s\n",
                     old_key, new_key, time_ns, reason);
    return l < 0 || (size_t)l >= n ? -1 : l;
}

/* The next line of buf from *pos, which must begin with name and a space:
 * its value into out (at most outn - 1 bytes). 0, or -1. */
static int take_line(const char *buf, size_t n, size_t *pos, const char *name, char *out, size_t outn) {
    size_t nl = strlen(name);
    const char *s = buf + *pos;
    const char *e = memchr(s, '\n', n - *pos);
    if (!e || (size_t)(e - s) <= nl + 1 || memcmp(s, name, nl) || s[nl] != ' ') return -1;
    size_t vl = (size_t)(e - s) - nl - 1;
    if (vl >= outn || memchr(s + nl + 1, '\0', vl)) return -1;
    memcpy(out, s + nl + 1, vl);
    out[vl] = '\0';
    *pos += (size_t)(e - s) + 1;
    return 0;
}

int vks_handover_check(const char *buf, size_t n, vks_handover *h, char *why, size_t wn) {
    static const char hdr[] = "VAREK-KEY-HANDOVER-1\n";
    memset(h, 0, sizeof *h);
    if (n > VKS_HANDOVER_MAX || n < sizeof hdr - 1 || memcmp(buf, hdr, sizeof hdr - 1)) {
        snprintf(why, wn, "not a key hand-over (its first line must be VAREK-KEY-HANDOVER-1)");
        return -1;
    }
    size_t pos = sizeof hdr - 1;
    char t[32];
    if (take_line(buf, n, &pos, "old_key", h->old_key, sizeof h->old_key) < 0 ||
        take_line(buf, n, &pos, "new_key", h->new_key, sizeof h->new_key) < 0 ||
        take_line(buf, n, &pos, "time_ns", t, sizeof t) < 0 ||
        take_line(buf, n, &pos, "reason", h->reason, sizeof h->reason) < 0) {
        snprintf(why, wn, "a key hand-over's lines must be old_key, new_key, time_ns, reason, old_sig, new_sig, in that order");
        return -1;
    }
    h->signed_len = pos;
    if (take_line(buf, n, &pos, "old_sig", h->old_sig, sizeof h->old_sig) < 0 ||
        take_line(buf, n, &pos, "new_sig", h->new_sig, sizeof h->new_sig) < 0 || pos != n) {
        snprintf(why, wn, "a key hand-over ends with its old_sig and new_sig lines, and nothing after them");
        return -1;
    }
    char *end = NULL;
    errno = 0;
    h->time_ns = strtoll(t, &end, 10);
    char body[VKS_HANDOVER_MAX];
    int bl = (errno || !end || *end || t[0] < '1' || t[0] > '9') ? -1
           : vks_handover_body(body, sizeof body, h->old_key, h->new_key, h->time_ns, h->reason);
    if (bl < 0 || (size_t)bl != h->signed_len || memcmp(body, buf, h->signed_len)) {
        snprintf(why, wn, "a key hand-over's keys, time or reason are malformed");
        return -1;
    }
    if (!strcmp(h->old_key, h->new_key)) {
        snprintf(why, wn, "a key hand-over must name two different keys");
        return -1;
    }
    if (!hex_ok(h->old_sig, VFIPS_SIG_HEX_MAX) || vfips_verify(h->old_key, buf, h->signed_len, h->old_sig) != 1) {
        snprintf(why, wn, "the old key's signature does not verify (the old key did not vouch for the new one)");
        return -1;
    }
    if (!hex_ok(h->new_sig, VFIPS_SIG_HEX_MAX) || vfips_verify(h->new_key, buf, h->signed_len, h->new_sig) != 1) {
        snprintf(why, wn, "the new key's signature does not verify (the new key is not shown to be held)");
        return -1;
    }
    return 0;
}
