// SPDX-License-Identifier: MIT
// vdp_checker.c — VAREK certificate checker (v1.15). See vdp_checker.h.
//
// Written to be read: every function is short, there is no cache, no bit
// trick and no shortcut beyond what the definitions say. It shares no code
// with smt_decide.c and does not include its header.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE                   /* memmem */
#endif
#include "vdp_checker.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <string.h>

#include "../varek_fips.h"

/* ------------------------------------------------------------------------ */
/* SHA-256 (FIPS 180-4) — the policy digest.                                 */
/*                                                                           */
/* v1.41: the checker no longer carries its own SHA-256. The digest is       */
/* computed by the host OpenSSL provider through the shared backend          */
/* (varek_fips.c), so on a FIPS-mode host it runs in the FIPS 140-3          */
/* validated module. The algorithm stays SHA-256: the digest is surfaced as  */
/* `sha256=` and matched against operator-authored executable pins in        */
/* policy, which are SHA-256 by definition.                                  */
/* ------------------------------------------------------------------------ */

void vdpc_sha256(const void *data, size_t len, unsigned char out[32]) {
    if (vfips_sha256(data, len, out) != 0) {
        /* A digest that cannot be computed must not silently become zero and
         * match nothing (or, worse, a zero pin). Fail loudly. */
        fprintf(stderr, "vdp_checker: SHA-256 via the host crypto provider failed\n");
        abort();
    }
}

void vdpc_digest_hex(const vdpc_policy_t *p, char out[65]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = hx[p->sha256[i] >> 4];
        out[2 * i + 1] = hx[p->sha256[i] & 15];
    }
    out[64] = '\0';
}

/* ------------------------------------------------------------------------ */
/* Policy model                                                              */
/* ------------------------------------------------------------------------ */

/* x86_64 open(2) flag bits (uapi asm-generic/fcntl.h), by clause name. */
static const struct { const char *name; uint32_t bit; } FLAGS[] = {
    { "O_CREAT", 0100 },        { "O_EXCL", 0200 },          { "O_NOCTTY", 0400 },
    { "O_TRUNC", 01000 },       { "O_APPEND", 02000 },       { "O_NONBLOCK", 04000 },
    { "O_DSYNC", 010000 },      { "O_ASYNC", 020000 },       { "O_DIRECT", 040000 },
    { "O_LARGEFILE", 0100000 }, { "O_DIRECTORY", 0200000 },  { "O_NOFOLLOW", 0400000 },
    { "O_NOATIME", 01000000 },  { "O_CLOEXEC", 02000000 },   { "O_SYNC", 04000000 },
    { "O_PATH", 010000000 },    { "O_TMPFILE", 020000000 },
};
#define ACCMODE 3u

static uint32_t known_bits(void) {
    uint32_t k = ACCMODE;
    for (size_t i = 0; i < sizeof FLAGS / sizeof FLAGS[0]; i++) k |= FLAGS[i].bit;
    return k;
}

static uint32_t flag_named(const char *s) {
    for (size_t i = 0; i < sizeof FLAGS / sizeof FLAGS[0]; i++)
        if (!strcmp(s, FLAGS[i].name)) return FLAGS[i].bit;
    return 0;
}

enum { M_PREFIX = VDPC_M_PREFIX, M_EXACT = VDPC_M_EXACT, M_SUFFIX = VDPC_M_SUFFIX,
       M_CONTAINS = VDPC_M_CONTAINS, M_GLOB = VDPC_M_GLOB, M_HOST = VDPC_M_HOST };
enum { G_LIT, G_SET, G_STAR, G_DSTAR, G_SEGS };

typedef struct {
    int           type;
    unsigned char byte;               /* G_LIT */
    unsigned char set[32];            /* G_SET: bit b of set = byte b allowed */
} gtok_t;

struct vdpc_args;                     /* v1.48 step 1: below */

struct vdpc_rule {
    bool     allow;
    bool     step_up;                 /* v1.42: a step_up rule (allow false) */
    bool     defer;                   /* v1.42 step 5: a defer rule (allow, step_up false) */
    bool     su_escalate;             /* ... escalate */
    uint32_t su_max_count;            /* v1.51 step 1: max_count= (0: none; 1 with single_use) */
    bool     su_single_use;           /* v1.51 step 1: single_use */
    char     df_until[256];           /* ... until= */
    int      su_mode, su_scope;       /* v1.42: mode=, scope= */
    uint32_t su_timeout;              /* v1.42: timeout=, 0: not set */
    char     su_approvers[33];        /* v1.42: approvers= */
    char     su_idp[129];             /* v1.47 step 1: approvers=idp:GROUP */
    char     su_notify[513];          /* v1.42: notify= */
    int      kind;
    int      match;
    char    *c;                       /* the constant (for a glob, the pattern) */
    size_t   clen;
    gtok_t  *g;                       /* glob tokens */
    size_t   ng;
    /* Glob pre-filters, read off the tokens: a match starts with the literal
     * tokens before the first other token, ends with the literal tokens after
     * the last other token, and has at least one byte per literal or set
     * token (exactly that many if there is no stretch token). */
    size_t   npre, nsuf, minlen;
    bool     fixed;
    uint32_t mask, value;             /* flag atom (f & mask) == value */
    bool     neg;                     /* v1.46 step 5: `write`, the atom negated */
    int      line;
    bool     portless;                /* host: no port, so every port matches */
    bool     name;                    /* host (v1.24): a host name rule */
    bool     wild;                    /* host (v1.25): a wildcard rule, held as a glob */
    uint32_t names, rate;             /* host (v1.25): a wildcard allow rule's budgets, 0: not set */
    uint32_t max_body;                /* request (v1.26.1): max_body=, 0: not set */
    char     rhost[254];              /* request (v1.26.1): the URL's host (a wildcard's suffix) */
    /* request (v1.26.1 review): a URL without a query: 1, an allow rule (holds
     * on no string with a '?'); 2, a deny rule (holds when the glob matches
     * the string up to its first '?'); 0, the glob alone */
    int      qmode;
    bool     rwild;
    unsigned rport;
    int      cred;                    /* request (v1.28): 1 + credential index, 0: none */
    char     hdr[65], scheme[33];     /* request (v1.28): header=NAME[:SCHEME] */
    char     subagent[33];            /* exec (v1.28.1): subagent=NAME ("" : none) */
    int      subj;                    /* v1.31: for=NAME: 1 + the subject's index; 0: the agent */
    int      csubj;                   /* v1.31: the confined subject this rule launches, 0: none */
    bool     confined;                /* v1.31: `confined` was given (registered by vdpc_load) */
    bool     mcp_server;              /* v1.31: an `mcp server` line */
    char     sha256[65];              /* v1.31: its sha256= */
    uint64_t lbl_gain, lbl_need;      /* v1.46 step 1: label=, holding= */
    struct vdpc_args *args;           /* v1.48 step 1: an mcp rule's arguments, NULL: none */
};

static void args_free(struct vdpc_args *A);

void vdpc_free(vdpc_policy_t *p) {
    for (size_t i = 0; i < p->n; i++) {
        free(p->rules[i].c);
        free(p->rules[i].g);
        args_free(p->rules[i].args);  /* v1.48 step 1 */
    }
    free(p->rules);
    p->rules = NULL;
    p->n = 0;
}

static bool set_has(const unsigned char set[32], unsigned b) { return (set[b / 8] >> (b % 8)) & 1; }
static void set_add(unsigned char set[32], unsigned b) { set[b / 8] |= (unsigned char)(1u << (b % 8)); }

/* ------------------------------------------------------------------------ */
/* Glob parsing                                                              */
/* ------------------------------------------------------------------------ */

static int push_tok(gtok_t **v, size_t *n, size_t *cap, gtok_t t) {
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 16;
        gtok_t *nv = realloc(*v, nc * sizeof *nv);
        if (!nv) return -1;
        *v = nv;
        *cap = nc;
    }
    (*v)[(*n)++] = t;
    return 0;
}

/* Returns NULL on success, else an error text. */
static const char *parse_glob(const char *pat, size_t len, gtok_t **out, size_t *nout) {
    gtok_t *v = NULL;
    size_t n = 0, cap = 0;
    int wild = 0;
    bool slash_before = false;        /* the previous token is an unescaped '/' or a unit */
    size_t i = 0;
    const char *e = NULL;
    while (i < len && !e) {
        gtok_t t;
        memset(&t, 0, sizeof t);
        char ch = pat[i];
        if (ch == '\\') {
            if (i + 1 >= len) { e = "glob ends in a lone backslash"; break; }
            t.type = G_LIT;
            t.byte = (unsigned char)pat[i + 1];
            i += 2;
            slash_before = false;
        } else if (ch == '*' && i + 1 < len && pat[i + 1] == '*') {
            if (i + 2 < len && pat[i + 2] == '*') { e = "'***' in a glob"; break; }
            if (slash_before && i + 2 < len && pat[i + 2] == '/') {
                t.type = G_SEGS;              /* the '/' before is already a token */
                i += 3;
                slash_before = true;
            } else {
                t.type = G_DSTAR;
                i += 2;
                slash_before = false;
            }
            wild++;
        } else if (ch == '*') {
            t.type = G_STAR;
            i += 1;
            slash_before = false;
            wild++;
        } else if (ch == '?') {
            t.type = G_SET;
            for (unsigned b = 1; b < 256; b++) if (b != '/') set_add(t.set, b);
            i += 1;
            slash_before = false;
            wild++;
        } else if (ch == '[') {
            size_t j = i + 1;
            bool neg = false;
            if (j < len && (pat[j] == '!' || pat[j] == '^')) { neg = true; j++; }
            unsigned char m[32];
            memset(m, 0, sizeof m);
            bool first = true, closed = false;
            while (j < len && !e) {
                unsigned char lo = (unsigned char)pat[j];
                if (lo == ']' && !first) { closed = true; j++; break; }
                first = false;
                if (lo == '\\') {
                    if (j + 1 >= len) { e = "glob ends in a lone backslash"; break; }
                    j++;
                    lo = (unsigned char)pat[j];
                }
                j++;
                unsigned char hi = lo;
                if (j + 1 < len && pat[j] == '-' && pat[j + 1] != ']') {
                    j++;
                    hi = (unsigned char)pat[j];
                    if (hi == '\\') {
                        if (j + 1 >= len) { e = "glob ends in a lone backslash"; break; }
                        j++;
                        hi = (unsigned char)pat[j];
                    }
                    j++;
                    if (hi < lo) { e = "bad range in a glob set"; break; }
                }
                for (unsigned b = lo; b <= hi; b++) {
                    if (b == '/') { e = "'/' in a glob set"; break; }
                    set_add(m, b);
                }
            }
            if (e) break;
            if (!closed) { e = "unterminated '[' in a glob"; break; }
            t.type = G_SET;
            for (unsigned b = 1; b < 256; b++) {
                bool in = set_has(m, b);
                if (neg ? (!in && b != '/') : in) set_add(t.set, b);
            }
            i = j;
            slash_before = false;
            wild++;
        } else {
            t.type = G_LIT;
            t.byte = (unsigned char)ch;
            i += 1;
            slash_before = (ch == '/');
        }
        if (wild > VDPC_MAX_STRETCH) { e = "more than 32 wildcards in a glob"; break; }
        if (push_tok(&v, &n, &cap, t) < 0) { e = "out of memory"; break; }
    }
    if (e) { free(v); return e; }
    *out = v;
    *nout = n;
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Policy parsing                                                            */
/* ------------------------------------------------------------------------ */

static int fail(char *err, size_t n, const char *name, int line, const char *fmt, ...) {
    if (err && n) {
        int k = snprintf(err, n, "%s:%d: ", name, line);
        if (k < 0) k = 0;
        if ((size_t)k < n) {
            va_list ap;
            va_start(ap, fmt);
            vsnprintf(err + k, n - (size_t)k, fmt, ap);
            va_end(ap);
        }
    }
    return -1;
}

/* v1.51 step 1 (docs/security/v1.51-grant-count.md, D1): max_count='s value,
 * a decimal 1 to 1000000 with no leading zero; 0 and it in *out, or -1 */
static int cap_value(const char *v, uint32_t *out) {
    size_t vl = strlen(v);
    uint32_t x = 0;
    bool ok = vl >= 1 && vl <= 7 && v[0] != '0';
    for (size_t i = 0; ok && i < vl; i++) { ok = isdigit((unsigned char)v[i]); x = x * 10 + (uint32_t)(v[i] - '0'); }
    if (!ok || x < 1 || x > 1000000) return -1;
    *out = x;
    return 0;
}

/* v1.26 section 5: "http://HOST:PORT" (one trailing '/'), HOST a host name
 * (LDH labels 1-63, at most 253, last label not all digits) or a dotted IPv4
 * address without leading zeros, PORT 1-65535. 0 (host lowercased), or -1. */
static int up_parse(const char *v, char host[254], unsigned *port) {
    if (strncmp(v, "http://", 7) != 0) return -1;
    const char *a = v + 7;
    size_t n = strlen(a);
    if (n > 0 && a[n - 1] == '/') n--;
    size_t c = n;
    while (c > 0 && a[c - 1] != ':') c--;
    if (c == 0) return -1;
    size_t hl = c - 1, pl = n - c;
    if (pl < 1 || pl > 5 || a[c] == '0') return -1;
    unsigned long x = 0;
    for (size_t i = c; i < n; i++) {
        if (!isdigit((unsigned char)a[i])) return -1;
        x = x * 10 + (unsigned long)(a[i] - '0');
    }
    if (x < 1 || x > 65535 || hl < 1 || hl > 253) return -1;
    int dots = 0, alpha = 0;
    for (size_t i = 0; i < hl; i++) {
        unsigned char ch = (unsigned char)a[i];
        if (ch == '.') dots++;
        else if (isalpha(ch) || ch == '-') alpha++;
        else if (!isdigit(ch)) return -1;
    }
    if (!alpha) {                                     /* an IPv4 address */
        if (dots != 3) return -1;
        size_t i = 0;
        for (int part = 0; part < 4; part++) {
            size_t st = i;
            unsigned long o = 0;
            while (i < hl && a[i] != '.') o = o * 10 + (unsigned long)(a[i++] - '0');
            if (i == st || i - st > 3 || (i - st > 1 && a[st] == '0') || o > 255) return -1;
            i++;
        }
    } else {                                          /* a host name */
        size_t st = 0;
        for (size_t i = 0; i <= hl; i++) {
            if (i < hl && a[i] != '.') continue;
            size_t ll = i - st;
            if (ll < 1 || ll > 63 || a[st] == '-' || a[i - 1] == '-') return -1;
            st = i + 1;
        }
        size_t last = hl;
        while (last > 0 && a[last - 1] != '.') last--;
        bool all_digits = true;
        for (size_t i = last; i < hl; i++) if (!isdigit((unsigned char)a[i])) all_digits = false;
        if (all_digits) return -1;
    }
    for (size_t i = 0; i < hl; i++) host[i] = (char)tolower((unsigned char)a[i]);
    host[hl] = '\0';
    *port = (unsigned)x;
    return 0;
}

static bool is_ws(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }

static bool is_clause(const char *t) {
    return !strcmp(t, "readonly") || !strcmp(t, "write") || !strcmp(t, "access=ro") || !strcmp(t, "access=wo") ||
           !strcmp(t, "access=rw") || ((t[0] == '+' || t[0] == '-') && flag_named(t + 1));
}

/* "<1-6 digits>.<1-6 digits>" */
static bool parse_ver(const char *s, int *maj, int *mn) {
    int v[2] = { 0, 0 };
    for (int part = 0; part < 2; part++) {
        int nd = 0;
        while (*s >= '0' && *s <= '9') {
            if (++nd > 6) return false;
            v[part] = v[part] * 10 + (*s - '0');
            s++;
        }
        if (nd == 0) return false;
        if (part == 0) { if (*s != '.') return false; s++; }
    }
    if (*s) return false;
    *maj = v[0];
    *mn = v[1];
    return true;
}

static bool ver_ge(int a, int b, int c, int d) { return a > c || (a == c && b >= d); }

static bool ipv4_quad(const char *c, size_t n);

/* v1.24: a host constant in name form (written independently of
 * smt_decide.c's vdp_host_name_form, which documents the form). 0: a numeric
 * form ('[', "unix:", or only digits and dots before the first ':'), 1: a
 * valid name constant, -1: in name form but not a valid name. */
static int host_name_form(const char *c, size_t n, const char **why) {
    if (n > 0 && c[0] == '[') return 0;
    if (n >= 5 && memcmp(c, "unix:", 5) == 0) return 0;
    size_t h = 0;
    bool only_num = true;
    while (h < n && c[h] != ':') {
        if (c[h] != '.' && (c[h] < '0' || c[h] > '9')) only_num = false;
        h++;
    }
    if (only_num) return 0;
    if (memchr(c, '*', h)) { *why = "wildcard host name"; return -1; }
    if (h > 253) { *why = "host name over 253 bytes"; return -1; }
    size_t lab = 0;                   /* bytes in the current label */
    bool lab_digits = true;
    for (size_t i = 0; i < h; i++) {
        char ch = c[i];
        if (ch == '.') {
            if (lab == 0 || c[i - 1] == '-') { *why = "bad label"; return -1; }
            lab = 0;
            lab_digits = true;
            continue;
        }
        bool lower = ch >= 'a' && ch <= 'z', digit = ch >= '0' && ch <= '9';
        if (!lower && !digit && ch != '-') { *why = "byte not allowed in a host name"; return -1; }
        if (lab == 0 && ch == '-') { *why = "bad label"; return -1; }
        if (++lab > 63) { *why = "label over 63 bytes"; return -1; }
        if (!digit) lab_digits = false;
    }
    if (lab == 0 || c[h - 1] == '-') { *why = "bad label"; return -1; }   /* trailing dot or '-' */
    if (lab_digits) { *why = "last label all digits"; return -1; }
    if (h == 4 && memcmp(c, "unix", 4) == 0) { *why = "host name unix is reserved"; return -1; }
    if (h < n) {
        size_t pl = n - h - 1;
        unsigned long v = 0;
        if (pl < 1 || pl > 5 || (pl > 1 && c[h + 1] == '0')) { *why = "bad port"; return -1; }
        for (size_t i = h + 1; i < n; i++) {
            if (c[i] < '0' || c[i] > '9') { *why = "bad port"; return -1; }
            v = v * 10 + (unsigned long)(c[i] - '0');
        }
        if (v > 65535) { *why = "bad port"; return -1; }
    }
    return 1;
}

/* v1.26.1: METHOD and URL of a request rule (smt_decide.h has the grammar),
 * as the glob over "METHOD scheme://host:port/path?query" (each '?' of the
 * URL escaped). 0 with r->c set, or -1 with *why. */
static int hexd(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
         : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static int req_parse(const char *m, const char *u, vdpc_rule_t *r, const char **why) {
    *why = "";
    size_t ml = strlen(m);
    if (!(ml == 1 && m[0] == '*')) {
        if (ml < 1 || ml > 20) { *why = "bad method"; return -1; }
        for (size_t i = 0; i < ml; i++) if (m[i] < 'A' || m[i] > 'Z') { *why = "bad method"; return -1; }
    }
    size_t sl;
    unsigned port;
    if (strncmp(u, "https://", 8) == 0) { sl = 5; port = 443; }
    else if (strncmp(u, "http://", 7) == 0) { sl = 4; port = 80; }
    else { *why = "bad request URL scheme"; return -1; }
    const char *a = u + sl + 3;
    size_t al = 0;
    while (a[al] && a[al] != '/') al++;
    if (!a[al]) { *why = "request URL without a path"; return -1; }
    size_t hl = 0;
    while (hl < al && a[hl] != ':') hl++;
    if (hl < al) {
        size_t pl = al - hl - 1;
        unsigned long x = 0;
        if (pl < 1 || pl > 5 || a[hl + 1] == '0') { *why = "bad request URL port"; return -1; }
        for (size_t i = hl + 1; i < al; i++) {
            if (a[i] < '0' || a[i] > '9') { *why = "bad request URL port"; return -1; }
            x = x * 10 + (unsigned long)(a[i] - '0');
        }
        if (x < 1 || x > 65535) { *why = "bad request URL port"; return -1; }
        port = (unsigned)x;
    }
    bool wild = hl >= 2 && a[0] == '*' && a[1] == '.';
    const char *h = wild ? a + 2 : a;
    size_t hn = wild ? hl - 2 : hl;
    if (hn < 1 || hn > 253) { *why = "bad request URL host"; return -1; }
    if (host_name_form(h, hn, why) != 1) { if (!**why) *why = "bad request URL host"; return -1; }
    if (wild && !memchr(h, '.', hn)) { *why = "wildcard over one label"; return -1; }
    /* path and query */
    const char *p = a + al;
    size_t pl = strlen(p);
    bool q = false;
    size_t segst = 1;
    for (size_t i = 1; i <= pl; i++) {
        char c = i < pl ? p[i] : '\0';
        if (!q && (c == '/' || c == '?' || c == '\0')) {
            size_t n = i - segst;
            if (n == 0 && c == '/') { *why = "empty path segment"; return -1; }
            if (n == 1 && p[segst] == '.') { *why = "dot segment"; return -1; }
            if (n == 2 && p[segst] == '.' && p[segst + 1] == '.') { *why = "dot segment"; return -1; }
            segst = i + 1;
            if (c == '?') q = true;
            if (c == '\0') break;
            continue;
        }
        if (c == '\0') break;
        unsigned char b = (unsigned char)c;
        if (b <= 0x20 || b >= 0x7f || b == '\\' || b == ';' || b == '#') { *why = "byte not allowed in a request path"; return -1; }
        if (b == '?') { *why = "more than one '?' in a request URL"; return -1; }   /* review */
        if (b == '%') {
            if (i + 2 >= pl) { *why = "bad percent escape"; return -1; }
            int d1 = hexd(p[i + 1]), d2 = hexd(p[i + 2]);
            if (d1 < 0 || d2 < 0) { *why = "bad percent escape"; return -1; }
            unsigned v = (unsigned)(d1 * 16 + d2);
            if (v == '/' || v == '\\' || (v >= '0' && v <= '9') || (v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') ||
                v == '-' || v == '.' || v == '_' || v == '~') {
                *why = "percent escape of '/' or an unreserved byte"; return -1;
            }
        }
    }
    if (p[0] != '/') { *why = "request path"; return -1; }
    /* the glob */
    char head[300];
    int n = snprintf(head, sizeof head, "%.*s %.*s://%s%.*s:%u", (int)ml, m, (int)sl, u,
                     wild ? "?*." : "", (int)hn, h, port);
    if (n < 0 || (size_t)n >= sizeof head) { *why = "request object over the bound"; return -1; }
    size_t nq = 0;
    for (size_t i = 0; i < pl; i++) if (p[i] == '?') nq++;
    size_t gl = (size_t)n + pl + nq;
    if (gl > VDPC_MAX_S) { *why = "request object over the bound"; return -1; }
    char *g = malloc(gl + 1);
    if (!g) { *why = "out of memory"; return -1; }
    memcpy(g, head, (size_t)n);
    size_t k = (size_t)n;
    for (size_t i = 0; i < pl; i++) {
        if (p[i] == '?') g[k++] = '\\';
        g[k++] = p[i];
    }
    g[k] = '\0';
    r->c = g;
    r->clen = k;
    r->match = M_GLOB;
    memcpy(r->rhost, h, hn);
    r->rhost[hn] = '\0';
    r->rwild = wild;
    r->rport = port;
    return 0;
}

/* One line: tokens (NUL-terminated copies in `line`). Returns -1 on error. */
/* v1.28: an HTTP token character (RFC 9110 tchar) */
static bool tchar(unsigned char c) {
    if (c >= '0' && c <= '9') return true;
    if ((c | 0x20) >= 'a' && (c | 0x20) <= 'z') return true;
    switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+': case '-':
    case '.': case '^': case '_': case '`': case '|': case '~': return true;
    default: return false;
    }
}

static bool all_tchar(const char *s, size_t n, size_t max) {
    if (n == 0 || n > max) return false;
    for (size_t i = 0; i < n; i++) if (!tchar((unsigned char)s[i])) return false;
    return true;
}

/* v1.28: does a lowercase copy of h name a framing header? */
static bool framing_header(const char *h) {
    char low[65];
    size_t n = strlen(h);
    if (n >= sizeof low) return false;
    for (size_t i = 0; i <= n; i++) low[i] = (char)((h[i] >= 'A' && h[i] <= 'Z') ? h[i] + 32 : h[i]);
    /* v1.28 review: each name compared whole ('|' is a token character, so
     * a search in a '|'-joined list matched "te|trailer") */
    static const char *const kFraming[] = { "host", "content-length", "transfer-encoding", "connection",
                                            "upgrade", "te", "trailer", "keep-alive", "proxy-connection",
                                            "proxy-authorization" };
    for (size_t i = 0; i < sizeof kFraming / sizeof *kFraming; i++)
        if (!strcmp(low, kFraming[i])) return true;
    return false;
}

/* v1.28.1: [a-z][a-z0-9_]{0,31}, a credential's or a sub-agent's name */
static bool short_name(const char *n) {
    size_t nl = strlen(n);
    if (nl < 1 || nl > 32 || n[0] < 'a' || n[0] > 'z') return false;
    for (size_t i = 1; i < nl; i++)
        if (!((n[i] >= 'a' && n[i] <= 'z') || (n[i] >= '0' && n[i] <= '9') || n[i] == '_')) return false;
    return true;
}

/* v1.28.1: an absolute path with no empty, "." or ".." segment */
static bool clean_abs_path(const char *r) {
    size_t rl = strlen(r);
    if (r[0] != '/' || rl < 2) return false;
    const char *seg = r + 1;
    for (;;) {
        const char *e = strchr(seg, '/');
        size_t sl = e ? (size_t)(e - seg) : strlen(seg);
        if (sl == 0 || (sl == 1 && seg[0] == '.') || (sl == 2 && seg[0] == '.' && seg[1] == '.')) return false;
        if (!e) return true;
        seg = e + 1;
    }
}

/* v1.28.1: bytes 0x21 to 0x7e, lo to hi of them */
static bool printable(const char *v, size_t lo, size_t hi) {
    size_t l = strlen(v);
    if (l < lo || l > hi) return false;
    for (size_t i = 0; i < l; i++)
        if ((unsigned char)v[i] <= 0x20 || (unsigned char)v[i] >= 0x7f) return false;
    return true;
}

/* v1.28.1: an https URL with a host, at most hi bytes */
/* v1.42 step 5: a defer rule's until= path: absolute, 2 to 255 bytes of
 * 0x21 to 0x7e, no empty, `.` or `..` component, not ending in '/' */
static bool until_ok(const char *v) {
    size_t l = strlen(v);
    if (l < 2 || l > 255 || v[0] != '/' || v[l - 1] == '/') return false;
    for (size_t i = 0; i < l; i++) if ((unsigned char)v[i] < 0x21 || (unsigned char)v[i] > 0x7e) return false;
    size_t start = 1;
    for (size_t i = 1; i <= l; i++) {
        if (i < l && v[i] != '/') continue;
        size_t cl = i - start;
        if (cl == 0 || (cl == 1 && v[start] == '.') || (cl == 2 && v[start] == '.' && v[start + 1] == '.')) return false;
        start = i + 1;
    }
    return true;
}

static bool https_with_host(const char *u, size_t hi) {
    return printable(u, 9, hi) && !strncmp(u, "https://", 8) && u[8] != '/' && u[8] != '?' && u[8] != '#';
}

/* v1.42 step 7: notify='s other form, http:// to a loopback address
 * (127.0.0.0/8 written as four decimal parts, or [::1]), an optional port
 * from 1 to 65535, then nothing, or '/', '?' or '#'. Written apart from
 * the procedure's. */
static bool http_loopback(const char *u, size_t hi) {
    if (!printable(u, 8, hi) || strncmp(u, "http://", 7)) return false;
    const char *h = u + 7, *e = h + strcspn(h, "/?#");
    const char *colon = NULL;
    if (*h == '[') {
        if ((size_t)(e - h) < 5 || memcmp(h, "[::1]", 5)) return false;
        colon = h + 5;
    } else {
        const char *c = memchr(h, ':', (size_t)(e - h));
        colon = c ? c : e;
        int parts = 0;
        for (const char *q = h; q <= colon && parts < 5;) {
            const char *d = q;
            while (d < colon && *d != '.') d++;
            size_t tl = (size_t)(d - q);
            if (tl < 1 || tl > 3) return false;
            int v = 0;
            for (const char *x = q; x < d; x++) {
                if (*x < '0' || *x > '9') return false;
                v = v * 10 + (*x - '0');
            }
            if (v > 255 || (parts == 0 && v != 127)) return false;
            parts++;
            q = d + 1;
            if (d == colon) break;
        }
        if (parts != 4) return false;
    }
    if (colon == e) return true;
    if (*colon != ':') return false;
    size_t pl = (size_t)(e - colon - 1);
    if (pl < 1 || pl > 5) return false;
    long port = 0;
    for (const char *q = colon + 1; q < e; q++) {
        if (*q < '0' || *q > '9') return false;
        port = port * 10 + (*q - '0');
    }
    return port >= 1 && port <= 65535;
}

/* v1.31: an MCP server's URL in canonical form, "scheme://host:port/path"
 * (vdp_checker.h; smt_decide.h's vdp_mcp_url has the same form, written
 * separately). 0, or -1. host (254 bytes) and *port are set when given. */
static int mcp_canon(const char *u, int https_only, char *out, size_t outn, char *host, unsigned *port) {
    size_t skip;
    unsigned pt;
    const char *sch;
    if (!strncmp(u, "https://", 8)) { skip = 8; pt = 443; sch = "https"; }
    else if (!https_only && !strncmp(u, "http://", 7)) { skip = 7; pt = 80; sch = "http"; }
    else return -1;
    const char *a = u + skip;
    size_t al = 0;
    while (a[al] && a[al] != '/') al++;
    size_t hl = 0;
    while (hl < al && a[hl] != ':') hl++;
    if (hl < al) {
        size_t dl = al - hl - 1;
        unsigned long x = 0;
        if (dl < 1 || dl > 5 || a[hl + 1] == '0') return -1;
        for (size_t i = hl + 1; i < al; i++) {
            if (a[i] < '0' || a[i] > '9') return -1;
            x = x * 10 + (unsigned long)(a[i] - '0');
        }
        if (x < 1 || x > 65535) return -1;
        pt = (unsigned)x;
    }
    if (hl < 1 || hl > 253) return -1;
    for (size_t i = 0; i < hl; i++) if (a[i] == '@' || a[i] == '*') return -1;
    const char *why = "";
    if (host_name_form(a, hl, &why) != 1) return -1;
    const char *path = a[al] ? a + al : "/";
    size_t pl = strlen(path);
    /* segments: none empty but the last, none "." or ".." */
    size_t st = 1;
    for (size_t i = 1; i <= pl; i++) {
        if (i < pl && path[i] != '/') continue;
        size_t n = i - st;
        if (n == 0 && i < pl) return -1;
        if ((n == 1 && path[st] == '.') || (n == 2 && path[st] == '.' && path[st + 1] == '.')) return -1;
        st = i + 1;
    }
    for (size_t i = 0; i < pl; i++) {
        unsigned char b = (unsigned char)path[i];
        if (b <= 0x20 || b >= 0x7f) return -1;
        if (b == '\\' || b == ';' || b == '#' || b == '?' || b == '*' || b == '[' || b == ']') return -1;
        if (b == '%') {
            if (i + 2 >= pl) return -1;
            int d1 = hexd(path[i + 1]), d2 = hexd(path[i + 2]);
            if (d1 < 0 || d2 < 0) return -1;
            unsigned v = (unsigned)(d1 * 16 + d2);
            if (v == '/' || v == '\\' || (v >= '0' && v <= '9') || (v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') ||
                v == '-' || v == '.' || v == '_' || v == '~')
                return -1;
        }
    }
    int n = snprintf(out, outn, "%s://%.*s:%u%s", sch, (int)hl, a, pt, path);
    if (n < 0 || (size_t)n >= outn) return -1;
    if (host) { memcpy(host, a, hl); host[hl] = '\0'; }
    if (port) *port = pt;
    return 0;
}

/* v1.31: an MCP method (with '*' when glob) */
static bool mcp_method(const char *m, bool glob) {
    size_t ml = strlen(m);
    if (ml < 1 || ml > 128) return false;
    for (size_t i = 0; i < ml; i++) {
        char c = m[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '.' || c == '/' || c == '-' || (glob && c == '*');
        if (!ok) return false;
    }
    return true;
}

/* v1.31: a shell, an interpreter, the loader or a launcher, by basename (the
 * list smt_decide.c keeps, written here again) */
static bool runs_others(const char *path) {
    static const char *const kAny[] = {
        "sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "ash", "busybox",
        "python", "python2", "python3", "pypy", "pypy3", "perl", "ruby", "node", "nodejs",
        "deno", "bun", "php", "lua", "luajit", "tclsh", "wish", "pwsh", "Rscript", "R",
        "julia", "guile", "awk", "gawk", "mawk", "nawk", "java", "jshell", "osascript",
        "rbash", "toybox", "ipython", "ipython3", "gdb", "expect", NULL
    };
    static const char *const kLaunchers[] = {
        "npx", "npm", "pnpm", "pnpx", "yarn", "bunx", "corepack", "uvx", "uv", "pipx", "pip", "pip3",
        "docker", "podman", "nerdctl", "ctr", "env", "sudo", "doas", "su", "nix", "nix-shell",
        "flatpak", "snap", "xargs", "nohup", "setsid", "timeout", "stdbuf", "nice", "ionice",
        "chroot", "unshare", "nsenter", "systemd-run", "runuser", "sg",
        /* v1.31 review */
        "time", "taskset", "setpriv", "strace", "ltrace", "flock", "bwrap", "firejail", "chrt", "prlimit",
        "script", "watch", "xvfb-run", "start-stop-daemon", "tsx", "ts-node", "valgrind", "numactl",
        "torsocks", "proxychains", "proxychains4", NULL
    };
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    for (size_t i = 0; kLaunchers[i]; i++) if (!strcmp(b, kLaunchers[i])) return true;
    if (!strncmp(b, "ld-linux", 8) || !strncmp(b, "ld-musl", 7) || !strcmp(b, "ld.so")) return true;
    if (!strncmp(b, "ld-", 3) && b[3] >= '0' && b[3] <= '9' && strstr(b, ".so")) return true;
    for (size_t i = 0; kAny[i]; i++) {
        size_t k = strlen(kAny[i]);
        if (strncmp(b, kAny[i], k)) continue;
        const char *t = b + k;
        while (*t && ((*t >= '0' && *t <= '9') || *t == '.')) t++;
        if (!*t) return true;
    }
    return false;
}

/* v1.31: 1 + the index of the confined subject named n, or 0 */
static int subj_named(const vdpc_policy_t *p, const char *n) {
    for (size_t k = 0; k < p->nsubjects; k++)
        if (!strcmp(p->subjects[k].name, n)) return (int)k + 1;
    return 0;
}

/* v1.31: register rule i's sub-agent as a confined subject */
static int subj_register(vdpc_policy_t *p, size_t i, bool mcp, char *err, size_t en, const char *name, int ln) {
    vdpc_rule_t *r = &p->rules[i];
    if (subj_named(p, r->subagent)) return fail(err, en, name, ln, "a confined subject declared twice");
    for (size_t j = 0; j < i; j++)
        if (p->rules[j].subagent[0] && !p->rules[j].csubj && !strcmp(p->rules[j].subagent, r->subagent))
            return fail(err, en, name, ln, "a confined name already used by an unconfined sub-agent");
    if (p->nsubjects == 32) return fail(err, en, name, ln, "more than 32 confined subjects");
    vdpc_subject_t *sj = &p->subjects[p->nsubjects++];
    memcpy(sj->name, r->subagent, strlen(r->subagent) + 1);
    sj->rule = (int)i;
    sj->mcp = mcp;
    sj->line = ln;
    r->csubj = (int)p->nsubjects;
    return 0;
}

/* v1.31: mcp server NAME exec PATH [sha256=HEX], held as an allow exec rule */
static int parse_mcp_server(const char *name, int ln, char **tok, int nt, int req_maj, int req_min,
                            vdpc_rule_t *r, char *err, size_t en) {
    memset(r, 0, sizeof *r);
    r->line = ln;
    if (!ver_ge(req_maj, req_min, 1, 31)) return fail(err, en, name, ln, "mcp server before 1.31");
    if (!((nt == 5 || nt == 6) && !strcmp(tok[1], "server") && !strcmp(tok[3], "exec")))
        return fail(err, en, name, ln, "bad mcp server directive");
    if (!short_name(tok[2])) return fail(err, en, name, ln, "bad server name");
    if (!printable(tok[4], 2, 1024) || !clean_abs_path(tok[4])) return fail(err, en, name, ln, "bad server path");
    if (runs_others(tok[4])) return fail(err, en, name, ln, "a server's file is an interpreter or a launcher");
    if (nt == 6) {
        if (strncmp(tok[5], "sha256=", 7) || strlen(tok[5]) != 71) return fail(err, en, name, ln, "bad sha256");
        for (const char *q = tok[5] + 7; *q; q++)
            if (!((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f'))) return fail(err, en, name, ln, "bad sha256");
        memcpy(r->sha256, tok[5] + 7, 65);
    }
    size_t cl = strlen(tok[4]);
    r->c = malloc(cl + 1);
    if (!r->c) return fail(err, en, name, ln, "out of memory");
    memcpy(r->c, tok[4], cl + 1);
    r->clen = cl;
    r->allow = true;
    r->kind = VDPC_EXEC;
    r->match = M_EXACT;
    memcpy(r->subagent, tok[2], strlen(tok[2]) + 1);
    r->mcp_server = true;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md): an mcp tools/call   */
/* rule's arguments. Written apart from smt_decide.c's.                      */
/* ------------------------------------------------------------------------ */

#define A_MAX     8                   /* matchers a rule (D2) */
#define A_DEPTH   8                   /* a pointer's tokens */
#define A_PTR     256                 /* a pointer's bytes */
#define A_NIN     16                  /* values in an `in` list */
#define A_VAL     128                 /* a literal's canonical bytes; a prefix's or glob's decoded bytes */
#define A_INT_MAX 9007199254740991LL  /* 2^53 - 1 */

typedef struct {
    int       op;                     /* VDPC_ARG_* */
    char      ptr[A_PTR + 1];
    int       nval;
    char      val[A_NIN][A_VAL + 1];
    long long lo, hi;                 /* RANGE; TIME (v1.54): the offsets from now, seconds */
    gtok_t   *g;                      /* GLOB: its tokens */
    size_t    ng;
    int       cop;                    /* CMP (v1.54): 1 eq .. 6 ge */
    char      ptr2[A_PTR + 1];        /* CMP: the pointer compared with */
    int       tk;                     /* TIME: 1 before, 2 after, 3 within */
} vdpc_arg_t;

struct vdpc_args {
    int        n;
    vdpc_arg_t a[A_MAX];
    bool       only;                  /* D3 */
    bool       hash;                  /* D7: record-args=hash */
    bool       constrains;            /* a matcher other than drop and set, or only */
    bool       now;                   /* v1.54 (D4): a time matcher: the object carries @now */
};

/* RFC 6901's pointer, bounded: '/' and 1 to 8 tokens; a token is 1 or more
 * bytes 0x21 to 0x7e, not "-", with '~' only before '0' or '1'; 256 bytes
 * at most */
static bool a_ptr_ok(const char *p) {
    size_t l = strlen(p);
    if (l < 2 || l > A_PTR || p[0] != '/') return false;
    int depth = 0;
    const char *t = p;
    while (*t == '/') {
        const char *e = t + 1;
        while (*e && *e != '/') e++;
        size_t tl = (size_t)(e - t - 1);
        if (tl == 0 || (tl == 1 && t[1] == '-')) return false;
        if (++depth > A_DEPTH) return false;
        for (const char *c = t + 1; c < e; c++) {
            unsigned char b = (unsigned char)*c;
            if (b < 0x21 || b > 0x7e) return false;
            if (b == '~' && (c + 1 == e || (c[1] != '0' && c[1] != '1'))) return false;
        }
        t = e;
    }
    return *t == '\0';
}

/* JSON's number grammar, the whole of j: -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)? */
static bool a_num_text(const char *j, size_t jl) {
    size_t i = 0;
    if (i < jl && j[i] == '-') i++;
    if (i >= jl || !isdigit((unsigned char)j[i])) return false;
    if (j[i] == '0') i++;
    else while (i < jl && isdigit((unsigned char)j[i])) i++;
    if (i < jl && j[i] == '.') {
        if (++i >= jl || !isdigit((unsigned char)j[i])) return false;
        while (i < jl && isdigit((unsigned char)j[i])) i++;
    }
    if (i < jl && (j[i] == 'e' || j[i] == 'E')) {
        i++;
        if (i < jl && (j[i] == '+' || j[i] == '-')) i++;
        if (i >= jl || !isdigit((unsigned char)j[i])) return false;
        while (i < jl && isdigit((unsigned char)j[i])) i++;
    }
    return i == jl;
}

/* D4: a number's canonical form. Written at most 64 bytes. A value whose
 * magnitude is below 2^53 and integral: that integer; any other below 2^53:
 * the shortest "%.Ng" (N 1 to 17) that reads back to it; 2^53 or beyond
 * (every such double is integral, and 2^53 + 1 as written reads as 2^53):
 * refused. */
static int a_num_canon(const char *j, size_t jl, char *out, size_t outn) {
    if (jl > 64 || !a_num_text(j, jl)) return -1;
    char b[65];
    memcpy(b, j, jl);
    b[jl] = '\0';
    double x = strtod(b, NULL);
    if (!(x <= 9007199254740991.0 && x >= -9007199254740991.0)) return -1;    /* and infinities */
    int n;
    if (x == (double)(long long)x) {
        n = snprintf(out, outn, "%lld", (long long)x);
        return n < 0 || (size_t)n >= outn ? -1 : n;
    }
    for (int prec = 1; prec <= 17; prec++) {
        n = snprintf(out, outn, "%.*g", prec, x);
        if (n < 0 || (size_t)n >= outn) return -1;
        if (strtod(out, NULL) == x) return n;
    }
    return -1;
}

/* A policy's string literal (a JSON string whose decoded bytes are all 0x20
 * to 0x7e), decoded into out. The length, or -1. */
static int a_lit_str(const char *j, size_t jl, char *out, size_t outn) {
    if (jl < 2 || j[0] != '"' || j[jl - 1] != '"') return -1;
    size_t o = 0;
    for (size_t i = 1; i < jl - 1; i++) {
        unsigned char c = (unsigned char)j[i];
        if (c == '\\') {
            if (i + 1 >= jl - 1) return -1;
            char e = j[++i];
            if (e == 'u') {
                if (i + 4 >= jl - 1) return -1;
                int v = 0;
                for (int k = 1; k <= 4; k++) {
                    int h = hexd(j[i + k]);
                    if (h < 0) return -1;
                    v = v * 16 + h;
                }
                i += 4;
                if (v < 0x20 || v > 0x7e) return -1;
                c = (unsigned char)v;
            } else if (e == '"' || e == '\\' || e == '/') c = (unsigned char)e;
            else return -1;                   /* \b \f \n \r \t: not printable; anything else: not JSON */
        } else if (c == '"' || c < 0x20 || c > 0x7e) return -1;
        if (o + 1 >= outn) return -1;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return (int)o;
}

/* printable ASCII d as a canonical JSON string: '"' and '\' escaped */
static int a_quote(const char *d, size_t dl, char *out, size_t outn) {
    size_t o = 0;
    if (outn < 1) return -1;
    out[o++] = '"';
    for (size_t i = 0; i < dl; i++) {
        if (d[i] == '"' || d[i] == '\\') {
            if (o + 1 >= outn) return -1;
            out[o++] = '\\';
        }
        if (o + 1 >= outn) return -1;
        out[o++] = d[i];
    }
    if (o + 1 >= outn) return -1;
    out[o++] = '"';
    out[o] = '\0';
    return (int)o;
}

/* A policy's literal, t (tl bytes), in canonical form into out (A_VAL + 1
 * bytes). The length, or -1. */
static int a_literal(const char *t, size_t tl, char *out) {
    if (tl && t[0] == '"') {
        char d[A_VAL * 8];
        int dl = a_lit_str(t, tl, d, sizeof d);
        return dl < 0 ? -1 : a_quote(d, (size_t)dl, out, A_VAL + 1);
    }
    if ((tl == 4 && (!memcmp(t, "true", 4) || !memcmp(t, "null", 4))) || (tl == 5 && !memcmp(t, "false", 5))) {
        memcpy(out, t, tl);
        out[tl] = '\0';
        return (int)tl;
    }
    return a_num_canon(t, tl, out, A_VAL + 1);
}

/* An integer of a range: -?(0|[1-9][0-9]*), below 2^53 in magnitude */
static bool a_range_int(const char *t, size_t tl, long long *v) {
    size_t i = tl && t[0] == '-' ? 1 : 0;
    if (i >= tl || (t[i] == '0' && tl > i + 1)) return false;
    long long x = 0;
    for (size_t k = i; k < tl; k++) {
        if (!isdigit((unsigned char)t[k])) return false;
        x = x * 10 + (t[k] - '0');
        if (x > A_INT_MAX) return false;
    }
    *v = i ? -x : x;
    return true;
}

/* The values of `in [V,...]` (no spaces): split at the commas outside
 * strings, each a literal, none twice */
static const char *a_in_list(const char *v, vdpc_arg_t *g) {
    size_t vl = strlen(v);
    if (vl < 3 || v[0] != '[' || v[vl - 1] != ']') return "in [LITERAL,...]";
    size_t st = 1;
    bool str = false;
    for (size_t i = 1; i < vl; i++) {
        if (str) {
            if (v[i] == '\\') i++;
            else if (v[i] == '"') str = false;
            continue;
        }
        if (v[i] == '"') { str = true; continue; }
        if (v[i] != ',' && i != vl - 1) continue;
        if (g->nval == A_NIN) return "in: more than 16 values";
        if (a_literal(v + st, i - st, g->val[g->nval]) < 0) return "in: a value is not a literal";
        for (int k = 0; k < g->nval; k++)
            if (!strcmp(g->val[k], g->val[g->nval])) return "in: a value twice";
        g->nval++;
        st = i + 1;
    }
    if (str) return "in: an unterminated string";
    return NULL;
}

/* v1.54 (D3): a time bound: "now", or "now" '+' or '-' a whole number (no
 * leading zero, at most 7 digits) and s, m, h or d; at most 3650 days */
static bool t_bound(const char *t, size_t n, long long *off) {
    if (n == 3 && !memcmp(t, "now", 3)) { *off = 0; return true; }
    if (n < 6 || n > 12 || memcmp(t, "now", 3) || (t[3] != '+' && t[3] != '-')) return false;
    if (t[4] == '0' && n > 6) return false;
    long long v = 0;
    for (size_t i = 4; i + 1 < n; i++) {
        if (!isdigit((unsigned char)t[i])) return false;
        v = v * 10 + (t[i] - '0');
    }
    long long unit;
    switch (t[n - 1]) {
        case 's': unit = 1; break;
        case 'm': unit = 60; break;
        case 'h': unit = 3600; break;
        case 'd': unit = 86400; break;
        default: return false;
    }
    if (v * unit > 3650LL * 86400) return false;
    *off = t[3] == '-' ? -(v * unit) : v * unit;
    return true;
}

/* v1.54 (D5): pointer a is b, or one is under the other */
static bool a_overlap(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] && a[i] == b[i]) i++;
    return (!a[i] && (!b[i] || b[i] == '/')) || (!b[i] && a[i] == '/');
}

/* One of an mcp rule's argument options at tok[*k] (`arg POINTER MATCHER`,
 * `only`, `record-args=hash`), *k left on its last token */
static int parse_mcp_arg(const char *name, int ln, char **tok, int nt, int *k, int req_maj, int req_min,
                         size_t *glob_total, vdpc_rule_t *r, const char *method, char *err, size_t en) {
    const char *t = tok[*k];
    if (!ver_ge(req_maj, req_min, 1, 48)) return fail(err, en, name, ln, "arg, only or record-args= before 1.48");
    if (strcmp(method, "tools/call")) return fail(err, en, name, ln, "arg, only or record-args= on a method not tools/call");
    if (!r->args && !(r->args = calloc(1, sizeof *r->args))) return fail(err, en, name, ln, "out of memory");
    struct vdpc_args *A = r->args;
    if (!strcmp(t, "only")) {
        if (A->only) return fail(err, en, name, ln, "only twice");
        A->only = true;
        A->constrains = true;
        return 0;
    }
    if (!strncmp(t, "record-args=", 12)) {
        if (strcmp(t + 12, "hash") || A->hash) return fail(err, en, name, ln, "bad record-args=");
        A->hash = true;
        return 0;
    }
    if (*k + 2 >= nt) return fail(err, en, name, ln, "arg without a pointer and a matcher");
    const char *ptr = tok[*k + 1], *m = tok[*k + 2];
    *k += 2;
    if (!a_ptr_ok(ptr)) return fail(err, en, name, ln, "bad pointer");
    static const char *const cmpw[] = { "eq", "ne", "lt", "le", "gt", "ge" };
    int cw = 0, tw = !strcmp(m, "before") ? 1 : !strcmp(m, "after") ? 2 : !strcmp(m, "within") ? 3 : 0;
    for (int q = 0; q < 6; q++) if (!strcmp(m, cmpw[q])) cw = q + 1;
    for (int q = 0; q < A->n; q++)
        if (!strcmp(A->a[q].ptr, ptr)) {
            /* v1.54 (D6): one =LITERAL and one time matcher may share a pointer */
            int other = 0;
            for (int x = 0; x < A->n; x++) other += x != q && !strcmp(A->a[x].ptr, ptr);
            if (other || !((tw && A->a[q].op == VDPC_ARG_EQ) || (m[0] == '=' && A->a[q].op == VDPC_ARG_TIME)))
                return fail(err, en, name, ln, "a pointer twice");
        }
    if (A->n == A_MAX) return fail(err, en, name, ln, "more than 8 arg matchers");
    vdpc_arg_t *g = &A->a[A->n];
    memset(g, 0, sizeof *g);
    memcpy(g->ptr, ptr, strlen(ptr) + 1);
    bool valued = !strcmp(m, "in") || !strcmp(m, "range") || !strcmp(m, "prefix") || !strcmp(m, "glob") ||
                  !strcmp(m, "set") || cw || tw;
    const char *v = NULL;
    if (valued) {
        if (*k + 1 >= nt) return fail(err, en, name, ln, "a matcher without its value");
        v = tok[++*k];
    }
    if (m[0] == '=') {
        g->op = VDPC_ARG_EQ;
        g->nval = 1;
        if (a_literal(m + 1, strlen(m + 1), g->val[0]) < 0) return fail(err, en, name, ln, "bad literal");
    } else if (!strcmp(m, "absent")) g->op = VDPC_ARG_ABSENT;
    else if (!strcmp(m, "drop")) g->op = VDPC_ARG_DROP;
    else if (!strcmp(m, "bind")) {                  /* v1.53 step 1 (D1, D2) */
        if (!ver_ge(req_maj, req_min, 1, 53)) return fail(err, en, name, ln, "bind before 1.53");
        if (!r->step_up && !r->defer) return fail(err, en, name, ln, "bind on a rule other than step_up or defer");
        g->op = VDPC_ARG_BIND;
    }
    else if (cw) {                                   /* v1.54 step 1 (D1, D2) */
        if (!ver_ge(req_maj, req_min, 1, 54)) return fail(err, en, name, ln, "a comparison before 1.54");
        if (!a_ptr_ok(v) || !strcmp(v, ptr)) return fail(err, en, name, ln, "a comparison's second pointer");
        g->op = VDPC_ARG_CMP;
        g->cop = cw;
        memcpy(g->ptr2, v, strlen(v) + 1);
    } else if (tw) {                                 /* v1.54 step 1 (D3) */
        if (!ver_ge(req_maj, req_min, 1, 54)) return fail(err, en, name, ln, "a time matcher before 1.54");
        g->op = VDPC_ARG_TIME;
        g->tk = tw;
        const char *dd = tw == 3 ? strstr(v, "..") : NULL;
        if (tw == 3 ? !dd || !t_bound(v, (size_t)(dd - v), &g->lo) || !t_bound(dd + 2, strlen(dd + 2), &g->hi) ||
                      g->lo > g->hi
                    : !t_bound(v, strlen(v), &g->lo))
            return fail(err, en, name, ln, "bad time bound");
        A->now = true;
    }
    else if (!strcmp(m, "set")) {
        g->op = VDPC_ARG_SET;
        g->nval = 1;
        if (a_literal(v, strlen(v), g->val[0]) < 0) return fail(err, en, name, ln, "bad literal");
    } else if (!strcmp(m, "in")) {
        g->op = VDPC_ARG_IN;
        const char *e = a_in_list(v, g);
        if (e) return fail(err, en, name, ln, "%s", e);
    } else if (!strcmp(m, "range")) {
        g->op = VDPC_ARG_RANGE;
        const char *dd = strstr(v, "..");
        if (!dd || !a_range_int(v, (size_t)(dd - v), &g->lo) || !a_range_int(dd + 2, strlen(dd + 2), &g->hi) ||
            g->lo > g->hi)
            return fail(err, en, name, ln, "bad range");
    } else if (!strcmp(m, "prefix") || !strcmp(m, "glob")) {
        g->op = m[0] == 'p' ? VDPC_ARG_PREFIX : VDPC_ARG_GLOB;
        g->nval = 1;
        int dl = a_lit_str(v, strlen(v), g->val[0], sizeof g->val[0]);
        if (dl < 0) return fail(err, en, name, ln, "bad %s string", m);
        if (g->op == VDPC_ARG_GLOB) {
            if (dl == 0) return fail(err, en, name, ln, "an empty glob");
            const char *ge = parse_glob(g->val[0], (size_t)dl, &g->g, &g->ng);
            if (ge) return fail(err, en, name, ln, "%s", ge);
            *glob_total += g->ng;
            if (*glob_total > VDPC_GLOB_MAX_TOTAL) return fail(err, en, name, ln, "glob tokens over the policy total");
        }
    } else return fail(err, en, name, ln, "unknown matcher");
    if ((g->op == VDPC_ARG_DROP || g->op == VDPC_ARG_SET) && !r->allow)
        return fail(err, en, name, ln, "drop or set on a rule other than allow");
    /* v1.54 (D5): no drop or set of what a comparison or a time matcher reads */
    for (int q = 0; q < A->n; q++) {
        const vdpc_arg_t *x = &A->a[q], *c = g;
        if (g->op == VDPC_ARG_DROP || g->op == VDPC_ARG_SET) { const vdpc_arg_t *t = x; x = c; c = t; }
        if ((x->op != VDPC_ARG_DROP && x->op != VDPC_ARG_SET) || (c->op != VDPC_ARG_CMP && c->op != VDPC_ARG_TIME))
            continue;
        if (a_overlap(x->ptr, c->ptr) || (c->op == VDPC_ARG_CMP && a_overlap(x->ptr, c->ptr2)))
            return fail(err, en, name, ln, "a drop or set of what a comparison reads");
    }
    if (g->op != VDPC_ARG_DROP && g->op != VDPC_ARG_SET && g->op != VDPC_ARG_BIND) A->constrains = true;
    A->n++;
    return 0;
}

static void args_free(struct vdpc_args *A) {
    if (!A) return;
    for (int k = 0; k < A_MAX; k++) free(A->a[k].g);
    free(A);
}

/* v1.31: <verb> mcp URL METHOD [NAME] [max_body=N] [credential=C [header=H[:S]]] [for=NAME]
 * v1.48 step 1: and on tools/call, arg POINTER MATCHER, only, record-args=hash */
static int parse_mcp_rule(const char *name, int ln, char **tok, int nt, int req_maj, int req_min,
                          size_t *glob_total, vdpc_rule_t *r, char *err, size_t en, const vdpc_policy_t *pol) {
    if (!ver_ge(req_maj, req_min, 1, 31)) return fail(err, en, name, ln, "mcp rule before 1.31");
    if (nt < 4) return fail(err, en, name, ln, "bad mcp rule");
    char cu[4200];
    if (mcp_canon(tok[2], 0, cu, sizeof cu, r->rhost, &r->rport) < 0) return fail(err, en, name, ln, "bad MCP URL");
    if (!mcp_method(tok[3], true)) return fail(err, en, name, ln, "bad MCP method");
    int k = 4;
    const char *nm = "**";
    /* v1.48 step 1: from 1.48, arg, only and record-args= are options, not a name */
    bool argopt = nt > 4 && ver_ge(req_maj, req_min, 1, 48) &&
                  (!strcmp(tok[4], "arg") || !strcmp(tok[4], "only") || !strncmp(tok[4], "record-args=", 12));
    if (nt > 4 && strncmp(tok[4], "max_body=", 9) && strncmp(tok[4], "credential=", 11) &&
        strncmp(tok[4], "header=", 7) && strncmp(tok[4], "for=", 4) && !argopt) {
        if (!printable(tok[4], 1, 4095) || strchr(tok[4], '#')) return fail(err, en, name, ln, "bad MCP name");
        nm = tok[4];
        k = 5;
    }
    size_t lu = strlen(cu), lm = strlen(tok[3]), ln2 = strlen(nm);
    size_t gl = lu + 1 + lm + 1 + ln2;
    if (gl > VDPC_MAX_S) return fail(err, en, name, ln, "mcp object over the bound");
    r->c = malloc(gl + 1);
    if (!r->c) return fail(err, en, name, ln, "out of memory");
    /* URL#METHOD#NAME, exactly gl bytes (copies, not snprintf: GCC 11 could
     * not see that cu's length is bounded here, and warned) */
    memcpy(r->c, cu, lu);
    r->c[lu] = '#';
    memcpy(r->c + lu + 1, tok[3], lm);
    r->c[lu + 1 + lm] = '#';
    memcpy(r->c + lu + 2 + lm, nm, ln2);
    r->c[gl] = '\0';
    r->clen = gl;
    r->match = M_GLOB;
    const char *ge = parse_glob(r->c, r->clen, &r->g, &r->ng);
    if (ge) return fail(err, en, name, ln, "%s", ge);
    *glob_total += r->ng;
    if (*glob_total > VDPC_GLOB_MAX_TOTAL) return fail(err, en, name, ln, "glob tokens over the policy total");
    r->fixed = true;
    for (size_t q = 0; q < r->ng; q++) {
        if (r->g[q].type == G_LIT || r->g[q].type == G_SET) r->minlen++;
        else r->fixed = false;
    }
    while (r->npre < r->ng && r->g[r->npre].type == G_LIT) r->npre++;
    while (r->nsuf < r->ng && r->g[r->ng - 1 - r->nsuf].type == G_LIT) r->nsuf++;
    bool hdr = false;
    for (; k < nt; k++) {
        const char *t = tok[k];
        if (!strncmp(t, "for=", 4)) {
            if (r->subj) return fail(err, en, name, ln, "for= given twice");
            if (!(r->subj = subj_named(pol, t + 4))) return fail(err, en, name, ln, "for= names no confined subject");
            continue;
        }
        if (!strcmp(t, "arg") || !strcmp(t, "only") || !strncmp(t, "record-args=", 12)) {     /* v1.48 step 1 */
            if (parse_mcp_arg(name, ln, tok, nt, &k, req_maj, req_min, glob_total, r, tok[3], err, en) < 0) return -1;
            continue;
        }
        /* v1.43 (D10): credential= and header= on a step_up mcp rule too */
        if (!r->allow && !(r->step_up && ver_ge(req_maj, req_min, 1, 43) && strncmp(t, "max_body=", 9)))
            return fail(err, en, name, ln, "an option on a deny mcp rule");
        if (!strncmp(t, "credential=", 11)) {
            if (r->cred) return fail(err, en, name, ln, "credential given twice");
            for (size_t q = 0; q < pol->ncreds && !r->cred; q++)
                if (!strcmp(pol->creds[q].name, t + 11)) r->cred = (int)q + 1;
            if (!r->cred) return fail(err, en, name, ln, "unknown credential");
        } else if (!strncmp(t, "header=", 7)) {
            if (hdr) return fail(err, en, name, ln, "header given twice");
            const char *v = t + 7, *colon = strchr(v, ':');
            size_t hn = colon ? (size_t)(colon - v) : strlen(v);
            if (!all_tchar(v, hn, 64) || (colon && !all_tchar(colon + 1, strlen(colon + 1), 32)))
                return fail(err, en, name, ln, "bad header");
            memcpy(r->hdr, v, hn);
            r->hdr[hn] = '\0';
            if (colon) memcpy(r->scheme, colon + 1, strlen(colon + 1) + 1);
            if (framing_header(r->hdr)) return fail(err, en, name, ln, "a framing header");
            hdr = true;
        } else if (!strncmp(t, "max_body=", 9)) {
            if (r->max_body) return fail(err, en, name, ln, "max_body given twice");
            const char *d = t + 9;
            size_t dl = strlen(d);
            unsigned long long mul = 1, x = 0;
            if (dl > 0 && d[dl - 1] == 'k') { mul = 1024; dl--; }
            else if (dl > 0 && d[dl - 1] == 'm') { mul = 1024 * 1024; dl--; }
            if (dl < 1 || dl > 7 || d[0] == '0') return fail(err, en, name, ln, "bad max_body");
            for (size_t q = 0; q < dl; q++) {
                if (d[q] < '0' || d[q] > '9') return fail(err, en, name, ln, "bad max_body");
                x = x * 10 + (unsigned long long)(d[q] - '0');
            }
            x *= mul;
            if (x > 1073741824ULL) return fail(err, en, name, ln, "bad max_body");
            r->max_body = (uint32_t)x;
        } else return fail(err, en, name, ln, "unknown mcp rule option");
    }
    if (hdr && !r->cred) return fail(err, en, name, ln, "header without credential");
    if (r->cred) {
        const vdpc_cred_t *cr = &pol->creds[r->cred - 1];
        if (strncmp(cu, "https://", 8)) return fail(err, en, name, ln, "credential on http");
        if (!hdr) { memcpy(r->hdr, "Authorization", 14); memcpy(r->scheme, "Bearer", 7); }
        if (cr->audience[0] && strcmp(cr->audience, cu)) return fail(err, en, name, ln, "a token for another server");
        if (cr->audience[0] && (strcasecmp(r->hdr, "authorization") || strcasecmp(r->scheme, "bearer")))
            return fail(err, en, name, ln, "an MCP access token outside Authorization: Bearer");
    }
    return 0;
}

/* v1.42: a Unix group (useradd(8)); v1.47 step 1: an IdP group, 1 to 128
 * printable bytes but ','. apv_split reads approvers=: one of each at most,
 * comma-separated; 0, or -1. */
static bool ugroup_ok(const char *v, size_t vl) {
    if (vl < 1 || vl > 32 || !(islower((unsigned char)v[0]) || v[0] == '_')) return false;
    for (size_t i = 1; i < vl; i++)
        if (!(islower((unsigned char)v[i]) || isdigit((unsigned char)v[i]) || v[i] == '_' || v[i] == '-' ||
              (v[i] == '$' && i + 1 == vl)))
            return false;
    return true;
}
static bool igroup_ok(const char *v, size_t vl) {
    if (vl < 1 || vl > 128) return false;
    for (size_t i = 0; i < vl; i++)
        if (v[i] <= ' ' || v[i] > '~' || v[i] == ',') return false;
    return true;
}
static int apv_split(const char *v, char ug[33], char ig[129]) {
    ug[0] = ig[0] = 0;
    const char *c = strchr(v, ',');
    if (c && strchr(c + 1, ',')) return -1;
    for (int part = 0; part < (c ? 2 : 1); part++) {
        const char *a = part ? c + 1 : v;
        size_t al = part || !c ? strlen(a) : (size_t)(c - v);
        if (al > 4 && !memcmp(a, "idp:", 4)) {
            if (ig[0] || !igroup_ok(a + 4, al - 4)) return -1;
            memcpy(ig, a + 4, al - 4);
            ig[al - 4] = 0;
        } else {
            if (ug[0] || !ugroup_ok(a, al)) return -1;
            memcpy(ug, a, al);
            ug[al] = 0;
        }
    }
    return 0;
}

/* v1.28.1: trust issuer URL audience AUD [jwks URL] | trust spiffe DOMAIN bundle PATH */
static int parse_trust(const char *name, int ln, char **tok, int nt, vdpc_policy_t *p, char *err, size_t en,
                       int req_maj, int req_min) {
    if (nt >= 2 && !strcmp(tok[1], "mcp-resource")) {        /* v1.31 */
        if (!ver_ge(req_maj, req_min, 1, 31)) return fail(err, en, name, ln, "mcp-resource before 1.31");
        if (!(nt == 3 || (nt == 5 && !strcmp(tok[3], "audience"))))
            return fail(err, en, name, ln, "bad trust mcp-resource directive");
        char cu[4200];
        if (strlen(tok[2]) > 255 || mcp_canon(tok[2], 1, cu, sizeof cu, NULL, NULL) < 0)
            return fail(err, en, name, ln, "bad MCP resource URL");
        if (nt == 5 && !printable(tok[4], 1, 255)) return fail(err, en, name, ln, "bad audience");
        for (size_t k = 0; k < p->nmcpres; k++)
            if (!strcmp(p->mcpres[k].url, tok[2])) return fail(err, en, name, ln, "MCP resource trusted twice");
        if (p->nmcpres == 8) return fail(err, en, name, ln, "more than 8 MCP resources");
        vdpc_mcpres_t *m = &p->mcpres[p->nmcpres++];
        memcpy(m->url, tok[2], strlen(tok[2]) + 1);
        if (nt == 5) memcpy(m->aud, tok[4], strlen(tok[4]) + 1);
        m->line = ln;
        return 0;
    }
    if (nt >= 2 && !strcmp(tok[1], "approver-issuer")) {     /* v1.47 step 1 */
        if (!ver_ge(req_maj, req_min, 1, 47)) return fail(err, en, name, ln, "approver-issuer before 1.47");
        if (nt < 5 || strcmp(tok[3], "audience")) return fail(err, en, name, ln, "bad trust approver-issuer directive");
        int i = 5;
        const char *jw = NULL, *gc = "groups";
        if (i + 1 < nt && !strcmp(tok[i], "jwks")) { jw = tok[i + 1]; i += 2; }
        if (i < nt && !strncmp(tok[i], "groups=", 7)) gc = tok[i++] + 7;
        if (i != nt) return fail(err, en, name, ln, "bad trust approver-issuer directive");
        if (!https_with_host(tok[2], 255) || strchr(tok[2], '#') || !printable(tok[4], 1, 255) ||
            (jw && !https_with_host(jw, 1024)) || !igroup_ok(gc, strlen(gc)))
            return fail(err, en, name, ln, "bad approver issuer, audience, jwks or groups=");
        for (size_t k = 0; k < p->napv_issuers; k++)
            if (!strcmp(p->apv_issuers[k].iss, tok[2])) return fail(err, en, name, ln, "approver issuer trusted twice");
        if (p->napv_issuers == 4) return fail(err, en, name, ln, "more than 4 approver issuers");
        vdpc_apv_issuer_t *a = &p->apv_issuers[p->napv_issuers++];
        memcpy(a->iss, tok[2], strlen(tok[2]) + 1);
        memcpy(a->aud, tok[4], strlen(tok[4]) + 1);
        if (jw) memcpy(a->jwks, jw, strlen(jw) + 1);
        memcpy(a->groups, gc, strlen(gc) + 1);
        a->line = ln;
        return 0;
    }
    if (nt >= 2 && !strcmp(tok[1], "issuer")) {
        if (!((nt == 5 || nt == 7) && !strcmp(tok[3], "audience") && (nt == 5 || !strcmp(tok[5], "jwks"))))
            return fail(err, en, name, ln, "bad trust issuer directive");
        if (!https_with_host(tok[2], 255) || !printable(tok[4], 1, 255) ||
            (nt == 7 && !https_with_host(tok[6], 1024)))
            return fail(err, en, name, ln, "bad issuer, audience or jwks");
        for (size_t k = 0; k < p->nissuers; k++)
            if (!strcmp(p->issuers[k].iss, tok[2])) return fail(err, en, name, ln, "issuer trusted twice");
        if (p->nissuers == VDPC_MAX_ISSUERS) return fail(err, en, name, ln, "more than 8 issuers");
        vdpc_issuer_t *is = &p->issuers[p->nissuers++];
        memcpy(is->iss, tok[2], strlen(tok[2]) + 1);
        memcpy(is->aud, tok[4], strlen(tok[4]) + 1);
        if (nt == 7) memcpy(is->jwks, tok[6], strlen(tok[6]) + 1);
        is->line = ln;
        return 0;
    }
    if (nt >= 2 && !strcmp(tok[1], "spiffe")) {
        if (nt != 5 || strcmp(tok[3], "bundle")) return fail(err, en, name, ln, "bad trust spiffe directive");
        const char *d = tok[2];
        size_t dl = strlen(d);
        bool ok = dl >= 1 && dl <= 255 && ((d[0] >= 'a' && d[0] <= 'z') || (d[0] >= '0' && d[0] <= '9'));
        for (size_t i = 0; ok && i < dl; i++)
            ok = (d[i] >= 'a' && d[i] <= 'z') || (d[i] >= '0' && d[i] <= '9') || strchr("._-", d[i]);
        if (!ok) return fail(err, en, name, ln, "bad trust domain");
        if (!printable(tok[4], 2, 1024) || !clean_abs_path(tok[4])) return fail(err, en, name, ln, "bad bundle path");
        for (size_t k = 0; k < p->nspiffe; k++)
            if (!strcmp(p->spiffe[k].domain, d)) return fail(err, en, name, ln, "trust domain twice");
        if (p->nspiffe == VDPC_MAX_SPIFFE) return fail(err, en, name, ln, "more than 8 trust domains");
        vdpc_spiffe_t *sp = &p->spiffe[p->nspiffe++];
        memcpy(sp->domain, d, dl + 1);
        memcpy(sp->bundle, tok[4], strlen(tok[4]) + 1);
        sp->line = ln;
        return 0;
    }
    return fail(err, en, name, ln, "bad trust directive");
}

/* v1.28: credential NAME from STORE:REF; 0, or -1 (the reason in err) */
static int parse_credential(const char *name, int ln, char **tok, int nt, vdpc_policy_t *p,
                            char *err, size_t en, int req_maj, int req_min) {
    if (nt < 4 || nt > 6 || strcmp(tok[2], "from")) return fail(err, en, name, ln, "bad credential directive");
    /* v1.31: audience=URL [opaque] */
    char aud[4200] = "";
    if (nt >= 5) {
        if (!ver_ge(req_maj, req_min, 1, 31)) return fail(err, en, name, ln, "audience before 1.31");
        if (strncmp(tok[4], "audience=", 9) || (nt == 6 && strcmp(tok[5], "opaque")))
            return fail(err, en, name, ln, "bad credential directive");
        if (mcp_canon(tok[4] + 9, 1, aud, sizeof aud, NULL, NULL) < 0)
            return fail(err, en, name, ln, "bad audience URL");
        if (strlen(aud) >= sizeof p->creds[0].audience)      /* v1.31 review: as the decision procedure */
            return fail(err, en, name, ln, "an MCP server's URL is too long");
    }
    const char *n = tok[1];
    size_t nl = strlen(n);
    bool ok = nl >= 1 && nl <= 32 && n[0] >= 'a' && n[0] <= 'z';
    for (size_t i = 1; ok && i < nl; i++)
        ok = (n[i] >= 'a' && n[i] <= 'z') || (n[i] >= '0' && n[i] <= '9') || n[i] == '_';
    if (!ok) return fail(err, en, name, ln, "bad credential name");
    for (size_t k = 0; k < p->ncreds; k++)
        if (!strcmp(p->creds[k].name, n)) return fail(err, en, name, ln, "credential named twice");
    if (p->ncreds == VDPC_MAX_CREDS) return fail(err, en, name, ln, "more than 32 credentials");
    const char *v = tok[3];
    int store;
    size_t pl;
    if (!strncmp(v, "file:", 5))        { store = 1; pl = 5; }
    else if (!strncmp(v, "vault:", 6))  { store = 2; pl = 6; }
    else if (!strncmp(v, "aws-sm:", 7)) { store = 3; pl = 7; }
    else return fail(err, en, name, ln, "bad credential store");
    const char *r = v + pl;
    size_t rl = strlen(r);
    if (rl == 0 || rl > 1024) return fail(err, en, name, ln, "bad credential reference");
    for (size_t i = 0; i < rl; i++)
        if ((unsigned char)r[i] <= 0x20 || (unsigned char)r[i] >= 0x7f)
            return fail(err, en, name, ln, "bad credential reference");
    if (store == 1) {
        /* an absolute path: segments between '/'s, none empty, "." or ".." */
        if (r[0] != '/' || rl < 2) return fail(err, en, name, ln, "bad file credential path");
        const char *seg = r + 1;
        for (;;) {
            const char *e = strchr(seg, '/');
            size_t sl = e ? (size_t)(e - seg) : strlen(seg);
            if (sl == 0 || (sl == 1 && seg[0] == '.') || (sl == 2 && seg[0] == '.' && seg[1] == '.'))
                return fail(err, en, name, ln, "bad file credential path");
            if (!e) break;
            seg = e + 1;
        }
    } else if (store == 2) {
        const char *h = strchr(r, '#');
        if (!h || h == r || r[0] == '/' || strchr(h + 1, '#') || h[1] == '\0')
            return fail(err, en, name, ln, "bad vault credential reference");
        for (const char *q = h + 1; *q; q++) {
            char c = *q;
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '.' || c == '-'))
                return fail(err, en, name, ln, "bad vault credential field");
        }
    } else if (rl < 4 || memcmp(r, "arn:", 4) || !strstr(r, ":secretsmanager:")) {
        return fail(err, en, name, ln, "bad aws-sm credential reference");
    }
    vdpc_cred_t *c = &p->creds[p->ncreds++];
    memcpy(c->name, n, nl + 1);
    memcpy(c->ref, r, rl + 1);
    c->store = store;
    c->line = ln;
    memcpy(c->audience, aud, strlen(aud) + 1);
    c->opaque = nt == 6;
    return 0;
}

/* v1.46 step 1: labels */
static int label_named(const vdpc_policy_t *p, const char *n, size_t l) {
    for (size_t k = 0; k < p->nlabels; k++)
        if (strlen(p->labels[k].name) == l && !memcmp(p->labels[k].name, n, l)) return (int)k;
    return -1;
}

/* label= or holding=: 1 to 4 declared names, each once, split by ',' */
static int label_names(const vdpc_policy_t *p, const char *v, uint64_t *out) {
    *out = 0;
    int n = 0;
    for (;;) {
        const char *e = strchr(v, ',');
        size_t l = e ? (size_t)(e - v) : strlen(v);
        int k = l ? label_named(p, v, l) : -1;
        if (k < 0 || (*out >> k & 1) || ++n > 4) return -1;
        *out |= (uint64_t)1 << k;
        if (!e) return 0;
        v = e + 1;
    }
}

int vdpc_label_set(const vdpc_policy_t *p, const char *names, uint64_t *out) {
    *out = 0;
    if (!names[0] || !strcmp(names, "-")) return 0;
    for (const char *v = names;;) {
        const char *e = strchr(v, ',');
        size_t l = e ? (size_t)(e - v) : strlen(v);
        int k = label_named(p, v, l);
        if (k < 0) return -1;
        *out |= (uint64_t)1 << k;
        if (!e) return 0;
        v = e + 1;
    }
}

static int parse_rule(const char *name, int ln, char **tok, int nt, int req_maj, int req_min,
                      int *legacy_name, size_t *glob_total, vdpc_rule_t *r, char *err, size_t en,
                      const vdpc_policy_t *pol) {
    memset(r, 0, sizeof *r);
    r->line = ln;
    if (!strcmp(tok[0], "allow")) r->allow = true;
    else if (!strcmp(tok[0], "step_up")) r->step_up = true;           /* v1.42 */
    else if (!strcmp(tok[0], "defer")) r->defer = true;               /* v1.42 step 5 */
    else if (strcmp(tok[0], "deny")) return fail(err, en, name, ln, "unknown verb");
    /* v1.46 step 1: label=NAMES and holding=NAMES, anywhere after the third
     * token, taken out of the line before the rest is read */
    {
        int w = 3, sg = 0, sh = 0;
        for (int i = 3; i < nt; i++) {
            int g = !strncmp(tok[i], "label=", 6), h = !strncmp(tok[i], "holding=", 8);
            if (!g && !h) { tok[w++] = tok[i]; continue; }
            if (!ver_ge(req_maj, req_min, 1, 46)) return fail(err, en, name, ln, "label= or holding= before 1.46");
            if (g ? sg : sh) return fail(err, en, name, ln, "label= or holding= twice");
            if (g) sg = 1; else sh = 1;
            if (label_names(pol, tok[i] + (g ? 6 : 8), g ? &r->lbl_gain : &r->lbl_need) < 0)
                return fail(err, en, name, ln, "bad label= or holding=");
        }
        if (sg && !(r->allow && (!strcmp(tok[1], "path") || !strcmp(tok[1], "request") || !strcmp(tok[1], "mcp"))))
            return fail(err, en, name, ln, "label= on a rule other than allow path, request or mcp");
        nt = w;
    }
    if (r->step_up || r->defer) {
        /* v1.42: its options, last: mode= approvers= timeout= scope= notify=;
         * v1.42 step 5, a defer rule's: until= (required) approvers= timeout=
         * scope= (default run) escalate; held (mode hold) */
        if (!ver_ge(req_maj, req_min, 1, 42)) return fail(err, en, name, ln, "step_up or defer before 1.42");
        int seen = 0;
        if (r->defer) { r->su_mode = 1; r->su_scope = 1; }
        while (nt > 3) {
            const char *o = tok[nt - 1], *v = strchr(o, '=');
            int k = !strncmp(o, "mode=", 5) ? 1 : !strncmp(o, "approvers=", 10) ? 2 : !strncmp(o, "timeout=", 8) ? 4
                  : !strncmp(o, "scope=", 6) ? 8 : !strncmp(o, "notify=", 7) ? 16 : !strncmp(o, "until=", 6) ? 32
                  : !strcmp(o, "escalate") ? 64 : !strncmp(o, "max_count=", 10) ? 128
                  : !strcmp(o, "single_use") ? 256 : 0;
            /* v1.51 step 1: before 1.51 they are no options, so the scan ends
             * at them (a tool named single_use, as in 1.50) */
            if (k >= 128 && !ver_ge(req_maj, req_min, 1, 51)) k = 0;
            if (!k) break;
            /* v1.51 step 1: max_count= (128) and single_use (256) are either verb's */
            if (k < 128 && (r->step_up ? k > 16 : (k == 1 || k == 16)))
                return fail(err, en, name, ln, "an option of the other verb");
            if (seen & k) return fail(err, en, name, ln, "step_up or defer option twice");
            seen |= k;
            if (k == 64) { r->su_escalate = true; nt--; continue; }
            if (k == 256) { r->su_single_use = true; nt--; continue; }
            if (k == 128) {
                if (cap_value(v + 1, &r->su_max_count) < 0) return fail(err, en, name, ln, "bad max_count=");
                nt--;
                continue;
            }
            v++;
            size_t vl = strlen(v);
            if (k == 32) {
                if (!until_ok(v)) return fail(err, en, name, ln, "bad until=");
                memcpy(r->df_until, v, vl + 1);
                nt--;
                continue;
            }
            if (k == 1) {
                if (strcmp(v, "grant") && strcmp(v, "hold")) return fail(err, en, name, ln, "bad mode=");
                r->su_mode = v[0] == 'h';
            } else if (k == 2) {
                (void)vl;
                if (apv_split(v, r->su_approvers, r->su_idp) < 0) return fail(err, en, name, ln, "bad approvers=");
                if (r->su_idp[0] && !ver_ge(req_maj, req_min, 1, 47))
                    return fail(err, en, name, ln, "approvers=idp: before 1.47");
            } else if (k == 4) {
                uint32_t x = 0;
                bool ok = vl >= 1 && vl <= 4 && v[0] != '0';
                for (size_t i = 0; ok && i < vl; i++) { ok = isdigit((unsigned char)v[i]); x = x * 10 + (uint32_t)(v[i] - '0'); }
                if (!ok || x < 1 || x > 3600) return fail(err, en, name, ln, "bad timeout=");
                r->su_timeout = x;
            } else if (k == 8) {
                if (strcmp(v, "thread") && strcmp(v, "run")) return fail(err, en, name, ln, "bad scope=");
                r->su_scope = v[0] == 'r';
            } else {
                if (!https_with_host(v, 512) && !http_loopback(v, 512)) return fail(err, en, name, ln, "bad notify=");
                memcpy(r->su_notify, v, vl + 1);
            }
            nt--;
        }
        if (r->defer && !r->df_until[0]) return fail(err, en, name, ln, "defer without until=");
        /* v1.51 step 1 (D1): one cap, after 1.51, on a line that takes grants */
        if ((seen & 128) && (seen & 256)) return fail(err, en, name, ln, "max_count= with single_use");
        if (r->su_single_use) r->su_max_count = 1;
        if (r->su_max_count && r->defer && !r->su_escalate) return fail(err, en, name, ln, "max_count= or single_use on a defer rule without escalate");
    }
    if (!strcmp(tok[1], "path"))      { r->kind = VDPC_PATH; r->match = M_PREFIX; }
    else if (!strcmp(tok[1], "host")) { r->kind = VDPC_HOST; r->match = M_HOST; }
    else if (!strcmp(tok[1], "exec")) { r->kind = VDPC_EXEC; r->match = M_EXACT; }
    else if (!strcmp(tok[1], "request")) r->kind = VDPC_REQUEST;      /* v1.26.1 */
    else if (!strcmp(tok[1], "mcp")) r->kind = VDPC_MCP;              /* v1.31 */
    else return fail(err, en, name, ln, "unknown kind");

    if (r->kind == VDPC_MCP)
        return parse_mcp_rule(name, ln, tok, nt, req_maj, req_min, glob_total, r, err, en, pol);

    if (r->kind == VDPC_REQUEST) {
        /* v1.26.1: <verb> request METHOD URL [max_body=N] */
        if (!ver_ge(req_maj, req_min, 1, 26)) return fail(err, en, name, ln, "request rule before 1.26");
        if (nt < 4) return fail(err, en, name, ln, "bad request rule");
        for (int k = 2; k < 4; k++)
            for (const char *q = tok[k]; *q; q++)
                if ((unsigned char)*q < 0x20 || *q == 0x7f) return fail(err, en, name, ln, "control byte in constant");
        const char *why = "";
        if (req_parse(tok[2], tok[3], r, &why) < 0) return fail(err, en, name, ln, "%s", why);
        if (!strchr(tok[3], '?')) r->qmode = r->allow ? 1 : 2;      /* review: no query */
        const char *ge = parse_glob(r->c, r->clen, &r->g, &r->ng);
        if (ge) return fail(err, en, name, ln, "%s", ge);
        *glob_total += r->ng;
        if (*glob_total > VDPC_GLOB_MAX_TOTAL) return fail(err, en, name, ln, "glob tokens over the policy total");
        r->fixed = true;
        for (size_t k = 0; k < r->ng; k++) {
            if (r->g[k].type == G_LIT || r->g[k].type == G_SET) r->minlen++;
            else r->fixed = false;
        }
        while (r->npre < r->ng && r->g[r->npre].type == G_LIT) r->npre++;
        while (r->nsuf < r->ng && r->g[r->ng - 1 - r->nsuf].type == G_LIT) r->nsuf++;
        bool hdr = false;
        for (int k = 4; k < nt; k++) {
            const char *t = tok[k];
            if (!strncmp(t, "for=", 4)) {                         /* v1.31 */
                if (!ver_ge(req_maj, req_min, 1, 31)) return fail(err, en, name, ln, "for= before 1.31");
                if (r->subj) return fail(err, en, name, ln, "for= given twice");
                if (!(r->subj = subj_named(pol, t + 4))) return fail(err, en, name, ln, "for= names no confined subject");
                continue;
            }
            /* v1.28: credential=NAME, header=NAME[:SCHEME], on allow rules after 1.28 */
            if (!strncmp(t, "credential=", 11) || !strncmp(t, "header=", 7)) {
                if (!ver_ge(req_maj, req_min, 1, 28)) return fail(err, en, name, ln, "credential option before 1.28");
                if (!r->allow) return fail(err, en, name, ln, "credential option on a deny rule");
                if (t[0] == 'c') {
                    if (r->cred) return fail(err, en, name, ln, "credential given twice");
                    for (size_t q = 0; q < pol->ncreds && !r->cred; q++)
                        if (!strcmp(pol->creds[q].name, t + 11)) r->cred = (int)q + 1;
                    if (!r->cred) return fail(err, en, name, ln, "unknown credential");
                } else {
                    if (hdr) return fail(err, en, name, ln, "header given twice");
                    const char *v = t + 7, *colon = strchr(v, ':');
                    size_t hn = colon ? (size_t)(colon - v) : strlen(v);
                    if (!all_tchar(v, hn, 64) || (colon && !all_tchar(colon + 1, strlen(colon + 1), 32)))
                        return fail(err, en, name, ln, "bad header");
                    memcpy(r->hdr, v, hn);
                    r->hdr[hn] = '\0';
                    if (colon) memcpy(r->scheme, colon + 1, strlen(colon + 1) + 1);
                    if (framing_header(r->hdr)) return fail(err, en, name, ln, "a framing header");
                    hdr = true;
                }
                continue;
            }
            if (strncmp(t, "max_body=", 9) != 0) return fail(err, en, name, ln, "unknown request rule option");
            if (!r->allow) return fail(err, en, name, ln, "max_body on a deny rule");
            if (r->max_body) return fail(err, en, name, ln, "max_body given twice");
            const char *d = t + 9;
            size_t dl = strlen(d);
            unsigned long long mul = 1, x = 0;
            if (dl > 0 && d[dl - 1] == 'k') { mul = 1024; dl--; }
            else if (dl > 0 && d[dl - 1] == 'm') { mul = 1024 * 1024; dl--; }
            if (dl < 1 || dl > 7 || d[0] == '0') return fail(err, en, name, ln, "bad max_body");
            for (size_t q = 0; q < dl; q++) {
                if (d[q] < '0' || d[q] > '9') return fail(err, en, name, ln, "bad max_body");
                x = x * 10 + (unsigned long long)(d[q] - '0');
            }
            x *= mul;
            if (x > 1073741824ULL) return fail(err, en, name, ln, "bad max_body");
            r->max_body = (uint32_t)x;
        }
        if ((r->cred != 0) != hdr) return fail(err, en, name, ln, "credential and header go together");
        if (r->cred && pol->creds[r->cred - 1].audience[0])
            return fail(err, en, name, ln, "an MCP access token on a request rule");     /* v1.31 */
        if (r->cred && strncmp(tok[3], "https://", 8) != 0) return fail(err, en, name, ln, "credential on http");
        return 0;
    }

    static const struct { const char *kw; int m; } KW[] = {
        { "exact", M_EXACT }, { "prefix", M_PREFIX }, { "suffix", M_SUFFIX },
        { "contains", M_CONTAINS }, { "glob", M_GLOB },
    };
    int ci = 2;
    for (size_t k = 0; k < sizeof KW / sizeof KW[0]; k++) {
        if (strcmp(tok[2], KW[k].kw)) continue;
        if (nt >= 4 && !is_clause(tok[3])) {
            if (r->kind == VDPC_HOST) return fail(err, en, name, ln, "matcher on a host rule");
            r->match = KW[k].m;
            ci = 3;
        } else if (ver_ge(req_maj, req_min, 1, 14)) {
            return fail(err, en, name, ln, "matcher without a constant");
        }
        break;
    }
    const char *c = tok[ci];
    size_t cl = strlen(c);
    if (cl < 1 || cl > VDPC_MAX_S) return fail(err, en, name, ln, "constant length");
    for (size_t k = 0; k < cl; k++) {
        unsigned char b = (unsigned char)c[k];
        if (b < 0x20 || b == 0x7f) return fail(err, en, name, ln, "control byte in constant");
    }
    r->c = malloc(cl + 1);
    if (!r->c) return fail(err, en, name, ln, "out of memory");
    memcpy(r->c, c, cl + 1);
    r->clen = cl;
    if (r->kind == VDPC_HOST) {
        /* v1.24: names only after `require warden 1.24`; before it a constant
         * in name form is matched exactly, as in v1.21. */
        const char *why = "";
        int nf = host_name_form(c, cl, &why);
        if (cl >= 2 && c[0] == '*' && c[1] == '.' && ver_ge(req_maj, req_min, 1, 24)) {
            /* v1.25: *.<suffix>[:port], held as the glob ?*.<suffix>:<port>
             * (or :* without a port). <suffix> is a valid name of at least
             * two labels. */
            if (!ver_ge(req_maj, req_min, 1, 25)) return fail(err, en, name, ln, "wildcard before 1.25");
            if (host_name_form(c + 2, cl - 2, &why) != 1) return fail(err, en, name, ln, "bad wildcard");
            size_t h = 2;
            while (h < cl && c[h] != ':') h++;
            if (!memchr(c + 2, '.', h - 2)) return fail(err, en, name, ln, "wildcard over one label");
            size_t gl = 3 + (h - 2) + 1 + (h < cl ? cl - h - 1 : 1);
            if (gl > VDPC_MAX_S) return fail(err, en, name, ln, "constant length");
            char *g = malloc(gl + 1);
            if (!g) return fail(err, en, name, ln, "out of memory");
            memcpy(g, "?*.", 3);
            memcpy(g + 3, c + 2, h - 2);
            g[3 + h - 2] = ':';
            if (h < cl) memcpy(g + 3 + (h - 2) + 1, c + h + 1, cl - h - 1);
            else g[3 + (h - 2) + 1] = '*';
            g[gl] = '\0';
            free(r->c);
            r->c = g;
            r->clen = gl;
            r->match = M_GLOB;
            r->name = r->wild = true;
            c = r->c;
            cl = r->clen;
        } else if (nf != 0 && ver_ge(req_maj, req_min, 1, 24)) {
            if (nf < 0) return fail(err, en, name, ln, "%s", why);
            r->name = true;
            r->portless = memchr(c, ':', cl) == NULL;
        } else {
            if (nf != 0 && !*legacy_name) *legacy_name = ln;
            /* v1.21: a dotted-quad IPv4 address, or a bracketed IPv6 address
             * ("[::1]"), without a port */
            r->portless = memchr(c, ':', cl) ? (cl >= 2 && c[0] == '[' && c[cl - 1] == ']' &&
                                                !memchr(c + 1, ']', cl - 2))
                                             : ipv4_quad(c, cl);
        }
    }
    if (r->match == M_GLOB) {
        const char *ge = parse_glob(c, cl, &r->g, &r->ng);
        if (ge) return fail(err, en, name, ln, "%s", ge);
        *glob_total += r->ng;
        if (*glob_total > VDPC_GLOB_MAX_TOTAL) return fail(err, en, name, ln, "glob tokens over the policy total");
        r->fixed = true;
        for (size_t k = 0; k < r->ng; k++) {
            if (r->g[k].type == G_LIT || r->g[k].type == G_SET) r->minlen++;
            else r->fixed = false;
        }
        while (r->npre < r->ng && r->g[r->npre].type == G_LIT) r->npre++;
        while (r->nsuf < r->ng && r->g[r->ng - 1 - r->nsuf].type == G_LIT) r->nsuf++;
    }
    int ack = 0;            /* v1.25: acknowledge=dns-channel */
    for (int k = ci + 1; k < nt; k++) {
        const char *t = tok[k];
        /* v1.25: a wildcard allow rule must acknowledge the name channel */
        if (r->kind == VDPC_HOST && strncmp(t, "acknowledge=", 12) == 0) {
            if (strcmp(t + 12, "dns-channel") != 0) return fail(err, en, name, ln, "unknown acknowledgment");
            if (!r->wild || !r->allow)
                return fail(err, en, name, ln, "an acknowledgment on a rule that is not a wildcard allow");
            if (ack) return fail(err, en, name, ln, "acknowledgment given twice");
            ack = 1;
            continue;
        }
        /* v1.25: the budgets of a wildcard allow rule (no part of any decision) */
        if (r->kind == VDPC_HOST && (strncmp(t, "names=", 6) == 0 || strncmp(t, "rate=", 5) == 0)) {
            int nm = t[0] == 'n';
            const char *d = strchr(t, '=') + 1;
            unsigned long lim = nm ? 100000UL : 10000UL, x = 0;
            size_t dl = strlen(d);
            if (!r->wild || !r->allow)
                return fail(err, en, name, ln, "a budget on a rule that is not a wildcard allow");
            if (dl == 0 || dl > 6 || d[0] == '0') return fail(err, en, name, ln, "bad budget");
            for (size_t q = 0; q < dl; q++) {
                if (d[q] < '0' || d[q] > '9') return fail(err, en, name, ln, "bad budget");
                x = x * 10 + (unsigned long)(d[q] - '0');
            }
            if (x > lim) return fail(err, en, name, ln, "budget out of range");
            uint32_t *slot = nm ? &r->names : &r->rate;
            if (*slot) return fail(err, en, name, ln, "budget given twice");
            *slot = (uint32_t)x;
            continue;
        }
        /* v1.31: for=NAME and confined */
        if (!strncmp(t, "for=", 4)) {
            if (!ver_ge(req_maj, req_min, 1, 31)) return fail(err, en, name, ln, "for= before 1.31");
            if (r->subj) return fail(err, en, name, ln, "for= given twice");
            if (!(r->subj = subj_named(pol, t + 4))) return fail(err, en, name, ln, "for= names no confined subject");
            continue;
        }
        if (!strcmp(t, "confined")) {
            if (!ver_ge(req_maj, req_min, 1, 31)) return fail(err, en, name, ln, "confined before 1.31");
            if (r->confined) return fail(err, en, name, ln, "confined given twice");
            r->confined = true;
            continue;
        }
        /* v1.28.1: subagent=NAME on an allow exec rule */
        if (!strncmp(t, "subagent=", 9)) {
            if (!ver_ge(req_maj, req_min, 1, 28)) return fail(err, en, name, ln, "subagent before 1.28");
            if (r->kind != VDPC_EXEC || !r->allow) return fail(err, en, name, ln, "subagent on a rule that is not allow exec");
            if (r->subagent[0]) return fail(err, en, name, ln, "subagent given twice");
            if (!short_name(t + 9)) return fail(err, en, name, ln, "bad sub-agent name");
            memcpy(r->subagent, t + 9, strlen(t + 9) + 1);
            continue;
        }
        if (r->kind != VDPC_PATH) return fail(err, en, name, ln, "flag clause on a non-path rule");
        uint32_t m, v;
        /* v1.46 step 5: write, what readonly refuses (its atom negated), alone on its rule */
        if (!strcmp(t, "write")) {
            if (!ver_ge(req_maj, req_min, 1, 46)) return fail(err, en, name, ln, "write before 1.46");
            if (r->mask || r->neg) return fail(err, en, name, ln, "write with another flag clause");
            r->mask = ACCMODE | 0100 | 01000;
            r->value = 0;
            r->neg = true;
            continue;
        }
        if (r->neg) return fail(err, en, name, ln, "write with another flag clause");
        if (!strcmp(t, "readonly"))       { m = ACCMODE | 0100 | 01000; v = 0; }
        else if (!strcmp(t, "access=ro")) { m = ACCMODE; v = 0; }
        else if (!strcmp(t, "access=wo")) { m = ACCMODE; v = 1; }
        else if (!strcmp(t, "access=rw")) { m = ACCMODE; v = 2; }
        else if ((t[0] == '+' || t[0] == '-') && flag_named(t + 1)) {
            m = flag_named(t + 1);
            v = (t[0] == '+') ? m : 0;
        } else return fail(err, en, name, ln, "unknown flag clause");
        if ((r->value & (r->mask & m)) != (v & (r->mask & m)))
            return fail(err, en, name, ln, "contradictory flag clause");
        r->mask |= m;
        r->value |= v & m;
    }
    if (r->kind == VDPC_HOST && r->wild && r->allow && !ack)
        return fail(err, en, name, ln, "a wildcard allow without acknowledge=dns-channel");
    if (r->confined && !r->subagent[0]) return fail(err, en, name, ln, "confined without subagent=");
    return 0;
}

/* v1.55, v1.56 step 1: a hook line's values, read here on their own: a
 * lowercase 8-4-4-4-12 UUID; https://HOST[/PATH] (lowercase labels, two or
 * more, of 1 to 63 of a-z 0-9 -, 253 bytes at most, no port; PATH of A-Z a-z
 * 0-9 . _ ~ / -; 255 bytes in all); 1 to 32 distinct IDs of 1 to 128 of
 * A-Z a-z 0-9 . _ -, separated by commas. */
static int hk_uuid(const char *u) {
    static const char form[] = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";
    size_t i = 0;
    for (; u[i] && form[i]; i++)
        if (form[i] == '-' ? u[i] != '-' : !strchr("0123456789abcdef", u[i])) return 0;
    return !u[i] && !form[i];
}

static int hk_https(const char *a) {
    size_t n = strlen(a);
    if (n > 255 || n < 9 || memcmp(a, "https://", 8)) return 0;
    const char *slash = strchr(a + 8, '/');
    size_t hl = slash ? (size_t)(slash - (a + 8)) : n - 8;
    if (hl == 0 || hl > 253) return 0;
    char host[254];
    memcpy(host, a + 8, hl);
    host[hl] = '\0';
    if (host[0] == '.' || host[hl - 1] == '.' || strstr(host, "..") || !strchr(host, '.')) return 0;
    if (strspn(host, "abcdefghijklmnopqrstuvwxyz0123456789-.") != hl) return 0;
    for (char *lb = host; *lb;) {
        size_t m = strcspn(lb, ".");
        if (m > 63) return 0;
        lb += m;
        if (*lb) lb++;
    }
    if (slash && strspn(slash, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~/-") != strlen(slash))
        return 0;
    return 1;
}

static int hk_ids(const char *l) {
    static const char idc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
    size_t n = 0, at[32], ln[32];
    size_t i = 0, total = strlen(l);
    for (;;) {
        size_t m = strspn(l + i, idc);
        if (m == 0 || m > 128 || n == 32) return 0;
        for (size_t j = 0; j < n; j++)
            if (ln[j] == m && !strncmp(l + at[j], l + i, m)) return 0;
        at[n] = i; ln[n] = m; n++;
        i += m;
        if (i == total) return 1;
        if (l[i] != ',') return 0;
        i++;
    }
}

/* v1.57 step 1: a `hook chatgpt` line's values, read here on their own:
 * https://HOST[:PORT][/PATH] (HOST as above; PORT 1 to 65535, no leading 0;
 * 255 bytes in all, as warden-secrets holds one; a base not ending in '/'); 1 to 16 distinct client IDs of
 * 1 to 255 of A-Z a-z 0-9 . _ - ~ : /, separated by commas; a header X- and
 * 1 to 62 of A-Z a-z 0-9 -, not X-Forwarded-* or X-Real-IP. */
static int hk_url(const char *a, int base) {
    size_t n = strlen(a);
    if (n > 255 || n < 9 || memcmp(a, "https://", 8)) return 0;
    size_t hl = strcspn(a + 8, ":/");
    if (hl == 0 || hl > 253) return 0;
    char host[254];
    memcpy(host, a + 8, hl);
    host[hl] = '\0';
    if (host[0] == '.' || host[hl - 1] == '.' || strstr(host, "..") ||
        (!strchr(host, '.') && (base || strcmp(host, "localhost")))) return 0;
    if (strspn(host, "abcdefghijklmnopqrstuvwxyz0123456789-.") != hl) return 0;
    for (char *lb = host; *lb;) {
        size_t m = strcspn(lb, ".");
        if (m > 63) return 0;
        lb += m;
        if (*lb) lb++;
    }
    const char *rest = a + 8 + hl;
    if (*rest == ':') {
        size_t d = strspn(rest + 1, "0123456789");
        if (d == 0 || d > 5 || rest[1] == '0' || (rest[1 + d] && rest[1 + d] != '/')) return 0;
        if (strtoul(rest + 1, NULL, 10) > 65535) return 0;
        rest += 1 + d;
    }
    if (strspn(rest, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~/-") != strlen(rest)) return 0;
    if (base && a[n - 1] == '/') return 0;
    return 1;
}

static int hk_clients(const char *l) {
    static const char idc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-~:/";
    size_t n = 0, at[16], ln[16];
    size_t i = 0, total = strlen(l);
    for (;;) {
        size_t m = strspn(l + i, idc);
        if (m == 0 || m > 255 || n == 16) return 0;
        for (size_t j = 0; j < n; j++)
            if (ln[j] == m && !strncmp(l + at[j], l + i, m)) return 0;
        at[n] = i; ln[n] = m; n++;
        i += m;
        if (i == total) return 1;
        if (l[i] != ',') return 0;
        i++;
    }
}

/* v1.58 step 1: a gemini line's audience=: 1 to 255 of an ID's characters */
static int hk_audience(const char *a) {
    size_t n = strlen(a);
    return n >= 1 && n <= 255 &&
           strspn(a, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-~:/") == n;
}

/* v1.60 step 1: projects/P/locations/L/agentGateways/N: six words between
 * slashes, the odd ones as here; P 1 to 128 of a-z 0-9 - . :, L and N 1 to 63
 * of a-z 0-9 -, each starting with a letter or a digit */
static int hk_gateway(const char *g) {
    static const char *const word[6] = { "projects", NULL, "locations", NULL, "agentGateways", NULL };
    for (int k = 0; k < 6; k++) {
        size_t m = strcspn(g, "/");
        if (word[k] ? m != strlen(word[k]) || memcmp(g, word[k], m)
                    : m == 0 || m > (k == 1 ? 128u : 63u) || !strchr("abcdefghijklmnopqrstuvwxyz0123456789", g[0]) ||
                      strspn(g, k == 1 ? "abcdefghijklmnopqrstuvwxyz0123456789-.:"
                                       : "abcdefghijklmnopqrstuvwxyz0123456789-") != m)
            return 0;
        g += m;
        if (k < 5 && *g++ != '/') return 0;
    }
    return !*g;
}

static int hk_header(const char *h) {
    size_t n = strlen(h);
    if (n < 3 || n > 64 || (h[0] != 'x' && h[0] != 'X') || h[1] != '-') return 0;
    if (strspn(h + 2, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-") != n - 2) return 0;
    char low[65];
    for (size_t i = 0; i <= n; i++) low[i] = (char)((h[i] >= 'A' && h[i] <= 'Z') ? h[i] - 'A' + 'a' : h[i]);
    return strncmp(low, "x-forwarded-", 12) && strcmp(low, "x-real-ip");
}

int vdpc_load(const char *name, const char *buf, size_t len, vdpc_policy_t *p,
              char *err, size_t en) {
    memset(p, 0, sizeof *p);
    vdpc_sha256(buf, len, p->sha256);
    p->rules = calloc(VDPC_MAX_RULES, sizeof *p->rules);
    if (!p->rules) return fail(err, en, name, 0, "out of memory");
    int req_maj = 0, req_min = 0;
    int legacy_name = 0;              /* v1.24: line of a host name read before `require warden 1.24` */
    bool unk_seen = false;            /* v1.42 step 5: an `on unknown` line */
    bool op_seen = false;             /* v1.42 step 5b: an `on outside_plan` line */
    size_t glob_total = 0;
    int ln = 0;
    size_t pos = 0;
    char line[16384];
    while (pos < len) {
        ln++;
        size_t end = pos;
        while (end < len && buf[end] != '\n') end++;
        size_t ll = end - pos;
        if (memchr(buf + pos, '\0', ll)) { vdpc_free(p); return fail(err, en, name, ln, "NUL byte"); }
        char *heap = NULL, *l = line;
        if (ll + 1 > sizeof line) {
            heap = malloc(ll + 1);
            if (!heap) { vdpc_free(p); return fail(err, en, name, ln, "out of memory"); }
            l = heap;
        }
        memcpy(l, buf + pos, ll);
        l[ll] = '\0';
        pos = (end < len) ? end + 1 : end;

        char *tok[65];
        int nt = 0;
        int rc = 0;
        for (char *q = l; *q && rc == 0;) {
            while (*q && is_ws(*q)) q++;
            if (!*q) break;
            if (*q == '#') break;
            if (nt == 64) { rc = fail(err, en, name, ln, "more than 64 tokens"); break; }
            tok[nt++] = q;
            while (*q && !is_ws(*q)) q++;
            if (*q) *q++ = '\0';
        }
        if (rc == 0 && nt > 0) {
            if (!strcmp(tok[0], "require") && nt >= 2 && !strcmp(tok[1], "on-behalf-of")) {
                /* v1.28.1 */
                if (nt != 2) rc = fail(err, en, name, ln, "bad require on-behalf-of");
                else if (!ver_ge(req_maj, req_min, 1, 28)) rc = fail(err, en, name, ln, "on-behalf-of before 1.28");
                else if (p->require_obo) rc = fail(err, en, name, ln, "on-behalf-of twice");
                else p->require_obo = 1;
            } else if (!strcmp(tok[0], "require") && nt >= 2 && !strcmp(tok[1], "plan")) {
                /* v1.35 step 4 (D7) */
                if (nt != 2) rc = fail(err, en, name, ln, "bad require plan");
                else if (!ver_ge(req_maj, req_min, 1, 35)) rc = fail(err, en, name, ln, "require plan before 1.35");
                else if (p->require_plan) rc = fail(err, en, name, ln, "require plan twice");
                else p->require_plan = 1;
            } else if (!strcmp(tok[0], "require")) {
                int a, b;
                if (nt != 3 || strcmp(tok[1], "warden") || !parse_ver(tok[2], &a, &b))
                    rc = fail(err, en, name, ln, "bad directive");
                else if (!ver_ge(VDPC_GRAMMAR_MAJOR, VDPC_GRAMMAR_MINOR, a, b))
                    rc = fail(err, en, name, ln, "policy requires a newer Warden");
                else if (legacy_name && ver_ge(a, b, 1, 24))
                    rc = fail(err, en, name, ln, "require warden after a host name it would change");
                else if (ver_ge(a, b, req_maj, req_min)) { req_maj = a; req_min = b; }
            } else if (!strcmp(tok[0], "label")) {
                /* v1.46 step 1: label NAME [open] */
                size_t l = nt >= 2 ? strlen(tok[1]) : 0;
                int ok = l >= 1 && l <= 32 && tok[1][0] >= 'a' && tok[1][0] <= 'z';
                for (size_t q = 1; ok && q < l; q++)
                    ok = (tok[1][q] >= 'a' && tok[1][q] <= 'z') || (tok[1][q] >= '0' && tok[1][q] <= '9') || tok[1][q] == '_';
                if (!ver_ge(req_maj, req_min, 1, 46)) rc = fail(err, en, name, ln, "label before 1.46");
                else if ((nt != 2 && nt != 3) || (nt == 3 && strcmp(tok[2], "open")) || !ok)
                    rc = fail(err, en, name, ln, "bad label");
                else if (label_named(p, tok[1], l) >= 0) rc = fail(err, en, name, ln, "label twice");
                else if (p->nlabels == 64) rc = fail(err, en, name, ln, "more than 64 labels");
                else {
                    memcpy(p->labels[p->nlabels].name, tok[1], l + 1);
                    p->labels[p->nlabels].open = nt == 3;
                    p->labels[p->nlabels].line = ln;
                    if (nt == 2) p->sticky |= (uint64_t)1 << p->nlabels;
                    p->nlabels++;
                }
            } else if (!strcmp(tok[0], "proxy")) {
                /* v1.26: proxy on | proxy ports P... (inspect: v1.26.1) */
                if (!ver_ge(req_maj, req_min, 1, 26))
                    rc = fail(err, en, name, ln, "proxy before require warden 1.26");
                else if (nt == 2 && (!strcmp(tok[1], "on") || !strcmp(tok[1], "inspect"))) {
                    /* v1.26.1: proxy inspect, inspecting mode, never with proxy on */
                    if (p->proxy) rc = fail(err, en, name, ln, "proxy mode given twice");
                    p->proxy = 1;
                    p->proxy_inspect = tok[1][0] == 'i';
                } else if (nt == 4 && !strcmp(tok[1], "passthrough") && !strcmp(tok[2], "host")) {
                    /* v1.26.1: proxy passthrough host NAME, a name without a port */
                    const char *why = "";
                    size_t hl = strlen(tok[3]);
                    if (memchr(tok[3], ':', hl) || host_name_form(tok[3], hl, &why) != 1 || hl > 253)
                        rc = fail(err, en, name, ln, "bad passthrough host");
                    for (size_t q = 0; rc == 0 && q < p->proxy_npass; q++)
                        if (!strcmp(p->proxy_pass[q], tok[3])) rc = fail(err, en, name, ln, "passthrough host twice");
                    if (rc == 0 && p->proxy_npass == 64) rc = fail(err, en, name, ln, "more than 64 passthrough hosts");
                    if (rc == 0) memcpy(p->proxy_pass[p->proxy_npass++], tok[3], hl + 1);
                } else if (nt >= 3 && !strcmp(tok[1], "ports") && !p->proxy_nports && nt - 2 <= 16) {
                    for (int k = 2; k < nt && rc == 0; k++) {
                        const char *d = tok[k];
                        size_t dl = strlen(d);
                        unsigned long x = 0;
                        if (dl == 0 || dl > 5 || d[0] == '0') rc = fail(err, en, name, ln, "bad port");
                        for (size_t q = 0; rc == 0 && q < dl; q++) {
                            if (d[q] < '0' || d[q] > '9') rc = fail(err, en, name, ln, "bad port");
                            x = x * 10 + (unsigned long)(d[q] - '0');
                        }
                        if (rc == 0 && x > 65535) rc = fail(err, en, name, ln, "bad port");
                        for (size_t q = 0; rc == 0 && q < p->proxy_nports; q++)
                            if (p->proxy_ports[q] == x) rc = fail(err, en, name, ln, "port twice");
                        if (rc == 0) p->proxy_ports[p->proxy_nports++] = (unsigned)x;
                    }
                } else if (nt == 3 && !strcmp(tok[1], "upstream") && !p->proxy_up_port) {
                    /* v1.26 section 5: proxy upstream http://HOST:PORT */
                    if (up_parse(tok[2], p->proxy_up_host, &p->proxy_up_port) < 0) {
                        p->proxy_up_port = 0;
                        rc = fail(err, en, name, ln, "bad proxy upstream");
                    }
                } else
                    rc = fail(err, en, name, ln, "bad proxy directive");
            } else if (!strcmp(tok[0], "on") && nt >= 2 && (!strcmp(tok[1], "unknown") || !strcmp(tok[1], "outside_plan"))) {
                /* v1.42 step 5: on unknown deny | on unknown defer escalate [timeout=] [scope=] [approvers=];
                 * v1.42 step 5b: on outside_plan deny | on outside_plan defer [timeout=] [scope=] [approvers=]
                 * (no escalate: a plan extension resolves it) */
                bool op = tok[1][0] == 'o';
                int *line = op ? &p->op_line : &p->unk_line;
                bool *seenl = op ? &op_seen : &unk_seen;
                uint32_t *tmo = op ? &p->op_timeout : &p->unk_timeout;
                int *scope = op ? &p->op_scope : &p->unk_scope;
                char *apv = op ? p->op_approvers : p->unk_approvers;
                char *idp = op ? p->op_idp : p->unk_idp;
                if (!ver_ge(req_maj, req_min, 1, 42)) rc = fail(err, en, name, ln, "on unknown/outside_plan before 1.42");
                else if (*line || *seenl) rc = fail(err, en, name, ln, "on unknown/outside_plan twice");
                else if (nt == 3 && !strcmp(tok[2], "deny")) *seenl = true;
                else if (nt < 3 || strcmp(tok[2], "defer")) rc = fail(err, en, name, ln, "bad on unknown/outside_plan");
                else {
                    *seenl = true;
                    int seen = 0;
                    bool esc = false;
                    *scope = 1;
                    for (int i = 3; rc == 0 && i < nt; i++) {
                        const char *o = tok[i], *v = strchr(o, '=');
                        int k = !strncmp(o, "approvers=", 10) ? 2 : !strncmp(o, "timeout=", 8) ? 4
                              : !strncmp(o, "scope=", 6) ? 8 : !strcmp(o, "escalate") ? 64
                              : !strncmp(o, "max_count=", 10) ? 128 : !strcmp(o, "single_use") ? 256 : 0;
                        if (!k || (seen & k)) { rc = fail(err, en, name, ln, "bad on unknown/outside_plan option"); break; }
                        seen |= k;
                        if (k == 64) { esc = true; continue; }
                        /* v1.51 step 1: a cap, on the `on unknown` line only (an outside_plan call
                         * is resolved by a plan extension, not a grant) */
                        if (k == 256) { if (op) rc = fail(err, en, name, ln, "single_use on an on outside_plan line"); else p->unk_single_use = 1; continue; }
                        if (k == 128) {
                            if (op) rc = fail(err, en, name, ln, "max_count= on an on outside_plan line");
                            else if (cap_value(v + 1, &p->unk_max_count) < 0) rc = fail(err, en, name, ln, "bad max_count=");
                            continue;
                        }
                        v++;
                        size_t vl = strlen(v);
                        if (k == 2) {
                            (void)vl;
                            if (apv_split(v, apv, idp) < 0) rc = fail(err, en, name, ln, "bad approvers=");
                            else if (idp[0] && !ver_ge(req_maj, req_min, 1, 47))
                                rc = fail(err, en, name, ln, "approvers=idp: before 1.47");
                        } else if (k == 4) {
                            uint32_t x = 0;
                            bool ok = vl >= 1 && vl <= 4 && v[0] != '0';
                            for (size_t j = 0; ok && j < vl; j++) { ok = isdigit((unsigned char)v[j]); x = x * 10 + (uint32_t)(v[j] - '0'); }
                            if (!ok || x < 1 || x > 3600) rc = fail(err, en, name, ln, "bad timeout=");
                            else *tmo = x;
                        } else {
                            if (strcmp(v, "thread") && strcmp(v, "run")) rc = fail(err, en, name, ln, "bad scope=");
                            else *scope = v[0] == 'r';
                        }
                    }
                    if (rc == 0 && !op && !esc) rc = fail(err, en, name, ln, "on unknown defer without escalate");
                    if (rc == 0 && (seen & 128) && (seen & 256)) rc = fail(err, en, name, ln, "max_count= with single_use");
                    if (rc == 0 && p->unk_single_use) p->unk_max_count = 1;
                    if (rc == 0 && !op && p->unk_max_count && !ver_ge(req_maj, req_min, 1, 51))
                        rc = fail(err, en, name, ln, "max_count= or single_use before 1.51");
                    if (rc == 0 && op && esc) rc = fail(err, en, name, ln, "escalate on on outside_plan");
                    if (rc == 0) *line = ln;
                }
            } else if (!strcmp(tok[0], "approver")) {
                /* v1.42 step 6: approver key=HEX group=GROUP [name=NAME], each once, any order */
                int seen = 0;
                char key[195] = "", grp[33] = "", nm[33] = "";
                if (!ver_ge(req_maj, req_min, 1, 42)) rc = fail(err, en, name, ln, "approver before 1.42");
                for (int i = 1; rc == 0 && i < nt; i++) {
                    const char *o = tok[i];
                    int k = !strncmp(o, "key=", 4) ? 1 : !strncmp(o, "group=", 6) ? 2 : !strncmp(o, "name=", 5) ? 4 : 0;
                    if (!k || (seen & k)) { rc = fail(err, en, name, ln, "bad approver option"); break; }
                    seen |= k;
                    const char *v = strchr(o, '=') + 1;
                    size_t vl = strlen(v);
                    bool ok;
                    if (k == 1) {
                        ok = vl == 194 && v[0] == '0' && v[1] == '4';
                        for (size_t j = 0; ok && j < vl; j++) ok = isdigit((unsigned char)v[j]) || (v[j] >= 'a' && v[j] <= 'f');
                        if (ok) memcpy(key, v, vl + 1);
                    } else if (k == 2) {
                        ok = vl >= 1 && vl <= 32 && (islower((unsigned char)v[0]) || v[0] == '_');
                        for (size_t j = 1; ok && j < vl; j++)
                            ok = islower((unsigned char)v[j]) || isdigit((unsigned char)v[j]) || v[j] == '_' ||
                                 v[j] == '-' || (v[j] == '$' && j + 1 == vl);
                        if (ok) memcpy(grp, v, vl + 1);
                    } else {
                        ok = vl >= 1 && vl <= 32;
                        for (size_t j = 0; ok && j < vl; j++)
                            ok = isalnum((unsigned char)v[j]) || v[j] == '.' || v[j] == '_' || v[j] == '-';
                        if (ok) memcpy(nm, v, vl + 1);
                    }
                    if (!ok) rc = fail(err, en, name, ln, "bad approver key=, group= or name=");
                }
                if (rc == 0 && (seen & 3) != 3) rc = fail(err, en, name, ln, "approver without key= and group=");
                for (size_t j = 0; rc == 0 && j < p->napprovers; j++)
                    if (!strcmp(p->approvers[j].key, key)) rc = fail(err, en, name, ln, "the same approver key twice");
                if (rc == 0 && p->napprovers >= 16) rc = fail(err, en, name, ln, "more than 16 approvers");
                if (rc == 0) {
                    memcpy(p->approvers[p->napprovers].key, key, sizeof key);
                    memcpy(p->approvers[p->napprovers].group, grp, sizeof grp);
                    memcpy(p->approvers[p->napprovers].name, nm, sizeof nm);
                    p->approvers[p->napprovers++].line = ln;
                }
            } else if (!strcmp(tok[0], "max_held") || !strcmp(tok[0], "max_pending")) {
                /* v1.42 */
                uint32_t *slot = tok[0][4] == 'h' ? &p->max_held : &p->max_pending, x = 0;
                size_t vl = nt == 2 ? strlen(tok[1]) : 0;
                bool ok = vl >= 1 && vl <= 4 && tok[1][0] != '0';
                for (size_t i = 0; ok && i < vl; i++) { ok = isdigit((unsigned char)tok[1][i]); x = x * 10 + (uint32_t)(tok[1][i] - '0'); }
                if (!ver_ge(req_maj, req_min, 1, 42)) rc = fail(err, en, name, ln, "max_held/max_pending before 1.42");
                else if (!ok || x < 1 || x > 1024) rc = fail(err, en, name, ln, "bad max_held/max_pending");
                else if (*slot) rc = fail(err, en, name, ln, "max_held/max_pending twice");
                else *slot = x;
            } else if (!strcmp(tok[0], "trust")) {
                /* v1.28.1 */
                if (!ver_ge(req_maj, req_min, 1, 28))
                    rc = fail(err, en, name, ln, "trust before require warden 1.28");
                else
                    rc = parse_trust(name, ln, tok, nt, p, err, en, req_maj, req_min);
            } else if (!strcmp(tok[0], "credential")) {
                /* v1.28 */
                if (!ver_ge(req_maj, req_min, 1, 28))
                    rc = fail(err, en, name, ln, "credential before require warden 1.28");
                else
                    rc = parse_credential(name, ln, tok, nt, p, err, en, req_maj, req_min);
            } else if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "chatgpt")) {
                /* v1.57 step 1: hook chatgpt issuer=URL base=URL [clients=LIST]
                 * [user-header=NAME], in that order */
                int k = 4;
                const char *cl = NULL, *uh = NULL;
                if (nt > k && !strncmp(tok[k], "clients=", 8)) cl = tok[k++] + 8;
                if (nt > k && !strncmp(tok[k], "user-header=", 12)) uh = tok[k++] + 12;
                int ok = nt >= 4 && k == nt && !strncmp(tok[2], "issuer=", 7) && !strncmp(tok[3], "base=", 5) &&
                         hk_url(tok[2] + 7, 0) && hk_url(tok[3] + 5, 1) && (!cl || hk_clients(cl)) &&
                         (!uh || hk_header(uh));
                if (!ver_ge(req_maj, req_min, 1, 57)) rc = fail(err, en, name, ln, "hook chatgpt before 1.57");
                else if (p->hook_line) rc = fail(err, en, name, ln, "hook twice");
                else if (!ok) rc = fail(err, en, name, ln, "bad hook chatgpt");
                else {
                    snprintf(p->hook_issuer, sizeof p->hook_issuer, "%s", tok[2] + 7);
                    snprintf(p->hook_base, sizeof p->hook_base, "%s", tok[3] + 5);
                    snprintf(p->hook_clients, sizeof p->hook_clients, "%s", cl ? cl : "");
                    snprintf(p->hook_user_header, sizeof p->hook_user_header, "%s", uh ? uh : "");
                    p->hook_chatgpt = 1;
                    p->hook_line = ln;
                }
            } else if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "gemini")) {
                /* v1.58 step 1: hook gemini issuer=URL base=URL [audience=AUD]
                 * clients=LIST [user-header=NAME], in that order */
                int k = 4;
                const char *au = NULL, *cl = NULL, *uh = NULL;
                if (nt > k && !strncmp(tok[k], "audience=", 9)) au = tok[k++] + 9;
                if (nt > k && !strncmp(tok[k], "clients=", 8)) cl = tok[k++] + 8;
                if (nt > k && !strncmp(tok[k], "user-header=", 12)) uh = tok[k++] + 12;
                int ok = nt >= 5 && k == nt && cl && !strncmp(tok[2], "issuer=", 7) && !strncmp(tok[3], "base=", 5) &&
                         hk_url(tok[2] + 7, 0) && hk_url(tok[3] + 5, 1) && (!au || hk_audience(au)) &&
                         hk_clients(cl) && (!uh || hk_header(uh));
                if (!ver_ge(req_maj, req_min, 1, 58)) rc = fail(err, en, name, ln, "hook gemini before 1.58");
                else if (p->hook_line) rc = fail(err, en, name, ln, "hook twice");
                else if (!ok) rc = fail(err, en, name, ln, "bad hook gemini");
                else {
                    snprintf(p->hook_issuer, sizeof p->hook_issuer, "%s", tok[2] + 7);
                    snprintf(p->hook_base, sizeof p->hook_base, "%s", tok[3] + 5);
                    snprintf(p->hook_aud, sizeof p->hook_aud, "%s", au ? au : "");
                    snprintf(p->hook_clients, sizeof p->hook_clients, "%s", cl);
                    snprintf(p->hook_user_header, sizeof p->hook_user_header, "%s", uh ? uh : "");
                    p->hook_gemini = 1;
                    p->hook_line = ln;
                }
            } else if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "agent-gateway")) {
                /* v1.60 step 1: hook agent-gateway gateway=NAME */
                if (!ver_ge(req_maj, req_min, 1, 60)) rc = fail(err, en, name, ln, "hook agent-gateway before 1.60");
                else if (p->hook_line) rc = fail(err, en, name, ln, "hook twice");
                else if (nt != 3 || strncmp(tok[2], "gateway=", 8) || !hk_gateway(tok[2] + 8))
                    rc = fail(err, en, name, ln, "bad hook agent-gateway");
                else {
                    snprintf(p->hook_gateway, sizeof p->hook_gateway, "%s", tok[2] + 8);
                    p->hook_agw = 1;
                    p->hook_line = ln;
                }
            } else if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "copilot")) {
                /* v1.56 step 1: hook copilot tenant=UUID app=UUID audience=AUD
                 * [environments=LIST] [agents=LIST], in that order */
                int k = 5;
                const char *ev = NULL, *ag = NULL;
                if (nt > k && !strncmp(tok[k], "environments=", 13)) ev = tok[k++] + 13;
                if (nt > k && !strncmp(tok[k], "agents=", 7)) ag = tok[k++] + 7;
                int ok = nt >= 5 && k == nt && !strncmp(tok[2], "tenant=", 7) && !strncmp(tok[3], "app=", 4) &&
                         !strncmp(tok[4], "audience=", 9) && hk_uuid(tok[2] + 7) && hk_uuid(tok[3] + 4) &&
                         (hk_uuid(tok[4] + 9) || hk_https(tok[4] + 9)) && (!ev || hk_ids(ev)) && (!ag || hk_ids(ag));
                if (!ver_ge(req_maj, req_min, 1, 56)) rc = fail(err, en, name, ln, "hook copilot before 1.56");
                else if (p->hook_line) rc = fail(err, en, name, ln, "hook twice");
                else if (!ok) rc = fail(err, en, name, ln, "bad hook copilot");
                else {
                    memcpy(p->hook_tenant, tok[2] + 7, 37);
                    memcpy(p->hook_app, tok[3] + 4, 37);
                    snprintf(p->hook_aud, sizeof p->hook_aud, "%s", tok[4] + 9);
                    snprintf(p->hook_envs, sizeof p->hook_envs, "%s", ev ? ev : "");
                    snprintf(p->hook_agents, sizeof p->hook_agents, "%s", ag ? ag : "");
                    p->hook_copilot = 1;
                    p->hook_line = ln;
                }
            } else if (!strcmp(tok[0], "hook")) {
                /* v1.55 step 1: hook claude tenant=UUID, a lowercase 8-4-4-4-12 UUID */
                const char *u = nt == 3 && !strncmp(tok[2], "tenant=", 7) ? tok[2] + 7 : "";
                int ok = nt == 3 && !strcmp(tok[1], "claude") && hk_uuid(u);
                if (!ver_ge(req_maj, req_min, 1, 55)) rc = fail(err, en, name, ln, "hook before 1.55");
                else if (!ok) rc = fail(err, en, name, ln, "bad hook");
                else if (p->hook_line) rc = fail(err, en, name, ln, "hook twice");
                else { memcpy(p->hook_tenant, u, 37); p->hook_line = ln; }
            } else if (!strcmp(tok[0], "mcp") && nt >= 2 && !strcmp(tok[1], "gateway")) {
                /* v1.43: mcp gateway URL (https, a host name) */
                char cu[4096], gh[254];
                unsigned gp = 0;
                if (!ver_ge(req_maj, req_min, 1, 43)) rc = fail(err, en, name, ln, "mcp gateway before 1.43");
                else if (nt != 3 || mcp_canon(tok[2], 1, cu, sizeof cu, gh, &gp) < 0)
                    rc = fail(err, en, name, ln, "bad mcp gateway");
                for (size_t g = 0; rc == 0 && g < p->ngw; g++)
                    if (!strcmp(p->gw_url[g], cu) || (!strcmp(p->gw_host[g], gh) && p->gw_port[g] != gp))
                        rc = fail(err, en, name, ln, "mcp gateway twice, or a host's gateways on two ports");
                if (rc == 0 && p->ngw == 16) rc = fail(err, en, name, ln, "more than 16 mcp gateways");
                if (rc == 0) {
                    memcpy(p->gw_url[p->ngw], cu, strlen(cu) + 1);
                    memcpy(p->gw_host[p->ngw], gh, strlen(gh) + 1);
                    p->gw_port[p->ngw] = gp;
                    p->gw_line[p->ngw++] = ln;
                }
            } else if (!strcmp(tok[0], "mcp")) {
                /* v1.31: mcp server NAME exec PATH [sha256=HEX] */
                if (p->n == VDPC_MAX_RULES) rc = fail(err, en, name, ln, "more than 512 rules");
                else {
                    rc = parse_mcp_server(name, ln, tok, nt, req_maj, req_min, &p->rules[p->n], err, en);
                    p->n++;
                    if (rc == 0) rc = subj_register(p, p->n - 1, true, err, en, name, ln);
                }
            } else if (nt < 3) {
                rc = fail(err, en, name, ln, "bad rule");
            } else if (p->n == VDPC_MAX_RULES) {
                rc = fail(err, en, name, ln, "more than 512 rules");
            } else {
                rc = parse_rule(name, ln, tok, nt, req_maj, req_min, &legacy_name, &glob_total,
                                &p->rules[p->n], err, en, p);
                p->n++;                       /* counted either way: freed below */
                /* v1.31: a confined sub-agent is registered; an unconfined one may not share a confined name */
                if (rc == 0 && p->rules[p->n - 1].confined)
                    rc = subj_register(p, p->n - 1, false, err, en, name, ln);
                else if (rc == 0 && p->rules[p->n - 1].subagent[0] && subj_named(p, p->rules[p->n - 1].subagent))
                    rc = fail(err, en, name, ln, "a confined name used by an unconfined sub-agent");
            }
        }
        free(heap);
        if (rc < 0) { vdpc_free(p); return -1; }
    }
    /* v1.47 step 1: an idp: group needs an approver issuer; an approver
     * issuer never shares a user-token issuer's audience */
    {
        int bad = 0;
        for (size_t i = 0; i < p->n && !bad; i++) if (p->rules[i].su_idp[0] && !p->napv_issuers) bad = p->rules[i].line;
        if (!bad && (p->unk_idp[0] || p->op_idp[0]) && !p->napv_issuers) bad = p->unk_idp[0] ? p->unk_line : p->op_line;
        if (bad) { vdpc_free(p); return fail(err, en, name, bad, "approvers=idp: without trust approver-issuer"); }
        for (size_t a = 0; a < p->napv_issuers; a++)
            for (size_t k = 0; k < p->nissuers; k++)
                if (!strcmp(p->apv_issuers[a].iss, p->issuers[k].iss) && !strcmp(p->apv_issuers[a].aud, p->issuers[k].aud)) {
                    int l = p->apv_issuers[a].line;
                    vdpc_free(p);
                    return fail(err, en, name, l, "approver issuer with a user-token audience");
                }
    }
    if (p->proxy_nports && !p->proxy) {
        vdpc_free(p);
        return fail(err, en, name, ln, "proxy ports without proxy on");
    }
    if (p->proxy_up_port && !p->proxy) {
        vdpc_free(p);
        return fail(err, en, name, ln, "proxy upstream without proxy on");
    }
    /* v1.26.1: passthrough hosts and request rules need inspecting mode;
     * request rules only on proxied ports, and never on a passthrough host */
    if (p->proxy_npass && !p->proxy_inspect) {
        vdpc_free(p);
        return fail(err, en, name, ln, "proxy passthrough without proxy inspect");
    }
    /* v1.57 step 1: a chatgpt policy's gateways are the Warden's, with no
     * agent and no proxy; it needs one at least (v1.58 step 1: a gemini one's too) */
    const int fwd = p->hook_chatgpt || p->hook_gemini;
    if (fwd && !p->ngw) {
        int l = p->hook_line;
        const char *no = p->hook_gemini ? "hook gemini without an mcp gateway" : "hook chatgpt without an mcp gateway";
        vdpc_free(p);
        return fail(err, en, name, l, no);
    }
    /* v1.60 step 1: an agent-gateway policy's gateways are the servers its
     * calls are for: one at least, on port 443; no credential, drop or set */
    if (p->hook_agw) {
        int l = p->ngw ? 0 : p->hook_line;
        const char *no = "hook agent-gateway without an mcp gateway";
        if (!l && p->ncreds) { l = p->creds[0].line; no = "a credential under hook agent-gateway"; }
        for (size_t g = 0; !l && g < p->ngw; g++)
            if (p->gw_port[g] != 443) { l = p->gw_line[g]; no = "hook agent-gateway with a gateway not on port 443"; }
        for (size_t i = 0; !l && i < p->n; i++)
            for (int k = 0; !l && p->rules[i].args && k < p->rules[i].args->n; k++)
                if (p->rules[i].args->a[k].op == VDPC_ARG_DROP || p->rules[i].args->a[k].op == VDPC_ARG_SET) {
                    l = p->rules[i].line;
                    no = "drop or set under hook agent-gateway";
                }
        if (l) {
            vdpc_free(p);
            return fail(err, en, name, l, no);
        }
    }
    /* v1.43: a gateway needs the proxy, port 80 proxied, and a host that is not passthrough */
    for (size_t g = 0; !fwd && !p->hook_agw && g < p->ngw; g++) {
        bool p80 = p->proxy_nports == 0, pgw = p->proxy_nports == 0 && p->gw_port[g] == 443;
        for (size_t q = 0; q < p->proxy_nports; q++) {
            p80 = p80 || p->proxy_ports[q] == 80;
            pgw = pgw || p->proxy_ports[q] == p->gw_port[g];
        }
        bool pass = false;
        for (size_t q = 0; q < p->proxy_npass; q++) pass = pass || !strcmp(p->proxy_pass[q], p->gw_host[g]);
        if (!p->proxy || !p80 || !pgw || pass) {
            int l = p->gw_line[g];
            vdpc_free(p);
            return fail(err, en, name, l, "mcp gateway needs the proxy, ports 80 and its own proxied, and a host not passthrough");
        }
    }
    for (size_t i = 0; i < p->n; i++) {
        const vdpc_rule_t *r = &p->rules[i];
        if (r->kind != VDPC_REQUEST && r->kind != VDPC_MCP) continue;      /* v1.31: mcp rules too */
        /* v1.43: an mcp rule on a gateway's URL is read by the gateway */
        bool via_gw = false;
        for (size_t g = 0; r->kind == VDPC_MCP && g < p->ngw; g++) {
            size_t ul = strlen(p->gw_url[g]);
            if (r->clen > ul && !strncmp(r->c, p->gw_url[g], ul) && r->c[ul] == '#') via_gw = true;
        }
        /* v1.55 step 1: a hook policy's mcp rules are read from its frames */
        if (via_gw || (p->hook_line && r->kind == VDPC_MCP)) continue;
        int bad = !p->proxy_inspect;
        bool on = false;
        if (p->proxy_nports == 0) on = r->rport == 80 || r->rport == 443;
        for (size_t q = 0; q < p->proxy_nports; q++) on = on || p->proxy_ports[q] == r->rport;
        if (!on) bad = 1;
        for (size_t q = 0; q < p->proxy_npass; q++) {
            const char *h = p->proxy_pass[q];
            size_t hn = strlen(h), sn = strlen(r->rhost);
            if (r->rwild ? (hn > sn && h[hn - sn - 1] == '.' && memcmp(h + hn - sn, r->rhost, sn) == 0)
                         : strcmp(h, r->rhost) == 0)
                bad = 1;
        }
        if (bad) {
            int l = r->line;
            vdpc_free(p);
            return fail(err, en, name, l, "request rule not allowed here (needs proxy inspect, a proxied "
                        "port, and a host that is not passthrough)");
        }
    }
    /* v1.27: launches after the first are decided only after require warden 1.27 */
    p->launches = ver_ge(req_maj, req_min, 1, 27);
    /* v1.29: files are opened with the agent's credentials after require warden 1.29 */
    p->open_as_agent = ver_ge(req_maj, req_min, 1, 29);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Matchers                                                                  */
/* ------------------------------------------------------------------------ */

/* Does glob token t consume byte b (for the one-byte and stretch tokens)? */
static bool tok_takes(const gtok_t *t, unsigned char b) {
    switch (t->type) {
        case G_LIT:   return b == t->byte;
        case G_SET:   return set_has(t->set, b);
        case G_STAR:  return b != '/';
        case G_DSTAR: return true;
        default:      return true;          /* G_SEGS: any byte inside */
    }
}

static bool is_stretch(int type) { return type == G_STAR || type == G_DSTAR || type == G_SEGS; }

/* Row dynamic programming. at[j]: tokens [0, j) match s[0, i). inside[j]:
 * token j is a SEGS that has taken at least one byte of s[.., i) and not yet
 * ended. Each new row is computed from the previous one in a single pass
 * (v1.16: no per-byte clearing or copying, so many short globs cost no more
 * per token than one long one); the two rows are then swapped. */
#define MAXG (VDPC_MAX_S + 3)
static bool glob_match(const gtok_t *g, size_t n, const char *s, size_t sl) {
    static __thread bool row_a[MAXG], row_b[MAXG], seg_a[MAXG], seg_b[MAXG];
    if (n + 1 > MAXG) return false;
    bool *at = row_a, *nat = row_b, *inside = seg_a, *ninside = seg_b;
    at[0] = true;
    inside[0] = false;
    for (size_t j = 0; j < n; j++) {
        at[j + 1] = at[j] && is_stretch(g[j].type);                   /* empty stretch */
        inside[j + 1] = false;
    }
    for (size_t i = 0; i < sl; i++) {
        unsigned char b = (unsigned char)s[i];
        bool any = false;
        nat[0] = false;                       /* no token prefix matches a nonempty string emptily */
        for (size_t j = 0; j < n; j++) {
            const gtok_t *t = &g[j];
            bool v, in = false;               /* v: nat[j + 1]; in: ninside[j] */
            if (t->type == G_LIT || t->type == G_SET) {
                v = at[j] && tok_takes(t, b);
            } else if (t->type == G_STAR || t->type == G_DSTAR) {
                v = at[j + 1] && tok_takes(t, b);                     /* the stretch grows */
            } else {                                                  /* G_SEGS */
                in = at[j] || inside[j];
                v = in && b == '/';
            }
            if (nat[j] && is_stretch(t->type)) v = true;              /* empty stretch */
            nat[j + 1] = v;
            ninside[j] = in;
            any = any || v || in;
        }
        ninside[n] = false;
        bool *tmp = at; at = nat; nat = tmp;
        tmp = inside; inside = ninside; ninside = tmp;
        if (!any) return false;
    }
    return at[n];
}

/* v1.21: a dotted-quad IPv4 address (four decimal parts, 1-3 digits, <= 255,
 * no leading zero), written independently of smt_decide.c. */
static bool ipv4_quad(const char *c, size_t n) {
    size_t i = 0;
    int parts = 0;
    while (parts < 4) {
        size_t st = i;
        unsigned v = 0;
        while (i < n && c[i] >= '0' && c[i] <= '9') {
            if (i - st == 3) return false;
            v = v * 10 + (unsigned)(c[i] - '0');
            i++;
        }
        if (i == st || v > 255 || (c[st] == '0' && i - st > 1)) return false;
        parts++;
        if (parts < 4) {
            if (i >= n || c[i] != '.') return false;
            i++;
        }
    }
    return i == n;
}

static bool str_holds(const vdpc_rule_t *r, const char *s, size_t sl) {
    const char *c = r->c;
    size_t cl = r->clen;
    switch (r->match) {
        case M_PREFIX: return sl >= cl && memcmp(s, c, cl) == 0;
        case M_EXACT:  return sl == cl && memcmp(s, c, cl) == 0;
        case M_SUFFIX: return sl >= cl && memcmp(s + sl - cl, c, cl) == 0;
        case M_CONTAINS:
            /* memmem (libc, linear time): a byte-by-byte search is quadratic
             * in the worst case, and 256 such rules on a 4,095-byte path would
             * dominate the cost of an open. */
            return memmem(s, sl, c, cl) != NULL;
        case M_HOST:
            /* v1.21: a constant with no port matches every port: a dotted-quad
             * IPv4 address, a bracketed IPv6 address ("[::1]"), or (v1.24) a
             * host name; decided at load (r->portless). Any other constant
             * matches only itself (so `allow host unix` does not match
             * unix:<path>). */
            if (sl == cl && memcmp(s, c, cl) == 0) return true;
            if (!r->portless) return false;
            return sl > cl && memcmp(s, c, cl) == 0 && s[cl] == ':';
        case M_GLOB:
            if (r->qmode) {                   /* v1.26.1 review: a request rule without a query */
                const char *q = memchr(s, '?', sl);
                if (q && r->qmode == 1) return false;
                if (q) sl = (size_t)(q - s);
            }
            if (sl < r->minlen || (r->fixed && sl != r->minlen)) return false;
            for (size_t k = 0; k < r->npre; k++)
                if ((unsigned char)s[k] != r->g[k].byte) return false;
            for (size_t k = 0; k < r->nsuf; k++)
                if ((unsigned char)s[sl - 1 - k] != r->g[r->ng - 1 - k].byte) return false;
            return glob_match(r->g, r->ng, s, sl);
    }
    return false;
}

static bool flag_holds(const vdpc_rule_t *r, uint32_t f) { return ((f & r->mask) == r->value) != r->neg; }

/* ------------------------------------------------------------------------ */
/* v1.48 step 1: an mcp rule on an object that carries a call's arguments    */
/* (D4: "<URL>#tools/call#<name>#<segments>+N", smt_decide.h)                */
/* ------------------------------------------------------------------------ */

/* The object's base: its bytes before the third '#', or all of it */
static size_t obj_base(const char *s, size_t sl) {
    int seen = 0;
    for (size_t i = 0; i < sl; i++)
        if (s[i] == '#' && ++seen == 3) return i;
    return sl;
}

/* A segment's part, %XX-decoded (uppercase hex; bytes left as they are are
 * 0x21 to 0x7e, none of % & # = ? +). The length, or -1. */
static int a_unesc(const char *a, size_t al, char *out, size_t outn) {
    size_t o = 0;
    for (size_t i = 0; i < al; i++) {
        unsigned char c = (unsigned char)a[i];
        if (c == '%') {
            if (i + 2 >= al) return -1;
            char h1 = a[i + 1], h2 = a[i + 2];
            if (!(isdigit((unsigned char)h1) || (h1 >= 'A' && h1 <= 'F')) ||
                !(isdigit((unsigned char)h2) || (h2 >= 'A' && h2 <= 'F'))) return -1;
            c = (unsigned char)(hexd(h1) * 16 + hexd(h2));
            i += 2;
        } else if (c < 0x21 || c > 0x7e || strchr("%&#=?+", c)) return -1;
        if (o + 1 >= outn) return -1;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return (int)o;
}

/* A JSON string in canonical form (D4), decoded into out (when out is not
 * NULL): raw bytes are valid UTF-8, none below 0x20, no '"' or '\' but
 * escaped; the escapes are \" \\ \b \f \n \r \t, and \u00xx (lowercase hex)
 * for the other bytes below 0x20. The decoded length, or -1. */
static int a_canon_str(const char *v, size_t vl, char *out, size_t outn) {
    if (vl < 2 || v[0] != '"' || v[vl - 1] != '"') return -1;
    size_t o = 0, end = vl - 1;
    for (size_t i = 1; i < end;) {
        unsigned char c = (unsigned char)v[i], b[4];
        size_t take = 1, nb = 1;
        if (c == '\\') {
            if (i + 1 >= end) return -1;
            char e = v[i + 1];
            take = 2;
            if (e == '"' || e == '\\') b[0] = (unsigned char)e;
            else if (e == 'b') b[0] = 8;
            else if (e == 'f') b[0] = 12;
            else if (e == 'n') b[0] = 10;
            else if (e == 'r') b[0] = 13;
            else if (e == 't') b[0] = 9;
            else if (e == 'u') {
                if (i + 5 >= end || v[i + 2] != '0' || v[i + 3] != '0') return -1;
                char h1 = v[i + 4], h2 = v[i + 5];
                if (!(isdigit((unsigned char)h1) || (h1 >= 'a' && h1 <= 'f')) ||
                    !(isdigit((unsigned char)h2) || (h2 >= 'a' && h2 <= 'f'))) return -1;
                int x = hexd(h1) * 16 + hexd(h2);
                if (x >= 0x20 || x == 8 || x == 9 || x == 10 || x == 12 || x == 13) return -1;
                b[0] = (unsigned char)x;
                take = 6;
            } else return -1;
        } else if (c < 0x20 || c == '"') return -1;
        else if (c < 0x80) b[0] = c;
        else {
            /* UTF-8: the lead byte and its continuations, no overlong form,
             * no surrogate, nothing beyond U+10FFFF */
            unsigned char lo = 0x80, hi = 0xbf;
            if (c >= 0xc2 && c <= 0xdf) nb = 2;
            else if (c >= 0xe0 && c <= 0xef) { nb = 3; if (c == 0xe0) lo = 0xa0; if (c == 0xed) hi = 0x9f; }
            else if (c >= 0xf0 && c <= 0xf4) { nb = 4; if (c == 0xf0) lo = 0x90; if (c == 0xf4) hi = 0x8f; }
            else return -1;
            if (i + nb > end) return -1;
            for (size_t k = 1; k < nb; k++) {
                unsigned char d = (unsigned char)v[i + k];
                if (d < (k == 1 ? lo : 0x80) || d > (k == 1 ? hi : 0xbf)) return -1;
            }
            memcpy(b, v + i, nb);
            take = nb;
        }
        if (out) {
            if (o + nb >= outn) return -1;
            memcpy(out + o, b, nb);
        }
        o += nb;
        i += take;
    }
    if (out) out[o] = '\0';
    return (int)o;
}

/* Is v (vl bytes) a JSON scalar in canonical form (D4)? */
static bool a_canonical(const char *v, size_t vl) {
    if ((vl == 4 && (!memcmp(v, "true", 4) || !memcmp(v, "null", 4))) || (vl == 5 && !memcmp(v, "false", 5)))
        return true;
    if (vl && v[0] == '"') return a_canon_str(v, vl, NULL, 0) >= 0;
    char c[80];
    int n = a_num_canon(v, vl, c, sizeof c);
    return n >= 0 && (size_t)n == vl && !memcmp(c, v, vl);
}

/* does matcher g hold on a segment: state 0 absent, 1 present (not
 * written), 2 the value v (canonical, vl bytes)? */
static bool a_holds(const vdpc_arg_t *g, int state, const char *v, size_t vl) {
    if (g->op == VDPC_ARG_DROP || g->op == VDPC_ARG_SET || g->op == VDPC_ARG_BIND) return true;
    if (g->op == VDPC_ARG_ABSENT) return state == 0;
    if (state != 2) return false;
    if (g->op == VDPC_ARG_EQ || g->op == VDPC_ARG_IN) {
        for (int k = 0; k < g->nval; k++)
            if (strlen(g->val[k]) == vl && !memcmp(g->val[k], v, vl)) return true;
        return false;
    }
    if (g->op == VDPC_ARG_RANGE) {
        /* a canonical integer: "0" or -?[1-9][0-9]* (a_range_int, and "-0" is not canonical) */
        long long x;
        if (vl == 0 || (v[0] == '-' && (vl < 2 || v[1] == '0'))) return false;
        return a_range_int(v, vl, &x) && x >= g->lo && x <= g->hi;
    }
    if (vl == 0 || v[0] != '"') return false;
    char *d = malloc(vl + 1);
    if (!d) return false;
    int dl = a_canon_str(v, vl, d, vl + 1);
    bool ok = false;
    if (dl >= 0 && g->op == VDPC_ARG_PREFIX) {
        size_t pl = strlen(g->val[0]);
        ok = (size_t)dl >= pl && !memcmp(d, g->val[0], pl);
    } else if (dl >= 0 && g->op == VDPC_ARG_GLOB)
        ok = glob_match(g->g, g->ng, d, (size_t)dl);
    free(d);
    return ok;
}

/* v1.54 (docs/security/v1.54-arg-compare.md, D3): an RFC 3339 time, the
 * checker's own reading: YYYY-MM-DDTHH:MM:SS, an optional '.' and 1 to 9
 * digits, then Z or an offset +HH:MM / -HH:MM; years 1970 to 9999, a real
 * day, no second 60. *sec: UTC seconds since 1970; *ns: the fraction. */
static bool t_parse(const char *d, size_t n, long long *sec, long *ns) {
    int f[6] = { 0 };
    static const int at[6] = { 0, 5, 8, 11, 14, 17 }, len[6] = { 4, 2, 2, 2, 2, 2 };
    if (n < 20 || d[4] != '-' || d[7] != '-' || d[10] != 'T' || d[13] != ':' || d[16] != ':') return false;
    for (int q = 0; q < 6; q++)
        for (int x = 0; x < len[q]; x++) {
            char c = d[at[q] + x];
            if (c < '0' || c > '9') return false;
            f[q] = f[q] * 10 + (c - '0');
        }
    int y = f[0], mo = f[1], dd = f[2];
    int mdays = mo == 2 ? ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0 ? 29 : 28)
              : (mo == 4 || mo == 6 || mo == 9 || mo == 11) ? 30 : 31;
    if (y < 1970 || mo < 1 || mo > 12 || dd < 1 || dd > mdays || f[3] > 23 || f[4] > 59 || f[5] > 59) return false;
    size_t i = 19;
    long frac = 0;
    int nd = 0;
    if (d[i] == '.') {
        for (i++; i < n && d[i] >= '0' && d[i] <= '9'; i++) {
            if (++nd > 9) return false;
            frac = frac * 10 + (d[i] - '0');
        }
        if (!nd) return false;
        while (nd++ < 9) frac *= 10;
    }
    long long off = 0;
    if (n - i == 1 && d[i] == 'Z') { }
    else if (n - i == 6 && (d[i] == '+' || d[i] == '-') && d[i + 3] == ':' && isdigit((unsigned char)d[i + 1]) &&
             isdigit((unsigned char)d[i + 2]) && isdigit((unsigned char)d[i + 4]) && isdigit((unsigned char)d[i + 5])) {
        int oh = (d[i + 1] - '0') * 10 + (d[i + 2] - '0'), om = (d[i + 4] - '0') * 10 + (d[i + 5] - '0');
        if (oh > 23 || om > 59) return false;
        off = (oh * 60LL + om) * 60 * (d[i] == '-' ? -1 : 1);
    } else return false;
    /* days from 1970-01-01: whole years, then this year's months */
    long long days = 0;
    for (int yy = 1970; yy < y; yy++) days += (yy % 4 == 0 && yy % 100 != 0) || yy % 400 == 0 ? 366 : 365;
    static const int cum[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    days += cum[mo - 1] + (mo > 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) + dd - 1;
    *sec = days * 86400 + f[3] * 3600LL + f[4] * 60LL + f[5] - off;
    *ns = frac;
    return true;
}

/* v1.54 (D9): the same, for the time-parser fuzz target (make fuzz-time) */
bool vdpc_time_parse(const char *d, size_t n, long long *sec, long *ns) {
    return t_parse(d, n, sec, ns);
}

/* a canonical integer (D4): "0" or -?[1-9][0-9]*, below 2^53 */
static bool a_canon_int(const char *v, size_t vl, long long *x) {
    if (vl == 0 || (v[0] == '-' && (vl < 2 || v[1] == '0')) || (v[0] == '0' && vl > 1)) return false;
    return a_range_int(v, vl, x);
}

/* a canonical value as a time: a string whose text is one */
static bool a_time(const char *v, size_t vl, long long *sec, long *ns) {
    if (vl < 2 || v[0] != '"') return false;
    char d[64];
    int dl = vl < sizeof d + 2 ? a_canon_str(v, vl, d, sizeof d) : -1;
    return dl > 0 && t_parse(d, (size_t)dl, sec, ns);
}

/* v1.54 (D2, D3): does comparison or time matcher g hold, its pointer's
 * segment (st, v, vl) and the second's (st2, v2, v2l), or the object's
 * @now (have_now, now)? */
static bool a_cmp_holds(const vdpc_arg_t *g, int st, const char *v, size_t vl, int st2, const char *v2, size_t v2l,
                        bool have_now, long long now) {
    if (st != 2) return false;
    if (g->op == VDPC_ARG_TIME) {
        long long ts;
        long tn;
        if (!have_now || !a_time(v, vl, &ts, &tn)) return false;
        /* t against B = now + off: -1 before, 0 at, 1 after (t = ts + tn ns) */
        long long b1 = now + g->lo, b2 = now + g->hi;
        int c1 = ts < b1 ? -1 : ts > b1 ? 1 : tn ? 1 : 0;
        int c2 = ts < b2 ? -1 : ts > b2 ? 1 : tn ? 1 : 0;
        if (g->tk == 1) return c1 < 0;
        if (g->tk == 2) return c1 > 0;
        return c1 >= 0 && c2 <= 0;
    }
    if (st2 != 2) return false;
    int c;
    long long x, y, xs, ys;
    long xn, yn;
    if (a_canon_int(v, vl, &x) && a_canon_int(v2, v2l, &y)) c = x < y ? -1 : x > y;
    else if (a_time(v, vl, &xs, &xn) && a_time(v2, v2l, &ys, &yn))
        c = xs < ys ? -1 : xs > ys ? 1 : xn < yn ? -1 : xn > yn;
    else if (g->cop <= 2) c = vl == v2l && !memcmp(v, v2, vl) ? 0 : 1;
    else return false;
    switch (g->cop) {
        case 1: return c == 0;
        case 2: return c != 0;
        case 3: return c < 0;
        case 4: return c <= 0;
        case 5: return c > 0;
        case 6: return c >= 0;
    }
    return false;
}

/* the length of a pointer's first token, with its '/' */
static size_t a_head(const char *p) {
    size_t i = 1;
    while (p[i] && p[i] != '/') i++;
    return i;
}

/* D2, D3, D4: do rule A's arguments hold on the arguments part t (after the
 * base's '#')? Its segments come in byte order, each pointer once, then
 * `+N`. Each of A's pointers has a segment, and its matcher holds; with
 * `only`, each segment whose first token is none of A's pointers' is
 * absent, and N is 0. A malformed part holds nothing. */
static bool args_hold(const struct vdpc_args *A, const char *t, size_t tl) {
    char prev[A_PTR + 1] = "", ptr[A_PTR + 1];
    char *val = malloc(tl + 1);
    if (!val) return false;
    bool found[A_MAX] = { false }, ok = true;
    /* v1.54: the values a comparison or a time matcher reads, kept: [k][0]
     * its pointer's, [k][1] the second pointer's; and @now */
    char *cv[A_MAX][2] = { { NULL } };
    int cst[A_MAX][2], cvl[A_MAX][2];
    bool have_now = false;
    long long now = 0;
    for (int k = 0; k < A_MAX; k++) cst[k][0] = cst[k][1] = -1, cvl[k][0] = cvl[k][1] = 0;
    size_t i = 0;
    while (ok) {
        if (i >= tl) { ok = false; break; }
        if (t[i] == '+') {                                    /* the end: +N */
            size_t nd = tl - i - 1;
            if (nd < 1 || nd > 7 || (t[i + 1] == '0' && nd > 1)) { ok = false; break; }
            unsigned long extra = 0;
            for (size_t k = i + 1; k < tl; k++) {
                if (!isdigit((unsigned char)t[k])) { ok = false; break; }
                extra = extra * 10 + (unsigned long)(t[k] - '0');
            }
            if (ok && A->only && extra) ok = false;
            break;
        }
        size_t e = i;
        while (e < tl && t[e] != '&') e++;
        if (e == tl) { ok = false; break; }
        if (e - i > 5 && !memcmp(t + i, "@now=", 5)) {         /* v1.54 (D4): the Warden's clock, last */
            long long x;
            if (have_now || !a_canon_int(t + i + 5, e - i - 5, &x) || x < 0) { ok = false; break; }
            have_now = true;
            now = x;
            memcpy(prev, "@now", 5);
            i = e + 1;
            continue;
        }
        if (have_now) { ok = false; break; }                      /* nothing after @now but +N */
        size_t eq = i;
        while (eq < e && t[eq] != '=') eq++;
        int state;
        size_t pend;
        if (eq < e) { state = 2; pend = eq; }
        else if (e > i && t[e - 1] == '?') { state = 1; pend = e - 1; }
        else { state = 0; pend = e; }
        int vl = 0;
        if (a_unesc(t + i, pend - i, ptr, sizeof ptr) < 0 || !a_ptr_ok(ptr) || (prev[0] && strcmp(prev, ptr) >= 0)) {
            ok = false;
            break;
        }
        if (state == 2) {
            vl = a_unesc(t + eq + 1, e - eq - 1, val, tl + 1);
            if (vl < 1 || !a_canonical(val, (size_t)vl)) { ok = false; break; }
        }
        memcpy(prev, ptr, strlen(ptr) + 1);
        bool named = false;
        size_t h = a_head(ptr);
        for (int k = 0; k < A->n; k++) {
            const vdpc_arg_t *g = &A->a[k];
            if (!strcmp(g->ptr, ptr)) {
                found[k] = true;
                if (g->op != VDPC_ARG_CMP && g->op != VDPC_ARG_TIME && !a_holds(g, state, val, (size_t)vl)) ok = false;
            }
            if (a_head(g->ptr) == h && !strncmp(g->ptr, ptr, h)) named = true;
            if (g->op == VDPC_ARG_CMP && a_head(g->ptr2) == h && !strncmp(g->ptr2, ptr, h)) named = true;
            for (int w = 0; w < 2; w++)
                if ((g->op == VDPC_ARG_CMP || (g->op == VDPC_ARG_TIME && !w)) && !strcmp(w ? g->ptr2 : g->ptr, ptr)) {
                    cst[k][w] = state;
                    cvl[k][w] = vl;
                    if (state == 2 && !(cv[k][w] = malloc((size_t)vl + 1))) ok = false;
                    else if (state == 2) memcpy(cv[k][w], val, (size_t)vl);
                }
        }
        if (A->only && !named && state != 0) ok = false;
        i = e + 1;
    }
    free(val);
    for (int k = 0; ok && k < A->n; k++) {
        const vdpc_arg_t *g = &A->a[k];
        if (!found[k]) ok = false;
        else if (g->op == VDPC_ARG_CMP && cst[k][1] < 0) ok = false;        /* the second pointer's segment */
        else if ((g->op == VDPC_ARG_CMP || g->op == VDPC_ARG_TIME) &&
                 !a_cmp_holds(g, cst[k][0], cv[k][0], (size_t)cvl[k][0], cst[k][1], cv[k][1], (size_t)cvl[k][1],
                              have_now, now))
            ok = false;
    }
    for (int k = 0; k < A_MAX; k++) { free(cv[k][0]); free(cv[k][1]); }
    return ok;
}

/* D8: an mcp rule holds on the object's base as v1.31's did; one with
 * arguments, also on the arguments the object carries (none carried: only
 * a rule whose arguments constrain nothing holds) */
/* D8: an mcp rule's arguments on an object (its base already matched) */
static bool mcp_args_hold(const vdpc_rule_t *r, const char *s, size_t sl, size_t b) {
    if (!r->args) return true;
    if (b == sl) return !r->args->constrains;
    return args_hold(r->args, s + b + 1, sl - b - 1);
}

static bool mcp_holds(const vdpc_rule_t *r, const char *s, size_t sl) {
    size_t b = obj_base(s, sl);
    return str_holds(r, s, b) && mcp_args_hold(r, s, sl, b);
}

/* a rule's string atom on s: an mcp rule's on its object's parts */
static bool rule_holds(const vdpc_rule_t *r, const char *s, size_t sl) {
    return r->kind == VDPC_MCP ? mcp_holds(r, s, sl) : str_holds(r, s, sl);
}

int vdpc_rule_args(const vdpc_policy_t *p, size_t i, int *n, bool *only, bool *hash) {
    if (i >= p->n) return -1;
    const struct vdpc_args *A = p->rules[i].args;
    if (!A) return 0;
    *n = A->n;
    *only = A->only;
    *hash = A->hash;
    return 1;
}

int vdpc_rule_arg(const vdpc_policy_t *p, size_t i, int k, vdpc_arg_info_t *o) {
    if (i >= p->n || !p->rules[i].args || k < 0 || k >= p->rules[i].args->n) return -1;
    const vdpc_arg_t *g = &p->rules[i].args->a[k];
    memset(o, 0, sizeof *o);
    o->op = g->op;
    o->ptr = g->ptr;
    o->nval = g->nval;
    for (int q = 0; q < g->nval; q++) o->val[q] = g->val[q];
    o->lo = g->lo;
    o->hi = g->hi;
    o->cop = g->cop;                                  /* v1.54 */
    o->ptr2 = g->ptr2;
    o->tk = g->tk;
    return 0;
}


int vdpc_rule_info(const vdpc_policy_t *p, size_t i, vdpc_rule_info_t *o) {
    if (i >= p->n) return -1;
    const vdpc_rule_t *r = &p->rules[i];
    o->allow = r->allow;
    o->step_up = r->step_up;                          /* v1.42 */
    o->su_mode = r->su_mode;
    o->su_scope = r->su_scope;
    o->su_timeout = r->su_timeout;
    o->su_approvers = r->su_approvers;
    o->su_idp = r->su_idp;
    o->su_notify = r->su_notify;
    o->defer = r->defer;                              /* v1.42 step 5 */
    o->su_escalate = r->su_escalate;
    o->su_max_count = r->su_max_count;         /* v1.51 step 1 */
    o->su_single_use = r->su_single_use;
    o->df_until = r->df_until;
    o->kind = r->kind;
    o->match = r->match;
    o->line = r->line;
    o->c = r->c;
    o->clen = r->clen;
    o->mask = r->mask;
    o->neg = r->neg;                          /* v1.46 step 5 */
    o->value = r->value;
    o->portless = r->portless;
    o->name = r->name;
    o->wild = r->wild;
    o->names = r->names;
    o->rate = r->rate;
    o->max_body = r->max_body;
    o->cred = r->cred;
    o->cred_hdr = r->hdr;
    o->cred_scheme = r->scheme;
    o->subagent = r->subagent;
    o->subj = r->subj;
    o->confined_subj = r->csubj;
    o->mcp_server = r->mcp_server;
    o->sha256 = r->sha256;
    o->lbl_gain = r->lbl_gain;                        /* v1.46 step 1 */
    o->lbl_need = r->lbl_need;
    return 0;
}

/* v1.48 step 4: an arguments part as its segments: pointer, state (0 absent,
 * 1 present, 2 a value), value (decoded); and N. The count, or -1. */
struct a_seg { char ptr[A_PTR + 1]; int state; char *val; };
static long a_segments(const char *t, size_t tl, struct a_seg *out, size_t max, unsigned long *extra) {
    size_t i = 0, n = 0;
    while (i < tl && t[i] != '+') {
        size_t e = i;
        while (e < tl && t[e] != '&') e++;
        if (e == tl || n == max) return -1;
        size_t eq = i;
        while (eq < e && t[eq] != '=') eq++;
        size_t pend = eq < e ? eq : (e > i && t[e - 1] == '?') ? e - 1 : e;
        struct a_seg *g = &out[n];
        g->state = eq < e ? 2 : pend < e ? 1 : 0;
        g->val = NULL;
        if (a_unesc(t + i, pend - i, g->ptr, sizeof g->ptr) < 0 ||
            !(a_ptr_ok(g->ptr) || (!strcmp(g->ptr, "@now") && g->state == 2)) ||   /* v1.54 (D4): @now */
            (n && strcmp(out[n - 1].ptr, g->ptr) >= 0))           /* in order, each once */
            return -1;
        if (g->state == 2) {
            g->val = malloc(e - eq + 1);
            int vl = g->val ? a_unesc(t + eq + 1, e - eq - 1, g->val, e - eq + 1) : -1;
            long long x;
            if (vl < 1 || !a_canonical(g->val, (size_t)vl) ||
                (g->ptr[0] == '@' && (!a_canon_int(g->val, (size_t)vl, &x) || x < 0))) { n++; return -1; }
        }
        n++;
        i = e + 1;
    }
    if (i >= tl) return -1;
    size_t nd = tl - i - 1;
    if (nd < 1 || nd > 7 || (t[i + 1] == '0' && nd > 1)) return -1;
    *extra = 0;
    for (size_t k = i + 1; k < tl; k++) {
        if (!isdigit((unsigned char)t[k])) return -1;
        *extra = *extra * 10 + (unsigned long)(t[k] - '0');
    }
    return (long)n;
}

static void a_segs_free(struct a_seg *s, long n) {
    for (long k = 0; k < n; k++) free(s[k].val);
    free(s);
}

int vdpc_check_narrow(const vdpc_policy_t *p, size_t i, const char *orig, size_t ol, const char *nar, size_t nl,
                      const char **why) {
    *why = "";
    if (i >= p->n || p->rules[i].kind != VDPC_MCP || !p->rules[i].args) { *why = "the rule names no arguments"; return 0; }
    const struct vdpc_args *A = p->rules[i].args;
    size_t ob = obj_base(orig, ol), nb = obj_base(nar, nl);
    if (ob != nb || memcmp(orig, nar, ob) || ob == ol || nb == nl) { *why = "the narrowed object's base is not the call's"; return 0; }
    enum { MAXS = 512 };
    struct a_seg *a = calloc(MAXS, sizeof *a), *b = calloc(MAXS, sizeof *b);
    unsigned long ea = 0, eb = 0;
    long na = a ? a_segments(orig + ob + 1, ol - ob - 1, a, MAXS, &ea) : -1;
    long nb2 = b ? a_segments(nar + nb + 1, nl - nb - 1, b, MAXS, &eb) : -1;
    int ok = 0;
    if (na < 0 || nb2 < 0) { *why = "an object not in the object's form"; goto done; }
    if (na != nb2 || ea != eb) { *why = "the narrowed object has other pointers, or another +N"; goto done; }
    /* the original's segments, narrowed here by the rule's ops in order */
    for (int k = 0; k < A->n; k++) {
        const vdpc_arg_t *g = &A->a[k];
        if (g->op != VDPC_ARG_DROP && g->op != VDPC_ARG_SET) continue;
        size_t pl = strlen(g->ptr);
        for (long q = 0; q < na; q++) {
            size_t ql = strlen(a[q].ptr);
            if (!strcmp(a[q].ptr, g->ptr) && g->op == VDPC_ARG_SET) {
                free(a[q].val);
                a[q].val = strdup(g->val[0]);
                a[q].state = 2;
            } else if (!strcmp(a[q].ptr, g->ptr) || (ql > pl && !strncmp(a[q].ptr, g->ptr, pl) && a[q].ptr[pl] == '/')) {
                free(a[q].val);
                a[q].val = NULL;
                a[q].state = 0;
            }
        }
    }
    for (long q = 0; q < na; q++)
        if (strcmp(a[q].ptr, b[q].ptr) || a[q].state != b[q].state ||
            (a[q].state == 2 && (!a[q].val || !b[q].val || strcmp(a[q].val, b[q].val)))) {
            *why = "the narrowed object is not the call's with exactly its rule's drops and sets";
            goto done;
        }
    if (!mcp_holds(&p->rules[i], nar, nl)) { *why = "its rule does not hold on the narrowed object"; goto done; }
    ok = 1;
done:
    if (a) a_segs_free(a, na > 0 ? na : MAXS);
    else free(a);
    if (b) a_segs_free(b, nb2 > 0 ? nb2 : MAXS);
    else free(b);
    return ok;
}

int vdpc_glob_holds(const vdpc_policy_t *p, size_t i, const char *s, size_t sl) {
    if (i >= p->n) return -1;
    return str_holds(&p->rules[i], s, sl) ? 1 : 0;
}

int vdpc_holds(const vdpc_policy_t *p, size_t i, const char *s, size_t sl) {
    if (i >= p->n) return -1;
    return rule_holds(&p->rules[i], s, sl) ? 1 : 0;
}

/* The witness for rule r's string atom. */
static bool witness_holds(const vdpc_rule_t *r, const char *s, size_t sl, const vdpc_cert_t *c,
                          const char **why) {
    if (r->match == M_CONTAINS) {
        if (c->wkind != 1) { *why = "contains rule without an offset witness"; return false; }
        if ((size_t)c->off > sl || r->clen > sl - c->off ||
            memcmp(s + c->off, r->c, r->clen) != 0) { *why = "contains witness does not match"; return false; }
        return true;
    }
    if (r->match != M_GLOB) {
        if (c->wkind != 0) { *why = "unexpected witness"; return false; }
        if (!str_holds(r, s, sl)) { *why = "deciding rule's constant does not match"; return false; }
        return true;
    }
    if (c->wkind != 2) { *why = "glob rule without a span witness"; return false; }
    if (r->qmode) {                           /* v1.26.1 review: a request rule without a query */
        const char *q = memchr(s, '?', sl);
        if (q && r->qmode == 1) { *why = "a request rule without a query, on a request with one"; return false; }
        if (q) sl = (size_t)(q - s);          /* a deny rule: its witness is on the path */
    }
    size_t pos = 0, k = 0;
    for (size_t j = 0; j < r->ng; j++) {
        const gtok_t *t = &r->g[j];
        if (!is_stretch(t->type)) {
            if (pos >= sl || !tok_takes(t, (unsigned char)s[pos])) { *why = "glob witness: byte mismatch"; return false; }
            pos++;
            continue;
        }
        if (k >= c->nspan) { *why = "glob witness: too few spans"; return false; }
        size_t a = c->span[k][0], b = c->span[k][1];
        k++;
        if (a != pos || b < a || b > sl) { *why = "glob witness: span out of place"; return false; }
        if (t->type == G_SEGS) {
            if (b > a && s[b - 1] != '/') { *why = "glob witness: /**/ span does not end in '/'"; return false; }
        } else {
            for (size_t x = a; x < b; x++)
                if (!tok_takes(t, (unsigned char)s[x])) { *why = "glob witness: '/' inside '*'"; return false; }
        }
        pos = b;
    }
    if (k != c->nspan) { *why = "glob witness: too many spans"; return false; }
    if (pos != sl) { *why = "glob witness: string not consumed"; return false; }
    return true;
}

/* ------------------------------------------------------------------------ */
/* Certificates                                                              */
/* ------------------------------------------------------------------------ */

static int reject(char *why, size_t n, const char *msg) {
    if (why && n) snprintf(why, n, "%s", msg);
    return 0;
}

int vdpc_check(const vdpc_policy_t *p, int kind, const char *s, size_t sl,
               uint32_t f, bool has_flags, const vdpc_cert_t *c, char *why, size_t wn) {
    return vdpc_check_subj(p, 0, kind, s, sl, f, has_flags, c, why, wn);
}

/* The check over rules[0..n), for subject subj: the deciding rule (every
 * flags value's, with symbolic flags) is an allow rule, or with step_up a
 * step_up rule (v1.42). */
static int check_rules(const vdpc_rule_t *rules, size_t n, int subj, uint64_t held, uint64_t sticky,
                       int kind, const char *s, size_t sl,
                       uint32_t f, bool has_flags, const vdpc_cert_t *c, int want, char *why, size_t wn);

/* v1.46 step 1: does rule e take part with labels held, of which sticky are
 * sticky? Written from the plan's D3 and D4 (vdp_checker.h, vdpc_check_lbl). */
static bool part(const vdpc_rule_t *e, uint64_t held, uint64_t sticky) {
    if (e->lbl_need != 0 && (e->lbl_need & held) == 0) return false;
    bool egress = e->kind == VDPC_HOST || e->kind == VDPC_REQUEST || e->kind == VDPC_MCP;
    bool deny = !e->allow && !e->step_up && !e->defer;
    if (egress && !deny && ((held & sticky) & ~e->lbl_need) != 0) return false;
    return true;
}
int vdpc_rule_takes_part(const vdpc_policy_t *p, size_t i, uint64_t held) {
    if (i >= p->n) return -1;
    return part(&p->rules[i], held, p->sticky) ? 1 : 0;
}

/* what check_rules wants of the deciding rule: an allow rule, one a grant
 * may be under (a step_up rule, or v1.42 step 5 a defer rule with
 * escalate), or a defer rule */
enum { WANT_ALLOW = 0, WANT_GRANTABLE = 1, WANT_DEFER = 2 };
static bool rule_wanted(const vdpc_rule_t *r, int want) {
    return want == WANT_ALLOW ? r->allow : want == WANT_DEFER ? r->defer : (r->step_up || (r->defer && r->su_escalate));
}

/* The checks on the call itself; 1 if they pass, else 0 with the reason.
 * f and has_flags are normalised (no flags but a path's). */
static int check_call(const vdpc_policy_t *p, int subj, int kind, const char *s, size_t sl,
                      uint32_t *f, bool *has_flags, char *why, size_t wn) {
    if (why && wn) why[0] = '\0';
    if (kind != VDPC_PATH && kind != VDPC_HOST && kind != VDPC_EXEC && kind != VDPC_REQUEST && kind != VDPC_MCP)
        return reject(why, wn, "bad kind");
    if (subj < 0 || (size_t)subj > p->nsubjects) return reject(why, wn, "no such subject");
    if (sl > VDPC_MAX_S) return reject(why, wn, "string over the length bound");
    if (memchr(s, '\0', sl)) return reject(why, wn, "NUL byte in the string");
    if (kind == VDPC_MCP) {
        /* v1.54 (docs/security/v1.54-arg-compare.md, D4, D9): the object
         * carries @now exactly when a rule of the policy for its tool and
         * subject compares with the time */
        size_t b = obj_base(s, sl);
        bool need = false, have = false;
        for (size_t j = 0; j < p->n && !need && b < sl; j++) {
            const vdpc_rule_t *e = &p->rules[j];
            need = e->kind == VDPC_MCP && e->subj == subj && e->args && e->args->now && str_holds(e, s, b);
        }
        for (size_t i = b + 1; i + 5 <= sl && !have; i++)
            have = (i == b + 1 || s[i - 1] == '&') && !memcmp(s + i, "@now=", 5);
        if (need != have)
            return reject(why, wn, need ? "the object lacks @now, which a rule for its tool compares with"
                                        : "the object carries @now, which no rule for its tool compares with");
    }
    if (kind != VDPC_PATH) { *f = 0; *has_flags = true; }
    else if (*has_flags) {
        if (*f & ~known_bits()) return reject(why, wn, "flag bits outside open(2)");
        if ((*f & ACCMODE) == ACCMODE) return reject(why, wn, "access mode 3");
    }
    return 1;
}

/* v1.46 step 1: the labels held are the run's, declared by this policy, and
 * the certificate's are the same */
static int check_held(const vdpc_policy_t *p, uint64_t held, const vdpc_cert_t *c, char *why, size_t wn) {
    if (p->nlabels < 64 && (held >> p->nlabels)) return reject(why, wn, "a label held that the policy does not declare");
    if (c->held != held) return reject(why, wn, "the certificate's labels are not the run's");
    return 1;
}

int vdpc_check_subj(const vdpc_policy_t *p, int subj, int kind, const char *s, size_t sl,
                    uint32_t f, bool has_flags, const vdpc_cert_t *c, char *why, size_t wn) {
    return vdpc_check_lbl(p, subj, 0, kind, s, sl, f, has_flags, c, why, wn);
}

int vdpc_check_lbl(const vdpc_policy_t *p, int subj, uint64_t held, int kind, const char *s, size_t sl,
                   uint32_t f, bool has_flags, const vdpc_cert_t *c, char *why, size_t wn) {
    if (!check_call(p, subj, kind, s, sl, &f, &has_flags, why, wn)) return 0;
    if (!check_held(p, held, c, why, wn)) return 0;
    return check_rules(p->rules, p->n, subj, held, p->sticky, kind, s, sl, f, has_flags, c, WANT_ALLOW, why, wn);
}

int vdpc_check_defer(const vdpc_policy_t *p, int subj, int kind, const char *s, size_t sl,
                     uint32_t f, bool has_flags, const vdpc_cert_t *c, char *why, size_t wn) {
    return vdpc_check_defer_lbl(p, subj, 0, kind, s, sl, f, has_flags, c, why, wn);
}

int vdpc_check_defer_lbl(const vdpc_policy_t *p, int subj, uint64_t held, int kind, const char *s, size_t sl,
                         uint32_t f, bool has_flags, const vdpc_cert_t *c, char *why, size_t wn) {
    if (!check_call(p, subj, kind, s, sl, &f, &has_flags, why, wn)) return 0;
    if (!check_held(p, held, c, why, wn)) return 0;
    return check_rules(p->rules, p->n, subj, held, p->sticky, kind, s, sl, f, has_flags, c, WANT_DEFER, why, wn);
}

int vdpc_check_grant(const vdpc_policy_t *p, const vdpc_grant_t *g, int subj, int kind,
                     const char *s, size_t sl, uint32_t f, bool has_flags,
                     const vdpc_cert_t *su, const vdpc_cert_t *gc, char *why, size_t wn) {
    return vdpc_check_grant_lbl(p, g, subj, 0, kind, s, sl, f, has_flags, su, gc, why, wn);
}

int vdpc_check_grant_use(const vdpc_policy_t *p, const vdpc_grant_t *g, int has_use, uint32_t use, uint32_t count,
                         char *why, size_t wn) {
    uint32_t cap = g->su_unknown ? p->unk_max_count
                 : g->su_rule >= 0 && (size_t)g->su_rule < p->n ? p->rules[g->su_rule].su_max_count : 0;
    if (!cap) {
        if (has_use) { snprintf(why, wn, "a use's number under a line with no cap"); return 0; }
        return 1;
    }
    if (!has_use) { snprintf(why, wn, "a use under a capped line without its number and the grant's count"); return 0; }
    /* v1.51.0: one text approved for two proposals is one grant, its counts
     * joined (D3 b), so the use's count is the text's times its approvals;
     * how many there were is the stream's to say, and the audit recounts it */
    if (!g->count || count % g->count) {
        snprintf(why, wn, "the use's count is not the grant's, nor its approvals' joined");
        return 0;
    }
    if (!count || count > cap) { snprintf(why, wn, "the grant's count passes its line's cap"); return 0; }
    if (use < 1 || use > count) { snprintf(why, wn, "the use's number is not 1 to the grant's count"); return 0; }
    return 1;
}

int vdpc_check_grant_lbl(const vdpc_policy_t *p, const vdpc_grant_t *g, int subj, uint64_t held, int kind,
                         const char *s, size_t sl, uint32_t f, bool has_flags,
                         const vdpc_cert_t *su, const vdpc_cert_t *gc, char *why, size_t wn) {
    if (!check_call(p, subj, kind, s, sl, &f, &has_flags, why, wn)) return 0;
    if (!check_held(p, held, su, why, wn)) return 0;
    /* v1.46 step 4 (D6): a grant releases the labels it names, and no other */
    if (g && g->held != held) return reject(why, wn, "the grant's labels (holding) are not the run's");
    if (g && g->su_unknown) {
        /* v1.42 step 5: under `on unknown defer escalate`: a ground call no
         * rule of the policy (of its kind and subject) holds on */
        if (!p->unk_line) return reject(why, wn, "the grant is under an `on unknown` line the policy lacks");
        if (!has_flags) return reject(why, wn, "a grant under `on unknown` needs the call's flags");
        if (su->r >= 0) return reject(why, wn, "the certificate names a rule, under `on unknown`");
        for (size_t j = 0; j < p->n; j++) {
            const vdpc_rule_t *e = &p->rules[j];
            if (e->kind == kind && e->subj == subj && part(e, held, p->sticky) && flag_holds(e, f) && rule_holds(e, s, sl))
                return reject(why, wn, "a rule of the policy holds, under `on unknown`");
        }
    } else {
        if (!g || g->su_rule < 0 || (size_t)g->su_rule >= p->n || !rule_wanted(&p->rules[g->su_rule], WANT_GRANTABLE))
            return reject(why, wn, "the grant is under no step_up rule");
        if (su->r != g->su_rule) return reject(why, wn, "the certificate names another step_up rule than the grant's");
        if (!check_rules(p->rules, p->n, subj, held, p->sticky, kind, s, sl, f, has_flags, su, WANT_GRANTABLE, why, wn))
            return 0;
    }
    char w2[200] = "";
    if (!check_rules(g->rules, g->n, 0, 0, 0, kind, s, sl, f, has_flags, gc, WANT_ALLOW, w2, sizeof w2)) {
        if (why && wn) snprintf(why, wn, "grant: %s", w2);
        return 0;
    }
    return 1;
}

static int check_rules(const vdpc_rule_t *rules, size_t n, int subj, uint64_t held, uint64_t sticky,
                       int kind, const char *s, size_t sl,
                       uint32_t f, bool has_flags, const vdpc_cert_t *c, int want, char *why, size_t wn) {
    bool step_up = want != WANT_ALLOW;                /* a step_up or defer half names its rule */
    if (has_flags) {
        if (c->r < 0 || (size_t)c->r >= n) return reject(why, wn, "no such rule");
        const vdpc_rule_t *r = &rules[c->r];
        if (r->kind != kind) return reject(why, wn, "deciding rule is of another kind");
        if (r->subj != subj) return reject(why, wn, "deciding rule is another subject's");
        if (!part(r, held, sticky)) return reject(why, wn, "deciding rule takes no part with the labels held");
        if (!rule_wanted(r, want))
            return reject(why, wn, want == WANT_DEFER ? "deciding rule is not a defer rule"
                                   : step_up ? "deciding rule is not a step_up rule" : "deciding rule is not an allow rule");
        if (!flag_holds(r, f)) return reject(why, wn, "deciding rule's flag clause does not hold");
        const char *w = NULL;
        /* v1.48 step 1 (D8): an mcp rule's witness is on the object's base,
         * and its arguments are read from the object itself */
        if (!witness_holds(r, s, r->kind == VDPC_MCP ? obj_base(s, sl) : sl, c, &w)) return reject(why, wn, w);
        /* v1.48 step 7: the witness proved the rule's glob on the base; its
         * arguments are what remains (matching the glob again cost a full
         * pass of glob_match, the most of an MCP call's check) */
        if (r->kind == VDPC_MCP && !mcp_args_hold(r, s, sl, obj_base(s, sl)))
            return reject(why, wn, "deciding rule's arguments do not hold");
        for (int j = 0; j < c->r; j++) {
            const vdpc_rule_t *e = &rules[j];
            if (e->kind == kind && e->subj == subj && part(e, held, sticky) && flag_holds(e, f) && rule_holds(e, s, sl))
                return reject(why, wn, "an earlier rule holds");
        }
        return 1;
    }

    /* Symbolic flags: every admissible f must be decided by an allow rule. A
     * certificate naming one deciding rule carries that rule's witness. */
    if (c->r < 0 && c->wkind != 0) return reject(why, wn, "unexpected witness");
    if (c->r >= 0) {
        if ((size_t)c->r >= n || rules[c->r].kind != VDPC_PATH || rules[c->r].subj != subj)
            return reject(why, wn, "no such path rule");
        if (!part(&rules[c->r], held, sticky)) return reject(why, wn, "deciding rule takes no part with the labels held");
        const char *w = NULL;
        if (!witness_holds(&rules[c->r], s, sl, c, &w)) return reject(why, wn, w);
    }
    size_t hold[VDPC_MAX_RULES], nh = 0;
    uint32_t bits = 0;
    for (size_t j = 0; j < n; j++) {
        const vdpc_rule_t *e = &rules[j];
        if (e->kind != VDPC_PATH || e->subj != subj || !part(e, held, sticky) || !str_holds(e, s, sl)) continue;
        hold[nh++] = j;
        bits |= e->mask;
        if (e->mask == 0) break;              /* it holds for every f: no later rule decides */
    }
    if (nh == 0) return reject(why, wn, "no rule holds");
    int deciding = -2;                        /* -2 unset; the rule every f reaches, or -1 */
    uint32_t sub = 0;
    for (;;) {
        if ((sub & ACCMODE) != ACCMODE) {
            int first = -1;
            for (size_t k = 0; k < nh && first < 0; k++)
                if (flag_holds(&rules[hold[k]], sub)) first = (int)hold[k];
            if (first < 0) return reject(why, wn, "some flags value is decided by no rule");
            if (!rule_wanted(&rules[first], want))
                return reject(why, wn, want == WANT_DEFER ? "some flags value is not decided by a defer rule"
                                       : step_up ? "some flags value is not decided by a step_up rule"
                                                 : "some flags value is denied");
            deciding = (deciding == -2 || deciding == first) ? first : -1;
        }
        if (sub == bits) break;
        sub = (sub - bits) & bits;            /* next subset of bits */
    }
    if (c->r >= 0 && c->r != deciding) return reject(why, wn, "certificate names the wrong rule");
    /* v1.42: a grant falls under one step_up rule, so its half names it */
    if (step_up && c->r < 0) return reject(why, wn, "step_up certificate names no rule");
    return 1;
}

/* v1.16: could the agent open path s with SOME admissible flags value? The
 * Warden asks this of its signing key and its anchor file at startup and
 * refuses to run a policy that would let the agent open either. Same
 * enumeration as the symbolic claim above: only the flag bits of the rules
 * whose string atom holds on s matter. */
static int path_openable_if(const vdpc_policy_t *p, const char *s, size_t sl, bool writing);

int vdpc_path_openable(const vdpc_policy_t *p, const char *s, size_t sl) {
    return path_openable_if(p, s, sl, false);
}

/* v1.28.1: as vdpc_path_openable, for the flags that write: an access mode
 * of O_WRONLY or O_RDWR, or O_TRUNC (which truncates whatever the mode). */
int vdpc_path_writable(const vdpc_policy_t *p, const char *s, size_t sl) {
    return path_openable_if(p, s, sl, true);
}

static int path_openable_subj(const vdpc_policy_t *p, int subj, const char *s, size_t sl, bool writing);

/* v1.31: openable (or writable) by any subject: the agent, or a confined one */
static int path_openable_if(const vdpc_policy_t *p, const char *s, size_t sl, bool writing) {
    for (size_t k = 0; k <= p->nsubjects; k++)
        if (path_openable_subj(p, (int)k, s, sl, writing)) return 1;
    return 0;
}

static int path_openable_held(const vdpc_policy_t *p, int subj, uint64_t held, const char *s, size_t sl,
                              bool writing);

/* v1.46 step 1: openable under some set of labels held. A path rule takes
 * part under a larger set whenever it does under a smaller one (no sticky
 * rule for paths), so the sets that make the fewest rules take part are
 * enough: none, and each label alone (the one a holding= rule needs). */
static int path_openable_subj(const vdpc_policy_t *p, int subj, const char *s, size_t sl, bool writing) {
    if (path_openable_held(p, subj, 0, s, sl, writing)) return 1;
    for (size_t k = 0; k < p->nlabels; k++)
        if (path_openable_held(p, subj, (uint64_t)1 << k, s, sl, writing)) return 1;
    return 0;
}

static int path_openable_held(const vdpc_policy_t *p, int subj, uint64_t held, const char *s, size_t sl,
                              bool writing) {
    if (sl > VDPC_MAX_S || memchr(s, '\0', sl)) return 0;   /* outside the fragment: refused */
    size_t hold[VDPC_MAX_RULES], nh = 0;
    uint32_t bits = 0;
    for (size_t j = 0; j < p->n; j++) {
        const vdpc_rule_t *e = &p->rules[j];
        if (e->kind != VDPC_PATH || e->subj != subj || !part(e, held, p->sticky) || !str_holds(e, s, sl)) continue;
        hold[nh++] = j;
        bits |= e->mask;
        if (e->mask == 0) break;
    }
    uint32_t sub = 0;
    for (;;) {
        /* writing: some flags value with these rule bits writes. Bits no
         * rule names are free: O_TRUNC, or an access-mode bit that makes
         * O_WRONLY or O_RDWR (never 3) */
        bool writes = (sub & ACCMODE) || (sub & 01000) || !(bits & 01000) ||
                      (!(bits & 1u) && !(sub & 2u)) || (!(bits & 2u) && !(sub & 1u));
        if ((sub & ACCMODE) != ACCMODE && (!writing || writes)) {
            for (size_t k = 0; k < nh; k++) {
                const vdpc_rule_t *e = &p->rules[hold[k]];
                if (flag_holds(e, sub)) {
                    if (e->allow || e->step_up || e->defer) return 1;    /* v1.42: a grant or a marker may allow it */
                    break;
                }
            }
        }
        if (sub == bits) break;
        sub = (sub - bits) & bits;
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* v1.42: grants, read on their own (smt_decide.h has the text)               */
/* ------------------------------------------------------------------------ */

void vdpc_grant_free(vdpc_grant_t *g) {
    if (!g) return;
    for (size_t i = 0; i < g->n; i++) {
        free(g->rules[i].c);
        free(g->rules[i].g);
        args_free(g->rules[i].args);     /* v1.48 step 5 */
    }
    free(g->rules);
    g->rules = NULL;
    g->n = 0;
}

/* v1.48 step 5 (D6): a grant's rule names matchers and `only`, never drop,
 * set or record-args=, and each pointer is one its step_up rule su names or
 * the first token of one (what a call that rule decides carries). Under the
 * `on unknown` line (su NULL) it names none. */
/* v1.54 (D6): x and y the same time matcher, on the same pointer? */
static bool t_same(const vdpc_arg_t *x, const vdpc_arg_t *y) {
    return x->op == VDPC_ARG_TIME && y->op == VDPC_ARG_TIME && x->tk == y->tk && x->lo == y->lo && x->hi == y->hi &&
           !strcmp(x->ptr, y->ptr);
}

/* v1.54 (D6): does a grant's A (NULL: no arguments) keep every time
 * matcher of step_up rule su? */
static bool grant_keeps_time(const struct vdpc_args *A, const vdpc_rule_t *su) {
    for (int j = 0; su && su->args && j < su->args->n; j++) {
        if (su->args->a[j].op != VDPC_ARG_TIME) continue;
        bool kept = false;
        for (int k = 0; A && k < A->n && !kept; k++) kept = t_same(&A->a[k], &su->args->a[j]);
        if (!kept) return false;
    }
    return true;
}

static bool grant_args_ok(const struct vdpc_args *A, const vdpc_rule_t *su) {
    if (A->hash || !su) return false;
    for (int k = 0; k < A->n; k++) {
        const vdpc_arg_t *g = &A->a[k];
        if (g->op == VDPC_ARG_DROP || g->op == VDPC_ARG_SET || g->op == VDPC_ARG_BIND) return false;
        if (g->op == VDPC_ARG_CMP) return false;                     /* v1.54 (D6): both values named instead */
        if (g->op == VDPC_ARG_TIME) {                                /* v1.54 (D6): its step_up rule's own */
            bool su_has = false;
            for (int j = 0; su->args && j < su->args->n && !su_has; j++) su_has = t_same(g, &su->args->a[j]);
            if (!su_has) return false;
        }
        bool named = false;
        for (int j = 0; su->args && !named && j < su->args->n; j++)
            for (int w = 0; w < 2 && !named; w++) {
                const vdpc_arg_t *x = &su->args->a[j];
                if (w && x->op != VDPC_ARG_CMP) continue;
                const char *q = w ? x->ptr2 : x->ptr;           /* v1.54 (D6): a comparison names both */
                size_t h = a_head(q);
                named = !strcmp(q, g->ptr) || (strlen(g->ptr) == h && !memcmp(q, g->ptr, h));
            }
        if (!named) return false;
    }
    return grant_keeps_time(A, su);
}

/* A scope word: 1 to max bytes of 0x21 to 0x7e. */
static bool grant_word_ok(const char *v, size_t max) { return printable(v, 1, max); }

/* YYYY-MM-DDTHH:MM:SSZ, a real time in UTC, 2000 to 2999 (the Warden keeps
 * the time; this checks the text is one). */
static bool grant_time_ok(const char *s) {
    if (strlen(s) != 20) return false;
    for (int i = 0; i < 20; i++) {
        char want = i == 4 || i == 7 ? '-' : i == 10 ? 'T' : i == 13 || i == 16 ? ':' : i == 19 ? 'Z' : '0';
        if (want == '0' ? !isdigit((unsigned char)s[i]) : s[i] != want) return false;
    }
    int y = atoi(s), mo = (s[5] - '0') * 10 + (s[6] - '0'), d = (s[8] - '0') * 10 + (s[9] - '0');
    int h = (s[11] - '0') * 10 + (s[12] - '0'), mi = (s[14] - '0') * 10 + (s[15] - '0'), se = (s[17] - '0') * 10 + (s[18] - '0');
    static const int md[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    return y >= 2000 && y <= 2999 && mo >= 1 && mo <= 12 && d >= 1 && d <= md[mo - 1] + (mo == 2 && leap) &&
           h <= 23 && mi <= 59 && se <= 59;
}

int vdpc_grant_load(const vdpc_policy_t *p, const char *text, size_t len, vdpc_grant_t *g,
                    char *err, size_t en) {
    memset(g, 0, sizeof *g);
    g->su_rule = -1;
    if (len > 16384) return fail(err, en, "grant", 0, "grant over 16384 bytes");
    if (memchr(text, '\0', len)) return fail(err, en, "grant", 0, "NUL byte in grant");
    /* The grant's allow lines, read as a policy's (with the policy's proxy
     * settings, which request and mcp rules need), the other lines blank. */
    size_t cap = len + 64 + 16 * 8 + 64 * 280 + 16 * 4112 + 64 + 64 + /* v1.43: and the gateways; v1.55: the hook line */
                 321 + 32 +                                          /* v1.60: an agent-gateway one */
                 2 * 4128 + 513 + 256 +                              /* v1.56: a copilot one */
                 2 * 256 + 4128 + 65 + 64;                           /* v1.57: a chatgpt one; v1.58: a gemini one fits the two */
    char *buf = malloc(cap);
    if (!buf) return fail(err, en, "grant", 0, "out of memory");
    size_t bl = 0;
    int hdr = 0;
#define BADD(...) do { int k_ = snprintf(buf + bl, cap - bl, __VA_ARGS__); \
                       if (k_ > 0) bl += (size_t)k_ < cap - bl ? (size_t)k_ : cap - bl - 1; } while (0)
    BADD("require warden %d.%d\n", VDPC_GRAMMAR_MAJOR, VDPC_GRAMMAR_MINOR); hdr++;
    if (p->proxy) { BADD("%s\n", p->proxy_inspect ? "proxy inspect" : "proxy on"); hdr++; }
    for (size_t i = 0; i < p->ngw; i++) { BADD("mcp gateway %s\n", p->gw_url[i]); hdr++; }   /* v1.43 */
    if (p->hook_line && !p->hook_copilot && !p->hook_chatgpt && !p->hook_gemini && !p->hook_agw) {                  /* v1.55 step 1 */
        BADD("hook claude tenant=%s\n", p->hook_tenant); hdr++;
    }
    if (p->hook_chatgpt) {                                                        /* v1.57 step 1 */
        BADD("hook chatgpt issuer=%s base=%s", p->hook_issuer, p->hook_base);
        if (p->hook_clients[0]) BADD(" clients=%s", p->hook_clients);
        if (p->hook_user_header[0]) BADD(" user-header=%s", p->hook_user_header);
        BADD("\n");
        hdr++;
    }
    if (p->hook_gemini) {                                                         /* v1.58 step 1 */
        BADD("hook gemini issuer=%s base=%s", p->hook_issuer, p->hook_base);
        if (p->hook_aud[0]) BADD(" audience=%s", p->hook_aud);
        BADD(" clients=%s", p->hook_clients);
        if (p->hook_user_header[0]) BADD(" user-header=%s", p->hook_user_header);
        BADD("\n");
        hdr++;
    }
    if (p->hook_agw) { BADD("hook agent-gateway gateway=%s\n", p->hook_gateway); hdr++; }   /* v1.60 step 1 */
    if (p->hook_copilot) {                                                        /* v1.56 step 1 */
        BADD("hook copilot tenant=%s app=%s audience=%s", p->hook_tenant, p->hook_app, p->hook_aud);
        if (p->hook_envs[0]) BADD(" environments=%s", p->hook_envs);
        if (p->hook_agents[0]) BADD(" agents=%s", p->hook_agents);
        BADD("\n");
        hdr++;
    }
    if (p->proxy_nports) {
        BADD("proxy ports");
        for (size_t i = 0; i < p->proxy_nports; i++) BADD(" %u", p->proxy_ports[i]);
        BADD("\n"); hdr++;
    }
    for (size_t i = 0; i < p->proxy_npass; i++) { BADD("proxy passthrough host %s\n", p->proxy_pass[i]); hdr++; }

    int rc = 0, ln = 0, nallow = 0, seen = 0;    /* seen: 1 grant, 2 step_up, 4 for, 8 count, 16 until */
    size_t pos = 0;
    char line[16385], copy[16385];
    while (rc == 0 && pos < len) {
        size_t end = pos;
        while (end < len && text[end] != '\n') end++;
        size_t ll = end - pos;
        memcpy(line, text + pos, ll);
        line[ll] = '\0';
        memcpy(copy, line, ll + 1);
        pos = end < len ? end + 1 : end;
        ln++;
        char *tok[65];
        int nt = 0;
        for (char *q = line; *q && nt < 64;) {
            while (*q && is_ws(*q)) q++;
            if (!*q || *q == '#') break;
            tok[nt++] = q;
            while (*q && !is_ws(*q)) q++;
            if (*q) *q++ = '\0';
        }
        if (nt == 0) { BADD("\n"); continue; }
        if (g->apv_line) { rc = fail(err, en, "grant", ln, "a line after the approver line"); break; }
        if (!(seen & 1)) {
            if (nt != 1 || strcmp(tok[0], "grant")) rc = fail(err, en, "grant", ln, "a grant starts with `grant`");
            seen |= 1;
            BADD("\n");
            continue;
        }
        if (!strcmp(tok[0], "allow")) {
            if (++nallow > 8) rc = fail(err, en, "grant", ln, "more than 8 rules");
            BADD("%s\n", copy);
            continue;
        }
        BADD("\n");
        if (!strcmp(tok[0], "step_up")) {
            int x = 0;
            size_t vl = nt == 3 ? strlen(tok[2]) : 0;
            bool ok = nt == 3 && !strcmp(tok[1], "line") && vl >= 1 && vl <= 9 && tok[2][0] != '0';
            for (size_t i = 0; ok && i < vl; i++) { ok = isdigit((unsigned char)tok[2][i]); x = x * 10 + (tok[2][i] - '0'); }
            if (seen & 2) rc = fail(err, en, "grant", ln, "step_up line twice");
            else if (!ok) rc = fail(err, en, "grant", ln, "bad step_up line");
            else {
                for (size_t i = 0; i < p->n && g->su_rule < 0; i++)
                    if (p->rules[i].line == x && rule_wanted(&p->rules[i], WANT_GRANTABLE)) g->su_rule = (int)i;
                if (g->su_rule < 0 && p->unk_line && p->unk_line == x) g->su_unknown = true;   /* v1.42 step 5 */
                if (g->su_rule < 0 && !g->su_unknown) rc = fail(err, en, "grant", ln, "no step_up rule on that line");
            }
            seen |= 2;
        } else if (!strcmp(tok[0], "for")) {
            int got = 0;
            if (seen & 4 || nt < 2) rc = fail(err, en, "grant", ln, "bad for");
            for (int i = 1; rc == 0 && i < nt; i++) {
                const char *t = tok[i];
                int k = !strncmp(t, "user=", 5) ? 1 : !strncmp(t, "subagent=", 9) ? 2 : !strncmp(t, "run=", 4) ? 4 : 0;
                size_t max = k == 1 ? 255 : k == 2 ? 32 : 64;
                if (!k || (got & k) || !grant_word_ok(strchr(t, '=') + 1, max)) rc = fail(err, en, "grant", ln, "bad for");
                got |= k;
                if (k == 4) g->run = true;                 /* v1.51 step 2 */
            }
            seen |= 4;
        } else if (!strcmp(tok[0], "count")) {
            uint32_t x = 0;
            size_t vl = nt == 2 ? strlen(tok[1]) : 0;
            bool ok = vl >= 1 && vl <= 7 && tok[1][0] != '0';
            for (size_t i = 0; ok && i < vl; i++) { ok = isdigit((unsigned char)tok[1][i]); x = x * 10 + (uint32_t)(tok[1][i] - '0'); }
            if ((seen & 8) || !ok || x > 1000000) rc = fail(err, en, "grant", ln, "bad count");
            seen |= 8;
            g->count = x;                                  /* v1.51 step 2 */
        } else if (!strcmp(tok[0], "until")) {
            if ((seen & 16) || nt != 2 || !grant_time_ok(tok[1])) rc = fail(err, en, "grant", ln, "bad until");
            seen |= 16;
        } else if (!strcmp(tok[0], "holding")) {      /* v1.46 step 4: NAME[,NAME...], each declared, once */
            if ((seen & 32) || nt != 2 || !p->nlabels) rc = fail(err, en, "grant", ln, "bad holding");
            for (const char *q = tok[1]; rc == 0;) {
                const char *e = strchr(q, ',');
                size_t l = e ? (size_t)(e - q) : strlen(q);
                int k = l ? label_named(p, q, l) : -1;
                if (k < 0 || (g->held >> k & 1)) { rc = fail(err, en, "grant", ln, "bad holding"); break; }
                g->held |= (uint64_t)1 << k;
                if (!e) break;
                q = e + 1;
            }
            seen |= 32;
        } else if (!strcmp(tok[0], "approver")) {     /* v1.47 step 1: approver idp:ISSUER#SUB group=GROUP */
            const char *iss = nt == 3 && !strncmp(tok[1], "idp:", 4) ? tok[1] + 4 : NULL;
            const char *sh = iss ? strchr(iss, '#') : NULL;
            size_t il = sh ? (size_t)(sh - iss) : 0;
            const char *grp = nt == 3 && !strncmp(tok[2], "group=", 6) ? tok[2] + 6 : NULL;
            if (!sh || il < 1 || il > 255 || !printable(sh + 1, 1, 255) || !grp || !igroup_ok(grp, strlen(grp))) {
                rc = fail(err, en, "grant", ln, "bad approver");
            } else {
                memcpy(g->apv_iss, iss, il);
                g->apv_iss[il] = 0;
                memcpy(g->apv_sub, sh + 1, strlen(sh + 1) + 1);
                memcpy(g->apv_group, grp, strlen(grp) + 1);
                g->apv_line = ln;
            }
        } else {
            rc = fail(err, en, "grant", ln, "unknown grant line");
        }
    }
#undef BADD
    if (rc == 0 && !(seen & 1)) rc = fail(err, en, "grant", ln, "empty grant");
    if (rc == 0 && !(seen & 2)) rc = fail(err, en, "grant", ln, "no step_up line");
    if (rc == 0 && nallow == 0) rc = fail(err, en, "grant", ln, "no allow rule");
    if (rc == 0 && !(seen & 24)) rc = fail(err, en, "grant", ln, "neither count nor until");
    if (rc == 0 && g->apv_line) {             /* v1.47 step 1: its issuer the policy's, its group the line's */
        const char *want = g->su_unknown ? p->unk_idp : p->rules[g->su_rule].su_idp;
        size_t k = 0;
        while (k < p->napv_issuers && strcmp(p->apv_issuers[k].iss, g->apv_iss)) k++;
        if (k == p->napv_issuers) rc = fail(err, en, "grant", g->apv_line, "approver from an untrusted issuer");
        else if (!want[0] || strcmp(want, g->apv_group)) rc = fail(err, en, "grant", g->apv_line, "approver of another group");
    }
    if (rc == 0) {                            /* v1.51 step 2 (D2, D3): its line's cap */
        uint32_t mc = g->su_unknown ? p->unk_max_count : p->rules[g->su_rule].su_max_count;
        bool one = g->su_unknown ? p->unk_single_use != 0 : p->rules[g->su_rule].su_single_use;
        if (mc && !(seen & 8)) rc = fail(err, en, "grant", ln, "no count under a capped line");
        else if (mc && g->count > mc) rc = fail(err, en, "grant", ln, "count past the line's max_count");
        else if (one && !g->run) rc = fail(err, en, "grant", ln, "no run under a single_use line");
    }
    vdpc_policy_t *tmp = rc == 0 ? calloc(1, sizeof *tmp) : NULL;
    if (rc == 0 && !tmp) rc = fail(err, en, "grant", 0, "out of memory");
    if (rc == 0) {
        char e2[512] = "";
        if (vdpc_load("grant", buf, bl, tmp, e2, sizeof e2) < 0) {
            int el = 0, off = 0;
            if (sscanf(e2, "grant:%d:%n", &el, &off) == 1 && off > 0)
                rc = fail(err, en, "grant", el - hdr, "%s", e2 + off + (e2[off] == ' '));
            else
                rc = fail(err, en, "grant", 0, "%s", e2);
            free(tmp);
            tmp = NULL;
        }
    }
    const vdpc_rule_t *su = rc == 0 && g->su_rule >= 0 ? &p->rules[g->su_rule] : NULL;
    for (size_t i = 0; rc == 0 && i < tmp->n; i++) {
        const vdpc_rule_t *r = &tmp->rules[i];
        if (!r->allow || (su && r->kind != su->kind))
            rc = fail(err, en, "grant", r->line - hdr, "a grant's rule of another kind than its step_up rule");
        else if (r->subj || r->cred || r->hdr[0] || r->subagent[0] || r->mcp_server || r->csubj || r->confined)
            rc = fail(err, en, "grant", r->line - hdr, "a grant's rule with for=, credential=, header= or subagent=");
        else if (r->args && !grant_args_ok(r->args, su))   /* v1.48 step 5 (D6) */
            rc = fail(err, en, "grant", r->line - hdr, "a grant's arguments: drop, set or record-args=, a pointer "
                      "its step_up rule names not (nor the first token of one), or under the `on unknown` line");
        else if (!r->args && !grant_keeps_time(NULL, su))      /* v1.54 (D6) */
            rc = fail(err, en, "grant", r->line - hdr, "a grant without its step_up rule's time matchers");
        else if (r->wild)
            rc = fail(err, en, "grant", r->line - hdr, "a grant's rule with a wildcard host");
    }
    if (rc == 0 && (tmp->n != (size_t)nallow || tmp->nsubjects || tmp->ncreds))
        rc = fail(err, en, "grant", 0, "a grant's lines made more than its rules");
    if (rc == 0) {
        g->rules = tmp->rules;                       /* the grant's now */
        g->n = tmp->n;
        tmp->rules = NULL;
        tmp->n = 0;
    }
    if (tmp) { vdpc_free(tmp); free(tmp); }
    free(buf);
    if (rc < 0) vdpc_grant_free(g);
    return rc;
}
