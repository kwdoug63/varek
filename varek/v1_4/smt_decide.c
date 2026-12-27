// SPDX-License-Identifier: MIT
// smt_decide.c — VAREK SMT decision procedure (v1.14; the v1.10 verification
// program). See smt_decide.h for the fragment, the verdict semantics and the
// soundness obligations.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "smt_decide.h"

#include <arpa/inet.h>
#include <sys/socket.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ------------------------------------------------------------------------ */
/* Flag bits: x86_64 kernel uapi values (asm-generic/fcntl.h). Hard-coded     */
/* because glibc defines some as 0 in userspace (O_LARGEFILE on 64-bit) or as */
/* composites (O_SYNC, O_TMPFILE); checked against <fcntl.h> where possible.  */
/* v1.30: these are VAREK's encoding of open flags on every architecture:     */
/* rules, certificates and recorded open_flags use them. On arm64 four bits   */
/* differ (O_DIRECTORY, O_NOFOLLOW, O_DIRECT, O_LARGEFILE), and the Warden    */
/* translates the kernel's flags (vdp_oflags_from_native, _to_native).        */
/* ------------------------------------------------------------------------ */

#define K_O_ACCMODE    00000003u
#define K_O_CREAT      00000100u
#define K_O_EXCL       00000200u
#define K_O_NOCTTY     00000400u
#define K_O_TRUNC      00001000u
#define K_O_APPEND     00002000u
#define K_O_NONBLOCK   00004000u
#define K_O_DSYNC      00010000u
#define K_FASYNC       00020000u
#define K_O_DIRECT     00040000u
#define K_O_LARGEFILE  00100000u
#define K_O_DIRECTORY  00200000u
#define K_O_NOFOLLOW   00400000u
#define K_O_NOATIME    01000000u
#define K_O_CLOEXEC    02000000u
#define K___O_SYNC     04000000u
#define K_O_PATH      010000000u
#define K___O_TMPFILE 020000000u

#if defined(__x86_64__)
/* the kernel's values are VAREK's */
_Static_assert(K_O_DIRECT    == (unsigned)O_DIRECT,    "O_DIRECT");
_Static_assert(K_O_DIRECTORY == (unsigned)O_DIRECTORY, "O_DIRECTORY");
_Static_assert(K_O_NOFOLLOW  == (unsigned)O_NOFOLLOW,  "O_NOFOLLOW");
_Static_assert((K___O_TMPFILE | K_O_DIRECTORY) == (unsigned)O_TMPFILE, "O_TMPFILE");
#define N_O_DIRECT     K_O_DIRECT
#define N_O_LARGEFILE  K_O_LARGEFILE
#define N_O_DIRECTORY  K_O_DIRECTORY
#define N_O_NOFOLLOW   K_O_NOFOLLOW
#elif defined(__aarch64__)
/* v1.30: arm64's uapi (arch/arm64/include/uapi/asm/fcntl.h) moves four bits;
 * the rest are asm-generic's, as on x86_64 */
#define N_O_DIRECTORY  00040000u
#define N_O_NOFOLLOW   00100000u
#define N_O_DIRECT     00200000u
#define N_O_LARGEFILE  00400000u
_Static_assert(N_O_DIRECT    == (unsigned)O_DIRECT,    "O_DIRECT (arm64)");
_Static_assert(N_O_DIRECTORY == (unsigned)O_DIRECTORY, "O_DIRECTORY (arm64)");
_Static_assert(N_O_NOFOLLOW  == (unsigned)O_NOFOLLOW,  "O_NOFOLLOW (arm64)");
_Static_assert((K___O_TMPFILE | N_O_DIRECTORY) == (unsigned)O_TMPFILE, "O_TMPFILE (arm64)");
#else
#error "VAREK Warden supports x86_64 and aarch64 (the open flags' bit values are each one's uapi)"
#endif
#define N_MOVED (N_O_DIRECT | N_O_LARGEFILE | N_O_DIRECTORY | N_O_NOFOLLOW)
#define K_MOVED (K_O_DIRECT | K_O_LARGEFILE | K_O_DIRECTORY | K_O_NOFOLLOW)
_Static_assert(N_MOVED == K_MOVED, "the moved bits are the same four bits, permuted");

/* v1.30: the kernel's open flags to VAREK's encoding, and back. On x86_64
 * both are the identity; on arm64 the four bits above are permuted among
 * themselves, so each is exact and the other's inverse. */
uint32_t vdp_oflags_from_native(uint32_t f) {
    uint32_t k = f & ~K_MOVED;
    if (f & N_O_DIRECT)    k |= K_O_DIRECT;
    if (f & N_O_LARGEFILE) k |= K_O_LARGEFILE;
    if (f & N_O_DIRECTORY) k |= K_O_DIRECTORY;
    if (f & N_O_NOFOLLOW)  k |= K_O_NOFOLLOW;
    return k;
}

uint32_t vdp_oflags_to_native(uint32_t k) {
    uint32_t f = k & ~K_MOVED;
    if (k & K_O_DIRECT)    f |= N_O_DIRECT;
    if (k & K_O_LARGEFILE) f |= N_O_LARGEFILE;
    if (k & K_O_DIRECTORY) f |= N_O_DIRECTORY;
    if (k & K_O_NOFOLLOW)  f |= N_O_NOFOLLOW;
    return f;
}

_Static_assert(K_O_CREAT     == (unsigned)O_CREAT,     "O_CREAT");
_Static_assert(K_O_EXCL      == (unsigned)O_EXCL,      "O_EXCL");
_Static_assert(K_O_NOCTTY    == (unsigned)O_NOCTTY,    "O_NOCTTY");
_Static_assert(K_O_TRUNC     == (unsigned)O_TRUNC,     "O_TRUNC");
_Static_assert(K_O_APPEND    == (unsigned)O_APPEND,    "O_APPEND");
_Static_assert(K_O_NONBLOCK  == (unsigned)O_NONBLOCK,  "O_NONBLOCK");
_Static_assert(K_O_DSYNC     == (unsigned)O_DSYNC,     "O_DSYNC");
_Static_assert(K_FASYNC      == (unsigned)O_ASYNC,     "O_ASYNC");
_Static_assert(K_O_NOATIME   == (unsigned)O_NOATIME,   "O_NOATIME");
_Static_assert(K_O_CLOEXEC   == (unsigned)O_CLOEXEC,   "O_CLOEXEC");
_Static_assert((K___O_SYNC | K_O_DSYNC) == (unsigned)O_SYNC, "O_SYNC");
_Static_assert(K_O_PATH      == (unsigned)O_PATH,      "O_PATH");
_Static_assert((K_O_ACCMODE | K_O_CREAT | K_O_EXCL | K_O_NOCTTY | K_O_TRUNC |
                K_O_APPEND | K_O_NONBLOCK | K_O_DSYNC | K_FASYNC | K_O_DIRECT |
                K_O_LARGEFILE | K_O_DIRECTORY | K_O_NOFOLLOW | K_O_NOATIME |
                K_O_CLOEXEC | K___O_SYNC | K_O_PATH | K___O_TMPFILE)
               == VDP_KNOWN_OFLAGS, "VDP_KNOWN_OFLAGS");

/* Names for +/- flag clauses. Each maps to its distinguishing bit: O_SYNC is
 * the __O_SYNC bit (glibc's O_SYNC sets it together with O_DSYNC) and
 * O_TMPFILE the __O_TMPFILE bit (O_TMPFILE also sets O_DIRECTORY). The access
 * mode is not a single bit; use access=ro|wo|rw. */
static const struct { const char *name; uint32_t bit; } kFlagNames[] = {
    { "O_CREAT",     K_O_CREAT     }, { "O_EXCL",      K_O_EXCL      },
    { "O_NOCTTY",    K_O_NOCTTY    }, { "O_TRUNC",     K_O_TRUNC     },
    { "O_APPEND",    K_O_APPEND    }, { "O_NONBLOCK",  K_O_NONBLOCK  },
    { "O_DSYNC",     K_O_DSYNC     }, { "O_ASYNC",     K_FASYNC      },
    { "O_DIRECT",    K_O_DIRECT    }, { "O_LARGEFILE", K_O_LARGEFILE },
    { "O_DIRECTORY", K_O_DIRECTORY }, { "O_NOFOLLOW",  K_O_NOFOLLOW  },
    { "O_NOATIME",   K_O_NOATIME   }, { "O_CLOEXEC",   K_O_CLOEXEC   },
    { "O_SYNC",      K___O_SYNC    }, { "O_PATH",      K_O_PATH      },
    { "O_TMPFILE",   K___O_TMPFILE },
};

uint32_t vdp_flag_bit(const char *name) {
    for (size_t i = 0; i < sizeof kFlagNames / sizeof kFlagNames[0]; i++)
        if (!strcmp(name, kFlagNames[i].name)) return kFlagNames[i].bit;
    return 0;
}

const char *vdp_verdict_name(vdp_verdict_t v) {
    switch (v) {
        case VDP_SATISFIED:   return "SATISFIED";
        case VDP_UNSATISFIED: return "UNSATISFIED";
        default:              return "UNKNOWN";
    }
}

const char *vdp_why_name(vdp_why_t w) {
    switch (w) {
        case VDP_WHY_RULE:           return "rule";
        case VDP_WHY_NO_RULE:        return "no_rule";
        case VDP_WHY_LENGTH_GUARD:   return "length_guard";
        case VDP_WHY_UNKNOWN_FLAGS:  return "unknown_flag_bits";
        case VDP_WHY_SYMBOLIC_MIXED: return "symbolic_flags_mixed";
        case VDP_WHY_ENUM_BOUND:     return "enumeration_bound";
        case VDP_WHY_ACCESS_MODE_3:  return "access_mode_3";
    }
    return "unknown";
}

const char *vdp_verb_name(vdp_verb_t v) {
    switch (v) {
        case VDP_ALLOW:   return "allow";
        case VDP_DENY:    return "deny";
        case VDP_STEP_UP: return "step_up";
        case VDP_DEFER:   return "defer";
    }
    return "?";
}

const char *vdp_kind_name(vdp_kind_t k) {
    switch (k) {
        case VDP_KIND_PATH: return "path";
        case VDP_KIND_HOST: return "host";
        case VDP_KIND_EXEC: return "exec";
        case VDP_KIND_REQUEST: return "request";
        case VDP_KIND_MCP: return "mcp";
    }
    return "?";
}

/* ------------------------------------------------------------------------ */
/* String programs (v1.14)                                                   */
/* ------------------------------------------------------------------------ */
/*
 * Every string atom of the bounded string fragment compiles to a program: a
 * sequence of tokens, each one of
 *
 *   ONE(S)   exactly one byte from the set S
 *   STAR(S)  zero or more bytes from S
 *   SEGS     the regular expression (.*\/)? : empty, or any bytes ending in
 *            '/'. The glob unit slash-star-star-slash compiles to ONE('/')
 *            followed by SEGS.
 *
 * Sets never contain byte 0. A program with tokens t_0..t_{n-1} defines a
 * nondeterministic automaton without epsilon moves except the forward skip over
 * STAR and SEGS tokens:
 *
 *   position state k (0 <= k <= n)   the first k tokens are matched; n accepts
 *   inner state k                    inside SEGS token k (read some bytes, want '/')
 *
 * Glob patterns compile to programs at load and are matched by simulating the
 * automaton on a bitset of states (vdp_decide). prefix / exact / suffix /
 * contains compile to programs only for the reachability search; vdp_decide
 * matches them with memcmp / memmem.
 */

enum { T_ONE = 0, T_STAR = 1, T_SEGS = 2 };
#define TYPE_IS_STRETCH(t) ((t) == T_STAR || (t) == T_SEGS)

struct vdp_tok { uint8_t type; uint16_t set; };
typedef struct { uint64_t w[4]; } bset_t;

struct vdp_prog {
    size_t          ntok;
    struct vdp_tok *tok;
    size_t          nsets;
    bset_t         *sets;
    size_t          w1;         /* words per half of a state set (bits 0..ntok) */
    /* Necessary conditions, checked before the automaton runs (vdp_decide's
     * hot path): every match starts with pre[0..npre), ends with
     * suf[0..nsuf), contains mid[0..nmid) (the longest run of single-byte
     * tokens), has at least minlen bytes, and exactly minlen if exact. */
    size_t          npre, nsuf, nmid, minlen;
    bool            exact;
    unsigned char  *pre, *suf, *mid;
    /* Word-parallel step tables (bit k = token k): bm[b * w1 ..] the tokens
     * whose set holds byte b; the tokens that are ONE, STAR, SEGS, and
     * STAR or SEGS (the forward skips). */
    uint64_t       *bm, *onem, *starm, *segsm, *skipm;
    bool            noq;        /* v1.26.1 review: no SEGS run takes '?' (reachability of request rules) */
};

static inline bool bs_has(const bset_t *s, unsigned b) { return (s->w[b >> 6] >> (b & 63)) & 1; }
static inline void bs_add(bset_t *s, unsigned b) { s->w[b >> 6] |= 1ull << (b & 63); }

static bset_t bs_any(void) {            /* 1..255 */
    bset_t s = { { ~0ull, ~0ull, ~0ull, ~0ull } };
    s.w[0] &= ~1ull;
    return s;
}
static bset_t bs_notslash(void) {       /* 1..255 minus '/' */
    bset_t s = bs_any();
    s.w['/' >> 6] &= ~(1ull << ('/' & 63));
    return s;
}
static bset_t bs_one(unsigned char b) { bset_t s = { { 0, 0, 0, 0 } }; bs_add(&s, b); return s; }
static bool bs_eq(const bset_t *a, const bset_t *b) { return !memcmp(a, b, sizeof *a); }

struct pbuild { struct vdp_prog *p; size_t tcap, scap; };

static int pb_set(struct pbuild *b, const bset_t *s) {
    for (size_t i = 0; i < b->p->nsets; i++)
        if (bs_eq(&b->p->sets[i], s)) return (int)i;
    if (b->p->nsets == b->scap) {
        size_t nc = b->scap ? b->scap * 2 : 8;
        bset_t *ns = realloc(b->p->sets, nc * sizeof *ns);
        if (!ns) return -1;
        b->p->sets = ns;
        b->scap = nc;
    }
    b->p->sets[b->p->nsets] = *s;
    return (int)b->p->nsets++;
}

static int pb_tok(struct pbuild *b, int type, const bset_t *s) {
    int si = 0;
    if (s && (si = pb_set(b, s)) < 0) return -1;
    if (b->p->ntok == b->tcap) {
        size_t nc = b->tcap ? b->tcap * 2 : 16;
        struct vdp_tok *nt = realloc(b->p->tok, nc * sizeof *nt);
        if (!nt) return -1;
        b->p->tok = nt;
        b->tcap = nc;
    }
    b->p->tok[b->p->ntok].type = (uint8_t)type;
    b->p->tok[b->p->ntok].set = (uint16_t)si;
    b->p->ntok++;
    return 0;
}

static void prog_free(struct vdp_prog *p) {
    if (!p) return;
    free(p->tok);
    free(p->sets);
    free(p->pre);
    free(p->suf);
    free(p->mid);
    free(p->bm);
    free(p->onem);
    free(p);
}

/* The byte of a singleton set, or -1. */
static int bs_single(const bset_t *s) {
    int n = 0, b = -1;
    for (int w = 0; w < 4; w++) {
        n += __builtin_popcountll(s->w[w]);
        if (s->w[w]) b = w * 64 + __builtin_ctzll(s->w[w]);
    }
    return n == 1 ? b : -1;
}

static struct vdp_prog *prog_new(struct pbuild *b) {
    memset(b, 0, sizeof *b);
    b->p = calloc(1, sizeof *b->p);
    return b->p;
}

static struct vdp_prog *prog_done(struct pbuild *b) {
    struct vdp_prog *p = b->p;
    p->w1 = (p->ntok + 1 + 63) / 64;
    /* Literal prefix and suffix, minimum length (fast rejection). */
    p->exact = true;
    for (size_t k = 0; k < p->ntok; k++) {
        if (p->tok[k].type == T_ONE) p->minlen++;
        else p->exact = false;
    }
    size_t k = 0;
    while (k < p->ntok && p->tok[k].type == T_ONE && bs_single(&p->sets[p->tok[k].set]) >= 0) k++;
    p->npre = k;
    k = p->ntok;
    while (k > 0 && p->tok[k - 1].type == T_ONE && bs_single(&p->sets[p->tok[k - 1].set]) >= 0) k--;
    p->nsuf = p->ntok - k;
    p->pre = malloc(p->npre + 1);
    p->suf = malloc(p->nsuf + 1);
    /* Longest run of single-byte tokens: any match holds it as a substring. */
    size_t best = 0, bstart = 0, run = 0;
    for (size_t i = 0; i < p->ntok; i++) {
        if (p->tok[i].type == T_ONE && bs_single(&p->sets[p->tok[i].set]) >= 0) {
            if (++run > best) { best = run; bstart = i + 1 - run; }
        } else run = 0;
    }
    p->nmid = best;
    p->mid = malloc(best + 1);
    if (!p->mid) { prog_free(p); return NULL; }
    for (size_t i = 0; i < best; i++) p->mid[i] = (unsigned char)bs_single(&p->sets[p->tok[bstart + i].set]);
    size_t W = p->w1;
    p->bm = calloc(256 * W, sizeof *p->bm);
    p->onem = calloc(4 * W, sizeof *p->onem);
    if (!p->pre || !p->suf || !p->bm || !p->onem) { prog_free(p); return NULL; }
    p->starm = p->onem + W;
    p->segsm = p->onem + 2 * W;
    p->skipm = p->onem + 3 * W;
    for (size_t i = 0; i < p->ntok; i++) {
        uint64_t bit = 1ull << (i & 63);
        size_t w = i >> 6;
        const struct vdp_tok *tk = &p->tok[i];
        if (tk->type == T_ONE) p->onem[w] |= bit;
        else if (tk->type == T_STAR) p->starm[w] |= bit;
        else p->segsm[w] |= bit;
        if (tk->type != T_ONE) p->skipm[w] |= bit;
        if (tk->type != T_SEGS)
            for (unsigned c = 1; c < 256; c++)
                if (bs_has(&p->sets[tk->set], c)) p->bm[c * W + w] |= bit;
    }
    for (size_t i = 0; i < p->npre; i++) p->pre[i] = (unsigned char)bs_single(&p->sets[p->tok[i].set]);
    for (size_t i = 0; i < p->nsuf; i++)
        p->suf[i] = (unsigned char)bs_single(&p->sets[p->tok[p->ntok - p->nsuf + i].set]);
    return p;
}

/* Literal-based atoms as programs (for the reachability search). */
static struct vdp_prog *prog_from_atom(vdp_str_op_t op, const char *c, size_t len) {
    struct pbuild b;
    if (!prog_new(&b)) return NULL;
    bset_t any = bs_any();
    int rc = 0;
    if (op == VDP_STR_SUFFIX || op == VDP_STR_CONTAINS) rc |= pb_tok(&b, T_STAR, &any);
    for (size_t i = 0; i < len && !rc; i++) {
        bset_t one = bs_one((unsigned char)c[i]);
        rc |= pb_tok(&b, T_ONE, &one);
    }
    if (op == VDP_STR_PREFIX || op == VDP_STR_CONTAINS) rc |= pb_tok(&b, T_STAR, &any);
    if (rc) { prog_free(b.p); return NULL; }
    return prog_done(&b);
}

/* Compile a glob. Returns NULL with a message in emsg on a malformed pattern
 * (or out of memory). v1.26.1 review: with noq, no wildcard takes '?' (a
 * request rule without a query, for the reachability search: its language
 * is the glob's strings without a '?'); with tail, the program then takes a
 * '?' and anything after it (a deny rule's path with a query). */
static struct vdp_prog *prog_glob_x(const char *c, size_t len, bool noq, bool tail, char *emsg, size_t en);
static struct vdp_prog *prog_glob(const char *c, size_t len, char *emsg, size_t en) {
    return prog_glob_x(c, len, false, false, emsg, en);
}
static struct vdp_prog *prog_glob_x(const char *c, size_t len, bool noq, bool tail, char *emsg, size_t en) {
    struct pbuild b;
    if (!prog_new(&b)) { snprintf(emsg, en, "out of memory"); return NULL; }
    bset_t any = bs_any(), ns = bs_notslash();
    bset_t any_all = any;
    if (noq) { any.w['?' >> 6] &= ~(1ull << ('?' & 63)); ns.w['?' >> 6] &= ~(1ull << ('?' & 63)); }
    bool after_slash = false;     /* previous token is an unescaped '/' (or SEGS) */
    int wild = 0;
    size_t i = 0;
#define FAIL(...) do { snprintf(emsg, en, __VA_ARGS__); prog_free(b.p); return NULL; } while (0)
#define TOK(ty, s) do { if (pb_tok(&b, (ty), (s)) < 0) FAIL("out of memory"); } while (0)
    while (i < len) {
        unsigned char ch = (unsigned char)c[i];
        if (ch == '\\') {
            if (i + 1 >= len) FAIL("glob ends in a lone backslash");
            bset_t one = bs_one((unsigned char)c[i + 1]);
            TOK(T_ONE, &one);
            after_slash = false;
            i += 2;
        } else if (ch == '*') {
            if (i + 1 < len && c[i + 1] == '*') {
                if (i + 2 < len && c[i + 2] == '*') FAIL("'***' in a glob is ambiguous");
                if (after_slash && i + 2 < len && c[i + 2] == '/') {
                    TOK(T_SEGS, NULL);          /* the '/' before is already a token */
                    i += 3;
                    after_slash = true;
                } else {
                    TOK(T_STAR, &any);
                    i += 2;
                    after_slash = false;
                }
            } else {
                TOK(T_STAR, &ns);
                i += 1;
                after_slash = false;
            }
            wild++;
        } else if (ch == '?') {
            TOK(T_ONE, &ns);
            wild++;
            after_slash = false;
            i++;
        } else if (ch == '[') {
            size_t j = i + 1;
            bool neg = false;
            if (j < len && (c[j] == '!' || c[j] == '^')) { neg = true; j++; }
            bset_t m = { { 0, 0, 0, 0 } };
            bool first = true, closed = false;
            while (j < len) {
                unsigned char x = (unsigned char)c[j];
                if (x == ']' && !first) { closed = true; j++; break; }
                first = false;
                if (x == '\\') {
                    if (j + 1 >= len) FAIL("glob ends in a lone backslash");
                    x = (unsigned char)c[++j];
                }
                j++;
                unsigned char y = x;
                if (j + 1 < len && c[j] == '-' && c[j + 1] != ']') {
                    j++;
                    y = (unsigned char)c[j];
                    if (y == '\\') {
                        if (j + 1 >= len) FAIL("glob ends in a lone backslash");
                        y = (unsigned char)c[++j];
                    }
                    j++;
                    if (y < x) FAIL("bad range %c-%c in a glob class", x, y);
                }
                for (unsigned v = x; v <= y; v++) {
                    if (v == '/') FAIL("'/' in a glob class never matches; write it outside the class");
                    bs_add(&m, v);
                }
            }
            if (!closed) FAIL("unterminated '[' in a glob");
            if (neg) {
                for (int w = 0; w < 4; w++) m.w[w] = ns.w[w] & ~m.w[w];
            }
            if (noq) m.w['?' >> 6] &= ~(1ull << ('?' & 63));
            TOK(T_ONE, &m);
            wild++;
            after_slash = false;
            i = j;
        } else {
            bset_t one = bs_one(ch);
            TOK(T_ONE, &one);
            after_slash = (ch == '/');
            i++;
        }
        if (wild > VDP_GLOB_MAX_WILD) FAIL("more than %d wildcards in a glob", VDP_GLOB_MAX_WILD);
    }
    if (tail) {
        bset_t q = bs_one('?');
        TOK(T_ONE, &q);
        TOK(T_STAR, &any_all);
    }
#undef TOK
#undef FAIL
    struct vdp_prog *pr = prog_done(&b);
    if (pr) pr->noq = noq;
    return pr;
}

/* Automaton state sets. A set is 2 * w1 words: bits 0..ntok of the first half
 * are the position states, bit k of the second half is "inside SEGS token k".
 * Every step is word-parallel over the tables built in prog_done, so a step
 * costs O(ntok / 64) whatever the number of active states. */
#define PW(p) (2 * (p)->w1)
#define ST_MAXW (2 * ((VDP_STR_MAX + 3 + 63) / 64))   /* ntok <= VDP_STR_MAX + 2 */

static inline bool st_has(const uint64_t *S, size_t q) { return (S[q >> 6] >> (q & 63)) & 1; }

/* Forward skips: a position state k whose token is STAR or SEGS also puts
 * k + 1 in the set, transitively along a run of such tokens. With K the skip
 * mask and Y = P & K, the sum Y + K carries from each bit of Y to the end of
 * its run of K (runs are separated by a 0 bit, which stops the carry), and
 * (Y + K) ^ K holds exactly the bits from the lowest bit of Y in each run to
 * one past the run's end. */
static void prog_close(const struct vdp_prog *p, uint64_t *S) {
    size_t W = p->w1;
    uint64_t c = 0;
    for (size_t w = 0; w < W; w++) {
        uint64_t k = p->skipm[w], y = S[w] & k;
        uint64_t s = y + k;
        uint64_t c1 = s < y;
        uint64_t s2 = s + c;
        uint64_t c2 = s2 < s;
        S[w] |= s2 ^ k;
        c = c1 | c2;
    }
}

static void prog_start(const struct vdp_prog *p, uint64_t *S) {
    memset(S, 0, PW(p) * sizeof *S);
    S[0] = 1;
    prog_close(p, S);
}

/* T := step(S, b); returns true if T is non-empty. */
static bool prog_step(const struct vdp_prog *p, const uint64_t *S, unsigned b, uint64_t *T) {
    size_t W = p->w1;
    const uint64_t *P = S, *I = S + W, *m = p->bm + (size_t)b * W;
    uint64_t *TP = T, *TI = T + W;
    uint64_t carry = 0, carry2 = 0;
    bool slash = (b == '/');
    for (size_t w = 0; w < W; w++) {
        uint64_t aw = P[w] & m[w];
        uint64_t one = aw & p->onem[w];
        uint64_t segs = P[w] & p->segsm[w];
        uint64_t in = I[w] | segs;                 /* SEGS: any byte stays inside */
        if (p->noq && b == '?') in = 0;            /* v1.26.1 review: but '?', in a request rule */
        TI[w] = in;
        TP[w] = (one << 1) | carry | (aw & p->starm[w]);
        carry = one >> 63;
        if (slash) {                               /* '/' ends the segment run */
            TP[w] |= (in << 1) | carry2;
            carry2 = in >> 63;
        }
    }
    prog_close(p, TP);
    for (size_t w = 0; w < 2 * W; w++) if (T[w]) return true;
    return false;
}

static bool prog_match(const struct vdp_prog *p, const char *s, size_t sl) {
    if (sl < p->minlen || (p->exact && sl != p->minlen)) return false;
    if (memcmp(s, p->pre, p->npre) || memcmp(s + sl - p->nsuf, p->suf, p->nsuf)) return false;
    if (p->nmid > p->npre && p->nmid > p->nsuf && !memmem(s, sl, p->mid, p->nmid)) return false;
    uint64_t A[ST_MAXW], B[ST_MAXW];
    uint64_t *S = A, *T = B;
    /* The literal prefix matched above; the only way through it is one token
     * per byte, so the automaton resumes in state npre. */
    memset(S, 0, PW(p) * sizeof *S);
    S[p->npre >> 6] |= 1ull << (p->npre & 63);
    prog_close(p, S);
    for (size_t i = p->npre; i < sl; i++) {
        unsigned b = (unsigned char)s[i];
        if (!b || !prog_step(p, S, b, T)) return false;
        uint64_t *x = S; S = T; T = x;
    }
    return st_has(S, p->ntok);
}

const char *vdp_matcher_prefix(const vdp_rule_t *r) {
    switch (r->s.op) {
        case VDP_STR_PREFIX:   return r->kind == VDP_KIND_PATH ? "" : "prefix ";
        case VDP_STR_EQ:       return r->kind == VDP_KIND_EXEC ? "" : "exact ";
        case VDP_STR_HOST:     return "";
        case VDP_STR_SUFFIX:   return "suffix ";
        case VDP_STR_CONTAINS: return "contains ";
        case VDP_STR_GLOB:     return "glob ";
    }
    return "";
}

/* v1.15: a witness that a glob matches, for the certificate. Runs the
 * automaton from the start (no fast path), keeps every state set, and walks
 * back from the accepting state to the start, recording for each STAR and
 * SEGS token the span of s it took. Returns 1 with the spans, 0 if s does not
 * match, -1 on allocation failure. */
static int prog_witness(const struct vdp_prog *p, const char *s, size_t sl,
                        uint32_t (*span)[2], size_t maxspan, size_t *nspan) {
    size_t W = PW(p), w1 = p->w1, n = p->ntok;
    uint64_t *S = malloc((sl + 1) * W * sizeof *S);
    long *start = malloc((n + 1) * sizeof *start), *end = malloc((n + 1) * sizeof *end);
    if (!S || !start || !end) { free(S); free(start); free(end); return -1; }
    int rc = 0;
    prog_start(p, S);
    for (size_t i = 0; i < sl; i++) {
        unsigned b = (unsigned char)s[i];
        if (!b || !prog_step(p, S + i * W, b, S + (i + 1) * W)) goto out;
    }
    if (!st_has(S + sl * W, n)) goto out;
    for (size_t k = 0; k <= n; k++) start[k] = end[k] = -1;

    /* Backward walk. (pos, q, in): position state q, or inside SEGS token q. */
    size_t pos = sl, q = n;
    bool in = false;
#define POS(P, Q) st_has(S + (P) * W, (Q))
#define INS(P, Q) st_has(S + (P) * W + w1, (Q))
#define TYPE(K) (p->tok[K].type)
#define TAKES(K, B) bs_has(&p->sets[p->tok[K].set], (B))
    while (pos > 0 || q > 0 || in) {
        if (in) {                                  /* inside SEGS token q, pos > 0 */
            if (POS(pos - 1, q)) { in = false; pos--; start[q] = (long)pos; }
            else if (INS(pos - 1, q)) pos--;
            else { rc = -1; goto out; }
            continue;
        }
        if (q < n && (TYPE(q) == T_STAR || TYPE(q) == T_SEGS)) start[q] = (long)pos;
        unsigned b = pos ? (unsigned char)s[pos - 1] : 0;
        if (q > 0 && TYPE(q - 1) != T_ONE && POS(pos, q - 1)) {
            /* the skip over token q-1 (STAR ends, or SEGS is empty) */
            end[q - 1] = (long)pos;
            q--;
        } else if (pos > 0 && q > 0 && TYPE(q - 1) == T_ONE && TAKES(q - 1, b) && POS(pos - 1, q - 1)) {
            pos--; q--;
        } else if (pos > 0 && q < n && TYPE(q) == T_STAR && TAKES(q, b) && POS(pos - 1, q)) {
            pos--;                                 /* the star took one more byte */
        } else if (pos > 0 && q > 0 && TYPE(q - 1) == T_SEGS && b == '/' &&
                   (POS(pos - 1, q - 1) || INS(pos - 1, q - 1))) {
            end[q - 1] = (long)pos;                /* SEGS ends with this '/' */
            if (POS(pos - 1, q - 1)) { pos--; q--; start[q] = (long)pos; }
            else { pos--; q--; in = true; }
        } else { rc = -1; goto out; }              /* cannot happen: S is exact */
    }
    /* The walk ends in the start state, which may be inside a first STAR. */
    if (n > 0 && TYPE(0) == T_STAR) start[0] = 0;
#undef POS
#undef INS
#undef TYPE
#undef TAKES
    *nspan = 0;
    for (size_t k = 0; k < n; k++) {
        if (TYPE_IS_STRETCH(p->tok[k].type)) {
            if (*nspan >= maxspan || start[k] < 0 || end[k] < start[k]) { rc = -1; goto out; }
            span[*nspan][0] = (uint32_t)start[k];
            span[*nspan][1] = (uint32_t)end[k];
            (*nspan)++;
        }
    }
    rc = 1;
out:
    free(S); free(start); free(end);
    return rc;
}

static int cert_rules(const vdp_rule_t *rules, size_t nr, int rule_index, const char *s, vdp_cert_t *c);
static size_t mcp_base_len(const char *s, size_t sl);     /* v1.48 step 1 */

int vdp_certificate(const vdp_policy_t *p, int rule_index, const char *s, vdp_cert_t *c) {
    return cert_rules(p->rules, p->n, rule_index, s, c);
}

/* v1.46 step 1 */
int vdp_certificate_lbl(const vdp_policy_t *p, int rule_index, uint64_t held, const char *s,
                        vdp_cert_t *c) {
    int rc = cert_rules(p->rules, p->n, rule_index, s, c);
    c->held = held;
    return rc;
}

/* v1.42 */
int vdp_grant_certificate(const vdp_grant_t *g, int grant_rule, const char *s, vdp_cert_t *c) {
    return cert_rules(g->rules, g->n, grant_rule, s, c);
}

static int cert_rules(const vdp_rule_t *rules, size_t nr, int rule_index, const char *s, vdp_cert_t *c) {
    memset(c, 0, sizeof *c);
    c->rule = rule_index;
    if (rule_index < 0) return 0;                  /* symbolic, several rules */
    if ((size_t)rule_index >= nr) return -1;
    const vdp_str_atom_t *a = &rules[rule_index].s;
    size_t sl = strnlen(s, VDP_STR_MAX + 1);
    if (a->op == VDP_STR_CONTAINS) {
        const char *hit = memmem(s, sl, a->c, a->len);
        if (!hit) return -1;
        c->wkind = VDP_WIT_OFFSET;
        c->off = (uint32_t)(hit - s);
        return 0;
    }
    if (a->op == VDP_STR_GLOB) {
        size_t ns = 0;
        /* v1.48 step 1 (D8): an mcp rule's glob is on the object's base; its
         * arguments, if any, the checker reads from the object itself */
        if (rules[rule_index].kind == VDP_KIND_MCP) sl = mcp_base_len(s, sl);
        const char *q = a->qmode ? memchr(s, '?', sl) : NULL;   /* v1.26.1 review */
        if (q && a->qmode == VDP_Q_ALLOW) return -1;
        if (q) sl = (size_t)(q - s);              /* a deny rule without a query: on the path */
        if (prog_witness(a->prog, s, sl, c->span, VDP_GLOB_MAX_WILD, &ns) != 1) return -1;
        c->wkind = VDP_WIT_SPANS;
        c->nspan = (uint32_t)ns;
        return 0;
    }
    return 0;
}

/* v1.16: the policy's glob size, in tokens (at most VDP_GLOB_MAX_TOTAL). With
 * the length bound it bounds the matching work of one decision. */
size_t vdp_policy_glob_tokens(const vdp_policy_t *p) {
    size_t t = 0;
    for (size_t i = 0; i < p->n; i++)
        if (p->rules[i].s.prog) t += p->rules[i].s.prog->ntok;
    return t;
}

void vdp_policy_free(vdp_policy_t *p) {
    if (!p) return;
    /* v1.48 step 1: and a rule's arguments, the one being read when the load
     * failed too (rules[n], zeroed when it began) */
    for (size_t i = 0; i < p->n + (p->n < VDP_MAX_RULES ? 1 : 0); i++) {
        if (i < p->n) {
            prog_free(p->rules[i].s.prog);
            p->rules[i].s.prog = NULL;
        }
        vdp_args_t *A = p->rules[i].args;
        if (!A) continue;
        for (int k = 0; k < A->n + (A->n < VDP_ARG_MAX ? 1 : 0); k++) prog_free(A->a[k].prog);
        free(A);
        p->rules[i].args = NULL;
    }
}

/* ------------------------------------------------------------------------ */
/* Policy parsing                                                            */
/* ------------------------------------------------------------------------ */

static int vdp_policy_load_inner(const char *path, FILE *f, vdp_policy_t *p, char *err, size_t errlen);

/* v1.55, v1.56 step 1: a `hook` line's values. A UUID in lowercase 8-4-4-4-12
 * hex (Claude Enterprise's tenant_id; Entra's tid and appid as Microsoft
 * writes them in a token). */
static bool hook_uuid_ok(const char *u) {
    if (strlen(u) != 36) return false;
    for (int k = 0; k < 36; k++)
        if (!((k == 8 || k == 13 || k == 18 || k == 23) ? u[k] == '-'
              : ((u[k] >= '0' && u[k] <= '9') || (u[k] >= 'a' && u[k] <= 'f'))))
            return false;
    return true;
}

/* v1.56 step 1 (D2): an audience= is a UUID as above, or https://HOST[/PATH]:
 * HOST lowercase labels of a-z 0-9 '-', 1 to 63 each, at least two, at most
 * 253 bytes, no port; PATH '/' and A-Z a-z 0-9 '.' '_' '~' '/' '-'; at most
 * VDP_HOOK_AUD_MAX bytes in all. Compared with a token's aud byte for byte. */
static bool hook_aud_ok(const char *a) {
    if (hook_uuid_ok(a)) return true;
    if (strlen(a) > VDP_HOOK_AUD_MAX || strncmp(a, "https://", 8)) return false;
    const char *h = a + 8, *e = h;
    while (*e && *e != '/') e++;
    if (e - h < 1 || e - h > 253) return false;
    size_t ll = 0;
    int labels = 1;
    for (const char *q = h; q < e; q++) {
        if (*q == '.') { if (!ll) return false; ll = 0; labels++; continue; }
        if (!((*q >= 'a' && *q <= 'z') || (*q >= '0' && *q <= '9') || *q == '-') || ++ll > 63) return false;
    }
    if (!ll || labels < 2) return false;
    for (const char *q = e; *q; q++)
        if (!((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') || (*q >= '0' && *q <= '9') ||
              *q == '.' || *q == '_' || *q == '~' || *q == '/' || *q == '-'))
            return false;
    return true;
}

/* v1.56 step 1 (D4): environments= and agents=: 1 to 32 IDs, each 1 to 128
 * of A-Z a-z 0-9 '.' '_' '-', separated by commas, none twice */
static bool hook_list_ok(const char *l) {
    const char *id[32];
    size_t len[32], n = 0;
    const char *q = l;
    for (;;) {
        const char *b = q;
        while ((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') || (*q >= '0' && *q <= '9') ||
               *q == '.' || *q == '_' || *q == '-')
            q++;
        size_t m = (size_t)(q - b);
        if (m < 1 || m > 128 || n == 32 || (*q && *q != ',')) return false;
        for (size_t i = 0; i < n; i++)
            if (len[i] == m && !memcmp(id[i], b, m)) return false;
        id[n] = b; len[n] = m; n++;
        if (!*q) return true;
        q++;
    }
}

/* v1.57 step 1 (D3, D12): an issuer= or base= is https://HOST[:PORT][/PATH]:
 * HOST and PATH as an audience's (above), PORT 1 to 65535 with no leading 0,
 * at most VDP_HOOK_AUD_MAX bytes in all. A base doesn't end in '/' (a route
 * adds one); an issuer may, as Auth0's does. Compared byte for byte. */
static bool hook_url_ok(const char *a, bool base) {
    size_t al = strlen(a);
    if (al > VDP_HOOK_AUD_MAX || strncmp(a, "https://", 8)) return false;
    const char *h = a + 8, *e = h;
    while (*e && *e != '/' && *e != ':') e++;
    if (e - h < 1 || e - h > 253) return false;
    size_t ll = 0;
    int labels = 1;
    for (const char *q = h; q < e; q++) {
        if (*q == '.') { if (!ll) return false; ll = 0; labels++; continue; }
        if (!((*q >= 'a' && *q <= 'z') || (*q >= '0' && *q <= '9') || *q == '-') || ++ll > 63) return false;
    }
    if (!ll || (labels < 2 && (base || e - h != 9 || memcmp(h, "localhost", 9)))) return false;
    if (*e == ':') {
        unsigned long v = 0;
        int nd = 0;
        const char *q = e + 1;
        if (*q == '0') return false;
        for (; *q >= '0' && *q <= '9'; q++) { v = v * 10 + (unsigned long)(*q - '0'); if (++nd > 5) return false; }
        if (!nd || v > 65535 || (*q && *q != '/')) return false;
        e = q;
    }
    for (const char *q = e; *q; q++)
        if (!((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') || (*q >= '0' && *q <= '9') ||
              *q == '.' || *q == '_' || *q == '~' || *q == '/' || *q == '-'))
            return false;
    if (base && a[al - 1] == '/') return false;
    return true;
}

/* v1.57 step 1 (D3): clients=: 1 to 16 IDs, each 1 to 255 of A-Z a-z 0-9
 * '.' '_' '-' '~' ':' '/' (a DCR client ID, or the URL of ChatGPT's client
 * metadata document), separated by commas, none twice */
static bool hook_clients_ok(const char *l) {
    const char *id[16];
    size_t len[16], n = 0;
    const char *q = l;
    for (;;) {
        const char *b = q;
        while ((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') || (*q >= '0' && *q <= '9') ||
               *q == '.' || *q == '_' || *q == '-' || *q == '~' || *q == ':' || *q == '/')
            q++;
        size_t m = (size_t)(q - b);
        if (m < 1 || m > 255 || n == 16 || (*q && *q != ',')) return false;
        for (size_t i = 0; i < n; i++)
            if (len[i] == m && !memcmp(id[i], b, m)) return false;
        id[n] = b; len[n] = m; n++;
        if (!*q) return true;
        q++;
    }
}

/* v1.57 step 1 (D3): user-header=: X- (either case) and 1 to 62 more of
 * A-Z a-z 0-9 '-', not X-Forwarded-* or X-Real-IP (a reverse proxy's own),
 * so it can't name a header HTTP, MCP or the upstream's auth reads */
static bool hook_header_ok(const char *h) {
    size_t n = strlen(h);
    if (n < 3 || n > VDP_HOOK_HEADER_MAX || (h[0] != 'x' && h[0] != 'X') || h[1] != '-') return false;
    for (size_t i = 2; i < n; i++)
        if (!((h[i] >= 'a' && h[i] <= 'z') || (h[i] >= 'A' && h[i] <= 'Z') || (h[i] >= '0' && h[i] <= '9') ||
              h[i] == '-'))
            return false;
    return strncasecmp(h, "x-forwarded-", 12) && strcasecmp(h, "x-real-ip");
}

/* v1.58 step 1 (docs/security/v1.58-gemini-enterprise.md, D3): a gemini
 * line's audience=, what the organization's provider puts in aud: 1 to
 * VDP_HOOK_AUD_MAX of a client ID's characters (a URL, api://default, or an
 * application's UUID). Compared byte for byte. */
static bool hook_audience_ok(const char *a) {
    size_t n = strlen(a);
    return n >= 1 && n <= VDP_HOOK_AUD_MAX && !strchr(a, ',') && hook_clients_ok(a);
}

/* v1.60 step 1 (docs/security/v1.60-agent-gateway.md, D13): an Agent
 * Gateway's resource name, projects/P/locations/L/agentGateways/N: P 1 to
 * 128 of a-z 0-9 '-' '.' ':' (a project ID, one of a domain's, or a number),
 * L and N 1 to 63 of a-z 0-9 '-', none starting with a mark. */
static bool hook_gateway_ok(const char *g) {
    static const char *const kPre[] = { "projects/", "/locations/", "/agentGateways/" };
    const char *q = g;
    for (int k = 0; k < 3; k++) {
        size_t pl = strlen(kPre[k]);
        if (strncmp(q, kPre[k], pl)) return false;
        q += pl;
        const char *b = q;
        while ((*q >= 'a' && *q <= 'z') || (*q >= '0' && *q <= '9') ||
               (q > b && (*q == '-' || (k == 0 && (*q == '.' || *q == ':')))))
            q++;
        if (q == b || q - b > (k == 0 ? 128 : 63)) return false;
    }
    return !*q;
}

/* v1.57 step 1 (D12): see smt_decide.h */
int vdp_hook_route(const vdp_policy_t *p, size_t g, char *url, size_t un) {
    if (!vdp_hook_forwards(p) || g >= p->ngw || strncmp(p->gw_url[g], "https://", 8)) return -1;
    const char *path = strchr(p->gw_url[g] + 8, '/');
    if (!path) return -1;
    int w = p->gw_port[g] == 443 ? snprintf(url, un, "%s/%s%s", p->hook_base, p->gw_host[g], path)
                                 : snprintf(url, un, "%s/%s:%u%s", p->hook_base, p->gw_host[g], p->gw_port[g], path);
    return w < 0 || (size_t)w >= un ? -1 : 0;
}

/* v1.56 step 1 (D3): see smt_decide.h */
int vdp_copilot_tool_url(const char *type, char *url, size_t un) {
    char k[129];
    size_t n = strlen(type);
    if (n < 1 || n > 128) return -1;
    for (size_t i = 0; i < n; i++) {
        char c = type[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return -1;
        k[i] = c;
    }
    k[n] = '\0';
    static const char sfx[] = "tooldefinition";
    size_t sl = sizeof sfx - 1;
    if (n > sl && !strcmp(k + n - sl, sfx)) k[n -= sl] = '\0';
    if (n > 63) return -1;
    int w = snprintf(url, un, "https://%s.copilot.invalid/", k);
    return w < 0 || (size_t)w >= un ? -1 : 0;
}

static int perr(char *err, size_t errlen, const char *path, int line,
                const char *fmt, ...) {
    if (err && errlen) {
        int n = snprintf(err, errlen, "%s:%d: ", path, line);
        if (n < 0) n = 0;
        if ((size_t)n < errlen) {
            va_list ap;
            va_start(ap, fmt);
            vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
            va_end(ap);
        }
    }
    return -1;
}

/* v1.26 section 5: `http://HOST:PORT` (one trailing '/' allowed): HOST a host
 * name (LDH labels of 1 to 63 bytes, at most 253 in all, not ending in a
 * numeric label; lowercased) or a dotted IPv4 address (no leading zeros);
 * PORT 1 to 65535. NULL, with host and port written, or the reason. */
static const char *upstream_parse(const char *v, char host[254], unsigned *port) {
    if (!strncmp(v, "https://", 8))
        return "an https:// upstream is not taken (v1.26.0: http://host:port)";
    if (strncmp(v, "http://", 7)) return "the upstream must be http://host:port";
    const char *a = v + 7;
    size_t n = strlen(a);
    if (n && a[n - 1] == '/') n--;
    if (memchr(a, '@', n)) return "an upstream with credentials (they are not taken in a policy file)";
    const char *colon = NULL;
    for (size_t i = 0; i < n; i++) {
        if (a[i] == '/' || a[i] == '?' || a[i] == '#' || a[i] == '[') return "the upstream must be http://host:port";
        if (a[i] == ':') colon = a + i;
    }
    if (!colon) return "the upstream needs a port (http://host:port)";
    size_t hl = (size_t)(colon - a), pl = n - hl - 1;
    unsigned long x = 0;
    if (pl == 0 || pl > 5 || colon[1] == '0') return "the upstream's port is 1 to 65535";
    for (size_t i = 0; i < pl; i++) {
        if (colon[1 + i] < '0' || colon[1 + i] > '9') return "the upstream's port is 1 to 65535";
        x = x * 10 + (unsigned long)(colon[1 + i] - '0');
    }
    if (x == 0 || x > 65535) return "the upstream's port is 1 to 65535";
    if (hl == 0 || hl > 253) return "the upstream's host is not a host name or an IPv4 address";
    bool numeric = true;
    for (size_t i = 0; i < hl; i++) if (!(a[i] == '.' || (a[i] >= '0' && a[i] <= '9'))) numeric = false;
    if (numeric) {
        int parts = 0;
        size_t i = 0;
        while (i <= hl && parts < 5) {
            size_t s0 = i;
            unsigned long o = 0;
            while (i < hl && a[i] != '.') { o = o * 10 + (unsigned long)(a[i] - '0'); i++; }
            size_t dl = i - s0;
            if (dl == 0 || dl > 3 || (dl > 1 && a[s0] == '0') || o > 255)
                return "the upstream's host is not a host name or an IPv4 address";
            parts++;
            i++;
        }
        if (parts != 4) return "the upstream's host is not a host name or an IPv4 address";
    } else {
        size_t label = 0;
        bool digits = true;
        for (size_t i = 0; i < hl; i++) {
            char c = a[i];
            if (c == '.') {
                if (label == 0 || a[i - 1] == '-') return "the upstream's host is not a host name or an IPv4 address";
                label = 0;
                digits = true;
                continue;
            }
            bool d = c >= '0' && c <= '9';
            if (!(d || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') ||
                (c == '-' && label == 0) || ++label > 63)
                return "the upstream's host is not a host name or an IPv4 address";
            if (!d) digits = false;
        }
        if (label == 0 || a[hl - 1] == '-' || digits)
            return "the upstream's host is not a host name or an IPv4 address";
    }
    for (size_t i = 0; i < hl; i++) host[i] = (char)(a[i] >= 'A' && a[i] <= 'Z' ? a[i] + 32 : a[i]);
    host[hl] = '\0';
    *port = (unsigned)x;
    return NULL;
}

/* "<digits>.<digits>", nothing else (sscanf would also take signs and
 * spaces); -1 otherwise. */
static int parse_version(const char *s, int *maj, int *mn) {
    int *out[2] = { maj, mn };
    for (int part = 0; part < 2; part++) {
        long v = 0;
        int nd = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10 + (*s++ - '0');
            if (++nd > 6) return -1;
        }
        if (!nd) return -1;
        *out[part] = (int)v;
        if (part == 0 && *s++ != '.') return -1;
    }
    return *s ? -1 : 0;
}

/* Is t a flag clause (syntactically)? Used to tell a matcher keyword from a
 * v1.13 constant that happens to be spelt like one. */
static bool is_flag_clause(const char *t) {
    return !strcmp(t, "readonly") || !strcmp(t, "write") || !strcmp(t, "access=ro") || !strcmp(t, "access=wo") ||
           !strcmp(t, "access=rw") || ((t[0] == '+' || t[0] == '-') && vdp_flag_bit(t + 1));
}

static const struct { const char *name; vdp_str_op_t op; } kMatchers[] = {
    { "exact", VDP_STR_EQ }, { "prefix", VDP_STR_PREFIX }, { "suffix", VDP_STR_SUFFIX },
    { "contains", VDP_STR_CONTAINS }, { "glob", VDP_STR_GLOB },
};

/* Merge (mask, value) into a rule's bitvector atom; -1 on contradiction. */
static int bv_add(vdp_bv_atom_t *b, uint32_t mask, uint32_t value) {
    uint32_t overlap = b->mask & mask;
    if ((b->value & overlap) != (value & overlap)) return -1;
    b->mask  |= mask;
    b->value |= value & mask;
    return 0;
}

int vdp_policy_load(const char *path, vdp_policy_t *p, char *err, size_t errlen) {
    memset(p, 0, sizeof(*p));
    FILE *f = fopen(path, "re");
    if (!f) return perr(err, errlen, path, 0, "cannot open: %s", strerror(errno));
    int rc = vdp_policy_load_inner(path, f, p, err, errlen);
    if (rc < 0) { vdp_policy_free(p); p->n = 0; }
    return rc;
}

int vdp_policy_load_mem(const char *name, const char *buf, size_t len, vdp_policy_t *p,
                        char *err, size_t errlen) {
    memset(p, 0, sizeof(*p));
    if (len == 0) return 0;                        /* an empty policy: no rules */
    FILE *f = fmemopen((void *)buf, len, "r");
    if (!f) return perr(err, errlen, name, 0, "cannot read policy: %s", strerror(errno));
    int rc = vdp_policy_load_inner(name, f, p, err, errlen);
    if (rc < 0) { vdp_policy_free(p); p->n = 0; }
    return rc;
}

/* v1.26.1: a request rule's METHOD and URL (see smt_decide.h), written to r
 * as the glob over the request object; NULL, or the reason. */
static bool unreserved(unsigned c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_' || c == '~';
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static const char *request_parse(const char *method, const char *url, vdp_rule_t *r) {
    size_t ml = strlen(method);
    bool any = ml == 1 && method[0] == '*';
    if (!any) {
        if (ml == 0 || ml > 20) return "a method is `*` or 1 to 20 letters A-Z (GET, POST, ...)";
        for (size_t i = 0; i < ml; i++)
            if (method[i] < 'A' || method[i] > 'Z') return "a method is `*` or 1 to 20 letters A-Z (GET, POST, ...)";
    }
    const char *scheme;
    unsigned defport;
    const char *a;
    if (!strncmp(url, "https://", 8)) { scheme = "https"; defport = 443; a = url + 8; }
    else if (!strncmp(url, "http://", 7)) { scheme = "http"; defport = 80; a = url + 7; }
    else return "a request URL starts with https:// or http://";
    const char *slash = strchr(a, '/');
    if (!slash) return "a request URL needs a path (https://host/...)";
    size_t al = (size_t)(slash - a);
    const char *colon = memchr(a, ':', al);
    size_t hl = colon ? (size_t)(colon - a) : al;
    unsigned port = defport;
    if (colon) {
        size_t pl = al - hl - 1;
        unsigned long x = 0;
        if (pl == 0 || pl > 5 || colon[1] == '0') return "a request URL's port is 1 to 65535";
        for (size_t i = 0; i < pl; i++) {
            if (colon[1 + i] < '0' || colon[1 + i] > '9') return "a request URL's port is 1 to 65535";
            x = x * 10 + (unsigned long)(colon[1 + i] - '0');
        }
        if (x == 0 || x > 65535) return "a request URL's port is 1 to 65535";
        port = (unsigned)x;
    }
    if (hl == 0 || hl > 253 + 2) return "a request URL's host is a host name or *.<suffix>";
    char host[256];
    memcpy(host, a, hl);
    host[hl] = '\0';
    char why[160];
    bool wild = hl >= 2 && host[0] == '*' && host[1] == '.';
    if (wild) {
        char g[VDP_STR_MAX + 1];
        if (vdp_host_wildcard_glob(host, hl, g, sizeof g, why, sizeof why) < 0) {
            static __thread char msg[200];
            snprintf(msg, sizeof msg, "bad wildcard host in a request URL: %s", why);
            return msg;
        }
    } else {
        int nf = vdp_host_name_form(host, hl, why, sizeof why);
        if (nf == 0) return "a request rule names a host, not an address";
        if (nf < 0) {
            static __thread char msg[200];
            snprintf(msg, sizeof msg, "bad host in a request URL: %s", why);
            return msg;
        }
    }
    /* the path and query */
    const char *path = slash;
    size_t pl = strlen(path);
    bool query = false;
    size_t seg = 1;                     /* start of the current segment (after its '/') */
    for (size_t i = 0; i <= pl; i++) {
        unsigned char c = i < pl ? (unsigned char)path[i] : 0;
        if (!query && (i == pl || c == '/' || c == '?')) {
            if (i > 0) {
                size_t sl = i - seg;
                bool last = i == pl || c == '?';
                if (sl == 0 && !last) return "a request path has no empty segment ('//')";
                if ((sl == 1 && path[seg] == '.') || (sl == 2 && path[seg] == '.' && path[seg + 1] == '.'))
                    return "a request path has no '.' or '..' segment";
            }
            seg = i + 1;
            if (c == '?') query = true;
            continue;
        }
        if (i == pl) break;
        if (c < 0x21 || c > 0x7e) return "a request path is bytes 0x21 to 0x7e";
        if (c == '\\' || c == ';' || c == '#') return "a request path has no '\\', ';' or '#'";
        if (c == '%') {
            int h1 = i + 1 < pl ? hexval(path[i + 1]) : -1, h2 = i + 2 < pl ? hexval(path[i + 2]) : -1;
            if (h1 < 0 || h2 < 0) return "a '%' in a request path starts an escape %XX";
            unsigned v = (unsigned)(h1 * 16 + h2);
            if (v == '/' || v == '\\' || unreserved(v))
                return "a request path does not percent-encode '/', '\\' or an unreserved byte (A-Z a-z 0-9 - . _ ~)";
        }
        if (c == '?') {
            if (query) return "a request URL has at most one '?'";
            query = true;
        }
    }
    /* the glob */
    char g[VDP_STR_MAX + 1];
    int n = snprintf(g, sizeof g, "%s %s://%s%s:%u", any ? "*" : method, scheme, wild ? "?" : "",
                     host, port);
    if (n < 0 || (size_t)n >= sizeof g) return "a request rule's object is over 4,095 bytes";
    size_t gl = (size_t)n;
    for (size_t i = 0; i < pl; i++) {
        if (path[i] == '?') { if (gl + 2 > VDP_STR_MAX) return "a request rule's object is over 4,095 bytes"; g[gl++] = '\\'; }
        if (gl + 1 > VDP_STR_MAX) return "a request rule's object is over 4,095 bytes";
        g[gl++] = path[i];
    }
    g[gl] = '\0';
    memcpy(r->s.c, g, gl + 1);
    r->s.len = gl;
    r->s.op = VDP_STR_GLOB;
    const char *rh = wild ? host + 2 : host;   /* a valid name: at most 253 bytes */
    size_t rhl = strlen(rh);
    if (rhl >= sizeof r->req_host) return "a request URL's host is over 253 bytes";
    memcpy(r->req_host, rh, rhl + 1);
    r->req_wild = wild;
    r->req_port = port;
    return NULL;
}

/* v1.28: a credential's name, [a-z][a-z0-9_]{0,31}. */
static bool cred_name_ok(const char *n) {
    size_t l = strlen(n);
    if (l < 1 || l > 32 || n[0] < 'a' || n[0] > 'z') return false;
    for (size_t i = 1; i < l; i++)
        if (!((n[i] >= 'a' && n[i] <= 'z') || (n[i] >= '0' && n[i] <= '9') || n[i] == '_')) return false;
    return true;
}

/* v1.28: STORE:REF (smt_decide.h); NULL and the store, or why not. */
static const char *cred_ref_parse(const char *t, int *store, const char **ref) {
    const char *c = strchr(t, ':');
    if (!c) return "a credential's store is file:, vault: or aws-sm:";
    size_t sl = (size_t)(c - t);
    const char *r = c + 1;
    size_t rl = strlen(r);
    if (sl == 4 && !strncmp(t, "file", 4)) *store = VDP_CRED_FILE;
    else if (sl == 5 && !strncmp(t, "vault", 5)) *store = VDP_CRED_VAULT;
    else if (sl == 6 && !strncmp(t, "aws-sm", 6)) *store = VDP_CRED_AWSSM;
    else return "a credential's store is file:, vault: or aws-sm:";
    if (rl < 1 || rl > 1024) return "a credential's reference is 1 to 1024 bytes";
    for (size_t i = 0; i < rl; i++)
        if ((unsigned char)r[i] < 0x21 || (unsigned char)r[i] > 0x7e)
            return "a credential's reference is printable ASCII";
    if (*store == VDP_CRED_FILE) {
        if (r[0] != '/' || rl < 2 || r[rl - 1] == '/' || strstr(r, "//") || strstr(r, "/./") ||
            strstr(r, "/../") || !strcmp(r + rl - 2, "/.") || (rl >= 3 && !strcmp(r + rl - 3, "/..")))
            return "file: takes an absolute path, without \".\", \"..\", \"//\" or a trailing \"/\"";
    } else if (*store == VDP_CRED_VAULT) {
        const char *h = strchr(r, '#');
        if (!h || strchr(h + 1, '#') || h == r || r[0] == '/' || !h[1])
            return "vault: takes PATH#FIELD (one '#', a path not starting with '/', a field)";
        for (const char *q = h + 1; *q; q++)
            if (!((*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z') || (*q >= '0' && *q <= '9') ||
                  *q == '_' || *q == '.' || *q == '-'))
                return "a vault field is letters, digits, '_', '.' and '-'";
    } else {
        if (strncmp(r, "arn:", 4) || !strstr(r, ":secretsmanager:"))
            return "aws-sm: takes a Secrets Manager ARN (arn:...:secretsmanager:...)";
    }
    *ref = r;
    return NULL;
}

/* v1.28.1: an https:// URL of at most max bytes, printable, with a host. */
static bool https_url_ok(const char *u, size_t max) {
    size_t l = strlen(u);
    if (l < 9 || l > max || strncmp(u, "https://", 8) || u[8] == '/' || u[8] == '?' || u[8] == '#') return false;
    for (size_t i = 0; i < l; i++)
        if ((unsigned char)u[i] < 0x21 || (unsigned char)u[i] > 0x7e) return false;
    return true;
}

/* v1.42 step 7: notify= may also be http:// to a loopback address: a
 * literal 127.0.0.0/8 address or [::1], with an optional :PORT (1 to
 * 65535), then the end or '/', '?' or '#' (a local relay; a name such as
 * localhost is not taken, since what it resolves to is the host's to say) */
static bool loopback_http_url_ok(const char *u, size_t max) {
    size_t l = strlen(u);
    if (l < 8 || l > max || strncmp(u, "http://", 7)) return false;
    for (size_t i = 0; i < l; i++)
        if ((unsigned char)u[i] < 0x21 || (unsigned char)u[i] > 0x7e) return false;
    const char *p = u + 7;
    if (!strncmp(p, "[::1]", 5)) p += 5;
    else {
        for (int o = 0; o < 4; o++) {
            if (o && *p++ != '.') return false;
            unsigned v = 0;
            int nd = 0;
            while (nd < 4 && *p >= '0' && *p <= '9') { v = v * 10 + (unsigned)(*p++ - '0'); nd++; }
            if (nd < 1 || nd > 3 || v > 255 || (o == 0 && v != 127)) return false;
        }
    }
    if (*p == ':') {
        p++;
        unsigned v = 0;
        int nd = 0;
        while (nd < 6 && *p >= '0' && *p <= '9') { v = v * 10 + (unsigned)(*p++ - '0'); nd++; }
        if (nd < 1 || nd > 5 || v < 1 || v > 65535) return false;
    }
    return !*p || *p == '/' || *p == '?' || *p == '#';
}

/* v1.42: a step_up or defer rule's option (and the `on unknown` line's):
 * its kind, or -1 when tok is none (a rule's own token). v1.51 step 1
 * (docs/security/v1.51-grant-count.md, D1): max_count=N and single_use, the
 * cap on a grantable line's grants. */
enum { SUO_MODE, SUO_APPROVERS, SUO_TIMEOUT, SUO_SCOPE, SUO_NOTIFY, SUO_UNTIL, SUO_ESCALATE, SUO_MAXCOUNT,
       SUO_SINGLE, SUO_N };
static int su_option_kind(const char *o) {
    return !strncmp(o, "mode=", 5) ? SUO_MODE : !strncmp(o, "approvers=", 10) ? SUO_APPROVERS :
           !strncmp(o, "timeout=", 8) ? SUO_TIMEOUT : !strncmp(o, "scope=", 6) ? SUO_SCOPE :
           !strncmp(o, "notify=", 7) ? SUO_NOTIFY : !strncmp(o, "until=", 6) ? SUO_UNTIL :
           !strcmp(o, "escalate") ? SUO_ESCALATE : !strncmp(o, "max_count=", 10) ? SUO_MAXCOUNT :
           !strcmp(o, "single_use") ? SUO_SINGLE : -1;
}

/* v1.42 step 5: a marker's path: absolute, 2 to VDP_DF_UNTIL_MAX bytes of
 * 0x21 to 0x7e, no empty, `.` or `..` component, not ending in '/' */
static bool until_path_ok(const char *v) {
    size_t l = strlen(v);
    if (l < 2 || l > VDP_DF_UNTIL_MAX || v[0] != '/' || v[l - 1] == '/') return false;
    for (size_t i = 0; i < l; i++) if ((unsigned char)v[i] < 0x21 || (unsigned char)v[i] > 0x7e) return false;
    for (const char *c = v; c; c = strchr(c + 1, '/')) {
        const char *e = strchr(c + 1, '/');
        size_t cl = e ? (size_t)(e - c - 1) : strlen(c + 1);
        if (cl == 0 || (cl == 1 && c[1] == '.') || (cl == 2 && c[1] == '.' && c[2] == '.')) return false;
    }
    return true;
}

/* v1.42: a Unix group name, as useradd(8) allows: [a-z_][a-z0-9_-]{0,31},
 * or ending in '$' */
static bool unix_group_ok(const char *v, size_t vl) {
    bool g = vl >= 1 && vl <= 32 && ((v[0] >= 'a' && v[0] <= 'z') || v[0] == '_');
    for (size_t j = 1; g && j < vl; j++)
        g = (v[j] >= 'a' && v[j] <= 'z') || (v[j] >= '0' && v[j] <= '9') ||
            v[j] == '_' || v[j] == '-' || (v[j] == '$' && j == vl - 1);
    return g;
}

/* v1.47 step 1: an identity provider's group, as a token's groups claim
 * names it: 1 to VDP_IDP_GROUP_MAX bytes of 0x21 to 0x7e but ',' */
static bool idp_group_ok(const char *v, size_t vl) {
    if (vl < 1 || vl > VDP_IDP_GROUP_MAX) return false;
    for (size_t j = 0; j < vl; j++)
        if ((unsigned char)v[j] < 0x21 || (unsigned char)v[j] > 0x7e || v[j] == ',') return false;
    return true;
}

/* v1.42: approvers=GROUP; v1.47 step 1: or idp:GROUP, or one of each,
 * comma-separated. Fills unix and idp ("" : none). NULL, or why not. */
static const char *approvers_value(const char *v, char unix_g[33], char idp[VDP_IDP_GROUP_MAX + 1]) {
    unix_g[0] = idp[0] = '\0';
    const char *bad = "approvers= is a Unix group name ([a-z_][a-z0-9_-]{0,31}), idp:GROUP, or one of each, "
                      "comma-separated";
    for (int n = 0;; n++) {
        const char *e = strchr(v, ',');
        size_t l = e ? (size_t)(e - v) : strlen(v);
        if (n == 2) return bad;
        if (l > 4 && !strncmp(v, "idp:", 4)) {
            if (idp[0] || !idp_group_ok(v + 4, l - 4)) return bad;
            memcpy(idp, v + 4, l - 4);
            idp[l - 4] = '\0';
        } else {
            if (unix_g[0] || !unix_group_ok(v, l)) return bad;
            memcpy(unix_g, v, l);
            unix_g[l] = '\0';
        }
        if (!e) return NULL;
        v = e + 1;
    }
}

/* v1.42: read the options tok[0..n) of a step_up rule (verb VDP_STEP_UP:
 * mode=, approvers=, timeout=, scope=, notify=), a defer rule (VDP_DEFER:
 * until=, approvers=, timeout=, scope=, escalate) or the `on unknown defer`
 * line (unknown: approvers=, timeout=, scope=, escalate) into r. NULL, or
 * why not. v1.51 step 1 (D1): each of them may also take max_count=N or
 * single_use (not both; single_use is held as su_max_count 1 and
 * su_single_use); the callers check the version, and where a cap is taken. */
static const char *su_options(char *const *tok, int n, vdp_verb_t verb, vdp_rule_t *r, bool unknown) {
    bool seen[SUO_N] = { false };
    for (int i = 0; i < n; i++) {
        const char *o = tok[i];
        int k = su_option_kind(o);
        if (k < 0) return "an option the line does not take";
        bool cap = k == SUO_MAXCOUNT || k == SUO_SINGLE;          /* v1.51 step 1 */
        bool ok = cap || (verb == VDP_STEP_UP ? k <= SUO_NOTIFY
                : unknown ? (k == SUO_APPROVERS || k == SUO_TIMEOUT || k == SUO_SCOPE || k == SUO_ESCALATE)
                          : (k == SUO_APPROVERS || k == SUO_TIMEOUT || k == SUO_SCOPE || k == SUO_UNTIL ||
                             k == SUO_ESCALATE));
        if (!ok) return verb == VDP_STEP_UP ? "until= and escalate are a defer rule's"
                                            : "mode= and notify= are a step_up rule's";
        if (seen[k]) return "an option given twice";
        seen[k] = true;
        const char *v = k == SUO_ESCALATE || k == SUO_SINGLE ? "" : strchr(o, '=') + 1;
        if (k == SUO_MODE) {
            if (!strcmp(v, "grant")) r->su_mode = VDP_SU_GRANT;
            else if (!strcmp(v, "hold")) r->su_mode = VDP_SU_HOLD;
            else return "mode= is grant or hold";
        } else if (k == SUO_APPROVERS) {
            /* a Unix group name, as useradd(8) allows; v1.47 step 1: or an
             * identity provider's group, idp:GROUP, or one of each */
            const char *bad = approvers_value(v, r->su_approvers, r->su_idp);
            if (bad) return bad;
        } else if (k == SUO_TIMEOUT) {
            char *end = NULL;
            errno = 0;
            unsigned long t = v[0] >= '1' && v[0] <= '9' ? strtoul(v, &end, 10) : 0;
            if (!end || *end || errno || t < 1 || t > VDP_SU_TIMEOUT_MAX) return "timeout= is 1 to 3600 seconds";
            r->su_timeout = (uint32_t)t;
        } else if (k == SUO_SCOPE) {
            if (!strcmp(v, "thread")) r->su_scope = VDP_SCOPE_THREAD;
            else if (!strcmp(v, "run")) r->su_scope = VDP_SCOPE_RUN;
            else return "scope= is thread or run";
        } else if (k == SUO_NOTIFY) {
            if (!https_url_ok(v, VDP_SU_NOTIFY_MAX) && !loopback_http_url_ok(v, VDP_SU_NOTIFY_MAX))
                return "notify= is an https:// URL of at most 512 bytes (or http:// to 127.0.0.0/8 or [::1])";
            memcpy(r->su_notify, v, strlen(v) + 1);
        } else if (k == SUO_UNTIL) {
            if (!until_path_ok(v))
                return "until= is an absolute path of at most 255 bytes of 0x21 to 0x7e, with no empty, . or .. part";
            memcpy(r->df_until, v, strlen(v) + 1);
        } else if (k == SUO_MAXCOUNT) {                        /* v1.51 step 1 */
            char *end = NULL;
            errno = 0;
            unsigned long c = v[0] >= '1' && v[0] <= '9' ? strtoul(v, &end, 10) : 0;
            if (!end || *end || errno || c < 1 || c > VDP_MAX_COUNT_MAX) return "max_count= is 1 to 1000000";
            r->su_max_count = (uint32_t)c;
        } else if (k == SUO_SINGLE) {
            r->su_single_use = true;
        } else {
            r->su_escalate = true;
        }
    }
    if (seen[SUO_MAXCOUNT] && seen[SUO_SINGLE]) return "single_use is max_count=1 and more: give one of them";
    if (r->su_single_use) r->su_max_count = 1;
    return NULL;
}

/* v1.51 step 1 (D1): a line's cap needs `require warden 1.51`; NULL, or why not */
static const char *cap_version(const vdp_rule_t *o, int req_maj, int req_min) {
    if (o->su_max_count && !(req_maj > 1 || (req_maj == 1 && req_min >= 51)))
        return "max_count= and single_use need `require warden 1.51` before them";
    return NULL;
}

/* v1.28.1: a SPIFFE trust domain, [a-z0-9._-]{1,255}, starting with a
 * letter or a digit. */
static bool spiffe_domain_ok(const char *d) {
    size_t l = strlen(d);
    if (l < 1 || l > 255 || !((d[0] >= 'a' && d[0] <= 'z') || (d[0] >= '0' && d[0] <= '9'))) return false;
    for (size_t i = 0; i < l; i++)
        if (!((d[i] >= 'a' && d[i] <= 'z') || (d[i] >= '0' && d[i] <= '9') || d[i] == '.' || d[i] == '_' ||
              d[i] == '-'))
            return false;
    return true;
}

/* v1.28: an HTTP token (RFC 9110 tchar) of 1 to max bytes. */
static bool http_token_ok(const char *t, size_t len, size_t max) {
    if (len < 1 || len > max) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)t[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              (c && strchr("!#$%&'*+-.^_`|~", c))))
            return false;
    }
    return true;
}

/* v1.28: a header that frames the request or the connection, never a
 * credential's (smt_decide.h). */
static bool header_framing(const char *h) {
    static const char *const kFraming[] = {
        "host", "content-length", "transfer-encoding", "connection", "upgrade", "te",
        "trailer", "keep-alive", "proxy-connection", "proxy-authorization",
    };
    for (size_t i = 0; i < sizeof kFraming / sizeof kFraming[0]; i++)
        if (!strcasecmp(h, kFraming[i])) return true;
    return false;
}

/* v1.26.1: max_body=N[k|m]; 0 and the value, or -1. */
static int max_body_parse(const char *v, uint32_t *out) {
    size_t n = strlen(v);
    uint64_t mul = 1;
    if (n && (v[n - 1] == 'k' || v[n - 1] == 'm')) { mul = v[n - 1] == 'k' ? 1024 : 1048576; n--; }
    if (n == 0 || n > 7 || v[0] < '1' || v[0] > '9') return -1;
    uint64_t x = 0;
    for (size_t i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') return -1;
        x = x * 10 + (uint64_t)(v[i] - '0');
    }
    x *= mul;
    if (x > VDP_MAX_BODY_LIMIT) return -1;
    *out = (uint32_t)x;
    return 0;
}

/* v1.31: the canonical form of an MCP server's URL (smt_decide.h). The host
 * and port are also written to host (256 bytes) and *port when not NULL. */
static const char *mcp_url_x(const char *u, bool https_only, char *out, size_t outn,
                             char *host, unsigned *portp) {
    const char *scheme, *a;
    unsigned port;
    if (!strncmp(u, "https://", 8)) { scheme = "https"; port = 443; a = u + 8; }
    else if (!strncmp(u, "http://", 7) && !https_only) { scheme = "http"; port = 80; a = u + 7; }
    else return https_only ? "an MCP server's URL here starts with https://"
                           : "an MCP server's URL starts with https:// or http://";
    const char *slash = strchr(a, '/');
    size_t al = slash ? (size_t)(slash - a) : strlen(a);
    const char *colon = memchr(a, ':', al);
    size_t hl = colon ? (size_t)(colon - a) : al;
    if (colon) {
        size_t pl = al - hl - 1;
        unsigned long x = 0;
        if (pl == 0 || pl > 5 || colon[1] == '0') return "an MCP server's port is 1 to 65535";
        for (size_t i = 0; i < pl; i++) {
            if (colon[1 + i] < '0' || colon[1 + i] > '9') return "an MCP server's port is 1 to 65535";
            x = x * 10 + (unsigned long)(colon[1 + i] - '0');
        }
        if (x == 0 || x > 65535) return "an MCP server's port is 1 to 65535";
        port = (unsigned)x;
    }
    if (hl == 0 || hl > 253) return "an MCP server's host is a host name";
    char h[256], why[160];
    memcpy(h, a, hl);
    h[hl] = '\0';
    if (memchr(h, '@', hl)) return "an MCP server's URL has no user information";
    if (memchr(h, '*', hl)) return "an MCP server's host is a host name, not a wildcard";
    int nf = vdp_host_name_form(h, hl, why, sizeof why);
    if (nf == 0) return "an MCP server's host is a host name, not an address";
    if (nf < 0) return "an MCP server's host is not a valid host name";
    const char *path = slash ? slash : "/";
    size_t pl = strlen(path);
    size_t seg = 1;
    for (size_t i = 0; i <= pl; i++) {
        unsigned char c = i < pl ? (unsigned char)path[i] : 0;
        if (i == pl || c == '/') {
            if (i > 0) {
                size_t sl = i - seg;
                if (sl == 0 && i != pl) return "an MCP server's path has no empty segment ('//')";
                if ((sl == 1 && path[seg] == '.') || (sl == 2 && path[seg] == '.' && path[seg + 1] == '.'))
                    return "an MCP server's path has no '.' or '..' segment";
            }
            seg = i + 1;
            continue;
        }
        if (c < 0x21 || c > 0x7e) return "an MCP server's path is bytes 0x21 to 0x7e";
        if (strchr("\\;#?*[]", c)) return "an MCP server's path has no query, fragment, wildcard, '\\' or ';'";
        if (c == '%') {
            int h1 = i + 1 < pl ? hexval(path[i + 1]) : -1, h2 = i + 2 < pl ? hexval(path[i + 2]) : -1;
            if (h1 < 0 || h2 < 0) return "a '%' in an MCP server's path starts an escape %XX";
            unsigned v = (unsigned)(h1 * 16 + h2);
            if (v == '/' || v == '\\' || unreserved(v))
                return "an MCP server's path does not percent-encode '/', '\\' or an unreserved byte";
        }
    }
    int n = snprintf(out, outn, "%s://%s:%u%s", scheme, h, port, path);
    if (n < 0 || (size_t)n >= outn) return "an MCP server's URL is too long";
    if (host) memcpy(host, h, hl + 1);
    if (portp) *portp = port;
    return NULL;
}

int vdp_gateway_of(const vdp_policy_t *p, const char *name) {
    for (size_t g = 0; g < p->ngw; g++) if (!strcmp(p->gw_host[g], name)) return (int)g;
    return -1;
}

const char *vdp_mcp_url(const char *u, bool https_only, char *out, size_t outn) {
    return mcp_url_x(u, https_only, out, outn, NULL, NULL);
}

/* ------------------------------------------------------------------------ */
/* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md): an MCP call's        */
/* arguments: pointers, canonical JSON scalars                               */
/* ------------------------------------------------------------------------ */

/* RFC 6901's pointer as D2 bounds it: '/' then 1 to VDP_ARG_DEPTH non-empty
 * tokens of 0x21 to 0x7e, '~' only as ~0 or ~1, no token "-", at most
 * VDP_ARG_PTR bytes */
static bool arg_ptr_ok(const char *p) {
    size_t l = strlen(p);
    if (l < 2 || l > VDP_ARG_PTR || p[0] != '/') return false;
    int depth = 0;
    size_t tstart = 1;
    for (size_t i = 1; i <= l; i++) {
        if (i == l || p[i] == '/') {
            size_t tl = i - tstart;
            if (tl == 0) return false;                         /* "//" or a trailing '/' */
            if (tl == 1 && p[tstart] == '-') return false;     /* the array's end: no element */
            if (++depth > VDP_ARG_DEPTH) return false;
            tstart = i + 1;
            continue;
        }
        unsigned char c = (unsigned char)p[i];
        if (c < 0x21 || c > 0x7e) return false;
        if (c == '~' && (i + 1 >= l || (p[i + 1] != '0' && p[i + 1] != '1'))) return false;
    }
    return true;
}


/* A JSON string's bytes (j[0] == '"' ... j[jl - 1] == '"'), decoded into out
 * (UTF-8; \uXXXX pairs joined). Returns the length, or -1: malformed, a lone
 * surrogate, a raw byte below 0x20, invalid UTF-8, or over outn - 1. */
static int json_str_decode(const char *j, size_t jl, char *out, size_t outn) {
    if (jl < 2 || j[0] != '"' || j[jl - 1] != '"') return -1;
    size_t o = 0;
    for (size_t i = 1; i < jl - 1;) {
        unsigned char c = (unsigned char)j[i];
        unsigned long cp;
        if (c == '"') return -1;
        if (c < 0x20) return -1;
        if (c != '\\') {
            /* a raw UTF-8 sequence, checked whole */
            size_t n = c < 0x80 ? 1 : (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 0;
            if (!n || i + n > jl - 1) return -1;
            cp = n == 1 ? c : n == 2 ? (c & 0x1f) : n == 3 ? (c & 0x0f) : (c & 0x07);
            for (size_t k = 1; k < n; k++) {
                unsigned char d = (unsigned char)j[i + k];
                if ((d & 0xc0) != 0x80) return -1;
                cp = (cp << 6) | (d & 0x3f);
            }
            if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && (cp < 0x10000 || cp > 0x10ffff)) ||
                (cp >= 0xd800 && cp <= 0xdfff)) return -1;
            if (o + n >= outn) return -1;
            memcpy(out + o, j + i, n);
            o += n;
            i += n;
            continue;
        }
        if (i + 1 >= jl - 1) return -1;
        char e = j[i + 1];
        i += 2;
        if (e == 'u') {
            if (i + 4 > jl - 1) return -1;
            cp = 0;
            for (int k = 0; k < 4; k++) {
                int h = hexval((char)j[i + k]);
                if (h < 0) return -1;
                cp = (cp << 4) | (unsigned long)h;
            }
            i += 4;
            if (cp >= 0xdc00 && cp <= 0xdfff) return -1;
            if (cp >= 0xd800 && cp <= 0xdbff) {
                if (i + 6 > jl - 1 || j[i] != '\\' || j[i + 1] != 'u') return -1;
                unsigned long lo = 0;
                for (int k = 0; k < 4; k++) {
                    int h = hexval((char)j[i + 2 + k]);
                    if (h < 0) return -1;
                    lo = (lo << 4) | (unsigned long)h;
                }
                if (lo < 0xdc00 || lo > 0xdfff) return -1;
                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                i += 6;
            }
        } else {
            cp = e == '"' ? '"' : e == '\\' ? '\\' : e == '/' ? '/' : e == 'b' ? 8 : e == 'f' ? 12 :
                 e == 'n' ? 10 : e == 'r' ? 13 : e == 't' ? 9 : 0x110000;
            if (cp == 0x110000) return -1;
        }
        unsigned char u[4];
        size_t n = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
        if (n == 1) u[0] = (unsigned char)cp;
        else if (n == 2) { u[0] = (unsigned char)(0xc0 | (cp >> 6)); u[1] = (unsigned char)(0x80 | (cp & 0x3f)); }
        else if (n == 3) { u[0] = (unsigned char)(0xe0 | (cp >> 12)); u[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f));
                           u[2] = (unsigned char)(0x80 | (cp & 0x3f)); }
        else { u[0] = (unsigned char)(0xf0 | (cp >> 18)); u[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3f));
               u[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f)); u[3] = (unsigned char)(0x80 | (cp & 0x3f)); }
        if (o + n >= outn) return -1;
        memcpy(out + o, u, n);
        o += n;
    }
    out[o] = '\0';
    return (int)o;
}

/* D4: a decoded string's canonical JSON: '"' and '\\' escaped, \b \f \n \r
 * \t, other bytes below 0x20 as \u00xx, the rest as they are */
static int json_str_encode(const char *s, size_t sl, char *out, size_t outn) {
    size_t o = 0;
    if (outn < 3) return -1;
    out[o++] = '"';
    for (size_t i = 0; i < sl; i++) {
        unsigned char c = (unsigned char)s[i];
        char e[7];
        size_t el;
        if (c == '"' || c == '\\') { e[0] = '\\'; e[1] = (char)c; el = 2; }
        else if (c == 8 || c == 12 || c == 10 || c == 13 || c == 9) {
            e[0] = '\\'; e[1] = c == 8 ? 'b' : c == 12 ? 'f' : c == 10 ? 'n' : c == 13 ? 'r' : 't'; el = 2;
        } else if (c < 0x20) { snprintf(e, sizeof e, "\\u%04x", c); el = 6; }
        else { e[0] = (char)c; el = 1; }
        if (o + el + 2 > outn) return -1;
        memcpy(out + o, e, el);
        o += el;
    }
    out[o++] = '"';
    out[o] = '\0';
    return (int)o;
}

int vdp_mcp_json_canon(const char *j, size_t jl, bool ascii_only, char *out, size_t outn) {
    if (!jl || !outn) return -1;
    if (j[0] == '"') {
        char dec[VDP_STR_MAX + 1];
        int dl = json_str_decode(j, jl, dec, sizeof dec);
        if (dl < 0) return -1;
        if (ascii_only)
            for (int i = 0; i < dl; i++)
                if ((unsigned char)dec[i] < 0x20 || (unsigned char)dec[i] > 0x7e) return -1;
        return json_str_encode(dec, (size_t)dl, out, outn);
    }
    if ((jl == 4 && !memcmp(j, "true", 4)) || (jl == 5 && !memcmp(j, "false", 5)) || (jl == 4 && !memcmp(j, "null", 4))) {
        if (jl + 1 > outn) return -1;
        memcpy(out, j, jl);
        out[jl] = '\0';
        return (int)jl;
    }
    /* a number, by JSON's grammar: -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)? */
    size_t i = 0;
    if (j[i] == '-') i++;
    if (i >= jl || j[i] < '0' || j[i] > '9') return -1;
    if (j[i] == '0') i++;
    else while (i < jl && j[i] >= '0' && j[i] <= '9') i++;
    if (i < jl && j[i] == '.') {
        i++;
        if (i >= jl || j[i] < '0' || j[i] > '9') return -1;
        while (i < jl && j[i] >= '0' && j[i] <= '9') i++;
    }
    if (i < jl && (j[i] == 'e' || j[i] == 'E')) {
        i++;
        if (i < jl && (j[i] == '+' || j[i] == '-')) i++;
        if (i >= jl || j[i] < '0' || j[i] > '9') return -1;
        while (i < jl && j[i] >= '0' && j[i] <= '9') i++;
    }
    if (i != jl || jl > 64) return -1;
    char num[65];
    memcpy(num, j, jl);
    num[jl] = '\0';
    char *end = NULL;
    double x = strtod(num, &end);
    if (!end || *end || x != x || x - x != 0) return -1;              /* NaN or infinite */
    if (x >= -9.2e18 && x <= 9.2e18 && x == (double)(long long)x) {   /* an integral value */
        long long v = (long long)x;
        if (v > VDP_ARG_INT_MAX || v < -VDP_ARG_INT_MAX) return -1;
        int n = snprintf(out, outn, "%lld", v);
        return n < 0 || (size_t)n >= outn ? -1 : n;
    }
    if (!(x > -9.2e18 && x < 9.2e18)) return -1;                     /* integral beyond the bound */
    for (int prec = 1; prec <= 17; prec++) {
        int n = snprintf(out, outn, "%.*g", prec, x);
        if (n < 0 || (size_t)n >= outn) return -1;
        if (strtod(out, NULL) == x) return n;
    }
    return -1;
}

/* v1.48 step 1: a literal's canonical form, or why not */
static const char *arg_literal(const char *t, char *out, size_t outn) {
    if (vdp_mcp_json_canon(t, strlen(t), true, out, outn) < 0)
        return "a literal is a JSON scalar: a string of printable ASCII (\\u0020 for a space), an integer "
               "below 2^53 in magnitude, a number, true, false or null";
    return NULL;
}

/* v1.48 step 1: a decimal integer below 2^53 in magnitude, the whole of
 * [t, t + tl) */
static bool arg_int(const char *t, size_t tl, long long *v) {
    if (!tl || tl > 20) return false;
    char b[21];
    memcpy(b, t, tl);
    b[tl] = '\0';
    size_t i = b[0] == '-' ? 1 : 0;
    if (i >= tl) return false;
    if (b[i] == '0' && tl > i + 1) return false;                  /* no leading zero */
    for (size_t k = i; k < tl; k++) if (b[k] < '0' || b[k] > '9') return false;
    errno = 0;
    long long x = strtoll(b, NULL, 10);
    if (errno || x > VDP_ARG_INT_MAX || x < -VDP_ARG_INT_MAX) return false;
    *v = x;
    return true;
}

/* a matcher that holds on every value and on absence, and so constrains
 * nothing: drop and set (v1.48 D5, which narrow an allowed call) and, from
 * v1.53, bind (which names a pointer for an approval to bind) */
static bool arg_free(vdp_arg_op_t op) { return op == VDP_ARG_DROP || op == VDP_ARG_SET || op == VDP_ARG_BIND; }

/* v1.54 (docs/security/v1.54-arg-compare.md, D3): a time bound, "now",
 * "now+N" or "now-N" with N a whole number (1 to 7 digits, no leading zero)
 * and a unit, s m h or d, at most VDP_TIME_OFF_MAX seconds: *off in
 * seconds */
static bool time_bound(const char *t, size_t tl, long long *off) {
    if (tl < 3 || memcmp(t, "now", 3)) return false;
    if (tl == 3) { *off = 0; return true; }
    if (tl < 6 || (t[3] != '+' && t[3] != '-')) return false;
    size_t d = tl - 5;                              /* digits, between the sign and the unit */
    if (d > 7 || (t[4] == '0' && d > 1)) return false;
    long long n = 0;
    for (size_t k = 4; k < tl - 1; k++) {
        if (t[k] < '0' || t[k] > '9') return false;
        n = n * 10 + (t[k] - '0');
    }
    const char u = t[tl - 1];
    const long long mul = u == 's' ? 1 : u == 'm' ? 60 : u == 'h' ? 3600 : u == 'd' ? 86400 : 0;
    if (!mul || n > VDP_TIME_OFF_MAX / mul) return false;
    *off = t[3] == '-' ? -n * mul : n * mul;
    return true;
}

/* the same written back: the largest unit the offset is a whole number of */
static int time_bound_text(long long off, char *out, size_t outn) {
    if (!off) return snprintf(out, outn, "now");
    long long a = off < 0 ? -off : off;
    char u = a % 86400 == 0 ? 'd' : a % 3600 == 0 ? 'h' : a % 60 == 0 ? 'm' : 's';
    long long div = u == 'd' ? 86400 : u == 'h' ? 3600 : u == 'm' ? 60 : 1;
    return snprintf(out, outn, "now%c%lld%c", off < 0 ? '-' : '+', a / div, u);
}

int vdp_arg_time_text(const vdp_arg_t *g, char *out, size_t outn) {
    if (!outn || g->op != VDP_ARG_TIME) return -1;
    char a[32], b[32];
    time_bound_text(g->lo, a, sizeof a);
    time_bound_text(g->hi, b, sizeof b);
    int n = g->tk == VDP_TIME_BEFORE ? snprintf(out, outn, "before %s", a)
          : g->tk == VDP_TIME_AFTER ? snprintf(out, outn, "after %s", a)
          : g->tk == VDP_TIME_WITHIN ? snprintf(out, outn, "within %s..%s", a, b) : -1;
    return n < 0 || (size_t)n >= outn ? -1 : n;
}

/* days since 1970-01-01 of a proleptic Gregorian date */
static long long days_civil(long long y, unsigned m, unsigned d) {
    y -= m <= 2;
    const long long era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long long)doe - 719468;
}

bool vdp_time_parse(const char *s, size_t sl, long long *sec, long *ns) {
    /* YYYY-MM-DDTHH:MM:SS: 19 bytes, then [.F{1,9}], then Z or +HH:MM / -HH:MM */
    if (sl < 20) return false;
    static const char shape[] = "dddd-dd-ddTdd:dd:dd";
    for (size_t k = 0; k < 19; k++)
        if (shape[k] == 'd' ? !(s[k] >= '0' && s[k] <= '9') : s[k] != shape[k]) return false;
#define D2(i) ((s[i] - '0') * 10 + (s[(i) + 1] - '0'))
    const int y = D2(0) * 100 + D2(2), mo = D2(5), d = D2(8), h = D2(11), mi = D2(14), se = D2(17);
    static const int md[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > md[mo - 1] + (mo == 2 && leap) || h > 23 || mi > 59 || se > 59)
        return false;
    size_t i = 19;
    long f = 0;
    if (s[i] == '.') {
        size_t k = ++i;
        while (i < sl && i - k < 10 && s[i] >= '0' && s[i] <= '9') f = f * 10 + (s[i++] - '0');
        if (i == k || i - k > 9) return false;
        for (size_t q = i - k; q < 9; q++) f *= 10;
    }
    long long tz = 0;
    if (i + 1 == sl && s[i] == 'Z') i++;
    else if (i + 6 == sl && (s[i] == '+' || s[i] == '-') && s[i + 3] == ':') {
        for (size_t k = i + 1; k < sl; k++) if (k != i + 3 && !(s[k] >= '0' && s[k] <= '9')) return false;
        const int oh = D2(i + 1), om = D2(i + 4);
        if (oh > 23 || om > 59) return false;
        tz = (s[i] == '+' ? 1 : -1) * (oh * 3600LL + om * 60);
        i = sl;
    } else return false;
#undef D2
    *sec = days_civil(y, (unsigned)mo, (unsigned)d) * 86400 + h * 3600LL + mi * 60 + se - tz;
    *ns = f;
    return true;
}

/* v1.54 (D5): do two pointers overlap, one the other or under it? */
static bool ptr_overlap(const char *a, const char *b) {
    size_t al = strlen(a), bl = strlen(b);
    if (al > bl) { const char *t = a; a = b; b = t; size_t x = al; al = bl; bl = x; }
    return !memcmp(a, b, al) && (al == bl || b[al] == '/');
}

/* the pointers a comparison or a time matcher reads */
static bool arg_reads(const vdp_arg_t *g, const char *q) {
    if (g->op == VDP_ARG_CMP) return ptr_overlap(g->ptr, q) || ptr_overlap(g->ptr2, q);
    if (g->op == VDP_ARG_TIME) return ptr_overlap(g->ptr, q);
    return false;
}

static int cmp_word(const char *m) {
    static const char *const w[] = { "eq", "ne", "lt", "le", "gt", "ge" };
    for (int k = 0; k < 6; k++) if (!strcmp(m, w[k])) return k + 1;
    return 0;
}
static int time_word(const char *m) {
    return !strcmp(m, "before") ? VDP_TIME_BEFORE : !strcmp(m, "after") ? VDP_TIME_AFTER
         : !strcmp(m, "within") ? VDP_TIME_WITHIN : 0;
}

/* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md): one of an mcp rule's
 * argument options at tok[*ip]: `arg POINTER MATCHER` (its tokens consumed,
 * *ip left on the last), `only` or `record-args=hash`. 0, or -1 with why. */
static int mcp_arg_opt(vdp_rule_t *r, char **tok, int nt, int *ip, const char *method, int req_maj, int req_min,
                       size_t *glob_tokens, char *why, size_t wn) {
    const char *t = tok[*ip];
#define AFAIL(...) do { snprintf(why, wn, __VA_ARGS__); return -1; } while (0)
    if (!(req_maj > 1 || (req_maj == 1 && req_min >= 48)))
        AFAIL("arg, only and record-args= need `require warden 1.48` before them");
    if (strcmp(method, "tools/call"))
        AFAIL("arg, only and record-args= are on a tools/call rule only (D1: its arguments; other methods are "
              "decided on their method and name)");
    if (!r->args && !(r->args = calloc(1, sizeof *r->args))) AFAIL("out of memory");
    vdp_args_t *A = r->args;
    if (!strcmp(t, "only")) {
        if (A->only) AFAIL("only given twice");
        A->only = A->constrains = true;
        return 0;
    }
    if (!strncmp(t, "record-args=", 12)) {
        if (strcmp(t + 12, "hash")) AFAIL("'%s': record-args=hash (the arguments' SHA-256 recorded, not their values)", t);
        if (A->hash) AFAIL("record-args= given twice");
        A->hash = true;
        return 0;
    }
    if (*ip + 2 >= nt) AFAIL("need: arg POINTER MATCHER");
    const char *ptr = tok[++*ip], *m = tok[++*ip];
    if (!arg_ptr_ok(ptr))
        AFAIL("'%s': a pointer is RFC 6901's: '/' and 1 to %d tokens of printable bytes ('~' only as ~0 or ~1, "
              "no token \"-\"), at most %d bytes", ptr, VDP_ARG_DEPTH, VDP_ARG_PTR);
    /* v1.54 (D6): a time matcher may share its pointer with one =LITERAL (a
     * grant's copy: the value, and the bound it is checked against) */
    for (int k = 0; k < A->n; k++)
        if (!strcmp(A->a[k].ptr, ptr)) {
            bool pair = (time_word(m) && A->a[k].op == VDP_ARG_EQ) || (m[0] == '=' && A->a[k].op == VDP_ARG_TIME);
            for (int q = 0; pair && q < A->n; q++) pair = q == k || strcmp(A->a[q].ptr, ptr);
            if (!pair) AFAIL("%s: a pointer is named once a rule", ptr);
        }
    if (A->n >= VDP_ARG_MAX) AFAIL("at most %d arg matchers a rule", VDP_ARG_MAX);
    vdp_arg_t *g = &A->a[A->n];
    memset(g, 0, sizeof *g);
    snprintf(g->ptr, sizeof g->ptr, "%s", ptr);
    const char *lw = NULL;
    if (m[0] == '=') {
        g->op = VDP_ARG_EQ;
        g->nval = 1;
        lw = arg_literal(m + 1, g->val[0], sizeof g->val[0]);
    } else if (!strcmp(m, "absent")) g->op = VDP_ARG_ABSENT;
    else if (!strcmp(m, "drop")) g->op = VDP_ARG_DROP;
    else if (!strcmp(m, "bind")) {
        /* v1.53 (D1, D2): binds without deciding, where an approval is proposed */
        if (!(req_maj > 1 || (req_maj == 1 && req_min >= 53))) AFAIL("%s bind: bind needs `require warden 1.53` before it", ptr);
        if (r->verb != VDP_STEP_UP && r->verb != VDP_DEFER)
            AFAIL("%s bind: bind names what an approval binds: on step_up and defer rules only (D2)", ptr);
        g->op = VDP_ARG_BIND;
    }
    else if (cmp_word(m) || time_word(m)) {
        /* v1.54 (D1, D3, D5): a comparison with a second argument, or with the time */
        if (!(req_maj > 1 || (req_maj == 1 && req_min >= 54))) AFAIL("%s %s: %s needs `require warden 1.54` before it", ptr, m, m);
        if (*ip + 1 >= nt) AFAIL("need: arg POINTER %s %s", m, cmp_word(m) ? "POINTER" : "BOUND");
        const char *v = tok[++*ip];
        if (cmp_word(m)) {
            if (!arg_ptr_ok(v))
                AFAIL("%s %s '%s': compares with a second pointer, RFC 6901's: '/' and 1 to %d tokens of printable "
                      "bytes, at most %d bytes", ptr, m, v, VDP_ARG_DEPTH, VDP_ARG_PTR);
            if (!strcmp(v, ptr)) AFAIL("%s %s %s: a pointer compared with itself", ptr, m, v);
            g->op = VDP_ARG_CMP;
            g->cop = cmp_word(m);
            snprintf(g->ptr2, sizeof g->ptr2, "%s", v);
            A->cmp = true;
        } else {
            g->op = VDP_ARG_TIME;
            g->tk = time_word(m);
            const char *dd = g->tk == VDP_TIME_WITHIN ? strstr(v, "..") : NULL;
            bool ok = g->tk == VDP_TIME_WITHIN
                    ? dd && time_bound(v, (size_t)(dd - v), &g->lo) && time_bound(dd + 2, strlen(dd + 2), &g->hi)
                    : time_bound(v, strlen(v), &g->lo);
            if (!ok)
                AFAIL("%s %s '%s': %s %s, a bound being now, now+N or now-N (N a whole number of s, m, h or d, "
                      "at most 3650 days)", ptr, m, v, m, g->tk == VDP_TIME_WITHIN ? "T1..T2" : "T");
            if (g->tk == VDP_TIME_WITHIN && g->lo > g->hi) AFAIL("%s within %s: its first bound is after its second", ptr, v);
            A->now = true;
        }
        for (int k = 0; k < A->n; k++)
            if ((A->a[k].op == VDP_ARG_DROP || A->a[k].op == VDP_ARG_SET) && arg_reads(g, A->a[k].ptr))
                AFAIL("%s %s: this rule drops or sets %s, which its own comparison reads (D5)", ptr, m, A->a[k].ptr);
    }
    else if (!strcmp(m, "in") || !strcmp(m, "range") || !strcmp(m, "prefix") || !strcmp(m, "glob") ||
             !strcmp(m, "set")) {
        if (*ip + 1 >= nt) AFAIL("need: arg POINTER %s VALUE", m);
        const char *v = tok[++*ip];
        size_t vl = strlen(v);
        if (!strcmp(m, "in")) {
            g->op = VDP_ARG_IN;
            if (vl < 3 || v[0] != '[' || v[vl - 1] != ']') AFAIL("in [LITERAL,...]: a JSON array of scalars, no spaces");
            size_t i = 1;
            while (i < vl - 1) {
                size_t st = i;
                if (v[i] == '"') {
                    i++;
                    while (i < vl - 1 && v[i] != '"') i += v[i] == '\\' ? 2 : 1;
                    if (i >= vl - 1) AFAIL("in [...]: an unterminated string");
                    i++;
                } else while (i < vl - 1 && v[i] != ',') i++;
                if (g->nval >= VDP_ARG_NIN) AFAIL("in [...]: at most %d values", VDP_ARG_NIN);
                char lit[VDP_ARG_VAL * 8];       /* as written: \u00XX escapes are 6 bytes a byte */
                if (i - st >= sizeof lit) AFAIL("in [...]: a value over %d bytes", VDP_ARG_VAL);
                memcpy(lit, v + st, i - st);
                lit[i - st] = '\0';
                if ((lw = arg_literal(lit, g->val[g->nval], sizeof g->val[0]))) break;
                for (int k = 0; k < g->nval; k++)
                    if (!strcmp(g->val[k], g->val[g->nval])) AFAIL("in [...]: a value given twice");
                g->nval++;
                if (i < vl - 1) {
                    if (v[i] != ',' || i + 1 >= vl - 1) AFAIL("in [...]: values separated by ','");
                    i++;
                }
            }
            if (!lw && g->nval == 0) AFAIL("in [...]: at least one value");
        } else if (!strcmp(m, "range")) {
            g->op = VDP_ARG_RANGE;
            const char *dd = strstr(v, "..");
            if (!dd || !arg_int(v, (size_t)(dd - v), &g->lo) || !arg_int(dd + 2, strlen(dd + 2), &g->hi) || g->lo > g->hi)
                AFAIL("'%s': range LO..HI, integers below 2^53 in magnitude, LO <= HI", v);
        } else if (!strcmp(m, "prefix") || !strcmp(m, "glob")) {
            g->op = m[0] == 'p' ? VDP_ARG_PREFIX : VDP_ARG_GLOB;
            char c[VDP_ARG_VAL * 2 + 8];        /* every byte escaped, and the quotes */
            int cl = vdp_mcp_json_canon(v, vl, true, c, sizeof c);
            if (cl < 0 || v[0] != '"') AFAIL("%s \"STRING\": a JSON string of printable ASCII", m);
            int dl = json_str_decode(c, (size_t)cl, g->val[0], sizeof g->val[0]);
            if (dl < 0) AFAIL("%s: a string over %d bytes", m, VDP_ARG_VAL);
            g->nval = 1;
            if (g->op == VDP_ARG_GLOB) {
                char gm[160] = "out of memory";
                if (!dl) AFAIL("glob \"\": an empty pattern");
                g->prog = prog_glob(g->val[0], (size_t)dl, gm, sizeof gm);
                if (!g->prog) AFAIL("glob \"%s\": %s", g->val[0], gm);
                *glob_tokens += g->prog->ntok;
                if (*glob_tokens > VDP_GLOB_MAX_TOTAL) AFAIL("glob tokens over the policy's total (%d)", VDP_GLOB_MAX_TOTAL);
            }
        } else {
            g->op = VDP_ARG_SET;
            g->nval = 1;
            lw = arg_literal(v, g->val[0], sizeof g->val[0]);
        }
    } else AFAIL("'%s': a matcher is =LITERAL, in [...], range LO..HI, prefix \"S\", glob \"P\", absent, drop, "
                 "set LITERAL, bind, eq|ne|lt|le|gt|ge POINTER, before T, after T or within T1..T2", m);
    if (lw) AFAIL("%s %s: %s", ptr, m, lw);
    if ((g->op == VDP_ARG_DROP || g->op == VDP_ARG_SET) && r->verb != VDP_ALLOW)
        AFAIL("%s: drop and set narrow an allowed call: on allow rules only (D5)", ptr);
    if (g->op == VDP_ARG_DROP || g->op == VDP_ARG_SET)          /* v1.54 (D5) */
        for (int k = 0; k < A->n; k++)
            if (arg_reads(&A->a[k], ptr))
                AFAIL("%s %s: this rule's comparison on %s reads it, so it can't be dropped or set (D5)", ptr, m,
                      A->a[k].ptr);
    if (!arg_free(g->op)) A->constrains = true;
    A->n++;
    return 0;
#undef AFAIL
}


/* v1.31: an MCP method as a call names it (smt_decide.h) */
static bool mcp_method_ok(const char *m, size_t ml, bool glob) {
    if (ml < 1 || ml > 128) return false;
    for (size_t i = 0; i < ml; i++) {
        char c = m[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '/' || c == '-' || (glob && c == '*')))
            return false;
    }
    return true;
}

int vdp_mcp_object(const char *url, const char *method, const char *name, char *out, size_t outn) {
    char cu[VDP_STR_MAX + 1];
    if (vdp_mcp_url(url, false, cu, sizeof cu) || strcmp(cu, url)) return -1;
    if (!mcp_method_ok(method, strlen(method), false)) return -1;
    for (const char *q = name; *q; q++)
        if ((unsigned char)*q < 0x20 || (unsigned char)*q > 0x7e || *q == '#') return -1;
    int n = snprintf(out, outn, "%s#%s#%s", url, method, name);
    if (n < 0 || (size_t)n >= outn || (size_t)n > VDP_STR_MAX) return -1;
    return n;
}

/* v1.31: launchers that fetch or start another program (npx, uvx, docker,
 * ...), which an `mcp server` line may not name: a rule on one would make
 * whatever it starts the server */
bool vdp_exec_is_launcher(const char *path) {
    static const char *const kLaunch[] = {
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
    for (size_t i = 0; kLaunch[i]; i++)
        if (!strcmp(b, kLaunch[i])) return true;
    return vdp_exec_is_interpreter(path);
}

/* v1.31: the subject a `for=NAME` names (1 + its index), or 0 */
static int subject_by_name(const vdp_policy_t *p, const char *n) {
    for (size_t k = 0; k < p->nsubjects; k++)
        if (!strcmp(p->subjects[k].name, n)) return (int)k + 1;
    return 0;
}

/* v1.31: is n the name of a sub-agent that is not confined (an earlier
 * `subagent=n` without `confined`; rule skip, the one being registered,
 * aside)? */
static bool open_subagent_named(const vdp_policy_t *p, const char *n, int skip) {
    for (size_t i = 0; i < p->n; i++)
        if ((int)i != skip && p->rules[i].subagent[0] && !p->rules[i].confined_subj &&
            !strcmp(p->rules[i].subagent, n)) return true;
    return false;
}

/* v1.31: register a confined subject launched by rule r (index ri) */
static const char *subject_add(vdp_policy_t *p, const char *name, int ri, bool mcp, int line) {
    if (subject_by_name(p, name)) return "a confined subject's name is given once";
    if (open_subagent_named(p, name, ri)) return "a sub-agent of that name is not confined; a name is confined everywhere or nowhere";
    if (p->nsubjects >= VDP_MAX_SUBJECTS) return "more than 32 confined subjects";
    vdp_subject_t *sj = &p->subjects[p->nsubjects++];
    snprintf(sj->name, sizeof sj->name, "%s", name);
    sj->rule = ri;
    sj->mcp = mcp;
    sj->line = line;
    p->rules[ri].confined_subj = (int)p->nsubjects;
    return NULL;
}

/* v1.46 step 1: labels */
static bool label_name_ok(const char *n) {
    size_t l = strlen(n);
    if (l < 1 || l > 32 || n[0] < 'a' || n[0] > 'z') return false;
    for (size_t i = 1; i < l; i++)
        if (!((n[i] >= 'a' && n[i] <= 'z') || (n[i] >= '0' && n[i] <= '9') || n[i] == '_')) return false;
    return true;
}

int vdp_label_index(const vdp_policy_t *p, const char *name) {
    for (size_t k = 0; k < p->nlabels; k++)
        if (!strcmp(p->labels[k].name, name)) return (int)k;
    return -1;
}

int vdp_label_set(const vdp_policy_t *p, const char *names, uint64_t *out) {
    *out = 0;
    if (!names[0] || !strcmp(names, "-")) return 0;
    char b[64 * 34];
    if (strlen(names) >= sizeof b) return -1;
    snprintf(b, sizeof b, "%s", names);
    char *save = NULL;
    for (char *t = strtok_r(b, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        int k = vdp_label_index(p, t);
        if (k < 0) return -1;
        *out |= (uint64_t)1 << k;
    }
    return 0;
}

/* a rule's label= or holding= value: 1 to VDP_LABEL_OPT_MAX names declared
 * before it, each once; NULL, or the reason */
static const char *label_opt(const vdp_policy_t *p, const char *v, uint64_t *out) {
    *out = 0;
    size_t n = 0;
    const char *q = v;
    for (;;) {
        const char *e = strchr(q, ',');
        size_t l = e ? (size_t)(e - q) : strlen(q);
        char nm[34];
        if (l == 0) return "label= and holding= name 1 to 4 labels, separated by ','";
        if (l > 32) return "no label has that name (declare it with `label NAME` before this line)";
        memcpy(nm, q, l);
        nm[l] = '\0';
        int k = vdp_label_index(p, nm);
        if (k < 0) return "no label has that name (declare it with `label NAME` before this line)";
        if (*out & ((uint64_t)1 << k)) return "a label is named once in label= or holding=";
        if (++n > VDP_LABEL_OPT_MAX) return "label= and holding= name 1 to 4 labels, separated by ','";
        *out |= (uint64_t)1 << k;
        if (!e) break;
        q = e + 1;
    }
    return NULL;
}

static int vdp_policy_load_inner(const char *path, FILE *f, vdp_policy_t *p, char *err, size_t errlen) {

    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    int lineno = 0;
    int rc = 0;
    int req_maj = 0, req_min = 0;       /* highest `require warden` seen so far */
    bool seen_unknown = false;          /* v1.42 step 5: an `on unknown` line */
    bool seen_outside = false;          /* v1.42 step 5b: an `on outside_plan` line */
    int legacy_name_line = 0;           /* v1.24: a host name read before `require warden 1.24` */
    size_t glob_tokens = 0;
    while ((got = getline(&line, &cap, f)) >= 0) {
        lineno++;
        if (memchr(line, '\0', (size_t)got)) {
            rc = perr(err, errlen, path, lineno, "NUL byte in line"); break;
        }
        /* Tokenize on whitespace. */
        char *tok[64];
        int nt = 0;
        char *save = NULL;
        for (char *t = strtok_r(line, " \t\r\n\v\f", &save); t;
             t = strtok_r(NULL, " \t\r\n\v\f", &save)) {
            if (nt == 0 && t[0] == '#') break;          /* comment line */
            if (nt > 0 && t[0] == '#') break;           /* trailing comment */
            if (nt >= (int)(sizeof tok / sizeof tok[0])) {
                rc = perr(err, errlen, path, lineno, "too many tokens"); goto out;
            }
            tok[nt++] = t;
        }
        if (nt == 0) continue;
        /* v1.28.1: require on-behalf-of */
        if (!strcmp(tok[0], "require") && nt >= 2 && !strcmp(tok[1], "on-behalf-of")) {
            if (nt != 2) { rc = perr(err, errlen, path, lineno, "need: require on-behalf-of"); break; }
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 28))) {
                rc = perr(err, errlen, path, lineno, "`require on-behalf-of` needs `require warden 1.28` before it");
                break;
            }
            if (p->require_obo) { rc = perr(err, errlen, path, lineno, "`require on-behalf-of` given twice"); break; }
            p->require_obo = true;
            continue;
        }
        /* v1.35 step 4 (D7): require plan */
        if (!strcmp(tok[0], "require") && nt >= 2 && !strcmp(tok[1], "plan")) {
            if (nt != 2) { rc = perr(err, errlen, path, lineno, "need: require plan"); break; }
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 35))) {
                rc = perr(err, errlen, path, lineno, "`require plan` needs `require warden 1.35` before it");
                break;
            }
            if (p->require_plan) { rc = perr(err, errlen, path, lineno, "`require plan` given twice"); break; }
            p->require_plan = true;
            continue;
        }
        /* v1.42 step 5: on unknown deny | on unknown defer escalate [timeout=N] [scope=..] [approvers=G] */
        if (!strcmp(tok[0], "on") && nt >= 2 && !strcmp(tok[1], "unknown")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 42))) {
                rc = perr(err, errlen, path, lineno, "`on unknown` needs `require warden 1.42` before it");
                break;
            }
            if (p->unk_line || seen_unknown) { rc = perr(err, errlen, path, lineno, "`on unknown` given twice"); break; }
            seen_unknown = true;
            if (nt == 3 && !strcmp(tok[2], "deny")) continue;
            if (nt < 3 || strcmp(tok[2], "defer")) {
                rc = perr(err, errlen, path, lineno, "need: on unknown deny, or on unknown defer escalate [timeout=N] "
                          "[scope=thread|run] [approvers=GROUP]");
                break;
            }
            vdp_rule_t o;
            memset(&o, 0, sizeof o);
            o.su_scope = VDP_SCOPE_RUN;
            const char *why = su_options(tok + 3, nt - 3, VDP_DEFER, &o, true);
            if (!why && !o.su_escalate)
                why = "on unknown defer needs escalate: nothing but a person can resolve an UNKNOWN call";
            if (!why && o.su_idp[0] && !(req_maj > 1 || (req_maj == 1 && req_min >= 47)))
                why = "approvers=idp: needs `require warden 1.47` before it";
            if (!why) why = cap_version(&o, req_maj, req_min);           /* v1.51 step 1 */
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            p->unk_line = lineno;
            p->unk_max_count = o.su_max_count;
            p->unk_single_use = o.su_single_use;
            p->unk_timeout = o.su_timeout;
            p->unk_scope = o.su_scope;
            memcpy(p->unk_approvers, o.su_approvers, sizeof p->unk_approvers);
            memcpy(p->unk_idp, o.su_idp, sizeof p->unk_idp);
            continue;
        }
        /* v1.42 step 5b: on outside_plan deny | on outside_plan defer [timeout=N] [scope=..] [approvers=G] */
        if (!strcmp(tok[0], "on") && nt >= 2 && !strcmp(tok[1], "outside_plan")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 42))) {
                rc = perr(err, errlen, path, lineno, "`on outside_plan` needs `require warden 1.42` before it");
                break;
            }
            if (p->op_line || seen_outside) { rc = perr(err, errlen, path, lineno, "`on outside_plan` given twice"); break; }
            seen_outside = true;
            if (nt == 3 && !strcmp(tok[2], "deny")) continue;
            if (nt < 3 || strcmp(tok[2], "defer")) {
                rc = perr(err, errlen, path, lineno, "need: on outside_plan deny, or on outside_plan defer [timeout=N] "
                          "[scope=thread|run] [approvers=GROUP]");
                break;
            }
            vdp_rule_t o;
            memset(&o, 0, sizeof o);
            o.su_scope = VDP_SCOPE_RUN;
            const char *why = su_options(tok + 3, nt - 3, VDP_DEFER, &o, true);
            if (!why && o.su_escalate)
                why = "escalate is not taken here: an outside_plan call is resolved by a plan extension, "
                      "`varek plan extend`";
            if (!why && o.su_max_count)                                  /* v1.51 step 1 */
                why = "max_count= and single_use are not taken here: an outside_plan call is resolved by a plan "
                      "extension, not a grant";
            if (!why && o.su_idp[0] && !(req_maj > 1 || (req_maj == 1 && req_min >= 47)))
                why = "approvers=idp: needs `require warden 1.47` before it";
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            p->op_line = lineno;
            p->op_timeout = o.su_timeout;
            p->op_scope = o.su_scope;
            memcpy(p->op_approvers, o.su_approvers, sizeof p->op_approvers);
            memcpy(p->op_idp, o.su_idp, sizeof p->op_idp);
            continue;
        }
        /* v1.42 step 6: approver key=HEX group=GROUP [name=NAME] */
        if (!strcmp(tok[0], "approver")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 42))) {
                rc = perr(err, errlen, path, lineno, "`approver` needs `require warden 1.42` before it");
                break;
            }
            const char *why = NULL;
            vdp_approver_t ap;
            memset(&ap, 0, sizeof ap);
            bool sk = false, sg = false, sn = false;
            for (int i = 1; i < nt && !why; i++) {
                const char *o = tok[i];
                if (!strncmp(o, "key=", 4) && !sk) {
                    sk = true;
                    const char *v = o + 4;
                    bool ok = strlen(v) == VDP_APPROVER_KEY_HEX && v[0] == '0' && v[1] == '4';
                    for (size_t j = 0; ok && v[j]; j++) ok = (v[j] >= '0' && v[j] <= '9') || (v[j] >= 'a' && v[j] <= 'f');
                    if (!ok) why = "key= is the approver's public key as varek_keygen writes KEY.pub: 194 lowercase "
                                   "hex digits, the uncompressed P-384 point (04...)";
                    else memcpy(ap.key, v, VDP_APPROVER_KEY_HEX + 1);
                } else if (!strncmp(o, "group=", 6) && !sg) {
                    sg = true;
                    if (!unix_group_ok(o + 6, strlen(o + 6)))
                        why = "group= is a Unix group name ([a-z_][a-z0-9_-]{0,31})";
                    else memcpy(ap.group, o + 6, strlen(o + 6) + 1);
                } else if (!strncmp(o, "name=", 5) && !sn) {
                    sn = true;
                    const char *v = o + 5;
                    size_t vl = strlen(v);
                    bool ok = vl >= 1 && vl <= 32;
                    for (size_t j = 0; ok && j < vl; j++)
                        ok = (v[j] >= 'a' && v[j] <= 'z') || (v[j] >= 'A' && v[j] <= 'Z') || (v[j] >= '0' && v[j] <= '9') ||
                             v[j] == '.' || v[j] == '_' || v[j] == '-';
                    if (!ok) why = "name= is 1 to 32 of A-Z a-z 0-9 . _ -";
                    else memcpy(ap.name, v, vl + 1);
                } else why = "need: approver key=HEX group=GROUP [name=NAME], each once";
            }
            if (!why && (!sk || !sg)) why = "need: approver key=HEX group=GROUP [name=NAME]";
            for (size_t j = 0; !why && j < p->napprovers; j++)
                if (!strcmp(p->approvers[j].key, ap.key)) why = "the same approver key given twice";
            if (!why && p->napprovers >= VDP_MAX_APPROVERS) why = "more than 16 approver lines";
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            ap.line = lineno;
            p->approvers[p->napprovers++] = ap;
            continue;
        }
        /* v1.42: max_held N, max_pending N */
        if (!strcmp(tok[0], "max_held") || !strcmp(tok[0], "max_pending")) {
            bool held = tok[0][4] == 'h';
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 42))) {
                rc = perr(err, errlen, path, lineno, "`%s` needs `require warden 1.42` before it", tok[0]);
                break;
            }
            char *end = NULL;
            errno = 0;
            unsigned long v = nt == 2 && tok[1][0] >= '1' && tok[1][0] <= '9' ? strtoul(tok[1], &end, 10) : 0;
            if (nt != 2 || !end || *end || errno || v < 1 || v > VDP_MAX_HELD_LIMIT) {
                rc = perr(err, errlen, path, lineno, "need: %s N (1 to %d)", tok[0], VDP_MAX_HELD_LIMIT);
                break;
            }
            uint32_t *slot = held ? &p->max_held : &p->max_pending;
            if (*slot) { rc = perr(err, errlen, path, lineno, "`%s` given twice", tok[0]); break; }
            *slot = (uint32_t)v;
            continue;
        }
        /* v1.46 step 1: label NAME [open] */
        if (!strcmp(tok[0], "label")) {
            const char *why = NULL;
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 46)))
                why = "`label` needs `require warden 1.46` before it";
            else if ((nt != 2 && nt != 3) || (nt == 3 && strcmp(tok[2], "open")))
                why = "need: label NAME [open]";
            else if (!label_name_ok(tok[1]))
                why = "a label's name is a lowercase letter, then up to 31 lowercase letters, digits or '_'";
            else if (vdp_label_index(p, tok[1]) >= 0) why = "a label is declared once";
            else if (p->nlabels >= VDP_MAX_LABELS) why = "more than 64 labels";
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            vdp_label_t *lb = &p->labels[p->nlabels];
            snprintf(lb->name, sizeof lb->name, "%s", tok[1]);
            lb->open = nt == 3;
            lb->line = lineno;
            if (!lb->open) p->sticky |= (uint64_t)1 << p->nlabels;
            p->nlabels++;
            continue;
        }
        if (!strcmp(tok[0], "require")) {
            int maj = -1, mn = -1;
            if (nt != 3 || strcmp(tok[1], "warden") || parse_version(tok[2], &maj, &mn) < 0) {
                rc = perr(err, errlen, path, lineno, "bad directive (need: require warden <major>.<minor>)");
                break;
            }
            if (maj > VDP_WARDEN_MAJOR || (maj == VDP_WARDEN_MAJOR && mn > VDP_WARDEN_MINOR)) {
                rc = perr(err, errlen, path, lineno, "policy requires Warden %d.%d; this is %d.%d",
                          maj, mn, VDP_WARDEN_MAJOR, VDP_WARDEN_MINOR);
                break;
            }
            if (legacy_name_line && (maj > 1 || (maj == 1 && mn >= 24))) {
                rc = perr(err, errlen, path, lineno,
                          "require warden %d.%d after a host name (line %d) that it would give "
                          "a new meaning; put the directive before the host rules",
                          maj, mn, legacy_name_line);
                break;
            }
            if (maj > req_maj || (maj == req_maj && mn > req_min)) { req_maj = maj; req_min = mn; }
            p->req_maj = req_maj;
            p->req_min = req_min;
            continue;
        }
        /* v1.26: the egress proxy. `proxy on` (SNI mode); `proxy ports P...`
         * (the ports whose connects go to it, default 80 and 443). v1.26.1:
         * `proxy inspect` (inspecting mode) and `proxy passthrough host NAME`. */
        if (!strcmp(tok[0], "proxy")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 26))) {
                rc = perr(err, errlen, path, lineno, "`proxy` needs `require warden 1.26` before it");
                break;
            }
            if (nt == 2 && (!strcmp(tok[1], "on") || !strcmp(tok[1], "inspect"))) {
                bool insp = tok[1][0] == 'i';
                if (p->proxy) {
                    if (p->proxy_inspect == insp)
                        rc = perr(err, errlen, path, lineno, "`proxy %s` given twice", tok[1]);
                    else
                        rc = perr(err, errlen, path, lineno, "`proxy on` and `proxy inspect` together "
                                  "(inspecting mode is `proxy inspect` alone)");
                    break;
                }
                p->proxy = true;
                p->proxy_inspect = insp;
                continue;
            }
            if (nt >= 2 && !strcmp(tok[1], "passthrough")) {
                /* v1.26.1: proxy passthrough host NAME */
                char why[160];
                size_t cl = nt == 4 ? strlen(tok[3]) : 0;
                if (nt != 4 || strcmp(tok[2], "host")) {
                    rc = perr(err, errlen, path, lineno, "need: proxy passthrough host <name>"); break;
                }
                if (memchr(tok[3], '*', cl)) {
                    rc = perr(err, errlen, path, lineno, "a passthrough host is an exact name, not a wildcard"); break;
                }
                if (memchr(tok[3], ':', cl)) {
                    rc = perr(err, errlen, path, lineno, "a passthrough host is a name without a port"); break;
                }
                int nf = vdp_host_name_form(tok[3], cl, why, sizeof why);
                if (nf == 0) { rc = perr(err, errlen, path, lineno, "a passthrough host is a name, not an address"); break; }
                if (nf < 0) { rc = perr(err, errlen, path, lineno, "bad passthrough host: %s", why); break; }
                for (size_t k = 0; rc == 0 && k < p->proxy_npass; k++)
                    if (!strcmp(p->proxy_pass[k], tok[3]))
                        rc = perr(err, errlen, path, lineno, "passthrough host %s given twice", tok[3]);
                if (rc) break;
                if (p->proxy_npass >= VDP_PROXY_MAX_PASS) {
                    rc = perr(err, errlen, path, lineno, "more than %d passthrough hosts", VDP_PROXY_MAX_PASS); break;
                }
                memcpy(p->proxy_pass[p->proxy_npass++], tok[3], cl + 1);
                continue;
            }
            if (nt >= 3 && !strcmp(tok[1], "ports")) {
                if (p->proxy_nports) { rc = perr(err, errlen, path, lineno, "`proxy ports` given twice"); break; }
                if (nt - 2 > VDP_PROXY_MAX_PORTS) {
                    rc = perr(err, errlen, path, lineno, "`proxy ports` names more than %d ports",
                              VDP_PROXY_MAX_PORTS);
                    break;
                }
                for (int i = 2; i < nt && rc == 0; i++) {
                    const char *v = tok[i];
                    unsigned long x = 0;
                    bool ok = v[0] >= '1' && v[0] <= '9' && strlen(v) <= 5;
                    for (const char *q = v; ok && *q; q++) {
                        if (*q < '0' || *q > '9') ok = false;
                        else x = x * 10 + (unsigned long)(*q - '0');
                    }
                    if (!ok || x > 65535) rc = perr(err, errlen, path, lineno, "'%s': a port is 1 to 65535", v);
                    for (size_t k = 0; rc == 0 && k < p->proxy_nports; k++)
                        if (p->proxy_ports[k] == x) rc = perr(err, errlen, path, lineno, "port %lu given twice", x);
                    if (rc == 0) p->proxy_ports[p->proxy_nports++] = (unsigned)x;
                }
                if (rc) break;
                continue;
            }
            if (nt >= 2 && !strcmp(tok[1], "upstream")) {
                /* v1.26 section 5: proxy upstream http://HOST:PORT */
                const char *why = NULL;
                if (p->proxy_up_port) why = "`proxy upstream` given twice";
                else if (nt != 3) why = "need: proxy upstream http://host:port";
                else why = upstream_parse(tok[2], p->proxy_up_host, &p->proxy_up_port);
                if (why) { p->proxy_up_port = 0; rc = perr(err, errlen, path, lineno, "%s", why); break; }
                continue;
            }
            rc = perr(err, errlen, path, lineno, "bad directive (need: proxy on, proxy inspect, proxy ports "
                      "<port>..., proxy upstream http://host:port, or proxy passthrough host <name>)");
            break;
        }
        /* v1.28.1: trust issuer URL audience AUD [jwks URL]; trust spiffe DOMAIN bundle PATH */
        if (!strcmp(tok[0], "trust")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 28))) {
                rc = perr(err, errlen, path, lineno, "`trust` needs `require warden 1.28` before it");
                break;
            }
            /* v1.47 step 1: trust approver-issuer URL audience AUD [jwks URL] [groups=CLAIM] */
            if (nt >= 2 && !strcmp(tok[1], "approver-issuer")) {
                const char *why = NULL;
                int ix = 5;
                const char *jw = "", *gc = "groups";
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 47)))
                    why = "`trust approver-issuer` needs `require warden 1.47` before it";
                else if (nt < 5 || strcmp(tok[3], "audience"))
                    why = "need: trust approver-issuer <https URL> audience <audience> [jwks <https URL>] "
                          "[groups=CLAIM]";
                if (!why && ix + 1 < nt && !strcmp(tok[ix], "jwks")) { jw = tok[ix + 1]; ix += 2; }
                if (!why && ix < nt && !strncmp(tok[ix], "groups=", 7)) { gc = tok[ix] + 7; ix++; }
                if (!why && ix != nt)
                    why = "need: trust approver-issuer <https URL> audience <audience> [jwks <https URL>] "
                          "[groups=CLAIM]";
                size_t al = why ? 0 : strlen(tok[4]);
                bool aok = al >= 1 && al <= 255;
                for (size_t i = 0; aok && i < al; i++)
                    aok = (unsigned char)tok[4][i] >= 0x21 && (unsigned char)tok[4][i] <= 0x7e;
                if (!why && (!https_url_ok(tok[2], 255) || !aok || (jw[0] && !https_url_ok(jw, 1024))))
                    why = "an issuer and its keys are https:// URLs with a host (at most 255 and 1024 bytes), an "
                          "audience 1 to 255 printable bytes";
                if (!why && (!idp_group_ok(gc, strlen(gc)) || strchr(tok[2], '#')))
                    why = "groups= names a claim, 1 to 128 printable bytes but ','; an issuer has no '#'";
                for (size_t k = 0; !why && k < p->napv_issuers; k++)
                    if (!strcmp(p->apv_issuers[k].iss, tok[2])) why = "an approver issuer trusted twice";
                if (!why && p->napv_issuers >= VDP_MAX_APV_ISSUERS) why = "more than 4 approver issuers";
                if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
                vdp_apv_issuer_t *ai = &p->apv_issuers[p->napv_issuers++];
                snprintf(ai->iss, sizeof ai->iss, "%s", tok[2]);
                snprintf(ai->aud, sizeof ai->aud, "%s", tok[4]);
                snprintf(ai->jwks, sizeof ai->jwks, "%s", jw);
                snprintf(ai->groups, sizeof ai->groups, "%s", gc);
                ai->line = lineno;
                continue;
            }
            if (nt >= 2 && !strcmp(tok[1], "issuer")) {
                if (!((nt == 5 || nt == 7) && !strcmp(tok[3], "audience") && (nt == 5 || !strcmp(tok[5], "jwks")))) {
                    rc = perr(err, errlen, path, lineno, "need: trust issuer <https URL> audience <audience> "
                              "[jwks <https URL>]");
                    break;
                }
                size_t al = strlen(tok[4]);
                bool aok = al >= 1 && al <= 255;
                for (size_t i = 0; aok && i < al; i++)
                    aok = (unsigned char)tok[4][i] >= 0x21 && (unsigned char)tok[4][i] <= 0x7e;
                if (!https_url_ok(tok[2], 255) || !aok || (nt == 7 && !https_url_ok(tok[6], 1024))) {
                    rc = perr(err, errlen, path, lineno, "an issuer and its keys are https:// URLs with a host "
                              "(at most 255 and 1024 bytes), an audience 1 to 255 printable bytes");
                    break;
                }
                for (size_t k = 0; rc == 0 && k < p->nissuers; k++)
                    if (!strcmp(p->issuers[k].iss, tok[2]))
                        rc = perr(err, errlen, path, lineno, "issuer %s trusted twice (line %d)", tok[2],
                                  p->issuers[k].line);
                if (rc) break;
                if (p->nissuers >= VDP_MAX_ISSUERS) {
                    rc = perr(err, errlen, path, lineno, "more than %d trusted issuers", VDP_MAX_ISSUERS);
                    break;
                }
                vdp_issuer_t *is = &p->issuers[p->nissuers++];
                snprintf(is->iss, sizeof is->iss, "%s", tok[2]);
                snprintf(is->aud, sizeof is->aud, "%s", tok[4]);
                snprintf(is->jwks, sizeof is->jwks, "%s", nt == 7 ? tok[6] : "");
                is->line = lineno;
                continue;
            }
            if (nt >= 2 && !strcmp(tok[1], "spiffe")) {
                if (nt != 5 || strcmp(tok[3], "bundle")) {
                    rc = perr(err, errlen, path, lineno, "need: trust spiffe <trust domain> bundle <path>");
                    break;
                }
                int st = 0;
                const char *ref = NULL;
                char fb[1100];
                snprintf(fb, sizeof fb, "file:%s", tok[4]);
                if (!spiffe_domain_ok(tok[2])) {
                    rc = perr(err, errlen, path, lineno, "'%s': a trust domain is 1 to 255 of a-z, 0-9, '.', '_' "
                              "and '-', starting with a letter or digit", tok[2]);
                    break;
                }
                if (strlen(tok[4]) > 1024 || cred_ref_parse(fb, &st, &ref)) {
                    rc = perr(err, errlen, path, lineno, "a bundle is an absolute path, without \".\", \"..\", "
                              "\"//\" or a trailing \"/\"");
                    break;
                }
                for (size_t k = 0; rc == 0 && k < p->nspiffe; k++)
                    if (!strcmp(p->spiffe[k].domain, tok[2]))
                        rc = perr(err, errlen, path, lineno, "trust domain %s trusted twice (line %d)", tok[2],
                                  p->spiffe[k].line);
                if (rc) break;
                if (p->nspiffe >= VDP_MAX_SPIFFE) {
                    rc = perr(err, errlen, path, lineno, "more than %d trust domains", VDP_MAX_SPIFFE);
                    break;
                }
                vdp_spiffe_t *sp = &p->spiffe[p->nspiffe++];
                snprintf(sp->domain, sizeof sp->domain, "%s", tok[2]);
                snprintf(sp->bundle, sizeof sp->bundle, "%s", tok[4]);
                sp->line = lineno;
                continue;
            }
            /* v1.31: trust mcp-resource URL [audience AUD] */
            if (nt >= 2 && !strcmp(tok[1], "mcp-resource")) {
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 31))) {
                    rc = perr(err, errlen, path, lineno, "`trust mcp-resource` needs `require warden 1.31` before it");
                    break;
                }
                if (!(nt == 3 || (nt == 5 && !strcmp(tok[3], "audience")))) {
                    rc = perr(err, errlen, path, lineno, "need: trust mcp-resource <https URL> [audience <audience>]");
                    break;
                }
                char cu[VDP_STR_MAX + 1];
                const char *why = strlen(tok[2]) > 255 ? "an MCP resource's URL is at most 255 bytes"
                                                       : vdp_mcp_url(tok[2], true, cu, sizeof cu);
                if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
                if (nt == 5) {
                    size_t al = strlen(tok[4]);
                    bool aok = al >= 1 && al <= 255;
                    for (size_t i = 0; aok && i < al; i++)
                        aok = (unsigned char)tok[4][i] >= 0x21 && (unsigned char)tok[4][i] <= 0x7e;
                    if (!aok) { rc = perr(err, errlen, path, lineno, "an audience is 1 to 255 printable bytes"); break; }
                }
                for (size_t k = 0; rc == 0 && k < p->nmcpres; k++)
                    if (!strcmp(p->mcpres[k].url, tok[2]))
                        rc = perr(err, errlen, path, lineno, "MCP resource %s trusted twice (line %d)", tok[2],
                                  p->mcpres[k].line);
                if (rc) break;
                if (p->nmcpres >= VDP_MAX_MCPRES) {
                    rc = perr(err, errlen, path, lineno, "more than %d trusted MCP resources", VDP_MAX_MCPRES);
                    break;
                }
                vdp_mcpres_t *mr = &p->mcpres[p->nmcpres++];
                snprintf(mr->url, sizeof mr->url, "%s", tok[2]);
                snprintf(mr->aud, sizeof mr->aud, "%s", nt == 5 ? tok[4] : "");
                mr->line = lineno;
                continue;
            }
            rc = perr(err, errlen, path, lineno, "bad directive (need: trust issuer ..., trust spiffe ... or "
                      "trust mcp-resource ...)");
            break;
        }
        /* v1.28: credential NAME from STORE:REF */
        if (!strcmp(tok[0], "credential")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 28))) {
                rc = perr(err, errlen, path, lineno, "`credential` needs `require warden 1.28` before it");
                break;
            }
            if (nt < 4 || nt > 6 || strcmp(tok[2], "from") || (nt >= 5 && strncmp(tok[4], "audience=", 9)) ||
                (nt == 6 && strcmp(tok[5], "opaque"))) {
                rc = perr(err, errlen, path, lineno, "need: credential <name> from <store>:<reference> "
                          "[audience=<https URL> [opaque]]");
                break;
            }
            char aud[VDP_STR_MAX + 1] = "";
            if (nt >= 5) {
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 31))) {
                    rc = perr(err, errlen, path, lineno, "audience= needs `require warden 1.31` before it");
                    break;
                }
                const char *why = vdp_mcp_url(tok[4] + 9, true, aud, sizeof aud);
                if (why) { rc = perr(err, errlen, path, lineno, "audience=: %s", why); break; }
            }
            if (!cred_name_ok(tok[1])) {
                rc = perr(err, errlen, path, lineno, "'%s': a credential's name is a lowercase letter, then up "
                          "to 31 lowercase letters, digits or '_'", tok[1]);
                break;
            }
            for (size_t k = 0; rc == 0 && k < p->ncreds; k++)
                if (!strcmp(p->creds[k].name, tok[1]))
                    rc = perr(err, errlen, path, lineno, "credential %s named twice (line %d)", tok[1],
                              p->creds[k].line);
            if (rc) break;
            if (p->ncreds >= VDP_MAX_CREDS) {
                rc = perr(err, errlen, path, lineno, "more than %d credentials", VDP_MAX_CREDS);
                break;
            }
            int store = 0;
            const char *ref = NULL;
            const char *why = cred_ref_parse(tok[3], &store, &ref);
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            vdp_cred_t *cr = &p->creds[p->ncreds++];
            snprintf(cr->name, sizeof cr->name, "%s", tok[1]);
            snprintf(cr->ref, sizeof cr->ref, "%s", ref);
            cr->store = store;
            cr->line = lineno;
            snprintf(cr->audience, sizeof cr->audience, "%s", aud);
            cr->opaque = nt == 6;
            continue;
        }
        /* v1.55 step 1: hook claude tenant=UUID (docs/security/v1.55-claude-
         * enterprise.md, D4, D11): the one organization whose inference-hook
         * frames this policy decides. The UUID is lowercase 8-4-4-4-12 hex,
         * as Claude Enterprise sends tenant_id; any other form is refused, so
         * a frame's tenant is compared byte for byte.
         * v1.56 step 1: hook copilot tenant=UUID app=UUID audience=AUD
         * [environments=LIST] [agents=LIST] (docs/security/v1.56-copilot-
         * studio.md, D2, D4, D11): the Entra tenant and application whose
         * tokens the Warden accepts, the audience they name, and the
         * environments and agents whose calls it decides, in that order. */
        /* v1.57 step 1: hook chatgpt issuer=URL base=URL [clients=LIST]
         * [user-header=NAME] (docs/security/v1.57-chatgpt-enterprise.md, D3,
         * D12): the identity provider whose users' tokens the Warden accepts,
         * VAREK's public base URL, the OAuth clients a token may name and the
         * header the verified user is sent upstream in, in that order */
        if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "chatgpt")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 57))) {
                rc = perr(err, errlen, path, lineno, "`hook chatgpt` needs `require warden 1.57` before it");
                break;
            }
            int k = 4;
            const char *clients = NULL, *uh = NULL;
            if (nt >= 4 && k < nt && !strncmp(tok[k], "clients=", 8)) clients = tok[k++] + 8;
            if (nt >= 4 && k < nt && !strncmp(tok[k], "user-header=", 12)) uh = tok[k++] + 12;
            if (nt < 4 || k != nt || strncmp(tok[2], "issuer=", 7) || strncmp(tok[3], "base=", 5)) {
                rc = perr(err, errlen, path, lineno, "need: hook chatgpt issuer=<https URL> base=<https URL> "
                          "[clients=ID,...] [user-header=X-NAME]");
                break;
            }
            if (p->hook_line) {
                rc = perr(err, errlen, path, lineno, "`hook` given twice (line %d)", p->hook_line);
                break;
            }
            const char *why = !hook_url_ok(tok[2] + 7, false) ? "an issuer is https://HOST[:PORT][/PATH], HOST in "
                                                                 "lowercase with a dot, or localhost"
                            : !hook_url_ok(tok[3] + 5, true) ? "a base is https://HOST[:PORT][/PATH], HOST in "
                                                               "lowercase with a dot, not ending in '/'"
                            : clients && !hook_clients_ok(clients) ? "clients= is 1 to 16 IDs, each 1 to 255 of A-Z "
                                                                     "a-z 0-9 '.' '_' '-' '~' ':' '/', separated by "
                                                                     "commas and each named once"
                            : uh && !hook_header_ok(uh) ? "user-header= is X- and 1 to 62 of A-Z a-z 0-9 '-', not "
                                                          "X-Forwarded-* or X-Real-IP"
                            : NULL;
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            snprintf(p->hook_issuer, sizeof p->hook_issuer, "%s", tok[2] + 7);
            snprintf(p->hook_base, sizeof p->hook_base, "%s", tok[3] + 5);
            snprintf(p->hook_clients, sizeof p->hook_clients, "%s", clients ? clients : "");
            snprintf(p->hook_user_header, sizeof p->hook_user_header, "%s", uh ? uh : "");
            p->hook_chatgpt = true;
            p->hook_line = lineno;
            continue;
        }
        /* v1.58 step 1: hook gemini issuer=URL base=URL [audience=AUD]
         * clients=LIST [user-header=NAME] (docs/security/v1.58-gemini-
         * enterprise.md, D3, D11), in that order: as chatgpt's, but the
         * provider's own audience may be named (Gemini sends no resource=),
         * and the clients must be (no client certificate says who calls) */
        if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "gemini")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 58))) {
                rc = perr(err, errlen, path, lineno, "`hook gemini` needs `require warden 1.58` before it");
                break;
            }
            int k = 4;
            const char *aud = NULL, *clients = NULL, *uh = NULL;
            if (nt >= 4 && k < nt && !strncmp(tok[k], "audience=", 9)) aud = tok[k++] + 9;
            if (nt >= 4 && k < nt && !strncmp(tok[k], "clients=", 8)) clients = tok[k++] + 8;
            if (nt >= 4 && k < nt && !strncmp(tok[k], "user-header=", 12)) uh = tok[k++] + 12;
            if (nt < 5 || k != nt || !clients || strncmp(tok[2], "issuer=", 7) || strncmp(tok[3], "base=", 5)) {
                rc = perr(err, errlen, path, lineno, "need: hook gemini issuer=<https URL> base=<https URL> "
                          "[audience=VALUE] clients=ID,... [user-header=X-NAME]");
                break;
            }
            if (p->hook_line) {
                rc = perr(err, errlen, path, lineno, "`hook` given twice (line %d)", p->hook_line);
                break;
            }
            const char *why = !hook_url_ok(tok[2] + 7, false) ? "an issuer is https://HOST[:PORT][/PATH], HOST in "
                                                                 "lowercase with a dot, or localhost"
                            : !hook_url_ok(tok[3] + 5, true) ? "a base is https://HOST[:PORT][/PATH], HOST in "
                                                               "lowercase with a dot, not ending in '/'"
                            : aud && !hook_audience_ok(aud) ? "audience= is 1 to 255 of A-Z a-z 0-9 '.' '_' '-' '~' "
                                                              "':' '/'"
                            : !hook_clients_ok(clients) ? "clients= is 1 to 16 IDs, each 1 to 255 of A-Z "
                                                          "a-z 0-9 '.' '_' '-' '~' ':' '/', separated by "
                                                          "commas and each named once"
                            : uh && !hook_header_ok(uh) ? "user-header= is X- and 1 to 62 of A-Z a-z 0-9 '-', not "
                                                          "X-Forwarded-* or X-Real-IP"
                            : NULL;
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            snprintf(p->hook_issuer, sizeof p->hook_issuer, "%s", tok[2] + 7);
            snprintf(p->hook_base, sizeof p->hook_base, "%s", tok[3] + 5);
            snprintf(p->hook_aud, sizeof p->hook_aud, "%s", aud ? aud : "");
            snprintf(p->hook_clients, sizeof p->hook_clients, "%s", clients);
            snprintf(p->hook_user_header, sizeof p->hook_user_header, "%s", uh ? uh : "");
            p->hook_gemini = true;
            p->hook_line = lineno;
            continue;
        }
        /* v1.60 step 1: hook agent-gateway gateway=NAME (docs/security/v1.60-
         * agent-gateway.md, D13): the one Agent Gateway whose requests this
         * policy decides */
        if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "agent-gateway")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 60))) {
                rc = perr(err, errlen, path, lineno, "`hook agent-gateway` needs `require warden 1.60` before it");
                break;
            }
            if (nt != 3 || strncmp(tok[2], "gateway=", 8)) {
                rc = perr(err, errlen, path, lineno, "need: hook agent-gateway "
                          "gateway=projects/<project>/locations/<region>/agentGateways/<name>");
                break;
            }
            if (p->hook_line) {
                rc = perr(err, errlen, path, lineno, "`hook` given twice (line %d)", p->hook_line);
                break;
            }
            if (!hook_gateway_ok(tok[2] + 8)) {
                rc = perr(err, errlen, path, lineno, "a gateway is projects/<project>/locations/<region>/"
                          "agentGateways/<name>, in lowercase, as Google Cloud names it");
                break;
            }
            snprintf(p->hook_gateway, sizeof p->hook_gateway, "%s", tok[2] + 8);
            p->hook_agw = true;
            p->hook_line = lineno;
            continue;
        }
        if (!strcmp(tok[0], "hook") && nt >= 2 && !strcmp(tok[1], "copilot")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 56))) {
                rc = perr(err, errlen, path, lineno, "`hook copilot` needs `require warden 1.56` before it");
                break;
            }
            int k = 5;
            const char *envs = NULL, *agents = NULL;
            if (nt >= 5 && k < nt && !strncmp(tok[k], "environments=", 13)) envs = tok[k++] + 13;
            if (nt >= 5 && k < nt && !strncmp(tok[k], "agents=", 7)) agents = tok[k++] + 7;
            if (nt < 5 || k != nt || strncmp(tok[2], "tenant=", 7) || strncmp(tok[3], "app=", 4) ||
                strncmp(tok[4], "audience=", 9)) {
                rc = perr(err, errlen, path, lineno, "need: hook copilot tenant=<Entra tenant UUID> app=<application "
                          "UUID> audience=<URL or UUID> [environments=ID,...] [agents=ID,...]");
                break;
            }
            if (p->hook_line) {
                rc = perr(err, errlen, path, lineno, "`hook` given twice (line %d)", p->hook_line);
                break;
            }
            const char *why = !hook_uuid_ok(tok[2] + 7) ? "a tenant is a UUID in lowercase hex, "
                                                            "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                            : !hook_uuid_ok(tok[3] + 4) ? "an app is a UUID in lowercase hex, "
                                                          "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                            : !hook_aud_ok(tok[4] + 9) ? "an audience is https://HOST[/PATH], HOST in lowercase "
                                                         "with a dot and no port, or a UUID in lowercase hex"
                            : envs && !hook_list_ok(envs) ? "environments= is 1 to 32 IDs, each 1 to 128 of A-Z a-z "
                                                            "0-9 '.' '_' '-', separated by commas and each named once"
                            : agents && !hook_list_ok(agents) ? "agents= is 1 to 32 IDs, each 1 to 128 of A-Z a-z 0-9 "
                                                                "'.' '_' '-', separated by commas and each named once"
                            : NULL;
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            memcpy(p->hook_tenant, tok[2] + 7, 37);
            memcpy(p->hook_app, tok[3] + 4, 37);
            snprintf(p->hook_aud, sizeof p->hook_aud, "%s", tok[4] + 9);
            snprintf(p->hook_envs, sizeof p->hook_envs, "%s", envs ? envs : "");
            snprintf(p->hook_agents, sizeof p->hook_agents, "%s", agents ? agents : "");
            p->hook_copilot = true;
            p->hook_line = lineno;
            continue;
        }
        if (!strcmp(tok[0], "hook")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 55))) {
                rc = perr(err, errlen, path, lineno, "`hook` needs `require warden 1.55` before it");
                break;
            }
            if (nt != 3 || strcmp(tok[1], "claude") || strncmp(tok[2], "tenant=", 7)) {
                rc = perr(err, errlen, path, lineno, "need: hook claude tenant=<organization UUID> (or, from "
                          "1.56, hook copilot tenant=<Entra tenant UUID> app=<application UUID> audience=<URL or UUID>; "
                          "from 1.57, hook chatgpt issuer=<https URL> base=<https URL>; from 1.58, hook gemini "
                          "issuer=<https URL> base=<https URL> clients=ID,...; from 1.60, hook agent-gateway "
                          "gateway=<its name>)");
                break;
            }
            if (p->hook_line) {
                rc = perr(err, errlen, path, lineno, "`hook` given twice (line %d)", p->hook_line);
                break;
            }
            const char *u = tok[2] + 7;
            if (!hook_uuid_ok(u)) {
                rc = perr(err, errlen, path, lineno, "a tenant is a UUID in lowercase hex, "
                          "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");
                break;
            }
            memcpy(p->hook_tenant, u, 37);
            p->hook_line = lineno;
            continue;
        }
        /* v1.43: mcp gateway URL (docs/security/v1.43-palantir-ontology-mcp.md, D3) */
        if (!strcmp(tok[0], "mcp") && nt >= 2 && !strcmp(tok[1], "gateway")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 43))) {
                rc = perr(err, errlen, path, lineno, "`mcp gateway` needs `require warden 1.43` before it");
                break;
            }
            if (nt != 3) { rc = perr(err, errlen, path, lineno, "need: mcp gateway https://<host>[:<port>]/<path>"); break; }
            char cu[VDP_STR_MAX + 1], gh[254];
            unsigned gp = 0;
            const char *why = mcp_url_x(tok[2], true, cu, sizeof cu, gh, &gp);
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            char hw[160];
            if (vdp_host_name_form(gh, strlen(gh), hw, sizeof hw) != 1) {
                rc = perr(err, errlen, path, lineno, "a gateway's host is a host name, not an address"); break;
            }
            for (size_t k = 0; rc == 0 && k < p->ngw; k++) {
                if (!strcmp(p->gw_url[k], cu))
                    rc = perr(err, errlen, path, lineno, "gateway %s given twice (line %d)", cu, p->gw_line[k]);
                else if (!strcmp(p->gw_host[k], gh) && p->gw_port[k] != gp)
                    rc = perr(err, errlen, path, lineno, "a host's gateways go to one port: %s is on port %u "
                              "at line %d", gh, p->gw_port[k], p->gw_line[k]);
            }
            if (rc) break;
            if (p->ngw >= VDP_MAX_GATEWAYS) {
                rc = perr(err, errlen, path, lineno, "more than %d `mcp gateway` lines", VDP_MAX_GATEWAYS); break;
            }
            memcpy(p->gw_url[p->ngw], cu, strlen(cu) + 1);
            memcpy(p->gw_host[p->ngw], gh, strlen(gh) + 1);
            p->gw_port[p->ngw] = gp;
            p->gw_line[p->ngw++] = lineno;
            continue;
        }
        /* v1.31: mcp server NAME exec PATH [sha256=HEX] */
        if (!strcmp(tok[0], "mcp")) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 31))) {
                rc = perr(err, errlen, path, lineno, "`mcp server` needs `require warden 1.31` before it");
                break;
            }
            if (!((nt == 5 || nt == 6) && !strcmp(tok[1], "server") && !strcmp(tok[3], "exec") &&
                  (nt == 5 || !strncmp(tok[5], "sha256=", 7)))) {
                rc = perr(err, errlen, path, lineno, "need: mcp server <name> exec <path> [sha256=<hex>]");
                break;
            }
            if (!cred_name_ok(tok[2])) {
                rc = perr(err, errlen, path, lineno, "'%s': a server's name is a lowercase letter, then up to 31 "
                          "lowercase letters, digits or '_'", tok[2]);
                break;
            }
            int st = 0;
            const char *ref = NULL;
            char fb[1100];
            if (strlen(tok[4]) > 1024 || (snprintf(fb, sizeof fb, "file:%s", tok[4]), cred_ref_parse(fb, &st, &ref))) {
                rc = perr(err, errlen, path, lineno, "a server's file is an absolute path (at most 1024 bytes), "
                          "without \".\", \"..\", \"//\" or a trailing \"/\"");
                break;
            }
            if (vdp_exec_is_launcher(tok[4])) {
                rc = perr(err, errlen, path, lineno, "%s is an interpreter or a launcher: name the server's own "
                          "launch file (a binary, or a script with #!), or every program it starts would be "
                          "the server", tok[4]);
                break;
            }
            char sha[65] = "";
            if (nt == 6) {
                const char *h = tok[5] + 7;
                bool ok = strlen(h) == 64;
                for (size_t i = 0; ok && i < 64; i++) ok = (h[i] >= '0' && h[i] <= '9') || (h[i] >= 'a' && h[i] <= 'f');
                if (!ok) { rc = perr(err, errlen, path, lineno, "sha256= is 64 lowercase hex digits"); break; }
                memcpy(sha, h, 65);
            }
            if (p->n >= VDP_MAX_RULES) {
                rc = perr(err, errlen, path, lineno, "more than %d rules; refusing to drop any", VDP_MAX_RULES);
                break;
            }
            vdp_rule_t *r = &p->rules[p->n];
            memset(r, 0, sizeof(*r));
            r->line = lineno;
            r->verb = VDP_ALLOW;
            r->kind = VDP_KIND_EXEC;
            r->s.op = VDP_STR_EQ;
            r->s.len = strlen(tok[4]);
            memcpy(r->s.c, tok[4], r->s.len + 1);
            snprintf(r->subagent, sizeof r->subagent, "%s", tok[2]);
            r->mcp_server = true;
            memcpy(r->sha256, sha, sizeof sha);
            const char *why = subject_add(p, tok[2], (int)p->n, true, lineno);
            if (why) { rc = perr(err, errlen, path, lineno, "%s: %s", tok[2], why); break; }
            p->n++;
            continue;
        }
        if (nt < 3) { rc = perr(err, errlen, path, lineno, "bad rule (need: verb kind constant)"); break; }
        if (p->n >= VDP_MAX_RULES) {
            rc = perr(err, errlen, path, lineno,
                      "more than %d rules; refusing to drop any", VDP_MAX_RULES);
            break;
        }
        vdp_rule_t *r = &p->rules[p->n];
        memset(r, 0, sizeof(*r));
        r->line = lineno;

        if      (!strcmp(tok[0], "allow")) r->verb = VDP_ALLOW;
        else if (!strcmp(tok[0], "deny"))  r->verb = VDP_DENY;
        else if (!strcmp(tok[0], "step_up")) r->verb = VDP_STEP_UP;     /* v1.42 */
        else if (!strcmp(tok[0], "defer")) r->verb = VDP_DEFER;         /* v1.42 step 5 */
        else { rc = perr(err, errlen, path, lineno, "unknown verb %s", tok[0]); break; }
        /* v1.46 step 1: label=NAME[,NAME...] and holding=NAME[,NAME...],
         * anywhere after the third token: read, and taken out of the line, so
         * the rule's own grammar (a step_up rule's options last) reads the
         * rest as before */
        {
            const char *why = NULL;
            bool sg = false, sh = false;
            int w = 3;
            for (int i = 3; i < nt && !why; i++) {
                bool g = !strncmp(tok[i], "label=", 6), h = !strncmp(tok[i], "holding=", 8);
                if (!g && !h) { tok[w++] = tok[i]; continue; }
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 46)))
                    why = "label= and holding= need `require warden 1.46` before them";
                else if (g ? sg : sh) why = g ? "label= given twice" : "holding= given twice";
                else why = label_opt(p, tok[i] + (g ? 6 : 8), g ? &r->lbl_gain : &r->lbl_need);
                if (g) sg = true; else sh = true;
            }
            if (!why && sg && !(r->verb == VDP_ALLOW && (!strcmp(tok[1], "path") || !strcmp(tok[1], "request") ||
                                                       !strcmp(tok[1], "mcp"))))
                why = "label= is on allow path, request and mcp rules only";
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            nt = w;
        }
        /* v1.42: a step_up rule's options come last, after the rule's own:
         * mode=, approvers=, timeout=, scope=, notify=. v1.42 step 5: a
         * defer rule's: until= (required), approvers=, timeout=, scope=
         * (default run), escalate; it is held (mode hold). */
        if (r->verb == VDP_STEP_UP || r->verb == VDP_DEFER) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 42))) {
                rc = perr(err, errlen, path, lineno, "a %s rule needs `require warden 1.42` before it", tok[0]);
                break;
            }
            if (r->verb == VDP_DEFER) { r->su_mode = VDP_SU_HOLD; r->su_scope = VDP_SCOPE_RUN; }
            /* v1.51 step 1: max_count= and single_use are options under
             * `require warden 1.51` only; before it they end the scan, as
             * every word but an option did, so a tool named single_use is the
             * name it was in 1.50 */
            bool caps = req_maj > 1 || (req_maj == 1 && req_min >= 51);
            int k0 = 0, kk;
            while (nt - k0 > 3 && (kk = su_option_kind(tok[nt - 1 - k0])) >= 0 &&
                   (caps || (kk != SUO_MAXCOUNT && kk != SUO_SINGLE))) k0++;
            const char *why = su_options(tok + nt - k0, k0, r->verb, r, false);
            if (!why && r->verb == VDP_DEFER && !r->df_until[0]) why = "a defer rule needs until=FILE";
            if (!why && r->su_idp[0] && !(req_maj > 1 || (req_maj == 1 && req_min >= 47)))
                why = "approvers=idp: needs `require warden 1.47` before it";
            if (!why && r->verb == VDP_DEFER && r->su_max_count && !r->su_escalate)
                why = "max_count= and single_use bound a line's grants: a defer rule takes grants only with escalate";
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            nt -= k0;
        }

        if      (!strcmp(tok[1], "path")) { r->kind = VDP_KIND_PATH; r->s.op = VDP_STR_PREFIX; }
        else if (!strcmp(tok[1], "host")) { r->kind = VDP_KIND_HOST; r->s.op = VDP_STR_HOST; }
        else if (!strcmp(tok[1], "exec")) { r->kind = VDP_KIND_EXEC; r->s.op = VDP_STR_EQ; }
        else if (!strcmp(tok[1], "request")) r->kind = VDP_KIND_REQUEST;
        else if (!strcmp(tok[1], "mcp")) r->kind = VDP_KIND_MCP;
        else { rc = perr(err, errlen, path, lineno, "unknown kind %s", tok[1]); break; }

        /* v1.31: <verb> mcp URL METHOD [NAME] [max_body=N] [credential=C [header=H[:S]]] [for=NAME] */
        if (r->kind == VDP_KIND_MCP) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 31))) {
                rc = perr(err, errlen, path, lineno, "an mcp rule needs `require warden 1.31` before it");
                break;
            }
            if (nt < 4) { rc = perr(err, errlen, path, lineno, "need: %s mcp <url> <method> [<name>]", tok[0]); break; }
            char cu[VDP_STR_MAX + 1];
            const char *why = mcp_url_x(tok[2], false, cu, sizeof cu, r->req_host, &r->req_port);
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            if (!mcp_method_ok(tok[3], strlen(tok[3]), true)) {
                rc = perr(err, errlen, path, lineno, "'%s': a method is 1 to 128 of A-Z a-z 0-9 '_' '.' '/' '-', "
                          "with '*' as a wildcard", tok[3]);
                break;
            }
            int oi = 4;
            const char *name = NULL;
            if (nt > 4 && strncmp(tok[4], "max_body=", 9) && strncmp(tok[4], "credential=", 11) &&
                strncmp(tok[4], "header=", 7) && strncmp(tok[4], "for=", 4) &&
                /* v1.48 step 1: from 1.48, a rule's arguments, after its name or in
                 * place of it (before, a tool named "only" or "arg" is a name) */
                !((req_maj > 1 || (req_maj == 1 && req_min >= 48)) &&
                  (!strcmp(tok[4], "arg") || !strcmp(tok[4], "only") || !strncmp(tok[4], "record-args=", 12)))) {
                name = tok[4];
                oi = 5;
                for (const char *q = name; *q; q++)
                    if ((unsigned char)*q < 0x21 || (unsigned char)*q > 0x7e || *q == '#') {
                        /* v1.31 review: no '#' (the object the Warden builds never has one there, so
                         * a rule with one could never fire) */
                        rc = perr(err, errlen, path, lineno, "a name is bytes 0x21 to 0x7e, never '#'"); goto out;
                    }
            }
            char g[VDP_STR_MAX + 2];
            int gn = snprintf(g, sizeof g, "%s#%s#%s", cu, tok[3], name ? name : "**");
            if (gn < 0 || (size_t)gn > VDP_STR_MAX) {
                rc = perr(err, errlen, path, lineno, "an mcp rule's object is over 4,095 bytes"); break;
            }
            memcpy(r->s.c, g, (size_t)gn + 1);
            r->s.len = (size_t)gn;
            r->s.op = VDP_STR_GLOB;
            bool has_hdr = false;
            for (int i = oi; i < nt; i++) {
                const char *t = tok[i];
                if (!strncmp(t, "for=", 4)) {
                    if (r->subj) { rc = perr(err, errlen, path, lineno, "for= given twice"); goto out; }
                    if (!(r->subj = subject_by_name(p, t + 4))) {
                        rc = perr(err, errlen, path, lineno, "for=%s: no confined subject of that name before "
                                  "this line (`mcp server` or `subagent=NAME confined`)", t + 4);
                        goto out;
                    }
                    continue;
                }
                /* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md, D1 to D5, D7):
                 * arg POINTER MATCHER, only, record-args=hash */
                if (!strcmp(t, "arg") || !strcmp(t, "only") || !strncmp(t, "record-args=", 12)) {
                    char aw[200];
                    int ar = mcp_arg_opt(r, tok, nt, &i, tok[3], req_maj, req_min, &glob_tokens, aw, sizeof aw);
                    if (ar < 0) { rc = perr(err, errlen, path, lineno, "%s", aw); goto out; }
                    continue;
                }
                bool is_cred = !strncmp(t, "credential=", 11), is_hdr = !strncmp(t, "header=", 7);
                bool is_mb = !strncmp(t, "max_body=", 9);
                if (!is_cred && !is_hdr && !is_mb) {
                    rc = perr(err, errlen, path, lineno, "unknown option '%s' on an mcp rule (max_body=N, "
                              "credential=NAME, header=HEADER[:SCHEME], for=NAME; from 1.48 arg POINTER "
                              "MATCHER, only, record-args=hash)", t);
                    goto out;
                }
                /* v1.43 (D10): a step_up mcp rule may carry a credential too,
                 * released only into a call a person approved (a grant under
                 * the rule allows it); never into one held or refused */
                bool su_cred = r->verb == VDP_STEP_UP && !is_mb &&
                               (req_maj > 1 || (req_maj == 1 && req_min >= 43));
                if (r->verb != VDP_ALLOW && !su_cred) {
                    rc = perr(err, errlen, path, lineno, "%s applies only to allow mcp rules%s",
                              is_cred ? "credential=" : is_hdr ? "header=" : "max_body=",
                              r->verb == VDP_STEP_UP && !is_mb ? " (and step_up mcp rules after `require warden "
                              "1.43`)" : "");
                    goto out;
                }
                if (is_cred) {
                    if (r->cred) { rc = perr(err, errlen, path, lineno, "credential= given twice"); goto out; }
                    for (size_t k = 0; !r->cred && k < p->ncreds; k++)
                        if (!strcmp(p->creds[k].name, t + 11)) r->cred = (int)k + 1;
                    if (!r->cred) {
                        rc = perr(err, errlen, path, lineno, "unknown credential '%s' (name it with `credential` "
                                  "before the rule)", t + 11);
                        goto out;
                    }
                } else if (is_hdr) {
                    const char *v = t + 7, *c = strchr(v, ':');
                    size_t hl = c ? (size_t)(c - v) : strlen(v);
                    if (has_hdr) { rc = perr(err, errlen, path, lineno, "header= given twice"); goto out; }
                    if (!http_token_ok(v, hl, 64) || (c && !http_token_ok(c + 1, strlen(c + 1), 32))) {
                        rc = perr(err, errlen, path, lineno, "'%s': header=NAME or header=NAME:SCHEME, each an "
                                  "HTTP token (a name of at most 64 bytes, a scheme of at most 32)", t);
                        goto out;
                    }
                    memcpy(r->cred_hdr, v, hl);
                    r->cred_hdr[hl] = '\0';
                    if (c) snprintf(r->cred_scheme, sizeof r->cred_scheme, "%s", c + 1);
                    if (header_framing(r->cred_hdr)) {
                        rc = perr(err, errlen, path, lineno, "header=%s frames the request; a credential cannot "
                                  "go in it", r->cred_hdr);
                        goto out;
                    }
                    has_hdr = true;
                } else {
                    if (r->max_body) { rc = perr(err, errlen, path, lineno, "max_body= given twice"); goto out; }
                    if (max_body_parse(t + 9, &r->max_body) < 0) {
                        rc = perr(err, errlen, path, lineno, "'%s': max_body is 1 to 1073741824 bytes, written "
                                  "N, Nk or Nm", t);
                        goto out;
                    }
                }
            }
            if (has_hdr && !r->cred) {
                rc = perr(err, errlen, path, lineno, "header= needs credential=");
                break;
            }
            if (r->cred) {
                const vdp_cred_t *cr = &p->creds[r->cred - 1];
                if (strncmp(cu, "https://", 8)) {
                    rc = perr(err, errlen, path, lineno, "credential= only on an https:// rule (a value is never "
                              "sent in the clear)");
                    break;
                }
                /* without header=, Authorization: Bearer (an MCP access token's header) */
                if (!has_hdr) {
                    snprintf(r->cred_hdr, sizeof r->cred_hdr, "Authorization");
                    snprintf(r->cred_scheme, sizeof r->cred_scheme, "Bearer");
                }
                if (cr->audience[0] && strcmp(cr->audience, cu)) {
                    rc = perr(err, errlen, path, lineno, "credential %s is a token for %s, not for this server",
                              cr->name, cr->audience);
                    break;
                }
                if (cr->audience[0] && (strcasecmp(r->cred_hdr, "Authorization") || strcasecmp(r->cred_scheme, "Bearer"))) {
                    rc = perr(err, errlen, path, lineno, "credential %s is an MCP access token: it goes in "
                              "header=Authorization:Bearer", cr->name);
                    break;
                }
            }
            char gm[160] = "out of memory";
            r->s.prog = prog_glob(r->s.c, r->s.len, gm, sizeof gm);
            if (!r->s.prog) { rc = perr(err, errlen, path, lineno, "%s", gm); break; }
            glob_tokens += r->s.prog->ntok;
            p->n++;
            if (glob_tokens > VDP_GLOB_MAX_TOTAL) {
                rc = perr(err, errlen, path, lineno,
                          "glob patterns total more than %d tokens (bounds the work per decision)",
                          VDP_GLOB_MAX_TOTAL);
                break;
            }
            continue;
        }


        /* v1.26.1: <verb> request METHOD URL [max_body=N] */
        if (r->kind == VDP_KIND_REQUEST) {
            if (!(req_maj > 1 || (req_maj == 1 && req_min >= 26))) {
                rc = perr(err, errlen, path, lineno, "a request rule needs `require warden 1.26` before it");
                break;
            }
            if (nt < 4) { rc = perr(err, errlen, path, lineno, "need: %s request <method> <url>", tok[0]); break; }
            for (int k = 2; k < 4; k++)
                for (const char *q = tok[k]; *q; q++)
                    if ((unsigned char)*q < 0x20 || *q == 0x7f) {
                        rc = perr(err, errlen, path, lineno, "control byte 0x%02x in a request rule",
                                  (unsigned char)*q);
                        goto out;
                    }
            const char *why = request_parse(tok[2], tok[3], r);
            if (why) { rc = perr(err, errlen, path, lineno, "%s", why); break; }
            /* review: a URL without a query (smt_decide.h) */
            if (!strchr(tok[3], '?')) r->s.qmode = r->verb == VDP_ALLOW ? VDP_Q_ALLOW : VDP_Q_DENY;
            bool has_hdr = false;
            for (int i = 4; i < nt; i++) {
                /* v1.31: for=NAME */
                if (!strncmp(tok[i], "for=", 4)) {
                    if (!(req_maj > 1 || (req_maj == 1 && req_min >= 31))) {
                        rc = perr(err, errlen, path, lineno, "for= needs `require warden 1.31` before it");
                        goto out;
                    }
                    if (r->subj) { rc = perr(err, errlen, path, lineno, "for= given twice"); goto out; }
                    if (!(r->subj = subject_by_name(p, tok[i] + 4))) {
                        rc = perr(err, errlen, path, lineno, "for=%s: no confined subject of that name before "
                                  "this line (`mcp server` or `subagent=NAME confined`)", tok[i] + 4);
                        goto out;
                    }
                    continue;
                }
                /* v1.28: credential=NAME header=HEADER[:SCHEME] */
                bool is_cred = !strncmp(tok[i], "credential=", 11), is_hdr = !strncmp(tok[i], "header=", 7);
                if (is_cred || is_hdr) {
                    if (!(req_maj > 1 || (req_maj == 1 && req_min >= 28))) {
                        rc = perr(err, errlen, path, lineno, "%s needs `require warden 1.28` before it",
                                  is_cred ? "credential=" : "header=");
                        goto out;
                    }
                    if (r->verb != VDP_ALLOW) {
                        rc = perr(err, errlen, path, lineno, "%s applies only to allow request rules",
                                  is_cred ? "credential=" : "header=");
                        goto out;
                    }
                }
                if (is_cred) {
                    const char *n = tok[i] + 11;
                    if (r->cred) { rc = perr(err, errlen, path, lineno, "credential= given twice"); goto out; }
                    for (size_t k = 0; !r->cred && k < p->ncreds; k++)
                        if (!strcmp(p->creds[k].name, n)) r->cred = (int)k + 1;
                    if (!r->cred) {
                        rc = perr(err, errlen, path, lineno, "unknown credential '%s' (name it with `credential` "
                                  "before the rule)", n);
                        goto out;
                    }
                    continue;
                }
                if (is_hdr) {
                    const char *v = tok[i] + 7, *c = strchr(v, ':');
                    size_t hl = c ? (size_t)(c - v) : strlen(v);
                    if (has_hdr) { rc = perr(err, errlen, path, lineno, "header= given twice"); goto out; }
                    if (!http_token_ok(v, hl, 64) || (c && !http_token_ok(c + 1, strlen(c + 1), 32))) {
                        rc = perr(err, errlen, path, lineno, "'%s': header=NAME or header=NAME:SCHEME, each an "
                                  "HTTP token (a name of at most 64 bytes, a scheme of at most 32)", tok[i]);
                        goto out;
                    }
                    memcpy(r->cred_hdr, v, hl);
                    r->cred_hdr[hl] = '\0';
                    if (c) snprintf(r->cred_scheme, sizeof r->cred_scheme, "%s", c + 1);
                    if (header_framing(r->cred_hdr)) {
                        rc = perr(err, errlen, path, lineno, "header=%s frames the request; a credential cannot "
                                  "go in it", r->cred_hdr);
                        goto out;
                    }
                    has_hdr = true;
                    continue;
                }
                if (strncmp(tok[i], "max_body=", 9)) {
                    rc = perr(err, errlen, path, lineno, "unknown option '%s' on a request rule (max_body=N, "
                              "credential=NAME, header=HEADER[:SCHEME])", tok[i]);
                    goto out;
                }
                if (r->verb != VDP_ALLOW) {
                    rc = perr(err, errlen, path, lineno, "max_body= applies only to allow request rules");
                    goto out;
                }
                if (r->max_body) { rc = perr(err, errlen, path, lineno, "max_body= given twice"); goto out; }
                if (max_body_parse(tok[i] + 9, &r->max_body) < 0) {
                    rc = perr(err, errlen, path, lineno, "'%s': max_body is 1 to 1073741824 bytes, written "
                              "N, Nk or Nm", tok[i]);
                    goto out;
                }
            }
            if (!r->cred != !has_hdr) {
                rc = perr(err, errlen, path, lineno, "credential= and header= go together");
                break;
            }
            /* v1.31: an MCP access token goes only to its server, by an mcp rule */
            if (r->cred && p->creds[r->cred - 1].audience[0]) {
                rc = perr(err, errlen, path, lineno, "credential %s is an MCP access token (audience=): only an "
                          "mcp rule for its server may carry it", p->creds[r->cred - 1].name);
                break;
            }
            /* v1.28 step 3: a value only inside TLS */
            if (r->cred && strncmp(tok[3], "https://", 8)) {
                rc = perr(err, errlen, path, lineno, "credential= only on an https:// rule (a value is never "
                          "sent in the clear)");
                break;
            }
            char gm[160] = "out of memory";
            r->s.prog = prog_glob(r->s.c, r->s.len, gm, sizeof gm);
            if (!r->s.prog) { rc = perr(err, errlen, path, lineno, "%s", gm); break; }
            glob_tokens += r->s.prog->ntok;
            p->n++;
            if (glob_tokens > VDP_GLOB_MAX_TOTAL) {
                rc = perr(err, errlen, path, lineno,
                          "glob patterns total more than %d tokens (bounds the work per decision)",
                          VDP_GLOB_MAX_TOTAL);
                break;
            }
            continue;
        }

        /* v1.14 matcher: a keyword followed by a constant that is not itself a
         * flag clause (so `allow path glob readonly`, a v1.13 prefix rule for
         * the constant "glob", keeps its meaning). */
        int ci = 2;
        for (size_t m = 0; m < sizeof kMatchers / sizeof kMatchers[0]; m++) {
            if (strcmp(tok[2], kMatchers[m].name)) continue;
            if (nt < 4 || is_flag_clause(tok[3])) {
                /* A v1.13 constant spelt like a keyword keeps its meaning, but a
                 * policy that requires 1.14 or later means a matcher here, so a
                 * missing constant (or one a '#' turned into a comment) is an
                 * error rather than a prefix rule for the word. */
                if (req_maj > 1 || (req_maj == 1 && req_min >= 14)) {
                    rc = perr(err, errlen, path, lineno,
                              "matcher '%s' without a constant (a constant may not start "
                              "with '#'; write `prefix %s` for a constant named %s)",
                              tok[2], tok[2], tok[2]);
                    goto out;
                }
                continue;
            }
            if (r->kind == VDP_KIND_HOST) {
                rc = perr(err, errlen, path, lineno,
                          "matcher '%s' on a host rule (matchers apply to path and exec rules)",
                          tok[2]);
                goto out;
            }
            r->s.op = kMatchers[m].op;
            ci = 3;
            break;
        }
        const char *cs = tok[ci];
        size_t cl = strlen(cs);
        if (cl == 0 || cl > VDP_STR_MAX) {
            rc = perr(err, errlen, path, lineno, "constant length %zu out of range", cl); break;
        }
        for (size_t k = 0; k < cl; k++) {
            unsigned char ch = (unsigned char)cs[k];
            if (ch < 0x20 || ch == 0x7f) {
                rc = perr(err, errlen, path, lineno, "control byte 0x%02x in constant", ch);
                goto out;
            }
        }
        memcpy(r->s.c, cs, cl + 1);
        r->s.len = cl;
        if (r->kind == VDP_KIND_HOST) {
            /* v1.24: a constant in name form is a host name after `require
             * warden 1.24`, and must then be a valid one; before it, it keeps
             * its v1.21 meaning (an exact string, which no connect produces). */
            char why[160];
            int nf = vdp_host_name_form(cs, cl, why, sizeof why);
            /* v1.25: *.<suffix>[:port], after `require warden 1.25`. */
            if (cl >= 2 && cs[0] == '*' && cs[1] == '.' && (req_maj > 1 || (req_maj == 1 && req_min >= 24))) {
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 25))) {
                    rc = perr(err, errlen, path, lineno, "a wildcard host name needs `require warden 1.25`");
                    break;
                }
                char g[VDP_STR_MAX + 1];
                if (vdp_host_wildcard_glob(cs, cl, g, sizeof g, why, sizeof why) < 0) {
                    rc = perr(err, errlen, path, lineno, "bad wildcard host name: %s", why);
                    break;
                }
                size_t gl = strlen(g);
                memcpy(r->s.c, g, gl + 1);
                r->s.len = gl;
                r->s.op = VDP_STR_GLOB;
                r->s.name = r->s.wild = true;
                r->s.portless = false;
            } else if (nf != 0 && (req_maj > 1 || (req_maj == 1 && req_min >= 24))) {
                if (nf < 0) { rc = perr(err, errlen, path, lineno, "bad host name: %s", why); break; }
                r->s.name = true;
                r->s.portless = !memchr(cs, ':', cl);
            } else {
                if (nf != 0 && !legacy_name_line) legacy_name_line = lineno;
                r->s.portless = vdp_host_portless(cs, cl);
            }
        }
        if (r->s.op == VDP_STR_GLOB) {
            char gm[160] = "out of memory";
            r->s.prog = prog_glob(r->s.c, r->s.len, gm, sizeof gm);
            if (!r->s.prog) { rc = perr(err, errlen, path, lineno, "%s", gm); break; }
            glob_tokens += r->s.prog->ntok;
            if (glob_tokens > VDP_GLOB_MAX_TOTAL) {
                p->n++;
                rc = perr(err, errlen, path, lineno,
                          "glob patterns total more than %d tokens (bounds the work per decision)",
                          VDP_GLOB_MAX_TOTAL);
                break;
            }
        }
        p->n++;             /* counted now so vdp_policy_free releases the glob */

        bool ack = false;   /* v1.25: acknowledge=dns-channel */
        bool confined = false;  /* v1.31 */
        for (int i = ci + 1; i < nt; i++) {
            const char *t = tok[i];
            /* v1.25: a wildcard allow rule must say it opens the name channel */
            if (r->kind == VDP_KIND_HOST && !strncmp(t, "acknowledge=", 12)) {
                if (strcmp(t + 12, "dns-channel") != 0) {
                    rc = perr(err, errlen, path, lineno, "'%s': the only acknowledgment is "
                              "acknowledge=dns-channel", t);
                    goto out;
                }
                if (!r->s.wild || r->verb != VDP_ALLOW) {
                    rc = perr(err, errlen, path, lineno,
                              "'%s' applies only to wildcard allow rules", t);
                    goto out;
                }
                if (ack) {
                    rc = perr(err, errlen, path, lineno, "'%s' given twice", t);
                    goto out;
                }
                ack = true;
                continue;
            }
            /* v1.25: names=N and rate=N, budgets of a wildcard allow rule */
            if (r->kind == VDP_KIND_HOST && (!strncmp(t, "names=", 6) || !strncmp(t, "rate=", 5))) {
                bool is_names = t[0] == 'n';
                const char *v = t + (is_names ? 6 : 5);
                uint32_t max = is_names ? 100000 : 10000, val = 0;
                bool ok = v[0] >= '1' && v[0] <= '9';
                for (const char *q = v; ok && *q; q++) {
                    if (*q < '0' || *q > '9') ok = false;
                    else if ((val = val * 10 + (uint32_t)(*q - '0')) > max) ok = false;
                }
                if (!r->s.wild || r->verb != VDP_ALLOW) {
                    rc = perr(err, errlen, path, lineno,
                              "'%s': names= and rate= apply only to wildcard allow rules", t);
                    goto out;
                }
                if (!ok) {
                    rc = perr(err, errlen, path, lineno, "'%s': %s must be 1 to %u", t,
                              is_names ? "names" : "rate", max);
                    goto out;
                }
                if (is_names ? r->names : r->rate) {
                    rc = perr(err, errlen, path, lineno, "'%s' given twice", is_names ? "names=" : "rate=");
                    goto out;
                }
                if (is_names) r->names = val; else r->rate = val;
                continue;
            }
            /* v1.31: for=NAME (the rule decides that confined subject's calls) and
             * confined (the sub-agent this rule launches is decided by its own rules) */
            if (!strncmp(t, "for=", 4) || !strcmp(t, "confined")) {
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 31))) {
                    rc = perr(err, errlen, path, lineno, "%s needs `require warden 1.31` before it",
                              t[0] == 'f' ? "for=" : "confined");
                    goto out;
                }
                if (t[0] == 'c') {
                    if (confined) { rc = perr(err, errlen, path, lineno, "confined given twice"); goto out; }
                    confined = true;
                    continue;
                }
                if (r->subj) { rc = perr(err, errlen, path, lineno, "for= given twice"); goto out; }
                if (!(r->subj = subject_by_name(p, t + 4))) {
                    rc = perr(err, errlen, path, lineno, "for=%s: no confined subject of that name before "
                              "this line (`mcp server` or `subagent=NAME confined`)", t + 4);
                    goto out;
                }
                continue;
            }
            /* v1.28.1: subagent=NAME on an allow exec rule */
            if (!strncmp(t, "subagent=", 9)) {
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 28))) {
                    rc = perr(err, errlen, path, lineno, "subagent= needs `require warden 1.28` before it");
                    goto out;
                }
                if (r->kind != VDP_KIND_EXEC || r->verb != VDP_ALLOW) {
                    rc = perr(err, errlen, path, lineno, "subagent= applies only to allow exec rules");
                    goto out;
                }
                if (r->subagent[0]) { rc = perr(err, errlen, path, lineno, "subagent= given twice"); goto out; }
                if (!cred_name_ok(t + 9)) {
                    rc = perr(err, errlen, path, lineno, "'%s': a sub-agent's name is a lowercase letter, then up "
                              "to 31 lowercase letters, digits or '_'", t);
                    goto out;
                }
                snprintf(r->subagent, sizeof r->subagent, "%s", t + 9);
                continue;
            }
            if (r->kind != VDP_KIND_PATH) {
                rc = perr(err, errlen, path, lineno, "flag clause '%s' on a non-path rule", t); goto out;
            }
            uint32_t mask, value;
            /* v1.46 step 5 (D5): `write`, the opens readonly refuses: its
             * clause negated, so no other clause may join it */
            if (!strcmp(t, "write")) {
                if (!(req_maj > 1 || (req_maj == 1 && req_min >= 46))) {
                    rc = perr(err, errlen, path, lineno, "the write flag needs `require warden 1.46` before it"); goto out;
                }
                if (r->b.mask || r->b.neg) {
                    rc = perr(err, errlen, path, lineno, "write takes no other flag clause on its rule"); goto out;
                }
                r->b.mask = K_O_ACCMODE | K_O_CREAT | K_O_TRUNC;
                r->b.value = 0;
                r->b.neg = true;
                continue;
            }
            if (r->b.neg) { rc = perr(err, errlen, path, lineno, "write takes no other flag clause on its rule"); goto out; }
            if (!strcmp(t, "readonly")) {
                /* access=ro alone is NOT read-only on Linux: O_RDONLY|O_TRUNC
                 * truncates and O_RDONLY|O_CREAT creates. readonly also
                 * requires O_CREAT and O_TRUNC clear. */
                mask  = K_O_ACCMODE | K_O_CREAT | K_O_TRUNC;
                value = 0;
            }
            else if (!strcmp(t, "access=ro")) { mask = K_O_ACCMODE; value = 0; }
            else if (!strcmp(t, "access=wo")) { mask = K_O_ACCMODE; value = 1; }
            else if (!strcmp(t, "access=rw")) { mask = K_O_ACCMODE; value = 2; }
            else if ((t[0] == '+' || t[0] == '-') && vdp_flag_bit(t + 1)) {
                mask  = vdp_flag_bit(t + 1);
                value = (t[0] == '+') ? mask : 0;
            } else {
                rc = perr(err, errlen, path, lineno, "unknown flag clause '%s'", t); goto out;
            }
            if (bv_add(&r->b, mask, value) < 0) {
                rc = perr(err, errlen, path, lineno, "contradictory flag clause '%s'", t); goto out;
            }
        }
        if (r->kind == VDP_KIND_HOST && r->s.wild && r->verb == VDP_ALLOW && !ack) {
            rc = perr(err, errlen, path, lineno, "a wildcard rule sends the agent's lookups out "
                      "of the host; add acknowledge=dns-channel to allow it");
            goto out;
        }
        /* v1.31: a confined sub-agent is a subject of its own */
        if (confined && !r->subagent[0]) {
            rc = perr(err, errlen, path, lineno, "confined applies only to a rule with subagent=");
            goto out;
        }
        if (confined) {
            const char *why = subject_add(p, r->subagent, (int)(r - p->rules), false, lineno);
            if (why) { rc = perr(err, errlen, path, lineno, "%s: %s", r->subagent, why); goto out; }
        } else if (r->subagent[0] && subject_by_name(p, r->subagent)) {
            rc = perr(err, errlen, path, lineno, "%s is a confined subject (line %d): a name is confined "
                      "everywhere or nowhere", r->subagent, p->subjects[subject_by_name(p, r->subagent) - 1].line);
            goto out;
        }
    }
    /* v1.47 step 1: an idp: group needs an issuer to approve from; an
     * approver issuer is never one user tokens are trusted from with the same
     * audience (a user's token must not approve) */
    for (size_t i = 0; rc == 0 && i < p->n; i++)
        if (p->rules[i].su_idp[0] && !p->napv_issuers)
            rc = perr(err, errlen, path, p->rules[i].line, "approvers=idp: needs a `trust approver-issuer` line");
    if (rc == 0 && (p->unk_idp[0] || p->op_idp[0]) && !p->napv_issuers)
        rc = perr(err, errlen, path, p->unk_idp[0] ? p->unk_line : p->op_line,
                  "approvers=idp: needs a `trust approver-issuer` line");
    for (size_t a = 0; rc == 0 && a < p->napv_issuers; a++)
        for (size_t k = 0; rc == 0 && k < p->nissuers; k++)
            if (!strcmp(p->apv_issuers[a].iss, p->issuers[k].iss) && !strcmp(p->apv_issuers[a].aud, p->issuers[k].aud))
                rc = perr(err, errlen, path, p->apv_issuers[a].line, "an approver issuer with the audience user "
                          "tokens are trusted for (line %d): a user's token could approve; give approvals an "
                          "audience of their own", p->issuers[k].line);
    if (rc == 0 && p->proxy_nports && !p->proxy)
        rc = perr(err, errlen, path, lineno, "`proxy ports` without `proxy on`");
    if (rc == 0 && p->proxy_up_port && !p->proxy)
        rc = perr(err, errlen, path, lineno, "`proxy upstream` without `proxy on`");
    /* v1.26.1: what inspecting mode needs */
    if (rc == 0 && p->proxy_npass && !p->proxy_inspect)
        rc = perr(err, errlen, path, lineno, "`proxy passthrough` without `proxy inspect`");
    /* v1.43: what a gateway needs: the proxy, port 80 proxied (the agent's
     * side), and a host that is not a passthrough host. (A gateway no mcp rule
     * names refuses every call, as any call no rule names is refused.) */
    /* v1.57 step 1 (D2, D12): a `hook chatgpt` policy forwards to its
     * gateways from the Warden, for ChatGPT, with no agent and so no proxy:
     * it needs at least one (each route fits VDP_HOOK_ROUTE_MAX); v1.58
     * step 1: so does a `hook gemini` one, for Gemini */
    if (rc == 0 && vdp_hook_forwards(p) && !p->ngw)
        rc = perr(err, errlen, path, p->hook_line, "`hook %s` needs an `mcp gateway` line: the servers "
                  "%s's calls are forwarded to", p->hook_gemini ? "gemini" : "chatgpt",
                  p->hook_gemini ? "Gemini" : "ChatGPT");
    /* v1.60 step 1 (docs/security/v1.60-agent-gateway.md, D4, D8, D13): so
     * does a `hook agent-gateway` one, for the servers it decides calls to,
     * each on port 443 (a call to another port is refused). The agent's own
     * request goes on as it was sent: no credential is put in it, and a rule
     * may not narrow it. */
    if (rc == 0 && p->hook_agw) {
        if (!p->ngw)
            rc = perr(err, errlen, path, p->hook_line, "`hook agent-gateway` needs an `mcp gateway` line: the "
                      "servers whose calls it decides");
        else if (p->ncreds)
            rc = perr(err, errlen, path, p->creds[0].line, "a credential in a `hook agent-gateway` policy: the "
                      "agent signs in to the server itself, and VAREK can't add one to its call");
        for (size_t g = 0; rc == 0 && g < p->ngw; g++)
            if (p->gw_port[g] != 443)
                rc = perr(err, errlen, path, p->gw_line[g], "a `hook agent-gateway` policy's servers are on port 443, "
                          "and this one is on %u", p->gw_port[g]);
        for (size_t i = 0; rc == 0 && i < p->n; i++)
            for (int k = 0; rc == 0 && p->rules[i].args && k < p->rules[i].args->n; k++)
                if (p->rules[i].args->a[k].op == VDP_ARG_DROP || p->rules[i].args->a[k].op == VDP_ARG_SET)
                    rc = perr(err, errlen, path, p->rules[i].line, "drop or set in a `hook agent-gateway` policy: "
                              "VAREK allows a call as it was sent, or refuses it");
    }
    for (size_t g = 0; rc == 0 && !vdp_hook_gateways(p) && g < p->ngw; g++) {
        bool p80 = !p->proxy_nports, pgw = !p->proxy_nports && p->gw_port[g] == 443;
        for (size_t k = 0; k < p->proxy_nports; k++) {
            if (p->proxy_ports[k] == 80) p80 = true;
            if (p->proxy_ports[k] == p->gw_port[g]) pgw = true;
        }
        if (!p->proxy)
            rc = perr(err, errlen, path, p->gw_line[g], "`mcp gateway` without `proxy on` or `proxy inspect`");
        else if (!p80)
            rc = perr(err, errlen, path, p->gw_line[g], "`mcp gateway` needs port 80 proxied (the agent reaches "
                      "the gateway as plain HTTP there): add 80 to `proxy ports`");
        else if (!pgw)
            rc = perr(err, errlen, path, p->gw_line[g], "`mcp gateway` needs its server's port %u proxied (a "
                      "direct connection there must reach the proxy, which refuses it): add it to `proxy ports`",
                      p->gw_port[g]);
        for (size_t k = 0; rc == 0 && k < p->proxy_npass; k++)
            if (!strcmp(p->proxy_pass[k], p->gw_host[g]))
                rc = perr(err, errlen, path, p->gw_line[g], "%s is a passthrough host; a gateway host's calls "
                          "are read", p->gw_host[g]);
    }
    /* v1.27: launches after the first are decided only after this directive */
    p->launches = req_maj > 1 || (req_maj == 1 && req_min >= 27);
    /* v1.29: files opened with the agent's credentials after this directive */
    p->open_as_agent = req_maj > 1 || (req_maj == 1 && req_min >= 29);
    for (size_t i = 0; rc == 0 && i < p->n; i++) {
        const vdp_rule_t *r = &p->rules[i];
        if (r->kind != VDP_KIND_REQUEST && r->kind != VDP_KIND_MCP) continue;
        /* v1.43: an mcp rule on a gateway's URL is read by the gateway, with
         * or without inspecting mode (the agent never reaches its port) */
        bool via_gw = false;
        for (size_t g = 0; r->kind == VDP_KIND_MCP && g < p->ngw; g++) {
            size_t ul = strlen(p->gw_url[g]);
            if (!strncmp(r->s.c, p->gw_url[g], ul) && r->s.c[ul] == '#') via_gw = true;
        }
        /* v1.55 step 1: in a policy with a `hook` line, an mcp rule is read
         * from the hook's frames, with no proxy (D1) */
        if (via_gw || (p->hook_line && r->kind == VDP_KIND_MCP)) continue;
        if (!p->proxy_inspect) {
            rc = perr(err, errlen, path, r->line, "%s rule without `proxy inspect` (requests are "
                      "seen only in inspecting mode%s)", r->kind == VDP_KIND_MCP ? "an mcp" : "a request",
                      r->kind == VDP_KIND_MCP ? ", or through an `mcp gateway` for its URL" : "");
            break;
        }
        bool proxied = false;
        if (!p->proxy_nports) proxied = r->req_port == 80 || r->req_port == 443;
        for (size_t k = 0; k < p->proxy_nports; k++) if (p->proxy_ports[k] == r->req_port) proxied = true;
        if (!proxied) {
            rc = perr(err, errlen, path, r->line, "%s rule on port %u, which is not proxied",
                      r->kind == VDP_KIND_MCP ? "an mcp" : "a request", r->req_port);
            break;
        }
        for (size_t k = 0; rc == 0 && k < p->proxy_npass; k++) {
            const char *h = p->proxy_pass[k];
            size_t hl = strlen(h), sl = strlen(r->req_host);
            bool covers = r->req_wild ? hl > sl + 1 && h[hl - sl - 1] == '.' && !strcmp(h + hl - sl, r->req_host)
                                      : !strcmp(h, r->req_host);
            if (covers)
                rc = perr(err, errlen, path, r->line, "%s rule for %s, a passthrough host (its "
                          "requests are not seen)", r->kind == VDP_KIND_MCP ? "an mcp" : "a request", h);
        }
    }
out:
    free(line);
    fclose(f);
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Atoms                                                                     */
/* ------------------------------------------------------------------------ */

/* v1.21: a dotted-quad IPv4 address as a connect spells it: four decimal
 * parts of 1 to 3 digits, each at most 255, no leading zero. */
bool vdp_host_is_ipv4(const char *c, size_t cl) {
    size_t i = 0;
    for (int part = 0; part < 4; part++) {
        if (part && (i >= cl || c[i++] != '.')) return false;
        size_t st = i;
        unsigned v = 0;
        while (i < cl && c[i] >= '0' && c[i] <= '9' && i - st < 3) v = v * 10 + (unsigned)(c[i++] - '0');
        if (i == st || v > 255 || (i - st > 1 && c[st] == '0')) return false;
    }
    return i == cl;
}

/* v1.21: a host constant without a port matches that address on any port: an
 * IPv4 address ("127.0.0.1"), or a bracketed IPv6 address ("[::1]"), whose
 * colons are inside the brackets. Any other constant matches only itself.
 * Through v1.20 every colon-free constant matched "<constant>:<anything>", so
 * `allow host unix` matched every Unix socket (unix:<path>) once v1.21 began
 * deciding them; and "[::1]" matched only the string "[::1]", which no connect
 * produces. The certificate checker (vdp_checker.c) and the cross-check oracle
 * (tools/smt_crosscheck.py) have the same rule. */
bool vdp_host_portless(const char *c, size_t cl) {
    if (!memchr(c, ':', cl)) return vdp_host_is_ipv4(c, cl);
    return cl >= 2 && c[0] == '[' && c[cl - 1] == ']' && !memchr(c + 1, ']', cl - 2);
}

/* v1.24: is c a host constant in name form, and a valid one? See smt_decide.h
 * for the form. 0: not in name form (a numeric form: '[', "unix:", or digits
 * and dots before the first ':'); 1: a valid name constant; -1: in name form
 * but invalid, the reason in why. */
int vdp_host_name_form(const char *c, size_t cl, char *why, size_t wn) {
    if ((cl >= 1 && c[0] == '[') || (cl >= 5 && !memcmp(c, "unix:", 5))) return 0;
    const char *colon = memchr(c, ':', cl);
    size_t hl = colon ? (size_t)(colon - c) : cl;
    bool numeric = true;
    for (size_t i = 0; i < hl; i++)
        if (!((c[i] >= '0' && c[i] <= '9') || c[i] == '.')) { numeric = false; break; }
    if (numeric) return 0;
#define BAD(...) do { snprintf(why, wn, __VA_ARGS__); return -1; } while (0)
    if (memchr(c, '*', hl))
        BAD("a '*' may only be the whole leftmost label of a wildcard (*.example.com), which "
            "needs `require warden 1.25`");
    if (c[hl - 1] == '.') BAD("a trailing dot is not allowed (write the name without it)");
    for (size_t i = 0; i < hl; i++) {
        unsigned char ch = (unsigned char)c[i];
        if (ch >= 'A' && ch <= 'Z') BAD("host names are written in lowercase");
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.'))
            BAD("a host name has only a-z, 0-9, '-' and '.' (an internationalized name is "
                "written as its A-labels, xn--...)");
    }
    if (hl > 253) BAD("a host name is at most 253 bytes");
    size_t st = 0;
    bool digits = true;
    for (size_t i = 0; i <= hl; i++) {
        if (i < hl && c[i] != '.') continue;
        size_t ll = i - st;
        if (ll == 0) BAD("empty label");
        if (ll > 63) BAD("a label is at most 63 bytes");
        if (c[st] == '-' || c[i - 1] == '-') BAD("a label cannot start or end with '-'");
        digits = true;
        for (size_t k = st; k < i; k++) if (c[k] < '0' || c[k] > '9') { digits = false; break; }
        st = i + 1;
    }
    if (digits) BAD("the last label is all digits (an address is written a.b.c.d)");
    if (hl == 4 && !memcmp(c, "unix", 4)) BAD("unix is reserved (unix:/path names a Unix socket)");
    if (colon) {
        const char *port = colon + 1;
        size_t pl = cl - hl - 1, k = 0;
        unsigned long v = 0;
        for (; k < pl && k < 6 && port[k] >= '0' && port[k] <= '9'; k++) v = v * 10 + (unsigned)(port[k] - '0');
        if (pl == 0 || k != pl || v > 65535 || (pl > 1 && port[0] == '0'))
            BAD("the port must be a decimal number from 0 to 65535 without leading zeros");
    }
#undef BAD
    return 1;
}

static bool str_holds(const vdp_str_atom_t *a, const char *s, size_t sl) {
    switch (a->op) {
        case VDP_STR_PREFIX:
            return sl >= a->len && memcmp(s, a->c, a->len) == 0;
        case VDP_STR_EQ:
            return sl == a->len && memcmp(s, a->c, a->len) == 0;
        case VDP_STR_HOST:
            if (sl == a->len && memcmp(s, a->c, a->len) == 0) return true;
            if (!a->portless) return false;
            return sl > a->len && memcmp(s, a->c, a->len) == 0 && s[a->len] == ':';
        case VDP_STR_SUFFIX:
            return sl >= a->len && memcmp(s + sl - a->len, a->c, a->len) == 0;
        case VDP_STR_CONTAINS:
            return memmem(s, sl, a->c, a->len) != NULL;
        case VDP_STR_GLOB:
            if (a->qmode) {                      /* v1.26.1 review: a request rule without a query */
                const char *q = memchr(s, '?', sl);
                if (q && a->qmode == VDP_Q_ALLOW) return false;
                if (q) sl = (size_t)(q - s);      /* VDP_Q_DENY: its path */
            }
            return a->prog && prog_match(a->prog, s, sl);
    }
    return false;
}

static inline bool bv_holds(const vdp_bv_atom_t *b, uint32_t f) {
    return ((f & b->mask) == b->value) != b->neg;      /* v1.46 step 5: `write` negates readonly's */
}

/* ------------------------------------------------------------------------ */
/* v1.48 step 1: an mcp rule on an object that carries arguments             */
/* ------------------------------------------------------------------------ */

/* The object's base, "<URL>#<method>#<name>": up to its third '#' (neither
 * the URL, the method nor the name has one) */
static size_t mcp_base_len(const char *s, size_t sl) {
    int h = 0;
    for (size_t i = 0; i < sl; i++)
        if (s[i] == '#' && ++h == 3) return i;
    return sl;
}

/* D4: a part of a segment, %XX-decoded into out (uppercase hex only, as the
 * object is written). Returns the length, or -1. */
static int seg_unescape(const char *a, size_t al, char *out, size_t outn) {
    size_t o = 0;
    for (size_t i = 0; i < al; i++) {
        unsigned char c = (unsigned char)a[i];
        if (c == '%') {
            if (i + 2 >= al) return -1;
            int h1 = hexval((char)a[i + 1]), h2 = hexval((char)a[i + 2]);
            if (h1 < 0 || h2 < 0 || (a[i + 1] >= 'a' && a[i + 1] <= 'f') || (a[i + 2] >= 'a' && a[i + 2] <= 'f')) return -1;
            c = (unsigned char)(h1 * 16 + h2);
            i += 2;
        } else if (c < 0x21 || c > 0x7e || c == '&' || c == '#' || c == '=' || c == '?' || c == '+') return -1;
        if (o + 1 >= outn) return -1;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return (int)o;
}

/* One segment of the arguments part, decoded: its pointer, its state (0
 * absent, 1 present not written, 2 a value) and value. */
struct aseg {
    char ptr[VDP_ARG_PTR + 1];
    int  state;
    char val[VDP_STR_MAX + 1];
    int  vl;
};

/* The arguments part t (after the third '#'): its segments one by one.
 * *pos is where the next begins. Returns 1 with a segment, 0 at the closing
 * `+N` (*extra its N, pos past it, which must be the end), -1 malformed. */
static int seg_next(const char *t, size_t tl, size_t *pos, struct aseg *g, unsigned long *extra) {
    size_t i = *pos;
    if (i >= tl) return -1;
    if (t[i] == '+') {
        size_t j = i + 1;
        if (j >= tl) return -1;
        unsigned long n = 0;
        if (tl - j > 7 || (t[j] == '0' && tl - j > 1)) return -1;     /* 1 to 7 digits, no leading zero */
        for (; j < tl; j++) {
            if (t[j] < '0' || t[j] > '9') return -1;
            n = n * 10 + (unsigned long)(t[j] - '0');
        }
        *extra = n;
        *pos = tl;
        return 0;
    }
    const char *amp = memchr(t + i, '&', tl - i);
    if (!amp) return -1;
    size_t e = (size_t)(amp - t);
    if (e - i > 5 && !memcmp(t + i, "@now=", 5)) {
        /* v1.54 (D4): the Warden's clock, whole seconds since 1970, canonical */
        size_t v = i + 5, vl = e - v;
        if (vl > 16 || (t[v] == '0' && vl > 1)) return -1;
        for (size_t k = v; k < e; k++) if (t[k] < '0' || t[k] > '9') return -1;
        memcpy(g->ptr, "@now", 5);
        g->state = 2;
        memcpy(g->val, t + v, vl);
        g->val[vl] = '\0';
        g->vl = (int)vl;
        *pos = e + 1;
        return 1;
    }
    const char *eq = memchr(t + i, '=', e - i);
    size_t pe = eq ? (size_t)(eq - t) : (e > i && t[e - 1] == '?' ? e - 1 : e);
    int pl = seg_unescape(t + i, pe - i, g->ptr, sizeof g->ptr);
    if (pl < 0 || !arg_ptr_ok(g->ptr)) return -1;
    if (eq) {
        g->state = 2;
        g->vl = seg_unescape(eq + 1, e - pe - 1, g->val, sizeof g->val);
        if (g->vl <= 0) return -1;
        /* D4: a value is written in its canonical form, and only so */
        char c[VDP_STR_MAX + 1];
        int cl = vdp_mcp_json_canon(g->val, (size_t)g->vl, false, c, sizeof c);
        if (cl != g->vl || memcmp(c, g->val, (size_t)cl)) return -1;
    } else {
        g->state = pe < e ? 1 : 0;
        g->vl = 0;
        g->val[0] = '\0';
    }
    *pos = e + 1;
    return 1;
}

/* a canonical integer (D4): "0", or -?[1-9][0-9]*, below 2^53 in magnitude */
static bool canon_int(const char *v, int vl, long long *x) {
    if (vl == 1 && v[0] == '0') { *x = 0; return true; }
    int i = v[0] == '-' ? 1 : 0;
    if (i >= vl || v[i] < '1' || v[i] > '9') return false;
    return arg_int(v, (size_t)vl, x);
}

static bool arg_matches(const vdp_arg_t *g, const struct aseg *sg) {
    switch (g->op) {
        case VDP_ARG_DROP: case VDP_ARG_SET: case VDP_ARG_BIND: return true;
        case VDP_ARG_CMP: case VDP_ARG_TIME: return true;        /* v1.54: arg_compare, after every segment */
        case VDP_ARG_ABSENT: return sg->state == 0;
        default: break;
    }
    if (sg->state != 2) return false;
    switch (g->op) {
        case VDP_ARG_EQ: case VDP_ARG_IN:
            for (int k = 0; k < g->nval; k++) if (!strcmp(sg->val, g->val[k])) return true;
            return false;
        case VDP_ARG_RANGE: {
            long long x;
            return canon_int(sg->val, sg->vl, &x) && x >= g->lo && x <= g->hi;
        }
        case VDP_ARG_PREFIX: case VDP_ARG_GLOB: {
            if (sg->val[0] != '"') return false;
            char d[VDP_STR_MAX + 1];
            int dl = json_str_decode(sg->val, (size_t)sg->vl, d, sizeof d);
            if (dl < 0) return false;
            if (g->op == VDP_ARG_PREFIX) {
                size_t pl = strlen(g->val[0]);
                return (size_t)dl >= pl && !memcmp(d, g->val[0], pl);
            }
            return g->prog && prog_match(g->prog, d, (size_t)dl);
        }
        default: return false;
    }
}

/* v1.54: the segment of pointer ptr in the arguments part t: 1 (in *g), 0
 * not there, -1 malformed */
static int seg_find(const char *t, size_t tl, const char *ptr, struct aseg *g) {
    size_t pos = 0;
    unsigned long extra = 0;
    int r;
    while ((r = seg_next(t, tl, &pos, g, &extra)) == 1)
        if (!strcmp(g->ptr, ptr)) return 1;
    return r < 0 ? -1 : 0;
}

/* v1.54 (D3): a segment's value as an RFC 3339 time */
static bool seg_time(const struct aseg *g, long long *sec, long *ns) {
    if (g->state != 2 || g->val[0] != '"') return false;
    char d[VDP_STR_MAX + 1];
    int dl = json_str_decode(g->val, (size_t)g->vl, d, sizeof d);
    return dl > 0 && vdp_time_parse(d, (size_t)dl, sec, ns);
}

static int cmp3(long long a, long long b) { return a < b ? -1 : a > b; }

/* v1.54 (docs/security/v1.54-arg-compare.md, D2, D3): does comparison or
 * time matcher g hold on the arguments part t? Both values present scalars;
 * two integers as numbers, two times as instants, else by canonical bytes
 * for eq and ne only. A time matcher: its value a time, against @now. A
 * pointer the object lacks, or no @now, holds nothing. sg: room for one
 * segment. */
static bool arg_compare(const vdp_arg_t *g, const char *t, size_t tl, struct aseg *sg) {
    struct aseg *b = malloc(sizeof *b);
    bool ok = false;
    if (!b) return false;
    if (seg_find(t, tl, g->ptr, sg) != 1 || sg->state != 2) goto out;
    if (g->op == VDP_ARG_TIME) {
        long long ps, now;
        long pn;
        if (!seg_time(sg, &ps, &pn) || seg_find(t, tl, "@now", b) != 1 || !canon_int(b->val, b->vl, &now)) goto out;
        /* the value's instant (ps, pn) against now+lo, now+hi, whole seconds */
        const int lo = ps != now + g->lo ? cmp3(ps, now + g->lo) : pn > 0;
        const int hi = ps != now + g->hi ? cmp3(ps, now + g->hi) : pn > 0;
        ok = g->tk == VDP_TIME_BEFORE ? lo < 0 : g->tk == VDP_TIME_AFTER ? lo > 0 : lo >= 0 && hi <= 0;
        goto out;
    }
    if (seg_find(t, tl, g->ptr2, b) != 1 || b->state != 2) goto out;
    int c;
    long long x, y, xs, ys;
    long xn, yn;
    if (canon_int(sg->val, sg->vl, &x) && canon_int(b->val, b->vl, &y)) c = cmp3(x, y);
    else if (seg_time(sg, &xs, &xn) && seg_time(b, &ys, &yn)) c = xs != ys ? cmp3(xs, ys) : cmp3(xn, yn);
    else {
        if (g->cop != VDP_CMP_EQ && g->cop != VDP_CMP_NE) goto out;     /* no order but on integers and times */
        c = strcmp(sg->val, b->val) ? 1 : 0;
    }
    switch (g->cop) {
        case VDP_CMP_EQ: ok = c == 0; break;
        case VDP_CMP_NE: ok = c != 0; break;
        case VDP_CMP_LT: ok = c < 0; break;
        case VDP_CMP_LE: ok = c <= 0; break;
        case VDP_CMP_GT: ok = c > 0; break;
        case VDP_CMP_GE: ok = c >= 0; break;
        default: break;
    }
out:
    free(b);
    return ok;
}

/* the first token of a pointer, "/t", as its length */
static size_t ptr_head(const char *p) {
    const char *sl = strchr(p + 1, '/');
    return sl ? (size_t)(sl - p) : strlen(p);
}

/* D2, D3: do a rule's arguments hold on the arguments part t? Every pointer
 * it names has its segment and its matcher holds; with `only`, every
 * segment whose first token the rule's pointers do not share is absent, and
 * no member beyond them (+0). A malformed part holds nothing. */
static bool args_hold(const vdp_args_t *A, const char *t, size_t tl) {
    bool seen[VDP_ARG_MAX] = { false };
    size_t pos = 0;
    unsigned long extra = 0;
    struct aseg *sg = malloc(sizeof *sg);
    if (!sg) return false;
    bool ok = true;
    char last[VDP_ARG_PTR + 1] = "";
    for (;;) {
        int r = seg_next(t, tl, &pos, sg, &extra);
        if (r < 0) { ok = false; break; }
        if (r == 0) break;
        if (last[0] && strcmp(sg->ptr, last) <= 0) { ok = false; break; }    /* in order, each once */
        snprintf(last, sizeof last, "%s", sg->ptr);
        if (sg->ptr[0] == '@') continue;                 /* v1.54 (D4): @now, the last; no member */
        bool mine_head = false;
        for (int k = 0; k < A->n; k++) {
            const vdp_arg_t *g = &A->a[k];
            if (!strcmp(g->ptr, sg->ptr)) {
                seen[k] = true;
                if (!arg_matches(g, sg)) ok = false;
            }
            size_t h = ptr_head(g->ptr);
            if (ptr_head(sg->ptr) == h && !memcmp(g->ptr, sg->ptr, h)) mine_head = true;
            if (g->op == VDP_ARG_CMP && ptr_head(sg->ptr) == (h = ptr_head(g->ptr2)) && !memcmp(g->ptr2, sg->ptr, h))
                mine_head = true;                        /* v1.54: the pointer it compares with is read */
        }
        if (A->only && !mine_head && sg->state != 0) ok = false;
    }
    /* v1.54 (D2, D3): comparisons, once every segment has been read */
    for (int k = 0; ok && k < A->n; k++)
        if (A->a[k].op == VDP_ARG_CMP || A->a[k].op == VDP_ARG_TIME) ok = arg_compare(&A->a[k], t, tl, sg);
    free(sg);
    if (!ok) return false;
    for (int k = 0; k < A->n; k++) if (!seen[k]) return false;
    if (A->only && extra) return false;
    return true;
}

/* D8: an mcp rule decides on the object's base (v1.31's object); one with
 * arguments, also on its arguments part */
static bool mcp_rule_holds(const vdp_rule_t *r, const char *s, size_t sl) {
    size_t bl = mcp_base_len(s, sl);
    if (!str_holds(&r->s, s, bl)) return false;
    if (!r->args) return true;
    if (bl == sl) return !r->args->constrains;      /* v1.31's object: no arguments decided */
    return args_hold(r->args, s + bl + 1, sl - bl - 1);
}

/* the string atom of rule r on s, an mcp rule on its object's parts */
static bool rule_s_holds(const vdp_rule_t *r, const char *s, size_t sl) {
    return r->kind == VDP_KIND_MCP ? mcp_rule_holds(r, s, sl) : str_holds(&r->s, s, sl);
}

static int seg_escape(const char *a, char *out, size_t outn, size_t *o) {
    static const char hx[] = "0123456789ABCDEF";
    for (const unsigned char *c = (const unsigned char *)a; *c; c++) {
        if (*c < 0x21 || *c > 0x7e || *c == '%' || *c == '&' || *c == '#' || *c == '=' || *c == '?' || *c == '+') {
            if (*o + 3 >= outn) return -1;
            out[(*o)++] = '%';
            out[(*o)++] = hx[*c >> 4];
            out[(*o)++] = hx[*c & 15];
        } else {
            if (*o + 1 >= outn) return -1;
            out[(*o)++] = (char)*c;
        }
    }
    return 0;
}

int vdp_mcp_args_object(const char *base, const vdp_mcp_seg_t *seg, size_t n, unsigned extra,
                        char *out, size_t outn) {
    size_t bl = strlen(base), o = 0;
    if (mcp_base_len(base, bl) != bl || bl + 2 > outn) return -1;
    memcpy(out, base, bl);
    o = bl;
    out[o++] = '#';
    for (size_t i = 0; i < n; i++) {
        /* v1.54 (D4): "@now", a canonical integer of 0 or more, sorts after every pointer */
        if (seg[i].ptr && !strcmp(seg[i].ptr, "@now")) {
            long long x;
            if (seg[i].state != 2 || !seg[i].val || !canon_int(seg[i].val, (int)strlen(seg[i].val), &x) || x < 0)
                return -1;
        } else if (!seg[i].ptr || !arg_ptr_ok(seg[i].ptr) || seg[i].state < 0 || seg[i].state > 2) return -1;
        if (i && strcmp(seg[i - 1].ptr, seg[i].ptr) >= 0) return -1;
        if (seg_escape(seg[i].ptr, out, outn, &o) < 0) return -1;
        if (seg[i].state == 2) {
            if (!seg[i].val || !seg[i].val[0] || o + 1 >= outn) return -1;
            out[o++] = '=';
            if (seg_escape(seg[i].val, out, outn, &o) < 0) return -1;
        } else if (seg[i].state == 1) {
            if (o + 1 >= outn) return -1;
            out[o++] = '?';
        }
        if (o + 1 >= outn) return -1;
        out[o++] = '&';
    }
    int k = snprintf(out + o, outn - o, "+%u", extra);
    if (k < 0 || (size_t)k >= outn - o) return -1;
    o += (size_t)k;
    if (o > VDP_STR_MAX) return -1;
    return (int)o;
}

static int cmp_strp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int cmp_ptrbuf(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }

int vdp_mcp_narrow(const vdp_policy_t *p, size_t i, const char *obj, char *out, size_t outn) {
    if (i >= p->n || p->rules[i].kind != VDP_KIND_MCP || !p->rules[i].args) return 0;
    const vdp_args_t *A = p->rules[i].args;
    int nmod = 0;
    for (int k = 0; k < A->n; k++) nmod += A->a[k].op == VDP_ARG_DROP || A->a[k].op == VDP_ARG_SET;
    if (!nmod) return 0;
    size_t sl = strlen(obj), bl = mcp_base_len(obj, sl);
    if (bl == sl) return -1;
    enum { NSEG = 512 };
    struct aseg *g = malloc(NSEG * sizeof *g);
    vdp_mcp_seg_t *seg = malloc(NSEG * sizeof *seg);
    char *base = malloc(bl + 1);
    int rc = -1;
    if (!g || !seg || !base) goto out;
    memcpy(base, obj, bl);
    base[bl] = '\0';
    size_t pos = 0, n = 0;
    unsigned long extra = 0;
    for (;;) {
        if (n == NSEG) goto out;
        int r = seg_next(obj + bl + 1, sl - bl - 1, &pos, &g[n], &extra);
        if (r < 0) goto out;
        if (r == 0) break;
        n++;
    }
    for (int k = 0; k < A->n; k++) {
        const vdp_arg_t *m = &A->a[k];
        if (m->op != VDP_ARG_DROP && m->op != VDP_ARG_SET) continue;
        size_t pl = strlen(m->ptr), h = ptr_head(m->ptr);
        if (m->op == VDP_ARG_SET && h < pl) {
            /* a member set below the top: its first token's member must be
             * there and not a scalar (deeper parents the proxy finds) */
            bool parent = false;
            for (size_t q = 0; q < n; q++)
                if (strlen(g[q].ptr) == h && !memcmp(g[q].ptr, m->ptr, h)) parent = g[q].state == 1;
            if (!parent) goto out;
        }
        for (size_t q = 0; q < n; q++) {
            bool same = !strcmp(g[q].ptr, m->ptr);
            bool under = strlen(g[q].ptr) > pl && !memcmp(g[q].ptr, m->ptr, pl) && g[q].ptr[pl] == '/';
            if (same && m->op == VDP_ARG_SET) {
                g[q].state = 2;
                snprintf(g[q].val, sizeof g[q].val, "%s", m->val[0]);
                g[q].vl = (int)strlen(g[q].val);
            } else if (same || under) {
                g[q].state = 0;
                g[q].val[0] = '\0';
                g[q].vl = 0;
            }
        }
    }
    for (size_t q = 0; q < n; q++) {
        seg[q].ptr = g[q].ptr;
        seg[q].state = g[q].state;
        seg[q].val = g[q].state == 2 ? g[q].val : NULL;
    }
    rc = vdp_mcp_args_object(base, seg, n, (unsigned)extra, out, outn);
    if (rc == 0) rc = -1;
out:
    free(g);
    free(seg);
    free(base);
    return rc;
}

/* v1.48 step 5 (D6): a canonical value as a grant's literal, one token: a
 * string's decoded bytes must be 0x20 to 0x7e (a policy's literals are), its
 * spaces written  ; the canonical form is at most VDP_ARG_VAL bytes.
 * The token's length, or -1. */
static int grant_literal(const char *v, int vl, char *out, size_t outn) {
    if (vl <= 0 || vl > VDP_ARG_VAL) return -1;
    bool str = v[0] == '"';
    size_t o = 0;
    for (int i = 0; i < vl; i++) {
        unsigned char c = (unsigned char)v[i];
        if (c < 0x20 || c > 0x7e) return -1;
        if (str && c == '\\') {
            /* in a canonical string '\' escapes '"' and '\' only; any other
             * escape (\b \f \n \r \t \u00xx) is a control byte */
            if (i + 1 >= vl || (v[i + 1] != '"' && v[i + 1] != '\\') || o + 2 >= outn) return -1;
            out[o++] = '\\';
            out[o++] = v[++i];
        } else if (c == ' ') {
            if (o + 6 >= outn) return -1;
            memcpy(out + o, "\\u0020", 6);
            o += 6;
        } else {
            if (o + 1 >= outn) return -1;
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return (int)o;
}

int vdp_mcp_grant_args(const vdp_rule_t *su, const char *obj, char *out, size_t outn, const char **why) {
    *why = NULL;
    if (!outn) { *why = "no room"; return -1; }
    out[0] = '\0';
    if (!su || su->kind != VDP_KIND_MCP || !su->args) return 0;
    const vdp_args_t *A = su->args;
    size_t sl = strlen(obj), bl = mcp_base_len(obj, sl), o = 0;
    bool binds = false;                          /* v1.53 (D3): a rule that binds never proposes binding nothing */
    for (int k = 0; k < A->n; k++) binds |= A->a[k].op == VDP_ARG_BIND;
    if (bl == sl) {
        if (!A->constrains && !binds) return 0;  /* v1.31's object: the rule holds on its base alone */
        *why = "the call's object carries no arguments";
        return -1;
    }
    struct aseg *g = malloc(sizeof *g);
    if (!g) { *why = "out of memory"; return -1; }
    int rc = 0;
    /* v1.54 (D6): each pointer's value once, in the rule's order: a
     * comparison's second pointer after its first, unless the rule names it
     * itself; a time matcher's bound after its value */
    const char *done[2 * VDP_ARG_MAX];
    int nd = 0;
    for (int kk = 0; rc == 0 && kk < 2 * A->n; kk++) {
        const vdp_arg_t *m = &A->a[kk / 2];
        const char *mp = m->ptr;
        if (kk % 2) {
            if (m->op != VDP_ARG_CMP) continue;
            mp = m->ptr2;
            bool own = false;
            for (int q = 0; q < A->n && !own; q++) own = !strcmp(A->a[q].ptr, mp);
            if (own) continue;
        }
        bool seen = false;
        for (int q = 0; q < nd && !seen; q++) seen = !strcmp(done[q], mp);
        if (!seen) {
            done[nd++] = mp;
            size_t pos = 0;
            unsigned long extra = 0;
            int r, state = -1;
            while ((r = seg_next(obj + bl + 1, sl - bl - 1, &pos, g, &extra)) == 1)
                if (!strcmp(g->ptr, mp)) { state = g->state; break; }
            char lit[VDP_ARG_VAL * 6 + 1];
            int n = 0;
            if (r < 0 || state < 0) { *why = "the call's object does not carry a pointer its step_up rule names"; rc = -1; }
            else if (state == 1) { *why = "an argument the step_up rule names is an object or an array, which a grant cannot name"; rc = -1; }
            else if (state == 2 && grant_literal(g->val, g->vl, lit, sizeof lit) < 0) {
                *why = "an argument the step_up rule names is not one a grant's literal can be (printable ASCII, at most 128 bytes)";
                rc = -1;
            } else {
                n = snprintf(out + o, outn - o, state == 2 ? " arg %s =%s" : " arg %s absent", mp, lit);
                if (n < 0 || (size_t)n >= outn - o) { *why = "the grant's arguments do not fit"; rc = -1; }
                else o += (size_t)n;
            }
        }
        if (rc == 0 && !(kk % 2) && m->op == VDP_ARG_TIME) {
            char tt[96];
            int n = vdp_arg_time_text(m, tt, sizeof tt);
            n = n < 0 ? -1 : snprintf(out + o, outn - o, " arg %s %s", m->ptr, tt);
            if (n < 0 || (size_t)n >= outn - o) { *why = "the grant's arguments do not fit"; rc = -1; }
            else o += (size_t)n;
        }
    }
    if (rc == 0 && A->only) {
        int n = snprintf(out + o, outn - o, " only");
        if (n < 0 || (size_t)n >= outn - o) { *why = "the grant's arguments do not fit"; rc = -1; }
        else o += (size_t)n;
    }
    free(g);
    if (rc < 0) { out[0] = '\0'; return -1; }
    return (int)o;
}

int vdp_mcp_policy_pointers(const vdp_policy_t *p, char (*out)[VDP_ARG_PTR + 1], size_t max) {
    size_t n = 0;
    for (size_t i = 0; i < p->n; i++) {
        const vdp_rule_t *r = &p->rules[i];
        if (r->kind != VDP_KIND_MCP || !r->args) continue;
        for (int kk = 0; kk < 2 * r->args->n; kk++) {
            const int k = kk / 2;                        /* v1.54 (D1): a comparison's second pointer, too */
            if (kk % 2 && r->args->a[k].op != VDP_ARG_CMP) continue;
            const char *q = kk % 2 ? r->args->a[k].ptr2 : r->args->a[k].ptr;
            size_t h = ptr_head(q), ql = strlen(q);
            for (int pass = 0; pass < 2; pass++) {
                size_t l = pass ? h : ql;
                if (pass && h == ql) break;
                bool have = false;
                for (size_t j = 0; j < n && !have; j++) have = strlen(out[j]) == l && !memcmp(out[j], q, l);
                if (have) continue;
                if (n >= max) return -1;
                memcpy(out[n], q, l);
                out[n][l] = '\0';
                n++;
            }
        }
    }
    qsort(out, n, sizeof *out, cmp_ptrbuf);
    return (int)n;
}

bool vdp_rule_glob_holds(const vdp_policy_t *p, size_t i, const char *s) {
    return i < p->n && str_holds(&p->rules[i].s, s, strlen(s));
}

int vdp_mcp_json_str(const char *s, size_t sl, char *out, size_t outn) {
    /* valid UTF-8 (json_str_decode's check of a raw sequence), then the
     * minimal escapes */
    for (size_t i = 0; i < sl;) {
        unsigned char c = (unsigned char)s[i];
        size_t k = c < 0x80 ? 1 : c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
        if (!k || i + k > sl) return -1;
        unsigned long cp = k == 1 ? c : k == 2 ? (c & 0x1fu) : k == 3 ? (c & 0x0fu) : (c & 0x07u);
        for (size_t j = 1; j < k; j++) {
            unsigned char d = (unsigned char)s[i + j];
            if ((d & 0xc0) != 0x80) return -1;
            cp = (cp << 6) | (d & 0x3fu);
        }
        if ((k == 3 && cp < 0x800) || (k == 4 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff))
            return -1;
        i += k;
    }
    return json_str_encode(s, sl, out, outn);
}

int vdp_mcp_pointers(const vdp_policy_t *p, int subj, const char *base, const char **out, size_t max,
                     char implied[][VDP_ARG_PTR + 1], size_t nimplied, bool *needed) {
    size_t n = 0, ni = 0, bl = strlen(base);
    *needed = false;
    for (size_t i = 0; i < p->n; i++) {
        const vdp_rule_t *r = &p->rules[i];
        if (r->kind != VDP_KIND_MCP || r->subj != subj || !r->args || !str_holds(&r->s, base, bl)) continue;
        *needed = true;
        for (int kk = 0; kk < 2 * r->args->n; kk++) {
            const int k = kk / 2;                        /* v1.54 (D1): a comparison's second pointer, too */
            if (kk % 2 && r->args->a[k].op != VDP_ARG_CMP) continue;
            const char *q = kk % 2 ? r->args->a[k].ptr2 : r->args->a[k].ptr;
            bool have = false;
            for (size_t j = 0; j < n && !have; j++) have = !strcmp(out[j], q);
            if (!have) { if (n >= max) return -1; out[n++] = q; }
            size_t h = ptr_head(q);
            if (h == strlen(q)) continue;
            have = false;
            for (size_t j = 0; j < n && !have; j++) have = strlen(out[j]) == h && !memcmp(out[j], q, h);
            if (have) continue;
            if (ni >= nimplied || n >= max) return -1;
            memcpy(implied[ni], q, h);
            implied[ni][h] = '\0';
            out[n++] = implied[ni++];
        }
    }
    qsort(out, n, sizeof *out, cmp_strp);
    return (int)n;
}

bool vdp_mcp_needs_now(const vdp_policy_t *p, int subj, const char *base) {
    size_t bl = strlen(base);
    for (size_t i = 0; i < p->n; i++) {
        const vdp_rule_t *r = &p->rules[i];
        if (r->kind == VDP_KIND_MCP && r->subj == subj && r->args && r->args->now && str_holds(&r->s, base, bl))
            return true;
    }
    return false;
}

static int popcount32(uint32_t x) { return __builtin_popcount(x); }

/* Enumerate every subset of `bits` (as values of f). cb returns false to stop.
 * Caller guarantees popcount(bits) <= VDP_MAX_ENUM_BITS. */
static void enum_subsets(uint32_t bits, bool (*cb)(uint32_t f, void *ud), void *ud) {
    uint32_t sub = 0;
    for (;;) {
        if (!cb(sub, ud)) return;
        if (sub == bits) return;
        sub = (sub - bits) & bits;     /* next subset (Gray-free standard trick) */
    }
}

/* ------------------------------------------------------------------------ */
/* Decide                                                                    */
/* ------------------------------------------------------------------------ */

struct sym_ctx {
    const vdp_rule_t *rules;
    const int *cand;          /* indices of rules whose string atom holds */
    size_t n;
    int outcome;              /* -2 unset, -1 none, else verb */
    int first_rule;
    bool mixed;
    bool multi_rule;          /* same outcome reached through different rules */
};

static bool sym_cb(uint32_t f, void *ud) {
    struct sym_ctx *c = ud;
    if ((f & K_O_ACCMODE) == K_O_ACCMODE) return true;   /* outside the fragment */
    int oc = -1, ri = -1;
    for (size_t k = 0; k < c->n; k++) {
        const vdp_rule_t *r = &c->rules[c->cand[k]];
        if (bv_holds(&r->b, f)) { oc = (int)r->verb; ri = c->cand[k]; break; }
    }
    if (c->outcome == -2) { c->outcome = oc; c->first_rule = ri; }
    else if (c->outcome != oc) { c->mixed = true; return false; }
    else if (c->first_rule != ri) c->multi_rule = true;
    return true;
}

vdp_verdict_t vdp_decide(const vdp_policy_t *p, vdp_kind_t kind, const char *s,
                         uint32_t flags, bool has_flags,
                         int *rule_index, vdp_why_t *why) {
    return vdp_decide_subj(p, 0, kind, s, flags, has_flags, rule_index, why);
}

/* The decision over rules[0..nr), for subject subj, with labels held of
 * which sticky are sticky (v1.42: a grant's rules are decided the same way,
 * with none). */
static vdp_verdict_t decide_rules(const vdp_rule_t *rules, size_t nr, int subj, uint64_t held,
                                  uint64_t sticky, vdp_kind_t kind,
                                  const char *s, uint32_t flags, bool has_flags,
                                  int *rule_index, vdp_why_t *why);

vdp_verdict_t vdp_decide_subj(const vdp_policy_t *p, int subj, vdp_kind_t kind, const char *s,
                              uint32_t flags, bool has_flags,
                              int *rule_index, vdp_why_t *why) {
    return vdp_decide_lbl(p, subj, 0, kind, s, flags, has_flags, rule_index, why);
}

/* v1.46 step 1: does rule r take part with labels held, of which sticky are
 * sticky? (D3 and D4; smt_decide.h, vdp_decide_lbl) */
static inline bool takes_part(const vdp_rule_t *r, uint64_t held, uint64_t sticky) {
    if (r->lbl_need && !(r->lbl_need & held)) return false;
    uint64_t hs = held & sticky;
    if (hs && r->verb != VDP_DENY && (hs & ~r->lbl_need) &&
        (r->kind == VDP_KIND_HOST || r->kind == VDP_KIND_REQUEST || r->kind == VDP_KIND_MCP)) return false;
    return true;
}

bool vdp_rule_takes_part(const vdp_policy_t *p, const vdp_rule_t *r, uint64_t held) {
    return takes_part(r, held, p->sticky);
}

vdp_verdict_t vdp_decide_lbl(const vdp_policy_t *p, int subj, uint64_t held, vdp_kind_t kind,
                             const char *s, uint32_t flags, bool has_flags,
                             int *rule_index, vdp_why_t *why) {
    int dummy_idx; vdp_why_t dummy_why;
    if (!rule_index) rule_index = &dummy_idx;
    if (!why) why = &dummy_why;
    *rule_index = -1;
    if (subj < 0 || (size_t)subj > p->nsubjects) { *why = VDP_WHY_NO_RULE; return VDP_UNKNOWN; }
    /* a label the policy does not declare is held by no run of it */
    if (p->nlabels < VDP_MAX_LABELS && (held >> p->nlabels)) { *why = VDP_WHY_NO_RULE; return VDP_UNKNOWN; }
    return decide_rules(p->rules, p->n, subj, held, p->sticky, kind, s, flags, has_flags, rule_index, why);
}

static vdp_verdict_t decide_rules(const vdp_rule_t *rules, size_t nr, int subj, uint64_t held,
                                  uint64_t sticky, vdp_kind_t kind,
                                  const char *s, uint32_t flags, bool has_flags,
                                  int *rule_index, vdp_why_t *why) {
    *rule_index = -1;

    size_t sl = strnlen(s, VDP_STR_MAX + 1);
    if (sl > VDP_STR_MAX) { *why = VDP_WHY_LENGTH_GUARD; return VDP_UNKNOWN; }

#ifdef VDP_FAULT_INJECT
    /* TEST BUILDS ONLY (make warden_faultinject, tests/test_v1150.sh): a
     * planted bug. A path ending in "/.inject" is decided SATISFIED by the last
     * allow path rule, whatever the policy says, so the test can show that the
     * certificate checker, not the procedure, has the last word. */
    if (kind == VDP_KIND_PATH && sl >= 8 && !memcmp(s + sl - 8, "/.inject", 8)) {
        for (size_t i = nr; i-- > 0;) {
            if (rules[i].kind == VDP_KIND_PATH && rules[i].verb == VDP_ALLOW && rules[i].subj == subj) {
                *rule_index = (int)i;
                *why = VDP_WHY_RULE;
                return VDP_SATISFIED;
            }
        }
    }
#endif

    bool ground = (kind != VDP_KIND_PATH) || has_flags;
    if (kind == VDP_KIND_PATH && has_flags && (flags & ~VDP_KNOWN_OFLAGS)) {
        *why = VDP_WHY_UNKNOWN_FLAGS;
        return VDP_UNKNOWN;
    }
    if (kind == VDP_KIND_PATH && has_flags && (flags & K_O_ACCMODE) == K_O_ACCMODE) {
        *why = VDP_WHY_ACCESS_MODE_3;
        return VDP_UNKNOWN;
    }
    if (kind != VDP_KIND_PATH) flags = 0;   /* non-path rules carry no bv atom */

    if (ground) {
        for (size_t i = 0; i < nr; i++) {
            const vdp_rule_t *r = &rules[i];
            if (r->kind != kind || r->subj != subj || !takes_part(r, held, sticky)) continue;
            if (rule_s_holds(r, s, sl) && bv_holds(&r->b, flags)) {
                *rule_index = (int)i;
                *why = VDP_WHY_RULE;
                return r->verb == VDP_ALLOW ? VDP_SATISFIED : VDP_UNSATISFIED;
            }
        }
        *why = VDP_WHY_NO_RULE;
        return VDP_UNKNOWN;
    }

    /* Symbolic flags (path, has_flags false). */
    int cand[VDP_MAX_RULES];
    size_t n = 0;
    uint32_t bits = 0;
    for (size_t i = 0; i < nr; i++) {
        const vdp_rule_t *r = &rules[i];
        if (r->kind != kind || r->subj != subj || !takes_part(r, held, sticky) || !rule_s_holds(r, s, sl)) continue;
        cand[n++] = (int)i;
        bits |= r->b.mask;
        if (r->b.mask == 0) break;          /* holds for every f: later rules unreachable */
    }
    if (n == 0) { *why = VDP_WHY_NO_RULE; return VDP_UNKNOWN; }
    if (popcount32(bits) > VDP_MAX_ENUM_BITS) { *why = VDP_WHY_ENUM_BOUND; return VDP_UNKNOWN; }

    struct sym_ctx c = { .rules = rules, .cand = cand, .n = n, .outcome = -2, .first_rule = -1 };
    enum_subsets(bits, sym_cb, &c);
    if (c.mixed) { *why = VDP_WHY_SYMBOLIC_MIXED; return VDP_UNKNOWN; }
    if (c.outcome < 0) { *why = VDP_WHY_NO_RULE; return VDP_UNKNOWN; }
    *rule_index = c.multi_rule ? -1 : c.first_rule;   /* -1: several rules agree */
    *why = VDP_WHY_RULE;
    return c.outcome == (int)VDP_ALLOW ? VDP_SATISFIED : VDP_UNSATISFIED;
}

/* ------------------------------------------------------------------------ */
/* v1.42: grants (docs/security/v1.42-step-up-defer.md, "Grants")             */
/* ------------------------------------------------------------------------ */

/* A scope word (user=, run=): 1 to max bytes of 0x21 to 0x7e. */
static bool grant_word(const char *v, size_t max) {
    size_t l = strlen(v);
    if (l < 1 || l > max) return false;
    for (size_t i = 0; i < l; i++)
        if ((unsigned char)v[i] < 0x21 || (unsigned char)v[i] > 0x7e) return false;
    return true;
}

/* YYYY-MM-DDTHH:MM:SSZ, UTC, 2000 to 2999: seconds since the epoch. */
static int grant_utc(const char *s, int64_t *out) {
    if (strlen(s) != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' ||
        s[16] != ':' || s[19] != 'Z') return -1;
    static const int pos[] = { 0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18 };
    for (size_t i = 0; i < sizeof pos / sizeof pos[0]; i++)
        if (s[pos[i]] < '0' || s[pos[i]] > '9') return -1;
#define GD(a, b) ((s[a] - '0') * 10 + (s[b] - '0'))
    int64_t y = GD(0, 1) * 100 + GD(2, 3), mo = GD(5, 6), d = GD(8, 9);
    int64_t h = GD(11, 12), mi = GD(14, 15), se = GD(17, 18);
#undef GD
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (y < 2000 || y > 2999 || mo < 1 || mo > 12 || d < 1 ||
        d > mdays[mo - 1] + (mo == 2 && leap) || h > 23 || mi > 59 || se > 59) return -1;
    /* days from 1970-01-01 (Howard Hinnant's days_from_civil) */
    int64_t yy = y - (mo <= 2);
    int64_t era = yy / 400, yoe = yy - era * 400;
    int64_t doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    *out = (era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + se;
    return 0;
}

void vdp_grant_free(vdp_grant_t *g) {
    if (!g) return;
    for (size_t i = 0; i < g->n; i++) {
        prog_free(g->rules[i].s.prog);
        g->rules[i].s.prog = NULL;
        vdp_args_t *A = g->rules[i].args;      /* v1.48 step 5 */
        if (A) {
            for (int k = 0; k < A->n; k++) prog_free(A->a[k].prog);
            free(A);
            g->rules[i].args = NULL;
        }
    }
    g->n = 0;
}

/* v1.48 step 5 (D6): a grant's rule may name arguments: matchers and `only`,
 * which narrow it, and never drop, set or record-args= (a grant allows, as
 * proposed or narrowed; it neither rewrites a call nor decides its record).
 * Each pointer is one its step_up rule names, or the first token of one: a
 * call that rule decides carries exactly those (vdp_mcp_pointers), so the
 * grant's matchers read what was proposed. Under the `on unknown` line (no
 * rule, so no pointers) a grant names none. NULL, or the reason (*ptr: the
 * pointer it is about, or NULL). */
/* v1.54 (D6): has step_up rule su time matcher g (its pointer, form and bounds)? */
static bool su_time(const vdp_rule_t *su, const vdp_arg_t *g) {
    for (int j = 0; su && su->args && j < su->args->n; j++) {
        const vdp_arg_t *x = &su->args->a[j];
        if (x->op == VDP_ARG_TIME && x->tk == g->tk && x->lo == g->lo && x->hi == g->hi && !strcmp(x->ptr, g->ptr))
            return true;
    }
    return false;
}

/* v1.54 (D6): the pointer of a time matcher of su's that a grant's
 * arguments A (NULL: none) leave out, or NULL */
static const char *grant_keeps_time(const vdp_args_t *A, const vdp_rule_t *su) {
    for (int j = 0; su && su->args && j < su->args->n; j++) {
        const vdp_arg_t *x = &su->args->a[j];
        if (x->op != VDP_ARG_TIME) continue;
        bool kept = false;
        for (int k = 0; A && !kept && k < A->n; k++) {
            const vdp_arg_t *g = &A->a[k];
            kept = g->op == VDP_ARG_TIME && g->tk == x->tk && g->lo == x->lo && g->hi == x->hi && !strcmp(g->ptr, x->ptr);
        }
        if (!kept) return x->ptr;
    }
    return NULL;
}

static const char *grant_args_bad(const vdp_args_t *A, const vdp_rule_t *su, const char **ptr) {
    *ptr = NULL;
    if (A->hash) return "a grant's rule records nothing by digest (record-args=: the policy's rules decide the record)";
    if (!su) return "a grant under the `on unknown` line names no arguments (no rule names the pointers its call carries)";
    for (int k = 0; k < A->n; k++) {
        const vdp_arg_t *g = &A->a[k];
        if (g->op == VDP_ARG_DROP || g->op == VDP_ARG_SET)
            return "a grant's rule drops and sets nothing (drop, set: a grant allows a call as it is)";
        if (g->op == VDP_ARG_BIND)               /* v1.53 (D2): a grant names values; binding is its step_up rule's */
            return "a grant's rule binds nothing (bind: a grant names the values its step_up rule binds)";
        if (g->op == VDP_ARG_CMP)                /* v1.54 (D6): it names both values instead */
            return "a grant's rule compares no two arguments (a grant names both values, which its step_up rule "
                   "compared)";
        if (g->op == VDP_ARG_TIME && !su_time(su, g)) {
            *ptr = g->ptr;
            return "a grant's time matcher is one its step_up rule has on that pointer, with the same bounds (D6)";
        }
        bool named = false;
        for (int jj = 0; su->args && !named && jj < 2 * su->args->n; jj++) {
            const vdp_arg_t *x = &su->args->a[jj / 2];   /* v1.54 (D6): a comparison names both its pointers */
            if (jj % 2 && x->op != VDP_ARG_CMP) continue;
            const char *q = jj % 2 ? x->ptr2 : x->ptr;
            size_t h = ptr_head(q);
            named = !strcmp(q, g->ptr) || (strlen(g->ptr) == h && !memcmp(q, g->ptr, h));
        }
        if (!named) {
            *ptr = g->ptr;
            return "a grant's pointer is one its step_up rule names, or the first token of one";
        }
    }
    const char *q = grant_keeps_time(A, su);
    if (q) { *ptr = q; return "a grant keeps each time matcher its step_up rule has (D6: so it can't outlive the bound)"; }
    return NULL;
}

/* v1.46 step 4: a grant's `holding` value: NAME[,NAME...], each a label the
 * policy declares, named once; NULL, or the reason */
static const char *grant_holding(const vdp_policy_t *p, const char *v, uint64_t *out) {
    *out = 0;
    if (!p->nlabels) return "`holding` in a grant under a policy that declares no labels";
    for (const char *q = v;;) {
        const char *e = strchr(q, ',');
        size_t l = e ? (size_t)(e - q) : strlen(q);
        char nm[40];
        if (l == 0 || l >= sizeof nm) return "need: holding NAME[,NAME...] (a name the policy declares, each once)";
        memcpy(nm, q, l);
        nm[l] = '\0';
        int k = vdp_label_index(p, nm);
        if (k < 0) return "holding: no label of the policy has that name";
        if (*out >> k & 1) return "holding: a label named twice";
        *out |= (uint64_t)1 << k;
        if (!e) return NULL;
        q = e + 1;
    }
}

int vdp_grant_parse(const vdp_policy_t *p, const char *text, size_t len, vdp_grant_t *g,
                    char *err, size_t errlen) {
    memset(g, 0, sizeof *g);
    g->su_rule = -1;
    if (len > VDP_GRANT_TEXT_MAX)
        return perr(err, errlen, "grant", 0, "longer than %d bytes", VDP_GRANT_TEXT_MAX);
    if (memchr(text, '\0', len)) return perr(err, errlen, "grant", 0, "NUL byte in the text");

    /* The allow rules are read by the policy parser, in a policy of their
     * own: `require warden 1.42` and the policy's proxy settings (which the
     * load-time checks of request and mcp rules need), then the grant's
     * lines, each other line left blank so the line numbers keep their
     * distance (hdr). */
    size_t cap = len + 64 + 32 + (size_t)VDP_PROXY_MAX_PORTS * 8 + (size_t)VDP_PROXY_MAX_PASS * 280 +
                 (size_t)VDP_MAX_GATEWAYS * (VDP_STR_MAX + 16) + 2 +     /* v1.43: the gateways */
                 64 +                                                    /* v1.55 step 1: the hook line */
                 VDP_HOOK_GW_MAX + 32 +                                  /* v1.60 step 1: an agent-gateway one */
                 2 * VDP_HOOK_LIST_MAX + VDP_HOOK_AUD_MAX + 256 +        /* v1.56 step 1: a copilot one */
                 2 * VDP_HOOK_AUD_MAX + VDP_HOOK_LIST_MAX + VDP_HOOK_HEADER_MAX + 64;  /* v1.57 step 1: a chatgpt one; v1.58
                                                                                           * step 1: a gemini one fits the two */
    char *mini = malloc(cap);
    vdp_policy_t *tmp = NULL;
    if (!mini) return perr(err, errlen, "grant", 0, "out of memory");
    size_t ml = 0;
    int hdr = 0;
#define MADD(...) do { int k_ = snprintf(mini + ml, cap - ml, __VA_ARGS__); \
                       if (k_ > 0) ml += (size_t)k_ < cap - ml ? (size_t)k_ : cap - ml - 1; } while (0)
    MADD("require warden %d.%d\n", VDP_WARDEN_MAJOR, VDP_WARDEN_MINOR); hdr++;
    if (p->proxy) { MADD(p->proxy_inspect ? "proxy inspect\n" : "proxy on\n"); hdr++; }
    for (size_t g = 0; g < p->ngw; g++) { MADD("mcp gateway %s\n", p->gw_url[g]); hdr++; }  /* v1.43 */
    if (p->hook_line && !p->hook_copilot && !vdp_hook_gateways(p)) {                  /* v1.55 step 1 */
        MADD("hook claude tenant=%s\n", p->hook_tenant); hdr++;
    }
    if (p->hook_chatgpt) {                                                        /* v1.57 step 1 */
        MADD("hook chatgpt issuer=%s base=%s", p->hook_issuer, p->hook_base);
        if (p->hook_clients[0]) MADD(" clients=%s", p->hook_clients);
        if (p->hook_user_header[0]) MADD(" user-header=%s", p->hook_user_header);
        MADD("\n");
        hdr++;
    }
    if (p->hook_gemini) {                                                         /* v1.58 step 1 */
        MADD("hook gemini issuer=%s base=%s", p->hook_issuer, p->hook_base);
        if (p->hook_aud[0]) MADD(" audience=%s", p->hook_aud);
        MADD(" clients=%s", p->hook_clients);
        if (p->hook_user_header[0]) MADD(" user-header=%s", p->hook_user_header);
        MADD("\n");
        hdr++;
    }
    if (p->hook_agw) { MADD("hook agent-gateway gateway=%s\n", p->hook_gateway); hdr++; }   /* v1.60 step 1 */
    if (p->hook_copilot) {                                                        /* v1.56 step 1 */
        MADD("hook copilot tenant=%s app=%s audience=%s", p->hook_tenant, p->hook_app, p->hook_aud);
        if (p->hook_envs[0]) MADD(" environments=%s", p->hook_envs);
        if (p->hook_agents[0]) MADD(" agents=%s", p->hook_agents);
        MADD("\n");
        hdr++;
    }
    if (p->proxy_nports) {
        MADD("proxy ports");
        for (size_t i = 0; i < p->proxy_nports; i++) MADD(" %u", p->proxy_ports[i]);
        MADD("\n"); hdr++;
    }
    for (size_t i = 0; i < p->proxy_npass; i++) { MADD("proxy passthrough host %s\n", p->proxy_pass[i]); hdr++; }

    int rc = 0, ln = 0, nallow = 0;
    bool seen_grant = false, seen_for = false, seen_count = false, seen_until = false, seen_holding = false;
    size_t pos = 0;
    int apv_ln = 0;                     /* v1.47 step 1: the approver line's, which is the last */
    int count_ln = 0;                   /* v1.51 step 2: the count line's */
    while (rc == 0 && pos < len) {
        size_t end = pos;
        while (end < len && text[end] != '\n') end++;
        ln++;
        char line[VDP_GRANT_TEXT_MAX + 1], copy[VDP_GRANT_TEXT_MAX + 1];
        size_t ll = end - pos;
        memcpy(line, text + pos, ll);
        line[ll] = '\0';
        memcpy(copy, line, ll + 1);
        pos = end < len ? end + 1 : end;
        char *tok[64];
        int nt = 0;
        char *save = NULL;
        for (char *t = strtok_r(line, " \t\r\v\f", &save); t && nt < 64; t = strtok_r(NULL, " \t\r\v\f", &save)) {
            if (t[0] == '#') break;
            tok[nt++] = t;
        }
        if (nt == 0) { MADD("\n"); continue; }
        if (apv_ln) { rc = perr(err, errlen, "grant", ln, "the approver line is a grant's last"); break; }
        if (!seen_grant) {
            if (nt != 1 || strcmp(tok[0], "grant")) { rc = perr(err, errlen, "grant", ln, "a grant starts with the line `grant`"); break; }
            seen_grant = true;
            MADD("\n");
            continue;
        }
        if (!strcmp(tok[0], "allow")) {
            if (++nallow > VDP_GRANT_MAX_RULES) {
                rc = perr(err, errlen, "grant", ln, "more than %d rules", VDP_GRANT_MAX_RULES); break;
            }
            MADD("%s\n", copy);
            continue;
        }
        MADD("\n");
        if (!strcmp(tok[0], "step_up")) {
            char *e = NULL;
            long n = nt == 3 && !strcmp(tok[1], "line") && tok[2][0] >= '1' && tok[2][0] <= '9'
                     ? strtol(tok[2], &e, 10) : 0;
            if (g->su_rule >= 0 || g->su_unknown) { rc = perr(err, errlen, "grant", ln, "`step_up line` given twice"); break; }
            if (!e || *e || n < 1 || n > INT32_MAX) { rc = perr(err, errlen, "grant", ln, "need: step_up line N"); break; }
            for (size_t i = 0; i < p->n; i++)
                if (p->rules[i].line == (int)n && vdp_rule_grantable(&p->rules[i])) { g->su_rule = (int)i; break; }
            /* v1.42 step 5: or the `on unknown defer escalate` line */
            if (g->su_rule < 0 && p->unk_line && p->unk_line == (int)n) g->su_unknown = true;
            if (g->su_rule < 0 && !g->su_unknown) {
                rc = perr(err, errlen, "grant", ln, "line %ld of the policy is not a step_up rule (nor a defer rule "
                          "with escalate, nor the `on unknown defer` line)", n);
                break;
            }
            g->su_line = (int)n;
        } else if (!strcmp(tok[0], "for")) {
            if (seen_for) { rc = perr(err, errlen, "grant", ln, "`for` given twice"); break; }
            seen_for = true;
            if (nt < 2) { rc = perr(err, errlen, "grant", ln, "need: for [user=U] [subagent=S] [run=ID]"); break; }
            for (int i = 1; rc == 0 && i < nt; i++) {
                const char *t = tok[i];
                if (!strncmp(t, "user=", 5) && !g->user[0] && grant_word(t + 5, sizeof g->user - 1))
                    memcpy(g->user, t + 5, strlen(t + 5) + 1);
                else if (!strncmp(t, "subagent=", 9) && !g->subagent[0] && grant_word(t + 9, sizeof g->subagent - 1))
                    memcpy(g->subagent, t + 9, strlen(t + 9) + 1);
                else if (!strncmp(t, "run=", 4) && !g->run[0] && grant_word(t + 4, sizeof g->run - 1))
                    memcpy(g->run, t + 4, strlen(t + 4) + 1);
                else rc = perr(err, errlen, "grant", ln, "'%s': for takes user=, subagent= and run=, each once", t);
            }
        } else if (!strcmp(tok[0], "count")) {
            char *e = NULL;
            errno = 0;
            unsigned long n = nt == 2 && tok[1][0] >= '1' && tok[1][0] <= '9' ? strtoul(tok[1], &e, 10) : 0;
            if (seen_count) { rc = perr(err, errlen, "grant", ln, "`count` given twice"); break; }
            if (!e || *e || errno || n < 1 || n > 1000000) { rc = perr(err, errlen, "grant", ln, "need: count N (1 to 1000000)"); break; }
            seen_count = true;
            g->count = (uint32_t)n;
            count_ln = ln;
        } else if (!strcmp(tok[0], "until")) {
            if (seen_until) { rc = perr(err, errlen, "grant", ln, "`until` given twice"); break; }
            if (nt != 2 || grant_utc(tok[1], &g->until) < 0) {
                rc = perr(err, errlen, "grant", ln, "need: until YYYY-MM-DDTHH:MM:SSZ"); break;
            }
            seen_until = true;
        } else if (!strcmp(tok[0], "holding")) {      /* v1.46 step 4 */
            if (seen_holding) { rc = perr(err, errlen, "grant", ln, "`holding` given twice"); break; }
            seen_holding = true;
            const char *bad = nt == 2 ? grant_holding(p, tok[1], &g->held) : "need: holding NAME[,NAME...]";
            if (bad) { rc = perr(err, errlen, "grant", ln, "%s", bad); break; }
        } else if (!strcmp(tok[0], "approver")) {     /* v1.47 step 1: approver idp:ISSUER#SUB group=GROUP */
            const char *h = nt == 3 && !strncmp(tok[1], "idp:", 4) ? strchr(tok[1] + 4, '#') : NULL;
            size_t il = h ? (size_t)(h - (tok[1] + 4)) : 0, sl = h ? strlen(h + 1) : 0, gl = 0;
            bool ok = h && il >= 1 && il < sizeof g->apv_iss && sl >= 1 && sl < sizeof g->apv_sub &&
                      !strncmp(tok[2], "group=", 6) && idp_group_ok(tok[2] + 6, gl = strlen(tok[2] + 6));
            for (size_t j = 0; ok && j < sl; j++) ok = (unsigned char)h[1 + j] >= 0x21 && (unsigned char)h[1 + j] <= 0x7e;
            if (!ok) { rc = perr(err, errlen, "grant", ln, "need: approver idp:ISSUER#SUB group=GROUP"); break; }
            memcpy(g->apv_iss, tok[1] + 4, il);
            g->apv_iss[il] = '\0';
            memcpy(g->apv_sub, h + 1, sl + 1);
            memcpy(g->apv_group, tok[2] + 6, gl + 1);
            g->apv_line = apv_ln = ln;
        } else if (!strcmp(tok[0], "grant")) {
            rc = perr(err, errlen, "grant", ln, "`grant` given twice");
        } else {
            rc = perr(err, errlen, "grant", ln, "unknown line '%s' (a grant holds step_up line, allow rules, for, count, "
                      "until, holding and approver)", tok[0]);
        }
    }
#undef MADD
    if (rc == 0 && !seen_grant) rc = perr(err, errlen, "grant", ln, "empty");
    if (rc == 0 && g->su_rule < 0 && !g->su_unknown) rc = perr(err, errlen, "grant", ln, "no `step_up line N`");
    if (rc == 0 && nallow == 0) rc = perr(err, errlen, "grant", ln, "no allow rule");
    if (rc == 0 && !seen_count && !seen_until) rc = perr(err, errlen, "grant", ln, "neither count nor until: a grant is limited");
    /* v1.47 step 1: an approver from an identity provider is from one of the
     * policy's approver issuers, of the idp: group its step_up rule (or the
     * `on unknown` line) names */
    if (rc == 0 && apv_ln) {
        const char *want = g->su_unknown ? p->unk_idp : p->rules[g->su_rule].su_idp;
        bool known = false;
        for (size_t k = 0; k < p->napv_issuers; k++) known = known || !strcmp(p->apv_issuers[k].iss, g->apv_iss);
        if (!known) rc = perr(err, errlen, "grant", apv_ln, "the approver's issuer is not a `trust approver-issuer` "
                              "of the policy");
        else if (!want[0] || strcmp(want, g->apv_group))
            rc = perr(err, errlen, "grant", apv_ln, "the approver's group is not the idp: group of the line its "
                      "`step_up line` names");
    }
    /* v1.51 step 2 (docs/security/v1.51-grant-count.md, D2, D3): the cap of
     * the line it falls under. A count within it (no grant with until alone);
     * under single_use, a run named: a standing grant names none, and would
     * allow a call in every run. */
    if (rc == 0) {
        uint32_t mc = g->su_unknown ? p->unk_max_count : p->rules[g->su_rule].su_max_count;
        bool one = g->su_unknown ? p->unk_single_use : p->rules[g->su_rule].su_single_use;
        if (mc && !seen_count)
            rc = perr(err, errlen, "grant", ln, "no count under line %d, whose %s caps its grants: a grant under it "
                      "says count N", g->su_line, one ? "single_use" : "max_count=");
        else if (mc && g->count > mc)
            rc = perr(err, errlen, "grant", count_ln, "count %u past the rule's max_count %u (line %d)", g->count, mc,
                      g->su_line);
        else if (one && !g->run[0])
            rc = perr(err, errlen, "grant", ln, "line %d is single_use: a grant under it names its run (for run=), "
                      "and a standing grant, for any run, is not taken", g->su_line);
    }
    if (rc == 0 && !(tmp = calloc(1, sizeof *tmp))) rc = perr(err, errlen, "grant", 0, "out of memory");
    if (rc == 0) {
        char e2[512] = "";
        if (vdp_policy_load_mem("grant", mini, ml, tmp, e2, sizeof e2) < 0) {
            int el = 0, off = 0;
            if (sscanf(e2, "grant:%d:%n", &el, &off) == 1 && off > 0)
                rc = perr(err, errlen, "grant", el - hdr, "%s", e2 + off + (e2[off] == ' '));
            else
                rc = perr(err, errlen, "grant", 0, "%s", e2);
        }
    }
    const vdp_rule_t *su = rc == 0 && g->su_rule >= 0 ? &p->rules[g->su_rule] : NULL;
    for (size_t i = 0; rc == 0 && i < tmp->n; i++) {
        const vdp_rule_t *r = &tmp->rules[i];
        int gl = r->line - hdr;
        if (r->verb != VDP_ALLOW)
            rc = perr(err, errlen, "grant", gl, "a grant's rules are allow rules");
        else if (su && r->kind != su->kind)        /* under the on unknown line: any kind */
            rc = perr(err, errlen, "grant", gl, "a %s rule under a step_up %s rule (line %d): a grant's rules are of its kind",
                      vdp_kind_name(r->kind), vdp_kind_name(su->kind), su->line);
        else if (r->subj || r->cred || r->cred_hdr[0] || r->subagent[0] || r->mcp_server || r->confined_subj)
            rc = perr(err, errlen, "grant", gl, "a grant's rule takes no for=, credential=, header= or subagent=");
        else if (r->s.wild)
            rc = perr(err, errlen, "grant", gl, "a grant names no wildcard host");
        else if (r->args) {                        /* v1.48 step 5 (D6): a grant's arguments */
            const char *q, *bad = grant_args_bad(r->args, su, &q);
            if (bad) rc = perr(err, errlen, "grant", gl, "%s%s%s", q ? q : "", q ? ": " : "", bad);
        } else if (su && grant_keeps_time(NULL, su)) /* v1.54 (D6): no arguments, so no time matcher kept */
            rc = perr(err, errlen, "grant", gl, "%s: a grant keeps each time matcher its step_up rule has (D6: so it "
                      "can't outlive the bound)", grant_keeps_time(NULL, su));
    }
    if (rc == 0 && (tmp->n != (size_t)nallow || tmp->nsubjects || tmp->ncreds))
        rc = perr(err, errlen, "grant", 0, "a grant's lines made more than its rules");
    if (rc == 0) {
        for (size_t i = 0; i < tmp->n; i++) {
            g->rules[i] = tmp->rules[i];
            g->lines[i] = tmp->rules[i].line - hdr;
            tmp->rules[i].s.prog = NULL;            /* now the grant's */
            tmp->rules[i].args = NULL;              /* v1.48 step 5: and its arguments */
        }
        g->n = tmp->n;
    }
    if (tmp) { vdp_policy_free(tmp); free(tmp); }
    free(mini);
    if (rc < 0) vdp_grant_free(g);
    return rc;
}

bool vdp_rule_grantable(const vdp_rule_t *r) {
    return r->verb == VDP_STEP_UP || (r->verb == VDP_DEFER && r->su_escalate);
}

vdp_verdict_t vdp_decide_grant(const vdp_policy_t *p, const vdp_grant_t *const *gs, size_t ng,
                               int subj, vdp_kind_t kind, const char *s,
                               uint32_t flags, bool has_flags,
                               int *rule_index, vdp_why_t *why, int *grant, int *grant_rule) {
    return vdp_decide_grant_lbl(p, gs, ng, subj, 0, kind, s, flags, has_flags, rule_index, why, grant, grant_rule);
}

vdp_verdict_t vdp_decide_grant_lbl(const vdp_policy_t *p, const vdp_grant_t *const *gs, size_t ng,
                                   int subj, uint64_t held, vdp_kind_t kind, const char *s,
                                   uint32_t flags, bool has_flags,
                                   int *rule_index, vdp_why_t *why, int *grant, int *grant_rule) {
    int dummy_idx, dg, dgr; vdp_why_t dummy_why;
    if (!rule_index) rule_index = &dummy_idx;
    if (!why) why = &dummy_why;
    if (!grant) grant = &dg;
    if (!grant_rule) grant_rule = &dgr;
    *grant = -1;
    *grant_rule = -1;
    vdp_verdict_t v = vdp_decide_lbl(p, subj, held, kind, s, flags, has_flags, rule_index, why);
    /* v1.42 step 5: or no rule holds (a ground call), under `on unknown defer escalate` */
    bool unk = v == VDP_UNKNOWN && *why == VDP_WHY_NO_RULE && p->unk_line && (kind != VDP_KIND_PATH || has_flags);
    if (!unk && (v != VDP_UNSATISFIED || *rule_index < 0 || !vdp_rule_grantable(&p->rules[*rule_index]))) return v;
    for (size_t k = 0; k < ng; k++) {
        const vdp_grant_t *g = gs[k];
        if (!g || (unk ? !g->su_unknown : g->su_rule != *rule_index)) continue;
        if (g->held != held) continue;          /* v1.46 step 4: approved under exactly the labels held */
        /* v1.51 step 3 (docs/security/v1.51-grant-count.md, D4): a grant past its
         * line's cap takes no part (the parsers refuse one; defence in depth) */
        uint32_t cap = unk ? p->unk_max_count : p->rules[*rule_index].su_max_count;
        if (cap && (!g->count || g->count > cap)) continue;
        int gr = -1;
        vdp_why_t gw;
        if (decide_rules(g->rules, g->n, 0, 0, 0, kind, s, flags, has_flags, &gr, &gw) == VDP_SATISFIED) {
            *grant = (int)k;
            *grant_rule = gr;
            return VDP_SATISFIED;
        }
    }
    return v;
}

/* ------------------------------------------------------------------------ */
/* Reachability: is there (s, f) with rule i the first holding rule?         */
/* ------------------------------------------------------------------------ */
/*
 * Truth of every string atom on s depends only on (a) which elements of D are
 * prefixes of s, and (b) whether s equals a constant, where D is the set of all
 * constants of this kind (plus c ++ ":" for portless host constants). Every
 * such class that contains a string of length <= VDP_STR_MAX contains one of:
 *
 *   - an element of D (covers s equal to a constant, and s == d in D);
 *   - d ++ x for d in D or d == "", where x is a byte such that d ++ x is a
 *     prefix of no element of D (covers every other s: take d = the longest
 *     element of D that is a prefix of s);
 *   - "" (the empty string).
 *
 * If some d has no such byte x (all 255 continuations used), the class may be
 * missed, so the answer degrades to UNKNOWN rather than DEAD.
 *
 * For a candidate s, J = { j < i of this kind : S_j(s) }. Rule i fires first
 * on (s, f) iff B_i(f) and no j in J has B_j(f). That is decided by
 * enumerating the free bits of the masks in J (bounded; beyond the bound the
 * answer degrades to UNKNOWN).
 */

struct dset { char **v; size_t *len; size_t n, cap; };

static int dset_add(struct dset *d, const char *s, size_t l) {
    for (size_t i = 0; i < d->n; i++)
        if (d->len[i] == l && memcmp(d->v[i], s, l) == 0) return 0;
    if (d->n == d->cap) {
        size_t nc = d->cap ? d->cap * 2 : 16;
        char **nv = realloc(d->v, nc * sizeof *nv);
        if (!nv) return -1;
        d->v = nv;
        size_t *nl = realloc(d->len, nc * sizeof *nl);
        if (!nl) return -1;
        d->len = nl;
        d->cap = nc;
    }
    char *c = malloc(l + 2);
    if (!c) return -1;
    memcpy(c, s, l);
    c[l] = '\0';
    d->v[d->n] = c;
    d->len[d->n] = l;
    d->n++;
    return 0;
}

static void dset_free(struct dset *d) {
    for (size_t i = 0; i < d->n; i++) free(d->v[i]);
    free(d->v);
    free(d->len);
    memset(d, 0, sizeof *d);
}

/* A byte x such that (prefix ++ x) is a prefix of no element of D; 0 if none. */
static unsigned char fresh_byte(const struct dset *D, const char *pre, size_t pl) {
    bool used[256] = { false };
    used[0] = true;
    for (size_t i = 0; i < D->n; i++)
        if (D->len[i] > pl && memcmp(D->v[i], pre, pl) == 0)
            used[(unsigned char)D->v[i][pl]] = true;
    /* Prefer readable witnesses. */
    for (int c = 'a'; c <= 'z'; c++) if (!used[c]) return (unsigned char)c;
    for (int c = 1; c < 256; c++) if (!used[c]) return (unsigned char)c;
    return 0;
}

/* v1.53 (D9, docs/security/v1.53-bind.md): the covering lines of a DEAD
 * rule. With g_also set, a query on rule j asks for an action on which rule
 * j is the first to hold that also the rule g_also holds on (its qmode
 * variant g_also_var): rule j and g_also both positive, and the earlier rules
 * taken are those that take part whenever g_also does (as its own query
 * took them). NULL: every query as before. */
static __thread const vdp_rule_t *g_also;
static __thread int g_also_var;
/* the rule whose earlier rules a query takes */
static const vdp_rule_t *flt_rule(const vdp_rule_t *ri) { return g_also ? g_also : ri; }

/* Exists f ⊆ KNOWN: B_i(f) and no j in J has B_j(f)?  1 yes (f in *fout),
 * 0 no, -1 bound. (D9: and B of g_also.) */
static int bv_first_possible(const vdp_policy_t *p, size_t i, const int *J, size_t nj,
                             uint32_t *fout) {
    const vdp_bv_atom_t *bi = &p->rules[i].b;
    /* v1.46 step 5: a negated B_i (write) fixes no bit: its own are enumerated, each f filtered by it */
    uint32_t free_bits = bi->neg ? bi->mask : 0, base = bi->neg ? 0 : bi->value;
    for (size_t k = 0; k < nj; k++) {
        const vdp_bv_atom_t *bj = &p->rules[J[k]].b;
        if (bj->mask == 0) return 0;                     /* B_j always holds */
        /* If B_i's fixed bits already contradict B_j, B_j can never hold. */
        uint32_t ov = bi->mask & bj->mask;
        if (!bi->neg && !bj->neg && (bi->value & ov) != (bj->value & ov)) continue;
        free_bits |= bi->neg ? bj->mask : bj->mask & ~bi->mask;
    }
    if (g_also) free_bits |= bi->neg ? g_also->b.mask : g_also->b.mask & ~bi->mask;
    if (popcount32(free_bits) > VDP_MAX_ENUM_BITS) return -1;
    uint32_t sub = 0;
    for (;;) {
        uint32_t f = base | sub;
        bool ok = (f & K_O_ACCMODE) != K_O_ACCMODE && bv_holds(bi, f);    /* in the fragment, and B_i */
        if (ok && g_also && !bv_holds(&g_also->b, f)) ok = false;
        for (size_t k = 0; k < nj && ok; k++)
            if (bv_holds(&p->rules[J[k]].b, f)) ok = false;
        if (ok) { *fout = f; return 1; }
        if (sub == free_bits) break;
        sub = (sub - free_bits) & free_bits;
    }
    return 0;
}

static __thread const char *g_reach_why = "";
const char *vdp_reach_unknown_reason(void) { return g_reach_why; }
const char *vdp_reach_unknown_text(void) {
    if (!strcmp(g_reach_why, "state_budget")) return "the automaton search hit its state budget";
    if (!strcmp(g_reach_why, "arguments")) return "the rule's arg matchers are not part of this analysis";
    if (!strcmp(g_reach_why, "mcp_object")) return "the only witness found has a third '#', so is no MCP call's object";
    if (!strcmp(g_reach_why, "witness_alphabet"))
        return "a constant is followed by every byte value in other constants";
    /* v1.52 (D5) */
    if (!strcmp(g_reach_why, "argument_budget")) return "the search over the arguments hit its budget";
    if (!strcmp(g_reach_why, "argument_alphabet"))
        return "the only value found for an argument is not UTF-8 text a tool can send";
    if (!strcmp(g_reach_why, "object_length")) return "the only call found has an object over 4,095 bytes";
    if (!strcmp(g_reach_why, "witness_check"))
        return "the call found was not decided by this rule when checked (a fault in the analysis)";
    /* v1.54 (D7) */
    if (!strcmp(g_reach_why, "compares_arguments")) return "it compares two arguments, which this analysis doesn't decide";
    if (!strcmp(g_reach_why, "compares_time"))
        return "it compares an argument with the time, which this analysis doesn't decide";
    if (!strcmp(g_reach_why, "earlier_compares"))
        return "an earlier rule compares two arguments or an argument with the time, so whether it decides "
               "this rule's calls first is not decided";
    return "outside the enumeration bound";
}
bool vdp_reach_force_automaton = false;

static void put_witness(char *wit, size_t wcap, size_t *wlen, const char *s, size_t sl) {
    if (wlen) *wlen = sl;
    if (!wit || !wcap) return;
    size_t k = sl < wcap - 1 ? sl : wcap - 1;
    memcpy(wit, s, k);
    wit[k] = '\0';
}

/* v1.46 step 1: does earlier rule e take part whenever rule l does, for
 * every set of labels held? Only then can e decide l's actions before it. A
 * rule without labels where no sticky label is declared always takes part,
 * so a policy without labels is analysed as before. (Over the held sets this
 * is an over-approximation of reachability: l is REACHABLE when it fires
 * first under some held set, which the witness does not name.) */
static bool shadows_lbl(const vdp_policy_t *p, const vdp_rule_t *e, const vdp_rule_t *l);
static bool shadows(const vdp_policy_t *p, const vdp_rule_t *e, const vdp_rule_t *l) {
    /* v1.48 step 1: a rule whose arguments constrain holds on some calls'
     * arguments only, so shadows no later rule. v1.52 (D3): exactly so for a
     * rule without constraining arguments; one with them is decided by
     * reach_args, which takes every earlier rule that shadows_lbl allows */
    if (e->args && e->args->constrains) return false;
    return shadows_lbl(p, e, l);
}

/* the labels' part of shadows() */
static bool shadows_lbl(const vdp_policy_t *p, const vdp_rule_t *e, const vdp_rule_t *l) {
    /* holding=: some held set lets l take part but not e */
    if (e->lbl_need && !(l->lbl_need && !(l->lbl_need & ~e->lbl_need))) return false;
    /* D4: a held sticky label e does not name, under which l takes part */
    bool egress = e->kind == VDP_KIND_HOST || e->kind == VDP_KIND_REQUEST || e->kind == VDP_KIND_MCP;
    if (egress && e->verb != VDP_DENY &&
        (l->verb == VDP_DENY ? (p->sticky & ~e->lbl_need) != 0 : (l->lbl_need & p->sticky & ~e->lbl_need) != 0))
        return false;
    return true;
}

static vdp_reach_t reach_trie(const vdp_policy_t *p, size_t i, char *wit, size_t wcap,
                              size_t *wlen, uint32_t *wflags) {
    const vdp_rule_t *ri = &p->rules[i];
    vdp_kind_t kind = ri->kind;

    struct dset D = {0};
    for (size_t j = 0; j <= i + (g_also != NULL); j++) {
        const vdp_rule_t *r = j <= i ? &p->rules[j] : g_also;
        if (r->kind != kind || r->subj != ri->subj) continue;
        if (dset_add(&D, r->s.c, r->s.len) < 0) { dset_free(&D); return VDP_REACH_UNKNOWN; }
        if (r->s.op == VDP_STR_HOST && r->s.portless) {
            char tmp[VDP_STR_MAX + 2];
            memcpy(tmp, r->s.c, r->s.len);
            tmp[r->s.len] = ':';
            if (dset_add(&D, tmp, r->s.len + 1) < 0) { dset_free(&D); return VDP_REACH_UNKNOWN; }
        }
    }

    /* Candidate witnesses. */
    struct dset W = {0};
    bool incomplete = false;
    int rc_oom = 0;
    rc_oom |= dset_add(&W, "", 0);
    for (size_t k = 0; k < D.n; k++) rc_oom |= dset_add(&W, D.v[k], D.len[k]);
    {
        unsigned char x = fresh_byte(&D, "", 0);
        if (!x) incomplete = true;
        else { char t[2] = { (char)x, 0 }; rc_oom |= dset_add(&W, t, 1); }
    }
    for (size_t k = 0; k < D.n; k++) {
        if (D.len[k] + 1 > VDP_STR_MAX) continue;      /* any longer s is out of bound */
        unsigned char x = fresh_byte(&D, D.v[k], D.len[k]);
        if (!x) { incomplete = true; continue; }
        char *t = malloc(D.len[k] + 2);
        if (!t) { rc_oom = -1; break; }
        memcpy(t, D.v[k], D.len[k]);
        t[D.len[k]] = (char)x;
        t[D.len[k] + 1] = '\0';
        rc_oom |= dset_add(&W, t, D.len[k] + 1);
        free(t);
    }
    /* D9: a host glob (?* and a suffix) with a second rule: their strings
     * together are a constant and then the glob's own text (its '?' and '*'
     * are in no other host constant) */
    for (int q = 0; g_also && q < 2 && !rc_oom; q++) {
        const vdp_rule_t *g = q ? g_also : ri;
        if (g->s.op != VDP_STR_GLOB) continue;
        for (size_t k = 0; k < D.n && !rc_oom; k++) {
            if (D.len[k] + g->s.len > VDP_STR_MAX) continue;
            char *t = malloc(D.len[k] + g->s.len + 1);
            if (!t) { rc_oom = -1; break; }
            memcpy(t, D.v[k], D.len[k]);
            memcpy(t + D.len[k], g->s.c, g->s.len);
            rc_oom |= dset_add(&W, t, D.len[k] + g->s.len);
            free(t);
        }
    }
    if (rc_oom) { dset_free(&D); dset_free(&W); return VDP_REACH_UNKNOWN; }

    vdp_reach_t res = VDP_DEAD;
    bool bound = false;
    int J[VDP_MAX_RULES];
    for (size_t w = 0; w < W.n && res != VDP_REACHABLE; w++) {
        const char *s = W.v[w];
        size_t sl = W.len[w];
        if (sl > VDP_STR_MAX || !str_holds(&ri->s, s, sl)) continue;
        if (g_also && !str_holds(&g_also->s, s, sl)) continue;
        size_t nj = 0;
        for (size_t j = 0; j < i; j++) {
            const vdp_rule_t *r = &p->rules[j];
            if (r->kind == kind && r->subj == ri->subj && shadows(p, r, flt_rule(ri)) && str_holds(&r->s, s, sl)) J[nj++] = (int)j;
        }
        uint32_t f = 0;
        int b = bv_first_possible(p, i, J, nj, &f);
        if (b == 1) {
            res = VDP_REACHABLE;
            put_witness(wit, wcap, wlen, s, sl);
            if (wflags) *wflags = f;
        }
        else if (b < 0) bound = true;
    }
    if (res == VDP_DEAD && (incomplete || bound)) {
        res = VDP_REACH_UNKNOWN;
        g_reach_why = bound ? "enumeration_bound" : "witness_alphabet";
    }
    dset_free(&D);
    dset_free(&W);
    return res;
}

/* ------------------------------------------------------------------------ */
/* Reachability by automaton product search (v1.14)                          */
/* ------------------------------------------------------------------------ */
/*
 * Once a kind has a suffix, contains or glob rule, the witness set above no
 * longer covers every class of strings, so reachability is decided on the
 * rules' automata instead. Every string atom of the kind is a program (above).
 *
 * Bytes are grouped into classes on which every set of every program involved
 * (and the test b == '/') agrees; one representative per class suffices.
 *
 * For a set S of earlier rules, "rule i fires first on some s" (flags aside)
 * is  L_i \ U_{j in S} L_j  containing a string of length <= VDP_STR_MAX. A
 * breadth-first search over tuples of per-rule DFA states (built lazily by
 * subset construction) finds the shortest such string, so the length bound is
 * decided exactly: the search does not expand past depth VDP_STR_MAX.
 *
 * Flags: S depends on f. With J the earlier rules whose flag atom is
 * compatible with B_i and whose language meets L_i, S(f) = { j in J : B_j(f) }.
 * Reachability is monotone (S subset of S' and Reach(S') imply Reach(S)), so
 * only the inclusion-minimal S(f) over the enumerated f need a search; first
 * the rules whose B_j holds whenever B_i does (S_always, a subset of every
 * S(f)) are tried, and if that search is DEAD so is the rule.
 *
 * With no competing rule the search is not needed: a program's shortest string
 * takes one byte per ONE token and none for STAR / SEGS (prog_shortest).
 *
 * Budgets: VDP_MAX_ENUM_BITS free flag bits, LD_MAX_STATES DFA states per rule,
 * PROD_MAX_INTS for one product search and REACH_WORK for the whole query.
 * Past a budget the answer is UNKNOWN (never a guessed DEAD or REACHABLE).
 */

#define LD_MAX_STATES  (1u << 14)
#define PROD_MAX_INTS  (1u << 22)
#define REACH_WORK     (1ull << 23)   /* per query: DFA words stepped + tuple components */

static __thread unsigned long long g_work;

enum { LF_ACC = 1, LF_UNIV = 2, LF_EMPTY = 4 };

struct ldfa {
    const struct vdp_prog *pg;
    size_t    W;          /* words per state set */
    uint64_t *st;         /* n * W */
    uint8_t  *fl;         /* LF_* per state */
    int      *tr;         /* n * ncls, -1 = not computed */
    size_t    n, cap, ncls;
    int      *ht;         /* open addressing, -1 empty */
    size_t    htcap;
    int       any_set;    /* index of the ANY set in pg, or -1 */
};

static uint64_t hash_words(const uint64_t *w, size_t n) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++) { h ^= w[i]; h *= 1099511628211ull; h ^= h >> 29; }
    return h;
}

static void ld_free(struct ldfa *L) {
    free(L->st); free(L->fl); free(L->tr); free(L->ht);
    memset(L, 0, sizeof *L);
}

static int ld_rehash(struct ldfa *L, size_t nc) {
    int *nh = malloc(nc * sizeof *nh);
    if (!nh) return -1;
    for (size_t k = 0; k < nc; k++) nh[k] = -1;
    for (size_t id = 0; id < L->n; id++) {
        size_t h = (size_t)hash_words(L->st + id * L->W, L->W) & (nc - 1);
        while (nh[h] >= 0) h = (h + 1) & (nc - 1);
        nh[h] = (int)id;
    }
    free(L->ht);
    L->ht = nh;
    L->htcap = nc;
    return 0;
}

/* Intern a state set; returns its id, or -1 (budget / memory). */
static int ld_intern(struct ldfa *L, const uint64_t *S) {
    size_t h = (size_t)hash_words(S, L->W) & (L->htcap - 1);
    while (L->ht[h] >= 0) {
        int id = L->ht[h];
        if (!memcmp(L->st + (size_t)id * L->W, S, L->W * sizeof *S)) return id;
        h = (h + 1) & (L->htcap - 1);
    }
    if (L->n >= LD_MAX_STATES) return -1;
    if (L->n == L->cap) {
        size_t nc = L->cap * 2;
        uint64_t *ns = realloc(L->st, nc * L->W * sizeof *ns);
        if (!ns) return -1;
        L->st = ns;
        uint8_t *nf = realloc(L->fl, nc);
        if (!nf) return -1;
        L->fl = nf;
        int *nt = realloc(L->tr, nc * L->ncls * sizeof *nt);
        if (!nt) return -1;
        L->tr = nt;
        L->cap = nc;
    }
    size_t id = L->n++;
    memcpy(L->st + id * L->W, S, L->W * sizeof *S);
    for (size_t c = 0; c < L->ncls; c++) L->tr[id * L->ncls + c] = -1;
    const struct vdp_prog *p = L->pg;
    uint8_t f = 0;
    bool empty = true;
    for (size_t w = 0; w < L->W; w++) if (S[w]) { empty = false; break; }
    if (empty) f |= LF_EMPTY;
    if (st_has(S, p->ntok)) f |= LF_ACC;
    /* Universal: the last token is STAR(any byte) and we are at it, so every
     * continuation stays accepted. (A sufficient test; used only to prune.) */
    if (p->ntok && p->tok[p->ntok - 1].type == T_STAR &&
        (int)p->tok[p->ntok - 1].set == L->any_set && st_has(S, p->ntok - 1))
        f |= LF_UNIV;
    L->fl[id] = f;
    if (2 * L->n > L->htcap && ld_rehash(L, L->htcap * 2) < 0) return -1;
    h = (size_t)hash_words(S, L->W) & (L->htcap - 1);
    while (L->ht[h] >= 0) h = (h + 1) & (L->htcap - 1);
    L->ht[h] = (int)id;
    return (int)id;
}

static int ld_init(struct ldfa *L, const struct vdp_prog *pg, size_t ncls) {
    memset(L, 0, sizeof *L);
    L->pg = pg;
    L->W = PW(pg);
    L->ncls = ncls;
    L->cap = 16;
    L->st = malloc(L->cap * L->W * sizeof *L->st);
    L->fl = malloc(L->cap);
    L->tr = malloc(L->cap * ncls * sizeof *L->tr);
    L->htcap = 64;
    L->ht = malloc(L->htcap * sizeof *L->ht);
    if (!L->st || !L->fl || !L->tr || !L->ht) return -1;
    for (size_t k = 0; k < L->htcap; k++) L->ht[k] = -1;
    bset_t any = bs_any();
    L->any_set = -1;
    for (size_t k = 0; k < pg->nsets; k++) if (bs_eq(&pg->sets[k], &any)) L->any_set = (int)k;
    uint64_t S[ST_MAXW];
    prog_start(pg, S);
    return ld_intern(L, S) == 0 ? 0 : -1;       /* the start state is id 0 */
}

static int ld_next(struct ldfa *L, int id, size_t cls, unsigned rep) {
    int *slot = &L->tr[(size_t)id * L->ncls + cls];
    if (*slot >= 0) return *slot;
    uint64_t T[ST_MAXW];
    g_work += L->W;
    prog_step(L->pg, L->st + (size_t)id * L->W, rep, T);
    int nid = ld_intern(L, T);           /* may move L->tr */
    if (nid >= 0) L->tr[(size_t)id * L->ncls + cls] = nid;
    return nid;
}

/* Shortest string of a program alone: a byte from each ONE token's set, nothing
 * for STAR and SEGS. 1 (written to buf, length in *len) or 0 (a set is empty
 * or the string would pass the bound). */
static int prog_shortest(const struct vdp_prog *p, char *buf, size_t *len) {
    size_t n = 0;
    for (size_t k = 0; k < p->ntok; k++) {
        if (p->tok[k].type != T_ONE) continue;
        const bset_t *s = &p->sets[p->tok[k].set];
        int b = -1;
        for (unsigned c = 'a'; c <= 'z' && b < 0; c++) if (bs_has(s, c)) b = (int)c;
        for (unsigned c = 1; c < 256 && b < 0; c++) if (bs_has(s, c)) b = (int)c;
        if (b < 0 || n >= VDP_STR_MAX) return 0;
        buf[n++] = (char)b;
    }
    *len = n;
    return 1;
}

static size_t tup_hash(const int *t, size_t m) {
    uint64_t h = 1469598103934665603ull;
    for (size_t q = 0; q < m; q++) { h ^= (uint64_t)(uint32_t)t[q]; h *= 1099511628211ull; h ^= h >> 31; }
    return (size_t)h;
}

/* Product search. comp[0..npos) must all accept; comp[npos..m) must not
 * (others that reach the empty set drop out). prod_search: comp[0] is rule
 * i's automaton; inter == false: accept when comp[0] accepts and no other
 * does (rule i fires first); inter == true: m == 2, accept when both accept
 * (the languages meet). v1.53 (D9): npos 2, rule j's and the dead rule's.
 * Returns 1 (witness written), 0 (no string of length <= VDP_STR_MAX), or -1
 * (budget). */
static int prod_search_n(struct ldfa **comp, size_t m, size_t npos, const unsigned char *rep,
                         size_t ncls, char *wit, size_t wcap, size_t *wlen);
static int prod_search(struct ldfa **comp, size_t m, bool inter, const unsigned char *rep,
                       size_t ncls, char *wit, size_t wcap, size_t *wlen) {
    return prod_search_n(comp, m, inter ? m : 1, rep, ncls, wit, wcap, wlen);
}
static int prod_search_n(struct ldfa **comp, size_t m, size_t npos, const unsigned char *rep,
                         size_t ncls, char *wit, size_t wcap, size_t *wlen) {
    size_t cap = 256, n = 0;
    int *tup = malloc(cap * m * sizeof *tup);
    int *par = malloc(cap * sizeof *par);
    uint8_t *via = malloc(cap);
    uint16_t *dep = malloc(cap * sizeof *dep);
    size_t htcap = 1024;
    int *ht = malloc(htcap * sizeof *ht);
    int *cur = malloc(m * sizeof *cur);
    int res = -1;
    if (m == 1 && npos == 1) {
        char buf[VDP_STR_MAX + 1];
        size_t len = 0;
        res = prog_shortest(comp[0]->pg, buf, &len);
        if (res == 1) put_witness(wit, wcap, wlen, buf, len);
        goto done;
    }
    if (!tup || !par || !via || !dep || !ht || !cur) goto done;
    for (size_t k = 0; k < htcap; k++) ht[k] = -1;

    /* start tuple */
    for (size_t k = 0; k < m; k++) {
        uint8_t f = comp[k]->fl[0];
        if (k < npos) {
            if (f & LF_EMPTY) { res = 0; goto done; }
            cur[k] = 0;
        } else {
            if (f & LF_UNIV) { res = 0; goto done; }
            cur[k] = (f & LF_EMPTY) ? -1 : 0;
        }
    }
    memcpy(tup, cur, m * sizeof *cur);
    par[0] = -1; via[0] = 0; dep[0] = 0; n = 1;
    {
        size_t h = tup_hash(cur, m) & (htcap - 1);
        ht[h] = 0;
    }
    for (size_t head = 0; head < n; head++) {
        const int *t = tup + head * m;
        bool acc = comp[0]->fl[t[0]] & LF_ACC;
        for (size_t k = 1; k < m && acc; k++) {
            if (k < npos) acc = comp[k]->fl[t[k]] & LF_ACC;
            else if (t[k] >= 0 && (comp[k]->fl[t[k]] & LF_ACC)) acc = false;
        }
        if (acc) {
            size_t len = dep[head];
            char buf[VDP_STR_MAX + 1];
            size_t pos = len;
            for (int x = (int)head; par[x] >= 0; x = par[x]) buf[--pos] = (char)rep[via[x]];
            put_witness(wit, wcap, wlen, buf, len);
            res = 1;
            goto done;
        }
        if (dep[head] >= VDP_STR_MAX) continue;
        g_work += m * ncls;
        if (g_work > REACH_WORK) { res = -1; goto done; }
        for (size_t c = 0; c < ncls; c++) {
            const int *tt = tup + head * m;        /* tup may move below */
            bool dead = false;
            for (size_t k = 0; k < m && !dead; k++) {
                if (tt[k] < 0) { cur[k] = -1; continue; }
                int nx = ld_next(comp[k], tt[k], c, rep[c]);
                if (nx < 0) { res = -1; goto done; }
                tt = tup + head * m;
                uint8_t f = comp[k]->fl[nx];
                if (k < npos) { if (f & LF_EMPTY) dead = true; cur[k] = nx; }
                else if (f & LF_UNIV) dead = true;
                else cur[k] = (f & LF_EMPTY) ? -1 : nx;
            }
            if (dead) continue;
            size_t h = tup_hash(cur, m) & (htcap - 1);
            bool seen = false;
            while (ht[h] >= 0) {
                if (!memcmp(tup + (size_t)ht[h] * m, cur, m * sizeof *cur)) { seen = true; break; }
                h = (h + 1) & (htcap - 1);
            }
            if (seen) continue;
            if ((n + 1) * m > PROD_MAX_INTS) { res = -1; goto done; }
            if (n == cap) {
                size_t nc = cap * 2;
                int *a = realloc(tup, nc * m * sizeof *a); if (!a) goto done; tup = a;
                int *b = realloc(par, nc * sizeof *b); if (!b) goto done; par = b;
                uint8_t *v = realloc(via, nc); if (!v) goto done; via = v;
                uint16_t *d = realloc(dep, nc * sizeof *d); if (!d) goto done; dep = d;
                cap = nc;
            }
            memcpy(tup + n * m, cur, m * sizeof *cur);
            par[n] = (int)head; via[n] = (uint8_t)c; dep[n] = (uint16_t)(dep[head] + 1);
            ht[h] = (int)n;
            n++;
            if (2 * n > htcap) {
                size_t nc = htcap * 2;
                int *nh = malloc(nc * sizeof *nh);
                if (!nh) goto done;
                for (size_t k = 0; k < nc; k++) nh[k] = -1;
                for (size_t x = 0; x < n; x++) {
                    size_t hh = tup_hash(tup + x * m, m) & (nc - 1);
                    while (nh[hh] >= 0) hh = (hh + 1) & (nc - 1);
                    nh[hh] = (int)x;
                }
                free(ht); ht = nh; htcap = nc;
            }
        }
    }
    res = 0;
done:
    free(tup); free(par); free(via); free(dep); free(ht); free(cur);
    return res;
}

/* Refine the byte classes by one set. */
static void refine(unsigned char *cls, size_t *ncls, const bset_t *s) {
    int map[256][2];
    for (size_t k = 0; k < *ncls; k++) map[k][0] = map[k][1] = -1;
    size_t nn = 0;
    unsigned char out[256];
    for (unsigned b = 1; b < 256; b++) {
        int in = bs_has(s, b);
        int *slot = &map[cls[b]][in];
        if (*slot < 0) *slot = (int)nn++;
        out[b] = (unsigned char)*slot;
    }
    memcpy(cls + 1, out + 1, 255);
    *ncls = nn;
}

/* v1.26.1 review: a request rule without a query (qmode) holds on a language
 * other than its glob's: an allow rule's is the glob's strings without a '?'
 * (A); a deny rule's is A and A followed by '?' and anything (B). Each is
 * searched as its own automaton: an earlier deny rule is two to avoid, and a
 * deny rule i is searched once in A (variant 0) and once in B (1). */
#define RA_MAX (2 * VDP_MAX_RULES)
static vdp_reach_t reach_automaton_v(const vdp_policy_t *p, size_t i, int variant, char *wit, size_t wcap,
                                     size_t *wlen, uint32_t *wflags) {
    const vdp_rule_t *ri = &p->rules[i];
    vdp_kind_t kind = ri->kind;
    const vdp_bv_atom_t *bi = &ri->b;

    /* Candidates: rule i, then earlier same-kind rules whose flag atom can hold
     * together with B_i (a deny rule without a query twice: A, then B). */
    int cand[RA_MAX], cvar[RA_MAX];
    size_t nc = 0, npos = 1;
    cvar[nc] = variant;
    cand[nc++] = (int)i;
    if (g_also) {                       /* D9: the second rule that must hold */
        cvar[nc] = g_also_var;
        cand[nc++] = (int)(g_also - p->rules);
        npos = 2;
    }
    for (size_t j = 0; j < i; j++) {
        const vdp_rule_t *r = &p->rules[j];
        if (r->kind != kind || r->subj != ri->subj || !shadows(p, r, flt_rule(ri))) continue;
        uint32_t ov = bi->mask & r->b.mask;
        /* (v1.46 step 5: a negated atom may hold with anything; each candidate is decided exactly below) */
        if (!bi->neg && !r->b.neg && (bi->value & ov) != (r->b.value & ov)) continue;
        cvar[nc] = 0;
        cand[nc++] = (int)j;
        if (r->s.qmode == VDP_Q_DENY) { cvar[nc] = 1; cand[nc++] = (int)j; }
    }

    struct vdp_prog *owned[RA_MAX] = { 0 };
    const struct vdp_prog *pg[RA_MAX];
    struct ldfa L[RA_MAX];
    size_t nld = 0;
    vdp_reach_t res = VDP_REACH_UNKNOWN;
    const char *why = "state_budget";
    g_work = 0;
    uint64_t (*sets)[4] = NULL;
    uint32_t *setf = NULL;
    size_t nsets = 0;

    for (size_t k = 0; k < nc; k++) {
        const vdp_str_atom_t *a = &p->rules[cand[k]].s;
        if (a->op == VDP_STR_GLOB && a->qmode) {
            char em[64];
            pg[k] = owned[k] = prog_glob_x(a->c, a->len, true, cvar[k] == 1, em, sizeof em);
        } else if (a->op == VDP_STR_GLOB) pg[k] = a->prog;
        else pg[k] = owned[k] = prog_from_atom(a->op, a->c, a->len);
        if (!pg[k]) goto out;
    }

    /* Byte classes. */
    unsigned char cls[256] = { 0 };
    size_t ncls = 1;
    bset_t slash = bs_one('/');
    refine(cls, &ncls, &slash);
    for (size_t k = 0; k < nc; k++)
        for (size_t s = 0; s < pg[k]->nsets; s++) refine(cls, &ncls, &pg[k]->sets[s]);
    unsigned char rep[256];
    bool have[256] = { false };
    /* Prefer readable representatives. */
    for (unsigned b = 'a'; b <= 'z'; b++) if (!have[cls[b]]) { have[cls[b]] = true; rep[cls[b]] = (unsigned char)b; }
    for (unsigned b = 1; b < 256; b++) if (!have[cls[b]]) { have[cls[b]] = true; rep[cls[b]] = (unsigned char)b; }

    for (nld = 0; nld < nc; nld++)
        if (ld_init(&L[nld], pg[nld], ncls) < 0) { nld++; goto out; }

    /* J: candidates whose language meets L_i. A rule that never meets L_i is
     * left out of every search: its automaton may never reach the empty set
     * (a contains rule does not), so it would only multiply the product. */
    int J[RA_MAX];
    size_t nj = 0;
    for (size_t k = npos; k < nc; k++) {
        struct ldfa *two[2] = { &L[0], &L[k] };
        int r = prod_search(two, 2, true, rep, ncls, NULL, 0, NULL);
        if (r != 0) J[nj++] = (int)k;       /* budget: keep it (conservative) */
    }

    /* S_always: B_j holds whenever B_i does. */
    struct ldfa *comp[RA_MAX];
    size_t m = 0;
    for (size_t k = 0; k < npos; k++) comp[m++] = &L[k];
    /* v1.46 step 5: with a negated atom on either side neither shortcut holds: B_i's own bits are
     * enumerated (each f filtered by B_i), and B_j is never taken to hold whenever B_i does */
    uint32_t free_bits = bi->neg ? bi->mask : 0;
    for (size_t x = 0; x < nj; x++) {
        const vdp_bv_atom_t *bj = &p->rules[cand[J[x]]].b;
        if (!bi->neg && !bj->neg && (bj->mask & ~bi->mask) == 0) comp[m++] = &L[J[x]];
        else free_bits |= bi->neg ? bj->mask : bj->mask & ~bi->mask;
    }
    if (g_also) free_bits |= bi->neg ? g_also->b.mask : g_also->b.mask & ~bi->mask;
    char wb[VDP_STR_MAX + 1];
    size_t wl = 0;
    int r = prod_search_n(comp, m, npos, rep, ncls, wb, sizeof wb, &wl);
    if (r == 0) { res = VDP_DEAD; goto out; }
    if (r < 0) goto out;
    if (free_bits == 0 && g_also && !bv_holds(&g_also->b, bi->value)) { res = VDP_DEAD; goto out; }
    if (free_bits == 0) {
        res = VDP_REACHABLE;
        put_witness(wit, wcap, wlen, wb, wl);
        if (wflags) *wflags = bi->value;     /* access mode of B_i is 0..2 or free (0) */
        goto out;
    }
    if (popcount32(free_bits) > VDP_MAX_ENUM_BITS) { why = "enumeration_bound"; goto out; }

    /* Enumerate f; collect the distinct S(f) (as bitsets over J positions). */
    size_t scap = 64;
    sets = malloc(scap * sizeof *sets);
    setf = malloc(scap * sizeof *setf);
    if (!sets || !setf) goto out;
    uint32_t sub = 0;
    for (;;) {
        uint32_t f = (bi->neg ? 0 : bi->value) | sub;
        if ((f & K_O_ACCMODE) != K_O_ACCMODE && bv_holds(bi, f) && (!g_also || bv_holds(&g_also->b, f))) {
            uint64_t s[4] = { 0, 0, 0, 0 };
            for (size_t x = 0; x < nj; x++)
                if (bv_holds(&p->rules[cand[J[x]]].b, f)) s[x >> 6] |= 1ull << (x & 63);
            bool dup = false;
            for (size_t q = 0; q < nsets && !dup; q++) dup = !memcmp(sets[q], s, sizeof s);
            if (!dup) {
                if (nsets == scap) {
                    scap *= 2;
                    uint64_t (*ns)[4] = realloc(sets, scap * sizeof *ns);
                    if (!ns) goto out;
                    sets = ns;
                    uint32_t *nf = realloc(setf, scap * sizeof *nf);
                    if (!nf) goto out;
                    setf = nf;
                }
                memcpy(sets[nsets], s, sizeof s);
                setf[nsets++] = f;
            }
        }
        if (sub == free_bits) break;
        sub = (sub - free_bits) & free_bits;
    }

    bool budget = false;
    res = VDP_DEAD;
    for (size_t q = 0; q < nsets; q++) {
        bool minimal = true;              /* no other distinct set strictly inside */
        for (size_t o = 0; o < nsets && minimal; o++) {
            if (o == q) continue;
            bool sub_o = true;
            for (int w = 0; w < 4; w++) if (sets[o][w] & ~sets[q][w]) sub_o = false;
            if (sub_o) minimal = false;
        }
        if (!minimal) continue;
        m = 0;
        for (size_t k = 0; k < npos; k++) comp[m++] = &L[k];
        for (size_t x = 0; x < nj; x++)
            if ((sets[q][x >> 6] >> (x & 63)) & 1) comp[m++] = &L[J[x]];
        r = prod_search_n(comp, m, npos, rep, ncls, wb, sizeof wb, &wl);
        if (r == 1) {
            res = VDP_REACHABLE;
            put_witness(wit, wcap, wlen, wb, wl);
            if (wflags) *wflags = setf[q];
            break;
        }
        if (r < 0) budget = true;
    }
    if (res == VDP_DEAD && budget) res = VDP_REACH_UNKNOWN;

out:
    if (res == VDP_REACH_UNKNOWN) g_reach_why = why;
    free(sets);
    free(setf);
    for (size_t k = 0; k < nld; k++) ld_free(&L[k]);
    for (size_t k = 0; k < nc; k++) prog_free(owned[k]);
    return res;
}

static vdp_reach_t reach_automaton_1(const vdp_policy_t *p, size_t i, char *wit, size_t wcap,
                                     size_t *wlen, uint32_t *wflags);
/* D9: g_also's qmode variants in turn (as rule i's below): the action is one
 * of either */
static vdp_reach_t reach_automaton(const vdp_policy_t *p, size_t i, char *wit, size_t wcap,
                                   size_t *wlen, uint32_t *wflags) {
    if (!g_also || g_also->s.qmode != VDP_Q_DENY) {
        g_also_var = 0;
        return reach_automaton_1(p, i, wit, wcap, wlen, wflags);
    }
    g_also_var = 0;
    vdp_reach_t a = reach_automaton_1(p, i, wit, wcap, wlen, wflags);
    if (a == VDP_REACHABLE) return a;
    const char *why = g_reach_why;
    g_also_var = 1;
    vdp_reach_t b = reach_automaton_1(p, i, wit, wcap, wlen, wflags);
    g_also_var = 0;
    if (b == VDP_REACHABLE || (a == VDP_DEAD && b == VDP_DEAD)) return b;
    if (a == VDP_REACH_UNKNOWN) g_reach_why = why;
    return VDP_REACH_UNKNOWN;
}

static vdp_reach_t reach_automaton_1(const vdp_policy_t *p, size_t i, char *wit, size_t wcap,
                                     size_t *wlen, uint32_t *wflags) {
    if (p->rules[i].s.qmode != VDP_Q_DENY) return reach_automaton_v(p, i, 0, wit, wcap, wlen, wflags);
    vdp_reach_t a = reach_automaton_v(p, i, 0, wit, wcap, wlen, wflags);
    if (a == VDP_REACHABLE) return a;
    const char *why = g_reach_why;
    vdp_reach_t b = reach_automaton_v(p, i, 1, wit, wcap, wlen, wflags);
    if (b == VDP_REACHABLE || (a == VDP_DEAD && b == VDP_DEAD)) return b;
    if (a == VDP_REACH_UNKNOWN) g_reach_why = why;
    return VDP_REACH_UNKNOWN;
}

/* ------------------------------------------------------------------------ */
/* v1.52: reachability of a rule whose arguments constrain                   */
/* (docs/security/v1.52-arg-reachability.md)                                 */
/* ------------------------------------------------------------------------ */
/*
 * D1: rule i is REACHABLE when some tools/call (a base and an arguments
 * object) has it as the first rule of its kind and subject to hold. D2: the
 * earlier rules split in two. Those whose arguments don't constrain are
 * avoided on the base, by the automata above. Each one whose arguments
 * constrain (and whose glob can hold on rule i's bases) must fail: one of its
 * matchers must not hold, or its `only`; or it is avoided on the base too.
 * The search picks one of these for each such rule in turn and checks every
 * pick argument by argument, backtracking when it can't hold:
 *
 *   - each named pointer, and the top-level member of each, is a node; a
 *     node's value is one of eight classes (absent, an object or an array, a
 *     string, an integer below 2^53 in magnitude, another number, true,
 *     false, null), and its matchers say which it can take: rule i's must
 *     hold there, the picked ones must not;
 *   - strings by the automata of the matchers (prefix, glob, a literal) over
 *     the strings without NUL, as prog_match reads them; a decoded string may
 *     hold NUL, which no glob matches (prog_match) and a prefix may, so those
 *     are decided apart (str_find);
 *   - integers by an interval less finitely many intervals and points;
 *   - the nesting: a node present (not absent) has every ancestor an object
 *     or an array, and a node not one has every descendant absent.
 *
 * D3: a constraining matcher never holds on an object or an array, and an
 * `only` never holds with one more top-level member, so a rule without
 * constraining arguments is decided as before (shadows() leaves these out).
 *
 * D4: a call found is written as the Warden writes its object, and decided
 * by the rules' own evaluation; only if rule i is the first to hold is the
 * answer REACHABLE. D5: past a budget, or when the call can't be written,
 * the answer is not decided, with a reason.
 */

enum { AC_ABS = 1, AC_CONT = 2, AC_STR = 4, AC_INT = 8, AC_NUM = 16, AC_TRUE = 32, AC_FALSE = 64, AC_NULL = 128 };
#define AC_SCALAR (AC_STR | AC_INT | AC_NUM | AC_TRUE | AC_FALSE | AC_NULL)
#define ARG_NODES_MAX  256
#define ARG_SEARCH_MAX (1ul << 18)    /* D5: picks tried, a rule */

struct anode {
    char ptr[VDP_ARG_PTR + 1];
    int parent;                  /* the nearest ancestor node, or -1: a top-level member */
    bool head;
    bool force_abs;              /* rule i's `only`, a top-level member it doesn't name */
    const vdp_arg_t *pos;        /* rule i's constraining matcher here */
    const vdp_arg_t *pos2;       /* v1.53 (D9): g_also's too (set only with pos; an =/in one is pos) */
    const vdp_arg_t **neg;       /* matchers picked to fail here */
    int nneg, capneg;
    int npres;                   /* > 0: present (an `only` picked to fail) */
    unsigned mask;               /* the classes it can take */
    unsigned cls;                /* the witness's */
    char *str;                   /* AC_STR: decoded bytes */
    size_t strl;
    long long iv;                /* AC_INT */
    char num[32];                /* AC_NUM: canonical */
};

struct asearch {
    const vdp_policy_t *p;
    const vdp_rule_t *ri;
    size_t i;
    bool only;                   /* rule i's `only` (D9: or g_also's) */
    size_t npos;                 /* L[0..npos) must hold: rule i's, and (D9) g_also's */
    bool any_only;               /* an earlier rule's `only`, failed by one more member */
    struct anode *nd;
    size_t nn;
    /* the base: rule i's automaton, then those to avoid, then the rules
     * whose arguments constrain (avoided only when picked) */
    struct ldfa L[RA_MAX + 1];
    struct vdp_prog *owned[RA_MAX + 1];
    size_t nl, nfixed;           /* L[0], L[1..nfixed) avoided always */
    int aidx[RA_MAX];            /* rule index of L[nfixed + k] */
    bool covers[RA_MAX];         /* its glob holds on each of rule i's bases: never avoided there */
    size_t na;
    unsigned char rep[256];
    size_t ncls;
    int K[RA_MAX];               /* rules that must fail: index into aidx */
    size_t nk;
    int R[RA_MAX];               /* picked to be avoided on the base */
    size_t nr;
    char bw[VDP_STR_MAX + 1];    /* the base found */
    size_t bwl;
    unsigned long steps;
    const char *why;
    size_t ord[ARG_NODES_MAX];   /* each node after its descendants */
    bool can_abs[ARG_NODES_MAX], can_free[ARG_NODES_MAX], kids_abs[ARG_NODES_MAX], kids_free[ARG_NODES_MAX];
};

/* a canonical literal's class (an int's value in *iv) */
static unsigned lit_class(const char *v, long long *iv) {
    if (v[0] == '"') return AC_STR;
    if (!strcmp(v, "true")) return AC_TRUE;
    if (!strcmp(v, "false")) return AC_FALSE;
    if (!strcmp(v, "null")) return AC_NULL;
    if (canon_int(v, (int)strlen(v), iv)) return AC_INT;
    return AC_NUM;
}

static bool arg_has_lit(const vdp_arg_t *g, const char *v) {
    if (g->op != VDP_ARG_EQ && g->op != VDP_ARG_IN) return false;
    for (int k = 0; k < g->nval; k++) if (!strcmp(g->val[k], v)) return true;
    return false;
}

static bool neg_has_lit(const struct anode *n, const char *v) {
    for (int k = 0; k < n->nneg; k++) if (arg_has_lit(n->neg[k], v)) return true;
    return false;
}

/* D9: does positive matcher g (NULL: none) hold on literal v, or on decoded
 * string d? */
static bool lit_holds(const vdp_arg_t *g, const char *v) {
    if (!g) return true;
    struct aseg *sg = malloc(sizeof *sg);
    if (!sg) return false;
    sg->state = 2;
    snprintf(sg->val, sizeof sg->val, "%s", v);
    sg->vl = (int)strlen(sg->val);
    bool r = arg_matches(g, sg);
    free(sg);
    return r;
}
static bool dstr_holds(const vdp_arg_t *g, const char *d, size_t dl) {
    if (!g) return true;
    if (g->op == VDP_ARG_PREFIX) {
        size_t pl = strlen(g->val[0]);
        return dl >= pl && !memcmp(d, g->val[0], pl);
    }
    if (g->op == VDP_ARG_GLOB) return g->prog && prog_match(g->prog, d, dl);
    if (g->op == VDP_ARG_EQ || g->op == VDP_ARG_IN) {
        for (int q = 0; q < g->nval; q++) {
            if (g->val[q][0] != '"') continue;
            char e[VDP_STR_MAX + 1];
            int el = json_str_decode(g->val[q], strlen(g->val[q]), e, sizeof e);
            if (el >= 0 && (size_t)el == dl && !memcmp(e, d, dl)) return true;
        }
    }
    return false;
}

static bool int_excluded(const struct anode *n, long long x) {
    char v[32];
    snprintf(v, sizeof v, "%lld", x);
    for (int k = 0; k < n->nneg; k++) {
        const vdp_arg_t *g = n->neg[k];
        if (g->op == VDP_ARG_RANGE && x >= g->lo && x <= g->hi) return true;
        if (arg_has_lit(g, v)) return true;
    }
    return false;
}

static unsigned long long llabs_u(long long x) { return x < 0 ? (unsigned long long)(-(x + 1)) + 1 : (unsigned long long)x; }

/* an integer the node can hold (the smallest in magnitude found), or false */
static bool int_find(const struct anode *n, long long *out) {
    const vdp_arg_t *ps = n->pos, *p2 = n->pos2;
    bool have = false;
    long long best = 0;
#define TRY(c) do { long long c_ = (c); \
        if (!int_excluded(n, c_) && (!have || llabs_u(c_) < llabs_u(best))) { best = c_; have = true; } } while (0)
    if (ps && (ps->op == VDP_ARG_EQ || ps->op == VDP_ARG_IN)) {
        for (int k = 0; k < ps->nval; k++) {
            long long x;
            if (lit_class(ps->val[k], &x) == AC_INT && lit_holds(p2, ps->val[k])) TRY(x);
        }
    } else if ((!ps || ps->op == VDP_ARG_RANGE) && (!p2 || p2->op == VDP_ARG_RANGE)) {
        long long lo = ps ? ps->lo : -VDP_ARG_INT_MAX, hi = ps ? ps->hi : VDP_ARG_INT_MAX;
        if (p2) { if (p2->lo > lo) lo = p2->lo; if (p2->hi < hi) hi = p2->hi; }
        if (lo > hi) { *out = 0; return false; }
        /* the least value of each maximal run [lo, hi] less the excluded
         * intervals is lo or one past an excluded one's end */
#define IN(c) ((c) >= lo && (c) <= hi)
        if (IN(0)) TRY(0);
        TRY(lo);
        if (IN(1)) TRY(1);
        if (IN(-1)) TRY(-1);
        for (int k = 0; k < n->nneg; k++) {
            const vdp_arg_t *g = n->neg[k];
            if (g->op == VDP_ARG_RANGE) {
                if (IN(g->hi + 1)) TRY(g->hi + 1);
                if (IN(g->lo - 1)) TRY(g->lo - 1);
            } else if (g->op == VDP_ARG_EQ || g->op == VDP_ARG_IN) {
                for (int q = 0; q < g->nval; q++) {
                    long long x;
                    if (lit_class(g->val[q], &x) != AC_INT) continue;
                    if (IN(x + 1)) TRY(x + 1);
                    if (IN(x - 1)) TRY(x - 1);
                }
            }
        }
#undef IN
    }
#undef TRY
    *out = best;
    return have;
}

/* a program: a literal's bytes, then any bytes if tail (searched over the
 * strings without NUL, as every program here) */
static struct vdp_prog *prog_bytes(const char *c, size_t len, bool tail) {
    struct pbuild b;
    if (!prog_new(&b)) return NULL;
    int rc = 0;
    for (size_t k = 0; k < len && !rc; k++) {
        bset_t one = bs_one((unsigned char)c[k]);
        rc |= pb_tok(&b, T_ONE, &one);
    }
    bset_t all = { { ~0ull, ~0ull, ~0ull, ~0ull } };
    if (tail && !rc) rc |= pb_tok(&b, T_STAR, &all);
    if (rc) { prog_free(b.p); return NULL; }
    return prog_done(&b);
}

/* byte classes over 1..255, as prog_step reads each byte (its bm rows, and
 * '/' for SEGS); byte 0 is in none, and never a representative */
static void classes_all(struct vdp_prog *const *pg, size_t m, unsigned char *cls, size_t *ncls,
                        unsigned char *rep) {
    memset(cls, 0, 256);
    *ncls = 1;
    bool in[256];
    for (unsigned b = 0; b < 256; b++) in[b] = b == '/';
    for (size_t pass = 0;; pass++) {
        /* refine by in[] */
        int map[256][2];
        for (size_t k = 0; k < *ncls; k++) map[k][0] = map[k][1] = -1;
        size_t nn = 0;
        unsigned char out[256];
        out[0] = 0;
        for (unsigned b = 1; b < 256; b++) {
            int *slot = &map[cls[b]][in[b]];
            if (*slot < 0) *slot = (int)nn++;
            out[b] = (unsigned char)*slot;
        }
        memcpy(cls + 1, out + 1, 255);
        *ncls = nn;
        /* the next set: pass - 1 counts the tokens of every program */
        size_t t = pass;
        const struct vdp_prog *pp = NULL;
        size_t tk = 0;
        for (size_t q = 0; q < m; q++) {
            if (t < pg[q]->ntok) { pp = pg[q]; tk = t; break; }
            t -= pg[q]->ntok;
        }
        if (!pp) break;
        for (unsigned b = 0; b < 256; b++)
            in[b] = (pp->bm[(size_t)b * pp->w1 + (tk >> 6)] >> (tk & 63)) & 1;
    }
    /* readable representatives: a-z, digits, other printable ASCII, the
     * other ASCII bytes, then the rest */
    bool have[256] = { false };
    static const unsigned char ord[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (const unsigned char *o = ord; *o; o++) if (!have[cls[*o]]) { have[cls[*o]] = true; rep[cls[*o]] = *o; }
    for (unsigned b = 0x21; b < 0x7f; b++) if (!have[cls[b]]) { have[cls[b]] = true; rep[cls[b]] = (unsigned char)b; }
    for (unsigned b = 1; b < 0x80; b++) if (!have[cls[b]]) { have[cls[b]] = true; rep[cls[b]] = (unsigned char)b; }
    for (unsigned b = 0x80; b < 256; b++) if (!have[cls[b]]) { have[cls[b]] = true; rep[cls[b]] = (unsigned char)b; }
}

/* is decoded string d excluded by a matcher picked to fail? */
static bool str_excluded(const struct anode *n, const char *d, size_t dl) {
    for (int k = 0; k < n->nneg; k++) {
        const vdp_arg_t *g = n->neg[k];
        if (g->op == VDP_ARG_PREFIX) {
            size_t pl = strlen(g->val[0]);
            if (dl >= pl && !memcmp(d, g->val[0], pl)) return true;
        } else if (g->op == VDP_ARG_GLOB) {
            if (g->prog && prog_match(g->prog, d, dl)) return true;
        } else if (g->op == VDP_ARG_EQ || g->op == VDP_ARG_IN) {
            for (int q = 0; q < g->nval; q++) {
                if (g->val[q][0] != '"') continue;
                char e[VDP_STR_MAX + 1];
                int el = json_str_decode(g->val[q], strlen(g->val[q]), e, sizeof e);
                if (el >= 0 && (size_t)el == dl && !memcmp(e, d, dl)) return true;
            }
        }
    }
    return false;
}

static void node_str_set(struct anode *n, const char *d, size_t dl) {
    char *s = realloc(n->str, dl + 1);
    if (!s) return;
    memcpy(s, d, dl);
    s[dl] = '\0';
    n->str = s;
    n->strl = dl;
}

/* AC_STR: 1 (a string, kept), 0 (none), -1 (budget or memory) */
static int str_find(struct anode *n) {
    const vdp_arg_t *ps = n->pos, *p2 = n->pos2;
    if (ps && (ps->op == VDP_ARG_EQ || ps->op == VDP_ARG_IN)) {
        for (int k = 0; k < ps->nval; k++) {
            if (ps->val[k][0] != '"') continue;
            char d[VDP_STR_MAX + 1];
            int dl = json_str_decode(ps->val[k], strlen(ps->val[k]), d, sizeof d);
            if (dl >= 0 && !str_excluded(n, d, (size_t)dl) && dstr_holds(p2, d, (size_t)dl)) {
                node_str_set(n, d, (size_t)dl);
                return 1;
            }
        }
        return 0;
    }
    if (ps && ps->op != VDP_ARG_PREFIX && ps->op != VDP_ARG_GLOB) return 0;
    if (ps && ps->op == VDP_ARG_GLOB && !ps->prog) return 0;
    if (p2 && p2->op != VDP_ARG_PREFIX && p2->op != VDP_ARG_GLOB) return 0;
    if (p2 && p2->op == VDP_ARG_GLOB && !p2->prog) return 0;
    size_t npos = p2 ? 2 : 1;
    size_t cap = 3 + (size_t)n->nneg * VDP_ARG_NIN;
    struct vdp_prog **own = calloc(cap, sizeof *own), **pg = calloc(cap, sizeof *pg);
    struct ldfa *L = calloc(cap, sizeof *L);
    struct ldfa **comp = calloc(cap, sizeof *comp);
    size_t m = 0, no = 0, nld = 0;
    int res = -1;
    if (!own || !pg || !L || !comp) goto out;
    if (ps && ps->op == VDP_ARG_GLOB) pg[m++] = ps->prog;
    else {
        const char *c = ps ? ps->val[0] : "";
        if (!(own[no++] = pg[m++] = prog_bytes(c, strlen(c), true))) goto out;
    }
    if (p2 && p2->op == VDP_ARG_GLOB) pg[m++] = p2->prog;
    else if (p2 && !(own[no++] = pg[m++] = prog_bytes(p2->val[0], strlen(p2->val[0]), true))) goto out;
    for (int k = 0; k < n->nneg; k++) {
        const vdp_arg_t *g = n->neg[k];
        if (g->op == VDP_ARG_GLOB) { if (g->prog) pg[m++] = g->prog; }
        else if (g->op == VDP_ARG_PREFIX) {
            if (!(own[no++] = pg[m++] = prog_bytes(g->val[0], strlen(g->val[0]), true))) goto out;
        } else if (g->op == VDP_ARG_EQ || g->op == VDP_ARG_IN) {
            for (int q = 0; q < g->nval; q++) {
                if (g->val[q][0] != '"') continue;
                char e[VDP_STR_MAX + 1];
                int el = json_str_decode(g->val[q], strlen(g->val[q]), e, sizeof e);
                if (el < 0) continue;
                if (!(own[no++] = pg[m++] = prog_bytes(e, (size_t)el, false))) goto out;
            }
        }
    }
    unsigned char cls[256], rep[256];
    size_t ncls;
    classes_all(pg, m, cls, &ncls, rep);
    for (; nld < m; nld++) {
        if (ld_init(&L[nld], pg[nld], ncls) < 0) { nld++; goto free_ld; }
        comp[nld] = &L[nld];
    }
    {
        char wb[VDP_STR_MAX + 1];
        size_t wl = 0;
        /* a lone program: prod_search's shortcut reads bytes 1..255, so a
         * program over byte 0 is searched with an empty one beside it */
        struct vdp_prog *none = NULL;
        struct ldfa LN;
        bool ln = false;
        if (m == 1) {
            struct pbuild b;
            bset_t empty = { { 0, 0, 0, 0 } };
            if (!prog_new(&b) || pb_tok(&b, T_ONE, &empty) < 0) { prog_free(b.p); goto free_ld; }
            if (!(none = prog_done(&b))) goto free_ld;
            if (ld_init(&LN, none, ncls) < 0) { ld_free(&LN); prog_free(none); goto free_ld; }
            ln = true;
            comp[1] = &LN;
        }
        int r = prod_search_n(comp, m == 1 ? 2 : m, npos, rep, ncls, wb, sizeof wb, &wl);
        if (ln) { ld_free(&LN); prog_free(none); }
        if (r == 1) { node_str_set(n, wb, wl); res = 1; goto free_ld; }
        res = r;
        /* a string with NUL: no glob holds on it, and a prefix (which holds
         * no NUL) only if it starts the string. So with rule i's prefix P (or
         * none: P empty), P and then NULs holds unless a prefix picked to
         * fail starts P; the NULs' count avoids the literals. */
        if ((ps && ps->op == VDP_ARG_GLOB) || (p2 && p2->op == VDP_ARG_GLOB)) goto free_ld;
        const char *P = ps ? ps->val[0] : "";
        size_t pl = strlen(P);
        if (p2) {                           /* D9: both prefixes: the longer, if the shorter starts it */
            const char *Q = p2->val[0];
            size_t ql = strlen(Q);
            if (ql > pl) { const char *t = P; P = Q; Q = t; size_t tl = pl; pl = ql; ql = tl; }
            if (memcmp(P, Q, ql)) goto free_ld;
        }
        for (int k = 0; k < n->nneg; k++) {
            const vdp_arg_t *g = n->neg[k];
            if (g->op == VDP_ARG_PREFIX && strlen(g->val[0]) <= pl && !memcmp(P, g->val[0], strlen(g->val[0])))
                goto free_ld;
        }
        for (size_t z = 1; pl + z <= VDP_ARG_VAL; z++) {
            memcpy(wb, P, pl);
            memset(wb + pl, 0, z);
            if (!str_excluded(n, wb, pl + z)) { node_str_set(n, wb, pl + z); res = 1; break; }
        }
    }
free_ld:
out:
    for (size_t k = 0; k < nld; k++) ld_free(&L[k]);
    for (size_t k = 0; k < no; k++) prog_free(own[k]);
    free(own); free(pg); free(L); free(comp);
    return res;
}

/* the classes node n can take: rule i's matcher holds, each picked one
 * doesn't. 0, or -1 (budget) */
static int anode_eval(struct anode *n) {
    unsigned m = 0;
    const vdp_arg_t *ps = n->pos, *p2 = n->pos2;
    bool negabs = false;
    for (int k = 0; k < n->nneg; k++) if (n->neg[k]->op == VDP_ARG_ABSENT) negabs = true;
    if ((!ps || ps->op == VDP_ARG_ABSENT) && (!p2 || p2->op == VDP_ARG_ABSENT) && !negabs && !n->npres) m |= AC_ABS;
    if (n->force_abs || (ps && ps->op == VDP_ARG_ABSENT) || (p2 && p2->op == VDP_ARG_ABSENT)) { n->mask = m; return 0; }
    if (!ps) m |= AC_CONT;
    static const char *const kw[3] = { "true", "false", "null" };
    static const unsigned kc[3] = { AC_TRUE, AC_FALSE, AC_NULL };
    for (int t = 0; t < 3; t++)
        if ((!ps || arg_has_lit(ps, kw[t])) && (!p2 || arg_has_lit(p2, kw[t])) && !neg_has_lit(n, kw[t])) m |= kc[t];
    if (!ps) {
        for (int k = 0; k < 4096; k++) {
            snprintf(n->num, sizeof n->num, "%d.5", k);
            if (!neg_has_lit(n, n->num)) { m |= AC_NUM; break; }
        }
    } else if (ps->op == VDP_ARG_EQ || ps->op == VDP_ARG_IN) {
        for (int k = 0; k < ps->nval; k++) {
            long long x;
            if (lit_class(ps->val[k], &x) == AC_NUM && !neg_has_lit(n, ps->val[k]) && (!p2 || arg_has_lit(p2, ps->val[k]))) {
                snprintf(n->num, sizeof n->num, "%s", ps->val[k]);
                m |= AC_NUM;
                break;
            }
        }
    }
    if (int_find(n, &n->iv)) m |= AC_INT;
    int r = str_find(n);
    if (r < 0) return -1;
    if (r == 1) m |= AC_STR;
    n->mask = m;
    return 0;
}

/* the nesting, bottom up (S->ord lists each node after its descendants):
 * can_abs[k], the node and everything under it absent; can_free[k], some
 * value of the node with everything under it consistent; kids_abs[k] */
static bool a_feasible(struct asearch *S) {
    for (size_t k = 0; k < S->nn; k++) { S->can_abs[k] = S->kids_abs[k] = true; S->kids_free[k] = true; }
    for (size_t q = 0; q < S->nn; q++) {
        size_t k = S->ord[q];
        unsigned m = S->nd[k].mask;
        S->can_abs[k] = (m & AC_ABS) && S->kids_abs[k];
        S->can_free[k] = S->can_abs[k] || ((m & AC_SCALAR) && S->kids_abs[k]) || ((m & AC_CONT) && S->kids_free[k]);
        int par = S->nd[k].parent;
        if (par >= 0) {
            if (!S->can_abs[k]) S->kids_abs[par] = false;
            if (!S->can_free[k]) S->kids_free[par] = false;
        } else if (!S->can_free[k]) return false;
    }
    return true;
}

/* top down (S->ord reversed), after a_feasible */
static void a_choose(struct asearch *S) {
    for (size_t q = S->nn; q-- > 0;) {
        size_t k = S->ord[q];
        struct anode *n = &S->nd[k];
        bool may = n->parent < 0 || S->nd[n->parent].cls == AC_CONT;
        if (!may || S->can_abs[k]) n->cls = AC_ABS;
        else if ((n->mask & AC_SCALAR) && S->kids_abs[k]) {
            static const unsigned ord[] = { AC_STR, AC_INT, AC_TRUE, AC_FALSE, AC_NULL, AC_NUM };
            for (size_t x = 0; x < sizeof ord / sizeof *ord; x++) if (n->mask & ord[x]) { n->cls = ord[x]; break; }
        } else n->cls = AC_CONT;
    }
}

static int a_node(const struct asearch *S, const char *ptr) {
    for (size_t k = 0; k < S->nn; k++) if (!strcmp(S->nd[k].ptr, ptr)) return (int)k;
    return -1;
}

/* is q a proper ancestor of r (r = q "/" ...)? */
static bool ptr_above(const char *q, const char *r) {
    size_t ql = strlen(q);
    return strlen(r) > ql && !memcmp(q, r, ql) && r[ql] == '/';
}

static int a_add(struct asearch *S, const char *ptr) {
    int k = a_node(S, ptr);
    if (k >= 0) return k;
    if (S->nn >= ARG_NODES_MAX) return -1;
    struct anode *n = &S->nd[S->nn];
    memset(n, 0, sizeof *n);
    snprintf(n->ptr, sizeof n->ptr, "%s", ptr);
    n->parent = -1;
    return (int)S->nn++;
}

/* rule a's pointers and their top-level members, as nodes */
static int a_add_rule(struct asearch *S, const vdp_args_t *A) {
    for (int kk = 0; kk < 2 * A->n; kk++) {
        const int k = kk / 2;                     /* v1.54: a comparison's second pointer, too */
        if (kk % 2 && A->a[k].op != VDP_ARG_CMP) continue;
        const char *q = kk % 2 ? A->a[k].ptr2 : A->a[k].ptr;
        char h[VDP_ARG_PTR + 1];
        size_t hl = ptr_head(q);
        memcpy(h, q, hl);
        h[hl] = '\0';
        int x = a_add(S, h);
        if (x < 0 || a_add(S, q) < 0) return -1;
        S->nd[x].head = true;
    }
    return 0;
}

static bool has_head(const vdp_args_t *A, const char *h) {
    size_t hl = strlen(h);
    for (int k = 0; k < A->n; k++) {
        if (ptr_head(A->a[k].ptr) == hl && !memcmp(A->a[k].ptr, h, hl)) return true;
        if (A->a[k].op == VDP_ARG_CMP && ptr_head(A->a[k].ptr2) == hl && !memcmp(A->a[k].ptr2, h, hl)) return true;
    }
    return false;
}

/* v1.54 (D7): a matcher the argument search decides on: not one that holds
 * on every value (drop, set, bind), nor a comparison or a time matcher,
 * which the search leaves out (rule i's own: it holds on more; an earlier
 * rule with one is not taken, reach_args) */
static bool arg_searched(vdp_arg_op_t op) { return !arg_free(op) && op != VDP_ARG_CMP && op != VDP_ARG_TIME; }
static bool args_compare(const vdp_args_t *A) { return A && (A->cmp || A->now); }
static __thread bool g_cmp_left;          /* reach_args left out an earlier rule that compares */

/* the base: rule i's automaton less those avoided always and the picked
 * ones. 1 (S->bw), 0, -1 (budget) */
static int a_base(struct asearch *S) {
    struct ldfa *comp[RA_MAX + 1];
    size_t m = 0;
    for (size_t k = 0; k < S->nfixed; k++) comp[m++] = &S->L[k];
    for (size_t k = 0; k < S->nr; k++) comp[m++] = &S->L[S->nfixed + (size_t)S->R[k]];
    return prod_search_n(comp, m, S->npos, S->rep, S->ncls, S->bw, sizeof S->bw, &S->bwl);
}

/* D4: the call found, written as the Warden writes it and decided by the
 * rules' own evaluation. 1 (REACHABLE, written to wit), -1 (not decided) */
static int a_leaf(struct asearch *S, char *wit, size_t wcap, size_t *wlen) {
    int r = a_base(S);
    if (r <= 0) { if (r < 0) S->why = "state_budget"; return -1; }
    char base[VDP_STR_MAX + 1];
    memcpy(base, S->bw, S->bwl);
    base[S->bwl] = '\0';
    if (strlen(base) != S->bwl || mcp_base_len(base, S->bwl) != S->bwl) { S->why = "mcp_object"; return -1; }
    for (size_t k = 0; k < S->nn; k++) if (anode_eval(&S->nd[k]) < 0) { S->why = "state_budget"; return -1; }
    if (!a_feasible(S)) { S->why = "witness_check"; return -1; }
    a_choose(S);

    const char *ptrs[2 * VDP_MAX_RULES];
    char (*implied)[VDP_ARG_PTR + 1] = malloc(64 * sizeof *implied);
    vdp_mcp_seg_t *seg = malloc(2 * VDP_MAX_RULES * sizeof *seg);
    char (*vals)[VDP_STR_MAX + 1] = NULL;
    char *obj = malloc(VDP_STR_MAX + 1);
    int res = -1;
    S->why = "object_length";
    if (!implied || !seg || !obj) goto out;
    bool needed = false;
    int np = vdp_mcp_pointers(S->p, S->ri->subj, base, ptrs, 2 * VDP_MAX_RULES, implied, 64, &needed);
    if (np < 0 || !(vals = malloc(((size_t)np + 1) * sizeof *vals))) goto out;
    unsigned extra = !S->only && S->any_only;
    for (size_t k = 0; k < S->nn; k++) {
        const struct anode *n = &S->nd[k];
        if (!n->head || n->cls == AC_ABS) continue;
        bool in = false;
        for (int q = 0; q < np && !in; q++) in = !strcmp(ptrs[q], n->ptr);
        if (!in) extra++;
    }
    for (int q = 0; q < np; q++) {
        seg[q].ptr = ptrs[q];
        seg[q].val = NULL;
        int x = a_node(S, ptrs[q]);
        unsigned c = AC_ABS;
        if (x >= 0) c = S->nd[x].cls;
        else
            for (size_t k = 0; k < S->nn && c == AC_ABS; k++)
                if (S->nd[k].cls != AC_ABS && ptr_above(ptrs[q], S->nd[k].ptr)) c = AC_CONT;
        seg[q].state = c == AC_ABS ? 0 : c == AC_CONT ? 1 : 2;
        if (seg[q].state != 2) continue;
        const struct anode *n = &S->nd[x];
        char *v = vals[q];
        if (c == AC_STR) {
            if (vdp_mcp_json_str(n->str, n->strl, v, VDP_STR_MAX + 1) < 0) { S->why = "argument_alphabet"; goto out; }
        } else if (c == AC_INT) snprintf(v, VDP_STR_MAX + 1, "%lld", n->iv);
        else if (c == AC_NUM) snprintf(v, VDP_STR_MAX + 1, "%s", n->num);
        else snprintf(v, VDP_STR_MAX + 1, "%s", c == AC_TRUE ? "true" : c == AC_FALSE ? "false" : "null");
        seg[q].val = v;
    }
    int ol = vdp_mcp_args_object(base, seg, (size_t)np, extra, obj, VDP_STR_MAX + 1);
    if (ol < 0) goto out;
    /* the first rule to hold, as at a call */
    S->why = "witness_check";
    for (size_t j = 0; j <= S->i; j++) {
        const vdp_rule_t *r = &S->p->rules[j];
        if (r->kind != VDP_KIND_MCP || r->subj != S->ri->subj) continue;
        if (j != S->i && !shadows_lbl(S->p, r, flt_rule(S->ri))) continue;
        if (!rule_s_holds(r, obj, (size_t)ol)) continue;
        if (j == S->i && (!g_also || rule_s_holds(g_also, obj, (size_t)ol))) {
            put_witness(wit, wcap, wlen, obj, (size_t)ol);
            res = 1;
            S->why = NULL;
        }
        break;
    }
out:
    free(implied); free(seg); free(vals); free(obj);
    return res;
}

static int a_push_neg(struct anode *n, const vdp_arg_t *g) {
    if (n->nneg == n->capneg) {
        int nc = n->capneg ? 2 * n->capneg : 8;
        const vdp_arg_t **x = realloc(n->neg, (size_t)nc * sizeof *x);
        if (!x) return -1;
        n->neg = x;
        n->capneg = nc;
    }
    n->neg[n->nneg++] = g;
    return 0;
}

/* D2: rule K[k] and those after it must each fail. 1 (REACHABLE), 0 (no
 * call down this branch), -1 (not decided: S->why) */
static int a_dfs(struct asearch *S, size_t k, char *wit, size_t wcap, size_t *wlen) {
    if (++S->steps > ARG_SEARCH_MAX) { S->why = "argument_budget"; return -1; }
    if (k == S->nk) return a_leaf(S, wit, wcap, wlen);
    int ai = S->K[k];
    const vdp_args_t *A = S->p->rules[S->aidx[ai]].args;
    /* already failed: one of its matchers is one picked to fail (the same
     * pointer, operation and values), so no pick is needed */
    for (int q = 0; q < A->n; q++) {
        const vdp_arg_t *g = &A->a[q];
        if (!arg_searched(g->op)) continue;
        const struct anode *n = &S->nd[a_node(S, g->ptr)];
        for (int x = 0; x < n->nneg; x++) {
            const vdp_arg_t *h = n->neg[x];
            if (h == g || (h->op == g->op && h->nval == g->nval && h->lo == g->lo && h->hi == g->hi &&
                           !memcmp(h->val, g->val, (size_t)g->nval * sizeof g->val[0]) &&
                           (g->op != VDP_ARG_GLOB || !strcmp(h->val[0], g->val[0]))))
                return a_dfs(S, k + 1, wit, wcap, wlen);
        }
    }
    /* one of its matchers doesn't hold */
    for (int q = 0; q < A->n; q++) {
        const vdp_arg_t *g = &A->a[q];
        if (!arg_searched(g->op)) continue;
        struct anode *n = &S->nd[a_node(S, g->ptr)];
        unsigned old = n->mask;
        if (a_push_neg(n, g) < 0) { S->why = "argument_budget"; return -1; }
        int r = anode_eval(n);
        if (r < 0) S->why = "state_budget";
        else r = a_feasible(S) ? a_dfs(S, k + 1, wit, wcap, wlen) : 0;
        n->nneg--;
        n->mask = old;
        if (r) return r;
    }
    /* its `only` doesn't hold: one more top-level member, of rule i's own
     * (with rule i's `only`; without it, every `only` fails at once) */
    if (A->only) {
        for (size_t x = 0; x < S->nn; x++) {
            struct anode *n = &S->nd[x];
            if (!n->head || n->force_abs || has_head(A, n->ptr)) continue;
            unsigned old = n->mask;
            n->npres++;
            int r = anode_eval(n);
            if (r < 0) S->why = "state_budget";
            else r = a_feasible(S) ? a_dfs(S, k + 1, wit, wcap, wlen) : 0;
            n->npres--;
            n->mask = old;
            if (r) return r;
        }
    }
    /* its glob doesn't hold on the base */
    if (S->covers[ai]) return 0;
    S->R[S->nr++] = ai;
    int r = a_base(S);
    if (r < 0) S->why = "state_budget";
    else if (r == 1) r = a_dfs(S, k + 1, wit, wcap, wlen);
    S->nr--;
    return r;
}

static vdp_reach_t reach_args(const vdp_policy_t *p, size_t i, char *wit, size_t wcap, size_t *wlen) {
    const vdp_rule_t *ri = &p->rules[i];
    struct asearch *S = calloc(1, sizeof *S);
    if (!S) { g_reach_why = "arguments"; return VDP_REACH_UNKNOWN; }
    vdp_reach_t res = VDP_REACH_UNKNOWN;
    const vdp_rule_t *ra = g_also;         /* D9: a second rule that must hold */
    S->p = p;
    S->ri = ri;
    S->i = i;
    S->only = (ri->args && ri->args->only) || (ra && ra->args && ra->args->only);
    S->npos = ra ? 2 : 1;
    S->why = "argument_budget";
    g_work = 0;
    S->nd = calloc(ARG_NODES_MAX, sizeof *S->nd);
    if (!S->nd) goto out;

    /* the base's automata: rule i's, then each earlier rule of its kind and
     * subject that takes part (labels, v1.46) and whose glob meets rule i's */
    const vdp_rule_t *cr[RA_MAX + 1];
    int cidx[RA_MAX + 1];
    bool cmpk[RA_MAX + 1] = { false };
    size_t nc = 0;
    cr[nc] = ri;
    cidx[nc++] = (int)i;
    if (ra) {
        if (ra->kind != VDP_KIND_MCP || ra->b.mask || ra->b.neg) { S->why = "arguments"; goto out; }
        cr[nc] = ra;
        cidx[nc++] = (int)(ra - p->rules);
    }
    for (size_t j = 0; j < i; j++) {
        const vdp_rule_t *r = &p->rules[j];
        if (r->kind != VDP_KIND_MCP || r->subj != ri->subj || !shadows_lbl(p, r, flt_rule(ri))) continue;
        if (r->b.mask || r->b.neg) { S->why = "arguments"; goto out; }
        cmpk[nc] = args_compare(r->args);   /* v1.54 (D7): left out below, if its glob meets rule i's */
        cr[nc] = r;
        cidx[nc++] = (int)j;
    }
    if (ri->b.mask || ri->b.neg) { S->why = "arguments"; goto out; }
    const struct vdp_prog *pg[RA_MAX + 1];
    for (size_t k = 0; k < nc; k++) {
        const vdp_str_atom_t *a = &cr[k]->s;
        pg[k] = a->op == VDP_STR_GLOB ? a->prog : (S->owned[k] = prog_from_atom(a->op, a->c, a->len));
        if (!pg[k]) goto out;
    }
    unsigned char cls[256] = { 0 };
    size_t ncls = 1;
    bset_t slash = bs_one('/');
    refine(cls, &ncls, &slash);
    for (size_t k = 0; k < nc; k++)
        for (size_t s = 0; s < pg[k]->nsets; s++) refine(cls, &ncls, &pg[k]->sets[s]);
    bool have[256] = { false };
    for (unsigned b = 'a'; b <= 'z'; b++) if (!have[cls[b]]) { have[cls[b]] = true; S->rep[cls[b]] = (unsigned char)b; }
    for (unsigned b = 1; b < 256; b++) if (!have[cls[b]]) { have[cls[b]] = true; S->rep[cls[b]] = (unsigned char)b; }
    S->ncls = ncls;
    /* L[0] rule i; then those avoided always; then those whose arguments
     * constrain. A rule whose glob never meets rule i's is left out. */
    struct ldfa Lc[RA_MAX + 1];
    size_t nlc = 0;
    for (; nlc < nc; nlc++) if (ld_init(&Lc[nlc], pg[nlc], ncls) < 0) { nlc++; S->why = "state_budget"; goto free_lc; }
    {
        size_t order[RA_MAX + 1], no = 0;
        for (size_t k = 0; k < S->npos; k++) order[no++] = k;
        for (int pass = 0; pass < 2; pass++)
            for (size_t k = S->npos; k < nc; k++) {
                if (cmpk[k]) {
                    /* v1.54 (D7): an earlier rule that compares can't be
                     * assumed to hold or to fail, so it is left out of the
                     * search, and the answer is not decided, if its glob
                     * meets rule i's (or that is past the budget) */
                    struct ldfa *two[2] = { &Lc[0], &Lc[k] };
                    if (pass == 0 && prod_search(two, 2, true, S->rep, ncls, NULL, 0, NULL) != 0) g_cmp_left = true;
                    continue;
                }
                bool cons = cr[k]->args && cr[k]->args->constrains;
                if (cons != (pass == 1)) continue;
                struct ldfa *two[2] = { &Lc[0], &Lc[k] };
                int r = prod_search(two, 2, true, S->rep, ncls, NULL, 0, NULL);
                if (r == 0) continue;            /* budget: kept (conservative) */
                order[no++] = k;
            }
        for (size_t q = 0; q < no; q++) {
            S->L[q] = Lc[order[q]];
            memset(&Lc[order[q]], 0, sizeof Lc[order[q]]);
            bool cons = q >= S->npos && cr[order[q]]->args && cr[order[q]]->args->constrains;
            if (!cons) S->nfixed = q + 1;
            else S->aidx[S->na++] = cidx[order[q]];
        }
        S->nl = no;
    }
free_lc:
    for (size_t k = 0; k < nlc; k++) if (Lc[k].st) ld_free(&Lc[k]);
    if (!S->nl) goto out;

    /* the base alone: every earlier rule whose arguments don't constrain
     * decides each of rule i's bases, so rule i can never fire */
    {
        int r = a_base(S);
        if (r == 0) { res = VDP_DEAD; goto out; }
        if (r < 0) { S->why = "state_budget"; goto out; }
    }

    /* a rule whose glob holds on every base of rule i's can't be avoided
     * there: L_i less L_j is empty */
    for (size_t k = 0; k < S->na; k++) {
        struct ldfa *cm[3] = { &S->L[0], &S->L[1], &S->L[S->nfixed + k] };
        if (S->npos == 1) cm[1] = cm[2];
        int r = prod_search_n(cm, S->npos + 1, S->npos, S->rep, S->ncls, NULL, 0, NULL);
        S->covers[k] = r == 0;
    }

    /* the nodes: rule i's pointers, those of each rule that must fail, and
     * the top-level member of each */
    if (ri->args && a_add_rule(S, ri->args) < 0) goto out;
    if (ra && ra->args && a_add_rule(S, ra->args) < 0) goto out;
    for (size_t k = 0; k < S->na; k++) {
        const vdp_args_t *A = p->rules[S->aidx[k]].args;
        if (A->only && !S->only) { S->any_only = true; continue; }   /* one more member fails it */
        if (a_add_rule(S, A) < 0) goto out;
        S->K[S->nk++] = (int)k;
    }
    for (size_t k = 0; k < S->nn; k++) {
        struct anode *n = &S->nd[k];
        size_t best = 0;
        for (size_t q = 0; q < S->nn; q++)
            if (q != k && ptr_above(S->nd[q].ptr, n->ptr) && strlen(S->nd[q].ptr) > best) {
                best = strlen(S->nd[q].ptr);
                n->parent = (int)q;
            }
        if (n->head && ((ri->args && ri->args->only && !has_head(ri->args, n->ptr)) ||
                        (ra && ra->args && ra->args->only && !has_head(ra->args, n->ptr))))
            n->force_abs = true;
    }
    /* deeper pointers first: a descendant's pointer is longer */
    for (size_t k = 0; k < S->nn; k++) S->ord[k] = k;
    for (size_t a = 1; a < S->nn; a++)
        for (size_t b = a; b > 0 && strlen(S->nd[S->ord[b - 1]].ptr) < strlen(S->nd[S->ord[b]].ptr); b--) {
            size_t t = S->ord[b]; S->ord[b] = S->ord[b - 1]; S->ord[b - 1] = t;
        }
    for (int q = 0; ri->args && q < ri->args->n; q++) {
        const vdp_arg_t *g = &ri->args->a[q];
        if (arg_searched(g->op)) S->nd[a_node(S, g->ptr)].pos = g;
    }
    for (int q = 0; ra && ra->args && q < ra->args->n; q++) {
        const vdp_arg_t *g = &ra->args->a[q];
        if (!arg_searched(g->op)) continue;
        struct anode *n = &S->nd[a_node(S, g->ptr)];
        if (!n->pos) n->pos = g;
        else {
            n->pos2 = g;
            bool l1 = n->pos->op == VDP_ARG_EQ || n->pos->op == VDP_ARG_IN;
            bool l2 = g->op == VDP_ARG_EQ || g->op == VDP_ARG_IN;
            if (l2 && !l1) { n->pos2 = n->pos; n->pos = g; }
        }
    }
    for (size_t k = 0; k < S->nn; k++)
        if (anode_eval(&S->nd[k]) < 0) { S->why = "state_budget"; goto out; }
    if (!a_feasible(S)) { res = VDP_DEAD; goto out; }      /* rule i's own matchers can't hold together */

    {
        int r = a_dfs(S, 0, wit, wcap, wlen);
        if (r == 1) res = VDP_REACHABLE;
        else if (r == 0) res = VDP_DEAD;
    }
out:
    if (res == VDP_REACH_UNKNOWN) g_reach_why = S->why ? S->why : "argument_budget";
    for (size_t k = 0; k < S->nl; k++) ld_free(&S->L[k]);
    for (size_t k = 0; k < RA_MAX + 1; k++) prog_free(S->owned[k]);
    if (S->nd) for (size_t k = 0; k < ARG_NODES_MAX; k++) { free(S->nd[k].neg); free(S->nd[k].str); }
    free(S->nd);
    free(S);
    return res;
}

vdp_reach_t vdp_rule_reachable_witness(const vdp_policy_t *p, size_t i,
                                       char *wit, size_t wcap, size_t *wlen,
                                       uint32_t *wflags) {
    g_reach_why = "";
    if (wlen) *wlen = 0;
    if (wit && wcap) wit[0] = '\0';
    if (i >= p->n) return VDP_REACH_UNKNOWN;
    /* v1.52 (D2): a rule whose arguments constrain is decided on calls, a
     * base and an arguments object (until 1.52: not decided, "arguments") */
    if (p->rules[i].args && p->rules[i].args->constrains) {
        if (wflags) *wflags = 0;
        if (p->rules[i].kind != VDP_KIND_MCP) { g_reach_why = "arguments"; return VDP_REACH_UNKNOWN; }
        g_cmp_left = false;
        vdp_reach_t rr = reach_args(p, i, wit, wcap, wlen);
        /* v1.54 (D7): searched without its comparisons and time matchers, and
         * without earlier rules that have them: DEAD stands (it held on more,
         * and they on none); anything else is not decided */
        const vdp_args_t *A = p->rules[i].args;
        if (rr != VDP_DEAD && (args_compare(A) || g_cmp_left)) {
            rr = VDP_REACH_UNKNOWN;
            g_reach_why = A->now ? "compares_time" : A->cmp ? "compares_arguments" : "earlier_compares";
            if (wlen) *wlen = 0;
            if (wit && wcap) wit[0] = '\0';
        }
        g_cmp_left = false;
        return rr;
    }
    vdp_kind_t kind = p->rules[i].kind;
    bool automaton = false;
    if (kind != VDP_KIND_HOST) {
        automaton = vdp_reach_force_automaton;
        for (size_t j = 0; j <= i && !automaton; j++) {
            const vdp_rule_t *r = &p->rules[j];
            if (r->kind == kind && r->subj == p->rules[i].subj && (r->s.op == VDP_STR_SUFFIX || r->s.op == VDP_STR_CONTAINS ||
                                    r->s.op == VDP_STR_GLOB))
                automaton = true;
        }
    }
    if (kind != VDP_KIND_MCP)
        return automaton ? reach_automaton(p, i, wit, wcap, wlen, wflags)
                         : reach_trie(p, i, wit, wcap, wlen, wflags);
    /* v1.48 step 1 (D8): an mcp rule decides on its object's base, the bytes
     * before a third '#'. A witness with a third '#' is no object a call
     * makes, and its base may not be one of the rule's: not decided here. */
    static __thread char own[VDP_STR_MAX + 1];
    size_t ol = 0;
    char *w = wit ? wit : own;
    size_t wc = wit ? wcap : sizeof own;
    size_t *wl = wlen ? wlen : &ol;
    vdp_reach_t rr = automaton ? reach_automaton(p, i, w, wc, wl, wflags) : reach_trie(p, i, w, wc, wl, wflags);
    if (rr == VDP_REACHABLE && mcp_base_len(w, *wl) != *wl) {
        g_reach_why = "mcp_object";
        *wl = 0;
        if (wc) w[0] = '\0';
        return VDP_REACH_UNKNOWN;
    }
    return rr;
}

vdp_reach_t vdp_rule_reachable(const vdp_policy_t *p, size_t i) {
    return vdp_rule_reachable_witness(p, i, NULL, 0, NULL, NULL);
}

/* v1.53 (D9): is there an action on which rule j is the first to hold (of
 * the rules that take part whenever rule i does) and rule i holds too? */
static vdp_reach_t first_with(const vdp_policy_t *p, size_t j, size_t i) {
    const vdp_rule_t *ri = &p->rules[i];
    vdp_reach_t rr;
    g_also = ri;
    g_also_var = 0;
    if (ri->args && ri->args->constrains) {
        /* decided on calls, as rule i's own query (D2 of v1.52) */
        rr = reach_args(p, j, NULL, 0, NULL);
    } else {
        vdp_kind_t kind = ri->kind;
        bool automaton = false;
        if (kind != VDP_KIND_HOST) {
            automaton = vdp_reach_force_automaton;
            for (size_t k = 0; k <= i && !automaton; k++) {
                const vdp_rule_t *r = &p->rules[k];
                if (r->kind == kind && r->subj == ri->subj &&
                    (r->s.op == VDP_STR_SUFFIX || r->s.op == VDP_STR_CONTAINS || r->s.op == VDP_STR_GLOB))
                    automaton = true;
            }
        }
        char w[VDP_STR_MAX + 1];
        size_t wl = 0;
        uint32_t f = 0;
        rr = automaton ? reach_automaton(p, j, w, sizeof w, &wl, &f) : reach_trie(p, j, w, sizeof w, &wl, &f);
        if (rr == VDP_REACHABLE && kind == VDP_KIND_MCP && mcp_base_len(w, wl) != wl) {
            g_reach_why = "mcp_object";
            rr = VDP_REACH_UNKNOWN;
        }
    }
    g_also = NULL;
    g_also_var = 0;
    return rr;
}

int vdp_rule_decided_by(const vdp_policy_t *p, size_t i, size_t *out, size_t cap, bool *undecided) {
    size_t n = 0;
    bool und = false;
    if (i >= p->n) { if (undecided) *undecided = true; return 0; }
    const vdp_rule_t *ri = &p->rules[i];
    bool cons = ri->args && ri->args->constrains;
    /* v1.54 (D7): a rule that compares was searched as if it held on more,
     * so which lines decide its actions first is not decided */
    if (args_compare(ri->args)) { if (undecided) *undecided = true; return 0; }
    for (size_t j = 0; j < i; j++) {
        const vdp_rule_t *r = &p->rules[j];
        if (r->kind != ri->kind || r->subj != ri->subj) continue;
        /* the rules rule i's own query took (shadows(): one whose arguments
         * constrain is left out for a rule without; reach_args takes them) */
        if (!(cons ? shadows_lbl(p, r, ri) : shadows(p, r, ri))) continue;
        if (args_compare(r->args)) { und = true; continue; }    /* v1.54 (D7): left out of the query */
        g_reach_why = "";
        vdp_reach_t q = first_with(p, j, i);
        if (q == VDP_REACHABLE) { if (n < cap) out[n] = j; n++; }
        else if (q == VDP_REACH_UNKNOWN) und = true;
    }
    g_reach_why = "";
    if (undecided) *undecided = und;
    return (int)n;
}

/* ------------------------------------------------------------------------ */
/* Advisories                                                                */
/* ------------------------------------------------------------------------ */

#define K_FCNTL_MUTABLE (K_O_APPEND | K_O_NONBLOCK | K_FASYNC | K_O_DIRECT | K_O_NOATIME)

/* v1.21: is c a host constant a connect can produce? Fills why when not. */
bool vdp_host_constant_ok(const char *c, size_t cl, char *why, size_t wn) {
    char buf[VDP_STR_MAX + 1];
    if (cl > VDP_STR_MAX) cl = VDP_STR_MAX;
    memcpy(buf, c, cl);
    buf[cl] = '\0';
    if (!strncmp(buf, "unix:", 5)) {
        if (buf[5] != '/') {
            snprintf(why, wn, "a unix: constant must name an absolute path (the Warden decides on "
                     "the socket's canonical path)");
            return false;
        }
        return true;
    }
    char addr[VDP_STR_MAX + 1];
    const char *port = NULL;
    int fam;
    if (buf[0] == '[') {
        char *rb = strchr(buf, ']');
        if (!rb) goto name;
        size_t al = (size_t)(rb - buf - 1);
        memcpy(addr, buf + 1, al);
        addr[al] = '\0';
        if (rb[1] == ':') port = rb + 2;
        else if (rb[1] != '\0') goto name;
        fam = AF_INET6;
    } else {
        char *colon = strchr(buf, ':');
        size_t al = colon ? (size_t)(colon - buf) : cl;
        memcpy(addr, buf, al);
        addr[al] = '\0';
        if (colon) port = colon + 1;
        fam = AF_INET;
    }
    unsigned char bin[16];
    char canon[INET6_ADDRSTRLEN];
    if (inet_pton(fam, addr, bin) != 1) goto name;
    if (fam == AF_INET6 && !memcmp(bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12)) {
        inet_ntop(AF_INET, bin + 12, canon, sizeof canon);
        snprintf(why, wn, "an IPv4-mapped address is decided as its IPv4 form, %s", canon);
        return false;
    }
    inet_ntop(fam, bin, canon, sizeof canon);
    if (strcmp(canon, addr) != 0) {
        snprintf(why, wn, "the Warden spells this address %s%s%s", fam == AF_INET6 ? "[" : "",
                 canon, fam == AF_INET6 ? "]" : "");
        return false;
    }
    if (port) {
        unsigned long v = 0;
        size_t k = 0;
        for (; port[k] >= '0' && port[k] <= '9' && k < 6; k++) v = v * 10 + (unsigned)(port[k] - '0');
        if (k == 0 || port[k] || v > 65535 || (k > 1 && port[0] == '0')) {
            snprintf(why, wn, "the port must be a decimal number from 0 to 65535 without leading "
                     "zeros");
            return false;
        }
    }
    return true;
name:
    snprintf(why, wn, "not a numeric address: host rules match a.b.c.d[:port], [IPv6][:port], "
             "unix:/path, or a host name after `require warden 1.24`");
    return false;
}

int vdp_host_wildcard_glob(const char *c, size_t cl, char *out, size_t outn, char *why, size_t wn) {
    if (cl < 2 || c[0] != '*' || c[1] != '.') return 0;
    const char *rest = c + 2;
    size_t rl = cl - 2;
    if (vdp_host_name_form(rest, rl, why, wn) != 1) {
        if (vdp_host_name_form(rest, rl, why, wn) == 0)
            snprintf(why, wn, "the part after *. must be a host name");
        return -1;
    }
    const char *colon = memchr(rest, ':', rl);
    size_t hl = colon ? (size_t)(colon - rest) : rl;
    if (!memchr(rest, '.', hl)) {
        snprintf(why, wn, "*. must be followed by at least two labels (*.example.com, not *.com)");
        return -1;
    }
    int n = colon ? snprintf(out, outn, "?*.%.*s:%s", (int)hl, rest, colon + 1)
                  : snprintf(out, outn, "?*.%.*s:*", (int)hl, rest);
    if (n < 0 || (size_t)n >= outn) { snprintf(why, wn, "too long"); return -1; }
    return 1;
}

/* v1.24: can a connect ever match host rule r? Fills why when not. */
bool vdp_host_rule_ok(const vdp_rule_t *r, char *why, size_t wn) {
    if (r->kind != VDP_KIND_HOST || r->s.name) return true;
    char nw[160];
    if (vdp_host_name_form(r->s.c, r->s.len, nw, sizeof nw) != 0) {
        snprintf(why, wn, "a host name is matched only after `require warden 1.24` (before this "
                 "rule)");
        return false;
    }
    return vdp_host_constant_ok(r->s.c, r->s.len, why, wn);
}

size_t vdp_rule_advisory(const vdp_rule_t *r, char *buf, size_t n) {
    if (!n) return 0;
    buf[0] = '\0';
    size_t w = 0;
#define ADD(...) do { int k_ = snprintf(buf + w, n - w, __VA_ARGS__); \
                      if (k_ > 0) w = (w + (size_t)k_ < n) ? w + (size_t)k_ : n - 1; } while (0)
    uint32_t m = r->b.mask;
    if (m & K_FCNTL_MUTABLE) {
        ADD("%sclause on", w ? "; " : "");
        for (size_t i = 0; i < sizeof kFlagNames / sizeof kFlagNames[0]; i++)
            if (m & K_FCNTL_MUTABLE & kFlagNames[i].bit) ADD(" %s", kFlagNames[i].name);
        ADD(" constrains only the open() call: fcntl(F_SETFL) can change it afterwards");
    }
    if (m & K_O_LARGEFILE)
        ADD("%sO_LARGEFILE is set by the kernel on every 64-bit open; the clause "
            "constrains only what the agent passes", w ? "; " : "");
    if (m & (K_O_DSYNC | K___O_SYNC))
        ADD("%sclauses on O_DSYNC/O_SYNC constrain the flags as passed; the kernel "
            "adds O_DSYNC to an open that sets the O_SYNC bit alone", w ? "; " : "");
    /* v1.54 (docs/security/v1.54-arg-compare.md, D5): a deny rule's
     * comparison that doesn't hold lets the call fall through */
    if (r->verb == VDP_DENY && r->args && (r->args->cmp || r->args->now)) {
        bool c = false, o = false;
        for (int k = 0; k < r->args->n; k++)
            if (r->args->a[k].op == VDP_ARG_CMP) {
                c = true;
                o = o || (r->args->a[k].cop != VDP_CMP_EQ && r->args->a[k].cop != VDP_CMP_NE);
            }
        ADD("%sthis deny rule refuses only calls on which its comparisons hold:", w ? "; " : "");
        if (c) ADD(" a comparison doesn't hold when either value is absent, an object or an array%s",
                   o ? ", and lt, le, gt and ge hold only on two integers or two RFC 3339 times" : "");
        if (r->args->now) ADD("%s a time matcher doesn't hold when its value isn't an RFC 3339 time", c ? ";" : "");
        ADD(", so such calls fall through to the rules after it");
    }
    if (r->kind == VDP_KIND_PATH || r->kind == VDP_KIND_EXEC) {
        const char *c = r->s.c;
        bool rel = false;
        if (r->s.op == VDP_STR_PREFIX || r->s.op == VDP_STR_EQ) rel = c[0] != '/';
        else if (r->s.op == VDP_STR_GLOB)
            rel = c[0] != '/' && c[0] != '*' && !(c[0] == '\\' && c[1] == '/');
        if (rel)
            ADD("%sthe constant does not start with '/', but the Warden decides on "
                "absolute resolved paths, so this rule matches no real action", w ? "; " : "");
    }
    /* v1.21: the Warden decides a connect on the numeric destination it will
     * dial, spelt as inet_ntop writes it: a.b.c.d:port, [IPv6]:port (an
     * IPv4-mapped IPv6 address as its IPv4 form), or unix:<canonical path>;
     * v1.24: or on name:port for the allowed names that resolved to it. A
     * constant in any other form can never match (a host name without
     * `require warden 1.24`: `deny host evil.example.com` never fired through
     * v1.20), so say so. */
    if (r->kind == VDP_KIND_HOST) {
        char why[160];
        if (!vdp_host_rule_ok(r, why, sizeof why))
            ADD("%s%s, so this rule can never match", w ? "; " : "", why);
    }
    for (size_t i = 0; i < r->s.len; i++) {
        if ((unsigned char)r->s.c[i] >= 0x80) {
            ADD("%sconstant contains non-ASCII bytes: check it is not a mistyped "
                "space or other invisible character", w ? "; " : "");
            break;
        }
    }
#undef ADD
    return w;
}

/* v1.26.1 review: a wildcard request rule *.<suffix> is reached when some name
 * under the suffix is allowed on its port. The candidates, each decided as a
 * connect would be: every exact host name rule's name under the suffix, and a
 * name under both the suffix and each wildcard host rule's suffix where one is
 * under the other. */
/* v1.42: a host the policy allows, or one a step_up rule decides (a grant
 * may allow it): a request rule over it can fire. */
/* v1.46 step 1: under some set of labels held while rule q takes part: with
 * holding=, each of its labels alone; without, none, or each open label
 * alone (a sticky label held turns q away, D4). */
static bool host_may_be_allowed(const vdp_policy_t *p, const vdp_rule_t *q, const char *hp) {
    uint64_t sets[VDP_MAX_LABELS + 1];
    size_t ns = 0;
    if (!q->lbl_need) sets[ns++] = 0;
    for (size_t k = 0; k < p->nlabels; k++) {
        uint64_t b = (uint64_t)1 << k;
        if (q->lbl_need ? (q->lbl_need & b) != 0 : !(p->sticky & b)) sets[ns++] = b;
    }
    for (size_t k = 0; k < ns; k++) {
        int ri = -1;
        vdp_verdict_t v = vdp_decide_lbl(p, q->subj, sets[k], VDP_KIND_HOST, hp, 0, true, &ri, NULL);
        if (v == VDP_SATISFIED || (v == VDP_UNSATISFIED && ri >= 0 &&
                                   (p->rules[ri].verb == VDP_STEP_UP || p->rules[ri].verb == VDP_DEFER)))
            return true;
    }
    return false;
}

static bool request_wild_reached(const vdp_policy_t *p, const vdp_rule_t *q) {
    const char *sx = q->req_host;
    size_t sxl = strlen(sx);
    for (size_t k = 0; k < p->n; k++) {
        const vdp_rule_t *h = &p->rules[k];
        if (h->kind != VDP_KIND_HOST || h->verb == VDP_DENY || !h->s.name || h->subj != q->subj) continue;
        char nm[256], cand[300];
        const char *c = h->s.c;
        if (h->s.wild) {                                   /* ?*.<S>:<port or *> */
            const char *colon = strrchr(c, ':');
            if (!colon || colon < c + 3) continue;
            snprintf(nm, sizeof nm, "%.*s", (int)(colon - (c + 3)), c + 3);
        } else {
            const char *colon = strchr(c, ':');
            snprintf(nm, sizeof nm, "%.*s", (int)(colon ? (size_t)(colon - c) : strlen(c)), c);
        }
        size_t nl = strlen(nm);
        bool nm_under = nl > sxl && nm[nl - sxl - 1] == '.' && !strcmp(nm + nl - sxl, sx);
        if (!h->s.wild) {
            if (!nm_under) continue;
            snprintf(cand, sizeof cand, "%s:%u", nm, q->req_port);
        } else if (nm_under || !strcmp(nm, sx)) {
            snprintf(cand, sizeof cand, "a.%s:%u", nm, q->req_port);
        } else if (sxl > nl && sx[sxl - nl - 1] == '.' && !strcmp(sx + sxl - nl, nm)) {
            snprintf(cand, sizeof cand, "a.%s:%u", sx, q->req_port);
        } else continue;
        if (host_may_be_allowed(p, q, cand)) return true;
    }
    return false;
}

bool vdp_request_host_refused(const vdp_policy_t *p, size_t i, char *why, size_t wn) {
    if (i >= p->n || (p->rules[i].kind != VDP_KIND_REQUEST && p->rules[i].kind != VDP_KIND_MCP)) return false;
    /* v1.55 step 1: a hook policy's mcp calls come in its frames, with no
     * connection for a host rule to allow (D1) */
    if (p->hook_line && p->rules[i].kind == VDP_KIND_MCP) return false;
    if (p->rules[i].req_wild) {
        if (request_wild_reached(p, &p->rules[i])) return false;
        snprintf(why, wn, "no host rule allows a name under %s on port %u", p->rules[i].req_host,
                 p->rules[i].req_port);
        return true;
    }
    char hp[300];
    snprintf(hp, sizeof hp, "%s:%u", p->rules[i].req_host, p->rules[i].req_port);
    if (host_may_be_allowed(p, &p->rules[i], hp)) return false;
    snprintf(why, wn, "no host rule allows %s", hp);
    return true;
}

/* v1.27: shells and general-purpose interpreters, by basename; a trailing
 * version (python3.12, perl5.36, lua5.4) is allowed after the name. */
bool vdp_exec_is_interpreter(const char *path) {
    static const char *const kInterp[] = {
        "sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "ash", "busybox",
        "python", "python2", "python3", "pypy", "pypy3", "perl", "ruby", "node", "nodejs",
        "deno", "bun", "php", "lua", "luajit", "tclsh", "wish", "pwsh", "Rscript", "R",
        "julia", "guile", "awk", "gawk", "mawk", "nawk", "java", "jshell", "osascript",
        "rbash", "toybox", "ipython", "ipython3", "gdb", "expect", NULL
    };
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    /* the dynamic loader runs any ELF file it can read (ld.so FILE) */
    if (!strncmp(b, "ld-linux", 8) || !strncmp(b, "ld-musl", 7) || !strcmp(b, "ld.so")) return true;
    /* v1.27 review: glibc before 2.34 names its loader ld-2.31.so */
    if (!strncmp(b, "ld-", 3) && isdigit((unsigned char)b[3]) && strstr(b, ".so")) return true;
    for (size_t i = 0; kInterp[i]; i++) {
        size_t k = strlen(kInterp[i]);
        if (strncmp(b, kInterp[i], k)) continue;
        const char *t = b + k;
        while (*t && (isdigit((unsigned char)*t) || *t == '.')) t++;
        if (!*t) return true;
    }
    return false;
}

size_t vdp_exec_advisory(const vdp_policy_t *p, size_t i, char *buf, size_t n) {
    if (!n) return 0;
    buf[0] = '\0';
    if (i >= p->n) return 0;
    const vdp_rule_t *r = &p->rules[i];
    if (r->kind != VDP_KIND_EXEC || r->verb != VDP_ALLOW) return 0;
    size_t w = 0;
#define EADD(...) do { int k_ = snprintf(buf + w, n - w, __VA_ARGS__); \
                       if (k_ > 0) w = (w + (size_t)k_ < n) ? w + (size_t)k_ : n - 1; } while (0)
    if (r->s.op == VDP_STR_EQ && vdp_exec_is_interpreter(r->s.c))
        EADD("%s is a shell or general-purpose interpreter: the agent can run any code it "
             "can read with it (the file and network rules still hold)", r->s.c);
    if (r->s.op == VDP_STR_EQ) {
        /* writable: any open for writing the policy allows (symbolic flags
         * beyond the access mode would be decided per open; these are the
         * plain ones an editor or a copy makes) */
        static const uint32_t kW[] = { 1u, 2u, 1u | K_O_TRUNC, 2u | K_O_TRUNC,
                                       1u | K_O_CREAT | K_O_TRUNC };
        for (size_t k = 0; k < sizeof kW / sizeof kW[0]; k++) {
            if (vdp_decide(p, VDP_KIND_PATH, r->s.c, kW[k], true, NULL, NULL) == VDP_SATISFIED) {
                EADD("%s%s may be both launched and written by the agent: a launch runs the "
                     "file as it is then, not as the Warden hashed it at startup",
                     w ? "; " : "", r->s.c);
                break;
            }
        }
    }
#undef EADD
    return w;
}

/* v1.51.1 (docs/security/v1.51.1-lint.md, D2): a pointer another mcp rule for
 * the same tool decides on, which step_up rule r doesn't name, so an approval
 * under r can't bind it. Which type of value that rule tests, for the hint:
 * 's' a string, 'i' an integer, 0 not known. */
static char unbound_type(const vdp_arg_t *a) {
    switch (a->op) {
        case VDP_ARG_PREFIX: case VDP_ARG_GLOB: return 's';
        case VDP_ARG_RANGE: return 'i';
        case VDP_ARG_EQ: case VDP_ARG_IN: case VDP_ARG_SET: {
            char t = 0;
            for (int k = 0; k < a->nval; k++) {
                char u = a->val[k][0] == '"' ? 's'
                       : strspn(a->val[k], "-0123456789") == strlen(a->val[k]) ? 'i' : 'x';
                if (t && u != t) return 0;
                t = u;
            }
            return t == 'x' ? 0 : t;
        }
        default: return 0;
    }
}

static bool glob_exact(const char *c) { return !strpbrk(c, "*?[\\"); }

int vdp_step_up_unbound(const vdp_policy_t *p, size_t i, int j, char *buf, size_t n) {
    if (n) buf[0] = '\0';
    if (i >= p->n || !n) return 0;
    const vdp_rule_t *r = &p->rules[i];
    if (r->kind != VDP_KIND_MCP || r->verb != VDP_STEP_UP || !strstr(r->s.c, "#tools/call#")) return 0;
    bool exact = glob_exact(r->s.c);
    int seen = 0;
    for (size_t q = 0; q < p->n; q++) {
        const vdp_rule_t *o = &p->rules[q];
        if (q == i || o->kind != VDP_KIND_MCP || o->subj != r->subj || !o->args) continue;
        if (exact ? !str_holds(&o->s, r->s.c, r->s.len) : strcmp(o->s.c, r->s.c)) continue;
        for (int kk = 0; kk < 2 * o->args->n; kk++) {
            const int k = kk / 2;                       /* v1.54 (D7): a comparison decides on both pointers */
            if (kk % 2 && o->args->a[k].op != VDP_ARG_CMP) continue;
            const char *ptr = kk % 2 ? o->args->a[k].ptr2 : o->args->a[k].ptr;
            if (o->args->a[k].op == VDP_ARG_BIND) continue;     /* v1.53: bound, not decided on */
            bool named = false;
            for (int m = 0; r->args && m < r->args->n && !named; m++)
                named = !strcmp(r->args->a[m].ptr, ptr) || (r->args->a[m].op == VDP_ARG_CMP && !strcmp(r->args->a[m].ptr2, ptr));
            if (named) continue;
            /* once per pointer: the first rule that names it */
            bool earlier = false;
            for (size_t e = 0; e < q && !earlier; e++) {
                const vdp_rule_t *x = &p->rules[e];
                if (e == i || x->kind != VDP_KIND_MCP || x->subj != r->subj || !x->args) continue;
                if (exact ? !str_holds(&x->s, r->s.c, r->s.len) : strcmp(x->s.c, r->s.c)) continue;
                for (int m = 0; m < x->args->n && !earlier; m++)
                    earlier = x->args->a[m].op != VDP_ARG_BIND && (!strcmp(x->args->a[m].ptr, ptr) ||
                              (x->args->a[m].op == VDP_ARG_CMP && !strcmp(x->args->a[m].ptr2, ptr)));
            }
            for (int m = 0; m < kk && !earlier; m++)
                earlier = m % 2 ? o->args->a[m / 2].op == VDP_ARG_CMP && !strcmp(o->args->a[m / 2].ptr2, ptr)
                                : !strcmp(o->args->a[m / 2].ptr, ptr);
            if (earlier) continue;
            if (seen++ < j) continue;
            /* v1.53 (D5): where the policy may write bind, the note says to bind it */
            if (p->req_maj > 1 || (p->req_maj == 1 && p->req_min >= 53)) {
                snprintf(buf, n, "an approval under this step_up rule can't bind %s, which line %d decides on; "
                         "to let it, add arg %s bind to this rule (it binds the value without deciding on it)",
                         ptr, o->line, ptr);
                return 1;
            }
            char t = unbound_type(&o->args->a[k]);
            char hint[VDP_ARG_PTR + 128] = "";
            if (t == 's')
                snprintf(hint, sizeof hint, " (as line %d matches it: arg %s prefix \"\" holds on any string)",
                         o->line, ptr);
            else if (t == 'i')
                snprintf(hint, sizeof hint, " (as line %d matches it: arg %s range -%lld..%lld holds on any integer)",
                         o->line, ptr, VDP_ARG_INT_MAX, VDP_ARG_INT_MAX);
            snprintf(buf, n, "an approval under this step_up rule can't bind %s, which line %d decides on; "
                     "to let it, name %s on this rule%s", ptr, o->line, ptr, hint);
            return 1;
        }
    }
    return 0;
}

/* Does path rule r allow some open that writes (an access mode of write or
 * read-write, O_TRUNC, or O_CREAT)? The flags a rule requires are its value;
 * the rest are free. Over-approximating is the safe direction: one more
 * directory not mapped executable. (v1.32: moved here from the Warden's
 * warden_noexec.inc.c, so vdp_check asks the same.) */
bool vdp_rule_may_write(const vdp_rule_t *r) {
    /* v1.42: a step_up rule writes too, once a grant allows it */
    if (r->kind != VDP_KIND_PATH || r->verb == VDP_DENY) return false;
    static const uint32_t cand[] = {
        1u, 2u, K_O_TRUNC, K_O_CREAT, 1u | K_O_TRUNC, 2u | K_O_TRUNC, 1u | K_O_CREAT, 2u | K_O_CREAT,
        K_O_CREAT | K_O_TRUNC, 1u | K_O_CREAT | K_O_TRUNC, 2u | K_O_CREAT | K_O_TRUNC,
    };
    if (r->b.neg) return true;                   /* v1.46 step 5: `write` holds only on writes */
    for (size_t k = 0; k < sizeof cand / sizeof cand[0]; k++) {
        uint32_t f = (cand[k] & ~r->b.mask) | r->b.value;
        if ((f & K_O_ACCMODE) == 1u || (f & K_O_ACCMODE) == 2u || (f & (K_O_TRUNC | K_O_CREAT)))
            return true;
    }
    return false;
}

void vdp_path_parent(char *s) {
    char *sl = strrchr(s, '/');
    if (sl == s) s[1] = '\0';
    else if (sl) *sl = '\0';
}

/* (v1.32: moved here from the Warden's warden_noexec.inc.c.) The directory
 * (or file) one writable rule asks to mount, into out, or
 * an empty string to skip the rule (a constant that matches no absolute
 * path). -1: a rule that cannot be bounded (suffix, contains, a glob that
 * starts with a wildcard). *exact: the rule names one path (an exact rule,
 * or a glob with no wildcard), so a file may be the target, or, if it is not
 * there yet, its directory (D3). */
int vdp_rule_noexec_target(const vdp_rule_t *r, char *out, size_t on, bool *exact) {
    const char *c = r->s.c;
    out[0] = '\0';
    *exact = false;
    switch (r->s.op) {
    case VDP_STR_SUFFIX:
    case VDP_STR_CONTAINS:
        return -1;
    case VDP_STR_EQ:
        if (c[0] != '/') return 0;
        snprintf(out, on, "%s", c);
        *exact = true;
        return 0;
    case VDP_STR_PREFIX: {
        if (c[0] != '/') return 0;
        snprintf(out, on, "%s", c);
        size_t n = strlen(out);
        if (n > 1 && out[n - 1] == '/') out[n - 1] = '\0';   /* a directory: itself */
        else vdp_path_parent(out);                             /* /work/out admits /work/out2 */
        return 0;
    }
    case VDP_STR_GLOB: {
        size_t k = 0;
        for (; c[k] && c[k] != '*' && c[k] != '?' && c[k] != '[' && c[k] != '\\' && k < on - 1; k++)
            out[k] = c[k];
        out[k] = '\0';
        if (k == 0) return -1;                              /* a glob from a wildcard: anywhere */
        if (out[0] != '/') { out[0] = '\0'; return 0; }      /* relative: matches no absolute path */
        if (c[k]) {                                          /* to the directory before the wildcard */
            char *sl = strrchr(out, '/');
            if (sl == out) out[1] = '\0'; else *sl = '\0';
        } else {
            size_t n = strlen(out);                          /* a glob with no wildcard: an exact path */
            if (n > 1 && out[n - 1] == '/') out[n - 1] = '\0';
            *exact = true;                                   /* v1.27.1 review: as an exact rule */
        }
        return 0;
    }
    default:
        return 0;
    }
}
