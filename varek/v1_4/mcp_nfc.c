// SPDX-License-Identifier: MIT
// mcp_nfc.c — v1.48 step 2: NFC (UAX #15) for warden-proxy (mcp_nfc.h).
// Decompose canonically (the tables, Hangul by its algorithm), put each run of
// combining marks in canonical order (a stable counting sort, linear in the
// run, so a body of a million marks costs no more than a million letters),
// then compose (each mark with the last starter when nothing between them
// blocks it).

#include "mcp_nfc.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "mcp_nfc_tables.h"

#define NELEM(a) (sizeof(a) / sizeof((a)[0]))

/* Hangul (Unicode 15.0, section 3.12) */
enum { SBASE = 0xAC00, LBASE = 0x1100, VBASE = 0x1161, TBASE = 0x11A7, LCOUNT = 19, VCOUNT = 21, TCOUNT = 28,
       NCOUNT = VCOUNT * TCOUNT, SCOUNT = LCOUNT * NCOUNT };

const char *mn_unicode_version(void) { return MN_UNICODE_VERSION; }

static int ccc(uint32_t cp) {
    size_t lo = 0, hi = NELEM(mn_ccc);
    while (lo < hi) {
        size_t m = lo + (hi - lo) / 2;
        if (mn_ccc[m].cp == cp) return mn_ccc[m].ccc;
        if (mn_ccc[m].cp < cp) lo = m + 1; else hi = m;
    }
    return 0;
}

static long dec_find(uint32_t cp) {
    size_t lo = 0, hi = NELEM(mn_dec);
    while (lo < hi) {
        size_t m = lo + (hi - lo) / 2;
        if (mn_dec[m].cp == cp) return (long)m;
        if (mn_dec[m].cp < cp) lo = m + 1; else hi = m;
    }
    return -1;
}

static uint32_t compose(uint32_t a, uint32_t b) {
    if (a >= LBASE && a < LBASE + LCOUNT && b >= VBASE && b < VBASE + VCOUNT)
        return SBASE + ((a - LBASE) * VCOUNT + (b - VBASE)) * TCOUNT;
    if (a >= SBASE && a < SBASE + SCOUNT && (a - SBASE) % TCOUNT == 0 && b > TBASE && b < TBASE + TCOUNT)
        return a + (b - TBASE);
    size_t lo = 0, hi = NELEM(mn_comp);
    while (lo < hi) {
        size_t m = lo + (hi - lo) / 2;
        if (mn_comp[m].a == a && mn_comp[m].b == b) return mn_comp[m].cp;
        if (mn_comp[m].a < a || (mn_comp[m].a == a && mn_comp[m].b < b)) lo = m + 1; else hi = m;
    }
    return 0;
}

struct cps { uint32_t *v; size_t n, cap; };

static bool push(struct cps *c, uint32_t cp) {
    if (c->n == c->cap) {
        size_t nc = c->cap ? c->cap * 2 : 64;
        uint32_t *nv = realloc(c->v, nc * sizeof *nv);
        if (!nv) return false;
        c->v = nv;
        c->cap = nc;
    }
    c->v[c->n++] = cp;
    return true;
}

/* cp's full canonical decomposition, appended (a decomposition is applied
 * again to what it gives; at most a few levels deep) */
static bool decompose(struct cps *c, uint32_t cp, int depth) {
    if (cp >= SBASE && cp < SBASE + SCOUNT) {
        uint32_t s = cp - SBASE;
        if (!push(c, LBASE + s / NCOUNT) || !push(c, VBASE + (s % NCOUNT) / TCOUNT)) return false;
        return s % TCOUNT == 0 || push(c, TBASE + s % TCOUNT);
    }
    long k = depth < 8 ? dec_find(cp) : -1;
    if (k < 0) return push(c, cp);
    if (!decompose(c, mn_dec[k].a, depth + 1)) return false;
    return !mn_dec[k].b || decompose(c, mn_dec[k].b, depth + 1);
}

/* One UTF-8 sequence at s[0, n): its code point and length, or 0 */
static size_t utf8_dec(const uint8_t *s, size_t n, uint32_t *cp) {
    uint8_t c = s[0];
    size_t k;
    uint32_t v;
    if (c < 0x80) { *cp = c; return 1; }
    if (c >= 0xc2 && c <= 0xdf) { k = 2; v = c & 0x1f; }
    else if (c >= 0xe0 && c <= 0xef) { k = 3; v = c & 0x0f; }
    else if (c >= 0xf0 && c <= 0xf4) { k = 4; v = c & 0x07; }
    else return 0;
    if (n < k) return 0;
    for (size_t j = 1; j < k; j++) {
        if ((s[j] & 0xc0) != 0x80) return 0;
        v = (v << 6) | (s[j] & 0x3f);
    }
    if ((k == 3 && v < 0x800) || (k == 4 && (v < 0x10000 || v > 0x10ffff)) || (v >= 0xd800 && v <= 0xdfff)) return 0;
    *cp = v;
    return k;
}

/* the canonical order: each run of code points of class not 0, sorted by
 * class, stably (counting sort through tmp) */
static bool reorder(struct cps *c) {
    uint32_t *tmp = NULL;
    size_t tcap = 0;
    for (size_t i = 0; i < c->n;) {
        if (!ccc(c->v[i])) { i++; continue; }
        size_t j = i;
        while (j < c->n && ccc(c->v[j])) j++;
        if (j - i > 1) {
            size_t cnt[257] = { 0 };
            for (size_t k = i; k < j; k++) cnt[ccc(c->v[k]) + 1]++;
            for (int b = 1; b < 257; b++) cnt[b] += cnt[b - 1];
            if (j - i > tcap) {
                uint32_t *nt = realloc(tmp, (j - i) * sizeof *nt);
                if (!nt) { free(tmp); return false; }
                tmp = nt;
                tcap = j - i;
            }
            for (size_t k = i; k < j; k++) tmp[cnt[ccc(c->v[k])]++] = c->v[k];
            memcpy(c->v + i, tmp, (j - i) * sizeof *tmp);
        }
        i = j;
    }
    free(tmp);
    return true;
}

int mn_nfc(const uint8_t *s, size_t n, uint8_t **out, size_t *on) {
    *out = NULL;
    *on = 0;
    bool quick = true;          /* ASCII is its own NFC */
    for (size_t i = 0; i < n && quick; i++) quick = s[i] < 0x80;
    struct cps c = { 0 };
    if (!quick) {
        for (size_t i = 0; i < n;) {
            uint32_t cp;
            size_t k = utf8_dec(s + i, n - i, &cp);
            if (!k || !decompose(&c, cp, 0)) { free(c.v); return -1; }
            i += k;
        }
        if (!reorder(&c)) { free(c.v); return -1; }
        /* compose: each code point with the last starter, when it is next to
         * it, or every code point between them has a lower class than its own */
        size_t o = 0;
        long st = -1;
        int last = 0;
        for (size_t i = 0; i < c.n; i++) {
            uint32_t cp = c.v[i];
            int cc = ccc(cp);
            if (st >= 0 && ((size_t)st == o - 1 || (last != 0 && last < cc))) {
                uint32_t k = compose(c.v[st], cp);
                if (k) { c.v[st] = k; continue; }
            }
            if (cc == 0) st = (long)o;
            last = cc;
            c.v[o++] = cp;
        }
        c.n = o;
    }
    size_t cap = quick ? n + 1 : c.n * 4 + 1;
    uint8_t *b = malloc(cap);
    if (!b) { free(c.v); return -1; }
    if (quick) {
        if (n) memcpy(b, s, n);
        *on = n;
    } else {
        size_t o = 0;
        for (size_t i = 0; i < c.n; i++) {
            uint32_t cp = c.v[i];
            if (cp < 0x80) b[o++] = (uint8_t)cp;
            else if (cp < 0x800) { b[o++] = (uint8_t)(0xc0 | (cp >> 6)); b[o++] = (uint8_t)(0x80 | (cp & 0x3f)); }
            else if (cp < 0x10000) {
                b[o++] = (uint8_t)(0xe0 | (cp >> 12)); b[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3f));
                b[o++] = (uint8_t)(0x80 | (cp & 0x3f));
            } else {
                b[o++] = (uint8_t)(0xf0 | (cp >> 18)); b[o++] = (uint8_t)(0x80 | ((cp >> 12) & 0x3f));
                b[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3f)); b[o++] = (uint8_t)(0x80 | (cp & 0x3f));
            }
        }
        *on = o;
        free(c.v);
    }
    b[*on] = '\0';
    *out = b;
    return 0;
}
