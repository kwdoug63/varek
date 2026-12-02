// SPDX-License-Identifier: MIT
// mcp_args.c — v1.48 step 2: an MCP call's arguments at a policy's pointers
// (mcp_args.h). It walks JSON text mj_call has read, so it trusts the text's
// form only as far as it checks it: every step is bounded by the text, and
// anything it does not expect fails the call (never reads past it).

#include "mcp_args.h"
#include "mcp_nfc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct walk {
    const uint8_t *s;
    size_t n;
};

static size_t ws(const struct walk *w, size_t i) {
    while (i < w->n && (w->s[i] == ' ' || w->s[i] == '\t' || w->s[i] == '\n' || w->s[i] == '\r')) i++;
    return i;
}

/* The end of the string whose '"' is at i (one past its closing '"'), or 0 */
static size_t str_end(const struct walk *w, size_t i) {
    if (i >= w->n || w->s[i] != '"') return 0;
    for (i++; i < w->n; i++) {
        if (w->s[i] == '\\') { i++; continue; }
        if (w->s[i] == '"') return i + 1;
    }
    return 0;
}

/* The end of the value at i (one past it), or 0. Depth is bounded by mj_call
 * (64); this walks containers with a counter, not recursion. */
static size_t val_end(const struct walk *w, size_t i) {
    i = ws(w, i);
    if (i >= w->n) return 0;
    uint8_t c = w->s[i];
    if (c == '"') return str_end(w, i);
    if (c == '{' || c == '[') {
        size_t depth = 0;
        while (i < w->n) {
            uint8_t d = w->s[i];
            if (d == '"') {
                size_t e = str_end(w, i);
                if (!e) return 0;
                i = e;
                continue;
            }
            if (d == '{' || d == '[') depth++;
            else if (d == '}' || d == ']') {
                if (!depth) return 0;
                if (--depth == 0) return i + 1;
            }
            i++;
        }
        return 0;
    }
    /* a number, true, false or null: up to a delimiter */
    size_t j = i;
    while (j < w->n && !(w->s[j] == ',' || w->s[j] == '}' || w->s[j] == ']' || w->s[j] == ' ' || w->s[j] == '\t' ||
                         w->s[j] == '\n' || w->s[j] == '\r'))
        j++;
    return j > i ? j : 0;
}

static int hexv(uint8_t c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* The string s[i, e) (its quotes included), decoded into a malloc'd buffer:
 * its length, or -1 */
static long str_decode(const struct walk *w, size_t i, size_t e, uint8_t **out) {
    uint8_t *b = malloc(e - i + 1);
    size_t o = 0;
    if (!b) return -1;
    for (size_t k = i + 1; k + 1 < e;) {
        uint8_t c = w->s[k];
        if (c != '\\') { b[o++] = c; k++; continue; }
        if (k + 2 >= e) { free(b); return -1; }
        uint8_t x = w->s[k + 1];
        k += 2;
        if (x != 'u') {
            const char *from = "\"\\/bfnrt", *to = "\"\\/\b\f\n\r\t";
            const char *f = memchr(from, x, 8);
            if (!f) { free(b); return -1; }
            b[o++] = (uint8_t)to[f - from];
            continue;
        }
        uint32_t cp = 0;
        for (int q = 0; q < 4; q++) {
            int h = k + (size_t)q < e ? hexv(w->s[k + (size_t)q]) : -1;
            if (h < 0) { free(b); return -1; }
            cp = cp * 16 + (uint32_t)h;
        }
        k += 4;
        if (cp >= 0xd800 && cp <= 0xdbff) {                     /* a pair (mj_call allows no lone half) */
            uint32_t lo = 0;
            if (k + 6 > e - 1 || w->s[k] != '\\' || w->s[k + 1] != 'u') { free(b); return -1; }
            for (int q = 0; q < 4; q++) {
                int h = hexv(w->s[k + 2 + (size_t)q]);
                if (h < 0) { free(b); return -1; }
                lo = lo * 16 + (uint32_t)h;
            }
            if (lo < 0xdc00 || lo > 0xdfff) { free(b); return -1; }
            cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            k += 6;
        } else if (cp >= 0xdc00 && cp <= 0xdfff) { free(b); return -1; }
        /* six bytes of escape give at most four of UTF-8: b has room */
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
    b[o] = '\0';
    *out = b;
    return (long)o;
}

bool ma_ptr_ok(const char *p) {
    size_t l = strnlen(p, MA_PTR_MAX + 1);
    if (l < 2 || l > MA_PTR_MAX || p[0] != '/') return false;
    int depth = 0;
    for (size_t i = 0; i < l;) {
        size_t j = i + 1;
        while (j < l && p[j] != '/') j++;
        size_t tl = j - i - 1;
        if (!tl || (tl == 1 && p[i + 1] == '-') || ++depth > 8) return false;
        for (size_t k = i + 1; k < j; k++) {
            unsigned char c = (unsigned char)p[k];
            if (c < 0x21 || c > 0x7e) return false;
            if (c == '~' && (k + 1 == j || (p[k + 1] != '0' && p[k + 1] != '1'))) return false;
        }
        i = j;
    }
    return true;
}

/* Token t (tl bytes) of a pointer, unescaped (~1 '/', ~0 '~') into out */
static size_t tok_unescape(const char *t, size_t tl, char *out) {
    size_t o = 0;
    for (size_t k = 0; k < tl; k++) {
        if (t[k] == '~' && k + 1 < tl) { out[o++] = t[k + 1] == '1' ? '/' : '~'; k++; }
        else out[o++] = t[k];
    }
    return o;
}

/* Within the value at [i, e), the member or element token names: its value's
 * start, or 0 when there is none; -1 when the text is malformed */
static long step(const struct walk *w, size_t i, size_t e, const char *tok, size_t tl) {
    struct walk in = { w->s, e };
    i = ws(&in, i);
    if (i >= e) return -1;
    if (w->s[i] == '{') {
        i = ws(&in, i + 1);
        if (i < e && w->s[i] == '}') return 0;
        for (;;) {
            size_t ke = str_end(&in, i);
            if (!ke) return -1;
            uint8_t *name;
            long nl = str_decode(&in, i, ke, &name);
            if (nl < 0) return -1;
            bool hit = (size_t)nl == tl && !memcmp(name, tok, tl);
            free(name);
            i = ws(&in, ke);
            if (i >= e || w->s[i] != ':') return -1;
            size_t vs = ws(&in, i + 1), ve = val_end(&in, vs);
            if (!ve) return -1;
            if (hit) return (long)vs;
            i = ws(&in, ve);
            if (i < e && w->s[i] == ',') { i = ws(&in, i + 1); continue; }
            if (i < e && w->s[i] == '}') return 0;
            return -1;
        }
    }
    if (w->s[i] == '[') {
        /* an index: "0", or [1-9][0-9]* (at most 9 digits: an array of 1 MiB
         * has fewer elements) */
        unsigned long want = 0;
        if (tl < 1 || tl > 9 || (tok[0] == '0' && tl > 1)) return 0;
        for (size_t k = 0; k < tl; k++) {
            if (tok[k] < '0' || tok[k] > '9') return 0;
            want = want * 10 + (unsigned long)(tok[k] - '0');
        }
        i = ws(&in, i + 1);
        if (i < e && w->s[i] == ']') return 0;
        for (unsigned long at = 0;; at++) {
            size_t ve = val_end(&in, i);
            if (!ve) return -1;
            if (at == want) return (long)i;
            i = ws(&in, ve);
            if (i < e && w->s[i] == ',') { i = ws(&in, i + 1); continue; }
            if (i < e && w->s[i] == ']') return 0;
            return -1;
        }
    }
    return 0;                                   /* a scalar: nothing within */
}

static int put(ma_result_t *r, const uint8_t *b, size_t n) {
    if (r->blen + n + 1 > r->bcap) {
        size_t nc = r->bcap ? r->bcap : 1024;
        while (nc < r->blen + n + 1) nc *= 2;
        uint8_t *nb = realloc(r->buf, nc);
        if (!nb) return -1;
        r->buf = nb;
        r->bcap = nc;
    }
    memcpy(r->buf + r->blen, b, n);
    r->blen += n;
    r->buf[r->blen] = '\0';
    return 0;
}

void ma_free(ma_result_t *r) {
    free(r->buf);
    r->buf = NULL;
    r->blen = r->bcap = 0;
}

int ma_resolve(const uint8_t *a, size_t an, bool present, const char *const *ptrs, size_t np, ma_result_t *r,
               char *why, size_t wn) {
#define MFAIL(...) do { snprintf(why, wn, __VA_ARGS__); ma_free(r); return -1; } while (0)
    memset(r, 0, sizeof *r);
    if (np > MA_MAX_PTRS) MFAIL("more than %d pointers", MA_MAX_PTRS);
    struct walk w = { a, an };
    size_t s0 = present ? ws(&w, 0) : 0, e0 = present ? val_end(&w, s0) : 0;
    if (present && (!e0 || ws(&w, e0) != an)) MFAIL("the arguments are not one JSON value");
    r->args = !present ? MA_ARGS_NONE : a[s0] == '{' ? MA_ARGS_OBJECT : MA_ARGS_OTHER;
    if (r->args == MA_ARGS_OBJECT) {
        /* the members, counted */
        size_t i = ws(&w, s0 + 1);
        if (a[i] != '}')
            for (;;) {
                size_t ke = str_end(&w, i);
                if (!ke) MFAIL("a member name");
                i = ws(&w, ke);
                if (i >= e0 || a[i] != ':') MFAIL("a member");
                size_t ve = val_end(&w, ws(&w, i + 1));
                if (!ve) MFAIL("a member's value");
                r->top++;
                i = ws(&w, ve);
                if (i < e0 && a[i] == ',') { i = ws(&w, i + 1); continue; }
                if (i < e0 && a[i] == '}') break;
                MFAIL("an object");
            }
    }
    r->n = np;
    for (size_t k = 0; k < np; k++) {
        ma_val_t *v = &r->v[k];
        const char *p = ptrs[k];
        if (!ma_ptr_ok(p)) MFAIL("a pointer not as D2 bounds it");
        if (r->args != MA_ARGS_OBJECT) continue;            /* absent */
        size_t at = s0, end = e0;
        bool found = true;
        for (const char *t = p; *t == '/' && found;) {
            const char *te = strchr(t + 1, '/');
            size_t tl = te ? (size_t)(te - t - 1) : strlen(t + 1);
            char tok[MA_PTR_MAX + 1];
            size_t ul = tok_unescape(t + 1, tl, tok);
            long st = step(&w, at, end, tok, ul);
            if (st < 0) MFAIL("the arguments are not JSON as read before");
            if (st == 0) found = false;
            else {
                at = (size_t)st;
                end = val_end(&w, at);
                if (!end) MFAIL("a value");
            }
            t += tl + 1;
        }
        if (!found) continue;
        uint8_t c = a[at];
        if (c == '{' || c == '[') { v->state = MA_PRESENT; continue; }
        if (c == '"') {
            uint8_t *d, *nf;
            size_t nl;
            long dl = str_decode(&w, at, end, &d);
            if (dl < 0) MFAIL("a string");
            if ((size_t)dl > MA_VAL_MAX * 4) { free(d); v->state = MA_OVER; continue; }   /* NFC shrinks no further */
            int rc = mn_nfc(d, (size_t)dl, &nf, &nl);
            free(d);
            if (rc < 0) MFAIL("a string's NFC (not UTF-8, or out of memory)");
            if (nl > MA_VAL_MAX) { free(nf); v->state = MA_OVER; continue; }
            v->off = r->blen;
            v->len = nl;
            rc = put(r, nf, nl);
            free(nf);
            if (rc < 0) MFAIL("out of memory");
            v->state = MA_VALUE;
            v->kind = MA_STRING;
            continue;
        }
        if (end - at > MA_VAL_MAX) { v->state = MA_OVER; continue; }
        v->off = r->blen;
        v->len = end - at;
        if (put(r, a + at, end - at) < 0) MFAIL("out of memory");
        v->state = MA_VALUE;
        v->kind = MA_LITERAL;
    }
    return 0;
#undef MFAIL
}
