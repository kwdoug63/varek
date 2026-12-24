/* SPDX-License-Identifier: MIT
 *
 * warden_tables.h: the two tables the Warden keeps an entry in for each
 * connection it hands to warden-proxy and each approval under a capped line,
 * bounded (v1.58 step 1, docs/security/v1.58-gemini-enterprise.md, D12).
 * Until v1.58 both only grew, for the whole run: 15 bytes a connection and
 * 76 bytes an approval. Pure code, included by warden.c and by its test
 * (tests/tables_test.c, make test-tables).
 */
#ifndef WARDEN_TABLES_H
#define WARDEN_TABLES_H

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- the hand-offs: a connection announced to the proxy, until it is
 * reported on or dropped ---- */

/* v1.26 review: each hand-off's state, by its id: 1 announced to the proxy
 * (with the port the agent connected to), 2 reported on, 3 dropped (v1.36
 * step 12), 0 none announced. The proxy may report on a hand-off once, so it
 * can never make the Warden decide or dial one twice. */
struct ho_entry {
    int64_t  at;                         /* v1.36 step 12 (review): when announced (monotonic ms) */
    int      subj;                       /* v1.28.1: whom the agent's connect was for */
    uint16_t port;
    uint8_t  state;
};

/* The entries of ids base to base + cap - 1. Every id below low is reported,
 * dropped or was never announced, so none may be reported on again; ids
 * below base have no entry, which reads the same (ho_waiting). */
struct ho_table {
    struct ho_entry *e;
    size_t   cap;
    uint64_t base, low;
};
#define HO_TABLE_INIT { NULL, 0, 1, 1 }
#ifndef HO_MIN
#define HO_MIN 1024                      /* a power of two (a test build may set it lower) */
#endif

static inline struct ho_entry *ho_get(const struct ho_table *t, uint64_t id) {
    return t->e && id >= t->base && id - t->base < t->cap ? &t->e[id - t->base] : NULL;
}

/* id's entry if it is announced and neither reported nor dropped, or NULL */
static inline struct ho_entry *ho_waiting(const struct ho_table *t, uint64_t id) {
    struct ho_entry *h = ho_get(t, id);
    return h && h->state == 1 ? h : NULL;
}

/* Move low past the ids below end that no longer wait; it stops at the first
 * that does. */
static inline struct ho_entry *ho_advance(struct ho_table *t, uint64_t end) {
    for (; t->low < end; t->low++) {
        struct ho_entry *h = ho_waiting(t, t->low);
        if (h) return h;
    }
    return NULL;
}

/* Is id past the table's end, so that ho_put would move or grow it? */
static inline bool ho_full(const struct ho_table *t, uint64_t id) { return !t->e || id - t->base >= t->cap; }

/* An entry for id (above every id put before), announced; NULL: out of
 * memory. The entries below low are given up first; the table grows only
 * when those are less than half of it. */
static inline struct ho_entry *ho_put(struct ho_table *t, uint64_t id) {
    if (id < t->base) return NULL;
    if (ho_full(t, id)) {
        ho_advance(t, id);
        uint64_t gone = t->low - t->base;
        if (t->e && gone >= t->cap) {
            memset(t->e, 0, t->cap * sizeof *t->e);
            t->base = t->low;
        } else if (t->e && gone >= t->cap / 2) {
            memmove(t->e, t->e + gone, (t->cap - (size_t)gone) * sizeof *t->e);
            memset(t->e + (t->cap - (size_t)gone), 0, (size_t)gone * sizeof *t->e);
            t->base = t->low;
        }
        if (ho_full(t, id)) {
            size_t nc = t->cap ? t->cap : HO_MIN / 2;
            do nc *= 2; while (nc <= id - t->base);
            struct ho_entry *n = realloc(t->e, nc * sizeof *n);
            if (!n) return NULL;
            memset(n + t->cap, 0, (nc - t->cap) * sizeof *n);
            t->e = n;
            t->cap = nc;
        }
    }
    struct ho_entry *h = &t->e[id - t->base];
    h->state = 1;
    return h;
}

/* ---- the approvals under a capped line (v1.51 step 2, D3 b) ---- */

/* until: the grant's. After it, no call can use the text, so the entry is
 * given up once no live grant has its id. */
struct cap_tally { char id[65]; uint32_t total, used; int64_t until; };

/* gone: the latest until of an entry given up. A text not found whose until
 * is not after it may be one of those: it is refused (tally_unknown), so a
 * clock set back can't let a text be approved past its cap. */
struct tally_table {
    struct cap_tally *t;
    size_t  n, cap;
    int64_t gone;
};
#define TALLY_MIN 16

static inline struct cap_tally *tally_find(const struct tally_table *x, const char *id) {
    for (size_t i = 0; i < x->n; i++) if (!strcmp(x->t[i].id, id)) return &x->t[i];
    return NULL;
}

static inline bool tally_unknown(const struct tally_table *x, const char *id, int64_t until) {
    return x->gone && until <= x->gone && !tally_find(x, id);
}

static inline void tally_prune(struct tally_table *x, int64_t now, bool (*live)(const char *id)) {
    size_t k = 0;
    for (size_t i = 0; i < x->n; i++) {
        if (now >= x->t[i].until && !live(x->t[i].id)) {
            if (x->t[i].until > x->gone) x->gone = x->t[i].until;
        } else {
            if (k != i) x->t[k] = x->t[i];
            k++;
        }
    }
    x->n = k;
}

/* n more approved of grant id (until as given): 0, or -1 out of memory. The
 * entries past their time are given up when the table is full; it grows only
 * when they were less than half of it. */
static inline int tally_add(struct tally_table *x, const char *id, uint32_t n, int64_t until, int64_t now,
                            bool (*live)(const char *id)) {
    struct cap_tally *t = tally_find(x, id);
    if (t) { t->total += n; return 0; }
    if (x->n == x->cap) {
        tally_prune(x, now, live);
        if (x->n > x->cap / 2 || !x->cap) {
            size_t m = x->cap ? x->cap * 2 : TALLY_MIN;
            struct cap_tally *nt = realloc(x->t, m * sizeof *nt);
            if (nt) { x->t = nt; x->cap = m; }
            else if (x->n == x->cap) return -1;
        }
    }
    t = &x->t[x->n++];
    memset(t, 0, sizeof *t);
    strncpy(t->id, id, sizeof t->id - 1);
    t->total = n;
    t->until = until;
    return 0;
}

#endif
