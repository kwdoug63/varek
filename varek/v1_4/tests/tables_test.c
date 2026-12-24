/* SPDX-License-Identifier: MIT
 *
 * tables_test.c: warden_tables.h (v1.58 step 1, docs/security/v1.58-gemini-
 * enterprise.md, D12) against plain models that keep everything, as the
 * Warden did until v1.58. Random operations: the bounded table must give the
 * model's answer each time, and stay within its bound. make test-tables
 */
#include "../warden_tables.h"
#include <stdio.h>

static int fails;
static void check(bool ok, const char *what) {
    printf("  %s   %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) fails = 1;
}

static uint64_t rs = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(uint32_t n) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint32_t)(rs >> 32) % n; }

/* ---- hand-offs ---- */
#define NID 120000
static uint8_t  m_state[NID + 1];
static uint16_t m_port[NID + 1];

/* ids 1..NID, some never announced; waiting ones reported in random order,
 * at most `late` ids behind; one id in `lost` never reported, dropped when
 * `late` behind (as px_expire_handoffs does by time) */
static void handoffs(uint32_t late, uint32_t lost, size_t bound, const char *what) {
    struct ho_table t = HO_TABLE_INIT;
    memset(m_state, 0, sizeof m_state);
    size_t peak = 0;
    uint64_t bad = 0;
    static uint64_t wait[1 << 17];
    size_t nw = 0;
    for (uint64_t id = 1; id <= NID; id++) {
        if (rnd(50)) {
            if (ho_full(&t, id)) {
                struct ho_entry *h;
                while ((h = ho_advance(&t, id)) && id - t.low > late) { m_state[t.low] = 3; h->state = 3; }
            }
            struct ho_entry *h = ho_put(&t, id);
            if (!h) { bad++; break; }
            m_state[id] = 1;
            h->port = m_port[id] = (uint16_t)rnd(65536);
            h->subj = (int)(id % 7);
            if (!lost || rnd(lost)) wait[nw++] = id;
        }
        while (nw && (nw > late / 2 || rnd(3) == 0)) {
            size_t k = rnd((uint32_t)nw);
            if (nw > late / 2)                               /* the oldest first, so none is `late` behind */
                for (size_t i = 0; i < nw && i < 64; i++) { size_t j = rnd((uint32_t)nw); if (wait[j] < wait[k]) k = j; }
            uint64_t r = wait[k];
            wait[k] = wait[--nw];
            struct ho_entry *h = ho_waiting(&t, r);
            if (!h != (m_state[r] != 1)) bad++;
            else if (h) {
                if (h->port != m_port[r] || h->subj != (int)(r % 7)) bad++;
                h->state = m_state[r] = 2;
            }
        }
        uint64_t q = 1 + rnd((uint32_t)id + 5);              /* any id, old or not yet given */
        if ((ho_waiting(&t, q) != NULL) != (q <= NID && m_state[q] == 1)) bad++;
        if (id % 997 == 0)                                   /* and every recent one */
            for (uint64_t r = id > 3000 ? id - 3000 : 1; r <= id; r++)
                if ((ho_waiting(&t, r) != NULL) != (m_state[r] == 1)) bad++;
        if (t.cap > peak) peak = t.cap;
    }
    char m[256];
    snprintf(m, sizeof m, "hand-offs, %s: %d ids, each answer the unbounded model's (%llu differ), the table at most "
             "%zu entries (bound %zu)", what, NID, (unsigned long long)bad, peak, bound);
    check(bad == 0 && peak <= bound, m);
    free(t.e);
}

/* ---- the capped approvals ---- */
#define NAP 20000
static struct { uint32_t total; int64_t until; } m_ap[NAP];
static uint64_t live_ids[64];
static void name(uint64_t k, char id[65]) { snprintf(id, 65, "%064llx", (unsigned long long)k); }
static bool live(const char *id) {
    uint64_t k = strtoull(id + 48, NULL, 16);
    for (int i = 0; i < 64; i++) if (live_ids[i] == k + 1) return true;
    return false;
}

static void approvals(void) {
    struct tally_table x = { 0 };
    int64_t now = 1000000;
    uint64_t bad = 0, reused = 0, refused_old = 0;
    size_t peak = 0;
    char id[65];
    for (uint64_t k = 0; k < NAP; k++) {
        now += rnd(3);                                       /* about one a second, each for 300 s */
        name(k, id);
        m_ap[k].until = now + 1 + rnd(300);
        m_ap[k].total = 1 + rnd(5);
        if (tally_unknown(&x, id, m_ap[k].until)) bad++;     /* the clock only moves on: never refused */
        if (tally_add(&x, id, m_ap[k].total, m_ap[k].until, now, live) < 0) { bad++; break; }
        if (rnd(8) == 0) live_ids[rnd(64)] = k + 1;          /* some stay live past their time */
        for (int j = 0; j < 4; j++) {                        /* any text again, at any time */
            uint64_t r = k - rnd((uint32_t)(k < 1000 ? k + 1 : 1000));
            name(r, id);
            const struct cap_tally *t = tally_find(&x, id);
            if (t) { if (t->total != m_ap[r].total) bad++; else reused++; }
            else if (!tally_unknown(&x, id, m_ap[r].until)) bad++;   /* given up: refused, not approved anew */
            else if (m_ap[r].until > now) bad++;                     /* never before its time */
            else refused_old++;
        }
        for (int i = 0; i < 64; i++)                         /* a live one's tally is kept */
            if (live_ids[i]) { name(live_ids[i] - 1, id); if (!tally_find(&x, id)) bad++; }
        if (x.cap > peak) peak = x.cap;
    }
    char m[256];
    snprintf(m, sizeof m, "approvals: %d texts, each kept until its time and while its grant is live, then refused "
             "(%llu found, %llu refused, %llu wrong), the table at most %zu entries", NAP, (unsigned long long)reused,
             (unsigned long long)refused_old, (unsigned long long)bad, peak);
    check(bad == 0 && reused && refused_old && peak <= 2048, m);
    free(x.t);
}

int main(void) {
    handoffs(1, 0, HO_MIN, "each reported at once");
    handoffs(400, 0, HO_MIN, "reported in any order, up to 200 waiting");
    handoffs(400, 100, HO_MIN, "one in 100 never reported, dropped later");
    handoffs(20000, 0, 65536, "10,000 waiting at once");
    approvals();
    return fails;
}
