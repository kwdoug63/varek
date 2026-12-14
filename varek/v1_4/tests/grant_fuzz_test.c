// SPDX-License-Identifier: MIT
/*
 * grant_fuzz_test.c — v1.51 (docs/security/v1.51-grant-count.md, ship
 * gate): the two grant parsers, the decision procedure's vdp_grant_parse
 * and the certificate checker's vdpc_grant_load, on mutated grant texts
 * under a policy with capped and uncapped lines, under ASan and UBSan.
 *
 * For each text: both parsers accept it or both refuse it (the Warden takes
 * a grant only when both read it); when both accept it, they agree on its
 * line, its count and whether it names a run; and a grant under a capped
 * line has a count of 1 to the cap, and under single_use names its run.
 * v1.53 (docs/security/v1.53-bind.md, D8): a step_up mcp rule that binds
 * /to, and texts whose rule names it, by value or with bind; a grant whose
 * rule binds is refused by both (a grant names the values it allows).
 *
 *   grant_fuzz_test fuzz N     N mutated texts from the corpus (make fuzz-grant)
 *   (built with -DGF_LIBFUZZER: libFuzzer's entry point, make fuzz-grant-libfuzzer)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../smt_decide.h"
#include "../checker/vdp_checker.h"

/* lines 2 to 7: a capped step_up rule, a single_use one, an uncapped one, a
 * defer rule with escalate and a cap, and the on unknown line with one;
 * line 10 (v1.53): a step_up mcp rule deciding on /n and binding /to */
static const char POLICY[] =
    "require warden 1.53\n"
    "step_up path /srv/a/ max_count=2\n"
    "step_up path /srv/b/ single_use\n"
    "step_up host 10.0.0.1:443\n"
    "defer path /srv/d/ until=/run/varek/ok escalate max_count=3\n"
    "allow exec /usr/bin/true\n"
    "on unknown defer escalate max_count=1\n"
    "proxy inspect\n"
    "allow host t.example:443\n"
    "step_up mcp https://t.example/mcp tools/call send arg /n range 1..9 arg /to bind\n";

static vdp_policy_t VP;
static vdpc_policy_t CP;

#define RUN "for run=0123456789abcdef0123456789abcdef\n"
static const char *CORPUS[] = {
    "grant\nstep_up line 2\nallow path exact /srv/a/x readonly\ncount 1\n",
    "grant\nstep_up line 2\nallow path exact /srv/a/x readonly\ncount 2\nuntil 2030-01-01T00:00:00Z\n",
    "grant\nstep_up line 3\nallow path exact /srv/b/y readonly\n" RUN "count 1\nuntil 2030-01-01T00:00:00Z\n",
    "grant\nstep_up line 4\nallow host 10.0.0.1:443\nuntil 2030-01-01T00:00:00Z\n",
    "grant\nstep_up line 4\nallow host 10.0.0.1:443\n" RUN "count 7\n",
    "grant\nstep_up line 5\nallow path exact /srv/d/z\ncount 3\n",
    "grant\nstep_up line 7\nallow exec /usr/bin/env\ncount 1\n",
    "grant\n# a comment\nstep_up line 2\nallow path /srv/a/q/ readonly\nallow path exact /srv/a/r\ncount 1\n",
    "grant\nstep_up line 10\nallow mcp https://t.example/mcp tools/call send arg /n =3 arg /to =\"a\"\ncount 1\n",
    "grant\nstep_up line 10\nallow mcp https://t.example/mcp tools/call send arg /n =3 arg /to absent\n" RUN "count 1\n",
};

/* v1.53: texts both parsers refuse (a grant's rule binds nothing) */
static const char *REFUSED[] = {
    "grant\nstep_up line 10\nallow mcp https://t.example/mcp tools/call send arg /n =3 arg /to bind\ncount 1\n",
    "grant\nstep_up line 10\nallow mcp https://t.example/mcp tools/call send arg /to bind\ncount 1\n",
};

static const char PIECES[][56] = {
    "count ", "count 1\n", "count 2\n", "count 3\n", "count 0\n", "count 1000001\n", "count 02\n",
    "until 2030-01-01T00:00:00Z\n", "until 1999-01-01T00:00:00Z\n", RUN, "for user=alice\n", "for run=\n",
    "step_up line 2\n", "step_up line 3\n", "step_up line 4\n", "step_up line 7\n", "step_up line -1\n",
    "allow path exact /srv/b/y readonly\n", "allow host 10.0.0.1:443\n", "single_use", "max_count=1",
    "\n", " ", "#", "\r", "0", "1", "9", "grant\n", "holding phi\n",
    "step_up line 10\n", "allow mcp https://t.example/mcp tools/call send", " arg /to bind", " arg /n bind",
    " arg /to =\"b\"", " arg /n =3", " arg /to absent", " only", " arg /x =1",
};

/* v1.53: whether an allow line of d holds an `arg P bind` */
static int binds(const uint8_t *d, size_t n) {
    for (size_t i = 0; i < n; ) {
        size_t e = i;
        while (e < n && d[e] != '\n') e++;
        if (e - i > 6 && !memcmp(d + i, "allow ", 6)) {
            /* the tokens, split at spaces, as the grant's rule is */
            const char *t[64];
            size_t tl[64], nt = 0;
            for (size_t k = i; k < e && nt < 64; ) {
                while (k < e && d[k] == ' ') k++;
                size_t b = k;
                while (k < e && d[k] != ' ') k++;
                if (k > b) { t[nt] = (const char *)d + b; tl[nt++] = k - b; }
            }
            for (size_t k = 0; k + 2 < nt; k++)
                if (tl[k] == 3 && !memcmp(t[k], "arg", 3) && tl[k + 2] == 4 && !memcmp(t[k + 2], "bind", 4))
                    return 1;
        }
        i = e + 1;
    }
    return 0;
}

static int fail(const char *what, const uint8_t *d, size_t n) {
    fprintf(stderr, "grant_fuzz_test: %s, for the text:\n", what);
    fwrite(d, 1, n, stderr);
    fputs("\n---\n", stderr);
    return -1;
}

/* 0 if both parsers' readings of d hold to the invariants, -1 if not */
static int check(const uint8_t *d, size_t n, long *accepted) {
    vdp_grant_t vg;
    vdpc_grant_t cg;
    char ve[300], ce[300];
    memset(&vg, 0, sizeof vg);
    memset(&cg, 0, sizeof cg);
    int va = vdp_grant_parse(&VP, (const char *)d, n, &vg, ve, sizeof ve) == 0;
    int ca = vdpc_grant_load(&CP, (const char *)d, n, &cg, ce, sizeof ce) == 0;
    int rc = 0;
    if (va != ca) {
        char m[700];
        snprintf(m, sizeof m, "the procedure %s it (%s), the checker %s it (%s)", va ? "accepts" : "refuses",
                 va ? "-" : ve, ca ? "accepts" : "refuses", ca ? "-" : ce);
        rc = fail(m, d, n);
    } else if (va) {
        if (accepted) (*accepted)++;
        uint32_t cap = vg.su_unknown ? VP.unk_max_count : VP.rules[vg.su_rule].su_max_count;
        int one = vg.su_unknown ? VP.unk_single_use : VP.rules[vg.su_rule].su_single_use;
        if (vg.su_unknown != cg.su_unknown || (!vg.su_unknown && vg.su_rule != cg.su_rule))
            rc = fail("the parsers read it under different lines", d, n);
        else if (vg.count != cg.count)
            rc = fail("the parsers read different counts", d, n);
        else if ((vg.run[0] != 0) != cg.run)
            rc = fail("the parsers disagree on whether it names a run", d, n);
        else if (cap && (vg.count < 1 || vg.count > cap))
            rc = fail("accepted under a capped line with no count, or one past the cap", d, n);
        else if (one && (cap != 1 || !vg.run[0]))
            rc = fail("accepted under a single_use line without its run, or with a cap other than 1", d, n);
        else if (binds(d, n))
            rc = fail("accepted a grant whose rule binds (v1.53: a grant names values)", d, n);
    }
    if (va) vdp_grant_free(&vg);
    if (ca) vdpc_grant_free(&cg);
    return rc;
}

static int load(void) {
    char e[300];
    if (vdp_policy_load_mem("grant_fuzz", POLICY, strlen(POLICY), &VP, e, sizeof e) != 0) {
        fprintf(stderr, "grant_fuzz_test: the procedure refuses the policy: %s\n", e);
        return -1;
    }
    if (vdpc_load("grant_fuzz", POLICY, strlen(POLICY), &CP, e, sizeof e) != 0) {
        fprintf(stderr, "grant_fuzz_test: the checker refuses the policy: %s\n", e);
        return -1;
    }
    if (VP.rules[0].su_max_count != 2 || !VP.rules[1].su_single_use || VP.rules[2].su_max_count ||
        VP.rules[3].su_max_count != 3 || VP.unk_max_count != 1) {
        fprintf(stderr, "grant_fuzz_test: the policy's caps are not as written\n");
        return -1;
    }
    return 0;
}

#ifdef GF_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    static int loaded;
    if (!loaded) {
        if (load() < 0) abort();
        loaded = 1;
    }
    if (n <= VDP_GRANT_TEXT_MAX && check(d, n, NULL) < 0) abort();
    return 0;
}
#else

static uint32_t rnd(uint64_t *s) {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return (uint32_t)(*s >> 11);
}

static int fuzz(long iters) {
    uint64_t seed = 0x2545f4914f6cdd1dULL;
    long accepted = 0, errors = 0;
    size_t cap = 4096;
    uint8_t *buf = malloc(cap);
    if (!buf) return 1;
    for (size_t i = 0; i < sizeof CORPUS / sizeof CORPUS[0]; i++)      /* the corpus itself: each accepted */
        if (check((const uint8_t *)CORPUS[i], strlen(CORPUS[i]), &accepted) < 0) errors++;
    if (accepted != (long)(sizeof CORPUS / sizeof CORPUS[0])) {
        fprintf(stderr, "grant_fuzz_test: the corpus is not all accepted (%ld of %zu)\n", accepted,
                sizeof CORPUS / sizeof CORPUS[0]);
        free(buf);
        return 1;
    }
    for (size_t i = 0; i < sizeof REFUSED / sizeof REFUSED[0]; i++) {  /* v1.53: each refused, by both */
        long a = 0;
        if (check((const uint8_t *)REFUSED[i], strlen(REFUSED[i]), &a) < 0 || a) {
            fprintf(stderr, "grant_fuzz_test: a text whose rule binds is not refused by both: %s", REFUSED[i]);
            free(buf);
            return 1;
        }
    }
    accepted = 0;
    for (long it = 0; it < iters && errors < 5; it++) {
        const char *base = CORPUS[rnd(&seed) % (sizeof CORPUS / sizeof CORPUS[0])];
        size_t n = strlen(base);
        memcpy(buf, base, n);
        int muts = 1 + (int)(rnd(&seed) % 4);
        for (int m = 0; m < muts; m++) {
            size_t at = n ? rnd(&seed) % (n + 1) : 0;
            uint32_t how = rnd(&seed) % 4;
            if (how == 0 && n && at < n) {                          /* delete a run of bytes */
                size_t k = 1 + rnd(&seed) % 12;
                if (at + k > n) k = n - at;
                memmove(buf + at, buf + at + k, n - at - k);
                n -= k;
            } else if (how == 1 && n && at < n) {                   /* delete to the end of the line */
                size_t e = at;
                while (e < n && buf[e] != '\n') e++;
                memmove(buf + at, buf + e, n - e);
                n -= e - at;
            } else {                                                /* insert a piece, or a byte */
                const char *pc = PIECES[rnd(&seed) % (sizeof PIECES / sizeof PIECES[0])];
                char one[2] = { (char)(rnd(&seed) & 0xff), 0 };
                size_t k = how == 2 ? strlen(pc) : 1;
                const char *src = how == 2 ? pc : one;
                if (n + k > cap - 1) continue;
                memmove(buf + at + k, buf + at, n - at);
                memcpy(buf + at, src, k);
                n += k;
            }
        }
        if (check(buf, n, &accepted) < 0) errors++;
    }
    free(buf);
    printf("grant_fuzz_test: %ld texts, %ld accepted by both parsers, %ld disagreements or cap faults\n",
           iters, accepted, errors);
    return errors ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "fuzz") != 0) {
        fprintf(stderr, "usage: grant_fuzz_test fuzz N\n");
        return 2;
    }
    if (load() < 0) return 1;
    int rc = fuzz(atol(argv[2]));
    vdp_policy_free(&VP);
    vdpc_free(&CP);
    return rc;
}
#endif
