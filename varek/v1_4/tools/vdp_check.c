// SPDX-License-Identifier: MIT
// vdp_check.c — command-line front end to the Warden's SMT decision procedure
// (smt_decide.c), linked from the same source the Warden runs. Used by the
// solver cross-check (tools/smt_crosscheck.py) and the verdict-distribution
// harness (tools/verdict_harness.py), and by operators to lint a policy.
//
//   vdp_check <policy> lint
//       Human-readable: parse errors, and every rule that can never fire,
//       each (v1.53, D9) with a second line naming the earlier lines that
//       decide its actions first. Exit 0 if the policy parses and no rule is DEAD, 1 if some rule is
//       DEAD, 2 on a parse error.
//   vdp_check <policy> analyze [automaton]
//       One JSON line per rule: {"index","line","kind","verb","reach"}, plus
//       for a REACHABLE rule a witness: "witness" (hex string) and "flags"
//       (the rule is the first to hold on that pair), and for UNKNOWN the
//       budget that was hit ("why"); v1.53 (D9): for a DEAD rule, the lines
//       that decide its actions first ("decided_by", ascending) and whether
//       every query for them was decided ("decided_by_complete"). With `automaton`, every path and exec
//       rule is decided by the automaton search (testing: the cross-check
//       runs both methods on the same policies).
//   vdp_check <policy> labels
//       v1.46 step 1: one line per label, `label NAME sticky|open LINE`, then
//       one per rule that names one, `rule LINE gain=NAMES need=NAMES` ('-'
//       for none), as this parser read them.
//   vdp_check <policy> batch
//       Reads queries from stdin, one per line:
//           <path|host|exec|request|mcp> <flags|-> <hex-encoded string, or '=' if empty> [@<subject>]
//       flags is a decimal or 0x-hex 32-bit value, or '-' for symbolic flags.
//       v1.46 step 1: a token labels=NAME[,NAME...] after the string decides
//       the query with those labels held (vdp_decide_lbl; with grants,
//       vdp_decide_grant_lbl: v1.46 step 4).
//       Writes one JSON line per query: {"verdict","rule","line","why"}, and
//       for a SATISFIED verdict (v1.15) its certificate's witness "w" in the
//       vdp_cert_check input form ('-', 'c:<offset>' or 'g:<a>-<b>,...';
//       "!" if no witness could be built).

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../smt_decide.h"
#include "../shared_domains.h"
#include <errno.h>
#include <fcntl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static vdp_policy_t g_pol;
static int hexval(int c);

/* hex into a NUL-terminated string ("=" for the empty one): its length, or -1 */
static int unhex(const char *h, char *out, size_t outn) {
    if (!strcmp(h, "=")) { out[0] = '\0'; return 0; }
    size_t hl = strlen(h), o = 0;
    if (hl % 2 || hl / 2 >= outn) return -1;
    for (size_t i = 0; i < hl; i += 2) {
        int a = hexval(h[i]), b = hexval(h[i + 1]);
        if (a < 0 || b < 0 || (a == 0 && b == 0)) return -1;
        out[o++] = (char)(a * 16 + b);
    }
    out[o] = '\0';
    return (int)o;
}
/* v1.42: the grants batch decides within (batch GRANT_FILE...) */
#define MAX_GRANTS 16
static vdp_grant_t *g_grants[MAX_GRANTS];
static size_t g_ngrants;

static void print_witness(const char *key, const vdp_cert_t *c, int rc) {
    if (rc < 0) printf(",\"%s\":\"!\"", key);
    else if (c->wkind == VDP_WIT_OFFSET) printf(",\"%s\":\"c:%u\"", key, c->off);
    else if (c->wkind == VDP_WIT_SPANS) {
        printf(",\"%s\":\"g:", key);
        for (uint32_t k = 0; k < c->nspan; k++)
            printf("%s%u-%u", k ? "," : "", c->span[k][0], c->span[k][1]);
        printf("\"");
    } else printf(",\"%s\":\"-\"", key);
}

/* v1.42: read a grant file against g_pol; NULL with the reason on stderr */
static vdp_grant_t *load_grant(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "grant %s: %s\n", path, strerror(errno)); return NULL; }
    static char buf[VDP_GRANT_TEXT_MAX + 2];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    vdp_grant_t *g = calloc(1, sizeof *g);
    char err[512];
    if (!g) return NULL;
    if (vdp_grant_parse(&g_pol, buf, n, g, err, sizeof err) < 0) {
        fprintf(stderr, "grant %s: %s\n", path, err);
        free(g);
        return NULL;
    }
    return g;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_kind(const char *k, vdp_kind_t *out) {
    if (!strcmp(k, "path")) { *out = VDP_KIND_PATH; return 0; }
    if (!strcmp(k, "host")) { *out = VDP_KIND_HOST; return 0; }
    if (!strcmp(k, "exec")) { *out = VDP_KIND_EXEC; return 0; }
    if (!strcmp(k, "request")) { *out = VDP_KIND_REQUEST; return 0; }     /* v1.26.1 */
    if (!strcmp(k, "mcp")) { *out = VDP_KIND_MCP; return 0; }             /* v1.31 */
    return -1;
}

static int do_batch(void) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    static char s[VDP_STR_MAX + 64];
    while ((n = getline(&line, &cap, stdin)) >= 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        if (n == 0) continue;
        char *save = NULL;
        char *k = strtok_r(line, " ", &save);
        char *fl = strtok_r(NULL, " ", &save);
        char *hx = strtok_r(NULL, " ", &save);
        char *sj = NULL, *lb = NULL, *t;         /* v1.31: @N, the calling subject (default @0) */
        bool extra = false;
        while ((t = strtok_r(NULL, " ", &save))) {   /* v1.46 step 1: labels=NAME[,NAME...] */
            if (!strncmp(t, "labels=", 7) && !lb) lb = t + 7;
            else if (t[0] == '@' && !sj) sj = t;
            else extra = true;
        }
        if (!hx || !strcmp(hx, "=")) hx = "";   /* empty string (absent, or '=') */
        char *send = NULL;
        long subj = sj ? (sj[0] == '@' ? strtol(sj + 1, &send, 10) : -1) : 0;
        if (extra || (sj && (subj < 0 || subj > 1000 || !send || *send || send == sj + 1))) {
            printf("{\"error\":\"bad subject\"}\n");
            continue;
        }
        uint64_t held = 0;
        if (lb && vdp_label_set(&g_pol, lb, &held) < 0) {
            printf("{\"error\":\"bad labels\"}\n");
            continue;
        }
        vdp_kind_t kind;
        if (!k || !fl || parse_kind(k, &kind) < 0) {
            printf("{\"error\":\"bad query\"}\n");
            continue;
        }
        bool has_flags = strcmp(fl, "-") != 0;
        uint32_t flags = has_flags ? (uint32_t)strtoul(fl, NULL, 0) : 0;
        size_t hl = strlen(hx);
        if (hl % 2 || hl / 2 > sizeof s - 1) {
            printf("{\"error\":\"bad hex\"}\n");
            continue;
        }
        size_t sl = 0;
        int bad = 0;
        for (size_t i = 0; i < hl; i += 2) {
            int a = hexval(hx[i]), b = hexval(hx[i + 1]);
            if (a < 0 || b < 0) { bad = 1; break; }
            s[sl++] = (char)(a * 16 + b);
        }
        s[sl] = '\0';
        if (bad || memchr(s, '\0', sl)) { printf("{\"error\":\"bad hex\"}\n"); continue; }
        int ri, gi = -1, gr = -1;
        vdp_why_t why;
        vdp_verdict_t v = g_ngrants
            ? vdp_decide_grant_lbl(&g_pol, (const vdp_grant_t *const *)g_grants, g_ngrants, (int)subj, held, kind, s,
                               flags, has_flags, &ri, &why, &gi, &gr)
            : vdp_decide_lbl(&g_pol, (int)subj, held, kind, s, flags, has_flags, &ri, &why);
        printf("{\"verdict\":\"%s\",\"rule\":%d,\"line\":%d,\"why\":\"%s\"",
               vdp_verdict_name(v), ri, ri >= 0 ? g_pol.rules[ri].line : -1,
               vdp_why_name(why));
        /* v1.42: the deciding rule's verb, when one rule decided */
        if (ri >= 0) printf(",\"verb\":\"%s\"", vdp_verb_name(g_pol.rules[ri].verb));
        if (v == VDP_SATISFIED) {
            vdp_cert_t c;
            int crc = vdp_certificate_lbl(&g_pol, ri, held, s, &c);
            print_witness("w", &c, crc);
            if (gi >= 0) {
                /* v1.42: allowed under grant gi: its rule, and the certificate's second half */
                vdp_cert_t gc;
                int grc = vdp_grant_certificate(g_grants[gi], gr, s, &gc);
                printf(",\"grant\":%d,\"grant_rule\":%d,\"grant_line\":%d", gi, gr,
                       gr >= 0 ? g_grants[gi]->lines[gr] : -1);
                print_witness("gw", &gc, grc);
            }
        }
        printf("}\n");
    }
    free(line);
    fflush(stdout);
    return 0;
}

/* v1.53 (D9): the covering lines of DEAD rule i, as lint's second line
 * (after "decided first by ") or as analyze's list. Returns the count;
 * *und: a query not decided. */
static size_t covering(size_t i, int *lines, bool *und) {
    static size_t idx[VDP_MAX_RULES];
    int n = vdp_rule_decided_by(&g_pol, i, idx, VDP_MAX_RULES, und);
    for (int k = 0; k < n && k < VDP_MAX_RULES; k++) lines[k] = g_pol.rules[idx[k]].line;
    return (size_t)n;
}

static const char *reach_name(vdp_reach_t r) {
    return r == VDP_REACHABLE ? "REACHABLE" : r == VDP_DEAD ? "DEAD" : "UNKNOWN";
}

int main(int argc, char **argv) {
    bool batch = argc >= 3 && !strcmp(argv[2], "batch"), grant = argc == 4 && !strcmp(argv[2], "grant");
    if (argc != 3 && !(argc == 4 && !strcmp(argv[2], "analyze") && !strcmp(argv[3], "automaton")) &&
        !(batch && argc <= 3 + MAX_GRANTS) && !grant) {
        fprintf(stderr, "usage: %s <policy> lint|analyze [automaton]|batch [GRANT...]|grant GRANT|launches|mounts|openas|credentials|identity|labels|approvers|args|pointers|object|canon|policy-pointers|narrow|propose|hook|copilot-map|chatgpt-routes|gemini-routes\n", argv[0]);
        return 2;
    }
    if (argc == 4 && !batch && !grant) vdp_reach_force_automaton = true;
    char err[512];
    if (vdp_policy_load(argv[1], &g_pol, err, sizeof err) < 0) {
        if (!strcmp(argv[2], "lint")) fprintf(stderr, "policy error: %s\n", err);
        else printf("{\"error\":\"policy\",\"detail\":\"%s\"}\n", "parse");
        if (strcmp(argv[2], "lint")) fprintf(stderr, "policy error: %s\n", err);
        return 2;
    }
    if (batch) {
        /* v1.42: batch GRANT...: the queries are decided within these grants */
        for (int i = 3; i < argc; i++) {
            vdp_grant_t *g = load_grant(argv[i]);
            if (!g) return 2;
            g_grants[g_ngrants++] = g;
        }
        return do_batch();
    }
    /* v1.42: grant FILE: read a grant against the policy, and say what it holds */
    if (grant) {
        vdp_grant_t *g = load_grant(argv[3]);
        if (!g) return 2;
        printf("{\"ok\":true,\"step_up_line\":%d,\"rules\":%zu,\"count\":%u,\"until\":%lld,"
               "\"user\":\"%s\",\"subagent\":\"%s\",\"run\":\"%s\",\"lines\":[",
               g->su_line, g->n, g->count, (long long)g->until, g->user, g->subagent, g->run);
        for (size_t i = 0; i < g->n; i++) printf("%s%d", i ? "," : "", g->lines[i]);
        printf("]}\n");
        return 0;
    }
    /* v1.47 step 1: the approvers as this parser read them, the lines
     * `vdp_cert_check POLICY approvers` prints, so the two can be compared */
    if (!strcmp(argv[2], "approvers")) {
        for (size_t k = 0; k < g_pol.napprovers; k++)
            printf("approver %s %s %s %d\n", g_pol.approvers[k].key, g_pol.approvers[k].group,
                   g_pol.approvers[k].name[0] ? g_pol.approvers[k].name : "-", g_pol.approvers[k].line);
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (r->verb == VDP_STEP_UP || (r->verb == VDP_DEFER && r->su_escalate))
                printf("rule %d %s\n", r->line, r->su_approvers[0] ? r->su_approvers : "-");
        }
        if (g_pol.unk_line) printf("unknown %d %s\n", g_pol.unk_line, g_pol.unk_approvers[0] ? g_pol.unk_approvers : "-");
        for (size_t i = 0; i < g_pol.n; i++)
            if (g_pol.rules[i].su_idp[0]) printf("rule-idp %d %s\n", g_pol.rules[i].line, g_pol.rules[i].su_idp);
        if (g_pol.unk_idp[0]) printf("unknown-idp %d %s\n", g_pol.unk_line, g_pol.unk_idp);
        if (g_pol.op_idp[0]) printf("outside-idp %d %s\n", g_pol.op_line, g_pol.op_idp);
        for (size_t k = 0; k < g_pol.napv_issuers; k++)
            printf("approver-issuer %d %s %s %s %s\n", g_pol.apv_issuers[k].line, g_pol.apv_issuers[k].iss,
                   g_pol.apv_issuers[k].aud, g_pol.apv_issuers[k].jwks[0] ? g_pol.apv_issuers[k].jwks : "-",
                   g_pol.apv_issuers[k].groups);
        /* v1.51 step 1 (docs/security/v1.51-grant-count.md, D1): each grantable
         * line's cap, only where it has one */
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (r->su_single_use) printf("rule-cap %d single_use\n", r->line);
            else if (r->su_max_count) printf("rule-cap %d %u\n", r->line, r->su_max_count);
        }
        if (g_pol.unk_single_use) printf("unknown-cap %d single_use\n", g_pol.unk_line);
        else if (g_pol.unk_max_count) printf("unknown-cap %d %u\n", g_pol.unk_line, g_pol.unk_max_count);
        return 0;
    }
    /* v1.48 step 1: the two halves of the object a call with arguments is
     * decided on, for the cross-check. `pointers`: each stdin line is
     * "HEX(base) [@SUBJ]"; the answer is "-" when no rule names arguments
     * for that base, else "needed" and the pointers vdp_mcp_pointers gives,
     * tab-separated; v1.54 (D4): then "@now" when vdp_mcp_needs_now. `object`: each line is "HEX(base) EXTRA [HEX(ptr):STATE[:HEX(value)]...]";
     * the answer is vdp_mcp_args_object's object in hex, or "error". */
    /* v1.48 step 2: a value as the proxy reports it (mcp_args.h), "s HEX"
     * (a string's decoded bytes, in NFC) or "l HEX" (a number, true, false
     * or null as written), in canonical JSON (hex), or "error"; and
     * `policy-pointers`, what the Warden sends the proxy (one a line) */
    if (!strcmp(argv[2], "canon")) {
        char *ln = NULL;
        size_t lc = 0;
        ssize_t ll;
        static char buf[VDP_STR_MAX * 4 + 64], out[VDP_STR_MAX + 64];
        while ((ll = getline(&ln, &lc, stdin)) >= 0) {
            while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
            int n = ll > 2 && (ln[0] == 's' || ln[0] == 'l') && ln[1] == ' ' ? unhex(ln + 2, buf, sizeof buf) : -1;
            /* unhex refuses a NUL byte; a string may hold one (\u0000) */
            if (n < 0 && ll > 2 && ln[0] == 's') {
                size_t hl = strlen(ln + 2);
                n = -1;
                if (!(hl % 2) && hl / 2 < sizeof buf) {
                    n = 0;
                    for (size_t i = 0; i < hl; i += 2) {
                        int a = hexval(ln[2 + i]), b = hexval(ln[3 + i]);
                        if (a < 0 || b < 0) { n = -1; break; }
                        buf[n++] = (char)(a * 16 + b);
                    }
                }
            }
            int ol = n < 0 ? -1 : ln[0] == 's' ? vdp_mcp_json_str(buf, (size_t)n, out, sizeof out)
                                              : vdp_mcp_json_canon(buf, (size_t)n, false, out, sizeof out);
            if (ol < 0) { printf("error\n"); continue; }
            for (int k = 0; k < ol; k++) printf("%02x", (unsigned char)out[k]);
            printf("\n");
        }
        free(ln);
        return 0;
    }
    /* v1.48 step 4: each stdin line "RULE HEX(object)": the object narrowed
     * by rule RULE's drops and sets (vdp_mcp_narrow), in hex; "none" when the
     * rule has none; "error" when it cannot be */
    if (!strcmp(argv[2], "narrow")) {
        char *ln = NULL;
        size_t lc = 0;
        ssize_t ll;
        static char obj[VDP_STR_MAX + 64], out[VDP_STR_MAX + 64];
        while ((ll = getline(&ln, &lc, stdin)) >= 0) {
            while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
            char *save = NULL, *ri = strtok_r(ln, " ", &save), *h = strtok_r(NULL, " ", &save);
            if (!ri || !h || unhex(h, obj, sizeof obj) < 0) { printf("error\n"); continue; }
            int r = vdp_mcp_narrow(&g_pol, (size_t)strtoul(ri, NULL, 10), obj, out, sizeof out);
            if (r < 0) { printf("error\n"); continue; }
            if (r == 0) { printf("none\n"); continue; }
            for (int k = 0; k < r; k++) printf("%02x", (unsigned char)out[k]);
            printf("\n");
        }
        free(ln);
        return 0;
    }
    /* v1.48 step 5: each stdin line "RULE HEX(object)": the arguments of the
     * grant a step_up rule RULE (its index) proposes for a call of that
     * object (vdp_mcp_grant_args), in hex ("=": none); "error WHY" when it
     * cannot */
    if (!strcmp(argv[2], "propose")) {
        char *ln = NULL;
        size_t lc = 0;
        ssize_t ll;
        static char obj[VDP_STR_MAX + 64], out[16384];
        while ((ll = getline(&ln, &lc, stdin)) >= 0) {
            while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
            char *save = NULL, *ri = strtok_r(ln, " ", &save), *h = strtok_r(NULL, " ", &save);
            size_t i = ri ? (size_t)strtoul(ri, NULL, 10) : 0;
            if (!ri || !h || unhex(h, obj, sizeof obj) < 0 || i >= g_pol.n) { printf("error input\n"); continue; }
            const char *why = NULL;
            int r = vdp_mcp_grant_args(&g_pol.rules[i], obj, out, sizeof out, &why);
            if (r < 0) { printf("error %s\n", why ? why : "?"); continue; }
            if (r == 0) { printf("=\n"); continue; }
            for (int k = 0; k < r; k++) printf("%02x", (unsigned char)out[k]);
            printf("\n");
        }
        free(ln);
        return 0;
    }
    if (!strcmp(argv[2], "policy-pointers")) {
        static char pp[64][VDP_ARG_PTR + 1];
        int n = vdp_mcp_policy_pointers(&g_pol, pp, 64);
        if (n < 0) { printf("over\n"); return 1; }
        for (int k = 0; k < n; k++) printf("%s\n", pp[k]);
        return 0;
    }
    if (!strcmp(argv[2], "pointers") || !strcmp(argv[2], "object")) {
        bool ptrs = argv[2][0] == 'p';
        char *ln = NULL;
        size_t lc = 0;
        ssize_t ll;
        static char buf[VDP_STR_MAX + 64], out[VDP_STR_MAX + 64];
        static char pbuf[64][VDP_ARG_PTR + 1], vbuf[64][VDP_STR_MAX + 1];
        static char implied[64][VDP_ARG_PTR + 1];
        while ((ll = getline(&ln, &lc, stdin)) >= 0) {
            while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
            char *save = NULL, *t = strtok_r(ln, " ", &save);
            if (!t || unhex(t, buf, sizeof buf) < 0) { printf("error\n"); continue; }
            if (ptrs) {
                char *sj = strtok_r(NULL, " ", &save);
                int subj = sj && sj[0] == '@' ? atoi(sj + 1) : 0;
                const char *pp[64];
                bool needed;
                int n = vdp_mcp_pointers(&g_pol, subj, buf, pp, 64, implied, 64, &needed);
                if (n < 0) { printf("error\n"); continue; }
                printf("%s", needed ? "needed" : "-");
                for (int k = 0; k < n; k++) printf("\t%s", pp[k]);
                printf(vdp_mcp_needs_now(&g_pol, subj, buf) ? "\t@now\n" : "\n");
                continue;
            }
            char *ex = strtok_r(NULL, " ", &save);
            vdp_mcp_seg_t seg[64];
            size_t ns = 0;
            bool bad = !ex;
            while (!bad && (t = strtok_r(NULL, " ", &save))) {
                char *c1 = strchr(t, ':'), *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
                if (!c1 || ns == 64) { bad = true; break; }
                *c1 = '\0';
                if (c2) *c2 = '\0';
                if (unhex(t, pbuf[ns], sizeof pbuf[ns]) < 0 || (c2 && unhex(c2 + 1, vbuf[ns], sizeof vbuf[ns]) < 0)) { bad = true; break; }
                seg[ns].ptr = pbuf[ns];
                seg[ns].state = atoi(c1 + 1);
                seg[ns].val = c2 ? vbuf[ns] : NULL;
                ns++;
            }
            int ol = bad ? -1 : vdp_mcp_args_object(buf, seg, ns, (unsigned)strtoul(ex, NULL, 10), out, sizeof out);
            if (ol < 0) { printf("error\n"); continue; }
            for (int k = 0; k < ol; k++) printf("%02x", (unsigned char)out[k]);
            printf("\n");
        }
        free(ln);
        return 0;
    }
    /* v1.48 step 1: each mcp rule's arguments as this parser read them, the
     * lines `vdp_cert_check POLICY args` and the oracle print, so the three
     * can be compared: `args LINE only|- hash|-`, then per matcher `arg LINE
     * POINTER OP [VALUE...]`, tab-separated (a value: canonical JSON for eq,
     * in and set; LO..HI; a prefix's or glob's string as decoded) */
    if (!strcmp(argv[2], "args")) {
        static const char *const arg_ops[] = { "?", "eq", "in", "range", "prefix", "glob", "absent", "drop", "set", "bind",
                                               "cmp", "time" };
        static const char *const cmp_ops[] = { "?", "eq", "ne", "lt", "le", "gt", "ge" };
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (!r->args) continue;
            printf("args\t%d\t%s\t%s\n", r->line, r->args->only ? "only" : "-", r->args->hash ? "hash" : "-");
            for (int k = 0; k < r->args->n; k++) {
                const vdp_arg_t *g = &r->args->a[k];
                printf("arg\t%d\t%s\t%s", r->line, g->ptr, arg_ops[g->op]);
                if (g->op == VDP_ARG_RANGE) printf("\t%lld..%lld", g->lo, g->hi);
                else if (g->op == VDP_ARG_CMP) printf("\t%s\t%s", cmp_ops[g->cop], g->ptr2);      /* v1.54 */
                else if (g->op == VDP_ARG_TIME) {
                    char tt[96];
                    vdp_arg_time_text(g, tt, sizeof tt);
                    printf("\t%s", tt);
                }
                else for (int q = 0; q < g->nval; q++) printf("\t%s", g->val[q]);
                printf("\n");
            }
        }
        return 0;
    }
    /* v1.55 step 1: the policy's `hook` line, as this parser read it
     * (vdp_cert_check and the oracle print the same line) */
    if (!strcmp(argv[2], "hook")) {
        if (g_pol.hook_chatgpt)                                     /* v1.57 step 1 */
            printf("hook chatgpt %s %s %s %s %d\n", g_pol.hook_issuer, g_pol.hook_base,
                   g_pol.hook_clients[0] ? g_pol.hook_clients : "-",
                   g_pol.hook_user_header[0] ? g_pol.hook_user_header : "-", g_pol.hook_line);
        else if (g_pol.hook_gemini)                                 /* v1.58 step 1 */
            printf("hook gemini %s %s %s %s %s %d\n", g_pol.hook_issuer, g_pol.hook_base,
                   g_pol.hook_aud[0] ? g_pol.hook_aud : "-", g_pol.hook_clients,
                   g_pol.hook_user_header[0] ? g_pol.hook_user_header : "-", g_pol.hook_line);
        else if (g_pol.hook_agw)                                    /* v1.60 step 1 */
            printf("hook agent-gateway %s %d\n", g_pol.hook_gateway, g_pol.hook_line);
        else if (g_pol.hook_copilot)                                /* v1.56 step 1 */
            printf("hook copilot %s %s %s %s %s %d\n", g_pol.hook_tenant, g_pol.hook_app, g_pol.hook_aud,
                   g_pol.hook_envs[0] ? g_pol.hook_envs : "-", g_pol.hook_agents[0] ? g_pol.hook_agents : "-",
                   g_pol.hook_line);
        else if (g_pol.hook_line) printf("hook claude %s %d\n", g_pol.hook_tenant, g_pol.hook_line);
        else printf("none\n");
        return 0;
    }
    /* v1.56 step 1 (D3): the address each Copilot Studio tool type on stdin
     * (one a line) maps to, or "unmapped" (the oracle maps them alike) */
    if (!strcmp(argv[2], "copilot-map")) {
        char *ln = NULL;
        size_t lc = 0;
        ssize_t got;
        while ((got = getline(&ln, &lc, stdin)) >= 0) {
            if (got > 0 && ln[got - 1] == '\n') ln[--got] = '\0';
            char url[128];
            if (memchr(ln, '\0', (size_t)got) || vdp_copilot_tool_url(ln, url, sizeof url))
                printf("unmapped\n");
            else
                printf("%s\n", url);
        }
        free(ln);
        return 0;
    }
    /* v1.57 step 1 (D12): each gateway's route under the `hook chatgpt`
     * base, the URL ChatGPT is given for it (a token's aud must equal it),
     * one a line: ROUTE<TAB>GATEWAY (the oracle prints the same lines).
     * v1.58 step 1: gemini-routes, a `hook gemini` policy's */
    if (!strcmp(argv[2], "chatgpt-routes") || !strcmp(argv[2], "gemini-routes")) {
        const bool gem = argv[2][0] == 'g';
        if (gem ? !g_pol.hook_gemini : !g_pol.hook_chatgpt) {
            fprintf(stderr, "%s: the policy has no `hook %s` line\n", argv[1], gem ? "gemini" : "chatgpt");
            return 1;
        }
        for (size_t g = 0; g < g_pol.ngw; g++) {
            char ru[VDP_HOOK_ROUTE_MAX + 1];
            if (vdp_hook_route(&g_pol, g, ru, sizeof ru) < 0) {
                fprintf(stderr, "%s: gateway %s has no route\n", argv[1], g_pol.gw_url[g]);
                return 1;
            }
            printf("%s\t%s\n", ru, g_pol.gw_url[g]);
        }
        return 0;
    }
    /* v1.60 step 2: the policy's `mcp gateway` lines, a server a line
     * (`varek hooks check --platform agent-gateway` writes Google's rules from them) */
    if (!strcmp(argv[2], "gateways")) {
        for (size_t g = 0; g < g_pol.ngw; g++) printf("%s\n", g_pol.gw_url[g]);
        return 0;
    }
    /* v1.46 step 1: the labels and the rules that name them, as this parser
     * read them (vdp_cert_check and the oracle print the same lines) */
    if (!strcmp(argv[2], "labels")) {
        for (size_t k = 0; k < g_pol.nlabels; k++)
            printf("label %s %s %d\n", g_pol.labels[k].name, g_pol.labels[k].open ? "open" : "sticky",
                   g_pol.labels[k].line);
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (!r->lbl_gain && !r->lbl_need) continue;
            printf("rule %d", r->line);
            const uint64_t sets[2] = { r->lbl_gain, r->lbl_need };
            for (int w = 0; w < 2; w++) {
                printf(" %s=", w ? "need" : "gain");
                bool any = false;
                for (size_t k = 0; k < g_pol.nlabels; k++)
                    if (sets[w] >> k & 1) { printf("%s%s", any ? "," : "", g_pol.labels[k].name); any = true; }
                if (!any) printf("-");
            }
            printf("\n");
        }
        return 0;
    }
    /* v1.27: are launches after the first decided (require warden 1.27)? */
    if (!strcmp(argv[2], "launches")) {
        printf("%s\n", g_pol.launches ? "on" : "off");
        return 0;
    }
    /* v1.32: will the Warden mount anything (launches decided and a path
     * rule that writes somewhere absolute: the noexec mounts, as
     * noexec_build lists them; a rule no directory bounds makes the Warden
     * refuse, counted as mounting)? varek run's container check */
    if (!strcmp(argv[2], "mounts")) {
        bool w = false;
        for (size_t i = 0; g_pol.launches && i < g_pol.n; i++) {
            char t[4096];
            bool exact;
            if (vdp_rule_may_write(&g_pol.rules[i]) &&
                (vdp_rule_noexec_target(&g_pol.rules[i], t, sizeof t, &exact) < 0 || t[0])) w = true;
        }
        printf("%s\n", w ? "on" : "off");
        return 0;
    }
    /* v1.29: are files opened with the agent's credentials (require warden 1.29)? */
    if (!strcmp(argv[2], "openas")) {
        printf("%s\n", g_pol.open_as_agent ? "on" : "off");
        return 0;
    }
    /* v1.28: the credentials and the rules that carry them, as this parser
     * read them (the certificate checker and the cross-check oracle print the
     * same lines; the cross-check compares them) */
    if (!strcmp(argv[2], "credentials")) {
        static const char *const kStore[] = { "", "file", "vault", "aws-sm" };
        for (size_t k = 0; k < g_pol.ncreds; k++)
            printf("credential %s %s %s\n", g_pol.creds[k].name, kStore[g_pol.creds[k].store], g_pol.creds[k].ref);
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (r->cred)
                printf("rule %d %s %s %s\n", r->line, g_pol.creds[r->cred - 1].name, r->cred_hdr,
                       r->cred_scheme[0] ? r->cred_scheme : "-");
        }
        /* v1.31: an MCP access token's audience */
        for (size_t k = 0; k < g_pol.ncreds; k++)
            if (g_pol.creds[k].audience[0])
                printf("audience %s %s %s\n", g_pol.creds[k].name, g_pol.creds[k].audience,
                       g_pol.creds[k].opaque ? "opaque" : "-");
        return 0;
    }
    /* v1.28.1: the identities the run trusts and the sub-agents, as this
     * parser read them (vdp_cert_check and the oracle print the same) */
    if (!strcmp(argv[2], "identity")) {
        for (size_t k = 0; k < g_pol.nissuers; k++)
            printf("issuer %s %s %s\n", g_pol.issuers[k].iss, g_pol.issuers[k].aud,
                   g_pol.issuers[k].jwks[0] ? g_pol.issuers[k].jwks : "-");
        for (size_t k = 0; k < g_pol.nspiffe; k++)
            printf("spiffe %s %s\n", g_pol.spiffe[k].domain, g_pol.spiffe[k].bundle);
        for (size_t i = 0; i < g_pol.n; i++)
            if (g_pol.rules[i].subagent[0]) printf("subagent %d %s\n", g_pol.rules[i].line, g_pol.rules[i].subagent);
        if (g_pol.require_obo) printf("require on-behalf-of\n");
        if (g_pol.require_plan) printf("require plan\n");                 /* v1.35 step 4 */
        /* v1.31: the confined subjects, the rules for each, the MCP resources */
        for (size_t k = 0; k < g_pol.nsubjects; k++) {
            const vdp_rule_t *r = &g_pol.rules[g_pol.subjects[k].rule];
            printf("confined %zu %s %s %d %s\n", k + 1, g_pol.subjects[k].name,
                   g_pol.subjects[k].mcp ? "mcp" : "subagent", r->line, r->sha256[0] ? r->sha256 : "-");
        }
        for (size_t i = 0; i < g_pol.n; i++)
            if (g_pol.rules[i].subj) printf("for %d %d\n", g_pol.rules[i].line, g_pol.rules[i].subj);
        for (size_t k = 0; k < g_pol.nmcpres; k++)
            printf("mcp-resource %s %s\n", g_pol.mcpres[k].url, g_pol.mcpres[k].aud[0] ? g_pol.mcpres[k].aud : "-");
        return 0;
    }
    if (!strcmp(argv[2], "analyze")) {
        static char wit[VDP_STR_MAX + 1];
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            size_t wl = 0;
            uint32_t wf = 0;
            vdp_reach_t rr = vdp_rule_reachable_witness(&g_pol, i, wit, sizeof wit, &wl, &wf);
            printf("{\"index\":%zu,\"line\":%d,\"kind\":\"%s\",\"verb\":\"%s\",\"reach\":\"%s\"",
                   i, r->line, vdp_kind_name(r->kind),
                   vdp_verb_name(r->verb), reach_name(rr));
            if (rr == VDP_REACHABLE) {
                printf(",\"witness\":\"");
                for (size_t k = 0; k < wl; k++) printf("%02x", (unsigned char)wit[k]);
                printf("\",\"flags\":\"0x%x\"", wf);
            } else if (rr == VDP_REACH_UNKNOWN) {
                printf(",\"why\":\"%s\"", vdp_reach_unknown_reason());
            } else {
                /* v1.53 (D9) */
                static int lines[VDP_MAX_RULES];
                bool und = false;
                size_t n = covering(i, lines, &und);
                printf(",\"decided_by\":[");
                for (size_t k = 0; k < n; k++) printf("%s%d", k ? "," : "", lines[k]);
                printf("],\"decided_by_complete\":%s", und ? "false" : "true");
            }
            printf("}\n");
        }
        return 0;
    }
    if (!strcmp(argv[2], "lint")) {
        int dead = 0, hostnever = 0, undecided = 0;     /* v1.51.1 (D1): undecided, counted */
        for (size_t i = 0; i < g_pol.n; i++) {
            char adv[512], hw[160];
            if (vdp_rule_advisory(&g_pol.rules[i], adv, sizeof adv))
                printf("%s:%d: note: %s\n", argv[1], g_pol.rules[i].line, adv);
            /* v1.27: an interpreter or shell allowed to launch, or a file both
             * launched and written */
            if (vdp_exec_advisory(&g_pol, i, adv, sizeof adv))
                printf("%s:%d: note: %s\n", argv[1], g_pol.rules[i].line, adv);
            /* v1.51.1 (D2): an argument an approval under a step_up rule can't bind */
            for (int j = 0; vdp_step_up_unbound(&g_pol, i, j, adv, sizeof adv); j++)
                printf("%s:%d: note: %s\n", argv[1], g_pol.rules[i].line, adv);
            /* v1.21: a host rule whose constant no connect can produce (a
             * non-canonical spelling, or a v1.24 host name without `require
             * warden 1.24`) matches nothing: counted, and
             * lint fails, as for a rule that can never fire. */
            if (g_pol.rules[i].kind == VDP_KIND_HOST &&
                !vdp_host_rule_ok(&g_pol.rules[i], hw, sizeof hw))
                hostnever++;
            /* v1.55 step 1 (D11): the .hooks.invalid addresses are a hook
             * policy's (D2, D3), and no connection reaches one (RFC 6761);
             * without the policy's `hook` line no frame does either. And a
             * hook policy decides only mcp rules: frames carry no file,
             * launch or connection. */
            const vdp_rule_t *hr = &g_pol.rules[i];
            size_t hhl = strlen(hr->req_host), hsl = sizeof ".hooks.invalid" - 1;
            if ((!g_pol.hook_line || g_pol.hook_copilot || vdp_hook_gateways(&g_pol)) && hr->kind == VDP_KIND_MCP &&
                (!strcmp(hr->req_host, "hooks.invalid") ||
                 (hhl > hsl && !strcmp(hr->req_host + hhl - hsl, ".hooks.invalid")))) {
                printf("%s:%d: mcp rule can never fire: %s is a Claude Enterprise hook address, and the "
                       "policy has no `hook claude` line\n", argv[1], hr->line, hr->req_host);
                dead++;
                continue;
            }
            /* v1.56 step 1 (D3, D11): and the .copilot.invalid addresses are a
             * `hook copilot` policy's, each https://KIND.copilot.invalid/ with
             * KIND one label (vdp_copilot_tool_url); Copilot Studio names no
             * server, so such a policy's calls are on those addresses only */
            size_t csl = sizeof ".copilot.invalid" - 1;
            bool on_cop = !strcmp(hr->req_host, "copilot.invalid") ||
                          (hhl > csl && !strcmp(hr->req_host + hhl - csl, ".copilot.invalid"));
            if (hr->kind == VDP_KIND_MCP && on_cop && !g_pol.hook_copilot) {
                printf("%s:%d: mcp rule can never fire: %s is a Copilot Studio tool address, and the "
                       "policy has no `hook copilot` line\n", argv[1], hr->line, hr->req_host);
                dead++;
                continue;
            }
            if (hr->kind == VDP_KIND_MCP && g_pol.hook_copilot && !on_cop) {
                printf("%s:%d: mcp rule can never fire: Copilot Studio names no server, so a `hook copilot` "
                       "policy's calls are on https://KIND.copilot.invalid/ addresses only\n", argv[1], hr->line);
                dead++;
                continue;
            }
            if (hr->kind == VDP_KIND_MCP && on_cop) {
                char want[300];
                size_t kl = hhl > csl ? hhl - csl : 0;
                bool one = kl >= 1 && kl <= 63 && strspn(hr->req_host, "abcdefghijklmnopqrstuvwxyz0123456789") == kl;
                snprintf(want, sizeof want, "https://%.253s:443/#", hr->req_host);
                if (!one || strncmp(hr->s.c, want, strlen(want))) {
                    printf("%s:%d: mcp rule can never fire: no tool maps to it; a Copilot Studio tool's address is "
                           "https://KIND.copilot.invalid/, KIND one label of a-z 0-9, on port 443, at the path /\n",
                           argv[1], hr->line);
                    dead++;
                    continue;
                }
            }
            /* v1.57 step 1 (D2): a `hook chatgpt` policy's calls are on its
             * gateways only: ChatGPT reaches a server through its route
             * (v1.58 step 1: and Gemini; v1.60 step 1: Agent Gateway's calls
             * are decided at the servers its policy names) */
            if (hr->kind == VDP_KIND_MCP && vdp_hook_gateways(&g_pol) && !on_cop) {
                bool on_gw = false;
                for (size_t g = 0; g < g_pol.ngw; g++) {
                    size_t ul = strlen(g_pol.gw_url[g]);
                    if (!strncmp(hr->s.c, g_pol.gw_url[g], ul) && hr->s.c[ul] == '#') on_gw = true;
                }
                if (!on_gw) {
                    printf("%s:%d: mcp rule can never fire: a `hook %s` policy's calls are on its "
                           "`mcp gateway` servers only, and this rule names none of them\n", argv[1], hr->line,
                           g_pol.hook_agw ? "agent-gateway" : g_pol.hook_gemini ? "gemini" : "chatgpt");
                    dead++;
                    continue;
                }
            }
            if (g_pol.hook_line && hr->kind != VDP_KIND_MCP) {
                printf("%s:%d: %s rule can never fire: a policy with a `hook` line decides only mcp rules\n",
                       argv[1], hr->line, vdp_kind_name(hr->kind));
                dead++;
                continue;
            }
            /* v1.26.1: a request rule whose exact host no host rule allows on
             * its port is never reached: the connection is refused first */
            if ((g_pol.rules[i].kind == VDP_KIND_REQUEST || g_pol.rules[i].kind == VDP_KIND_MCP) &&
                vdp_request_host_refused(&g_pol, i, hw, sizeof hw)) {
                printf("%s:%d: %s rule can never fire: %s\n", argv[1], g_pol.rules[i].line,
                       vdp_kind_name(g_pol.rules[i].kind), hw);
                dead++;
                continue;
            }
            vdp_reach_t rr = vdp_rule_reachable(&g_pol, i);
            if (rr == VDP_DEAD) {
                const vdp_rule_t *r = &g_pol.rules[i];
                printf("%s:%d: %s %s %s%s can never fire (every action it matches is decided "
                       "by an earlier rule, or it matches no string within the length bound)\n",
                       argv[1], r->line, vdp_verb_name(r->verb),
                       vdp_kind_name(r->kind), vdp_matcher_prefix(r), r->s.c);
                /* v1.53 (D9): the earlier lines that decide its actions first */
                static int lines[VDP_MAX_RULES];
                bool und = false;
                size_t n = covering(i, lines, &und);
                printf("%s:%d: ", argv[1], r->line);
                if (n) {
                    printf("decided first by line%s ", n > 1 ? "s" : "");
                    for (size_t k = 0; k < n; k++) printf("%s%d", k ? ", " : "", lines[k]);
                    printf("%s\n", und ? " (and perhaps others: not decided)" : "");
                } else if (und)
                    printf("the lines that decide it first are not decided\n");
                else
                    printf("decided first by no line: it matches no action within the length bound\n");
                dead++;
            } else if (rr == VDP_REACH_UNKNOWN) {
                printf("%s:%d: reachability not decided (%s)\n", argv[1], g_pol.rules[i].line,
                    vdp_reach_unknown_text());
                undecided++;
            }
        }
        /* v1.31: a confined subject no rule is written for: every call it makes
         * is refused (a note; a server needs at least its loader and libraries) */
        for (size_t k = 0; k < g_pol.nsubjects; k++) {
            bool any = false;
            for (size_t i = 0; i < g_pol.n && !any; i++) any = g_pol.rules[i].subj == (int)k + 1;
            if (!any)
                printf("%s:%d: note: no rule is written for %s (for=%s): every call it makes is refused\n",
                       argv[1], g_pol.subjects[k].line, g_pol.subjects[k].name, g_pol.subjects[k].name);
        }
        /* v1.31 review: a confined subject's file, or a directory above it, that
         * any subject's rules let be written: the Warden refuses to start (the
         * file could be replaced); say so here, and fail */
        int replaceable = 0;
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (!r->confined_subj || r->kind != VDP_KIND_EXEC || r->s.c[0] != '/') continue;
            char d[VDP_STR_MAX + 1];
            snprintf(d, sizeof d, "%s", r->s.c);
            bool hit = false;
            for (;;) {
                static const uint32_t kW[] = { O_WRONLY, O_RDWR, O_WRONLY | O_CREAT | O_TRUNC, O_RDWR | O_CREAT };
                for (size_t j = 0; j <= g_pol.nsubjects && !hit; j++)
                    for (size_t f = 0; f < sizeof kW / sizeof kW[0] && !hit; f++)
                        for (size_t h = 0; h <= g_pol.nlabels && !hit; h++) {   /* v1.46 step 2: under any set held */
                            int ri = -1;
                            vdp_why_t wy;
                            hit = vdp_decide_lbl(&g_pol, (int)j, h ? (uint64_t)1 << (h - 1) : 0, VDP_KIND_PATH, d,
                                                 kW[f], true, &ri, &wy) == VDP_SATISFIED;
                        }
                if (hit) break;
                char *sl = strrchr(d, '/');
                if (!sl) break;
                if (sl == d) { if (!d[1]) break; d[1] = '\0'; continue; }
                *sl = '\0';
            }
            if (hit) {
                printf("%s:%d: %s's file %s could be replaced: the policy lets %s be written; the Warden "
                       "refuses to start\n", argv[1], r->line, r->subagent, r->s.c, d);
                replaceable++;
            }
        }
        /* v1.31 review: an mcp rule's METHOD is a path glob, so '*' does not
         * match '/': `deny mcp URL * NAME` misses tools/call (a note) */
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (r->kind != VDP_KIND_MCP) continue;
            const char *m = strchr(r->s.c, '#');
            const char *e = m ? strchr(m + 1, '#') : NULL;
            if (!m || !e) continue;
            bool star = false, slash = false, dstar = false;
            for (const char *q = m + 1; q < e; q++) {
                star |= *q == '*';
                slash |= *q == '/';
                dstar |= q[0] == '*' && q + 1 < e && q[1] == '*';
            }
            if (star && !slash && !dstar)
                printf("%s:%d: note: the method %.*s matches no method with a '/' (tools/call, resources/read): "
                       "'*' does not match '/'; write ** or the method\n", argv[1], r->line, (int)(e - m - 1), m + 1);
        }
        /* v1.25: an allow wildcard over a shared domain is refused at load
         * (shared_domains.h), as the Warden refuses it; lint names the entry. */
        int shared = 0;
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (r->kind != VDP_KIND_HOST || !r->s.wild || r->verb != VDP_ALLOW) continue;
            static sd_lists_t *lists;
            static int tried;
            char why[512], psl[4096], var[4096], suf[512];
            if (!tried) {
                tried = 1;
                if (sd_default_path("public_suffix_list.dat", psl, sizeof psl) < 0 ||
                    sd_default_path("varek_shared_domains.txt", var, sizeof var) < 0)
                    snprintf(why, sizeof why, "the shared-domain lists (data/) were not found");
                else
                    lists = sd_load(psl, var, why, sizeof why);
                if (!lists) printf("%s: %s; wildcard host rules cannot be checked\n", argv[1], why);
            }
            if (!lists) { shared++; continue; }
            if (sd_wildcard_suffix(r->s.c, suf, sizeof suf) == 0 &&
                sd_refuses(lists, suf, why, sizeof why)) {
                printf("%s:%d: allow host *.%s is refused: %s\n", argv[1], r->line, suf, why);
                shared++;
            }
        }
        /* v1.27 review: with launches on, an allow exec rule the Warden cannot
         * expand to a set of files refuses its start; say so here, and fail */
        int noexpand = 0;
        for (size_t i = 0; g_pol.launches && i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (r->kind != VDP_KIND_EXEC || r->verb != VDP_ALLOW) continue;
            const char *c = r->s.c, *why = NULL;
            size_t cl = strlen(c);
            if (r->s.op != VDP_STR_EQ && r->s.op != VDP_STR_PREFIX && r->s.op != VDP_STR_GLOB)
                why = "a suffix or contains rule cannot be expanded to the files it admits";
            else if (r->s.op == VDP_STR_GLOB && c[0] != '/')
                why = "a glob must start with a directory (\"/...\") to be expanded";
            else if (c[0] == '/' && (strstr(c, "/./") || strstr(c, "/../") || strstr(c, "//") ||
                     (cl >= 2 && !strcmp(c + cl - 2, "/.")) || (cl >= 3 && !strcmp(c + cl - 3, "/.."))))
                why = "its path holds a \".\" or \"..\" segment or \"//\"; launches are decided on names "
                      "without them";
            if (why) {
                printf("%s:%d: allow exec is refused by the Warden at start: %s\n", argv[1], r->line, why);
                noexpand++;
            }
        }
        /* v1.27: exec rules without the opt-in decide only the first launch */
        for (size_t i = 0; !g_pol.launches && i < g_pol.n; i++)
            if (g_pol.rules[i].kind == VDP_KIND_EXEC && g_pol.rules[i].verb == VDP_ALLOW) {
                printf("%s:%d: note: exec rules take effect for launches after the first only with "
                       "`require warden 1.27`; without it every later launch is refused\n",
                       argv[1], g_pol.rules[i].line);
                break;
            }
        /* v1.46 step 1: labels no rule confers, holding= rules that never
         * take part, and a sticky label under which no egress is allowed */
        uint64_t conferred = 0;
        for (size_t i = 0; i < g_pol.n; i++) conferred |= g_pol.rules[i].lbl_gain;
        for (size_t k = 0; k < g_pol.nlabels; k++)
            if (!(conferred >> k & 1))
                printf("%s:%d: note: label %s is declared, but no rule confers it (label=%s): no run holds it\n",
                       argv[1], g_pol.labels[k].line, g_pol.labels[k].name, g_pol.labels[k].name);
        for (size_t i = 0; i < g_pol.n; i++) {
            const vdp_rule_t *r = &g_pol.rules[i];
            if (r->lbl_need && !(r->lbl_need & conferred))
                printf("%s:%d: note: no rule confers a label this rule's holding= names: it never takes part\n",
                       argv[1], r->line);
        }
        for (size_t k = 0; k < g_pol.nlabels; k++) {
            uint64_t b = (uint64_t)1 << k;
            if (!(g_pol.sticky & b) || !(conferred & b)) continue;
            bool named = false;
            for (size_t i = 0; i < g_pol.n && !named; i++) {
                const vdp_rule_t *r = &g_pol.rules[i];
                named = (r->lbl_need & b) && r->verb != VDP_DENY &&
                        (r->kind == VDP_KIND_HOST || r->kind == VDP_KIND_REQUEST || r->kind == VDP_KIND_MCP);
            }
            if (!named)
                printf("%s:%d: note: while %s is held, no host, request or mcp rule but a deny takes part (it is "
                       "sticky): every connect, request and MCP call is refused; name the exceptions with "
                       "holding=%s, or declare it `label %s open`\n", argv[1], g_pol.labels[k].line,
                       g_pol.labels[k].name, g_pol.labels[k].name, g_pol.labels[k].name);
        }
        /* v1.28: a credential no request rule carries is fetched for nothing */
        for (size_t k = 0; k < g_pol.ncreds; k++) {
            bool used = false;
            for (size_t i = 0; !used && i < g_pol.n; i++) used = g_pol.rules[i].cred == (int)k + 1;
            if (!used)
                printf("%s:%d: note: credential %s is named, but no request or mcp rule carries it\n",
                       argv[1], g_pol.creds[k].line, g_pol.creds[k].name);
        }
        /* v1.58 step 1 (D3): one audience for every route: a token meant for
         * one server is accepted at each */
        if (g_pol.hook_gemini && g_pol.hook_aud[0] && g_pol.ngw > 1)
            printf("%s:%d: note: with audience=, a user's token is accepted on each of this policy's %zu gateways' "
                   "routes; leave audience= out (a token's aud is then its route), or give each server its own "
                   "policy, to keep a token to one server\n", argv[1], g_pol.hook_line, g_pol.ngw);
        /* v1.28.1: `require on-behalf-of` with no trusted issuer: no token can
         * be verified, so no run can start; and a `trust issuer` line without
         * `require on-behalf-of` is used only when the operator gives a token */
        if (g_pol.require_obo && !g_pol.nissuers && !g_pol.nmcpres)       /* v1.31: or an MCP resource */
            printf("%s: note: require on-behalf-of, but no issuer is trusted (trust issuer ...): no run can "
                   "start\n", argv[1]);
        /* v1.16: the policy's glob size against the cap that bounds the work
         * of one decision (4,096 tokens x a 4,095-byte string). */
        printf("%s: glob tokens %zu of %d\n", argv[1], vdp_policy_glob_tokens(&g_pol),
               VDP_GLOB_MAX_TOTAL);
        /* v1.51.1 (D1): the rules not decided, when there are any; the words
         * before them as they were, so a match on " 0 can never fire" holds */
        char und[48] = "";
        if (undecided) snprintf(und, sizeof und, ", %d not decided", undecided);
        if (hostnever)
            printf("%s: %zu rules, %d can never fire%s, %d host rules can never match a connect\n",
                   argv[1], g_pol.n, dead, und, hostnever);
        else
            printf("%s: %zu rules, %d can never fire%s\n", argv[1], g_pol.n, dead, und);
        if (shared)
            printf("%s: %d wildcard host rules refused (shared domains)\n", argv[1], shared);
        return dead || hostnever || shared || noexpand || replaceable ? 1 : 0;
    }
    fprintf(stderr, "unknown mode %s\n", argv[2]);
    return 2;
}
