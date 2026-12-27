// SPDX-License-Identifier: MIT
// vdp_cert_check.c — command-line front end to the certificate checker
// (checker/vdp_checker.c), the same code the Warden runs before every ALLOW.
// It links the checker only, never the decision procedure.
//
//   vdp_cert_check <policy> digest
//       Print the policy's SHA-256 (the digest the Warden records in run_start).
//   vdp_cert_check <policy> batch
//       Read certificates from stdin, one per line:
//           <path|host|exec|request|mcp> <flags|-> <hex string> <rule> <witness> [@<subject>]
//       flags is 0x-hex or decimal, '-' for a symbolic (any-flags) claim; the
//       hex string is '=' for the empty string;
//       witness is '-' (none), 'c:<offset>' (contains) or 'g:<a>-<b>,...'
//       (glob spans, possibly none: 'g:'). Writes one JSON line per
//       certificate: {"check":"ok"} or {"check":"reject","why":"..."}.
//       v1.46 step 1: labels=NAME[,NAME...] after the string checks it with
//       those labels held (vdpc_check_lbl), and cert-labels=NAME[,...] gives
//       the certificate's own set (the run's if not given; testing a forged
//       one); neither with grant=.
//   vdp_cert_check <policy> labels
//       v1.46 step 1: the labels and the rules that name them, as vdp_check
//       labels prints them, by this parser's reading.
//   vdp_cert_check <policy> holds
//       Read hex strings ('=' for the empty string) from stdin, one per line;
//       write one line of '0'/'1' per string, one character per rule: does
//       that rule's constant match, by the checker's own matchers (testing).
//   vdp_cert_check <policy> kinds
//       v1.24: one line, one character per rule: p (path), h (host) or e
//       (exec), by the checker's own parse (varek_audit.py uses it with holds
//       to confirm that no earlier host rule holds on a connect's other
//       candidates).
//   vdp_cert_check <policy> openable
//       v1.16.1: read absolute paths from stdin, one per line. For each, print
//       "openable <path>" if some open(2) flags value of an open of that path
//       is decided by an allow rule (the agent could open it), else
//       "closed <path>", with <path> the canonical path an open would reach
//       (symlinks followed, a dangling one to its target; for a path that
//       does not exist, its deepest existing ancestor canonicalized), which
//       is what the Warden decides on. This is the check the Warden makes
//       at startup for its verdict stream, signing key and anchor
//       (tools/varek_preflight.sh uses it). Exit 1 if any path is openable.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../checker/vdp_checker.h"

#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* A decimal number of at most 10 digits (no sign, no space), <= 2^32 - 1. */
static int parse_u32(const char *s, const char **end, uint32_t *out) {
    uint64_t v = 0;
    int nd = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (uint64_t)(*s++ - '0');
        if (++nd > 10 || v > 0xffffffffULL) return -1;
    }
    if (!nd) return -1;
    *end = s;
    *out = (uint32_t)v;
    return 0;
}

/* Flags: 0x followed by 1-8 hex digits, or a decimal number. */
static int parse_flags(const char *s, uint32_t *out) {
    const char *end;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        uint32_t v = 0;
        int nd = 0;
        for (s += 2; *s; s++) {
            int h = hexval(*s);
            if (h < 0 || ++nd > 8) return -1;
            v = v * 16 + (uint32_t)h;
        }
        if (!nd) return -1;
        *out = v;
        return 0;
    }
    if (parse_u32(s, &end, out) < 0 || *end) return -1;
    return 0;
}

static int parse_witness(const char *w, vdpc_cert_t *c) {
    c->wkind = 0;
    c->nspan = 0;
    if (!strcmp(w, "-")) return 0;
    const char *end;
    if (!strncmp(w, "c:", 2)) {
        if (parse_u32(w + 2, &end, &c->off) < 0 || *end) return -1;
        c->wkind = 1;
        return 0;
    }
    if (!strncmp(w, "g:", 2)) {
        c->wkind = 2;
        const char *q = w + 2;
        while (*q) {
            if (c->nspan >= VDPC_MAX_STRETCH) return -1;
            uint32_t a, b;
            if (parse_u32(q, &end, &a) < 0 || *end != '-') return -1;
            if (parse_u32(end + 1, &end, &b) < 0 || (*end && *end != ',')) return -1;
            if (*end == ',' && !end[1]) return -1;
            c->span[c->nspan][0] = a;
            c->span[c->nspan][1] = b;
            c->nspan++;
            q = *end ? end + 1 : end;
        }
        return 0;
    }
    return -1;
}

static void json_str(const char *s) {
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        putchar(*s);
    }
}

/* The canonical path an open of p would reach, following symlinks (as a
 * shell's `2> p` does) and creating the last component if it is missing: an
 * existing path is canonicalized; a dangling symlink is followed to its
 * target; otherwise the deepest existing ancestor is canonicalized and the
 * rest appended. 0, or -1 if it cannot be told. */
static int canon_for_open(const char *p, char out[PATH_MAX], int depth) {
    if (depth > 40 || p[0] != '/' || strlen(p) >= PATH_MAX) return -1;
    if (realpath(p, out)) return 0;
    struct stat st;
    if (lstat(p, &st) == 0 && S_ISLNK(st.st_mode)) {
        char tgt[PATH_MAX], next[PATH_MAX];
        ssize_t k = readlink(p, tgt, sizeof tgt - 1);
        if (k <= 0) return -1;
        tgt[k] = '\0';
        if (tgt[0] == '/') {
            memcpy(next, tgt, (size_t)k + 1);
        } else {
            const char *slash = strrchr(p, '/');
            size_t dl = (size_t)(slash - p) + 1;              /* keep the '/' */
            if (dl + (size_t)k >= sizeof next) return -1;
            memcpy(next, p, dl);
            memcpy(next + dl, tgt, (size_t)k + 1);
        }
        return canon_for_open(next, out, depth + 1);
    }
    char buf[PATH_MAX];
    size_t len = strlen(p);
    memcpy(buf, p, len + 1);
    for (size_t i = len; i > 0; i--) {
        if (buf[i - 1] != '/' || i - 1 == len - 1) continue;
        size_t cut = i - 1;                                    /* p[cut] == '/' */
        char save = buf[cut > 0 ? cut : 1];
        if (cut == 0) { buf[1] = '\0'; } else buf[cut] = '\0';
        char rd[PATH_MAX];
        int ok = realpath(buf, rd) != NULL;
        if (cut == 0) buf[1] = save; else buf[cut] = '/';
        if (!ok) continue;
        size_t a = strcmp(rd, "/") ? strlen(rd) : 0, b = len - cut;
        if (a + b >= PATH_MAX) return -1;
        memcpy(out, rd, a);
        memcpy(out + a, p + cut, b + 1);
        return 0;
    }
    return -1;
}

/* v1.42: a grant file, read by the checker's own parser against pol */
static int load_grant_file(const vdpc_policy_t *pol, const char *path, vdpc_grant_t *g) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "%s: %s\n", path, strerror(errno)); return -1; }
    static char gb[16386];
    size_t n = fread(gb, 1, sizeof gb, f);
    fclose(f);
    char err[512];
    if (vdpc_grant_load(pol, gb, n, g, err, sizeof err) < 0) { fprintf(stderr, "%s\n", err); return -1; }
    return 0;
}

int main(int argc, char **argv) {
    /* v1.42: batch GRANT..., and grant GRANT. v1.42 step 9: or batch @LIST, a
     * file naming the grant files one a line (a long run's grants, which a
     * command line may not hold: the live grants are at most 64 at once,
     * not a run's whole) */
    bool gbatch = argc > 3 && !strcmp(argv[2], "batch");
    bool gcheck = argc == 4 && !strcmp(argv[2], "grant");
    if (gbatch || gcheck) goto args_ok;
    if (argc != 3 || (strcmp(argv[2], "digest") && strcmp(argv[2], "batch") &&
                      strcmp(argv[2], "holds") && strcmp(argv[2], "openable") &&
                      strcmp(argv[2], "kinds") && strcmp(argv[2], "rules") && strcmp(argv[2], "proxy") &&
                      strcmp(argv[2], "launches") && strcmp(argv[2], "matches") &&
                      strcmp(argv[2], "openas") &&
                      strcmp(argv[2], "credentials") && strcmp(argv[2], "identity") &&
                      strcmp(argv[2], "approvers") && strcmp(argv[2], "notify") && strcmp(argv[2], "labels") &&
                      strcmp(argv[2], "args") && strcmp(argv[2], "pointers") && strcmp(argv[2], "narrow") &&
                      strcmp(argv[2], "hook"))) {
        fprintf(stderr, "usage: %s <policy> digest|batch [GRANT...|@LIST]|grant GRANT|holds|openable|kinds|rules|matches|proxy|launches|"
                "openas|credentials|identity|approvers|notify|labels|args|pointers|narrow|hook\n", argv[0]);
        return 2;
    }
args_ok:;
    FILE *f = fopen(argv[1], "rb");
    if (!f) { fprintf(stderr, "%s: %s\n", argv[1], strerror(errno)); return 2; }
    char *buf = NULL;
    size_t len = 0, cap = 0;
    for (;;) {
        if (len == cap) {
            cap = cap ? cap * 2 : 65536;
            char *nb = realloc(buf, cap);
            if (!nb) { fclose(f); return 2; }
            buf = nb;
        }
        size_t got = fread(buf + len, 1, cap - len, f);
        len += got;
        if (got == 0) break;
    }
    fclose(f);
    vdpc_policy_t pol;
    char err[512];
    if (vdpc_load(argv[1], buf, len, &pol, err, sizeof err) < 0) {
        fprintf(stderr, "policy error: %s\n", err);
        free(buf);
        return 2;
    }
    free(buf);
    if (!strcmp(argv[2], "digest")) {
        char hex[65];
        vdpc_digest_hex(&pol, hex);
        printf("%s\n", hex);
        vdpc_free(&pol);
        return 0;
    }

    /* v1.27: "on" when launches after the first are decided (require warden
     * 1.27), else "off". varek_audit.py reads it from here. */
    if (!strcmp(argv[2], "launches")) {
        printf("%s\n", pol.launches ? "on" : "off");
        vdpc_free(&pol);
        return 0;
    }
    /* v1.29: "on" when files are opened with the agent's credentials
     * (require warden 1.29), else "off" */
    if (!strcmp(argv[2], "openas")) {
        printf("%s\n", pol.open_as_agent ? "on" : "off");
        vdpc_free(&pol);
        return 0;
    }

    /* v1.28: the credentials and the rules that carry them (vdp_check's
     * `credentials` prints the same lines from the decision procedure's
     * reading) */
    if (!strcmp(argv[2], "credentials")) {
        static const char *const kStore[] = { "", "file", "vault", "aws-sm" };
        for (size_t k = 0; k < pol.ncreds; k++)
            printf("credential %s %s %s\n", pol.creds[k].name, kStore[pol.creds[k].store], pol.creds[k].ref);
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            if (ri.cred)
                printf("rule %d %s %s %s\n", ri.line, pol.creds[ri.cred - 1].name, ri.cred_hdr,
                       ri.cred_scheme[0] ? ri.cred_scheme : "-");
        }
        /* v1.31: an MCP access token's audience */
        for (size_t k = 0; k < pol.ncreds; k++)
            if (pol.creds[k].audience[0])
                printf("audience %s %s %s\n", pol.creds[k].name, pol.creds[k].audience,
                       pol.creds[k].opaque ? "opaque" : "-");
        vdpc_free(&pol);
        return 0;
    }

    /* v1.28.1: the identities and the sub-agents (vdp_check's `identity`
     * prints the same lines from the decision procedure's reading) */
    /* v1.42 step 6: the policy's approver keys, one line each ("approver KEY
     * GROUP NAME|- LINE"), then the approvers= group of each rule a grant may
     * be under ("rule LINE GROUP|-": a step_up rule, a defer rule with
     * escalate) and of the `on unknown defer escalate` line ("unknown LINE
     * GROUP|-"). varek_audit.py checks each signed approval against them. */
    if (!strcmp(argv[2], "approvers")) {
        for (size_t k = 0; k < pol.napprovers; k++)
            printf("approver %s %s %s %d\n", pol.approvers[k].key, pol.approvers[k].group,
                   pol.approvers[k].name[0] ? pol.approvers[k].name : "-", pol.approvers[k].line);
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            if (ri.step_up || (ri.defer && ri.su_escalate))
                printf("rule %d %s\n", ri.line, ri.su_approvers && ri.su_approvers[0] ? ri.su_approvers : "-");
        }
        if (pol.unk_line) printf("unknown %d %s\n", pol.unk_line, pol.unk_approvers[0] ? pol.unk_approvers : "-");
        /* v1.47 step 1: identity providers' groups and the approver issuers */
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            if (ri.su_idp && ri.su_idp[0]) printf("rule-idp %d %s\n", ri.line, ri.su_idp);
        }
        if (pol.unk_idp[0]) printf("unknown-idp %d %s\n", pol.unk_line, pol.unk_idp);
        if (pol.op_idp[0]) printf("outside-idp %d %s\n", pol.op_line, pol.op_idp);
        for (size_t k = 0; k < pol.napv_issuers; k++)
            printf("approver-issuer %d %s %s %s %s\n", pol.apv_issuers[k].line, pol.apv_issuers[k].iss,
                   pol.apv_issuers[k].aud, pol.apv_issuers[k].jwks[0] ? pol.apv_issuers[k].jwks : "-",
                   pol.apv_issuers[k].groups);
        /* v1.51 step 1 (docs/security/v1.51-grant-count.md, D1): each grantable
         * line's cap, only where it has one */
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            if (ri.su_single_use) printf("rule-cap %d single_use\n", ri.line);
            else if (ri.su_max_count) printf("rule-cap %d %u\n", ri.line, ri.su_max_count);
        }
        if (pol.unk_single_use) printf("unknown-cap %d single_use\n", pol.unk_line);
        else if (pol.unk_max_count) printf("unknown-cap %d %u\n", pol.unk_line, pol.unk_max_count);
        vdpc_free(&pol);
        return 0;
    }

    /* v1.42 step 7: each step_up rule's notify= URL ("notify LINE URLHEX",
     * the URL's bytes in hex), for varek_audit.py's notify checks */
    if (!strcmp(argv[2], "notify")) {
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            if (!ri.step_up || !ri.su_notify || !ri.su_notify[0]) continue;
            printf("notify %d ", ri.line);
            for (const unsigned char *c = (const unsigned char *)ri.su_notify; *c; c++) printf("%02x", *c);
            printf("\n");
        }
        vdpc_free(&pol);
        return 0;
    }

    /* v1.46 step 1: the labels and the rules that name them (vdp_check labels) */
    /* v1.48 step 3: the arguments an object must carry, by this parser: each
     * stdin line "HEX(base) [@SUBJ]"; the answer "-" when no mcp rule of the
     * subject whose glob holds on the base names arguments, else "needed",
     * "hash" or "-" (one of them says record-args=hash), and the pointers
     * (theirs, and the first token of each), sorted, tab-separated. The audit
     * compares an object's segments with them. v1.54 (D4): then "@now" when
     * one of those rules has a time matcher (the object's last segment). */
    /* v1.48 step 4: each stdin line "RULE HEX(object) HEX(narrowed)": "ok"
     * when the narrowed object is the call's with exactly the rule's drops and
     * sets, and the rule holds on it (vdpc_check_narrow); else "reject WHY" */
    if (!strcmp(argv[2], "narrow")) {
        char *ln = NULL;
        size_t lc = 0;
        ssize_t ll;
        static char o1[VDPC_MAX_S + 64], o2[VDPC_MAX_S + 64];
        while ((ll = getline(&ln, &lc, stdin)) >= 0) {
            while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
            char *save = NULL, *ri = strtok_r(ln, " ", &save), *h1 = strtok_r(NULL, " ", &save),
                 *h2 = strtok_r(NULL, " ", &save);
            char *bufs[2] = { o1, o2 }, *hs[2] = { h1, h2 };
            size_t lens[2] = { 0, 0 };
            int bad = !ri || !h1 || !h2;
            for (int w = 0; !bad && w < 2; w++) {
                size_t hl = strlen(hs[w]);
                if (hl % 2 || hl / 2 >= sizeof o1) { bad = 1; break; }
                for (size_t q = 0; q < hl; q += 2) {
                    int x = hexval(hs[w][q]), y = hexval(hs[w][q + 1]);
                    if (x < 0 || y < 0) { bad = 1; break; }
                    bufs[w][lens[w]++] = (char)(x * 16 + y);
                }
                bufs[w][lens[w]] = '\0';
            }
            if (bad) { printf("reject malformed\n"); continue; }
            const char *why = "";
            if (vdpc_check_narrow(&pol, (size_t)strtoul(ri, NULL, 10), o1, lens[0], o2, lens[1], &why)) printf("ok\n");
            else printf("reject %s\n", why);
        }
        free(ln);
        vdpc_free(&pol);
        return 0;
    }
    if (!strcmp(argv[2], "pointers")) {
        char *ln = NULL;
        size_t lc = 0;
        ssize_t ll;
        static char base[VDPC_MAX_S + 64];
        static char ptrs[512][260];
        while ((ll = getline(&ln, &lc, stdin)) >= 0) {
            while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
            char *save = NULL, *h = strtok_r(ln, " ", &save), *sj = strtok_r(NULL, " ", &save);
            size_t hl = h ? strlen(h) : 0, bl = 0;
            int bad = !h || hl % 2 || hl / 2 >= sizeof base;
            for (size_t i = 0; !bad && i < hl; i += 2) {
                int x = hexval(h[i]), y = hexval(h[i + 1]);
                if (x < 0 || y < 0) bad = 1;
                else base[bl++] = (char)(x * 16 + y);
            }
            if (bad) { printf("error\n"); continue; }
            base[bl] = '\0';
            int subj = sj && sj[0] == '@' ? atoi(sj + 1) : 0;
            size_t np = 0;
            bool needed = false, hash = false, now = false;
            for (size_t i = 0; i < pol.n; i++) {
                vdpc_rule_info_t ri;
                int na = 0;
                bool only, hs;
                if (vdpc_rule_info(&pol, i, &ri) < 0 || ri.kind != VDPC_MCP || ri.subj != subj ||
                    vdpc_rule_args(&pol, i, &na, &only, &hs) != 1 || vdpc_glob_holds(&pol, i, base, bl) != 1)
                    continue;
                needed = true;
                hash = hash || hs;
                for (int kk = 0; kk < 2 * na; kk++) {
                    vdpc_arg_info_t a;
                    vdpc_rule_arg(&pol, i, kk / 2, &a);
                    now = now || a.op == VDPC_ARG_TIME;
                    if (kk % 2 && a.op != VDPC_ARG_CMP) continue;   /* v1.54: a comparison's second pointer */
                    const char *pt = kk % 2 ? a.ptr2 : a.ptr;
                    const char *sl = strchr(pt + 1, '/');
                    size_t lens[2] = { strlen(pt), sl ? (size_t)(sl - pt) : strlen(pt) };
                    for (int w = 0; w < 2; w++) {
                        bool have = false;
                        for (size_t q = 0; q < np && !have; q++)
                            have = strlen(ptrs[q]) == lens[w] && !strncmp(ptrs[q], pt, lens[w]);
                        if (!have && np < 512) { memcpy(ptrs[np], pt, lens[w]); ptrs[np][lens[w]] = '\0'; np++; }
                    }
                }
            }
            if (!needed) { printf("-\n"); continue; }
            qsort(ptrs, np, sizeof ptrs[0], (int (*)(const void *, const void *))strcmp);
            printf("needed\t%s", hash ? "hash" : "-");
            for (size_t q = 0; q < np; q++) printf("\t%s", ptrs[q]);
            printf(now ? "\t@now\n" : "\n");
        }
        free(ln);
        vdpc_free(&pol);
        return 0;
    }
    /* v1.48 step 1: each mcp rule's arguments, as `vdp_check POLICY args` prints them */
    if (!strcmp(argv[2], "args")) {
        static const char *const arg_ops[] = { "?", "eq", "in", "range", "prefix", "glob", "absent", "drop", "set", "bind",
                                               "cmp", "time" };
        static const char *const cmp_ops[] = { "?", "eq", "ne", "lt", "le", "gt", "ge" };
        static const char *const t_ops[] = { "?", "before", "after", "within" };
        for (size_t i = 0; i < pol.n; i++) {
            int na;
            bool only, hash;
            if (vdpc_rule_args(&pol, i, &na, &only, &hash) != 1) continue;
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            printf("args\t%d\t%s\t%s\n", ri.line, only ? "only" : "-", hash ? "hash" : "-");
            for (int k = 0; k < na; k++) {
                vdpc_arg_info_t a;
                vdpc_rule_arg(&pol, i, k, &a);
                printf("arg\t%d\t%s\t%s", ri.line, a.ptr, arg_ops[a.op]);
                if (a.op == VDPC_ARG_RANGE) printf("\t%lld..%lld", a.lo, a.hi);
                else if (a.op == VDPC_ARG_CMP) printf("\t%s\t%s", cmp_ops[a.cop], a.ptr2);     /* v1.54 */
                else if (a.op == VDPC_ARG_TIME) {
                    char b[2][32];
                    for (int w = 0; w < 2; w++) {
                        long long o = w ? a.hi : a.lo, m = o < 0 ? -o : o;
                        char u = m % 86400 == 0 ? 'd' : m % 3600 == 0 ? 'h' : m % 60 == 0 ? 'm' : 's';
                        long long d = u == 'd' ? 86400 : u == 'h' ? 3600 : u == 'm' ? 60 : 1;
                        if (!o) snprintf(b[w], sizeof b[w], "now");
                        else snprintf(b[w], sizeof b[w], "now%c%lld%c", o < 0 ? '-' : '+', m / d, u);
                    }
                    if (a.tk == 3) printf("\twithin %s..%s", b[0], b[1]);
                    else printf("\t%s %s", t_ops[a.tk], b[0]);
                }
                else for (int q = 0; q < a.nval; q++) printf("\t%s", a.val[q]);
                printf("\n");
            }
        }
        vdpc_free(&pol);
        return 0;
    }
    /* v1.55 step 1: the `hook` line, as vdp_check prints it */
    if (!strcmp(argv[2], "hook")) {
        if (pol.hook_chatgpt)                                       /* v1.57 step 1 */
            printf("hook chatgpt %s %s %s %s %d\n", pol.hook_issuer, pol.hook_base,
                   pol.hook_clients[0] ? pol.hook_clients : "-",
                   pol.hook_user_header[0] ? pol.hook_user_header : "-", pol.hook_line);
        else if (pol.hook_gemini)                                   /* v1.58 step 1 */
            printf("hook gemini %s %s %s %s %s %d\n", pol.hook_issuer, pol.hook_base,
                   pol.hook_aud[0] ? pol.hook_aud : "-", pol.hook_clients,
                   pol.hook_user_header[0] ? pol.hook_user_header : "-", pol.hook_line);
        else if (pol.hook_agw)                                      /* v1.60 step 1 */
            printf("hook agent-gateway %s %d\n", pol.hook_gateway, pol.hook_line);
        else if (pol.hook_copilot)                                  /* v1.56 step 1 */
            printf("hook copilot %s %s %s %s %s %d\n", pol.hook_tenant, pol.hook_app, pol.hook_aud,
                   pol.hook_envs[0] ? pol.hook_envs : "-", pol.hook_agents[0] ? pol.hook_agents : "-", pol.hook_line);
        else if (pol.hook_line) printf("hook claude %s %d\n", pol.hook_tenant, pol.hook_line);
        else printf("none\n");
        vdpc_free(&pol);
        return 0;
    }
    if (!strcmp(argv[2], "labels")) {
        for (size_t k = 0; k < pol.nlabels; k++)
            printf("label %s %s %d\n", pol.labels[k].name, pol.labels[k].open ? "open" : "sticky", pol.labels[k].line);
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            if (vdpc_rule_info(&pol, i, &ri) < 0 || (!ri.lbl_gain && !ri.lbl_need)) continue;
            printf("rule %d", ri.line);
            for (int w = 0; w < 2; w++) {
                uint64_t set = w ? ri.lbl_need : ri.lbl_gain;
                printf(" %s=", w ? "need" : "gain");
                if (!set) printf("-");
                for (size_t k = 0, any = 0; k < pol.nlabels; k++)
                    if (set >> k & 1) { printf("%s%s", any ? "," : "", pol.labels[k].name); any = 1; }
            }
            printf("\n");
        }
        vdpc_free(&pol);
        return 0;
    }
    if (!strcmp(argv[2], "identity")) {
        for (size_t k = 0; k < pol.nissuers; k++)
            printf("issuer %s %s %s\n", pol.issuers[k].iss, pol.issuers[k].aud,
                   pol.issuers[k].jwks[0] ? pol.issuers[k].jwks : "-");
        for (size_t k = 0; k < pol.nspiffe; k++)
            printf("spiffe %s %s\n", pol.spiffe[k].domain, pol.spiffe[k].bundle);
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            if (ri.subagent && ri.subagent[0]) printf("subagent %d %s\n", ri.line, ri.subagent);
        }
        if (pol.require_obo) printf("require on-behalf-of\n");
        if (pol.require_plan) printf("require plan\n");                   /* v1.35 step 4 */
        /* v1.31: the confined subjects, the rules for each, the MCP resources */
        for (size_t k = 0; k < pol.nsubjects; k++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, (size_t)pol.subjects[k].rule, &ri);
            printf("confined %zu %s %s %d %s\n", k + 1, pol.subjects[k].name, pol.subjects[k].mcp ? "mcp" : "subagent",
                   ri.line, ri.sha256 && ri.sha256[0] ? ri.sha256 : "-");
        }
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            if (ri.subj) printf("for %d %d\n", ri.line, ri.subj);
        }
        for (size_t k = 0; k < pol.nmcpres; k++)
            printf("mcp-resource %s %s\n", pol.mcpres[k].url, pol.mcpres[k].aud[0] ? pol.mcpres[k].aud : "-");
        vdpc_free(&pol);
        return 0;
    }

    if (!strcmp(argv[2], "kinds")) {
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            putchar(ri.kind == VDPC_PATH ? 'p' : ri.kind == VDPC_HOST ? 'h' : ri.kind == VDPC_REQUEST ? 'r' : ri.kind == VDPC_MCP ? 'm' : 'e');
        }
        putchar('\n');
        vdpc_free(&pol);
        return 0;
    }

    /* v1.24 review: each rule, one line: kind (p|h|e), verb (a|d), a host name
     * rule (n|-), the flag clause's mask and value (hex). v1.25 review: then a
     * wildcard (w|-), the policy line, the names= and rate= budgets as
     * written (0: the default), (v1.26.1) a request rule's max_body= (0: none),
     * and the rule's constant in hex (a request rule's: its glob). Kind r is a
     * request rule (v1.26.1). varek_audit.py
     * reads the policy's rules from here, as this parser reads the file, not
     * from the stream or its own reading of the file. */
    if (!strcmp(argv[2], "rules")) {
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            /* v1.46 step 5: a negated flag atom (write) prints its mask as ~HEX */
            printf("%c %c %c %s%x %x %c %d %u %u %u ", ri.kind == VDPC_PATH ? 'p' : ri.kind == VDPC_HOST ? 'h' : ri.kind == VDPC_REQUEST ? 'r' : ri.kind == VDPC_MCP ? 'm' : 'e',
                   ri.allow ? 'a' : ri.step_up ? 's' : ri.defer ? 'f' : 'd', ri.name ? 'n' : '-', ri.neg ? "~" : "",
                   (unsigned)ri.mask, (unsigned)ri.value,
                   ri.wild ? 'w' : '-', ri.line, (unsigned)ri.names, (unsigned)ri.rate,
                   (unsigned)ri.max_body);
            for (size_t k = 0; k < ri.clen; k++) printf("%02x", (unsigned char)ri.c[k]);
            printf("%s\n", ri.clen ? "" : "=");
        }
        vdpc_free(&pol);
        return 0;
    }

    /* v1.27.1 review: each rule's matcher, one line a rule in the order of
     * "rules": prefix, exact, suffix, contains, glob, host. varek_audit.py
     * works out from it the directory each writable rule's noexec mount is
     * for, as the Warden does (warden_noexec.inc.c). */
    if (!strcmp(argv[2], "matches")) {
        static const char *names[] = { "prefix", "exact", "suffix", "contains", "glob", "host" };
        for (size_t i = 0; i < pol.n; i++) {
            vdpc_rule_info_t ri;
            vdpc_rule_info(&pol, i, &ri);
            printf("%s\n", ri.match >= 0 && ri.match <= VDPC_M_HOST ? names[ri.match] : "?");
        }
        vdpc_free(&pol);
        return 0;
    }

    /* v1.26: the egress proxy, one line: "off", or "on" and the proxied
     * ports in force (80 443 when the policy names none), then (section 5)
     * "upstream HOST:PORT" if the policy names one. v1.26.1: "inspect" in
     * place of "on" in inspecting mode, and last "passthrough NAME..." if
     * the policy names passthrough hosts. */
    if (!strcmp(argv[2], "proxy")) {
        if (!pol.proxy) {
            /* v1.57 step 4: a `hook chatgpt` policy has gateways and no
             * `proxy on` (the Warden starts the proxy for them itself):
             * "off", then its gateways' URLs (canonical) */
            printf("off");
            if (pol.ngw) {
                printf(" gateway");
                for (size_t k = 0; k < pol.ngw; k++) printf(" %s", pol.gw_url[k]);
            }
            printf("\n");
        } else {
            const char *mode = pol.proxy_inspect ? "inspect" : "on";
            if (!pol.proxy_nports) printf("%s 80 443", mode);
            else {
                printf("%s", mode);
                for (size_t k = 0; k < pol.proxy_nports; k++) printf(" %u", pol.proxy_ports[k]);
            }
            /* v1.26 section 5: then the upstream, if any */
            if (pol.proxy_up_port) printf(" upstream %s:%u", pol.proxy_up_host, pol.proxy_up_port);
            if (pol.proxy_npass) {
                printf(" passthrough");
                for (size_t k = 0; k < pol.proxy_npass; k++) printf(" %s", pol.proxy_pass[k]);
            }
            /* v1.43: then the gateways' URLs (canonical), last */
            if (pol.ngw) {
                printf(" gateway");
                for (size_t k = 0; k < pol.ngw; k++) printf(" %s", pol.gw_url[k]);
            }
            printf("\n");
        }
        vdpc_free(&pol);
        return 0;
    }

    char *line = NULL;
    size_t lcap = 0;
    ssize_t n;
    static char s[VDPC_MAX_S + 64];
    if (!strcmp(argv[2], "openable")) {
        int any = 0;
        while ((n = getline(&line, &lcap, stdin)) >= 0) {
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
            if (n == 0) continue;
            if (line[0] != '/') { printf("error %s (not an absolute path)\n", line); any = 1; continue; }
            char rp[PATH_MAX];
            if (canon_for_open(line, rp, 0) < 0) {
                printf("error %s (cannot determine the path an open would reach)\n", line);
                any = 1;
                continue;
            }
            const char *path = rp;
            int o = vdpc_path_openable(&pol, path, strlen(path));
            printf("%s %s\n", o ? "openable" : "closed", path);
            any |= o;
        }
        free(line);
        vdpc_free(&pol);
        return any;
    }
    if (!strcmp(argv[2], "holds")) {
        while ((n = getline(&line, &lcap, stdin)) >= 0) {
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
            const char *hx = strcmp(line, "=") ? line : "";
            size_t hl = strlen(hx), sl = 0;
            int bad = (hl % 2) || hl / 2 > VDPC_MAX_S + 32;
            for (size_t i = 0; !bad && i < hl; i += 2) {
                int a = hexval(hx[i]), b = hexval(hx[i + 1]);
                if (a < 0 || b < 0) bad = 1;
                else s[sl++] = (char)(a * 16 + b);
            }
            if (bad) { printf("error\n"); continue; }
            for (size_t i = 0; i < pol.n; i++) putchar(vdpc_holds(&pol, i, s, sl) ? '1' : '0');
            putchar('\n');
        }
        free(line);
        vdpc_free(&pol);
        return 0;
    }
    /* v1.42: the grants the batch's certificates may name, in order: the
     * files on the command line, or those LIST names (batch @LIST) */
    vdpc_grant_t *grants = NULL;
    size_t ngrants = 0, gcap = 0;
    if (gcheck || gbatch) {
        char **names = NULL;
        size_t nn = 0, ncap = 0;
        bool listed = gbatch && argc == 4 && argv[3][0] == '@';
        if (listed) {
            FILE *lf = fopen(argv[3] + 1, "r");
            if (!lf) { fprintf(stderr, "%s: cannot open the grant list %s\n", argv[0], argv[3] + 1); vdpc_free(&pol); return 2; }
            char *ln = NULL;
            size_t lc = 0;
            ssize_t ll;
            while ((ll = getline(&ln, &lc, lf)) >= 0) {
                while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
                if (ll == 0) continue;
                if (nn == ncap) {
                    ncap = ncap ? ncap * 2 : 64;
                    char **nx = realloc(names, ncap * sizeof *names);
                    if (!nx) { fprintf(stderr, "%s: out of memory\n", argv[0]); fclose(lf); vdpc_free(&pol); return 2; }
                    names = nx;
                }
                names[nn] = strdup(ln);
                if (!names[nn]) { fprintf(stderr, "%s: out of memory\n", argv[0]); fclose(lf); vdpc_free(&pol); return 2; }
                nn++;
            }
            free(ln);
            fclose(lf);
        } else {
            names = argv + 3;
            nn = (size_t)(argc - 3);
        }
        for (size_t i = 0; i < nn; i++) {
            if (ngrants == gcap) {
                gcap = gcap ? gcap * 2 : 64;
                vdpc_grant_t *ng = realloc(grants, gcap * sizeof *grants);
                if (!ng) { fprintf(stderr, "%s: out of memory\n", argv[0]); vdpc_free(&pol); return 2; }
                grants = ng;
            }
            memset(&grants[ngrants], 0, sizeof grants[ngrants]);
            if (load_grant_file(&pol, names[i], &grants[ngrants]) < 0) { vdpc_free(&pol); return 2; }
            ngrants++;
        }
        if (listed) {
            for (size_t i = 0; i < nn; i++) free(names[i]);
            free(names);
        }
        if (gcheck) { printf("{\"grant\":\"ok\"}\n"); return 0; }
    }
    while ((n = getline(&line, &lcap, stdin)) >= 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        if (n == 0) continue;
        char *save = NULL;
        /* v1.46 step 1: labels=NAMES (the run's labels held) and
         * cert-labels=NAMES (the certificate's, the run's if not given), each
         * once, anywhere after the string; the other tokens are positional */
        char *tk[8], *lb = NULL, *clb = NULL, *use = NULL, *t;
        int ntk = 0, badl = 0;
        for (t = strtok_r(line, " ", &save); t; t = strtok_r(NULL, " ", &save)) {
            if (ntk >= 3 && !strncmp(t, "labels=", 7)) { badl |= lb != NULL; lb = t + 7; }
            else if (ntk >= 3 && !strncmp(t, "cert-labels=", 12)) { badl |= clb != NULL; clb = t + 12; }
            else if (ntk >= 3 && !strncmp(t, "use=", 4)) { badl |= use != NULL; use = t + 4; }   /* v1.51 step 3 */
            else if (ntk < 8) tk[ntk++] = t;
        }
        for (int i = ntk; i < 8; i++) tk[i] = NULL;
        char *k = tk[0], *fl = tk[1], *hx = tk[2], *rs = tk[3], *ws = tk[4];
        char *sj = tk[5];                               /* v1.31: @N, the calling subject (default @0) */
        /* v1.42: grant=G:RULE:WITNESS, an ALLOW under grant G (its index on
         * the command line): RULE and WITNESS are the grant's half */
        /* v1.42 step 5: `defer`, an ALLOW under a defer rule whose marker passed */
        char *gs = NULL;
        if (sj && (!strncmp(sj, "grant=", 6) || !strcmp(sj, "defer"))) { gs = sj; sj = NULL; }
        else gs = tk[6];
        if (badl || (gs && strncmp(gs, "grant=", 6) && strcmp(gs, "defer"))) { printf("{\"check\":\"error\",\"why\":\"bad input line\"}\n"); continue; }
        /* v1.51 step 3: use=K/M, a use's number and the grant's count, with grant= only */
        uint32_t uk = 0, um = 0;
        if (use) {
            const char *u1, *u2;
            if (!gs || strncmp(gs, "grant=", 6) || parse_u32(use, &u1, &uk) < 0 || *u1 != '/' ||
                parse_u32(u1 + 1, &u2, &um) < 0 || *u2) {
                printf("{\"check\":\"error\",\"why\":\"bad use\"}\n");
                continue;
            }
        }
        uint64_t held = 0, cheld = 0;
        if ((lb && vdpc_label_set(&pol, lb, &held) < 0) || (clb && vdpc_label_set(&pol, clb, &cheld) < 0)) {
            printf("{\"check\":\"error\",\"why\":\"bad labels\"}\n");
            continue;
        }
        if (!clb) cheld = held;
        bool dfr = gs && !strcmp(gs, "defer");
        if (dfr) gs = NULL;
        if (hx && !strcmp(hx, "=")) hx = (char *)"";   /* empty string */
        int kind = !k ? -1 : !strcmp(k, "path") ? VDPC_PATH : !strcmp(k, "host") ? VDPC_HOST
                 : !strcmp(k, "exec") ? VDPC_EXEC : !strcmp(k, "request") ? VDPC_REQUEST
                 : !strcmp(k, "mcp") ? VDPC_MCP : -1;
        uint32_t subj = 0;
        const char *send;
        if (sj && (sj[0] != '@' || parse_u32(sj + 1, &send, &subj) < 0 || *send || subj > 1000)) {
            printf("{\"check\":\"error\",\"why\":\"bad subject\"}\n");
            continue;
        }
        vdpc_cert_t c;
        memset(&c, 0, sizeof c);
        c.held = cheld;
        if (kind < 0 || !fl || !hx || !rs || !ws || parse_witness(ws, &c) < 0) {
            printf("{\"check\":\"error\",\"why\":\"bad input line\"}\n");
            continue;
        }
        uint32_t ru;
        const char *rend;
        if (!strcmp(rs, "-1")) c.r = -1;
        else if (parse_u32(rs, &rend, &ru) == 0 && !*rend && ru < 100000) c.r = (int)ru;
        else { printf("{\"check\":\"error\",\"why\":\"bad rule\"}\n"); continue; }
        size_t hl = strlen(hx);
        if (hl % 2 || hl / 2 > sizeof s - 1) { printf("{\"check\":\"error\",\"why\":\"bad hex\"}\n"); continue; }
        size_t sl = 0;
        int bad = 0;
        for (size_t i = 0; i < hl; i += 2) {
            int a = hexval(hx[i]), b = hexval(hx[i + 1]);
            if (a < 0 || b < 0) { bad = 1; break; }
            s[sl++] = (char)(a * 16 + b);
        }
        if (bad) { printf("{\"check\":\"error\",\"why\":\"bad hex\"}\n"); continue; }
        s[sl] = '\0';
        bool has_flags = strcmp(fl, "-") != 0;
        uint32_t flags = 0;
        if (has_flags && parse_flags(fl, &flags) < 0) {
            printf("{\"check\":\"error\",\"why\":\"bad flags\"}\n");
            continue;
        }
        char why[240];
        int ok;
        if (gs) {
            /* grant=G:RULE:WITNESS */
            uint32_t gi = 0, gr = 0;
            const char *e1, *e2;
            vdpc_cert_t gc;
            memset(&gc, 0, sizeof gc);
            if (parse_u32(gs + 6, &e1, &gi) < 0 || *e1 != ':' || gi >= ngrants) {
                printf("{\"check\":\"error\",\"why\":\"bad grant\"}\n");
                continue;
            }
            if (!strncmp(e1 + 1, "-1:", 3)) { gc.r = -1; e2 = e1 + 3; }
            else if (parse_u32(e1 + 1, &e2, &gr) < 0 || *e2 != ':' || gr > 1000) {
                printf("{\"check\":\"error\",\"why\":\"bad grant\"}\n");
                continue;
            } else gc.r = (int)gr;
            if (parse_witness(e2 + 1, &gc) < 0) { printf("{\"check\":\"error\",\"why\":\"bad grant witness\"}\n"); continue; }
            ok = vdpc_check_grant_lbl(&pol, &grants[gi], (int)subj, held, kind, s, sl, flags, has_flags, &c, &gc,
                                      why, sizeof why);      /* v1.46 step 4: with the run's labels */
            if (ok) ok = vdpc_check_grant_use(&pol, &grants[gi], use != NULL, uk, um, why, sizeof why);   /* v1.51 step 3 */
        } else if (dfr)
            ok = vdpc_check_defer_lbl(&pol, (int)subj, held, kind, s, sl, flags, has_flags, &c, why, sizeof why);
        else
            ok = vdpc_check_lbl(&pol, (int)subj, held, kind, s, sl, flags, has_flags, &c, why, sizeof why);
        if (ok) {
            printf("{\"check\":\"ok\"}\n");
        } else {
            printf("{\"check\":\"reject\",\"why\":\"");
            json_str(why);
            printf("\"}\n");
        }
    }
    free(line);
    vdpc_free(&pol);
    fflush(stdout);
    return 0;
}
