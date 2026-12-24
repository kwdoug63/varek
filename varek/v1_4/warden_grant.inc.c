/* SPDX-License-Identifier: MIT
 * warden_grant.inc.c — v1.42 step 2 (docs/security/v1.42-step-up-defer.md):
 * runtime grants, mode=grant. Included by warden.c.
 *
 * A call a step_up rule decides is refused at once, as UNSATISFIED, and a
 * grant for it is proposed: the narrowest one (the exact object, the call's
 * own access, count 1, until the rule's timeout, for this run and the
 * call's user and sub-agent). The decision record names the proposal
 * ("step_up"), and a `step_up` record holds its text. An approver answers on
 * the run's approvers' socket (/run/varek-approve/<run>.sock):
 *   pending                    the open proposals the peer may answer, one
 *                              JSON line each;
 *   approve ID [reason R] [G]  approve proposal ID, as proposed, or narrowed
 *                              to grant text G (its count, time and scope no
 *                              wider than the proposal's);
 *   deny ID [reason R]         refuse it.
 * The approver is the peer the kernel names (SO_PEERCRED): a member of the
 * rule's approvers= group, or root when the rule names none; never the
 * agent's own user. An approved grant joins the run: the agent's next call
 * is decided by the procedure against the policy and the grant
 * (vdp_decide_grant), and allowed only if the checker accepts both halves of
 * its certificate (vdpc_check_grant). Each use is recorded on the decision
 * ("cert_grant") and counted; a grant allows nothing past its count, its
 * time, or its scope. A proposal not answered in time ends `timeout`.
 *
 * Records: `step_up` (proposed), `grant` (its text, id, approver, reason),
 * `step_up_end` (approved, denied, timeout). The audit replays them.
 *
 * Built since: mode=hold (step 3), proposals for requests and MCP calls
 * (step 3b), scope=run (step 4), DEFER (steps 5 and 5b), signed approvals
 * (step 6), notify= (step 7: warden_notify.inc.c posts each proposal of
 * such a rule, after its step_up record). v1.48 step 5 (D6): a step_up mcp
 * rule with arguments proposes a grant naming the call's values at its
 * pointers (vdp_mcp_grant_args); a call whose arguments are recorded by
 * their digest, or that no literal can name, is refused with no proposal. */

#define GRANT_MAX 64
#define PROP_TEXT_MAX 8192

struct live_grant {
    vdp_grant_t  v;                 /* the procedure's parse */
    vdpc_grant_t c;                 /* the checker's own */
    char         id[65];            /* SHA-256 of its text */
    uint32_t     used;
    bool         revoked;           /* v1.47 step 4 (D7): withdrawn; allows nothing more */
};

/* struct cap_tally: warden_tables.h (v1.51 step 2, D3 b): below, by cap_tally_find */

struct proposal {
    char        id[17];
    char       *text;
    int         su_rule;            /* the step_up (or defer) rule; -1: the `on unknown` line */
    int         su_kind;            /* v1.42 step 5: under the `on unknown` line, the call's kind */
    long long   expires_ms;         /* realtime: when it ends `timeout` */
    int64_t     until;              /* the proposed grant's until (s) */
    uint32_t    count;
    char        user[256], subagent[33];
    uint64_t    held;               /* v1.46 step 4: the run's labels it would release (its holding line) */
};

static struct live_grant *g_live[GRANT_MAX];
static size_t g_nlive;
static struct proposal *g_prop;
static size_t g_nprop, g_prop_cap;
static const struct policy *g_gr_p;          /* the run's policy */
static uid_t g_agent_uid = (uid_t)-1;        /* the agent's own user: never an approver */
static int  g_apv_listen = -1;               /* the approvers' socket */
static char g_apv_path[100];
static vdp_rule_t g_unk_rule;                /* v1.42 step 5: `on unknown defer escalate`, as a step_up rule */
static vdp_rule_t g_op_rule;                 /* v1.42 step 5b: `on outside_plan defer`, its options */
static const char *g_op_unheld;              /* why an outside_plan call was not deferred (the record's) */

/* v1.42 step 5: the step_up rule a proposal (or a held call) falls under:
 * a rule of the policy, or the `on unknown` line for a call's kind */
static const vdp_rule_t *unk_rule_of(int kind) {
    static vdp_rule_t r;
    r = g_unk_rule;
    r.kind = (vdp_kind_t)kind;
    return &r;
}
static int act_vkind(const struct action *a) {
    switch (a->kind) {
        case ACT_NET_CONNECT: case ACT_NET_PROXY: return VDP_KIND_HOST;
        case ACT_PROCESS_EXEC: return VDP_KIND_EXEC;
        case ACT_NET_REQUEST: return VDP_KIND_REQUEST;
        case ACT_NET_MCP: return VDP_KIND_MCP;
        default: return VDP_KIND_PATH;
    }
}
static const vdp_rule_t *act_su(const struct action *a) {
    return a->unk ? unk_rule_of(act_vkind(a)) : &g_gr_p->v.rules[a->rule_index];
}
struct proposal;
static const vdp_rule_t *prop_su(const struct proposal *pp);

static long long gr_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static long long gr_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static bool grant_holds(const struct policy *p);
struct proposal;
static int  nt_policy_check(const struct policy *p, const char *path);   /* v1.42 step 7: warden_notify.inc.c */
static void notify_post(const struct proposal *pp, const char *mode);
static void notify_end_all(void);

/* At start: a policy that needs what this build does not carry out is
 * refused (fail closed). 0, or -1 with the reason on stderr. */
static int grant_policy_check(const struct policy *p, const char *path) {
    /* v1.42 step 7: each notify= URL one warden-notify can post to */
    if (nt_policy_check(p, path) < 0) return -1;
    /* v1.42 step 5: a marker the agent could write would let it release
     * its own deferred calls */
    for (size_t i = 0; i < p->v.n; i++) {
        const vdp_rule_t *r = &p->v.rules[i];
        if (r->verb == VDP_DEFER && vdpc_path_writable(&p->c, r->df_until, strlen(r->df_until))) {
            fprintf(stderr, "[warden] policy %s:%d: the agent could write the defer rule's marker %s; refusing to start\n",
                    path, r->line, r->df_until);
            return -1;
        }
    }
    if (p->v.op_line) {                              /* v1.42 step 5b: `on outside_plan defer` */
        memset(&g_op_rule, 0, sizeof g_op_rule);
        g_op_rule.verb = VDP_DEFER;
        g_op_rule.su_mode = VDP_SU_HOLD;
        g_op_rule.su_scope = p->v.op_scope;
        g_op_rule.su_timeout = p->v.op_timeout;
        g_op_rule.line = p->v.op_line;
        memcpy(g_op_rule.su_approvers, p->v.op_approvers, sizeof g_op_rule.su_approvers);
        memcpy(g_op_rule.su_idp, p->v.op_idp, sizeof g_op_rule.su_idp);       /* v1.47 step 2 */
    }
    if (p->v.unk_line) {
        memset(&g_unk_rule, 0, sizeof g_unk_rule);
        g_unk_rule.verb = VDP_STEP_UP;
        g_unk_rule.su_mode = VDP_SU_HOLD;
        g_unk_rule.su_scope = p->v.unk_scope;
        g_unk_rule.su_timeout = p->v.unk_timeout;
        g_unk_rule.line = p->v.unk_line;
        memcpy(g_unk_rule.su_approvers, p->v.unk_approvers, sizeof g_unk_rule.su_approvers);
        memcpy(g_unk_rule.su_idp, p->v.unk_idp, sizeof g_unk_rule.su_idp);    /* v1.47 step 2 */
        g_unk_rule.su_max_count = p->v.unk_max_count;                         /* v1.51 step 2 */
        g_unk_rule.su_single_use = p->v.unk_single_use;
    }
    g_gr_p = p;
    /* v1.42 step 4: asked of the kernel itself (a child tries it), since
     * the filter is loaded with the flag whatever libseccomp's version */
    g_waitkill = grant_holds(p) && wd_filter_waitkill_built() && wd_filter_waitkill_kernel();
    if (grant_holds(p) && !g_waitkill)
        fprintf(stderr, "[warden] note: calls are held (mode=hold); this kernel cannot end a held call's wait on "
                "a fatal signal only (Linux 5.19 or later is needed), so a signal ends it: the call ends "
                "`abandoned` and, notified again, is held again\n");
    return 0;
}

/* v1.42 step 3: does the policy hold calls (a step_up rule with mode=hold)? */
static bool grant_holds(const struct policy *p) {
    for (size_t i = 0; i < p->v.n; i++)
        if ((p->v.rules[i].verb == VDP_STEP_UP && p->v.rules[i].su_mode == VDP_SU_HOLD) ||
            p->v.rules[i].verb == VDP_DEFER)                   /* v1.42 step 5: a deferral is held */
            return true;
    return p->v.unk_line != 0 || (p->v.op_line != 0 && g_hold_req);     /* v1.42 step 5b */
}

/* Does live grant g apply to call a (its scope, count and time)? */
static bool grant_applies(const struct live_grant *g, const struct action *a) {
    if (g->revoked) return false;                       /* v1.47 step 4 */
    if (g->v.count && g->used >= g->v.count) return false;
    if (g->v.until && (long long)time(NULL) >= g->v.until) return false;
    if (g->v.run[0] && strcmp(g->v.run, g_run_id)) return false;
    if (g->v.user[0] && (!g_identity.has_user || strcmp(g->v.user, g_identity.sub))) return false;
    if (g->v.subagent[0] && (a->subject <= 0 || !g_sub_on || (size_t)a->subject >= g_nsub ||
                             strcmp(g_sub[a->subject].name, g->v.subagent))) return false;
    return true;
}

/* policy_decide's procedure call: the run's live grants that apply take
 * part (vdp_decide_grant); *grant is 1 + the live grant's index, 0: none.
 * v1.46: decided with the run's labels held (vdp_decide_lbl); step 4: a
 * grant takes part only when its holding line names exactly the labels
 * held (vdp_decide_grant_lbl). */
static vdp_verdict_t grant_decide(const struct policy *p, const struct action *a, int subj, uint64_t held,
                                  vdp_kind_t kind, const char *s, uint32_t flags, bool has_flags, int *ri,
                                  vdp_why_t *why, int *grant, int *grant_rule) {
    *grant = 0;
    *grant_rule = -1;
    if (!g_nlive || p != g_gr_p)
        return vdp_decide_lbl(&p->v, subj, held, kind, s, flags, has_flags, ri, why);
    const vdp_grant_t *gs[GRANT_MAX];
    int map[GRANT_MAX];
    size_t n = 0;
    for (size_t i = 0; i < g_nlive; i++)
        if (grant_applies(g_live[i], a)) { gs[n] = &g_live[i]->v; map[n++] = (int)i; }
    int gi = -1, gr = -1;
    vdp_verdict_t v = vdp_decide_grant_lbl(&p->v, gs, n, subj, held, kind, s, flags, has_flags, ri, why, &gi, &gr);
    if (v == VDP_SATISFIED && gi >= 0) { *grant = map[gi] + 1; *grant_rule = gr; }
    return v;
}

static const vdp_rule_t *grant_su(const struct live_grant *g);   /* v1.51 step 3: below */
static struct cap_tally *cap_tally_find(const char *id);         /* v1.51.0: below */

/* certify's check for an ALLOW under a grant: the certificate's second
 * half, recorded in a->gcert, and the checker's verdict on both halves. A
 * use is counted when the checker accepts. */
static bool grant_certify(const struct policy *p, struct action *a, int subj, int kind, const char *s,
                          bool has_flags, const vdpc_cert_t *su) {
    a->gcert[0] = '\0';
    if (a->grant <= 0 || (size_t)a->grant > g_nlive) {
        snprintf(a->check_why, sizeof a->check_why, "no such grant");
        return false;
    }
    struct live_grant *g = g_live[a->grant - 1];
    vdp_cert_t vc;
    if (vdp_grant_certificate(&g->v, a->grant_rule, s, &vc) < 0) {
        snprintf(a->gcert, sizeof a->gcert, ",\"cert_grant\":\"%s\",\"cert_grant_rule\":%d,\"cert_grant_witness\":\"!\"",
                 g->id, a->grant_rule);
        snprintf(a->check_why, sizeof a->check_why, "the procedure built no witness for the grant");
        return false;
    }
    vdpc_cert_t gc;
    memset(&gc, 0, sizeof gc);
    gc.r = vc.rule;
    gc.wkind = vc.wkind;
    gc.off = vc.off;
    gc.nspan = vc.nspan;
    for (uint32_t k = 0; k < vc.nspan && k < VDPC_MAX_STRETCH; k++) {
        gc.span[k][0] = vc.span[k][0];
        gc.span[k][1] = vc.span[k][1];
    }
    size_t n = (size_t)snprintf(a->gcert, sizeof a->gcert, ",\"cert_grant\":\"%s\",\"cert_grant_rule\":%d,\"cert_grant_witness\":\"",
                                g->id, gc.r);
    if (gc.wkind == 1) n += (size_t)snprintf(a->gcert + n, sizeof a->gcert - n, "c:%u", gc.off);
    else if (gc.wkind == 2) {
        n += (size_t)snprintf(a->gcert + n, sizeof a->gcert - n, "g:");
        for (uint32_t k = 0; k < gc.nspan && n < sizeof a->gcert; k++)
            n += (size_t)snprintf(a->gcert + n, sizeof a->gcert - n, "%s%u-%u", k ? "," : "", gc.span[k][0], gc.span[k][1]);
    } else n += (size_t)snprintf(a->gcert + n, sizeof a->gcert - n, "-");
    if (n < sizeof a->gcert) n += (size_t)snprintf(a->gcert + n, sizeof a->gcert - n, "\"");
    /* v1.51 step 3 (docs/security/v1.51-grant-count.md, D5): under a capped
     * line, the use's number (this use: one more than the uses counted) and
     * the grant's count, certified with the rest; none under another line,
     * so such a record is as v1.50's. v1.51.0: a text approved for two
     * proposals is one grant, its counts joined (D3 b): its uses are
     * numbered across both approvals, of the joined count (the tally's),
     * as the audit recounts them; a standing grant has no tally */
    bool capped = grant_su(g)->su_max_count != 0;
    struct cap_tally *t = capped ? cap_tally_find(g->id) : NULL;
    uint32_t use = t ? t->used + 1 : g->used + 1, count = t ? t->total : g->v.count;
    if (capped && n < sizeof a->gcert)
        snprintf(a->gcert + n, sizeof a->gcert - n, ",\"cert_grant_use\":%u,\"cert_grant_count\":%u", use, count);
    if (!vdpc_check_grant_lbl(&p->c, &g->c, subj, a->lbl_held, kind, s, strlen(s),
                              vdp_oflags_from_native((uint32_t)a->open_flags),
                              has_flags, su, &gc, a->check_why, sizeof a->check_why) ||
        !vdpc_check_grant_use(&p->c, &g->c, capped, use, count, a->check_why, sizeof a->check_why)) {
        for (char *q = a->check_why; *q; q++)
            if (*q == '"' || *q == '\\' || (unsigned char)*q < 0x20) *q = '\'';
        return false;
    }
    g->used++;
    if (t) t->used++;
    return true;
}

/* ---- proposals ---- */

/* A constant the grammar reads back as itself: one token of 0x21 to 0x7e. */
static bool gr_token_ok(const char *s) {
    if (!*s) return false;
    for (const char *c = s; *c; c++)
        if ((unsigned char)*c < 0x21 || (unsigned char)*c > 0x7e) return false;
    return true;
}

static void gr_utc(int64_t t, char out[21]) {
    time_t tt = (time_t)t;
    struct tm tm;
    gmtime_r(&tt, &tm);
    strftime(out, 21, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

/* The narrowest grant for refused call a, under step_up rule su; NULL with
 * the reason in why. */
static char *proposal_text(const struct action *a, const vdp_rule_t *su, uint32_t timeout, int64_t *until,
                           const char **why) {
    char rule[PATH_LIMIT + 160 + VDP_ARG_MAX * (VDP_ARG_PTR + VDP_ARG_VAL * 6 + 16)];
    const char *obj = a->resolved;
    switch (su->kind) {
        case VDP_KIND_PATH: {
            if (!gr_token_ok(obj)) { *why = "the object is not one token of printable bytes"; return NULL; }
            char clause[96] = "";
            if (a->kind == ACT_FILE_OPEN && a->flags_known) {
                uint32_t f = vdp_oflags_from_native((uint32_t)a->open_flags);
                static const char *const acc[] = { "access=ro", "access=wo", "access=rw" };
                if ((f & 3) == 3) { *why = "access mode 3"; return NULL; }
                snprintf(clause, sizeof clause, " %s %cO_CREAT %cO_TRUNC %cO_APPEND", acc[f & 3],
                         f & vdp_flag_bit("O_CREAT") ? '+' : '-', f & vdp_flag_bit("O_TRUNC") ? '+' : '-',
                         f & vdp_flag_bit("O_APPEND") ? '+' : '-');
            }
            snprintf(rule, sizeof rule, "allow path exact %s%s", obj, clause);
            break;
        }
        case VDP_KIND_HOST:
            if (!gr_token_ok(obj)) { *why = "the destination is not one token of printable bytes"; return NULL; }
            snprintf(rule, sizeof rule, "allow host %s", obj);
            break;
        case VDP_KIND_EXEC:
            obj = a->resolved[0] ? a->resolved : a->target;
            if (!gr_token_ok(obj)) { *why = "the program is not one token of printable bytes"; return NULL; }
            snprintf(rule, sizeof rule, "allow exec %s", obj);
            break;
        case VDP_KIND_REQUEST: {
            /* v1.42 step 3b: the object is METHOD scheme://name:port/path[?query]; a request rule
             * reads it back as METHOD and URL (a glob: an object holding one of its specials is
             * not one the grammar can name exactly) */
            const char *sp = strchr(obj, ' ');
            if (!sp || !gr_token_ok(sp + 1) || strpbrk(obj, "*[]")) { *why = "the request is not one a rule can name exactly"; return NULL; }
            snprintf(rule, sizeof rule, "allow request %.*s %s", (int)(sp - obj), obj, sp + 1);
            break;
        }
        case VDP_KIND_MCP: {
            /* v1.42 step 3b: the object is <URL>#<method>#<name>; v1.48 step 1: then
             * #<arguments> when some rule names them (vdp_mcp_args_object) */
            const char *h1 = strchr(obj, '#'), *h2 = h1 ? strchr(h1 + 1, '#') : NULL;
            const char *h3 = h2 ? strchr(h2 + 1, '#') : NULL;
            size_t bl = h3 ? (size_t)(h3 - obj) : strlen(obj);
            if (!h2 || h2 == h1 + 1) { *why = "the MCP call is not one a rule can name exactly"; return NULL; }
            for (size_t q = 0; q < bl; q++)
                if (strchr("*?[]", obj[q])) { *why = "the MCP call is not one a rule can name exactly"; return NULL; }
            /* v1.48 step 5 (D6): the arguments the step_up rule decided the call
             * on, each as the call holds it, so the approver approves exactly
             * this call; none when its record holds only their digest */
            if (a->args_hashed && su->args && su->args->n) {
                *why = "the call's arguments are recorded by their digest (record-args=hash), and a proposal would name them";
                return NULL;
            }
            char args[VDP_ARG_MAX * (VDP_ARG_PTR + VDP_ARG_VAL * 6 + 16) + 8];
            const char *aw = NULL;
            if (vdp_mcp_grant_args(su, obj, args, sizeof args, &aw) < 0) { *why = aw; return NULL; }
            if (h2 + 1 < obj + bl)
                snprintf(rule, sizeof rule, "allow mcp %.*s %.*s %.*s%s", (int)(h1 - obj), obj, (int)(h2 - h1 - 1), h1 + 1,
                         (int)(obj + bl - h2 - 1), h2 + 1, args);
            else snprintf(rule, sizeof rule, "allow mcp %.*s %.*s%s", (int)(h1 - obj), obj, (int)(h2 - h1 - 1), h1 + 1, args);
            break;
        }
        default:
            *why = "no proposal for this kind of call";
            return NULL;
    }
    char scope[400];
    int k = snprintf(scope, sizeof scope, "for run=%s", g_run_id);
    if (g_identity.has_user && gr_token_ok(g_identity.sub) && strlen(g_identity.sub) < 256)
        k += snprintf(scope + k, sizeof scope - (size_t)k, " user=%s", g_identity.sub);
    if (g_sub_on && a->subject > 0 && (size_t)a->subject < g_nsub && g_sub[a->subject].name[0])
        snprintf(scope + k, sizeof scope - (size_t)k, " subagent=%s", g_sub[a->subject].name);
    *until = (int64_t)time(NULL) + timeout;
    char ut[21];
    gr_utc(*until, ut);
    /* v1.46 step 4 (D6): the labels the run holds, which the approver
     * releases this call under (before until, which prop_same leaves out) */
    char held[VDP_MAX_LABELS * 34 + 16] = "";
    if (a->lbl_held) {
        memcpy(held, "holding ", 8);
        lbl_str(held + 8, sizeof held - 9, a->lbl_held);
        strcat(held, "\n");
    }
    size_t tl = strlen(rule) + strlen(scope) + strlen(held) + 96;
    char *t = malloc(tl);
    if (!t) { *why = "out of memory"; return NULL; }
    snprintf(t, tl, "grant\nstep_up line %d\n%s\n%s\ncount 1\n%suntil %s\n", su->line, rule, scope, held, ut);
    if (strlen(t) > PROP_TEXT_MAX) {                 /* v1.48 step 5: what `pending` and notify= carry whole */
        free(t);
        *why = "the proposal is over 8192 bytes";
        return NULL;
    }
    return t;
}

static size_t prop_open_count(void) { return g_nprop; }

static const vdp_rule_t *prop_su(const struct proposal *pp) {
    return pp->su_rule >= 0 ? &g_gr_p->v.rules[pp->su_rule] : unk_rule_of(pp->su_kind);
}

static void prop_free(size_t i) {
    free(g_prop[i].text);
    memmove(&g_prop[i], &g_prop[i + 1], (g_nprop - i - 1) * sizeof g_prop[0]);
    g_nprop--;
}

static int prop_find(const char *id) {
    for (size_t i = 0; i < g_nprop; i++) if (!strcmp(g_prop[i].id, id)) return (int)i;
    return -1;
}

/* The text after its last line (until) is the same proposal again */
/* v1.53 step 1 (docs/security/v1.53-bind.md, D4): the approved text's allow
 * line is the proposal's, byte for byte, and its only one. A proposal is the
 * narrowest grant for exactly one call (its object, and each value its
 * step_up rule names or binds), so an approver narrows its count, time and
 * scope, never its line: any other line allows another call, or none. */
static bool prop_allow_same(const char *ptext, const char *gtext) {
    const char *pl = NULL, *gl = NULL;
    size_t pn = 0, gn = 0;
    int pc = 0, gc = 0;
    for (const char *q = ptext; *q; ) {
        const char *e = strchr(q, '\n');
        size_t l = e ? (size_t)(e - q) : strlen(q);
        if (l >= 6 && !memcmp(q, "allow ", 6)) { pl = q; pn = l; pc++; }
        q += l + (e ? 1 : 0);
    }
    for (const char *q = gtext; *q; ) {
        const char *e = strchr(q, '\n');
        size_t l = e ? (size_t)(e - q) : strlen(q);
        if (l >= 6 && !memcmp(q, "allow ", 6)) { gl = q; gn = l; gc++; }
        q += l + (e ? 1 : 0);
    }
    return pc == 1 && gc == 1 && pn == gn && !memcmp(pl, gl, pn);
}

static int prop_same(const char *text) {
    const char *u = strstr(text, "\nuntil ");
    size_t l = u ? (size_t)(u - text) : strlen(text);
    for (size_t i = 0; i < g_nprop; i++)
        if (!strncmp(g_prop[i].text, text, l) && !strncmp(g_prop[i].text + l, "\nuntil ", 7)) return (int)i;
    return -1;
}

static void prop_make_new(const vdp_rule_t *su, char *t, int64_t *until);    /* v1.58 step 1: below */
/* A new proposal for refused call a under step_up rule a->rule_index: its
 * index in g_prop, or -1 with why (with dedupe, an open proposal of the
 * same text is named instead: *same its index). */
static int prop_make(const struct action *a, bool dedupe, const char **why, int *same) {
    const vdp_rule_t *su = act_su(a);                 /* v1.42 step 5: or the `on unknown` line */
    uint32_t timeout = su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT;
    int64_t until = 0;
    *why = NULL;
    *same = -1;
    char *t = proposal_text(a, su, timeout, &until, why);
    if (!t) return -1;
    if (!dedupe || prop_same(t) < 0) prop_make_new(su, t, &until);    /* v1.58 step 1 (D12) */
    /* both parsers must read it, as any grant, and it must allow the very
     * call it is proposed for (v1.42 step 3b: a proposal never names more
     * or less than it means) */
    vdp_grant_t *vg = calloc(1, sizeof *vg);
    vdpc_grant_t cg;
    char e[300];
    if (!vg) *why = "out of memory";
    else if (vdp_grant_parse(&g_gr_p->v, t, strlen(t), vg, e, sizeof e) < 0) *why = "the proposal does not parse";
    else {
        const vdp_grant_t *one[1] = { vg };
        const char *obj = su->kind == VDP_KIND_EXEC && !a->resolved[0] ? a->target : a->resolved;
        bool hf = su->kind == VDP_KIND_PATH && a->flags_known;
        int ri = -1, gi = -1, gr = -1;
        vdp_why_t w;
        if (vdp_decide_grant_lbl(&g_gr_p->v, one, 1, act_policy_subject(a), a->lbl_held, su->kind, obj,
                                 vdp_oflags_from_native((uint32_t)a->open_flags), hf, &ri, &w, &gi, &gr) != VDP_SATISFIED ||
            gi != 0)
            *why = "the proposal would not allow the call";
        vdp_grant_free(vg);
        if (!*why && vdpc_grant_load(&g_gr_p->c, t, strlen(t), &cg, e, sizeof e) < 0) *why = "the checker does not read the proposal";
        else if (!*why) vdpc_grant_free(&cg);
    }
    free(vg);
    if (*why) { free(t); return -1; }
    if (dedupe && (*same = prop_same(t)) >= 0) { free(t); return -1; }
    uint32_t maxp = g_gr_p->v.max_pending ? g_gr_p->v.max_pending : VDP_MAX_PENDING_DEFAULT;
    unsigned char rnd[8];
    if (prop_open_count() >= maxp) *why = "max_pending";
    else if (vfips_rand(rnd, sizeof rnd) != 0) *why = "no random id";
    else if (g_nprop == g_prop_cap) {
        size_t nc = g_prop_cap ? g_prop_cap * 2 : 16;
        struct proposal *np = realloc(g_prop, nc * sizeof *np);
        if (!np) *why = "out of memory";
        else { g_prop = np; g_prop_cap = nc; }
    }
    if (*why) { free(t); return -1; }
    struct proposal *pp = &g_prop[g_nprop];
    memset(pp, 0, sizeof *pp);
    for (int i = 0; i < 8; i++) snprintf(pp->id + 2 * i, 3, "%02x", rnd[i]);
    pp->text = t;
    pp->su_rule = a->unk ? -1 : a->rule_index;
    pp->su_kind = su->kind;
    pp->expires_ms = gr_now_ms() + (long long)timeout * 1000;
    pp->until = until;
    pp->count = 1;
    pp->held = a->lbl_held;                          /* v1.46 step 4 */
    if (g_identity.has_user) snprintf(pp->user, sizeof pp->user, "%s", g_identity.sub);
    if (g_sub_on && a->subject > 0 && (size_t)a->subject < g_nsub)
        snprintf(pp->subagent, sizeof pp->subagent, "%s", g_sub[a->subject].name);
    return (int)g_nprop++;
}

/* For a refused call's record: when a step_up rule refused it, propose a
 * grant (or name the one already open) and write the record's field into
 * buf ("step_up":ID, or why none was made); g_new_prop is a new
 * proposal's index, for step_up_after. Empty when no step_up rule decided.
 * v1.42 step 3: a held call's ending (g_held_end) names its proposal; a
 * held call decided again after its approval (g_replaying) proposes
 * nothing. */
static int g_new_prop = -1;
static bool hold_kind(const struct action *a);
static size_t g_nheld;
static const char *g_held_end;               /* a held call's proposal, on its refusal's record */
static bool g_replaying;                     /* deciding a held call again, after its approval */

static const char *g_unheld;                 /* v1.42 step 4: why the call being decided was not held (scope=run) */
static bool su_scope_run(const vdp_rule_t *su) { return su->su_scope == VDP_SCOPE_RUN; }

/* v1.42 step 5: a deferral's fields on a record: its refusal (held), or
 * the call decided again once its marker passed (g_defer_note); why a call
 * a defer rule (or `on unknown`) decided was not deferred (g_defer_unheld) */
static const char *g_defer_note;
static char g_defer_note_buf[200];
static const char *g_defer_unheld;
static char g_replay_cur_did[17];            /* the deferral whose call is decided again now */

/* a JSON string's content: printable bytes, '"' and '\\' dropped */
static void gr_plain(char *out, size_t on, const char *w) {
    size_t l = 0;
    for (const char *c = w; *c && l + 1 < on; c++)
        if (*c != '"' && *c != '\\' && (unsigned char)*c >= 0x20) out[l++] = *c;
    out[l] = '\0';
}

static void step_up_note(const struct action *a, decision_t d_raw, decision_t d_final, char *buf, size_t n) {
    buf[0] = '\0';
    g_new_prop = -1;
    if (g_defer_note) { snprintf(buf, n, "%s", g_defer_note); return; }
    if (g_replaying && g_replay_cur_did[0]) {          /* v1.42 step 5 */
        snprintf(buf, n, "\"defer\":\"%s\",%s", g_replay_cur_did,
                 d_final == DEC_ALLOW ? "" : "\"defer_why\":\"released (its marker passed, or a plan extension "
                 "covered it), then decided again: refused\",");
        return;
    }
    if (g_held_end) { snprintf(buf, n, "\"step_up\":\"%s\",\"held\":true,", g_held_end); return; }
    if (g_op_unheld) {                                  /* v1.42 step 5b: an outside_plan call not deferred */
        char w[160];
        gr_plain(w, sizeof w, g_op_unheld);
        g_op_unheld = NULL;
        snprintf(buf, n, "\"defer\":\"none\",\"defer_why\":\"%s\",", w);
        return;
    }
    /* v1.42 step 5: a call a defer rule refused (its marker not passing),
     * or one `on unknown defer escalate` would hold, not held: why */
    bool df = g_gr_p && d_final != DEC_ALLOW && d_raw == DEC_DENY && !a->dry && a->rule_index >= 0 &&
              (size_t)a->rule_index < g_gr_p->v.n && g_gr_p->v.rules[a->rule_index].verb == VDP_DEFER;
    bool uk = g_gr_p && d_final != DEC_ALLOW && d_raw == DEC_UNKNOWN && !a->dry && g_gr_p->v.unk_line &&
              a->why && !strcmp(a->why, "no_rule") && g_defer_unheld;
    if (df || uk) {
        char w[160];
        gr_plain(w, sizeof w, g_defer_unheld ? g_defer_unheld : "its marker does not pass");
        g_defer_unheld = NULL;
        snprintf(buf, n, "\"defer\":\"none\",\"defer_why\":\"%s\",", w);
        return;
    }
    if (!g_gr_p || d_final == DEC_ALLOW || d_raw != DEC_DENY || a->dry || a->rule_index < 0 ||
        (size_t)a->rule_index >= g_gr_p->v.n || g_gr_p->v.rules[a->rule_index].verb != VDP_STEP_UP ||
        (a->why && !strcmp(a->why, "revoked")))
        return;
    if (g_replaying) {
        snprintf(buf, n, "\"step_up\":\"none\",\"step_up_why\":\"held and approved, then decided again: "
                 "not within the grant\",");
        return;
    }
    /* a hold rule's call that would be held, but max_held are: refused at once */
    const vdp_rule_t *su = &g_gr_p->v.rules[a->rule_index];
    uint32_t maxh = g_gr_p->v.max_held ? g_gr_p->v.max_held : VDP_MAX_HELD_DEFAULT;
    if (su->su_mode == VDP_SU_HOLD && hold_kind(a) && g_apv_listen >= 0 && g_nheld >= maxh) {
        snprintf(buf, n, "\"step_up\":\"none\",\"step_up_why\":\"max_held\",");
        return;
    }
    /* v1.42 step 4: a call a scope=run rule would hold, refused at once
     * because the run cannot be frozen: the record says why */
    char un[240] = "";
    if (su->su_mode == VDP_SU_HOLD && su_scope_run(su) && hold_kind(a) && g_apv_listen >= 0) {
        const char *w = g_unheld ? g_unheld : !g_frz_ok ? g_frz_why : NULL;
        g_unheld = NULL;                         /* this call's: used once */
        if (w) {
            size_t l = (size_t)snprintf(un, sizeof un, "\"unheld\":\"scope=run: ");
            for (const char *c = w; *c && l + 3 < sizeof un; c++)
                if (*c != '"' && *c != '\\' && (unsigned char)*c >= 0x20) un[l++] = *c;
            snprintf(un + l, sizeof un - l, "\",");
        }
    }
    const char *why;
    int same;
    int k = prop_make(a, true, &why, &same);
    if (same >= 0) { snprintf(buf, n, "%s\"step_up\":\"%s\",", un, g_prop[same].id); return; }
    if (k < 0) { snprintf(buf, n, "%s\"step_up\":\"none\",\"step_up_why\":\"%s\",", un, why ? why : "?"); return; }
    g_new_prop = k;
    snprintf(buf, n, "%s\"step_up\":\"%s\",", un, g_prop[k].id);
}

/* ---- v1.42 step 3: mode=hold, a call held at the kernel ----
 *
 * A call a step_up rule with mode=hold refuses is not answered: its
 * notification is kept, a grant is proposed, and the thread waits in the
 * kernel. Approved, the call is decided again from its notification (the
 * supervision loop's `decide`, as the node agent's first call is), now
 * within the grant: the object the kernel resolves then must be the
 * grant's. Denied or past its timeout, it is refused (EACCES) and recorded
 * then. A notification that ends while held (the caller interrupted or
 * gone) ends `abandoned`. At most max_held are held at once; one more is
 * refused at once. Held: opens and lookups, connects and launches. Not
 * held (refused at once with a proposal, as mode=grant): changes by name,
 * which decide two names, and what the egress proxy decides. Only with
 * the approvers' socket open: without it nobody could answer. */

struct held_call {
    int                  what;       /* v1.42 step 3b: 0 a notification; PXH_HTTP, PXH_MCP at the proxy */
    void                *msg;        /* PXH_*: the proxy's report, to decide again */
    uint64_t             conn;       /* PXH_*: its connection */
    bool                 f1, f2;
    struct seccomp_notif req;
    struct action       *act;        /* the call as decided, for its refusal's record */
    decision_t           d_raw;
    char                 rule_id[40];
    char                 prop[17];
    struct timespec      t0;
    bool                 frz;        /* v1.42 step 4: held with scope=run: the run is frozen */
    /* v1.42 step 5: a deferral (dkind 1) waits on its marker, its proposal
     * none until it is escalated (then dkind 0, as any held call) */
    int                  dkind;
    char                 did[17];
    int                  df_rule;
    long long            df_deadline_ms;
    /* v1.42 step 5b: an outside_plan deferral (dkind 2) waits on a plan
     * extension; op_cred: the credential (1 + its index) no step named, 0 */
    int                  op_cred;
};

static struct held_call *g_held;
static size_t g_held_cap;
static struct seccomp_notif g_replay_q[VDP_MAX_HELD_LIMIT];  /* approved held calls, to decide again */
static bool g_replay_frz[VDP_MAX_HELD_LIMIT];                /* v1.42 step 4: ... held with scope=run */
static char g_replay_did[VDP_MAX_HELD_LIMIT][17];            /* v1.42 step 5: ... a deferral's, released by its marker */
static size_t g_nreplay;
static bool g_cur_set;                       /* g_cur_req is the notification being decided */
static struct seccomp_notif g_cur_req;
static uint64_t g_hold_swallow;              /* the refusal of this notification is not sent */
static int g_grant_notify_fd = -1;

/* ---- v1.42 step 4: scope=run ----
 * A call a scope=run rule holds freezes the run (frz_setup, in
 * warden_subagent.inc.c, says whether it can be): its other threads and
 * processes stop until the hold ends, its timeout included. The thaw
 * comes at the top of the supervision loop, once no call held with
 * scope=run is left, held or approved and waiting to be decided again: an
 * approved call is answered before the run goes on. Calls already in the
 * kernel when the freeze began are decided as any. Where the run cannot be
 * frozen, the call is not held: it is refused at once with a proposal (as
 * mode=grant), its record saying why (g_unheld). */
static char g_unheld_buf[160];

/* Freeze the run for a hold (proposal id prop): true when frozen (now or
 * before), false with g_unheld */
static bool frz_hold(void) {
    if (!g_frz_ok) { g_unheld = g_frz_why; return false; }
    if (g_frozen) return true;
    if (frz_set(true) < 0) {
        snprintf(g_unheld_buf, sizeof g_unheld_buf, "cannot freeze the run (%s)", strerror(errno));
        g_unheld = g_unheld_buf;
        return false;
    }
    return true;
}

static void frz_record(bool frozen, const char *prop, int err) {
    FILE *f = rec_begin();
    if (frozen)
        fprintf(f, "{\"event\":\"run_frozen\",\"run\":\"%s\",\"step_up\":\"%s\",\"cgroup\":\"", g_run_id, prop);
    else
        fprintf(f, "{\"event\":\"run_thawed\",\"run\":\"%s\",\"frozen_ms\":%lld,%s%s%s\"cgroup\":\"", g_run_id,
                mono_ms_sub() - g_frz_t0, err ? "\"error\":\"" : "", err ? strerror(err) : "", err ? "\"," : "");
    json_escape(f, g_cg_self);
    fprintf(f, "\",\"timestamp_ns\":%lld}\n", gr_now_ns());
    rec_end(NULL);
    if (!frozen && err) {
        log_line_start();
        fprintf(g_log, "[warden] cannot thaw the run's control group %s (%s)\n", g_cg_self, strerror(err));
    }
}

/* Each round: thaw the run once nothing held with scope=run is left */
static void frz_update(void) {
    if (!g_frozen) return;
    for (size_t i = 0; i < g_nheld; i++) if (g_held[i].frz) return;
    for (size_t i = 0; i < g_nreplay; i++) if (g_replay_frz[i]) return;
    int err = frz_set(false) < 0 ? errno : 0;
    frz_record(false, NULL, err);
}

static bool hold_kind(const struct action *a) {
    return a->kind == ACT_FILE_OPEN || a->kind == ACT_FILE_STAT || a->kind == ACT_FILE_ACCESS ||
           a->kind == ACT_FILE_READLINK || a->kind == ACT_NET_CONNECT || a->kind == ACT_PROCESS_EXEC ||
           a->kind == ACT_NET_REQUEST || a->kind == ACT_NET_MCP;       /* v1.42 step 3b: at the proxy */
}

static void held_refuse(size_t i);
static int held_find_req(uint64_t id) {
    for (size_t i = 0; i < g_nheld; i++) if (g_held[i].req.id == id) return (int)i;
    return -1;
}

/* Each round, before a notification: nothing is held or replayed yet. A
 * call held last round whose refusal was not withheld (it was answered
 * some other way) is not held: its refusal is recorded now, and its
 * proposal ends `abandoned`. */
static void step_up_end_record(const struct proposal *pp, const char *ending, const char *grant_id,
                               long long uid, const char *who, const char *reason);
static void hold_round(int notify_fd) {
    g_grant_notify_fd = notify_fd;
    if (g_hold_swallow && !notif_id_valid(notify_fd, g_hold_swallow)) {
        int hi = held_find_req(g_hold_swallow);
        if (hi >= 0) {
            char prop[17];
            memcpy(prop, g_held[hi].prop, sizeof prop);
            g_grant_notify_fd = -1;                   /* record it; it was answered already */
            held_refuse((size_t)hi);
            g_grant_notify_fd = notify_fd;
            int pi = prop_find(prop);
            if (pi >= 0) { step_up_end_record(&g_prop[pi], "abandoned", NULL, -1, NULL, NULL); prop_free((size_t)pi); }
        }
    }
    g_cur_set = false;
    g_replaying = false;
    g_hold_swallow = 0;
    g_unheld = NULL;
    g_defer_unheld = NULL;                           /* v1.42 step 5 */
    g_op_unheld = NULL;                              /* v1.42 step 5b */
    g_replay_cur_did[0] = '\0';
    frz_update();                                    /* v1.42 step 4 */
}

/* The notification about to be decided */
static void hold_cur(const struct seccomp_notif *req) {
    g_cur_req = *req;
    g_cur_set = true;
}

/* An approved held call to decide again: true with *req */
static bool hold_replay_pop(struct seccomp_notif *req) {
    if (!g_nreplay) return false;
    *req = g_replay_q[0];
    memmove(&g_replay_q[0], &g_replay_q[1], (g_nreplay - 1) * sizeof g_replay_q[0]);
    memmove(&g_replay_frz[0], &g_replay_frz[1], (g_nreplay - 1) * sizeof g_replay_frz[0]);
    memcpy(g_replay_cur_did, g_replay_did[0], sizeof g_replay_cur_did);
    memmove(&g_replay_did[0], &g_replay_did[1], (g_nreplay - 1) * sizeof g_replay_did[0]);
    g_nreplay--;
    g_replaying = true;
    return true;
}

/* send_simple / send_errno: a held call's refusal is not sent */
static bool hold_swallow(uint64_t id, bool refusal) {
    if (!refusal || !g_hold_swallow || id != g_hold_swallow) return false;
    g_hold_swallow = 0;
    return true;
}


/* ---- v1.42 step 5: DEFER ----
 *
 * A call a defer rule decides is allowed while its marker (until=FILE)
 * passes (policy_decide, df_marker), and deferred otherwise: held, at the
 * kernel or at the proxy as a held step_up call is, under the rule's scope
 * (run by default: the run is frozen), counted by max_held. Each second its
 * marker is checked again; when it passes, the call is decided again
 * (defer_end `resolved`). At its timeout it is refused (`timeout`), or with
 * escalate it becomes a step_up hold under the defer rule (`escalated`, a
 * proposal), approved, denied or timed out as any. `on unknown defer
 * escalate`: a ground call no rule holds is escalated at once, its proposal
 * under the `on unknown` line. A call that cannot be deferred is refused at
 * once, its record saying why. Records: `defer` (held), `defer_end`. */

/* Does rule r's marker pass? sha: its contents' SHA-256. It must be a
 * regular file (not a link), owned by root or by the rule's approvers=
 * group, writable by its owner alone, not the agent's own; at most 4 KiB;
 * its first line this run's id or `*`; an `until` line, if any, not past. */
static bool df_marker(const vdp_rule_t *r, char sha[65], char *why, size_t wn) {
    sha[0] = '\0';
    if (!r->df_until[0]) { snprintf(why, wn, "no marker"); return false; }
    int fd = open(r->df_until, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) { snprintf(why, wn, "no marker (%s)", strerror(errno)); return false; }
    struct stat st;
    char buf[4097];
    ssize_t n = -1;
    const char *no = NULL;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) no = "the marker is not a regular file";
    else if (st.st_mode & 022) no = "the marker is writable by others than its owner";
    else if (g_agent_uid != (uid_t)-1 && st.st_uid == g_agent_uid) no = "the marker is the agent's";
    else if (st.st_size > 4096) no = "the marker is over 4 KiB";
    else {
        bool owner_ok = st.st_uid == 0;
        if (!owner_ok && r->su_approvers[0]) {
            struct group gr, *grp = NULL;
            char gb[16384];
            if (getgrnam_r(r->su_approvers, &gr, gb, sizeof gb, &grp) == 0 && grp && st.st_gid == grp->gr_gid)
                owner_ok = true;
        }
        if (!owner_ok) no = "the marker is owned by neither root nor the approvers' group";
        else if ((n = read(fd, buf, sizeof buf - 1)) < 0) no = "the marker cannot be read";
    }
    close(fd);
    if (no) { snprintf(why, wn, "%s", no); return false; }
    buf[n] = '\0';
    if (memchr(buf, '\0', (size_t)n)) { snprintf(why, wn, "the marker holds a NUL byte"); return false; }
    /* the digest of exactly what is checked below (one read: never a second
     * read the file may have changed between) */
    unsigned char h[32];
    if (vfips_sha256(buf, (size_t)n, h) != 0) { snprintf(why, wn, "no digest"); return false; }
    bool first = true, named = false;
    for (char *save = NULL, *ln = strtok_r(buf, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
        size_t l = strlen(ln);
        while (l && (ln[l - 1] == '\r' || ln[l - 1] == ' ' || ln[l - 1] == '\t')) ln[--l] = '\0';
        while (*ln == ' ' || *ln == '\t') ln++;
        if (!*ln || *ln == '#') continue;
        if (first) {
            first = false;
            named = !strcmp(ln, "*") || !strcmp(ln, g_run_id);
            if (!named) { snprintf(why, wn, "the marker names another run"); return false; }
            continue;
        }
        struct tm tm;
        memset(&tm, 0, sizeof tm);
        const char *e = !strncmp(ln, "until ", 6) ? strptime(ln + 6, "%Y-%m-%dT%H:%M:%SZ", &tm) : NULL;
        if (!e || *e) { snprintf(why, wn, "the marker has a line other than until YYYY-MM-DDTHH:MM:SSZ"); return false; }
        time_t t = timegm(&tm);
        char back[21];
        gr_utc((int64_t)t, back);
        if (strcmp(back, ln + 6)) { snprintf(why, wn, "the marker's until is not a time"); return false; }
        if (time(NULL) >= t) { snprintf(why, wn, "the marker's until has passed"); return false; }
    }
    if (!named) { snprintf(why, wn, "the marker names no run"); return false; }
    for (int i = 0; i < 32; i++) snprintf(sha + 2 * i, 3, "%02x", h[i]);
    return true;
}

static bool held_room(void) {
    if (g_nheld < g_held_cap) return true;
    size_t nc = g_held_cap ? g_held_cap * 2 : 8;
    struct held_call *nh = realloc(g_held, nc * sizeof *nh);
    if (!nh) return false;
    g_held = nh;
    g_held_cap = nc;
    return true;
}

/* a new held entry (kernel: what 0, the current notification; proxy: its
 * report), the call as decided kept; NULL when it cannot be made */
static struct held_call *held_new(int what, const struct action *a, decision_t d_raw, const char *rule_id,
                                  uint64_t latency_ns, uint64_t conn, const void *msg, size_t len, bool f1, bool f2) {
    if (!held_room()) return NULL;
    struct action *copy = malloc(sizeof *copy);
    void *mcopy = what ? malloc(len) : NULL;
    if (!copy || (what && !mcopy)) { free(copy); free(mcopy); return NULL; }
    *copy = *a;
    if (what) memcpy(mcopy, msg, len);
    struct held_call *h = &g_held[g_nheld++];
    memset(h, 0, sizeof *h);
    h->what = what;
    h->msg = mcopy;
    h->conn = conn;
    h->f1 = f1;
    h->f2 = f2;
    if (!what) h->req = g_cur_req;
    h->act = copy;
    h->d_raw = d_raw;
    snprintf(h->rule_id, sizeof h->rule_id, "%s", rule_id ? rule_id : "none");
    h->df_rule = -1;
    clock_gettime(CLOCK_MONOTONIC, &h->t0);
    long long t0ns = (long long)h->t0.tv_sec * 1000000000LL + h->t0.tv_nsec - (long long)latency_ns;
    h->t0.tv_sec = (time_t)(t0ns / 1000000000LL);
    h->t0.tv_nsec = (long)(t0ns % 1000000000LL);
    return h;
}

static void defer_held_record(const struct held_call *h, const vdp_rule_t *su, int which) {
    bool unknown = which == 1, op = which == 2;      /* v1.42 step 5b: 2, an outside_plan deferral */
    uint32_t timeout = su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT;
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"defer\",\"run\":\"%s\",\"id\":\"%s\",\"state\":\"held\",%s\"rule_line\":%d,\"until\":\"",
            g_run_id, h->did, unknown ? "\"unknown\":true," : op ? "\"outside_plan\":true," : "", su->line);
    json_escape(f, unknown || op ? "" : su->df_until);
    fprintf(f, "\",\"timeout\":%u,\"scope\":\"%s\",\"escalate\":%s,", timeout, su_scope_run(su) ? "run" : "thread",
            unknown || (!op && su->su_escalate) ? "true" : "false");
    if (h->what) fprintf(f, "\"proxy_conn\":%llu,", (unsigned long long)h->conn);
    else fprintf(f, "\"agent_pid\":%d,", (int)h->req.pid);
    fprintf(f, "\"action\":\"%s\",\"resolved\":\"", action_kind_name(h->act->kind));
    json_escape(f, h->act->resolved);
    fprintf(f, "\",\"held\":%zu,\"timestamp_ns\":%lld}\n", g_nheld, gr_now_ns());
    rec_end(NULL);
}

static void defer_end_record(const char *did, const char *ending, const char *sha, const char *prop, const char *why) {
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"defer_end\",\"run\":\"%s\",\"id\":\"%s\",\"ending\":\"%s\",", g_run_id, did, ending);
    if (sha && *sha) fprintf(f, "\"marker_sha256\":\"%s\",", sha);
    if (prop && *prop) fprintf(f, "\"step_up\":\"%s\",", prop);
    if (why && *why) { fputs("\"why\":\"", f); json_escape(f, why); fputs("\",", f); }
    fprintf(f, "\"timestamp_ns\":%lld}\n", gr_now_ns());
    rec_end(NULL);
}

/* a held call's step_up record (an escalated deferral's, or `on unknown`'s) */
static void stepup_held_record(const struct held_call *h, const vdp_rule_t *su) {
    int pi = prop_find(h->prop);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"step_up\",\"run\":\"%s\",\"id\":\"%s\",\"mode\":\"hold\",\"state\":\"held\","
            "\"rule_line\":%d,\"timeout\":%u,\"approvers\":\"%s\",", g_run_id, h->prop, su->line,
            su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT, su->su_approvers);
    if (pi >= 0) lbl_prop_fields(f, g_prop[pi].held);    /* v1.46 step 4 */
    if (h->what) fprintf(f, "\"proxy_conn\":%llu,", (unsigned long long)h->conn);
    else fprintf(f, "\"agent_pid\":%d,", (int)h->req.pid);
    fprintf(f, "\"action\":\"%s\",\"resolved\":\"", action_kind_name(h->act->kind));
    json_escape(f, h->act->resolved);
    fputs("\",\"proposal\":\"", f);
    json_escape(f, pi >= 0 ? g_prop[pi].text : "");
    fprintf(f, "\",\"held\":%zu,\"scope\":\"%s\",\"defer\":\"%s\",\"timestamp_ns\":%lld}\n", g_nheld,
            h->frz ? "run" : "thread", h->did, gr_now_ns());
    rec_end(NULL);
}

static bool did_make(char out[17]) {
    unsigned char rnd[8];
    if (vfips_rand(rnd, sizeof rnd) != 0) return false;
    for (int i = 0; i < 8; i++) snprintf(out + 2 * i, 3, "%02x", rnd[i]);
    return true;
}

/* A call defer rule su refused (its marker not passing): deferred? True
 * when held (kernel: what 0; proxy: its report). False with g_defer_unheld. */
static bool defer_take(const struct action *a, const vdp_rule_t *su, decision_t d_raw, const char *rule_id,
                       uint64_t latency_ns, int what, uint64_t conn, const void *msg, size_t len, bool f1, bool f2) {
    if (!hold_kind(a)) { g_defer_unheld = "not a call that can be held"; return false; }
    if (!what && (g_grant_notify_fd < 0 || !notif_id_valid(g_grant_notify_fd, g_cur_req.id))) return false;
    if (what && g_proxy.ctl < 0) return false;
    uint32_t maxh = g_gr_p->v.max_held ? g_gr_p->v.max_held : VDP_MAX_HELD_DEFAULT;
    if (g_nheld >= maxh) { g_defer_unheld = "max_held"; return false; }
    char did[17];
    if (!did_make(did)) { g_defer_unheld = "no random id"; return false; }
    bool was_frozen = g_frozen;
    if (su_scope_run(su) && !frz_hold()) {
        snprintf(g_defer_note_buf, sizeof g_defer_note_buf, "scope=run: %s", g_unheld ? g_unheld : "cannot freeze");
        g_defer_unheld = g_defer_note_buf;
        g_unheld = NULL;
        return false;
    }
    struct held_call *h = held_new(what, a, d_raw, rule_id, latency_ns, conn, msg, len, f1, f2);
    if (!h) { if (!was_frozen) (void)frz_set(false); g_defer_unheld = "out of memory"; return false; }
    uint32_t timeout = su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT;
    h->dkind = 1;
    memcpy(h->did, did, sizeof h->did);
    h->df_rule = a->rule_index;
    h->df_deadline_ms = gr_now_ms() + (long long)timeout * 1000;
    h->frz = su_scope_run(su);
    if (!what) g_hold_swallow = g_cur_req.id;
    else {
        /* the proxy waits the deferral, and an escalation's hold after it */
        struct wp_heldnote hn = { .type = WP_MSG_HELDNOTE, .ms = timeout * 1000u * (su->su_escalate ? 2u : 1u), .id = conn };
        (void)send(g_proxy.ctl, &hn, sizeof hn, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
    defer_held_record(h, su, 0);
    if (su_scope_run(su) && !was_frozen) frz_record(true, h->did, 0);
    return true;
}

/* v1.42 step 5b: a call the policy allows but no step of the run's plan
 * covers (outside_plan), under `on outside_plan defer`: deferred? True when
 * held (kernel: what 0; proxy: its report), until a plan extension covers
 * it or its timeout. False with g_op_unheld (or nothing: not deferred here). */
static bool op_take(const struct action *a, decision_t d_raw, const char *rule_id, uint64_t latency_ns,
                    int what, uint64_t conn, const void *msg, size_t len, bool f1, bool f2, int cred) {
    if (!g_gr_p || !g_gr_p->v.op_line || !g_hold_on || a->dry) return false;
    if (!hold_kind(a)) { g_op_unheld = "not a call that can be held"; return false; }
    if (g_apv_listen < 0) { g_op_unheld = "no approvers' socket"; return false; }
    if (!what && (g_grant_notify_fd < 0 || !notif_id_valid(g_grant_notify_fd, g_cur_req.id))) return false;
    if (what && g_proxy.ctl < 0) return false;
    uint32_t maxh = g_gr_p->v.max_held ? g_gr_p->v.max_held : VDP_MAX_HELD_DEFAULT;
    if (g_nheld >= maxh) { g_op_unheld = "max_held"; return false; }
    char did[17];
    if (!did_make(did)) { g_op_unheld = "no random id"; return false; }
    const vdp_rule_t *su = &g_op_rule;
    bool was_frozen = g_frozen;
    if (su_scope_run(su) && !frz_hold()) {
        snprintf(g_defer_note_buf, sizeof g_defer_note_buf, "scope=run: %s", g_unheld ? g_unheld : "cannot freeze");
        g_op_unheld = g_defer_note_buf;
        g_unheld = NULL;
        return false;
    }
    struct held_call *h = held_new(what, a, d_raw, rule_id, latency_ns, conn, msg, len, f1, f2);
    if (!h) { if (!was_frozen) (void)frz_set(false); g_op_unheld = "out of memory"; return false; }
    uint32_t timeout = su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT;
    h->dkind = 2;
    memcpy(h->did, did, sizeof h->did);
    h->df_deadline_ms = gr_now_ms() + (long long)timeout * 1000;
    h->frz = su_scope_run(su);
    h->op_cred = cred;
    if (!what) g_hold_swallow = g_cur_req.id;
    else {
        struct wp_heldnote hn = { .type = WP_MSG_HELDNOTE, .ms = timeout * 1000u, .id = conn };
        (void)send(g_proxy.ctl, &hn, sizeof hn, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
    defer_held_record(h, su, 2);
    if (su_scope_run(su) && !was_frozen) frz_record(true, h->did, 0);
    return true;
}

/* `on unknown defer escalate`: a ground call no rule holds, escalated at
 * once (its proposal under the `on unknown` line). True when held. */
static bool unk_take(const struct action *a, decision_t d_raw, const char *rule_id, uint64_t latency_ns,
                     int what, uint64_t conn, const void *msg, size_t len, bool f1, bool f2) {
    if (!g_gr_p || !g_gr_p->v.unk_line || !a->why || strcmp(a->why, "no_rule")) return false;
    if (!hold_kind(a) || a->kind == ACT_PROCESS_EXEC) {
        /* a launch no rule names is outside the launch set: no grant could run it */
        g_defer_unheld = "not a call that can be held";
        return false;
    }
    if (g_apv_listen < 0) { g_defer_unheld = "no approvers' socket"; return false; }
    if (!what && (g_grant_notify_fd < 0 || !notif_id_valid(g_grant_notify_fd, g_cur_req.id))) return false;
    if (what && g_proxy.ctl < 0) return false;
    uint32_t maxh = g_gr_p->v.max_held ? g_gr_p->v.max_held : VDP_MAX_HELD_DEFAULT;
    if (g_nheld >= maxh) { g_defer_unheld = "max_held"; return false; }
    char did[17];
    if (!did_make(did)) { g_defer_unheld = "no random id"; return false; }
    struct action ua = *a;
    ua.unk = true;
    const vdp_rule_t *su = act_su(&ua);
    vdp_rule_t sus = *su;                            /* unk_rule_of's buffer is shared */
    bool was_frozen = g_frozen;
    if (su_scope_run(&sus) && !frz_hold()) {
        snprintf(g_defer_note_buf, sizeof g_defer_note_buf, "scope=run: %s", g_unheld ? g_unheld : "cannot freeze");
        g_defer_unheld = g_defer_note_buf;
        g_unheld = NULL;
        return false;
    }
    const char *why;
    int same;
    int k = prop_make(&ua, false, &why, &same);
    if (k < 0) {
        if (!was_frozen) (void)frz_set(false);
        g_defer_unheld = why ? why : "no proposal";
        return false;
    }
    struct held_call *h = held_new(what, &ua, d_raw, rule_id, latency_ns, conn, msg, len, f1, f2);
    if (!h) {
        if (!was_frozen) (void)frz_set(false);
        prop_free((size_t)k);
        g_defer_unheld = "out of memory";
        return false;
    }
    memcpy(h->did, did, sizeof h->did);
    memcpy(h->prop, g_prop[k].id, sizeof h->prop);
    h->frz = su_scope_run(&sus);
    if (!what) g_hold_swallow = g_cur_req.id;
    else {
        uint32_t timeout = sus.su_timeout ? sus.su_timeout : VDP_SU_TIMEOUT_DEFAULT;
        struct wp_heldnote hn = { .type = WP_MSG_HELDNOTE, .ms = timeout * 1000u, .id = conn };
        (void)send(g_proxy.ctl, &hn, sizeof hn, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
    defer_held_record(h, &sus, 1);
    if (h->frz && !was_frozen) frz_record(true, h->did, 0);
    defer_end_record(h->did, "escalated", NULL, h->prop, NULL);
    stepup_held_record(h, &sus);
    return true;
}

/* A deferral past its timeout, with escalate: its call held on as a
 * step_up call under the defer rule. False when no proposal can be made. */
static bool defer_escalate(struct held_call *h, const char **why) {
    int same;
    int k = prop_make(h->act, false, why, &same);
    if (k < 0) return false;
    h->dkind = 0;
    memcpy(h->prop, g_prop[k].id, sizeof h->prop);
    defer_end_record(h->did, "escalated", NULL, h->prop, NULL);
    stepup_held_record(h, &g_gr_p->v.rules[h->df_rule]);
    return true;
}

/* emit_pathology, first: hold this call instead of recording its refusal?
 * True when it is held (its record is written when it ends). */
static bool hold_take(pid_t pid, const struct action *a, decision_t d_raw, decision_t d_final,
                      const char *rule_id, uint64_t latency_ns) {
    if (!g_gr_p || !g_cur_set || g_replaying || g_held_end || g_defer_note || d_final == DEC_ALLOW || a->dry ||
        pid != (pid_t)g_cur_req.pid || (a->why && !strcmp(a->why, "revoked")))
        return false;
    /* v1.42 step 5b: outside the run's plan, under `on outside_plan defer` */
    if (rule_id && !strcmp(rule_id, "outside_plan"))
        return op_take(a, d_raw, rule_id, latency_ns, 0, 0, NULL, 0, false, false, 0);
    /* v1.42 step 5: `on unknown defer escalate` */
    if (d_raw == DEC_UNKNOWN) return unk_take(a, d_raw, rule_id, latency_ns, 0, 0, NULL, 0, false, false);
    if (d_raw != DEC_DENY || a->rule_index < 0 || (size_t)a->rule_index >= g_gr_p->v.n) return false;
    const vdp_rule_t *su = &g_gr_p->v.rules[a->rule_index];
    if (su->verb == VDP_DEFER) return defer_take(a, su, d_raw, rule_id, latency_ns, 0, 0, NULL, 0, false, false);
    if (su->verb != VDP_STEP_UP || su->su_mode != VDP_SU_HOLD || g_apv_listen < 0 || !hold_kind(a) ||
        (a->why && !strcmp(a->why, "revoked")))
        return false;
    /* only a call not yet answered can be held */
    if (g_grant_notify_fd < 0 || !notif_id_valid(g_grant_notify_fd, g_cur_req.id)) return false;
    uint32_t maxh = g_gr_p->v.max_held ? g_gr_p->v.max_held : VDP_MAX_HELD_DEFAULT;
    if (g_nheld >= maxh) return false;           /* refused at once, its record saying so (step_up_note) */
    if (g_nheld == g_held_cap) {
        size_t nc = g_held_cap ? g_held_cap * 2 : 8;
        struct held_call *nh = realloc(g_held, nc * sizeof *nh);
        if (!nh) return false;
        g_held = nh;
        g_held_cap = nc;
    }
    bool was_frozen = g_frozen;
    if (su_scope_run(su) && !frz_hold()) return false;     /* v1.42 step 4: refused at once, with a proposal */
    struct action *copy = malloc(sizeof *copy);
    if (!copy) { if (!was_frozen) (void)frz_set(false); return false; }
    const char *why;
    int same;
    int k = prop_make(a, false, &why, &same);
    if (k < 0) { free(copy); if (!was_frozen) (void)frz_set(false); return false; }
    *copy = *a;
    struct held_call *h = &g_held[g_nheld++];
    memset(h, 0, sizeof *h);
    h->req = g_cur_req;
    h->act = copy;
    h->d_raw = d_raw;
    snprintf(h->rule_id, sizeof h->rule_id, "%s", rule_id ? rule_id : "none");
    memcpy(h->prop, g_prop[k].id, sizeof h->prop);
    h->frz = su_scope_run(su);
    clock_gettime(CLOCK_MONOTONIC, &h->t0);           /* when it was decided: now less its latency */
    long long t0ns = (long long)h->t0.tv_sec * 1000000000LL + h->t0.tv_nsec - (long long)latency_ns;
    h->t0.tv_sec = (time_t)(t0ns / 1000000000LL);
    h->t0.tv_nsec = (long)(t0ns % 1000000000LL);
    g_hold_swallow = g_cur_req.id;
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"step_up\",\"run\":\"%s\",\"id\":\"%s\",\"mode\":\"hold\",\"state\":\"held\","
            "\"rule_line\":%d,\"timeout\":%u,\"approvers\":\"%s\",\"agent_pid\":%d,\"action\":\"%s\",\"resolved\":\"",
            g_run_id, h->prop, su->line, su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT, su->su_approvers,
            (int)pid, action_kind_name(a->kind));
    json_escape(f, a->resolved);
    fputs("\",", f);
    lbl_prop_fields(f, g_prop[k].held);                  /* v1.46 step 4 */
    fputs("\"proposal\":\"", f);
    json_escape(f, g_prop[k].text);
    fprintf(f, "\",\"held\":%zu,\"scope\":\"%s\",\"timestamp_ns\":%lld}\n", g_nheld,
            su_scope_run(su) ? "run" : "thread", gr_now_ns());
    rec_end(NULL);
    if (su_scope_run(su) && !was_frozen) frz_record(true, h->prop, 0);   /* v1.42 step 4 */
    notify_post(&g_prop[k], "hold");                                    /* v1.42 step 7 */
    return true;
}

/* v1.42 step 3b: hold a request or MCP call the proxy reported (what), if
 * a mode=hold rule refuses it: the report kept (msg, len), a grant
 * proposed, the proxy told to wait for the verdict that long. True when
 * held: no verdict and no decision record now. */
static bool px_hold_take(const struct action *a, decision_t d_raw, int what, uint64_t conn, const void *msg,
                         size_t len, bool f1, bool f2) {
    if (!g_gr_p || g_replaying || g_held_end || g_defer_note || a->dry || g_proxy.ctl < 0 ||
        (a->why && !strcmp(a->why, "revoked")))
        return false;
    /* v1.42 step 5: `on unknown defer escalate`, and a defer rule's deferral */
    if (d_raw == DEC_UNKNOWN) return unk_take(a, d_raw, NULL, 0, what, conn, msg, len, f1, f2);
    if (d_raw != DEC_DENY || a->rule_index < 0 || (size_t)a->rule_index >= g_gr_p->v.n) return false;
    if (g_gr_p->v.rules[a->rule_index].verb == VDP_DEFER)
        return defer_take(a, &g_gr_p->v.rules[a->rule_index], d_raw, NULL, 0, what, conn, msg, len, f1, f2);
    if (g_apv_listen < 0) return false;
    const vdp_rule_t *su = &g_gr_p->v.rules[a->rule_index];
    if (su->verb != VDP_STEP_UP || su->su_mode != VDP_SU_HOLD || (a->why && !strcmp(a->why, "revoked"))) return false;
    uint32_t maxh = g_gr_p->v.max_held ? g_gr_p->v.max_held : VDP_MAX_HELD_DEFAULT;
    if (g_nheld >= maxh) return false;                  /* refused now, its record saying max_held */
    if (g_nheld == g_held_cap) {
        size_t nc = g_held_cap ? g_held_cap * 2 : 8;
        struct held_call *nh = realloc(g_held, nc * sizeof *nh);
        if (!nh) return false;
        g_held = nh;
        g_held_cap = nc;
    }
    bool was_frozen = g_frozen;
    if (su_scope_run(su) && !frz_hold()) return false;     /* v1.42 step 4: refused at once, with a proposal */
    void *copy = malloc(len);
    if (!copy) { if (!was_frozen) (void)frz_set(false); return false; }
    const char *why;
    int same;
    int k = prop_make(a, false, &why, &same);
    if (k < 0) { free(copy); if (!was_frozen) (void)frz_set(false); return false; }
    memcpy(copy, msg, len);
    struct held_call *h = &g_held[g_nheld++];
    memset(h, 0, sizeof *h);
    h->what = what;
    h->msg = copy;
    h->conn = conn;
    h->f1 = f1;
    h->f2 = f2;
    memcpy(h->prop, g_prop[k].id, sizeof h->prop);
    h->frz = su_scope_run(su);
    clock_gettime(CLOCK_MONOTONIC, &h->t0);
    uint32_t timeout = su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT;
    struct wp_heldnote hn = { .type = WP_MSG_HELDNOTE, .ms = timeout * 1000u, .id = conn };
    (void)send(g_proxy.ctl, &hn, sizeof hn, MSG_DONTWAIT | MSG_NOSIGNAL);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"step_up\",\"run\":\"%s\",\"id\":\"%s\",\"mode\":\"hold\",\"state\":\"held\","
            "\"rule_line\":%d,\"timeout\":%u,\"approvers\":\"%s\",\"proxy_conn\":%llu,\"action\":\"%s\",\"resolved\":\"",
            g_run_id, h->prop, su->line, timeout, su->su_approvers, (unsigned long long)conn, action_kind_name(a->kind));
    json_escape(f, a->resolved);
    fputs("\",", f);
    lbl_prop_fields(f, g_prop[k].held);                  /* v1.46 step 4 */
    fputs("\"proposal\":\"", f);
    json_escape(f, g_prop[k].text);
    fputc('"', f);
    /* v1.43: a held MCP call's arguments, as its approvers see them: their
     * SHA-256 only (the stream does not keep arguments, v1.31) */
    if (what == PXH_MCP && len >= sizeof(struct wp_mcpreq)) {
        const struct wp_mcpreq *mr = (const struct wp_mcpreq *)msg;
        if (mr->args_shown && mr->args_shown < sizeof mr->args) {
            unsigned char ad[32];
            char ah[65];
            if (vfips_sha256(mr->args, mr->args_shown, ad) == 0) {
                vfips_bin2hex(ah, sizeof ah, ad, sizeof ad);
                fprintf(f, ",\"arguments_shown_sha256\":\"%s\",\"arguments_length\":%u", ah, mr->args_len);
            }
        }
    }
    fprintf(f, ",\"held\":%zu,\"scope\":\"%s\",\"timestamp_ns\":%lld}\n", g_nheld,
            su_scope_run(su) ? "run" : "thread", gr_now_ns());
    rec_end(NULL);
    if (su_scope_run(su) && !was_frozen) frz_record(true, h->prop, 0);   /* v1.42 step 4 */
    notify_post(&g_prop[k], "hold");                                    /* v1.42 step 7 */
    return true;
}

static int held_find(const char *prop) {
    for (size_t i = 0; i < g_nheld; i++) if (!strcmp(g_held[i].prop, prop)) return (int)i;
    return -1;
}

static void held_drop(size_t i) {
    free(g_held[i].act);
    free(g_held[i].msg);
    memmove(&g_held[i], &g_held[i + 1], (g_nheld - i - 1) * sizeof g_held[0]);
    g_nheld--;
}

/* A held call refused (denied, or past its timeout): answered EACCES and
 * recorded now, its record naming its proposal */
static struct px_open *px_open_of(uint64_t id) {
    for (size_t k = 0; k < g_px_nopen; k++) if (g_px_open[k].id == id) return &g_px_open[k];
    return NULL;
}

/* v1.42 step 3b: a request or MCP call held at the proxy, decided (hold:
 * PXH_AGAIN after its approval, PXH_REFUSE when refused) */
static void px_held_decide(struct held_call *h, int hold) {
    struct px_open *o = px_open_of(h->conn);
    if (!o || !g_gr_p) return;                          /* its connection has gone */
    if (h->what == PXH_HTTP) (void)px_httpreq_decide(g_gr_p, o, h->msg, h->f1, h->f2, hold);
    else (void)px_mcpreq_decide(g_gr_p, o, h->msg, hold);
}

static void held_refuse(size_t i) {
    struct held_call *h = &g_held[i];
    /* v1.42 step 5: a deferral's refusal names it */
    const char *he = h->prop;
    if (h->dkind != 0) {                                /* v1.42 step 5b: an outside_plan deferral too */
        snprintf(g_defer_note_buf, sizeof g_defer_note_buf, "\"defer\":\"%s\",\"held\":true,", h->did);
        g_defer_note = g_defer_note_buf;
        he = NULL;
    }
    if (h->what) {                                      /* v1.42 step 3b: at the proxy */
        g_held_end = he;
        px_held_decide(h, PXH_REFUSE);
        g_held_end = NULL;
        g_defer_note = NULL;
        held_drop(i);
        return;
    }
    bool answer = g_grant_notify_fd >= 0 && notif_id_valid(g_grant_notify_fd, h->req.id);
    if (answer || g_grant_notify_fd < 0) {
        struct timespec t1;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        g_held_end = he;
        emit_pathology(g_report_seq++, (pid_t)h->req.pid, h->act, h->d_raw, DEC_DENY, h->rule_id,
                       (uint64_t)(t1.tv_sec - h->t0.tv_sec) * 1000000000ULL + (uint64_t)(t1.tv_nsec - h->t0.tv_nsec),
                       EACCES);
        g_held_end = NULL;
    }
    g_defer_note = NULL;
    if (answer) send_errno(g_grant_notify_fd, h->req.id, EACCES);
    held_drop(i);
}

/* Each round: a held call whose notification has ended (its caller
 * interrupted, or gone) ends `abandoned` */
static void step_up_end_record(const struct proposal *pp, const char *ending, const char *grant_id,
                               long long uid, const char *who, const char *reason);
static void held_check(void) {
    for (size_t i = g_nheld; i-- > 0;) {
        if (g_held[i].what ? px_open_of(g_held[i].conn) != NULL                /* v1.42 step 3b */
                           : (g_grant_notify_fd < 0 || notif_id_valid(g_grant_notify_fd, g_held[i].req.id)))
            continue;
        if (g_held[i].dkind != 0) defer_end_record(g_held[i].did, "abandoned", NULL, NULL, NULL);   /* v1.42 step 5 */
        int pi = g_held[i].dkind != 0 ? -1 : prop_find(g_held[i].prop);
        if (pi >= 0) {
            step_up_end_record(&g_prop[pi], "abandoned", NULL, -1, NULL, NULL);
            prop_free((size_t)pi);
        }
        held_drop(i);
    }
}

/* After the decision record (seq): the new proposal's own record */
static void step_up_after(uint64_t seq) {
    if (g_new_prop < 0) return;
    const struct proposal *pp = &g_prop[g_new_prop];
    const vdp_rule_t *su = prop_su(pp);
    g_new_prop = -1;
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"step_up\",\"run\":\"%s\",\"id\":\"%s\",\"decision_seq\":%" PRIu64 ",\"mode\":\"grant\","
            "\"state\":\"proposed\",\"rule_line\":%d,\"timeout\":%u,\"approvers\":\"%s\",",
            g_run_id, pp->id, seq, su->line, su->su_timeout ? su->su_timeout : VDP_SU_TIMEOUT_DEFAULT,
            su->su_approvers);
    lbl_prop_fields(f, pp->held);                    /* v1.46 step 4 */
    fputs("\"proposal\":\"", f);
    json_escape(f, pp->text);
    fprintf(f, "\",\"timestamp_ns\":%lld}\n", gr_now_ns());
    rec_end(NULL);
    notify_post(pp, "grant");                       /* v1.42 step 7 */
}

static void step_up_end_record(const struct proposal *pp, const char *ending, const char *grant_id,
                               long long uid, const char *who, const char *reason) {
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"step_up_end\",\"run\":\"%s\",\"id\":\"%s\",\"ending\":\"%s\",", g_run_id, pp->id, ending);
    if (grant_id) fprintf(f, "\"grant\":\"%s\",", grant_id);
    if (uid >= 0) {
        fprintf(f, "\"approver_uid\":%lld,\"approver\":\"", uid);
        json_escape(f, who ? who : "");
        fputs("\",", f);
    }
    if (reason && *reason) { fputs("\"reason\":\"", f); json_escape(f, reason); fputs("\",", f); }
    fprintf(f, "\"timestamp_ns\":%lld}\n", gr_now_ns());
    rec_end(NULL);
}

/* The main loop's timeout: the next proposal to end, in ms (-1: none) */
static int grant_timeout_ms(void) {
    long long now = gr_now_ms(), best = -1;
    for (size_t i = 0; i < g_nprop; i++) {
        long long d = g_prop[i].expires_ms - now;
        if (d < 0) d = 0;
        if (best < 0 || d < best) best = d;
    }
    /* v1.42 step 5: a deferral's marker is checked each second, and its timeout kept */
    for (size_t i = 0; i < g_nheld; i++) {
        if (g_held[i].dkind == 0) continue;             /* v1.42 step 5b: an outside_plan deferral's timeout too */
        long long d = g_held[i].df_deadline_ms - now;
        if (d > 1000) d = 1000;
        if (d < 0) d = 0;
        if (best < 0 || d < best) best = d;
    }
    if (best < 0) return -1;
    return best > 3600000 ? 3600000 : (int)best;
}

/* v1.42 step 9: a live grant that can allow nothing more (its count used,
 * or past its until) leaves the run's live grants, so a long run's
 * approvals (the soak's one a turn) never fill them: GRANT_MAX bounds the
 * grants live at once, not a run's whole. Done here, between decisions:
 * a decision's grant index (action.grant) is used only until its
 * certificate is checked, within the same call. The records keep each
 * grant's uses; the audit counts them against its count and until. */
static void grant_retire(void) {
    time_t ts = time(NULL);
    size_t k = 0;
    for (size_t i = 0; i < g_nlive; i++) {
        struct live_grant *g = g_live[i];
        if (g->revoked || (g->v.count && g->used >= g->v.count) || (g->v.until && (long long)ts >= g->v.until)) {
            vdp_grant_free(&g->v);
            vdpc_grant_free(&g->c);
            free(g);
        } else {
            g_live[k++] = g;
        }
    }
    g_nlive = k;
}

/* Each round: a proposal past its time ends `timeout` */
static void grant_expire(void) {
    grant_retire();
    long long now = gr_now_ms();
    for (size_t i = g_nprop; i-- > 0;)
        if (g_prop[i].expires_ms <= now) {
            int hi = held_find(g_prop[i].id);           /* a held call is refused, then the proposal ends */
            if (hi >= 0) held_refuse((size_t)hi);
            step_up_end_record(&g_prop[i], "timeout", NULL, -1, NULL, NULL);
            prop_free(i);
        }
    /* v1.42 step 5: each deferral: its marker passing (decided again), or
     * its timeout (refused, or escalated) */
    for (size_t i = g_nheld; i-- > 0;) {
        struct held_call *h = &g_held[i];
        if (h->dkind == 2) {                            /* v1.42 step 5b: no extension came in time */
            if (h->df_deadline_ms > now) continue;
            char did[17];
            memcpy(did, h->did, sizeof did);
            held_refuse(i);
            defer_end_record(did, "timeout", NULL, NULL, NULL);
            continue;
        }
        if (h->dkind != 1 || h->df_rule < 0) continue;
        const vdp_rule_t *su = &g_gr_p->v.rules[h->df_rule];
        char sha[65], mw[160];
        if (df_marker(su, sha, mw, sizeof mw)) {
            defer_end_record(h->did, "resolved", sha, NULL, NULL);
            if (h->what) {                              /* at the proxy: decided again now */
                memcpy(g_replay_cur_did, h->did, sizeof g_replay_cur_did);
                g_replaying = true;
                px_held_decide(h, PXH_AGAIN);
                g_replaying = false;
                g_replay_cur_did[0] = '\0';
                held_drop(i);
            } else if (g_nreplay < sizeof g_replay_q / sizeof g_replay_q[0]) {
                g_replay_frz[g_nreplay] = h->frz;
                memcpy(g_replay_did[g_nreplay], h->did, sizeof g_replay_did[0]);
                g_replay_q[g_nreplay++] = h->req;
                held_drop(i);
            } else held_refuse(i);
            continue;
        }
        if (h->df_deadline_ms > now) continue;
        const char *ew = NULL;
        char did[17];
        memcpy(did, h->did, sizeof did);
        if (su->su_escalate && g_apv_listen >= 0 && defer_escalate(h, &ew)) continue;
        if (su->su_escalate && !ew) ew = g_apv_listen < 0 ? "no approvers' socket" : "no proposal";
        held_refuse(i);
        defer_end_record(did, "timeout", NULL, NULL, su->su_escalate ? ew : NULL);
    }
}

/* At the run's end: each open proposal ends `abandoned` */
static void grant_end_all(void) {
    for (size_t i = 0; i < g_nheld; i++)            /* v1.42 step 5: open deferrals end abandoned */
        if (g_held[i].dkind != 0) defer_end_record(g_held[i].did, "abandoned", NULL, NULL, NULL);
    while (g_nheld) held_drop(g_nheld - 1);        /* the run is ending: its callers are gone */
    g_nreplay = 0;
    while (g_nprop) {
        step_up_end_record(&g_prop[g_nprop - 1], "abandoned", NULL, -1, NULL, NULL);
        prop_free(g_nprop - 1);
    }
    frz_update();                                  /* v1.42 step 4: thawed (recorded) before run_end */
    notify_end_all();                              /* v1.42 step 7: posts with no outcome end abandoned */
}

/* ---- the approvers' socket ---- */

/* Open /run/varek-approve/<run>.sock (as root). Not fatal: without it no
 * grant can be approved, and every step_up call stays refused. */
static void apv_open(void) {
    if (!g_gr_p || geteuid() != 0) return;
    bool any = false;
    for (size_t i = 0; i < g_gr_p->v.n; i++) any = any || vdp_rule_grantable(&g_gr_p->v.rules[i]);
    any = any || g_gr_p->v.unk_line;               /* v1.42 step 5: escalations are answered there */
    any = any || (g_gr_p->v.op_line && g_hold_req); /* v1.42 step 5b: plan extensions too */
    if (!any) return;
    if (mkdir("/run/varek-approve", 0711) < 0 && errno != EEXIST) goto fail;
    struct stat st;
    if (lstat("/run/varek-approve", &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 022)) {
        errno = EPERM;
        goto fail;
    }
    snprintf(g_apv_path, sizeof g_apv_path, "/run/varek-approve/%s.sock", g_run_id);
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", g_apv_path);
    g_apv_listen = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (g_apv_listen < 0) goto fail;
    (void)unlink(g_apv_path);
    mode_t old = umask(0);
    int rc = bind(g_apv_listen, (struct sockaddr *)&sa, sizeof sa);
    umask(old);
    /* every local user may connect; each request is the peer's, as the kernel names it */
    if (rc < 0 || chmod(g_apv_path, 0666) < 0 || listen(g_apv_listen, 8) < 0) goto fail;
    fprintf(stderr, "[warden] approvals: %s (varek pending %s)\n", g_apv_path, g_run_id);
    return;
fail:
    fprintf(stderr, "[warden] note: no approvers' socket (%s): a call a step_up rule decides stays refused\n",
            strerror(errno));
    if (g_apv_listen >= 0) close(g_apv_listen);
    g_apv_listen = -1;
    g_apv_path[0] = '\0';
}

/* v1.47 step 5 (D6): under the node agent, the run's approvals come through
 * the node's endpoint (node.sock), which the listener holds: it reads a
 * request's first line, `run RUN`, and hands the connection itself to the
 * supervisor of that run over the pair it made at the fork (g_node_apv_fd).
 * The supervisor says its run on the pair once it has one, and serves each
 * connection as the approvers' socket's (apv_service), taking only approvals
 * from an identity provider: a pod's Unix users mean nothing on the node. */
static int g_node_apv_fd = -1;
static void node_apv_start(void) {
    if (!g_gr_p || g_node_apv_fd < 0) return;
    bool any = false;
    for (size_t i = 0; i < g_gr_p->v.n; i++) any = any || vdp_rule_grantable(&g_gr_p->v.rules[i]);
    if (!any && !g_gr_p->v.unk_line) { close(g_node_apv_fd); g_node_apv_fd = -1; return; }
    char m[40];
    int n = snprintf(m, sizeof m, "R%s", g_run_id);
    if (send(g_node_apv_fd, m, (size_t)n, MSG_NOSIGNAL) != n) {
        fprintf(stderr, "[warden] cannot tell the node agent this run's id: its approvals cannot reach it\n");
        close(g_node_apv_fd);
        g_node_apv_fd = -1;
        return;
    }
    (void)fcntl(g_node_apv_fd, F_SETFL, O_NONBLOCK);
    g_apv_listen = g_node_apv_fd;
    fprintf(stderr, "[warden] approvals: through the node's endpoint, as `run %s` (from an identity provider only)\n",
            g_run_id);
}

/* a connection the listener handed over (SCM_RIGHTS), or -1 */
static int node_apv_take(void) {
    char b[8];
    union { struct cmsghdr h; char c[CMSG_SPACE(sizeof(int))]; } u;
    struct iovec io = { .iov_base = b, .iov_len = sizeof b };
    struct msghdr mh = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = u.c, .msg_controllen = sizeof u.c };
    ssize_t k = recvmsg(g_apv_listen, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (k <= 0) return -1;
    struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
    if (!ch || ch->cmsg_level != SOL_SOCKET || ch->cmsg_type != SCM_RIGHTS || ch->cmsg_len != CMSG_LEN(sizeof(int)))
        return -1;
    int c;
    memcpy(&c, CMSG_DATA(ch), sizeof c);
    return c;
}

static void apv_close(void) {
    if (g_apv_listen >= 0) close(g_apv_listen);
    g_apv_listen = -1;
    if (g_apv_path[0] && getpid() == g_ctl_owner) (void)unlink(g_apv_path);
    g_apv_path[0] = '\0';
}

/* May uid approve under step_up rule su? NULL, or why not. *name: its user name. */
static const char *apv_may(uid_t uid, gid_t gid, const vdp_rule_t *su, char name[64]) {
    struct passwd pw, *pr = NULL;
    char pb[4096];
    name[0] = '\0';
    if (getpwuid_r(uid, &pw, pb, sizeof pb, &pr) == 0 && pr) snprintf(name, 64, "%s", pr->pw_name);
    if (uid == g_agent_uid) return "the agent's own user may not approve";
    if (!su->su_approvers[0]) return uid == 0 ? NULL : "only root may approve (the rule names no approvers=)";
    struct group gr, *grp = NULL;
    char gb[16384];
    if (getgrnam_r(su->su_approvers, &gr, gb, sizeof gb, &grp) != 0 || !grp) return "the approvers' group does not exist";
    if (gid == grp->gr_gid) return NULL;
    if (!pr) return "not a member of the approvers' group";
    gid_t groups[256];
    int ng = 256;
    if (getgrouplist(pr->pw_name, pr->pw_gid, groups, &ng) < 0) return "too many groups";
    for (int i = 0; i < ng; i++) if (groups[i] == grp->gr_gid) return NULL;
    return "not a member of the approvers' group";
}

static void apv_send(int c, const char *s) { (void)send(c, s, strlen(s), MSG_DONTWAIT | MSG_NOSIGNAL); }

/* End a connection: the peer's unread bytes are read first (without
 * waiting), so that closing does not reset the connection before the peer
 * has the answer */
static void apv_end(int c) {
    char junk[4096];
    (void)shutdown(c, SHUT_WR);
    for (int i = 0; i < 16 && recv(c, junk, sizeof junk, MSG_DONTWAIT) > 0; i++) {}
    close(c);
}

/* The open proposals this peer may answer (others' objects are not shown) */
static void op_suggest(const struct held_call *h, char *out, size_t n);
/* apv_pending's line: append at *k, never past n - 1 (*k is clamped there,
 * so a full line stays a full, NUL-terminated line) */
static void apv_cat(char *b, size_t n, size_t *k, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void apv_cat(char *b, size_t n, size_t *k, const char *fmt, ...) {
    if (*k >= n - 1) { *k = n - 1; return; }
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(b + *k, n - *k, fmt, ap);
    va_end(ap);
    *k = w < 0 ? *k : (*k + (size_t)w >= n - 1 ? n - 1 : *k + (size_t)w);
}

/* a JSON string's body, escaped, appended (as apv_cat) */
static void apv_cat_json(char *b, size_t n, size_t *k, const char *s) {
    for (const char *q = s; *q && *k + 8 < n; q++) {
        unsigned char u = (unsigned char)*q;
        if (u == '"' || u == '\\') { b[(*k)++] = '\\'; b[(*k)++] = (char)u; }
        else if (u == '\n') { b[(*k)++] = '\\'; b[(*k)++] = 'n'; }
        else if (u < 0x20 || u >= 0x7f) apv_cat(b, n, k, "\\u%04x", u);
        else b[(*k)++] = (char)u;
    }
    b[*k] = '\0';
}

/* v1.42 step 7: the user's request (--intent), shown to approvers: its
 * first 2 KiB (cut at a character's start), UTF-8 kept as it is; text
 * that is not UTF-8 is shown with each byte past ASCII escaped */
#define INTENT_SHOWN 2048
static void apv_intent(int c, char *line, size_t n) {
    size_t shown = g_intent_len < INTENT_SHOWN ? g_intent_len : INTENT_SHOWN;
    if (g_intent_utf8) while (shown && shown < g_intent_len && (g_intent[shown] & 0xc0) == 0x80) shown--;
    size_t k = 0;
    apv_cat(line, n, &k, "{\"intent\":{\"sha256\":\"%s\",\"bytes\":%zu,\"truncated\":%s,\"text\":\"", g_intent_sha,
            g_intent_len, shown < g_intent_len ? "true" : "false");
    for (size_t i = 0; i < shown && k + 8 < n; i++) {
        unsigned char u = g_intent[i];
        if (u == '"' || u == '\\') { line[k++] = '\\'; line[k++] = (char)u; }
        else if (u == '\n') { line[k++] = '\\'; line[k++] = 'n'; }
        else if (u < 0x20 || u == 0x7f || (u >= 0x80 && !g_intent_utf8)) apv_cat(line, n, &k, "\\u%04x", u);
        else line[k++] = (char)u;
        line[k] = '\0';
    }
    apv_cat(line, n, &k, "\"}}\n");
    apv_send(c, line);
}

static void apv_pending(int c, const struct ucred *cr) {
    char line[PROP_TEXT_MAX * 4 + 512];          /* v1.48 step 5: a proposal's arguments, escaped */
    long long now = gr_now_ms();
    /* v1.42 step 7: first the user's request, to a peer who may answer
     * something open in this run (and to no one else) */
    if (g_intent_on) {
        bool any = false;
        char w[64];
        for (size_t i = 0; !any && i < g_nprop; i++) any = !apv_may(cr->uid, cr->gid, prop_su(&g_prop[i]), w);
        for (size_t i = 0; !any && g_gr_p->v.op_line && i < g_nheld; i++)
            any = g_held[i].dkind == 2 && !apv_may(cr->uid, cr->gid, &g_op_rule, w);
        if (any) apv_intent(c, line, sizeof line);
    }
    for (size_t i = 0; i < g_nprop; i++) {
        const struct proposal *pp = &g_prop[i];
        const vdp_rule_t *su = prop_su(pp);
        char who[64];
        if (apv_may(cr->uid, cr->gid, su, who)) continue;
        size_t k = 0;
        apv_cat(line, sizeof line, &k, "{\"id\":\"%s\",\"rule_line\":%d,\"approvers\":\"%s\",\"expires_in\":%lld,\"proposal\":\"",
                pp->id, su->line, su->su_approvers, (pp->expires_ms - now + 999) / 1000);
        apv_cat_json(line, sizeof line, &k, pp->text);
        apv_cat(line, sizeof line, &k, "\"");
        /* v1.51 step 2 (D4): the line's cap, for varek approve to check a narrowing against */
        if (su->su_max_count)
            apv_cat(line, sizeof line, &k, ",\"max_count\":%u%s", su->su_max_count,
                    su->su_single_use ? ",\"single_use\":true" : "");
        /* v1.46 step 4 (D6): the labels the approver would release, and how each was acquired */
        for (size_t lk = 0, n1 = 0; g_lbl_p && lk < g_lbl_p->v.nlabels; lk++) {
            if (!(pp->held >> lk & 1)) continue;
            apv_cat(line, sizeof line, &k, "%s{\"label\":\"%s\",\"label_seq\":%" PRIu64 ",\"rule_line\":%d,"
                    "\"timestamp_ns\":%lld,\"object\":\"", n1++ ? "," : ",\"releases\":[", g_lbl_p->v.labels[lk].name,
                    g_lbl_acq[lk].seq, g_lbl_acq[lk].line, g_lbl_acq[lk].ts_ns);
            apv_cat_json(line, sizeof line, &k, g_lbl_acq[lk].object ? g_lbl_acq[lk].object : "");
            apv_cat(line, sizeof line, &k, "\"}");
            if (!(pp->held >> (lk + 1)) || lk + 1 >= g_lbl_p->v.nlabels) apv_cat(line, sizeof line, &k, "]");
        }
        /* v1.43: a held MCP call's arguments, to see before answering (not decided on) */
        int hi = held_find(pp->id);
        if (hi >= 0 && g_held[hi].what == PXH_MCP && g_held[hi].msg) {
            const struct wp_mcpreq *mr = (const struct wp_mcpreq *)g_held[hi].msg;
            if (mr->args_shown && mr->args_shown < sizeof mr->args && memchr(mr->args, 0, sizeof mr->args)) {
                apv_cat(line, sizeof line, &k, ",\"arguments\":\"");
                apv_cat_json(line, sizeof line, &k, mr->args);
                apv_cat(line, sizeof line, &k, "\",\"arguments_length\":%u", mr->args_len);
            }
        }
        apv_cat(line, sizeof line, &k, "}\n");
        apv_send(c, line);
    }
    /* v1.42 step 5b: the outside_plan deferrals, to approvers of the
     * `on outside_plan` line: each call, and a one-step extension covering it */
    char who[64];
    for (size_t i = 0; g_gr_p->v.op_line && i < g_nheld; i++) {
        const struct held_call *h = &g_held[i];
        if (h->dkind != 2 || apv_may(cr->uid, cr->gid, &g_op_rule, who)) continue;
        char sug[PATH_MAX + 64];
        op_suggest(h, sug, sizeof sug);
        size_t k = 0;
        apv_cat(line, sizeof line, &k, "{\"id\":\"%s\",\"defer\":\"outside_plan\",\"rule_line\":%d,"
                "\"expires_in\":%lld,\"action\":\"%s\",\"resolved\":\"", h->did, g_op_rule.line,
                (h->df_deadline_ms - now + 999) / 1000, action_kind_name(h->act->kind));
        apv_cat_json(line, sizeof line, &k, h->act->resolved);
        apv_cat(line, sizeof line, &k, "\",\"extension\":\"");
        apv_cat_json(line, sizeof line, &k, sug);
        apv_cat(line, sizeof line, &k, "\"}\n");
        apv_send(c, line);
    }
    apv_send(c, "end\n");
}

/* ---- v1.42 step 5b: plan extensions (`varek plan extend`) ---- */

static void defer_end_ext(const char *did, const char *sha) {
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"defer_end\",\"run\":\"%s\",\"id\":\"%s\",\"ending\":\"resolved\",\"plan_extension\":\"%s\","
            "\"timestamp_ns\":%lld}\n", g_run_id, did, sha, gr_now_ns());
    rec_end(NULL);
}

/* is held outside_plan call h covered by the run's plan now? */
static bool op_covered(struct held_call *h) {
    bool cov = h->act->kind == ACT_PROCESS_EXEC ? !hold_refuses_exec(h->act, h->act->resolved) : !hold_refuses(h->act);
    if (cov && h->op_cred > 0) cov = !hold_refuses_cred(g_gr_p, h->act, h->op_cred);
    return cov;
}

/* After an extension (its SHA-256): each outside_plan deferral it covers
 * ends `resolved`, and its call is decided again, now within the plan */
static void op_release(const char *sha) {
    for (size_t i = g_nheld; i-- > 0;) {
        struct held_call *h = &g_held[i];
        if (h->dkind != 2 || !op_covered(h)) continue;
        defer_end_ext(h->did, sha);
        if (h->what) {                                  /* at the proxy: decided again now */
            memcpy(g_replay_cur_did, h->did, sizeof g_replay_cur_did);
            g_replaying = true;
            px_held_decide(h, PXH_AGAIN);
            g_replaying = false;
            g_replay_cur_did[0] = '\0';
            held_drop(i);
        } else if (g_nreplay < sizeof g_replay_q / sizeof g_replay_q[0]) {
            g_replay_frz[g_nreplay] = h->frz;
            memcpy(g_replay_did[g_nreplay], h->did, sizeof g_replay_did[0]);
            g_replay_q[g_nreplay++] = h->req;
            held_drop(i);
        } else held_refuse(i);
    }
}

/* `extend` + a plan's text, from peer cr: decided by the basic plan gate;
 * the steps it authorizes join the run's plan, and nothing does when it is
 * refused. The answer. */
static const char *op_extend(const struct ucred *cr, const char *text, size_t tl, char *ans, size_t an) {
    if (!g_gr_p->v.op_line || !g_hold_on) return "refused: the run is not held to a plan with `on outside_plan defer`";
    char who[64];
    const char *no = apv_may(cr->uid, cr->gid, &g_op_rule, who);
    if (no) { snprintf(ans, an, "refused: %s", no); return ans; }
    if (tl == 0) return "refused: no plan";
    if (tl > VDP_GRANT_TEXT_MAX) return "refused: the plan is over 16 KiB";
    unsigned char hd[32];
    char sha[65];
    if (vfips_sha256(text, tl, hd) != 0) return "refused: no digest";
    for (int i = 0; i < 32; i++) snprintf(sha + 2 * i, 3, "%02x", hd[i]);
    char path[] = "/tmp/varek-extend-XXXXXX";
    int fd = mkstemp(path);                          /* 0600, the Warden's alone */
    if (fd < 0) return "refused: cannot keep the plan";
    size_t off = 0;
    while (off < tl) {
        ssize_t w = write(fd, text + off, tl - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
    if (off != tl) { unlink(path); return "refused: cannot keep the plan"; }
    size_t n0 = g_nhold;
    bool collect = g_hold_collect;
    char err[256] = "";
    g_hold_collect = true;                           /* each step that passes joins the plan (rolled back if refused) */
    plan_parsed_t *pp = plan_load_snapshot(path, err, sizeof err);
    int rc = warden_verify_plan_parsed(pp, err, path, g_gr_p, false);
    g_hold_collect = collect;
    unlink(path);
    bool ok = rc == 0 && g_plan_last_pd == PLAN_DEC_SATISFIED;
    if (!ok) {
        for (size_t i = n0; i < g_nhold; i++) free(g_hold[i].obj);
        g_nhold = n0;
    }
    const char *verdict = pp ? plan_decision_name(g_plan_last_pd) : "UNREADABLE";
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"plan_extended\",\"run\":\"%s\",\"sha256\":\"%s\",\"actions\":%zu,\"verdict\":\"%s\","
            "\"entries\":%zu,\"approver_uid\":%u,\"approver\":\"", g_run_id, sha, g_plan_last_n, ok ? "SATISFIED" : verdict,
            ok ? g_nhold - n0 : 0, (unsigned)cr->uid);
    json_escape(f, who);
    fputs("\",", f);
    if (!pp && err[0]) { fputs("\"why\":\"", f); json_escape(f, err); fputs("\",", f); }
    fprintf(f, "\"timestamp_ns\":%lld}\n", gr_now_ns());
    rec_end(NULL);
    if (!ok) {
        snprintf(ans, an, "refused: the plan gate's verdict is %s%s%.200s", ok ? "SATISFIED" : verdict,
                 !pp && err[0] ? ": " : "", !pp ? err : "");
        return ans;
    }
    op_release(sha);
    snprintf(ans, an, "extended %s", sha);
    return ans;
}

/* pending: a plan of one step that covers held outside_plan call h, for
 * the approver to send back (varek plan extend), or "" when none can be said */
static void op_suggest(const struct held_call *h, char *out, size_t n) {
    const struct action *a = h->act;
    out[0] = '\0';
    if (!a->resolved[0] || strchr(a->resolved, ' ') || strchr(a->resolved, '\n')) return;
    switch (a->kind) {
    case ACT_FILE_OPEN: case ACT_FILE_STAT: case ACT_FILE_ACCESS: case ACT_FILE_READLINK: {
        bool ro = a->kind != ACT_FILE_OPEN ||
                  ((a->open_flags & O_ACCMODE) == O_RDONLY && !(a->open_flags & (O_CREAT | O_TRUNC | O_APPEND)));
        snprintf(out, n, "plan 1.35\naction ext1 file_open %s%s\n", a->resolved, ro ? " open=read" : "");
        break;
    }
    case ACT_NET_CONNECT: snprintf(out, n, "plan 1.35\naction ext1 net_connect %s\n", a->resolved); break;
    case ACT_PROCESS_EXEC: snprintf(out, n, "plan 1.35\naction ext1 process_exec %s\n", a->resolved); break;
    default: break;
    }
}

/* v1.47 step 2 (docs/security/v1.47-approver-identity.md, D1, D3): an
 * approver's ID token, for proposal pp under rule su and the grant's text as
 * approved (the proposal's, for a deny): verified by warden-secrets against
 * the policy's approver issuers; its nonce D1's digest of this run, this
 * proposal and that text; issued within the last 300 s and not expired; of
 * the rule's IdP group; and used once in the run (its issuer and jti, or
 * the token's SHA-256 when it has none). NULL, or the refusal.
 * v1.47 step 4 (D7): a revocation's too, its nonce
 * sha256("varek-revoke" NUL run NUL grant id): prefix "varek-revoke", id
 * the grant's, no text. */
#define APV_USED_MAX 4096
static char (*g_apv_used)[65];
static size_t g_napv_used;
static uint32_t g_apv_seq;
static const char *apv_idp_check(const char *prefix, const char *id, const vdp_rule_t *su, const char *text,
                                 const char *tok, struct ws_approver *res, char *ans, size_t an) {
    if (!su->su_idp[0]) return "refused: the rule names no approvers=idp: group";
    if (g_secrets.ctl < 0) return "refused: warden-secrets is not running";
    /* D1: sha256("varek-approval" NUL run NUL proposal NUL text), the text
     * ending in a newline (one added if it has none), as the grant holds it
     * before its approver line; D7: sha256("varek-revoke" NUL run NUL grant) */
    size_t pl = strlen(prefix) + 1, rl = strlen(g_run_id), il = strlen(id), tl = text ? strlen(text) : 0;
    bool addnl = text && (!tl || text[tl - 1] != '\n');
    size_t nl = pl + rl + 1 + il + (text ? 1 + tl + (addnl ? 1 : 0) : 0);
    char *nb = malloc(nl);
    unsigned char h[32];
    if (!nb) return "refused: out of memory";
    memcpy(nb, prefix, pl);
    memcpy(nb + pl, g_run_id, rl + 1);
    memcpy(nb + pl + rl + 1, id, il);
    if (text) {
        nb[pl + rl + 1 + il] = '\0';
        memcpy(nb + pl + rl + 1 + il + 1, text, tl);
        if (addnl) nb[nl - 1] = '\n';
    }
    int hr = vfips_sha256(nb, nl, h);
    free(nb);
    if (hr != 0) return "refused: no digest";
    char want[65];
    for (int i = 0; i < 32; i++) snprintf(want + 2 * i, 3, "%02x", h[i]);
    /* warden-secrets verifies it; its other reports are handled meanwhile */
    uint32_t seq = ++g_apv_seq;
    g_apv_have = false;
    if (ws_approve(&g_secrets, seq, tok, su->su_idp) < 0) return "refused: warden-secrets did not take the token";
    for (long long end = gr_now_ms() + 10000; !(g_apv_have && g_apv_reply.seq == seq);) {
        long long left = end - gr_now_ms();
        if (left <= 0) return "refused: warden-secrets did not answer in time";
        struct pollfd pf = { .fd = g_secrets.ctl, .events = POLLIN };
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0 && errno != EINTR) return "refused: cannot wait for warden-secrets";
        if (pr == 1 && secrets_service(g_gr_p) < 0) return "refused: warden-secrets has gone";
    }
    *res = g_apv_reply;
    char *fs[] = { res->sub, res->jti, res->email, res->username, res->nonce, res->alg, res->kid, res->token_sha256,
                   res->why };
    size_t fz[] = { sizeof res->sub, sizeof res->jti, sizeof res->email, sizeof res->username, sizeof res->nonce,
                    sizeof res->alg, sizeof res->kid, sizeof res->token_sha256, sizeof res->why };
    for (size_t i = 0; i < sizeof fs / sizeof fs[0]; i++) {
        fs[i][fz[i] - 1] = '\0';
        for (char *c = fs[i]; *c; c++) if (*c < 0x20 || *c > 0x7e) *c = '?';
    }
    if (!res->ok) { snprintf(ans, an, "refused: the approver's token: %.300s", res->why); return ans; }
    if (res->issuer >= g_gr_p->v.napv_issuers || !res->sub[0]) return "refused: the approver's token: no issuer or subject";
    if (strcmp(res->nonce, want))
        return strcmp(prefix, "varek-revoke") ? "refused: the token's nonce is not this proposal's, as approved (D1)"
                                              : "refused: the token's nonce is not this revocation's (D7)";
    long long now = gr_now_ms() / 1000;
    if (res->iat > now + 60) return "refused: the token was issued in the future (iat)";
    if (now - res->iat > 300) return "refused: the token was issued more than 300 s ago (D3)";
    if (res->exp <= now) return "refused: the token has expired";
    if (!res->in_group) {
        snprintf(ans, an, "refused: the approver is not in the IdP group %s (its %s claim)", su->su_idp,
                 g_gr_p->v.apv_issuers[res->issuer].groups);
        return ans;
    }
    /* D3: once per run */
    const char *iss = g_gr_p->v.apv_issuers[res->issuer].iss, *j = res->jti[0] ? res->jti : res->token_sha256;
    size_t sl = strlen(iss), jl = strlen(j);
    char kb[256 + 1 + 256];
    memcpy(kb, iss, sl + 1);
    memcpy(kb + sl + 1, j, jl);
    char key[65];
    if (vfips_sha256(kb, sl + 1 + jl, h) != 0) return "refused: no digest";
    for (int i = 0; i < 32; i++) snprintf(key + 2 * i, 3, "%02x", h[i]);
    for (size_t i = 0; i < g_napv_used; i++)
        if (!strcmp(g_apv_used[i], key)) return "refused: this token has answered once already in this run (D3)";
    if (!g_apv_used && !(g_apv_used = calloc(APV_USED_MAX, sizeof *g_apv_used))) return "refused: out of memory";
    if (g_napv_used >= APV_USED_MAX) return "refused: the run has used as many approvers' tokens as it may";
    memcpy(g_apv_used[g_napv_used++], key, 65);
    return NULL;
}

/* approve ID / deny ID, from peer cr: the answer */
static const char *apv_sig_check(const vdp_rule_t *su, const char *text, const char *key, const char *sig,
                                 int *ki, char *why, size_t wn);            /* warden_signed.inc.c */
static void signed_by_json(FILE *f, int ki, const char *sig);
/* v1.51 step 2 (docs/security/v1.51-grant-count.md, D3 b): each grant text
 * approved under a capped line this run, by its id (the SHA-256 of the text)
 * and the counts approved under it so far. One text may approve two open
 * proposals (v1.42 step 9: the audit joins their counts); under a capped line
 * the joined count stays within the cap, and under single_use a text is
 * approved once. A grant leaves g_live when it can allow nothing more
 * (grant_retire), so the tally is kept apart, for the run. v1.51.0 (D5): and
 * the uses of the joined grant so far, so each use is numbered across all its
 * approvals, of the joined count, as the audit recounts it (each approval is
 * a live grant of its own, which counts only its own uses). */
/* struct cap_tally: warden_tables.h (v1.51.0: grant_certify reads it) */
static struct tally_table g_tally;       /* v1.58 step 1: bounded (warden_tables.h) */

static struct cap_tally *cap_tally_find(const char *id) { return tally_find(&g_tally, id); }

static bool cap_tally_live(const char *id) {
    for (size_t i = 0; i < g_nlive; i++) if (!strcmp(g_live[i]->id, id)) return true;
    return false;
}

/* NULL, or why a further approval of grant id (count n, until as its text
 * says) under su passes its cap */
static const char *cap_tally_check(const vdp_rule_t *su, const char *id, uint32_t n, int64_t until, char *ans,
                                   size_t an) {
    if (!su->su_max_count) return NULL;
    const struct cap_tally *t = cap_tally_find(id);
    if (!t) {
        if (!tally_unknown(&g_tally, id, until)) return NULL;
        /* v1.58 step 1 (D12): this run has passed that time already (the clock
         * was set back, or the approver named a time gone by), so this text
         * may be one approved before, its tally given up since */
        snprintf(ans, an, "refused: line %d has a cap, and this grant's until is a time this run has already passed; "
                 "approve it with a later one, or ask again", su->line);
        return ans;
    }
    if (su->su_single_use)
        snprintf(ans, an, "refused: line %d is single_use, and this grant's text was approved already this run "
                 "(one approval, one call)", su->line);
    else if ((uint64_t)t->total + n > su->su_max_count)
        snprintf(ans, an, "refused: this grant's text was approved already this run; joined, its count %llu would "
                 "pass the rule's max_count %u (line %d)", (unsigned long long)t->total + n, su->su_max_count, su->line);
    else return NULL;
    return ans;
}

/* After the grant is recorded: its count, tallied (0, or -1 out of memory) */
static int cap_tally_add(const vdp_rule_t *su, const char *id, uint32_t n, int64_t until) {
    if (!su->su_max_count) return 0;
    return tally_add(&g_tally, id, n, until, (int64_t)time(NULL), cap_tally_live);
}

/* v1.58 step 1 (D12): a proposal under a capped line whose text could not be
 * approved, because the same text was already (or is of proposals still open
 * whose approvals would fill the cap): until v1.58, a call proposed,
 * approved, made and asked for again within one second got such a text, its
 * until being to the second. Its until, the text's last line, is moved a
 * second later until the text is new. */
#define PROP_LATER_MAX 60
static void prop_make_new(const vdp_rule_t *su, char *t, int64_t *until) {
    if (!su->su_max_count) return;
    size_t tl = strlen(t);
    if (tl < 28 || memcmp(t + tl - 28, "\nuntil ", 7)) return;     /* "\nuntil YYYY-MM-DDTHH:MM:SSZ\n" */
    for (int k = 0; k < PROP_LATER_MAX; k++) {
        unsigned char h[32];
        char id[65], no[300], ut[21];
        uint64_t n = 1;
        if (vfips_sha256(t, tl, h) != 0) return;
        for (int i = 0; i < 32; i++) snprintf(id + 2 * i, 3, "%02x", h[i]);
        for (size_t i = 0; i < g_nprop; i++) if (!strcmp(g_prop[i].text, t)) n++;
        if (n <= su->su_max_count && !cap_tally_check(su, id, (uint32_t)n, *until, no, sizeof no)) return;
        gr_utc(++*until, ut);
        memcpy(t + tl - 21, ut, 20);
    }
}

static const char *apv_answer(const struct ucred *cr, bool approve, const char *id, const char *reason,
                              const char *text, const char *skey, const char *ssig, const char *idtok,
                              char *ans, size_t an) {
    int pi = prop_find(id);
    if (pi < 0) return "refused: no open proposal of that id";
    struct proposal *pp = &g_prop[pi];
    if (pp->expires_ms <= gr_now_ms()) return "refused: the proposal has ended";
    const vdp_rule_t *su = prop_su(pp);
    char who[600];
    /* v1.47 step 2: the approver is the identity provider's subject its
     * token names (the peer, which only carries it, is recorded too) */
    static struct ws_approver idr;
    if (idtok) {
        if (!g_nr.on && cr->uid == g_agent_uid) return "refused: the agent's own user may not approve";
        const char *bad = apv_idp_check("varek-approval", pp->id, su, approve && text && *text ? text : pp->text,
                                        idtok, &idr, ans, an);
        if (bad) return bad;
        snprintf(who, sizeof who, "idp:%s#%s", g_gr_p->v.apv_issuers[idr.issuer].iss, idr.sub);
    } else {
        const char *no = apv_may(cr->uid, cr->gid, su, who);
        if (no) { snprintf(ans, an, "refused: %s", no); return ans; }
    }
    if (!approve) {
        int hi = held_find(pp->id);                     /* a held call is refused first */
        if (hi >= 0) held_refuse((size_t)hi);
        step_up_end_record(pp, "denied", NULL, (long long)cr->uid, who, reason);
        prop_free((size_t)pi);
        return "denied";
    }
    if (!text || !*text) text = pp->text;
    /* v1.47 step 2: the grant's text is the text as approved and, from an
     * identity provider, the approver line after it */
    static char full[VDP_GRANT_TEXT_MAX + 1];
    const char *gtext = text;
    if (idtok) {
        size_t al = strlen(text);
        int k = snprintf(full, sizeof full, "%s%sapprover idp:%s#%s group=%s\n", text,
                         !al || text[al - 1] != '\n' ? "\n" : "", g_gr_p->v.apv_issuers[idr.issuer].iss, idr.sub,
                         su->su_idp);
        if (k < 0 || (size_t)k >= sizeof full) return "refused: the grant with its approver line is too long";
        gtext = full;
    }
    size_t tl = strlen(gtext);
    if (g_nlive >= GRANT_MAX) return "refused: the run holds as many grants as it may";
    struct live_grant *g = calloc(1, sizeof *g);
    char e[300];
    if (!g) return "refused: out of memory";
    if (vdp_grant_parse(&g_gr_p->v, gtext, tl, &g->v, e, sizeof e) < 0) {
        free(g);
        snprintf(ans, an, "refused: %s", e);
        return ans;
    }
    if (vdpc_grant_load(&g_gr_p->c, gtext, tl, &g->c, e, sizeof e) < 0) {
        vdp_grant_free(&g->v);
        free(g);
        snprintf(ans, an, "refused: the checker: %s", e);
        return ans;
    }
    /* narrowed, never widened: the same step_up rule, a count and a time no
     * greater than the proposal's, this run, and the proposal's user and
     * sub-agent */
    const char *wide = g->v.su_rule != pp->su_rule ? "it falls under another step_up rule"
                     : !g->v.count || g->v.count > pp->count ? "its count is wider than the proposal's"
                     : !g->v.until || g->v.until > pp->until ? "its time is later than the proposal's"
                     : strcmp(g->v.run, g_run_id) ? "it is not for this run (for run=)"
                     : pp->user[0] && strcmp(g->v.user, pp->user) ? "it is not for the proposal's user"
                     : pp->subagent[0] && strcmp(g->v.subagent, pp->subagent) ? "it is not for the proposal's sub-agent"
                     : !prop_allow_same(pp->text, gtext) ? "its allow line is not the proposal's"   /* v1.53 (D4) */
                     : NULL;
    if (wide) {
        vdp_grant_free(&g->v);
        vdpc_grant_free(&g->c);
        free(g);
        snprintf(ans, an, "refused: wider than the proposal: %s", wide);
        return ans;
    }
    /* v1.42 step 6: signed (varek approve --sign-key): by a pinned key of the rule's group */
    int ski = -1;
    if (skey && skey[0]) {
        const char *bad = apv_sig_check(su, text, skey, ssig, &ski, ans, an);
        if (bad) {
            vdp_grant_free(&g->v);
            vdpc_grant_free(&g->c);
            free(g);
            return bad;
        }
    }
    unsigned char h[32];
    if (vfips_sha256(gtext, tl, h) != 0) {
        vdp_grant_free(&g->v);
        vdpc_grant_free(&g->c);
        free(g);
        return "refused: no digest";
    }
    for (int i = 0; i < 32; i++) snprintf(g->id + 2 * i, 3, "%02x", h[i]);
    /* v1.51 step 2 (D3 b): a text approved already, under a capped line */
    const char *over = cap_tally_check(su, g->id, g->v.count, g->v.until, ans, an);
    if (!over && cap_tally_add(su, g->id, g->v.count, g->v.until) < 0) over = "refused: out of memory";
    if (over) {
        vdp_grant_free(&g->v);
        vdpc_grant_free(&g->c);
        free(g);
        return over;
    }
    g_live[g_nlive++] = g;
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"grant\",\"run\":\"%s\",\"id\":\"%s\",\"proposal\":\"%s\",\"approver_uid\":%u,\"approver\":\"",
            g_run_id, g->id, pp->id, (unsigned)cr->uid);
    json_escape(f, who);
    fprintf(f, "\",\"approvers\":\"%s\",", su->su_approvers);
    if (idtok) {                                                        /* v1.47 step 2 */
        fputs("\"approver_idp\":{\"iss\":\"", f);
        json_escape(f, g_gr_p->v.apv_issuers[idr.issuer].iss);
        fputs("\",\"sub\":\"", f);
        json_escape(f, idr.sub);
        fputs("\",\"email\":\"", f);
        json_escape(f, idr.email);
        fputs("\",\"username\":\"", f);
        json_escape(f, idr.username);
        fputs("\",\"group\":\"", f);
        json_escape(f, su->su_idp);
        fprintf(f, "\",\"nonce\":\"%s\",\"jti\":\"", idr.nonce);
        json_escape(f, idr.jti);
        fprintf(f, "\",\"token_sha256\":\"%s\",\"alg\":\"%s\",\"iat\":%lld,\"exp\":%lld},", idr.token_sha256,
                idr.alg, (long long)idr.iat, (long long)idr.exp);
    }
    if (reason && *reason) { fputs("\"reason\":\"", f); json_escape(f, reason); fputs("\",", f); }
    if (ski >= 0) signed_by_json(f, ski, ssig);                         /* v1.42 step 6 */
    fputs("\"text\":\"", f);
    json_escape(f, gtext);
    fprintf(f, "\",\"timestamp_ns\":%lld}\n", gr_now_ns());
    rec_end(NULL);
    step_up_end_record(pp, "approved", g->id, (long long)cr->uid, who, reason);
    int hi = held_find(pp->id);                         /* a held call is decided again, now */
    if (hi >= 0 && g_held[hi].what) {                   /* v1.42 step 3b: at the proxy, at once */
        g_replaying = true;
        px_held_decide(&g_held[hi], PXH_AGAIN);
        g_replaying = false;
        held_drop((size_t)hi);
        hi = -1;
    }
    if (hi >= 0) {
        if (g_nreplay < sizeof g_replay_q / sizeof g_replay_q[0])
            g_replay_frz[g_nreplay] = g_held[hi].frz, g_replay_did[g_nreplay][0] = '\0',
            g_replay_q[g_nreplay++] = g_held[hi].req;
        else held_refuse((size_t)hi), hi = -1;
        if (hi >= 0) held_drop((size_t)hi);
    }
    prop_free((size_t)pi);
    snprintf(ans, an, "approved %s", g->id);
    return ans;
}

/* A peer on the approvers' socket: one request (read to its end), one answer */
/* v1.47 step 4 (docs/security/v1.47-approver-identity.md, D7): revoking a
 * live grant before it is used up. root may, on the run's control socket
 * (ctl_service); so may an approver of the rule the grant is under, on the
 * approvers' socket: a Unix approver of it, or one from an identity
 * provider, whose token's nonce is sha256("varek-revoke" NUL run NUL grant
 * id), verified as an approval's (apv_idp_check). The grant then allows
 * nothing more (grant_applies), and `grant_end` records it once: ending
 * `revoked`, who (and the token's details), the uses it had. A grant no
 * longer live (used up, past its time, revoked) is refused: it allows
 * nothing already. */
static int grant_find(const char *id) {
    for (size_t i = 0; i < g_nlive; i++) if (!g_live[i]->revoked && !strcmp(g_live[i]->id, id)) return (int)i;
    return -1;
}

static const vdp_rule_t *grant_su(const struct live_grant *g) {
    return g->v.su_rule >= 0 && (size_t)g->v.su_rule < g_gr_p->v.n ? &g_gr_p->v.rules[g->v.su_rule] : &g_unk_rule;
}

static const char *grant_revoke(int gi, long long uid, const char *who, const char *reason,
                                const struct ws_approver *idr, const char *group) {
    struct live_grant *g = g_live[gi];
    g->revoked = true;
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"grant_end\",\"run\":\"%s\",\"id\":\"%s\",\"ending\":\"revoked\",\"uses\":%u,"
            "\"revoker_uid\":%lld,\"revoker\":\"", g_run_id, g->id, g->used, uid);
    json_escape(f, who);
    fputs("\",", f);
    if (idr) {
        fputs("\"revoker_idp\":{\"iss\":\"", f);
        json_escape(f, g_gr_p->v.apv_issuers[idr->issuer].iss);
        fputs("\",\"sub\":\"", f);
        json_escape(f, idr->sub);
        fputs("\",\"email\":\"", f);
        json_escape(f, idr->email);
        fputs("\",\"username\":\"", f);
        json_escape(f, idr->username);
        fputs("\",\"group\":\"", f);
        json_escape(f, group);
        fprintf(f, "\",\"nonce\":\"%s\",\"jti\":\"", idr->nonce);
        json_escape(f, idr->jti);
        fprintf(f, "\",\"token_sha256\":\"%s\",\"alg\":\"%s\",\"iat\":%lld,\"exp\":%lld},", idr->token_sha256,
                idr->alg, (long long)idr->iat, (long long)idr->exp);
    }
    if (reason && *reason) { fputs("\"reason\":\"", f); json_escape(f, reason); fputs("\",", f); }
    fprintf(f, "\"timestamp_ns\":%lld}\n", gr_now_ns());
    rec_end(NULL);
    fprintf(stderr, "[warden] grant %.16s revoked by %s, after %u use(s)\n", g->id, who, g->used);
    return "revoked";
}

/* revoke-grant ID on the approvers' socket: an approver of its rule */
static const char *apv_revoke(const struct ucred *cr, const char *id, const char *reason, const char *idtok,
                              char *ans, size_t an) {
    int gi = grant_find(id);
    if (gi < 0) return "refused: no live grant of that id (used up, past its time, revoked, or never)";
    const vdp_rule_t *su = grant_su(g_live[gi]);
    char who[600];
    if (idtok) {
        static struct ws_approver idr;
        if (!g_nr.on && cr->uid == g_agent_uid) return "refused: the agent's own user may not revoke";
        const char *bad = apv_idp_check("varek-revoke", id, su, NULL, idtok, &idr, ans, an);
        if (bad) return bad;
        if (grant_find(id) != gi) return "refused: the grant is no longer live";    /* no other answer ran meanwhile */
        snprintf(who, sizeof who, "idp:%s#%s", g_gr_p->v.apv_issuers[idr.issuer].iss, idr.sub);
        return grant_revoke(gi, (long long)cr->uid, who, reason, &idr, su->su_idp);
    }
    char name[64];
    const char *no = apv_may(cr->uid, cr->gid, su, name);
    if (no) { snprintf(ans, an, "refused: %s", no); return ans; }
    snprintf(who, sizeof who, "%s", name[0] ? name : "uid");
    return grant_revoke(gi, (long long)cr->uid, who, reason, NULL, NULL);
}

static void apv_service(void) {
    const bool node = g_nr.on;                          /* v1.47 step 5 (D6) */
    int c = node ? node_apv_take() : accept4(g_apv_listen, NULL, NULL, SOCK_CLOEXEC);
    if (c < 0) return;
    struct ucred cr;
    socklen_t cl = sizeof cr;
    char *req = malloc(VDP_GRANT_TEXT_MAX + 1024);
    size_t rl = 0, cap = VDP_GRANT_TEXT_MAX + 1023;
    const char *ans = NULL;
    char ansb[400];
    if (!req) { close(c); return; }
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl) < 0) ans = "refused: the peer cannot be named";
    /* under the node agent the peer is a process on the node, which names no
     * one: the approval is its token's alone (D6) */
    if (node && !ans && !g_gr_p->v.napv_issuers)
        ans = "refused: under the node agent, approvals come from an identity provider (`trust approver-issuer`)";
    /* Before reading anything: a peer who may approve under none of the
     * policy's step_up rules is answered at once, so another local user
     * cannot hold the Warden waiting for a request (the socket is 0666) */
    bool approver = false;
    for (size_t i = 0; !ans && !approver && i < g_gr_p->v.n; i++) {
        char who[64];
        approver = vdp_rule_grantable(&g_gr_p->v.rules[i]) && !apv_may(cr.uid, cr.gid, &g_gr_p->v.rules[i], who);
    }
    if (!ans && !approver && g_gr_p->v.unk_line) {       /* v1.42 step 5: or under the `on unknown` line */
        char who[64];
        approver = !apv_may(cr.uid, cr.gid, &g_unk_rule, who);
    }
    if (!ans && !approver && g_gr_p->v.op_line && g_hold_on) {   /* v1.42 step 5b: or a plan extension's */
        char who[64];
        approver = !apv_may(cr.uid, cr.gid, &g_op_rule, who);
    }
    /* v1.47 step 2: an approval from an identity provider is its token's:
     * any peer but the agent's own user may bring one */
    if (!ans && !approver && g_gr_p->v.napv_issuers && cr.uid != g_agent_uid) approver = true;
    if (!ans && node) approver = true;
    if (!ans && !approver) ans = "refused: not an approver in this run";
    long long deadline = gr_now_ms() + 500;
    while (!ans && rl < cap) {
        long long left = deadline - gr_now_ms();
        struct pollfd pf = { .fd = c, .events = POLLIN };
        if (left <= 0 || poll(&pf, 1, (int)left) != 1) { ans = "refused: the request did not end in time"; break; }
        ssize_t k = recv(c, req + rl, cap - rl, MSG_DONTWAIT);
        if (k < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (k <= 0) break;                           /* the peer's end */
        rl += (size_t)k;
    }
    if (!ans && rl >= cap) ans = "refused: the request is too long";
    req[rl] = '\0';
    if (!ans && memchr(req, '\0', rl)) ans = "refused: NUL in the request";
    if (!ans) {
        char *nl = strchr(req, '\n');
        char *rest = nl ? nl + 1 : req + rl;
        if (nl) *nl = '\0';
        char verb[16] = "", id[72] = "", mode[16] = "", dash[4] = "";
        int nf = sscanf(req, "%15s %71s %15s %3s", verb, id, mode, dash);
        /* v1.47 step 2: approve ID idp-token - (or deny), the approver's ID
         * token on the next line */
        char *idtok = NULL;
        if (nf >= 3 && (strcmp(mode, "idp-token") || nf != 4 || strcmp(dash, "-"))) ans = "refused: need: approve ID idp-token -";
        else if (nf == 4) {
            idtok = rest;
            char *e = strchr(rest, '\n');
            if (e) { *e = '\0'; rest = e + 1; } else rest = rest + strlen(rest);
            size_t kl = strlen(idtok);
            if (kl && idtok[kl - 1] == '\r') idtok[--kl] = '\0';
            if (!kl || kl > WS_MAX_TOKEN) ans = "refused: no token, or one over 16384 bytes, on the line after the request";
        }
        if (ans) {}
        else if (node && !idtok)                                    /* v1.47 step 5 (D6) */
            ans = "refused: under the node agent, only `approve|deny|revoke-grant ID idp-token -` (an identity provider's approval)";
        else if (nf < 1) ans = "refused: no request";
        else if (!strcmp(verb, "pending")) { apv_pending(c, &cr); free(req); apv_end(c); return; }
        else if (!strcmp(verb, "extend")) ans = op_extend(&cr, rest, rl - (size_t)(rest - req), ansb, sizeof ansb);
        else if (!strcmp(verb, "revoke-grant")) {                       /* v1.47 step 4 (D7) */
            char *reason = NULL;
            if (!strncmp(rest, "reason ", 7)) {
                reason = rest + 7;
                char *e = strchr(reason, '\n');
                if (e) *e = '\0';
                if (strlen(reason) > 1024) reason[1024] = '\0';
            }
            size_t il = strlen(id);
            bool hex = il == 64;
            for (size_t i = 0; hex && i < il; i++) hex = (id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f');
            ans = !hex ? "refused: need: revoke-grant GRANT-ID (its 64 hex digits)"
                       : apv_revoke(&cr, id, reason, idtok, ansb, sizeof ansb);
            if (idtok) OPENSSL_cleanse(idtok, strlen(idtok));
        }
        else if (strcmp(verb, "approve") && strcmp(verb, "deny")) ans = "refused: unknown request";
        else if (!id[0]) ans = "refused: no proposal id";
        else if (strlen(id) > 39) ans = "refused: not a proposal id";
        else {
            char *reason = NULL;
            if (!strncmp(rest, "reason ", 7)) {
                reason = rest + 7;
                char *e = strchr(reason, '\n');
                if (e) { *e = '\0'; rest = e + 1; } else rest = reason + strlen(reason);
                if (strlen(reason) > 1024) reason[1024] = '\0';
            }
            /* v1.42 step 6: `sig SIGHEX key HEX`, the grant's text signed (varek approve --sign-key) */
            char skey[VFIPS_PUB_HEX_MAX + 1] = "", ssig[VFIPS_SIG_HEX_MAX + 1] = "";
            if (!strncmp(rest, "sig ", 4)) {
                char *e = strchr(rest, '\n');
                if (e) *e = '\0';
                if (sscanf(rest, "sig %232s key %196s", ssig, skey) != 2) ans = "refused: need: sig SIGHEX key HEX";
                rest = e ? e + 1 : rest + strlen(rest);
            }
            if (!ans) ans = apv_answer(&cr, verb[0] == 'a', id, reason, rest, skey, ssig, idtok, ansb, sizeof ansb);
            if (idtok) OPENSSL_cleanse(idtok, strlen(idtok));
        }
    }
    char line[512];
    snprintf(line, sizeof line, "%s\n", ans);
    apv_send(c, line);
    free(req);
    apv_end(c);
}
