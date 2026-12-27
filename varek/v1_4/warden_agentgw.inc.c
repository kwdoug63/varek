/* SPDX-License-Identifier: MIT
 * warden_agentgw.inc.c — v1.60 step 1 (docs/security/v1.60-agent-gateway.md):
 * the requests Google's Agent Gateway asks VAREK about, decided by a Warden
 * with --decide-hooks whose policy has a `hook agent-gateway` line (included
 * by warden_hooks.inc.c).
 *
 * The front (varek-extproc, step 2) has compared the extension's secret and
 * hands each request over whole (warden_hooks.h, WH_F_AGW). The Warden:
 *   - holds the gateway's name to the policy's (D6);
 *   - makes the server's address from the request's host and path, in the one
 *     form a rule is written in, and matches it to the policy's `mcp gateway`
 *     lines, byte for byte (D4);
 *   - has warden-hooks read the call, and decides it as a gateway call: the
 *     same object, procedure, certificate and grants (D4);
 *   - has warden-secrets check the header Google signs, which names the agent
 *     (D9), without waiting long for it and with no rule depending on it;
 *   - answers "let it go on" or the refusal the agent gets (D11).
 * Each request is one agent_gateway_request record, each call decided a
 * decision record before it (D12).
 */

#define AGW_IAP_ISS   "https://cloud.google.com/iap-egress"
#define AGW_IAP_KEYS  "https://www.gstatic.com/iap/verify/public_key-jwk"
#define AGW_TOKEN_MS  250                       /* how long a request waits for the agent's name */

static uint64_t    g_agw_reqs;                  /* agent_gateway_request records written (each request's number) */
static struct wh_agw g_agw_r;

/* D4: the request's server as a rule names it: url its canonical form
 * (scheme://host:port/path), aud what Google's signed header is addressed to
 * (https://host/path). The host in lowercase, a port that is 443 however it
 * is written dropped; any other port, an empty one, or a dot at the end is
 * refused, as is a query (no rule names one). NULL, or why not. */
static const char *agw_url(const char *auth, const char *path, char *url, size_t un, char *aud, size_t an) {
    char host[260];
    size_t hl = strcspn(auth, ":");
    if (!auth[0]) return "it names no server";
    if (auth[hl] == ':') {
        const char *d = auth + hl + 1;
        if (!*d) return "its server's port is empty";
        if (strspn(d, "0123456789") != strlen(d)) return "its server is not a host name and a port";
        while (*d == '0') d++;
        if (strcmp(d, "443")) return "its server's port is not 443";
    }
    if (!hl || hl >= sizeof host) return "its server is not a host name";
    for (size_t i = 0; i < hl; i++) {
        char c = auth[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'))
            return "its server is not a host name";
        host[i] = c;
    }
    host[hl] = '\0';
    if (host[hl - 1] == '.') return "its server's name ends in a dot";
    if (path[0] != '/') return "its path does not start with '/'";
    if (strchr(path, '?')) return "its path has a query, which no rule can name";
    if ((size_t)snprintf(aud, an, "https://%s%s", host, path) >= an) return "its address is too long";
    return vdp_mcp_url(aud, true, url, un);
}

/* D9: the agent, from Google's signed header. Asked for before the call is
 * read and taken up after it is decided. */
struct agw_agent {
    uint32_t seq;                               /* asked with this (0: not asked) */
    long long until;
    char     id[256];                           /* verified ("" : not, and why) */
    char     why[200];
    char     sha[65];                           /* the header's SHA-256 ("" : none came) */
};
static uint32_t g_agw_late;                     /* asked with this, and not answered in time */

static void agw_agent_ask(struct agw_agent *g, const char *tok, const char *aud) {
    memset(g, 0, sizeof *g);
    if (!tok[0]) { snprintf(g->why, sizeof g->why, "the gateway sent no signed header"); return; }
    unsigned char d[VFIPS_SHA256_LEN];
    if (vfips_sha256(tok, strlen(tok), d) == 0) vfips_bin2hex(g->sha, sizeof g->sha, d, sizeof d);
    if (!aud[0]) { snprintf(g->why, sizeof g->why, "the request's address can't be read"); return; }
    for (const char *c = tok; *c; c++)
        if (*c <= 0x20 || *c >= 0x7f) { snprintf(g->why, sizeof g->why, "its signed header is not a token"); return; }
    if (g_secrets.ctl < 0) { snprintf(g->why, sizeof g->why, "warden-secrets is not running"); return; }
    if (g_agw_late && secrets_service(g_syn_p) < 0) {
        snprintf(g->why, sizeof g->why, "warden-secrets has gone");
        ws_stop(&g_secrets);
        return;
    }
    if (g_bearer_have && g_bearer_reply.seq == g_agw_late) g_agw_late = 0;
    if (g_agw_late) {                           /* still at an earlier one, or fetching keys: not another */
        snprintf(g->why, sizeof g->why, "warden-secrets did not answer in time");
        return;
    }
    uint32_t seq = ++g_bearer_seq;
    if (!seq) seq = ++g_bearer_seq;
    g_bearer_have = false;
    if (ws_bearer(&g_secrets, seq, tok, aud) < 0) {
        snprintf(g->why, sizeof g->why, "warden-secrets did not take the signed header");
        return;
    }
    g->seq = seq;
    g->until = hk_now_ms() + AGW_TOKEN_MS;
}

static void agw_agent_take(struct agw_agent *g) {
    if (!g->seq) return;
    while (!(g_bearer_have && g_bearer_reply.seq == g->seq)) {
        long long left = g->until - hk_now_ms();
        struct pollfd pf = { .fd = g_secrets.ctl, .events = POLLIN };
        int pr = poll(&pf, 1, left > 0 ? (int)left : 0);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) {
            g_agw_late = g->seq;
            snprintf(g->why, sizeof g->why, "warden-secrets did not answer in time");
            return;
        }
        if (secrets_service(g_syn_p) < 0) {
            snprintf(g->why, sizeof g->why, "warden-secrets has gone");
            ws_stop(&g_secrets);
            return;
        }
    }
    static struct ws_bearer_ok r;
    r = g_bearer_reply;
    r.sub[sizeof r.sub - 1] = r.why[sizeof r.why - 1] = r.iss[sizeof r.iss - 1] = '\0';
    for (char *c = r.sub; *c; c++) if (*c < 0x20 || *c > 0x7e) *c = '?';
    for (char *c = r.why; *c; c++) if (*c < 0x20 || *c > 0x7e) *c = '?';
    if (r.ok && r.issuer == 0 && !strcmp(r.iss, AGW_IAP_ISS) && r.sub[0]) snprintf(g->id, sizeof g->id, "%s", r.sub);
    else snprintf(g->why, sizeof g->why, "its signed header: %.180s", r.ok ? "not Google's issuer, or no agent" : r.why);
}

/* `"agent":ID,` or `"agent_unverified":WHY,` at the end of b */
static void agw_agent_fields(char *b, size_t bn, const struct agw_agent *g) {
    size_t l = strlen(b);
    bool cut = false;
    if (g->id[0]) snprintf(b + l, bn - l, "\"agent\":\"%s\",", px_json_str(g->id, 300, &cut));
    else snprintf(b + l, bn - l, "\"agent_unverified\":\"%s\",", px_json_str(g->why, 240, &cut));
}

/* The agent_gateway_request record, after its call's decision record:
 *   {"event":"agent_gateway_request","run":R,"agent_gateway_request":N,
 *    "answer":"allowed|refused","status":S,"rule":RULE,"method":M,
 *    "authority":HOST,"path":PATH,["mcp_gateway":URL,]["decision":SEQ,]
 *    "agent":ID|"agent_unverified":WHY,["agent_header_sha256":..,]
 *    ["trace_id":..,]["mcp_session_id":..,]["why":W,]"dry_run":B,
 *    "latency_us":L,"timestamp_ns":TS}
 * answer and status (0: let go on) are what the agent got; under a dry run
 * every request goes on, and rule and why say what would have been. The
 * signed header itself is never written, only its digest. */
struct agw_req {
    uint64_t    n;
    const char *method, *auth, *path;
    int         gw;                             /* the `mcp gateway` line matched, -1 */
    bool        decided;
    uint64_t    seq;                            /* its decision record's */
    const char *trace, *session;
    struct agw_agent agent;
};
static void agw_record(const struct policy *p, const struct agw_req *q, int status, const char *rule, const char *why,
                       uint64_t lat_ns) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    char ag[700] = "";
    agw_agent_fields(ag, sizeof ag, &q->agent);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"agent_gateway_request\",\"run\":\"%s\",\"agent_gateway_request\":%" PRIu64 ","
               "\"answer\":\"%s\",\"status\":%d,\"rule\":\"%s\",\"method\":\"", g_run_id, q->n,
            status ? "refused" : "allowed", status, rule);
    json_escape(f, q->method);
    fputs("\",\"authority\":\"", f);
    json_escape(f, q->auth);
    fputs("\",\"path\":\"", f);
    json_escape(f, q->path);
    fputs("\",", f);
    if (q->gw >= 0) {
        fputs("\"mcp_gateway\":\"", f);
        json_escape(f, p->v.gw_url[q->gw]);
        fputs("\",", f);
    }
    if (q->decided) fprintf(f, "\"decision\":%" PRIu64 ",", q->seq);
    fputs(ag, f);
    if (q->agent.sha[0]) fprintf(f, "\"agent_header_sha256\":\"%s\",", q->agent.sha);
    if (q->trace && q->trace[0]) fprintf(f, "\"trace_id\":\"%s\",", q->trace);
    if (q->session && q->session[0]) {
        fputs("\"mcp_session_id\":\"", f);
        json_escape(f, q->session);
        fputs("\",", f);
    }
    if (why && why[0]) {
        fputs("\"why\":\"", f);
        json_escape(f, why);
        fputs("\",", f);
    }
    fprintf(f, "\"dry_run\":%s,\"latency_us\":%" PRIu64 ",\"timestamp_ns\":%lld}\n", g_dry ? "true" : "false",
            lat_ns / 1000, (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
}

/* the call's id, as the refusal repeats it: the parser's report, so held to a
 * JSON number or string here before it is put in an answer; else null */
static const char *agw_rpc_id(const char *id) {
    size_t n = strlen(id);
    if (!n) return "null";
    if (id[0] != '"') return strspn(id, "0123456789+-.eE") == n && (isdigit((unsigned char)id[n - 1])) ? id : "null";
    if (n < 2 || id[n - 1] != '"' || !utf8_ok((const unsigned char *)id, n)) return "null";
    for (size_t i = 1; i < n - 1; i++) {
        if ((unsigned char)id[i] < 0x20 || id[i] == '"') return "null";
        if (id[i] != '\\') continue;
        if (++i >= n - 1 || !strchr("\"\\/bfnrtu", id[i])) return "null";
        for (int k = 0; id[i] == 'u' && k < 4; k++)
            if (i + 1 + (size_t)k >= n - 1 || !isxdigit((unsigned char)id[i + 1 + (size_t)k])) return "null";
    }
    return id;
}

/* D11: what the agent gets for a refused request: a tools/call an answer that
 * is the tool's error, HTTP 200; anything else a JSON-RPC error */
static char *agw_refusal(int status, const char *id, bool tool, const char *text) {
    char j[1700], t[900];
    bool cut = false;
    snprintf(t, sizeof t, "%s", px_json_str(text, 860, &cut));
    if (tool)
        snprintf(j, sizeof j, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"%s\"}],"
                 "\"isError\":true}}", id, t);
    else
        snprintf(j, sizeof j, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32000,\"message\":\"%s\"}}", id, t);
    return hk_cp_out(status, j);
}

/* the parser's report within its bounds (else it is not trusted again) */
static bool agw_report_ok(const struct wh_agw *r, uint64_t seq) {
    const struct wp_mcpreq *m = &r->m;
    if (r->magic != WH_MAGIC || r->seq != seq || !hk_str_ok(r->trace, sizeof r->trace) ||
        !hk_str_ok(r->session, sizeof r->session) || strspn(r->trace, "0123456789abcdef") != strlen(r->trace) ||
        m->ok > WP_MCP_HEADERS || m->has_name > 1 || m->notification > 1 || !hk_str_ok(m->why, sizeof m->why) ||
        !hk_str_ok(m->method, sizeof m->method) || !hk_str_ok(m->name, sizeof m->name) ||
        !hk_str_ok(m->rpc_id, sizeof m->rpc_id) || !hk_str_ok(m->traceparent, sizeof m->traceparent) ||
        !hk_str_ok(m->proto, sizeof m->proto) || !hk_str_ok(m->argwhy, sizeof m->argwhy) || m->token ||
        m->argv_len > WP_ARGV_MAX ||
        (m->argk != WP_ARGK_UNREAD && (m->argk > MA_ARGS_OTHER || m->argn != g_argp_nsent)))
        return false;
    for (uint32_t k = 0; m->argk != WP_ARGK_UNREAD && k < m->argn; k++) {
        const uint32_t st = m->argp[k].state;
        if (st > MA_OVER || (st == MA_VALUE && ((m->argp[k].kind != MA_STRING && m->argp[k].kind != MA_LITERAL) ||
                                                m->argp[k].off > m->argv_len ||
                                                m->argp[k].len > m->argv_len - m->argp[k].off)))
            return false;
    }
    return true;
}

/* the header lines and the body to the parser, its report back (g_agw_r).
 * One that ended, stalled or reported out of bounds is started again, once. */
static void agw_parse(const char *head, size_t hn, const uint8_t *body, size_t bn, long long until) {
    static uint64_t seq;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (g_hk_ctl < 0) {
            if (hk_helper_start() < 0) break;
            g_hk_restarts++;
        }
        struct wh_req q = { .magic = WH_MAGIC, .head_len = (uint32_t)hn, .seq = ++seq, .len = bn };
        long long left = until - hk_now_ms();
        int ms = left < 100 ? 100 : (int)left;
        if (hk_io(g_hk_ctl, &q, sizeof q, true, ms) == 0 && hk_io(g_hk_ctl, (void *)head, hn, true, ms) == 0 &&
            hk_io(g_hk_ctl, (void *)body, bn, true, ms) == 0 && hk_io(g_hk_ctl, &g_agw_r, sizeof g_agw_r, false, ms) == 0 &&
            agw_report_ok(&g_agw_r, q.seq))
            return;
        close(g_hk_ctl);
        g_hk_ctl = -1;
        log_line_start();
        fprintf(g_log, "[warden] warden-hooks failed on request %" PRIu64 "; starting it again\n", g_agw_reqs);
    }
    memset(&g_agw_r, 0, sizeof g_agw_r);
    g_agw_r.m.argk = WP_ARGK_UNREAD;
    snprintf(g_agw_r.m.why, sizeof g_agw_r.m.why, "its parser failed on it");
}

/* The call in g_agw_r.m decided for gateway q->gw, and recorded. True when
 * the policy allows it; else rule and why. As warden-proxy's calls are
 * (px_mcpreq_decide), but nothing is held, narrowed or given a credential. */
static bool agw_decide(const struct policy *p, struct agw_req *q, struct wp_mcpreq *m, const struct timespec *t0,
                       const char **rule, char *why, size_t wn) {
    const char *mcp_url = p->v.gw_url[q->gw];
    struct action *a = calloc(1, sizeof *a);
    if (!a) {
        *rule = "agent_gateway_memory";
        snprintf(why, wn, "VAREK is out of memory");
        return false;
    }
    a->kind = ACT_NET_MCP;
    a->policy_line = -1;
    a->rule_index = -1;
    const bool ok = m->ok == WP_MCP_OK;
    const char *tp[5] = { mcp_url, "#", ok ? m->method : "", "#", ok ? m->name : "" };
    size_t tw = 0;
    for (int k = 0; k < 5; k++)
        for (const char *c = tp[k]; *c && tw + 1 < sizeof a->target; c++) a->target[tw++] = *c;
    a->target[tw] = '\0';
    for (char *c = a->target; *c; c++) if ((unsigned char)*c < 0x20 || (unsigned char)*c > 0x7e) *c = '?';
    if (!ok || vdp_mcp_object(mcp_url, m->method, m->name, a->resolved, sizeof a->resolved) < 0) a->resolved[0] = '\0';
    static char aobj[PATH_LIMIT], awhy[160];
    bool args_hash = false;
    int ao = 0;
    if (a->resolved[0] && !strcmp(m->method, "tools/call")) {
        ao = px_mcp_args_object(p, 0, m, a->resolved, aobj, sizeof aobj, &args_hash, &a->now_ns, awhy, sizeof awhy);
        if (ao == 1) snprintf(a->resolved, sizeof a->resolved, "%s", aobj);
        a->args_hashed = ao == 1 && args_hash;
    }
    for (char *c = m->why; *c; c++) if (*c < ' ' || *c > '~' || *c == '"' || *c == '\\') *c = '?';
    decision_t d_raw = DEC_DENY, d_final = DEC_DENY;
    uint64_t maxb = 0;
    if (!ok) {
        *rule = m->ok == WP_MCP_HEADERS ? "mcp_header_mismatch" : m->ok == WP_MCP_OVER ? "max_body" : "mcp_unreadable";
        snprintf(why, wn, "%s", m->why[0] ? m->why : "the call could not be read");
    } else if (ao < 0) {
        *rule = "mcp_arguments";
        const char *w = !strncmp(awhy, "the proxy", 9) ? awhy + 9 : NULL;
        snprintf(why, wn, "%s%s", w ? "VAREK's parser" : "", w ? w : awhy);
    } else {
        d_raw = policy_decide(p, a);
        d_final = d_raw == DEC_ALLOW ? DEC_ALLOW : DEC_DENY;
        *rule = d_raw == DEC_ALLOW ? "mcp_allowed" : decision_rule_id(a, d_raw);
        const vdp_rule_t *ru = a->rule_index >= 0 && (size_t)a->rule_index < p->v.n &&
                               !(a->why && !strcmp(a->why, "revoked")) ? &p->v.rules[a->rule_index] : NULL;
        if (d_final == DEC_ALLOW) {
            maxb = px_rl(p, a)->max_body ? px_rl(p, a)->max_body : MCP_BODY_DEFAULT;
            if (m->body_len > maxb) {                    /* before the certificate: no use of a grant is counted */
                d_final = DEC_DENY;
                *rule = "max_body";
                snprintf(why, wn, "its body is over max_body=%" PRIu64 " (policy line %d)", maxb, a->policy_line);
            } else if (!certify(p, a)) {
                d_final = DEC_DENY;
                *rule = "certificate_refused";
                snprintf(why, wn, "its certificate was refused");
                log_line_start();
                fprintf(g_log, "[warden] certificate refused (record seq %" PRIu64 "): %s\n", g_records, a->check_why);
            } else why[0] = '\0';
        } else if (a->why && !strcmp(a->why, "revoked")) snprintf(why, wn, "the Warden was revoked (varek revoke)");
        else if (ru && ru->verb == VDP_STEP_UP)
            snprintf(why, wn, "it needs a grant from %s (policy line %d), now proposed; ask again once it is approved",
                     ru->su_approvers[0] ? ru->su_approvers : "root", ru->line);
        else if (ru && ru->verb == VDP_DEFER)
            snprintf(why, wn, "deferred by policy line %d, and Agent Gateway can't wait", ru->line);
        else if (d_raw == DEC_DENY) snprintf(why, wn, "the policy denies it (policy line %d)", a->policy_line);
        else snprintf(why, wn, "no mcp rule allows it");
    }
    agw_agent_take(&q->agent);
    char *x = a->extra, hx[65];
    const size_t xn = sizeof a->extra;
    size_t el;
    bool cut = false;
    vfips_bin2hex(hx, sizeof hx, m->sha256, sizeof m->sha256);
    snprintf(x, xn, "\"hook\":\"agent-gateway\",\"agent_gateway_request\":%" PRIu64 ",\"mcp_url\":\"%s\",", q->n,
             px_json_str(mcp_url, 1024, &cut));
#define ADDX(...) do { el = strlen(x); snprintf(x + el, xn - el, __VA_ARGS__); } while (0)
    if (ok) {
        ADDX("\"mcp_method\":\"%s\",", px_json_str(m->method, 512, &cut));
        if (m->has_name) ADDX("\"mcp_name\":\"%s\",", px_json_str(m->name, 1024, &cut));
        if (m->notification) ADDX("\"notification\":true,");
        else ADDX("\"rpc_id\":\"%s\",", px_json_str(m->rpc_id, 512, &cut));
        if (m->traceparent[0]) ADDX("\"traceparent\":\"%s\",", px_json_str(m->traceparent, 128, &cut));
    } else ADDX("\"mcp_error\":\"%s\",", m->why);
    if (m->proto[0]) ADDX("\"protocol_version\":\"%s\",", px_json_str(m->proto, 128, &cut));
    if (cut) ADDX("\"mcp_fields_cut\":true,");
    ADDX("\"body_len\":%" PRIu64 ",", m->body_len);
    if (m->ok != WP_MCP_OVER) ADDX("\"body_sha256\":\"%s\",", hx);       /* one over the limit never came whole */
    if (g_agw_r.trace[0]) ADDX("\"trace_id\":\"%s\",", g_agw_r.trace);
    agw_agent_fields(x, xn, &q->agent);
    if (a->args_hashed) {                                /* record-args=hash: the arguments' digest, not they */
        size_t rl = strlen(a->resolved), bl = rl;
        int hc = 0;
        for (size_t i = 0; i < rl; i++)
            if (a->resolved[i] == '#' && ++hc == 3) { bl = i; break; }
        unsigned char ad[VFIPS_SHA256_LEN];
        char ah[65] = "";
        if (bl < rl && vfips_sha256(a->resolved + bl + 1, rl - bl - 1, ad) == 0) vfips_bin2hex(ah, sizeof ah, ad, sizeof ad);
        a->resolved[bl] = '\0';
        ADDX("\"args_hashed\":true,\"args_sha256\":\"%s\",", ah);
    }
    if (d_final == DEC_ALLOW) ADDX("\"max_body\":%" PRIu64 ",", maxb);
#undef ADDX
    if (g_dry && d_final != DEC_ALLOW) a->dry = true;
    g_defer_unheld = "Agent Gateway can't wait for a deferral";
    g_unheld = "Agent Gateway can't hold a call; its grant is proposed";
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    q->decided = true;
    q->seq = g_records;
    emit_pathology(g_report_seq++, 0, a, d_raw, d_final, *rule, ns_between(t0, &t1), d_final == DEC_ALLOW ? 0 : EACCES);
    g_defer_unheld = NULL;
    g_unheld = NULL;
    free(a);
    return d_final == DEC_ALLOW;
}

/* One request: its answer (malloc'd), or NULL (none: the front's error) */
static char *agw_request(const struct policy *p, const struct wh_agw_meta *meta, const char *tok, const char *auth,
                         const char *path, bool bad, const char *head, size_t hn, const uint8_t *body, size_t bn,
                         const struct timespec *t0, long long deadline_ms) {
    static char url[VDP_STR_MAX + 1], aud[WS_MAX_AUD], text[1100];
    struct agw_req q = { .n = ++g_agw_reqs, .method = meta->method, .auth = auth, .path = path, .gw = -1 };
    struct timespec t1;
    const char *rule = NULL, *id = "null";
    char why[400] = "";
    int status = 0;
    bool tool = false, hard = false;
    memset(&g_agw_r, 0, sizeof g_agw_r);
    aud[0] = url[0] = '\0';
    const char *uw = bad ? "its server or path holds a byte no address does"
                         : agw_url(auth, path, url, sizeof url, aud, sizeof aud);
    if (uw) aud[0] = '\0';
    agw_agent_ask(&q.agent, tok, aud);
    for (size_t g = 0; !uw && g < p->v.ngw && q.gw < 0; g++) if (!strcmp(p->v.gw_url[g], url)) q.gw = (int)g;
    if (strcmp(meta->gateway, p->v.hook_gateway)) {        /* D6: another gateway's request is not this policy's */
        status = 403;
        rule = "agent_gateway_name";
        hard = true;
        q.gw = -1;
        snprintf(why, sizeof why, "it comes from another gateway than the policy's");
    } else if (uw) {
        status = 404;
        rule = "agent_gateway_address";
        snprintf(why, sizeof why, "%s", uw);
    } else if (q.gw < 0) {
        status = 404;
        rule = "agent_gateway_server";
        snprintf(why, sizeof why, "the policy names no MCP server at this address");
    } else if (meta->flags & WH_AGW_PLAIN) {                /* every server of the policy's is an https one */
        status = 403;
        rule = "agent_gateway_scheme";
        snprintf(why, sizeof why, "it was not sent over TLS (https)");
    } else if (strcmp(meta->method, "POST")) {
        status = 405;
        rule = "agent_gateway_method";
        snprintf(why, sizeof why, "VAREK decides calls sent by POST only");
    } else if (meta->flags & WH_AGW_TRAILERS) {
        status = 403;
        rule = "agent_gateway_trailers";
        snprintf(why, sizeof why, "it has trailers, which VAREK does not read");
    } else if (deadline_ms > 0 && hk_real_ms() > deadline_ms) {   /* D7: the front has given up */
        status = 503;
        rule = "agent_gateway_deadline";
        snprintf(why, sizeof why, "VAREK could not decide in time");
    }
    if (!rule) {
        struct wp_mcpreq *m = &g_agw_r.m;
        if (meta->flags & WH_AGW_OVER) {                   /* D7: refused unread */
            m->argk = WP_ARGK_UNREAD;
            m->ok = WP_MCP_OVER;
            snprintf(m->why, sizeof m->why, "a body over %u bytes", WH_AGW_BODY_MAX);
        } else {
            long long until = hk_now_ms() + 1000;
            if (deadline_ms > 0 && hk_now_ms() + (deadline_ms - hk_real_ms()) < until)
                until = hk_now_ms() + (deadline_ms - hk_real_ms());
            agw_parse(head, hn, body, bn, until);
            m->body_len = bn;
            (void)vfips_sha256(body, bn, m->sha256);
        }
        q.trace = g_agw_r.trace;
        q.session = g_agw_r.session;
        if (!agw_decide(p, &q, m, t0, &rule, why, sizeof why)) {
            tool = m->ok == WP_MCP_OK && !strcmp(m->method, "tools/call") && !m->notification;
            status = tool ? 200 : m->ok == WP_MCP_OVER || !strcmp(rule, "max_body") ? 413 : 403;
            if (m->ok == WP_MCP_OK) id = agw_rpc_id(m->rpc_id);
        }
    } else {
        agw_agent_take(&q.agent);
    }
    if (status) {
        char what[260], ref[80];
        if (q.decided) snprintf(ref, sizeof ref, "varek:%s:%" PRIu64, g_run_id, q.seq);
        else snprintf(ref, sizeof ref, "varek:%s:r%" PRIu64, g_run_id, q.n);
        const struct wp_mcpreq *m = &g_agw_r.m;
        snprintf(what, sizeof what, "%.200s", m->ok != WP_MCP_OK ? "the request" : tool && m->has_name ? m->name : m->method);
        for (char *c = what; *c; c++) if ((unsigned char)*c < 0x20 || (unsigned char)*c > 0x7e) *c = '?';
        snprintf(text, sizeof text, "VAREK refused %s: %s (%s)", what, why, ref);
    }
    bool let = !status || (g_dry && !hard);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    agw_record(p, &q, let ? 0 : status, rule, status ? why : NULL, ns_between(t0, &t1));
    return let ? hk_cp_out(0, "{}") : agw_refusal(status, id, tool, text);
}

/* a string of n bytes from the front into b (n + 1); a byte that is not
 * printable ASCII, or a space, is made '?', and *bad set. False: not read. */
static bool agw_text(int c, char *b, size_t n, bool *bad) {
    if (hk_io(c, b, n, false, 2000) < 0) return false;
    b[n] = '\0';
    for (size_t i = 0; i < n; i++) if (b[i] < 0x21 || b[i] > 0x7e) { b[i] = '?'; *bad = true; }
    return true;
}

/* One request from the front (WH_F_AGW). What is not one gets no answer. */
static char *agw_serve(const struct policy *p, int c, const struct wh_front_req *q, const struct timespec *t0) {
    static struct wh_agw_meta m;
    static char tok[WH_CP_TOKEN_MAX + 1], auth[WH_AGW_AUTH_MAX + 1], path[WH_AGW_PATH_MAX + 1], head[WH_AGW_HEAD_MAX + 1];
    if (q->body_len < sizeof m || hk_io(c, &m, sizeof m, false, 2000) < 0 || (m.flags & ~WH_AGW_FLAGS) || m.pad ||
        m.token_len > WH_CP_TOKEN_MAX || m.auth_len > WH_AGW_AUTH_MAX || m.path_len > WH_AGW_PATH_MAX ||
        m.head_len > WH_AGW_HEAD_MAX || !hk_str_ok(m.method, sizeof m.method) || !hk_str_ok(m.gateway, sizeof m.gateway))
        return NULL;
    const uint64_t pre = sizeof m + (uint64_t)m.token_len + m.auth_len + m.path_len + m.head_len;
    if (q->body_len < pre || q->body_len - pre > WH_AGW_BODY_MAX || ((m.flags & WH_AGW_OVER) && q->body_len != pre))
        return NULL;
    const size_t bn = (size_t)(q->body_len - pre);
    for (char *x = m.method; *x; x++) if (*x < 0x21 || *x > 0x7e) *x = '?';
    char *ans = NULL;
    if (hk_io(c, tok, m.token_len, false, 2000) == 0) {
        tok[m.token_len] = '\0';
        if (memchr(tok, '\0', m.token_len)) snprintf(tok, sizeof tok, " ");       /* a NUL: not a token */
        uint8_t *body = NULL;
        bool bad = false;
        if (agw_text(c, auth, m.auth_len, &bad) && agw_text(c, path, m.path_len, &bad) &&
            hk_io(c, head, m.head_len, false, 2000) == 0 && (body = malloc(bn ? bn : 1)) &&
            hk_io(c, body, bn, false, 5000) == 0)
            ans = agw_request(p, &m, tok, auth, path, bad, head, m.head_len, body, bn, t0, (long long)q->deadline_ms);
        free(body);
    }
    OPENSSL_cleanse(tok, sizeof tok);
    return ans;
}

/* run_start's fields (D12) */
static void agw_run_start(FILE *f, const struct policy *p) {
    fprintf(f, "\"mode\":\"hooks\",\"platform\":\"agent-gateway\",\"gateway\":\"%s\",\"mcp_gateways\":[", p->v.hook_gateway);
    for (size_t g = 0; g < p->v.ngw; g++) {
        fputs(g ? ",\"" : "\"", f);
        json_escape(f, p->v.gw_url[g]);
        fputs("\"", f);
    }
    fprintf(f, "],\"agent_issuer\":\"%s\",\"agent_keys\":\"%s\",", AGW_IAP_ISS, g_hk_iap_keys ? g_hk_iap_keys : AGW_IAP_KEYS);
}
