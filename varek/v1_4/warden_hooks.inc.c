/* SPDX-License-Identifier: MIT
 * warden_hooks.inc.c — v1.55 step 1b (docs/security/v1.55-claude-
 * enterprise.md, D1 to D7, D9, D10): a Warden with no agent that decides
 * Claude Enterprise's inference-hook frames (warden POLICY --decide-hooks
 * SOCKET). Included by warden.c, after the signing thread's code.
 *
 * The front (varek hooks serve, step 2) has checked a frame's signature and
 * time; it hands the body here on SOCKET (warden_hooks.h). warden-hooks, a
 * sealed and confined helper, parses it. Each tool_use is mapped to an MCP
 * tools/call (D2, D3) and decided by the policy's mcp rules, through the
 * same object, procedure, certificate and grants as a call the run's proxy
 * reads. The frame is allowed only when every call is SATISFIED (D6); a
 * grant use is counted only for a frame that is allowed. Each call gets a
 * decision record, each frame a hook_frame record, prompts a count each
 * minute (D5, D9). A step_up rule is decided as mode=grant (refused, its
 * grant proposed), and nothing is held: the hook can't wait (D6).
 */

#include "warden_hooks.h"

static const char *g_hk_sock_path;              /* --decide-hooks SOCKET */
static const char *g_hk_bin_arg;                /* --hooks-bin PATH (default: beside this binary) */
static const char *g_hk_streams;                /* --hooks-streams DIR: the stream there, a segment a day (D9) */
static long long   g_hk_front_uid = -1;         /* --hooks-front-uid UID: the front's user, besides the Warden's */
static int         g_hk_listen = -1;
static int         g_hk_ctl = -1;               /* warden-hooks' socket */
static int         g_hk_bin_fd = -1;            /* its sealed copy */
static char        g_hk_bin_sha[65];
static uint64_t    g_hk_frames;                 /* frames answered */
static uint64_t    g_hk_restarts;               /* the helper started again */
static uint64_t    g_hk_prompts, g_hk_tests, g_hk_prompt_refused;   /* D5: since the last count */
static long long   g_hk_count_at;               /* when the last count was written (monotonic ms) */
static int         g_hk_day = -1;               /* the UTC day the stream's segment began (D9) */
/* v1.56 step 2 (docs/security/v1.56-copilot-studio.md): a `hook copilot`
 * policy's Copilot Studio requests */
static bool        g_hk_copilot;                /* the policy's hook is Copilot Studio's */
static const char *g_hk_entra_auth;             /* --entra-authority (default https://login.microsoftonline.com) */
static const char *g_hk_entra_sts;              /* --entra-sts (default https://sts.windows.net) */
static char        g_hk_entra_iss[2][256];      /* the issuers warden-secrets was given: v2.0's, v1.0's */
static char        g_hk_entra_jwks[1100];
static uint64_t    g_hk_validates, g_hk_unauthorized;
/* v1.60 step 1 (docs/security/v1.60-agent-gateway.md): a `hook agent-gateway`
 * policy's requests (warden_agentgw.inc.c) */
static bool        g_hk_agw;
static const char *g_hk_iap_keys;               /* --iap-keys (default AGW_IAP_KEYS) */
static void agw_run_start(FILE *f, const struct policy *p);
static uint64_t agw_requests(void);

/* D7: an answer is kept for 10 minutes under its request_id (the
 * webhook-id), so a retry gets it again and nothing is decided twice */
#define HK_CACHE 4096
#define HK_CACHE_MS (10LL * 60 * 1000)
static struct { char id[128]; long long at; char *answer; } g_hk_cache[HK_CACHE];
static size_t g_hk_cache_next;

static long long hk_real_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (long long)t.tv_sec * 1000LL + t.tv_nsec / 1000000LL;
}

static long long hk_now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000LL + t.tv_nsec / 1000000LL;
}

/* D11, and what a hook can't honor: refused at load */
static int hk_policy_check(const struct policy *p, const char *path) {
    const char *no = NULL;
    int line = 0;
    /* v1.57 step 2 (D12): a `hook chatgpt` policy names its gateways (one at
     * least: both parsers say so) and may name credentials: the Warden
     * forwards ChatGPT's calls to the gateways through its own proxy, which
     * the policy does not turn on (there is no agent) */
    const bool gpt = vdp_hook_forwards(&p->v);                              /* v1.58 step 2: or gemini */
    const bool gem = p->v.hook_gemini;
    if (!p->v.hook_line)
        no = "has no `hook claude tenant=` line (nor a `hook copilot`, `hook chatgpt`, `hook gemini` or `hook agent-gateway` one): --decide-hooks decides a "
             "policy written for the hook";
    else if (p->v.nlabels) { no = "declares labels, which are a run's and the hook has no run"; line = p->v.labels[0].line; }
    else if (gpt && p->v.proxy)
        no = gem ? "turns the egress proxy on: a `hook gemini` policy's calls go through the Warden's own, with no agent"
                 : "turns the egress proxy on: a `hook chatgpt` policy's calls go through the Warden's own, with no agent";
    else if (gpt && !p->v.ngw)
        no = gem ? "has `hook gemini` and no `mcp gateway` line, so nothing to forward to"
                 : "has `hook chatgpt` and no `mcp gateway` line, so nothing to forward to";
    /* v1.60 step 1 (D4): an agent-gateway policy names the servers its calls
     * are for (one at least: both parsers say so), and forwards nothing */
    else if (p->v.hook_agw && p->v.proxy) no = "turns the egress proxy on: a `hook agent-gateway` policy's calls go through Google's";
    else if (p->v.hook_agw && !p->v.ngw) no = "has `hook agent-gateway` and no `mcp gateway` line, so no server to decide for";
    else if (!gpt && !p->v.hook_agw && (p->v.proxy || p->v.ngw)) no = "names the egress proxy or a gateway, which the hook does not use";
    else if (!gpt && p->v.ncreds) { no = "names a credential, which the hook can't attach to a call"; line = p->v.creds[0].line; }
    else if (p->v.nsubjects) no = "names confined subjects or MCP servers, which are a run's";
    else if (p->v.require_plan || p->v.op_line) no = "holds the run to a plan, and the hook has no run";
    for (size_t i = 0; !no && i < p->v.n; i++) {
        const vdp_rule_t *r = &p->v.rules[i];
        line = r->line;
        if (r->kind != VDP_KIND_MCP) no = "has a rule but an mcp rule, which no frame carries";
        for (int k = 0; !no && !gpt && r->args && k < r->args->n; k++)   /* v1.57 step 2: ChatGPT's are narrowed (D5) */
            if (r->args->a[k].op == VDP_ARG_DROP || r->args->a[k].op == VDP_ARG_SET)
                no = "narrows a call (drop or set), which the hook can't: it can only allow or deny";
    }
    if (!no) return 0;
    if (line) fprintf(stderr, "[warden] policy %s:%d: --decide-hooks: the policy %s; refusing to start\n", path, line, no);
    else fprintf(stderr, "[warden] policy %s: --decide-hooks: the policy %s; refusing to start\n", path, no);
    return -1;
}

/* warden-hooks found (beside this binary, or --hooks-bin), copied into a
 * sealed memfd and hashed (run_start's hooks_helper_sha256 is of what
 * runs); and the policy's argument pointers, for it to read */
static int hk_setup(const struct policy *p) {
    char hb[PATH_MAX], why[PATH_MAX + 128];
    if (g_hk_bin_arg) snprintf(hb, sizeof hb, "%s", g_hk_bin_arg);
    else {
        ssize_t n = proc_readlinkf(hb, sizeof hb - 16, "self/exe");
        if (n <= 0) { fprintf(stderr, "[warden] cannot find this binary's directory\n"); return -1; }
        hb[n] = '\0';
        char *sl = strrchr(hb, '/');
        snprintf(sl ? sl + 1 : hb, sizeof hb - (size_t)(sl ? sl + 1 - hb : 0), "warden-hooks");
    }
    g_hk_bin_fd = wp_load(hb, g_hk_bin_sha, why, sizeof why);
    if (g_hk_bin_fd < 0) {
        fprintf(stderr, "[warden] warden-hooks: %s; build it (make warden-hooks) or name it with --hooks-bin; "
                "refusing to start\n", why);
        return -1;
    }
    fprintf(stderr, "[warden] hook frames' parser %s, SHA-256 %s\n", hb, g_hk_bin_sha);
    int nap = vdp_mcp_policy_pointers(&p->v, g_argp_sent, WP_ARGP_MAX);
    if (nap < 0 || nap > WH_PTR_MAX) {
        fprintf(stderr, "[warden] the policy's mcp rules name more than %d argument pointers in all; refusing "
                "to start\n", WH_PTR_MAX);
        return -1;
    }
    g_argp_nsent = (size_t)nap;
    g_hk_copilot = p->v.hook_copilot;                          /* v1.56 step 2 */
    g_hk_agw = p->v.hook_agw;                                  /* v1.60 step 1 */
    return 0;
}

/* D9: --hooks-streams DIR: the stream is DIR/hooks.<pid>.jsonl, its day's
 * segments beside it (.jsonl.2, .jsonl.3, ...); without it, stderr */
static int hk_streams_open(void) {
    if (!g_hk_streams) return 0;
    int d = open(g_hk_streams, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (d < 0) {
        fprintf(stderr, "[warden] --hooks-streams %s: %s\n", g_hk_streams, strerror(errno));
        return -1;
    }
    snprintf(g_seg_base, sizeof g_seg_base, "hooks.%d", (int)getpid());
    char name[256];
    snprintf(name, sizeof name, "%s.jsonl", g_seg_base);
    int so = openat(d, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (so < 0 || dup2(so, STDERR_FILENO) < 0) {
        fprintf(stderr, "[warden] --hooks-streams: cannot make %s/%s (%s)\n", g_hk_streams, name, strerror(errno));
        if (so >= 0) close(so);
        close(d);
        return -1;
    }
    close(so);
    g_seg_dir = d;
    return 0;
}

static void hk_run_start(FILE *f, const struct policy *p) {
    if (vdp_hook_forwards(&p->v)) {              /* v1.57 step 2 (D10): its line, and each gateway's route */
        fprintf(f, "\"mode\":\"hooks\",\"platform\":\"%s\",\"issuer\":\"%s\",\"base\":\"%s\",", HK_PLAT, p->v.hook_issuer,
                p->v.hook_base);
        if (p->v.hook_gemini && p->v.hook_aud[0]) fprintf(f, "\"audience\":\"%s\",", p->v.hook_aud);   /* v1.58 step 2 */
        if (p->v.hook_clients[0]) fprintf(f, "\"clients\":\"%s\",", p->v.hook_clients);
        if (p->v.hook_user_header[0]) fprintf(f, "\"user_header\":\"%s\",", p->v.hook_user_header);
        fputs("\"routes\":[", f);
        static char ru[WH_GPT_ROUTE_MAX];
        for (size_t g = 0; g < p->v.ngw; g++) {
            if (vdp_hook_route(&p->v, g, ru, sizeof ru) < 0) ru[0] = '\0';
            fprintf(f, "%s{\"route\":\"", g ? "," : "");
            json_escape(f, ru);
            fputs("\",\"gateway\":\"", f);
            json_escape(f, p->v.gw_url[g]);
            fputs("\"}", f);
        }
        fputs("],", f);
    } else if (p->v.hook_agw) {                         /* v1.60 step 1 (D12) */
        agw_run_start(f, p);
    } else if (p->v.hook_copilot) {                     /* v1.56 step 2 (D9): its line, and the issuers trusted */
        fprintf(f, "\"mode\":\"hooks\",\"platform\":\"copilot-studio\",\"tenant\":\"%s\",\"app\":\"%s\","
                   "\"audience\":\"%s\",", p->v.hook_tenant, p->v.hook_app, p->v.hook_aud);
        if (p->v.hook_envs[0]) fprintf(f, "\"environments\":\"%s\",", p->v.hook_envs);
        if (p->v.hook_agents[0]) fprintf(f, "\"agents\":\"%s\",", p->v.hook_agents);
        fprintf(f, "\"entra_issuers\":[\"%s\",\"%s\"],\"entra_keys\":\"%s\",", g_hk_entra_iss[0], g_hk_entra_iss[1],
                g_hk_entra_jwks);
    } else {
        fprintf(f, "\"mode\":\"hooks\",\"platform\":\"claude-enterprise\",\"tenant\":\"%s\",", p->v.hook_tenant);
    }
    fprintf(f, "\"hooks_helper_sha256\":\"%s\",\"hooks_argument_pointers\":%zu,%s", g_hk_bin_sha, g_argp_nsent,
            g_dry ? "\"dry_run\":true," : "");
}

static void hk_run_end(char *b, size_t n) {
    int l = snprintf(b, n, "\"mode\":\"hooks\",\"frames\":%" PRIu64 ",\"helper_restarts\":%" PRIu64 ",",
                     g_hk_frames, g_hk_restarts);
    if (g_hk_gpt && l > 0 && (size_t)l < n)                     /* v1.57 step 2 */
        l += snprintf(b + l, n - (size_t)l, "\"%s_requests\":%" PRIu64 ",", HK_PLAT, g_gpt_reqs);
    if (g_hk_agw && l > 0 && (size_t)l < n)                     /* v1.60 step 1 */
        l += snprintf(b + l, n - (size_t)l, "\"agent_gateway_requests\":%" PRIu64 ",", agw_requests());
    if (g_hk_copilot && l > 0 && (size_t)l < n)                 /* v1.56 step 2 */
        l += snprintf(b + l, n - (size_t)l, "\"validates\":%" PRIu64 ",\"unauthorized\":%" PRIu64 ",", g_hk_validates,
                      g_hk_unauthorized);
    if (g_dry && l > 0 && (size_t)l < n)
        snprintf(b + l, n - (size_t)l, "\"dry_run\":true,\"not_enforced\":%" PRIu64 ",", g_dry_unenforced);
}

/* ---- the helper ---- */

static int hk_io(int fd, void *b, size_t n, bool wr, int ms) {
    uint8_t *q = b;
    long long until = hk_now_ms() + ms;
    while (n) {
        struct pollfd pf = { .fd = fd, .events = wr ? POLLOUT : POLLIN };
        long long left = until - hk_now_ms();
        if (left <= 0) return -1;
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) return -1;
        ssize_t r = wr ? send(fd, q, n, MSG_NOSIGNAL | MSG_DONTWAIT) : recv(fd, q, n, MSG_DONTWAIT);
        if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (r <= 0) return -1;
        q += r;
        n -= (size_t)r;
    }
    return 0;
}

static int hk_helper_start(void) {
    if (g_hk_ctl >= 0) { close(g_hk_ctl); g_hk_ctl = -1; }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) return -1;
    pid_t mid = fork();
    if (mid < 0) { close(sv[0]); close(sv[1]); return -1; }
    if (mid == 0) {
        /* as warden-proxy is started: an intermediate exits at once, so the
         * helper is no child of the Warden's */
        close(sv[0]);
        pid_t h = fork();
        if (h != 0) _exit(h < 0 ? 1 : 0);
        int ex = fcntl(g_hk_bin_fd, F_DUPFD_CLOEXEC, 10);
        if (ex < 0 || dup2(sv[1], 3) < 0 || dup2(ex, 4) < 0 || fcntl(4, F_SETFD, FD_CLOEXEC) < 0) _exit(1);
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }   /* never the verdict stream */
        if (syscall(SYS_close_range, 5U, ~0U, 0U) < 0)
            for (int fd = 5; fd < 65536; fd++) close(fd);
        /* no PDEATHSIG: its parent is the intermediate, gone at once; the
         * helper ends when its socket closes (the Warden gone) */
        char *const av[] = { (char *)"warden-hooks", NULL };
        char *const env[] = { NULL };
        fexecve(4, av, env);
        _exit(127);
    }
    close(sv[1]);
    int st = 0;
    while (waitpid(mid, &st, 0) < 0 && errno == EINTR) { }
    static struct wh_init in;
    memset(&in, 0, sizeof in);
    in.magic = g_hk_copilot ? WH_MAGIC_COPILOT : g_hk_agw ? WH_MAGIC_AGW : WH_MAGIC;     /* v1.56 step 2; v1.60 step 1 */
    in.nptr = (uint32_t)g_argp_nsent;
    for (size_t k = 0; k < g_argp_nsent; k++) snprintf(in.ptr[k], sizeof in.ptr[k], "%s", g_argp_sent[k]);
    struct wh_ready rd;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || hk_io(sv[0], &in, sizeof in, true, 5000) < 0 ||
        hk_io(sv[0], &rd, sizeof rd, false, 5000) < 0 || rd.magic != WH_MAGIC || rd.ok != 1) {
        close(sv[0]);
        errno = EPROTO;
        return -1;
    }
    g_hk_ctl = sv[0];
    return 0;
}

static bool hk_str_ok(const char *s, size_t n) { return memchr(s, 0, n) != NULL; }

/* a report within its bounds (else the helper is not trusted again) */
static bool hk_frame_ok(const struct wh_frame *f, uint64_t seq) {
    return f->magic == WH_MAGIC && f->seq == seq && f->ok <= 1 && f->type <= WH_T_OTHER && f->over <= 1 &&
           f->ncalls <= WH_MAX_CALLS && !(f->over && f->ncalls) && (f->ok || !f->ncalls) &&
           f->st_tenant <= WH_S_BAD && f->st_request <= WH_S_BAD && f->st_session <= WH_S_BAD &&
           f->st_model <= WH_S_BAD && f->st_actor_type <= WH_S_BAD && f->st_actor_id <= WH_S_BAD &&
           f->st_actor_email <= WH_S_BAD && f->st_app <= WH_S_BAD && hk_str_ok(f->why, sizeof f->why) &&
           hk_str_ok(f->type_text, sizeof f->type_text) && hk_str_ok(f->tenant, sizeof f->tenant) &&
           hk_str_ok(f->request_id, sizeof f->request_id) && hk_str_ok(f->session_id, sizeof f->session_id) &&
           hk_str_ok(f->model, sizeof f->model) && hk_str_ok(f->actor_type, sizeof f->actor_type) &&
           hk_str_ok(f->actor_id, sizeof f->actor_id) && hk_str_ok(f->actor_email, sizeof f->actor_email) &&
           hk_str_ok(f->application, sizeof f->application);
}

static bool hk_call_ok(const struct wh_call *k) {
    if (k->magic != WH_MAGIC || k->ok > 1 || k->info_type > WH_I_OTHER || k->verified > WH_V_BAD ||
        k->st_id > WH_S_BAD || k->st_name > WH_S_BAD || k->st_info_type > WH_S_BAD || k->st_tool_type > WH_S_BAD ||
        k->st_toolset > WH_S_BAD || k->st_origin > WH_S_BAD || !hk_str_ok(k->why, sizeof k->why) ||
        !hk_str_ok(k->id, sizeof k->id) || !hk_str_ok(k->tool_name, sizeof k->tool_name) ||
        !hk_str_ok(k->info_type_text, sizeof k->info_type_text) || !hk_str_ok(k->tool_type, sizeof k->tool_type) ||
        !hk_str_ok(k->toolset_name, sizeof k->toolset_name) || !hk_str_ok(k->origin, sizeof k->origin) ||
        !hk_str_ok(k->argwhy, sizeof k->argwhy) || k->argv_len > WH_ARGV_MAX ||
        (k->argk != WP_ARGK_UNREAD && (k->argk > MA_ARGS_OTHER || k->argn != g_argp_nsent)))
        return false;
    for (uint32_t j = 0; k->argk != WP_ARGK_UNREAD && j < k->argn; j++) {
        const uint32_t st = k->argp[j].state;
        if (st > MA_OVER || (st == MA_VALUE && ((k->argp[j].kind != MA_STRING && k->argp[j].kind != MA_LITERAL) ||
                                                k->argp[j].off > k->argv_len ||
                                                k->argp[j].len > k->argv_len - k->argp[j].off)))
            return false;
    }
    return true;
}

static struct wh_frame g_hk_f;
static struct wh_call g_hk_c[WH_MAX_CALLS];

/* the body to the helper, its reports back: 0, or -1 (why) */
static int hk_parse(const uint8_t *body, size_t n, char *why, size_t wn) {
    static uint64_t seq;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (g_hk_ctl < 0) {
            if (hk_helper_start() < 0) { snprintf(why, wn, "its parser could not be started"); return -1; }
            g_hk_restarts++;
        }
        struct wh_req q = { .magic = WH_MAGIC, .seq = ++seq, .len = n };
        bool ok = hk_io(g_hk_ctl, &q, sizeof q, true, 3000) == 0 && hk_io(g_hk_ctl, (void *)body, n, true, 3000) == 0 &&
                  hk_io(g_hk_ctl, &g_hk_f, sizeof g_hk_f, false, 3000) == 0 && hk_frame_ok(&g_hk_f, q.seq);
        for (uint32_t k = 0; ok && k < g_hk_f.ncalls; k++)
            ok = hk_io(g_hk_ctl, &g_hk_c[k], sizeof g_hk_c[k], false, 3000) == 0 && hk_call_ok(&g_hk_c[k]);
        if (ok) return 0;
        /* a parser that ended, stalled or reported out of bounds is not
         * asked again: a new one is started, once, for this frame */
        close(g_hk_ctl);
        g_hk_ctl = -1;
        log_line_start();
        fprintf(g_log, "[warden] warden-hooks failed on frame %" PRIu64 "; starting it again\n", g_hk_frames + 1);
    }
    snprintf(why, wn, "its parser failed on it");
    return -1;
}

/* ---- D2, D3: the URL a call is decided on ---- */

static int hk_url(const struct wh_call *k, char *url, size_t un, char *why, size_t wn) {
    switch (k->info_type) {
        case WH_I_PLATFORM:    snprintf(url, un, "https://platform.hooks.invalid/"); return 0;
        case WH_I_APPLICATION: snprintf(url, un, "https://application.hooks.invalid/"); return 0;
        case WH_I_CLIENT:      snprintf(url, un, "https://client.hooks.invalid/"); return 0;
        case WH_I_THIRD_PARTY: break;
        case WH_I_NONE:        snprintf(why, wn, "its tool_info names no type"); return -1;
        default:               snprintf(why, wn, "its tool_info type is not one VAREK knows"); return -1;
    }
    if (k->st_origin != WH_S_OK) {
        snprintf(why, wn, "%s", k->st_origin == WH_S_ABSENT ? "a third_party tool with no origin"
                                                            : "its origin is not a string VAREK can read");
        return -1;
    }
    /* scheme://host[:port], no path (Anthropic's form) */
    const char *o = k->origin, *h;
    if (!strncmp(o, "https://", 8)) h = o + 8;
    else if (!strncmp(o, "http://", 7)) h = o + 7;
    else { snprintf(why, wn, "its origin is not an http or https origin"); return -1; }
    size_t hl = strcspn(h, ":/?#");
    if (h[hl] == '/' || h[hl] == '?' || h[hl] == '#' || !hl) {
        snprintf(why, wn, "its origin is not scheme://host[:port] alone");
        return -1;
    }
    if (h[hl] == ':' && (strspn(h + hl + 1, "0123456789") != strlen(h + hl + 1) || !h[hl + 1])) {
        snprintf(why, wn, "its origin's port is not a number");
        return -1;
    }
    if (k->verified == WH_V_TRUE) {                    /* D2: the server Anthropic reaches */
        snprintf(url, un, "%s/", o);
        for (size_t i = 0; url[i] && i < (size_t)(h - o) + hl; i++)   /* its scheme and host, as a rule writes them */
            url[i] = (char)tolower((unsigned char)url[i]);
        return 0;
    }
    /* D3: named by the client, not verified: on its own address */
    char host[200];
    if (hl >= sizeof host - 32) { snprintf(why, wn, "its origin's host is too long"); return -1; }
    for (size_t i = 0; i < hl; i++) {
        char c = (char)tolower((unsigned char)h[i]);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) {
            snprintf(why, wn, "its unverified origin's host is not a host name");
            return -1;
        }
        host[i] = c;
    }
    host[hl] = '\0';
    snprintf(url, un, "https://%s.unverified.hooks.invalid/", host);
    return 0;
}

/* ---- records ---- */

/* `"key":"value",` into b (value escaped and cut at cap bytes), when st says it is there */
static void hk_field(char *b, size_t bn, const char *key, const char *v, uint32_t st, size_t cap) {
    size_t l = strlen(b);
    if (st == WH_S_ABSENT || l + 8 >= bn) return;
    if (st == WH_S_BAD) { snprintf(b + l, bn - l, "\"%s\":null,", key); return; }
    bool cut = false;
    snprintf(b + l, bn - l, "\"%s\":\"%s\",", key, px_json_str(v, cap, &cut));
    if (cut || st == WH_S_CUT) {
        l = strlen(b);
        snprintf(b + l, bn - l, "\"%s_cut\":true,", key);
    }
}

static void hk_frame_fields(char *b, size_t bn, uint64_t frame) {
    const struct wh_frame *f = &g_hk_f;
    size_t l = strlen(b);
    snprintf(b + l, bn - l, "\"hook\":\"claude\",\"hook_frame\":%" PRIu64 ",", frame);
    hk_field(b, bn, "hook_request_id", f->request_id, f->st_request, 160);
    hk_field(b, bn, "hook_session_id", f->session_id, f->st_session, 160);
    hk_field(b, bn, "hook_model", f->model, f->st_model, 160);
    hk_field(b, bn, "hook_actor_type", f->actor_type, f->st_actor_type, 40);
    hk_field(b, bn, "hook_actor_id", f->actor_id, f->st_actor_id, 160);
    hk_field(b, bn, "hook_actor_email", f->actor_email, f->st_actor_email, 300);
    hk_field(b, bn, "hook_application", f->application, f->st_app, 80);
}

static void hk_call_fields(char *b, size_t bn, const struct wh_call *k, uint32_t i) {
    static const char *const kInfo[] = { "", "platform", "application", "third_party", "client", "" };
    size_t l = strlen(b);
    snprintf(b + l, bn - l, "\"hook_call\":%u,", i);
    hk_field(b, bn, "hook_block_id", k->id, k->st_id, 160);
    hk_field(b, bn, "hook_tool_name", k->tool_name, k->st_name, 1024);
    hk_field(b, bn, "hook_tool_info_type", k->info_type == WH_I_OTHER ? k->info_type_text : kInfo[k->info_type],
             k->st_info_type, 40);
    hk_field(b, bn, "hook_tool_type", k->tool_type, k->st_tool_type, 160);
    hk_field(b, bn, "hook_toolset", k->toolset_name, k->st_toolset, 300);
    hk_field(b, bn, "hook_origin", k->origin, k->st_origin, 600);
    if (k->verified) {
        l = strlen(b);
        snprintf(b + l, bn - l, "\"hook_verified_origin\":%s,",
                 k->verified == WH_V_TRUE ? "true" : k->verified == WH_V_FALSE ? "false" : "null");
    }
}

/* D5: the prompts' count, once a minute while there are any */
static void hk_prompts_record(bool force) {
    long long now = hk_now_ms();
    if (!g_hk_prompts && !g_hk_tests && !g_hk_prompt_refused) { g_hk_count_at = now; return; }
    if (!force && now - g_hk_count_at < 60000) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"hook_prompts\",\"run\":\"%s\",\"prompts\":%" PRIu64 ",\"config_tests\":%" PRIu64 ","
               "\"refused\":%" PRIu64 ",\"timestamp_ns\":%lld}\n", g_run_id, g_hk_prompts, g_hk_tests,
            g_hk_prompt_refused, (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
    g_hk_prompts = g_hk_tests = g_hk_prompt_refused = 0;
    g_hk_count_at = now;
}

/* the answer's JSON; reason cut to D6's 500 characters (counted in bytes
 * of the escaped text, so never more) */
static char *hk_answer(bool allow, const char *reason, const char *ref) {
    char *a = malloc(1200);
    if (!a) return NULL;
    if (allow) { snprintf(a, 1200, "{\"action\":\"allow\"}"); return a; }
    char r[512];
    bool cut = false;
    snprintf(r, sizeof r, "%s", px_json_str(reason, 480, &cut));
    snprintf(a, 1200, "{\"action\":\"deny\",\"deny_reason\":\"%s\",\"reference_id\":\"%s\"}", r, ref);
    return a;
}

/* the hook_frame record */
static void hk_frame_record(uint64_t frame, const char *type, bool allow, const char *rule, const char *reason,
                            const char *ref, const uint64_t *seqs, uint32_t n, uint64_t lat_ns) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"hook_frame\",\"run\":\"%s\",\"frame\":%" PRIu64 ",\"type\":\"", g_run_id, frame);
    json_escape(f, type);
    fputs("\",", f);
    if (g_hk_f.st_request == WH_S_OK || g_hk_f.st_request == WH_S_CUT) {
        fputs("\"request_id\":\"", f);
        json_escape(f, g_hk_f.request_id);
        fputs("\",", f);
    }
    if (g_hk_f.st_tenant == WH_S_OK) {
        fputs("\"tenant\":\"", f);
        json_escape(f, g_hk_f.tenant);
        fputs("\",", f);
    }
    fprintf(f, "\"calls\":%u,\"decisions\":[", n);
    for (uint32_t i = 0; i < n; i++) fprintf(f, "%s%" PRIu64, i ? "," : "", seqs[i]);
    fprintf(f, "],\"answer\":\"%s\",\"rule\":\"%s\",", allow ? "allow" : "deny", rule);
    if (!allow) {
        fputs("\"deny_reason\":\"", f);
        json_escape(f, reason);
        fprintf(f, "\",\"reference_id\":\"%s\",", ref);
    }
    /* D10: a deny is enforced by the platform's settings, which VAREK can't see */
    fprintf(f, "\"enforced\":%s,\"latency_us\":%" PRIu64 ",\"timestamp_ns\":%lld}\n",
            g_dry ? "false" : "\"by_platform\"", lat_ns / 1000, (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
}

/* ---- D6: one frame decided ---- */

struct hk_res {
    struct action *a;
    decision_t d_raw, d_final;
    const char *rule;
    char why[200];
    int gi;                                     /* the live grant used (-1: none) */
    bool capped;
    int code;                                   /* v1.56 step 2 (D6): Copilot Studio's reasonCode (0: allowed) */
};

/* One call decided. Its address: Claude Enterprise's mapping of the call
 * (hk_url) when curl and cwhy are NULL; v1.56 step 2: else curl, Copilot
 * Studio's type mapped, or none (cwhy says why). pre_rule: refused before
 * any rule (another organization, environment or agent), pre_why saying so. */
static void hk_decide_call(const struct policy *p, const struct wh_call *k, const char *curl, const char *cwhy,
                           const char *pre_rule, const char *pre_why, struct hk_res *r) {
    struct action *a = r->a;
    a->kind = ACT_NET_MCP;
    a->policy_line = -1;
    a->rule_index = -1;
    a->subject = 0;
    r->gi = -1;
    r->capped = false;
    char raw[600] = "", url[VDP_STR_MAX + 1] = "", uwhy[120] = "";
    int ur = -1;
    if (!pre_rule && k->ok) {
        if (curl) { snprintf(raw, sizeof raw, "%s", curl); ur = 0; }
        else if (cwhy) snprintf(uwhy, sizeof uwhy, "%s", cwhy);
        else ur = hk_url(k, raw, sizeof raw, uwhy, sizeof uwhy);
    }
    /* the canonical URL a rule's is compared with (scheme://host:port/path) */
    const char *cw = ur == 0 ? vdp_mcp_url(raw, false, url, sizeof url) : NULL;
    if (ur == 0 && cw) {
        snprintf(uwhy, sizeof uwhy, "its address %s is not one a rule can name (%s)", raw, cw);
        ur = -1;
        url[0] = '\0';
    }
    snprintf(a->target, sizeof a->target, "%s#tools/call#%s", url[0] ? url : raw[0] ? raw : "-", k->tool_name);
    for (char *c = a->target; *c; c++) if ((unsigned char)*c < 0x20 || (unsigned char)*c > 0x7e) *c = '?';
    if (pre_rule) {
        r->d_raw = r->d_final = DEC_DENY;
        r->rule = pre_rule;
        r->code = 5;
        snprintf(r->why, sizeof r->why, "%s", pre_why);
        return;
    }
    if (!k->ok) {
        r->d_raw = DEC_UNKNOWN;
        r->d_final = DEC_DENY;
        r->rule = "hook_unreadable";
        r->code = 4;
        snprintf(r->why, sizeof r->why, "%s", k->why);
        return;
    }
    if (ur < 0 || vdp_mcp_object(url, "tools/call", k->tool_name, a->resolved, sizeof a->resolved) < 0) {
        a->resolved[0] = '\0';
        r->d_raw = DEC_UNKNOWN;
        r->d_final = DEC_DENY;
        r->rule = "hook_unmapped";
        r->code = 4;
        snprintf(r->why, sizeof r->why, "%s", ur < 0 ? uwhy : "its tool name is outside what a rule can name (0x20 to 0x7e, no #)");
        return;
    }
    /* the arguments at the policy's pointers, as the proxy's report would carry them */
    static struct wp_mcpreq m;
    memset(&m, 0, sizeof m);
    m.argk = k->argk;
    m.argtop = k->argtop;
    m.argn = k->argn;
    m.argv_len = k->argv_len;
    memcpy(m.argp, k->argp, sizeof m.argp);
    memcpy(m.argwhy, k->argwhy, sizeof m.argwhy);
    memcpy(m.argv, k->argv, k->argv_len);
    static char aobj[PATH_LIMIT], awhy[160];
    bool args_hash = false;
    int ao = px_mcp_args_object(p, 0, &m, a->resolved, aobj, sizeof aobj, &args_hash, &a->now_ns, awhy, sizeof awhy);
    if (ao < 0) {
        r->d_raw = r->d_final = DEC_DENY;
        r->rule = "mcp_arguments";
        r->code = 4;
        const char *w = !strncmp(awhy, "the proxy", 9) ? awhy + 9 : NULL;
        if (w) snprintf(r->why, sizeof r->why, "the hook's parser%s", w);
        else snprintf(r->why, sizeof r->why, "%s", awhy);
        return;
    }
    if (ao == 1) {
        snprintf(a->resolved, sizeof a->resolved, "%s", aobj);
        a->args_hashed = args_hash;
    }
    r->d_raw = policy_decide(p, a);
    r->d_final = r->d_raw == DEC_ALLOW ? DEC_ALLOW : DEC_DENY;
    r->rule = r->d_raw == DEC_ALLOW ? "mcp_allowed" : decision_rule_id(a, r->d_raw);
    if (r->d_final == DEC_ALLOW) {
        if (!certify(p, a)) {
            r->d_final = DEC_DENY;
            r->rule = "certificate_refused";
            r->code = 1;
            snprintf(r->why, sizeof r->why, "its certificate was refused");
            log_line_start();
            fprintf(g_log, "[warden] certificate refused (frame %" PRIu64 "): %s\n", g_hk_frames + 1, a->check_why);
            return;
        }
        if (a->grant > 0 && (size_t)a->grant <= g_nlive) {     /* a use counted: undone if the frame is denied */
            r->gi = a->grant - 1;
            r->capped = grant_su(g_live[r->gi])->su_max_count != 0;
        }
        snprintf(r->why, sizeof r->why, "allowed");
        return;
    }
    const vdp_rule_t *ru = a->rule_index >= 0 ? &p->v.rules[a->rule_index] : NULL;
    r->code = ru && ru->verb == VDP_STEP_UP ? 3 : r->d_raw == DEC_DENY ? 2 : 1;      /* v1.56 step 2 (D6) */
    if (a->why && !strcmp(a->why, "revoked")) snprintf(r->why, sizeof r->why, "the hook's Warden was revoked (varek revoke)");
    else if (ru && ru->verb == VDP_STEP_UP)
        snprintf(r->why, sizeof r->why, "it needs a grant from %s (policy line %d), now proposed; ask again once "
                 "it is approved", ru->su_approvers[0] ? ru->su_approvers : "root", ru->line);
    else if (ru && ru->verb == VDP_DEFER)
        snprintf(r->why, sizeof r->why, "deferred by policy line %d, and the hook can't wait", ru->line);
    else if (r->d_raw == DEC_DENY) snprintf(r->why, sizeof r->why, "the policy denies it (policy line %d)", a->policy_line);
    else snprintf(r->why, sizeof r->why, "no mcp rule allows it");
}

static char *hk_frame(const struct policy *p, const uint8_t *body, size_t n, struct timespec *t0, long long deadline_ms) {
    uint64_t frame = ++g_hk_frames;
    char why[120];
    memset(&g_hk_f, 0, sizeof g_hk_f);
    struct timespec t1;
    char ref[64];
    if (hk_parse(body, n, why, sizeof why) < 0 || !g_hk_f.ok) {
        if (g_hk_f.ok == 0 && g_hk_f.magic == WH_MAGIC) snprintf(why, sizeof why, "%s", g_hk_f.why);
        char reason[200];
        snprintf(reason, sizeof reason, "VAREK could not read the request: %s", why);
        snprintf(ref, sizeof ref, "varek:%s:f%" PRIu64, g_run_id, frame);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        memset(&g_hk_f, 0, sizeof g_hk_f);
        hk_frame_record(frame, "unreadable", g_dry, "hook_unreadable", reason, ref, NULL, 0, ns_between(t0, &t1));
        return hk_answer(g_dry, reason, ref);
    }
    /* D7: a retry gets the answer it had, and nothing is decided again */
    bool have_id = g_hk_f.st_request == WH_S_OK && g_hk_f.request_id[0];
    long long now = hk_now_ms();
    for (size_t i = 0; have_id && i < HK_CACHE; i++)
        if (g_hk_cache[i].answer && now - g_hk_cache[i].at < HK_CACHE_MS && !strcmp(g_hk_cache[i].id, g_hk_f.request_id)) {
            g_hk_frames--;
            char *c = strdup(g_hk_cache[i].answer);
            return c;
        }
    bool tenant_ok = g_hk_f.st_tenant == WH_S_OK && !strcmp(g_hk_f.tenant, p->v.hook_tenant);
    char *ans = NULL;
    static const char *const kT[] = { "none", "prompt", "tool_call", "file", "other" };
    snprintf(ref, sizeof ref, "varek:%s:f%" PRIu64, g_run_id, frame);
    if (deadline_ms > 0 && hk_real_ms() > deadline_ms) {
        /* D7: the front has answered deny at its deadline; nothing is decided
         * (no grant spent), and a retry gets the same deny */
        const char *reason = "VAREK could not decide in time";
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_frame_record(frame, g_hk_f.type == WH_T_OTHER ? g_hk_f.type_text : kT[g_hk_f.type], g_dry, "hook_deadline",
                        reason, ref, NULL, 0, ns_between(t0, &t1));
        ans = hk_answer(g_dry, reason, ref);
        goto done;
    }
    if (g_hk_f.type == WH_T_PROMPT && tenant_ok) {
        /* D5: allowed unread, counted */
        if (!strcmp(g_hk_f.application, "config-test")) g_hk_tests++;
        else g_hk_prompts++;
        g_hk_frames--;
        ans = hk_answer(true, "", "");
    } else if (g_hk_f.type != WH_T_TOOL_CALL || !tenant_ok) {
        const char *rule = !tenant_ok ? "hook_tenant" : g_hk_f.type == WH_T_FILE ? "hook_file" : "hook_type";
        const char *reason = !tenant_ok ? "VAREK refused the request: it is not from the organization this policy is for"
                             : g_hk_f.type == WH_T_FILE ? "VAREK does not decide files"
                             : "VAREK refused the request: its type is not one VAREK knows";
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (g_hk_f.type == WH_T_PROMPT) g_hk_prompt_refused++;
        if (g_hk_f.type == WH_T_TOOL_CALL && !tenant_ok) goto calls;   /* each call recorded, refused before any rule */
        hk_frame_record(frame, g_hk_f.type == WH_T_OTHER ? g_hk_f.type_text : kT[g_hk_f.type], g_dry, rule, reason, ref,
                        NULL, 0, ns_between(t0, &t1));
        ans = hk_answer(g_dry, reason, ref);
    } else {
calls:;
        if (g_hk_f.over) {
            const char *reason = "VAREK refused the request: it holds more tool calls than VAREK decides in one request (64)";
            clock_gettime(CLOCK_MONOTONIC, &t1);
            hk_frame_record(frame, "tool_call", g_dry, "hook_frame_size", reason, ref, NULL, 0, ns_between(t0, &t1));
            ans = hk_answer(g_dry, reason, ref);
            goto done;
        }
        static struct hk_res res[WH_MAX_CALLS];
        uint32_t nc = g_hk_f.ncalls;
        bool all = tenant_ok;                   /* D4: another organization's frame is refused, calls or none */
        for (uint32_t i = 0; i < nc; i++) {
            memset(&res[i], 0, sizeof res[i]);
            res[i].a = calloc(1, sizeof *res[i].a);
            if (!res[i].a) {
                for (uint32_t j = 0; j < i; j++) free(res[j].a);
                return hk_answer(false, "VAREK could not decide the request (out of memory)", ref);
            }
            hk_decide_call(p, &g_hk_c[i], NULL, NULL, tenant_ok ? NULL : "hook_tenant",
                           "the frame is not from the organization this policy is for", &res[i]);
            if (res[i].d_final != DEC_ALLOW) all = false;
        }
        /* D6: a grant use counted only for a frame that is allowed (a dry
         * run's frames all are, D10: its calls stand as decided) */
        int first = -1;
        for (uint32_t i = 0; i < nc; i++) if (res[i].d_final != DEC_ALLOW && first < 0) first = (int)i;
        for (uint32_t i = 0; !all && !g_dry && i < nc; i++) {
            if (res[i].d_final != DEC_ALLOW) continue;
            if (res[i].gi >= 0) {
                struct live_grant *g = g_live[res[i].gi];
                if (g->used) g->used--;
                struct cap_tally *t = res[i].capped ? cap_tally_find(g->id) : NULL;
                if (t && t->used) t->used--;
            }
            res[i].d_final = DEC_DENY;
            res[i].rule = "hook_frame";
            res[i].a->cert[0] = res[i].a->gcert[0] = '\0';
            res[i].a->certified = false;
            snprintf(res[i].why, sizeof res[i].why, "allowed, but call %d of the request was refused", first + 1);
        }
        uint64_t seqs[WH_MAX_CALLS];
        char reason[600] = "";
        for (uint32_t i = 0; i < nc; i++) {
            struct action *a = res[i].a;
            a->extra[0] = '\0';
            hk_frame_fields(a->extra, sizeof a->extra, frame);
            hk_call_fields(a->extra, sizeof a->extra, &g_hk_c[i], i + 1);
            size_t el = strlen(a->extra);
            bool cut = false;
            if (res[i].d_final != DEC_ALLOW)
                snprintf(a->extra + el, sizeof a->extra - el, "\"hook_why\":\"%s\",", px_json_str(res[i].why, 400, &cut));
            /* v1.48 step 3 (D7), as the proxy records it (warden_pxdecide.inc.c):
             * with record-args=hash, the record holds the object's base and the
             * arguments' SHA-256, not the arguments (decided and certified whole).
             * Step 3's cross-check found the hook's records holding them */
            if (a->args_hashed) {
                size_t rl = strlen(a->resolved), bl = rl;
                int hc = 0;
                for (size_t q = 0; q < rl; q++)
                    if (a->resolved[q] == '#' && ++hc == 3) { bl = q; break; }
                unsigned char ad[VFIPS_SHA256_LEN];
                char ah[65] = "";
                if (bl < rl && vfips_sha256(a->resolved + bl + 1, rl - bl - 1, ad) == 0)
                    vfips_bin2hex(ah, sizeof ah, ad, sizeof ad);
                a->resolved[bl] = '\0';
                el = strlen(a->extra);
                snprintf(a->extra + el, sizeof a->extra - el, "\"args_hashed\":true,\"args_sha256\":\"%s\",", ah);
            }
            /* D6: nothing is held; D10: in a dry run, a refusal is let through */
            if (g_dry && res[i].d_final != DEC_ALLOW) a->dry = true;
            g_defer_unheld = "the hook can't wait for a deferral";
            g_unheld = "the hook can't hold a call; its grant is proposed";
            clock_gettime(CLOCK_MONOTONIC, &t1);
            seqs[i] = g_records;
            if ((int)i == first) snprintf(ref, sizeof ref, "varek:%s:%" PRIu64, g_run_id, g_records);
            emit_pathology(g_report_seq++, 0, a, res[i].d_raw, res[i].d_final, res[i].rule, ns_between(t0, &t1),
                           res[i].d_final == DEC_ALLOW ? 0 : EACCES);
            g_defer_unheld = NULL;
            g_unheld = NULL;
        }
        if (first < 0 && !all)
            snprintf(reason, sizeof reason, "VAREK refused the request: it is not from the organization this policy is for");
        if (first >= 0) {
            const struct wh_call *k = &g_hk_c[first];
            snprintf(reason, sizeof reason, "VAREK refused %s: %s", k->st_name == WH_S_OK ? k->tool_name : "a tool call",
                     res[first].why);
        }
        bool allow = all || g_dry;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_frame_record(frame, "tool_call", allow, all ? "hook_allowed" : first >= 0 ? res[first].rule : "hook_tenant",
                        reason, ref, seqs, nc,
                        ns_between(t0, &t1));
        ans = hk_answer(allow, reason, ref);
        for (uint32_t i = 0; i < nc; i++) free(res[i].a);
    }
done:
    if (ans && have_id && g_hk_f.type != WH_T_PROMPT) {
        size_t s = g_hk_cache_next++ % HK_CACHE;
        free(g_hk_cache[s].answer);
        snprintf(g_hk_cache[s].id, sizeof g_hk_cache[s].id, "%s", g_hk_f.request_id);
        g_hk_cache[s].at = now;
        g_hk_cache[s].answer = strdup(ans);
    }
    return ans;
}

/* ---- v1.56 step 2 (docs/security/v1.56-copilot-studio.md): Copilot
 * Studio's requests. Each carries an Entra bearer token, verified by
 * warden-secrets (D2) before the body is read; an analyze-tool-execution is
 * one tool call, decided as a tools/call of the tool's id on its type's
 * address (D3), its inputValues the arguments; the answer is blockAction
 * (D6). The front hands "STATUS JSON" back as the HTTP status and body. ---- */

static struct wh_cp g_hk_cp;
static uint32_t g_bearer_seq;

/* "STATUS JSON", malloc'd */
static char *hk_cp_out(int status, const char *json) {
    size_t n = strlen(json) + 8;
    char *a = malloc(n);
    if (a) snprintf(a, n, "%d %s", status, json);
    return a;
}

/* D6: blockAction, with VAREK's reason, its code, and the record's reference
 * as a JSON string in diagnostics; D10: a dry run blocks nothing */
static char *hk_cp_block(int code, const char *reason, const char *ref) {
    if (g_dry) return hk_cp_out(200, "{\"blockAction\":false}");
    char j[1400], r[512];
    bool cut = false;
    snprintf(r, sizeof r, "%s", px_json_str(reason, 480, &cut));
    snprintf(j, sizeof j, "{\"blockAction\":true,\"reasonCode\":%d,\"reason\":\"%s\","
             "\"diagnostics\":\"{\\\"reference_id\\\":\\\"%s\\\"}\"}", code, r, ref);
    return hk_cp_out(200, j);
}

static char *hk_cp_error(int status, const char *code, const char *msg, const char *ref) {
    char j[1200], m[512];
    bool cut = false;
    snprintf(m, sizeof m, "%s", px_json_str(msg, 400, &cut));
    snprintf(j, sizeof j, "{\"errorCode\":\"%s\",\"message\":\"%s\",\"httpStatus\":%d,"
             "\"diagnostics\":\"{\\\"reference_id\\\":\\\"%s\\\"}\"}", code, m, status, ref);
    return hk_cp_out(status, j);
}

/* the request's own fields, for its hook_frame record and each call's */
struct hk_cp_req {
    const struct wh_cp_meta *meta;
    const struct ws_bearer_ok *tok;             /* NULL: not verified */
    char pc_sha[65];
    uint64_t pc_len;
    bool pc;
};

static void hk_cp_req_fields(char *b, size_t bn, const struct hk_cp_req *q) {
    hk_field(b, bn, "copilot_correlation_id", q->meta->correlation_id, q->meta->correlation_id[0] ? WH_S_OK : WH_S_ABSENT, 80);
    hk_field(b, bn, "copilot_api_version", q->meta->api_version, q->meta->api_version[0] ? WH_S_OK : WH_S_ABSENT, 40);
    if (q->tok) {
        size_t l = strlen(b);
        snprintf(b + l, bn - l, "\"copilot_token_sha256\":\"%s\",\"copilot_token_version\":\"%s\",", q->tok->token_sha256,
                 q->tok->issuer == 0 ? "2.0" : "1.0");
        hk_field(b, bn, "copilot_token_app", q->tok->app, WH_S_OK, 64);
        hk_field(b, bn, "copilot_token_sub", q->tok->sub, q->tok->sub[0] ? WH_S_OK : WH_S_ABSENT, 256);
    }
}

static void hk_cp_body_fields(char *b, size_t bn, const struct wh_cp *c, const struct hk_cp_req *q) {
    hk_field(b, bn, "copilot_tool_id", c->call.tool_name, c->call.st_name, 1024);
    hk_field(b, bn, "copilot_tool_type", c->call.tool_type, c->call.st_tool_type, 128);
    hk_field(b, bn, "copilot_tool_name", c->call.toolset_name, c->call.st_toolset, 256);
    hk_field(b, bn, "copilot_agent_id", c->agent_id, c->st_agent_id, 160);
    hk_field(b, bn, "copilot_agent_tenant", c->agent_tenant, c->st_agent_tenant, 64);
    hk_field(b, bn, "copilot_environment", c->env_id, c->st_env, 160);
    hk_field(b, bn, "copilot_agent_version", c->agent_version, c->st_agent_version, 64);
    if (c->published) {
        size_t l = strlen(b);
        snprintf(b + l, bn - l, "\"copilot_published\":%s,",
                 c->published == WH_V_TRUE ? "true" : c->published == WH_V_FALSE ? "false" : "null");
    }
    hk_field(b, bn, "copilot_user_id", c->user_id, c->st_user_id, 160);
    hk_field(b, bn, "copilot_user_tenant", c->user_tenant, c->st_user_tenant, 64);
    hk_field(b, bn, "copilot_trigger_id", c->trigger_id, c->st_trigger_id, 160);
    hk_field(b, bn, "copilot_trigger_schema", c->trigger_schema, c->st_trigger_schema, 160);
    hk_field(b, bn, "copilot_conversation_id", c->conv_id, c->st_conv, 160);
    hk_field(b, bn, "copilot_plan_id", c->plan_id, c->st_plan, 160);
    hk_field(b, bn, "copilot_plan_step_id", c->step_id, c->st_step, 160);
    hk_field(b, bn, "copilot_parent_component_id", c->parent_id, c->st_parent, 160);
    if (q->pc) {                                 /* D5: its size and digest, never its contents */
        size_t l = strlen(b);
        snprintf(b + l, bn - l, "\"copilot_planner_context_bytes\":%" PRIu64 ",\"copilot_planner_context_sha256\":\"%s\",",
                 q->pc_len, q->pc_sha);
    }
}

/* the hook_frame record of one Copilot Studio request */
static void hk_cp_frame_record(uint64_t frame, const char *type, const char *answer, const char *rule, const char *reason,
                               const char *ref, const uint64_t *seqs, uint32_t n, const struct hk_cp_req *q,
                               const struct wh_cp *c, uint64_t lat_ns) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    static char x[8192];
    x[0] = '\0';
    hk_cp_req_fields(x, sizeof x, q);
    if (c) hk_cp_body_fields(x, sizeof x, c, q);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"hook_frame\",\"run\":\"%s\",\"hook\":\"copilot\",\"frame\":%" PRIu64 ",\"type\":\"%s\",%s"
               "\"calls\":%u,\"decisions\":[", g_run_id, frame, type, x, n);
    for (uint32_t i = 0; i < n; i++) fprintf(f, "%s%" PRIu64, i ? "," : "", seqs[i]);
    fprintf(f, "],\"answer\":\"%s\",\"rule\":\"%s\",", answer, rule);
    if (reason && reason[0]) {
        fputs("\"deny_reason\":\"", f);
        json_escape(f, reason);
        fprintf(f, "\",\"reference_id\":\"%s\",", ref);
    }
    fprintf(f, "\"enforced\":%s,\"latency_us\":%" PRIu64 ",\"timestamp_ns\":%lld}\n",
            g_dry ? "false" : "\"by_platform\"", lat_ns / 1000, (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
}

static bool hk_lower_eq(const char *a, const char *b) {
    for (; *a && *b; a++, b++)
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
    return !*a && !*b;
}

/* D2: the bearer token, by warden-secrets, then its claims against the
 * policy's line: 0, or -1 with why */
static int hk_cp_token(const struct policy *p, const char *tok, struct ws_bearer_ok *res, long long until_ms,
                       char *why, size_t wn) {
    if (!tok[0]) { snprintf(why, wn, "it has no bearer token"); return -1; }
    for (const char *c = tok; *c; c++)
        if (*c <= 0x20 || *c >= 0x7f) { snprintf(why, wn, "its bearer token is not a token"); return -1; }
    if (g_secrets.ctl < 0) { snprintf(why, wn, "warden-secrets is not running"); return -1; }
    uint32_t seq = ++g_bearer_seq;
    g_bearer_have = false;
    if (ws_bearer(&g_secrets, seq, tok, NULL) < 0) { snprintf(why, wn, "warden-secrets did not take the token"); return -1; }
    while (!(g_bearer_have && g_bearer_reply.seq == seq)) {
        long long left = until_ms - hk_now_ms();
        if (left <= 0) { snprintf(why, wn, "warden-secrets did not answer in time"); return -1; }
        struct pollfd pf = { .fd = g_secrets.ctl, .events = POLLIN };
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0 && errno != EINTR) { snprintf(why, wn, "cannot wait for warden-secrets"); return -1; }
        if (pr == 1 && secrets_service(p) < 0) { snprintf(why, wn, "warden-secrets has gone"); return -1; }
    }
    *res = g_bearer_reply;
    char *fs[] = { res->tid, res->app, res->ver, res->sub, res->oid, res->alg, res->kid, res->token_sha256, res->why };
    size_t fz[] = { sizeof res->tid, sizeof res->app, sizeof res->ver, sizeof res->sub, sizeof res->oid, sizeof res->alg,
                    sizeof res->kid, sizeof res->token_sha256, sizeof res->why };
    for (size_t i = 0; i < sizeof fs / sizeof fs[0]; i++) {
        fs[i][fz[i] - 1] = '\0';
        for (char *c = fs[i]; *c; c++) if (*c < 0x20 || *c > 0x7e || *c == '"' || *c == '\\') *c = '?';
    }
    if (!res->ok) { snprintf(why, wn, "its token: %s", res->why); return -1; }
    if (res->issuer > 1) { snprintf(why, wn, "its token: no issuer"); return -1; }
    if (strcmp(res->ver, res->issuer == 0 ? "2.0" : "1.0")) {
        snprintf(why, wn, "its token's version (ver %s) is not its issuer's", res->ver);
        return -1;
    }
    if (!hk_lower_eq(res->tid, p->v.hook_tenant)) {
        snprintf(why, wn, "its token is for another tenant (tid %s)", res->tid);
        return -1;
    }
    if (!hk_lower_eq(res->app, p->v.hook_app)) {
        snprintf(why, wn, "its token names another application (%s %s)", res->issuer == 0 ? "azp" : "appid", res->app);
        return -1;
    }
    return 0;
}

static bool hk_cp_ok(const struct wh_cp *c, uint64_t seq, size_t n) {
    return c->magic == WH_MAGIC && c->seq == seq && c->ok <= 1 && hk_str_ok(c->why, sizeof c->why) &&
           c->st_agent_id <= WH_S_BAD && c->st_agent_tenant <= WH_S_BAD && c->st_env <= WH_S_BAD &&
           c->st_agent_version <= WH_S_BAD && c->st_user_id <= WH_S_BAD && c->st_user_tenant <= WH_S_BAD &&
           c->st_trigger_id <= WH_S_BAD && c->st_trigger_schema <= WH_S_BAD && c->st_conv <= WH_S_BAD &&
           c->st_plan <= WH_S_BAD && c->st_step <= WH_S_BAD && c->st_parent <= WH_S_BAD && c->published <= WH_V_BAD &&
           c->pc_present <= 1 && c->pc_off <= n && c->pc_len <= n - c->pc_off && (c->pc_present || !c->pc_len) &&
           hk_str_ok(c->agent_id, sizeof c->agent_id) && hk_str_ok(c->agent_tenant, sizeof c->agent_tenant) &&
           hk_str_ok(c->env_id, sizeof c->env_id) && hk_str_ok(c->agent_version, sizeof c->agent_version) &&
           hk_str_ok(c->user_id, sizeof c->user_id) && hk_str_ok(c->user_tenant, sizeof c->user_tenant) &&
           hk_str_ok(c->trigger_id, sizeof c->trigger_id) && hk_str_ok(c->trigger_schema, sizeof c->trigger_schema) &&
           hk_str_ok(c->conv_id, sizeof c->conv_id) && hk_str_ok(c->plan_id, sizeof c->plan_id) &&
           hk_str_ok(c->step_id, sizeof c->step_id) && hk_str_ok(c->parent_id, sizeof c->parent_id) &&
           (!c->ok || hk_call_ok(&c->call));
}

/* the body to the helper, its report back: 0, or -1 (why) */
static int hk_cp_parse(const uint8_t *body, size_t n, char *why, size_t wn) {
    static uint64_t seq;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (g_hk_ctl < 0) {
            if (hk_helper_start() < 0) { snprintf(why, wn, "its parser could not be started"); return -1; }
            g_hk_restarts++;
        }
        struct wh_req q = { .magic = WH_MAGIC, .seq = ++seq, .len = n };
        if (hk_io(g_hk_ctl, &q, sizeof q, true, 3000) == 0 && hk_io(g_hk_ctl, (void *)body, n, true, 3000) == 0 &&
            hk_io(g_hk_ctl, &g_hk_cp, sizeof g_hk_cp, false, 3000) == 0 && hk_cp_ok(&g_hk_cp, q.seq, n))
            return 0;
        close(g_hk_ctl);
        g_hk_ctl = -1;
        log_line_start();
        fprintf(g_log, "[warden] warden-hooks failed on request %" PRIu64 "; starting it again\n", g_hk_frames + 1);
    }
    snprintf(why, wn, "its parser failed on it");
    return -1;
}

/* D4: is id in the comma-separated list? */
static bool hk_in_list(const char *list, const char *id) {
    size_t il = strlen(id);
    for (const char *q = list; *q;) {
        size_t m = strcspn(q, ",");
        if (m == il && !memcmp(q, id, il)) return true;
        q += m;
        if (*q) q++;
    }
    return false;
}

static char *hk_cp_request(const struct policy *p, uint32_t kind, const struct wh_cp_meta *meta, const char *tok,
                           const uint8_t *body, size_t n, struct timespec *t0, long long deadline_ms) {
    uint64_t frame = ++g_hk_frames;
    char ref[64], why[600], reason[700];
    struct timespec t1;
    snprintf(ref, sizeof ref, "varek:%s:f%" PRIu64, g_run_id, frame);
    struct hk_cp_req q = { .meta = meta };
    static struct ws_bearer_ok tk;
    memset(&tk, 0, sizeof tk);
    /* D2: the token first: a request that fails it is not read, and gets 401.
     * It has its own 3 s, whatever the deadline: a request past it is then
     * recorded as hook_deadline only if its token is good */
    if (hk_cp_token(p, tok, &tk, hk_now_ms() + 3000, why, sizeof why) < 0) {
        g_hk_unauthorized++;
        snprintf(reason, sizeof reason, "VAREK refused the request: %s", why);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_cp_frame_record(frame, kind == WH_F_CP_VALIDATE ? "validate" : "tool_call", "unauthorized", "hook_token",
                           reason, ref, NULL, 0, &q, NULL, ns_between(t0, &t1));
        return hk_cp_error(401, "Unauthorized", reason, ref);
    }
    q.tok = &tk;
    if (kind == WH_F_CP_VALIDATE) {              /* D1: the token is good and the Warden is deciding */
        g_hk_validates++;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_cp_frame_record(frame, "validate", "ok", "hook_validate", NULL, ref, NULL, 0, &q, NULL, ns_between(t0, &t1));
        return hk_cp_out(200, "{\"isSuccessful\":true,\"status\":\"OK\"}");
    }
    if (deadline_ms > 0 && hk_real_ms() > deadline_ms) {       /* D7: the front has answered at its deadline */
        const char *r = "VAREK could not decide in time";
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_cp_frame_record(frame, "tool_call", g_dry ? "allow" : "block", "hook_deadline", r, ref, NULL, 0, &q, NULL,
                           ns_between(t0, &t1));
        return hk_cp_block(6, r, ref);
    }
    if (n > WH_CP_BODY_MAX) {                    /* D5: refused unread */
        const char *r = "VAREK refused the request: it is over 1 MiB";
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_cp_frame_record(frame, "tool_call", g_dry ? "allow" : "block", "hook_size", r, ref, NULL, 0, &q, NULL,
                           ns_between(t0, &t1));
        return hk_cp_block(4, r, ref);
    }
    memset(&g_hk_cp, 0, sizeof g_hk_cp);
    if (hk_cp_parse(body, n, why, sizeof why) < 0 || !g_hk_cp.ok) {
        if (g_hk_cp.magic == WH_MAGIC && !g_hk_cp.ok) snprintf(why, sizeof why, "%s", g_hk_cp.why);
        snprintf(reason, sizeof reason, "VAREK could not read the request: %s", why);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_cp_frame_record(frame, "unreadable", g_dry ? "allow" : "block", "hook_unreadable", reason, ref, NULL, 0, &q,
                           NULL, ns_between(t0, &t1));
        return hk_cp_block(4, reason, ref);
    }
    const struct wh_cp *c = &g_hk_cp;
    if (c->pc_present) {                         /* D5 */
        unsigned char d[VFIPS_SHA256_LEN];
        q.pc = true;
        q.pc_len = c->pc_len;
        if (vfips_sha256(body + c->pc_off, c->pc_len, d) == 0) vfips_bin2hex(q.pc_sha, sizeof q.pc_sha, d, sizeof d);
    }
    /* D4: the agent's tenant, environment and agent, before any rule */
    const char *pre = NULL, *pre_why = NULL;
    if (c->st_agent_tenant != WH_S_OK || !hk_lower_eq(c->agent_tenant, p->v.hook_tenant)) {
        pre = "hook_tenant";
        pre_why = "its agent is not in the tenant this policy is for";
    } else if (p->v.hook_envs[0] && (c->st_env != WH_S_OK || !hk_in_list(p->v.hook_envs, c->env_id))) {
        pre = "hook_scope";
        pre_why = "its agent's environment is not one this policy decides (environments=)";
    } else if (p->v.hook_agents[0] && (c->st_agent_id != WH_S_OK || !hk_in_list(p->v.hook_agents, c->agent_id))) {
        pre = "hook_scope";
        pre_why = "its agent is not one this policy decides (agents=)";
    }
    /* D3: its type's address */
    char curl[128] = "", cwhy[200] = "";
    const struct wh_call *k = &c->call;
    if (k->st_tool_type != WH_S_OK) snprintf(cwhy, sizeof cwhy, "%s", k->st_tool_type == WH_S_ABSENT ?
                                             "its toolDefinition has no type" : "its toolDefinition's type is not one VAREK can read");
    else if (vdp_copilot_tool_url(k->tool_type, curl, sizeof curl) < 0) {
        bool cut = false;
        snprintf(cwhy, sizeof cwhy, "its type %s maps to no address", px_json_str(k->tool_type, 60, &cut));
        curl[0] = '\0';
    }
    static struct hk_res res;
    memset(&res, 0, sizeof res);
    res.a = calloc(1, sizeof *res.a);
    if (!res.a) return hk_cp_block(1, "VAREK could not decide the request (out of memory)", ref);
    hk_decide_call(p, k, curl[0] ? curl : NULL, curl[0] ? NULL : cwhy, pre, pre_why, &res);
    struct action *a = res.a;
    a->extra[0] = '\0';
    size_t el = strlen(a->extra);
    snprintf(a->extra, sizeof a->extra, "\"hook\":\"copilot\",\"hook_frame\":%" PRIu64 ",", frame);
    hk_cp_req_fields(a->extra, sizeof a->extra, &q);
    hk_cp_body_fields(a->extra, sizeof a->extra, c, &q);
    el = strlen(a->extra);
    bool cut = false;
    if (res.d_final != DEC_ALLOW)
        snprintf(a->extra + el, sizeof a->extra - el, "\"hook_why\":\"%s\",", px_json_str(res.why, 400, &cut));
    if (a->args_hashed) {                        /* as v1.55's records (record-args=hash) */
        size_t rl = strlen(a->resolved), bl = rl;
        int hc = 0;
        for (size_t i = 0; i < rl; i++)
            if (a->resolved[i] == '#' && ++hc == 3) { bl = i; break; }
        unsigned char ad[VFIPS_SHA256_LEN];
        char ah[65] = "";
        if (bl < rl && vfips_sha256(a->resolved + bl + 1, rl - bl - 1, ad) == 0) vfips_bin2hex(ah, sizeof ah, ad, sizeof ad);
        a->resolved[bl] = '\0';
        el = strlen(a->extra);
        snprintf(a->extra + el, sizeof a->extra - el, "\"args_hashed\":true,\"args_sha256\":\"%s\",", ah);
    }
    if (g_dry && res.d_final != DEC_ALLOW) a->dry = true;
    g_defer_unheld = "Copilot Studio can't wait for a deferral";
    g_unheld = "Copilot Studio can't hold a call; its grant is proposed";
    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t seq = g_records;
    bool allow = res.d_final == DEC_ALLOW;
    if (!allow) snprintf(ref, sizeof ref, "varek:%s:%" PRIu64, g_run_id, g_records);
    emit_pathology(g_report_seq++, 0, a, res.d_raw, res.d_final, res.rule, ns_between(t0, &t1), allow ? 0 : EACCES);
    g_defer_unheld = NULL;
    g_unheld = NULL;
    char *ans;
    if (allow) {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_cp_frame_record(frame, "tool_call", "allow", "hook_allowed", NULL, ref, &seq, 1, &q, c, ns_between(t0, &t1));
        ans = hk_cp_out(200, "{\"blockAction\":false}");
    } else {
        /* D6: the tool's name, as the maker and the user see it, else its id */
        snprintf(reason, sizeof reason, "VAREK refused %.200s: %s",
                 k->st_toolset == WH_S_OK && k->toolset_name[0] ? k->toolset_name
                 : k->st_name == WH_S_OK ? k->tool_name : "a tool call", res.why);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        hk_cp_frame_record(frame, "tool_call", g_dry ? "allow" : "block", res.rule, reason, ref, &seq, 1, &q, c,
                           ns_between(t0, &t1));
        ans = hk_cp_block(res.code ? res.code : 1, reason, ref);
    }
    free(res.a);
    return ans;
}

/* ---- the front's socket ---- */

static const char *g_hk_listen_why;           /* why hk_listen_open refused, beyond errno */

/* The socket's directory must be the Warden's user's or root's and writable
 * by no one else, so no other user can put a file at the path between the
 * check and the bind. A stale socket there is replaced, by name in the
 * directory opened and checked; any other file is left alone. */
static int hk_listen_open(const char *path) {
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    g_hk_listen_why = NULL;
    if (strlen(path) >= sizeof sa.sun_path) { errno = ENAMETOOLONG; return -1; }
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    char dir[sizeof sa.sun_path];
    const char *sl = strrchr(path, '/'), *base = sl ? sl + 1 : path;
    if (!sl) snprintf(dir, sizeof dir, ".");
    else if (sl == path) snprintf(dir, sizeof dir, "/");
    else snprintf(dir, sizeof dir, "%.*s", (int)(sl - path), path);
    if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) { errno = EINVAL; return -1; }
    int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (d < 0) return -1;
    struct stat ds;
    if (fstat(d, &ds) < 0) { int e = errno; close(d); errno = e; return -1; }
    if ((ds.st_uid != 0 && ds.st_uid != geteuid()) || (ds.st_mode & 022)) {
        close(d);
        g_hk_listen_why = "its directory must belong to the Warden's user or root and be writable by no one else";
        errno = EPERM;
        return -1;
    }
    struct stat fs;
    if (fstatat(d, base, &fs, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(fs.st_mode)) {             /* only a stale socket is replaced */
            close(d);
            g_hk_listen_why = "there is a file there that is not a socket";
            errno = EEXIST;
            return -1;
        }
        if (unlinkat(d, base, 0) < 0 && errno != ENOENT) { int e = errno; close(d); errno = e; return -1; }
    }
    close(d);
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    mode_t old = umask(0111);                    /* who may connect is decided by SO_PEERCRED */
    int br = bind(s, (struct sockaddr *)&sa, sizeof sa);
    umask(old);
    if (br < 0 || listen(s, 64) < 0) { int e = errno; close(s); errno = e; return -1; }
    return s;
}

/* ---- v1.57 step 2: ChatGPT's calls (warden_chatgpt.inc.c) ---- */

/* D3: the bearer token, by warden-secrets, for the request's route (its aud
 * or resource; v1.58 step 2: for a gemini line's audience=, its aud alone),
 * from the policy's issuer; then clients=. 0 (c filled), -1
 * with why (the token fails: 401), or -2 with why (it could not be checked:
 * 503) */
static int hk_gpt_token(const struct policy *p, const char *tok, const char *route, struct gpt_claims *c,
                        long long until_ms, char *why, size_t wn) {
    memset(c, 0, sizeof *c);
    if (!tok[0]) { snprintf(why, wn, "it has no bearer token"); return -1; }
    for (const char *x = tok; *x; x++)
        if (*x <= 0x20 || *x >= 0x7f) { snprintf(why, wn, "its bearer token is not a token"); return -1; }
    if (g_secrets.ctl < 0) { snprintf(why, wn, "warden-secrets is not running"); return -2; }
    uint32_t seq = ++g_bearer_seq;
    g_bearer_have = false;
    if (ws_bearer(&g_secrets, seq, tok, g_hk_gem && p->v.hook_aud[0] ? p->v.hook_aud : route) < 0) { snprintf(why, wn, "warden-secrets did not take the token"); return -2; }
    while (!(g_bearer_have && g_bearer_reply.seq == seq)) {
        long long left = until_ms - hk_now_ms();
        if (left <= 0) { snprintf(why, wn, "warden-secrets did not answer in time"); return -2; }
        struct pollfd pf = { .fd = g_secrets.ctl, .events = POLLIN };
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0 && errno != EINTR) { snprintf(why, wn, "cannot wait for warden-secrets"); return -2; }
        if (pr == 1 && secrets_service(p) < 0) { snprintf(why, wn, "warden-secrets has gone"); return -2; }
    }
    static struct ws_bearer_ok res;
    res = g_bearer_reply;
    char *fs[] = { res.iss, res.sub, res.email, res.client, res.jti, res.token_sha256, res.why };
    size_t fz[] = { sizeof res.iss, sizeof res.sub, sizeof res.email, sizeof res.client, sizeof res.jti,
                    sizeof res.token_sha256, sizeof res.why };
    for (size_t i = 0; i < sizeof fs / sizeof fs[0]; i++) {
        fs[i][fz[i] - 1] = '\0';
        for (char *x = fs[i]; *x; x++) if (*x < 0x20 || *x > 0x7e) *x = '?';
    }
    if (!res.ok) { snprintf(why, wn, "its token: %s", res.why); return -1; }
    if (res.issuer != 0 || strcmp(res.iss, p->v.hook_issuer)) { snprintf(why, wn, "its token: not the policy's issuer"); return -1; }
    if (!res.sub[0]) { snprintf(why, wn, "its token has no subject (sub)"); return -1; }
    if (p->v.hook_clients[0]) {
        if (!res.client[0]) {
            snprintf(why, wn, "its token names no client (%s), and the policy names its clients",
                     g_hk_gem ? "azp, client_id, cid or appid" : "azp or client_id");
            return -1;
        }
        bool in = false;
        size_t cl = strlen(res.client);
        for (const char *s = p->v.hook_clients; *s && !in;) {
            const char *e = strchr(s, ',');
            size_t n = e ? (size_t)(e - s) : strlen(s);
            in = n == cl && !memcmp(s, res.client, n);
            s += n + (e ? 1 : 0);
        }
        if (!in) { snprintf(why, wn, "its token's client (%.255s) is not one of the policy's clients=", res.client); return -1; }
    }
    c->ok = true;
    memcpy(c->iss, res.iss, sizeof c->iss);
    memcpy(c->sub, res.sub, sizeof c->sub);
    memcpy(c->email, res.email, sizeof c->email);
    memcpy(c->client, res.client, sizeof c->client);
    memcpy(c->jti, res.jti, sizeof c->jti);
    memcpy(c->token_sha256, res.token_sha256, sizeof c->token_sha256);
    c->exp = res.exp;
    return 0;
}

/* The front's answer, and with it (fd >= 0) one end of the connection */
static void hk_gpt_answer(int c, int status, const char *json, int fd) {
    char *ans = hk_cp_out(status, json);
    if (!ans) return;
    uint32_t l = (uint32_t)strlen(ans);
    uint8_t hdr[4] = { (uint8_t)l, (uint8_t)(l >> 8), (uint8_t)(l >> 16), (uint8_t)(l >> 24) };
    if (fd >= 0) {
        struct iovec iv = { hdr, sizeof hdr };
        union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr al; } cb;
        memset(&cb, 0, sizeof cb);
        struct msghdr mh = { .msg_iov = &iv, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b };
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &fd, sizeof fd);
        ssize_t r;
        do { r = sendmsg(c, &mh, MSG_NOSIGNAL); } while (r < 0 && errno == EINTR);
        if (r == (ssize_t)sizeof hdr) (void)hk_io(c, ans, l, true, 2000);
    } else {
        (void)(hk_io(c, hdr, 4, true, 2000) == 0 && hk_io(c, ans, l, true, 2000) == 0);
    }
    free(ans);
}

/* One ChatGPT request from the front (WH_F_GPT): its token checked for its
 * route, then a connection to the proxy handed on for the front to write
 * the request to; or the answer that says why not. Every request is one
 * chatgpt_request record. */
static void hk_gpt_request(const struct policy *p, int c, const struct wh_front_req *q, const struct timespec *t0) {
    static struct wh_gpt_meta meta;
    static char tok[WH_CP_TOKEN_MAX + 1], route[WH_GPT_ROUTE_MAX], ru[WH_GPT_ROUTE_MAX];
    if (q->body_len < sizeof meta || q->body_len > sizeof meta + WH_CP_TOKEN_MAX + WH_GPT_ROUTE_MAX ||
        hk_io(c, &meta, sizeof meta, false, 2000) < 0 || meta.token_len > WH_CP_TOKEN_MAX || meta.route_len == 0 ||
        meta.route_len >= WH_GPT_ROUTE_MAX || q->body_len != sizeof meta + (uint64_t)meta.token_len + meta.route_len ||
        hk_io(c, tok, meta.token_len, false, 2000) < 0 || hk_io(c, route, meta.route_len, false, 2000) < 0) {
        OPENSSL_cleanse(tok, sizeof tok);
        return;                                  /* not a request: no answer */
    }
    tok[meta.token_len] = '\0';
    route[meta.route_len] = '\0';
    if (memchr(tok, '\0', meta.token_len)) tok[0] = '\0';           /* a NUL: no token */
    meta.session_id[sizeof meta.session_id - 1] = '\0';
    for (char *x = meta.session_id; *x; x++) if (*x < 0x21 || *x > 0x7e) *x = '?';
    bool route_ok = !memchr(route, '\0', meta.route_len);
    for (char *x = route; *x; x++) if (*x < 0x21 || *x > 0x7e) { *x = '?'; route_ok = false; }
    uint64_t n = ++g_gpt_reqs;
    struct timespec t1;
    char why[600] = "", j[1200], rn[32], rt[32], ru_[32];              /* v1.58 step 2: the platform's rules */
    snprintf(rn, sizeof rn, "%s_route", HK_PLAT);
    snprintf(rt, sizeof rt, "%s_token", HK_PLAT);
    snprintf(ru_, sizeof ru_, "%s_unavailable", HK_PLAT);
    int gw = -1;
    for (size_t g = 0; route_ok && g < p->v.ngw && gw < 0; g++)
        if (vdp_hook_route(&p->v, g, ru, sizeof ru) == 0 && !strcmp(ru, route)) gw = (int)g;
    if (gw < 0) {
        OPENSSL_cleanse(tok, sizeof tok);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        gpt_request_record(n, "not_found", rn, route, -1, 0, NULL, meta.session_id,
                           "no gateway of the policy has this route", ns_between(t0, &t1));
        snprintf(j, sizeof j, "{\"error\":\"not_found\",\"why\":\"no gateway of the policy has this route\","
                 "\"%s_request\":%" PRIu64 "}", HK_PLAT, n);
        hk_gpt_answer(c, 404, j, -1);
        return;
    }
    /* D8: the token is checked within the front's deadline, 3 s at most */
    long long until = hk_now_ms() + 3000;
    if (q->deadline_ms) {
        struct timespec rt;
        clock_gettime(CLOCK_REALTIME, &rt);
        long long left = (long long)q->deadline_ms - ((long long)rt.tv_sec * 1000LL + rt.tv_nsec / 1000000LL);
        if (hk_now_ms() + left < until) until = hk_now_ms() + left;
    }
    static struct gpt_claims cl;
    int tr = hk_gpt_token(p, tok, route, &cl, until, why, sizeof why);
    OPENSSL_cleanse(tok, sizeof tok);
    bool cut = false;
    if (tr < 0) {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        gpt_request_record(n, tr == -1 ? "unauthorized" : "refused", tr == -1 ? rt : ru_,
                           route, gw, 0, NULL, meta.session_id, why, ns_between(t0, &t1));
        snprintf(j, sizeof j, "{\"error\":\"%s\",\"why\":\"%s\",\"%s_request\":%" PRIu64 "}",
                 tr == -1 ? "invalid_token" : "unavailable", px_json_str(why, 900, &cut), HK_PLAT, n);
        hk_gpt_answer(c, tr == -1 ? 401 : 503, j, -1);
        return;
    }
    /* D2: a connection to the proxy, announced as this call's */
    const char *fail = NULL;
    struct gpt_conn *gc = g_proxy.ctl >= 0 ? gpt_new(hk_now_ms()) : NULL;
    int s = -1;
    uint64_t id = 0;
    if (g_proxy.ctl < 0) fail = "warden-proxy is not running";
    else if (!gc) fail = g_hk_gem ? "too many Gemini calls are in flight (256)" : "too many ChatGPT calls are in flight (256)";
    else {
        struct sockaddr_in me = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t ml = sizeof me;
        s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s < 0 || bind(s, (struct sockaddr *)&me, sizeof me) < 0 || getsockname(s, (struct sockaddr *)&me, &ml) < 0)
            fail = "cannot make a connection to warden-proxy";
        else {
            id = ++g_proxy_conns;
            if (wp_announce_hook(&g_proxy, id, ntohs(me.sin_port), g_hk_gem ? "gemini:80" : "chatgpt:80",
                                 p->v.hook_user_header, p->v.hook_user_header[0] ? cl.sub : "", g_hk_gem) < 0)
                fail = "warden-proxy did not take the connection";
            else {
                gc->used = true;
                gc->id = id;
                gc->req = n;
                gc->gw = gw;
                gc->at = hk_now_ms();
                memcpy(gc->sub, cl.sub, sizeof gc->sub);
                px_handed_off(id, 80, 0);
                struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons((uint16_t)g_proxy.port),
                                          .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
                if (connect(s, (struct sockaddr *)&to, sizeof to) < 0) {
                    px_handoff_drop(id);
                    gc->used = false;
                    fail = "cannot connect to warden-proxy";
                }
            }
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (fail) {
        if (s >= 0) close(s);
        gpt_request_record(n, "refused", ru_, route, gw, 0, &cl, meta.session_id, fail, ns_between(t0, &t1));
        snprintf(j, sizeof j, "{\"error\":\"unavailable\",\"why\":\"%s\",\"%s_request\":%" PRIu64 "}", fail, HK_PLAT, n);
        hk_gpt_answer(c, 503, j, -1);
        return;
    }
    gpt_request_record(n, "forwarded", g_hk_gem ? "gemini_forwarded" : "chatgpt_forwarded", route, gw, id, &cl, meta.session_id, NULL, ns_between(t0, &t1));
    snprintf(j, sizeof j, "{\"proxy_conn\":%" PRIu64 ",\"%s_request\":%" PRIu64 ",\"host\":\"%s\",\"path\":\"%s\"}",
             id, HK_PLAT, n, p->v.gw_host[gw], gpt_gw_path(p, gw));
    hk_gpt_answer(c, 200, j, s);
    close(s);
}

#include "warden_agentgw.inc.c"      /* v1.60 step 1: what Google's Agent Gateway asks about */
static uint64_t agw_requests(void) { return g_agw_reqs; }

static void hk_serve_one(const struct policy *p) {
    int c = accept4(g_hk_listen, NULL, NULL, SOCK_CLOEXEC);
    if (c < 0) return;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    struct ucred cr;
    socklen_t cl = sizeof cr;
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl) < 0 ||
        (cr.uid != geteuid() && (g_hk_front_uid < 0 || (long long)cr.uid != g_hk_front_uid))) {
        close(c);                                /* not the front: no answer */
        return;
    }
    struct wh_front_req q;
    char *ans = NULL;
    uint8_t *body = NULL;
    if (hk_io(c, &q, sizeof q, false, 2000) < 0 || q.magic != WH_MAGIC) { close(c); return; }
    /* v1.57 step 2: ChatGPT's requests, to a Warden whose policy is ChatGPT's, only (v1.58 step 2: so Gemini's) */
    if (g_hk_gpt ? q.flags != (g_hk_gem ? WH_F_GEMINI : WH_F_GPT) : q.flags == WH_F_GPT || q.flags == WH_F_GEMINI) {
        close(c);
        return;
    }
    if (g_hk_gpt) {
        hk_gpt_request(p, c, &q, &t0);
        close(c);
        return;
    }
    /* v1.60 step 1: Agent Gateway's, to a Warden whose policy is its, only */
    if (g_hk_agw != (q.flags == WH_F_AGW)) { close(c); return; }
    if (g_hk_agw) {
        ans = agw_serve(p, c, &q, &t0);
        goto answer;
    }
    /* v1.56 step 2: Copilot Studio's requests (flags), to a Warden whose
     * policy is Copilot Studio's; anything else is not answered */
    if ((q.flags != 0) != g_hk_copilot || q.flags > WH_F_CP_ANALYZE) { close(c); return; }
    if (q.flags) {
        static struct wh_cp_meta meta;
        static char tok[WH_CP_TOKEN_MAX + 1];
        if (q.body_len < sizeof meta || q.body_len > sizeof meta + WH_CP_TOKEN_MAX + (uint64_t)WH_BODY_MAX ||
            hk_io(c, &meta, sizeof meta, false, 2000) < 0 || meta.token_len > WH_CP_TOKEN_MAX ||
            meta.token_len > q.body_len - sizeof meta || hk_io(c, tok, meta.token_len, false, 2000) < 0) {
            close(c);
            return;
        }
        tok[meta.token_len] = '\0';
        meta.correlation_id[sizeof meta.correlation_id - 1] = meta.api_version[sizeof meta.api_version - 1] = '\0';
        for (char *x = meta.correlation_id; *x; x++) if (*x < 0x20 || *x > 0x7e) *x = '?';
        for (char *x = meta.api_version; *x; x++) if (*x < 0x20 || *x > 0x7e) *x = '?';
        if (memchr(tok, '\0', meta.token_len)) tok[0] = '\0';           /* a NUL: no token */
        size_t bl = (size_t)(q.body_len - sizeof meta - meta.token_len);
        body = malloc(bl ? bl : 1);
        if (!body || hk_io(c, body, bl, false, 5000) < 0) {
            free(body);
            OPENSSL_cleanse(tok, sizeof tok);
            close(c);
            return;
        }
        ans = hk_cp_request(p, q.flags, &meta, tok, body, bl, &t0, (long long)q.deadline_ms);
        OPENSSL_cleanse(tok, sizeof tok);
        free(body);
        body = NULL;
        goto answer;
    }
    if (q.body_len > WH_BODY_MAX) {
        uint64_t frame = ++g_hk_frames;
        char ref[64];
        snprintf(ref, sizeof ref, "varek:%s:f%" PRIu64, g_run_id, frame);
        const char *reason = "VAREK refused the request: it is over 64 MiB";
        struct timespec t1;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        memset(&g_hk_f, 0, sizeof g_hk_f);
        hk_frame_record(frame, "unreadable", g_dry, "hook_size", reason, ref, NULL, 0, ns_between(&t0, &t1));
        ans = hk_answer(g_dry, reason, ref);
    } else {
        body = malloc(q.body_len ? q.body_len : 1);
        if (!body || hk_io(c, body, q.body_len, false, 5000) < 0) { free(body); close(c); return; }
        ans = hk_frame(p, body, q.body_len, &t0, (long long)q.deadline_ms);
        free(body);
    }
answer:
    if (ans) {
        uint32_t l = (uint32_t)strlen(ans);
        uint8_t hdr[4] = { (uint8_t)l, (uint8_t)(l >> 8), (uint8_t)(l >> 16), (uint8_t)(l >> 24) };
        (void)(hk_io(c, hdr, 4, true, 2000) == 0 && hk_io(c, ans, l, true, 2000) == 0);
        free(ans);
    }
    close(c);
}

/* D9: a new segment at each UTC day */
static void hk_day_check(void) {
    if (!g_hk_streams) return;
    time_t t = time(NULL);
    int day = (int)(t / 86400);
    if (g_hk_day < 0) { g_hk_day = day; return; }
    if (day != g_hk_day) {
        g_hk_day = day;
        g_rotate_due = true;
        emit_checkpoint();                       /* the segment's first record, then this checkpoint */
    }
}

/* the front's socket and the parser, before the stream begins: a Warden
 * that cannot decide frames writes no run_start */
static int hk_open(void) {
    g_hk_listen = hk_listen_open(g_hk_sock_path);
    if (g_hk_listen < 0) {
        fprintf(stderr, "[warden] --decide-hooks %s: %s; refusing to start\n", g_hk_sock_path,
                g_hk_listen_why ? g_hk_listen_why : strerror(errno));
        return -1;
    }
    if (hk_helper_start() < 0) {
        fprintf(stderr, "[warden] cannot start warden-hooks (%s); refusing to start\n", strerror(errno));
        close(g_hk_listen);
        unlink(g_hk_sock_path);
        return -1;
    }
    return 0;
}

/* --decide-hooks: from after the approvals' socket opens to the end */
static int hk_main(const struct policy *p) {
    struct sigaction sa = { .sa_handler = on_term };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    sg_start();
    g_hk_count_at = hk_now_ms();
    hk_day_check();
    log_line_start();
    if (vdp_hook_forwards(&p->v))                /* v1.57 step 2 */
        fprintf(g_log, "[warden] deciding and forwarding %s's calls to %zu MCP server(s), users from %s, on %s%s\n",
                HK_WHO, p->v.ngw, p->v.hook_issuer, g_hk_sock_path,
                g_dry ? " (DRY RUN: every authenticated call forwarded, would-be verdicts recorded)" : "");
    else if (p->v.hook_agw)                      /* v1.60 step 1 */
        fprintf(g_log, "[warden] deciding the calls of Agent Gateway %s to %zu MCP server(s), on %s%s\n",
                p->v.hook_gateway, p->v.ngw, g_hk_sock_path,
                g_dry ? " (DRY RUN: every request let on, would-be verdicts recorded)" : "");
    else if (p->v.hook_copilot)                  /* v1.56 step 2 */
        fprintf(g_log, "[warden] deciding Copilot Studio's tool calls for tenant %s, application %s, on %s%s\n",
                p->v.hook_tenant, p->v.hook_app, g_hk_sock_path,
                g_dry ? " (DRY RUN: every call allowed, would-be verdicts recorded)" : "");
    else
        fprintf(g_log, "[warden] deciding Claude Enterprise's hook frames for organization %s on %s%s\n",
                p->v.hook_tenant, g_hk_sock_path, g_dry ? " (DRY RUN: every frame allowed, would-be verdicts recorded)" : "");
    fflush(g_log);
    int hrc = 0;                                 /* v1.57 step 2: a helper that failed stops it, not 0 */
    while (!g_stop && !g_log_broken) {
        sg_drain(0);
        int to = maybe_checkpoint();
        int gto = grant_timeout_ms();
        if (gto >= 0 && (to < 0 || gto < to)) to = gto;
        if (to < 0 || to > 1000) to = 1000;                     /* the minute's count and the day */
        /* v1.57 step 2: a ChatGPT policy's proxy (its reports, and the
         * dials and lookups of its connections), resolver and secrets */
        struct pollfd pf[9 + PX_MAX_DIAL] = {
            { .fd = g_hk_listen, .events = POLLIN },
            { .fd = g_apv_listen, .events = POLLIN },
            { .fd = g_ctl_listen, .events = POLLIN },
            { .fd = g_nt_ctl, .events = POLLIN },
            { .fd = sg_fd(), .events = POLLIN },
            { .fd = g_hk_gpt ? g_proxy.ctl : -1, .events = POLLIN },
            { .fd = g_hk_gpt && g_names_on ? wr_async_fd(&g_names) : -1, .events = POLLIN },
            { .fd = g_hk_gpt || g_hk_agw ? g_secrets.ctl : -1, .events = POLLIN },
            { .fd = -1 },
        };
        int npx = g_hk_gpt ? px_poll_fill(&pf[8]) : 0;
        if (g_hk_gpt) {
            if (g_names_on) {
                wr_retire_due(&g_names, wr_now_ms(), emit_retired, NULL);
                wr_async_schedule(&g_names, wr_now_ms());
                int dto = wr_next_due_ms(&g_names, wr_now_ms());
                if (dto >= 0 && dto < to) to = dto;
            }
            int xto = px_timeout_ms();
            if (xto >= 0 && xto < to) to = xto;
            int cto = credfile_timeout_ms();
            if (cto >= 0 && cto < to) to = cto;
        }
        int pr = poll(pf, (nfds_t)(8 + npx), to);
        if (pr < 0 && errno != EINTR) break;
        grant_expire();
        hk_prompts_record(false);
        hk_day_check();
        if (g_hk_gpt && pr >= 0) credfile_check(p);              /* v1.43 (D4): a file store's token rotated */
        if (pr <= 0) continue;
        /* v1.60 step 1: an answer that came late, or the helper gone: calls are
         * decided all the same, their agent not verified (D9) */
        if (g_hk_agw && g_secrets.ctl >= 0 && (pf[7].revents & (POLLIN | POLLHUP | POLLERR)) && secrets_service(p) < 0) {
            log_line_start();
            fprintf(g_log, "[warden] warden-secrets has gone: Agent Gateway's signed header can no longer be checked, and "
                    "no record names an agent\n");
            ws_stop(&g_secrets);
        }
        if (g_hk_gpt) {
            px_service(p, &pf[8], npx);
            if (g_secrets.ctl >= 0 && (pf[7].revents & (POLLIN | POLLHUP | POLLERR)) && secrets_service(p) < 0) {
                log_line_start();
                fprintf(g_log, "[warden] warden-secrets has gone: %s's tokens can no longer be checked\n", HK_WHO);
                ws_stop(&g_secrets);
            }
            if (g_proxy.ctl >= 0 && (pf[5].revents & (POLLIN | POLLHUP | POLLERR)) && proxy_service(p) < 0) {
                fprintf(stderr, "[warden] the egress proxy exited or sent a malformed report; stopping\n");
                hrc = 1;
                break;
            }
            if (g_names_on && (pf[6].revents & (POLLIN | POLLHUP | POLLERR))) {
                wr_async_collect(&g_names, wr_now_ms(), emit_resolution, NULL);
                if (!wr_async_alive(&g_names)) {
                    fprintf(stderr, "[warden] the resolver helper exited; the MCP servers' names can no longer be "
                            "refreshed, stopping\n");
                    hrc = 1;
                    break;
                }
            }
        }
        if (pf[1].revents & POLLIN) apv_service();
        if (pf[2].revents & POLLIN) ctl_service(-1);
        if (g_nt_ctl >= 0 && (pf[3].revents & (POLLIN | POLLHUP | POLLERR))) notify_service();
        if (pf[0].revents & POLLIN) hk_serve_one(p);
    }
    hk_prompts_record(true);
    close(g_hk_listen);
    unlink(g_hk_sock_path);
    if (g_hk_ctl >= 0) close(g_hk_ctl);
    emit_run_end(hrc);
    return hrc;
}
