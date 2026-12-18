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
    if (!p->v.hook_line) no = "has no `hook claude tenant=` line: --decide-hooks decides a policy written for the hook";
    else if (p->v.nlabels) { no = "declares labels, which are a run's and the hook has no run"; line = p->v.labels[0].line; }
    else if (p->v.proxy || p->v.ngw) no = "names the egress proxy or a gateway, which the hook does not use";
    else if (p->v.ncreds) { no = "names a credential, which the hook can't attach to a call"; line = p->v.creds[0].line; }
    else if (p->v.nsubjects) no = "names confined subjects or MCP servers, which are a run's";
    else if (p->v.require_plan || p->v.op_line) no = "holds the run to a plan, and the hook has no run";
    for (size_t i = 0; !no && i < p->v.n; i++) {
        const vdp_rule_t *r = &p->v.rules[i];
        line = r->line;
        if (r->kind != VDP_KIND_MCP) no = "has a rule but an mcp rule, which no frame carries";
        for (int k = 0; !no && r->args && k < r->args->n; k++)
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
    fprintf(f, "\"mode\":\"hooks\",\"platform\":\"claude-enterprise\",\"tenant\":\"%s\","
               "\"hooks_helper_sha256\":\"%s\",\"hooks_argument_pointers\":%zu,%s",
            p->v.hook_tenant, g_hk_bin_sha, g_argp_nsent, g_dry ? "\"dry_run\":true," : "");
}

static void hk_run_end(char *b, size_t n) {
    int l = snprintf(b, n, "\"mode\":\"hooks\",\"frames\":%" PRIu64 ",\"helper_restarts\":%" PRIu64 ",",
                     g_hk_frames, g_hk_restarts);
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
    in.magic = WH_MAGIC;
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
};

static void hk_decide_call(const struct policy *p, const struct wh_call *k, bool tenant_ok, struct hk_res *r) {
    struct action *a = r->a;
    a->kind = ACT_NET_MCP;
    a->policy_line = -1;
    a->rule_index = -1;
    a->subject = 0;
    r->gi = -1;
    r->capped = false;
    char raw[600] = "", url[VDP_STR_MAX + 1] = "", uwhy[120] = "";
    int ur = tenant_ok && k->ok ? hk_url(k, raw, sizeof raw, uwhy, sizeof uwhy) : -1;
    /* the canonical URL a rule's is compared with (scheme://host:port/path) */
    const char *cw = ur == 0 ? vdp_mcp_url(raw, false, url, sizeof url) : NULL;
    if (ur == 0 && cw) {
        snprintf(uwhy, sizeof uwhy, "its address %s is not one a rule can name (%s)", raw, cw);
        ur = -1;
        url[0] = '\0';
    }
    snprintf(a->target, sizeof a->target, "%s#tools/call#%s", url[0] ? url : raw[0] ? raw : "-", k->tool_name);
    for (char *c = a->target; *c; c++) if ((unsigned char)*c < 0x20 || (unsigned char)*c > 0x7e) *c = '?';
    if (!tenant_ok) {
        r->d_raw = r->d_final = DEC_DENY;
        r->rule = "hook_tenant";
        snprintf(r->why, sizeof r->why, "the frame is not from the organization this policy is for");
        return;
    }
    if (!k->ok) {
        r->d_raw = DEC_UNKNOWN;
        r->d_final = DEC_DENY;
        r->rule = "hook_unreadable";
        snprintf(r->why, sizeof r->why, "%s", k->why);
        return;
    }
    if (ur < 0 || vdp_mcp_object(url, "tools/call", k->tool_name, a->resolved, sizeof a->resolved) < 0) {
        a->resolved[0] = '\0';
        r->d_raw = DEC_UNKNOWN;
        r->d_final = DEC_DENY;
        r->rule = "hook_unmapped";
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
            hk_decide_call(p, &g_hk_c[i], tenant_ok, &res[i]);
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
    fprintf(g_log, "[warden] deciding Claude Enterprise's hook frames for organization %s on %s%s\n",
            p->v.hook_tenant, g_hk_sock_path, g_dry ? " (DRY RUN: every frame allowed, would-be verdicts recorded)" : "");
    fflush(g_log);
    while (!g_stop && !g_log_broken) {
        sg_drain(0);
        int to = maybe_checkpoint();
        int gto = grant_timeout_ms();
        if (gto >= 0 && (to < 0 || gto < to)) to = gto;
        if (to < 0 || to > 1000) to = 1000;                     /* the minute's count and the day */
        struct pollfd pf[5] = {
            { .fd = g_hk_listen, .events = POLLIN },
            { .fd = g_apv_listen, .events = POLLIN },
            { .fd = g_ctl_listen, .events = POLLIN },
            { .fd = g_nt_ctl, .events = POLLIN },
            { .fd = sg_fd(), .events = POLLIN },
        };
        int pr = poll(pf, 5, to);
        if (pr < 0 && errno != EINTR) break;
        grant_expire();
        hk_prompts_record(false);
        hk_day_check();
        if (pr <= 0) continue;
        if (pf[1].revents & POLLIN) apv_service();
        if (pf[2].revents & POLLIN) ctl_service(-1);
        if (g_nt_ctl >= 0 && (pf[3].revents & (POLLIN | POLLHUP | POLLERR))) notify_service();
        if (pf[0].revents & POLLIN) hk_serve_one(p);
    }
    hk_prompts_record(true);
    close(g_hk_listen);
    unlink(g_hk_sock_path);
    if (g_hk_ctl >= 0) close(g_hk_ctl);
    emit_run_end(0);
    return 0;
}
