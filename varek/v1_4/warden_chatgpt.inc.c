/* SPDX-License-Identifier: MIT
 * warden_chatgpt.inc.c — v1.57 step 2 (docs/security/v1.57-chatgpt-enterprise.md):
 * ChatGPT's calls to custom MCP servers, decided and forwarded by a Warden
 * with --decide-hooks whose policy has a `hook chatgpt` line (included by
 * warden.c, before warden_pxdecide.inc.c).
 *
 * The front (`varek hooks serve --platform chatgpt`, step 3) passes each
 * request's bearer token and route to the Warden (warden_hooks.inc.c,
 * hk_gpt_request). The Warden has warden-secrets verify the token against
 * the policy's issuer, for the route (D3), maps the route to its gateway
 * (D12), and hands the front one end of a connection to warden-proxy,
 * announced as a ChatGPT call's: the front writes the request to the
 * gateway in plain HTTP, and the proxy reads, and the Warden decides, the
 * call exactly as a gateway call (D5): the same object, procedure,
 * certificate and narrowing, the credential put in by the proxy and the
 * answer relayed back as it came (D6). This file holds what the Warden
 * keeps of each such connection, and its records (D10).
 *
 * v1.58 step 2 (docs/security/v1.58-gemini-enterprise.md, D2): Gemini
 * Enterprise's calls, under a `hook gemini` line, go through the same
 * functions. What differs: the token's checks (D3, hk_gpt_token), the
 * records' names (gemini_* for chatgpt_*, D10; HK_PLAT), what a refusal says
 * (HK_WHO), and that nothing of a call's _meta is recorded (D6).
 */

static const char *g_unheld;             /* warden_grant.inc.c's (D7: nothing is held for ChatGPT) */
static const char *g_defer_unheld;
static uint64_t g_gpt_reqs;              /* chatgpt_request records written (each request's number) */

/* A ChatGPT call's connection to the proxy, from its hand-off to its close */
#define GPT_MAX_CONN 256
#define GPT_OPEN_MS  10000               /* handed off and never opened: dropped */
struct gpt_conn {
    bool     used, opened;
    uint64_t id;                         /* proxy_conn */
    uint64_t req;                        /* its chatgpt_request */
    int      gw;                         /* the route's gateway */
    int64_t  at;                         /* handed off (monotonic ms) */
    char     sub[256];                   /* the verified user (printable ASCII) */
};
static struct gpt_conn g_gpt[GPT_MAX_CONN];

static struct gpt_conn *gpt_find(uint64_t id) {
    if (!g_hk_gpt) return NULL;
    for (int k = 0; k < GPT_MAX_CONN; k++) if (g_gpt[k].used && g_gpt[k].id == id) return &g_gpt[k];
    return NULL;
}

/* A slot for a new hand-off (an unopened one past GPT_OPEN_MS is dropped
 * first), or NULL: GPT_MAX_CONN calls are in flight */
static struct gpt_conn *gpt_new(int64_t now) {
    struct gpt_conn *free_slot = NULL;
    for (int k = 0; k < GPT_MAX_CONN; k++) {
        if (g_gpt[k].used && !g_gpt[k].opened && now - g_gpt[k].at > GPT_OPEN_MS) g_gpt[k].used = false;
        if (!g_gpt[k].used && !free_slot) free_slot = &g_gpt[k];
    }
    if (free_slot) memset(free_slot, 0, sizeof *free_slot);
    return free_slot;
}

/* The path of gateway g's URL ("/..."), after its authority */
static const char *gpt_gw_path(const struct policy *p, int g) {
    const char *u = p->v.gw_url[g];
    const char *a = strstr(u, "://");
    const char *s = a ? strchr(a + 3, '/') : NULL;
    return s ? s : "/";
}

/* The chatgpt_request record: one for each request the front passes on,
 * before anything of it is decided (D10):
 *   {"event":"chatgpt_request","run":R,"chatgpt_request":N,"answer":
 *    "forwarded|unauthorized|not_found|refused","rule":RULE,"chatgpt_route":
 *    ROUTE,["mcp_gateway":URL,"proxy_conn":C,]["chatgpt_iss":..,"chatgpt_sub":
 *    ..,"chatgpt_email":..,"chatgpt_client":..,"chatgpt_jti_sha256":..,
 *    "chatgpt_token_sha256":..,"chatgpt_token_exp":..,]["mcp_session_id":..,]
 *    ["why":W,]"latency_us":L,"timestamp_ns":TS}
 * The token itself is never written; its jti is hashed. v1.58 step 2: a
 * gemini policy's is a gemini_request, each chatgpt_* above gemini_*. */
struct gpt_claims {
    bool     ok;
    char     iss[256], sub[256], email[256], client[256], jti[256], token_sha256[65];
    int64_t  exp;
};
static void gpt_request_record(uint64_t n, const char *answer, const char *rule, const char *route, int gw,
                               uint64_t conn, const struct gpt_claims *c, const char *session, const char *why,
                               uint64_t lat_ns) {
    const struct policy *p = g_syn_p;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    const char *pl = HK_PLAT;                    /* v1.58 step 2: gemini_* for a gemini policy's */
    fprintf(f, "{\"event\":\"%s_request\",\"run\":\"%s\",\"%s_request\":%" PRIu64 ",\"answer\":\"%s\","
               "\"rule\":\"%s\",\"%s_route\":\"", pl, g_run_id, pl, n, answer, rule, pl);
    json_escape(f, route);
    fputs("\",", f);
    if (gw >= 0 && p) {
        fputs("\"mcp_gateway\":\"", f);
        json_escape(f, p->v.gw_url[gw]);
        fputs("\",", f);
    }
    if (conn) fprintf(f, "\"proxy_conn\":%" PRIu64 ",", conn);
    if (c && c->ok) {
        const char *k[] = { "iss", "sub", "email", "client" };
        const char *v[] = { c->iss, c->sub, c->email, c->client };
        for (int i = 0; i < 4; i++) {
            if (!v[i][0]) continue;
            fprintf(f, "\"%s_%s\":\"", pl, k[i]);
            json_escape(f, v[i]);
            fputs("\",", f);
        }
        if (c->jti[0]) {
            unsigned char d[VFIPS_SHA256_LEN];
            char hx[65] = "";
            if (vfips_sha256(c->jti, strlen(c->jti), d) == 0) vfips_bin2hex(hx, sizeof hx, d, sizeof d);
            fprintf(f, "\"%s_jti_sha256\":\"%s\",", pl, hx);
        }
        fprintf(f, "\"%s_token_sha256\":\"%s\",\"%s_token_exp\":%lld,", pl, c->token_sha256, pl, (long long)c->exp);
    }
    if (session && session[0]) {
        fputs("\"mcp_session_id\":\"", f);
        json_escape(f, session);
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
