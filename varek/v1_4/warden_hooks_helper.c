// SPDX-License-Identifier: MIT
// warden_hooks_helper.c — v1.55 step 1b (docs/security/v1.55-claude-
// enterprise.md, D1, D2, D4): warden-hooks, the parser of Claude
// Enterprise's inference-hook frames for a Warden started with
// --decide-hooks. See warden_hooks.h for what it reads and reports.
//
// The Warden starts it from a sealed copy of this binary, as it starts
// warden-proxy, with the Warden's end of a stream socketpair as fd 3 and
// nothing else open but /dev/null. It reads the policy's argument pointers,
// drops to nobody when it runs as root, and then allows itself only
// read and write on fd 3, memory, and exit (a seccomp filter that kills it
// for anything else) before it reads a frame. A frame's bytes can then make
// it report wrongly, or end it, and nothing more: the Warden checks every
// report against its bounds, and a report it cannot read refuses the frame.

#include "warden_hooks.h"
#include "node_json.h"
#include "mcp_args.h"
#include "mcp_head.h"                 /* v1.60 step 1 */

#include <errno.h>
#include <grp.h>
#include <seccomp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define FD 3

static int read_all(void *b, size_t n) {
    uint8_t *p = b;
    while (n) {
        ssize_t r = read(FD, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int write_all(const void *b, size_t n) {
    const uint8_t *p = b;
    while (n) {
        ssize_t r = write(FD, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int confine(void) {
    scmp_filter_ctx c = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!c) return -1;
    int rc = 0;
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(read), 1, SCMP_A0(SCMP_CMP_EQ, FD));
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(write), 1, SCMP_A0(SCMP_CMP_EQ, FD));
    /* memory, never executable */
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(mmap), 1, SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0));
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(mprotect), 1, SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0));
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(munmap), 0);
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(mremap), 0);
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(madvise), 0);
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(exit), 0);
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
    rc |= seccomp_rule_add(c, SCMP_ACT_ALLOW, SCMP_SYS(rt_sigreturn), 0);
    if (rc == 0) rc = seccomp_load(c);
    seccomp_release(c);
    return rc ? -1 : 0;
}

/* ---- reading a frame ---- */

static char g_ptr[WH_PTR_MAX][257];
static uint32_t g_nptr;

/* the string at path, into out (WH_S_*): absent or null, read whole, cut at
 * a character's start to fit, or not a string (or one holding a NUL) */
static uint32_t sfield(const char *doc, size_t n, const char *const *path, size_t depth, char *out, size_t outn) {
    const char *v;
    size_t vn;
    out[0] = '\0';
    if (nj_find(doc, n, path, depth, &v, &vn) < 0 || (vn == 4 && !memcmp(v, "null", 4))) return WH_S_ABSENT;
    if (!vn || v[0] != '"') return WH_S_BAD;
    char *t = malloc(vn + 1);                 /* decoded, it is no longer than as written */
    if (!t) return WH_S_BAD;
    if (nj_string(v, vn, t, vn + 1) < 0) { free(t); return WH_S_BAD; }
    size_t l = strlen(t);
    uint32_t st = WH_S_OK;
    if (l >= outn) {
        l = outn - 1;
        while (l && ((unsigned char)t[l] & 0xc0) == 0x80) l--;   /* not inside a character */
        st = WH_S_CUT;
    }
    memcpy(out, t, l);
    out[l] = '\0';
    free(t);
    return st;
}

static void args_report(struct wh_call *k, const char *in, size_t inn, bool present) {
    k->argk = 9;                              /* WP_ARGK_UNREAD */
    /* read with no pointers too: a rule's `only` counts the members (+N) */
    const char *ptrs[WH_PTR_MAX];
    for (uint32_t i = 0; i < g_nptr; i++) ptrs[i] = g_ptr[i];
    ma_result_t r;
    char why[72] = "";
    if (ma_resolve(present ? (const uint8_t *)in : (const uint8_t *)"", present ? inn : 0, present, ptrs, g_nptr, &r,
                   why, sizeof why) < 0) {
        snprintf(k->argwhy, sizeof k->argwhy, "%s", why);
        return;
    }
    k->argk = (uint32_t)r.args;
    k->argtop = r.top;
    k->argn = (uint32_t)r.n;
    for (size_t i = 0; i < r.n; i++) {
        const ma_val_t *v = &r.v[i];
        k->argp[i].state = (uint32_t)v->state;
        if (v->state != MA_VALUE) continue;
        if (v->len > WH_ARGV_MAX - k->argv_len) { k->argp[i].state = MA_OVER; continue; }
        k->argp[i].kind = (uint32_t)v->kind;
        k->argp[i].off = k->argv_len;
        k->argp[i].len = (uint32_t)v->len;
        memcpy(k->argv + k->argv_len, r.buf + v->off, v->len);
        k->argv_len += (uint32_t)v->len;
    }
    ma_free(&r);
}

static void call_read(const char *b, size_t bn, struct wh_call *k) {
    k->magic = WH_MAGIC;
    k->ok = 1;
    const char *p1[] = { "id" }, *p2[] = { "tool_name" }, *p3[] = { "tool_info", "type" },
               *p4[] = { "tool_info", "tool_type" }, *p5[] = { "tool_info", "toolset_name" },
               *p6[] = { "tool_info", "origin" }, *p7[] = { "tool_info", "verified_origin" }, *p8[] = { "input" };
    k->st_id = sfield(b, bn, p1, 1, k->id, sizeof k->id);
    k->st_name = sfield(b, bn, p2, 1, k->tool_name, sizeof k->tool_name);
    char t[40];
    k->st_info_type = sfield(b, bn, p3, 2, t, sizeof t);
    static const char *const kInfo[] = { "", "platform", "application", "third_party", "client" };
    k->info_type = k->st_info_type == WH_S_ABSENT ? WH_I_NONE : WH_I_OTHER;
    for (uint32_t i = 1; k->st_info_type == WH_S_OK && i <= WH_I_CLIENT; i++)
        if (!strcmp(t, kInfo[i])) k->info_type = i;
    if (k->info_type == WH_I_OTHER) snprintf(k->info_type_text, sizeof k->info_type_text, "%.32s", t);
    k->st_tool_type = sfield(b, bn, p4, 2, k->tool_type, sizeof k->tool_type);
    k->st_toolset = sfield(b, bn, p5, 2, k->toolset_name, sizeof k->toolset_name);
    k->st_origin = sfield(b, bn, p6, 2, k->origin, sizeof k->origin);
    const char *v;
    size_t vn;
    if (nj_find(b, bn, p7, 2, &v, &vn) < 0) k->verified = WH_V_ABSENT;
    else if (vn == 4 && !memcmp(v, "true", 4)) k->verified = WH_V_TRUE;
    else if (vn == 5 && !memcmp(v, "false", 5)) k->verified = WH_V_FALSE;
    else k->verified = WH_V_BAD;
    bool present = nj_find(b, bn, p8, 1, &v, &vn) == 0;
    args_report(k, present ? v : "", present ? vn : 0, present);
    if (k->st_name != WH_S_OK) {
        k->ok = 0;
        snprintf(k->why, sizeof k->why, "%s", k->st_name == WH_S_ABSENT ? "the block names no tool_name"
                                             : k->st_name == WH_S_CUT ? "its tool_name is over 1,023 bytes"
                                             : "its tool_name is not a string");
    }
}

static struct wh_call g_calls[WH_MAX_CALLS];

static void frame_read(const char *b, size_t bn, struct wh_frame *f) {
    char why[96] = "";
    if (nj_check(b, bn, why, sizeof why) < 0) {
        snprintf(f->why, sizeof f->why, "not JSON as read strictly: %.60s", why);
        return;
    }
    size_t i = 0;
    while (i < bn && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r')) i++;
    if (i == bn || b[i] != '{') { snprintf(f->why, sizeof f->why, "not a JSON object"); return; }
    f->ok = 1;
    const char *pt[] = { "type" }, *pten[] = { "tenant_id" }, *preq[] = { "request_id" }, *pses[] = { "session_id" },
               *pmod[] = { "model" }, *pat[] = { "actor", "type" }, *pai[] = { "actor", "id" },
               *pae[] = { "actor", "email_address" }, *papp[] = { "source", "application" };
    char t[40];
    uint32_t st = sfield(b, bn, pt, 1, t, sizeof t);
    f->type = st == WH_S_ABSENT ? WH_T_NONE : WH_T_OTHER;
    if (st == WH_S_OK && !strcmp(t, "prompt")) f->type = WH_T_PROMPT;
    else if (st == WH_S_OK && !strcmp(t, "tool_call")) f->type = WH_T_TOOL_CALL;
    else if (st == WH_S_OK && !strcmp(t, "file")) f->type = WH_T_FILE;
    if (f->type == WH_T_OTHER) snprintf(f->type_text, sizeof f->type_text, "%.32s", st == WH_S_BAD ? "(not a string)" : t);
    f->st_tenant = sfield(b, bn, pten, 1, f->tenant, sizeof f->tenant);
    f->st_request = sfield(b, bn, preq, 1, f->request_id, sizeof f->request_id);
    f->st_session = sfield(b, bn, pses, 1, f->session_id, sizeof f->session_id);
    f->st_model = sfield(b, bn, pmod, 1, f->model, sizeof f->model);
    f->st_actor_type = sfield(b, bn, pat, 2, f->actor_type, sizeof f->actor_type);
    f->st_actor_id = sfield(b, bn, pai, 2, f->actor_id, sizeof f->actor_id);
    f->st_actor_email = sfield(b, bn, pae, 2, f->actor_email, sizeof f->actor_email);
    f->st_app = sfield(b, bn, papp, 2, f->application, sizeof f->application);
    if (f->type != WH_T_TOOL_CALL) return;
    /* D2, D6: every tool_use block of every message, in order */
    const char *pm[] = { "messages" };
    const char *mv;
    size_t mn;
    if (nj_find(b, bn, pm, 1, &mv, &mn) < 0 || mv[0] != '[') return;
    for (int m = 0; m < 256; m++) {
        char mi[16];
        snprintf(mi, sizeof mi, "#%d", m);
        const char *pc[] = { mi, "content" };
        const char *cv, *one;
        size_t cn, onen;
        const char *pmi[] = { mi };
        if (nj_find(mv, mn, pmi, 1, &one, &onen) < 0) return;          /* no more messages */
        if (nj_find(mv, mn, pc, 2, &cv, &cn) < 0 || cv[0] != '[') continue;
        for (int j = 0; j < 4096; j++) {
            char ji[16];
            snprintf(ji, sizeof ji, "#%d", j);
            const char *pb[] = { ji }, *pbt[] = { ji, "type" };
            const char *bv;
            size_t bvn;
            if (nj_find(cv, cn, pb, 1, &bv, &bvn) < 0) break;            /* no more blocks */
            char bt[16];
            if (sfield(cv, cn, pbt, 2, bt, sizeof bt) != WH_S_OK || strcmp(bt, "tool_use")) continue;
            if (f->ncalls == WH_MAX_CALLS) { f->over = 1; f->ncalls = 0; return; }
            struct wh_call *k = &g_calls[f->ncalls++];
            memset(k, 0, sizeof *k);
            call_read(bv, bvn, k);
        }
    }
    f->over = 1;                              /* more than 256 messages: not read whole */
    f->ncalls = 0;
}

/* ---- v1.56 step 2: Copilot Studio's analyze-tool-execution body ---- */

static bool g_copilot;
static struct wh_cp g_cp;

static void cp_read(const char *b, size_t bn, struct wh_cp *c) {
    char why[96] = "";
    if (nj_check(b, bn, why, sizeof why) < 0) {
        snprintf(c->why, sizeof c->why, "not JSON as read strictly: %.60s", why);
        return;
    }
    size_t i = 0;
    while (i < bn && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r')) i++;
    if (i == bn || b[i] != '{') { snprintf(c->why, sizeof c->why, "not a JSON object"); return; }
    c->ok = 1;
    struct wh_call *k = &c->call;
    k->magic = WH_MAGIC;
    k->ok = 1;
    const char *pid[] = { "toolDefinition", "id" }, *pty[] = { "toolDefinition", "type" },
               *pnm[] = { "toolDefinition", "name" }, *pin[] = { "inputValues" };
    k->st_name = sfield(b, bn, pid, 2, k->tool_name, sizeof k->tool_name);
    k->st_tool_type = sfield(b, bn, pty, 2, k->tool_type, sizeof k->tool_type);
    k->st_toolset = sfield(b, bn, pnm, 2, k->toolset_name, sizeof k->toolset_name);
    const char *v;
    size_t vn;
    /* inputValues read as a proxy reads arguments (D3): absent is no arguments;
     * null, like any value that is not an object, is there and refused when a
     * rule reads it (mcp_arguments), as the proxy and Claude's input are */
    bool present = nj_find(b, bn, pin, 1, &v, &vn) == 0;
    args_report(k, present ? v : "", present ? vn : 0, present);
    if (k->st_name != WH_S_OK) {
        k->ok = 0;
        snprintf(k->why, sizeof k->why, "%s", k->st_name == WH_S_ABSENT ? "its toolDefinition has no id"
                                             : k->st_name == WH_S_CUT ? "its toolDefinition's id is over 1,023 bytes"
                                             : "its toolDefinition's id is not a string");
    }
    const char *pa[] = { "conversationMetadata", "agent", "id" }, *pat[] = { "conversationMetadata", "agent", "tenantId" },
               *pae[] = { "conversationMetadata", "agent", "environmentId" },
               *pav[] = { "conversationMetadata", "agent", "version" },
               *pap[] = { "conversationMetadata", "agent", "isPublished" },
               *pu[] = { "conversationMetadata", "user", "id" }, *put[] = { "conversationMetadata", "user", "tenantId" },
               *ptr[] = { "conversationMetadata", "trigger", "id" },
               *pts[] = { "conversationMetadata", "trigger", "schemaName" },
               *pcv[] = { "conversationMetadata", "conversationId" }, *ppl[] = { "conversationMetadata", "planId" },
               *pst[] = { "conversationMetadata", "planStepId" },
               *ppa[] = { "conversationMetadata", "parentAgentComponentId" }, *ppc[] = { "plannerContext" };
    c->st_agent_id = sfield(b, bn, pa, 3, c->agent_id, sizeof c->agent_id);
    c->st_agent_tenant = sfield(b, bn, pat, 3, c->agent_tenant, sizeof c->agent_tenant);
    c->st_env = sfield(b, bn, pae, 3, c->env_id, sizeof c->env_id);
    c->st_agent_version = sfield(b, bn, pav, 3, c->agent_version, sizeof c->agent_version);
    c->st_user_id = sfield(b, bn, pu, 3, c->user_id, sizeof c->user_id);
    c->st_user_tenant = sfield(b, bn, put, 3, c->user_tenant, sizeof c->user_tenant);
    c->st_trigger_id = sfield(b, bn, ptr, 3, c->trigger_id, sizeof c->trigger_id);
    c->st_trigger_schema = sfield(b, bn, pts, 3, c->trigger_schema, sizeof c->trigger_schema);
    c->st_conv = sfield(b, bn, pcv, 2, c->conv_id, sizeof c->conv_id);
    c->st_plan = sfield(b, bn, ppl, 2, c->plan_id, sizeof c->plan_id);
    c->st_step = sfield(b, bn, pst, 2, c->step_id, sizeof c->step_id);
    c->st_parent = sfield(b, bn, ppa, 2, c->parent_id, sizeof c->parent_id);
    if (nj_find(b, bn, pap, 3, &v, &vn) < 0) c->published = WH_V_ABSENT;
    else if (vn == 4 && !memcmp(v, "true", 4)) c->published = WH_V_TRUE;
    else if (vn == 5 && !memcmp(v, "false", 5)) c->published = WH_V_FALSE;
    else c->published = WH_V_BAD;
    /* D5: plannerContext (the prompt, the planner's thought, the chat, earlier
     * tools' outputs) is not read: only where it lies, for its hash */
    if (nj_find(b, bn, ppc, 1, &v, &vn) == 0 && !(vn == 4 && !memcmp(v, "null", 4))) {
        c->pc_present = 1;
        c->pc_off = (uint64_t)(v - b);
        c->pc_len = vn;
    }
}

/* ---- v1.60 step 1 (docs/security/v1.60-agent-gateway.md, D4, D7): a request
 * Agent Gateway asks about: one MCP call and its headers, by the rules
 * warden-proxy reads one by (mcp_json.c, mcp_head.h) ---- */

static bool g_agw;
static struct wh_agw g_ag;

/* header name's value, printable ASCII, into out ("" : absent, twice, or not that) */
static void agw_header(const uint8_t *head, size_t hn, const char *name, bool cut, char *out, size_t outn) {
    const uint8_t *v;
    size_t vn;
    out[0] = '\0';
    if (mh_find(head, hn, name, &v, &vn) != 1) return;
    for (size_t i = 0; i < vn; i++) if (v[i] < 0x21 || v[i] > 0x7e) return;
    if (vn >= outn) {
        if (!cut) return;
        vn = outn - 1;
    }
    memcpy(out, v, vn);
    out[vn] = '\0';
}

static void agw_read(const uint8_t *head, size_t hn, const uint8_t *body, size_t bn, struct wh_agw *r) {
    struct wp_mcpreq *m = &r->m;
    m->argk = WP_ARGK_UNREAD;
    agw_header(head, hn, "MCP-Protocol-Version", false, m->proto, sizeof m->proto);
    agw_header(head, hn, "Mcp-Session-Id", true, r->session, sizeof r->session);
    /* W3C trace context: VERSION-TRACE-PARENT-FLAGS */
    char tp[64];
    agw_header(head, hn, "traceparent", false, tp, sizeof tp);
    if (strlen(tp) >= 55 && tp[2] == '-' && tp[35] == '-' && strspn(tp + 3, "0123456789abcdef") == 32)
        memcpy(r->trace, tp + 3, 32);
    static mj_call_t c;
    char w[72] = "";
    m->ok = WP_MCP_HEADERS;
    if (mh_check_type(head, hn, m->why, sizeof m->why) < 0) return;
    memset(&c, 0, sizeof c);
    if (mj_call(body, bn, &c, w, sizeof w) < 0) {
        m->ok = WP_MCP_UNREADABLE;
        snprintf(m->why, sizeof m->why, "not one JSON-RPC call: %s", w);
        return;
    }
    if (mh_check_names(head, hn, &c, m->why, sizeof m->why) < 0) return;
    m->ok = WP_MCP_OK;
    memcpy(m->method, c.method, sizeof m->method);
    memcpy(m->name, c.name, sizeof m->name);
    memcpy(m->rpc_id, c.id, sizeof m->rpc_id);
    memcpy(m->traceparent, c.traceparent, sizeof m->traceparent);
    m->has_name = c.has_name;
    m->notification = c.notification;
    if (strcmp(c.method, "tools/call")) return;
    static struct wh_call k;                  /* the arguments, as a hook's are read */
    memset(&k, 0, sizeof k);
    args_report(&k, c.has_args ? (const char *)body + c.args_off : "", c.has_args ? c.args_len : 0, c.has_args);
    m->argk = k.argk;
    m->argtop = k.argtop;
    m->argn = k.argn;
    m->argv_len = k.argv_len;
    _Static_assert(sizeof m->argp == sizeof k.argp && sizeof m->argv == sizeof k.argv && sizeof m->argwhy == sizeof k.argwhy,
                   "a hook's arguments are reported as the proxy's");
    memcpy(m->argp, k.argp, sizeof m->argp);
    memcpy(m->argwhy, k.argwhy, sizeof m->argwhy);
    memcpy(m->argv, k.argv, sizeof m->argv);
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    struct wh_init in;
    if (read_all(&in, sizeof in) < 0 || (in.magic != WH_MAGIC && in.magic != WH_MAGIC_COPILOT && in.magic != WH_MAGIC_AGW) || in.nptr > WH_PTR_MAX)
        return 1;
    g_copilot = in.magic == WH_MAGIC_COPILOT;                 /* v1.56 step 2 */
    g_agw = in.magic == WH_MAGIC_AGW;                         /* v1.60 step 1 */
    for (uint32_t i = 0; i < in.nptr; i++) {
        in.ptr[i][256] = '\0';
        if (!ma_ptr_ok(in.ptr[i])) return 1;
        memcpy(g_ptr[i], in.ptr[i], sizeof g_ptr[i]);
    }
    g_nptr = in.nptr;
    if (geteuid() == 0 && (setgroups(0, NULL) < 0 || setgid(65534) < 0 || setuid(65534) < 0)) return 1;
    struct wh_ready rd = { .magic = WH_MAGIC, .ok = confine() == 0 };
    if (write_all(&rd, sizeof rd) < 0 || !rd.ok) return 1;
    for (;;) {
        struct wh_req q;
        if (read_all(&q, sizeof q) < 0 || q.magic != WH_MAGIC || q.len > WH_BODY_MAX) return 0;
        if (g_agw) {                                           /* v1.60 step 1: one report */
            if (q.head_len > WH_AGW_HEAD_MAX || q.len > WH_AGW_BODY_MAX) return 0;
            uint8_t *hb = malloc(q.head_len + q.len + 1);
            if (!hb || read_all(hb, q.head_len + q.len) < 0) return 1;
            memset(&g_ag, 0, sizeof g_ag);
            g_ag.magic = WH_MAGIC;
            g_ag.seq = q.seq;
            agw_read(hb, q.head_len, hb + q.head_len, q.len, &g_ag);
            free(hb);
            if (write_all(&g_ag, sizeof g_ag) < 0) return 1;
            continue;
        }
        char *b = malloc(q.len ? q.len : 1);
        if (!b || read_all(b, q.len) < 0) return 1;
        if (g_copilot) {                                       /* v1.56 step 2: one report */
            memset(&g_cp, 0, sizeof g_cp);
            g_cp.magic = WH_MAGIC;
            g_cp.seq = q.seq;
            cp_read(b, q.len, &g_cp);
            free(b);
            if (write_all(&g_cp, sizeof g_cp) < 0) return 1;
            continue;
        }
        static struct wh_frame f;
        memset(&f, 0, sizeof f);
        f.magic = WH_MAGIC;
        f.seq = q.seq;
        frame_read(b, q.len, &f);
        free(b);
        if (write_all(&f, sizeof f) < 0) return 1;
        for (uint32_t k = 0; k < f.ncalls; k++)
            if (write_all(&g_calls[k], sizeof g_calls[k]) < 0) return 1;
    }
}
