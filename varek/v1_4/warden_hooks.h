// SPDX-License-Identifier: MIT
// warden_hooks.h — v1.55 step 1b (docs/security/v1.55-claude-enterprise.md,
// D1 to D6): Claude Enterprise's inference-hook frames, decided by a Warden
// with no agent (warden POLICY --decide-hooks SOCKET).
//
// Two conversations:
//
//   the front (varek hooks serve, step 2; a test's client before it) and the
//   Warden, on SOCKET, one request a connection:
//     front -> Warden: struct wh_front_req, then body_len bytes: the frame's
//       body as Anthropic sent it (its signature and time already checked
//       by the front, D7);
//     Warden -> front: a 4-byte little-endian length, then that many bytes
//       of the answer, the JSON Anthropic expects: {"action":"allow"} or
//       {"action":"deny","deny_reason":"...","reference_id":"..."}.
//
//   the Warden and warden-hooks, its parser, on a stream socketpair (fd 3 in
//   the helper). The Warden never parses a frame's JSON: the helper does,
//   strictly (node_json.c: RFC 8259, UTF-8 only, no member name twice at any
//   depth; mcp_args.c: a call's input at the policy's argument pointers, as
//   warden-proxy reads a tools/call's arguments), confined by a seccomp
//   filter to reading and writing that one descriptor. It reports fixed-size
//   records; the Warden checks each against its bounds before using it.
//     Warden -> helper: struct wh_init (the pointers), once;
//     helper -> Warden: struct wh_ready, once its filter is on;
//     Warden -> helper: struct wh_req, then len bytes (the body), per frame;
//     helper -> Warden: struct wh_frame, then ncalls x struct wh_call.

#ifndef VAREK_WARDEN_HOOKS_H
#define VAREK_WARDEN_HOOKS_H

#include <stdint.h>
#include "warden_proxy.h"               /* v1.60 step 1: struct wp_mcpreq */

#define WH_MAGIC        0x314b4857u      /* "WHK1" */
#define WH_BODY_MAX     (64u << 20)      /* D1: a body up to 64 MiB is read */
#define WH_MAX_CALLS    64               /* tool_use blocks a frame may hold (more: the frame is refused) */
#define WH_PTR_MAX      64               /* = WP_ARGP_MAX */
#define WH_ARGV_MAX     16384            /* = WP_ARGV_MAX */

struct wh_front_req {
    uint32_t magic;                      /* WH_MAGIC */
    uint32_t flags;                      /* 0 */
    uint64_t body_len;                   /* at most WH_BODY_MAX */
    uint64_t deadline_ms;                /* step 2 (D7): past this (Unix time, ms), the frame is refused
                                          * unread (hook_deadline): the front has answered deny; 0: none */
};
/* the front (tools/varek_hooks.py) packs it as "<IIQQ" */
_Static_assert(sizeof(struct wh_front_req) == 24, "struct wh_front_req is the front's 24 bytes");

struct wh_init {
    uint32_t magic;
    uint32_t nptr;
    char     ptr[WH_PTR_MAX][257];
};
struct wh_ready {
    uint32_t magic;
    uint32_t ok;
};
struct wh_req {
    uint32_t magic;
    uint32_t head_len;                   /* v1.60 step 1: WH_MAGIC_AGW's; else 0 */
    uint64_t seq;
    uint64_t len;
};

/* the frame's top-level type */
enum { WH_T_NONE = 0, WH_T_PROMPT = 1, WH_T_TOOL_CALL = 2, WH_T_FILE = 3, WH_T_OTHER = 4 };
/* tool_info.type */
enum { WH_I_NONE = 0, WH_I_PLATFORM = 1, WH_I_APPLICATION = 2, WH_I_THIRD_PARTY = 3, WH_I_CLIENT = 4,
       WH_I_OTHER = 5 };
/* a string field: absent (or null), a string read whole, cut to fit, or not a string */
enum { WH_S_ABSENT = 0, WH_S_OK = 1, WH_S_CUT = 2, WH_S_BAD = 3 };
/* tool_info.verified_origin */
enum { WH_V_ABSENT = 0, WH_V_TRUE = 1, WH_V_FALSE = 2, WH_V_BAD = 3 };

/* Every char array is NUL-terminated; a string field's bytes are as decoded
 * (any UTF-8; the Warden escapes them into its records), with st_* saying
 * whether it was there. */
struct wh_frame {
    uint32_t magic;
    uint32_t ok;                         /* 1: read; 0: not one JSON object as above (why) */
    uint64_t seq;
    char     why[96];
    uint32_t type;                       /* WH_T_* */
    char     type_text[33];              /* WH_T_OTHER: the type as sent, cut to 32 bytes */
    uint32_t st_tenant, st_request, st_session, st_model, st_actor_type, st_actor_id, st_actor_email, st_app;
    char     tenant[64];
    char     request_id[128];
    char     session_id[128];
    char     model[128];
    char     actor_type[32];
    char     actor_id[128];
    char     actor_email[256];
    char     application[64];
    uint32_t ncalls;                     /* the wh_call records that follow */
    uint32_t over;                       /* 1: more than WH_MAX_CALLS tool_use blocks (none follow; refused) */
};

struct wh_call {
    uint32_t magic;
    uint32_t ok;                         /* 1: read; 0: why (the call is refused, UNKNOWN) */
    char     why[96];
    uint32_t st_id, st_name, st_info_type, st_tool_type, st_toolset, st_origin;
    char     id[128];                    /* the block's id */
    char     tool_name[1024];
    uint32_t info_type;                  /* WH_I_* */
    char     info_type_text[33];
    char     tool_type[128];
    char     toolset_name[256];
    char     origin[512];
    uint32_t verified;                   /* WH_V_* */
    /* input at the policy's pointers, as struct wp_mcpreq's argk ... argv */
    uint32_t argk, argtop, argn, argv_len;
    struct { uint32_t state, kind, off, len; } argp[WH_PTR_MAX];
    char     argwhy[72];
    uint8_t  argv[WH_ARGV_MAX];
};

/* ---- v1.56 step 2 (docs/security/v1.56-copilot-studio.md, D1 to D7):
 * Copilot Studio's requests, for a Warden whose policy says `hook copilot`.
 *
 *   front -> Warden: struct wh_front_req with flags WH_F_CP_VALIDATE (POST
 *     {base}/validate) or WH_F_CP_ANALYZE (POST {base}/analyze-tool-
 *     execution), then body_len bytes: struct wh_cp_meta, token_len bytes
 *     (the bearer token, as sent after "Bearer "), then the request's body;
 *   Warden -> front: the 4-byte length, then "STATUS JSON": the HTTP status
 *     (200, or 401 when the token fails D2's checks) and the JSON Copilot
 *     Studio expects.
 *
 *   the Warden and warden-hooks: struct wh_init with magic WH_MAGIC_COPILOT
 *   (the helper then reads Copilot Studio's bodies); per request struct
 *   wh_req and the body, answered by one struct wh_cp. */
#define WH_MAGIC_COPILOT 0x314b4357u     /* "WCK1" */
#define WH_F_CP_VALIDATE 1u
#define WH_F_CP_ANALYZE  2u
#define WH_CP_BODY_MAX   (1u << 20)      /* D5: a body over 1 MiB is refused unread */
#define WH_CP_TOKEN_MAX  16384           /* = WS_MAX_TOKEN */

struct wh_cp_meta {
    uint32_t token_len;                  /* at most WH_CP_TOKEN_MAX */
    uint32_t pad;
    char     correlation_id[72];         /* x-ms-correlation-id, cut to 71 bytes ("" : none) */
    char     api_version[40];            /* ?api-version=, cut to 39 bytes ("" : none) */
};
/* the front packs it as "<II72s40s" */
_Static_assert(sizeof(struct wh_cp_meta) == 120, "struct wh_cp_meta is the front's 120 bytes");

/* what warden-hooks read of one analyze-tool-execution body (D3, D5). The
 * call is in `call`, as a Claude Enterprise tool_use's would be: its
 * tool_name is toolDefinition.id, tool_type toolDefinition.type,
 * toolset_name toolDefinition.name (the maker's label), and its arguments
 * inputValues at the policy's pointers. plannerContext is never reported:
 * only where its JSON value lies in the body, for the Warden to hash. */
struct wh_cp {
    uint32_t magic;
    uint32_t ok;                         /* 1: read; 0: not one JSON object (why) */
    uint64_t seq;
    char     why[96];
    uint32_t st_agent_id, st_agent_tenant, st_env, st_agent_version, st_user_id, st_user_tenant,
             st_trigger_id, st_trigger_schema, st_conv, st_plan, st_step, st_parent;
    uint32_t published;                  /* conversationMetadata.agent.isPublished: WH_V_* */
    uint32_t pc_present;                 /* plannerContext given (not null) */
    uint64_t pc_off, pc_len;             /* its JSON value's bytes in the body */
    char     agent_id[160];
    char     agent_tenant[64];
    char     env_id[160];
    char     agent_version[64];
    char     user_id[160];
    char     user_tenant[64];
    char     trigger_id[160];
    char     trigger_schema[160];
    char     conv_id[160];
    char     plan_id[160];
    char     step_id[160];
    char     parent_id[160];
    struct wh_call call;
};

/* v1.57 step 2 (docs/security/v1.57-chatgpt-enterprise.md): ChatGPT's calls
 * to custom MCP servers, to a Warden whose policy has a `hook chatgpt` line.
 *   front -> Warden: struct wh_front_req with flags WH_F_GPT, then body_len
 *     bytes: struct wh_gpt_meta, token_len bytes (the bearer token, as sent
 *     after "Bearer "), then route_len bytes (the request's route: the
 *     policy's base, then its path, as `vdp_check POLICY chatgpt-routes`
 *     prints it). Never the request's body: the front writes the request
 *     itself, to the connection the Warden hands it.
 *   Warden -> front: the 4-byte length, then "STATUS JSON":
 *     200 {"proxy_conn":C,"chatgpt_request":N,"host":H,"path":P}, the
 *       length's 4 bytes sent with one end of a TCP connection to
 *       warden-proxy (SCM_RIGHTS). The front writes one request on it:
 *       "POST P HTTP/1.1", "Host: H", the call's Content-Type, Accept,
 *       Content-Length, Mcp-Session-Id and MCP-Protocol-Version, and
 *       "Connection: close"; never Authorization. Then it relays what comes
 *       back, until the connection closes.
 *     401 {"error":"invalid_token","why":W,"chatgpt_request":N}: the token
 *       fails D3's checks (the front answers 401 with its challenge);
 *     404 {"error":"not_found","why":W,"chatgpt_request":N}: no route;
 *     503 {"error":"unavailable","why":W,"chatgpt_request":N}: the Warden
 *       could not check the token in time, or hand on a connection. */
#define WH_F_GPT          4u
/* v1.58 step 2 (docs/security/v1.58-gemini-enterprise.md, D2): Gemini
 * Enterprise's, to a Warden whose policy has a `hook gemini` line: the same
 * request and answers, "gemini_request" for "chatgpt_request". A front and
 * a Warden of different platforms get no answer from one another. */
#define WH_F_GEMINI       8u
#define WH_GPT_ROUTE_MAX  4616           /* = WS_MAX_AUD (VDP_HOOK_ROUTE_MAX, and its NUL) */
struct wh_gpt_meta {
    uint32_t token_len;                  /* at most WH_CP_TOKEN_MAX */
    uint32_t route_len;                  /* 1 to WH_GPT_ROUTE_MAX - 1 */
    char     session_id[136];            /* Mcp-Session-Id, cut to 135 bytes ("" : none) */
};
/* the front packs it as "<II136s" */
_Static_assert(sizeof(struct wh_gpt_meta) == 144, "struct wh_gpt_meta is the front's 144 bytes");

/* ---- v1.60 step 1 (docs/security/v1.60-agent-gateway.md, D4, D7 to D9):
 * the requests Google's Agent Gateway asks VAREK about, to a Warden whose
 * policy has a `hook agent-gateway` line.
 *   front -> Warden: struct wh_front_req with flags WH_F_AGW, then body_len
 *     bytes: struct wh_agw_meta; then token_len bytes (Google's signed
 *     header, x-goog-iap-egress-jwt-assertion, as sent; 0: none came),
 *     auth_len bytes (:authority), path_len bytes (:path), head_len bytes
 *     (the other headers the gateway sent, as lines "Name: value" CR LF; the
 *     front leaves out Authorization), and the rest is the request's body.
 *     The front has compared the extension's secret already (D6).
 *   Warden -> front: the 4-byte length, then "STATUS JSON": "0 {}" lets the
 *     request go on as it was sent; any other is the answer the agent gets,
 *     its HTTP status and body, and nothing goes to the server. No answer
 *     is no permission: the front ends the stream with an error (D7).
 *
 *   the Warden and warden-hooks: struct wh_init with magic WH_MAGIC_AGW; per
 *   request struct wh_req (head_len the header lines' length), those lines
 *   and the body, answered by one struct wh_agw. The signed header goes to
 *   warden-secrets, never here. */
#define WH_F_AGW          16u
#define WH_MAGIC_AGW      0x31474157u    /* "WAG1" */
/* meta.flags */
#define WH_AGW_OVER       1u             /* the body is over the front's limit and was not sent */
#define WH_AGW_PLAIN      2u             /* v1.60 step 2: the agent called without TLS, or the gateway doesn't say */
#define WH_AGW_TRAILERS   4u             /* v1.60 step 2: the request has trailers, which the Warden isn't shown */
#define WH_AGW_FLAGS      7u
#define WH_AGW_BODY_MAX   (1u << 20)     /* D7 */
#define WH_AGW_AUTH_MAX   512
#define WH_AGW_PATH_MAX   8192
#define WH_AGW_HEAD_MAX   65536
struct wh_agw_meta {
    uint32_t flags;                      /* WH_AGW_* */
    uint32_t token_len;                  /* at most WH_CP_TOKEN_MAX */
    uint32_t auth_len;                   /* at most WH_AGW_AUTH_MAX */
    uint32_t path_len;                   /* at most WH_AGW_PATH_MAX */
    uint32_t head_len;                   /* at most WH_AGW_HEAD_MAX */
    uint32_t pad;
    char     method[16];                 /* :method, cut to 15 bytes */
    char     gateway[328];               /* the extension's metadata: the gateway's name */
};
/* the front packs it as "<6I16s328s" */
_Static_assert(sizeof(struct wh_agw_meta) == 368, "struct wh_agw_meta is the front's 368 bytes");

/* what warden-hooks read of one: the call as warden-proxy reports one
 * (struct wp_mcpreq: ok, why, method, name, rpc_id, notification,
 * traceparent, proto and the arguments at the policy's pointers; the rest 0,
 * and the body's length and digest the Warden's own), and two headers */
struct wh_agw {
    uint32_t magic;                      /* WH_MAGIC */
    uint32_t pad;
    uint64_t seq;
    char     trace[33];                  /* the traceparent header's trace ID, 32 lowercase hex ("" : none) */
    char     session[136];               /* Mcp-Session-Id, printable ASCII, cut to 135 bytes ("" : none) */
    char     pad2[7];
    struct wp_mcpreq m;
};

#endif
