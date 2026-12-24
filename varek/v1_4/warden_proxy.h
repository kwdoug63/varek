// SPDX-License-Identifier: MIT
// warden_proxy.h — v1.26: the egress proxy process
// (docs/security/v1.26-egress-proxy.md, "Implementation plan", step 2).
//
// The proxy is a mode of the Warden's own binary (`--proxy-helper`). The
// Warden starts it before the agent is forked, as root; it drops at once to
// its own unprivileged user (`--proxy-as`, never the agent's), keeps no
// capabilities, sets no-new-privileges, and closes every descriptor but its
// control socket. It runs in the host's network namespace and listens on
// 127.0.0.1:<port>; the agent's own namespace is empty, so the agent reaches
// the listener only through a socket the Warden hands it. It exits when the
// control socket closes, that is, when the Warden goes.
//
// The proxy only parses and relays. Every decision, record and dial is the
// Warden's (step 6).
//
// Step 4, the hand-off: a connect on a proxied port that no numeric rule
// allows (or to a synthetic address) is not dialed. The Warden binds a socket
// of the agent's kind to 127.0.0.1, announces the connection (WP_MSG_CONN),
// connects it to the listener and hands it to the agent. The proxy holds an
// announced connection and closes any other.
//
// Step 5: the proxy reads what the client sends with the bounded parsers of
// proxy_parse.c (a ClientHello's SNI, an HTTP Host, a CONNECT), within 10 s,
// and reports only the connection id, the kind, the name and the port
// (WP_MSG_REQUEST), or why it could not read one (WP_MSG_UNREADABLE, and the
// client is refused). It then waits for the Warden's verdict.

#ifndef VAREK_WARDEN_PROXY_H
#define VAREK_WARDEN_PROXY_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

/* Control messages (SOCK_SEQPACKET, one per datagram). */
enum { WP_MSG_READY = 1, WP_MSG_CONN = 2, WP_MSG_REQUEST = 3, WP_MSG_UNREADABLE = 4, WP_MSG_VERDICT = 5,
       WP_MSG_CLOSED = 6, WP_MSG_FLUSH = 7, WP_MSG_FLUSHED = 8, WP_MSG_VERDICT_UP = 9,
       /* v1.26.1, inspecting mode */
       WP_MSG_INSPECT = 10, WP_MSG_CA_NAME = 11, WP_MSG_CA_GO = 12, WP_MSG_BLOB = 13, WP_MSG_CA_DONE = 14,
       WP_MSG_HTTPREQ = 15, WP_MSG_REQVERDICT = 16, WP_MSG_HTTPBODY = 17,
       /* v1.28, credential release */
       WP_MSG_PH = 18, WP_MSG_CREDS = 19, WP_MSG_CREDS_OK = 20, WP_MSG_CREDFAIL = 21,
       /* v1.28 step 4: the run is revoked. Warden -> proxy: WP_MSG_REVOKE (a
        * struct wp_msg); the proxy clears every value and placeholder it
        * holds and closes every connection (each reported, why "revoked"),
        * then answers WP_MSG_REVOKED (a struct wp_creds; n: values it still
        * holds, 0) */
       WP_MSG_REVOKE = 22, WP_MSG_REVOKED = 23,
       /* v1.31 (docs/security/v1.31-standards.md, section 3): an MCP call,
        * struct wp_mcpreq and struct wp_mcpverdict below */
       WP_MSG_MCPREQ = 24, WP_MSG_MCPVERDICT = 25,
       /* v1.36 step 4: the proxy could not start, struct wp_startfail below */
       WP_MSG_STARTFAIL = 26,
       /* v1.42 step 3b: Warden -> proxy: the verdict a connection waits for
        * is held (a step_up rule's mode=hold): struct wp_heldnote below */
       WP_MSG_HELDNOTE = 27,
       /* v1.43: a gateway's setup without inspecting mode, struct
        * wp_gateway below; the proxy answers WP_MSG_GATEWAY_DONE */
       WP_MSG_GATEWAY = 28, WP_MSG_GATEWAY_DONE = 29,
       /* v1.43 (D4): Warden -> proxy: one credential's value, rotated during
        * the run (struct wp_credone, SCM_RIGHTS: the socket warden-secrets
        * has written it to). The proxy replaces that value only with a well
        * formed one, and answers WP_MSG_CREDONE_OK (struct wp_credone; ok
        * 1, or 0 and the old value kept) */
       WP_MSG_CREDONE = 30, WP_MSG_CREDONE_OK = 31,
       /* v1.48 step 2 (docs/security/v1.48-mcp-arguments.md, D4): Warden ->
        * proxy, once, before the agent runs: the pointers into a tools/call's
        * arguments that the policy's rules name (struct wp_argptrs below) */
       WP_MSG_ARGPTRS = 32,
       /* v1.48 step 4 (D5): proxy -> Warden, after a verdict that narrows
        * the call: the body it sent, or why it could not (struct wp_mcpsent) */
       WP_MSG_MCPSENT = 33 };

/* v1.48 step 2: the policy's argument pointers (vdp_mcp_policy_pointers:
 * every mcp rule's, each with its first token, sorted, each once; at most
 * WP_ARGP_MAX). For a tools/call, the proxy reads the call's arguments at
 * each (mcp_args.h) and reports what it found in WP_MSG_MCPREQ; the Warden
 * writes the object a rule decides on from them (from step 3). n 0: none. */
#define WP_ARGP_MAX 64
#define WP_ARGV_MAX 16384
struct wp_argptrs {
    uint32_t type;               /* WP_MSG_ARGPTRS */
    uint32_t n;
    char     ptr[WP_ARGP_MAX][257];
};

/* v1.43 (docs/security/v1.43-palantir-ontology-mcp.md, D3): with `mcp
 * gateway` and without `proxy inspect`, before the agent starts, Warden ->
 * proxy: WP_MSG_GATEWAY, the host's trust bundle (the proxy verifies gateway
 * servers against it); proxy -> Warden: WP_MSG_GATEWAY_DONE (ok, how many
 * roots it loaded, or why not). Under `proxy inspect` the CA's setup loads the
 * same bundle, and gateways use it. Only once a run. */
struct wp_gateway {
    uint32_t type;               /* WP_MSG_GATEWAY */
    uint32_t pad;
    char     bundle[1024];       /* NUL-terminated */
};
struct wp_gateway_done {
    uint32_t type;               /* WP_MSG_GATEWAY_DONE */
    uint32_t ok;
    uint32_t nroots;
    uint32_t pad;
    char     why[160];
};

/* v1.42 step 3b (docs/security/v1.42-step-up-defer.md): what connection id
 * waits for (a name, a request or an MCP call) is held until a person
 * answers or ms pass; the proxy waits that long, plus WP_HELD_SLACK_MS, for
 * its verdict, from now, instead of WP_VERDICT_MS. */
struct wp_heldnote {
    uint32_t type;               /* WP_MSG_HELDNOTE */
    uint32_t ms;                 /* at most 3,600,000 */
    uint64_t id;
};
#define WP_HELD_SLACK_MS 5000

/* v1.28 (docs/security/v1.28-credential-release.md, section 3). Before the
 * agent starts, Warden -> proxy: WP_MSG_PH, each credential's placeholder
 * (not a secret); then WP_MSG_CREDS with, as SCM_RIGHTS, one end of a
 * socket whose other end warden-secrets holds: the proxy reads n values
 * from it (struct ws_value, warden_secrets.h) into memory it locked before
 * dropping to its user, and answers WP_MSG_CREDS_OK (n: how many it holds;
 * 0: it failed). The Warden never sees a value. On an allowed request whose
 * rule names a credential, the verdict says which, and the header and
 * scheme; the proxy swaps the placeholder for the value there, or refuses
 * the request (WP_MSG_CREDFAIL, why) when the header does not hold exactly
 * the placeholder. */
#define WP_PH_MAX 128
struct wp_ph {
    uint32_t type;               /* WP_MSG_PH */
    uint32_t index;
    char     ph[WP_PH_MAX];      /* NUL-terminated */
};
struct wp_creds {
    uint32_t type;               /* WP_MSG_CREDS, WP_MSG_CREDS_OK */
    uint32_t n;
};
struct wp_credone {
    uint32_t type;               /* WP_MSG_CREDONE, WP_MSG_CREDONE_OK */
    uint32_t index;
    uint32_t ok;                 /* WP_MSG_CREDONE_OK */
    uint32_t pad;
};
struct wp_credfail {
    uint32_t type;               /* WP_MSG_CREDFAIL */
    uint32_t cred;               /* 1 + the credential's index */
    uint64_t id;
    uint64_t seq;
    char     why[96];            /* NUL-terminated */
};

/* v1.26.1, step 6: each request of an inspected connection is decided
 * before a byte of it is sent. Proxy -> Warden: WP_MSG_HTTPREQ, the request's
 * object (pp_request) and its body's framing, seq 1, 2, ... on the
 * connection. Warden -> proxy: WP_MSG_REQVERDICT for it. Proxy -> Warden,
 * after an allowed request's body (if it has one): WP_MSG_HTTPBODY, its
 * length and SHA-256, or that it passed max_body (then the connection is
 * cut). After a refusal the connection sends no more requests. */
enum { WP_BODY_NONE = 0, WP_BODY_LENGTH = 1, WP_BODY_CHUNKED = 2 };
struct wp_httpreq {
    uint32_t type;               /* WP_MSG_HTTPREQ */
    uint32_t body;               /* WP_BODY_* */
    uint64_t id;
    uint64_t seq;
    uint64_t body_len;           /* WP_BODY_LENGTH: the Content-Length */
    char     object[4096];       /* "METHOD scheme://name:port/path?query", NUL-terminated */
};
struct wp_reqverdict {
    uint32_t type;               /* WP_MSG_REQVERDICT */
    uint32_t allow;
    uint64_t id;
    uint64_t seq;
    uint64_t max_body;           /* the allowing rule's max_body= (0: none) */
    char     why[96];            /* a refusal: why, for the client's 403 (NUL-terminated) */
    /* v1.28: the credential the allowing rule names (1 + its index; 0: none),
     * the header it goes in, and the scheme before it ("" : the whole value) */
    uint32_t cred;
    char     hdr[65];
    char     scheme[33];
    /* v1.31: 1, the request is a POST to an MCP endpoint (a URL an mcp rule
     * names): not decided yet. The proxy reads its whole body (at most
     * max_body bytes) before sending anything, parses it (mcp_json.h),
     * checks the Mcp-Method and Mcp-Name headers against it, and reports
     * WP_MSG_MCPREQ; the Warden decides the call and answers
     * WP_MSG_MCPVERDICT, whose credential (not this one) the head gets */
    uint32_t mcp;
};

/* v1.31: proxy -> Warden, the MCP call a request makes. ok WP_MCP_OK: the
 * call read; otherwise why says what is wrong, and the Warden refuses it:
 * WP_MCP_UNREADABLE, not one JSON-RPC call (or the body did not arrive);
 * WP_MCP_HEADERS, an Mcp-Method or Mcp-Name header disagrees with the body;
 * WP_MCP_OVER, the body is over the limit the Warden gave. The body
 * (as sent: a chunked one with its framing) is reported by length and
 * SHA-256. Every string is NUL-terminated. */
enum { WP_MCP_UNREADABLE = 0, WP_MCP_OK = 1, WP_MCP_HEADERS = 2, WP_MCP_OVER = 3 };
/* v1.31 step 5: the bearer token in the call's Authorization header: none
 * (or another scheme), a credential's placeholder (the swap's), a JWT (its
 * claims read, its signature not checked: they can only refuse), an opaque
 * token, or one in a JWT's form whose parts cannot be read */
enum { WP_TOK_NONE = 0, WP_TOK_PLACEHOLDER = 1, WP_TOK_JWT = 2, WP_TOK_OPAQUE = 3, WP_TOK_MALFORMED = 4 };
#define WP_AUD_MAX 8
#define WP_ARGS_MAX 1536
struct wp_mcpreq {
    uint32_t type;               /* WP_MSG_MCPREQ */
    uint32_t ok;
    uint64_t id;
    uint64_t seq;                /* the request's (as in WP_MSG_HTTPREQ) */
    uint64_t body_len;
    uint8_t  sha256[32];
    uint32_t has_name, notification;
    char     why[96];
    char     method[256];
    char     name[4096];         /* params.name or params.uri, decoded UTF-8 */
    char     rpc_id[160];        /* the JSON-RPC id as written ("" : a notification) */
    char     traceparent[64];
    char     proto[64];          /* the MCP-Protocol-Version header ("" : none) */
    /* v1.31 step 5: the bearer token (never the token itself) */
    uint32_t token;              /* WP_TOK_* */
    uint32_t naud;               /* a JWT's audiences read */
    uint32_t aud_over;           /* more than WP_AUD_MAX, one too long, or one not a string */
    uint32_t has_exp;
    int64_t  exp;
    uint8_t  token_sha256[32];   /* of the token (WP_TOK_JWT, _OPAQUE, _MALFORMED) */
    char     token_why[72];      /* WP_TOK_MALFORMED: why */
    uint8_t  token_sin_sha256[32]; /* v1.31 review: WP_TOK_JWT: of its signing input (header.payload) */
    /* v1.43: params.arguments as written, at most WP_ARGS_MAX - 1 bytes, each
     * byte under 0x20 made a space; for an approver of a held call to see,
     * never decided on (args_len: their whole length; 0: none) */
    uint32_t args_len, args_shown;
    char     args[WP_ARGS_MAX];
    char     aud[WP_AUD_MAX][512];
    /* v1.48 step 2: a tools/call's arguments at the policy's pointers
     * (WP_MSG_ARGPTRS), in that order, read from the body the server acts on
     * (mcp_args.h). argk: MA_ARGS_NONE (no arguments: read as {}),
     * MA_ARGS_OBJECT or MA_ARGS_OTHER; and WP_ARGK_UNREAD when they were not
     * read (another method, no pointers, or the proxy could not: argwhy).
     * argtop: the object's members. Each argp[k]: state MA_ABSENT,
     * MA_PRESENT, MA_VALUE or MA_OVER; a value's kind MA_STRING (its decoded
     * bytes, in NFC) or MA_LITERAL (a number, true, false or null as
     * written), at argv[off, off + len). A value that does not fit in argv
     * is MA_OVER (a call that needs it is UNKNOWN). */
    uint32_t argk, argtop, argn, argv_len;
    struct { uint32_t state, kind, off, len; } argp[WP_ARGP_MAX];
    char     argwhy[72];
    uint8_t  argv[WP_ARGV_MAX];
    /* v1.57 step 2 (D6): params._meta's "openai/subject" and
     * "openai/session", as mcp_json.c read them ("" : absent) */
    char     oa_subject[136];
    char     oa_session[136];
};
#define WP_ARGK_UNREAD 9
/* v1.31: Warden -> proxy, the decision on an MCP call. Allowed: the head
 * (with the credential, as for WP_MSG_REQVERDICT) and the body are sent;
 * refused: the client gets a JSON-RPC error (code -32000, why) in an HTTP
 * 403, and the connection takes no more requests. */
struct wp_mcpverdict {
    uint32_t type;               /* WP_MSG_MCPVERDICT */
    uint32_t allow;
    uint64_t id;
    uint64_t seq;
    char     why[96];
    uint32_t cred;
    char     hdr[65];
    char     scheme[33];
    /* v1.48 step 4 (D5): the allowing rule's drops and sets, in its order
     * (mcp_args.h's ma_rewrite): the proxy narrows the body before it sends
     * it, and reports it (WP_MSG_MCPSENT); one it cannot narrow it refuses */
    uint32_t nmod;
    struct { uint32_t op; char ptr[257]; char val[129]; } mod[8];
    /* v1.57 step 2 (D7): a ChatGPT call's refused tools/call is answered
     * HTTP 200, a tool result marked isError whose text this is ("" : the
     * JSON-RPC error in a 403, as v1.31's) */
    char     hook_text[512];
};
/* v1.48 step 4: the narrowed body sent (ok 1: its JSON's length and SHA-256,
 * without a chunked body's framing), or not (ok 0: why; the call refused) */
struct wp_mcpsent {
    uint32_t type;               /* WP_MSG_MCPSENT */
    uint32_t ok;
    uint64_t id;
    uint64_t seq;
    uint64_t len;
    uint8_t  sha256[32];
    char     why[96];
};
struct wp_httpbody {
    uint32_t type;               /* WP_MSG_HTTPBODY */
    uint32_t exceeded;           /* 1: the body passed max_body: the connection was cut; review: 2, the
                                    connection ended before the body did (what was sent of it) */
    uint64_t id;
    uint64_t seq;
    uint64_t len;                /* bytes of the body as sent (a chunked body's framing included) */
    uint8_t  sha256[32];         /* of those bytes (exceeded: of those sent) */
};

struct wp_msg {                  /* proxy -> Warden: WP_MSG_READY */
    uint32_t type;
    uint32_t port;               /* the listener's port */
};

/* v1.36 step 4: proxy -> Warden, in place of WP_MSG_READY: the step of its
 * start that failed, and its errno (its stderr is /dev/null) */
struct wp_startfail {
    uint32_t type;               /* WP_MSG_STARTFAIL */
    int32_t  err;
    char     what[40];
};

/* Warden -> proxy, step 4: a connection the Warden is about to make to the
 * listener from 127.0.0.1:from_port, for the agent's connect to dest. Sent
 * before the connect, so the proxy has it by the time it accepts. A
 * connection the Warden did not announce is closed at once. */
struct wp_conn {
    uint32_t type;               /* WP_MSG_CONN */
    uint32_t from_port;
    uint64_t id;                 /* the Warden's connection id (records: proxy_conn) */
    int32_t  tid;                /* the agent's thread */
    uint32_t hook;               /* v1.57 step 2: 1, a ChatGPT call the Warden's front hands on (D2);
                                  * v1.58 step 2: 2, a Gemini one */
    char     dest[64];           /* the agent's destination, as decided ("a.b.c.d:port") */
    /* v1.57 step 2 (D3), a ChatGPT call: the header the verified user is
     * sent upstream in, and its value ("" : none) */
    char     user_hdr[65];
    char     user_val[256];
    char     pad2[7];
};

/* Proxy -> Warden, step 5: what a held connection asks for (WP_MSG_REQUEST:
 * kind, name, port), or why it could not be read (WP_MSG_UNREADABLE: kind,
 * why). Only these leave the proxy; never the bytes the client sent. */
struct wp_req {
    uint32_t type;
    uint32_t kind;               /* pp_kind_t */
    uint64_t id;
    uint32_t port;
    uint32_t pad;
    char     name[256];          /* NUL-terminated, a host name (the Warden checks it again) */
    char     why[96];            /* NUL-terminated */
};

/* Warden -> proxy: the decision on a WP_MSG_REQUEST. allow 1 carries the
 * socket the Warden dialed (SCM_RIGHTS): the proxy sends it what the client
 * sent and relays both ways. allow 0: the proxy refuses the client (a TLS
 * handshake_failure alert, or an HTTP 403). */
/* v1.43: what the proxy does with an allowed connection (wp_verdict.inspect):
 * relay it (SNI mode), inspect it (v1.26.1: terminate its TLS, or read its
 * plain HTTP), or serve it as an `mcp gateway` (read its plain HTTP as
 * inspecting mode does, and speak TLS to the server itself, verified against
 * the host's trust bundle; no certificate is minted) */
enum { WP_INSPECT_NONE = 0, WP_INSPECT_TLS = 1, WP_INSPECT_GATEWAY = 2 };
struct wp_verdict {
    uint32_t type;               /* WP_MSG_VERDICT */
    uint32_t allow;
    uint64_t id;
    uint32_t inspect;            /* v1.26.1: terminate TLS (inspecting mode, not a passthrough host); v1.43: WP_INSPECT_* */
    uint32_t port;               /* v1.43: a gateway's server port (its requests are read as https to it); else 0 */
};

/* Proxy -> Warden, step 7: a relayed connection ended (section 5: or the
 * upstream proxy refused it, "upstream_refused"). The byte counts are
 * the proxy's own (it is not trusted to count them; they are recorded as its
 * report). why: "closed" (both sides closed), "reset" (an error on either
 * side), "idle", "run_end" (closed when the run ended, on WP_MSG_FLUSH); v1.26
 * review: "refused_request" (a later HTTP request for another host, or not
 * a request, refused), "client_gone" (allowed, but the client had gone
 * before relaying began: nothing relayed). */
struct wp_close {
    uint32_t type;               /* WP_MSG_CLOSED */
    uint32_t upstream_status;    /* section 5, why "upstream_refused": its status (0: no reply) */
    uint64_t id;
    uint64_t bytes_up;           /* client -> server */
    uint64_t bytes_down;         /* server -> client */
    uint64_t ms;                 /* how long it was relayed */
    char     why[24];            /* NUL-terminated */
    /* v1.26.1, an inspected connection: the server's certificate (SHA-256
     * of its DER; zero if none was presented), and for server_tls and
     * client_tls why the handshake failed (OpenSSL's words) */
    uint32_t inspected;
    uint8_t  server_cert[32];
    char     tls_why[96];        /* NUL-terminated */
    /* step 7: how many requests the proxy reported on it (WP_MSG_HTTPREQ) */
    uint64_t requests;
    /* v1.57 step 2 (D6), a ChatGPT call: the server's answer as relayed,
     * head and body: its HTTP status (0: none read) and SHA-256 (of
     * bytes_down bytes) */
    uint32_t hook;
    uint32_t hook_status;
    uint8_t  hook_sha256[32];
};
/* Warden -> proxy, section 5: allow, with the socket the Warden dialed to
 * the upstream proxy (SCM_RIGHTS). The proxy asks it for name:port
 * (CONNECT), relays on a 2xx reply, and otherwise refuses the client and
 * reports the close as "upstream_refused" with the status. */
struct wp_verdict_up {
    uint32_t type;               /* WP_MSG_VERDICT_UP */
    uint32_t allow;
    uint64_t id;
    uint32_t port;
    uint32_t inspect;            /* v1.26.1: as in struct wp_verdict (v1.43: WP_INSPECT_*) */
    char     name[256];          /* NUL-terminated */
};

/* v1.26.1, inspecting mode, before the agent starts. Warden -> proxy:
 * WP_MSG_INSPECT (the run id, the host's trust bundle, how many names
 * follow), that many WP_MSG_CA_NAME (the names the CA may sign for), then
 * WP_MSG_CA_GO (a struct wp_msg). Proxy -> Warden: the CA certificate (PEM)
 * and the PKCS#12 trust store, each as WP_MSG_BLOB chunks in order, then
 * WP_MSG_CA_DONE. Only once a run. */
struct wp_inspect {
    uint32_t type;               /* WP_MSG_INSPECT */
    uint32_t nnames;
    char     run_id[48];         /* NUL-terminated */
    char     bundle[1024];       /* the host's trust bundle, NUL-terminated */
};
struct wp_ca_name {
    uint32_t type;               /* WP_MSG_CA_NAME */
    uint32_t excluded;           /* review: 1, a name the CA excludes (a passthrough host); 0, one it permits */
    char     name[256];          /* NUL-terminated host name */
};
enum { WP_BLOB_CA_PEM = 1, WP_BLOB_P12 = 2 };
#define WP_BLOB_CHUNK   16384
#define WP_BLOB_MAX     (8u << 20)
struct wp_blob {
    uint32_t type;               /* WP_MSG_BLOB */
    uint32_t kind;               /* WP_BLOB_* */
    uint32_t total, off, len;    /* the whole blob's length; this chunk's offset and length */
    uint32_t pad;
    uint8_t  data[WP_BLOB_CHUNK];
};
struct wp_ca_done {
    uint32_t type;               /* WP_MSG_CA_DONE */
    uint32_t ok;
    uint32_t secure_heap;        /* the CA key is in locked memory */
    uint32_t nroots;             /* certificates read from the host's bundle */
    char     why[160];           /* !ok: why, NUL-terminated */
};

/* Warden -> proxy, step 7: the run is ending: close every connection,
 * report each relayed one (WP_MSG_CLOSED), then answer WP_MSG_FLUSHED (a
 * struct wp_msg). */

#define WP_READ_MS       10000   /* a whole request within this, or refused */
#define WP_VERDICT_MS    60000   /* the Warden's verdict within this, or refused */
#define WP_MAX_ANNOUNCED 1024    /* announcements not yet accepted */
#define WP_ANNOUNCE_MS   10000   /* an announcement not accepted by then is dropped */
#define WP_MAX_HELD      1024    /* connections the proxy holds */

typedef struct {
    int      ctl;                /* the Warden's end of the control socket, -1: no proxy */
    pid_t    pid;                /* the proxy, as reported by it */
    unsigned port;               /* its listener on 127.0.0.1 */
    uid_t    uid;
    gid_t    gid;
    char     why[96];            /* v1.36 step 4: wp_start's failure, as the proxy reported it, or "" */
} wp_t;

/* Start the proxy as uid:gid. exe_fd: the warden-proxy binary, as the sealed
 * in-memory copy the Warden hashed (v1.26.1: see wp_load). Waits up to 5 s
 * for it to report its listener. 0, or -1 with errno set (and w->why, when
 * the proxy said which step of its start failed). */
int wp_start(wp_t *w, int exe_fd, uid_t uid, gid_t gid);

/* v1.26.1: read the warden-proxy binary at path into a sealed memfd (so what
 * runs is exactly what was hashed, whatever happens to the file after), with
 * its SHA-256 in hex. The file must be a regular file that neither its group
 * nor others may write. Returns the memfd, or -1 with the reason in why. */
int wp_load(const char *path, char sha256_hex[65], char *why, size_t wn);

/* v1.28: give the proxy each credential's placeholder, then one end of the
 * socket warden-secrets writes the values to, and wait (up to timeout_ms)
 * for it to say it holds all n. 0, or -1 with why. */
int wp_creds(const wp_t *w, size_t n, char (*const ph)[WP_PH_MAX], int fd, int timeout_ms, char *why, size_t wn);

/* Step 4: announce a hand-off (see struct wp_conn). Never blocks. 0, or -1
 * with errno set (the proxy is gone, or its control socket is full). */
int wp_announce(const wp_t *w, uint64_t id, unsigned from_port, pid_t tid, const char *dest);
/* v1.57 step 2 (D2): announce a ChatGPT call's connection (from the Warden
 * itself, for its front): the proxy refuses an Authorization header or the
 * user's header on it, sends the user header (user_hdr "" : none), takes one
 * request, and answers a refused tools/call as the verdict's hook_text says.
 * v1.58 step 2: gemini, a Gemini call's: the proxy's reasons name Gemini */
int wp_announce_hook(const wp_t *w, uint64_t id, unsigned from_port, const char *dest, const char *user_hdr,
                     const char *user_val, bool gemini);

/* Step 5: tell the proxy the verdict on connection id. Never blocks. 0 or -1. */
int wp_verdict(const wp_t *w, uint64_t id, bool allow);
/* v1.26.1: why a close report may give for an inspected connection, beyond
 * the others: the server's certificate or handshake failed (server_tls), the
 * client's handshake failed (client_tls), a handshake took over WP_READ_MS
 * (tls_timeout), or a body passed its rule's max_body (max_body: cut). */

/* v1.26.1: inspecting mode's setup, before the agent starts (see struct
 * wp_inspect): send the run id, the trust bundle's path and the names, and
 * receive the CA certificate (PEM) and the PKCS#12 trust store (malloc'd).
 * Waits up to 15 s. 0, or -1 with why. */
/* v1.43: a gateway's setup without inspecting mode (struct wp_gateway):
 * 0 with *nroots, or -1 with why */
int wp_gateway_setup(const wp_t *w, const char *bundle, int *nroots, char *why, size_t wn);
/* v1.48 step 2: the policy's argument pointers (n <= WP_ARGP_MAX), sent
 * once before the agent runs. 0, or -1 (the proxy did not take them). */
int wp_argptrs(const wp_t *w, char (*const ptrs)[257], size_t n);
int wp_inspect_setup(const wp_t *w, const char *run_id, const char *bundle, char *const *names,
                     size_t nnames, const char (*excl)[254], size_t nexcl, unsigned char **pem, size_t *pem_len, unsigned char **p12,
                     size_t *p12_len, int *secure_heap, int *nroots, char *why, size_t wn);

/* The helper's own entry point, after it has dropped its privileges: serve
 * on the control socket fd until it closes. Returns the exit status. */
int wp_helper_main(int ctl);

#endif /* VAREK_WARDEN_PROXY_H */
