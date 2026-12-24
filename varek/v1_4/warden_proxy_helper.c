// SPDX-License-Identifier: MIT
// warden_proxy_helper.c — v1.26: the egress proxy process (v1.26.1: its own
// binary, warden-proxy, which the Warden starts; see warden_proxy.h). It
// reads what clients send, reports names to the Warden over its control
// socket (descriptor 3), and relays the sockets the Warden passes back.

#include "warden_proxy.h"
#include "proxy_parse.h"
#include "warden_secrets.h"     /* v1.28: struct ws_value */

/* v1.41: the Defense build (VAREK_NO_TLS_INSPECT) compiles inspecting mode
 * (v1.26.1) out of this program. What is left reads ClientHellos, CONNECTs
 * and plain HTTP heads, asks the Warden, and relays bytes: it contains no TLS
 * and no cryptography, and links no TLS or crypto library. In the core build
 * inspecting mode is here, on the host's OpenSSL. */
#ifndef VAREK_NO_TLS_INSPECT
#include "proxy_ca.h"
#include "varek_fips.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#define WP_CLEANSE OPENSSL_cleanse
#else
#define WP_CLEANSE explicit_bzero
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int64_t mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* The proxy's state: announcements waiting for their connection, and the
 * connections it holds. A held connection is read (step 5) until the parser
 * has a name, then waits for the Warden's verdict. */
struct wp_ann  { bool used; uint32_t from_port; unsigned dport; uint64_t id; int64_t at;
                 bool hook; char user_hdr[65]; char user_val[256];       /* v1.57 step 2: a ChatGPT call's */
                 bool gemini; };                                          /* v1.58 step 2: or a Gemini one's */
enum { WH_READING = 0, WH_WAITING = 1, WH_RELAY = 2, WH_UPSTREAM = 3, WH_TLS = 4 /* v1.26.1 */ };
/* v1.26.1, step 4: an inspected connection's stages: the server's handshake
 * (verified), then the client's (with a leaf from the run's CA), then its
 * first request, then the answer flushed */
enum { TS_SERVER = 0, TS_CLIENT = 1, TS_RELAY = 2, TS_FINAL = 3 };
/* step 6: the request gate of an inspected connection: read a request's
 * head, wait for the Warden's verdict, pass its body as framed */
enum { IG_HEAD = 0, IG_WAIT = 1, IG_LENGTH = 2, IG_CHUNKED = 3, IG_STOP = 4,
       IG_MCPBODY = 5, IG_MCPWAIT = 6 };       /* v1.31: an MCP call's body being read; its verdict awaited */
#define WP_COUT_BUF 65536        /* TLS bytes to the client, waiting for the socket */
#define WP_RELAY_BUF   32768     /* each direction */
#define WP_RELAY_IDLE  3600000   /* a relayed connection idle this long is closed */
struct wp_held {
    int       fd;
    uint64_t  id;
    unsigned  dport;             /* the port the agent connected to */
    int       state;
    bool      acked;             /* its CONNECT was answered */
    pp_kind_t kind;
    int64_t   since;             /* accepted, or (waiting) asked */
    int64_t   wait_ms;           /* v1.42 step 3b: a held verdict's wait (0: WP_VERDICT_MS) */
    uint8_t  *buf;               /* what it sent, up to PP_IN_MAX; relaying: client -> server */
    size_t    len, off;          /* relaying: buf[off, len) is still to send */
    size_t    skip;              /* bytes of buf the server is not sent (an answered CONNECT) */
    /* step 6: relaying */
    int       up;                /* the socket the Warden dialed, or -1 */
    uint8_t  *down;              /* server -> client */
    size_t    dlen, doff;
    bool      eof_c, eof_s;      /* the client's, the server's side has closed */
    bool      shut_s, shut_c;    /* the close was passed on to the server, the client */
    uint64_t  bytes_up, bytes_down;
    unsigned  up_status;         /* section 5: the upstream's reply status */
    int64_t   relay_at;          /* when relaying began */
    const char *why;             /* step 7: why the relay ended */
    /* v1.26 review: plain HTTP is checked request by request. Client bytes
     * are passed on only up to fwd: the heads read so far (each for the
     * name and port decided) and their bodies. */
    char      name[PP_NAME_MAX + 1]; /* the name decided */
    int       gate;              /* WG_OPEN (TLS, CONNECT: not read), WG_HEAD, WG_LENGTH, WG_CHUNKED */
    size_t    fwd;
    uint64_t  body_left;
    pp_chunked_t ck;
    bool      refused;           /* a later request was refused: no more is read from the client */
    /* v1.26.1, step 4: inspecting mode */
    bool      inspect;           /* terminate its TLS */
    bool      gateway;           /* v1.43: an `mcp gateway`: plain HTTP from the client, TLS to the server */
    unsigned  rport;             /* the port decided (a CONNECT's own) */
    int       tstage;            /* TS_* */
    short     swant;             /* the server handshake waits for this (POLLIN, POLLOUT) */
#ifndef VAREK_NO_TLS_INSPECT
    SSL      *ss, *cs;           /* toward the server (on up), toward the client (memory BIOs) */
    BIO      *crb, *cwb;         /* the client's TLS bytes in, out */
#endif
    uint8_t   server_cert[32];   /* SHA-256 of the server's certificate */
    char      tls_why[96];
    /* step 6: relaying, each request decided */
    uint8_t  *cout;              /* TLS bytes for the client */
    size_t    colen, cooff;
    int       ig;                /* IG_* */
    uint64_t  seq;               /* requests reported */
    size_t    pend_head;         /* the request waiting for its verdict: its head's length */
    int       pend_body;         /* its framing (WP_BODY_*) */
    uint64_t  pend_blen;
    uint64_t  max_body, body_n;  /* the allowed request's max_body, its body's bytes so far */
#ifndef VAREK_NO_TLS_INSPECT
    EVP_MD_CTX *bh;              /* their SHA-256 */
#endif
    bool      s_shut;            /* the server was told no more (close_notify, or SHUT_WR) */
    bool      c_sock_eof;        /* TLS: the client's socket has closed */
    bool      cut;               /* the connection is cut (max_body): no close_notify */
    bool      s_trunc;           /* review: the server's TLS ended without close_notify */
    int64_t   stop_at;           /* the gate stopped (a refusal): when */
    /* v1.28: a credential was swapped into buf (it is wiped as it is sent,
     * and when freed); bufcap: buf's size when it was grown for one */
    bool      credbuf;
    size_t    bufcap;
    /* v1.31: an MCP call's body as framed (held until the call is decided),
     * its limit, the call's JSON-RPC id (for the error a refusal gets) */
    uint8_t  *mbody;
    size_t    mlen, mcap;
    uint64_t  mlimit;
    char      mcp_id[160];
    bool      mcp_refused;
    /* v1.57 step 2 (D2, D6, D7): a ChatGPT call the Warden handed its front:
     * one request; no Authorization or user header from the front; the user
     * header sent; a refused tools/call's answer text; the server's answer
     * hashed, and its status */
    bool      hook;
    bool      gemini;                    /* v1.58 step 2: a Gemini call: its refusals say so */
    char      user_hdr[65];
    char      user_val[256];
    char      hook_text[512];
#ifndef VAREK_NO_TLS_INSPECT
    EVP_MD_CTX *rh;
#endif
    uint8_t   rfirst[16];
    size_t    rfirst_n;
    uint32_t  hook_status;
    uint8_t   hook_sha[32];
};
enum { WG_OPEN = 0, WG_HEAD, WG_LENGTH, WG_CHUNKED };
static struct wp_ann  g_ann[WP_MAX_ANNOUNCED];
static struct wp_held g_held[WP_MAX_HELD];
static int g_nheld = 0;
static int g_max_held = WP_MAX_HELD;   /* v1.26 review: fewer if the descriptor limit is lower */
static int g_ctl = -1;

/* v1.28: the credentials' values (locked in main, before the drop to the
 * proxy's user; never dumped), their lengths, and their placeholders */
static unsigned char *g_cv;
static size_t g_cv_len[WS_MAX_CREDS];
static char g_ph[WS_MAX_CREDS][WP_PH_MAX];
static bool g_cv_locked;
static bool g_px_revoked;            /* v1.28 step 4: the run was revoked */
static bool g_moved;                 /* the last pass moved something (main loop; v1.26.1) */

/* Step 7: a relayed connection ends: report it (bytes each way, how long). */
static void report_close(const struct wp_held *h, const char *why) {
    struct wp_close m;
    memset(&m, 0, sizeof m);
    m.type = WP_MSG_CLOSED;
    m.upstream_status = h->up_status;
    m.id = h->id;
    m.bytes_up = h->bytes_up;
    m.bytes_down = h->bytes_down;
    int64_t d = mono_ms() - h->relay_at;
    m.ms = d > 0 ? (uint64_t)d : 0;
    snprintf(m.why, sizeof m.why, "%s", why);
    if (h->inspect) {                                /* v1.26.1 */
        m.inspected = 1;
        memcpy(m.server_cert, h->server_cert, sizeof m.server_cert);
        snprintf(m.tls_why, sizeof m.tls_why, "%s", h->tls_why);
        m.requests = h->seq;
    }
    if (h->hook) {                                   /* v1.57 step 2 */
        m.hook = 1;
        m.hook_status = h->hook_status;
        memcpy(m.hook_sha256, h->hook_sha, sizeof m.hook_sha256);
    }
    (void)send(g_ctl, &m, sizeof m, MSG_NOSIGNAL);   /* blocking: a close report is never dropped */
}

#ifndef VAREK_NO_TLS_INSPECT
static void report_body(struct wp_held *h, int exceeded);
static void mcp_report_gone(struct wp_held *h);      /* v1.31: warden_proxy_mcp.inc.c */
#endif

static void held_drop(int k) {
#ifndef VAREK_NO_TLS_INSPECT
    /* review: an allowed body still being sent when the connection ends: what
     * was sent of it, reported before the close (the Warden requires it) */
    if (g_held[k].bh) report_body(&g_held[k], 2);
    /* v1.31: an MCP call whose body did not all arrive: reported (refused) */
    if (g_held[k].ig == IG_MCPBODY && g_held[k].state == WH_TLS) mcp_report_gone(&g_held[k]);
    /* v1.57 step 2: a ChatGPT call's answer, as relayed: its SHA-256 */
    if (g_held[k].hook) {
        unsigned int hl = 0;
        if (!g_held[k].rh && (g_held[k].rh = EVP_MD_CTX_new()) && !EVP_DigestInit_ex(g_held[k].rh, EVP_sha256(), NULL)) {
            EVP_MD_CTX_free(g_held[k].rh);
            g_held[k].rh = NULL;
        }
        if (g_held[k].rh) (void)EVP_DigestFinal_ex(g_held[k].rh, g_held[k].hook_sha, &hl);
        EVP_MD_CTX_free(g_held[k].rh);
        g_held[k].rh = NULL;
    }
#endif
    free(g_held[k].mbody);
    if (g_held[k].state == WH_UPSTREAM)            /* the run ended while asking the upstream */
        report_close(&g_held[k], g_held[k].why ? g_held[k].why : "upstream_refused");
    else if (g_held[k].state == WH_RELAY) report_close(&g_held[k], g_held[k].why ? g_held[k].why : "closed");
    else if (g_held[k].state == WH_TLS) report_close(&g_held[k], g_held[k].why ? g_held[k].why : "reset");
#ifndef VAREK_NO_TLS_INSPECT
    if (g_held[k].ss && SSL_is_init_finished(g_held[k].ss) && !g_held[k].cut && !g_held[k].s_shut)
        (void)SSL_shutdown(g_held[k].ss);            /* v1.26.1: a close_notify to the server */
    EVP_MD_CTX_free(g_held[k].bh);
#endif
    free(g_held[k].cout);
#ifndef VAREK_NO_TLS_INSPECT
    SSL_free(g_held[k].ss);                          /* (the client's SSL frees its BIOs) */
    SSL_free(g_held[k].cs);
#endif
    close(g_held[k].fd);
    /* v1.30 (the RHEL 9 sweep): a cut connection (max_body) ends at the
     * server with a FIN after what was let through, not a reset. What the
     * server sent that the proxy never read (a TLS 1.3 server's session
     * tickets) is discarded first: closing a socket with unread data sends
     * a reset, which can make the server drop what it has not yet read. */
    if (g_held[k].up >= 0 && g_held[k].cut) {
        char drain[4096];
        (void)shutdown(g_held[k].up, SHUT_WR);
        for (int i = 0; i < 64 && recv(g_held[k].up, drain, sizeof drain, MSG_DONTWAIT) > 0; i++) { }
    }
    if (g_held[k].up >= 0) close(g_held[k].up);
    if (g_held[k].credbuf && g_held[k].buf)
        WP_CLEANSE(g_held[k].buf, g_held[k].bufcap ? g_held[k].bufcap : PP_IN_MAX);   /* v1.28 */
    free(g_held[k].buf);
    free(g_held[k].down);
    g_held[k] = g_held[--g_nheld];
}

#ifndef VAREK_NO_TLS_INSPECT
/* v1.26.1: an inspected client whose handshake has not begun: a fatal
 * handshake_failure alert, in the clear */
static void held_refuse_alert(struct wp_held *h) {
    static const uint8_t alert[] = { 21, 3, 3, 0, 2, 2, 40 };
    /* v1.43: a gateway's client speaks plain HTTP: the server could not be
     * verified (or reached in TLS), said in HTTP */
    static const char bad_gw[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 51\r\n"
                                 "Connection: close\r\n\r\nVAREK: the MCP server's TLS could not be verified.\n";
    if (h->gateway) (void)send(h->fd, bad_gw, sizeof bad_gw - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    else (void)send(h->fd, alert, sizeof alert, MSG_DONTWAIT | MSG_NOSIGNAL);
}
#endif

/* Tell the client no, in its own protocol, and close. */
static void held_refuse(int k) {
    static const uint8_t alert[] = { 21, 3, 3, 0, 2, 2, 40 };          /* fatal handshake_failure */
    static const char forbidden[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    struct wp_held *h = &g_held[k];
    if (h->kind == PP_KIND_TLS || (h->kind == PP_KIND_CONNECT && h->acked))
        (void)send(h->fd, alert, sizeof alert, MSG_DONTWAIT | MSG_NOSIGNAL);
    else if (h->kind == PP_KIND_HTTP || h->kind == PP_KIND_CONNECT)
        (void)send(h->fd, forbidden, sizeof forbidden - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    held_drop(k);
}

/* Report a connection to the Warden: its name (WP_MSG_REQUEST) or why it
 * could not be read (WP_MSG_UNREADABLE). */
static void report(const struct wp_held *h, uint32_t type, const pp_result_t *r, const char *why) {
    struct wp_req m;
    memset(&m, 0, sizeof m);
    m.type = type;
    m.kind = (uint32_t)(r ? r->kind : h->kind);
    m.id = h->id;
    if (type == WP_MSG_REQUEST) {
        m.port = r->port;
        snprintf(m.name, sizeof m.name, "%s", r->name);
    } else {
        snprintf(m.why, sizeof m.why, "%s", why);
    }
    /* v1.26 review: blocking, as report_close: a report the control socket
     * had no room for was dropped, and its connection waited, unrecorded */
    (void)send(g_ctl, &m, sizeof m, MSG_NOSIGNAL);
}

/* v1.26 review: an allowed connection the proxy could not relay (the client
 * had gone, or relaying could not start): the Warden counted it open, so
 * report its close, with nothing relayed. */
static void report_gone(uint64_t id) {
    struct wp_close m;
    memset(&m, 0, sizeof m);
    m.type = WP_MSG_CLOSED;
    m.id = id;
    snprintf(m.why, sizeof m.why, "client_gone");
    (void)send(g_ctl, &m, sizeof m, MSG_NOSIGNAL);
}

static int held_find(uint64_t id) {
    for (int k = 0; k < g_nheld; k++) if (g_held[k].id == id) return k;
    return -1;
}

/* Step 6: the Warden dialed the server for held connection k (fd): send it
 * what the client sent (after an answered CONNECT, what followed it), then
 * relay both ways. 0, or -1. */
static int held_relay(int k, int fd) {
    struct wp_held *h = &g_held[k];
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    if (!(h->down = malloc(WP_RELAY_BUF))) return -1;
    if (!h->buf && !(h->buf = malloc(PP_IN_MAX))) return -1;
    h->up = fd;
    h->off = h->skip;
    h->fwd = h->kind == PP_KIND_HTTP ? h->skip : h->len;   /* HTTP: each head read before it is sent */
    h->gate = h->kind == PP_KIND_HTTP ? WG_HEAD : WG_OPEN;
    h->state = WH_RELAY;
    h->since = h->relay_at = mono_ms();
    return 0;
}

/* Section 5: the Warden dialed the upstream proxy for held connection k:
 * ask it for name:port; relaying starts when it answers 2xx (held_upstream). */
static int held_relay_up(int k, int fd, const char *name, unsigned port) {
    if (held_relay(k, fd) < 0) return -1;
    struct wp_held *h = &g_held[k];
    char req[600];
    int rl = snprintf(req, sizeof req, "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\n\r\n", name, port, name, port);
    if (rl <= 0 || (size_t)rl >= sizeof req ||
        send(h->up, req, (size_t)rl, MSG_DONTWAIT | MSG_NOSIGNAL) != rl) return -1;
    h->state = WH_UPSTREAM;
    h->since = mono_ms();
    return 0;
}

#ifndef VAREK_NO_TLS_INSPECT
static bool tls_begin(int k);                     /* v1.26.1, below */
#endif

/* Section 5: bytes from the upstream while waiting for its reply. False when
 * the connection is done (refused: reported, and the client refused). */
static bool held_upstream(int k) {
    struct wp_held *h = &g_held[k];
    ssize_t n = recv(h->up, h->down + h->dlen, WP_RELAY_BUF - h->dlen, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
    if (n > 0) h->dlen += (size_t)n;
    unsigned st;
    size_t len;
    const char *why;
    pp_status_t ps = n <= 0 ? PP_REFUSE : pp_upstream_reply(h->down, h->dlen, &st, &len, &why);
    if (n <= 0) st = 0;
    if (ps == PP_MORE && h->dlen < WP_RELAY_BUF) return true;
    if (ps != PP_OK) {
        h->up_status = st;
        return false;                                  /* held_drop reports upstream_refused */
    }
    h->up_status = st;
    h->doff = len;                                     /* what follows the reply is the server's */
    if (h->doff == h->dlen) h->doff = h->dlen = 0;
    h->state = WH_RELAY;
    h->since = h->relay_at = mono_ms();
#ifndef VAREK_NO_TLS_INSPECT
    /* v1.26.1: an inspected connection: TLS to the server through the tunnel
     * (the server sends nothing before the ClientHello it is owed) */
    if (h->inspect) {
        if (h->dlen) { h->why = "server_tls"; snprintf(h->tls_why, sizeof h->tls_why, "the server spoke first"); }
        return h->dlen == 0 && tls_begin(k);
    }
#endif
    return true;
}

/* v1.26 review: a request the gate refuses. What came before it is still
 * sent, and the server's reply to it relayed; nothing after it is: the
 * client is treated as closed there, and the close is recorded as
 * "refused_request". */
static void gate_refuse(struct wp_held *h) {
    h->refused = true;
    h->len = h->fwd;
    h->eof_c = true;
}

/* v1.26 review: let through the client's bytes that are whole requests for
 * the name and port decided: each head is read (as the first was) before a
 * byte of it is sent, and its body is passed as its framing says. A request
 * for another host, or one that cannot be read, stops it (gate_refuse). */
static bool held_gate(struct wp_held *h) {
    while (h->fwd < h->len) {
        if (h->gate == WG_OPEN) { h->fwd = h->len; break; }
        if (h->gate == WG_HEAD) {
            pp_result_t r;
            pp_status_t st = pp_parse(h->buf + h->fwd, h->len - h->fwd, h->dport, false, &r);
            if (st == PP_MORE) {
                if (h->len - h->fwd >= PP_HTTP_MAX) gate_refuse(h);
                break;
            }
            if (st != PP_OK || r.kind != PP_KIND_HTTP || strcmp(r.name, h->name) || r.port != h->dport) {
                gate_refuse(h);                         /* another host, or not a request */
                break;
            }
            h->fwd += r.head_len;
            h->gate = r.body == PP_BODY_LENGTH && r.body_len ? WG_LENGTH :
                      r.body == PP_BODY_CHUNKED ? WG_CHUNKED : WG_HEAD;
            h->body_left = r.body_len;
            memset(&h->ck, 0, sizeof h->ck);
        } else if (h->gate == WG_LENGTH) {
            uint64_t take = h->len - h->fwd < h->body_left ? h->len - h->fwd : h->body_left;
            h->fwd += (size_t)take;
            h->body_left -= take;
            if (!h->body_left) h->gate = WG_HEAD;
        } else {
            bool done;
            long c = pp_chunked_feed(&h->ck, h->buf + h->fwd, h->len - h->fwd, &done);
            if (c < 0) { gate_refuse(h); break; }
            h->fwd += (size_t)c;
            if (done) h->gate = WG_HEAD;
        }
    }
    return true;
}

/* Move what can be moved on relayed connection k; false when it is done. */
static bool held_pump(int k, short crev, short srev) {
    struct wp_held *h = &g_held[k];
    h->why = "reset";
    if ((crev | srev) & POLLNVAL) return false;
    bool moved = false;
    /* client -> server: only what the gate let through (up to fwd) */
    if (!held_gate(h)) return false;
    if (h->off < h->fwd) {
        ssize_t n = send(h->up, h->buf + h->off, h->fwd - h->off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return false;
        if (n > 0) { h->off += (size_t)n; h->bytes_up += (uint64_t)n; moved = true; }
    }
    if (h->off > 0 && h->off == h->fwd) {          /* sent: keep only what is not yet let through */
        memmove(h->buf, h->buf + h->off, h->len - h->off);
        h->len -= h->off;
        h->fwd -= h->off;
        h->off = 0;
    }
    if (!h->eof_c && h->len < PP_IN_MAX && (crev & (POLLIN | POLLHUP | POLLERR))) {
        ssize_t n = recv(h->fd, h->buf + h->len, PP_IN_MAX - h->len, MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) h->eof_c = true;
        else if (n > 0) { h->len += (size_t)n; moved = true; if (!held_gate(h)) return false; }
    }
    /* server -> client */
    if (h->doff < h->dlen) {
        ssize_t n = send(h->fd, h->down + h->doff, h->dlen - h->doff, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return false;
        if (n > 0) { h->doff += (size_t)n; h->bytes_down += (uint64_t)n; moved = true; }
        if (h->doff == h->dlen) h->doff = h->dlen = 0;
    }
    if (!h->eof_s && h->dlen < WP_RELAY_BUF && (srev & (POLLIN | POLLHUP | POLLERR))) {
        ssize_t n = recv(h->up, h->down + h->dlen, WP_RELAY_BUF - h->dlen, MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) h->eof_s = true;
        else if (n > 0) { h->dlen += (size_t)n; moved = true; }
    }
    /* a side that closed, once what it sent is passed on, closes the other's write side */
    if (h->eof_c && h->off == h->len && !h->shut_s) { shutdown(h->up, SHUT_WR); h->shut_s = true; }
    if (h->eof_c && h->len > h->fwd && h->off == h->fwd) {
        gate_refuse(h);                              /* closed in the middle of a request */
        if (!h->shut_s) { shutdown(h->up, SHUT_WR); h->shut_s = true; }
    }
    if (h->eof_s && h->doff == h->dlen && !h->shut_c) { shutdown(h->fd, SHUT_WR); h->shut_c = true; }
    int64_t now = mono_ms();
    if (moved) h->since = now;
    h->why = h->refused ? "refused_request" : "closed";
    if (h->shut_s && h->shut_c) return false;
    h->why = "idle";
    return now - h->since <= WP_RELAY_IDLE;
}

#ifndef VAREK_NO_TLS_INSPECT
/* v1.26.1: inspecting mode. The run's CA, made once, on WP_MSG_CA_GO. */
static pca_t g_ca;
static bool  g_inspect, g_ca_made;
/* v1.43: without inspecting mode, the roots and the context gateways verify
 * their servers with (WP_MSG_GATEWAY); with it, the CA's (g_ca.sctx) */
static pca_t g_gw;
static bool  g_gw_ready;
static char  g_ca_run[48], g_ca_bundle[1024];
static char *g_ca_names[PCA_MAX_NAMES];
static size_t g_ca_nnames, g_ca_want;
static char *g_ca_excl[PCA_MAX_NAMES];            /* review: the names the CA excludes */
static size_t g_ca_nexcl;

static int send_blob(int ctl, uint32_t kind, const unsigned char *d, size_t n) {
    static struct wp_blob b;
    for (size_t off = 0; off < n; off += WP_BLOB_CHUNK) {
        memset(&b, 0, sizeof b);
        b.type = WP_MSG_BLOB;
        b.kind = kind;
        b.total = (uint32_t)n;
        b.off = (uint32_t)off;
        b.len = (uint32_t)(n - off < WP_BLOB_CHUNK ? n - off : WP_BLOB_CHUNK);
        memcpy(b.data, d + off, b.len);
        if (send(ctl, &b, sizeof b, MSG_NOSIGNAL) != (ssize_t)sizeof b) return -1;
    }
    return 0;
}

static void ca_go(int ctl) {
    struct wp_ca_done d;
    memset(&d, 0, sizeof d);
    d.type = WP_MSG_CA_DONE;
    unsigned char *pem = NULL, *p12 = NULL;
    size_t pl = 0, ql = 0;
    if (!g_inspect || g_ca_made || g_ca_nnames != g_ca_want)
        snprintf(d.why, sizeof d.why, "the setup messages were not as expected");
    else if (pca_init(&g_ca), pca_load_roots(&g_ca, g_ca_bundle, d.why, sizeof d.why) < 0) { }
    else if (pca_make_ca(&g_ca, g_ca_run, g_ca_names, g_ca_nnames, g_ca_excl, g_ca_nexcl, PCA_VALID_S,
                         d.why, sizeof d.why) < 0) { }
    else if (pca_tls_init(&g_ca, d.why, sizeof d.why) < 0) { }     /* step 4 */
    else if (pca_pem(&g_ca, &pem, &pl) < 0 || pca_p12(&g_ca, &p12, &ql) < 0 || pl > WP_BLOB_MAX || ql > WP_BLOB_MAX)
        snprintf(d.why, sizeof d.why, "encoding the CA and the trust store");
    else if (send_blob(ctl, WP_BLOB_CA_PEM, pem, pl) < 0 || send_blob(ctl, WP_BLOB_P12, p12, ql) < 0)
        snprintf(d.why, sizeof d.why, "sending the CA to the Warden");
    else {
        d.ok = 1;
        d.secure_heap = (uint32_t)g_ca.secure_heap;
        d.nroots = (uint32_t)pca_nroots(&g_ca);
        g_ca_made = true;
    }
    free(pem);
    free(p12);
    (void)send(ctl, &d, sizeof d, MSG_NOSIGNAL);
}


/* ---- v1.26.1, steps 4 and 6: an inspected connection ---- */

static void tls_err(struct wp_held *h, const char *why, const char *what) {
    h->why = why;
    unsigned long e = ERR_get_error();
    char b[120] = "";
    if (e) ERR_error_string_n(e, b, sizeof b);
    const char *r = e ? ERR_reason_error_string(e) : NULL;
    snprintf(h->tls_why, sizeof h->tls_why, "%.40s%s%.50s", what, r || e ? ": " : "", r ? r : b);
    ERR_clear_error();
}

/* The client's TLS bytes out: OpenSSL's output into cout, cout to the
 * socket. -1 on an error sending. */
static int c_flush(struct wp_held *h) {
    if (!h->cs) return 0;
    if (h->cooff == h->colen) h->cooff = h->colen = 0;
    while (h->colen < WP_COUT_BUF && BIO_ctrl_pending(h->cwb) > 0) {
        int n = BIO_read(h->cwb, h->cout + h->colen, (int)(WP_COUT_BUF - h->colen));
        if (n <= 0) break;
        h->colen += (size_t)n;
    }
    if (h->cooff < h->colen) {
        ssize_t n = send(h->fd, h->cout + h->cooff, h->colen - h->cooff, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        if (n > 0) h->cooff += (size_t)n;
    }
    return 0;
}

static bool c_pending(const struct wp_held *h) {
    return h->cs ? h->cooff < h->colen || BIO_ctrl_pending(h->cwb) > 0 : h->doff < h->dlen;
}

/* The client's bytes in (TLS: through its memory BIO), as plaintext into buf. */
static void c_read(struct wp_held *h, short crev) {
    if (h->eof_c) return;
    if (h->cs) {
        if ((crev & (POLLIN | POLLHUP | POLLERR)) && BIO_ctrl_pending(h->crb) < 65536) {
            uint8_t b[16384];
            ssize_t n = recv(h->fd, b, sizeof b, MSG_DONTWAIT);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                h->c_sock_eof = true;
                BIO_set_mem_eof_return(h->crb, 0);    /* what is buffered is still read */
            } else if (n > 0) (void)BIO_write(h->crb, b, (int)n);
        }
        if (h->tstage != TS_RELAY) return;
        while (h->len < PP_IN_MAX) {
            /* review: the client's socket closed (perhaps only its sending
             * half) and all it sent is read: done reading, without the
             * SSL_read that would fail on the EOF and leave the connection
             * unable to send the client the server's answers */
            if (h->c_sock_eof && !BIO_ctrl_pending(h->crb) && !SSL_pending(h->cs)) { h->eof_c = true; break; }
            ERR_clear_error();
            int r = SSL_read(h->cs, h->buf + h->len, (int)(PP_IN_MAX - h->len));
            if (r > 0) { h->len += (size_t)r; continue; }
            int e = SSL_get_error(h->cs, r);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) h->eof_c = true;
            break;
        }
        ERR_clear_error();
        return;
    }
    if (!(crev & (POLLIN | POLLHUP | POLLERR)) || h->len >= PP_IN_MAX) return;
    ssize_t n = recv(h->fd, h->buf + h->len, PP_IN_MAX - h->len, MSG_DONTWAIT);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) h->eof_c = true;
    else if (n > 0) h->len += (size_t)n;
}

/* The server's bytes (plaintext) to the client. -1 on an error. */
static int c_write(struct wp_held *h) {
    if (h->doff < h->dlen) {
        if (h->cs) {
            if (BIO_ctrl_pending(h->cwb) < WP_COUT_BUF) {
                ERR_clear_error();
                int r = SSL_write(h->cs, h->down + h->doff, (int)(h->dlen - h->doff));
                if (r > 0) { h->doff += (size_t)r; h->bytes_down += (uint64_t)r; }
                else {
                    int e = SSL_get_error(h->cs, r);
                    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return -1;
                }
            }
        } else {
            ssize_t n = send(h->fd, h->down + h->doff, h->dlen - h->doff, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
            if (n > 0) { h->doff += (size_t)n; h->bytes_down += (uint64_t)n; }
        }
        if (h->doff == h->dlen) h->doff = h->dlen = 0;
    }
    return c_flush(h);
}

/* The client's bytes the gate let through (buf[off, fwd)) to the server. */
static int s_write(struct wp_held *h) {
    if (h->off < h->fwd) {
        if (h->ss) {
            ERR_clear_error();
            int r = SSL_write(h->ss, h->buf + h->off, (int)(h->fwd - h->off));
            if (r > 0) { h->off += (size_t)r; h->bytes_up += (uint64_t)r; }
            else {
                int e = SSL_get_error(h->ss, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return -1;
            }
        } else {
            ssize_t n = send(h->up, h->buf + h->off, h->fwd - h->off, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
            if (n > 0) { h->off += (size_t)n; h->bytes_up += (uint64_t)n; }
        }
    }
    if (h->off > 0 && h->off == h->fwd) {              /* sent: keep what is not yet let through */
        size_t sent = h->off;
        memmove(h->buf, h->buf + h->off, h->len - h->off);
        h->len -= h->off;
        h->fwd -= h->off;
        h->off = 0;
        if (h->credbuf) OPENSSL_cleanse(h->buf + h->len, sent);   /* v1.28: no stale copy of a value */
    }
    return 0;
}

/* The server's plaintext into down. */
/* v1.57 step 2 (D6): a ChatGPT call's answer, as it is read: hashed, and
 * its status line's code kept */
static void hook_answer_take(struct wp_held *h, const uint8_t *b, size_t n) {
    if (!h->hook || !n) return;
    if (!h->rh && (h->rh = EVP_MD_CTX_new()) && !EVP_DigestInit_ex(h->rh, EVP_sha256(), NULL)) {
        EVP_MD_CTX_free(h->rh);
        h->rh = NULL;
    }
    if (h->rh) (void)EVP_DigestUpdate(h->rh, b, n);
    if (h->rfirst_n < sizeof h->rfirst) {
        size_t t = sizeof h->rfirst - h->rfirst_n < n ? sizeof h->rfirst - h->rfirst_n : n;
        memcpy(h->rfirst + h->rfirst_n, b, t);
        h->rfirst_n += t;
        /* "HTTP/1.x NNN" */
        if (h->rfirst_n >= 12 && !memcmp(h->rfirst, "HTTP/1.", 7) && h->rfirst[8] == ' ' &&
            isdigit(h->rfirst[9]) && isdigit(h->rfirst[10]) && isdigit(h->rfirst[11]))
            h->hook_status = (uint32_t)((h->rfirst[9] - '0') * 100 + (h->rfirst[10] - '0') * 10 + (h->rfirst[11] - '0'));
    }
}

static void s_read(struct wp_held *h, short srev) {
    if (h->eof_s || h->dlen >= WP_RELAY_BUF) return;
    if (h->ss) {
        while (h->dlen < WP_RELAY_BUF) {
            ERR_clear_error();
            int r = SSL_read(h->ss, h->down + h->dlen, (int)(WP_RELAY_BUF - h->dlen));
            if (r > 0) { hook_answer_take(h, h->down + h->dlen, (size_t)r); h->dlen += (size_t)r; continue; }
            int e = SSL_get_error(h->ss, r);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                h->eof_s = true;
                /* review: the server's TLS ended without close_notify (a
                 * crash, or a FIN or RST forged on the path): what it sent
                 * may be cut short, so the client must not get a clean close
                 * either */
                if (e != SSL_ERROR_ZERO_RETURN) {
                    h->s_trunc = true;
                    if (!h->tls_why[0])
                        snprintf(h->tls_why, sizeof h->tls_why, "the server's TLS ended without close_notify");
                }
            }
            break;
        }
        ERR_clear_error();
        return;
    }
    if (!(srev & (POLLIN | POLLHUP | POLLERR))) return;
    ssize_t n = recv(h->up, h->down + h->dlen, WP_RELAY_BUF - h->dlen, MSG_DONTWAIT);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) h->eof_s = true;
    else if (n > 0) h->dlen += (size_t)n;
}

/* Tell the server no more requests are coming. */
static void s_shut(struct wp_held *h) {
    if (h->s_shut) return;
    h->s_shut = true;
    if (h->ss) (void)SSL_shutdown(h->ss);
    else (void)shutdown(h->up, SHUT_WR);
    ERR_clear_error();
}

/* Start an inspected connection: the Warden dialed the server (h->up, after
 * the upstream's CONNECT if there is one). TLS: the server's handshake comes
 * first, so a server that cannot be verified never meets the client. Plain
 * HTTP: relaying, each request decided, from what the client sent. */
static bool tls_begin(int k) {
    struct wp_held *h = &g_held[k];
    /* step 8: the proxy writes its own records on both sides (a handshake's
     * flights, a request's head then its body, a 403): send each at once.
     * With Nagle's algorithm a small write waits for the peer's delayed ACK
     * of the one before, about 40 ms, on every new connection. */
    static const int one = 1;
    (void)setsockopt(h->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    (void)setsockopt(h->up, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    h->state = WH_TLS;
    h->since = h->relay_at = mono_ms();
    h->ig = IG_HEAD;
    if (h->kind == PP_KIND_HTTP && !h->gateway) {
        h->tstage = TS_RELAY;
        h->off = h->fwd = 0;
        h->why = "closed";
        return true;
    }
    h->tstage = TS_SERVER;
    h->swant = POLLOUT;
    h->why = "server_tls";
    /* v1.43: a gateway's server is verified with the CA's context in
     * inspecting mode, else with the roots its setup loaded */
    SSL_CTX *sx = g_ca_made ? g_ca.sctx : h->gateway && g_gw_ready ? g_gw.sctx : NULL;
    if (!sx || !(h->cout = malloc(WP_COUT_BUF)) || !(h->ss = SSL_new(sx)) ||
        !SSL_set_fd(h->ss, h->up) || !SSL_set_tlsext_host_name(h->ss, h->name) || !SSL_set1_host(h->ss, h->name)) {
        tls_err(h, "server_tls", "setting up TLS to the server");
        return false;
    }
    SSL_set_mode(h->ss, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    /* review: the name from a DNS subject alternative name only, never the
     * subject's CN (as browsers and Go check it) */
    SSL_set_hostflags(h->ss, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    SSL_set_connect_state(h->ss);
    return true;
}

/* The server's certificate, as presented: its SHA-256. */
static void tls_note_cert(struct wp_held *h) {
    X509 *x = SSL_get0_peer_certificate(h->ss);
    unsigned char *der = NULL;
    int l = x ? i2d_X509(x, &der) : -1;
    unsigned int ml = 0;
    if (l > 0) (void)EVP_Digest(der, (size_t)l, h->server_cert, &ml, EVP_sha256(), NULL);
    OPENSSL_free(der);
}

/* Step 6: the gate stops at a refused request (by the request parser or the
 * Warden). Nothing after it is sent; what was let through before it is
 * still sent, and the server's answers to it relayed; then the client gets
 * a 403 saying why, and the connection ends (refused_request). */
static void gate_stop(struct wp_held *h, const char *why) {
    if (h->ig == IG_STOP) return;
    h->ig = IG_STOP;
    h->len = h->fwd;
    h->eof_c = true;
    h->why = "refused_request";
    h->stop_at = mono_ms();
    snprintf(h->tls_why, sizeof h->tls_why, "%s", why);
}

static void report_httpreq(const struct wp_held *h, const pp_req_t *q) {
    static struct wp_httpreq m;
    memset(&m, 0, sizeof m);
    m.type = WP_MSG_HTTPREQ;
    m.id = h->id;
    m.seq = h->seq;
    m.body = q->body == PP_BODY_LENGTH ? WP_BODY_LENGTH : q->body == PP_BODY_CHUNKED ? WP_BODY_CHUNKED : WP_BODY_NONE;
    m.body_len = q->body_len;
    memcpy(m.object, q->object, q->object_len + 1);
    (void)send(g_ctl, &m, sizeof m, MSG_NOSIGNAL);     /* blocking, as every report */
}

static void report_body(struct wp_held *h, int exceeded) {
    struct wp_httpbody m;
    memset(&m, 0, sizeof m);
    m.type = WP_MSG_HTTPBODY;
    m.exceeded = exceeded;
    m.id = h->id;
    m.seq = h->seq;
    m.len = h->body_n;
    unsigned int ml = 0;
    if (h->bh) (void)EVP_DigestFinal_ex(h->bh, m.sha256, &ml);
    EVP_MD_CTX_free(h->bh);
    h->bh = NULL;
    (void)send(g_ctl, &m, sizeof m, MSG_NOSIGNAL);
}

/* v1.28 (section 3): put credential v->cred into the head waiting
 * (buf[fwd, fwd + pend_head)): the header v->hdr must occur once and hold
 * exactly "SCHEME placeholder" (or the placeholder alone); the placeholder
 * is replaced by the value. NULL, or why not (nothing is changed). */
static const char *cred_swap(struct wp_held *h, const struct wp_reqverdict *v) {
    unsigned idx = v->cred - 1;
    if (g_px_revoked) return "the run was revoked";
    if (idx >= WS_MAX_CREDS || !g_cv || !g_cv_len[idx] || !g_ph[idx][0]) return "the credential is not held";
    if (!memchr(v->hdr, 0, sizeof v->hdr) || !memchr(v->scheme, 0, sizeof v->scheme) || !v->hdr[0])
        return "a malformed verdict";
    uint8_t *hb = h->buf + h->fwd, *end = hb + h->pend_head;
    uint8_t *line = memmem(hb, h->pend_head, "\r\n", 2);
    if (!line) return "a malformed head";
    line += 2;
    size_t hn = strlen(v->hdr);
    uint8_t *vs = NULL, *ve = NULL;
    int count = 0;
    while (line < end) {
        uint8_t *eol = memmem(line, (size_t)(end - line), "\r\n", 2);
        if (!eol || eol == line) break;                        /* the blank line ends the head */
        uint8_t *colon = memchr(line, ':', (size_t)(eol - line));
        if (colon && (size_t)(colon - line) == hn && !strncasecmp((const char *)line, v->hdr, hn)) {
            count++;
            uint8_t *a = colon + 1, *b = eol;
            while (a < b && (*a == ' ' || *a == '\t')) a++;
            while (b > a && (b[-1] == ' ' || b[-1] == '\t')) b--;
            vs = a;
            ve = b;
        }
        line = eol + 2;
    }
    if (count == 0) return "the request has no header for its credential";
    if (count > 1) return "the credential's header occurs more than once";
    const char *ph = g_ph[idx];
    size_t pl = strlen(ph), sl = strlen(v->scheme), have = (size_t)(ve - vs);
    uint8_t *at;
    if (sl) {
        if (have != sl + 1 + pl || strncasecmp((const char *)vs, v->scheme, sl) || vs[sl] != ' ' ||
            memcmp(vs + sl + 1, ph, pl))
            return "the credential's header does not hold exactly its scheme and placeholder";
        at = vs + sl + 1;
    } else {
        if (have != pl || memcmp(vs, ph, pl)) return "the credential's header does not hold exactly its placeholder";
        at = vs;
    }
    size_t at_off = (size_t)(at - h->buf), vl = g_cv_len[idx];
    size_t cap = h->bufcap ? h->bufcap : PP_IN_MAX, need = h->len - pl + vl;
    if (need > cap) {
        size_t ncap = PP_IN_MAX + WS_MAX_VALUE + 256;
        uint8_t *nb = need <= ncap ? malloc(ncap) : NULL;
        if (!nb) return "the proxy is out of memory";
        memcpy(nb, h->buf, h->len);
        OPENSSL_cleanse(h->buf, cap);
        free(h->buf);
        h->buf = nb;
        h->bufcap = ncap;
    }
    memmove(h->buf + at_off + vl, h->buf + at_off + pl, h->len - at_off - pl);
    memcpy(h->buf + at_off, g_cv + (size_t)idx * WS_MAX_VALUE, vl);
    h->len = need;
    h->pend_head = h->pend_head - pl + vl;
    h->credbuf = true;
    return NULL;
}

#include "warden_proxy_mcp.inc.c"     /* v1.31 */

/* Step 6: the Warden's verdict on the request waiting. */
static void gate_verdict(struct wp_held *h, const struct wp_reqverdict *v) {
    if (h->ig != IG_WAIT || v->seq != h->seq) return;       /* not the one waiting: ignored */
    if (!v->allow) {
        gate_stop(h, memchr(v->why, 0, sizeof v->why) && v->why[0] ? v->why : "refused by the policy");
        return;
    }
    if (v->mcp) { mcp_begin(h, v); return; }                 /* v1.31: an MCP call: its body first */
    if (v->cred) {                                           /* v1.28: the swap, or a refusal */
        const char *why = cred_swap(h, v);
        if (why) {
            struct wp_credfail f;
            memset(&f, 0, sizeof f);
            f.type = WP_MSG_CREDFAIL;
            f.cred = v->cred;
            f.id = h->id;
            f.seq = h->seq;
            snprintf(f.why, sizeof f.why, "%s", why);
            (void)send(g_ctl, &f, sizeof f, MSG_NOSIGNAL);
            gate_stop(h, why);
            return;
        }
    }
    h->fwd += h->pend_head;
    h->max_body = v->max_body;
    h->body_n = 0;
    h->ig = h->pend_body == WP_BODY_LENGTH && h->pend_blen ? IG_LENGTH :
            h->pend_body == WP_BODY_CHUNKED ? IG_CHUNKED : IG_HEAD;
    h->body_left = h->pend_blen;
    memset(&h->ck, 0, sizeof h->ck);
    if (h->pend_body != WP_BODY_NONE) {
        h->bh = EVP_MD_CTX_new();
        if (!h->bh || !EVP_DigestInit_ex(h->bh, EVP_sha256(), NULL)) { gate_stop(h, "the proxy is out of memory"); return; }
        if (h->ig == IG_HEAD) report_body(h, 0);              /* Content-Length: 0 */
    }
}

/* Body bytes [fwd, fwd + take) are let through: hashed and counted. False if
 * they pass max_body (then only what fits is let through). */
static bool body_take(struct wp_held *h, size_t take) {
    bool over = h->max_body && h->body_n + take > h->max_body;
    if (over) take = (size_t)(h->max_body - h->body_n);
    if (take && h->bh) (void)EVP_DigestUpdate(h->bh, h->buf + h->fwd, take);
    h->body_n += take;
    h->fwd += take;
    return !over;
}

/* Let through what the gate allows of buf[fwd, len). */
static void gate_run(struct wp_held *h) {
    while (h->fwd < h->len && h->ig != IG_STOP && !h->cut) {
        if (h->ig == IG_WAIT || h->ig == IG_MCPWAIT) break;
        if (h->ig == IG_MCPBODY) {                       /* v1.31 */
            size_t before = h->len;
            mcp_collect(h);
            if (h->ig == IG_MCPBODY && h->len == before) break;     /* more is to come */
            continue;
        }
        if (h->ig == IG_HEAD) {
            if (h->hook && h->seq) { gate_stop(h, h->gemini ? "a Gemini call's connection takes one request"
                                                            : "a ChatGPT call's connection takes one request"); break; }   /* v1.57 step 2 */
            pp_req_t q;
            pp_status_t st = pp_request(h->buf + h->fwd, h->len - h->fwd, h->cs || h->ss ? "https" : "http",
                                        h->name, h->rport, &q);
            if (st == PP_MORE) {
                if (h->len - h->fwd >= PP_HTTP_MAX) gate_stop(h, "HTTP headers over 8 KB");
                break;
            }
            if (st == PP_REFUSE) { gate_stop(h, q.why); break; }
            h->seq++;
            h->pend_head = q.head_len;
            h->pend_body = q.body == PP_BODY_LENGTH ? WP_BODY_LENGTH : q.body == PP_BODY_CHUNKED ? WP_BODY_CHUNKED : WP_BODY_NONE;
            h->pend_blen = q.body_len;
            h->ig = IG_WAIT;
            h->since = mono_ms();
            report_httpreq(h, &q);
            break;
        }
        if (h->ig == IG_LENGTH) {
            uint64_t take = h->len - h->fwd < h->body_left ? h->len - h->fwd : h->body_left;
            size_t before = h->fwd;
            if (!body_take(h, (size_t)take)) { h->cut = true; break; }
            h->body_left -= h->fwd - before;
            if (!h->body_left) { report_body(h, 0); h->ig = IG_HEAD; }
        } else {                                       /* IG_CHUNKED */
            bool done;
            long c = pp_chunked_feed(&h->ck, h->buf + h->fwd, h->len - h->fwd, &done);
            if (c < 0) { gate_stop(h, "a malformed chunked body"); break; }
            if (!body_take(h, (size_t)c)) { h->cut = true; break; }
            if (done) { report_body(h, 0); h->ig = IG_HEAD; }
        }
    }
    if (h->cut && h->ig != IG_STOP) {                  /* max_body: the connection is cut */
        report_body(h, 1);
        h->ig = IG_STOP;
        h->why = "max_body";
        snprintf(h->tls_why, sizeof h->tls_why, "the body passed max_body=%llu", (unsigned long long)h->max_body);
    }
}

static char kRefused[512];

/* One pass over inspected connection k. False when it is done (h->why says
 * why; held_drop reports it). */
static bool tls_step(int k, short crev, short srev) {
    struct wp_held *h = &g_held[k];
    if ((crev | srev) & POLLNVAL) { h->why = "reset"; return false; }
    if (h->tstage == TS_SERVER) {
        if (!(srev & (POLLIN | POLLOUT | POLLHUP | POLLERR)) && h->swant) return true;
        ERR_clear_error();
        int r = SSL_do_handshake(h->ss);
        if (r != 1) {
            int e = SSL_get_error(h->ss, r);
            if (e == SSL_ERROR_WANT_READ) { h->swant = POLLIN; return true; }
            if (e == SSL_ERROR_WANT_WRITE) { h->swant = POLLOUT; return true; }
            tls_note_cert(h);
            long v = SSL_get_verify_result(h->ss);
            if (v != X509_V_OK) {
                h->why = "server_tls";
                snprintf(h->tls_why, sizeof h->tls_why, "certificate: %s", X509_verify_cert_error_string(v));
                ERR_clear_error();
            } else tls_err(h, "server_tls", "handshake");
            held_refuse_alert(h);
            return false;
        }
        tls_note_cert(h);
        const unsigned char *ap = NULL;
        unsigned int al = 0;
        SSL_get0_alpn_selected(h->ss, &ap, &al);
        if (al && !(al == 8 && !memcmp(ap, "http/1.1", 8))) {
            h->why = "server_tls";
            snprintf(h->tls_why, sizeof h->tls_why, "the server chose a protocol other than http/1.1");
            held_refuse_alert(h);
            return false;
        }
        if (h->gateway) {
            /* v1.43: the client speaks plain HTTP to the gateway: no handshake
             * with it. Its first request, already read, is in buf. */
            h->off = h->fwd = h->skip = 0;
            h->tstage = TS_RELAY;
            h->since = mono_ms();
            h->why = "closed";
            goto relay;
        }
        /* the client's handshake, from the ClientHello already read */
        char why[96];
        X509 *leaf = pca_leaf(&g_ca, h->name, why, sizeof why);
        h->crb = BIO_new(BIO_s_mem());
        h->cwb = BIO_new(BIO_s_mem());
        if (!leaf || !h->crb || !h->cwb || !(h->cs = SSL_new(g_ca.cctx))) {
            BIO_free(h->crb); BIO_free(h->cwb); h->crb = h->cwb = NULL;
            h->why = "client_tls";
            snprintf(h->tls_why, sizeof h->tls_why, "%s", leaf ? "setting up TLS to the client" : why);
            held_refuse_alert(h);
            return false;
        }
        SSL_set_bio(h->cs, h->crb, h->cwb);
        SSL_set_mode(h->cs, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        if (!SSL_use_certificate(h->cs, leaf) || !SSL_use_PrivateKey(h->cs, g_ca.leaf_key) ||
            BIO_write(h->crb, h->buf + h->skip, (int)(h->len - h->skip)) != (int)(h->len - h->skip)) {
            tls_err(h, "client_tls", "setting up TLS to the client");
            return false;
        }
        SSL_set_accept_state(h->cs);
        h->len = h->skip = h->off = h->fwd = 0;      /* buf now holds the client's plaintext */
        h->tstage = TS_CLIENT;
        h->since = mono_ms();
    }
relay:
    c_read(h, crev);
    if (h->tstage == TS_CLIENT) {
        ERR_clear_error();
        int r = SSL_do_handshake(h->cs);
        if (r == 1) {
            h->tstage = TS_RELAY;
            h->since = mono_ms();
            h->why = "closed";
            c_read(h, 0);                             /* a request sent with the handshake */
        } else {
            int e = SSL_get_error(h->cs, r);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                tls_err(h, "client_tls", "handshake");
                (void)c_flush(h);                     /* its alert */
                return false;
            }
            if (c_flush(h) < 0) { h->why = "reset"; return false; }
            /* step 8: acknowledge the client's next segments at once. With
             * no session tickets the proxy sends nothing after the client's
             * Finished, so its ACK would wait the delayed-ACK time (about
             * 40 ms), and a client whose request follows its Finished in a
             * second small write (Nagle) waits for that ACK before sending
             * it. A server that sends tickets acknowledges with them. */
            static const int one = 1;
            (void)setsockopt(h->fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof one);
            if (h->c_sock_eof && !BIO_ctrl_pending(h->crb)) {
                h->why = "client_tls";
                snprintf(h->tls_why, sizeof h->tls_why, "the client closed during the handshake");
                return false;
            }
            return true;
        }
    }
    if (h->tstage == TS_RELAY) {
        int64_t was = (int64_t)(h->bytes_up + h->bytes_down);
        if (h->ig != IG_STOP && !h->cut) gate_run(h);
        if (h->cut) {                                 /* max_body: cut, reported */
            /* review: first send what was let through (the head, and the
             * body up to max_body), so the server gets what the record says */
            if (s_write(h) < 0 || h->off == h->fwd || mono_ms() - h->since > WP_READ_MS) return false;
            return true;
        }
        if (s_write(h) < 0) { h->why = "reset"; return false; }
        s_read(h, srev);
        if (c_write(h) < 0) { h->why = "reset"; return false; }
        if ((int64_t)(h->bytes_up + h->bytes_down) != was) h->since = mono_ms();
        /* the client is done (closed, or stopped at a refusal) and all it may
         * send is sent: the server is told; when the server is done and what
         * it sent is passed on, the client is told */
        bool c_done = h->eof_c && h->off == h->fwd && (h->ig == IG_HEAD || h->ig == IG_STOP);
        if (c_done) s_shut(h);
        bool stop_wait = h->ig == IG_STOP && mono_ms() - h->stop_at > WP_READ_MS;   /* the server lingers */
        if ((h->eof_s || stop_wait) && h->dlen == h->doff) {
            if (h->ig == IG_STOP && !strcmp(h->why, "refused_request") && h->mcp_refused && h->hook &&
                h->hook_text[0]) {
                /* v1.57 step 2 (D7): a ChatGPT call's refused tools/call: a
                 * tool result marked isError, in a 200, its text the Warden's */
                static char body[1400];
                char esc[1100];
                size_t e = 0;
                for (const char *c = h->hook_text; *c && e + 2 < sizeof esc; c++) {
                    if (*c == '"' || *c == '\\') esc[e++] = '\\';
                    esc[e++] = (*c >= 0x20 && *c <= 0x7e) ? *c : '?';
                }
                esc[e] = '\0';
                int bl = snprintf(body, sizeof body, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":"
                                  "\"text\",\"text\":\"%s\"}],\"isError\":true}}", h->mcp_id[0] ? h->mcp_id : "null", esc);
                static char out[1600];
                snprintf(out, sizeof out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         "Content-Length: %d\r\nConnection: close\r\n\r\n%s", bl, body);
                if (h->cs) (void)SSL_write(h->cs, out, (int)strlen(out));
                else (void)send(h->fd, out, strlen(out), MSG_DONTWAIT | MSG_NOSIGNAL);
            } else if (h->ig == IG_STOP && !strcmp(h->why, "refused_request") && h->mcp_refused) {
                /* v1.31: an MCP call gets a JSON-RPC error, code -32000 */
                char body[400], esc[200];
                size_t e = 0;
                for (const char *c = h->tls_why; *c && e + 2 < sizeof esc; c++) {
                    if (*c == '"' || *c == '\\') esc[e++] = '\\';
                    esc[e++] = (*c >= 0x20 && *c <= 0x7e) ? *c : '?';
                }
                esc[e] = '\0';
                int bl = snprintf(body, sizeof body, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32000,"
                                  "\"message\":\"VAREK: this call was refused: %s\"}}", h->mcp_id[0] ? h->mcp_id : "null", esc);
                snprintf(kRefused, sizeof kRefused, "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
                         "Content-Length: %d\r\nConnection: close\r\n\r\n%s", bl, body);
                if (h->cs) (void)SSL_write(h->cs, kRefused, (int)strlen(kRefused));
                else (void)send(h->fd, kRefused, strlen(kRefused), MSG_DONTWAIT | MSG_NOSIGNAL);
            } else if (h->ig == IG_STOP && !strcmp(h->why, "refused_request")) {
                char body[200];
                int bl = snprintf(body, sizeof body, "VAREK: this request was refused: %s.\n", h->tls_why);
                snprintf(kRefused, sizeof kRefused, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
                         "Content-Length: %d\r\nConnection: close\r\n\r\n%s", bl, body);
                if (h->cs) (void)SSL_write(h->cs, kRefused, (int)strlen(kRefused));
                else (void)send(h->fd, kRefused, strlen(kRefused), MSG_DONTWAIT | MSG_NOSIGNAL);
            }
            /* review: a server that ended without close_notify gets the
             * client none either (its TLS can tell a cut-short answer);
             * the close says why (tls_error) */
            if (h->s_trunc && h->ig != IG_STOP) { }
            else if (h->cs) (void)SSL_shutdown(h->cs);
            else (void)shutdown(h->fd, SHUT_WR);
            h->tstage = TS_FINAL;
        } else if ((h->ig == IG_WAIT || h->ig == IG_MCPWAIT) && mono_ms() - h->since > (h->wait_ms ? h->wait_ms : WP_VERDICT_MS)) {
            if (h->ig == IG_MCPWAIT) h->mcp_refused = true;
            gate_stop(h, "no verdict from the Warden");
        } else if (h->ig == IG_MCPBODY && (h->eof_c || mono_ms() - h->since > (h->wait_ms ? h->wait_ms : WP_VERDICT_MS))) {
            /* v1.31: the body did not all arrive: reported, and refused when the Warden answers */
            mcp_report(h, h->eof_c ? "the connection ended before the body did" : "the body did not arrive in time",
                       WP_MCP_UNREADABLE);
        } else {
            if (mono_ms() - h->since > WP_RELAY_IDLE) { h->why = "idle"; return false; }
            return true;
        }
    }
    if (h->tstage == TS_FINAL) {
        if (c_flush(h) < 0) return false;
        return h->cs ? (h->cooff < h->colen || BIO_ctrl_pending(h->cwb) > 0) : false;
    }
    return true;
}

#endif /* VAREK_NO_TLS_INSPECT: the end of inspecting mode's code */

/* Read every control message waiting. Returns -1 when the Warden has gone. */
static int wp_drain_ctl(int ctl) {
    for (;;) {
        union { struct wp_conn c; struct wp_verdict v; struct wp_verdict_up u; struct wp_inspect in;
                struct wp_ca_name cn; struct wp_reqverdict rv; struct wp_ph ph; struct wp_creds cr;
                struct wp_mcpverdict mv; struct wp_heldnote hn; struct wp_gateway gw;
                struct wp_credone co; struct wp_argptrs ap; uint32_t type; } m;
        union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr al; } cb;
        struct iovec iv = { &m, sizeof m };
        struct msghdr mh = { .msg_iov = &iv, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b };
        ssize_t n = recvmsg(ctl, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n == 0) return -1;
        if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
        int fd = -1;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c))
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(int)))
                memcpy(&fd, CMSG_DATA(c), sizeof fd);
        /* v1.26 review: a socket that could not be received (no descriptor
         * free) leaves an allow without one: refused below, and reported */
        bool ctrunc = mh.msg_flags & MSG_CTRUNC;
        if (n == (ssize_t)sizeof m.v && m.type == WP_MSG_VERDICT) {
            /* step 6: allow carries the socket the Warden dialed */
            int k = held_find(m.v.id);
            if (k >= 0) g_held[k].wait_ms = 0;            /* v1.42 step 3b: a hold's wait ends with its verdict */
            bool passed = m.v.allow && (fd >= 0 || ctrunc);  /* the Warden counted it open */
            if (k < 0 || g_held[k].state != WH_WAITING) {
                if (fd >= 0) close(fd);
                if (passed) report_gone(m.v.id);
                continue;
            }
#ifdef VAREK_NO_TLS_INSPECT
            /* v1.41, Defense build: no inspecting mode here. An allow that
             * asks for inspection cannot be honoured, and is never relayed
             * uninspected: refused (a Defense build's Warden never asks). */
            if (m.v.allow && m.v.inspect) {
                if (fd >= 0) close(fd);
                if (passed) report_gone(m.v.id);
                held_refuse(k);
                continue;
            }
            g_held[k].inspect = false;
#else
            /* v1.26.1: inspect, only with the run's CA made; v1.43: a gateway,
             * plain HTTP only, with the roots loaded */
            g_held[k].inspect = m.v.allow && m.v.inspect;
            g_held[k].gateway = m.v.allow && m.v.inspect == WP_INSPECT_GATEWAY;
            /* v1.43: a gateway's requests are read as https to its server's port */
            if (g_held[k].gateway) g_held[k].rport = m.v.port;
            if (g_held[k].gateway && (g_held[k].kind != PP_KIND_HTTP || !(g_ca_made || g_gw_ready) ||
                                      m.v.port == 0 || m.v.port > 65535)) {
                if (fd >= 0) close(fd);
                if (passed) report_gone(m.v.id);
                g_held[k].inspect = g_held[k].gateway = false;
                held_refuse(k);
                continue;
            }
#endif
            if (!m.v.allow || fd < 0 || held_relay(k, fd) < 0) {
                if (fd >= 0) close(fd);
                if (passed) report_gone(m.v.id);
                g_held[k].inspect = false;
                held_refuse(k);
            }
#ifndef VAREK_NO_TLS_INSPECT
            else if (g_held[k].inspect && !tls_begin(k)) {
                held_drop(k);                       /* reported: server_tls */
            }
#endif
            continue;
        }
        if (n == (ssize_t)sizeof m.u && m.type == WP_MSG_VERDICT_UP) {
            /* section 5: allow, dialed to the upstream proxy */
            int k = held_find(m.u.id);
            bool passed = m.u.allow && (fd >= 0 || ctrunc);
            if (k < 0 || g_held[k].state != WH_WAITING || fd < 0 || m.u.port == 0 || m.u.port > 65535 ||
                !memchr(m.u.name, 0, sizeof m.u.name)) {
                if (fd >= 0) close(fd);
                if (passed) report_gone(m.u.id);
                if (k >= 0 && g_held[k].state == WH_WAITING) held_refuse(k);
                continue;
            }
#ifdef VAREK_NO_TLS_INSPECT
            if (m.u.allow && m.u.inspect) {             /* v1.41 Defense: cannot inspect: refused */
                if (fd >= 0) close(fd);
                if (passed) report_gone(m.u.id);
                held_refuse(k);
                continue;
            }
            g_held[k].inspect = false;
#else
            g_held[k].inspect = m.u.allow && m.u.inspect;     /* v1.26.1 */
            g_held[k].gateway = m.u.allow && m.u.inspect == WP_INSPECT_GATEWAY;   /* v1.43 */
            if (g_held[k].gateway) g_held[k].rport = m.u.port;
            if (g_held[k].gateway && (g_held[k].kind != PP_KIND_HTTP || !(g_ca_made || g_gw_ready))) {
                if (fd >= 0) close(fd);
                if (passed) report_gone(m.u.id);
                g_held[k].inspect = g_held[k].gateway = false;
                held_refuse(k);
                continue;
            }
#endif
            if (!m.u.allow || fd < 0 || held_relay_up(k, fd, m.u.name, m.u.port) < 0) {
                if (g_held[k].state == WH_UPSTREAM || g_held[k].up >= 0) {
                    g_held[k].state = WH_UPSTREAM;     /* reported as upstream_refused */
                    held_refuse(k);
                } else {
                    if (fd >= 0) close(fd);
                    held_refuse(k);
                }
            }
            continue;
        }
        /* v1.28: a credential's placeholder; then its value, from warden-secrets */
        if (n == (ssize_t)sizeof m.ph && m.type == WP_MSG_PH) {
            if (fd >= 0) close(fd);
            if (m.ph.index < WS_MAX_CREDS && memchr(m.ph.ph, 0, sizeof m.ph.ph) && m.ph.ph[0])
                memcpy(g_ph[m.ph.index], m.ph.ph, sizeof m.ph.ph);
            continue;
        }
        if (n == (ssize_t)sizeof m.cr && m.type == WP_MSG_CREDS) {
            struct wp_creds ok = { .type = WP_MSG_CREDS_OK, .n = 0 };
            uint32_t got = 0;
            if (fd >= 0 && g_cv && g_cv_locked && m.cr.n <= WS_MAX_CREDS) {
                static struct ws_value wv;
                for (uint32_t i = 0; i < m.cr.n; i++) {
                    struct pollfd pf = { .fd = fd, .events = POLLIN };
                    if (poll(&pf, 1, 5000) != 1 || recv(fd, &wv, sizeof wv, 0) != (ssize_t)sizeof wv) break;
                    bool good = wv.type == WS_MSG_VALUE && wv.index == i && wv.len >= 1 && wv.len <= WS_MAX_VALUE &&
                                !memchr(wv.value, '\r', wv.len) && !memchr(wv.value, '\n', wv.len) &&
                                !memchr(wv.value, '\0', wv.len);
                    if (good) {
                        memcpy(g_cv + (size_t)i * WS_MAX_VALUE, wv.value, wv.len);
                        g_cv_len[i] = wv.len;
                        got++;
                    }
                    WP_CLEANSE(&wv, sizeof wv);
                    if (!good) break;
                }
                WP_CLEANSE(&wv, sizeof wv);              /* v1.28 review: a short read too */
            }
            if (fd >= 0) close(fd);
            ok.n = got == m.cr.n ? got : 0;
            if (!ok.n) {                                 /* all or none */
                if (g_cv) WP_CLEANSE(g_cv, (size_t)WS_MAX_CREDS * WS_MAX_VALUE);
                memset(g_cv_len, 0, sizeof g_cv_len);
            }
            (void)send(ctl, &ok, sizeof ok, MSG_NOSIGNAL);
            continue;
        }
        /* v1.43 (D4): one credential's value, rotated during the run: read
         * without waiting (warden-secrets has written it before the Warden
         * sends this), replaced only by a well-formed value, else kept */
        if (n == (ssize_t)sizeof m.co && m.type == WP_MSG_CREDONE) {
            struct wp_credone ok = { .type = WP_MSG_CREDONE_OK, .index = m.co.index, .ok = 0 };
            uint32_t i = m.co.index;
            if (fd >= 0 && g_cv && g_cv_locked && !g_px_revoked && i < WS_MAX_CREDS && g_cv_len[i] && g_ph[i][0]) {
                static struct ws_value wv;
                if (recv(fd, &wv, sizeof wv, MSG_DONTWAIT) == (ssize_t)sizeof wv && wv.type == WS_MSG_VALUE &&
                    wv.index == i && wv.len >= 1 && wv.len <= WS_MAX_VALUE && !memchr(wv.value, '\r', wv.len) &&
                    !memchr(wv.value, '\n', wv.len) && !memchr(wv.value, '\0', wv.len)) {
                    WP_CLEANSE(g_cv + (size_t)i * WS_MAX_VALUE, WS_MAX_VALUE);
                    memcpy(g_cv + (size_t)i * WS_MAX_VALUE, wv.value, wv.len);
                    g_cv_len[i] = wv.len;
                    ok.ok = 1;
                }
                WP_CLEANSE(&wv, sizeof wv);
            }
            if (fd >= 0) close(fd);
            (void)send(ctl, &ok, sizeof ok, MSG_NOSIGNAL);
            continue;
        }
        if (fd >= 0) close(fd);
        /* v1.28 step 4: the run is revoked: clear every value and
         * placeholder, close every connection, say how many values remain */
        if (n == (ssize_t)sizeof(struct wp_msg) && m.type == WP_MSG_REVOKE) {
            if (g_cv) WP_CLEANSE(g_cv, (size_t)WS_MAX_CREDS * WS_MAX_VALUE);
            memset(g_cv_len, 0, sizeof g_cv_len);
            WP_CLEANSE(g_ph, sizeof g_ph);
            g_px_revoked = true;
            while (g_nheld) {
                struct wp_held *h = &g_held[g_nheld - 1];
                if (h->state == WH_RELAY || h->state == WH_UPSTREAM || h->state == WH_TLS) h->why = "revoked";
                held_drop(g_nheld - 1);
            }
            /* what the memory holds, not what the table says: each value's
             * slot, any byte not zero */
            uint32_t held = 0;
            for (size_t i = 0; g_cv && i < WS_MAX_CREDS; i++) {
                const unsigned char *v = g_cv + i * WS_MAX_VALUE;
                unsigned char any = 0;
                for (size_t k = 0; k < WS_MAX_VALUE; k++) any |= v[k];
                held += any != 0;
            }
            struct wp_creds r = { .type = WP_MSG_REVOKED, .n = held };
            (void)send(ctl, &r, sizeof r, MSG_NOSIGNAL);
            continue;
        }
        /* v1.42 step 3b: the verdict this connection waits for is held:
         * waited for until the hold ends, not WP_VERDICT_MS */
        if (n == (ssize_t)sizeof m.hn && m.type == WP_MSG_HELDNOTE) {
            int k = held_find(m.hn.id);
            if (k >= 0 && m.hn.ms <= 3600000u) {
                g_held[k].since = mono_ms();
                g_held[k].wait_ms = (int64_t)m.hn.ms + WP_HELD_SLACK_MS;
            }
            continue;
        }
#ifndef VAREK_NO_TLS_INSPECT
        /* v1.26.1, step 6: the verdict on an inspected request */
        if (n == (ssize_t)sizeof m.rv && m.type == WP_MSG_REQVERDICT) {
            int k = held_find(m.rv.id);
            if (k >= 0) g_held[k].wait_ms = 0;            /* v1.42 step 3b */
            if (k >= 0 && g_held[k].state == WH_TLS && g_held[k].tstage == TS_RELAY) {
                gate_verdict(&g_held[k], &m.rv);
                g_moved = true;
            }
            continue;
        }
        /* v1.31: the verdict on an MCP call */
        if (n == (ssize_t)sizeof m.mv && m.type == WP_MSG_MCPVERDICT) {
            int k = held_find(m.mv.id);
            if (k >= 0) g_held[k].wait_ms = 0;            /* v1.42 step 3b */
            if (k >= 0 && g_held[k].state == WH_TLS && g_held[k].tstage == TS_RELAY) {
                mcp_verdict(&g_held[k], &m.mv);
                g_moved = true;
            }
            continue;
        }
        /* v1.26.1: inspecting mode's setup (once, before the agent runs) */
        if (n == (ssize_t)sizeof m.in && m.type == WP_MSG_INSPECT && !g_inspect) {
            if (!memchr(m.in.run_id, 0, sizeof m.in.run_id) || !memchr(m.in.bundle, 0, sizeof m.in.bundle) ||
                m.in.nnames > PCA_MAX_NAMES)
                continue;
            g_inspect = true;
            memcpy(g_ca_run, m.in.run_id, sizeof g_ca_run);
            memcpy(g_ca_bundle, m.in.bundle, sizeof g_ca_bundle);
            g_ca_want = m.in.nnames;
            continue;
        }
        if (n == (ssize_t)sizeof m.cn && m.type == WP_MSG_CA_NAME) {
            if (!g_inspect || g_ca_made || !memchr(m.cn.name, 0, sizeof m.cn.name) || m.cn.excluded > 1) continue;
            if (m.cn.excluded) {
                if (g_ca_nexcl < PCA_MAX_NAMES && (g_ca_excl[g_ca_nexcl] = strdup(m.cn.name)) != NULL) g_ca_nexcl++;
            } else if (g_ca_nnames < g_ca_want && (g_ca_names[g_ca_nnames] = strdup(m.cn.name)) != NULL)
                g_ca_nnames++;
            continue;
        }
        if (n == (ssize_t)sizeof(struct wp_msg) && m.type == WP_MSG_CA_GO) { ca_go(ctl); continue; }
        /* v1.43: a gateway's setup without inspecting mode (once, before the agent runs) */
        if (n == (ssize_t)sizeof m.gw && m.type == WP_MSG_GATEWAY && !g_gw_ready && !g_inspect) {
            struct wp_gateway_done d;
            memset(&d, 0, sizeof d);
            d.type = WP_MSG_GATEWAY_DONE;
            if (!memchr(m.gw.bundle, 0, sizeof m.gw.bundle))
                snprintf(d.why, sizeof d.why, "the setup message was not as expected");
            else if (pca_init(&g_gw), pca_load_roots(&g_gw, m.gw.bundle, d.why, sizeof d.why) < 0) { }
            else if (pca_sctx_init(&g_gw, d.why, sizeof d.why) < 0) { }
            else {
                d.ok = 1;
                d.nroots = (uint32_t)pca_nroots(&g_gw);
                g_gw_ready = true;
            }
            (void)send(ctl, &d, sizeof d, MSG_NOSIGNAL);
            continue;
        }
        /* v1.48 step 2: the policy's argument pointers (once, before the agent
         * runs). Malformed ones are not taken: then no call's arguments are
         * read, and a call a rule needs them for is UNKNOWN (from step 3). */
        if (n == (ssize_t)sizeof m.ap && m.type == WP_MSG_ARGPTRS && !g_argp_set) {
            if (fd >= 0) close(fd);
            g_argp_set = true;
            bool good = m.ap.n <= WP_ARGP_MAX;
            for (uint32_t k = 0; good && k < m.ap.n; k++)
                good = memchr(m.ap.ptr[k], 0, sizeof m.ap.ptr[k]) && ma_ptr_ok(m.ap.ptr[k]);
            if (good) {
                for (uint32_t k = 0; k < m.ap.n; k++) memcpy(g_argp[k], m.ap.ptr[k], sizeof g_argp[k]);
                g_argp_n = m.ap.n;
            } else g_argp_bad = true;
            continue;
        }
#endif /* VAREK_NO_TLS_INSPECT: a Defense build ignores these messages */
        if (n == (ssize_t)sizeof(struct wp_msg) && m.type == WP_MSG_FLUSH) {
            /* the run is ending: close everything, reporting each relay */
            while (g_nheld) {
                if (g_held[g_nheld - 1].state == WH_RELAY || g_held[g_nheld - 1].state == WH_UPSTREAM ||
                    g_held[g_nheld - 1].state == WH_TLS)
                    g_held[g_nheld - 1].why = "run_end";
                held_drop(g_nheld - 1);
            }
            struct wp_msg f = { .type = WP_MSG_FLUSHED, .port = 0 };
            (void)send(ctl, &f, sizeof f, MSG_NOSIGNAL);
            continue;
        }
        if (n != (ssize_t)sizeof m.c || m.type != WP_MSG_CONN || m.c.from_port == 0 || m.c.from_port > 65535)
            continue;                                   /* not one the Warden sends */
        if (!memchr(m.c.dest, 0, sizeof m.c.dest)) continue;
        const char *colon = strrchr(m.c.dest, ':');
        unsigned long dpl = colon ? strtoul(colon + 1, NULL, 10) : 0;
        if (dpl == 0 || dpl > 65535) continue;
        unsigned dport = (unsigned)dpl;
        int64_t now = mono_ms();
        int slot = -1, oldest = 0;
        for (int k = 0; k < WP_MAX_ANNOUNCED; k++) {
            if (g_ann[k].used && (now - g_ann[k].at > WP_ANNOUNCE_MS || g_ann[k].from_port == m.c.from_port))
                g_ann[k].used = false;                  /* expired, or its port is reused */
            if (!g_ann[k].used && slot < 0) slot = k;
            if (g_ann[k].at < g_ann[oldest].at) oldest = k;
        }
        if (slot < 0) slot = oldest;                    /* full: the oldest goes */
        /* v1.57 step 2: a ChatGPT call's, with the user header to send */
        if (m.c.hook > 2 || !memchr(m.c.user_hdr, 0, sizeof m.c.user_hdr) || !memchr(m.c.user_val, 0, sizeof m.c.user_val) ||
            (!m.c.hook && (m.c.user_hdr[0] || m.c.user_val[0])) || (!m.c.user_hdr[0] != !m.c.user_val[0]))
            continue;
        bool hdr_ok = true;
        for (const char *c = m.c.user_hdr; *c; c++) hdr_ok = hdr_ok && (isalnum((unsigned char)*c) || *c == '-');
        for (const char *c = m.c.user_val; *c; c++) hdr_ok = hdr_ok && *c >= 0x20 && *c <= 0x7e;
        if (!hdr_ok) continue;
        g_ann[slot] = (struct wp_ann){ .used = true, .from_port = m.c.from_port, .dport = dport,
                                       .id = m.c.id, .at = now, .hook = m.c.hook != 0, .gemini = m.c.hook == 2 };
        memcpy(g_ann[slot].user_hdr, m.c.user_hdr, sizeof g_ann[slot].user_hdr);
        memcpy(g_ann[slot].user_val, m.c.user_val, sizeof g_ann[slot].user_val);
    }
}

/* A connection accepted: hold it if the Warden announced it, else close it. */
static void wp_accepted(int c, const struct sockaddr_in *peer) {
    int64_t now = mono_ms();
    int found = -1;
    if (peer->sin_family == AF_INET && peer->sin_addr.s_addr == htonl(INADDR_LOOPBACK))
        for (int k = 0; k < WP_MAX_ANNOUNCED; k++)
            if (g_ann[k].used && g_ann[k].from_port == ntohs(peer->sin_port) &&
                now - g_ann[k].at <= WP_ANNOUNCE_MS) { found = k; break; }
    if (found < 0 || g_nheld >= g_max_held) { close(c); return; }
    g_ann[found].used = false;
    g_held[g_nheld++] = (struct wp_held){ .fd = c, .id = g_ann[found].id, .dport = g_ann[found].dport,
                                          .state = WH_READING, .since = now, .up = -1, .hook = g_ann[found].hook,
                                         .gemini = g_ann[found].gemini };
    memcpy(g_held[g_nheld - 1].user_hdr, g_ann[found].user_hdr, sizeof g_held[g_nheld - 1].user_hdr);   /* v1.57 step 2 */
    memcpy(g_held[g_nheld - 1].user_val, g_ann[found].user_val, sizeof g_held[g_nheld - 1].user_val);
}

/* Bytes arrived on held connection k (READING): read them and parse. */
static void held_read(int k) {
    struct wp_held *h = &g_held[k];
    if (!h->buf && !(h->buf = malloc(PP_IN_MAX))) { held_drop(k); return; }
    ssize_t n = recv(h->fd, h->buf + h->len, PP_IN_MAX - h->len, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (n <= 0) {
        report(h, WP_MSG_UNREADABLE, NULL, h->len ? "closed before a whole request" : "closed before sending");
        held_drop(k);
        return;
    }
    h->len += (size_t)n;
    pp_result_t r;
    pp_status_t st = pp_parse(h->buf, h->len, h->dport, h->acked, &r);
    if (r.kind != PP_KIND_NONE) h->kind = r.kind;
    if (st == PP_MORE && h->len == PP_IN_MAX) { st = PP_REFUSE; r.why = "too much before a decision"; }
    if (st == PP_MORE) return;
    if (st == PP_ACK) {
        static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
        if (send(h->fd, ok, sizeof ok - 1, MSG_DONTWAIT | MSG_NOSIGNAL) != (ssize_t)sizeof ok - 1) {
            report(h, WP_MSG_UNREADABLE, NULL, "could not answer the CONNECT");
            held_drop(k);
            return;
        }
        h->acked = true;
        return;
    }
    if (st == PP_REFUSE) {
        report(h, WP_MSG_UNREADABLE, NULL, r.why);
        held_refuse(k);
        return;
    }
    report(h, WP_MSG_REQUEST, &r, NULL);
    snprintf(h->name, sizeof h->name, "%s", r.name);       /* later requests must name it too */
    h->rport = r.port;                                     /* v1.26.1: an inspected request's object */
    if (r.kind == PP_KIND_CONNECT) h->skip = r.connect_len;   /* the server gets what follows it */
    h->state = WH_WAITING;
    h->since = mono_ms();
}

/* v1.36 step 4: which step of the start failed, to the Warden (stderr is
 * /dev/null), in place of WP_MSG_READY */
static void start_fail(int ctl, const char *what, int err) {
    struct wp_startfail f = { .type = WP_MSG_STARTFAIL, .err = err };
    snprintf(f.what, sizeof f.what, "%s", what);
    (void)send(ctl, &f, sizeof f, MSG_NOSIGNAL);
}

int wp_helper_main(int ctl) {
    signal(SIGPIPE, SIG_IGN);
    /* v1.26.1: not dumpable, so no process of the proxy's own user can read
     * its memory (where the run's CA key is) or take a core of it */
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    g_ctl = ctl;
    int ls = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (ls < 0) { perror("[proxy] socket"); start_fail(ctl, "socket", errno); return 1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    socklen_t al = sizeof a;
    if (bind(ls, (struct sockaddr *)&a, sizeof a) < 0 || listen(ls, 1024) < 0 ||
        getsockname(ls, (struct sockaddr *)&a, &al) < 0) {
        int e = errno;
        perror("[proxy] listen");
        start_fail(ctl, "listen on 127.0.0.1", e);
        return 1;
    }
    struct wp_msg m = { .type = WP_MSG_READY, .port = ntohs(a.sin_port) };
    struct ucred cr = { .pid = getpid(), .uid = getuid(), .gid = getgid() };
    union { char b[CMSG_SPACE(sizeof cr)]; struct cmsghdr al; } cb;
    memset(&cb, 0, sizeof cb);
    struct iovec v = { &m, sizeof m };
    struct msghdr mh = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b };
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_CREDENTIALS;
    c->cmsg_len = CMSG_LEN(sizeof cr);
    memcpy(CMSG_DATA(c), &cr, sizeof cr);
    if (sendmsg(ctl, &mh, MSG_NOSIGNAL) != (ssize_t)sizeof m) return 1;
    static struct pollfd pf[2 + 2 * WP_MAX_HELD];
    static int pfc[WP_MAX_HELD], pfs[WP_MAX_HELD];   /* each held connection's fds as polled */
    /* v1.26 review: room for every held connection's two sockets, beyond
     * the inherited limit (often 1024); held connections are capped to it */
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rlim_t want = 2 * WP_MAX_HELD + 64;
        if (rl.rlim_cur < want) {
            rl.rlim_cur = rl.rlim_max < want ? rl.rlim_max : want;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
            (void)getrlimit(RLIMIT_NOFILE, &rl);
        }
        long cap = ((long)rl.rlim_cur - 64) / 2;
        g_max_held = cap < 1 ? 1 : cap < WP_MAX_HELD ? (int)cap : WP_MAX_HELD;
    }
    int reserve = open("/dev/null", O_RDONLY | O_CLOEXEC);   /* freed to refuse a connection at EMFILE */
    int64_t listen_pause = 0;
    for (;;) {
        pf[0] = (struct pollfd){ .fd = ctl, .events = POLLIN };
        pf[1] = (struct pollfd){ .fd = ls, .events = POLLIN };
        int nh = g_nheld;
        for (int k = 0; k < nh; k++) {
            struct wp_held *h = &g_held[k];
            short ce = 0, se = 0;
            if (h->state == WH_READING) ce = POLLIN;
            else if (h->state == WH_RELAY) {
                if (!h->eof_c && h->len < PP_IN_MAX) ce |= POLLIN;
                if (h->doff < h->dlen) ce |= POLLOUT;
                if (!h->eof_s && h->dlen < WP_RELAY_BUF) se |= POLLIN;
                if (h->off < h->len) se |= POLLOUT;
            }
            if (h->state == WH_UPSTREAM) se = POLLIN;
#ifndef VAREK_NO_TLS_INSPECT
            if (h->state == WH_TLS) {                   /* v1.26.1 */
                if (h->tstage == TS_SERVER) se = h->swant;
                else {
                    if (!h->eof_c && h->tstage != TS_FINAL && h->len < PP_IN_MAX) ce |= POLLIN;
                    if (c_pending(h)) ce |= POLLOUT;
                    if (h->tstage == TS_RELAY) {
                        if (!h->eof_s && h->dlen < WP_RELAY_BUF) se |= POLLIN;
                        if (h->off < h->fwd) se |= POLLOUT;
                    }
                }
            }
#endif
            pfc[k] = h->fd;
            pfs[k] = h->state == WH_RELAY || h->state == WH_UPSTREAM || h->state == WH_TLS ? h->up : -1;
            /* v1.26 review: a relay side that can make no progress is not
             * polled at all (its POLLHUP or POLLERR would wake the loop at
             * once, again and again); the relay is still visited each pass */
            bool relay = h->state == WH_RELAY || h->state == WH_UPSTREAM || h->state == WH_TLS;
            pf[2 + 2 * k] = (struct pollfd){ .fd = relay && !ce ? -1 : pfc[k], .events = ce };
            pf[3 + 2 * k] = (struct pollfd){ .fd = relay && !se ? -1 : pfs[k], .events = se };
        }
        pf[1].fd = mono_ms() < listen_pause ? -1 : ls;
        /* v1.26.1: a pass that moved something on an inspected connection
         * comes round again at once (TLS keeps bytes of its own, which no
         * socket event announces) */
        if (poll(pf, (nfds_t)(2 + 2 * nh), g_moved ? 0 : 1000) < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        g_moved = false;
        if (pf[0].revents && wp_drain_ctl(ctl) < 0) return 0;      /* the Warden went */
        /* Held connections first (by fd: a verdict above may have dropped
         * some, moving others), then new ones. */
        int64_t now = mono_ms();
        for (int j = 0; j < nh; j++) {
            int cfd = pfc[j], k = -1;
            for (int x = 0; x < g_nheld; x++) if (g_held[x].fd == cfd) { k = x; break; }
            if (k < 0) continue;
            struct wp_held *h = &g_held[k];
            short crev = pf[2 + 2 * j].revents, srev = pf[3 + 2 * j].revents;
            if (h->state == WH_UPSTREAM) {
                bool ok = pfs[j] != h->up || !(srev & (POLLIN | POLLHUP | POLLERR)) || held_upstream(k);
                if (ok && h->state == WH_UPSTREAM && now - h->since > WP_READ_MS) ok = false;
                if (!ok) held_refuse(k);                            /* reported, then refused */
                continue;
            }
            if (h->state == WH_RELAY) {
                if (pfs[j] != h->up) { srev = 0; crev = 0; }   /* became a relay just now */
                if (!held_pump(k, crev, srev)) held_drop(k);
                continue;
            }
#ifndef VAREK_NO_TLS_INSPECT
            if (h->state == WH_TLS) {                       /* v1.26.1 */
                if (pfs[j] != h->up) { srev = h->swant; crev = 0; }   /* began just now */
                uint64_t mark = h->bytes_up + h->bytes_down + h->len + h->fwd + (uint64_t)h->tstage +
                                (uint64_t)h->ig + h->seq;
                bool ok = tls_step(k, crev, srev);
                if (ok && h->tstage <= TS_CLIENT && now - h->since > WP_READ_MS) {
                    h->why = "tls_timeout";              /* a handshake: 10 s */
                    ok = false;
                }
                if (ok && h->bytes_up + h->bytes_down + h->len + h->fwd + (uint64_t)h->tstage +
                          (uint64_t)h->ig + h->seq != mark)
                    g_moved = true;
                if (!ok) held_drop(k);
                continue;
            }
#endif
            if (h->state == WH_READING && (crev & (POLLIN | POLLHUP | POLLERR))) {
                held_read(k);
                /* v1.26 review: the deadline holds for a client that sends
                 * a byte at a time, too */
                k = -1;
                for (int x = 0; x < g_nheld; x++) if (g_held[x].fd == cfd) { k = x; break; }
                if (k < 0 || g_held[k].state != WH_READING) continue;
                h = &g_held[k];
            }
            if (h->state == WH_READING && now - h->since > WP_READ_MS) {
                report(h, WP_MSG_UNREADABLE, NULL, "no whole request within 10 s");
                held_refuse(k);
            } else if (h->state == WH_WAITING && (crev & (POLLHUP | POLLERR))) {
                held_drop(k);                                       /* the client went */
            } else if (h->state == WH_WAITING && now - h->since > (h->wait_ms ? h->wait_ms : WP_VERDICT_MS)) {
                held_refuse(k);                                     /* no verdict: refused */
            }
        }
        if (pf[1].revents & POLLIN) {
            /* The Warden announces a connection before making it: read the
             * control socket again first, so its announcement is here. */
            if (wp_drain_ctl(ctl) < 0) return 0;
            for (;;) {
                struct sockaddr_in peer;
                socklen_t pl = sizeof peer;
                memset(&peer, 0, sizeof peer);
                int c2 = accept4(ls, (struct sockaddr *)&peer, &pl, SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (c2 < 0 && (errno == EMFILE || errno == ENFILE) && reserve >= 0) {
                    /* v1.26 review: no descriptor free: refuse the
                     * connection (the agent's connect fails rather than
                     * hangs) with the one held in reserve */
                    close(reserve);
                    c2 = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
                    if (c2 >= 0) close(c2);
                    reserve = open("/dev/null", O_RDONLY | O_CLOEXEC);
                    if (reserve < 0) listen_pause = mono_ms() + 100;
                    continue;
                }
                if (c2 < 0) break;
                wp_accepted(c2, &peer);
            }
        }
    }
}

/* v1.26.1: warden-proxy UID:GID, started by the Warden (as root) with its
 * control socket as descriptor 3. It drops to UID:GID at once (no
 * supplementary groups, an empty bounding set, no capabilities,
 * no-new-privileges), then serves. Run any other way, it exits. */
static int parse_ids(const char *s, uid_t *u, gid_t *g) {
    char *e;
    unsigned long a = strtoul(s, &e, 10);
    if (e == s || *e != ':') return -1;
    const char *t = e + 1;
    unsigned long b = strtoul(t, &e, 10);
    if (e == t || *e || a == 0 || b == 0 || a > 0xfffffffeUL || b > 0xfffffffeUL) return -1;
    *u = (uid_t)a;
    *g = (gid_t)b;
    return 0;
}

static int drop_to(uid_t u, gid_t g) {
    if (setgroups(0, NULL) < 0) return -1;
    for (int cap = 0; cap <= 63; cap++)
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0 && errno != EINVAL) return -1;
    (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    if (setresgid(g, g, g) < 0 || setresuid(u, u, u) < 0) return -1;
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[2];
    /* v1.36 step 4: the inheritable set too, which a change of user leaves
     * (CRI-O gives a privileged container one) */
    memset(data, 0, sizeof data);
    if (syscall(SYS_capset, &hdr, data) != 0) return -1;
    if (syscall(SYS_capget, &hdr, data) != 0) return -1;
    for (int i = 0; i < 2; i++)
        if (data[i].effective || data[i].permitted || data[i].inheritable) { errno = EPERM; return -1; }
    if (getuid() != u || geteuid() != u || getgid() != g || getegid() != g) { errno = EPERM; return -1; }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    return 0;
}

int main(int argc, char **argv) {
    uid_t u;
    gid_t g;
    int fl;
    if (argc != 2 || parse_ids(argv[1], &u, &g) < 0 || (fl = fcntl(3, F_GETFD)) < 0) {
        fprintf(stderr, "warden-proxy: the Warden starts this program (v1.26 egress proxy); "
                "it is not run by hand\n");
        return 2;
    }
    /* v1.28: memory for the credentials' values, locked while still root
     * (locked pages stay locked after the drop) and kept out of any dump */
    g_cv = mmap(NULL, (size_t)WS_MAX_CREDS * WS_MAX_VALUE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_cv == MAP_FAILED) g_cv = NULL;
    else {
        g_cv_locked = mlock(g_cv, (size_t)WS_MAX_CREDS * WS_MAX_VALUE) == 0;
        (void)madvise(g_cv, (size_t)WS_MAX_CREDS * WS_MAX_VALUE, MADV_DONTDUMP);
    }
    if (drop_to(u, g) < 0) {
        int e = errno;
        fprintf(stderr, "[proxy] cannot drop to %s (%s)\n", argv[1], strerror(e));
        start_fail(3, "drop to its user", e);
        return 2;
    }
#ifndef VAREK_NO_TLS_INSPECT
    /* v1.41: the crypto backend, after the drop (as before, when OpenSSL was
     * first touched in inspecting mode's setup). The host's OpenSSL
     * configuration is read, so its crypto policy applies to the proxy's TLS;
     * on a host in FIPS mode the FIPS provider is active. */
    {
        char why[256] = {0};
        if (vfips_init(0, why, sizeof why) != 0) {
            fprintf(stderr, "[proxy] %s\n", why);
            start_fail(3, "crypto init", EIO);
            return 2;
        }
    }
#endif
    return wp_helper_main(3);
}
