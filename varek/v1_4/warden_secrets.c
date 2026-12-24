// SPDX-License-Identifier: MIT
// warden_secrets.c — v1.28: the Warden's side of warden-secrets: starting
// it and asking it for the credentials. See warden_secrets.h. The helper
// itself is warden_secrets_helper.c.

#include "warden_secrets.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int ws_start(ws_t *w, int exe_fd, uid_t uid, gid_t gid) {
    w->ctl = -1;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) return -1;
    char ids[32];
    snprintf(ids, sizeof ids, "%u:%u", (unsigned)uid, (unsigned)gid);
    /* As warden-proxy: an intermediate starts the helper and exits, so the
     * helper is not the Warden's child (the Warden waits only for the agent) */
    pid_t mid = fork();
    if (mid < 0) { close(sv[0]); close(sv[1]); return -1; }
    if (mid == 0) {
        close(sv[0]);
        pid_t h = fork();
        if (h != 0) _exit(h < 0 ? 1 : 0);
        int ex = fcntl(exe_fd, F_DUPFD_CLOEXEC, 10);
        if (ex < 0) _exit(1);
        if (dup2(sv[1], 3) < 0) _exit(1);
        if (dup2(ex, 4) < 0 || fcntl(4, F_SETFD, FD_CLOEXEC) < 0) _exit(1);
        int nul = open("/dev/null", O_RDWR);
        /* not the Warden's stderr: that is often the verdict stream */
        if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
        if (syscall(SYS_close_range, 5U, ~0U, 0U) < 0)
            for (int fd = 5; fd < 65536; fd++) close(fd);
        char *const av[] = { (char *)"warden-secrets", ids, NULL };
        char *const env[] = { NULL };
        fexecve(4, av, env);
        _exit(127);
    }
    close(sv[1]);
    int st = 0;
    while (waitpid(mid, &st, 0) < 0 && errno == EINTR) { }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { close(sv[0]); errno = ECHILD; return -1; }
    int one = 1;
    if (setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof one) < 0) { close(sv[0]); return -1; }
    w->ctl = sv[0];
    w->pid = 0;
    w->uid = uid;
    w->gid = gid;
    return 0;
}

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static bool send_all(int fd, const void *m, size_t n) {
    ssize_t r;
    while ((r = send(fd, m, n, MSG_NOSIGNAL)) < 0 && errno == EINTR) { }
    return r == (ssize_t)n;
}

int ws_fetch(ws_t *w, const char *conf, size_t n, const int *store, const char *const *ref,
             ws_meta_t *meta, char (*files)[4096], size_t *nfiles, int timeout_ms,
             char *why, size_t wn) {
    return ws_fetch_id(w, conf, n, store, ref, meta, files, nfiles, NULL, timeout_ms, why, wn);
}

/* v1.28.1: a string from the helper that is recorded: NUL-terminated within
 * its field, printable ASCII */
static bool printable_field(const char *s, size_t cap, bool nonempty) {
    const char *z = memchr(s, '\0', cap);
    if (!z || (nonempty && z == s)) return false;
    for (; s < z; s++) if (*s < 0x20 || *s > 0x7e) return false;
    return true;
}

static bool hex64(const char *s) {
    return strlen(s) == 64 && strspn(s, "0123456789abcdef") == 64;
}

/* v1.28.1: the helper's identity message, checked as the Warden records it */
static bool identity_ok(const struct ws_identity *m, const ws_idreq_t *idr) {
    if (!printable_field(m->why, sizeof m->why, false)) return false;
    if (!m->ok) return true;
    if (m->has_user != (idr->token != NULL) || m->has_svid != (idr->svid != NULL)) return false;
    if (m->has_user) {
        /* v1.28.1 review: the algorithm one of the four, the times NumericDates
         * the helper can produce (under 2^53) */
        /* v1.31: found through a trusted MCP resource, or the policy's issuer */
        if (m->mcp_resource > idr->nmcpres || (m->mcp_resource == 0 && m->issuer >= idr->nissuers) ||
            (m->mcp_resource && (m->issuer != 0 || !printable_field(m->found_iss, sizeof m->found_iss, true) ||
                                 !printable_field(m->found_aud, sizeof m->found_aud, true))) ||
            !printable_field(m->sub, sizeof m->sub, true) ||
            !printable_field(m->jti, sizeof m->jti, false) || !printable_field(m->alg, sizeof m->alg, true) ||
            !printable_field(m->kid, sizeof m->kid, false) || !hex64(m->token_sha256) || m->nact > WS_MAX_ACTORS ||
            m->exp <= 0 || m->exp >= (int64_t)1 << 53 || m->iat < -1 || m->iat >= (int64_t)1 << 53 ||
            m->nbf < -1 || m->nbf >= (int64_t)1 << 53 ||
            (strcmp(m->alg, "RS256") && strcmp(m->alg, "PS256") && strcmp(m->alg, "ES256") && strcmp(m->alg, "EdDSA") &&
             strcmp(m->alg, "RS384") && strcmp(m->alg, "PS384") && strcmp(m->alg, "ES384")))   /* v1.41 */
            return false;
        for (uint32_t i = 0; i < m->nact; i++)
            if (!printable_field(m->act[i].sub, sizeof m->act[i].sub, true) ||
                !printable_field(m->act[i].iss, sizeof m->act[i].iss, false))
                return false;
    }
    if (m->has_svid) {
        if (m->spiffe >= idr->nspiffe || !printable_field(m->spiffe_id, sizeof m->spiffe_id, true) ||
            !hex64(m->svid_sha256))
            return false;
        /* spiffe://DOMAIN/... with the policy's domain */
        const char *d = idr->spiffe[m->spiffe].domain;
        size_t dl = strlen(d);
        if (strncmp(m->spiffe_id, "spiffe://", 9) || strncmp(m->spiffe_id + 9, d, dl) || m->spiffe_id[9 + dl] != '/')
            return false;
    }
    return true;
}

int ws_fetch_id(ws_t *w, const char *conf, size_t n, const int *store, const char *const *ref,
                ws_meta_t *meta, char (*files)[4096], size_t *nfiles, const ws_idreq_t *idr,
                int timeout_ms, char *why, size_t wn) {
    *nfiles = 0;
    bool want_id = idr && (idr->token || idr->svid), got_id = false;
    if (idr && (idr->nissuers > WS_MAX_ISSUERS || idr->nspiffe > WS_MAX_SPIFFE || idr->nmcpres > WS_MAX_MCPRES ||
                idr->napv > WS_MAX_APV || idr->nentra > WS_MAX_ENTRA)) {
        snprintf(why, wn, "too many trusted issuers or trust domains");
        return -1;
    }
    if (w->ctl < 0 || n > WS_MAX_CREDS) { snprintf(why, wn, "the helper is not running"); return -1; }
    struct ws_setup su;
    memset(&su, 0, sizeof su);
    su.type = WS_MSG_SETUP;
    su.ncreds = (uint32_t)n;
    if (strlen(conf) >= sizeof su.conf) { snprintf(why, wn, "the configuration path is too long"); return -1; }
    memcpy(su.conf, conf, strlen(conf) + 1);
    if (want_id) {
        if ((idr->token && strlen(idr->token) >= sizeof su.token) || (idr->svid && strlen(idr->svid) >= sizeof su.svid)) {
            snprintf(why, wn, "the token's or the SVID's path is too long");
            return -1;
        }
        if (idr->token) memcpy(su.token, idr->token, strlen(idr->token) + 1);
        if (idr->svid) memcpy(su.svid, idr->svid, strlen(idr->svid) + 1);
        su.nissuers = (uint32_t)idr->nissuers;
        su.nspiffe = (uint32_t)idr->nspiffe;
        su.nmcpres = (uint32_t)idr->nmcpres;
    }
    if (idr) su.napv_issuers = (uint32_t)idr->napv;                      /* v1.47 step 2 */
    if (idr) su.nentra = (uint32_t)idr->nentra;                          /* v1.56 step 2 */
    if (idr) su.bearer_oidc = idr->bearer_oidc;                          /* v1.57 step 2 */
    if (!send_all(w->ctl, &su, sizeof su)) { snprintf(why, wn, "the helper did not take its setup"); return -1; }
    for (size_t i = 0; want_id && i < idr->nissuers; i++) {
        struct ws_issuer m = idr->issuers[i];
        m.type = WS_MSG_ISSUER;
        m.index = (uint32_t)i;
        if (!send_all(w->ctl, &m, sizeof m)) { snprintf(why, wn, "the helper did not take issuer %zu", i); return -1; }
    }
    for (size_t i = 0; want_id && i < idr->nspiffe; i++) {
        struct ws_spiffe m = idr->spiffe[i];
        m.type = WS_MSG_SPIFFE;
        m.index = (uint32_t)i;
        if (!send_all(w->ctl, &m, sizeof m)) { snprintf(why, wn, "the helper did not take trust domain %zu", i); return -1; }
    }
    for (size_t i = 0; want_id && i < idr->nmcpres; i++) {
        struct ws_mcpres m = idr->mcpres[i];
        m.type = WS_MSG_MCPRES;
        m.index = (uint32_t)i;
        if (!send_all(w->ctl, &m, sizeof m)) { snprintf(why, wn, "the helper did not take MCP resource %zu", i); return -1; }
    }
    for (size_t i = 0; idr && i < idr->napv; i++) {                    /* v1.47 step 2 */
        struct ws_apv_issuer m = idr->apv[i];
        m.type = WS_MSG_APV_ISSUER;
        m.index = (uint32_t)i;
        if (!send_all(w->ctl, &m, sizeof m)) { snprintf(why, wn, "the helper did not take approver issuer %zu", i); return -1; }
    }
    for (size_t i = 0; idr && i < idr->nentra; i++) {                  /* v1.56 step 2 */
        struct ws_apv_issuer m = idr->entra[i];
        m.type = WS_MSG_ENTRA_ISSUER;
        m.index = (uint32_t)i;
        if (!send_all(w->ctl, &m, sizeof m)) { snprintf(why, wn, "the helper did not take Entra issuer %zu", i); return -1; }
    }
    for (size_t i = 0; i < n; i++) {
        static struct ws_cred c;
        memset(&c, 0, sizeof c);
        c.type = WS_MSG_CRED;
        c.index = (uint32_t)i;
        c.store = (uint32_t)store[i];
        snprintf(c.ref, sizeof c.ref, "%s", ref[i]);
        if (idr && idr->audience && idr->audience[i][0]) {             /* v1.31 */
            if (strlen(idr->audience[i]) >= sizeof c.audience) { snprintf(why, wn, "credential %zu's audience is too long", i); return -1; }
            snprintf(c.audience, sizeof c.audience, "%s", idr->audience[i]);
            c.opaque = idr->opaque && idr->opaque[i];
        }
        if (!send_all(w->ctl, &c, sizeof c)) { snprintf(why, wn, "the helper did not take credential %zu", i); return -1; }
    }
    bool got[WS_MAX_CREDS] = { false };
    size_t ngot = 0;
    long long end = now_ms() + timeout_ms;
    for (;;) {
        long long left = end - now_ms();
        if (left <= 0) { snprintf(why, wn, "the helper did not answer within %d s", timeout_ms / 1000); return -1; }
        struct pollfd pf = { .fd = w->ctl, .events = POLLIN };
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) continue;
        static union { struct ws_file f; struct ws_result r; struct ws_ready y; struct ws_identity i; uint32_t type; } m;
        union { char b[CMSG_SPACE(sizeof(struct ucred))]; struct cmsghdr al; } cb;
        struct iovec v = { &m, sizeof m };
        struct msghdr mh = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b };
        ssize_t k = recvmsg(w->ctl, &mh, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) { snprintf(why, wn, "the helper ended before it was ready"); return -1; }
        if ((size_t)k < sizeof m.type) goto bad;
        if (m.type == WS_MSG_FILE && k == (ssize_t)sizeof m.f) {
            if (*nfiles >= WS_MAX_FILES || !memchr(m.f.path, '\0', sizeof m.f.path) || m.f.path[0] != '/' ||
                m.f.kind > WS_FILE_TRUSTED)
                goto bad;
            if (idr && idr->kinds) idr->kinds[*nfiles] = m.f.kind;
            else if (m.f.kind != WS_FILE_SECRET) goto bad;
            memcpy(files[(*nfiles)++], m.f.path, strlen(m.f.path) + 1);
        } else if (m.type == WS_MSG_IDENTITY && k == (ssize_t)sizeof m.i) {
            /* v1.28.1: once, before the ready message, and only when asked */
            if (!want_id || got_id || !identity_ok(&m.i, idr)) goto bad;
            if (!m.i.ok) {
                snprintf(why, wn, "%s", m.i.why);
                return -1;
            }
            *idr->id = m.i;
            got_id = true;
        } else if (m.type == WS_MSG_RESULT && k == (ssize_t)sizeof m.r) {
            if (m.r.index >= n || got[m.r.index] || !memchr(m.r.version, '\0', sizeof m.r.version) ||
                !memchr(m.r.why, '\0', sizeof m.r.why))
                goto bad;
            /* v1.28 review: both are printed, and the version recorded:
             * printable ASCII, no quote or backslash, or the message is not
             * the helper's */
            for (const char *c = m.r.version; *c; c++) if (*c < 0x20 || *c > 0x7e || *c == '"' || *c == '\\') goto bad;
            for (const char *c = m.r.why; *c; c++) if (*c < 0x20 || *c > 0x7e) goto bad;
            if (!m.r.ok) {
                snprintf(why, wn, "credential %u: %s", m.r.index, m.r.why);
                return -1;
            }
            if (m.r.len == 0 || m.r.len > WS_MAX_VALUE || m.r.exp < -1 || m.r.exp >= (int64_t)1 << 53) goto bad;
            /* v1.31: an expiry only for an MCP token that is a JWT */
            if ((m.r.exp != -1) != (idr && idr->audience && idr->audience[m.r.index][0] && !(idr->opaque && idr->opaque[m.r.index])))
                goto bad;
            got[m.r.index] = true;
            ngot++;
            memcpy(meta[m.r.index].version, m.r.version, sizeof meta[m.r.index].version);
            meta[m.r.index].len = m.r.len;
            meta[m.r.index].exp = m.r.exp;
        } else if (m.type == WS_MSG_READY && k == (ssize_t)sizeof m.y) {
            /* the helper proves who it runs as (SCM_CREDENTIALS, checked by
             * the kernel against the sender) */
            struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
            struct ucred cr;
            if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_CREDENTIALS ||
                c->cmsg_len != CMSG_LEN(sizeof cr))
                goto bad;
            memcpy(&cr, CMSG_DATA(c), sizeof cr);
            if (cr.uid != w->uid || cr.gid != w->gid) {
                snprintf(why, wn, "the helper did not drop to its user (%u:%u)", (unsigned)w->uid, (unsigned)w->gid);
                return -1;
            }
            if (ngot != n || m.y.n != n || want_id != got_id) goto bad;
            w->pid = cr.pid;
            return 0;
        } else {
            goto bad;
        }
    }
bad:
    snprintf(why, wn, "the helper sent a malformed message");
    return -1;
}

int ws_hand_to(ws_t *w, int fd) {
    if (w->ctl < 0) { errno = ENOTCONN; return -1; }
    struct ws_ready m = { .type = WS_MSG_PROXY, .n = 0 };
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr al; } cb;
    memset(&cb, 0, sizeof cb);
    struct iovec v = { &m, sizeof m };
    struct msghdr mh = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b };
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    ssize_t r;
    while ((r = sendmsg(w->ctl, &mh, MSG_NOSIGNAL)) < 0 && errno == EINTR) { }
    return r == (ssize_t)sizeof m ? 0 : -1;
}

int ws_reread(ws_t *w, uint32_t index, int file, int px) {
    if (w->ctl < 0) { errno = ENOTCONN; return -1; }
    struct ws_reread m = { .type = WS_MSG_REREAD, .index = index };
    union { char b[CMSG_SPACE(2 * sizeof(int))]; struct cmsghdr al; } cb;
    memset(&cb, 0, sizeof cb);
    struct iovec v = { &m, sizeof m };
    struct msghdr mh = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b };
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(2 * sizeof(int));
    int fds[2] = { file, px };
    memcpy(CMSG_DATA(c), fds, sizeof fds);
    ssize_t r;
    while ((r = sendmsg(w->ctl, &mh, MSG_NOSIGNAL)) < 0 && errno == EINTR) { }
    return r == (ssize_t)sizeof m ? 0 : -1;
}

int ws_approve(ws_t *w, uint32_t seq, const char *token, const char *group) {
    if (w->ctl < 0) { errno = ENOTCONN; return -1; }
    static struct ws_approve m;
    size_t tl = strlen(token), gl = strlen(group);
    if (tl > WS_MAX_TOKEN || gl >= sizeof m.group) { errno = E2BIG; return -1; }
    memset(&m, 0, sizeof m);
    m.type = WS_MSG_APPROVE;
    m.seq = seq;
    memcpy(m.group, group, gl + 1);
    memcpy(m.token, token, tl + 1);
    bool ok = send_all(w->ctl, &m, sizeof m);
    memset(m.token, 0, sizeof m.token);
    return ok ? 0 : -1;
}

int ws_bearer(ws_t *w, uint32_t seq, const char *token, const char *aud) {
    if (w->ctl < 0) { errno = ENOTCONN; return -1; }
    static struct ws_bearer m;
    size_t tl = strlen(token), al = aud ? strlen(aud) : 0;
    if (tl > WS_MAX_TOKEN || al >= WS_MAX_AUD) { errno = E2BIG; return -1; }
    memset(&m, 0, sizeof m);
    m.type = WS_MSG_BEARER;
    m.seq = seq;
    memcpy(m.token, token, tl + 1);
    if (al) memcpy(m.aud, aud, al + 1);
    bool ok = send_all(w->ctl, &m, sizeof m);
    memset(m.token, 0, sizeof m.token);
    return ok ? 0 : -1;
}

int ws_revoke(ws_t *w) {
    if (w->ctl < 0) { errno = ENOTCONN; return -1; }
    struct ws_ready m = { .type = WS_MSG_REVOKE, .n = 0 };
    return send_all(w->ctl, &m, sizeof m) ? 0 : -1;
}

void ws_stop(ws_t *w) {
    if (w->ctl >= 0) close(w->ctl);
    w->ctl = -1;
}
