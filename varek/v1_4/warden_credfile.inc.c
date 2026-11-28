// SPDX-License-Identifier: MIT
// warden_credfile.inc.c — v1.43 (docs/security/v1.43-palantir-ontology-mcp.md,
// D4): a file store's token, rotated during the run, is taken up.
//
// A run reads its credentials when it starts. A token refresher outside the
// Warden (integrations/palantir/omcp_token.py) replaces its file before the
// token expires, so a long run would otherwise go on releasing the token it
// started with until the server refused it. Here, every CF_CHECK_MS, the
// Warden looks at each file credential's name (lstat: device, inode, mtime,
// size). When it has changed, the Warden opens the file with the start's
// checks (warden-secrets' read_private: an absolute path, the directory and
// every one above it root's and writable by no other user, a regular file,
// not a link, root's, readable by no group or other user, at most 8 KB and
// a byte) and hands the open file, never reading it, to warden-secrets with
// one end of a new socket to warden-proxy. warden-secrets reads it and
// checks the value as at the start (an MCP token's audience and an expiry
// at least 60 s away too); a good value goes to the proxy on that socket,
// and the helper answers. Then the Warden hands the other end to the proxy,
// which replaces the value only with a well-formed one. The placeholder the
// agent holds does not change. Each outcome is recorded:
// credential_reread (the new version, length and, for an MCP token, its
// expiry) or credential_reread_failed (why; the value in force stays, until
// the file changes again). One credential at a time; none after the run
// is revoked.

#define CF_CHECK_MS   2000
#define CF_ANSWER_MS  5000

struct cf_id { dev_t dev; ino_t ino; long long mtim_ns; off_t size; };

static struct {
    bool on;
    struct cf_id cur;                   /* the file the value in force came from */
    struct cf_id failed;                /* the file a re-read last failed on (not tried again) */
    bool has_failed;
} g_cf[WS_MAX_CREDS];
static size_t g_cf_n;
static long long g_cf_next;             /* the next look (ms, monotonic) */
static int g_cf_busy = -1;              /* the credential being re-read */
static int g_cf_px = -1;                /* the proxy's end of its socket, until the helper answers */
static long long g_cf_deadline;
static struct cf_id g_cf_pending;
static ws_meta_t g_cf_meta;             /* the helper's answer, until the proxy's */
static bool g_cf_at_proxy;

static long long cf_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static struct cf_id cf_of(const struct stat *st) {
    return (struct cf_id){ st->st_dev, st->st_ino, (long long)st->st_mtim.tv_sec * 1000000000LL + st->st_mtim.tv_nsec,
                           st->st_size };
}

static bool cf_same(const struct cf_id *a, const struct cf_id *b) {
    return a->dev == b->dev && a->ino == b->ino && a->mtim_ns == b->mtim_ns && a->size == b->size;
}

/* Open a file store's file as at the start (warden-secrets' read_private).
 * The descriptor, or -1 with why. */
static int cf_open(const char *path, struct stat *st, char *why, size_t wn) {
    if (path[0] != '/') { snprintf(why, wn, "it is not an absolute path"); return -1; }
    char dir[PATH_MAX], real[PATH_MAX];
    snprintf(dir, sizeof dir, "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl == dir) dir[1] = '\0'; else *sl = '\0';
    if (!realpath(dir, real)) { snprintf(why, wn, "its directory cannot be resolved"); return -1; }
    for (char *c = real + strlen(real); ; ) {
        struct stat ds;
        if (stat(real[0] ? real : "/", &ds) < 0 || ds.st_uid != 0 || ((ds.st_mode & 022) && !(ds.st_mode & S_ISVTX))) {
            snprintf(why, wn, "the directory %.200s must be root's and writable by no other user", real[0] ? real : "/");
            return -1;
        }
        if (!real[0]) break;
        while (c > real && *c != '/') c--;
        *c = '\0';
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) { snprintf(why, wn, "it cannot be opened (%s)", strerror(errno)); return -1; }
    if (fstat(fd, st) < 0 || !S_ISREG(st->st_mode)) snprintf(why, wn, "it is not a regular file");
    else if (st->st_uid != 0) snprintf(why, wn, "it is not root's");
    else if (st->st_mode & 077) snprintf(why, wn, "a group or other user can read or write it");
    else if (st->st_size > WS_MAX_VALUE + 1) snprintf(why, wn, "the value is longer than 8192 bytes");
    else return fd;
    close(fd);
    return -1;
}

static void cf_record_failed(const struct policy *p, int k, const char *why) {
    char w[300];
    snprintf(w, sizeof w, "%s", why);
    for (char *c = w; *c; c++) if (*c < ' ' || *c > '~' || *c == '"' || *c == '\\') *c = '?';
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"credential_reread_failed\",\"run\":\"%s\",\"credential\":\"%s\",\"why\":\"%s\","
            "\"timestamp_ns\":%lld}\n", g_run_id, p->v.creds[k].name, w,
            (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
}

static void cf_end(const struct policy *p, const char *failed_why) {
    int k = g_cf_busy;
    if (k < 0) return;
    if (failed_why) {
        cf_record_failed(p, k, failed_why);
        g_cf[k].failed = g_cf_pending;
        g_cf[k].has_failed = true;
    }
    if (g_cf_px >= 0) close(g_cf_px);
    g_cf_px = -1;
    g_cf_busy = -1;
    g_cf_at_proxy = false;
}

/* After the values are with the proxy: the files the run's values came from. */
static void credfile_init(const struct policy *p) {
    g_cf_n = 0;
    for (size_t k = 0; k < p->v.ncreds && k < WS_MAX_CREDS; k++) {
        if (p->v.creds[k].store != VDP_CRED_FILE) continue;
        struct stat st;
        if (lstat(p->v.creds[k].ref, &st) < 0) continue;
        g_cf[k].on = true;
        g_cf[k].cur = cf_of(&st);
        g_cf_n++;
    }
    g_cf_next = cf_ms() + CF_CHECK_MS;
}

static int credfile_timeout_ms(void) {
    if (!g_cf_n || g_revoked) return -1;
    long long now = cf_ms(), due = g_cf_busy >= 0 ? g_cf_deadline : g_cf_next;
    return due <= now ? 0 : (int)(due - now > 60000 ? 60000 : due - now);
}

static void credfile_check(const struct policy *p) {
    if (!g_cf_n) return;
    long long now = cf_ms();
    if (g_cf_busy >= 0) {
        if (now >= g_cf_deadline) cf_end(p, g_cf_at_proxy ? "the proxy did not answer in time; the value in force stays"
                                                          : "warden-secrets did not answer in time; the value in force stays");
        return;
    }
    if (now < g_cf_next) return;
    g_cf_next = now + CF_CHECK_MS;
    if (g_revoked || g_secrets.ctl < 0 || g_proxy.ctl < 0) return;
    for (size_t k = 0; k < p->v.ncreds && k < WS_MAX_CREDS; k++) {
        if (!g_cf[k].on) continue;
        struct stat ls;
        if (lstat(p->v.creds[k].ref, &ls) < 0) continue;          /* mid-rename, or gone: the value in force stays */
        struct cf_id id = cf_of(&ls);
        if (cf_same(&id, &g_cf[k].cur) || (g_cf[k].has_failed && cf_same(&id, &g_cf[k].failed))) continue;
        char why[300];
        struct stat st;
        g_cf_busy = (int)k;
        g_cf_pending = id;
        int fd = cf_open(p->v.creds[k].ref, &st, why, sizeof why);
        if (fd >= 0 && (st.st_dev != ls.st_dev || st.st_ino != ls.st_ino)) {
            close(fd);                                             /* replaced again in between: next look */
            g_cf_busy = -1;
            continue;
        }
        if (fd < 0) { cf_end(p, why); continue; }
        g_cf_pending = cf_of(&st);
        int vs[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, vs) < 0) {
            close(fd);
            cf_end(p, "no socket for the proxy");
            continue;
        }
        int r = ws_reread(&g_secrets, (uint32_t)k, fd, vs[0]);
        close(fd);
        close(vs[0]);
        g_cf_px = vs[1];
        if (r < 0) { cf_end(p, "warden-secrets did not take the file"); continue; }
        g_cf_deadline = now + CF_ANSWER_MS;
        return;                                                    /* one at a time */
    }
}

/* warden-secrets' answer (secrets_service) */
static void credfile_helper_done(const struct policy *p, const struct ws_result *r) {
    if (g_cf_busy < 0 || r->index != (uint32_t)g_cf_busy || g_cf_at_proxy || !memchr(r->why, 0, sizeof r->why) ||
        !memchr(r->version, 0, sizeof r->version))
        return;
    if (!r->ok) { cf_end(p, r->why[0] ? r->why : "warden-secrets refused it"); return; }
    struct wp_credone m = { .type = WP_MSG_CREDONE, .index = r->index };
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr al; } cb;
    memset(&cb, 0, sizeof cb);
    struct iovec v = { &m, sizeof m };
    struct msghdr mh = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b };
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &g_cf_px, sizeof g_cf_px);
    if (g_proxy.ctl < 0 || sendmsg(g_proxy.ctl, &mh, MSG_NOSIGNAL) != (ssize_t)sizeof m) {
        cf_end(p, "the proxy did not take the value's socket; the value in force stays");
        return;
    }
    close(g_cf_px);
    g_cf_px = -1;
    snprintf(g_cf_meta.version, sizeof g_cf_meta.version, "%s", r->version);
    g_cf_meta.len = r->len;
    g_cf_meta.exp = r->exp;
    g_cf_at_proxy = true;
    g_cf_deadline = cf_ms() + CF_ANSWER_MS;
}

/* the proxy's answer (proxy_service) */
static void credfile_proxy_done(const struct policy *p, const struct wp_credone *r) {
    int k = g_cf_busy;
    if (k < 0 || !g_cf_at_proxy || r->index != (uint32_t)k) return;
    if (!r->ok) { cf_end(p, "the proxy did not take the value; the value in force stays"); return; }
    g_cred_meta[k] = g_cf_meta;
    g_cf[k].cur = g_cf_pending;
    g_cf[k].has_failed = false;
    for (char *c = g_cred_meta[k].version; *c; c++) if (*c < ' ' || *c > '~' || *c == '"' || *c == '\\') *c = '?';
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"credential_reread\",\"run\":\"%s\",\"credential\":\"%s\",\"version\":\"%s\",\"length\":%u",
            g_run_id, p->v.creds[k].name, g_cred_meta[k].version, g_cred_meta[k].len);
    if (p->v.creds[k].audience[0] && !p->v.creds[k].opaque) fprintf(f, ",\"expires\":%lld", (long long)g_cred_meta[k].exp);
    fprintf(f, ",\"timestamp_ns\":%lld}\n", (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
    g_cf_busy = -1;
    g_cf_at_proxy = false;
}
