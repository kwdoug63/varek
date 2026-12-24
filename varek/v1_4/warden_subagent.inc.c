/* SPDX-License-Identifier: MIT
 * warden_subagent.inc.c — v1.28.1 step 3: sub-agents (included by warden.c,
 * before warden_exec.inc.c, which calls it). docs/security/v1.28.1-delegation-chain.md,
 * section 3.
 *
 * With a policy that names a sub-agent (`allow exec PATH subagent=NAME`) the
 * Warden makes a control group (cgroup v2) for the run, varek-<run>, under
 * its own, and the agent enters it before its own launch. A launch the
 * policy allows by a rule with subagent=NAME is decided as any launch; before
 * the Warden answers it, it makes NAME-<n> under the launching process's
 * group and moves the process there (n counts that name's launches in the
 * run). The process and everything it starts stay there: the agent runs
 * unprivileged, and the Warden opens nothing on a control group's filesystem
 * for writing on its behalf.
 *
 * Every notification is attributed by the calling thread's group
 * (/proc/<tid>/cgroup, read before the call is decided; the notification's
 * id is checked valid after, so the thread read is the caller): the run's
 * group, the agent; a sub-agent's, that sub-agent. Nothing the process says
 * is believed.
 *
 * A launch is not known to have happened until its process shows it. clone
 * is not notified, so a process may start others unseen; to keep every
 * process's attribution right whatever the launch's outcome:
 *   - only a single-threaded process may launch a sub-agent (the one thread
 *     is in the launch, so nothing else of the process can run, or start a
 *     process, while it is moved): a threaded one is refused
 *     (subagent_threaded);
 *   - until it is known, a sub-agent is pending. The first call from any
 *     process in its group settles it (v1.28.1 review): the kernel's
 *     process events (the proc connector, NETLINK_CONNECTOR) report each
 *     launch that succeeded, before the process runs again; a sub-agent
 *     whose launcher launched is launched, else its launch failed (the
 *     launching process is back from it, running what it ran). Where the
 *     connector cannot be used (checked at the start with a launch of its
 *     own: in a container, whose network namespace the kernel sends none),
 *     the image a process runs is compared with the one the launch was
 *     decided for. A launch of the image the launcher already runs is told
 *     from a failed one by the process's memory layout (v1.32): where its
 *     code, stack, heap, arguments and environment begin and end
 *     (/proc/<pid>/stat), which every new program gets anew, randomized,
 *     and which the process cannot change but by a launch (the agent's
 *     filter refuses prctl(PR_SET_MM), every form, under every policy; the
 *     Makefile fails the build if it is admitted); the same layout is a
 *     failed launch. Where the layout cannot be read, or is not
 *     randomized, such a launch is refused (subagent_same_image). Each
 *     sub-agent's settling is recorded (subagent_settled, "how": the
 *     process events, the image, or the layout);
 *   - a failed sub-agent's group is frozen (cgroup.freeze), every process in
 *     it moved back to the launcher's group, and the group removed; a
 *     process that cannot be moved is still attributed to the launcher.
 * A process in no group of the run is refused every call
 * (subagent_unattributed): it can only be there if something moved it.
 *
 * v1.36 step 12 (the ship gate's runs): SUB_MAX bounds the sub-agents a run
 * holds at once, not the launches it makes. Under the node agent a run is a
 * container's life, days for a long-running agent, and a launch of a
 * sub-agent every turn reached 1,024 launches in 8.5 hours, after which
 * every launch was refused (subagent_limit). Now, at each launch, a
 * sub-agent that has ended is released (sub_reclaim): its group is removed
 * (rmdir succeeds only when no process is in it and no group below it), and
 * nothing the Warden holds still names it (a launch waiting on its
 * exec_result, a connection handed to the proxy or a dial for it, a
 * sub-agent it launched). Its slot is used again, and subagent_ended
 * records it. A pending sub-agent is never released.
 *
 * v1.36 step 5 (docs/security/v1.36-kubernetes-parity.md, D3 (a)): under
 * the node agent the container's own group (the runtime's: a systemd scope,
 * crio-<id>.scope or cri-containerd-<id>.scope) is the run's. The
 * supervisor joins the node's cgroup namespace and mounts the cgroup
 * filesystem detached, for itself alone (g_cg_dfd), and makes each
 * sub-agent's group below the container's from there: nothing is delegated
 * to the pod, and the pod gets no capability. The container's group is
 * neither made nor removed, and its first process is never moved below it
 * (M1: a process started in the container later, kubectl exec, would land
 * in that group): a launch of a sub-agent by the first process itself is
 * refused (subagent_first_process). A container running as root is refused,
 * as --run-as root is on a host.
 */

#include <sys/vfs.h>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270
#endif
#ifndef CGROUP_SUPER_MAGIC
#define CGROUP_SUPER_MAGIC 0x27e0eb
#endif

#ifndef __NR_pidfd_send_signal
#define __NR_pidfd_send_signal 424
#endif
static void noexec_unescape(char *s);        /* warden_noexec.inc.c */
static unsigned long noexec_keep_flags(const char *mp);
static bool g_own_mntns;                     /* v1.32: the Warden has a mount namespace of its own */
static bool sub_aslr(void);                  /* v1.32, below */

/* Linux 6.13: a pidfd tells its process's cgroup id (the group directory's
 * inode number), without /proc's text */
#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif
struct sub_pidfd_info {
    uint64_t mask, cgroupid;
    uint32_t pid, tgid, ppid, ruid, rgid, euid, egid, suid, sgid, fsuid, fsgid;
    int32_t  exit_code;
    uint32_t coredump_mask, pad;
};
#define SUB_PIDFD_GET_INFO _IOWR(0xFF, 11, struct sub_pidfd_info)
#define SUB_PIDFD_INFO_CGROUPID (1UL << 2)

#define SUB_MAX       1024           /* sub-agents a run holds at once (v1.36 step 12: not its launches) */
#define SUB_MAX_DEPTH 8              /* sub-agents nested in sub-agents */
#define SUB_REL_MAX   512            /* a group's path under the run's: 8 x "/NAME-n" */

enum { SUB_AGENT = 0, SUB_PENDING, SUB_LAUNCHED, SUB_FAILED, SUB_FREE };   /* SUB_FREE: released, v1.36 step 12 */
#define SUB_LAYOUT_N 10              /* /proc/<pid>/stat's layout fields, below */

struct subject {
    char     name[33];               /* "" : the agent */
    uint32_t n;                      /* which launch of name */
    int      parent;                 /* the launcher's subject (-1: the agent) */
    int      depth;
    int      state;
    char     rel[SUB_REL_MAX];       /* under the run's group: "" or "/a-1/b-2" */
    uint64_t seq;                    /* its launch record */
    dev_t    edev;                   /* the image the launch was decided for */
    ino_t    eino;
    char     obo[SUB_MAX_DEPTH * 48 + 16];   /* its chain after "agent": ,"subagent:a#1",... */
    uint64_t cgid;                   /* its group's id (the directory's inode number); 0 once removed */
    pid_t    tgid;                   /* the launching process */
    bool     exec_seen;              /* the kernel reported its launch (proc connector) */
    /* v1.32: a launch of the image its launcher runs, without the connector:
     * the launcher's memory layout when it launched */
    bool     by_layout;
    unsigned long long layout[SUB_LAYOUT_N];
    /* v1.31: the policy subject its calls are decided as (smt_decide.h): the
     * confined subject its launch rule declares, else its launcher's (0: the
     * agent's rules); and whether an `mcp server` line launched it */
    int      psubj;
    bool     mcp;
    bool     confined;               /* v1.31: its launch rule declares it a confined subject */
    /* v1.36 step 12: what still names it, so that it is not released */
    int      nchild;                 /* sub-agents it launched, not released */
    int      handoffs;               /* connections handed to the proxy for it, not yet reported */
};

static struct subject *g_sub;
static size_t g_nsub;
static bool exec_pend_names(int s);          /* v1.36 step 12: warden_exec.inc.c */
static char g_cg_dir[PATH_MAX];      /* the run's group, on the filesystem (relative to g_cg_dfd) */
/* v1.36 step 5: AT_FDCWD (g_cg_dir absolute), or under the node agent the
 * supervisor's own mount of the cgroup filesystem (g_cg_dir relative to its
 * root); and whether the run's group is the container's (not made, not
 * removed, nothing moved into it) */
static int  g_cg_dfd = AT_FDCWD;
static bool g_cg_container;
static struct { char name[33]; uint32_t n; } g_sub_count[VDP_MAX_RULES];
static bool g_sub_froze;             /* a group was frozen while attributing this call */
static bool g_sub_pidfd;             /* the kernel tells a thread's cgroup id through a pidfd */
static long long mono_ms_sub(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int  g_cn = -1;               /* v1.28.1 review: the proc connector, for launches that succeed */
static bool g_cn_lost;               /* it overflowed: an event may be missing */

/* Read every queued process event; mark the pending sub-agents whose
 * launcher launched. */
static void sub_cn_drain(void) {
    if (g_cn < 0) return;
    char buf[16384] __attribute__((aligned(NLMSG_ALIGNTO)));
    for (;;) {
        ssize_t n = recv(g_cn, buf, sizeof buf, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == ENOBUFS) { g_cn_lost = true; continue; }
        if (n <= 0) return;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(struct proc_event))) continue;
            struct cn_msg *cm = NLMSG_DATA(h);
            struct proc_event *ev = (struct proc_event *)cm->data;
            if (cm->id.idx != CN_IDX_PROC || ev->what != PROC_EVENT_EXEC) continue;
            pid_t tg = ev->event_data.exec.process_tgid;
            for (size_t i = 1; i < g_nsub; i++)
                if (g_sub[i].state == SUB_PENDING && g_sub[i].tgid == tg) g_sub[i].exec_seen = true;
        }
    }
}

/* Open the connector and check it reports a launch of our own: 0, or -1 */
static int sub_cn_open(void) {
    if (getenv("VAREK_WARDEN_TEST_NO_PROC_CONNECTOR")) return -1;
    int s = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
    if (s < 0) return -1;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK, .nl_groups = CN_IDX_PROC };
    int big = 8 << 20;
    (void)setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
    char m[NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(enum proc_cn_mcast_op))] __attribute__((aligned(NLMSG_ALIGNTO)));
    memset(m, 0, sizeof m);
    struct nlmsghdr *h = (struct nlmsghdr *)m;
    struct cn_msg *cm = NLMSG_DATA(h);
    enum proc_cn_mcast_op op = PROC_CN_MCAST_LISTEN;
    h->nlmsg_len = sizeof m;
    h->nlmsg_type = NLMSG_DONE;
    cm->id.idx = CN_IDX_PROC;
    cm->id.val = CN_VAL_PROC;
    cm->len = sizeof op;
    memcpy(cm->data, &op, sizeof op);
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) < 0 || send(s, m, sizeof m, 0) != (ssize_t)sizeof m) {
        close(s);
        return -1;
    }
    /* a launch of our own, reported with its pid as this process sees it */
    const char *t = access("/usr/bin/true", X_OK) == 0 ? "/usr/bin/true" : "/bin/true";
    pid_t c = fork();
    if (c == 0) { execl(t, "true", (char *)NULL); _exit(127); }
    if (c < 0) { close(s); return -1; }
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) { }
    bool seen = false;
    long long end = mono_ms_sub() + 2000;
    while (!seen && mono_ms_sub() < end) {
        struct pollfd pf = { .fd = s, .events = POLLIN };
        if (poll(&pf, 1, 100) != 1) continue;
        char buf[8192] __attribute__((aligned(NLMSG_ALIGNTO)));
        ssize_t n = recv(s, buf, sizeof buf, MSG_DONTWAIT);
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; n > 0 && NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(struct proc_event))) continue;
            struct proc_event *ev = (struct proc_event *)((struct cn_msg *)NLMSG_DATA(h))->data;
            if (ev->what == PROC_EVENT_EXEC && ev->event_data.exec.process_tgid == c) seen = true;
        }
    }
    if (!seen || !WIFEXITED(st) || WEXITSTATUS(st) != 0) { close(s); return -1; }
    g_cn = s;
    return 0;
}

/* tid's cgroup id through a pidfd, or 0 */
static uint64_t sub_cgid_of(pid_t tid) {
    int fd = (int)syscall(__NR_pidfd_open, tid, PIDFD_THREAD);
    if (fd < 0) return 0;
    struct sub_pidfd_info in;
    memset(&in, 0, sizeof in);
    in.mask = SUB_PIDFD_INFO_CGROUPID;
    int r = ioctl(fd, SUB_PIDFD_GET_INFO, &in);
    close(fd);
    return r == 0 && (in.mask & SUB_PIDFD_INFO_CGROUPID) ? in.cgroupid : 0;
}

static uint64_t sub_dir_id(const char *dir) {
    struct stat st;
    return fstatat(g_cg_dfd, dir, &st, 0) == 0 ? (uint64_t)st.st_ino : 0;
}

/* A file of a group, opened on the cgroup filesystem g_cg_dir is on */
static int sub_cg_open(const char *path, int flags) { return openat(g_cg_dfd, path, flags | O_CLOEXEC); }
static FILE *sub_cg_fopen(const char *path) {
    int fd = sub_cg_open(path, O_RDONLY);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "re");
    if (fd >= 0 && !f) close(fd);
    return f;
}
static int sub_cg_rmdir(const char *dir) { return unlinkat(g_cg_dfd, dir, AT_REMOVEDIR); }
static size_t g_nsub_count;

/* The cgroup2 mount (its mount point and root), and this process's group in
 * it. 0, or -1 with why. */
static int sub_find_cgroup2(char *mnt, size_t mn, char *root, size_t rn, char *self, size_t sn,
                            char *why, size_t wn) {
    /* make test-v1281: act as if there were none */
    if (getenv("VAREK_WARDEN_TEST_NO_CGROUP2")) { snprintf(why, wn, "VAREK_WARDEN_TEST_NO_CGROUP2 is set"); return -1; }
    FILE *mi = proc_fopenf("self/mountinfo");
    if (!mi) { snprintf(why, wn, "cannot read the mounts (%s)", strerror(errno)); return -1; }
    char *line = NULL;
    size_t lc = 0;
    bool found = false;
    while (!found && getline(&line, &lc, mi) > 0) {
        char *dash = strstr(line, " - ");
        if (!dash || strncmp(dash + 3, "cgroup2 ", 8)) continue;
        char *save = NULL, *f[5];
        int k = 0;
        for (char *t = strtok_r(line, " ", &save); t && k < 5; t = strtok_r(NULL, " ", &save)) f[k++] = t;
        if (k < 5) continue;
        noexec_unescape(f[3]);
        noexec_unescape(f[4]);
        snprintf(root, rn, "%s", f[3]);
        snprintf(mnt, mn, "%s", f[4]);
        found = true;
    }
    free(line);
    fclose(mi);
    if (!found) { snprintf(why, wn, "no cgroup2 filesystem is mounted"); return -1; }
    FILE *cg = proc_fopenf("self/cgroup");
    if (!cg) { snprintf(why, wn, "cannot read /proc/self/cgroup (%s)", strerror(errno)); return -1; }
    char buf[PATH_MAX + 8];
    found = false;
    while (!found && fgets(buf, sizeof buf, cg))
        if (!strncmp(buf, "0::", 3)) {
            buf[strcspn(buf, "\n")] = '\0';
            if (strlen(buf + 3) >= sn) { fclose(cg); snprintf(why, wn, "this process's group's path is too long"); return -1; }
            memcpy(self, buf + 3, strlen(buf + 3) + 1);
            found = true;
        }
    fclose(cg);
    if (!found) { snprintf(why, wn, "this process is in no cgroup v2 group"); return -1; }
    return 0;
}

/* Is the policy's writing reach into the control groups? The paths a write
 * would move a process with, for the run's group (run, as the agent sees
 * it) and each sub-agent's first. */
static bool sub_writable_path(const struct policy *p, const char *mnt, const char *run, char *path, size_t pn) {
    static const char *const kFiles[] = { "cgroup.procs", "cgroup.threads", "cgroup.freeze", "cgroup.kill",
                                          "cgroup.subtree_control" };
    for (size_t f = 0; f < sizeof kFiles / sizeof kFiles[0]; f++) {
        const char *bases[3] = { mnt, run, NULL };
        for (int b = 0; bases[b]; b++) {
            snprintf(path, pn, "%s/%s", bases[b], kFiles[f]);
            if (vdpc_path_writable(&p->c, path, strlen(path))) return true;
        }
        for (size_t i = 0; i < p->v.n; i++) {
            if (!p->v.rules[i].subagent[0]) continue;
            snprintf(path, pn, "%s/%s-1/%s", run, p->v.rules[i].subagent, kFiles[f]);
            if (vdpc_path_writable(&p->c, path, strlen(path))) return true;
        }
    }
    return false;
}

static int sub_refuse_writable(const struct policy *p, const char *mnt, const char *run) {
    char path[PATH_MAX + 128];
    if (!sub_writable_path(p, mnt, run, path, sizeof path)) return 0;
    fprintf(stderr, "[warden] the policy lets the agent write %s: with sub-agents named, the control groups "
            "must be out of the agent's reach (deny the cgroup filesystem, %s); refusing to start\n", path, mnt);
    return -1;
}

/* v1.32: in a container. Docker and Podman mount the cgroup filesystem
 * read-only; with a cgroup namespace of the container's own
 * (--cgroupns=private) this process is at its root ("/"), and what the
 * filesystem shows is the container's own groups only. Then the Warden
 * remounts it read-write in a mount namespace of its own (made here unless
 * the noexec mounts made it), as a host's is: the container's mount stays
 * read-only, and the agent, which runs as its own user with no
 * capabilities, cannot write the groups, which root owns, any more than on
 * a host. Anywhere else nothing is done. 0; 1 in a check, where the run
 * would remount it; or -1 printed. */
/* v1.32 (D10): in a user namespace (rootless Podman)? The initial user
 * namespace's inode is fixed (PROC_USER_INIT_INO); a child namespace with an
 * identity map is still a child (v1.32 review). Missing (a kernel without
 * user namespaces): not one; otherwise unreadable: taken as one. */
static bool sub_in_userns(void) {
    struct stat st;
    if (proc_statf(&st, "self/ns/user") < 0) return errno != ENOENT;
    return st.st_ino != 0xEFFFFFFDU;
}

/* The container's cgroup filesystem remounted read-write in this mount
 * namespace: a bind remount, which changes this mount's flags only, never
 * the filesystem's, which every cgroup2 mount on the machine shares (v1.32
 * review); noexec and the mount's other flags kept. 0, or -1 with errno. */
static int sub_cg_remount(const char *mnt) {
    unsigned long f = (noexec_keep_flags(mnt) & ~(unsigned long)MS_RDONLY) | MS_NOEXEC;
    if (mount(NULL, mnt, NULL, MS_BIND | MS_REMOUNT | f, NULL) < 0) return -1;
    struct statvfs sv;
    if (statvfs(mnt, &sv) < 0) return -1;
    if (sv.f_flag & ST_RDONLY) { errno = EROFS; return -1; }
    return 0;
}

/* v1.32.1 review: the cgroup filesystem is writable as a mount, but this
 * process may not make groups in it (in a user namespace: the container's
 * group not delegated to its user, so its root is not their owner) */
static const char *sub_nogroups = "[warden] the policy names a sub-agent: cannot make groups in %s (%s)%s; "
                                  "refusing to start\n";
static const char *sub_nodelegation = ": in a user namespace (rootless) the container's control group must be "
                                      "delegated to its user (rootless Podman with the systemd cgroup manager "
                                      "in the user's systemd session)";

static int sub_container_cgroup(const char *mnt, const char *self, bool check_only) {
    struct statvfs sv;
    if (statvfs(mnt, &sv) < 0 || !(sv.f_flag & ST_RDONLY)) return 0;
    /* D10: through v1.32.0 a user namespace was refused here. The plain
     * remount D10 measured is refused there; the bind remount made since
     * the v1.32 review was measured to work under rootless Podman
     * (2026-10-18, a group made and used), so from v1.32.1 it is tried in
     * a user namespace too. Where it is refused (a mount locked read-only
     * by a more privileged namespace), the refusal names --systemd=always,
     * whose mount of the container's own groups is read-write already */
    /* a cgroup namespace of its own first: the setting any container needs
     * (v1.32, as varek doctor orders them) */
    if (strcmp(self, "/")) {
        fprintf(stderr, "[warden] the policy names a sub-agent: the cgroup filesystem at %s is read-only and "
                "this process's group (%s) is not its root; in a container, run it with --cgroupns=private "
                "(packaging/container/README.md); refusing to start\n", mnt, self);
        return -1;
    }
    const char *refused = sub_in_userns()
        ? "[warden] the policy names a sub-agent: cannot remount the container's cgroup filesystem %s "
          "read-write (%s) in this user namespace (rootless); run the container with --systemd=always, or "
          "with VAREK's SELinux module or AppArmor profile (packaging/container/README.md); refusing to start\n"
        : "[warden] the policy names a sub-agent: cannot remount the container's cgroup "
          "filesystem %s read-write (%s); under AppArmor or SELinux, run with VAREK's profile "
          "(packaging/container/README.md); refusing to start\n";
    if (check_only) {
        /* tried, in a child's mount namespace, so the check says what a run
         * would find (v1.32 review) */
        /* the step that failed and its errno come back through a pipe
         * (v1.32 second review) */
        int pp[2];
        if (pipe2(pp, O_CLOEXEC) < 0) { fprintf(stderr, refused, mnt, strerror(errno)); return -1; }
        pid_t c = fork();
        if (c < 0) { fprintf(stderr, refused, mnt, strerror(errno)); close(pp[0]); close(pp[1]); return -1; }
        if (c == 0) {
            int r[2] = { 0, 0 };
            close(pp[0]);
            if (unshare(CLONE_NEWNS) < 0) r[0] = 1;
            else if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) r[0] = 2;
            else if (sub_cg_remount(mnt) < 0) r[0] = 3;
            /* v1.32.1 review: and groups can then be made there, as the run
             * makes one (in a user namespace, only where the container's
             * group is delegated to its user) */
            else if (access(mnt, W_OK) < 0) r[0] = 4;
            r[1] = r[0] ? errno : 0;
            if (write(pp[1], r, sizeof r) != (ssize_t)sizeof r) _exit(1);
            _exit(r[0] ? 1 : 0);
        }
        close(pp[1]);
        int r[2] = { 0, 0 }, st = 0;
        ssize_t got;
        while ((got = read(pp[0], r, sizeof r)) < 0 && errno == EINTR) ;
        close(pp[0]);
        while (waitpid(c, &st, 0) < 0 && errno == EINTR) ;
        if (got != (ssize_t)sizeof r || !WIFEXITED(st) || WEXITSTATUS(st) || r[0]) {
            const char *why = got != (ssize_t)sizeof r || !WIFEXITED(st) ? "the test did not finish" : strerror(r[1]);
            if (r[0] == 1)
                fprintf(stderr, "[warden] the policy names a sub-agent: cannot make a mount namespace for the "
                        "cgroup filesystem (%s); in a container, add --cap-add SYS_ADMIN "
                        "(packaging/container/README.md); refusing to start\n", why);
            else if (r[0] == 4)
                fprintf(stderr, sub_nogroups, mnt, why, sub_in_userns() ? sub_nodelegation : "");
            else
                fprintf(stderr, refused, mnt, why);
            return -1;
        }
        fprintf(stderr, "[warden] sub-agents: the cgroup filesystem at %s is read-only (a container's, its own "
                "groups only): a run remounts it read-write in the Warden's own mount namespace (tried)\n", mnt);
        return 1;
    }
    if (!g_own_mntns) {
        if (unshare(CLONE_NEWNS) < 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) {
            fprintf(stderr, "[warden] the policy names a sub-agent: cannot make a mount namespace for the cgroup "
                    "filesystem (%s); in a container, add --cap-add SYS_ADMIN (packaging/container/README.md); "
                    "refusing to start\n", strerror(errno));
            return -1;
        }
        g_own_mntns = true;
    }
    if (sub_cg_remount(mnt) < 0) {
        fprintf(stderr, refused, mnt, strerror(errno));
        return -1;
    }
    fprintf(stderr, "[warden] sub-agents: the container's cgroup filesystem %s remounted read-write in the "
            "Warden's own mount namespace\n", mnt);
    return 0;
}

/* The subjects, the agent's first (a check's too). 0, or -1 printed. */
static int sub_alloc(void) {
    if (!g_sub) g_sub = calloc(SUB_MAX + 1, sizeof *g_sub);
    if (!g_sub) { fprintf(stderr, "[warden] out of memory\n"); return -1; }
    g_sub[0] = (struct subject){ .parent = -1, .state = SUB_AGENT };
    g_nsub = 1;
    return 0;
}

/* The second half of a run's start, a host's or the node agent's: the
 * run's group's id, the process events, how a caller's group is read */
static int sub_setup_known(void) {
    if (sub_alloc() < 0) return -1;
    g_sub[0].cgid = sub_dir_id(g_cg_dir);
    bool cn = sub_cn_open() == 0;
    /* the cheaper way to read a caller's group, when this kernel has it */
    g_sub_pidfd = g_sub[0].cgid != 0 && sub_cgid_of((pid_t)syscall(SYS_gettid)) != 0 &&
                  !getenv("VAREK_WARDEN_TEST_NO_PIDFD_INFO");
    fprintf(stderr, "[warden] sub-agents: the run's control group %s%s (each call's group read %s; launches "
            "known %s)\n", g_cg_container ? g_cg_self : g_cg_dir, g_cg_container ? ", the container's" : "",
            g_sub_pidfd ? "through a pidfd" : "from /proc",
            cn ? "from the kernel's process events" : sub_aslr() ? "by the image a process runs and, for a "
            "sub-agent of the image its launcher runs, its memory layout (no process events here)" :
            "by the image a process runs (no process events here, and layouts are not randomized: a sub-agent "
            "of the image its launcher runs is refused)");
    return 0;
}

#ifndef FSOPEN_CLOEXEC
#define FSOPEN_CLOEXEC 0x00000001
#endif
#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE 6
#endif
#ifndef FSMOUNT_CLOEXEC
#define FSMOUNT_CLOEXEC 0x00000001
#endif
#ifndef MOUNT_ATTR_NOSUID
#define MOUNT_ATTR_NOSUID 0x00000002
#define MOUNT_ATTR_NODEV  0x00000004
#define MOUNT_ATTR_NOEXEC 0x00000008
#endif
#ifndef __NR_fsopen
#define __NR_fsopen 430
#define __NR_fsconfig 431
#define __NR_fsmount 432
#endif

/* v1.36 step 5 (D3 (a)): under the node agent, the container's own group
 * stands for the run's. The supervisor joins the node's cgroup namespace
 * (its pod's is its own: the container's group is outside what it shows)
 * and mounts the cgroup filesystem detached, seen from the node's root, for
 * itself alone; the container's mounts and the node's are not changed. 0,
 * or -1 printed. */
static int sub_setup_node(const struct policy *p) {
    if (g_nr.uid == 0) {
        fprintf(stderr, "[warden] the policy names a sub-agent, and the container runs as root (uid 0): it could "
                "move itself between control groups; refusing to start\n");
        return -1;
    }
    if (getenv("VAREK_WARDEN_TEST_NO_CGROUP2")) {
        fprintf(stderr, "[warden] the policy names a sub-agent, which needs cgroup v2: VAREK_WARDEN_TEST_NO_CGROUP2 "
                "is set; refusing to start\n");
        return -1;
    }
    /* the initial cgroup namespace's inode is fixed (PROC_CGROUP_INIT_INO),
     * as the user namespace's is (sub_in_userns): in it already, the node's
     * init need not be reached */
    struct stat mine;
    if (proc_statf(&mine, "self/ns/cgroup") < 0) {
        fprintf(stderr, "[warden] the policy names a sub-agent: cannot read the supervisor's cgroup namespace (%s); "
                "refusing to start\n", strerror(errno));
        return -1;
    }
    if (mine.st_ino != 0xEFFFFFFBU) {
        int ns = proc_openf(O_RDONLY, 0, "1/ns/cgroup");
        if (ns < 0 || setns(ns, CLONE_NEWCGROUP) < 0) {
            fprintf(stderr, "[warden] the policy names a sub-agent: cannot join the node's cgroup namespace (%s); "
                    "refusing to start\n", strerror(errno));
            if (ns >= 0) close(ns);
            return -1;
        }
        close(ns);
    }
    /* the container's group, as the node names it */
    FILE *cg = proc_fopenf("%d/cgroup", (int)g_nr.pid);
    char buf[PATH_MAX + 8];
    bool found = false;
    while (cg && !found && fgets(buf, sizeof buf, cg))
        if (!strncmp(buf, "0::", 3)) { buf[strcspn(buf, "\n")] = '\0'; found = true; }
    if (cg) fclose(cg);
    const char *scope = buf + 3;
    if (!found || scope[0] != '/' || !scope[1] || strstr(scope, "/../") || strlen(scope) >= sizeof g_cg_self - SUB_REL_MAX) {
        fprintf(stderr, "[warden] the policy names a sub-agent: the container's control group (cgroup v2) cannot be "
                "read%s%s; refusing to start\n", found ? ": " : "", found ? scope : "");
        return -1;
    }
    int fs = (int)syscall(__NR_fsopen, "cgroup2", FSOPEN_CLOEXEC);
    int mfd = -1;
    if (fs >= 0 && syscall(__NR_fsconfig, fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0) == 0)
        mfd = (int)syscall(__NR_fsmount, fs, FSMOUNT_CLOEXEC, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC);
    int e = errno;
    if (fs >= 0) close(fs);
    if (mfd < 0) {
        fprintf(stderr, "[warden] the policy names a sub-agent: cannot mount the cgroup filesystem for the supervisor "
                "(%s); refusing to start\n", strerror(e));
        return -1;
    }
    g_cg_dfd = mfd;
    g_cg_container = true;
    size_t sl = strlen(scope);                       /* checked above: well under PATH_MAX */
    memcpy(g_cg_self, scope, sl + 1);
    memcpy(g_cg_dir, scope + 1, sl);
    struct stat st;
    if (fstatat(g_cg_dfd, g_cg_dir, &st, 0) < 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "[warden] the policy names a sub-agent: the container's control group %s is not on the node's "
                "cgroup v2 filesystem; refusing to start\n", g_cg_self);
        return -1;
    }
    char f[PATH_MAX + 32];
    snprintf(f, sizeof f, "%s/cgroup.freeze", g_cg_dir);
    if (faccessat(g_cg_dfd, f, W_OK, 0) < 0) {
        fprintf(stderr, "[warden] the policy names a sub-agent: the kernel's cgroup v2 has no cgroup.freeze (5.2 "
                "or later is needed); refusing to start\n");
        return -1;
    }
    /* the agent's reach, in its own view: each cgroup v2 mount of the
     * container, and the container's group on it (its root, in a cgroup
     * namespace of the container's own) */
    FILE *mi = proc_fopenf("%d/mountinfo", (int)g_nr.pid);
    char *line = NULL;
    size_t lc = 0;
    int rc = 0;
    while (rc == 0 && mi && getline(&line, &lc, mi) > 0) {
        char *dash = strstr(line, " - ");
        if (!dash || strncmp(dash + 3, "cgroup2 ", 8)) continue;
        char *save = NULL, *fl[5];
        int k = 0;
        for (char *t = strtok_r(line, " ", &save); t && k < 5; t = strtok_r(NULL, " ", &save)) fl[k++] = t;
        if (k < 5) continue;
        noexec_unescape(fl[3]);
        noexec_unescape(fl[4]);
        char run[PATH_MAX];
        size_t rl = strcmp(fl[3], "/") ? strlen(fl[3]) : 0;
        if (!strncmp(scope, fl[3], rl) && (scope[rl] == '/' || !scope[rl]))
            snprintf(run, sizeof run, "%s%s", strcmp(fl[4], "/") ? fl[4] : "", scope + rl);
        else
            snprintf(run, sizeof run, "%s", fl[4]);
        rc = sub_refuse_writable(p, fl[4], run);
    }
    free(line);
    if (mi) fclose(mi);
    else {
        fprintf(stderr, "[warden] the policy names a sub-agent: cannot read the container's mounts (%s); refusing "
                "to start\n", strerror(errno));
        return -1;
    }
    if (rc < 0) return -1;
    return sub_setup_known();
}

/* Startup: the run's group, made (not in a check). 0, or -1 printed. */
static int sub_setup(const struct policy *p, bool check_only, bool agent_root) {
    for (size_t i = 0; i < p->v.n; i++) if (p->v.rules[i].subagent[0]) g_sub_on = true;
    if (!g_sub_on) return 0;
    if (g_nr.on) return sub_setup_node(p);                  /* v1.36 step 5 */
    char mnt[PATH_MAX], root[PATH_MAX], self[PATH_MAX], why[PATH_MAX + 64];
    if (agent_root) {
        fprintf(stderr, "[warden] the policy names a sub-agent, and the agent runs as root (--run-as root): it "
                "could move itself between control groups; refusing to start\n");
        return -1;
    }
    if (sub_find_cgroup2(mnt, sizeof mnt, root, sizeof root, self, sizeof self, why, sizeof why) < 0) {
        fprintf(stderr, "[warden] the policy names a sub-agent, which needs cgroup v2: %s; refusing to start\n", why);
        return -1;
    }
    size_t rl = strcmp(root, "/") ? strlen(root) : 0;
    if (rl && (strncmp(self, root, rl) || (self[rl] && self[rl] != '/'))) {
        fprintf(stderr, "[warden] the policy names a sub-agent: this process's group (%s) is outside the cgroup2 "
                "mount at %s; refusing to start\n", self, mnt);
        return -1;
    }
    const char *under = self + rl;
    if (!strcmp(under, "/")) under = "";
    int a = snprintf(g_cg_dir, sizeof g_cg_dir, "%s%s/varek-%s", mnt, under, g_run_id);
    int b = snprintf(g_cg_self, sizeof g_cg_self, "%s/varek-%s", strcmp(self, "/") ? self : "", g_run_id);
    if (a < 0 || (size_t)a >= sizeof g_cg_dir - 64 || b < 0 || (size_t)b >= sizeof g_cg_self - SUB_REL_MAX) {
        fprintf(stderr, "[warden] the policy names a sub-agent: the control group's path is too long; refusing to start\n");
        return -1;
    }
    if (sub_refuse_writable(p, mnt, g_cg_dir) < 0) return -1;
    int ro = sub_container_cgroup(mnt, self, check_only);
    if (ro < 0) return -1;
    if (sub_alloc() < 0) return -1;
    if (check_only) {
        char parent[PATH_MAX];
        snprintf(parent, sizeof parent, "%s%s", mnt, under);
        if (!ro && access(parent, W_OK) < 0) {
            fprintf(stderr, "[warden] the policy names a sub-agent: cannot make groups in %s (%s); refusing to "
                    "start\n", parent, strerror(errno));
            return -1;
        }
        fprintf(stderr, "[warden] sub-agents: a run's control groups go under %s\n", parent);
        return 0;
    }
    if (mkdir(g_cg_dir, 0755) < 0) {
        int e = errno;
        fprintf(stderr, "[warden] the policy names a sub-agent: cannot make the run's control group %s (%s)%s; "
                "refusing to start\n", g_cg_dir, strerror(e),
                (e == EACCES || e == EPERM) && sub_in_userns() ? sub_nodelegation : "");
        return -1;
    }
    char fz[PATH_MAX + 32];
    snprintf(fz, sizeof fz, "%s/cgroup.freeze", g_cg_dir);
    if (access(fz, W_OK) < 0) {
        fprintf(stderr, "[warden] the policy names a sub-agent: the kernel's cgroup v2 has no cgroup.freeze (5.2 "
                "or later is needed); refusing to start\n");
        rmdir(g_cg_dir);
        return -1;
    }
    return sub_setup_known();
}

/* The agent, in its child before its launch (still root): into the run's group */
static bool g_frz_own;               /* v1.42 step 4: the run's group was made for freezing alone */
static int sub_enter_run(void) {
    if (!g_sub_on && !g_frz_own) return 0;
    char procs[PATH_MAX + 32];
    snprintf(procs, sizeof procs, "%s/cgroup.procs", g_cg_dir);
    int fd = open(procs, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t w = write(fd, "0", 1);
    close(fd);
    return w == 1 ? 0 : -1;
}

/* Move a thread group into the group at dir (by pid, checked against its
 * pidfd, so the pid is still the process meant). 0, or -1. */
static int sub_move(pid_t tgid, int pidfd, const char *dir) {
    char procs[PATH_MAX + SUB_REL_MAX + 32], num[16];
    snprintf(procs, sizeof procs, "%s/cgroup.procs", dir);
    int fd = sub_cg_open(procs, O_WRONLY);
    if (fd < 0) return -1;
    int nl = snprintf(num, sizeof num, "%d", (int)tgid);
    ssize_t w = write(fd, num, (size_t)nl);
    close(fd);
    if (w != nl) return -1;
    if (pidfd >= 0 && syscall(__NR_pidfd_send_signal, pidfd, 0, NULL, 0) < 0) return -1;   /* not it: gone */
    return 0;
}

static void sub_dir(int s, char *out, size_t n) { snprintf(out, n, "%s%s", g_cg_dir, g_sub[s].rel); }

/* A subject's attribution: a failed sub-agent's processes are its launcher's */
static int sub_effective(int s) {
    while (s > 0 && g_sub[s].state == SUB_FAILED) s = g_sub[s].parent;
    return s;
}

/* v1.32: a process's memory layout, from /proc/<pid>/stat: startcode,
 * endcode, startstack (fields 26-28), start_data, end_data, start_brk,
 * arg_start, arg_end, env_start, env_end (45-51). Each is set by a launch
 * (randomized, with ASLR) and changed otherwise only by prctl(PR_SET_MM),
 * which the agent's filter refuses (a capability would not do:
 * PR_SET_MM_MAP asks none for the layout). 0, or -1 (unreadable, or shown as zeros:
 * the reader may not trace it). */
static int sub_layout(pid_t pid, unsigned long long out[SUB_LAYOUT_N]) {
    static const int field[SUB_LAYOUT_N] = { 26, 27, 28, 45, 46, 47, 48, 49, 50, 51 };
    char buf[2048];
    int fd = proc_openf(O_RDONLY, 0, "%d/stat", (int)pid);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *c = strrchr(buf, ')');                 /* the name may hold spaces and parentheses */
    if (!c) return -1;
    int f = 2, k = 0;                            /* field 2 is the name; c is its end */
    unsigned long long any = 0;
    for (char *t = c + 1; *t && k < SUB_LAYOUT_N; ) {
        while (*t == ' ') t++;
        if (!*t) break;
        f++;
        char *e;
        unsigned long long v = strtoull(t, &e, 10);
        if (f == field[k]) { out[k++] = v; any |= v; }
        t = e;
        while (*t && *t != ' ') t++;
    }
    return k == SUB_LAYOUT_N && any ? 0 : -1;
}

/* subagent_settled: how a sub-agent's launch came out (once) */
static void sub_settled_record(int s, const char *result) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"subagent_settled\",\"run\":\"%s\",\"subagent\":\"%s#%u\",\"result\":\"%s\","
            "\"how\":\"%s\",\"timestamp_ns\":%lld}\n", g_run_id, g_sub[s].name, g_sub[s].n, result,
            g_cn >= 0 && !g_cn_lost ? "process_events" : g_sub[s].by_layout ? "layout" : "image",
            (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
}

/* A failed sub-agent: freeze its group, move each process to the launcher's,
 * remove the group */
static void sub_fail(int s) {
    if (s <= 0 || g_sub[s].state == SUB_FAILED) return;
    g_sub[s].state = SUB_FAILED;
    g_sub_froze = true;
    sub_settled_record(s, "failed");
    int to = sub_effective(s);
    char dir[PATH_MAX + SUB_REL_MAX], dst[PATH_MAX + SUB_REL_MAX], f[PATH_MAX + SUB_REL_MAX + 32];
    sub_dir(s, dir, sizeof dir);
    sub_dir(to, dst, sizeof dst);
    snprintf(f, sizeof f, "%s/cgroup.freeze", dir);
    int fz = sub_cg_open(f, O_WRONLY);
    if (fz >= 0) { (void)!write(fz, "1", 1); close(fz); }
    /* wait (briefly) until frozen: then nothing in it can start another */
    snprintf(f, sizeof f, "%s/cgroup.events", dir);
    for (int i = 0; i < 200; i++) {
        char ev[256] = "";
        int e = sub_cg_open(f, O_RDONLY);
        ssize_t r = e >= 0 ? read(e, ev, sizeof ev - 1) : -1;
        if (e >= 0) close(e);
        if (r > 0) { ev[r] = '\0'; if (strstr(ev, "frozen 1")) break; }
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL);
    }
    for (int round = 0; round < 8; round++) {
        snprintf(f, sizeof f, "%s/cgroup.procs", dir);
        FILE *pf = sub_cg_fopen(f);
        if (!pf) break;
        int moved = 0, left = 0;
        long pid;
        while (fscanf(pf, "%ld", &pid) == 1) {
            left++;
            if (sub_move((pid_t)pid, -1, dst) == 0) moved++;
        }
        fclose(pf);
        if (!left || !moved) break;
    }
    snprintf(f, sizeof f, "%s/cgroup.freeze", dir);
    fz = sub_cg_open(f, O_WRONLY);
    if (fz >= 0) { (void)!write(fz, "0", 1); close(fz); }
    if (sub_cg_rmdir(dir) == 0) g_sub[s].cgid = 0;          /* review: a removed group's id never matches */
}

/* Settle a pending sub-agent. With the connector: launched if its launcher
 * launched (the event is queued before the process runs again), else failed.
 * Without: by the image tid runs (the launch's, or not); tid 0 (the
 * launcher gone unseen) leaves it pending. Returns its state. */
static int sub_settle(int s, pid_t tid) {
    if (g_sub[s].state != SUB_PENDING) return g_sub[s].state;
    sub_cn_drain();
    if (g_cn >= 0 && !g_cn_lost) {
        if (g_sub[s].exec_seen) { g_sub[s].state = SUB_LAUNCHED; sub_settled_record(s, "launched"); }
        else sub_fail(s);
        return g_sub[s].state;
    }
    if (!tid) return SUB_PENDING;
    struct stat st;
    bool launched = proc_statf(&st, "%d/exe", (int)tid) == 0 && st.st_dev == g_sub[s].edev && st.st_ino == g_sub[s].eino;
    if (launched && g_sub[s].by_layout) {
        /* v1.32: the launcher's own image: launched only if its layout is
         * new (a process it forked after has the same layout as it) */
        unsigned long long now[SUB_LAYOUT_N];
        launched = sub_layout(tid, now) == 0 && memcmp(now, g_sub[s].layout, sizeof now) != 0;
    }
    if (launched) {
        g_sub[s].state = SUB_LAUNCHED;
        sub_settled_record(s, "launched");
    } else sub_fail(s);
    return g_sub[s].state;
}

/* The launch's outcome, from exec_pend_drop (warden_exec.inc.c): what the
 * launch's exec_result says, which for a sub-agent is how it settled (the
 * image comparison there cannot tell a failed launch of the image the
 * launcher runs from one that happened) */
static const char *sub_pend_end(int s, pid_t tid, const char *result) {
    if (s <= 0 || (size_t)s >= g_nsub) return result;
    if (!strcmp(result, "killed")) { if (g_sub[s].state == SUB_PENDING) sub_fail(s); return result; }
    int st = sub_settle(s, strcmp(result, "gone") ? tid : 0);
    return st == SUB_LAUNCHED ? "launched" : st == SUB_FAILED ? "failed" : result;
}

/* The calling thread's subject, -1 (in no group of the run) or -2 (its
 * group could not be read: the thread has gone) */
static int sub_attribute(pid_t tid) {
    if (!g_sub_on) return 0;
    char buf[PATH_MAX + 64];
    int s = -1;
    if (g_sub_pidfd) {
        uint64_t id = sub_cgid_of(tid);
        if (!id) return -2;                                  /* the thread has gone: unreadable */
        for (size_t i = 0; i < g_nsub; i++)
            if (g_sub[i].cgid == id) { s = (int)i; break; }     /* a failed one's: its launcher's, below */
        if (s < 0) return -1;
        goto found;
    }
    /* review: line by line (a hybrid host's v1 lines come first, and may be long) */
    FILE *cf = proc_fopenf("%d/cgroup", (int)tid);
    if (!cf) return -2;
    char *l = NULL;
    bool got = false;
    while (fgets(buf, sizeof buf, cf))
        if (!strncmp(buf, "0::", 3)) { l = buf + 3; got = true; break; }
    fclose(cf);
    if (!got) return -2;
    l[strcspn(l, "\n")] = '\0';
    size_t bl = strlen(g_cg_self);
    if (strncmp(l, g_cg_self, bl) || (l[bl] && l[bl] != '/')) return -1;
    const char *rel = l + bl;
    for (size_t i = 0; i < g_nsub; i++)
        if (g_sub[i].state != SUB_FREE && !strcmp(g_sub[i].rel, rel)) { s = (int)i; break; }
    if (s < 0) return -1;
found:
    sub_settle(s, tid);                  /* the first call from its group settles the launch */
    return sub_effective(s);
}

/* v1.32: the kernel randomizes a new program's layout (kernel.randomize_va_space
 * 2: the stack, the program, the heap). Without it a new program of the same
 * image could keep the launcher's layout. */
static bool sub_aslr(void) {
    if (getenv("VAREK_WARDEN_TEST_NO_ASLR")) return false;    /* make test-v1281 */
    /* v1.36 step 5: the node's /proc (under the node agent the supervisor is
     * in the container's mount namespace by then) */
    int fd = proc_openf(O_RDONLY, 0, "sys/kernel/randomize_va_space");
    char c = 0;
    if (fd >= 0) { if (read(fd, &c, 1) != 1) c = 0; close(fd); }
    return c == '2';
}

/* v1.36 step 12: the sub-agents a run may hold at once (SUB_MAX; fewer for
 * the tests, VAREK_WARDEN_TEST_SUB_MAX) */
static size_t sub_max(void) {
    static size_t m;
    if (!m) {
        const char *e = getenv("VAREK_WARDEN_TEST_SUB_MAX");
        long v = e ? strtol(e, NULL, 10) : 0;
        m = v > 0 && v < SUB_MAX ? (size_t)v : SUB_MAX;
    }
    return m;
}

/* v1.36 step 12: a connection the proxy has been handed for subject s
 * (delta 1), or reported on (-1): warden_pxdecide.inc.c */
static void sub_handoff(int s, int delta) {
    if (g_sub_on && g_sub && s > 0 && (size_t)s < g_nsub && g_sub[s].state != SUB_FREE) g_sub[s].handoffs += delta;
}

/* subagent_ended: a sub-agent released (once): no process is in its group,
 * no group below it, and nothing the Warden holds names it */
static void sub_ended_record(int s) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"subagent_ended\",\"run\":\"%s\",\"subagent\":\"%s#%u\",\"timestamp_ns\":%lld}\n",
            g_run_id, g_sub[s].name, g_sub[s].n, (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    rec_end(NULL);
}

/* v1.36 step 12: release each sub-agent that has ended, so that its slot is
 * used again. A launched or failed one, with no sub-agent of its own left,
 * no launch waiting on its exec_result, no connection or dial for it, and
 * its group removed: the kernel removes a group only when no process is in
 * it and no group is below it, and nothing moves a process into a
 * sub-agent's group but its launch. Released deepest first: a group below
 * another is removed before it, in a later pass if needed. Never keep, the
 * launcher of the launch being decided (review: its process, killed during
 * the launch, leaves its group empty, and its slot must not be reused under
 * it; its ancestors each hold it, nchild). */
static void sub_reclaim(int keep) {
    px_expire_handoffs(g_proxy_conns + 1);                        /* review: hand-offs the proxy never reported */
    for (int pass = 0; pass < SUB_MAX_DEPTH; pass++) {
        bool any = false;
        for (size_t i = 1; i < g_nsub; i++) {
            struct subject *x = &g_sub[i];
            if ((int)i == keep || (x->state != SUB_LAUNCHED && x->state != SUB_FAILED) || x->nchild ||
                x->handoffs > 0 || exec_pend_names((int)i) || px_names_subject((int)i) ||
                pend_names_subject((int)i))
                continue;
            /* review: removed whatever cgid says (a failed one's already is:
             * ENOENT; a launched one whose id could not be read is not) */
            char dir[PATH_MAX + SUB_REL_MAX];
            sub_dir((int)i, dir, sizeof dir);
            if (sub_cg_rmdir(dir) < 0 && errno != ENOENT) continue;
            x->cgid = 0;
            sub_ended_record((int)i);
            if (x->parent > 0) g_sub[x->parent].nchild--;
            x->state = SUB_FREE;
            x->rel[0] = '\0';
            x->tgid = 0;
            any = true;
        }
        if (!any) return;
    }
}

/* A launch the policy allows by a rule with subagent=name, from a process of
 * subject from: the sub-agent made, its group made and the process moved.
 * The subject, or -1 with the rule that refuses it. */
static int sub_launch(pid_t tid, int from, const char *name, int csubj, bool mcp, dev_t edev, ino_t eino,
                      uint64_t seq, const char **rule) {
    *rule = "subagent_failed";
    if (from < 0 || (size_t)from >= g_nsub) return -1;
    if (g_sub[from].depth >= SUB_MAX_DEPTH) { *rule = "subagent_depth"; return -1; }
    pid_t tgid = task_tgid(tid);
    if (tgid <= 0) return -1;
    /* single-threaded only (see above) */
    char line[128];
    FILE *sf = proc_fopenf("%d/status", (int)tgid);
    int threads = -1;
    while (sf && fgets(line, sizeof line, sf)) if (sscanf(line, "Threads: %d", &threads) == 1) break;
    if (sf) fclose(sf);
    if (threads != 1) { *rule = "subagent_threaded"; return -1; }
    /* without process events a launch of the image the launcher runs is told
     * from a failed one by the layout (v1.32); if it cannot be, refused
     * (v1.28.1 review) */
    bool by_layout = false;
    unsigned long long layout[SUB_LAYOUT_N] = { 0 };
    if (g_cn < 0) {
        struct stat xs;
        if (proc_statf(&xs, "%d/exe", (int)tgid) < 0) { *rule = "subagent_same_image"; return -1; }
        if (xs.st_dev == edev && xs.st_ino == eino) {
            if (!sub_aslr() || sub_layout(tgid, layout) < 0) { *rule = "subagent_same_image"; return -1; }
            by_layout = true;
        }
    }
    /* v1.36 step 5: under the node agent the container's first process
     * stays in the container's group (M1); after the refusals a host makes */
    if (g_cg_container && tgid == g_nr.pid) { *rule = "subagent_first_process"; return -1; }
    /* v1.36 step 12: a slot released, else a new one, up to sub_max() held */
    sub_reclaim(from);
    size_t slot = 1;
    while (slot < g_nsub && g_sub[slot].state != SUB_FREE) slot++;
    if (slot == g_nsub && g_nsub > sub_max()) { *rule = "subagent_limit"; return -1; }
    sub_cn_drain();                      /* events from before this launch are not its */
    size_t c = 0;
    while (c < g_nsub_count && strcmp(g_sub_count[c].name, name)) c++;
    if (c == g_nsub_count) {
        if (c == sizeof g_sub_count / sizeof g_sub_count[0]) return -1;
        snprintf(g_sub_count[c].name, sizeof g_sub_count[c].name, "%s", name);
        g_nsub_count++;
    }
    struct subject *s = &g_sub[slot];
    memset(s, 0, sizeof *s);
    snprintf(s->name, sizeof s->name, "%s", name);
    s->n = g_sub_count[c].n + 1;
    s->parent = from;
    s->depth = g_sub[from].depth + 1;
    s->state = SUB_PENDING;
    s->seq = seq;
    s->edev = edev;
    s->eino = eino;
    s->tgid = tgid;
    s->by_layout = by_layout;
    memcpy(s->layout, layout, sizeof s->layout);
    s->psubj = csubj > 0 ? csubj : g_sub[from].psubj;      /* v1.31 */
    s->mcp = mcp;
    s->confined = csubj > 0;
    char rel[SUB_REL_MAX + 48], obo[sizeof s->obo + 64];
    int rl = snprintf(rel, sizeof rel, "%s/%s-%u", g_sub[from].rel, name, s->n);
    int ol = snprintf(obo, sizeof obo, "%s,\"subagent:%s#%u\"", g_sub[from].obo, name, s->n);
    if (rl < 0 || (size_t)rl >= sizeof s->rel || ol < 0 || (size_t)ol >= sizeof s->obo) {
        s->state = SUB_FREE;             /* v1.36 step 12: the slot stays free */
        s->rel[0] = '\0';
        return -1;
    }
    memcpy(s->rel, rel, (size_t)rl + 1);
    memcpy(s->obo, obo, (size_t)ol + 1);
    char dir[PATH_MAX + SUB_REL_MAX];
    sub_dir((int)slot, dir, sizeof dir);
    /* review: a slot not taken stays free (a failure below leaves it so) */
    if (mkdirat(g_cg_dfd, dir, 0755) < 0) { s->state = SUB_FREE; s->rel[0] = '\0'; return -1; }
    s->cgid = sub_dir_id(dir);
    int pidfd = (int)syscall(__NR_pidfd_open, tgid, 0);
    int ok = pidfd >= 0 ? sub_move(tgid, pidfd, dir) : -1;
    if (pidfd >= 0) close(pidfd);
    if (ok < 0) { sub_cg_rmdir(dir); s->cgid = 0; s->state = SUB_FREE; s->rel[0] = '\0'; return -1; }
    g_sub_count[c].n++;
    g_sub[from].nchild++;
    if (slot == g_nsub) g_nsub++;
    return (int)slot;
}

/* v1.31: the policy subject the calls of runtime subject s are decided as
 * (0, the agent's rules, when no sub-agent is named or s is not one) */
static int sub_policy_subject(int s) {
    return g_sub_on && g_sub && s > 0 && (size_t)s < g_nsub ? g_sub[s].psubj : 0;
}

/* "obo":[...], for a record of subject s */
static void sub_obo(FILE *f, int s) {
    if (s < 0) { fputs("\"obo\":[],", f); return; }      /* refused: in no group of the run */
    fprintf(f, "\"obo\":[%s\"agent\"%s],", g_identity.has_user ? "\"user\"," : "", g_sub_on ? g_sub[s].obo : "");
}

/* A sub-agent's launch record: which one, and its group */
static void sub_launch_fields(struct action *a, int s) {
    size_t el = strlen(a->extra);
    int w = snprintf(a->extra + el, sizeof a->extra - el, "\"subagent\":\"%s#%u\",%s%s\"cgroup\":\"",
                     g_sub[s].name, g_sub[s].n, g_sub[s].mcp ? "\"mcp_server\":true," : "",
                     g_sub[s].confined ? "\"confined\":true," : "");
    if (w < 0 || (size_t)w >= sizeof a->extra - el) return;
    el += (size_t)w;
    /* review: the Warden's own group's path may hold any byte: escaped for JSON */
    char path[PATH_MAX + SUB_REL_MAX];
    snprintf(path, sizeof path, "%s%s", g_cg_self, g_sub[s].rel);
    for (const char *c = path; *c && el + 8 < sizeof a->extra; c++) {
        unsigned char u = (unsigned char)*c;
        if (u == '"' || u == '\\') { a->extra[el++] = '\\'; a->extra[el++] = (char)u; }
        else if (u < 0x20 || u >= 0x7f) el += (size_t)snprintf(a->extra + el, sizeof a->extra - el, "\\u%04x", u);
        else a->extra[el++] = (char)u;
    }
    snprintf(a->extra + el, sizeof a->extra - el, "\",");
}

/* The Warden opens nothing for writing on a control group's filesystem for
 * the agent while sub-agents are named: true when fd is such a file and the
 * open writes */
static bool sub_cgroup_write(int fd, int flags) {
    if ((!g_sub_on && !g_frz_ok) || ((flags & O_ACCMODE) == O_RDONLY && !(flags & O_TRUNC))) return false;
    struct statfs sf;
    return fstatfs(fd, &sf) == 0 && (sf.f_type == CGROUP2_SUPER_MAGIC || sf.f_type == CGROUP_SUPER_MAGIC);
}

/* The run's end: its groups removed, the deepest first (each process has
 * ended: the agent's PID namespace is gone; under the node agent, the
 * container's, as its first process has ended) */
static int frz_set(bool on);
static void sub_finish(void) {
    if ((!g_sub_on || !g_sub) && !g_frz_own) return;
    if (g_frz_ok) (void)frz_set(false);              /* v1.42 step 4: never left frozen */
    for (int round = 0; round < 50; round++) {
        bool left = false;
        for (size_t i = g_sub ? g_nsub : 0; i-- > 1; ) {
            if (g_sub[i].state == SUB_FAILED || g_sub[i].state == SUB_FREE) continue;   /* removed already */
            char dir[PATH_MAX + SUB_REL_MAX];
            sub_dir((int)i, dir, sizeof dir);
            if (sub_cg_rmdir(dir) < 0 && errno != ENOENT) left = true;
        }
        /* v1.36 step 5: the container's own group is the runtime's */
        if (!g_cg_container && rmdir(g_cg_dir) < 0 && errno != ENOENT) left = true;
        if (!left) return;
        struct timespec ts = { 0, 20000000 };
        nanosleep(&ts, NULL);
    }
    fprintf(stderr, "[warden] sub-agents: could not remove the run's control groups under %s\n",
            g_cg_container ? g_cg_self : g_cg_dir);
}

/* ---- v1.42 step 4: scope=run, the run frozen while a call is held ----
 *
 * A policy whose step_up rules hold calls with scope=run needs the run's
 * control group (cgroup v2), so the whole run can be frozen
 * (cgroup.freeze) while such a call is held, and thawed when its hold ends.
 * With sub-agents named the group is theirs (each sub-agent's group is
 * below it, frozen with it); otherwise it is made here, varek-<run> under
 * the Warden's own, as for sub-agents, and the agent enters it before its
 * launch. The Warden and its helpers stay outside it and go on serving.
 *
 * Freezing stops a thread with a signal's wake-up: a call held in the
 * kernel must then wait for a fatal signal only
 * (SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, Linux 5.19 and later), or the
 * freeze would end its wait and the kernel would notify it again. So the
 * run can be frozen only with that (g_waitkill) and the group. Where it
 * cannot (no cgroup v2, a group that cannot be made, a policy letting the
 * agent write the control groups, the agent running as root, an older
 * kernel), nothing stops the run: a call a scope=run rule would hold is
 * refused at once instead, with a proposal (as mode=grant), its record
 * saying why (fail closed). run_start says which. */

static bool g_frozen;                   /* the run's group is frozen now */

static bool frz_wanted(const struct policy *p) {
    for (size_t i = 0; i < p->v.n; i++) {
        const vdp_rule_t *r = &p->v.rules[i];
        if (r->verb == VDP_STEP_UP && r->su_mode == VDP_SU_HOLD && r->su_scope == VDP_SCOPE_RUN) return true;
        if (r->verb == VDP_DEFER && r->su_scope == VDP_SCOPE_RUN) return true;      /* v1.42 step 5 */
    }
    if (p->v.op_line && p->v.op_scope == VDP_SCOPE_RUN && g_hold_req) return true;   /* v1.42 step 5b */
    return p->v.unk_line && p->v.unk_scope == VDP_SCOPE_RUN;
}

/* After sub_setup: the run's group for freezing. Not fatal: where the run
 * cannot be frozen, g_frz_why says why. */
static void frz_setup(const struct policy *p, bool check_only, bool agent_root) {
    if (g_nr.on) return;                                 /* under the node agent nothing is held */
    g_frz_want = frz_wanted(p);
    if (!g_frz_want) return;
    const char *pre = "[warden] note: calls held with scope=run";
    if (getenv("VAREK_WARDEN_TEST_NO_FREEZE")) {         /* make test-v1420: act as if it could not */
        snprintf(g_frz_why, sizeof g_frz_why, "VAREK_WARDEN_TEST_NO_FREEZE is set");
    } else if (!g_waitkill) {
        snprintf(g_frz_why, sizeof g_frz_why, "this kernel cannot keep a held call waiting while the run is frozen "
                 "(Linux 5.19 or later is needed)");
    } else if (g_sub_on) {
        g_frz_ok = true;                                 /* the sub-agents' group, made (or checked) already */
    } else if (agent_root) {
        snprintf(g_frz_why, sizeof g_frz_why, "the agent runs as root (--run-as root) and could leave the run's "
                 "control group");
    } else {
        char mnt[PATH_MAX], root[PATH_MAX], self[PATH_MAX], why[PATH_MAX + 64], wp[PATH_MAX + 128];
        if (sub_find_cgroup2(mnt, sizeof mnt, root, sizeof root, self, sizeof self, why, sizeof why) < 0) {
            snprintf(g_frz_why, sizeof g_frz_why, "no cgroup v2 group for the run: %.150s", why);
            goto out;
        }
        size_t rl = strcmp(root, "/") ? strlen(root) : 0;
        if (rl && (strncmp(self, root, rl) || (self[rl] && self[rl] != '/'))) {
            snprintf(g_frz_why, sizeof g_frz_why, "the Warden's control group is outside the cgroup2 mount");
            goto out;
        }
        const char *under = self + rl;
        if (!strcmp(under, "/")) under = "";
        int a = snprintf(g_cg_dir, sizeof g_cg_dir, "%s%s/varek-%s", mnt, under, check_only ? "RUN" : g_run_id);
        int b = snprintf(g_cg_self, sizeof g_cg_self, "%s/varek-%s", strcmp(self, "/") ? self : "",
                         check_only ? "RUN" : g_run_id);
        if (a < 0 || (size_t)a >= sizeof g_cg_dir - 64 || b < 0 || (size_t)b >= sizeof g_cg_self) {
            snprintf(g_frz_why, sizeof g_frz_why, "the run's control group's path is too long");
            goto out;
        }
        if (sub_writable_path(p, mnt, g_cg_dir, wp, sizeof wp)) {
            snprintf(g_frz_why, sizeof g_frz_why, "the policy lets the agent write %.150s", wp);
            goto out;
        }
        if (check_only) {
            char parent[PATH_MAX];
            snprintf(parent, sizeof parent, "%s%s", mnt, under);
            if (access(parent, W_OK) < 0)
                snprintf(g_frz_why, sizeof g_frz_why, "cannot make groups in %.150s (%s)", parent, strerror(errno));
            else
                fprintf(stderr, "%s: the run's control group goes under %s, frozen while such a call is held\n",
                        pre, parent);
            goto out;
        }
        if (mkdir(g_cg_dir, 0755) < 0) {
            snprintf(g_frz_why, sizeof g_frz_why, "cannot make the run's control group %.120s (%s)", g_cg_dir,
                     strerror(errno));
            goto out;
        }
        char fz[PATH_MAX + 32];
        snprintf(fz, sizeof fz, "%s/cgroup.freeze", g_cg_dir);
        if (access(fz, W_OK) < 0) {
            snprintf(g_frz_why, sizeof g_frz_why, "the kernel's cgroup v2 has no cgroup.freeze (5.2 or later is "
                     "needed)");
            rmdir(g_cg_dir);
            goto out;
        }
        g_frz_own = true;
        g_frz_ok = true;
    }
out:
    if (g_frz_why[0]) {
        if (!g_sub_on) g_cg_dir[0] = '\0';
        fprintf(stderr, "%s cannot freeze the run: %s; such a call is refused at once instead, with a proposal "
                "(as mode=grant)\n", pre, g_frz_why);
    } else if (g_frz_ok && !check_only) {
        fprintf(stderr, "%s freeze the run's control group %s while held\n", pre, g_cg_self);
    }
}

/* Freeze (or thaw) the run's group: 0, or -1 */
static int frz_write(bool on) {
    char f[PATH_MAX + 32];
    snprintf(f, sizeof f, "%s/cgroup.freeze", g_cg_dir);
    int fd = sub_cg_open(f, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t w = write(fd, on ? "1" : "0", 1);
    close(fd);
    return w == 1 ? 0 : -1;
}

static long long g_frz_t0;              /* when frozen (monotonic ms) */
/* Freeze or thaw the run (once each way): 0, or -1 with errno. A thaw that
 * fails still counts the run as thawed for the Warden (it is said, in the
 * record and on stderr): nothing is held any more. */
static int frz_set(bool on) {
    if (!g_frz_ok || on == g_frozen) return 0;
    int rc = frz_write(on);
    if (rc < 0 && on) return -1;
    int e = errno;
    g_frozen = on;
    if (on) g_frz_t0 = mono_ms_sub();
    errno = e;
    return rc;
}
