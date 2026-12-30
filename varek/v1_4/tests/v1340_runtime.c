// SPDX-License-Identifier: MIT
//
// v1340_runtime.c — test-v1340's stand-in for a runtime that ends as soon
// as it has sent the node agent a container's listener, as runc create does
// under containerd and crun under CRI-O: its shim, a subreaper, has it
// reaped, and the container's process is then the shim's child. As root:
//
//   v1340_runtime SOCKET ID zombie|reaped|reaped-call|forged|private-call
//
// Run as the shim: stops the node agent (SIGSTOP to the socket's listener;
// until v1.61 a connection that sent nothing held it); forks the
// runtime, which forks the container's process (no-new-privileges, a filter
// with a listener, then waiting), sends the node agent its state (pid, id
// ID, bundle /nonexistent) with the listener, and ends; waits for the
// runtime's end, leaving it a zombie (zombie) or reaping it (the others);
// then lets the node agent go on, so it reads the runtime's connection with
// the runtime ended. reaped-call: the container's process, once it has sent
// its listener, makes a call its filter notifies (getppid), as a container's
// init does ahead of its command (v1.36 step 12: what ties it to its
// listener when the runtime was reaped). private-call: likewise, the
// runtime in a mount namespace of its own (as runc 1.2 and later creates a
// container), alive while the node agent reads it, then ending. forged: the
// state names another
// process (the shim's child, under a filter of its own), sent with the
// listener of a container's process that makes that call: what a root
// process that reaches the socket could send, naming another pod's process.
// v1.36.3 (D1, D2): VAREK_RT_BUNDLE, if set, is the bundle the state names
// (else /nonexistent), and VAREK_RT_CGROUP, if set, a cgroup (below
// /sys/fs/cgroup) the process the state names is put in before the state
// is sent, as a runtime puts a container's: the node agent confirms the
// container by both. A cgroup named for another id than ID is what an
// impersonation looks like.
// Prints the pid the state names, waits 3 s for the node agent, prints
// "alive yes|no" (whether that process is still running), and ends it. 0,
// or 1 (said why) if it could not.
#define _GNU_SOURCE
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int dial(const char *path) {
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || strlen(path) >= sizeof a.sun_path) return -1;
    memcpy(a.sun_path, path, strlen(path) + 1);
    return connect(s, (struct sockaddr *)&a, sizeof a) == 0 ? s : -1;
}

static int send_fd(int s, const void *b, size_t n, int fd) {
    char cb[CMSG_SPACE(sizeof(int))];
    struct iovec iov = { (void *)b, n };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    return sendmsg(s, &m, 0) == (ssize_t)n ? 0 : -1;
}

static int recv_fd(int s) {
    char b, cb[CMSG_SPACE(sizeof(int))];
    struct iovec iov = { &b, 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb };
    if (recvmsg(s, &m, 0) != 1) return -1;
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    int fd;
    if (!h || h->cmsg_type != SCM_RIGHTS) return -1;
    memcpy(&fd, CMSG_DATA(h), sizeof fd);
    return fd;
}

// the container's process: a filter whose listener is told of getppid, the
// listener to the runtime, then (call) a getppid, then waiting to be ended
static void container(int sp, bool call) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = { sizeof f / sizeof f[0], f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) _exit(1);
    int l = (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &p);
    if (l < 0 || send_fd(sp, "l", 1, l) < 0) _exit(1);
    close(l);
    if (call) (void)syscall(__NR_getppid);
    for (;;) pause();
}

// forged's other process: under a filter of its own (its listener kept by
// no one), waiting to be ended
static void other(void) {
    struct sock_filter f[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
    struct sock_fprog p = { 1, f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 || syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) < 0)
        _exit(1);
    for (;;) pause();
}

// The node agent, stopped: it goes on when released (at any exit too)
static pid_t held;
static void release(void) {
    if (held > 0) kill(held, SIGCONT);
    held = 0;
}

static bool hold_agent(const char *path) {
    int s = dial(path);
    struct ucred u = { 0 };
    socklen_t n = sizeof u;
    // the peer of a connecting socket is the process that listens
    if (s < 0 || getsockopt(s, SOL_SOCKET, SO_PEERCRED, &u, &n) < 0 || u.pid <= 1) return false;
    close(s);
    if (kill(u.pid, SIGSTOP) < 0) return false;
    held = u.pid;
    atexit(release);
    char f[64], b[512];
    snprintf(f, sizeof f, "/proc/%d/stat", (int)held);
    for (int i = 0; i < 1000; i++, usleep(5000)) {
        FILE *p = fopen(f, "r");
        size_t k = p ? fread(b, 1, sizeof b - 1, p) : 0;
        if (p) fclose(p);
        b[k] = 0;
        char *e = strrchr(b, ')');
        if (e && e[1] && e[2] == 'T') return true;
    }
    return false;
}

int main(int argc, char **argv) {
    if (argc != 4 || (strcmp(argv[3], "zombie") && strcmp(argv[3], "reaped") && strcmp(argv[3], "reaped-call") &&
                      strcmp(argv[3], "forged") && strcmp(argv[3], "private-call"))) {
        fprintf(stderr, "usage: v1340_runtime SOCKET ID zombie|reaped|reaped-call|forged|private-call\n");
        return 2;
    }
    bool zombie = strcmp(argv[3], "zombie") == 0, forged = strcmp(argv[3], "forged") == 0;
    bool private = strcmp(argv[3], "private-call") == 0;
    bool call = forged || private || strcmp(argv[3], "reaped-call") == 0;
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0) { perror("v1340_runtime: subreaper"); return 1; }
    pid_t o = 0;   // forged: the process the state names
    if (forged && (o = fork()) == 0) other();
    if (o < 0) return 1;
    if (!hold_agent(argv[1])) { perror("v1340_runtime: the node agent, by its socket"); return 1; }
    int pp[2];
    if (pipe(pp) < 0) return 1;
    pid_t rt = fork();
    if (rt < 0) return 1;
    if (rt == 0) {   // the runtime
        close(pp[0]);
        if (private && unshare(CLONE_NEWNS) < 0) _exit(1);
        int sp[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) < 0) _exit(1);
        pid_t c = fork();
        if (c < 0) _exit(1);
        // the pipe's end not held by the container: a runtime that ends
        // early is then seen to (its parent's read ends), not waited on
        if (c == 0) { close(sp[0]); close(pp[1]); container(sp[1], call); }
        close(sp[1]);
        int l = recv_fd(sp[0]);
        const char *cgp = getenv("VAREK_RT_CGROUP"), *bundle = getenv("VAREK_RT_BUNDLE");
        if (cgp && *cgp) {   // the named process put in its cgroup, as a runtime does
            char d[512], f[600];
            snprintf(d, sizeof d, "/sys/fs/cgroup/%s", cgp);
            snprintf(f, sizeof f, "%s/cgroup.procs", d);
            FILE *cf = fopen(f, "w");
            if (!cf || fprintf(cf, "%d\n", (int)(o ? o : c)) < 0 || fclose(cf) != 0) {
                fprintf(stderr, "v1340_runtime: cannot put %d in %s\n", (int)(o ? o : c), d);
                kill(c, SIGKILL);
                _exit(1);
            }
        }
        int s = dial(argv[1]);
        char st[1024];
        int n = snprintf(st, sizeof st,
                         "{\"ociVersion\":\"1.2.1\",\"fds\":[\"seccompFd\"],\"pid\":%d,\"metadata\":\"\",\"state\":"
                         "{\"ociVersion\":\"1.2.1\",\"id\":\"%s\",\"status\":\"creating\",\"pid\":%d,"
                         "\"bundle\":\"%s\"}}", (int)(o ? o : c), argv[2], (int)(o ? o : c),
                         bundle && *bundle ? bundle : "/nonexistent");
        if (l < 0 || s < 0 || n <= 0 || (size_t)n >= sizeof st || send_fd(s, st, (size_t)n, l) < 0) _exit(1);
        pid_t named = o ? o : c;
        (void)!write(pp[1], &named, sizeof named);
        (void)!write(pp[1], &c, sizeof c);
        if (private) sleep(2);   // read by the node agent while it runs
        _exit(0);   // the connection closed with it, as runc create ends
    }
    close(pp[1]);
    pid_t c = 0, named = 0;
    siginfo_t si = { 0 };
    // its end waited for; a zombie left as one (WNOWAIT), else reaped
    // (private-call: the node agent let go first, the runtime running)
    bool sent = read(pp[0], &named, sizeof named) == (ssize_t)sizeof named && read(pp[0], &c, sizeof c) == (ssize_t)sizeof c;
    if (sent && private) release();
    if (!sent || waitid(P_PID, (id_t)rt, &si, WEXITED | (zombie ? WNOWAIT : 0)) < 0 || si.si_code != CLD_EXITED ||
        si.si_status) {
        fprintf(stderr, "v1340_runtime: the runtime did not send the listener\n");
        return 1;
    }
    printf("%d\n", (int)named);
    fflush(stdout);
    release();                    // the node agent goes on, to the runtime's connection
    sleep(3);
    // still running (not ended, nor a zombie): not ended by the node agent
    siginfo_t ws = { 0 };
    bool alive = waitid(P_PID, (id_t)named, &ws, WEXITED | WNOHANG | WNOWAIT) == 0 && ws.si_pid == 0;
    printf("alive %s\n", alive ? "yes" : "no");
    fflush(stdout);
    kill(c, SIGKILL);
    if (o) kill(o, SIGKILL);
    while (waitpid(-1, NULL, 0) > 0) {}
    return 0;
}
