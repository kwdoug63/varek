#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1340_pod.py — v1.34 step 7 (docs/security/v1.34-kubernetes.md): a
stand-in for the Warden that runs the agent as a pod's container under the
node agent, for the sweep (tests/v1340_sweep.sh). Given as a suite's WARDEN,

    v1340_pod.py POLICY [--sign-key K] [--anchor A] [--checkpoint-every N]
                 [--run-as USER] -- PROGRAM [ARG...]

starts a node agent with that policy (the real Warden, --node-agent, the
policy in a namespace's directory as the plugin's -sync writes it, the
launcher) and runs PROGRAM in a container runc starts, adjusted as VAREK's
NRI plugin adjusts a pod's (k8s/cmd/varek-nri): the Warden's filter in OCI's
form with the node agent's listener, the launcher first in its command and
bound at /varek/init, the policy's name and SHA-256 in its annotations, its
writable mounts noexec. The container's root is an overlay of the host's
root file system, read-only, as a pod's image is an overlay; /tmp is the
host's, writable and noexec, as a pod's volume (a program the suite made
there is put in the image, at /varek-sweep/NAME, and run from there; v1.36
step 5: each other program the policy names by its file there, a
sub-agent's or a confined MCP server's, is copied off the volume and bound
read-only at its own path, as a pod's read-only volume holds one). It runs as USER (default
65534, as the Warden runs an agent), with no capability and no new
privileges, in PID, IPC and mount namespaces of its own and the host's
network (where the suites' servers are; a pod's own network is
tests/test_v1340.sh section 7's).

Its standard output and error are the container's (its standard input
/dev/null, as a pod's container has); the node agent's own
lines and then the container's stream follow on standard error, where the
Warden writes them, and it exits with the container's status. Every other
use of the Warden (other options, no program) runs the real Warden, and
each invocation is logged as carried or passed through, with why, to
$VAREK_SWEEP_LOG.

v1.36 step 4 (docs/security/v1.36-kubernetes-parity.md, D1 and D2): a
policy that names credentials, as a cluster carries it: each given to the
stand-in's namespace (sweep) from the source the policy names, in the
VarekCredential list beside the policy (POLICY_DIR/.credentials, as the
plugin's -sync writes it); the container's environment holding each one's
placeholder (VAREK_CRED_<NAME>), as the plugin sets it; and the node agent
given --node-credentials / (the suites' file stores are where they put them)
and the suite's own --secrets-conf, --secrets-as and --secrets-bin.

v1.36 step 6 (D5): the on-behalf-of chain, as a cluster carries it. The
user's token (--on-behalf-of FILE) is put where the kubelet keeps a pod's
varek-obo Secret volume (a directory of the stand-in's given as
--node-kubelet: pods/<uid>/volumes/kubernetes.io~secret/varek-obo/token, a
link into ..data, root's, 0400), and the container annotated
varek.dev/on-behalf-of, as the NRI plugin copies it from the pod; the
agent's SVID (--agent-svid FILE) is given by a stand-in varek-svid
(--node-spire-socket, --node-svid-helper) that copies it, as the node's
SPIRE agent would give the container's. A file the Warden refuses as a file
(a link, not regular, not root's, readable by others) is passed through:
the kubelet's copy is never so; and so is --on-behalf-of-expiry record (the
node agent revokes, its default) and an SVID under a policy that trusts no
SPIFFE trust domain (the node agent asks SPIRE for none).

v1.36 step 7 (D6, D7): --dry-run and --trust-bundle FILE, as a pod's
VarekPolicy says them (dryRun, trustBundle): the container annotated
varek.dev/dry-run, its filter the dry run's (--oci-filter --dry-run) and no
mount made noexec, as the plugin does; the bundle a key of a stand-in
ConfigMap's volume (KEY -> ..data/KEY), given to the node agent as
--node-trust-bundles, and the container annotated varek.dev/trust-bundle. A
bundle that is not a file is passed through (a ConfigMap's key always is
one). A flow policy is not carried here: it checks a plan, and the stand-in
gives no pod a plan (test_v1340.sh sections 9 and 13, and the kind run,
carry them).

A start that hangs: a suite gives most a limit (timeout 60) and then kills
the stand-in. While one runs, its watchdog writes what its processes are
doing to $VAREK_SWEEP_STALLS/SUITE.CALL every 10 s, keeping the last two
snapshots (snapshot(), below). They stay only if the call is killed.

Environment (set by tests/v1340_sweep.sh): VAREK_SWEEP_DIR (its own
directory: hostroot, a bind of / with no submounts; ovl, a tmpfs),
VAREK_SWEEP_WARDEN, VAREK_SWEEP_LAUNCHER, VAREK_SWEEP_RUNC, VAREK_SWEEP_LOG,
VAREK_SWEEP_SUITE, VAREK_SWEEP_STALLS (a directory any user may write in; or
none)."""
import base64
import contextlib
import hashlib
import json
import os
import pwd
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time

ENV = os.environ
D = ENV.get("VAREK_SWEEP_DIR", "")
BUNDLES = os.path.join(D, "bundles")
# the containers' cgroups: not named varek-*, which test_v1281 reads as the
# Warden's own run groups left behind at the cgroup root
CGROUP = "/sys/fs/cgroup/v1340-sweep-" + os.path.basename(D).rsplit(".", 1)[-1] if D else ""
WARDEN = ENV.get("VAREK_SWEEP_WARDEN", "")
LAUNCHER = ENV.get("VAREK_SWEEP_LAUNCHER", "")
RUNC = ENV.get("VAREK_SWEEP_RUNC", "runc")
LOG = ENV.get("VAREK_SWEEP_LOG", "")
SUITE = ENV.get("VAREK_SWEEP_SUITE", "-")
EVERY = 10          # s between two snapshots of a call that still runs

CARRIED = {"--sign-key", "--anchor", "--checkpoint-every",      # the node agent's own (D8)
           "--secrets-conf", "--secrets-as", "--secrets-bin"}   # v1.36 step 4: warden-secrets', as on a host
FORMS = {"--check-startup", "--check-credentials", "--oci-filter", "--node-agent"}


def log(kind, why, argv):
    if LOG:
        try:
            with open(LOG, "a") as f:
                f.write(json.dumps({"suite": SUITE, "kind": kind, "why": why, "argv": argv}) + "\n")
        except OSError:
            pass                    # a suite's own limit (RLIMIT_FSIZE) on the Warden


def passthrough(why, argv):
    log("passed", why, argv)
    # Python ignores these; the Warden is to get them as the suite gives them
    for sig in (signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(sig, signal.SIG_DFL)
    os.execv(WARDEN, [WARDEN] + argv)


def parse(argv):
    """(policy, options for the node agent, run-as, program argv, the chain's
    files, the VarekPolicy's: dry run and trust bundle) or why not carried"""
    if "--" not in argv:
        return "no program (" + " ".join(a for a in argv if a.startswith("--")) + ")"
    i = argv.index("--")
    head, prog = argv[:i], argv[i + 1:]
    if not prog or not head:
        return "no program or no policy"
    policy, opts, run_as, j, ident, vp = head[0], [], None, 1, {}, {}
    while j < len(head):
        o = head[j]
        if o in FORMS:
            return "the form " + o
        if o == "--dry-run":                    # v1.36 step 7 (D6): the VarekPolicy's dryRun
            vp["dry"] = True
            j += 1
            continue
        if o in CARRIED and j + 1 < len(head):
            opts += [o, head[j + 1]]
        elif o == "--run-as" and j + 1 < len(head):
            run_as = head[j + 1]
        elif o in ("--on-behalf-of", "--agent-svid") and j + 1 < len(head):    # v1.36 step 6
            ident[o] = head[j + 1]
        elif o == "--on-behalf-of-expiry" and j + 1 < len(head) and head[j + 1] == "revoke":
            pass                    # the node agent's own, and only, way
        elif o == "--trust-bundle" and j + 1 < len(head):    # v1.36 step 7 (D7): its trustBundle
            vp["trust"] = head[j + 1]
        else:
            return "the option " + o + " (not the node agent's)"
        j += 2
    return policy, opts, run_as, prog, ident, vp


def private_file(path):
    """v1.36 step 6: whether the Warden takes the file as the user's token
    or the agent's SVID (regular, root's, readable by no one else), as the
    kubelet's copy and SPIRE's answer always are"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077


def user_of(spec):
    """--run-as's user as uid and gid (the Warden's forms: a name, uid, uid:gid)"""
    if spec is None:
        return 65534, 65534
    if spec == "root":
        return 0, 0
    u, colon, g = spec.partition(":")
    if colon and (not g or g == "0"):
        raise ValueError(spec)          # the Warden refuses an empty group, and group root
    if u.isdigit():
        if g and not g.isdigit():
            raise ValueError(spec)
        return int(u), int(g) if g else int(u)
    p = pwd.getpwnam(u)
    return p.pw_uid, p.pw_gid


def groups_of(spec, gid):
    """a user named by --run-as: its supplementary groups, as the Warden
    gives them, and a pod's runtime from the image's /etc/group; a uid (or
    uid:gid) has none, as under the Warden"""
    if spec is None or spec == "root" or spec.split(":")[0].isdigit():
        return []
    try:
        return [g for g in os.getgrouplist(spec, gid) if g != gid]
    except (KeyError, OSError):
        return []


def snapshot(into, top, inv, cg, argv, secs):
    """what a call's processes are doing, into a new directory INTO: its own
    (TOP's descendants, its supervisors', its container's), each thread with
    the system call it is in and the kernel function it sleeps in; its
    cgroup's state; the node agent's log and the streams so far. It only
    reads. No process's environment is written: a suite's holds its stand-in
    credentials."""
    def rd(p, d=""):
        try:
            with open(p, "rb") as f:
                return f.read(1 << 20).decode(errors="replace").strip()
        except OSError as e:
            return d or "(%s)" % e.strerror
    kids, streams = {}, os.path.join(inv, "streams")
    for p in filter(str.isdigit, os.listdir("/proc")):
        st = rd("/proc/%s/stat" % p, "-").rpartition(")")[2].split()
        if len(st) > 1:
            kids.setdefault(st[1], []).append(p)
    names = sorted(os.listdir(streams)) if os.path.isdir(streams) else []
    want = [str(top)] + [x.rsplit(".", 2)[1] for x in names if x.endswith(".jsonl")]
    groups = [d for d, _, _ in os.walk(cg)]
    for d in groups:
        want += rd(os.path.join(d, "cgroup.procs"), "-").split()
    seen = []
    while want:
        p = want.pop(0)
        if p.isdigit() and p not in seen and p != str(os.getpid()) and os.path.exists("/proc/" + p):
            seen.append(p)
            want = kids.get(p, []) + want
    os.makedirs(into)
    with open(os.path.join(into, "state.txt"), "w") as f:
        f.write("%s, %d s after its start: %s\n" % (SUITE, secs, " ".join(argv)))
        for d in groups:
            f.write("cgroup %s: %s; freeze %s\n" % (d, rd(d + "/cgroup.events").replace("\n", ", "), rd(d + "/cgroup.freeze")))
        for p in seen:
            f.write("\npid %s: %s\n" % (p, rd("/proc/%s/cmdline" % p).replace("\0", " ")[:400]))
            try:
                tids = sorted(os.listdir("/proc/%s/task" % p), key=int)
            except OSError:
                tids = []
            for t in tids:
                d = "/proc/%s/task/%s/" % (p, t)
                st = rd(d + "stat", "-").rpartition(")")[2].split()
                f.write("  thread %s (%s) state %s, parent %s, wchan %s, syscall %s\n" % (
                    t, rd(d + "comm"), *(st[:2] if len(st) > 1 else "??"), rd(d + "wchan"), rd(d + "syscall")))
                f.write("".join("    %s\n" % x for x in rd(d + "stack").splitlines()))
            fds = []
            try:
                for n in sorted(os.listdir("/proc/%s/fd" % p), key=int):
                    fds.append("%s=%s" % (n, os.readlink("/proc/%s/fd/%s" % (p, n))))
            except OSError:
                pass
            f.write("  files: %s\n" % " ".join(fds)[:4000])
    for src, name in [(os.path.join(inv, "agent.log"), "agent.log")] + [(os.path.join(streams, x), x) for x in names]:
        try:
            shutil.copyfile(src, os.path.join(into, name))
        except OSError:
            pass


def watch(fd, end, stall, *what):
    """the watchdog's wait for finish() (a byte on FD: True) or for the
    stand-in to be killed (the pipe's end: False), a snapshot each EVERY s
    until then. Kept if the call was signalled, or killed."""
    t0, kept, signalled = time.time(), [], False
    while True:
        if stall and not signalled and not select.select([fd], [], [], EVERY)[0]:
            into = os.path.join(stall, "%gs" % round(time.time() - t0, 1))
            try:
                snapshot(into, *what, time.time() - t0)
                kept.append(into)
                if len(kept) > 2:
                    shutil.rmtree(kept.pop(0), ignore_errors=True)
            except Exception as e:           # evidence only: the call goes on
                shutil.rmtree(into, ignore_errors=True)
                with contextlib.suppress(OSError):
                    with open(os.path.join(stall, "no-snapshot.txt"), "a") as f:
                        f.write("%s\n" % e)
            continue
        b = os.read(fd, 1)
        if b == b"s":                        # a signal: what follows is the call's end, not the hang
            signalled = True
            continue
        if stall and b == end and not signalled:
            shutil.rmtree(stall, ignore_errors=True)
        return b == end


def main():
    argv = sys.argv[1:]
    if not (D and WARDEN and LAUNCHER):
        sys.exit("v1340_pod.py: VAREK_SWEEP_DIR, VAREK_SWEEP_WARDEN and VAREK_SWEEP_LAUNCHER are needed")
    got = parse(argv)
    if isinstance(got, str):
        passthrough(got, argv)
    try:
        initial = open("/proc/self/uid_map").read().split() == ["0", "0", "4294967295"]
    except OSError:
        initial = False
    if os.geteuid() != 0 or not initial:
        # no node agent or runtime runs so: the Warden's own answer is the answer
        passthrough("not the node's root (a node agent runs as it)", argv)
    policy, opts, run_as, prog, ident, vp = got
    if "trust" in vp and not os.path.isfile(vp["trust"]):
        passthrough("a trust bundle that is not a file (a ConfigMap's key always is one)", argv)
    for o, f in ident.items():
        if not private_file(f):
            passthrough("the file of %s the Warden refuses as a file (the kubelet's copy, and SPIRE's answer, "
                        "are root's and private)" % o, argv)
    if "--agent-svid" in ident and os.path.isfile(policy) and \
            not re.search(rb"(?m)^[ \t]*trust[ \t]+spiffe[ \t]", open(policy, "rb").read()):
        passthrough("--agent-svid under a policy that trusts no SPIFFE trust domain (the node agent asks SPIRE for none)", argv)
    try:
        uid, gid = user_of(run_as)
    except (KeyError, ValueError):
        passthrough("a --run-as the Warden refuses", argv)
    if not os.path.isfile(policy):
        passthrough("the policy is not a file", argv)
    prog0 = prog[0]
    if not prog0.startswith("/"):
        # the plugin refuses a relative command; the Warden looks it up in
        # PATH: name it as the Warden would run it
        found = shutil.which(prog0)
        if not found:
            passthrough("the program is not found", argv)
        prog = [os.path.abspath(found)] + prog[1:]
    log("carried", "", argv)
    # the agent's umask is the caller's (the container's, below); this
    # stand-in's own files are made as the node's would be
    umask = os.umask(0o022)

    # zero-padded: the node agent takes a pod uid of 8 to 64 hex digits and
    # '-' (node_uid_ok), and an unpadded one (pid 56999, then 2 ms) was 7
    n = "%06d-%05d" % (os.getpid() % 1000000, int(time.time() * 1000) % 100000)
    inv = os.path.join(D, "inv", n)
    pol_dir = os.path.join(inv, "pol")
    os.makedirs(os.path.join(pol_dir, "sweep"), mode=0o755)
    os.chmod(inv, 0o755)
    os.chmod(pol_dir, 0o755)
    os.chmod(os.path.join(pol_dir, "sweep"), 0o755)
    text = open(policy, "rb").read()
    pf = os.path.join(pol_dir, "sweep", "p.policy")
    with open(pf, "wb") as f:
        f.write(text)
    os.chmod(pf, 0o644)
    sha = hashlib.sha256(text).hexdigest()
    sock_dir = os.path.join(inv, "s")
    os.mkdir(sock_dir, 0o700)
    sock = os.path.join(sock_dir, "node.sock")
    streams = os.path.join(inv, "streams")
    os.mkdir(streams, 0o700)
    state = os.path.join(inv, "state")
    os.mkdir(state, 0o700)
    # v1.36.3 (D1, D2): the container as a runtime makes one, which the node
    # agent confirms: its bundle named by its id under the runtime's
    # directory (BUNDLES, the node agent's --node-bundle-root), root's and
    # mode 700, and its process in a cgroup of its own, its pod's below
    cid = "sweep-" + n
    os.makedirs(BUNDLES, mode=0o755, exist_ok=True)
    bundle = os.path.join(BUNDLES, cid)
    os.mkdir(bundle, 0o700)
    pod_cg = os.path.join(CGROUP, "pod" + n)

    # v1.36 step 4 (D2): each credential the policy names given to this
    # namespace, from its source, as a cluster administrator's VarekCredential
    creds = re.findall(rb"(?m)^[ \t]*credential[ \t]+([a-z][a-z0-9_]*)[ \t]+from[ \t]+(\S+)", text)
    lp = os.path.join(pol_dir, ".credentials")
    with open(lp, "w") as f:
        f.write("# the sweep's VarekCredential list (tests/v1340_pod.py)\n")
        for name, src in creds:
            f.write("%s\tsweep\t%s\t%s\n" % (name.decode(), src.decode(errors="replace"), name.decode()))
    os.chmod(lp, 0o644)

    # the plugin's filter: the Warden's, from the policy's bytes
    fl = subprocess.run([WARDEN, pf, "--oci-filter", "--credential-list", lp, "--pod-namespace", "sweep"] +
                        (["--dry-run"] if vp.get("dry") else []), capture_output=True)
    if fl.returncode != 0:
        # the plugin refuses the container, which is not created
        # (the Warden's reason, naming the policy as the suite gave it, and its status)
        why = fl.stderr.decode(errors="replace").replace(pf, policy)
        sys.stderr.write(why)
        sys.stderr.write("v1340_pod: the plugin refuses the container: the Warden writes no filter for this policy\n")
        # the sweep's comparison reads it here (the suite keeps the stand-in's
        # standard error to itself): the evidence of a reason listed whole
        log("refused", why.strip()[-2000:] or "no filter", sys.argv[1:])
        shutil.rmtree(inv, ignore_errors=True)
        sys.exit(fl.returncode)
    filt = json.loads(fl.stdout)
    # v1.36 step 4 (D1): a placeholder for each credential, as the plugin makes one
    cred_env = ["VAREK_CRED_%s=varek_ph_%s_%s" % (c.upper(), c, base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="))
                for c in filt.pop("varekCredentials", [])]

    # v1.36 step 6 (D5): the user's token where the kubelet keeps the pod's
    # varek-obo volume (KEY -> ..data/KEY, ..data -> ..<time>/), and a
    # stand-in varek-svid giving the agent's SVID
    if "--on-behalf-of" in ident:
        kube = os.path.join(inv, "kubelet")
        vol = os.path.join(kube, "pods", n, "volumes", "kubernetes.io~secret", "varek-obo")
        ts = os.path.join(vol, "..2026_10_28_10_00_00.1")
        os.makedirs(ts, mode=0o755)
        for d in (kube, os.path.join(kube, "pods"), os.path.join(kube, "pods", n), os.path.join(kube, "pods", n, "volumes"),
                  os.path.dirname(vol), vol, ts):
            os.chmod(d, 0o755)
        shutil.copyfile(ident["--on-behalf-of"], os.path.join(ts, "token"))
        os.chmod(os.path.join(ts, "token"), 0o400)
        os.symlink("..2026_10_28_10_00_00.1", os.path.join(vol, "..data"))
        os.symlink("..data/token", os.path.join(vol, "token"))
        opts += ["--node-kubelet", kube]
    if "--agent-svid" in ident:
        helper = os.path.join(inv, "varek-svid")
        with open(helper, "w") as f:
            f.write('#!/bin/sh\n# the stand-in varek-svid (tests/v1340_pod.py): the SVID the suite gave\n'
                    'while [ $# -gt 0 ]; do case "$1" in -out) out="$2" ;; esac; shift 2; done\n'
                    'umask 077; exec cp "$0.pem" "$out"\n')
        os.chmod(helper, 0o755)
        shutil.copyfile(ident["--agent-svid"], helper + ".pem")
        os.chmod(helper + ".pem", 0o600)
        opts += ["--node-spire-socket", os.path.join(inv, "spire.sock"), "--node-svid-helper", helper]

    # v1.36 step 7 (D7): the trust bundle, a key of a ConfigMap's projected
    # volume as the kubelet lays it out
    tkey = ""
    if "trust" in vp:
        tkey = re.sub(r"[^-._a-zA-Z0-9]", "_", os.path.basename(vp["trust"])).strip(".") or "bundle.pem"
        tb = os.path.join(inv, "trust")
        ts = os.path.join(tb, "..2026_10_28_10_00_00.1")
        os.makedirs(ts, mode=0o755)
        os.chmod(tb, 0o755)
        shutil.copyfile(vp["trust"], os.path.join(ts, tkey))
        os.chmod(os.path.join(ts, tkey), 0o444)
        os.symlink("..2026_10_28_10_00_00.1", os.path.join(tb, "..data"))
        os.symlink("..data/" + tkey, os.path.join(tb, tkey))
        opts += ["--node-trust-bundles", tb]

    agent_log = open(os.path.join(inv, "agent.log"), "w+")
    # v1.36 step 6: no standard input of the suite's (a node agent has none)
    agent = subprocess.Popen([WARDEN, pol_dir, "--node-agent", sock, "--node-streams", streams,
                              "--node-launcher", LAUNCHER, "--node-credentials", "/",
                              "--node-bundle-root", BUNDLES] + opts,
                             stdin=subprocess.DEVNULL, stdout=agent_log, stderr=agent_log)
    for _ in range(100):
        if os.path.exists(sock) or agent.poll() is not None:
            break
        time.sleep(0.05)

    # the root: an overlay of the host's root, the launcher's mount point in it
    up, wk, root = (os.path.join(D, "ovl", n, x) for x in ("up", "wk", "root"))
    for x in (up, wk, root):
        os.makedirs(x)
    os.makedirs(os.path.join(up, "varek"))
    open(os.path.join(up, "varek", "init"), "w").close()
    # the pod's /etc/resolv.conf, a file, as the kubelet gives each container:
    # the host's, read through its links (where it is a link into /run, as on
    # Ubuntu with systemd-resolved, the bind of / does not carry /run's mount,
    # and the node agent would find no nameserver for the policy's hosts)
    os.makedirs(os.path.join(up, "etc"))
    try:
        shutil.copyfile("/etc/resolv.conf", os.path.join(up, "etc", "resolv.conf"))
        os.chmod(os.path.join(up, "etc", "resolv.conf"), 0o644)
    except OSError as e:
        log("resolv.conf", "the host's /etc/resolv.conf does not read (%s): the container keeps the image's" % e, argv)
    # a program the suite made under /tmp, which is the container's writable
    # volume (noexec, D4), is put in the image, as a pod's program is
    if prog[0].startswith("/tmp/") and os.path.isfile(prog[0]):
        os.makedirs(os.path.join(up, "varek-sweep"), exist_ok=True)
        img = os.path.join("/varek-sweep", os.path.basename(prog[0]))
        shutil.copy2(prog[0], up + img)
        log("moved", "the program from /tmp into the image, at " + img, argv)
        prog = [img] + prog[1:]
    mounted = subprocess.run(["mount", "-t", "overlay", "overlay", "-o",
                              "lowerdir=%s/hostroot,upperdir=%s,workdir=%s" % (D, up, wk), root]).returncode == 0

    subprocess.run([RUNC, "spec"], cwd=bundle, check=True)
    cfg_path = os.path.join(bundle, "config.json")
    c = json.load(open(cfg_path))
    cwd = os.getcwd()
    env = ["%s=%s" % kv for kv in ENV.items() if not kv[0].startswith("VAREK_SWEEP_") and not kv[0].startswith("VAREK_CRED_")]
    env += cred_env
    c["process"].update(terminal=False, args=["/varek/init", "--"] + prog, env=env,
                        user={"uid": uid, "gid": gid, "umask": umask,
                              "additionalGids": groups_of(run_as, gid)}, noNewPrivileges=True, cwd=cwd)
    c["process"]["capabilities"] = {k: [] for k in ("bounding", "effective", "permitted", "inheritable", "ambient")}
    c["root"] = {"path": root, "readonly": True}
    c["hostname"] = os.uname().nodename
    # the host's network, where the suites' servers are: the decisions are
    # compared on one network (a pod's own is test_v1340.sh section 7's)
    c["linux"]["namespaces"] = [x for x in c["linux"]["namespaces"] if x["type"] != "network"]
    meta = "sweep/%s/%s" % (SUITE, n)
    c["linux"]["seccomp"] = dict(filt, listenerPath=sock, listenerMetadata=meta)
    c["linux"]["cgroupsPath"] = "/%s/pod%s/%s" % (os.path.basename(CGROUP), n, cid)   # the cgroupfs driver's form
    for m in c["mounts"]:
        # as the plugin makes a pod's writable mounts (kernel file systems apart)
        opts_m = m.setdefault("options", [])
        # (v1.36 step 7, D6: none in a dry run, which holds no launch)
        if m["type"] not in ("proc", "sysfs", "cgroup", "cgroup2", "mqueue", "devpts") and \
                "ro" not in opts_m and "noexec" not in opts_m and not vp.get("dry"):
            opts_m.append("noexec")
    c["mounts"].append({"destination": "/varek/init", "type": "bind", "source": LAUNCHER,
                        "options": ["bind", "ro", "nosuid", "nodev"]})
    c["mounts"].append({"destination": "/tmp", "type": "bind", "source": "/tmp",
                        "options": ["rbind", "rw", "nosuid", "nodev", "rnosuid", "rnodev"] +
                                   ([] if vp.get("dry") else ["noexec", "rnoexec"])})
    # v1.36 step 5: each other program the policy names by its file under
    # /tmp (an exact `allow exec` rule, a sub-agent's or a confined MCP
    # server's), bound read-only at its own path, as a pod's read-only volume
    # holds a program: it can run, and its launch is decided by the name the
    # suite gave it (the node agent still refuses one under a directory the
    # policy may write: D4)
    named = set()
    for m in re.finditer(rb"(?m)^[ \t]*(?:allow[ \t]+exec|mcp[ \t]+server[ \t]+\S+[ \t]+exec)[ \t]+(/tmp/\S+)", text):
        p = m.group(1).decode(errors="replace")
        if os.path.isfile(p) and not os.path.islink(p) and not any(ch in p for ch in "*?[") and p != prog0:
            named.add(p)
    # a copy, off the volume: a bind of the volume's own file would show what
    # the writable /tmp can change, which the node agent refuses (D4)
    bound = os.path.join(D, "ovl", n, "bound")
    for k, p in enumerate(sorted(named)):
        os.makedirs(bound, exist_ok=True)
        cp = os.path.join(bound, "%d-%s" % (k, os.path.basename(p)))
        shutil.copy2(p, cp)
        c["mounts"].append({"destination": p, "type": "bind", "source": cp, "options": ["bind", "ro", "nosuid", "nodev"]})
    if named:
        log("bound", "%d program(s) the policy names under /tmp, bound read-only at their paths" % len(named), argv)
    c["annotations"] = {"varek.dev/policy": "p", "varek.dev/policy-sha256": sha,
                        "varek.dev/pod-namespace": "sweep", "varek.dev/pod-name": SUITE.replace("_", "-")[:63] or "sweep",
                        "varek.dev/pod-uid": n, "varek.dev/container": "agent"}
    if "--on-behalf-of" in ident:
        c["annotations"]["varek.dev/on-behalf-of"] = "sweep-token"
    if vp.get("dry"):                           # v1.36 step 7, as the plugin adds them
        c["annotations"]["varek.dev/dry-run"] = "true"
    if tkey:
        c["annotations"]["varek.dev/trust-bundle"] = tkey
    json.dump(c, open(cfg_path, "w"))

    proc = None
    got = []

    def stop(signum, _frame):
        # the Warden signalled ends its agent (the container); the main
        # thread, waiting on runc, then finishes (waiting here too would
        # deadlock on the wait's lock)
        got.append(signum)
        os.write(watch_w, b"s")
        subprocess.run([RUNC, "--root", state, "kill", cid, "KILL"], capture_output=True)
        if proc is None:
            finish(128 + signum)

    # the node agent's and the supervisor's lines name the policy as the
    # suite gave it, not by its copies (the stream keeps them)
    def named(t):
        t = re.sub(re.escape(streams) + r"/[^\s:\"]+\.policy", lambda _m: policy, t)
        return t.replace(pf, policy)

    # the node agent's lines and each stream reach standard error as they are
    # written, as the Warden's do (a suite reads them during the run): the
    # records as they are (chained), the text lines named
    sent = {}
    drain_lock = threading.Lock()    # the tail thread's and finish's: a line copied once

    def drain():
        with drain_lock:
            drain_locked()

    def drain_locked():
        files = [("agent", agent_log.name)] + [(p, os.path.join(streams, p)) for p in sorted(os.listdir(streams))
                                               if p.endswith(".jsonl")] if os.path.isdir(streams) else []
        for key, path in files:
            try:
                with open(path, "rb") as f:
                    f.seek(sent.get(key, 0))
                    data = f.read()
            except OSError:
                continue
            cut = data.rfind(b"\n") + 1            # whole lines only
            if not cut:
                continue
            sent[key] = sent.get(key, 0) + cut
            for line in data[:cut].decode(errors="replace").splitlines(keepends=True):
                sys.stderr.write(line if line.startswith("{") else named(line))
        sys.stderr.flush()

    stop_tail = threading.Event()

    def tail():
        while not stop_tail.wait(0.05):
            drain()

    tailer = threading.Thread(target=tail, daemon=True)

    def finish(rc):
        subprocess.run([RUNC, "--root", state, "delete", "-f", cid], capture_output=True)
        # the stream is whole once its supervisor has ended: after run_end it
        # may still wait on the anchor's reader (up to 10 s) and say so
        deadline = time.time() + 15
        while time.time() < deadline:
            sups = [p.rsplit(".", 2)[1] for p in os.listdir(streams) if p.endswith(".jsonl")]
            if sups and not any(os.path.exists("/proc/" + x) for x in sups if x.isdigit()):
                break
            if not sups and agent.poll() is not None:
                break
            time.sleep(0.05)
        agent.send_signal(signal.SIGTERM)
        try:
            agent.wait(5)
        except subprocess.TimeoutExpired:
            agent.kill()
        stop_tail.set()
        if tailer.is_alive():
            tailer.join(5)
        drain()
        # v1.36 step 5: the evidence of a difference the node agent makes by
        # its own rule (the sweep's known list reads it): a sub-agent the
        # container's first process launched itself, which stays in the
        # container's group (M1)
        for p in os.listdir(streams) if os.path.isdir(streams) else []:
            try:
                if p.endswith(".jsonl") and b'"rule":"subagent_first_process"' in open(os.path.join(streams, p), "rb").read():
                    log("first_process", "the container's first process launched a sub-agent itself (subagent_first_process)", argv)
                    break
            except OSError:
                pass
        if mounted:
            subprocess.run(["umount", "-l", root])
        shutil.rmtree(os.path.join(D, "ovl", n), ignore_errors=True)
        # the stream's policy copy stays (run_start's policy_path, which an
        # audit after the run reads); the rest goes
        if not ENV.get("VAREK_SWEEP_KEEP"):
            for x in ("state", "pol", "s"):
                shutil.rmtree(os.path.join(inv, x), ignore_errors=True)
            shutil.rmtree(bundle, ignore_errors=True)
        try:
            os.rmdir(pod_cg)                 # runc removed the container's own
        except OSError:
            pass
        os.write(watch_w, b"k")              # the watchdog stands down: an end of our own
        os._exit(rc)

    # the stand-in killed (SIGKILL, which it cannot catch) is the Warden
    # killed: a watchdog then kills the container's supervisor (its pid is in
    # the stream's name, CONTAINER.PID.jsonl); the node agent, seeing it end,
    # ends the container (test_v1340.sh section 5), and is then stopped.
    # Step 8 review (S5): only then: after an end of the stand-in's own
    # (finish), the supervisors have ended and their pids may be another's
    watch_r, watch_w = os.pipe()
    top, stall = os.getpid(), ENV.get("VAREK_SWEEP_STALLS") and os.path.join(ENV["VAREK_SWEEP_STALLS"], "%s.%s" % (SUITE, n))
    if os.fork() == 0:
        os.setsid()
        os.close(watch_w)
        # finish() said so, or not: the stand-in was killed
        if watch(watch_r, b"k", stall, top, inv, os.path.join(CGROUP, "pod" + n), sys.argv[1:]):
            os._exit(0)
        for p in os.listdir(streams) if os.path.isdir(streams) else []:
            if p.endswith(".jsonl"):
                try:
                    os.kill(int(p.rsplit(".", 2)[1]), signal.SIGKILL)
                except (ValueError, OSError):
                    pass
        for _ in range(100):
            st = subprocess.run([RUNC, "--root", state, "state", cid], capture_output=True, text=True)
            if st.returncode != 0 or '"status": "stopped"' in st.stdout:
                break
            time.sleep(0.05)
        try:
            os.kill(agent.pid, signal.SIGKILL)
        except OSError:
            pass
        os._exit(0)
    os.close(watch_r)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if not mounted or agent.poll() is not None:
        sys.stderr.write("v1340_pod: %s\n" % ("the overlay root did not mount" if not mounted else "the node agent did not start"))
        finish(125)
    tailer.start()
    # v1.36 step 6: standard input /dev/null, as a pod's container has (stdin:
    # false): runc given the suite's reads it away when the node agent
    # refuses the container at its start, and a suite's `while read` loop
    # then ends at its first case
    proc = subprocess.Popen([RUNC, "--root", state, "run", "-b", bundle, cid], stdin=subprocess.DEVNULL)
    rc = proc.wait()
    finish(128 + got[0] if got else rc if rc >= 0 else 128 - rc)


if __name__ == "__main__":
    main()
