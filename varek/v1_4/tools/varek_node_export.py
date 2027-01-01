#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""varek_node_export.py — v1.34 step 5 (docs/security/v1.34-kubernetes.md, D8):
a node's evidence as OCSF, for the cluster's collector.

The node agent writes each container's verdict stream to its directory
(--node-streams DIR: DIR/<container>.<supervisor>.jsonl), with the policy the
container ran under beside it (DIR/<container>.<supervisor>.policy); v1.36
(D9): past the chart's streams.rotateBytes the stream goes on in segments
beside it (.jsonl.2, .jsonl.3, ...), which its follower reads in turn. This
follows every stream there, those already present and each new one, and
exports each with tools/varek_ocsf.py --follow under its own policy copy (the
audit runs on each record as it comes, with the node's public key and anchor
if given); the events of all of them go to one output, a JSON object a line
(standard output by default: a DaemonSet's log, which the cluster's log
collector already takes).

A stream whose supervisor has gone without its run_end (a container refused
at its start, or a supervisor killed) is left once it stops growing and its
follower has had GRACE seconds to finish on its own. A stream that ends with
its run_end has its follower in the whole-stream audit, minutes for a day's
(step 9): it is given AUDIT_GRACE seconds, from the audit's start.

Step 8 review: at most --max-followers streams are followed at once, the
others waiting their turn; a stream is taken once its policy copy is beside
it; with --state FILE, the streams done are written there, and not exported
again when the exporter starts again (a pod restarted, its node's streams
still there).

v1.61 (D6): a follower is a fork of this process, which has varek_ocsf.py
loaded, and not an interpreter of its own (some 20 MB each: 64 of them, and
their audits, passed the container's memory limit with 100 pods on a node,
and the exporter was killed and began again). At most --max-audits of them
audit at once, the others waiting, their events already written. One thread
here reads them all, so that each fork is of a process with one thread.

  varek_node_export.py --streams DIR [--output FILE] [--checker VDP_CERT_CHECK]
                       [--pubkey KEY.pub] [--anchor ANCHOR] [--device NODE]
                       [--state FILE] [--max-followers N] [--max-audits N] [--once]

--once exports the streams present and returns when each is done (for a test,
or a node's last pass)."""
import argparse
import fcntl
import gc
import os
import re
import selectors
import signal
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import varek_ocsf  # noqa: E402  loaded once, before the first fork

STREAM = re.compile(r"^(?P<base>[^/]+\.(?P<pid>\d+))\.jsonl$")
QUIET_S = 5.0                     # a stream not growing this long, its supervisor gone: left ...
GRACE_S = 120.0                   # ... after its follower has had this long to end on its own
AUDIT_GRACE_S = 3600.0            # ... or this long, its run_end written: its follower is in the audit


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def last_segment(path):
    """v1.36 (D9): the stream's last segment (the node agent rotates a stream
    at the chart's streams.rotateBytes: NAME.jsonl, NAME.jsonl.2, ...)"""
    n = 1
    while os.path.exists(f"{path}.{n + 1}"):
        n += 1
    return path if n == 1 else f"{path}.{n}"


def ends_with_run_end(path):
    """True when the stream's last record is its run_end (in its last segment)"""
    path = last_segment(path)
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 65536))
            tail = f.read()
    except OSError:
        return False
    lines = tail.rstrip(b"\n").rsplit(b"\n", 1)
    return b'"event":"run_end"' in lines[-1]


WAITS, AUDITS = b"\0waits\n", b"\0audits\n"     # a follower's own lines, no event's: it waits to audit, it audits


class Follower:
    """One stream's varek_ocsf.py --follow, in a fork of this process. Its
    events and its errors come through two pipes, which drain() reads."""

    def __init__(self, argv, slots, max_audits, others):
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        sys.stdout.flush()
        sys.stderr.flush()
        self.rc = None
        self.waits = False                        # its stream read, waiting for its turn to audit
        self.pid = os.fork()
        if self.pid == 0:
            rc = 1
            try:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                for f in others:
                    f.close()
                os.close(out_r)
                os.close(err_r)
                os.dup2(out_w, 1)
                os.dup2(err_w, 2)
                os.close(out_w)
                os.close(err_w)
                sys.stdout = open(1, "w", encoding="utf-8", closefd=False)
                sys.stderr = open(2, "w", encoding="utf-8", errors="backslashreplace", closefd=False)
                audit = varek_ocsf.audit

                def in_turn(args, log):
                    sys.stdout.flush()
                    os.write(1, WAITS)
                    n = take_slot(slots, max_audits)
                    os.write(1, AUDITS)
                    try:
                        return audit(args, log)
                    finally:
                        fcntl.lockf(slots, fcntl.LOCK_UN, 1, n)
                varek_ocsf.audit = in_turn
                rc = varek_ocsf.main(argv)
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
            except BaseException:
                traceback.print_exc()
            finally:
                try:
                    sys.stdout.flush()
                    sys.stderr.flush()
                finally:
                    os._exit(rc)
        os.close(out_w)
        os.close(err_w)
        self.fds = {out_r: b"", err_r: b""}       # what each gave after its last whole line
        self.out_fd = out_r
        self.open = set(self.fds)
        self.err = b""
        for fd in self.fds:
            os.set_blocking(fd, False)

    def drain(self, emit, fd=None):
        """what it has written by now: each event to emit(), the end of its errors kept"""
        for f in ([fd] if fd is not None else list(self.open)):
            while f in self.open:
                try:
                    data = os.read(f, 65536)
                except BlockingIOError:
                    break
                if f != self.out_fd:
                    self.err = (self.err + data)[-65536:]
                else:
                    *lines, self.fds[f] = (self.fds[f] + data).split(b"\n")
                    if not data and self.fds[f]:
                        lines, self.fds[f] = [self.fds[f]], b""
                    for line in lines:
                        if line + b"\n" in (WAITS, AUDITS):
                            self.waits = line + b"\n" == WAITS
                        elif line.strip():
                            emit(line.decode("utf-8", "replace"))
                if not data:
                    self.open.discard(f)
                    return
                if fd is not None:
                    return                        # one read: the others have their turn

    def close(self):
        for f in self.fds:
            os.close(f)
        self.fds, self.open = {}, set()

    def poll(self):
        if self.rc is None:
            pid, st = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.rc = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -os.WTERMSIG(st)
        return self.rc

    def terminate(self):
        if self.rc is None:
            os.kill(self.pid, signal.SIGTERM)

    def wait(self):
        if self.rc is None:
            st = os.waitpid(self.pid, 0)[1]
            self.rc = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -os.WTERMSIG(st)
        return self.rc


def take_slot(fd, n):
    """one of n turns to audit: a lock on a byte of fd, the kernel's to
    release should its holder be killed"""
    while True:
        for i in range(n):
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, i)
                return i
            except OSError:
                continue
        time.sleep(0.2)


class Exporter:
    def __init__(self, args):
        self.args = args
        self.sel = selectors.DefaultSelector()
        self.slots = os.memfd_create("varek-audits")
        self.out = open(args.output, "a", encoding="utf-8") if args.output else sys.stdout
        self.seen = set()            # taken: following, waiting, or done
        self.waiting = []            # names, in the order seen
        self.running = {}            # path -> (its Follower, its supervisor's pid)
        self.gone_at = {}            # path -> when its supervisor was found gone, the stream quiet
        self.failed = 0
        self.state = None
        if args.state:
            self.load_state()

    def load_state(self):
        """the streams done before, those still in the directory kept"""
        try:
            done = [l.strip() for l in open(self.args.state, encoding="utf-8") if l.strip()]
        except FileNotFoundError:
            done = []
        try:
            present = set(os.listdir(self.args.streams))
        except OSError:
            present = set()
        keep = [n for n in done if n in present]
        self.seen.update(keep)
        tmp = self.args.state + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(n + "\n" for n in keep)
        os.replace(tmp, self.args.state)
        self.state = open(self.args.state, "a", encoding="utf-8")

    def done(self, path):
        if self.state:
            self.state.write(os.path.basename(path) + "\n")
            self.state.flush()

    def emit(self, line):
        self.out.write(line if line.endswith("\n") else line + "\n")
        self.out.flush()

    def start(self, name):
        a = self.args
        m = STREAM.match(name)
        path = os.path.join(a.streams, name)
        policy = os.path.join(a.streams, m.group("base") + ".policy")
        argv = ["--follow", path, "--policy", policy]
        for flag, val in (("--checker", a.checker), ("--pubkey", a.pubkey), ("--anchor", a.anchor),
                          ("--device", a.device)):
            if val:
                argv += [flag, val]
        f = Follower(argv, self.slots, a.max_audits, [x[0] for x in self.running.values()])
        for fd in f.fds:
            self.sel.register(fd, selectors.EVENT_READ, f)
        self.running[path] = (f, int(m.group("pid")))

    def pump(self, seconds):
        """what the followers write, for so long"""
        until = time.monotonic() + seconds
        while True:
            left = until - time.monotonic()
            if left <= 0:
                return
            for key, _ in self.sel.select(left):
                key.data.drain(self.emit, key.fd)
                if key.fd not in key.data.open:
                    self.sel.unregister(key.fd)

    def leave(self, path):
        """a follower that has ended: what it wrote last, then its place free"""
        f = self.running.pop(path)[0]
        for fd in f.open:
            self.sel.unregister(fd)
        f.drain(self.emit)
        f.close()
        self.gone_at.pop(path, None)
        return f

    def scan(self):
        try:
            names = sorted(os.listdir(self.args.streams))
        except OSError as e:
            print(f"varek_node_export: {self.args.streams}: {e}", file=sys.stderr)
            return
        present = set(names)
        for name in names:
            m = STREAM.match(name)
            # review (T3): taken once its policy is beside it (the node
            # agent copies it there as the stream starts)
            if m and name not in self.seen and m.group("base") + ".policy" in present:
                self.seen.add(name)
                self.waiting.append(name)
        while self.waiting and len(self.running) < self.args.max_followers:
            self.start(self.waiting.pop(0))

    def scan_waiting(self):
        while self.waiting and len(self.running) < self.args.max_followers:
            self.start(self.waiting.pop(0))

    def reap(self):
        now = time.time()
        for path, (p, pid) in list(self.running.items()):
            if p.poll() is not None:
                self.leave(path)
                if p.rc != 0:
                    self.failed += 1
                    err = p.err.decode("utf-8", "replace").strip()
                    print(f"varek_node_export: {os.path.basename(path)}: "
                          f"{err.splitlines()[-1] if err else f'failed ({p.rc})'}", file=sys.stderr)
                self.done(path)
                continue
            try:
                quiet = now - os.stat(last_segment(path)).st_mtime
            except OSError:
                quiet = QUIET_S
            if alive(pid) or quiet < QUIET_S or p.waits:        # (v1.61: its turn to audit not come)
                self.gone_at.pop(path, None)
                continue
            # review (T2): its follower may be in its last audit (run_end
            # read): it is given time to end on its own first
            since = self.gone_at.setdefault(path, now)
            # step 9: a day's stream takes minutes to audit, past GRACE_S
            ended = ends_with_run_end(path)
            grace = self.args.audit_grace if ended else self.args.grace
            if now - since >= grace:
                p.terminate()                # no run_end will come, or its audit has not ended
                p.wait()
                self.leave(path)
                self.done(path)
                why = f"its audit did not end in {grace:g} s" if ended else "its supervisor ended without run_end"
                print(f"varek_node_export: {os.path.basename(path)}: {why}; left (not verified)", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--streams", required=True, help="the node agent's --node-streams directory")
    ap.add_argument("--output", "-o", help="where the events go (default: standard output)")
    ap.add_argument("--checker", help="tools/vdp_cert_check (for the audit)")
    ap.add_argument("--pubkey", help="the node's public key (the streams are signed)")
    ap.add_argument("--anchor", help="the node's anchor")
    ap.add_argument("--device", help="the node's name in each event's device")
    ap.add_argument("--state", help="the streams done are written here, and not exported again")
    ap.add_argument("--max-followers", type=int, default=256, help="streams followed at once (the others wait)")
    ap.add_argument("--max-audits", type=int, default=4, help="ended streams audited at once (the others wait)")
    ap.add_argument("--grace", type=float, default=GRACE_S, help=argparse.SUPPRESS)
    ap.add_argument("--audit-grace", type=float, default=AUDIT_GRACE_S, help=argparse.SUPPRESS)
    ap.add_argument("--once", action="store_true", help="the streams present only, then return")
    args = ap.parse_args(argv)
    if args.max_followers < 1:
        ap.error("--max-followers takes 1 or more")
    if args.max_audits < 1:
        ap.error("--max-audits takes 1 or more")
    gc.collect()
    gc.freeze()                      # what is loaded stays shared with each fork: the collector leaves it alone
    ex = Exporter(args)
    ex.scan()
    while True:
        ex.reap()
        if args.once:
            ex.scan_waiting()
            if not ex.running and not ex.waiting:
                break
        ex.pump(1)
        if not args.once:
            ex.scan()
    return 1 if ex.failed else 0


if __name__ == "__main__":
    sys.exit(main())
