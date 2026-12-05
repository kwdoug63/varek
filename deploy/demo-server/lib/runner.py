# SPDX-License-Identifier: MIT
"""The hosted demo's runner: the one part that runs as root.

`varek demo` needs root (the Warden supervises the agent with seccomp-BPF
and seccomp user-notify, in private mount and network namespaces). The web
service doesn't run as root; it asks this runner, over a Unix socket only
its group may use, for one of two things, each a JSON object on one line:

  {"op": "start", "scenario": "secops", "run": "<32 hex>"}
      starts `varek demo <scenario> --out <the run's folder>` (secops with
      --you-approve: the visitor answers the held call), if no other run is
      going (max_concurrent), today's cap isn't reached, the kill switch is
      off and the disk has room
  {"op": "decide", "run": "<32 hex>", "decision": "approve" | "deny"}
      answers that run's held call with `varek approve` or `varek deny`,
      the run and proposal IDs read from the run's own output, never from
      the request, and a fixed reason

Nothing a visitor typed reaches a command line: the scenario is one of three
names, the run ID is 32 hex characters, the decision one of two words.

Each run's folder, runs/<run>/:
  console.txt       what `varek demo` printed (the web service streams it)
  state.json        {"state": "running" | "done", "scenario", "started", "ended", "rc", "result", "decision"}
  evidence.tar.gz   the run's evidence without its private key: the log, the
                    policy, the public key, the anchor, the three tampered
                    copies, SHA256SUMS and README.txt
  out/              `varek demo`'s own folder (root only); the private key,
                    `warden`, is deleted as soon as the run ends
Folders older than keep_hours are deleted.
"""
import grp
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socketserver
import subprocess
import sys
import tarfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import demo_common  # noqa: E402

RUN_ID = re.compile(r"^[0-9a-f]{32}$")
HELD = re.compile(r"varek approve ([0-9a-f]{32}) ([0-9a-f]{16})")
REASON = {"approve": "approved by a visitor to the hosted demo",
          "deny": "denied by a visitor to the hosted demo"}
README = """VAREK demo: the evidence of run {vrun} ({scenario}), from the hosted demo, {when} UTC.

An illustrative scenario: synthetic data, a scripted agent, no AI model.
The private signing key was deleted when the run ended; it is not here.

  verdicts.log            the signed, hash-chained log of every decision
  policy.txt              the policy the Warden ran with (its SHA-256 is in the log's signed run_start)
  warden.pub              the run's public key
  anchor                  the anchor the audit checks the log against
  policy_loosened.txt     tampering: the policy changed to allow what it refused
  refusal_deleted.log     tampering: a refusal removed from the log
  refusal_rewritten.log   tampering: a refusal rewritten as allowed
  SHA256SUMS              checksums of the files above

To audit it yourself, from a checkout of https://github.com/kwdoug63/varek
after `make -C varek/v1_4 all`, in this folder:

  python3 VAREK/varek/v1_4/tools/varek_audit.py --checker VAREK/varek/v1_4/tools/vdp_cert_check \\
      --policy policy.txt --pubkey warden.pub --anchor anchor verdicts.log

(VAREK: where you checked it out.) Expect `varek_audit: PASS`. With
--policy policy_loosened.txt, or refusal_deleted.log or refusal_rewritten.log
in place of verdicts.log, the audit fails.
"""
PUBLIC = ("verdicts.log", "policy.txt", "warden.pub", "anchor",
          "policy_loosened.txt", "refusal_deleted.log", "refusal_rewritten.log")


def log(msg):
    print("varek-demo-runner: " + msg, flush=True)


class Runner:
    def __init__(self, cfg):
        self.cfg = cfg
        self.runs = os.path.join(cfg["state_dir"], "runs")
        self.mu = threading.Lock()
        self.active = {}            # run -> Popen
        self.decided = set()
        try:
            self.gid = grp.getgrnam("varek-demo").gr_gid
        except KeyError:
            self.gid = -1           # tests: the caller's own group
        os.makedirs(self.runs, mode=0o750, exist_ok=True)
        self._own(self.runs, 0o750)

    def _own(self, path, mode):
        os.chmod(path, mode)
        if self.gid >= 0 and os.geteuid() == 0:
            os.chown(path, 0, self.gid)

    def _write_state(self, run, **kw):
        d = os.path.join(self.runs, run)
        p = os.path.join(d, "state.json")
        try:
            with open(p, encoding="utf-8") as fh:
                st = json.load(fh)
        except (OSError, ValueError):
            st = {}
        st.update(kw)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(st, fh)
        self._own(tmp, 0o640)
        os.replace(tmp, p)

    def _today(self):
        p = os.path.join(self.cfg["state_dir"], "daily.json")
        day = time.strftime("%Y-%m-%d", time.gmtime())
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            d = {}
        return p, day, d if d.get("day") == day else {"day": day, "runs": 0}

    # ---------------------------------------------------------- start --
    def start(self, scenario, run):
        if scenario not in demo_common.SCENARIOS or not isinstance(run, str) or not RUN_ID.match(run):
            return {"ok": False, "error": "bad"}
        if os.path.exists(self.cfg["off_file"]):
            return {"ok": False, "error": "off"}
        if shutil.disk_usage(self.runs).free < self.cfg["min_free_mb"] * 1024 * 1024:
            return {"ok": False, "error": "disk"}
        with self.mu:
            for r, p in list(self.active.items()):
                if p.poll() is not None:
                    self.active.pop(r, None)
            if len(self.active) >= self.cfg["max_concurrent"]:
                return {"ok": False, "error": "busy"}
            dpath, day, daily = self._today()
            if daily["runs"] >= self.cfg["daily_cap"]:
                return {"ok": False, "error": "cap"}
            d = os.path.join(self.runs, run)
            try:
                os.mkdir(d)
            except FileExistsError:
                return {"ok": False, "error": "bad"}
            self._own(d, 0o750)
            out = os.path.join(d, "out")
            os.mkdir(out, 0o700)
            console = os.path.join(d, "console.txt")
            fh = open(console, "w", encoding="utf-8")
            self._own(console, 0o640)
            argv = list(self.cfg["varek"]) + ["demo", scenario, "--out", out]
            if scenario == "secops":
                argv.append("--you-approve")
            self._write_state(run, state="running", scenario=scenario, started=int(time.time()))
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, cwd="/",
                                 env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                      "LANG": "C.UTF-8", "NO_COLOR": "1"},
                                 start_new_session=True)
            fh.close()
            self.active[run] = p
            daily["runs"] += 1
            with open(dpath, "w", encoding="utf-8") as f:
                json.dump(daily, f)
        log("run %s started: %s (today: %d)" % (run, scenario, daily["runs"]))
        threading.Thread(target=self._watch, args=(run, p), daemon=True).start()
        return {"ok": True}

    def _watch(self, run, p):
        try:
            rc = p.wait(timeout=self.cfg["run_timeout_s"])
        except subprocess.TimeoutExpired:
            log("run %s took too long; stopping it" % run)
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            rc = p.wait()
        d = os.path.join(self.runs, run)
        try:
            text = open(os.path.join(d, "console.txt"), encoding="utf-8", errors="replace").read()
        except OSError:
            text = ""
        result = "PASS" if "DEMO RESULT: PASS" in text else "UNEXPECTED"
        archive = False
        try:
            archive = self._evidence(run)
        except Exception as e:          # the run's result stands; its archive is what's missing
            log("run %s: no evidence archive: %s" % (run, e))
        self._write_state(run, state="done", ended=int(time.time()), rc=rc, result=result, archive=archive)
        with self.mu:
            self.active.pop(run, None)
        log("run %s ended: rc %d, %s" % (run, rc, result))

    def _evidence(self, run):
        """delete the private key, then pack the public files"""
        d = os.path.join(self.runs, run)
        out = os.path.join(d, "out")
        for root, _dirs, files in os.walk(out):
            for f in files:
                if f == "warden":                       # the run's private signing key
                    os.remove(os.path.join(root, f))
        later = None
        for root, dirs, _files in os.walk(out):
            if "later" in dirs:
                later = os.path.join(root, "later")
                break
        if not later:
            return False
        recs = []
        try:
            for ln in open(os.path.join(later, "verdicts.log"), encoding="utf-8", errors="replace"):
                if ln.startswith("{") and '"run_start"' in ln:
                    recs.append(json.loads(ln))
                    break
        except (OSError, ValueError):
            pass
        vrun = recs[0].get("run", "?") if recs else "?"
        with open(os.path.join(d, "state.json"), encoding="utf-8") as fh:
            scenario = json.load(fh).get("scenario", "?")
        files = {}
        for f in PUBLIC:
            p = os.path.join(later, f)
            if os.path.isfile(p):
                files[f] = open(p, "rb").read()
        sums = "".join("%s  %s\n" % (hashlib.sha256(b).hexdigest(), f) for f, b in files.items())
        files["SHA256SUMS"] = sums.encode()
        files["README.txt"] = README.format(vrun=vrun, scenario=scenario,
                                            when=time.strftime("%Y-%m-%d %H:%M", time.gmtime())).encode()
        top = "varek-demo-%s" % vrun
        tmp = os.path.join(d, "evidence.tar.gz.tmp")
        with tarfile.open(tmp, "w:gz") as tar:
            for f, b in files.items():
                ti = tarfile.TarInfo("%s/%s" % (top, f))
                ti.size, ti.mode, ti.mtime = len(b), 0o644, int(time.time())
                tar.addfile(ti, io.BytesIO(b))
        self._own(tmp, 0o640)
        os.replace(tmp, os.path.join(d, "evidence.tar.gz"))
        return True

    # --------------------------------------------------------- decide --
    def decide(self, run, decision):
        if decision not in REASON or not isinstance(run, str) or not RUN_ID.match(run):
            return {"ok": False, "error": "bad"}
        with self.mu:
            p = self.active.get(run)
            if p is None or p.poll() is not None:
                return {"ok": False, "error": "not running"}
            if run in self.decided:
                return {"ok": False, "error": "decided"}
            try:
                text = open(os.path.join(self.runs, run, "console.txt"), encoding="utf-8", errors="replace").read()
            except OSError:
                text = ""
            m = HELD.search(text)
            if not m:
                return {"ok": False, "error": "not held"}
            self.decided.add(run)
        argv = list(self.cfg["varek"]) + [decision, m.group(1), m.group(2), "--reason", REASON[decision]]
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=30, cwd="/",
                           env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                "LANG": "C.UTF-8", "NO_COLOR": "1"})
        if r.returncode != 0:
            with self.mu:
                self.decided.discard(run)
            log("run %s: %s failed (rc %d): %s" % (run, decision, r.returncode, r.stdout.strip()[-300:]))
            return {"ok": False, "error": "failed"}
        self._write_state(run, decision=decision)
        log("run %s: %s" % (run, decision))
        return {"ok": True}

    # -------------------------------------------------------- cleanup --
    def cleanup(self):
        cut = time.time() - self.cfg["keep_hours"] * 3600
        for name in os.listdir(self.runs):
            d = os.path.join(self.runs, name)
            if not RUN_ID.match(name) or name in self.active:
                continue
            try:
                if os.stat(d).st_mtime < cut:
                    shutil.rmtree(d)
                    log("run %s deleted (older than %d h)" % (name, self.cfg["keep_hours"]))
            except OSError:
                pass


# `varek demo` runs each scenario in a private mount namespace with tmpfs over
# these, so a run's evidence folder under one of them would vanish from it
HIDDEN = ("/var/lib", "/var/log", "/var/spool")


def serve(cfg):
    state = os.path.realpath(cfg["state_dir"])
    for h in HIDDEN:
        if state == h or state.startswith(h + "/"):
            raise SystemExit("varek-demo-runner: state_dir %s is under %s, which `varek demo` hides from its "
                             "runs; use /srv/varek-demo" % (cfg["state_dir"], h))
    runner = Runner(cfg)
    sock = cfg["socket"]
    os.makedirs(os.path.dirname(sock), exist_ok=True)
    if os.path.exists(sock):
        os.remove(sock)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                line = self.rfile.readline(4096)
                req = json.loads(line or b"{}")
                if not isinstance(req, dict):
                    raise ValueError
                op = req.get("op")
                if op == "start":
                    res = runner.start(req.get("scenario"), req.get("run"))
                elif op == "decide":
                    res = runner.decide(req.get("run"), req.get("decision"))
                elif op == "ping":
                    res = {"ok": True}
                else:
                    res = {"ok": False, "error": "bad"}
            except (ValueError, UnicodeDecodeError):
                res = {"ok": False, "error": "bad"}
            self.wfile.write((json.dumps(res) + "\n").encode())

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    srv = Server(sock, Handler)
    os.chmod(sock, 0o660)
    if runner.gid >= 0 and os.geteuid() == 0:
        os.chown(sock, 0, runner.gid)
        os.chown(os.path.dirname(sock), 0, runner.gid)      # systemd's RuntimeDirectory is root's: let the group in
        os.chmod(os.path.dirname(sock), 0o750)

    def sweep():
        while True:
            runner.cleanup()
            time.sleep(600)
    threading.Thread(target=sweep, daemon=True).start()
    log("listening on %s" % sock)
    return srv, runner


def main():
    cfg = demo_common.load_config()
    srv, _ = serve(cfg)
    signal.signal(signal.SIGTERM, lambda *_: (srv.server_close(), sys.exit(0)))
    srv.serve_forever()


if __name__ == "__main__":
    main()
