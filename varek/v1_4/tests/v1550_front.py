#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1550_front.py — test_v1550.sh sections 5 to 7: `varek hooks serve`, the
front Claude Enterprise's hooks are sent to, and `varek hooks check`
(docs/security/v1.55-claude-enterprise.md, step 2), driven by the stand-in
sender (tests/v1550_sender.py) over HTTP on loopback.

  5. the front (D1, D7): signatures, the time, retries, the deadline, prompts
     and files, sizes, framing, its log, its refusals at the start
  6. `varek hooks check` (D8), against the front and with a wrong secret
  7. a dry run (D10), and `varek policy suggest` drafting its rules

    v1550_front.py WARDEN WORKDIR      (as root; prints PASS / FAIL / SKIP lines)
"""
import base64
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
sys.path.insert(0, os.path.join(HERE, "tests"))
import varek_hooks  # noqa: E402
from v1550_sender import Sender, call  # noqa: E402

VAREK = [sys.executable, os.path.join(HERE, "tools", "varek")]
ENV = dict(os.environ, NO_COLOR="1", VAREK_CONFIG="/nonexistent")
T = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
P = "https://platform.hooks.invalid/"
os.makedirs(OUT, exist_ok=True)
SD = tempfile.mkdtemp(prefix="v1550f.")
os.chmod(SD, 0o711)

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {why}"[:600] if why else ""))


def skip(label):
    print(f"  SKIP   {label}")


def secret(name, key=None, mode=0o600, text=None):
    path = os.path.join(OUT, name)
    if os.path.lexists(path):
        os.unlink(path)
    key = key if key is not None else os.urandom(32)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w") as fh:
        fh.write(text if text is not None else "whsec_" + base64.b64encode(key).decode() + "\n")
    os.chmod(path, mode)
    return path, key


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def pol(name, body):
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(f"require warden 1.55\nhook claude tenant={T}\n" + body)
    return path


class Front:
    """`varek hooks serve`, started through the varek command"""

    def __init__(self, name, *args, sock=None):
        self.name = name
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}/hook"
        self.log = os.path.join(OUT, name + ".front.jsonl")
        self.err = os.path.join(OUT, name + ".front.err")
        self.sock = sock or os.path.join(SD, name + ".sock")
        self.streams = os.path.join(OUT, name + ".streams")
        shutil.rmtree(self.streams, ignore_errors=True)       # nothing of an earlier run in WORKDIR
        os.makedirs(self.streams)
        for x in (self.log, self.err):
            if os.path.exists(x):
                os.unlink(x)
        self.cmd = VAREK + ["hooks", "serve", "--warden-socket", self.sock, "--listen", f"127.0.0.1:{self.port}",
                            "--path", "/hook", "--log", self.log, *args]
        self.p = subprocess.Popen(self.cmd, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=open(self.err, "w"))
        self.up = False
        for _ in range(300):
            if self.p.poll() is not None:
                break
            if any(e.get("event") == "listening" for e in self.events()):
                self.up = True
                break
            time.sleep(0.05)

    def events(self):
        try:
            with open(self.log) as f:
                return [json.loads(x) for x in f if x.startswith("{")]
        except OSError:
            return []

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(15)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        return self.p.returncode

    def stream(self):
        rs = []
        for fn in sorted(os.listdir(self.streams)):
            with open(os.path.join(self.streams, fn)) as f:
                rs += [json.loads(x) for x in f if x.startswith("{")]
        return rs

    def frames(self, rid=None):
        return [r for r in self.stream() if r.get("event") == "hook_frame" and (rid is None or r.get("request_id") == rid)]


def refused_with(r, words):
    out = (r.stdout or "") + (r.stderr or "")
    return r.returncode != 0 and all(w in out for w in words), out


def raw_http(port, data, timeout=15):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            out += c
        return out
    finally:
        s.close()


WS = call("c1", "web_search", {"query": "weather"})
RD = call("c2", "Read", {"path": "/etc/hosts"})
POLICY = pol("front", f"allow mcp {P} tools/call web_search\n")
SEC, KEY = secret("cur.secret")
PREV, PKEY = secret("prev.secret")

# ======================================================================
print("== 5. the front ==")
f = Front("f", "--secret", SEC, "--previous-secret", PREV, "--policy", POLICY, "--streams",
          os.path.join(OUT, "f.streams"), "--warden", WARDEN, "--deadline-ms", "9000")
check("`varek hooks serve --policy` starts, and its Warden with it", f.up, open(f.err).read())
if not f.up:
    print(f"v1550_front: {n} checks, FAILED")
    sys.exit(1)
s = Sender(f.url, KEY, T, timeout=20)

# signatures
st, ans, _ = s.frame([WS], msg_id="msg_ok")
check("signed, a call the policy allows: 200 allow, decided by the Warden", st == 200 and ans == {"action": "allow"}
      and f.frames("msg_ok"), f"{st} {ans}")
st, ans, _ = s.frame([RD], msg_id="msg_no")
run = next((r["run"] for r in f.stream() if r.get("event") == "run_start"), "?")
check("... a call it does not: 200 deny, with the Warden's reason and reference",
      st == 200 and ans.get("action") == "deny" and ans.get("reference_id", "").startswith(f"varek:{run}:"), f"{st} {ans}")
mid, ts = "msg_multi", str(int(time.time()))
body = s.body("tool_call", mid, [WS])
good = varek_hooks.sign(KEY, mid, ts, body)
st, ans, _ = s.post(body, msg_id=mid, ts=ts, sig=f"v1,{base64.b64encode(os.urandom(32)).decode()} v2,abc {good}")
check("several signature values, one of them right: answered", st == 200 and ans == {"action": "allow"}, f"{st} {ans}")
st, ans, _ = s.frame([WS], msg_id="msg_prev", key=PKEY)
check("signed with the previous secret (--previous-secret), during a rotation: answered", st == 200, f"{st} {ans}")
st, ans, _ = s.frame([WS], msg_id="msg_bad", key=os.urandom(32))
check("signed with another secret: 401, nothing reaches the Warden", st == 401 and not f.frames("msg_bad"), f"{st} {ans}")
st, ans, _ = s.frame([WS], msg_id="msg_unsigned", sig="")
check("unsigned: 401", st == 401 and "no webhook-signature" in ans, f"{st} {ans}")
st, ans, _ = s.frame([WS], msg_id="msg_v2", sig="v2," + good[3:])
check("only another scheme's value (v2): 401", st == 401 and "no v1 signature" in ans, f"{st} {ans}")
body = s.body("tool_call", "msg_changed", [WS])
sig = varek_hooks.sign(KEY, "msg_changed", ts, body)
st, ans, _ = s.post(body.replace(b"weather", b"weathes"), msg_id="msg_changed", ts=ts, sig=sig)
check("signed, then the body changed: 401", st == 401 and not f.frames("msg_changed"), f"{st} {ans}")
st, ans, _ = s.frame([WS], msg_id="msg_noid", headers={"webhook-id": None})
check("without webhook-id: 401", st == 401, f"{st} {ans}")

# the time
now = int(time.time())
st, ans, _ = s.frame([WS], msg_id="msg_stale", ts=str(now - 301))
check("stale (signed 301 s ago): 401, named", st == 401 and "time" in ans, f"{st} {ans}")
st, ans, _ = s.frame([WS], msg_id="msg_future", ts=str(now + 301))
check("from the future (301 s ahead): 401", st == 401, f"{st} {ans}")
st, ans, _ = s.frame([WS], msg_id="msg_200s", ts=str(now - 200))
check("signed 200 s ago, within 300: answered", st == 200 and ans == {"action": "allow"}, f"{st} {ans}")

# retries
st1, a1, _ = s.frame([RD], msg_id="msg_retry")
st2, a2, _ = s.frame([RD], msg_id="msg_retry")
check("the same webhook-id twice (a retry): the same answer, one hook_frame record",
      st1 == st2 == 200 and a1 == a2 and len(f.frames("msg_retry")) == 1, f"{a1} {a2} {len(f.frames('msg_retry'))}")

# rotation: the previous secret's file removed, then SIGHUP
os.unlink(PREV)
f.p.send_signal(signal.SIGHUP)
time.sleep(0.5)
st, ans, _ = s.frame([WS], msg_id="msg_prev2", key=PKEY)
ev = [e for e in f.events() if e.get("event") == "secrets_reloaded"]
check("its file removed and SIGHUP sent, the previous secret is refused (401), the current one kept",
      st == 401 and ev and ev[-1].get("keys") == 1 and s.frame([WS], msg_id="msg_cur2")[0] == 200, f"{st} {ev}")
os.chmod(SEC, 0o644)
f.p.send_signal(signal.SIGHUP)
time.sleep(0.5)
ev = [e for e in f.events() if e.get("event") == "secrets_reload_refused"]
check("... a reload that would read a secret others can read is refused, the secrets it had kept",
      ev and "others can read it" in ev[-1].get("why", "") and s.frame([WS], msg_id="msg_cur3")[0] == 200, str(ev))
os.chmod(SEC, 0o600)

# prompts and files (D5)
st, ans, _ = s.prompt(msg_id="msg_prompt")
st2, ans2, _ = s.prompt(app="config-test", msg_id="msg_ct")
check("a prompt, and a connection test (config-test): each allowed", st == st2 == 200 and ans == ans2 == {"action": "allow"},
      f"{st} {ans} {st2} {ans2}")
st, ans, _ = s.post(s.body("file", "msg_file"), msg_id="msg_file")
check("a file: denied (D5)", st == 200 and ans.get("action") == "deny", f"{st} {ans}")
st, ans, _ = s.post(s.body("audio", "msg_audio"), msg_id="msg_audio")
check("a type VAREK does not know: denied", st == 200 and ans.get("action") == "deny", f"{st} {ans}")

# sizes (D7): 64 MiB read and decided; over it, denied unread
big = json.loads(s.body("tool_call", "msg_64", [WS]))
big["messages"][0]["content"][0]["text"] = ""
pad = 64 * 1024 * 1024 - len(json.dumps(big, separators=(",", ":")).encode())
big["messages"][0]["content"][0]["text"] = "x" * pad
bb = json.dumps(big, separators=(",", ":")).encode()
t0 = time.time()
st, ans, _ = s.post(bb, msg_id="msg_64")
check(f"a frame of exactly 64 MiB ({len(bb)} bytes): read, verified and decided by the Warden "
      f"({time.time() - t0:.1f} s)", len(bb) == 64 << 20 and st == 200 and ans == {"action": "allow"} and f.frames("msg_64"),
      f"{st} {ans}")
del bb, big
ts = str(int(time.time()))
hdr = (f"POST /hook HTTP/1.1\r\nHost: x\r\nwebhook-id: msg_65\r\nwebhook-timestamp: {ts}\r\n"
       f"webhook-signature: v1,AAAA\r\nContent-Length: {(64 << 20) + 1}\r\n\r\n").encode()
out = raw_http(f.port, hdr + b"{")
d = json.loads(out.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in out else {}
ev = [e for e in f.events() if e.get("webhook_id") == "msg_65"]
check("a frame of 64 MiB and a byte: 200 deny unread, by the front (it can't be verified; a deny passes nothing)",
      out.startswith(b"HTTP/1.1 200") and d.get("action") == "deny" and "over 64 MiB" in d.get("deny_reason", "")
      and d.get("reference_id", "").startswith("varek:front:") and ev and ev[0].get("by") == "front"
      and not f.frames("msg_65"), out[:300])

# framing
body = s.body("tool_call", "msg_chunk", [WS])
ts = str(int(time.time()))
sig = varek_hooks.sign(KEY, "msg_chunk", ts, body)
head = f"POST /hook HTTP/1.1\r\nHost: x\r\nwebhook-id: msg_chunk\r\nwebhook-timestamp: {ts}\r\nwebhook-signature: {sig}\r\n"
chunks = b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + 100]), body[i:i + 100]) for i in range(0, len(body), 100)) + b"0\r\n\r\n"
out = raw_http(f.port, (head + "Transfer-Encoding: chunked\r\n\r\n").encode() + chunks)
check("a chunked body, signed: answered", out.startswith(b"HTTP/1.1 200") and b'"allow"' in out, out[:200])
out = raw_http(f.port, (head.replace("msg_chunk", "msg_chunk2") + f"Transfer-Encoding: chunked\r\nContent-Length: {len(body)}\r\n\r\n").encode() + chunks)
check("Content-Length and Transfer-Encoding both: 400 (a request smuggled past a proxy is refused)",
      out.startswith(b"HTTP/1.1 400") and not f.frames("msg_chunk2"), out[:200])
out = raw_http(f.port, (head + f"Content-Length: {len(body)}\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
check("two Content-Lengths: 400", out.startswith(b"HTTP/1.1 400"), out[:200])
out = raw_http(f.port, head.encode() + b"\r\n" + body)
check("no length: 411", out.startswith(b"HTTP/1.1 411"), out[:200])
out = raw_http(f.port, b"GET /hook HTTP/1.1\r\nHost: x\r\n\r\n")
check("GET: 405", out.startswith(b"HTTP/1.1 405"), out[:200])
out = raw_http(f.port, (head.replace("/hook", "/other") + f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
check("another path: 404", out.startswith(b"HTTP/1.1 404"), out[:200])

# the log
ev = f.events()
r401 = [e for e in ev if e.get("event") == "refused" and e.get("webhook_id") == "msg_bad"]
check("the front's log: each refusal with its status, why, webhook-id and peer; each answer with who gave it",
      r401 and r401[0].get("status") == 401 and r401[0].get("why") == "no v1 signature matches" and
      r401[0].get("peer") == "127.0.0.1" and
      any(e.get("event") == "answered" and e.get("webhook_id") == "msg_ok" and e.get("by") == "warden" for e in ev),
      str(r401))
check("... and no body, signature or secret in it",
      not any(k in json.dumps(ev) for k in ("weather", base64.b64encode(KEY).decode(), good[3:])), "")

rc = f.stop()
ev = f.events()
stp = [e for e in ev if e.get("event") == "stopped"]
wpid = [r for r in f.stream() if r.get("event") == "run_end"]
check("SIGTERM: the front stops, its counts logged, and its Warden with it (run_end)",
      rc == 0 and stp and stp[0].get("answered", 0) > 10 and stp[0].get("refused", 0) > 5 and wpid,
      f"rc {rc} {stp} run_end {bool(wpid)}")
pr = [r for r in f.stream() if r.get("event") == "hook_prompts"]
check("... the Warden's prompt count (D5): one prompt, one connection test",
      sum(r.get("prompts", 0) for r in pr) == 1 and sum(r.get("config_tests", 0) for r in pr) == 1, str(pr))


# the deadline: a Warden that does not answer in time, or answers what VAREK doesn't send
class FakeWarden:
    def __init__(self, name, mode):
        self.path = os.path.join(SD, name + ".sock")
        self.mode, self.got = mode, []
        self.ls = socket.socket(socket.AF_UNIX)
        self.ls.bind(self.path)
        self.ls.listen(8)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            try:
                h = c.recv(24)
                self.got.append(struct.unpack("<IIQQ", h) + (time.time(),))
                if self.mode == "slow":
                    time.sleep(3)
                elif self.mode == "wrong":
                    a = b'{"action":"maybe"}'
                    c.sendall(struct.pack("<I", len(a)) + a)
                elif self.mode == "close":
                    pass
            except (OSError, struct.error):
                pass
            finally:
                c.close()

    def close(self):
        self.ls.close()


fw = FakeWarden("slow", "slow")
f2 = Front("slow", "--secret", SEC, "--deadline-ms", "500", sock=fw.path)
st, ans, ms = Sender(f2.url, KEY, T).frame([WS], msg_id="msg_slow")
g = fw.got[0] if fw.got else None
check(f"a Warden too slow: the front answers deny at its deadline ({ms:.0f} ms, --deadline-ms 500)",
      f2.up and st == 200 and ans.get("action") == "deny" and ans.get("deny_reason") == "VAREK could not decide in time"
      and ans.get("reference_id", "").startswith("varek:front:") and 450 <= ms < 900, f"{st} {ans} {ms}")
check("... and the Warden was told a deadline before the front's (so it refuses a frame that waited past it)",
      g and g[0] == 0x314B4857 and g[1] == 0 and 0 < g[3] / 1000.0 - g[4] < 0.5, str(g))
f2.stop()
fw.close()
fw = FakeWarden("wrong", "wrong")
f2 = Front("wrong", "--secret", SEC, sock=fw.path)
st, ans, _ = Sender(f2.url, KEY, T).frame([WS], msg_id="msg_wrong")
check("a Warden answering what VAREK never sends: the front denies",
      st == 200 and ans.get("action") == "deny" and "not one VAREK sends" in ans.get("deny_reason", ""), f"{st} {ans}")
f2.stop()
fw.close()
f2 = Front("absent", "--secret", SEC, sock=os.path.join(SD, "nobody.sock"))
st, ans, _ = Sender(f2.url, KEY, T).frame([WS], msg_id="msg_absent")
check("no Warden at its socket: the front denies (its Warden is not running)",
      f2.up and st == 200 and ans.get("action") == "deny" and "Warden is not running" in ans.get("deny_reason", ""),
      f"{st} {ans}")
f2.stop()


# the previous secret named but not there: started with one key, then a
# rotation begun by writing it and sending SIGHUP
gone = os.path.join(OUT, "gone.secret")
if os.path.exists(gone):
    os.unlink(gone)
fw = FakeWarden("rot", "wrong")
f2 = Front("rot", "--secret", SEC, "--previous-secret", gone, sock=fw.path)
k1 = [e.get("keys") for e in f2.events() if e.get("event") == "listening"]
st1 = Sender(f2.url, KEY, T).frame([WS], key=PKEY)[0]
secret("gone.secret", key=PKEY)
f2.p.send_signal(signal.SIGHUP)
time.sleep(0.5)
st2 = Sender(f2.url, KEY, T).frame([WS], key=PKEY)[0]
check("--previous-secret whose file isn't there: started with one key; written and SIGHUP sent, it is accepted",
      f2.up and k1 == [1] and st1 == 401 and st2 == 200, f"{k1} {st1} {st2}")
f2.stop()
fw.close()

# refusals at the start
def serve(*args):
    return subprocess.run(VAREK + ["hooks", "serve", "--warden-socket", os.path.join(SD, "x.sock"), *args],
                          env=ENV, capture_output=True, text=True, timeout=30)


ok, o = refused_with(serve("--secret", SEC, "--listen", "0.0.0.0:18551"), ["loopback only", "reverse proxy"])
check("--listen on an address that is not loopback: refused (a reverse proxy holds the public certificate)", ok, o)
ok, o = refused_with(serve("--secret", SEC, "--deadline-ms", "10000"), ["--deadline-ms"])
check("a deadline past 9,900 ms: refused (keep it 1,000 under the Owner's timeout)", ok, o)
ok, o = refused_with(serve("--secret", SEC, "--policy", POLICY), ["--streams"])
check("--policy without --streams: refused", ok, o)
p644, _ = secret("s644.secret", mode=0o644)
ok, o = refused_with(serve("--secret", p644), ["mode 0644", "chmod 600"])
check("a secret file others can read: refused, the fix named", ok, o)
lnk = os.path.join(OUT, "link.secret")
if os.path.lexists(lnk):
    os.unlink(lnk)
os.symlink(SEC, lnk)
ok, o = refused_with(serve("--secret", lnk), ["not a regular file"])
check("a secret that is a link: refused", ok, o)
pown, _ = secret("own.secret")
os.chown(pown, 65534, 65534)
ok, o = refused_with(serve("--secret", pown), ["owned by uid 65534"])
check("a secret owned by another user: refused", ok, o)
pnot, _ = secret("not.secret", text="hunter2\n")
ok, o = refused_with(serve("--secret", pnot), ["not a `whsec_` secret"])
check("a file that is not a whsec_ secret: refused", ok, o)
pshort, _ = secret("short.secret", key=b"0123456789")
ok, o = refused_with(serve("--secret", pshort), ["too short"])
check("a secret under 16 bytes: refused", ok, o)

# ======================================================================
print()
print("== 6. varek hooks check ==")
f = Front("c", "--secret", SEC, "--policy", POLICY, "--streams", os.path.join(OUT, "c.streams"), "--warden", WARDEN)


def hcheck(*args):
    return subprocess.run(VAREK + ["hooks", "check", *args], env=ENV, capture_output=True, text=True, timeout=60)


r = hcheck(f.url, "--secret", SEC, "--tenant", T, "--allow-http")
o = r.stdout + r.stderr
check("against the front with its secret: each check passes (exit 0)",
      f.up and r.returncode == 0 and "FAIL" not in o and o.count("PASS") >= 4, o)
check("... a connection test (config-test) allowed; a wrong signature and an unsigned request refused",
      "config-test" in o and "401" in o, o)
check("... and it says what it cannot check (the organization's settings, D8)",
      all(w in o for w in ("Block", "Enforce", "100%", "All members")), o)
other, _ = secret("other.secret")
r = hcheck(f.url, "--secret", other, "--tenant", T, "--allow-http")
o = r.stdout + r.stderr
check("with a wrong secret: FAIL (the front refused its connection test), exit 1",
      r.returncode != 0 and "FAIL" in o and "401" in o, o)
r = hcheck(f.url, "--secret", SEC, "--tenant", T)
o = r.stdout + r.stderr
check("an http:// URL without --allow-http: refused (Claude Enterprise sends to https on 443)",
      r.returncode != 0 and "https" in o, o)
r = hcheck(f.url, "--secret", SEC, "--tenant", "ffffffff-ffff-ffff-ffff-ffffffffffff", "--allow-http")
o = r.stdout + r.stderr
check("another organization's tenant: FAIL (the Warden refuses it before any rule, D4)", r.returncode != 0 and "FAIL" in o, o)
f.stop()

# ======================================================================
print()
print("== 7. a dry run, and its rules drafted ==")
f = Front("d", "--secret", SEC, "--policy", POLICY, "--streams", os.path.join(OUT, "d.streams"), "--warden", WARDEN,
          "--dry-run")
s = Sender(f.url, KEY, T)
CONN = call("c3", "create_issue", {"title": "x"}, kind="third_party", origin="https://mcp.linear.app",
            verified=True)
res = [s.frame([WS], msg_id="msg_d1"), s.frame([RD], msg_id="msg_d2"), s.frame([CONN], msg_id="msg_d3"),
       s.frame([RD, CONN], msg_id="msg_d4")]
check("--dry-run: every frame allowed, those the policy refuses included",
      f.up and all(st == 200 and ans == {"action": "allow"} for st, ans, _ in res), str(res))
f.stop()
rs = f.stream()
rstart = [r for r in rs if r.get("event") == "run_start"]
nonenf = [r for r in rs if r.get("action") == "net.mcp" and r.get("enforced") is False]
check("... the stream says so: run_start dry_run, and each call the policy refuses marked not enforced",
      rstart and rstart[0].get("dry_run") is True and len(nonenf) == 4, f"{rstart[:1]} {len(nonenf)}")
stream = [os.path.join(f.streams, x) for x in os.listdir(f.streams)][0]
draft = os.path.join(OUT, "d.draft.txt")
r = subprocess.run(VAREK + ["policy", "suggest", stream, "-o", draft, "--force"], env=ENV, capture_output=True,
                   text=True, timeout=60)
txt = open(draft).read() if os.path.exists(draft) else r.stdout + r.stderr
check("`varek policy suggest` on the stream: a draft whose header names a hooks dry run, and how to check it",
      r.returncode == 0 and "Claude Enterprise hooks, dry run (not enforcing)" in txt and
      "varek hooks serve --dry-run" in txt and "pid " not in txt, txt[:800])
check("... with a rule for each call refused: the platform tool's, and the verified connector's on its own address",
      re.search(r"^allow mcp https://platform\.hooks\.invalid(:443)?/ tools/call Read\b", txt, re.M) and
      re.search(r"^allow mcp https://mcp\.linear\.app(:443)?/ tools/call create_issue\b", txt, re.M),
      txt)
f = Front("e", "--secret", SEC, "--policy", draft, "--streams", os.path.join(OUT, "e.streams"), "--warden", WARDEN)
s = Sender(f.url, KEY, T)
res = [s.frame([RD], msg_id="msg_e2"), s.frame([CONN], msg_id="msg_e3"),
       s.frame([call("c4", "Write", {"path": "/tmp/x"})], msg_id="msg_e4")]
check("the draft, enforcing: the frames the dry run saw are allowed, and one it did not see is not",
      f.up and res[0][1] == {"action": "allow"} and res[1][1] == {"action": "allow"} and res[2][1].get("action") == "deny",
      str(res) + open(f.err).read())
f.stop()
r = subprocess.run(VAREK + ["refusals", stream], env=ENV, capture_output=True, text=True, timeout=60)
o = r.stdout + r.stderr
check("`varek refusals` on the dry run's stream: 4 calls let through, each named by tool and address",
      "4 call(s) the policy refuses were let through" in o and o.count("WOULD_REFUSE  net.mcp") == 4 and
      f"tools/call Read at {P[:-1]}:443/" in o and "tools/call create_issue at https://mcp.linear.app:443/" in o, o)
es = [os.path.join(f.streams, x) for x in os.listdir(f.streams)][0]
r = subprocess.run(VAREK + ["refusals", es], env=ENV, capture_output=True, text=True, timeout=60)
o = r.stdout + r.stderr
check("... and on the enforcing run's: the refusal, and the reference Claude Enterprise was given",
      "tools/call Write at" in o and f"Claude Enterprise was answered deny (reference {res[2][1].get('reference_id')};"
      in o and "request msg_e4" in o, o)

shutil.rmtree(SD, ignore_errors=True)
print(f"v1550_front: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
