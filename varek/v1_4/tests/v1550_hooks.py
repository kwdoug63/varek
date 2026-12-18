#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1550_hooks.py — test_v1550.sh sections 2 to 4: `warden POLICY
--decide-hooks SOCKET` (docs/security/v1.55-claude-enterprise.md, step 1b),
driven as step 2's front will drive it: struct wh_front_req (warden_hooks.h)
then the frame's body, on the Warden's socket; its answer a 4-byte
little-endian length, then the JSON Claude Enterprise is sent.

  2. the start and the mapping (D2, D3, D11)
  3. frames (D4 to D7): calls, the answer, the tenant, prompts, files,
     unreadable frames, the cache, the parser
  4. grants and records (D6, D9, D10)

    v1550_hooks.py WARDEN WORKDIR      (as root; prints PASS / FAIL / SKIP lines)
"""
import hashlib
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELPER = os.path.join(os.path.dirname(WARDEN), "warden-hooks")
T = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
T2 = "ffffffff-ffff-ffff-ffff-ffffffffffff"
MAGIC = 0x314B4857
REF_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,50}$")
P = "https://platform.hooks.invalid/"
# the sockets where another user can reach them (to be refused by SO_PEERCRED, not by a directory)
SD = tempfile.mkdtemp(prefix="v1550s.")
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
        print(f"  FAIL   {label}" + (f": {why}" if why else ""))


def skip(label):
    print(f"  SKIP   {label}")


def pol(name, body, version="1.55", hook=True):
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(f"require warden {version}\n" + (f"hook claude tenant={T}\n" if hook else "") + body)
    return path


def call(cid, name, inp=None, kind="platform", origin=None, verified=None, info=True):
    c = {"type": "tool_use", "id": cid, "tool_name": name, "input": {} if inp is None else inp}
    if info:
        ti = {"type": kind}
        if origin is not None:
            ti["origin"] = origin
        if verified is not None:
            ti["verified_origin"] = verified
        c["tool_info"] = ti
    return c


def frame(rid, calls, tenant=T, kind="tool_call", app="claude-ai", **kw):
    f = {"type": kind, "tenant_id": tenant, "request_id": rid,
         "actor": {"type": "user", "id": "user_01", "email_address": "ana@example.com"},
         "source": {"application": app}, "session_id": "sess_01", "model": "claude-x",
         "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]},
                      {"role": "assistant", "content": calls}]}
    if tenant is None:
        del f["tenant_id"]
    f.update(kw)
    return f


class Hooks:
    """One Warden deciding frames, its stream in OUT/NAME.jsonl"""

    def __init__(self, name, policy, *args, start=True):
        self.name = name
        self.sock = os.path.join(SD, name + ".sock")
        self.log = os.path.join(OUT, name + ".jsonl")
        self.policy = policy
        self.args = list(args)
        self.p = None
        if start:
            self.start()

    def start(self):
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        self.p = subprocess.Popen([WARDEN, self.policy, "--decide-hooks", self.sock, *self.args],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(self.log, "w"))
        for _ in range(100):
            if self.ready():
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def ready(self):
        try:
            with open(self.log) as f:
                return "deciding Claude Enterprise's hook frames" in f.read()
        except OSError:
            return False

    def ask(self, body, raw=False, magic=MAGIC, length=None, timeout=10, deadline=0):
        b = body if raw else json.dumps(body).encode()
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(timeout)
        try:
            s.connect(self.sock)
            s.sendall(struct.pack("<IIQQ", magic, 0, len(b) if length is None else length, deadline) +
                      (b if length is None else b""))
            h = b""
            while len(h) < 4:
                c = s.recv(4 - len(h))
                if not c:
                    return None
                h += c
            m = struct.unpack("<I", h)[0]
            d = b""
            while len(d) < m:
                c = s.recv(m - len(d))
                if not c:
                    return None
                d += c
            return json.loads(d)
        except (OSError, ValueError):
            return None
        finally:
            s.close()

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        return self.p.returncode if self.p else None

    def text(self):
        with open(self.log) as f:
            return f.read()

    def recs(self):
        rs = []
        for line in self.text().splitlines():
            if line.startswith("{"):
                rs.append(json.loads(line))
        return rs

    def calls(self):
        return [r for r in self.recs() if r.get("action") == "net.mcp"]

    def frames(self):
        return [r for r in self.recs() if r.get("event") == "hook_frame"]

    def run(self):
        return next(r["run"] for r in self.recs() if r.get("event") == "run_start")

    def apv(self, text):
        m = re.search(r"/run/varek-approve/[0-9a-f]+\.sock", self.text())
        if not m:
            return ""
        s = socket.socket(socket.AF_UNIX)
        s.connect(m.group(0))
        s.sendall(text.encode())
        s.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            b = s.recv(65536)
            if not b:
                break
            out += b
        s.close()
        return out.decode()

    def pending(self):
        return [json.loads(x) for x in self.apv("pending").splitlines() if x.startswith("{") and '"id"' in x]


def refused(label, policy, words, *args):
    p = subprocess.run([WARDEN, policy, *args], capture_output=True, text=True, timeout=20)
    ok = p.returncode != 0 and words in p.stderr and '"event":"run_start"' not in p.stderr
    check(label, ok, f"rc {p.returncode}: {p.stderr.strip().splitlines()[-1:] if p.stderr.strip() else ''}")


def helper_pids():
    pids = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                with open(f"/proc/{d}/cmdline", "rb") as f:
                    if f.read() == b"warden-hooks\0":
                        pids.append(int(d))
            except OSError:
                pass
    return pids


def as_user(uid, fn):
    """fn() in a child as uid; its result (JSON) back"""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            res = fn()
        except Exception as e:  # noqa: BLE001
            res = {"error": str(e)}
        os.write(w, json.dumps(res).encode())
        os._exit(0)
    os.close(w)
    data = b""
    while True:
        b = os.read(r, 65536)
        if not b:
            break
        data += b
    os.close(r)
    os.waitpid(pid, 0)
    return json.loads(data) if data else None


def by(rs, key, val):
    return [r for r in rs if r.get(key) == val]


# ---------------------------------------------------------------------------
print("== 2. the start and the mapping (D2, D3, D11) ==")
os.makedirs(OUT, exist_ok=True)
base = pol("base", f"allow mcp {P} tools/call web_search\n")
refused("--decide-hooks refuses a policy with no `hook claude` line",
        pol("nohook", "allow path /tmp/x readonly\n", hook=False),
        "has no `hook claude tenant=` line", "--decide-hooks", os.path.join(OUT, "x.sock"))
refused("... one with a path rule (no frame carries one)",
        pol("path", f"allow mcp {P} tools/call web_search\nallow path /tmp/x readonly\n"),
        "has a rule but an mcp rule, which no frame carries", "--decide-hooks", os.path.join(OUT, "x.sock"))
refused("... one that narrows a call with set (a hook can only allow or deny)",
        pol("set", f"allow mcp {P} tools/call web_search arg /lang set \"en\"\n"),
        "narrows a call (drop or set)", "--decide-hooks", os.path.join(OUT, "x.sock"))
refused("... and an agent (\"--\") with it", base, "--decide-hooks SOCKET decides Claude Enterprise's hook frames, with no agent",
        "--decide-hooks", os.path.join(OUT, "x.sock"), "--", "/bin/true")
refused("--hooks-bin without --decide-hooks", base, "go with --decide-hooks", "--hooks-bin", "/nonexistent", "--", "/bin/true")
refused("a missing warden-hooks refuses the start", base, "warden-hooks:", "--decide-hooks", os.path.join(OUT, "x.sock"),
        "--hooks-bin", os.path.join(OUT, "no-such-helper"))
with open(os.path.join(OUT, "notsock"), "w") as f:
    f.write("keep\n")
refused("a file (not a socket) at SOCKET is not replaced, and no stream is begun", base,
        "there is a file there that is not a socket", "--decide-hooks", os.path.join(OUT, "notsock"))
check("... and is left as it was", open(os.path.join(OUT, "notsock")).read() == "keep\n")
wd = os.path.join(OUT, "openperm")
os.makedirs(wd, exist_ok=True)
os.chmod(wd, 0o1777)                     # as /tmp: another user could put a file at SOCKET
refused("SOCKET in a directory others may write to is refused (no one else may put a file at it)", base,
        "writable by no one else", "--decide-hooks", os.path.join(wd, "x.sock"))
check("... and nothing is made there", os.listdir(wd) == [], os.listdir(wd))

M = pol("map", "".join([
    f"allow mcp {P} tools/call web_search\n",
    "allow mcp https://application.hooks.invalid/ tools/call *\n",
    "allow mcp https://client.hooks.invalid/ tools/call read_file\n",
    "allow mcp https://mcp.example.com:8443/ tools/call get\n",
    "allow mcp https://evil.example.unverified.hooks.invalid/ tools/call look\n",
    "allow mcp http://plain.example.com/ tools/call ping\n",
    f"allow mcp {P} tools/call search arg /q prefix \"ok-\" arg /n range 1..5\n",
]))
# a stale socket at SOCKET is replaced
stale = os.path.join(SD, "map.sock")
s0 = socket.socket(socket.AF_UNIX)
s0.bind(stale)
s0.close()
h = Hooks("map", M)
check("a stale socket at SOCKET is replaced, and the Warden says what it decides", h.ready(), h.text()[-300:])
st = next((r for r in h.recs() if r.get("event") == "run_start"), {})
want_sha = hashlib.sha256(open(HELPER, "rb").read()).hexdigest()
check("run_start: mode hooks, the platform, the tenant, warden-hooks' SHA-256 (of what runs), its 2 argument pointers",
      st.get("mode") == "hooks" and st.get("platform") == "claude-enterprise" and st.get("tenant") == T and
      st.get("hooks_helper_sha256") == want_sha and st.get("hooks_argument_pointers") == 2, json.dumps(st)[:300])
check("... and none of an agent's fields (its environment, launch set, files opened as it)",
      not any(k in st for k in ("agent_env", "exec_ruleset", "landlock", "noexec", "open_as")), sorted(st)[:40])
cases = [
    ("platform", call("c1", "web_search"), "allow", "https://platform.hooks.invalid:443/#tools/call#web_search"),
    ("application", call("c1", "anything", kind="application"), "allow",
     "https://application.hooks.invalid:443/#tools/call#anything"),
    ("client", call("c1", "read_file", kind="client"), "allow", "https://client.hooks.invalid:443/#tools/call#read_file"),
    ("a verified third_party origin (its own address, scheme and host lowercased)",
     call("c1", "get", kind="third_party", origin="https://MCP.Example.com:8443", verified=True), "allow",
     "https://mcp.example.com:8443/#tools/call#get"),
    ("an unverified one (D3: on <host>.unverified.hooks.invalid, not its own)",
     call("c1", "get", kind="third_party", origin="https://mcp.example.com:8443", verified=False), "deny",
     "https://mcp.example.com.unverified.hooks.invalid:443/#tools/call#get"),
    ("... which a rule on that address allows",
     call("c1", "look", kind="third_party", origin="https://evil.example"), "allow",
     "https://evil.example.unverified.hooks.invalid:443/#tools/call#look"),
    ("an http origin, verified", call("c1", "ping", kind="third_party", origin="http://plain.example.com", verified=True),
     "allow", "http://plain.example.com:80/#tools/call#ping"),
]
for i, (lab, c, want, target) in enumerate(cases):
    a = h.ask(frame(f"m{i}", [c]))
    rec = by(h.calls(), "hook_request_id", f"m{i}")
    ok = a is not None and a.get("action") == want and rec and rec[0].get("target") == target
    check(f"D2: {lab}: {want}, decided on {target}", ok, f"{a} / {rec[0].get('target') if rec else None}")
unm = [
    ("a third_party tool with no origin", call("c1", "get", kind="third_party"), "a third_party tool with no origin"),
    ("an origin with a path", call("c1", "get", kind="third_party", origin="https://mcp.example.com/x", verified=True),
     "is not scheme://host[:port] alone"),
    ("an origin that is not http(s)", call("c1", "get", kind="third_party", origin="ftp://mcp.example.com", verified=True),
     "not an http or https origin"),
    ("a tool_info type VAREK does not know", call("c1", "get", kind="mystery"), "not one VAREK knows"),
    ("no tool_info", call("c1", "get", info=False), "names no type"),
    ("a tool name with '#'", call("c1", "a#b"), "outside what a rule can name"),
]
for i, (lab, c, words) in enumerate(unm):
    a = h.ask(frame(f"u{i}", [c]))
    rec = by(h.calls(), "hook_request_id", f"u{i}")
    ok = (a and a.get("action") == "deny" and words in a.get("deny_reason", "") and rec and
          rec[0].get("rule") == "hook_unmapped" and rec[0].get("decision_raw") == "UNKNOWN")
    check(f"unmapped, refused (hook_unmapped): {lab}", ok, f"{a} / {rec[0] if rec else None}")
args = [("in range, its prefix", {"q": "ok-cats", "n": 3}, "allow"), ("its prefix wrong", {"q": "cats", "n": 3}, "deny"),
        ("out of range", {"q": "ok-x", "n": 9}, "deny"), ("an argument missing", {"q": "ok-x"}, "deny")]
for i, (lab, inp, want) in enumerate(args):
    a = h.ask(frame(f"a{i}", [call("c1", "search", inp)]))
    rec = by(h.calls(), "hook_request_id", f"a{i}")
    check(f"arguments, as the proxy reads them (warden-hooks at the policy's pointers): {lab}: {want}",
          a and a.get("action") == want and rec and "#tools/call#search#" in rec[0].get("resolved", ""),
          f"{a} / {rec[0].get('resolved') if rec else None}")
h.stop()

# ---------------------------------------------------------------------------
print("== 3. frames (D4 to D7) ==")
F = pol("frames", "".join([
    f"allow mcp {P} tools/call web_search\n",
    f"allow mcp {P} tools/call web_fetch\n",
    f"deny mcp {P} tools/call code_execution\n",
]))
h = Hooks("frames", F)
run = h.run()
ws, wf, ce, bash = (call("c1", "web_search"), call("c2", "web_fetch"), call("c3", "code_execution"),
                    call("c4", "bash", kind="client"))
a = h.ask(frame("f1", [ws, wf, dict(ws, id="c5")]))
fr = by(h.frames(), "request_id", "f1")
cs = by(h.calls(), "hook_request_id", "f1")
check("a frame of 3 calls, each allowed: allow; a decision record each, the frame's record naming them",
      a == {"action": "allow"} and len(cs) == 3 and fr and fr[0]["decisions"] == [r["seq"] for r in cs] and
      fr[0]["answer"] == "allow" and all(r["decision_final"] == "ALLOW" and r.get("check") == "ok" for r in cs),
      f"{a} / {fr}")
a = h.ask(frame("f2", [ws, wf, ce, bash]))
fr = by(h.frames(), "request_id", "f2")
cs = by(h.calls(), "hook_request_id", "f2")
ok = (a and a.get("action") == "deny" and len(cs) == 4 and
      a.get("deny_reason") == "VAREK refused code_execution: the policy denies it (policy line 5)" and
      a.get("reference_id") == f"varek:{run}:{cs[2]['seq']}" and
      [r["rule"] for r in cs] == ["hook_frame", "hook_frame", "policy_match", "default_deny_unknown"] and
      all(r["decision_final"] == "DENY" for r in cs) and not any(r.get("cert") for r in cs[:2]))
check("D6: 4 calls, the 3rd denied: deny, its reason naming the 3rd, reference_id its record's seq; the calls "
      "allowed before it refused (hook_frame, no certificate)", ok, f"{a} / {[r.get('rule') for r in cs]}")
check("... the reason within 500 characters, the reference_id within 50 of [A-Za-z0-9._:/-]",
      a and len(a["deny_reason"]) <= 500 and REF_RE.match(a["reference_id"] or ""), str(a))
check("... and the frame's record says the same (answer, rule, reason, reference, enforced by the platform)",
      fr and fr[0]["answer"] == "deny" and fr[0]["rule"] == "policy_match" and fr[0]["deny_reason"] == a["deny_reason"]
      and fr[0]["reference_id"] == a["reference_id"] and fr[0]["enforced"] == "by_platform", str(fr))
a = h.ask(frame("f3", [dict(ws, id=f"c{i}") for i in range(65)]))
fr = by(h.frames(), "request_id", "f3")
check("a frame of 65 calls is refused whole (hook_frame_size), none decided",
      a and a.get("action") == "deny" and "more tool calls" in a.get("deny_reason", "") and fr and
      fr[0]["rule"] == "hook_frame_size" and not by(h.calls(), "hook_request_id", "f3"), str(a))
a = h.ask(frame("f4", [dict(ws, id=f"c{i}") for i in range(64)]))
check("... and one of 64, each allowed, is allowed", a == {"action": "allow"} and
      len(by(h.calls(), "hook_request_id", "f4")) == 64, str(a))
a = h.ask(frame("f5", []))
check("a tool_call frame with no tool_use block: allow (nothing to refuse)", a == {"action": "allow"}, str(a))

# D4: the tenant, before any rule
a = h.ask(frame("t1", [ws, wf], tenant=T2))
cs = by(h.calls(), "hook_request_id", "t1")
check("D4: another organization's frame: deny, each call recorded as refused by hook_tenant, before any rule",
      a and a.get("action") == "deny" and "not from the organization" in a.get("deny_reason", "") and len(cs) == 2 and
      all(r["rule"] == "hook_tenant" and r["decision_final"] == "DENY" and not r.get("resolved") for r in cs), str(a))
a = h.ask(frame("t2", [], tenant=T2))
check("... with no calls, too", a and a.get("action") == "deny" and
      by(h.frames(), "request_id", "t2")[0]["rule"] == "hook_tenant", str(a))
a = h.ask(frame("t3", [ws], tenant=None))
check("... and a frame naming none", a and a.get("action") == "deny" and "not from the organization" in a["deny_reason"],
      str(a))
a = h.ask(frame("t4", [], tenant=T2, kind="prompt"))
check("... a prompt of another organization's: deny", a and a.get("action") == "deny", str(a))

# D5
nrec = len(h.recs())
a1 = h.ask(frame("p1", [], kind="prompt"))
a2 = h.ask(frame("p2", [], kind="prompt"))
a3 = h.ask(frame("p3", [], kind="prompt", app="config-test"))
check("D5: prompts are allowed, unread, with no record each (counted)", a1 == a2 == a3 == {"action": "allow"} and
      len(h.recs()) == nrec, f"{a1} {a2} {a3}")
a = h.ask(frame("x1", [], kind="file"))
check("D5: a file frame: deny (hook_file)", a and a.get("action") == "deny" and a["deny_reason"] == "VAREK does not decide files"
      and by(h.frames(), "request_id", "x1")[0]["rule"] == "hook_file", str(a))
a = h.ask(frame("x2", [], kind="summary"))
fr = by(h.frames(), "request_id", "x2")
check("... a type VAREK does not know: deny (hook_type), its type recorded",
      a and a.get("action") == "deny" and fr and fr[0]["rule"] == "hook_type" and fr[0]["type"] == "summary", str(a))

# unreadable frames
bad = [("not JSON", b"{\"type\":"), ("a duplicate member", b'{"type":"tool_call","type":"prompt","tenant_id":"' + T.encode() + b'"}'),
       ("an array, not an object", b"[1,2]"), ("invalid UTF-8", b'{"type":"tool_call","x":"\xff"}')]
for i, (lab, body) in enumerate(bad):
    a = h.ask(body, raw=True)
    ok = a and a.get("action") == "deny" and a["deny_reason"].startswith("VAREK could not read the request:")
    check(f"unreadable, refused: {lab}", ok, str(a))
check("... each with a hook_frame record (unreadable, hook_unreadable)",
      len([r for r in h.frames() if r["type"] == "unreadable" and r["rule"] == "hook_unreadable"]) == len(bad))
a = h.ask(b'{"type":1,"tenant_id":"' + T.encode() + b'","request_id":"x3"}', raw=True)
fr = by(h.frames(), "request_id", "x3")
check("... a type that is not a string: deny (hook_type), recorded as such",
      a and a.get("action") == "deny" and fr and fr[0]["rule"] == "hook_type" and fr[0]["type"] == "(not a string)", str(a))
a = h.ask(b"", raw=True, length=64 * 1024 * 1024 + 1)
check("a frame over 64 MiB: deny unread (hook_size)", a and a.get("action") == "deny" and "over 64 MiB" in a["deny_reason"]
      and [r for r in h.frames() if r["rule"] == "hook_size"], str(a))
a = h.ask(frame("z", [ws]), magic=0x12345678)
check("a request without the front's magic: closed, no answer", a is None, str(a))

# D7
nrec = len(h.recs())
a = h.ask(frame("f2", [ws]))
check("D7: a retry (the same webhook-id) gets the answer it had, and nothing is decided or recorded again",
      a and a.get("action") == "deny" and a.get("reference_id") == f"varek:{run}:{by(h.calls(), 'hook_request_id', 'f2')[2]['seq']}"
      and len(h.recs()) == nrec, str(a))
a = h.ask(frame("f2b", [ws]))
check("... another id is decided afresh", a == {"action": "allow"}, str(a))
a = h.ask(frame("dl1", [ws]), deadline=int(time.time() * 1000) - 1)
fr = by(h.frames(), "request_id", "dl1")
check("D7: a frame past the front's deadline: deny unread (hook_deadline), no call decided",
      a and a.get("deny_reason") == "VAREK could not decide in time" and fr and fr[0]["rule"] == "hook_deadline" and
      not by(h.calls(), "hook_request_id", "dl1"), str(a))
a = h.ask(frame("dl2", [ws]), deadline=int(time.time() * 1000) + 5000)
check("... one within it is decided", a == {"action": "allow"}, str(a))

# the parser: confined, and started again
pids = helper_pids()
stt = {}
if pids:
    for line in open(f"/proc/{pids[0]}/status"):
        k, _, v = line.partition(":")
        stt[k] = v.split()
check("warden-hooks runs as 65534, under a seccomp filter, with no capability",
      len(pids) == 1 and stt.get("Uid", [""])[1] == "65534" and stt.get("Seccomp", [""])[0] == "2" and
      stt.get("CapEff", [""])[0] == "0000000000000000", f"{pids} {stt.get('Uid')} {stt.get('Seccomp')}")
for p_ in pids:
    os.kill(p_, signal.SIGKILL)
time.sleep(0.2)
a = h.ask(frame("r1", [ws]))
check("warden-hooks killed: the next frame is decided by a new one", a == {"action": "allow"} and
      "warden-hooks failed on frame" in h.text() and len(helper_pids()) == 1, str(a))

# who may ask
other = as_user(65534, lambda: h.ask(frame("o1", [ws])))
check("SO_PEERCRED: another user's connection gets no answer", other is None, str(other))
h.stop()
h2 = Hooks("frames2", F, "--hooks-front-uid", "65534")
other = as_user(65534, lambda: h2.ask(frame("o2", [ws])))
check("... unless it is --hooks-front-uid's", other == {"action": "allow"}, str(other))
h2.stop()
re_ = by(h.recs(), "event", "run_end")
pr = by(h.recs(), "event", "hook_prompts")
check("D5: the prompts' count, when the Warden ends (2 prompts, 1 connection test, 1 refused)",
      pr and pr[-1]["prompts"] == 2 and pr[-1]["config_tests"] == 1 and pr[-1]["refused"] == 1, str(pr))
check("run_end: mode hooks, the frames decided, the parser's restarts (1)",
      re_ and re_[0]["mode"] == "hooks" and re_[0]["helper_restarts"] == 1 and re_[0]["frames"] >= 15 and
      h.p.returncode == 0, str(re_))
check("the socket is removed at the end", not os.path.exists(h.sock))

# ---------------------------------------------------------------------------
print("== 4. grants and records (D6, D9, D10) ==")
G = pol("grants", "".join([
    f"allow mcp {P} tools/call web_search\n",
    f"step_up mcp {P} tools/call web_fetch timeout=60 single_use\n",
    f"step_up mcp {P} tools/call code_execution timeout=60 mode=hold\n",
    f"defer mcp {P} tools/call later only until=/run/varek/v1550-never\n",
]))
h = Hooks("grants", G)
run = h.run()
a = h.ask(frame("g1", [wf]))
c = by(h.calls(), "hook_request_id", "g1")
ps = h.pending()
check("D6: a step_up call: deny, its grant proposed (mode=grant), the reason saying so",
      a and a.get("action") == "deny" and "now proposed; ask again once it is approved" in a["deny_reason"] and
      c and c[0].get("step_up") and len(ps) == 1, f"{a} / {ps}")
t0 = time.time()
a = h.ask(frame("g2", [ce]))
c = by(h.calls(), "hook_request_id", "g2")
check("... a mode=hold rule's call is not held (the hook can't wait): refused at once, its grant proposed",
      a and a.get("action") == "deny" and time.time() - t0 < 3 and c and c[0].get("step_up") and len(h.pending()) == 2,
      f"{a} {time.time() - t0:.1f}s")
pid = next(p_["id"] for p_ in h.pending() if "web_fetch" in p_["proposal"])
al = next(x for p_ in h.pending() if p_["id"] == pid for x in p_["proposal"].split("\n") if x.startswith("allow "))
until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 40))
o = h.apv(f"approve {pid}\ngrant\nstep_up line 4\n{al}\nfor run={run}\ncount 1\nuntil {until}\n")
check("... approved (single_use)", o.startswith("approved"), o)
a = h.ask(frame("g3", [wf, bash]))
c = by(h.calls(), "hook_request_id", "g3")
check("a frame with the granted call and a refused one: deny, naming the refused one; the grant's use not counted",
      a and a.get("deny_reason") == "VAREK refused bash: no mcp rule allows it" and c and c[0]["rule"] == "hook_frame",
      f"{a} / {[r.get('rule') for r in c]}")
a = h.ask(frame("g4", [wf]))
c = by(h.calls(), "hook_request_id", "g4")
check("... so a frame of it alone is allowed under the grant (its one use, certified)",
      a == {"action": "allow"} and c and c[0].get("cert_grant") and c[0].get("cert_grant_use") == 1 and
      c[0].get("check") == "ok", f"{a} / {c}")
a = h.ask(frame("g5", [wf]))
check("... and the next refused, the grant spent, a new one proposed", a and a.get("action") == "deny" and
      by(h.calls(), "hook_request_id", "g5")[0].get("step_up"), str(a))
a = h.ask(frame("g6", [call("c9", "later")]))
c = by(h.calls(), "hook_request_id", "g6")
check("a defer rule's call: deny at once, the record saying the hook can't wait",
      a and "the hook can't wait" in a.get("deny_reason", "") and c and c[0].get("defer") == "none" and
      "can't wait" in c[0].get("defer_why", ""), f"{a} / {c}")
c = by(h.calls(), "hook_request_id", "g4")[0]
check("D9: each call's record carries the frame's request, session, model, actor and application, and its "
      "tool_use's id, name and tool_info", c.get("hook_request_id") == "g4" and c.get("hook_session_id") == "sess_01" and
      c.get("hook_model") == "claude-x" and c.get("hook_actor_email") == "ana@example.com" and
      c.get("hook_actor_id") == "user_01" and c.get("hook_application") == "claude-ai" and c.get("hook_block_id") == "c2"
      and c.get("hook_tool_name") == "web_fetch" and c.get("hook_tool_info_type") == "platform", str(c))
check("... and none of them is in what is decided (the object), only the address and the tool",
      all("ana@example.com" not in r.get("resolved", "") + r.get("target", "") and
          "sess_01" not in r.get("resolved", "") for r in h.calls()))
h.stop()

# D10: a dry run
D = pol("dry", f"allow mcp {P} tools/call web_search\ndeny mcp {P} tools/call web_fetch\n")
h = Hooks("dry", D, "--dry-run")
st = by(h.recs(), "event", "run_start")[0]
a1 = h.ask(frame("d1", [ws, wf]))
a2 = h.ask(frame("d2", [], kind="file"))
a3 = h.ask(frame("d3", [ws], tenant=T2))
cs = by(h.calls(), "hook_request_id", "d1")
fr = by(h.frames(), "request_id", "d1")
check("D10: a dry run allows every frame (one the policy refuses, a file, another organization's)",
      a1 == a2 == a3 == {"action": "allow"} and st.get("mode") == "hooks" and st.get("dry_run") is True, f"{a1} {a2} {a3}")
check("... recording the refusal it would have made, not enforced",
      cs and cs[1]["decision_final"] == "DENY" and cs[1].get("enforced") is False and cs[0]["decision_final"] == "ALLOW"
      and fr and fr[0]["rule"] == "policy_match" and fr[0]["enforced"] is False and fr[0]["answer"] == "allow", str(fr))
h.stop()
re_ = by(h.recs(), "event", "run_end")
check("... and run_end counts the calls let through", re_ and re_[0].get("dry_run") is True and
      re_[0].get("not_enforced") == 2, str(re_))

# D9: the stream in --hooks-streams DIR; signed checkpoints
sd = os.path.join(OUT, "streams")
os.makedirs(sd, exist_ok=True)
kg = os.path.join(HERE, "tools", "varek_keygen")
key = os.path.join(OUT, "hooks.key")
extra = []
if os.access(kg, os.X_OK) and subprocess.run([kg, key], capture_output=True).returncode == 0:
    extra = ["--sign-key", key, "--checkpoint-every", "2"]
h = Hooks("streams", D, "--hooks-streams", sd, *extra)
for i in range(5):
    h.ask(frame(f"s{i}", [ws]))
h.stop()
files = os.listdir(sd)
sf = os.path.join(sd, files[0]) if len(files) == 1 else None
srecs = [json.loads(x) for x in open(sf) if x.startswith("{")] if sf else []
check("D9: --hooks-streams DIR: the stream is DIR/hooks.<pid>.jsonl (0600), from run_start to run_end",
      sf and re.match(r"^hooks\.\d+\.jsonl$", files[0]) and (os.stat(sf).st_mode & 0o777) == 0o600 and
      srecs and srecs[0].get("event") == "run_start" and srecs[-1].get("event") == "run_end" and
      len([r for r in srecs if r.get("action") == "net.mcp"]) == 5, f"{files}")
if extra:
    cps = [r for r in srecs if r.get("event") == "checkpoint"]
    check("... signed with --sign-key, a checkpoint every 2 decisions",
          srecs and srecs[0].get("log_pubkey") and len(cps) >= 2 and all(r.get("sig") for r in cps), f"{len(cps)}")
else:
    skip("... signed with --sign-key (varek_keygen not built)")

subprocess.run(["rm", "-rf", SD])
print(f"v1550_hooks: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
