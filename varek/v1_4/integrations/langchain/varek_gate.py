#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
varek_gate.py: VAREK's tool-call gate (v1.50).

An agent framework's shim (varek_langchain.py for LangChain and LangGraph)
sends each tool call here, and starts the tool only on SATISFIED: the
tool's name and its arguments, one JSON line over a Unix socket. The gate looks the tool up in
a manifest (root-owned, given with --manifest) that says which actions the
tool takes (files, hosts, MCP calls, programs), fills in the arguments,
writes those actions as a plan (one step per action), and has the Warden
decide it under the run's policy, as `varek run --plan` would decide it
when a run starts (`warden POLICY --check-startup --plan FILE`): the SMT
decision procedure, and each SATISFIED step's certificate checked by the
independent checker. It answers SATISFIED, UNSATISFIED or UNKNOWN with
each step's reason; the shim runs the tool only on SATISFIED.

The gate decides nothing itself: the Warden does. Its answer guides the
agent; the record is the Warden's signed verdict stream for the run, where
whatever the tool really opens, dials or launches is decided again at the
kernel (seccomp-BPF and seccomp user-notify). A manifest entry that
under-declares what a tool does gets SATISFIED here and is refused there.

Fail closed: a tool the manifest does not name, an argument that does not
fit its placeholder, a malformed request, a Warden that does not answer in
time or says something the gate cannot read: UNKNOWN.

The manifest, one action per line ('#' starts a comment):

  tool NAME none                                 the tool takes no action
  tool NAME KIND TARGET [FIELD=VALUE ...]        one action of the tool

KIND and the fields are the plan format's (v1_6/plan_parser.h, plan 1.35):
  file_open TARGET [open=read | open=O_WRONLY|O_CREAT|O_TRUNC ...]
  net_connect HOST:PORT | unix:/PATH
  process_exec /PROGRAM
  mcp_call URL [method=METHOD] [name=TOOL]
  subagent NAME [exec=/PROGRAM]
  credential NAME
TARGET and the field values may hold placeholders, `{arg}` for an argument
that is one name (text of at most 255 bytes: no '/', no whitespace, no
control character, not '.' or '..') or `{arg:path}` for a relative path
(normalised, no '..' part, at most 4095 bytes, no whitespace or control
character).

A request:  {"v":1,"tool":"read_alert","args":{"alert_id":"A-1042"},"call_id":"..."}
An answer:  {"v":1,"verdict":"SATISFIED","steps":[{"kind","target","verdict","reason"}],
             "policy_sha256":"...","ms":7,"cached":false}

  varek_gate.py --policy POLICY --manifest MANIFEST [--socket PATH] [--warden PATH]
                [--log FILE] [--timeout S] [--socket-mode 0660] [--socket-group GROUP]
                [--cache-seconds 60] [--foreground]
  varek_gate.py --policy POLICY --manifest MANIFEST --check TOOL [ARGS-JSON]

Python's standard library only.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time

VERSION = "1.50.0"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOCKET = "/run/varek-gate/gate.sock"
MAX_REQUEST = 64 * 1024
MAX_DEPTH = 4
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]{0,63})(?::(path))?\}")
KINDS = {  # the fields the Warden reads for each kind (warden.c, plan_bad_field)
    "file_open": {"open", "as"}, "net_connect": {"as"}, "process_exec": {"as"},
    "subagent": {"exec", "as"}, "mcp_call": {"method", "name", "as"}, "credential": {"as"},
}
BAD_CHARS = re.compile(r"[\s\x00-\x1f\x7f\x85  ]")


def _load(name, *candidates):
    """a module of VAREK's, by its path (never by sys.path: a name here could hide another's)"""
    for p in candidates:
        if os.path.isfile(p):
            spec = importlib.util.spec_from_file_location(name, p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise SystemExit(f"varek-gate: no {name}.py at {', '.join(candidates)}")


# integrations/langchain/ sits beside adapters/ and tools/, in the repository and installed
vp = _load("varek_plan", os.path.join(HERE, "..", "..", "adapters", "varek_plan.py"))
pcheck = _load("varek_plancheck", os.path.join(HERE, "..", "..", "tools", "varek_plancheck.py"))


class Refused(Exception):
    """a request or argument the gate answers UNKNOWN, with why"""


# ------------------------------------------------------------------ manifest --

class Action:
    def __init__(self, kind, target, fields, line):
        self.kind, self.target, self.fields, self.line = kind, target, fields, line

    def placeholders(self):
        out = PLACEHOLDER.findall(self.target)
        for v in self.fields.values():
            out += PLACEHOLDER.findall(v)
        return out


def parse_manifest(text, source="the manifest"):
    """{tool: [Action]} (an empty list for `tool NAME none`); ValueError naming the line"""
    tools, none = {}, set()
    for i, raw in enumerate(text.split("\n"), 1):
        line = raw.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        if BAD_CHARS.sub(" ", line) != line.replace("\t", " "):
            raise ValueError(f"{source}:{i}: a control character in the line")
        f = line.split()
        if f[0] != "tool" or len(f) < 3:
            raise ValueError(f"{source}:{i}: not `tool NAME KIND TARGET [FIELD=VALUE ...]` or `tool NAME none`")
        name, kind = f[1], f[2]
        if not NAME.fullmatch(name):
            raise ValueError(f"{source}:{i}: {name!r} is not a tool name (letters, digits, '_' and '-', at most 64)")
        if kind == "none":
            if len(f) != 3:
                raise ValueError(f"{source}:{i}: `tool NAME none` takes nothing after it")
            if tools.get(name):
                raise ValueError(f"{source}:{i}: tool {name} has actions and `none`")
            none.add(name)
            tools[name] = []
            continue
        if name in none:
            raise ValueError(f"{source}:{i}: tool {name} is `none` and has an action")
        if kind not in KINDS:
            raise ValueError(f"{source}:{i}: {kind!r} is not a kind of step ({', '.join(sorted(KINDS))}, none)")
        if len(f) < 4:
            raise ValueError(f"{source}:{i}: a {kind} action needs a target")
        target, fields = f[3], {}
        for kv in f[4:]:
            k, eq, v = kv.partition("=")
            if not eq or not v:
                raise ValueError(f"{source}:{i}: {kv!r} is not FIELD=VALUE")
            if k not in KINDS[kind]:
                raise ValueError(f"{source}:{i}: a {kind} action takes no {k}= field "
                                 f"(it takes: {', '.join(sorted(KINDS[kind])) or 'none'})")
            if k in fields:
                raise ValueError(f"{source}:{i}: {k}= twice")
            fields[k] = v
        # every brace a placeholder: a stray '{' or '}' is a mistake, not a character of the path
        for s in [target, *fields.values()]:
            if "{" in PLACEHOLDER.sub("", s) or "}" in PLACEHOLDER.sub("", s):
                raise ValueError(f"{source}:{i}: {s!r}: a brace that is not a {{arg}} or {{arg:path}} placeholder")
        if kind in ("file_open", "process_exec") and not target.startswith("/"):
            raise ValueError(f"{source}:{i}: a {kind} target is an absolute path")
        a = Action(kind, target, fields, i)
        seen = {}
        for arg, typ in a.placeholders():
            if seen.setdefault(arg, typ) != typ:
                raise ValueError(f"{source}:{i}: {{{arg}}} is used both as a name and as a path")
        tools.setdefault(name, []).append(a)
    return tools


def check_manifest_file(path):
    """the manifest's file: a regular file, owned by root, written by no one else"""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path} is not a regular file")
    if st.st_uid != 0:
        raise ValueError(f"{path} is not owned by root")
    if st.st_mode & 0o022:
        raise ValueError(f"{path} may be written by its group or others (chmod 644)")


# ----------------------------------------------------------------- arguments --

def arg_value(args, name, typ):
    """the argument's text for its placeholder, or Refused"""
    if name not in args:
        raise Refused(f"the call has no argument {name!r}, which the manifest needs")
    v = args[name]
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        raise Refused(f"the argument {name!r} is not text")
    v = str(v)
    if BAD_CHARS.search(v):
        raise Refused(f"the argument {name!r} holds whitespace or a control character")
    if typ == "path":
        if not v or len(v.encode("utf-8", "surrogateescape")) > 4095:
            raise Refused(f"the argument {name!r} is empty or longer than 4095 bytes")
        if v.startswith("/"):
            raise Refused(f"the argument {name!r} is an absolute path (a relative one is expected)")
        if ".." in v.split("/"):
            raise Refused(f"the argument {name!r} has a '..' part")
        if posixpath.normpath(v) != v or v == ".":
            raise Refused(f"the argument {name!r} is not a normalised relative path")
        return v
    if not v or len(v.encode("utf-8", "surrogateescape")) > 255:
        raise Refused(f"the argument {name!r} is empty or longer than 255 bytes")
    if "/" in v or v in (".", ".."):
        raise Refused(f"the argument {name!r} is not one name (it holds '/' or is '.' or '..')")
    return v


def fill(template, args):
    return PLACEHOLDER.sub(lambda m: arg_value(args, m.group(1), m.group(2)), template)


def plan_for(actions, args):
    """(plan text, [(kind, target, fields)]) of one call's actions"""
    P, steps = vp.Plan(), []
    P.comment("written by VAREK's tool-call gate for one call (varek_gate.py)")
    for n, a in enumerate(actions, 1):
        target = fill(a.target, args)
        fields = {k: fill(v, args) for k, v in a.fields.items()}
        if a.kind == "file_open" and posixpath.normpath(target) != target.rstrip("/") and target != "/":
            # an argument may not move the target out of the directory the manifest names
            raise Refused(f"the {a.kind} target {target!r} is not a normalised path")
        try:
            P.step(a.kind, target, f"a{n}", **fields)
        except vp.AdapterError as e:
            raise Refused(str(e))
        steps.append((a.kind, target, fields))
    return P.text(), steps


# --------------------------------------------------------------------- the gate --

class Gate:
    def __init__(self, policy, manifest, warden, timeout=5.0, cache_seconds=60.0, log=None,
                 require_root_manifest=True):
        self.policy, self.warden, self.timeout, self.cache_seconds = policy, warden, timeout, cache_seconds
        if require_root_manifest:
            check_manifest_file(manifest)
        with open(manifest, encoding="utf-8") as f:
            self.tools = parse_manifest(f.read(), manifest)
        self.cache, self.lock = {}, threading.Lock()
        self.log_path, self.log_lock = log, threading.Lock()

    def policy_sha256(self):
        with open(self.policy, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def decide(self, tool, args, call_id=None):
        """the answer to one call: a dict as sent to the shim"""
        t0 = time.monotonic()
        ans = self._decide(tool, args)
        ans["ms"] = round((time.monotonic() - t0) * 1000, 1)
        ans = {"v": 1, **ans}
        self._log(tool, call_id, ans)
        return ans

    def _decide(self, tool, args):
        if not isinstance(tool, str) or tool not in self.tools:
            return {"verdict": "UNKNOWN", "steps": [], "reason": f"the manifest has no tool {tool!r}: "
                    "the gate cannot say what it would do, so it is refused"}
        if not isinstance(args, dict):
            return {"verdict": "UNKNOWN", "steps": [], "reason": "the call's arguments are not an object"}
        actions = self.tools[tool]
        if not actions:
            return {"verdict": "SATISFIED", "steps": [], "reason": "the manifest says the tool takes no action; "
                    "whatever it does is decided by the Warden as it does it"}
        try:
            text, steps = plan_for(actions, args)
        except Refused as e:
            return {"verdict": "UNKNOWN", "steps": [], "reason": str(e)}
        try:
            psha = self.policy_sha256()
        except OSError as e:
            return {"verdict": "UNKNOWN", "steps": [], "reason": f"the policy cannot be read: {e.strerror}"}
        key = (psha, hashlib.sha256(text.encode()).hexdigest())
        now = time.monotonic()
        with self.lock:
            hit = self.cache.get(key)
            if hit and now - hit[0] < self.cache_seconds:
                return {**hit[1], "cached": True}
        ans = self._warden(text, steps)
        ans["policy_sha256"] = ans.get("policy_sha256") or psha
        if ans["verdict"] in ("SATISFIED", "UNSATISFIED") or ans.get("decided"):
            with self.lock:
                if len(self.cache) > 4096:
                    self.cache.clear()
                self.cache[key] = (now, ans)
        ans.pop("decided", None)
        return {**ans, "cached": False}

    def _warden(self, text, steps):
        d = tempfile.mkdtemp(prefix="varek-gate-")       # 0700, the gate's own
        try:
            plan = os.path.join(d, "call.plan")
            with open(plan, "x", encoding="utf-8") as f:
                f.write(text)
            os.chmod(plan, 0o600)
            try:
                r = subprocess.run([self.warden, self.policy, "--check-startup", "--plan", plan],
                                   capture_output=True, text=True, timeout=self.timeout, cwd=d,
                                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
            except subprocess.TimeoutExpired:
                return {"verdict": "UNKNOWN", "steps": [], "reason": f"the Warden did not answer in {self.timeout:g} s"}
            except OSError as e:
                return {"verdict": "UNKNOWN", "steps": [], "reason": f"the Warden could not be started: {e.strerror}"}
        finally:
            shutil.rmtree(d, ignore_errors=True)
        pc = pcheck.parse(r.stderr, r.returncode)
        if pc.outcome == "not_started":
            return {"verdict": "UNKNOWN", "steps": [], "reason": f"the Warden would not start with the policy: {pc.detail}"}
        if pc.outcome == "load_failed":
            return {"verdict": "UNKNOWN", "steps": [], "reason": f"the Warden could not read the call's plan: {pc.detail}"}
        out = [{"kind": k, "target": t, **({"open": f["open"]} if "open" in f else {}),
                "verdict": "SATISFIED", "reason": "allowed by the policy"} for k, t, f in steps]
        unmatched = []
        for s in pc.steps:
            hit = next((o for o in out if o["verdict"] == "SATISFIED" and o["target"] == s["target"] and
                        (s["kind"] is None or s["kind"] == o["kind"])), None)
            if hit:
                hit["verdict"] = "UNKNOWN" if s["verdict"] == "HELD" else s["verdict"]
                hit["reason"] = ("held for a person, which this gate does not yet propose: " + s["reason"]
                                 if s["verdict"] == "HELD" else s["reason"])
            else:
                unmatched.append(s)
        if pc.outcome == "authorized":
            verdict = "SATISFIED"
            if unmatched or any(o["verdict"] != "SATISFIED" for o in out):
                verdict = "UNKNOWN"           # never SATISFIED with a step the Warden said was not
        else:
            verdict = pc.verdict if pc.verdict in ("UNSATISFIED", "UNKNOWN") else "UNKNOWN"
            if unmatched:
                # a line the gate could not put against its step: every step it did not place is not SATISFIED
                why = "; ".join(f'{u["kind"] or "a"} step "{u["target"]}" is {u["verdict"]}: {u["reason"]}'
                                for u in unmatched)
                for o in out:
                    if o["verdict"] == "SATISFIED":
                        o["verdict"], o["reason"] = "UNKNOWN", "the plan was refused: " + why
            elif all(o["verdict"] == "SATISFIED" for o in out):
                for o in out:
                    o["verdict"], o["reason"] = "UNKNOWN", "the plan was refused: " + pc.detail
        return {"verdict": verdict, "steps": out, "policy_sha256": pc.policy_sha256, "decided": True}

    def _log(self, tool, call_id, ans):
        if not self.log_path:
            return
        rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": tool if isinstance(tool, str) else None,
               "call_id": call_id if isinstance(call_id, str) else None, "verdict": ans["verdict"],
               "steps": ans.get("steps", []), "reason": ans.get("reason"), "policy_sha256": ans.get("policy_sha256"),
               "ms": ans.get("ms"), "cached": ans.get("cached", False)}
        line = json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n"
        with self.log_lock:
            fd = os.open(self.log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
            try:
                os.write(fd, line.encode("utf-8", "surrogateescape"))
            finally:
                os.close(fd)


# ------------------------------------------------------------------ requests --

def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise Refused(f"the request names {k!r} twice")
        d[k] = v
    return d


def _depth(v, n=1):
    if n > MAX_DEPTH:
        raise Refused(f"the request nests deeper than {MAX_DEPTH}")
    for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else ()):
        _depth(x, n + 1)


def parse_request(data):
    """(tool, args, call_id) of one request line, or Refused"""
    if len(data) > MAX_REQUEST:
        raise Refused(f"the request is longer than {MAX_REQUEST} bytes")
    try:
        req = json.loads(data.decode("utf-8"), object_pairs_hook=_no_dups,
                         parse_constant=lambda c: (_ for _ in ()).throw(Refused(f"{c} is not JSON")))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise Refused(f"the request is not JSON: {e}")
    if not isinstance(req, dict):
        raise Refused("the request is not an object")
    _depth(req)
    if req.get("v") != 1 or isinstance(req.get("v"), bool):
        raise Refused("the request is not version 1")
    extra = set(req) - {"v", "tool", "args", "call_id"}
    if extra:
        raise Refused(f"the request has fields the gate does not read: {', '.join(sorted(extra))}")
    tool, args, call_id = req.get("tool"), req.get("args", {}), req.get("call_id")
    if not isinstance(tool, str) or not tool:
        raise Refused("the request names no tool")
    if not isinstance(args, dict):
        raise Refused("the call's arguments are not an object")
    if call_id is not None and (not isinstance(call_id, str) or len(call_id) > 128):
        raise Refused("the call id is not text of at most 128 characters")
    return tool, args, call_id


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            data = self.rfile.readline(MAX_REQUEST + 2)
        except OSError:
            return
        gate = self.server.gate
        try:
            if not data.endswith(b"\n"):
                raise Refused("the request is not one line ending in a newline, of at most 64 KiB")
            tool, args, call_id = parse_request(data[:-1])
            ans = gate.decide(tool, args, call_id)
        except Refused as e:
            ans = {"v": 1, "verdict": "UNKNOWN", "steps": [], "reason": str(e)}
            gate._log(None, None, ans)
        except Exception as e:                      # never an answer that says less than UNKNOWN
            ans = {"v": 1, "verdict": "UNKNOWN", "steps": [], "reason": f"the gate failed: {type(e).__name__}"}
        try:
            self.wfile.write((json.dumps(ans, separators=(",", ":"), ensure_ascii=False) + "\n").encode())
        except OSError:
            pass


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(gate, path, mode=0o660, group=None):
    d = os.path.dirname(path)
    if not os.path.isdir(d):
        os.makedirs(d, 0o755, exist_ok=True)
    try:
        if stat.S_ISSOCK(os.lstat(path).st_mode):
            os.unlink(path)
    except FileNotFoundError:
        pass
    old = os.umask(0o177)
    try:
        srv = Server(path, Handler)
    finally:
        os.umask(old)
    if group:
        import grp                                  # POSIX only: the module loads on Windows too
        os.chown(path, -1, grp.getgrnam(group).gr_gid)
    os.chmod(path, mode)
    srv.gate = gate
    print(f"varek-gate {VERSION}: listening on {path}; policy {gate.policy}; "
          f"{len(gate.tools)} tool(s) in the manifest", file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def default_warden():
    home = os.environ.get("VAREK_HOME")
    for p in ([os.path.join(home, "warden")] if home else []) + [
            os.path.join(HERE, "..", "..", "warden"), "/opt/varek/warden", "/usr/local/lib/varek/warden"]:
        if os.access(p, os.X_OK):
            return os.path.abspath(p)
    return "/opt/varek/warden"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="varek_gate.py", description="VAREK's tool-call gate")
    ap.add_argument("--policy", required=True, help="the run's policy")
    ap.add_argument("--manifest", required=True, help="what each tool does (root-owned)")
    ap.add_argument("--socket", default=os.environ.get("VAREK_GATE_SOCKET", DEFAULT_SOCKET))
    ap.add_argument("--warden", default=None, help="the Warden (default: $VAREK_HOME/warden)")
    ap.add_argument("--log", help="a JSON line per decision, appended")
    ap.add_argument("--timeout", type=float, default=5.0, help="seconds the Warden has to decide (5)")
    ap.add_argument("--cache-seconds", type=float, default=60.0, help="how long an answer is reused (60)")
    ap.add_argument("--socket-mode", default="0660", help="the socket's mode (0660)")
    ap.add_argument("--socket-group", help="the socket's group (the agent's user's)")
    ap.add_argument("--foreground", action="store_true", help="serve in the foreground (the default; for systemd)")
    ap.add_argument("--check", nargs="+", metavar=("TOOL", "ARGS"),
                    help="decide one call (TOOL and its arguments as a JSON object), print the answer, exit")
    a = ap.parse_args(argv)
    try:
        gate = Gate(os.path.abspath(a.policy), a.manifest, a.warden or default_warden(), a.timeout,
                    a.cache_seconds, a.log)
    except (OSError, ValueError) as e:
        print(f"varek-gate: {e}", file=sys.stderr)
        return 2
    if a.check:
        try:
            args = json.loads(a.check[1]) if len(a.check) > 1 else {}
        except json.JSONDecodeError as e:
            print(f"varek-gate: the arguments are not JSON: {e}", file=sys.stderr)
            return 2
        ans = gate.decide(a.check[0], args)
        print(json.dumps(ans, indent=2, ensure_ascii=False))
        return 0 if ans["verdict"] == "SATISFIED" else 1
    serve(gate, a.socket, int(a.socket_mode, 8), a.socket_group)
    return 0


if __name__ == "__main__":
    sys.exit(main())
