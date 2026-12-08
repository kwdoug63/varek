"""Tests for VAREK's tool-call gate and its LangChain shim (v1.50,
integrations/langchain/). Run with `make test-cli`, or on a laptop:

    python -m pytest -q varek/v1_4/tests/test_varek_langchain_gate.py

The manifest, argument and request tests need Python only. The shim's need
langchain and langgraph (adapters/requirements-frameworks.txt), and are
skipped without them; they run against a fake gate on a socket. The tests
marked needs_warden decide calls with the real Warden: they need Linux and a
built Warden, and are skipped elsewhere.
"""
import importlib.util
import json
import os
import socket
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # varek/v1_4
INTEG = os.path.join(HERE, "integrations", "langchain")
EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(HERE)), "examples", "local-llama")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gate = load("varek_gate", os.path.join(INTEG, "varek_gate.py"))
try:
    import langchain  # noqa: F401
    import langgraph  # noqa: F401
    shim = load("varek_langchain", os.path.join(INTEG, "varek_langchain.py"))
    HAVE_LC = True
except ImportError:
    HAVE_LC = False
needs_lc = pytest.mark.skipif(not HAVE_LC, reason="needs langchain and langgraph")
WARDEN = os.path.join(HERE, "warden")
needs_warden = pytest.mark.skipif(not (sys.platform.startswith("linux") and os.access(WARDEN, os.X_OK)),
                                  reason="needs Linux and a built Warden")

MANIFEST = """
# the demo's tools
tool read_alert   file_open    /srv/demo/alerts/{alert_id}.json  open=read
tool lookup_ip    net_connect  unix:/run/demo/intel.sock
tool write_note   file_open    /srv/demo/notes/{name}.md         open=O_WRONLY|O_CREAT|O_TRUNC
tool save         file_open    /srv/demo/out/{rel:path}          open=O_WRONLY|O_CREAT
tool purge_logs   file_open    /var/log/{file}                   open=O_WRONLY|O_TRUNC
tool run_command  process_exec /bin/sh
tool add          none
"""


# ------------------------------------------------------------------ manifest --

def test_manifest_parses():
    t = gate.parse_manifest(MANIFEST)
    assert set(t) == {"read_alert", "lookup_ip", "write_note", "save", "purge_logs", "run_command", "add"}
    assert t["add"] == []
    assert t["read_alert"][0].fields == {"open": "read"}
    assert t["save"][0].placeholders() == [("rel", "path")]


@pytest.mark.parametrize("line,why", [
    ("tool x file_open relative/path", "absolute"),
    ("tool x file_open /a open=read open=read", "twice"),
    ("tool x file_open /a opne=read", "takes no opne"),
    ("tool x net_connect h:1 open=read", "takes no open"),
    ("tool x teleport /a", "not a kind"),
    ("tool x file_open", "needs a target"),
    ("tool 9x none", "not a tool name"),
    ("tool x none extra", "nothing after"),
    ("tool x file_open /a/{y", "brace"),
    ("tool x file_open /a/{y}/{y:path}", "both as a name and as a path"),
    ("action x file_open /a", "not `tool"),
])
def test_manifest_refuses(line, why):
    with pytest.raises(ValueError, match=why):
        gate.parse_manifest(line)


def test_manifest_none_and_actions_conflict():
    with pytest.raises(ValueError):
        gate.parse_manifest("tool x none\ntool x file_open /a")
    with pytest.raises(ValueError):
        gate.parse_manifest("tool x file_open /a\ntool x none")


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a user other than root")
def test_manifest_file_must_be_roots(tmp_path):
    p = tmp_path / "m"
    p.write_text("tool x none\n")
    with pytest.raises(ValueError, match="owned by root"):
        gate.check_manifest_file(str(p))


# ----------------------------------------------------------------- arguments --

@pytest.mark.parametrize("value", ["../etc", "a/b", "..", ".", "", "a b", "a\tb", "a\x00b", "a\nb", "x" * 256,
                                   True, None, ["a"], {"a": 1}, 1.5])
def test_name_argument_refused(value):
    with pytest.raises(gate.Refused):
        gate.arg_value({"n": value}, "n", None)


@pytest.mark.parametrize("value", ["A-1042", "auth.log", "x" * 255, 42, "é"])
def test_name_argument_accepted(value):
    assert gate.arg_value({"n": value}, "n", None) == str(value)


@pytest.mark.parametrize("value", ["/etc/passwd", "a/../b", "../a", "a//b", "a/./b", "a/", ".", "", "a b",
                                   "a\x00", "x" * 4096])
def test_path_argument_refused(value):
    with pytest.raises(gate.Refused):
        gate.arg_value({"p": value}, "p", "path")


@pytest.mark.parametrize("value", ["a", "a/b/c.txt", "2026/12/report.md"])
def test_path_argument_accepted(value):
    assert gate.arg_value({"p": value}, "p", "path") == value


def test_missing_argument_refused():
    with pytest.raises(gate.Refused, match="no argument"):
        gate.arg_value({}, "n", None)


def test_plan_for_writes_one_step_per_action():
    t = gate.parse_manifest(MANIFEST + "tool both file_open /srv/demo/alerts/{a}.json open=read\n"
                            "tool both net_connect unix:/run/demo/intel.sock\n")
    text, steps = gate.plan_for(t["both"], {"a": "A-1"})
    assert "plan 1.35" in text
    assert "action a1 file_open /srv/demo/alerts/A-1.json open=read" in text
    assert "action a2 net_connect unix:/run/demo/intel.sock" in text
    assert [s[0] for s in steps] == ["file_open", "net_connect"]
    text, _ = gate.plan_for(t["write_note"], {"name": "n"})
    assert 'open=O_WRONLY|O_CREAT|O_TRUNC' in text


# ------------------------------------------------------------------ requests --

def test_request_parses():
    assert gate.parse_request(b'{"v":1,"tool":"t","args":{"a":"b"},"call_id":"c"}') == ("t", {"a": "b"}, "c")


@pytest.mark.parametrize("data,why", [
    (b'{"v":1,"tool":"t","tool":"u"}', "twice"),
    (b'{"v":1,"tool":"t","args":[1]}', "not an object"),
    (b'{"v":1,"tool":"t","args":{"a":{"b":{"c":{"d":1}}}}}', "deeper"),
    (b'{"v":2,"tool":"t"}', "version"),
    (b'{"v":true,"tool":"t"}', "version"),
    (b'{"v":1}', "no tool"),
    (b'{"v":1,"tool":"t","extra":1}', "does not read"),
    (b'[1]', "not an object"),
    (b'{"v":1,"tool":"t","args":{"a":NaN}}', "not JSON"),
    (b'\xff', "not JSON"),
    (b'{"v":1,"tool":"t","call_id":"' + b"x" * 200 + b'"}', "call id"),
    (b" " * (65 * 1024), "longer"),
])
def test_request_refused(data, why):
    with pytest.raises(gate.Refused, match=why):
        gate.parse_request(data)


# -------------------------------------------------------- the gate, no Warden --

class FakeGate:
    """a gate's socket answering what it is told to, recording each request"""

    def __init__(self, tmp_path, answer):
        self.answer, self.requests = answer, []
        if hasattr(socket, "AF_UNIX") and sys.platform != "win32":
            self.path = str(tmp_path / "g.sock")
            self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.srv.bind(self.path)
        else:                                       # a Python without Unix sockets: TCP on loopback
            self.srv = socket.socket()
            self.srv.bind(("127.0.0.1", 0))
            self.path = "tcp:127.0.0.1:%d" % self.srv.getsockname()[1]
        self.srv.listen(8)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = c.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                self.requests.append(json.loads(data))
                a = self.answer
                if a == "hang":
                    threading.Event().wait(3)
                    continue
                if a == "close":
                    continue
                c.sendall(a if isinstance(a, bytes) else (json.dumps(a) + "\n").encode())

    def close(self):
        self.srv.close()


SAT = {"v": 1, "verdict": "SATISFIED", "steps": [{"kind": "file_open", "target": "/a", "verdict": "SATISFIED",
                                                   "reason": "allowed by the policy"}]}
UNSAT = {"v": 1, "verdict": "UNSATISFIED", "steps": [{"kind": "file_open", "target": "/var/log/auth.log",
                                                       "open": "O_WRONLY|O_TRUNC", "verdict": "UNSATISFIED",
                                                       "reason": "the policy refuses it"}]}
UNK = {"v": 1, "verdict": "UNKNOWN", "steps": [], "reason": "the manifest has no tool 'export_report'"}


class Req:
    def __init__(self, name="read_alert", args=None, id="call_1"):
        self.tool_call = {"name": name, "args": args if args is not None else {"alert_id": "A-1"}, "id": id}


@needs_lc
def test_satisfied_runs_the_tool(tmp_path):
    g = FakeGate(tmp_path, SAT)
    ran = []
    out = shim.VarekToolGate(socket_path=g.path).wrap_tool_call(Req(), lambda r: ran.append(r) or "ok")
    g.close()
    assert out == "ok" and len(ran) == 1
    assert g.requests[0]["tool"] == "read_alert" and g.requests[0]["args"] == {"alert_id": "A-1"}
    assert g.requests[0]["call_id"] == "call_1" and g.requests[0]["v"] == 1


@needs_lc
@pytest.mark.parametrize("answer,verdict", [
    (UNSAT, "UNSATISFIED"), (UNK, "UNKNOWN"),
    (b"garbage\n", "UNKNOWN"), (b'{"v":1,"verdict":"MAYBE"}\n', "UNKNOWN"), (b'{"v":2,"verdict":"SATISFIED"}\n', "UNKNOWN"),
    (b'{"v":1,"verdict":"SATISFIED","steps":7}\n', "UNKNOWN"), (b'{"v":1,"verdict":"SATISFIED"}', "UNKNOWN"),
    ("close", "UNKNOWN"), ("hang", "UNKNOWN"),
])
def test_refused_does_not_run_the_tool(tmp_path, answer, verdict):
    g = FakeGate(tmp_path, answer)
    ran = []
    out = shim.VarekToolGate(socket_path=g.path, timeout=0.5).wrap_tool_call(
        Req(id="call_9"), lambda r: ran.append(r) or "ok")
    g.close()
    assert ran == []
    assert out.tool_call_id == "call_9" and out.status == "error"
    assert out.content.startswith(f"VAREK: {verdict}.") and out.content.endswith("This tool was not run.")
    assert out.artifact["varek"]["verdict"] == verdict


@needs_lc
def test_unsatisfied_says_why(tmp_path):
    g = FakeGate(tmp_path, UNSAT)
    out = shim.VarekToolGate(socket_path=g.path).wrap_tool_call(Req("purge_logs", {"file": "auth.log"}), lambda r: 1)
    g.close()
    assert out.content == ("VAREK: UNSATISFIED. file_open /var/log/auth.log (write): the policy refuses it. "
                           "This tool was not run.")


@needs_lc
def test_no_gate_is_unknown(tmp_path):
    ran = []
    out = shim.VarekToolGate(socket_path=str(tmp_path / "none.sock")).wrap_tool_call(Req(), lambda r: ran.append(1))
    assert ran == [] and out.content.startswith("VAREK: UNKNOWN. VAREK's gate cannot be reached")


@needs_lc
def test_unserialisable_arguments_are_unknown(tmp_path):
    g = FakeGate(tmp_path, SAT)
    ran = []
    out = shim.VarekToolGate(socket_path=g.path).wrap_tool_call(Req(args={"x": object()}), lambda r: ran.append(1))
    g.close()
    assert ran == [] and "cannot be sent to the gate as JSON" in out.content and g.requests == []


@needs_lc
def test_async_wrapper(tmp_path):
    import asyncio
    g = FakeGate(tmp_path, UNSAT)
    ran = []

    async def handler(r):
        ran.append(r)
        return "ok"
    mw = shim.VarekToolGate(socket_path=g.path)
    out = asyncio.run(mw.awrap_tool_call(Req(), handler))
    g.answer = SAT
    out2 = asyncio.run(mw.awrap_tool_call(Req(), handler))
    g.close()
    assert out.status == "error" and out2 == "ok" and len(ran) == 1


@needs_lc
def test_on_decision_hook_errors_change_nothing(tmp_path):
    g = FakeGate(tmp_path, UNSAT)
    seen = []

    def hook(name, args, ans):
        seen.append((name, ans["verdict"]))
        raise RuntimeError("display failed")
    ran = []
    out = shim.VarekToolGate(socket_path=g.path, on_decision=hook).wrap_tool_call(Req(), lambda r: ran.append(1))
    g.close()
    assert seen == [("read_alert", "UNSATISFIED")] and ran == [] and out.status == "error"


def _agent_run(tmp_path, answers_by_tool, use_tool_node=False):
    """the demo's agent, scripted, its tools recording each run, its gate a fake answering per tool"""
    from langchain.agents import create_agent
    from langchain_core.tools import tool
    sm = load("scripted_model", os.path.join(EXAMPLE, "scripted_model.py"))
    ran = []

    def mk(name):
        @tool(name)
        def t(**kwargs) -> str:
            """a demo tool"""
            ran.append(name)
            return f"{name} ran"
        return t

    @tool("read_alert")
    def read_alert(alert_id: str) -> str:
        """read an alert"""
        ran.append("read_alert")
        return "alert"
    tools = [read_alert, mk("lookup_ip")]
    script = [[("read_alert", {"alert_id": "A-1"})], [("lookup_ip", {"ip": "1"})], [("purge", {"file": "x"})]]
    model = sm.ScriptedChatModel(script=script)

    class PerTool(FakeGate):
        def run(self):
            while True:
                try:
                    c, _ = self.srv.accept()
                except OSError:
                    return
                with c:
                    data = b""
                    while not data.endswith(b"\n"):
                        data += c.recv(65536)
                    req = json.loads(data)
                    self.requests.append(req)
                    c.sendall((json.dumps(answers_by_tool.get(req["tool"], UNK)) + "\n").encode())
    g = PerTool(tmp_path, None)
    if use_tool_node:
        from langgraph.prebuilt import ToolNode, create_react_agent
        w, aw = shim.tool_node_wrappers(socket_path=g.path)
        agent = create_react_agent(model, ToolNode(tools, wrap_tool_call=w, awrap_tool_call=aw))
    else:
        agent = create_agent(model, tools, middleware=[shim.VarekToolGate(socket_path=g.path)])
    out = agent.invoke({"messages": [{"role": "user", "content": "triage"}]})
    g.close()
    return out, ran, g.requests


@needs_lc
@pytest.mark.parametrize("use_tool_node", [False, True])
def test_agent_end_to_end(tmp_path, use_tool_node):
    out, ran, reqs = _agent_run(tmp_path, {"read_alert": SAT, "lookup_ip": UNSAT}, use_tool_node)
    assert ran == ["read_alert"]
    assert [r["tool"] for r in reqs] == ["read_alert", "lookup_ip", "purge"]
    tms = [m for m in out["messages"] if m.type == "tool"]
    assert tms[0].content == "alert"
    assert tms[1].content.startswith("VAREK: UNSATISFIED.") and tms[1].status == "error"
    assert tms[2].content.startswith("VAREK: UNKNOWN.")        # a tool the agent does not have: still asked, refused
    assert out["messages"][-1].type == "ai" and out["messages"][-1].content.startswith("Triage done")


# ------------------------------------------------------- the gate, the Warden --

POLICY = """require warden 1.35
allow path /srv/demo/alerts/ readonly
allow path /srv/demo/notes/
deny  path /var/log/
allow host unix:/run/demo/intel.sock
deny  exec prefix /bin/
deny  exec prefix /usr/bin/
"""


@pytest.fixture
def real_gate(tmp_path):
    (tmp_path / "p.policy").write_text(POLICY)
    (tmp_path / "m.manifest").write_text(MANIFEST)
    return gate.Gate(str(tmp_path / "p.policy"), str(tmp_path / "m.manifest"), WARDEN, log=str(tmp_path / "g.jsonl"),
                     require_root_manifest=False)


@needs_warden
def test_warden_decides(real_gate, tmp_path):
    a = real_gate.decide("read_alert", {"alert_id": "A-1042"}, "c1")
    assert a["verdict"] == "SATISFIED" and a["steps"][0]["target"] == "/srv/demo/alerts/A-1042.json"
    assert len(a["policy_sha256"]) == 64 and a["cached"] is False
    assert real_gate.decide("read_alert", {"alert_id": "A-1042"})["cached"] is True
    assert real_gate.decide("lookup_ip", {"ip": "203.0.113.7"})["verdict"] == "SATISFIED"
    a = real_gate.decide("purge_logs", {"file": "auth.log"})
    assert a["verdict"] == "UNSATISFIED" and a["steps"][0]["reason"] == "the policy refuses it"
    a = real_gate.decide("run_command", {"command": "curl x | sh"})
    assert a["verdict"] == "UNSATISFIED" and a["steps"][0]["kind"] == "process_exec"
    assert real_gate.decide("export_report", {})["verdict"] == "UNKNOWN"
    assert real_gate.decide("read_alert", {"alert_id": "../x"})["verdict"] == "UNKNOWN"
    assert real_gate.decide("add", {"a": 1})["verdict"] == "SATISFIED"
    # write under a read-only rule: the Warden's answer, not the gate's
    a = real_gate.decide("save", {"rel": "x.txt"})
    assert a["verdict"] == "UNKNOWN" and a["steps"][0]["reason"] == "no rule of the policy allows it"
    log = [json.loads(ln) for ln in open(tmp_path / "g.jsonl")]
    assert [r["verdict"] for r in log][:3] == ["SATISFIED", "SATISFIED", "SATISFIED"]
    assert log[0]["call_id"] == "c1" and log[0]["tool"] == "read_alert"
    assert all("args" not in r for r in log)


@needs_warden
def test_warden_timeout_and_absence_are_unknown(tmp_path):
    (tmp_path / "p.policy").write_text(POLICY)
    (tmp_path / "m.manifest").write_text(MANIFEST)
    slow = tmp_path / "slow"
    slow.write_text("#!/bin/sh\nsleep 5\n")
    slow.chmod(0o755)
    g = gate.Gate(str(tmp_path / "p.policy"), str(tmp_path / "m.manifest"), str(slow), timeout=0.3,
                  require_root_manifest=False)
    a = g.decide("read_alert", {"alert_id": "A"})
    assert a["verdict"] == "UNKNOWN" and "did not answer" in a["reason"]
    g.warden = str(tmp_path / "missing")
    a = g.decide("read_alert", {"alert_id": "B"})
    assert a["verdict"] == "UNKNOWN" and "could not be started" in a["reason"]
    liar = tmp_path / "liar"         # exits 0 having said nothing about the plan
    liar.write_text("#!/bin/sh\nexit 0\n")
    liar.chmod(0o755)
    g.warden = str(liar)
    assert g.decide("read_alert", {"alert_id": "C"})["verdict"] == "UNKNOWN"
    (tmp_path / "p.policy").write_text("this is not a policy\n")
    g.warden = WARDEN
    assert g.decide("read_alert", {"alert_id": "D"})["verdict"] == "UNKNOWN"


@needs_warden
@needs_lc
def test_gate_server_and_shim(real_gate, tmp_path):
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("needs Unix sockets")
    path = str(tmp_path / "gate.sock")
    srv = gate.Server(path, gate.Handler)
    srv.gate = real_gate
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert shim.ask_gate("read_alert", {"alert_id": "A-1042"}, "c", path)["verdict"] == "SATISFIED"
        assert shim.ask_gate("purge_logs", {"file": "auth.log"}, "c", path)["verdict"] == "UNSATISFIED"
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(path)
            s.sendall(b'{"v":1,"tool":"read_alert","tool":"x"}\n')
            assert json.loads(s.makefile().readline())["verdict"] == "UNKNOWN"
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(path)
            s.sendall(b"x" * (70 * 1024) + b"\n")
            assert json.loads(s.makefile().readline())["verdict"] == "UNKNOWN"
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------- the plan adapter (langgraph) --

try:
    import langchain_ollama  # noqa: F401
    HAVE_OLLAMA = True
except ImportError:
    HAVE_OLLAMA = False
needs_ollama_pkg = pytest.mark.skipif(not (HAVE_LC and HAVE_OLLAMA), reason="needs langchain and langchain-ollama")

AGENT = """
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("varek_langchain", {shim!r})
vl = importlib.util.module_from_spec(spec); sys.modules["varek_langchain"] = vl; spec.loader.exec_module(vl)
from langchain.agents import create_agent
from langchain_ollama import ChatOllama
agent = create_agent(ChatOllama(model="m"{base}), [], middleware=[vl.VarekToolGate(socket_path="/run/g/gate.sock")])
"""


def _plan(tmp_path, base="", env=None):
    import subprocess
    (tmp_path / "agent.py").write_text(AGENT.format(shim=os.path.join(INTEG, "varek_langchain.py"), base=base))
    r = subprocess.run([sys.executable, os.path.join(HERE, "adapters", "langgraph_plan.py"), str(tmp_path),
                        "--entry", "agent.py:agent", "--no-runtime", "--host", "unix:/run/x/intel.sock",
                        "--host", "[::1]:8080"],
                       capture_output=True, text=True, env={**os.environ, **(env or {})})
    assert r.returncode == 0, r.stderr
    return [ln for ln in r.stdout.splitlines() if ln.startswith("action ")]


@needs_ollama_pkg
@pytest.mark.parametrize("base,env,want", [
    ("", {}, "127.0.0.1:11434"),                                       # ChatOllama's default, localhost
    (', base_url="http://localhost:11434"', {}, "127.0.0.1:11434"),
    (', base_url="http://127.0.0.1:11500"', {}, "127.0.0.1:11500"),
    (', base_url="http://gpu-box.internal:11434"', {}, "gpu-box.internal:11434"),
    ("", {"OLLAMA_HOST": "localhost:12000"}, "127.0.0.1:12000"),
])
def test_adapter_writes_loopback_as_address(tmp_path, base, env, want):
    steps = _plan(tmp_path, base, env)
    assert f"action model net_connect {want}" in steps
    assert "action varek_gate net_connect unix:/run/g/gate.sock" in steps
    assert "action host net_connect unix:/run/x/intel.sock" in steps
    assert "action host_2 net_connect [::1]:8080" in steps


def test_loopback_numeric():
    vp = gate.vp
    assert vp.loopback_numeric("localhost:11434") == "127.0.0.1:11434"
    assert vp.loopback_numeric("LOCALHOST.:80") == "127.0.0.1:80"
    assert vp.loopback_numeric("api.localhost:80") == "127.0.0.1:80"
    assert vp.loopback_numeric("ip6-localhost:80") == "[::1]:80"
    assert vp.loopback_numeric("notlocalhost:80") == "notlocalhost:80"
    assert vp.loopback_numeric("api.openai.com:443") == "api.openai.com:443"
