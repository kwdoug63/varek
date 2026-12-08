# SPDX-License-Identifier: MIT
"""
varek_langchain.py: VAREK's tool-call gate for LangChain and LangGraph (v1.50).

VAREK decides each tool call the agent's model asks for: the call goes to
VAREK's gate (varek_gate.py), and the tool starts only when the verdict is
SATISFIED. UNSATISFIED and UNKNOWN are refused: the tool is
not run, and the model is given the verdict and its reason as the tool's
result (a ToolMessage with status "error"), so the agent can carry on.

This module decides nothing: it asks the gate and obeys. The gate has the
Warden decide each call under the run's policy, and the Warden decides
again, at the kernel, whatever the tool really opens, dials or launches.

LangChain 1.x (create_agent), as middleware:

    from varek_langchain import VarekToolGate
    agent = create_agent(model, tools, middleware=[VarekToolGate()])

LangGraph's ToolNode (create_react_agent, or a graph of your own):

    from varek_langchain import varek_wrap_tool_call, varek_awrap_tool_call
    ToolNode(tools, wrap_tool_call=varek_wrap_tool_call, awrap_tool_call=varek_awrap_tool_call)

The gate's socket: VAREK_GATE_SOCKET, default /run/varek-gate/gate.sock.
A gate that cannot be reached, does not answer in time, or answers what
this module cannot read: UNKNOWN, and the tool is not run.

Tested with langchain 1.5.2, langchain-core 1.8.3, langgraph 1.2.20 and
langgraph-prebuilt 1.1.3. Needs nothing beyond them and Python's standard
library.
"""

import asyncio
import json
import os
import socket
import uuid

from langchain_core.messages import ToolMessage

try:                                    # LangChain 1.x; the ToolNode functions below need only langchain-core
    from langchain.agents.middleware import AgentMiddleware
except ImportError:                     # pragma: no cover
    AgentMiddleware = object

DEFAULT_SOCKET = "/run/varek-gate/gate.sock"
VERDICTS = ("SATISFIED", "UNSATISFIED", "UNKNOWN")
MAX_ANSWER = 1024 * 1024


def _unknown(reason):
    return {"v": 1, "verdict": "UNKNOWN", "steps": [], "reason": reason}


def _connect(path):
    """a connected socket to the gate: a Unix socket, or (for tests where a
    Python has no AF_UNIX) tcp:HOST:PORT"""
    if path.startswith("tcp:"):
        host, _, port = path[4:].rpartition(":")
        return socket.create_connection((host, int(port)))
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
    except BaseException:
        s.close()
        raise
    return s


def ask_gate(tool, args, call_id=None, socket_path=None, timeout=10.0):
    """the gate's answer to one call (a dict with "verdict"); UNKNOWN for
    anything that is not a well-formed answer"""
    path = socket_path or os.environ.get("VAREK_GATE_SOCKET") or DEFAULT_SOCKET
    try:
        req = json.dumps({"v": 1, "tool": tool, "args": args if args is not None else {},
                          **({"call_id": str(call_id)[:128]} if call_id else {})},
                         separators=(",", ":"), allow_nan=False) + "\n"
    except (TypeError, ValueError) as e:
        return _unknown(f"the call's arguments cannot be sent to the gate as JSON ({e})")
    try:
        s = _connect(path)
    except OSError as e:
        return _unknown(f"VAREK's gate cannot be reached at {path} ({e.strerror or e})")
    try:
        s.settimeout(timeout)
        s.sendall(req.encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_ANSWER:
                return _unknown("the gate's answer is too long")
    except socket.timeout:
        return _unknown(f"the gate did not answer in {timeout:g} s")
    except OSError as e:
        return _unknown(f"the connection to the gate failed ({e.strerror or e})")
    finally:
        s.close()
    if not buf.endswith(b"\n"):
        return _unknown("the gate closed the connection without an answer")
    try:
        ans = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _unknown("the gate's answer is not JSON")
    if not isinstance(ans, dict) or ans.get("v") != 1 or ans.get("verdict") not in VERDICTS:
        return _unknown("the gate's answer is not one this module reads")
    if not isinstance(ans.get("steps", []), list):
        return _unknown("the gate's answer is not one this module reads")
    return ans


def explain(ans):
    """one or two sentences for the model: the verdict, and why"""
    v = ans["verdict"]
    whys = []
    for s in ans.get("steps") or []:
        if isinstance(s, dict) and s.get("verdict") != "SATISFIED":
            what = f'{s.get("kind", "?")} {s.get("target", "?")}'
            if s.get("open") and s.get("open") != "read":
                what += " (write)"
            whys.append(f'{what}: {s.get("reason", "no reason given")}')
    if not whys and ans.get("reason"):
        whys.append(str(ans["reason"]))
    return f"VAREK: {v}. " + ("; ".join(whys) + ". " if whys else "") + "This tool was not run."


def _call_parts(request):
    tc = request.tool_call
    return tc.get("name"), tc.get("args") or {}, tc.get("id")


def _refusal(request, ans):
    name, _, call_id = _call_parts(request)
    return ToolMessage(content=explain(ans), tool_call_id=call_id or "", name=name, status="error",
                       artifact={"varek": ans})


class _Gate:
    def __init__(self, socket_path=None, timeout=10.0, on_decision=None):
        self.socket_path, self.timeout, self.on_decision = socket_path, timeout, on_decision

    def ask(self, request):
        name, args, call_id = _call_parts(request)
        ans = ask_gate(name, args, call_id or uuid.uuid4().hex, self.socket_path, self.timeout)
        if self.on_decision:
            try:
                self.on_decision(name, args, ans)
            except Exception:
                pass                     # a display hook never changes the verdict
        return ans

    def wrap(self, request, handler):
        ans = self.ask(request)
        if ans["verdict"] != "SATISFIED":
            return _refusal(request, ans)
        return handler(request)

    async def awrap(self, request, handler):
        ans = await asyncio.to_thread(self.ask, request)
        if ans["verdict"] != "SATISFIED":
            return _refusal(request, ans)
        return await handler(request)


class VarekToolGate(AgentMiddleware):
    """LangChain 1.x middleware: every tool call decided by VAREK first

    socket_path: the gate's socket (default VAREK_GATE_SOCKET, then
    /run/varek-gate/gate.sock); timeout: seconds to wait for its answer;
    on_decision(tool, args, answer): called with each answer (for display)
    """

    def __init__(self, socket_path=None, timeout=10.0, on_decision=None):
        super().__init__()
        self.varek_gate = _Gate(socket_path, timeout, on_decision)
        # what `varek plan generate --from langgraph` reads to write the gate's socket into the plan
        self.varek_gate_socket = socket_path or os.environ.get("VAREK_GATE_SOCKET") or DEFAULT_SOCKET

    def wrap_tool_call(self, request, handler):
        return self.varek_gate.wrap(request, handler)

    async def awrap_tool_call(self, request, handler):
        return await self.varek_gate.awrap(request, handler)


_default = _Gate()


def varek_wrap_tool_call(request, execute):
    """for LangGraph's ToolNode(wrap_tool_call=...)"""
    return _default.wrap(request, execute)


async def varek_awrap_tool_call(request, execute):
    """for LangGraph's ToolNode(awrap_tool_call=...)"""
    return await _default.awrap(request, execute)


def tool_node_wrappers(socket_path=None, timeout=10.0, on_decision=None):
    """(wrap_tool_call, awrap_tool_call) for a ToolNode, with a socket or display hook of their own"""
    g = _Gate(socket_path, timeout, on_decision)
    return g.wrap, g.awrap
