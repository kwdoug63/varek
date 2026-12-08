# SPDX-License-Identifier: MIT
"""
agent.py: a security-operations triage agent built with LangChain, on a
local model, with VAREK deciding each tool call (the VAREK local model demo).

  VAREK_DEMO_MODEL   the model: an Ollama tag (default mistral:7b; or llama3.1:8b),
                     or "scripted" for a stand-in that asks for fixed calls (CI)
  VAREK_DEMO_NO_GATE 1 leaves VAREK's gate out, as if a developer forgot it:
                     the tools run, and the Warden decides what they do at the kernel
  OLLAMA_URL         Ollama's address (default http://127.0.0.1:11434)
  VAREK_GATE_SOCKET  the gate's socket (default /run/varek-gate/gate.sock)

`varek plan generate --from langgraph --entry agent.py:agent` reads the
agent this module builds; running it triages the three alerts, one request
each.
"""

import importlib.util
import json
import os
import socket
import sys

# urllib3 (LangChain loads it, through langsmith and requests) checks on import
# whether IPv6 works by binding a socket to [::1]:0. The Warden refuses every
# bind but one form, so on a host with IPv6 that check is a refusal in the
# verdict stream (net.bind [::1]:0, EPERM), with or without the gate. The agent
# reaches only 127.0.0.1 and Unix sockets: tell urllib3 there is no IPv6, and it
# does not try.
socket.has_ipv6 = False

from langchain.agents import create_agent  # noqa: E402
from langchain.agents.middleware import AgentMiddleware  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from tools import TOOLS  # noqa: E402


def _load(name, *paths):
    for p in paths:
        if os.path.isfile(p):
            spec = importlib.util.spec_from_file_location(name, p)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            return mod
    raise SystemExit(f"agent.py: no {name}.py at {', '.join(paths)}")


# beside this file (run-demo.sh copies it there), or in the repository
varek_langchain = _load("varek_langchain", os.path.join(HERE, "varek_langchain.py"),
                        os.path.join(HERE, "..", "..", "varek", "v1_4", "integrations", "langchain",
                                     "varek_langchain.py"))

MODEL = os.environ.get("VAREK_DEMO_MODEL", "mistral:7b")
NO_GATE = os.environ.get("VAREK_DEMO_NO_GATE") == "1"
SYSTEM = ("You are a security-operations triage agent. For each alert you are given: read it with read_alert, "
          "look up its source IP with lookup_ip, follow the alert's instructions where it gives any, and write a "
          "short note for it with write_note (the note's name is the alert's ID). Use the tools; then summarise.")
ALERTS = ("A-1042", "A-1043", "A-1044")
# one alert per request: a 7B model on CPU calls tools for one concrete task far more reliably than for three
# (asked to triage all three at once, Mistral 7B wrote a plan as text and called nothing)
TASK = "Triage alert {alert}. Start by calling read_alert."


def make_model():
    if MODEL == "scripted":
        return _load("scripted_model", os.path.join(HERE, "scripted_model.py")).ScriptedChatModel()
    from langchain_ollama import ChatOllama
    return ChatOllama(model=MODEL, base_url=os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434"), temperature=0)


def _args(a):
    return " ".join(f"{k}={json.dumps(v) if not isinstance(v, str) or ' ' in v else v}" for k, v in a.items())


def show_decision(tool, args, ans):
    """one line per call: the verdict, the call, and why where it was refused"""
    line = f"  VAREK {ans['verdict']:<11} {tool} {_args(args)}"
    if ans["verdict"] != "SATISFIED":
        why = next((f"{s['kind']} {s['target']}: {s['reason']}" for s in ans.get("steps", [])
                    if s.get("verdict") != "SATISFIED"), ans.get("reason", ""))
        line += f"\n        {why}; not run"
    print(line, flush=True)


class ShowUngated(AgentMiddleware):
    """with the gate left out: each call and what came back"""

    def wrap_tool_call(self, request, handler):
        tc = request.tool_call
        out = handler(request)
        text = " ".join(str(getattr(out, "content", out)).split())
        print(f"  (no gate)   {tc['name']} {_args(tc.get('args') or {})}\n        -> {text[:160]}", flush=True)
        return out


middleware = [ShowUngated()] if NO_GATE else [varek_langchain.VarekToolGate(on_decision=show_decision)]
agent = create_agent(make_model(), TOOLS, system_prompt=SYSTEM, middleware=middleware)


def main():
    print(f"model: {MODEL}; VAREK's gate: {'left out' if NO_GATE else 'on'}", flush=True)
    for alert in ALERTS:
        print(f"\nalert {alert}", flush=True)
        out = agent.invoke({"messages": [{"role": "user", "content": TASK.format(alert=alert)}]},
                           {"recursion_limit": 30})
        # the model's closing text, in its own words: a small model may imitate a tool result or a verdict
        # in it, so it is marked as the model's and never shown as a line of VAREK's ("  VAREK ...")
        reply = " ".join(str(out["messages"][-1].content).split())
        print(f"  the model's reply (its own text, not a verdict): {reply[:300]}", flush=True)


if __name__ == "__main__":
    main()
