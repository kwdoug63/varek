#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
fake_ollama.py: a stand-in for Ollama's chat API (POST /api/chat), for
tests/test_v1500.sh: it answers each turn with the next tool calls of a
fixed script (the demo's, examples/local-llama/scripted_model.py, for the
alert the request names), then with text. It lets the test run the demo agent through langchain-ollama's
real client (ChatOllama, its HTTP to 127.0.0.1:11434) where no model is
installed. It is no model: it reads only how many turns the agent has had.

  fake_ollama.py [--port 11434] [--log FILE]
"""

import argparse
import importlib.util
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "scripted_model_data", os.path.join(HERE, "..", "..", "..", "examples", "local-llama", "scripted_model.py"))
SCRIPT = None


def script():
    global SCRIPT
    if SCRIPT is None:
        # the script's data only (the module imports langchain_core, which this test's Python may not have)
        src = open(spec.origin, encoding="utf-8").read()
        start = src.index("DEMO_SCRIPT = {")
        end = src.index("\n}\n", start) + 3
        ns = {}
        exec(compile(src[start:end], spec.origin, "exec"), ns)
        SCRIPT = ns["DEMO_SCRIPT"]
    return SCRIPT


class Handler(BaseHTTPRequestHandler):
    log_file = None

    def log_message(self, *a):
        pass

    def do_GET(self):                       # the client's version or tags check, if it makes one
        body = json.dumps({"version": "0.0.0-varek-test", "models": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        req = json.loads(self.rfile.read(n) or b"{}")
        msgs = req.get("messages", [])
        turn = sum(1 for m in msgs if m.get("role") == "assistant")
        first = next((m.get("content", "") for m in msgs if m.get("role") == "user"), "")
        steps = next((t for alert, t in script().items() if alert in first), [])
        if turn < len(steps):
            msg = {"role": "assistant", "content": "",
                   "tool_calls": [{"function": {"name": t, "arguments": a}} for t, a in steps[turn]]}
        else:
            msg = {"role": "assistant", "content": "Triage done for this alert (fake_ollama)."}
        if self.log_file:
            with open(self.log_file, "a") as f:
                f.write(json.dumps({"path": self.path, "model": req.get("model"), "turn": turn,
                                    "tools": [t["function"]["name"] for t in req.get("tools") or []]}) + "\n")
        out = {"model": req.get("model", "?"), "created_at": "2026-12-08T00:00:00Z", "message": msg,
               "done": True, "done_reason": "stop", "total_duration": 1, "load_duration": 1,
               "prompt_eval_count": 1, "prompt_eval_duration": 1, "eval_count": 1, "eval_duration": 1}
        body = (json.dumps(out) + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=11434)
    ap.add_argument("--log")
    a = ap.parse_args()
    Handler.log_file = a.log
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
