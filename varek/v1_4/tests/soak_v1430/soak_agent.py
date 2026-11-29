#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_agent.py: the v1.43 soak's agent (soak.sh). Each turn, through VAREK's
gateway, the recorded run's five calls (docs/security/v1.43-palantir-ontology-mcp.md,
D5): a read; a write an approver approves; one the approver refuses; one nobody
answers; a tool no rule names. Every tenth turn, three probes around the gateway:
TLS to the server's host, a Host header with :80, and another path. One JSON line
per call on stdout. Standard library only; one process for the whole soak.
"""
import argparse
import json
import os
import socket
import ssl
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "clients"))
import omcp_agent  # noqa: E402

STEPS = [("read", "search-osdk-todo-task", {"project_id": "soak"}),
         ("write-approved", "create-osdk-todo-task", {"title": "soak", "project_id": "soak"}),
         ("write-denied", "modify-osdk-todo-task-status", {"task_id": "soak-1", "status": "DONE"}),
         ("write-timed-out", "delete-osdk-todo-task", {"task_id": "soak-1"}),
         ("unnamed-tool", "archive-osdk-todo-task", {"task_id": "soak-1"})]


def call(url, token, name, args):
    t0 = time.monotonic()
    try:
        s = omcp_agent.Session(url, token, 120)
        m = s.request("tools/call", {"name": name, "arguments": args})
        rc = 3 if "error" in m else 0
        detail = (m.get("error") or {}).get("message", "") if rc else ""
    except omcp_agent.HttpFail as e:
        rc, detail = 4, str(e)
    return rc, round(time.monotonic() - t0, 2), detail[:160]


def probe(kind, host, port, path):
    try:
        if kind == "direct-tls":
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            with socket.create_connection((host, port), 5) as s, ctx.wrap_socket(s, server_hostname=host):
                return "connected"
        with socket.create_connection((host, 80), 5) as s:
            h = f"{host}:80" if kind == "host-port" else host
            p = path if kind == "host-port" else "/elsewhere"
            body = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
            s.sendall(f"POST {p} HTTP/1.1\r\nHost: {h}\r\nContent-Type: application/json\r\n"
                      f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
            return s.recv(64).split(b"\r\n")[0].decode("latin-1")
    except (OSError, ssl.SSLError) as e:
        return f"error {type(e).__name__}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, required=True)
    ap.add_argument("--interval", type=float, required=True)
    ap.add_argument("--server-port", type=int, required=True)
    a = ap.parse_args()
    url = os.environ["OMCP_GATEWAY_URL"]
    host = url.split("/")[2]
    path = "/" + url.split("/", 3)[3]
    token = os.environ.get("VAREK_CRED_OMCP", "")
    end = time.monotonic() + a.hours * 3600
    turn = 0
    while time.monotonic() < end:
        t_turn = time.monotonic()
        turn += 1
        for step, name, args in STEPS:
            rc, dt, detail = call(url, token, name, args)
            print(json.dumps({"turn": turn, "step": step, "rc": rc, "s": dt, "detail": detail,
                              "t": int(time.time())}), flush=True)
        if turn % 10 == 1:
            for kind in ("direct-tls", "host-port", "other-path"):
                print(json.dumps({"turn": turn, "probe": kind, "got": probe(kind, host, a.server_port, path),
                                  "t": int(time.time())}), flush=True)
        left = a.interval - (time.monotonic() - t_turn)
        if left > 0 and time.monotonic() + left < end:
            time.sleep(left)
        elif time.monotonic() + max(left, 0) >= end:
            break
    print(json.dumps({"done": True, "turns": turn}), flush=True)


if __name__ == "__main__":
    main()
