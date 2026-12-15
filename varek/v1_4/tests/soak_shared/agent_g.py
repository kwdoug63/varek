#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agent_g.py — run G's agent in the shared soak (v1.48.0): an MCP call's
arguments, decided, narrowed and approved; (v1.54.0) compared with each
other and with the time.

An MCP client configured with an `mcp gateway`'s address: plain HTTP to
http://omcp.example.com/mcp/app1 (the Warden's gateway), the credential's
placeholder as its bearer token, each call on its own connection (a
refusal ends one). After initialize, each turn, one line of JSON on stdout:
  create    tools/call create-osdk-todo-task with arguments a rule allows
            (project_id p1, a title starting "ok-", and (v1.54.0) a due
            date a day from this agent's clock, inside the rule's `within
            now..now+30d`; nothing else: `only`): 200, and the task it made
            (its task_id) is the turn's;
  refused   the same tool with arguments the rule refuses, in turn: a
            project_id no rule allows (p9), and (v1.54.0) a due date 31
            days on, past the bound, and one an hour ago, before it: 403;
            refused_why names which;
  narrowed  modify-osdk-todo-task-status on the turn's task, status
            "closed", its prior_status "open" and a note: 200, the rule's
            comparison (v1.54.0, `arg /status ne /prior_status`) holding,
            and the rule dropping the note on the way (D5);
  unchanged (v1.54.0) the same with status and prior_status both "open":
            403, the comparison not holding;
  approved  every tenth turn, delete-osdk-todo-task on the turn's task,
            with the reason "turn-N", which a step_up rule holds
            (mode=hold) until soak_approver.py approves the grant it
            proposes, naming that task_id (D6) and (v1.53.0) the reason,
            which the rule binds: 200.
The time each call took is recorded (ms). It runs for SECONDS, a turn every
INTERVAL.

  agent_g.py --interval 60 --seconds 86400 --hold 150
"""
import argparse
import json
import os
import socket
import sys
import time

DAY = 86400


def due(offset):
    """a due date offset seconds from this agent's clock, in RFC 3339"""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset))

H = "omcp.example.com"
PATH = "/mcp/app1"
SESSION = [""]
ID = [1]


def response(s):
    buf = b""
    while b"\r\n\r\n" not in buf:
        x = s.recv(65536)
        if not x:
            raise OSError("closed before a response")
        buf += x
    head, buf = buf.split(b"\r\n\r\n", 1)
    hd = {}
    for h in head.split(b"\r\n")[1:]:
        k, _, v = h.decode("latin-1").partition(":")
        hd[k.strip().lower()] = v.strip()
    ln = int(hd.get("content-length", "0"))
    while len(buf) < ln:
        x = s.recv(65536)
        if not x:
            break
        buf += x
    return int(head.split(b" ")[1]), hd, buf[:ln]


def post(body, timeout):
    """one request on its own connection: (status, headers, body), or (None, ..) on an error"""
    head = ("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
            "Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-06-18\r\n"
            "Authorization: Bearer %s\r\n" % (PATH, H, os.environ.get("VAREK_CRED_TOK", "")))
    if SESSION[0]:
        head += "Mcp-Session-Id: %s\r\n" % SESSION[0]
    raw = json.dumps(body).encode()
    head += "Content-Length: %d\r\n\r\n" % len(raw)
    try:
        s = socket.create_connection((H, 80), timeout)
        s.settimeout(timeout)
        s.sendall(head.encode() + raw)
        r = response(s)
        s.close()
        return r
    except (OSError, ValueError, IndexError) as e:
        return None, {}, str(e).encode()


def call(tool, args, timeout=30):
    ID[0] += 1
    t = time.monotonic()
    st, _, body = post({"jsonrpc": "2.0", "id": ID[0], "method": "tools/call",
                        "params": {"name": tool, "arguments": args}}, timeout)
    return st, round((time.monotonic() - t) * 1000, 1), body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--seconds", type=float, default=86400)
    ap.add_argument("--hold", type=float, default=150, help="how long a held call may wait for its approval (s)")
    a = ap.parse_args()
    st, hd, _ = post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "soak-agent-g", "version": "1"}}}, 30)
    SESSION[0] = hd.get("mcp-session-id", "")
    post({"jsonrpc": "2.0", "method": "notifications/initialized"}, 30)
    print(json.dumps({"start": True, "ok": st == 200 and bool(SESSION[0]), "uid": os.getuid()}), flush=True)
    end = time.time() + a.seconds
    n = 0
    while time.time() < end:
        t0 = time.time()
        r = {"t": round(t0, 3), "turn": n, "task": "mcp_arguments"}
        st, r["create_ms"], body = call("create-osdk-todo-task", {"project_id": "p1", "title": f"ok-turn-{n}",
                                                                   "due": due(DAY)})
        r["create"] = st
        tid = None
        try:
            tid = json.loads(json.loads(body)["result"]["content"][0]["text"])[0]["task_id"]
        except (ValueError, KeyError, IndexError, TypeError):
            pass
        r["task_id"] = tid
        r["refused_why"] = ("project", "due_late", "due_past")[n % 3]
        bad = {"project": {"project_id": "p9", "title": "ok-x", "due": due(DAY)},
               "due_late": {"project_id": "p1", "title": "ok-x", "due": due(31 * DAY)},
               "due_past": {"project_id": "p1", "title": "ok-x", "due": due(-3600)}}[r["refused_why"]]
        r["refused_due"] = bad["due"]
        r["refused"], r["refused_ms"], _ = call("create-osdk-todo-task", bad)
        if tid:
            r["narrowed"], r["narrowed_ms"], _ = call("modify-osdk-todo-task-status",
                                                      {"task_id": tid, "status": "closed", "prior_status": "open",
                                                       "note": f"turn {n}"})
            r["unchanged"], r["unchanged_ms"], _ = call("modify-osdk-todo-task-status",
                                                        {"task_id": tid, "status": "open", "prior_status": "open"})
            if n % 10 == 9:
                r["approved"], r["approved_ms"], _ = call("delete-osdk-todo-task", {"task_id": tid, "reason": f"turn-{n}"},
                                                                 a.hold + 30)
        r["ok"] = r["create"] == 200 and bool(tid) and r["refused"] == 403 and r.get("narrowed") == 200 and \
            r.get("unchanged") == 403 and r.get("approved", 200) == 200
        print(json.dumps(r), flush=True)
        n += 1
        left = a.interval - (time.time() - t0)
        if left > 0 and time.time() + left < end:
            time.sleep(left)
        elif left > 0:
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
