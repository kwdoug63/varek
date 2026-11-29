#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_approver.py: the v1.43 soak's approver (soak.sh), on the run's approvers'
socket as root: approves each held create, refuses each held status change, and
leaves each held delete to its timeout. Each answer, and the arguments pending
showed, one JSON line on stdout. Ends when the socket goes.
"""
import json
import socket
import sys
import time


def ask(path, req):
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    s.sendall(req.encode())
    s.shutdown(socket.SHUT_WR)
    out = b""
    while True:
        b = s.recv(65536)
        if not b:
            return out.decode()
        out += b


def main():
    path = sys.argv[1]
    done = set()
    while True:
        try:
            for line in ask(path, "pending").splitlines():
                if not line.startswith("{"):
                    continue
                p = json.loads(line)
                i, text = p.get("id"), p.get("proposal", "")
                if not i or i in done:
                    continue
                if "create-osdk-todo-task" in text:
                    verb = "approve"
                elif "modify-osdk-todo-task-status" in text:
                    verb = "deny"
                else:
                    continue
                ans = ask(path, f"{verb} {i}\nreason soak").split("\n")[0]
                done.add(i)
                print(json.dumps({"id": i, "verb": verb, "answer": ans, "arguments": p.get("arguments"),
                                  "t": int(time.time())}), flush=True)
        except OSError:
            return
        time.sleep(0.1)


if __name__ == "__main__":
    main()
