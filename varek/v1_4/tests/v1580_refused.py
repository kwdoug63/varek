#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1580_refused.py: a person who may approve nothing reads why (v1.58).

The Warden answers such a peer at once and closes, before its request is
read. The client's send, or its read, can then fail; the answer waits on the
socket all the same. `varek`, the approval relay and its bridge, each against
a stand-in for the approvers' socket, in both orders, forced:

  closed    answered and closed before the client sends (EPIPE)
  unread    answered and closed with the request unread (ECONNRESET)

With no answer the failure is reported; an answer cut off by silence is a
timeout, not an answer.

    v1580_refused.py        (prints PASS / FAIL lines)
"""
import importlib.machinery
import importlib.util
import os
import select
import shutil
import socket
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
TOOLS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")
sys.path.insert(0, TOOLS)
WHY = "refused: not an approver in this run"
RUN = "0" * 32
REAL = socket.socket
n = failed = 0


def load(name, file):
    ld = importlib.machinery.SourceFileLoader(name, os.path.join(TOOLS, file))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, ld))
    sys.modules[name] = m
    ld.exec_module(m)
    return m


def check(label, ok, got):
    global n, failed
    n += 1
    failed += not ok
    print(f"  {'PASS' if ok else 'FAIL'}   {label}{'' if ok else ': ' + repr(got)}")


def against(path, how, answer, ask):
    """ask()'s text, its one connection answered and closed as `how` says"""
    ls = REAL(socket.AF_UNIX)
    ls.bind(path)
    ls.listen(1)
    closed, asked = threading.Event(), threading.Event()

    class Client(REAL):
        def connect(self, addr):
            super().connect(addr)
            if how == "closed":
                closed.wait(10)             # the stand-in is done with it before the send

        def settimeout(self, t):
            super().settimeout(min(t, 1))

    def one():
        c, _ = ls.accept()
        if how == "unread":
            select.select([c], [], [], 10)  # the request has come, and stays unread
        c.sendall(answer)
        if how == "silent":
            asked.wait(10)
        c.close()
        closed.set()
    t = threading.Thread(target=one, daemon=True)
    t.start()
    socket.socket = Client
    try:
        got = ask()
    except Exception as e:                  # a client that fails is the finding
        got = f"{type(e).__name__}: {e}"
    finally:
        socket.socket = REAL
        asked.set()
        t.join(10)
        ls.close()
        os.unlink(path)
    return got[1] if isinstance(got, tuple) else got


def main():
    d = tempfile.mkdtemp(prefix="varek_v1580r.")
    try:
        varek = load("varek_cli", "varek")
        relay = load("varek_approval_relay", "varek_approval_relay.py")
        bridge = load("varek_relay_bridge", "varek_relay_bridge.py")
        path = os.path.join(d, RUN + ".sock")
        varek.APV_DIR = d
        rl = relay.Relay.__new__(relay.Relay)
        rl.c, rl.lock, rl.props = {"socket_dir": d}, threading.Lock(), {}
        br = bridge.Bridge({"node_approvals": path, "bridge_key": b"k" * 32}, "node1", "10.0.0.1:1")
        bridge.bridge_verify = lambda *a: ("node1", "10.0.0.1:1")       # the signature is test_v1340.sh's
        sig = iter(range(100))
        s = {"run": RUN, "verb": "approve", "id": "a" * 16, "chat": "x"}
        for who, ask in (
                ("varek", lambda: varek.apv_ask(RUN, "pending")),
                ("the approval relay", lambda: rl.answer(s, "token")),
                ("the relay's bridge", lambda: br.answer({"X-Varek-Signature": str(next(sig))},
                                                         f"run {RUN}\napprove x\n".encode()))):
            for how, words in (("closed", "before its request is sent"), ("unread", "with its request unread")):
                got = against(path, how, WHY.encode(), ask)
                check(f"{who}, refused and closed {words}, reads the Warden's reason", got == WHY, got)
            got = against(path, "closed", b"", ask)
            check(f"{who}, closed with no answer, says what failed", str(got).endswith("Broken pipe"), got)
            got = against(path, "silent", b"approved", ask)
            check(f"{who}, an answer cut off by silence: a refusal, not that answer",
                  str(got).startswith("refused: ") and "approved" not in got, got)
    finally:
        shutil.rmtree(d)
    print(f"v1580_refused: {n} checks, {'FAILED' if failed else 'all passed'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
