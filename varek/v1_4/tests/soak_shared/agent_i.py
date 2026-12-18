#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agent_i.py — run I of the shared soak (v1.56.0,
docs/security/v1.56-copilot-studio.md, D13): a stand-in for Copilot Studio
(tests/v1560_standins.py's Sender), posting to the front (`varek hooks serve
--platform copilot`), which asks `warden --decide-hooks`, each request with
an Entra token minted from the stand-in Entra (`v1560_standins.py entra`,
its keys in --entra DIR). One turn every interval; each post a JSON line in
OUT, with what it must get.

Each turn:
  - one tool call, in a fixed rotation of five (point 2):
      0 allowed (cycling: a prebuilt tool, a connector's with the arguments
        its rule wants, a flow's with a number in its range),
      1 refused by a deny rule (reasonCode 2),
      2 a connector's call with a bcc, which its rule refuses (no rule
        allows it: 1),
      3 a flow's with a number out of its range (1),
      4 a tool of a type no address maps (4);
    its token signed by the tenant's two keys in turn (k1, k2: point 5);
  - a request with a bad token, in a rotation of four (point 4): expired,
    another application's, another audience's, none: each 401, nothing
    decided;
  - every tenth turn: /validate with a good token (200 OK, point 4), and a
    step_up call (point 3): blocked (3) and its grant proposed; once the
    approver has approved it, the call again, allowed under the grant;
  - every hundredth turn (from turn 0, point 6): another tenant's agent and
    an environment the hook line doesn't list (each 5), and a body that
    can't be read (4).

  agent_i.py --url BASE --entra DIR --tenant UUID --app UUID --aud AUD --approvals FILE
             --interval S --seconds S --out FILE
"""
import argparse
import json
import os
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))                 # tests/: v1560_standins
from v1560_standins import Entra, Sender, request  # noqa: E402

OTHER_TENANT = "ffffffff-ffff-ffff-ffff-ffffffffffff"
OTHER_APP = "11111111-2222-3333-4444-555555555555"
ENV, AGENT = "env-soak", "agent-soak"


def rotation(turn):
    """(tool id, type, name, inputs, what it must get: block and its reasonCode, or allow)"""
    r, rnd = turn % 5, turn // 5
    if r == 0:
        k = rnd % 3
        if k == 0:
            return "search_web", "PrebuiltToolDefinition", "Search the web", {"query": "varek"}, None
        if k == 1:
            return "send_mail", "ConnectorToolDefinition", "Send an email (V2)", \
                {"to": "bo@contoso.com", "subject": "soak"}, None
        return "run_flow", "FlowToolDefinition", "Run the report flow", {"n": 1 + rnd % 5}, None
    if r == 1:
        return "delete_all", "ConnectorToolDefinition", "Delete all rows", {"table": "accounts"}, 2
    if r == 2:
        return "send_mail", "ConnectorToolDefinition", "Send an email (V2)", \
            {"to": "bo@contoso.com", "bcc": "x@evil.example"}, 1
    if r == 3:
        return "run_flow", "FlowToolDefinition", "Run the report flow", {"n": 9}, 1
    return "frobnicate", "Weird-Type", "A tool of no known type", {}, 4


def main():
    ap = argparse.ArgumentParser()
    for x in ("--url", "--entra", "--tenant", "--app", "--aud", "--approvals", "--out"):
        ap.add_argument(x, required=True)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--seconds", type=float, required=True)
    a = ap.parse_args()
    e = Entra.load(a.entra, a.tenant)
    out = open(a.out, "a", buffering=1)

    def log(**kw):
        out.write(json.dumps({"t": round(time.time(), 3), **kw}, separators=(",", ":")) + "\n")

    s = Sender(a.url, "", timeout=15)

    def post(turn, kind, endpoint, body, token, want, key=None, tool=None):
        corr = f"t{turn}-{kind}-{uuid.uuid4().hex[:8]}"
        try:
            st, ans, ms = s.post(endpoint, body, token=token, corr=corr)
        except OSError as ex:
            st, ans, ms = None, str(ex), None
        r = {"turn": turn, "kind": kind, "endpoint": endpoint, "corr": corr, "status": st,
             "ms": round(ms, 1) if ms else ms, "want": want, "key": key, "tool": tool}
        if isinstance(ans, dict):
            r.update({k: ans.get(k) for k in ("blockAction", "reasonCode", "reason", "isSuccessful", "errorCode")})
            try:
                r["reference_id"] = json.loads(ans.get("diagnostics") or "{}").get("reference_id")
            except (ValueError, AttributeError):
                r["reference_id"] = None
        log(**r)
        return r

    def body(tool_id, ttype, name, inputs, tenant=None, env=ENV, agent=AGENT):
        b = request(tool_id, ttype, name, inputs=inputs, tenant=tenant or a.tenant, env=env, agent=agent)
        return json.dumps(b).encode()

    def good(key):
        return e.mint(a.app, a.aud, kid=key, key=key)

    bad_tokens = [("expired", lambda: e.mint(a.app, a.aud, exp=int(time.time()) - 120)),
                  ("other_app", lambda: e.mint(OTHER_APP, a.aud)),
                  ("other_audience", lambda: e.mint(a.app, "https://other.example.org/copilot")),
                  ("none", lambda: None)]
    t0 = time.time()
    turn = 0
    while time.time() - t0 < a.seconds:
        start = time.time()
        key = ("k1", "k2")[turn % 2]
        tid, ttype, name, inputs, code = rotation(turn)
        post(turn, "rotation", "analyze-tool-execution", body(tid, ttype, name, inputs), good(key),
             {"block": code is not None, "code": code, "rot": turn % 5}, key=key, tool=name)
        what, mk = bad_tokens[turn % 4]
        post(turn, "bad_token", "analyze-tool-execution", body("search_web", "PrebuiltToolDefinition",
                                                               "Search the web", {}), mk(),
             {"status": 401, "why": what})
        if turn % 10 == 0:
            post(turn, "validate", "validate", b"", good(key), {"status": 200})
            pay = ("pay", "FlowToolDefinition", "Pay an invoice", {"invoice": f"inv-{turn}"})
            n0 = sum(1 for ln in open(a.approvals) if '"answer"' in ln) if os.path.exists(a.approvals) else 0
            post(turn, "step_up", "analyze-tool-execution", body(*pay), good(key), {"block": True, "code": 3},
                 tool=pay[2])
            got = False
            for _ in range(int(max(30, a.interval) * 10)):
                n1 = sum(1 for ln in open(a.approvals) if '"answer"' in ln) if os.path.exists(a.approvals) else 0
                if n1 > n0:
                    got = True
                    break
                time.sleep(0.1)
            log(turn=turn, kind="approved", ok=got)
            post(turn, "granted", "analyze-tool-execution", body(*pay), good(key), {"block": False, "grant": True},
                 tool=pay[2])
        if turn % 100 == 0:
            post(turn, "tenant", "analyze-tool-execution",
                 body("search_web", "PrebuiltToolDefinition", "Search the web", {}, tenant=OTHER_TENANT), good(key),
                 {"block": True, "code": 5, "rule": "hook_tenant"})
            post(turn, "scope", "analyze-tool-execution",
                 body("search_web", "PrebuiltToolDefinition", "Search the web", {}, env="env-other"), good(key),
                 {"block": True, "code": 5, "rule": "hook_scope"})
            post(turn, "unreadable", "analyze-tool-execution", b'{"toolDefinition": [', good(key),
                 {"block": True, "code": 4, "rule": "hook_unreadable"})
        log(turn=turn, kind="turn_end", secs=round(time.time() - start, 3))
        turn += 1
        nxt = t0 + turn * a.interval
        while time.time() < nxt and time.time() - t0 < a.seconds:
            time.sleep(min(1.0, nxt - time.time()))
    log(end=True, turns=turn)
    return 0


if __name__ == "__main__":
    sys.exit(main())
