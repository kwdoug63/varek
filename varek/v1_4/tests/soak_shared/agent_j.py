#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agent_j.py — run J of the shared soak (v1.57.0,
docs/security/v1.57-chatgpt-enterprise.md, D14): a stand-in for ChatGPT's
custom MCP server client. Over TLS to the stand-in reverse proxy
(tests/v1570_standins.py rproxy), with the client certificate from the
stand-in OpenAI Connectors CA, it posts MCP requests to the route `varek
hooks serve --platform chatgpt` serves, each with a user's token from the
stand-in provider (v1570_standins.py idp, its keys in --idp DIR). One turn
every interval; each post a JSON line in OUT, with what it must get and the
SHA-256 of the answer's bytes (the front's log and the proxy_close name
the same).

Each turn (its user ana or bo, by turns; its token signed by k1 or k2, by
turns):
  - one call, in a fixed rotation of five (points 2 and 4):
      0 allowed (cycling: a search the rule allows, the overdue tasks,
        tools/list),
      1 refused by a deny rule,
      2 a search whose argument the rule refuses,
      3 a tool no rule names,
      4 a search with an argument the rule drops: allowed, sent on without it;
  - a request with a bad token, in a rotation of five (point 3): expired,
    another route's, another client's, signed by a key the provider does
    not serve, none: each 401, nothing forwarded;
  - every tenth turn: a step_up call (point 5), refused and its grant
    proposed; once the approver has approved it, the call again, allowed
    under the grant;
  - every hundredth turn (from turn 0): initialize (a new session), and
    (point 6) a client certificate from another CA and none, each refused at
    the reverse proxy's handshake, so the front and the Warden never see
    them; a path that is no route (404 by the front); a body that can't be
    read (a member named twice), refused unread.

v1.58.0 (docs/security/v1.58-gemini-enterprise.md, D13): with --platform
gemini it is run K's stand-in for Gemini Enterprise. It posts to the stand-in
Google Cloud Run door, each request with the Google ID token that door asks
for (DIR/agent.idt of --pki); its users' tokens hold --audience, ana's naming
the client in azp and bo's in cid; each call carries a _meta; its bad tokens
are seven (another audience, the route as the audience, another client, two
different clients, an expired one, an unserved key, none); and in place of the
client certificates, another Google customer's ID token (403) and none (401).

  agent_j.py --url https://127.0.0.1:PORT --pki DIR --idp DIR --client ID --route URL
             --approvals FILE --interval S --seconds S --out FILE [--platform gemini --audience AUD]
"""
import argparse
import hashlib
import json
import os
import re
import socket
import ssl
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))                 # tests/: v1570_standins
from v1570_standins import Idp  # noqa: E402

USERS = (("user-ana", "ana@example.com"), ("user-bo", "bo@example.com"))


def main():
    ap = argparse.ArgumentParser()
    for x in ("--url", "--pki", "--idp", "--client", "--route", "--approvals", "--out"):
        ap.add_argument(x, required=True)
    ap.add_argument("--platform", choices=("chatgpt", "gemini"), default="chatgpt")
    ap.add_argument("--audience")
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--seconds", type=float, required=True)
    a = ap.parse_args()
    gem = a.platform == "gemini"
    PUBLIC = a.route.split("/")[2]
    idp = Idp.load(a.idp, a.client)
    host, port = a.url.split("//", 1)[1].rsplit(":", 1)
    port = int(port.rstrip("/"))
    base = a.route.split("/", 3)
    path = "/" + base[3]                                    # the route's path on the public name
    other_route = f"https://{PUBLIC}/other.example.com/mcp"
    out = open(a.out, "a", buffering=1)

    def log(**kw):
        out.write(json.dumps({"t": round(time.time(), 3), **kw}, separators=(",", ":")) + "\n")

    def ctx(client):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        c.load_verify_locations(os.path.join(a.pki, "server-ca.pem"))
        if client:
            c.load_cert_chain(os.path.join(a.pki, client + ".pem"), os.path.join(a.pki, client + ".key"))
        return c

    good_ctx, other_ctx, none_ctx = ctx(None if gem else "openai-client"), ctx("other-client"), ctx(None)
    idt = {k: open(os.path.join(a.pki, k + ".idt")).read().strip() for k in ("agent", "other")} if gem else {}

    def mint(user, key="k1", kid=None, aud=None, **kw):
        """a user's token: for the route, or (gemini) for --audience, bo's naming the client in cid"""
        if gem and user is USERS[1]:
            kw = {"azp": None, "cid": a.client, **kw}
        return idp.mint(aud or a.audience or a.route, key=key, kid=kid or key, sub=user[0], email=user[1], **kw)

    session = [""]
    rid = [100]

    def post(turn, kind, body, token, want, user=None, key=None, tool=None, c=None, p=None, rpc=None,
             door="agent", meta=None):
        """one request on a connection of its own: its answer's status, the
        JSON-RPC answer, the request number a 401 names, its bytes' SHA-256"""
        hd = [f"POST {p or path} HTTP/1.1", f"Host: {PUBLIC}", "Content-Type: application/json",
              "Accept: application/json, text/event-stream", "MCP-Protocol-Version: 2025-06-18",
              f"Content-Length: {len(body)}", "Connection: close"]
        if token is not None:
            hd.append(f"Authorization: Bearer {token}")
        if gem and door:
            hd.append(f"X-Serverless-Authorization: Bearer {idt[door]}")
        if session[0] and kind != "init":
            hd.append(f"Mcp-Session-Id: {session[0]}")
        raw = ("\r\n".join(hd) + "\r\n\r\n").encode() + body
        r = {"turn": turn, "kind": kind, "want": want, "user": user, "key": key, "tool": tool, "rpc_id": rpc,
             "request_sha256": hashlib.sha256(body).hexdigest(), **({"meta": meta} if meta else {})}
        t0 = time.monotonic()
        got = b""
        try:
            with socket.create_connection((host, port), 20) as s0:
                with (c or good_ctx).wrap_socket(s0, server_hostname=PUBLIC) as s:
                    s.settimeout(70)
                    s.sendall(raw)
                    while True:
                        b = s.recv(65536)
                        if not b:
                            break
                        got += b
        except (OSError, ssl.SSLError) as e:
            r["error"] = f"{type(e).__name__}: {str(e)[:160]}"
        r["ms"] = round((time.monotonic() - t0) * 1e3, 1)
        head, _, rest = got.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        m = re.match(r"HTTP/1\.[01] (\d{3})", lines[0]) if got else None
        r["status"] = int(m.group(1)) if m else None
        hs = {}
        for x in lines[1:]:
            k, _, v = x.partition(":")
            hs[k.strip().lower()] = v.strip()
        if got:
            r["response_sha256"] = hashlib.sha256(got).hexdigest()
            r["bytes"] = len(got)
        n = re.search(r"\(" + a.platform + r"_request (\d+)\)", hs.get("www-authenticate", "") + rest.decode("utf-8", "replace"))
        if n:
            r[a.platform + "_request"] = int(n.group(1))
        if hs.get("mcp-session-id"):
            r["session"] = hs["mcp-session-id"]
        j = None
        t = rest.decode("utf-8", "replace").strip()
        try:
            if t.startswith("{"):
                j = json.loads(t)
            else:
                j = next((json.loads(x[5:]) for x in t.splitlines() if x.startswith("data:")), None)
        except ValueError:
            j = None
        if isinstance(j, dict):
            res = j.get("result")
            if isinstance(res, dict) and res.get("isError") is True:
                txt = str((res.get("content") or [{}])[0].get("text", ""))
                r["refused"] = txt[:400]
                ref = re.search(r"\(varek:([0-9a-f]+):(\d+)\)$", txt)
                if ref:
                    r["ref_run"], r["ref_seq"] = ref.group(1), int(ref.group(2))
            elif isinstance(res, dict):
                r["result"] = True
            if isinstance(j.get("error"), dict):
                r["rpc_error"] = str(j["error"].get("message", ""))[:300]
            r["answer_id"] = j.get("id")
        log(**r)
        return r

    def call(turn, kind, method, params, want, user, key, tool=None, tok=None):
        rid[0] += 1
        b = {"jsonrpc": "2.0", "id": rid[0], "method": method}
        meta = {"progressToken": rid[0], "example.com/soak": f"soak-meta-{rid[0]}"} if gem else None
        if params is not None:
            b["params"] = {**params, "_meta": meta} if gem else params
        token = tok if tok is not None else mint(user, key)
        return post(turn, kind, json.dumps(b).encode(), token, want, user=user[0], key=key, tool=tool, rpc=rid[0],
                    meta=meta)

    def tcall(turn, kind, name, args, want, user, key, **kw):
        return call(turn, kind, "tools/call", {"name": name, "arguments": args}, want, user, key, tool=name, **kw)

    def initialize(turn, user, key):
        r = call(turn, "init", "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                             "clientInfo": {"name": "gemini-enterprise" if gem else "openai-mcp",
                                                            "version": "1"}},
                 {"allow": True}, user, key)
        if r.get("session"):
            session[0] = r["session"]
            post(turn, "initialized", b'{"jsonrpc":"2.0","method":"notifications/initialized"}',
                 mint(user, key), {"allow": True, "notify": True},
                 user=user[0], key=key)

    bad = [("expired", lambda u: idp.mint(a.route, sub=u[0], exp=int(time.time()) - 900)),
           ("other_route", lambda u: idp.mint(other_route, sub=u[0])),
           ("other_client", lambda u: idp.mint(a.route, sub=u[0], azp="another-client")),
           ("unserved_key", lambda u: idp.mint(a.route, key="rogue", kid="k3", sub=u[0])),
           ("none", lambda u: None)]
    if gem:
        bad = [("expired", lambda u: mint(u, exp=int(time.time()) - 900)),
               ("other_audience", lambda u: mint(u, aud="api://another")),
               ("the_route", lambda u: mint(u, aud=a.route)),
               ("other_client", lambda u: mint(u, azp="another-client", cid=None)),
               ("two_clients", lambda u: mint(u, azp=a.client, cid="another-client")),
               ("unserved_key", lambda u: mint(u, "rogue", "k3")),
               ("none", lambda u: None)]
    t0 = time.time()
    turn = 0
    while time.time() - t0 < a.seconds:
        start = time.time()
        key = ("k1", "k2")[turn % 2]
        user = USERS[(turn // 2) % 2]
        if turn % 100 == 0:
            initialize(turn, user, key)
        r, rnd = turn % 5, turn // 5
        if r == 0:
            k = rnd % 3
            if k == 0:
                tcall(turn, "rotation", "search-osdk-todo-task", {"project_id": ("ENG", "OPS")[rnd % 2]},
                      {"allow": True, "rot": 0}, user, key)
            elif k == 1:
                tcall(turn, "rotation", "get-overdue-osdk-todo-tasks", {}, {"allow": True, "rot": 0}, user, key)
            else:
                call(turn, "rotation", "tools/list", {}, {"allow": True, "rot": 0}, user, key, tool="tools/list")
        elif r == 1:
            tcall(turn, "rotation", "delete-osdk-todo-task", {"task_id": "t1"},
                  {"allow": False, "rule": "policy_match", "rot": 1}, user, key)
        elif r == 2:
            tcall(turn, "rotation", "search-osdk-todo-task", {"project_id": "HR"},
                  {"allow": False, "rot": 2}, user, key)
        elif r == 3:
            tcall(turn, "rotation", "frobnicate-osdk-todo-task", {"a": 1},
                  {"allow": False, "rule": "default_deny_unknown", "rot": 3}, user, key)
        else:
            tcall(turn, "rotation", "search-osdk-todo-task", {"project_id": "OPS", "debug": True},
                  {"allow": True, "dropped": "debug", "rot": 4}, user, key)
        what, mk = bad[turn % len(bad)]
        tok = mk(user)
        rid[0] += 1
        post(turn, "bad_token", json.dumps({"jsonrpc": "2.0", "id": rid[0], "method": "tools/list"}).encode(), tok,
             {"status": 401, "why": what}, user=user[0], rpc=rid[0])
        if turn % 10 == 0:
            args = {"project_id": "ENG", "title": f"soak-{turn}", "priority": 1}
            n0 = sum(1 for ln in open(a.approvals) if '"answer"' in ln) if os.path.exists(a.approvals) else 0
            tcall(turn, "step_up", "create-osdk-todo-task", args, {"allow": False, "proposed": True}, user, key)
            got = False
            for _ in range(int(max(30, a.interval) * 10)):
                n1 = sum(1 for ln in open(a.approvals) if '"answer"' in ln) if os.path.exists(a.approvals) else 0
                if n1 > n0:
                    got = True
                    break
                time.sleep(0.1)
            log(turn=turn, kind="approved", ok=got)
            tcall(turn, "granted", "create-osdk-todo-task", args, {"allow": True, "grant": True}, user, key)
        if turn % 100 == 0:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
            tk = mint(user)
            if gem:
                post(turn, "other_google", body, tk, {"door": 403}, user=user[0], door="other")
                post(turn, "no_google", body, tk, {"door": 401}, user=user[0], door=None)
            else:
                post(turn, "other_ca", body, tk, {"tls": "refused"}, user=user[0], c=other_ctx)
                post(turn, "no_cert", body, tk, {"tls": "refused"}, user=user[0], c=none_ctx)
            post(turn, "no_route", body, tk, {"status": 404}, user=user[0], p=path + "x")
            rid[0] += 1
            post(turn, "unreadable", b'{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"a","name":"b"}}'
                 % rid[0], mint(user, key),
                 {"allow": False, "rule": "mcp_unreadable"}, user=user[0], key=key, rpc=rid[0])
        log(turn=turn, kind="turn_end", secs=round(time.time() - start, 3))
        turn += 1
        nxt = t0 + turn * a.interval
        while time.time() < nxt and time.time() - t0 < a.seconds:
            time.sleep(min(1.0, nxt - time.time()))
    log(end=True, turns=turn)
    return 0


if __name__ == "__main__":
    sys.exit(main())
