#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agent_l.py: run L of the shared soak (v1.60.0,
docs/security/v1.60-agent-gateway.md, D14): a stand-in for an Agent Runtime
agent whose calls leave through Google's Agent Gateway. It sends MCP requests
to Envoy, the stand-in for the gateway, each with the agent's own sign-in to
the server and the header Google signs (tests/v1600_standins.py, its keys in
DIR/up/keys). One turn every interval; each request a JSON line in
DIR/agent.jsonl, with what it must get and the SHA-256 of its body, its signed
header and its answer.

Each turn (its header signed by the two published keys, by turns):
  - one call, in a fixed rotation of five (point 2):
      0 allowed (cycling: get_contact, the second server's search, a call of
        900 KB, tools/list, a stream, an answer of 3 MB),
      1 refused by a deny rule,
      2 an argument the rule refuses,
      3 a tool no rule names,
      4 allowed, the server's name written another way, or the body in pieces;
  - an allowed call whose signed header isn't good (point 3), in a rotation of
    six: expired, for another server, from another issuer, another key's
    signature, a key Google doesn't publish, none: each decided all the same,
    its agent recorded as not verified;
  - every tenth turn: a step_up call (point 5), refused and its grant
    proposed; once the approver has approved it, the call again, allowed under
    the grant; 16 calls at once, half of them refused; a call without TLS,
    refused; one that hangs up before its body is whole; and, once the secret
    has changed, one through the gateway that still has the old one (point 6);
  - every hundredth turn (from turn 0): initialize, an unreadable body, a
    path the policy doesn't name, a GET, a body over 1 MiB, a longer name
    that starts as the server's does, and a host the policy doesn't name,
    which never comes to VAREK (D5).

Half-way through, Google's keys change: k1 goes and k3 comes, with no notice.
soak_l.sh changes the extension's secret, and with it the gateway: this script
sends to the ports DIR/ports names at the start of each turn.

  agent_l.py --dir DIR --interval S --seconds S
"""
import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))                 # tests/: v1600_standins
from v1600_standins import HOST, S1, S2, Keys  # noqa: E402

HOST2, PATH2 = S2[8:].split("/", 1)[0], "/" + S2[8:].split("/", 1)[1]
BAD = ("expired", "other_server", "other_issuer", "signature", "unserved_key", "none")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--seconds", type=float, required=True)
    a = ap.parse_args()
    D = a.dir
    K = Keys.load(os.path.join(D, "up", "keys"))
    apv = os.path.join(D, "approvals.jsonl")
    out = open(os.path.join(D, "agent.jsonl"), "a", buffering=1)
    with open(os.path.join(D, "up", "tok")) as f:
        own = "Bearer " + f.read().strip()                    # the agent's own sign-in to the server
    ctx = ssl.create_default_context(cafile=os.path.join(D, "up", "keys", "ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ports = {}
    rid = [100]

    def log(**kw):
        out.write(json.dumps({"t": round(time.time(), 3), **kw}, separators=(",", ":")) + "\n")

    def post(turn, kind, body, want, tool=None, key="k1", host=HOST, path="/mcp", method="POST", token=True, plain=False,
             pieces=None, hang_up=False, gateway="now", rpc=None):
        """one request on a connection of its own"""
        url = f"https://{host.split(':')[0].lower()}{path}"
        tk = K.sign(url, key=key) if token is True else token
        h = {"Host": host, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             "MCP-Protocol-Version": "2025-06-18", "Authorization": own}
        if tk:
            h["x-goog-iap-egress-jwt-assertion"] = tk
        r = {"turn": turn, "kind": kind, "want": want, "tool": tool, "key": key if token is True else None, "rpc_id": rpc,
             "len": len(body), "request_sha256": hashlib.sha256(body).hexdigest(),
             "header_sha256": hashlib.sha256(tk.encode()).hexdigest() if tk else None}
        p = ports[gateway]
        c = (http.client.HTTPConnection("127.0.0.1", p["plain"], timeout=70) if plain else
             http.client.HTTPSConnection("127.0.0.1", p["tls"], timeout=70, context=ctx))
        got = b""
        t0 = time.monotonic()
        try:
            if hang_up:
                c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
                for k, v in {**h, "Content-Length": str(len(body))}.items():
                    c.putheader(k, v)
                c.endheaders(body[:len(body) // 2])
                time.sleep(0.3)
            else:
                c.request(method, path, body=iter(pieces) if pieces else body, headers=h, encode_chunked=bool(pieces))
                x = c.getresponse()
                r["status"] = x.status
                got = x.read()
        except (OSError, http.client.HTTPException) as e:
            r["error"] = f"{type(e).__name__}: {str(e)[:160]}"
        finally:
            c.close()
        r["ms"] = round((time.monotonic() - t0) * 1e3, 1)
        if got:
            r["answer_sha256"], r["bytes"] = hashlib.sha256(got).hexdigest(), len(got)
        if got[:1] == b"{" and len(got) < 65536:
            try:
                j = json.loads(got)
            except ValueError:
                j = {}
            res = j.get("result")
            if isinstance(res, dict) and res.get("isError") is True:
                r["refused"] = str((res.get("content") or [{}])[0].get("text", ""))[:400]
            elif isinstance(j.get("error"), dict):
                r["rpc_error"] = str(j["error"].get("message", ""))[:400]
            r["answer_id"] = j.get("id")
            ref = re.search(r"\(varek:([0-9a-f]+):(r?\d+)\)$", r.get("refused") or r.get("rpc_error") or "")
            if ref:
                r["ref_run"], r["ref"] = ref.group(1), ref.group(2)
        log(**r)
        return r

    def call(turn, kind, want, tool=None, args=None, method="tools/call", meth="POST", fill=0, cut=0, **kw):
        rid[0] += 1
        params = {"name": tool, "arguments": {**(args or {}), **({"fill": "x" * fill} if fill else {})}} if tool else {}
        b = json.dumps({"jsonrpc": "2.0", "id": rid[0], "method": method, "params": params}).encode()
        if cut:
            kw["pieces"] = [b[:7], b[7:cut], b[cut:]]
        return post(turn, kind, b, want, tool=tool or method, method=meth, rpc=rid[0], **kw)

    def answers():
        try:
            with open(apv) as f:
                return sum(1 for ln in f if '"answer"' in ln)
        except OSError:
            return 0

    yes = {"allow": True}
    pool = concurrent.futures.ThreadPoolExecutor(16)
    keys = ("k1", "k2")
    t0 = time.time()
    turn = 0
    while time.time() - t0 < a.seconds:
        start = time.time()
        with open(os.path.join(D, "ports")) as f:
            ports.update(json.load(f))
        if keys[0] == "k1" and time.time() - t0 >= a.seconds / 2:
            keys = ("k2", "k3")
            with open(os.path.join(D, "up", "keys", "published.new"), "w") as f:
                f.write(" ".join(keys))
            os.rename(f.name, os.path.join(D, "up", "keys", "published"))
            log(turn=turn, kind="keys", published=keys)
        key = keys[turn % 2]
        if turn % 100 == 0:
            call(turn, "init", yes, method="initialize", key=key)
        r, n = turn % 5, turn // 5
        if r == 0:
            k = n % 6
            if k == 1:
                call(turn, "rotation", {**yes, "rot": 0}, "search", {"q": f"public {turn}"}, host=HOST2, path=PATH2, key=key)
            elif k == 3:
                call(turn, "rotation", {**yes, "rot": 0}, method="tools/list", key=key)
            else:
                call(turn, "rotation", {**yes, "rot": 0}, {0: "get_contact", 2: "get_large", 4: "get_stream", 5: "get_big"}[k],
                     {"id": turn}, fill=900000 if k == 2 else 0, key=key)
        elif r == 1:
            call(turn, "rotation", {"allow": False, "rot": 1, "rule": "policy_match"}, "delete_contact", {"id": turn}, key=key)
        elif r == 2:
            call(turn, "rotation", {"allow": False, "rot": 2, "rule": "default_deny_unknown"}, "update_contact", {"region": "CN"}, key=key)
        elif r == 3:
            call(turn, "rotation", {"allow": False, "rot": 3, "rule": "default_deny_unknown"}, "frobnicate", {"a": 1}, key=key)
        else:
            k = n % 3
            call(turn, "rotation", {**yes, "rot": 4}, "update_contact", {"region": ("EU", "US")[n % 2]}, key=key,
                 host=(HOST.upper(), HOST + ":443", HOST)[k], cut=40 if k == 2 else 0)
        what = BAD[turn % len(BAD)]
        now = int(time.time())
        call(turn, "bad_header", {**yes, "why": what}, "get_contact", {"id": turn}, token={
            "expired": lambda: K.sign(S1, key="k2", iat=now - 720, exp=now - 120),
            "other_server": lambda: K.sign(S2, key="k2"),
            "other_issuer": lambda: K.sign(S1, key="k2", iss="https://cloud.google.com/iap"),
            "signature": lambda: K.sign(S1, key="rogue", kid="k2"),
            "unserved_key": lambda: K.sign(S1, key="rogue", kid="k9"),
            "none": lambda: None}[what]())
        if turn % 10 == 0:
            args = {"currency": "EUR", "amount": turn}
            n0 = answers()
            call(turn, "step_up", {"allow": False, "proposed": True}, "pay", args, key=key)
            ok = False
            for _ in range(int(max(30, a.interval) * 10)):
                if answers() > n0:
                    ok = True
                    break
                time.sleep(0.1)
            log(turn=turn, kind="approved", ok=ok)
            call(turn, "granted", {**yes, "grant": True}, "pay", args, key=key)
            jobs = []
            for i in range(16):
                rid[0] += 1
                tool = ("get_contact", "delete_contact")[i % 2]
                b = json.dumps({"jsonrpc": "2.0", "id": rid[0], "method": "tools/call",
                                "params": {"name": tool, "arguments": {"id": rid[0]}}}).encode()
                jobs.append(pool.submit(post, turn, "burst", b, {"allow": False, "rule": "policy_match"} if i % 2 else yes,
                                        tool=tool, key=key, rpc=rid[0]))
            for j in jobs:
                j.result()
            call(turn, "plain", {"allow": False, "rule": "agent_gateway_scheme", "status": 403}, "get_contact", key=key, plain=True)
            call(turn, "hang_up", {"nothing": True}, "get_contact", {"id": turn}, key=key, hang_up=True)
            if "old" in ports:
                call(turn, "old_secret", {"status": 500}, "get_contact", {"id": turn}, key=key, gateway="old")
        if turn % 100 == 0:
            post(turn, "unreadable", b'{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"a","name":"b"}}' % turn,
                 {"allow": False, "rule": "mcp_unreadable", "status": 403}, key=key)
            call(turn, "other_path", {"allow": False, "rule": "agent_gateway_server", "status": 404}, "get_contact", key=key, path="/other")
            post(turn, "get", b"", {"allow": False, "rule": "agent_gateway_method", "status": 405}, key=key, method="GET")
            call(turn, "too_big", {"allow": False, "rule": "max_body", "status": 413}, "get_contact", key=key, fill=1 << 20)
            call(turn, "longer_name", {"allow": False, "rule": "agent_gateway_server", "status": 404}, "get_contact", key=key,
                 host=HOST + ".evil.example")
            call(turn, "not_asked", {"passes": True}, "delete_contact", key=key, host="other.example.com")
        log(turn=turn, kind="turn_end", secs=round(time.time() - start, 3))
        turn += 1
        nxt = t0 + turn * a.interval
        while time.time() < nxt and time.time() - t0 < a.seconds:
            time.sleep(max(0.0, min(1.0, nxt - time.time())))
    log(end=True, turns=turn)
    return 0


if __name__ == "__main__":
    sys.exit(main())
