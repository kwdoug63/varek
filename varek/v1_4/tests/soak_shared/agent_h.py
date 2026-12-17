#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agent_h.py — run H of the shared soak (v1.55.0,
docs/security/v1.55-claude-enterprise.md, D13): a stand-in for Claude
Enterprise's hook sender (tests/v1550_sender.py), posting signed frames to
the front (`varek hooks serve`), which asks `warden --decide-hooks`. One
turn every interval; each post a JSON line in OUT, with what it must get.

Each turn:
  - one tool-call frame, in a fixed rotation of five (D13, point 2):
      0 every call allowed (one to four: platform tools and a connector's),
      1 one call refused (a deny rule) among allowed ones,
      2 a connector call from an unverified origin no rule names,
      3 web_fetch of an http:// URL (the rule wants https://),
      4 a call decided by a comparison and a time matcher (allowed on even
        rounds; on odd ones its status is its prior status: refused);
  - the same frame again, with the same webhook-id (a retry, point 4);
  - a frame with a bad signature (point 5), and every tenth turn one whose
    timestamp is 6 minutes old: each 401;
  - three prompt frames, and every tenth turn a config-test (point 7);
  - every tenth turn (point 3): a step_up call, refused and its grant
    proposed; once the approver has approved it, a frame with the call and a
    refused one (denied: the grant not spent), then the call alone, allowed
    under the grant;
  - every hundredth turn (point 7): a file frame, and a frame of another
    organization: each denied.
At --rotate-at seconds (point 6) the secret is rotated: the old one written
to --previous, the new one to --secret, and the front reloaded (SIGHUP);
--window seconds later the old one is removed and the front reloaded again.
Each turn from the rotation on also posts a prompt signed with the old
secret: 200 within the window, 401 after it.

  agent_h.py --url URL --secret FILE --previous FILE --front-log FILE --tenant UUID
             --approvals FILE --interval S --seconds S [--rotate-at S] [--window S]
"""
import argparse
import base64
import json
import os
import signal
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))                 # tests/: v1550_sender
import v1550_sender as vs  # noqa: E402

OTHER_TENANT = "ffffffff-ffff-ffff-ffff-ffffffffffff"
CONNECTOR = "https://mcp.example.com"
DAY = 86400


def due(offset):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset))


def write_secret(path, key):
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("whsec_" + base64.b64encode(key).decode() + "\n")
    os.rename(tmp, path)


def allowed_calls(k):
    """the first k of four calls the policy allows"""
    return [vs.call("a1", "web_search", {"query": "varek"}),
            vs.call("a2", "get_issue", {"number": 7}, kind="third_party", origin=CONNECTOR, verified=True),
            vs.call("a3", "web_fetch", {"url": "https://example.com/"}),
            vs.call("a4", "create_task", {"status": "open", "prior_status": "closed", "due": due(DAY)},
                    kind="third_party", origin=CONNECTOR, verified=True)][:k]


def rotation(turn):
    """(the frame's calls, what it must get: allow, or deny and the refused call's 1-based number and tool)"""
    r, rnd = turn % 5, turn // 5
    if r == 0:
        return allowed_calls(1 + rnd % 4), ("allow", None, None)
    if r == 1:
        return [vs.call("b1", "web_search", {"query": "x"}),
                vs.call("b2", "delete_repo", {"repo": "varek"}, kind="third_party", origin=CONNECTOR, verified=True),
                vs.call("b3", "get_issue", {"number": 1}, kind="third_party", origin=CONNECTOR, verified=True)], \
            ("deny", 2, "delete_repo")
    if r == 2:
        return [vs.call("c1", "get_issue", {"number": 2}, kind="third_party", origin=CONNECTOR, verified=False)], \
            ("deny", 1, "get_issue")
    if r == 3:
        return [vs.call("d1", "web_fetch", {"url": "http://example.com/"})], ("deny", 1, "web_fetch")
    same = rnd % 2 == 1
    return [vs.call("e1", "create_task", {"status": "open", "prior_status": "open" if same else "closed",
                                          "due": due(DAY)}, kind="third_party", origin=CONNECTOR, verified=True)], \
        (("deny", 1, "create_task") if same else ("allow", None, None))


def main():
    ap = argparse.ArgumentParser()
    for x in ("--url", "--secret", "--previous", "--front-log", "--tenant", "--approvals", "--out"):
        ap.add_argument(x, required=True)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--seconds", type=float, required=True)
    ap.add_argument("--rotate-at", type=float)
    ap.add_argument("--window", type=float)
    a = ap.parse_args()
    rotate_at = a.seconds / 2 if a.rotate_at is None else a.rotate_at
    window = min(120.0, a.seconds / 10) if a.window is None else a.window
    key = vs.varek_hooks.read_secret(a.secret)
    old = None
    front_pid = None
    for _ in range(200):
        try:
            for ln in open(a.front_log):
                if '"event":"listening"' in ln:
                    front_pid = json.loads(ln)["pid"]
        except (OSError, ValueError, KeyError):
            pass
        if front_pid:
            break
        time.sleep(0.1)
    out = open(a.out, "a", buffering=1)

    def log(**kw):
        out.write(json.dumps({"t": round(time.time(), 3), **kw}, separators=(",", ":")) + "\n")

    if not front_pid:
        log(error="the front's log names no pid")
        return 1
    s = vs.Sender(a.url, key, a.tenant, timeout=15)

    def post(turn, kind, body, msg_id, want, signer=None, **kw):
        """one POST; signer: the key ('new', 'old') or the kind of bad signature"""
        k = old if signer == "old" else s.key
        try:
            st, ans, ms = s.post(body, msg_id=msg_id, key=k, **kw)
        except OSError as e:
            st, ans, ms = None, str(e), None
        r = {"turn": turn, "kind": kind, "id": msg_id, "status": st, "ms": round(ms, 1) if ms else ms,
             "key": signer or "new", "want": want}
        if isinstance(ans, dict):
            r.update({"action": ans.get("action"), "deny_reason": ans.get("deny_reason"),
                      "reference_id": ans.get("reference_id")})
        log(**r)
        return r

    def frame_body(calls, msg_id, kind="tool_call", tenant=None):
        return s.body(kind, msg_id, calls, tenant=tenant)

    t0 = time.time()
    rotated = ended = False
    turn = 0
    while time.time() - t0 < a.seconds:
        start = time.time()
        el = start - t0
        if not rotated and el >= rotate_at:              # point 6: the rotation
            old = s.key
            new = os.urandom(32)
            write_secret(a.previous, old)
            write_secret(a.secret, new)
            os.kill(front_pid, signal.SIGHUP)
            time.sleep(0.5)
            s.key = new
            rotated, rot_t = True, time.time()
            log(rotate="start", window=window)
        if rotated and not ended and time.time() - rot_t >= window:
            os.unlink(a.previous)
            os.kill(front_pid, signal.SIGHUP)
            time.sleep(0.5)
            ended = True
            log(rotate="end")
        tag = f"t{turn}"
        calls, want = rotation(turn)
        mid = f"{tag}-r{uuid.uuid4().hex[:8]}"
        body = frame_body(calls, mid)
        first = post(turn, "rotation", body, mid, {"answer": want[0], "first": want[1], "tool": want[2],
                                                    "rot": turn % 5, "calls": len(calls)})
        again = post(turn, "retry", body, mid, {"same_as": mid})      # point 4: the same webhook-id
        again_ok = again.get("action") == first.get("action") and again.get("deny_reason") == first.get("deny_reason") \
            and again.get("reference_id") == first.get("reference_id")
        log(turn=turn, kind="retry_same", id=mid, same=again_ok)
        # point 5: refused at the front
        mid = f"{tag}-badsig-{uuid.uuid4().hex[:8]}"
        post(turn, "bad_signature", frame_body(allowed_calls(1), mid), mid, {"status": 401},
             sig="v1," + base64.b64encode(os.urandom(32)).decode())
        if turn % 10 == 0:
            mid = f"{tag}-stale-{uuid.uuid4().hex[:8]}"
            post(turn, "stale", frame_body(allowed_calls(1), mid), mid, {"status": 401}, ts=int(time.time()) - 360)
        # point 6: the old secret, in the window and after it
        if rotated:
            mid = f"{tag}-old-{uuid.uuid4().hex[:8]}"
            post(turn, "old_secret", s.body("prompt", mid), mid, {"status": 401 if ended else 200}, signer="old")
        # point 7: prompts and a config-test
        for k in range(3):
            mid = f"{tag}-p{k}-{uuid.uuid4().hex[:8]}"
            post(turn, "prompt", s.body("prompt", mid), mid, {"answer": "allow"})
        if turn % 10 == 0:
            mid = f"{tag}-ct-{uuid.uuid4().hex[:8]}"
            post(turn, "config_test", s.body("prompt", mid, app="config-test"), mid, {"answer": "allow"})
        if turn % 100 == 0:
            mid = f"{tag}-file-{uuid.uuid4().hex[:8]}"
            post(turn, "file", frame_body(None, mid, kind="file"), mid, {"answer": "deny"})
            mid = f"{tag}-tenant-{uuid.uuid4().hex[:8]}"
            post(turn, "tenant", frame_body(allowed_calls(1), mid, tenant=OTHER_TENANT), mid, {"answer": "deny"})
        # point 3: an approval
        if turn % 10 == 0:
            su = [vs.call("s1", "code_execution", {"code": f"print({turn})"})]
            mid = f"{tag}-su1-{uuid.uuid4().hex[:8]}"
            n0 = sum(1 for ln in open(a.approvals) if '"answer"' in ln) if os.path.exists(a.approvals) else 0
            post(turn, "step_up", frame_body(su, mid), mid, {"answer": "deny", "first": 1, "tool": "code_execution",
                                                             "proposed": True})
            got = False
            for _ in range(int(max(30, a.interval) * 10)):
                n1 = sum(1 for ln in open(a.approvals) if '"answer"' in ln) if os.path.exists(a.approvals) else 0
                if n1 > n0:
                    got = True
                    break
                time.sleep(0.1)
            log(turn=turn, kind="approved", ok=got)
            mid = f"{tag}-su2-{uuid.uuid4().hex[:8]}"
            post(turn, "granted_refused", frame_body(su + [vs.call("s2", "delete_repo", {"repo": "x"}, kind="third_party",
                                                                    origin=CONNECTOR, verified=True)], mid), mid,
                 {"answer": "deny", "first": 2, "tool": "delete_repo", "grant_unspent": True})
            mid = f"{tag}-su3-{uuid.uuid4().hex[:8]}"
            post(turn, "granted", frame_body(su, mid), mid, {"answer": "allow", "grant": True})
        log(turn=turn, kind="turn_end", secs=round(time.time() - start, 3))
        turn += 1
        nxt = t0 + turn * a.interval
        while time.time() < nxt and time.time() - t0 < a.seconds:
            time.sleep(min(1.0, nxt - time.time()))
    log(end=True, turns=turn, rotated=rotated, rotation_ended=ended)
    return 0


if __name__ == "__main__":
    sys.exit(main())
