#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1550_sender.py — a stand-in for Claude Enterprise's inference-hook sender
(docs/security/v1.55-claude-enterprise.md, step 2; the 24-hour soak's run H,
step 3). It builds frames as Anthropic's page describes them, signs them
with Standard Webhooks (tools/varek_hooks.py's `sign`), and posts them.

As a module:
    s = Sender(url, key)                  # key: the secret's bytes
    st, ans, ms = s.frame([call(...)])    # a tool_call frame, signed
    st, ans, ms = s.prompt(app="config-test")
    st, ans, ms = s.post(body, sig="", ts=..., msg_id=...)

As a command:
    v1550_sender.py URL --secret FILE --tenant UUID [--json FRAME | --prompt | --config-test]
"""
import argparse
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import varek_hooks  # noqa: E402


def call(cid, name, inp=None, kind="platform", origin=None, verified=None, **info):
    """A tool_use block"""
    ti = {"type": kind, **info}
    if origin is not None:
        ti["origin"] = origin
    if verified is not None:
        ti["verified_origin"] = verified
    return {"type": "tool_use", "id": cid, "tool_name": name, "input": {} if inp is None else inp, "tool_info": ti}


class Sender:
    def __init__(self, url, key, tenant, timeout=10.0):
        self.url, self.key, self.tenant, self.timeout = url, key, tenant, timeout

    def body(self, kind, msg_id, calls=None, app="claude-ai", tenant=None):
        b = {"type": kind, "tenant_id": self.tenant if tenant is None else tenant, "request_id": msg_id,
             "actor": {"type": "user", "id": "user_stand_in", "email_address": "stand-in@example.com"},
             "source": {"application": app}, "session_id": "sess_stand_in", "model": "claude-stand-in",
             "messages": [{"role": "assistant", "content": [{"type": "text", "text": "..."}] + (calls or [])}],
             "metadata": {}}
        if tenant == "":
            del b["tenant_id"]
        return json.dumps(b, separators=(",", ":")).encode()

    def post(self, body, msg_id=None, ts=None, sig=None, key=None, headers=None):
        """(status, the answer as JSON or the body's text, ms)"""
        st, d, ms, _ = varek_hooks.post(self.url, key or self.key, body, msg_id=msg_id, ts=ts, sig=sig,
                                        timeout=self.timeout, headers=headers)
        try:
            ans = json.loads(d) if st == 200 else d.decode("utf-8", "replace")
        except ValueError:
            ans = d.decode("utf-8", "replace")
        return st, ans, ms

    def frame(self, calls, msg_id=None, tenant=None, kind="tool_call", **kw):
        msg_id = msg_id or "msg_" + uuid.uuid4().hex
        return self.post(self.body(kind, msg_id, calls, tenant=tenant), msg_id=msg_id, **kw)

    def prompt(self, app="claude-ai", msg_id=None, **kw):
        msg_id = msg_id or "msg_" + uuid.uuid4().hex
        return self.post(self.body("prompt", msg_id, app=app), msg_id=msg_id, **kw)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("url")
    p.add_argument("--secret", required=True)
    p.add_argument("--tenant", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--json", help="a tool_use block, or a list of them, as JSON")
    g.add_argument("--prompt", action="store_true")
    g.add_argument("--config-test", action="store_true")
    a = p.parse_args()
    s = Sender(a.url, varek_hooks.read_secret(a.secret), a.tenant)
    if a.json:
        c = json.loads(a.json)
        st, ans, ms = s.frame(c if isinstance(c, list) else [c])
    else:
        st, ans, ms = s.prompt(app="config-test" if a.config_test else "claude-ai")
    print(json.dumps({"status": st, "answer": ans, "ms": round(ms, 1)}))
    return 0 if st == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
