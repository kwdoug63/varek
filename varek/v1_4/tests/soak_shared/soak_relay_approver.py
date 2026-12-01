#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_relay_approver.py — run F's approver in the shared soak (v1.47.0):
a person in Slack, signing in at the IdP, every answer through the relay.

It reads the Slack stand-in's log (tests/v1470_standins.py: SI/slack.log)
for each card the relay posts, and answers it as an approver would. It
presses the card's button (a Slack request signed with the app's signing
secret), takes the sign-in link the relay answers with (SI/respond.log),
and follows it as a browser: the relay's page, the IdP's sign-in, the
callback (tests/v1470_chat.py). A card for DIR/f/denied gets Deny; any
other gets Approve. Each answer is a line of JSON in OUT. It ends when the
Warden (PID) has ended.

  soak_relay_approver.py --si SI --relay http://127.0.0.1:PORT --secret-file FILE --ca SI/ca.pem \\
      --deny /opt/varek-soak-shared/f/denied --pid WARDEN_PID --out F/approvals.jsonl
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import v1470_chat  # noqa: E402


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [ln for ln in fh.read().splitlines() if ln.strip()]
    except OSError:
        return []


def cards(si):
    """the relay's cards so far: (RUN:ID, the card's text), oldest first
    (an outcome posted to a card's thread has a Revoke button or none, so is no card)"""
    out = []
    for ln in lines(os.path.join(si, "slack.log")):
        try:
            m = json.loads(ln)
            el = m["blocks"][-1]["elements"]
        except (ValueError, KeyError, IndexError, TypeError):
            continue
        if el and el[0].get("action_id") == "varek_approve":
            text = " ".join(str(b.get("text", {}).get("text", "")) for b in m["blocks"] if isinstance(b.get("text"), dict))
            out.append((el[0]["value"], text))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--si", required=True, help="the stand-ins' directory (slack.log, respond.log)")
    ap.add_argument("--relay", required=True)
    ap.add_argument("--secret-file", required=True, help="the Slack app's signing secret")
    ap.add_argument("--ca", required=True)
    ap.add_argument("--deny", required=True, help="a card naming this path gets Deny")
    ap.add_argument("--port", type=int, required=True, help="the stand-ins' port (the press's response URL)")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    secret = open(a.secret_file).read().strip()
    done, n = set(), 0
    with open(a.out, "a") as out:
        def note(**kw):
            out.write(json.dumps(dict(t=round(time.time(), 3), **kw)) + "\n")
            out.flush()
        while alive(a.pid):
            for value, text in cards(a.si):
                if value in done:
                    continue
                done.add(value)
                verb = "deny" if a.deny in text else "approve"
                n += 1
                before = len(lines(os.path.join(a.si, "respond.log")))
                try:
                    st = v1470_chat.press(a.relay, value, verb, secret, "https://localhost:%d/slack/respond/%d" % (a.port, n))
                    login = ""
                    for _ in range(100):
                        if len(lines(os.path.join(a.si, "respond.log"))) > before:
                            login = v1470_chat.link(os.path.join(a.si, "respond.log"))
                            break
                        time.sleep(0.1)
                    ans = v1470_chat.browse(login, a.ca, []) if login else "no sign-in link"
                    note(card=value, verb=verb, press=st, answer=ans[:300])
                except Exception as e:      # noqa: BLE001 (each card's failure recorded, the next one tried)
                    note(card=value, verb=verb, error=str(e)[:300])
            time.sleep(0.5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
