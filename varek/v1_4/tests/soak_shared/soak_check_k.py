#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_check_k.py: judges run K of the shared soak (v1.58.0,
docs/security/v1.58-gemini-enterprise.md, D13): Gemini Enterprise's custom
MCP servers. Run K is run J's code on `hook gemini`, so soak_check_j.py
judges it, on the ten points its docstring lists. What differs:

  1. run_start names platform gemini and the policy's audience=, its base the
     Google Cloud Run service's .run.app URL;
  3. seven bad tokens, not five: one whose aud is another audience, and one
     whose aud is the route (good only without audience=), one for another
     client, one whose claims name two different clients, one expired, one
     signed by a key the provider doesn't serve, none (D3);
  4. each call's _meta reaches the server as Gemini sent it, and none of it is
     in the stream, the front's log or the events (D6);
  6. the Google Cloud Run door in place of the reverse proxy (D4 (a)): a call
     with another Google customer's ID token (403), or with none (401, the
     user's own token being no Google one), is refused there, so the front and
     the Warden never see it;
  7. the client is the policy's whether the token names it in azp or in cid;
  9. OCSF names Gemini, by Google, as the client application.

As a module, soak_check.py calls check_k(a, say, problems, D) on D/k. On its
own (a trial of run K alone, soak_k.sh's DIR):

    soak_check_k.py --dir DIR [--hours 0.1] [--interval 3] [--pubkey KEY.pub]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soak_check_j  # noqa: E402


def check_k(a, say, problems, D, pubkey=None):
    soak_check_j.check_j(a, say, problems, D, pubkey, "gemini")


if __name__ == "__main__":
    raise SystemExit(soak_check_j.main("gemini"))
