#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# soak_k.sh: run K of the shared soak (v1.58.0,
# docs/security/v1.58-gemini-enterprise.md, D13): Gemini Enterprise's custom
# MCP servers. It is run J's script (soak_j.sh) with --platform gemini: the
# same stand-in OIDC provider, MCP server and approver, and the front (`varek
# hooks serve --platform gemini`) with its Warden, on a `hook gemini` policy
# with audience=. What differs:
#
#   - the door is a stand-in for a Google Cloud Run service at its .run.app URL
#     (tests/v1570_standins.py cloudrun; D4 (a)): it asks for a Google ID
#     token, and refuses another Google customer's, or none;
#   - agent_j.py is a stand-in for Gemini: users' tokens for the policy's
#     audience, naming the client in azp or cid, each call with a _meta, and
#     seven bad tokens in turn.
#
# soak.sh runs it beside runs A to J; it can also run on its own (a trial of
# run K alone), judged by soak_check_k.py:
#
#   sudo varek/v1_4/tests/soak_shared/soak_k.sh --hours 0.1 --interval 3 --out DIR [--sign-key KEY]
#   python3 varek/v1_4/tests/soak_shared/soak_check_k.py --dir DIR --hours 0.1 --interval 3
exec "$(cd "$(dirname "$0")" && pwd)/soak_j.sh" "$@" --platform gemini
