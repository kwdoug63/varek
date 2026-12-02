#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1480_grants.py — v1.48 step 5 (docs/security/v1.48-mcp-arguments.md,
D6): a grant's arguments, in the decision procedure (tools/vdp_check) and
the certificate checker (tools/vdp_cert_check), no Warden.

  v1480_grants.py VDP_CHECK VDP_CERT_CHECK DIR

  - The proposal's arguments (vdp_mcp_grant_args, `vdp_check POLICY
    propose`): each pointer the step_up rule names, as the call's object
    holds it (`arg P =LITERAL`, a space as \\u0020, '"' and '\\' escaped), or
    `arg P absent`, in the rule's order, and `only` when the rule says it;
    none for a rule that names no arguments. No proposal for a value a
    literal cannot be (a control byte, a byte outside ASCII, over 128 bytes)
    or a member that is an object or an array.
  - Each proposal, as a grant, read by both parsers; decided by the
    procedure on the call it was made for (allowed under the grant, its
    certificate's second half accepted by the checker) and on the same call
    with another value (the step_up rule's refusal still).
  - Grants an approver narrows (`in`, a first token's `absent`) read by
    both; grants refused by both: drop, set, record-args=, a pointer the
    step_up rule does not name, arguments under the `on unknown` line.

Prints one line per check, "PASS ..." or "FAIL ...".
"""
import json
import os
import subprocess
import sys

VDP, CERT, D = sys.argv[1], sys.argv[2], sys.argv[3]
U = "https://t.example/mcp"
B = "https://t.example:443/mcp#tools/call#"
POL = os.path.join(D, "g5.txt")
with open(POL, "w") as f:
    f.write("require warden 1.48\nproxy inspect\nallow host t.example:443\n"
            f'step_up mcp {U} tools/call search arg /q prefix "a" arg /opts/k in [1,2] arg /lang absent approvers=ops\n'
            f'step_up mcp {U} tools/call find arg /q prefix "a" only\n'
            "on unknown defer escalate\n"
            f"step_up mcp {U} tools/call plain\n")
fails = 0


def out(ok, what):
    global fails
    print(("PASS " if ok else "FAIL ") + what)
    fails += 0 if ok else 1


def run(args, inp=""):
    return subprocess.run(args, input=inp, capture_output=True, text=True, timeout=120)


def propose(rule, obj):
    r = run([VDP, POL, "propose"], "%d %s\n" % (rule, obj.encode().hex())).stdout.strip()
    return r if r == "=" or r.startswith("error") else bytes.fromhex(r).decode()


def grant_file(name, line, rule):
    p = os.path.join(D, name)
    with open(p, "w") as f:
        f.write("grant\nstep_up line %d\n%s\ncount 1\n" % (line, rule))
    return p


def both_read(p):
    a, b = run([VDP, POL, "grant", p]), run([CERT, POL, "grant", p])
    return a.returncode == 0 and b.returncode == 0, (a.stdout + a.stderr + b.stdout + b.stderr).strip()


# rules: 0 allow host, 1 step_up search (line 4), 2 step_up find (line 5), 3 step_up plain (line 7)
O1 = B + 'search#/lang&/opts?&/opts/k=1&/q="abc"&+0'
O1b = B + 'search#/lang&/opts?&/opts/k=1&/q="abd"&+0'
O2 = B + 'search#/lang&/opts?&/opts/k=2&/q="a%20b\\"c\\\\"&+3'
cases = [
    (1, O1, ' arg /q ="abc" arg /opts/k =1 arg /lang absent', "each pointer the rule names: its value, or absent"),
    (1, O2, ' arg /q ="a\\u0020b\\"c\\\\" arg /opts/k =2 arg /lang absent',
     'a string with a space, \'"\' and \'\\\' as a literal (\\u0020, escapes)'),
    (2, B + 'find#/q="ab"&+0', ' arg /q ="ab" only', "`only` when the rule says it"),
    (3, B + "plain", "=", "none for a rule that names no arguments"),
    (1, B + 'search#/lang&/opts?&/opts/k=1&/q="a\\n"&+0', "error", "no proposal: a control byte (a literal is printable)"),
    (1, B + 'search#/lang&/opts?&/opts/k=1&/q="a%C3%A9"&+0', "error", "no proposal: a byte outside ASCII"),
    (1, B + 'search#/lang&/opts?&/opts/k=1&/q="' + "a" * 130 + '"&+0', "error", "no proposal: a value over 128 bytes"),
    (1, B + 'search#/lang?&/opts?&/opts/k=1&/q="abc"&+0', "error", "no proposal: a member that is an object or an array"),
    (1, B + "search", "error", "no proposal: an object without the rule's pointers"),
]
for rule, obj, want, what in cases:
    got = propose(rule, obj)
    ok = got.startswith("error") if want == "error" else got == want
    out(ok, "the proposal's arguments: %s%s" % (what, "" if ok else " (got %r)" % got))

# each proposal is a grant both parsers read, which allows exactly the call it was made for
for name, line, rule, obj, other in (("p1", 4, 1, O1, O1b), ("p2", 4, 1, O2, O1), ("p3", 5, 2, B + 'find#/q="ab"&+0',
                                                                                 B + 'find#/q="ac"&+0')):
    args = propose(rule, obj)
    base = obj.split("#")[2]
    g = grant_file(name + ".grant", line, "allow mcp %s tools/call %s%s" % (U, base, args))
    ok, why = both_read(g)
    out(ok, "proposal %s: a grant both parsers read%s" % (name, "" if ok else ": " + why))
    res = run([VDP, POL, "batch", g], "mcp - %s\nmcp - %s\n" % (obj.encode().hex(), other.encode().hex())).stdout.splitlines()
    r = [json.loads(x) for x in res]
    allowed = len(r) == 2 and r[0]["verdict"] == "SATISFIED" and r[0].get("grant") == 0
    refused = len(r) == 2 and r[1]["verdict"] == "UNSATISFIED" and r[1].get("verb") == "step_up"
    out(allowed and refused, "... the procedure allows the call under it, and refuses the same call otherwise "
        "(the step_up rule's)%s" % ("" if allowed and refused else ": %s" % res))
    if allowed:
        c = run([CERT, POL, "batch", g], "mcp - %s %d %s grant=0:%d:%s\n" % (obj.encode().hex(), r[0]["rule"], r[0]["w"],
                                                                         r[0]["grant_rule"], r[0]["gw"])).stdout.strip()
        cr = run([CERT, POL, "batch", g], "mcp - %s %d %s grant=0:%d:%s\n" % (other.encode().hex(), r[0]["rule"], r[0]["w"],
                                                                          r[0]["grant_rule"], r[0]["gw"])).stdout.strip()
        out('"ok"' in c and '"reject"' in cr, "... and the checker accepts its certificate's second half, and refuses "
            "it for the other call%s" % ("" if '"ok"' in c and '"reject"' in cr else ": %s / %s" % (c, cr)))

S = "allow mcp %s tools/call search" % U
for name, line, rule, want, what in (
        ("n1", 4, S + ' arg /q in ["abc","abd"] arg /lang absent', True, "an approver's narrowing (in, absent) read by both"),
        ("n2", 4, S + ' arg /opts absent', True, "... a first token of a pointer the step_up rule names"),
        ("n3", 4, S + ' arg /q =\"abc\" only', True, "... only"),
        ("b1", 4, S + " arg /q drop", False, "refused by both: drop (a grant allows a call as it is)"),
        ("b2", 4, S + ' arg /q set "x"', False, "refused by both: set"),
        ("b3", 4, S + " record-args=hash", False, "refused by both: record-args= (the policy's rules decide the record)"),
        ("b4", 4, S + ' arg /x ="1"', False, "refused by both: a pointer the step_up rule does not name"),
        ("b5", 4, S + ' arg /opts/j ="1"', False, "refused by both: a pointer under a first token, not the rule's"),
        ("b6", 6, S + ' arg /q ="abc"', False, "refused by both: arguments under the `on unknown` line"),
        ("b7", 6, S, True, "... where a grant without them is read")):
    ok, why = both_read(grant_file(name + ".grant", line, rule))
    if not want:
        a = run([VDP, POL, "grant", os.path.join(D, name + ".grant")])
        b = run([CERT, POL, "grant", os.path.join(D, name + ".grant")])
        ok = a.returncode != 0 and b.returncode != 0
        why = (a.stdout + a.stderr).strip()
    out(ok, what + ("" if ok else ": " + why))
sys.exit(1 if fails else 0)
