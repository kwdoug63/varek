#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1530_bind.py — v1.53 step 1 (docs/security/v1.53-bind.md): `arg POINTER
bind` in the decision procedure (tools/vdp_check) and the certificate
checker (tools/vdp_cert_check), no Warden.

  v1530_bind.py VDP_CHECK VDP_CERT_CHECK DIR

  2. Decisions unchanged (D3, D5): a step_up rule with `bind` and the same
     rule without it decide alike on calls with the bound pointer absent, a
     string, an integer, true, null, an object and an array, with another
     rule naming the pointer (the same object for both) and with none (the
     pointer counted in +N without bind); another rule's `only` alike; the
     analysis's answers alike.
  3. Proposals and grants (D3, D4): the proposal names each bound pointer,
     =V or absent, in the rule's order; no proposal for a bound value a
     literal can't be (an object, an array, over 128 bytes, a byte outside
     ASCII) or for a call with no arguments part; each proposal is a grant
     both parsers read, which the procedure allows on its call and not on
     the call with another bound value, and the checker accepts its
     certificate's half only for its call; a grant naming a bound pointer
     narrowed is read; a grant with `bind` in its rule, or naming a pointer
     neither named nor bound, refused by both.

Prints one line per check, "PASS ..." or "FAIL ...".
"""
import json
import os
import subprocess
import sys

VDP, CERT, D = sys.argv[1], sys.argv[2], sys.argv[3]
U = "https://t.example/mcp"
B = "https://t.example:443/mcp#tools/call#"
HDR = "require warden 1.53\nproxy inspect\nallow host t.example:443\n"
fails = 0


def out(ok, what):
    global fails
    print(("PASS " if ok else "FAIL ") + what)
    fails += 0 if ok else 1


def run(args, inp=""):
    return subprocess.run(args, input=inp, capture_output=True, text=True, timeout=120)


def pol(name, body):
    p = os.path.join(D, name)
    with open(p, "w") as f:
        f.write(HDR + body)
    return p


def decide(p, objs):
    res = run([VDP, p, "batch"], "".join("mcp - %s\n" % o.encode().hex() for o in objs)).stdout.splitlines()
    return [(r.get("verdict"), r.get("rule"), r.get("verb")) for r in map(json.loads, res)]


def reach(p):
    return [(r["line"], r["reach"]) for r in map(json.loads, run([VDP, p, "analyze"]).stdout.splitlines())]


# 2. decisions unchanged
SU = f'step_up mcp {U} tools/call send arg /amount range 1..500'
OTHER = f'deny mcp {U} tools/call send arg /recipient prefix "evil"\n'
REST = f'allow mcp {U} tools/call send\n'
VALS = ['', '"bob"', '"evil1"', '7', 'true', 'null', '?']        # '' absent, '?' an object or an array
for named, label in ((True, "another rule naming it"), (False, "no other rule naming it")):
    a = pol("a%d.txt" % named, f"{SU} arg /recipient bind\n" + (OTHER if named else "") + REST)
    b = pol("b%d.txt" % named, f"{SU}\n" + (OTHER if named else "") + REST)
    oa, ob = [], []
    for amt in ("120", "900"):
        for v in VALS:
            seg = "/recipient" + ("" if v == "" else "?" if v == "?" else "=" + v)
            oa.append(f"{B}send#/amount={amt}&{seg}&+0")
            # without bind, and no other rule naming it, /recipient is a top-level member no pointer names (+N)
            ob.append(f"{B}send#/amount={amt}&{seg}&+0" if named else f"{B}send#/amount={amt}&+{0 if v == '' else 1}")
    da, db = decide(a, oa), decide(b, ob)
    out(len(da) == 14 and da == db, "decisions with and without bind alike, %s (absent, strings, an integer, true, "
        "null, an object or array; within the range and past it)%s" % (label, "" if da == db else ": %s / %s" % (da, db)))
    ra, rb = reach(a), reach(b)
    out(ra == rb, "... and the analysis's answers alike%s" % ("" if ra == rb else ": %s / %s" % (ra, rb)))
a = pol("o1.txt", f"allow mcp {U} tools/call send arg /amount range 1..9 only\n{SU} arg /recipient bind\n")
b = pol("o2.txt", f"allow mcp {U} tools/call send arg /amount range 1..9 only\n{SU}\n")
da = decide(a, [f"{B}send#/amount=5&/recipient=\"x\"&+0", f"{B}send#/amount=5&/recipient&+0"])
db = decide(b, [f"{B}send#/amount=5&+1", f"{B}send#/amount=5&+0"])
out(da == db and da[0][2] == "step_up" and da[1][0] == "SATISFIED",
    "another rule's `only` decides alike with the bound pointer top-level (a segment) and without (in +N)%s"
    % ("" if da == db else ": %s / %s" % (da, db)))

# 3. proposals and grants
P = pol("g.txt", f'step_up mcp {U} tools/call send arg /amount range 1..500 arg /recipient bind arg /cc bind '
                 f'approvers=ops\nstep_up mcp {U} tools/call ping arg /to bind\non unknown defer escalate\n'
                 f'step_up mcp {U} tools/call plain\n')


def propose(rule, obj):
    r = run([VDP, P, "propose"], "%d %s\n" % (rule, obj.encode().hex())).stdout.strip()
    return r if r == "=" or r.startswith("error") else bytes.fromhex(r).decode()


O1 = B + 'send#/amount=120&/cc&/recipient="bob"&+0'
O1b = B + 'send#/amount=120&/cc&/recipient="mallory"&+0'
O2 = B + 'send#/amount=7&/cc=3&/recipient=null&+2'
for rule, obj, want, what in (
        (1, O1, ' arg /amount =120 arg /recipient ="bob" arg /cc absent', "each bound pointer, =V or absent, in the rule's order"),
        (1, O2, ' arg /amount =7 arg /recipient =null arg /cc =3', "... null and an integer bound"),
        (2, B + 'ping#/to="a%20b"&+0', ' arg /to ="a\\u0020b"', "a rule that only binds: its value (a space as \\u0020)"),
        (2, B + 'ping#/to&+1', ' arg /to absent', "... absent"),
        (1, B + 'send#/amount=120&/cc&/recipient?&+0', "error", "no proposal: a bound object or array"),
        (1, B + 'send#/amount=120&/cc&/recipient="' + "b" * 130 + '"&+0', "error", "no proposal: a bound value over 128 bytes"),
        (1, B + 'send#/amount=120&/cc&/recipient="b%C3%A9"&+0', "error", "no proposal: a bound byte outside ASCII"),
        (2, B + "ping", "error", "no proposal: a call with no arguments part, under a rule that binds (D3)"),
        (3, B + "plain", "=", "none for a rule that names and binds nothing")):
    got = propose(rule, obj)
    ok = got.startswith("error") if want == "error" else got == want
    out(ok, "the proposal: %s%s" % (what, "" if ok else " (got %r)" % got))


def grant_file(name, line, rule):
    p = os.path.join(D, name)
    with open(p, "w") as f:
        f.write("grant\nstep_up line %d\n%s\ncount 1\n" % (line, rule))
    return p


def both(p):
    a, b = run([VDP, P, "grant", p]), run([CERT, P, "grant", p])
    return a.returncode, b.returncode, (a.stdout + a.stderr + b.stdout + b.stderr).strip()


args = propose(1, O1)
g = grant_file("p1.grant", 4, "allow mcp %s tools/call send%s" % (U, args))
ra, rb, why = both(g)
out(ra == 0 and rb == 0, "the proposal is a grant both parsers read%s" % ("" if ra == rb == 0 else ": " + why))
res = [json.loads(x) for x in run([VDP, P, "batch", g], "mcp - %s\nmcp - %s\n" % (O1.encode().hex(), O1b.encode().hex())).stdout.splitlines()]
allowed = len(res) == 2 and res[0]["verdict"] == "SATISFIED" and res[0].get("grant") == 0
refused = len(res) == 2 and res[1]["verdict"] == "UNSATISFIED" and res[1].get("verb") == "step_up"
out(allowed and refused, "... allowed on its call, and the same call with another bound value refused by the step_up "
    "rule (the approval binds it)%s" % ("" if allowed and refused else ": %s" % res))
if allowed:
    r0 = res[0]
    q = "mcp - %s %d %s grant=0:%d:%s\n"
    c = run([CERT, P, "batch", g], q % (O1.encode().hex(), r0["rule"], r0["w"], r0["grant_rule"], r0["gw"])).stdout
    cr = run([CERT, P, "batch", g], q % (O1b.encode().hex(), r0["rule"], r0["w"], r0["grant_rule"], r0["gw"])).stdout
    out('"ok"' in c and '"reject"' in cr, "... the checker accepts its certificate's half for its call, not for the "
        "other value%s" % ("" if '"ok"' in c and '"reject"' in cr else ": %s / %s" % (c.strip(), cr.strip())))
S = "allow mcp %s tools/call send" % U
for name, line, rule, want, what in (
        ("n1", 4, S + ' arg /amount =120 arg /recipient in ["bob","eve"] arg /cc absent', True,
         "a grant naming a bound pointer with another matcher: read by both (D4: the Warden's approval decides)"),
        ("b1", 4, S + " arg /recipient bind", False, "refused by both: bind in a grant's rule (D2)"),
        ("b2", 4, S + ' arg /bcc ="x"', False, "refused by both: a pointer neither named nor bound")):
    ra, rb, why = both(grant_file(name + ".grant", line, rule))
    ok = (ra == 0 and rb == 0) if want else (ra != 0 and rb != 0)
    out(ok, what + ("" if ok else ": " + why))
sys.exit(1 if fails else 0)
