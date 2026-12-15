#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1540_compare.py — v1.54 step 1 (docs/security/v1.54-arg-compare.md): one
argument compared with another (arg P OP Q) and an argument compared with the
time (before, after, within) in the decision procedure (tools/vdp_check) and
the certificate checker (tools/vdp_cert_check), no Warden.

  v1540_compare.py VDP_CHECK VDP_CERT_CHECK DIR

  2. Comparisons (D2): each operator on two canonical integers (numerically),
     two RFC 3339 times (as instants, across offsets and fractions), and
     other scalars (eq and ne by canonical bytes; lt, le, gt and ge don't
     hold); an absent, object or array value holds for no operator, ne
     included; Q counted toward `only` by its head; the procedure's verdict
     on every case as written here, and the checker accepting a certificate
     exactly where the procedure is SATISFIED; then 4 x 3000 objects drawn
     at random, procedure against checker.
  3. Time (D3, D4, D9): before, after and within at their bounds, exact to
     the nanosecond against @now in whole seconds; a value not a time (a
     bad month, day or offset, 24:00, :60, a lowercase t or z, a year before
     1970, an integer) holds for none; an object with no @now holds for
     none in the procedure; the checker refuses an object without @now when
     a rule for its tool compares with the time, and one with @now when none
     does; @now only last, once, canonical.
  4. Proposals and grants (D6): the proposal names both values compared (Q
     once) and copies each time matcher after its value; each proposal is a
     grant both parsers read, which the procedure allows on its call while
     its time holds and not after; a grant equal to its step_up rule's time
     matchers (168h as 7d) read; one dropping a time matcher, changing a
     bound, adding a comparison or a time matcher, or naming no arguments
     where its rule compares with the time, refused by both.

Prints one line per check, "PASS ..." or "FAIL ...".
"""
import datetime
import json
import os
import random
import subprocess
import sys

VDP, CERT, D = sys.argv[1], sys.argv[2], sys.argv[3]
U = "https://t.example/mcp"
B = "https://t.example:443/mcp#tools/call#"
HDR = "require warden 1.54\nproxy inspect\nallow host t.example:443\n"
NOW = 1797600000                        # 2026-12-18T13:20:00Z
fails = 0


def out(ok, what):
    global fails
    print(("PASS " if ok else "FAIL ") + what)
    fails += 0 if ok else 1


def run(args, inp=""):
    return subprocess.run(args, input=inp, capture_output=True, text=True, timeout=300)


def pol(name, body):
    p = os.path.join(D, name)
    with open(p, "w") as f:
        f.write(HDR + body)
    return p


def esc(s):
    return "".join("%%%02X" % ord(c) if (ord(c) < 0x21 or ord(c) > 0x7e or c in "%&#=?+") else c for c in s)


def obj(tool, segs, extra=0, now=None):
    """segs: [(pointer, value)], value None absent, '?' an object or array,
    else JSON text; sorted as the Warden writes them; @now last"""
    o = B + tool + "#"
    for p, v in sorted(segs):
        o += esc(p) + ("" if v is None else "?" if v == "?" else "=" + esc(v)) + "&"
    if now is not None:
        o += "@now=%d&" % now
    return o + "+%d" % extra


def decide(p, objs, grants=()):
    res = run([VDP, p, "batch"] + list(grants), "".join("mcp - %s\n" % o.encode().hex() for o in objs)).stdout
    return [json.loads(x) for x in res.splitlines()]


def certify(p, objs, rules, wit):
    """the checker on each object, its certificate naming rules[k] and that rule's glob witness"""
    q = "".join("mcp - %s %d %s\n" % (o.encode().hex(), r, wit.get(r, "-")) for o, r in zip(objs, rules))
    return ['"ok"' in x for x in run([CERT, p, "batch"], q).stdout.splitlines()]


def witnesses(p, objs):
    w = {}
    for r in decide(p, objs):
        if r["verdict"] == "SATISFIED":
            w.setdefault(r["rule"], r["w"])
    return w


# 2. comparisons
OPS = ["eq", "ne", "lt", "le", "gt", "ge"]
P2 = pol("c.txt", "".join("allow mcp %s tools/call %s arg /a %s /b\n" % (U, op, op) for op in OPS) +
         "allow mcp %s tools/call o1 arg /x =1 arg /a lt /b/c only\n" % U)
RULE = {op: k + 1 for k, op in enumerate(OPS)}
RULE["only"] = 7
T1, T1b, T2 = '"2026-12-18T13:20:00Z"', '"2026-12-18T14:20:00+01:00"', '"2026-12-18T13:20:00.000000001Z"'
# (a, b, the operators that hold)
CASES = [
    ("1", "2", "ne lt le"), ("2", "1", "ne gt ge"), ("5", "5", "eq le ge"),
    ("-9007199254740991", "9007199254740991", "ne lt le"), ("0", "-1", "ne gt ge"),
    (T1, T1b, "eq le ge"),                       # one instant, two offsets: equal as instants
    (T1, T2, "ne lt le"), (T2, T1, "ne gt ge"),  # a nanosecond apart
    ('"2026-12-18T13:20:00.5Z"', '"2026-12-18T13:20:00.500Z"', "eq le ge"),
    ('"2024-02-29T00:00:00Z"', '"2024-03-01T00:00:00+24:00"', "ne"),   # +24:00 is not an offset: bytes
    ('"x"', '"y"', "ne"), ('"x"', '"x"', "eq"), ("true", "true", "eq"), ("null", "true", "ne"),
    # 2^53 and above have no canonical form: the Warden refuses the call before
    # any rule, and an object holding one is malformed, so no operator holds
    ("9007199254740992", "1", ""), ("1", "-9007199254740993", ""),
    ('"5"', "5", "ne"), ("5", T1, "ne"), ('"2024-02-30T00:00:00Z"', '"2024-02-30T00:00:00Z"', "eq"),
    (None, "1", ""), ("1", None, ""), (None, None, ""), ("?", "1", ""), ("1", "?", ""),
]
objs, rules, want = [], [], []
for a, b, holds in CASES:
    for op in OPS:
        objs.append(obj(op, [("/a", a), ("/b", b)]))
        rules.append(RULE[op])
        want.append(op in holds.split())
# only: /b/c's head /b is named, so a top-level /b is not counted in +N
for segs, extra, w in (([("/x", "1"), ("/a", "1"), ("/b", "?"), ("/b/c", "2")], 0, True),
                       ([("/x", "1"), ("/a", "1"), ("/b", "?"), ("/b/c", "2")], 1, False),
                       ([("/x", "1"), ("/a", "3"), ("/b", "?"), ("/b/c", "2")], 0, False)):
    objs.append(obj("o1", segs, extra))
    rules.append(7)
    want.append(w)
got = [r["verdict"] == "SATISFIED" and r["rule"] == k for r, k in zip(decide(P2, objs), rules)]
bad = [(o, w) for o, g, w in zip(objs, got, want) if g != w]
out(not bad, "the procedure: %d cases of the six operators on integers, instants (offsets, fractions, a nanosecond "
    "apart), other scalars (bytes), absent, object and array values, and Q's head under only, an integer at 2^53 or above (none holds), as D2 says%s"
    % (len(objs), "" if not bad else ": " + repr(bad[:4])))
ok = certify(P2, objs, rules, witnesses(P2, objs))
bad = [o for o, g, c in zip(objs, got, ok) if g != c]
out(not bad, "the checker accepts each certificate exactly where the procedure is SATISFIED%s"
    % ("" if not bad else ": " + repr(bad[:4])))

# random objects, procedure against checker
P4 = pol("r.txt", "".join("allow mcp %s tools/call c%d arg /a %s /b\n" % (U, k + 1, op) for k, op in enumerate(OPS)) +
         "allow mcp %s tools/call t1 arg /a before now+1h\n" % U +
         "allow mcp %s tools/call t2 arg /a after now-90s\n" % U +
         "allow mcp %s tools/call t3 arg /a within now-1d..now+2m\n" % U +
         "allow mcp %s tools/call t4 arg /a =1 arg /b/c ge /a only\n" % U +
         "allow mcp %s tools/call t5 arg /a =\"2026-12-18T13:20:00Z\" arg /a before now+1s\n" % U)
TOOLS = ["c1", "c2", "c3", "c4", "c5", "c6", "t1", "t2", "t3", "t4", "t5"]
TIMED = {"t1", "t2", "t3", "t5"}


def tstr(sec, frac=None):
    off = random.choice([0, 0, 3600, -5400, 19800])
    s = datetime.datetime.fromtimestamp(sec + off, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    if frac:
        s += "." + frac
    return s + ("Z" if off == 0 and random.random() < .7 else
                "%s%02d:%02d" % ("+" if off >= 0 else "-", abs(off) // 3600, abs(off) % 3600 // 60))


def val():
    r = random.random()
    if r < .3:
        return str(random.choice([0, 1, 2, 3, -1, -5, 5, 9007199254740991, -9007199254740991]))
    if r < .65:
        base = NOW + random.choice([0, -1, 1, 3600, 3599, 3601, -90, -89, -91, -86400, -86401, 120, 121,
                                    random.randint(-200000, 200000)])
        return '"%s"' % tstr(base, random.choice([None, None, "5", "000000001", "999999999", "1234"]))
    if r < .75:
        return random.choice(['"x"', '"y"', '"1"', "true", "null", '"2026-13-01T00:00:00Z"',
                              '"2026-12-18T13:20:00z"', '"2024-02-30T00:00:00Z"', '"2024-02-29T00:00:00Z"'])
    return None


tot = disagree = sat = 0
for seed in (1, 2, 3, 4):
    random.seed(seed)
    objs, rules = [], []
    for _ in range(3000):
        t = random.choice(TOOLS)
        if t == "t4":
            sub = random.choice(["absent", "obj", "val"])
            segs = [("/a", val())] + ([("/b", None), ("/b/c", None)] if sub == "absent" else
                                      [("/b", "?"), ("/b/c", val())] if sub == "obj" else [("/b", val()), ("/b/c", None)])
            extra = random.choice([0, 0, 0, 1])
        else:
            segs = [("/a", val())] + ([("/b", val())] if t[0] == "c" else [])
            extra = 0
        objs.append(obj(t, segs, extra, NOW if t in TIMED else None))
        rules.append(TOOLS.index(t) + 1)
    res = decide(P4, objs)
    proc = [r["verdict"] == "SATISFIED" and r["rule"] == k for r, k in zip(res, rules)]
    ck = certify(P4, objs, rules, witnesses(P4, objs))
    tot += len(objs)
    sat += sum(proc)
    disagree += sum(1 for a, b in zip(proc, ck) if a != b)
out(disagree == 0 and 0 < sat < tot, "4 x 3000 objects at random (comparisons, before, after, within, a value with "
    "its time, only): the checker accepts exactly the %d the procedure satisfies%s"
    % (sat, "" if not disagree else ": %d disagree" % disagree))

# 3. time
P3 = pol("t.txt", "allow mcp %s tools/call b arg /t before now+1h\n" % U +
         "allow mcp %s tools/call a arg /t after now-90s\n" % U +
         "allow mcp %s tools/call w arg /t within now-1d..now\n" % U +
         "allow mcp %s tools/call plain arg /t prefix \"\"\n" % U)
TR = {"b": 1, "a": 2, "w": 3, "plain": 4}


def iso(sec, frac=""):
    return '"%s%sZ"' % (datetime.datetime.fromtimestamp(sec, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"), frac)


TCASES = [
    ("b", iso(NOW + 3599, ".999999999"), True, "before now+1h: a nanosecond before the bound"),
    ("b", iso(NOW + 3600), False, "... at the bound (before is strict)"),
    ("b", iso(NOW - 10 ** 8), True, "... long before"),
    ("a", iso(NOW - 90, ".000000001"), True, "after now-90s: a nanosecond after the bound"),
    ("a", iso(NOW - 90), False, "... at the bound (after is strict)"),
    ("w", iso(NOW - 86400), True, "within now-1d..now: at its lower bound (within holds at both)"),
    ("w", iso(NOW), True, "... at its upper bound"),
    ("w", iso(NOW, ".000000001"), False, "... a nanosecond past it"),
    ("w", '"2026-12-18T14:20:00+01:00"', True, "... the bound written with another offset"),
    ("w", '"2026-12-18T13:20:00.000+00:00"', True, "... with a fraction of zeros and +00:00"),
    ("b", '"2026-12-18T13:20:00z"', False, "not a time: a lowercase z"),
    ("b", '"2026-12-18t13:20:00Z"', False, "... a lowercase t"),
    ("b", '"2026-13-01T00:00:00Z"', False, "... month 13"),
    ("b", '"2025-02-29T00:00:00Z"', False, "... 29 February in a common year"),
    ("b", '"2026-12-18T24:00:00Z"', False, "... 24:00"),
    ("b", '"2026-12-18T23:59:60Z"', False, "... a leap second (:60)"),
    ("b", '"2026-12-18T13:20:00+24:00"', False, "... an offset of 24 hours"),
    ("b", '"2026-12-18T13:20:00.Z"', False, "... a point with no digits"),
    ("b", '"2026-12-18T13:20:00.0123456789Z"', False, "... ten digits of fraction"),
    ("b", '"1969-12-31T23:59:59Z"', False, "... a year before 1970"),
    ("b", '"2026-12-18 13:20:00Z"', False, "... a space for T"),
    ("b", '"2026-04-31T00:00:00Z"', False, "... the 31st of a 30-day month"),
    ("b", '"2026-12-18T13:20:00Zx"', False, "... trailing text"),
    ("b", str(NOW), False, "... an integer"),
    ("b", None, False, "... absent"),
    ("b", "?", False, "... an object or array"),
    ("b", '"2024-02-29T00:00:00Z"', True, "a time: 29 February in a leap year"),
]
objs = [obj(t, [("/t", v)], 0, NOW) for t, v, _, _ in TCASES]
res = decide(P3, objs)
for (t, v, w, what), r in zip(TCASES, res):
    g = r["verdict"] == "SATISFIED" and r["rule"] == TR[t]
    out(g == w, "the procedure: %s%s" % (what, "" if g == w else " (got %s)" % r))
ok = certify(P3, objs, [TR[t] for t, _, _, _ in TCASES], witnesses(P3, objs))
bad = [what for (t, v, w, what), r, c in zip(TCASES, res, ok) if (r["verdict"] == "SATISFIED") != c]
out(not bad, "the checker agrees on each%s" % ("" if not bad else ": " + repr(bad)))
# @now: needed exactly where a rule for the tool compares with the time
wit = witnesses(P3, [obj("b", [("/t", iso(NOW))], 0, NOW), obj("plain", [("/t", '"x"')])])
r = decide(P3, [obj("b", [("/t", iso(NOW))])])[0]
out(r["verdict"] != "SATISFIED", "the procedure: no @now, no time holds (the time matcher fails closed)")
for o, rule, w, what in (
        (obj("b", [("/t", iso(NOW))], 0, NOW), 1, True, "a time rule's object with @now: accepted"),
        (obj("b", [("/t", iso(NOW))]), 1, False, "the checker: a time rule's object without @now refused"),
        (obj("plain", [("/t", '"x"')], 0, NOW), 4, False, "... an object with @now where no rule for its tool compares with the time"),
        (obj("plain", [("/t", '"x"')]), 4, True, "... and without it there, accepted")):
    c = certify(P3, [o], [rule], wit)[0]
    out(c == w, what + ("" if c == w else " (got %s)" % c))
oo = obj("b", [("/t", iso(NOW))], 0, NOW)
for bad_o, what in ((oo.replace("@now=%d&" % NOW, "@now=0%d&" % NOW), "@now not canonical (a leading zero)"),
                    (oo.replace("@now=%d&" % NOW, "@now=%d&@now=%d&" % (NOW, NOW)), "@now twice"),
                    (B + "b#@now=%d&/t=%s&+0" % (NOW, esc(iso(NOW))), "@now not last"),
                    (oo.replace("@now=%d&" % NOW, "@now=-5&"), "@now negative")):
    rp = decide(P3, [bad_o])[0]
    c = certify(P3, [bad_o], [1], wit)[0]
    out(rp["verdict"] != "SATISFIED" and not c, "an object with %s: not SATISFIED, its certificate refused%s"
        % (what, "" if rp["verdict"] != "SATISFIED" and not c else " (%s, %s)" % (rp, c)))

# 4. proposals and grants
PG = pol("g.txt", "step_up mcp %s tools/call book arg /end ge /start arg /room prefix \"r\" mode=hold timeout=60\n" % U +
         "step_up mcp %s tools/call sched arg /run_at within now..now+168h arg /n lt /m arg /m range 1..9 mode=hold timeout=60\n" % U +
         "step_up mcp %s tools/call cmp arg /a gt /b mode=hold timeout=60\n" % U)


def propose(rule, o):
    r = run([VDP, PG, "propose"], "%d %s\n" % (rule, o.encode().hex())).stdout.strip()
    return r if r == "=" or r.startswith("error") else bytes.fromhex(r).decode()


RT = '"2026-12-19T09:00:00+01:00"'
OS = obj("sched", [("/run_at", RT), ("/n", "2"), ("/m", "5")], 0, NOW)
for rule, o, w, what in (
        (1, obj("book", [("/end", "5"), ("/start", "3"), ("/room", '"r1"')]),
         ' arg /end =5 arg /start =3 arg /room ="r1"', "both values compared, and the rule's other pointer, in the rule's order"),
        (2, OS, ' arg /run_at ="2026-12-19T09:00:00+01:00" arg /run_at within now..now+7d arg /n =2 arg /m =5',
         "the time matcher copied after its value (168h written 7d), Q named once"),
        (3, obj("cmp", [("/a", "2"), ("/b", "1")]), " arg /a =2 arg /b =1", "a rule that only compares: both values")):
    g = propose(rule, o)
    out(g == w, "the proposal: %s%s" % (what, "" if g == w else " (got %r)" % g))


def grant_file(name, line, rule):
    p = os.path.join(D, name)
    with open(p, "w") as f:
        f.write("grant\nstep_up line %d\n%s\ncount 1\n" % (line, rule))
    return p


def both(p):
    a, b = run([VDP, PG, "grant", p]), run([CERT, PG, "grant", p])
    return a.returncode, b.returncode, (a.stdout + a.stderr + b.stdout + b.stderr).strip()


S = "allow mcp %s tools/call sched" % U
GA = propose(2, OS)
g = grant_file("s.grant", 5, S + GA)
ra, rb, why = both(g)
out(ra == 0 and rb == 0, "the proposal is a grant both parsers read%s" % ("" if ra == rb == 0 else ": " + why))
late = OS.replace("@now=%d&" % NOW, "@now=%d&" % (NOW + 8 * 86400))
res = decide(PG, [OS, late], [g])
ok = len(res) == 2 and res[0]["verdict"] == "SATISFIED" and res[0].get("grant") == 0 and res[1]["verdict"] != "SATISFIED"
out(ok, "... the procedure allows its call under it while its time holds, and not 8 days on (the grant keeps the "
    "rule's time)%s" % ("" if ok else ": %s" % res))
for name, rule, want, what in (
        ("e1", S + ' arg /run_at ="2026-12-19T09:00:00+01:00" arg /run_at within now..now+168h arg /n =2 arg /m =5', True,
         "a grant with the rule's bounds written alike (168h): read by both"),
        ("e2", S + ' arg /run_at ="2026-12-19T09:00:00+01:00" arg /n =2 arg /m =5', False,
         "refused by both: a grant dropping its rule's time matcher"),
        ("e3", S + ' arg /run_at ="2026-12-19T09:00:00+01:00" arg /run_at within now..now+8d arg /n =2 arg /m =5', False,
         "... changing a bound"),
        ("e4", S + ' arg /run_at ="2026-12-19T09:00:00+01:00" arg /run_at within now..now+7d arg /n lt /m arg /m =5', False,
         "... with a comparison"),
        ("e5", S + ' arg /run_at ="2026-12-19T09:00:00+01:00" arg /run_at within now..now+7d arg /n =2 arg /m =5 '
         'arg /x before now', False, "... with a time matcher its rule hasn't"),
        ("e6", S, False, "... naming no arguments, where its rule compares with the time")):
    ra, rb, why = both(grant_file(name + ".grant", 5, rule))
    ok = (ra == 0 and rb == 0) if want else (ra != 0 and rb != 0)
    out(ok, what + ("" if ok else ": " + why))
sys.exit(1 if fails else 0)
