#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1480_args_ref.py — v1.48 step 2: warden-proxy's reading of an MCP call's
arguments (tests/mcp_args_test, built from mcp_args.c, mcp_nfc.c and
mcp_json.c) against Python's own: json for the body, unicodedata for NFC.

  v1480_args_ref.py DRIVER N SEED [VDP]
                                      N random calls, each spelled at random
                                      (escapes, whitespace, member order),
                                      with pointers into them and beside them;
                                      with VDP (tools/vdp_check), each value
                                      the proxy gives, written in canonical
                                      JSON by the Warden's functions and read
                                      back by json (the round trip)
  v1480_args_ref.py DRIVER nfc        every code point, and combining sequences
  v1480_args_ref.py DRIVER rewrite N SEED
                                      v1.48 step 4: N calls narrowed (drops and
                                      sets, ma_rewrite) as Python's own dicts
                                      narrow them, each result read again as a
                                      call

Prints one line, "PASS ..." or "FAIL ..." with the first disagreements.
"""
import json
import random
import re
import subprocess
import sys
import unicodedata as ud

KEYS = ["a", "b", "0", "1", "c/d", "e~f", "s", "n", "x", "y", "z", "é", "é", "q r", "\U0001F600"]
STRS = ["y" * 5000, "", "x", "/etc/passwd", "é", "é", "Å", "Å", "각", "가",
        "ậ", "ậ", "ḍ̇", "q\"b\\", "\n\t\u0001", "\u0000", "\U0001F600",
        "क़", "क़", "שּׁ", "Ω", "x" * 300, "́" * 50 + "e", "豈", "̈́"]
NUMS = ["0", "-0", "1", "-7", "1.5", "1e2", "1E-3", "-0.0", "12345678901234567890", "9007199254740993", "1e400",
        "3.14159", "0.1"]


def rand_value(rng, depth):
    r = rng.random()
    if depth < 4 and r < 0.25:
        return {k: rand_value(rng, depth + 1) for k in rng.sample(KEYS, rng.randint(0, 4))}
    if depth < 4 and r < 0.4:
        return [rand_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    if r < 0.7:
        return rng.choice(STRS)
    if r < 0.85:
        return ("num", rng.choice(NUMS))
    return rng.choice([True, False, None])


def spell(v, rng):
    """JSON text for v, spelled at random"""
    sp = lambda: rng.choice(["", "", " ", "\n  ", "\t"])
    if isinstance(v, tuple):
        return v[1]
    if isinstance(v, dict):
        items = list(v.items())
        rng.shuffle(items)
        return "{" + sp() + ("," + sp()).join(spell_str(k, rng) + sp() + ":" + sp() + spell(x, rng)
                                             for k, x in items) + sp() + "}"
    if isinstance(v, list):
        return "[" + sp() + ("," + sp()).join(spell(x, rng) for x in v) + sp() + "]"
    if isinstance(v, str):
        return spell_str(v, rng)
    return json.dumps(v)


def spell_str(s, rng):
    out = ['"']
    for ch in s:
        o = ord(ch)
        r = rng.random()
        if ch in '"\\' or o < 0x20:
            out.append(json.dumps(ch)[1:-1])
        elif r < 0.25:
            out.append(json.dumps(ch, ensure_ascii=True)[1:-1] if o > 0x7e else "\\u%04x" % o)
        elif ch == "/" and r < 0.5:
            out.append("\\/")
        else:
            out.append(ch)
    return "".join(out) + '"'


def paths(v, pre=""):
    """the pointers into v"""
    out = []
    if isinstance(v, dict):
        for k, x in v.items():
            p = pre + "/" + k.replace("~", "~0").replace("/", "~1")
            out.append(p)
            out += paths(x, p)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            p = pre + "/" + str(i)
            out.append(p)
            out += paths(x, p)
    return out


def ptr_ok(p):
    toks = p[1:].split("/")
    return (2 <= len(p) <= 256 and p[0] == "/" and len(toks) <= 8 and
            all(t and t != "-" and all("!" <= c <= "~" for c in t) and not re.search(r"~(?![01])", t) for t in toks))


def want_line(args, present, ptrs):
    kind = 0 if not present else 1 if isinstance(args, dict) else 2
    top = len(args) if kind == 1 else 0
    out = [f"args={kind} top={top}"]
    for p in ptrs:
        if kind != 1:
            out.append("absent")
            continue
        cur, found = args, True
        for t in p[1:].split("/"):
            t = t.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and t in cur:
                cur = cur[t]
            elif isinstance(cur, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", t) and int(t) < len(cur):
                cur = cur[int(t)]
            else:
                found = False
                break
        if not found:
            out.append("absent")
        elif isinstance(cur, (dict, list)):
            out.append("present")
        elif isinstance(cur, str):
            b = ud.normalize("NFC", cur).encode()
            out.append("over" if len(b) > 4095 else "v:s:" + (b.hex() or "="))
        else:
            t = cur[1] if isinstance(cur, tuple) else json.dumps(cur)
            out.append("v:l:" + t.encode().hex())
    return " ".join(out)


def run_calls(driver, n, seed, vdp=None):
    rng = random.Random(seed)
    lines, wants = [], []
    for _ in range(n):
        present = rng.random() < 0.9
        args = rand_value(rng, 0) if rng.random() < 0.1 else \
            {k: rand_value(rng, 1) for k in rng.sample(KEYS, rng.randint(0, 6))}
        params = {"name": "t"}
        body = '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"t"%s}}' % (
            rng.randint(1, 99), (',"arguments":' + spell(args, rng)) if present else "")
        ps = [p for p in paths(args) if ptr_ok(p)] if isinstance(args, (dict, list)) else []
        extra = ["/nope", "/a/9", "/a/01", "/0/0", "/s/x", "/x/y/z/w", "/e~0f", "/c~1d/a"]
        ptrs = rng.sample(ps, min(len(ps), rng.randint(0, 6))) + rng.sample(extra, rng.randint(0, 3))
        ptrs = list(dict.fromkeys(ptrs))[:64]
        lines.append(" ".join([body.encode().hex()] + ptrs))
        wants.append(want_line(args, present, ptrs))
        del params
    got = subprocess.run([driver, "resolve"], input="\n".join(lines) + "\n", capture_output=True, text=True,
                         timeout=600).stdout.splitlines()
    bad = [(l, g, w) for l, g, w in zip(lines, got, wants) if g != w]
    if len(got) != len(lines) or bad:
        print(f"FAIL: {len(bad)} of {len(lines)} calls read otherwise (answered {len(got)})")
        for l, g, w in bad[:3]:
            print("   body", bytes.fromhex(l.split()[0]).decode()[:200], "ptrs", l.split()[1:])
            print("   got ", g[:300])
            print("   want", w[:300])
        return 1
    nv = sum(w.count("v:") for w in wants)
    if vdp:
        vals = [t for g in got for t in g.split() if t.startswith("v:")]
        q = [("s " if t[2] == "s" else "l ") + t[4:] for t in vals]      # "=": the empty string
        canon = subprocess.run([vdp, "/dev/null", "canon"], input="\n".join(q) + "\n", capture_output=True, text=True,
                               timeout=600).stdout.splitlines()
        bad, refused = [], 0
        for t, c in zip(vals, canon):
            raw = bytes.fromhex(t[4:] if t[4:] != "=" else "")
            if t[2] == "s":
                ok = c != "error" and json.loads(bytes.fromhex(c).decode()) == raw.decode() and \
                    ud.is_normalized("NFC", raw.decode())
            else:
                x = json.loads(raw)
                # 2^53 and beyond (every such double is integral, infinity too): no canonical form
                big = isinstance(x, (int, float)) and not isinstance(x, bool) and abs(float(x)) >= 2 ** 53
                if c == "error":
                    refused += 1
                    ok = big
                else:
                    y = json.loads(bytes.fromhex(c))
                    ok = not big and (y == x if isinstance(x, bool) or x is None else float(y) == float(x))
            if not ok:
                bad.append((t, c))
        if len(canon) != len(vals) or bad:
            print(f"FAIL: the round trip differs on {len(bad)} of {len(vals)} values: {bad[:3]}")
            return 1
        print(f"PASS: {len(vals)} values written in canonical JSON and read back the same "
              f"({refused} numbers of 2^53 or beyond refused)")
    print(f"PASS: {n} calls read as Python reads them ({nv} values, NFC of Unicode {ud.unidata_version} "
          f"in Python's reference)")
    return 0


MISSING = object()       # a member not there (a JSON null is None)


def run_rewrite(driver, n, seed):
    """v1.48 step 4: ma_rewrite against a dict's"""
    rng = random.Random(seed)
    lits = ['"en"', "5", "true", "null", '"a\\"b"', "-1.5"]
    lines, wants = [], []
    for _ in range(n):
        present = rng.random() < 0.9
        args = {k: rand_value(rng, 1) for k in rng.sample(KEYS, rng.randint(0, 5))}
        body = '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"t"%s}}' % (
            rng.randint(1, 99), (',"arguments":' + spell(args, rng)) if present else "")
        ps = [p for p in paths(args) if ptr_ok(p)] + ["/new", "/a/new", "/x/y/z", "/0/q"]
        mods = []
        for _ in range(rng.randint(1, 3)):
            p = rng.choice(ps)
            mods.append((1, p, None) if rng.random() < 0.5 else (2, p, rng.choice(lits)))
        # the reference: dicts, objects only on the way
        def plain(v):
            if isinstance(v, tuple):
                return json.loads(v[1])
            if isinstance(v, dict):
                return {k: plain(x) for k, x in v.items()}
            if isinstance(v, list):
                return [plain(x) for x in v]
            return v
        cur = {"a": plain(args)} if present else {}
        want = None
        for op, p, val in mods:
            toks = [t.replace("~1", "/").replace("~0", "~") for t in p[1:].split("/")]
            node, ok = cur, True
            for t in ["a"] + toks[:-1]:
                if not isinstance(node, dict):
                    ok, want = False, "fail"
                    break
                if t not in node:
                    if op == 1:
                        node = MISSING
                        break
                    ok, want = False, "fail"
                    break
                node = node[t]
            if not ok:
                break
            if node is MISSING:
                continue
            if not isinstance(node, dict):
                want = "fail"
                break
            if op == 1:
                node.pop(toks[-1], None)
            else:
                node[toks[-1]] = json.loads(val)
        if want is None:
            want = cur.get("a")
        lines.append(" ".join([body.encode().hex()] + [f"{op}:{p.encode().hex()}" + (f":{v.encode().hex()}" if v else "")
                                                      for op, p, v in mods]))
        wants.append((want, present))
    got = subprocess.run([driver, "rewrite"], input="\n".join(lines) + "\n", capture_output=True, text=True,
                         timeout=600).stdout.splitlines()
    bad, nfail = [], 0
    for l, g, (w, present) in zip(lines, got, wants):
        if w == "fail":
            nfail += 1
            if not g.startswith("fail"):
                bad.append((l, g, w))
            continue
        if g.startswith("fail"):
            bad.append((l, g, w))
            continue
        r = json.loads(bytes.fromhex(g))
        if r["params"].get("arguments") != w or (not present and w is not None and "arguments" not in r["params"]):
            bad.append((l, g, w))
    if len(got) != len(lines) or bad:
        print(f"FAIL: {len(bad)} of {len(lines)} narrowings differ (answered {len(got)})")
        for l, g, w in bad[:3]:
            print("   in  ", bytes.fromhex(l.split()[0]).decode()[:200], l.split()[1:])
            print("   got ", (bytes.fromhex(g).decode() if not g.startswith("fail") else g)[:300])
            print("   want", str(w)[:300])
        return 1
    print(f"PASS: {n} calls narrowed as Python's dicts narrow them ({nfail} refused: a member set where there "
          f"is no object, or through an array or a scalar), each read again as a call")
    return 0


def run_nfc(driver):
    rng = random.Random(1)
    cps = [c for c in range(0x110000) if not 0xD800 <= c <= 0xDFFF and ud.category(chr(c)) != "Cn"]
    strs = [chr(c) for c in cps]
    marks = [c for c in cps if ud.combining(chr(c))]
    pool = marks + [c for c in cps if ud.decomposition(chr(c))] + list(range(0x20, 0x7f)) + \
        list(range(0x1100, 0x1200)) + [0xAC00, 0xAC01, 0xD7A3]
    for _ in range(100000):
        strs.append("".join(chr(rng.choice(pool)) for _ in range(rng.randint(1, 8))))
    out = subprocess.run([driver, "nfc"], input="\n".join(s.encode().hex() for s in strs) + "\n",
                         capture_output=True, text=True, timeout=600).stdout.splitlines()
    bad = [s for s, o in zip(strs, out) if o != ud.normalize("NFC", s).encode().hex()]
    if len(out) != len(strs) or bad:
        print(f"FAIL: NFC differs on {len(bad)} of {len(strs)} strings: "
              f"{[[hex(ord(c)) for c in s] for s in bad[:3]]}")
        return 1
    print(f"PASS: NFC of {len(cps)} assigned code points and 100000 combining sequences as Python's "
          f"(Unicode {ud.unidata_version})")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[2] == "nfc":
        sys.exit(run_nfc(sys.argv[1]))
    if len(sys.argv) == 5 and sys.argv[2] == "rewrite":
        sys.exit(run_rewrite(sys.argv[1], int(sys.argv[3]), int(sys.argv[4])))
    sys.exit(run_calls(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4] if len(sys.argv) > 4 else None))
