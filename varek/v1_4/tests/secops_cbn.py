#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1.59 step 1 (docs/security/v1.59-secops-feed.md, D5 (b)): a small stand-in
for the engine that runs Google SecOps' parsers, which runs only at Google.
It knows the statements integrations/secops/parser's parser uses, and refuses
any other:

    filter, mutate (replace, merge, convert, copy, rename), json, grok with
    named groups, date with UNIX_MS, drop, if / else if / else, for ... map

It is stricter than the engine where the engine's pages say a construct may
fail: reading a token that was never set, or `%{...}` of anything but text,
is an error. It is not a claim about how the engine behaves: Google's own
answers are (D5 (a), integrations/secops/parser/run_parser.py).

    secops_cbn.py EVENTS.ocsf.jsonl ...   compare the parser's events with
                                          tools/varek_secops.py's
    secops_cbn.py --expected              write the parser's expected_events
                                          again, as tools/varek_secops.py
                                          writes them, with what Google
                                          adds (after a new sample)
"""
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
sys.path.insert(0, os.path.join(HERE, "integrations", "secops", "parser"))
import run_parser as rp  # noqa: E402
import varek_secops as so  # noqa: E402

LEFT_OUT = ("ocsf_event", "varek_mcp_arguments")              # D4


class CbnError(Exception):
    """the parser's text is not what this stand-in knows"""


class Failed(Exception):
    """a statement failed (its on_error, if it has one, is set)"""


class Dropped(Exception):
    """a `drop`: the line makes no event"""


# ----------------------------------------------------------- reading it --

TOKEN = re.compile(r'\s+|#[^\n]*|(?P<s>"(?:[^"\\]|\\.)*")|(?P<op>=>|==|!=|=~|[{}\[\],!()])|(?P<w>[A-Za-z_@][\w.@]*)')


def tokens(text):
    out, i = [], 0
    while i < len(text):
        m = TOKEN.match(text, i)
        if not m:
            raise CbnError(f"line {text.count(chr(10), 0, i) + 1}: cannot read {text[i:i + 30]!r}")
        i = m.end()
        if m.group("s"):
            out.append(("s", re.sub(r'\\(["\\])', r"\1", m.group("s")[1:-1])))
        elif m.group("op"):
            out.append(("op", m.group("op")))
        elif m.group("w"):
            out.append(("w", m.group("w")))
    return out


class Reader:
    def __init__(self, text):
        self.t, self.i = tokens(text), 0

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else ("end", "")

    def take(self, kind=None, val=None):
        t = self.peek()
        if (kind and t[0] != kind) or (val is not None and t[1] != val):
            raise CbnError(f"token {self.i}: {t} where {val or kind} should be (after {self.t[max(0, self.i - 6):self.i]})")
        self.i += 1
        return t[1]

    def is_(self, val, kind=None):
        t = self.peek()
        return t[1] == val and t[0] == (kind or t[0]) and t[0] != "s"

    def program(self):
        self.take("w", "filter")
        b = self.block()
        self.take("end")
        return b

    def block(self):
        self.take("op", "{")
        out = []
        while not self.is_("}"):
            out.append(self.statement())
        self.take("op", "}")
        return out

    def statement(self):
        w = self.take("w")
        if w == "if":
            arms, other = [(self.either(), self.block())], None
            while self.is_("else"):
                self.take()
                if self.is_("if"):
                    self.take()
                    arms.append((self.either(), self.block()))
                else:
                    other = self.block()
                    break
            return ("if", arms, other)
        if w == "for":
            k = self.take("w")
            self.take("op", ",")
            v = self.take("w")
            self.take("w", "in")
            src = self.take("w")
            self.take("w", "map")
            return ("for", k, v, src, self.block())
        if w not in ("mutate", "json", "grok", "date", "drop"):
            raise CbnError(f"`{w}` is not a statement this stand-in knows")
        self.take("op", "{")
        opts = []
        while not self.is_("}"):
            name = self.take("w")
            self.take("op", "=>")
            opts.append((name, self.value()))
        self.take("op", "}")
        return (w, opts)

    def value(self):
        if self.peek()[0] == "s":
            return self.take()
        if self.is_("["):
            self.take()
            out = [self.take("s")]
            while self.is_(","):
                self.take()
                out.append(self.take("s"))
            self.take("op", "]")
            return out
        if self.is_("{"):
            self.take()
            out = []
            while not self.is_("}"):
                k = self.take("s")
                self.take("op", "=>")
                out.append((k, self.take("s")))
            self.take("op", "}")
            return dict(out) if len(dict(out)) == len(out) else self.twice(out)
        raise CbnError(f"{self.peek()} is not a value this stand-in knows")

    @staticmethod
    def twice(out):
        raise CbnError(f"a key set twice in one block: {[k for k, _ in out]}")

    # conditions: `or` of `and`s of tests
    def either(self):
        out = [self.both()]
        while self.is_("or"):
            self.take()
            out.append(self.both())
        return ("or", out)

    def both(self):
        out = [self.test()]
        while self.is_("and"):
            self.take()
            out.append(self.test())
        return ("and", out)

    def test(self):
        if self.is_("("):
            self.take()
            c = self.either()
            self.take("op", ")")
            return c
        if self.is_("!"):
            self.take()
            return ("not", self.token())
        t = self.token()
        if self.peek()[0] == "op" and self.peek()[1] in ("==", "!=", "=~"):
            return (self.take(), t, self.take("s"))
        return ("set", t)

    def token(self):
        path = []
        while self.is_("["):
            self.take()
            path.append(self.take("w"))
            self.take("op", "]")
        if not path:
            raise CbnError(f"{self.peek()} where a [token] should be")
        return ".".join(path)


# ----------------------------------------------------------- running it --

MISSING = object()


class Run:
    def __init__(self, program, line):
        self.s = {"message": line, "@output": []}
        self.block(program)

    def get(self, path):
        cur = self.s
        for p in path.split("."):
            if not isinstance(cur, dict) or p not in cur:
                return MISSING
            cur = cur[p]
        return cur

    def set(self, path, val):
        cur, parts = self.s, path.split(".")
        for p in parts[:-1]:
            if cur.get(p, "") == "":                     # a token initialised to "" may become an object
                cur[p] = {}
            cur = cur[p]
            if not isinstance(cur, dict):
                raise Failed(f"{path}: {p} is not an object")
        cur[parts[-1]] = val

    def text(self, tpl):
        def one(m):
            v = self.get(m.group(1))
            if not isinstance(v, str):
                raise Failed(f"%{{{m.group(1)}}} is not text")
            return v
        return re.sub(r"%\{([\w.@]+)\}", one, tpl)

    def holds(self, c):
        if c[0] == "or":
            return any(self.holds(x) for x in c[1])
        if c[0] == "and":
            return all(self.holds(x) for x in c[1])
        v = self.get(c[1])
        if v is MISSING:
            raise CbnError(f"[{c[1]}] is tested but was never set")
        if c[0] in ("not", "set"):
            if not isinstance(v, bool):
                raise CbnError(f"[{c[1]}] is tested as an on_error flag and is not one")
            return v if c[0] == "set" else not v
        if not isinstance(v, str):
            raise CbnError(f"[{c[1]}] is compared and is not text")
        return v == c[2] if c[0] == "==" else v != c[2] if c[0] == "!=" else re.search(c[2], v) is not None

    def block(self, b):
        for st in b:
            if st[0] == "if":
                for cond, arm in st[1]:
                    if self.holds(cond):
                        self.block(arm)
                        break
                else:
                    self.block(st[2] or [])
            elif st[0] == "for":
                src = self.get(st[3])
                if not isinstance(src, dict):
                    raise CbnError(f"for ... in {st[3]} map: not an object")
                for k, v in src.items():
                    self.s[st[1]], self.s[st[2]] = k, v
                    self.block(st[4])
            else:
                flag = [v for k, v in st[1] if k == "on_error"]
                opts = [(k, v) for k, v in st[1] if k != "on_error"]
                try:
                    getattr(self, "do_" + st[0])(opts)
                    failed = False
                except Failed:
                    if not flag:
                        raise
                    failed = True
                if flag:
                    self.set(flag[0], failed)

    def do_mutate(self, opts):
        for op, arg in opts:
            if not isinstance(arg, dict):
                raise CbnError(f"mutate {op}: not a block")
            for k, v in arg.items():
                if op == "replace":
                    self.set(k, self.text(v))
                elif op in ("copy", "rename"):
                    src = v if op == "copy" else k
                    x = self.get(src)
                    if x is MISSING:
                        raise Failed(f"{op}: no {src}")
                    self.set(k if op == "copy" else v, json.loads(json.dumps(x)))
                elif op == "merge":
                    x, dst = self.get(v), self.get(k)
                    if x is MISSING:
                        raise Failed(f"merge: no {v}")
                    if dst is MISSING or dst == "":
                        dst = []
                    self.set(k, dst + [json.loads(json.dumps(x))])
                elif op == "convert":
                    x = self.get(k)
                    if x is MISSING or x is None or isinstance(x, (dict, list)):
                        raise Failed(f"convert: {k}")
                    if v == "string":
                        self.set(k, x if isinstance(x, str) else json.dumps(x))
                    elif v == "integer":
                        try:
                            self.set(k, int(x))
                        except ValueError:
                            raise Failed(f"convert: {k}")
                    elif v == "ipaddress":
                        import ipaddress
                        try:
                            ipaddress.ip_address(x)
                        except ValueError:
                            raise Failed(f"convert: {k}")
                    else:
                        raise CbnError(f"convert to {v}")
                else:
                    raise CbnError(f"mutate {op}")

    def do_drop(self, opts):
        if [k for k, _ in opts] != ["tag"]:
            raise CbnError(f"drop with {opts}")
        raise Dropped(opts[0][1])

    def do_json(self, opts):
        if [k for k, _ in opts] != ["source"]:
            raise CbnError(f"json with {opts}")
        try:
            d = json.loads(self.get(opts[0][1]))
        except ValueError:
            raise Failed("not JSON")
        if not isinstance(d, dict):
            raise Failed("not an object")
        self.s.update(d)                                  # a member replaces the token of its name, `message` too

    def do_grok(self, opts):
        o = dict(opts)
        if set(o) - {"match", "overwrite"} or len(o["match"]) != 1:
            raise CbnError("grok with other options")
        (src, pat), = o["match"].items()
        if re.search(r"%\{", pat):
            raise CbnError("grok's own patterns")
        m = re.search(pat, self.get(src))
        if not m:
            raise Failed("no match")
        for k, v in m.groupdict().items():
            if k not in (o.get("overwrite") or []):
                raise CbnError(f"grok sets {k} with no overwrite")
            self.set(k, v)

    def do_date(self, opts):
        o = dict(opts)
        if set(o) != {"match", "target"} or o["match"][1:] != ["UNIX_MS"]:
            raise CbnError("date with other options")
        v = self.get(o["match"][0])
        if not isinstance(v, str) or not re.fullmatch(r"[0-9]+", v):
            raise Failed("not a time")
        t = datetime.datetime.fromtimestamp(int(v) / 1000.0, datetime.timezone.utc)
        self.set(o["target"], t.isoformat(timespec="milliseconds").replace("+00:00", "Z"))


def program(path=rp.PARSER):
    return Reader(open(path, encoding="utf-8").read()).program()


def parse(prog, line):
    """one raw line -> the events the parser writes for it"""
    try:
        out = Run(prog, line).s["@output"]
    except Dropped:
        return []
    return [camel(e["idm"]["read_only_udm"]) for e in out]


# ------------------------------------------------ the form Google answers in --

def camel(u):
    """a UDM event with the parser's or the export's names -> the JSON runParser answers with"""
    def name(k):
        return re.sub(r"_([a-z0-9])", lambda m: m.group(1).upper(), k)

    def walk(x):
        if isinstance(x, dict):
            return {name(k): walk(v) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v) for v in x]
        return x
    rest = {k: v for k, v in u.items() if k != "additional"}
    out = walk(rest)
    add = u.get("additional") or {}
    if isinstance(add.get("fields"), list):
        add = {f["key"]: f["value"]["string_value"] for f in add["fields"]}
    if add:
        out["additional"] = dict(add)
    return out


def wanted(line):
    """the event tools/varek_secops.py writes for the line, less what D4 leaves out"""
    u = so.udm(json.loads(line), line)
    u["additional"] = {k: v for k, v in u.get("additional", {}).items() if k not in LEFT_OUT}
    return camel(u)


def compare(prog, line):
    """what the parser writes for a line and the export doesn't, or the other way round"""
    try:
        got = parse(prog, line)
    except Failed as e:
        return [f"the parser failed: {e}"]
    if len(got) != 1:
        return [f"{len(got)} events"]
    return rp.differences(wanted(line), got[0])


def at_google(u):
    """the event as runParser answers it: Google copies a noun's hostname and
    ip into its asset, which neither the parser nor the export writes"""
    out = dict(u)
    for noun in ("principal", "target"):
        same = {k: u[noun][k] for k in ("hostname", "ip") if k in u.get(noun, {})}
        if same:
            out[noun] = {**u[noun], "asset": same}
    return out


def expected_text(case):
    """a sample file's expected events, in the layout Google's repository has;
    Google's validation script compares them with what runParser answers"""
    out = []
    for line in rp.lines(case):
        u = at_google(wanted(line))
        out.append({"event": {"timestamp": u["metadata"]["eventTimestamp"], "idm": {"readOnlyUdm": u}}})
    return json.dumps({"events": out}, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def main(paths):
    if paths == ["--expected"]:
        for c in rp.cases():
            with open(os.path.join(rp.EXPECTED, c + "_events.json"), "w", encoding="utf-8") as fh:
                fh.write(expected_text(c))
        return 0
    prog, n, bad = program(), 0, 0
    for p in paths:
        for i, line in enumerate(open(p, encoding="utf-8"), 1):
            if not line.strip():
                continue
            n += 1
            d = compare(prog, line.strip())
            if d:
                bad += 1
                if bad <= 10:
                    print(f"{p}:{i}: " + "\n    ".join(d))
    print(f"secops_cbn: {n} events, {bad} differ from the export's")
    return 1 if bad or not n else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
