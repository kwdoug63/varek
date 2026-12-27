#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
smt_crosscheck.py — differential check of the Warden's SMT decision procedure
(smt_decide.c, driven through tools/vdp_check) against an off-the-shelf SMT
solver (the reference solver: its Python package is listed in
tools/requirements-crosscheck.txt and imported below as `smt`).

The policy is re-parsed here independently of the C parser and encoded in the
solver's string and bitvector theories:

    s : String, length <= L, every character in 1..255
    f : BitVec(32), no bit outside the ABI open(2) flag set K
    rule_i  :=  S_i(s) AND (f & m_i) == v_i
    S_i     :=  prefix(c, s) | s == c | s == c OR prefix(c ++ ":", s)

For every checked item the solver's answer must match the procedure's:

  ground     concrete (kind, s, f): the verdict of the first rule that holds.
  symbolic   concrete s, symbolic f (the --plan gate's file_open): SATISFIED iff
             no admissible f yields anything but SATISFIED (a universally
             quantified check), likewise UNSATISFIED, else UNKNOWN.
  reach      is there any (s, f) for which rule i is the first rule to hold?

Agreement rules (the gate):
  - a definite verdict (SATISFIED / UNSATISFIED / REACHABLE / DEAD) from the
    procedure must equal the solver's; any difference is a soundness failure;
  - an UNKNOWN from the procedure must equal the solver's UNKNOWN, except when
    the procedure reports its documented enumeration bound (conservative).

Usage:
  smt_crosscheck.py --vdp tools/vdp_check [--fuzz N] [--seed S] POLICY...
Exit 0 iff there are zero disagreements.
"""

import argparse
import datetime
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile

try:
    import z3 as smt  # the reference SMT solver; see tools/requirements-crosscheck.txt
except ImportError:   # parse_policy needs no solver (the suites read policies with it); main() does
    smt = None


def require_z3():
    if smt is None:
        sys.exit("smt_crosscheck: z3 is not installed: pip install -r tools/requirements-crosscheck.txt")
    # z3 4.x times out on the regex queries (each a disagreement): refused, by name
    if smt.get_version()[0] < 5:
        sys.exit(f"smt_crosscheck: z3 {smt.get_version_string()} is too old: the cross-check needs z3 5.0 or "
                 "later (tools/requirements-crosscheck.txt; on aarch64 with glibc before 2.38, as RHEL 9, "
                 "pip builds it from source: it needs gcc-c++ and cmake)")

L = 4095
KNOWN = 0x007FFFC3
ACC = 0o3
FLAG_BITS = {
    "O_CREAT": 0o100, "O_EXCL": 0o200, "O_NOCTTY": 0o400, "O_TRUNC": 0o1000,
    "O_APPEND": 0o2000, "O_NONBLOCK": 0o4000, "O_DSYNC": 0o10000,
    "O_ASYNC": 0o20000, "O_DIRECT": 0o40000, "O_LARGEFILE": 0o100000,
    "O_DIRECTORY": 0o200000, "O_NOFOLLOW": 0o400000, "O_NOATIME": 0o1000000,
    "O_CLOEXEC": 0o2000000, "O_SYNC": 0o4000000, "O_PATH": 0o10000000,
    "O_TMPFILE": 0o20000000,
}


class PolicyError(Exception):
    pass


WS = re.compile(r"[ \t\r\n\v\f]+")        # ASCII whitespace only, as C strtok_r
MATCHERS = {"exact": "eq", "prefix": "prefix", "suffix": "suffix",
            "contains": "contains", "glob": "glob"}
GLOB_MAX_WILD = 32
GLOB_MAX_TOTAL = 4096
MAX_TOKENS = 64
ANY = frozenset(range(1, 256))
NOTSLASH = ANY - {ord("/")}


def is_flag_clause(t):
    return (t in ("readonly", "write", "access=ro", "access=wo", "access=rw")
            or (t[:1] in ("+", "-") and t[1:] in FLAG_BITS))


# ------------------------------------------------------------ regex terms --
# A small regular-expression algebra over bytes 1..255, used three ways: as the
# meaning of a glob (written from the grammar in smt_decide.h, independently of
# the C token machine), translated to the solver's regex theory, and decided directly by
# Brzozowski derivatives (the bounded-length reachability fallback below).
# Terms are interned integers so hashing and equality are O(1).

class RX:
    def __init__(self):
        self.node = []          # id -> tuple
        self.ids = {}           # tuple -> id
        self.nullable = []
        self.dcache = {}
        self.EMPTY = self._mk(("0",), False)
        self.EPS = self._mk(("e",), True)
        self.TOP = self.star(self.cset(ANY))    # every string (all bytes 1..255)

    def _mk(self, key, nul):
        i = self.ids.get(key)
        if i is None:
            i = len(self.node)
            self.node.append(key)
            self.ids[key] = i
            self.nullable.append(nul)
        return i

    def cset(self, s):
        s = frozenset(s)
        return self.EMPTY if not s else self._mk(("c", s), False)

    def lit(self, c, i=0):
        """c[i:] as a literal (c a str of latin-1 chars)."""
        if i >= len(c):
            return self.EPS
        return self._mk(("l", c, i), False)

    def cat(self, a, b):
        if a == self.EMPTY or b == self.EMPTY:
            return self.EMPTY
        if a == self.EPS:
            return b
        if b == self.EPS:
            return a
        na = self.node[a]
        if na[0] == ".":                      # right-associate
            return self.cat(na[1], self.cat(na[2], b))
        return self._mk((".", a, b), self.nullable[a] and self.nullable[b])

    def cats(self, *xs):
        r = self.EPS
        for x in reversed(xs):
            r = self.cat(x, r)
        return r

    def star(self, a):
        if a in (self.EMPTY, self.EPS):
            return self.EPS
        if self.node[a][0] == "*":
            return a
        return self._mk(("*", a), True)

    def alt(self, *xs):
        items = set()
        for x in xs:
            n = self.node[x]
            if n[0] == "|":
                items |= n[1]
            elif x != self.EMPTY:
                items.add(x)
        if self.TOP in items:
            return self.TOP
        if not items:
            return self.EMPTY
        if len(items) == 1:
            return next(iter(items))
        fs = frozenset(items)
        return self._mk(("|", fs), any(self.nullable[x] for x in fs))

    def conj(self, *xs):
        items = set()
        for x in xs:
            n = self.node[x]
            if n[0] == "&":
                items |= n[1]
            elif x == self.EMPTY:
                return self.EMPTY
            elif x != self.TOP:
                items.add(x)
        if not items:
            return self.TOP
        if len(items) == 1:
            return next(iter(items))
        fs = frozenset(items)
        return self._mk(("&", fs), all(self.nullable[x] for x in fs))

    def neg(self, a):
        n = self.node[a]
        if n[0] == "~":
            return n[1]
        return self._mk(("~", a), not self.nullable[a])

    def sets(self, a, acc=None, seen=None):
        """Every byte set a term distinguishes (for byte classes)."""
        acc = set() if acc is None else acc
        seen = set() if seen is None else seen
        stack = [a]
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            n = self.node[x]
            if n[0] == "c":
                acc.add(n[1])
            elif n[0] == "l":
                for ch in n[1][n[2]:]:
                    acc.add(frozenset([ord(ch)]))
            elif n[0] in (".",):
                stack += [n[1], n[2]]
            elif n[0] in ("*", "~"):
                stack.append(n[1])
            elif n[0] in ("|", "&"):
                stack += list(n[1])
        return acc

    def deriv(self, a, b):
        key = (a, b)
        r = self.dcache.get(key)
        if r is not None:
            return r
        n = self.node[a]
        k = n[0]
        if k in ("0", "e"):
            r = self.EMPTY
        elif k == "c":
            r = self.EPS if b in n[1] else self.EMPTY
        elif k == "l":
            r = self.lit(n[1], n[2] + 1) if ord(n[1][n[2]]) == b else self.EMPTY
        elif k == ".":
            first = self.cat(self.deriv(n[1], b), n[2])
            r = self.alt(first, self.deriv(n[2], b)) if self.nullable[n[1]] else first
        elif k == "*":
            r = self.cat(self.deriv(n[1], b), a)
        elif k == "|":
            r = self.alt(*[self.deriv(x, b) for x in n[1]])
        elif k == "&":
            r = self.conj(*[self.deriv(x, b) for x in n[1]])
        else:
            r = self.neg(self.deriv(n[1], b))
        self.dcache[key] = r
        return r

    def matches(self, a, s):
        for ch in s:
            b = ord(ch)
            if not 1 <= b <= 255:
                return False
            a = self.deriv(a, b)
            if a == self.EMPTY:
                return False
        return self.nullable[a]

    def shortest(self, a, limit, budget=400000):
        """Shortest string in a (length <= limit): the string, None if there is
        none within the limit, or raises RuntimeError past the state budget."""
        sets = self.sets(a)
        classes = {}
        for b in range(1, 256):
            sig = tuple(b in s for s in sets)
            classes.setdefault(sig, b)
        reps = sorted(classes.values())
        par = {a: None}
        frontier = [a]
        depth = 0
        while frontier:
            for x in frontier:
                if self.nullable[x]:
                    out = []
                    while par[x] is not None:
                        x, b = par[x]
                        out.append(chr(b))
                    return "".join(reversed(out))
            if depth == limit:
                return None
            nxt = []
            for x in frontier:
                for b in reps:
                    y = self.deriv(x, b)
                    if y == self.EMPTY or y in par:
                        continue
                    par[y] = (x, b)
                    nxt.append(y)
            if len(par) > budget:
                raise RuntimeError("derivative search budget")
            frontier = nxt
            depth += 1
        return None


def parse_glob(rx, pat, where):
    """The glob grammar of smt_decide.h, as a regular expression."""
    parts, run = [], []            # run: pending literal bytes (one lit term)

    class Parts(list):
        def append(self, x):
            if run:
                super().append(rx.lit("".join(run)))
                run.clear()
            super().append(x)
    parts = Parts()
    i, n, wild, after_slash = 0, len(pat), 0, False
    ntok = 0                       # tokens as the C program counts them
    gtoks = []                     # the token sequence (certificate witnesses)
    while i < n:
        ch = pat[i]
        if ch == "\\":
            if i + 1 >= n:
                raise PolicyError(f"{where}: lone backslash")
            run.append(pat[i + 1])
            gtoks.append(("lit", ord(pat[i + 1])))
            ntok += 1
            after_slash = False
            i += 2
        elif ch == "*":
            if pat[i + 1:i + 2] == "*":
                if pat[i + 2:i + 3] == "*":
                    raise PolicyError(f"{where}: ***")
                if after_slash and pat[i + 2:i + 3] == "/":
                    # "/**/": the '/' is already in the literal run; (.*/)? follows
                    parts.append(rx.alt(rx.EPS, rx.cat(rx.TOP, rx.cset([ord("/")]))))
                    gtoks.append(("segs",))
                    i += 3
                    after_slash = True
                else:
                    parts.append(rx.TOP)
                    gtoks.append(("dstar",))
                    i += 2
                    after_slash = False
            else:
                parts.append(rx.star(rx.cset(NOTSLASH)))
                gtoks.append(("star",))
                i += 1
                after_slash = False
            wild += 1
            ntok += 1
        elif ch == "?":
            parts.append(rx.cset(NOTSLASH))
            gtoks.append(("set", NOTSLASH))
            wild += 1
            ntok += 1
            after_slash = False
            i += 1
        elif ch == "[":
            j = i + 1
            neg = False
            if j < n and pat[j] in "!^":
                neg, j = True, j + 1
            members, first, closed = set(), True, False
            while j < n:
                x = pat[j]
                if x == "]" and not first:
                    closed, j = True, j + 1
                    break
                first = False
                if x == "\\":
                    if j + 1 >= n:
                        raise PolicyError(f"{where}: lone backslash")
                    j += 1
                    x = pat[j]
                j += 1
                y = x
                if j + 1 < n and pat[j] == "-" and pat[j + 1] != "]":
                    j += 1
                    y = pat[j]
                    if y == "\\":
                        if j + 1 >= n:
                            raise PolicyError(f"{where}: lone backslash")
                        j += 1
                        y = pat[j]
                    j += 1
                    if ord(y) < ord(x):
                        raise PolicyError(f"{where}: bad range")
                rng = set(range(ord(x), ord(y) + 1))
                if ord("/") in rng:
                    raise PolicyError(f"{where}: '/' in class")
                members |= rng
            if not closed:
                raise PolicyError(f"{where}: unterminated class")
            parts.append(rx.cset(NOTSLASH - members if neg else members))
            gtoks.append(("set", frozenset(NOTSLASH - members if neg else members)))
            wild += 1
            ntok += 1
            after_slash = False
            i = j
        else:
            run.append(ch)
            gtoks.append(("lit", ord(ch)))
            ntok += 1
            after_slash = ch == "/"
            i += 1
        if wild > GLOB_MAX_WILD:
            raise PolicyError(f"{where}: too many wildcards")
    parts.append(rx.EPS)                        # flush the last literal run
    return rx.cats(*parts), ntok, gtoks


def host_portless(c):
    """v1.21: a host constant without a port matches every port: a dotted-quad
    IPv4 address, or a bracketed IPv6 address such as [::1] (colons only inside
    the brackets). Any other constant matches only itself."""
    if ":" not in c:
        parts = c.split(".")
        return len(parts) == 4 and all(
            1 <= len(p) <= 3 and p.isdigit() and p.isascii() and int(p) <= 255
            and not (len(p) > 1 and p[0] == "0") for p in parts)
    return len(c) >= 2 and c[0] == "[" and c[-1] == "]" and "]" not in c[1:-1]


NAME_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def host_name_form(c):
    """v1.24: 0 if c is a numeric host form ('[', 'unix:', or only digits and
    dots before the first ':'), 1 if it is a valid host name constant
    (name or name:port), -1 if it is in name form but invalid. Written from the
    grammar in smt_decide.h, independently of both C parsers."""
    if c.startswith("[") or c.startswith("unix:"):
        return 0
    host, sep, port = c.partition(":")
    if all(ch in "0123456789." for ch in host):
        return 0
    if len(host) > 253 or host == "unix":
        return -1
    labels = host.split(".")
    if not all(NAME_LABEL.fullmatch(l) for l in labels) or labels[-1].isdigit():
        return -1
    if sep and not re.fullmatch(r"0|[1-9][0-9]{0,4}", port) or (sep and int(port) > 65535):
        return -1
    return 1


def until_ok(v):
    """v1.42 step 5: a defer rule's until= path, as both parsers read it"""
    if not (2 <= len(v) <= 255) or v[0] != "/" or v[-1] == "/" or any(not 0x21 <= ord(ch) <= 0x7e for ch in v):
        return False
    return all(c not in ("", ".", "..") for c in v[1:].split("/"))


def atom_rx(rx, r):
    """The language of a rule's string atom."""
    c, op = r["c"], r["op"]
    if op == "prefix":
        return rx.cat(rx.lit(c), rx.TOP)
    if op == "eq":
        return rx.lit(c)
    if op == "suffix":
        return rx.cat(rx.TOP, rx.lit(c))
    if op == "contains":
        return rx.cats(rx.TOP, rx.lit(c), rx.TOP)
    if op == "glob":
        q = r.get("qmode", 0)
        if q:                                   # v1.26.1 review (see parse_lines)
            noq = rx.neg(rx.cats(rx.TOP, rx.lit("?"), rx.TOP))
            path = rx.conj(r["rx"], noq)
            return path if q == 1 else rx.cat(path, rx.alt(rx.EPS, rx.cat(rx.lit("?"), rx.TOP)))
        return r["rx"]
    # host
    if not r["portless"]:
        return rx.lit(c)
    return rx.alt(rx.lit(c), rx.cat(rx.lit(c + ":"), rx.TOP))


UNRESERVED = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def request_glob(method, url, where):
    """v1.26.1: a request rule's METHOD and URL as the glob over the request
    object "METHOD scheme://host:port/path?query" (smt_decide.h), and its
    host, whether that is a wildcard's suffix, and its port. Written from the
    grammar, independently of both C parsers."""
    if not (method == "*" or re.fullmatch(r"[A-Z]{1,20}", method)):
        raise PolicyError(f"{where}: bad method")
    m = re.fullmatch(r"(https?)://([^/]*)(/.*)", url, re.S)
    if not m:
        raise PolicyError(f"{where}: bad request URL")
    scheme, auth, rest = m.groups()
    host, sep, port = auth.partition(":")
    if sep:
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
            raise PolicyError(f"{where}: bad request port")
        port = int(port)
    else:
        port = 443 if scheme == "https" else 80
    wild = host.startswith("*.")
    name = host[2:] if wild else host
    if host_name_form(name) != 1 or ":" in name or (wild and "." not in name):
        raise PolicyError(f"{where}: bad request host")
    path, q, query = rest.partition("?")
    if "?" in query:                       # v1.26.1 review: at most one '?'
        raise PolicyError(f"{where}: more than one '?' in a request URL")
    for i, b in enumerate(rest.encode("latin-1")):
        if b < 0x21 or b > 0x7E or b in b"\\;#":
            raise PolicyError(f"{where}: byte in request path")
    for mm in re.finditer(r"%(.{0,2})", rest, re.S):
        h = mm.group(1)
        if not re.fullmatch(r"[0-9A-Fa-f]{2}", h):
            raise PolicyError(f"{where}: bad escape")
        v = int(h, 16)
        if v in (0x2F, 0x5C) or v in UNRESERVED:
            raise PolicyError(f"{where}: escape of / or an unreserved byte")
    segs = path.split("/")[1:]
    for k, sg in enumerate(segs):
        if sg in (".", "..") or (sg == "" and k < len(segs) - 1):
            raise PolicyError(f"{where}: bad request path segment")
    glob = f"{method} {scheme}://{'?*.' if wild else ''}{name}:{port}" + rest.replace("?", "\\?")
    if len(glob) > L:
        raise PolicyError(f"{where}: request object over the bound")
    return glob, name, wild, port


# v1.28: credential release (smt_decide.h)
TOKEN_RX = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
FRAMING_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade", "te",
                   "trailer", "keep-alive", "proxy-connection", "proxy-authorization"}
CRED_STORES = {"file": 1, "vault": 2, "aws-sm": 3}


def credential_parse(toks, names, where):
    """`credential NAME from STORE:REF`: (name, store, ref), or PolicyError."""
    if len(toks) != 4 or toks[2] != "from":
        raise PolicyError(f"{where}: bad credential directive")
    name, spec = toks[1], toks[3]
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", name) or name in names or len(names) >= 32:
        raise PolicyError(f"{where}: bad credential name")
    store, sep, ref = spec.partition(":")
    if not sep or store not in CRED_STORES or not 1 <= len(ref) <= 1024 or \
            any(not 0x21 <= ord(ch) <= 0x7e for ch in ref):
        raise PolicyError(f"{where}: bad credential reference")
    if store == "file":
        segs = ref.split("/")
        if segs[0] != "" or len(segs) < 2 or any(sg in ("", ".", "..") for sg in segs[1:]):
            raise PolicyError(f"{where}: bad file credential path")
    elif store == "vault":
        path_, h, field = ref.partition("#")
        if not h or not path_ or path_.startswith("/") or not re.fullmatch(r"[A-Za-z0-9_.\-]+", field):
            raise PolicyError(f"{where}: bad vault credential reference")
    elif not ref.startswith("arn:") or ":secretsmanager:" not in ref:
        raise PolicyError(f"{where}: bad aws-sm credential reference")
    return (name, CRED_STORES[store], ref)


def notify_ok(v):
    """v1.42: notify=, an https:// URL with a host; v1.42 step 7: or http://
    to a loopback address (127.0.0.0/8 in four decimal parts, or [::1]),
    with an optional port 1 to 65535, then the end or / ? #"""
    if not 8 <= len(v) <= 512 or any(not 0x21 <= ord(ch) <= 0x7e for ch in v):
        return False
    if v.startswith("https://"):
        return len(v) >= 9 and v[8] not in "/?#"
    m = re.fullmatch(r"http://(\[::1\]|127\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d{1,5}))?([/?#].*)?", v, re.S)
    if not m:
        return False
    if not m.group(1).startswith("[") and any(int(x) > 255 for x in m.group(1).split(".")):
        return False
    return m.group(2) is None or 1 <= int(m.group(2)) <= 65535


def https_with_host(u, hi):
    """v1.28.1: an https:// URL of at most hi bytes, printable, with a host."""
    return 9 <= len(u) <= hi and u.startswith("https://") and u[8] not in "/?#" and \
        all(0x21 <= ord(ch) <= 0x7e for ch in u)


# v1.31 (docs/security/v1.31-standards.md; smt_decide.h): MCP servers, confined
# subjects, mcp rules. Written from the grammar, independently of both C parsers.
RUNS_OTHERS_INTERP = ["sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "ash", "busybox",
                      "python", "python2", "python3", "pypy", "pypy3", "perl", "ruby", "node", "nodejs",
                      "deno", "bun", "php", "lua", "luajit", "tclsh", "wish", "pwsh", "Rscript", "R",
                      "julia", "guile", "awk", "gawk", "mawk", "nawk", "java", "jshell", "osascript",
                      "rbash", "toybox", "ipython", "ipython3", "gdb", "expect"]
RUNS_OTHERS_LAUNCH = {"npx", "npm", "pnpm", "pnpx", "yarn", "bunx", "corepack", "uvx", "uv", "pipx", "pip", "pip3",
                      "docker", "podman", "nerdctl", "ctr", "env", "sudo", "doas", "su", "nix", "nix-shell",
                      "flatpak", "snap", "xargs", "nohup", "setsid", "timeout", "stdbuf", "nice", "ionice",
                      "chroot", "unshare", "nsenter", "systemd-run", "runuser", "sg",
                      # v1.31 review
                      "time", "taskset", "setpriv", "strace", "ltrace", "flock", "bwrap", "firejail", "chrt",
                      "prlimit", "script", "watch", "xvfb-run", "start-stop-daemon", "tsx", "ts-node", "valgrind",
                      "numactl", "torsocks", "proxychains", "proxychains4"}


def runs_others(path):
    """A shell, an interpreter, the loader or a launcher, by basename."""
    b = path.rsplit("/", 1)[-1]
    if b in RUNS_OTHERS_LAUNCH or b.startswith(("ld-linux", "ld-musl")) or b == "ld.so":
        return True
    if b.startswith("ld-") and b[3:4].isdigit() and ".so" in b:
        return True
    return any(b.startswith(n) and all(ch in "0123456789." for ch in b[len(n):]) for n in RUNS_OTHERS_INTERP)


def mcp_canon(u, https_only, where):
    """An MCP server's URL in canonical form, with its host and port."""
    m = re.fullmatch(r"(https?)://([^/]*)(/.*)?", u, re.S)
    if not m or (https_only and m.group(1) == "http"):
        raise PolicyError(f"{where}: bad MCP URL")
    scheme, auth, path = m.group(1), m.group(2), m.group(3) or "/"
    host, sep, port = auth.partition(":")
    if sep:
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
            raise PolicyError(f"{where}: bad MCP port")
        port = int(port)
    else:
        port = 443 if scheme == "https" else 80
    if not 1 <= len(host) <= 253 or "@" in host or "*" in host or host_name_form(host) != 1:
        raise PolicyError(f"{where}: bad MCP host")
    segs = path.split("/")[1:]
    for k, sg in enumerate(segs):
        if sg in (".", "..") or (sg == "" and k < len(segs) - 1):
            raise PolicyError(f"{where}: bad MCP path segment")
    for ch in path:
        if not 0x21 <= ord(ch) <= 0x7e or ch in "\\;#?*[]":
            raise PolicyError(f"{where}: byte in MCP path")
    for mm in re.finditer(r"%(.{0,2})", path, re.S):
        h = mm.group(1)
        if not re.fullmatch(r"[0-9A-Fa-f]{2}", h) or int(h, 16) in (0x2F, 0x5C) or int(h, 16) in UNRESERVED:
            raise PolicyError(f"{where}: bad MCP escape")
    return f"{scheme}://{host}:{port}{path}", host, port


def mcp_object(url, method, name):
    """The object an MCP call is decided on (the Warden's vdp_mcp_object), or None."""
    if not re.fullmatch(r"[A-Za-z0-9_./\-]{1,128}", method) or any(not 0x20 <= ord(c) <= 0x7e or c == "#" for c in name):
        return None
    o = f"{url}#{method}#{name}"
    return o if len(o) <= L else None


def approvers_split(v):
    """v1.42: approvers=GROUP, a Unix group; v1.47 step 1: or idp:GROUP (1 to
    128 printable bytes but ','), or one of each, comma-separated. (unix,
    idp), "" for none, or None if malformed."""
    parts = v.split(",")
    if not 1 <= len(parts) <= 2:
        return None
    ug = ig = ""
    for a in parts:
        if a.startswith("idp:") and len(a) > 4:
            g = a[4:]
            if ig or len(g) > 128 or any(not 0x21 <= ord(ch) <= 0x7e or ch == "," for ch in g):
                return None
            ig = g
        else:
            if ug or re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}|[a-z_][a-z0-9_-]{0,30}\$", a) is None:
                return None
            ug = a
    return ug, ig


def trust_parse(toks, issuers, spiffe, where):
    """v1.28.1: `trust issuer URL audience AUD [jwks URL]` or `trust spiffe
    DOMAIN bundle PATH`, appended to issuers or spiffe; or PolicyError."""
    if len(toks) >= 2 and toks[1] == "issuer":
        if not (len(toks) in (5, 7) and toks[3] == "audience" and (len(toks) == 5 or toks[5] == "jwks")):
            raise PolicyError(f"{where}: bad trust issuer")
        aud = toks[4]
        jwks = toks[6] if len(toks) == 7 else ""
        if not https_with_host(toks[2], 255) or not 1 <= len(aud) <= 255 or \
                any(not 0x21 <= ord(ch) <= 0x7e for ch in aud) or (jwks and not https_with_host(jwks, 1024)):
            raise PolicyError(f"{where}: bad issuer, audience or jwks")
        if any(i[0] == toks[2] for i in issuers) or len(issuers) >= 8:
            raise PolicyError(f"{where}: issuer twice, or more than 8")
        issuers.append((toks[2], aud, jwks))
        return
    if len(toks) >= 2 and toks[1] == "spiffe":
        if len(toks) != 5 or toks[3] != "bundle":
            raise PolicyError(f"{where}: bad trust spiffe")
        d, b = toks[2], toks[4]
        if not re.fullmatch(r"[a-z0-9][a-z0-9._\-]{0,254}", d):
            raise PolicyError(f"{where}: bad trust domain")
        segs = b.split("/")
        if len(b) > 1024 or any(not 0x21 <= ord(ch) <= 0x7e for ch in b) or segs[0] != "" or len(segs) < 2 or \
                any(sg in ("", ".", "..") for sg in segs[1:]):
            raise PolicyError(f"{where}: bad bundle path")
        if any(x[0] == d for x in spiffe) or len(spiffe) >= 8:
            raise PolicyError(f"{where}: trust domain twice, or more than 8")
        spiffe.append((d, b))
        return
    raise PolicyError(f"{where}: bad trust directive")


# ---------------------------------------------------------- v1.48 arguments --
# v1.48 step 1 (docs/security/v1.48-mcp-arguments.md): an mcp tools/call rule's
# `arg POINTER MATCHER`, `only`, `record-args=hash`, and the object a call
# with arguments is decided on (D4), written from the plan apart from both C
# readings.

ARG_MAX, ARG_DEPTH, ARG_PTR, ARG_NIN, ARG_VAL = 8, 8, 256, 16, 128
ARG_INT_MAX = (1 << 53) - 1             # below 2^53: 2^53 + 1 as written reads as 2^53
ARG_NUM_RX = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
ARG_OPS = ("eq", "in", "range", "prefix", "glob", "absent", "drop", "set", "bind")
ARG_FREE = ("drop", "set", "bind")      # v1.53 (D3): the matchers that hold on every value
# v1.54 (docs/security/v1.54-arg-compare.md, D1, D3): arg P OP Q, and an
# argument against the time; op "cmp" (cop, ptr2) and "time" (tk, lo, hi:
# the bounds' offsets from now, in seconds)
CMP_WORDS = ("eq", "ne", "lt", "le", "gt", "ge")
TIME_WORDS = ("before", "after", "within")
TIME_OFF_MAX = 3650 * 86400
NOW_RX = re.compile(r"now(?:([+-])(0|[1-9][0-9]{0,6})([smhd]))?")
RFC3339_RX = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
                        r"(Z|[+-][0-9]{2}:[0-9]{2})")


def time_bound(t):
    """D3: now, now+N or now-N (N of 1 to 7 digits, no leading zero, then s, m,
    h or d, at most 3650 days): its offset in seconds, or None"""
    m = NOW_RX.fullmatch(t)
    if not m:
        return None
    if not m.group(1):
        return 0
    n = int(m.group(2)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(3)]
    return None if n > TIME_OFF_MAX else (n if m.group(1) == "+" else -n)


def time_bound_text(off):
    """a bound written back, in the largest unit its offset is a whole number of"""
    if not off:
        return "now"
    a = abs(off)
    u, d = next((u, d) for u, d in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)) if a % d == 0)
    return f"now{'-' if off < 0 else '+'}{a // d}{u}"


def time_text(a):
    lo, hi = time_bound_text(a["lo"]), time_bound_text(a["hi"])
    return f"{a['tk']} {lo}" if a["tk"] != "within" else f"within {lo}..{hi}"


def rfc3339(d):
    """D3: a string's characters as an instant (seconds since 1970,
    nanoseconds), or None when they are not a time"""
    m = RFC3339_RX.fullmatch(d)
    if not m:
        return None
    y, mo, dd, h, mi, sc = (int(m.group(k)) for k in range(1, 7))
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    if not (1970 <= y <= 9999 and 1 <= mo <= 12 and h <= 23 and mi <= 59 and sc <= 59) or \
            not 1 <= dd <= [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]:
        return None
    off = 0
    if m.group(8) != "Z":
        oh, om = int(m.group(8)[1:3]), int(m.group(8)[4:6])
        if oh > 23 or om > 59:
            return None
        off = (1 if m.group(8)[0] == "+" else -1) * (oh * 3600 + om * 60)
    # days from the civil date (proleptic Gregorian), as datetime counts them
    days = datetime.date(y, mo, dd).toordinal() - datetime.date(1970, 1, 1).toordinal()
    return days * 86400 + h * 3600 + mi * 60 + sc - off, int((m.group(7) or "0").ljust(9, "0"))


def arg_reads(a):
    """the pointers a comparison or a time matcher reads (D5)"""
    return [a["ptr"], a["ptr2"]] if a["op"] == "cmp" else [a["ptr"]] if a["op"] == "time" else []


def ptr_overlap(p, q):
    return p == q or p.startswith(q + "/") or q.startswith(p + "/")


def arg_ptr_ok(p):
    """RFC 6901's pointer, bounded (D2)"""
    if not 2 <= len(p) <= ARG_PTR or p[0] != "/":
        return False
    parts = p[1:].split("/")
    if len(parts) > ARG_DEPTH:
        return False
    for t in parts:
        if not t or t == "-" or any(not "!" <= ch <= "~" for ch in t) or re.search(r"~(?![01])", t):
            return False
    return True


def arg_num_canon(t):
    """D4: a number's canonical text, or None"""
    if len(t) > 64 or not ARG_NUM_RX.fullmatch(t):
        return None
    x = float(t)
    if not abs(x) <= ARG_INT_MAX:
        return None
    if x == int(x):
        return str(int(x))
    for p in range(1, 18):
        o = "%.*g" % (p, x)
        if float(o) == x:
            return o
    return None


def arg_lit_str(t):
    """a policy's string literal, decoded (printable ASCII only), or None"""
    if len(t) < 2 or t[0] != '"' or t[-1] != '"':
        return None
    out, i, end = [], 1, len(t) - 1
    while i < end:
        c = t[i]
        if c == "\\":
            e = t[i + 1] if i + 1 < end else ""
            if e == "u":
                h = t[i + 2:i + 6]
                if i + 5 >= end or not re.fullmatch(r"[0-9A-Fa-f]{4}", h):
                    return None
                c, i = chr(int(h, 16)), i + 6
            elif e and e in '"\\/':
                c, i = e, i + 2
            else:
                return None
        elif c == '"':
            return None
        else:
            i += 1
        if not " " <= c <= "~":
            return None
        out.append(c)
    return "".join(out)


def arg_canon_str(d):
    """D4: a decoded string's canonical JSON"""
    out = ['"']
    for ch in d:
        o = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif ch in "\b\f\n\r\t":
            out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    return "".join(out) + '"'


def arg_literal(t):
    """a policy's literal in canonical form, or None"""
    if t[:1] == '"':
        d = arg_lit_str(t)
        c = None if d is None else arg_canon_str(d)
    elif t in ("true", "false", "null"):
        c = t
    else:
        c = arg_num_canon(t)
    return c if c is not None and len(c) <= ARG_VAL else None


def arg_in_list(v):
    """the canonical values of `in [V,...]`, or None"""
    if len(v) < 3 or v[0] != "[" or v[-1] != "]":
        return None
    body, vals, i = v[1:-1], [], 0
    while True:
        if body[i:i + 1] == '"':
            j = i + 1
            while j < len(body) and body[j] != '"':
                j += 2 if body[j] == "\\" else 1
            if j >= len(body):
                return None
            j += 1
        else:
            j = body.find(",", i)
            j = len(body) if j < 0 else j
        c = arg_literal(body[i:j])
        if c is None or c in vals or len(vals) == ARG_NIN:
            return None
        vals.append(c)
        if j == len(body):
            return vals
        if body[j] != "," or j + 1 >= len(body):
            return None
        i = j + 1


def arg_int(t):
    m = re.fullmatch(r"-?(0|[1-9][0-9]*)", t)
    if not m or len(t) > 20 or abs(int(t)) > ARG_INT_MAX:
        return None
    return int(t)


def parse_mcp_args(rx, toks, k, verb, req, method, where, args):
    """one of an mcp rule's argument options at toks[k] into args; returns
    (the index of its last token, the glob tokens it adds)"""
    t = toks[k]
    if req < (1, 48):
        raise PolicyError(f"{where}: arg, only and record-args= need require warden 1.48")
    if method != "tools/call":
        raise PolicyError(f"{where}: arg, only and record-args= on tools/call only")
    if t == "only":
        if args["only"]:
            raise PolicyError(f"{where}: only twice")
        args["only"] = args["constrains"] = True
        return k, 0
    if t.startswith("record-args="):
        if t != "record-args=hash" or args["hash"]:
            raise PolicyError(f"{where}: bad record-args=")
        args["hash"] = True
        return k, 0
    if k + 2 >= len(toks):
        raise PolicyError(f"{where}: arg POINTER MATCHER")
    ptr, m = toks[k + 1], toks[k + 2]
    k += 2
    if not arg_ptr_ok(ptr) or len(args["a"]) >= ARG_MAX:
        raise PolicyError(f"{where}: bad pointer, or a ninth")
    twice = [x for x in args["a"] if x["ptr"] == ptr]
    a = {"ptr": ptr, "vals": [], "lo": 0, "hi": 0, "glob": None}
    nt = 0
    if m[:1] == "=":
        a["op"], c = "eq", arg_literal(m[1:])
        if c is None:
            raise PolicyError(f"{where}: bad literal")
        a["vals"] = [c]
    elif m in ("absent", "drop"):
        a["op"] = m
    elif m in CMP_WORDS or m in TIME_WORDS:      # v1.54 (D1, D3)
        if req < (1, 54):
            raise PolicyError(f"{where}: {m} needs require warden 1.54")
        if k + 1 >= len(toks):
            raise PolicyError(f"{where}: {m} without its operand")
        k += 1
        v = toks[k]
        if m in CMP_WORDS:
            if not v.startswith("/") or not arg_ptr_ok(v) or v == ptr:
                raise PolicyError(f"{where}: {m}: a second pointer, not the first")
            a["op"], a["cop"], a["ptr2"] = "cmp", m, v
        else:
            lo, sep, hi = v.partition("..") if m == "within" else (v, "", v)
            lo, hi = time_bound(lo), time_bound(hi)
            if (m == "within") != bool(sep) or lo is None or hi is None or lo > hi:
                raise PolicyError(f"{where}: {m}: bad bound")
            a["op"], a["tk"], a["lo"], a["hi"] = "time", m, lo, hi
    elif m == "bind":                    # v1.53 (D1, D2): what an approval binds, on step_up and defer only
        if req < (1, 53):
            raise PolicyError(f"{where}: bind needs require warden 1.53")
        if verb not in ("step_up", "defer"):
            raise PolicyError(f"{where}: bind on step_up and defer rules only")
        a["op"] = m
    elif m in ("in", "range", "prefix", "glob", "set"):
        if k + 1 >= len(toks):
            raise PolicyError(f"{where}: {m} without a value")
        k += 1
        v = toks[k]
        a["op"] = m
        if m == "set":
            c = arg_literal(v)
            if c is None:
                raise PolicyError(f"{where}: bad literal")
            a["vals"] = [c]
        elif m == "in":
            a["vals"] = arg_in_list(v)
            if a["vals"] is None:
                raise PolicyError(f"{where}: bad in [...]")
        elif m == "range":
            lo, sep, hi = v.partition("..")
            lo, hi = arg_int(lo), arg_int(hi) if sep else None
            if lo is None or hi is None or lo > hi:
                raise PolicyError(f"{where}: bad range")
            a["lo"], a["hi"] = lo, hi
        else:
            d = arg_lit_str(v)
            if d is None or len(d) > ARG_VAL or (m == "glob" and not d):
                raise PolicyError(f"{where}: bad {m} string")
            a["vals"] = [d]
            if m == "glob":
                a["glob"], nt, _ = parse_glob(rx, d, where)
    else:
        raise PolicyError(f"{where}: unknown matcher {m}")
    if a["op"] in ("drop", "set") and verb != "allow":
        raise PolicyError(f"{where}: drop and set on allow rules only")
    # v1.54 (D6): a pointer is named once, but for one =LITERAL beside one time matcher
    if twice and not (len(twice) == 1 and {twice[0]["op"], a["op"]} == {"eq", "time"}):
        raise PolicyError(f"{where}: a pointer named twice")
    # v1.54 (D5): no drop or set on a pointer a comparison or time matcher reads
    for x in args["a"]:
        for d, r_ in ((x, a), (a, x)):
            if d["op"] in ("drop", "set") and any(ptr_overlap(d["ptr"], q) for q in arg_reads(r_)):
                raise PolicyError(f"{where}: drop or set on a pointer a comparison reads")
    if a["op"] not in ARG_FREE:
        args["constrains"] = True
    args["a"].append(a)
    return k, nt


def args_lines(rules):
    """the `args` reading, as vdp_check and vdp_cert_check print it"""
    out = []
    for r in rules:
        A = r.get("args")
        if not A:
            continue
        out.append(f"args\t{r['line']}\t{'only' if A['only'] else '-'}\t{'hash' if A['hash'] else '-'}")
        for a in A["a"]:
            vals = [f"{a['lo']}..{a['hi']}"] if a["op"] == "range" else [a["cop"], a["ptr2"]] if a["op"] == "cmp" \
                else [time_text(a)] if a["op"] == "time" else a["vals"]
            out.append("\t".join(["arg", str(r["line"]), a["ptr"], a["op"]] + vals))
    return out


def mcp_base_len(s):
    """D8: the object's base, up to its third '#'"""
    k = -1
    for _ in range(3):
        k = s.find("#", k + 1)
        if k < 0:
            return len(s)
    return k


def seg_unescape(a):
    out, i = [], 0
    while i < len(a):
        c = a[i]
        if c == "%":
            h = a[i + 1:i + 3]
            if not re.fullmatch(r"[0-9A-F]{2}", h):
                return None
            out.append(chr(int(h, 16)))
            i += 3
            continue
        if not "!" <= c <= "~" or c in "%&#=?+":
            return None
        out.append(c)
        i += 1
    return "".join(out)


def seg_escape(x):
    return "".join(c if "!" <= c <= "~" and c not in "%&#=?+" else "%%%02X" % ord(c) for c in x)


def value_canonical(v):
    """is v (bytes as latin-1 chars) a scalar in canonical JSON (D4)?"""
    if v in ("true", "false", "null"):
        return True
    if v[:1] == '"':
        try:
            t = v.encode("latin-1").decode("utf-8")
            d = json.loads(t)
        except (UnicodeDecodeError, ValueError):
            return False
        return isinstance(d, str) and arg_canon_str(d) == t
    return arg_num_canon(v) == v


def value_string(v):
    """a canonical JSON string's bytes, decoded (as latin-1 chars)"""
    return json.loads(v.encode("latin-1").decode("utf-8")).encode("utf-8").decode("latin-1")


def arg_holds(rx, a, state, v):
    op = a["op"]
    if op in ARG_FREE or op in ("cmp", "time"):     # v1.54: decided on the whole object (args_hold)
        return True
    if op == "absent":
        return state == 0
    if state != 2:
        return False
    if op in ("eq", "in"):
        return v in a["vals"]
    if op == "range":
        return bool(re.fullmatch(r"0|-?[1-9][0-9]*", v)) and a["lo"] <= int(v) <= a["hi"]
    if v[:1] != '"':
        return False
    d = value_string(v)
    if op == "prefix":
        return d.startswith(a["vals"][0])
    return rx.matches(a["glob"], d)


def arg_time(v):
    """a canonical value's instant, when it is a string that is a time"""
    if v is None or v[:1] != '"':
        return None
    return rfc3339(value_string(v))


def compare(x, y, op):
    """v1.54 (D2): arg P OP Q on the two values (None: absent, an object or
    an array, which no operator holds on)"""
    if x is None or y is None:
        return False
    if INT_LIT.fullmatch(x) and INT_LIT.fullmatch(y):
        x, y = int(x), int(y)
    elif arg_time(x) is not None and arg_time(y) is not None:
        x, y = arg_time(x), arg_time(y)
    elif op in ("eq", "ne"):
        return (x == y) == (op == "eq")
    else:
        return False
    return {"eq": x == y, "ne": x != y, "lt": x < y, "le": x <= y, "gt": x > y, "ge": x >= y}[op]


def time_holds(a, v, now):
    """v1.54 (D3): a time matcher on a value, against @now (None: no @now)"""
    t = arg_time(v)
    if t is None or now is None:
        return False
    lo, hi = (now + a["lo"], 0), (now + a["hi"], 0)
    return t < lo if a["tk"] == "before" else t > lo if a["tk"] == "after" else lo <= t <= hi


def args_hold(rx, A, t):
    """D2, D3: rule arguments A on an object's arguments part t; v1.54 (D4):
    then its comparisons and time matchers, on the values and @now (the
    last segment, once, canonical, at most 16 digits)"""
    prev, found, i = None, set(), 0
    vals, now = {}, None
    while True:
        if i >= len(t):
            return False
        if t[i] == "+":
            if not re.fullmatch(r"0|[1-9][0-9]{0,6}", t[i + 1:]):
                return False
            if A["only"] and int(t[i + 1:]):
                return False
            break
        e = t.find("&", i)
        if e < 0:
            return False
        seg = t[i:e]
        if now is not None:
            return False                         # @now is the last segment
        if seg.startswith("@now="):
            if not re.fullmatch(r"0|[1-9][0-9]{0,15}", seg[5:]):
                return False
            now = int(seg[5:])
            i = e + 1
            continue
        if "=" in seg:
            p, v = seg.split("=", 1)
            state = 2
        elif seg.endswith("?"):
            p, v, state = seg[:-1], None, 1
        else:
            p, v, state = seg, None, 0
        ptr = seg_unescape(p)
        if ptr is None or not arg_ptr_ok(ptr) or (prev is not None and ptr <= prev):
            return False
        prev = ptr
        if state == 2:
            v = seg_unescape(v)
            if not v or not value_canonical(v):
                return False
        head = "/" + ptr[1:].split("/")[0]
        vals[ptr] = v if state == 2 else None
        mine = False
        for k, a in enumerate(A["a"]):
            if a["ptr"] == ptr:
                found.add(k)
                if not arg_holds(rx, a, state, v):
                    return False
            if any("/" + q[1:].split("/")[0] == head for q in [a["ptr"]] + ([a["ptr2"]] if a["op"] == "cmp" else [])):
                mine = True
        if A["only"] and not mine and state != 0:
            return False
        i = e + 1
    if len(found) != len(A["a"]):
        return False
    for a in A["a"]:
        if a["op"] == "cmp" and not compare(vals.get(a["ptr"]), vals.get(a["ptr2"]), a["cop"]):
            return False
        if a["op"] == "time" and not time_holds(a, vals.get(a["ptr"]), now):
            return False
    return True


def rule_matches(rx, r, s):
    """rule r's string atom on s; an mcp rule's on its object's base and
    arguments (D8)"""
    if r["base"] != "mcp":
        return rx.matches(r["lang"], s)
    b = mcp_base_len(s)
    if not rx.matches(r["lang"], s[:b]):
        return False
    A = r.get("args")
    if not A:
        return True
    if b == len(s):
        return not A["constrains"]
    return args_hold(rx, A, s[b + 1:])


def oracle_propose(r, s):
    """v1.48 step 5, v1.54 (D6): the arguments of the grant step_up rule r
    proposes for a call of object s, as the procedure's propose writes them
    (" arg P =V ... [only]"), by the oracle's own reading; None when there is
    none (no arguments part, a member that is an object or an array, or a
    value no literal can be). Each pointer's value once, in the rule's order;
    a comparison's second pointer right after its first unless one of the
    rule's matchers names it; a time matcher after its pointer's value."""
    b = mcp_base_len(s)
    if b == len(s):
        # v1.31's object: a rule that holds on its base alone proposes no
        # arguments; one that constrains or binds proposes none at all
        A = r["args"]
        return "" if not A["constrains"] and not any(a["op"] == "bind" for a in A["a"]) else None
    segs, t, i = {}, s[b + 1:], 0
    while i < len(t) and t[i] != "+":
        e = t.find("&", i)
        if e < 0:
            return None
        seg = t[i:e]
        i = e + 1
        if seg.startswith("@now="):
            continue
        if "=" in seg:
            p_, v = seg.split("=", 1)
            segs[seg_unescape(p_)] = ("v", seg_unescape(v))
        else:
            segs[seg_unescape(seg[:-1] if seg.endswith("?") else seg)] = ("?" if seg.endswith("?") else "a", None)
    A = r["args"]
    own, named, words = {a["ptr"] for a in A["a"]}, set(), []

    def value(q):
        if q in named:
            return True
        named.add(q)
        st, v = segs.get(q, ("a", None))
        if st == "a":
            words.append(f"arg {q} absent")
            return True
        if st == "v" and v and len(v) <= 128 and all(" " <= c <= "~" for c in v) and \
                not (v[0] == '"' and re.search(r'\\[^"\\]', v.replace("\\\\", ""))):
            words.append(f"arg {q} =" + v.replace(" ", "\\u0020"))
            return True
        return False

    for a in A["a"]:
        if not value(a["ptr"]):
            return None
        if a["op"] == "time":
            words.append(f"arg {a['ptr']} {time_text(a)}")
        elif a["op"] == "cmp" and a["ptr2"] not in own and not value(a["ptr2"]):
            return None
    return "".join(" " + w for w in words + (["only"] if A["only"] else []))


def wit_target(r, s):
    """the string a rule's witness is on: an mcp rule's object's base"""
    return s[:mcp_base_len(s)] if r["base"] == "mcp" else s


def constrains(r):
    return bool(r.get("args") and r["args"]["constrains"])


def mcp_pointers(rx, rules, kind, base):
    """the pointers an object for base must carry (smt_decide.h's
    vdp_mcp_pointers): those the rules of kind with arguments name whose
    glob holds on base, and each one's first token; and whether any such rule"""
    ptrs, needed = set(), False
    for r in rules:
        if r["kind"] != kind or not r.get("args") or not rx.matches(r["lang"], base):
            continue
        needed = True
        for a in r["args"]["a"]:
            for q in [a["ptr"]] + ([a["ptr2"]] if a["op"] == "cmp" else []):     # v1.54 (D1)
                ptrs.add(q)
                ptrs.add("/" + q[1:].split("/")[0])
    return sorted(ptrs, key=lambda x: x.encode("latin-1")), needed


def mcp_needs_now(rx, rules, kind, base):
    """v1.54 (D4): whether an object for base carries @now: a rule of kind
    whose glob holds on base has a time matcher"""
    return any(r["kind"] == kind and r.get("args") and rx.matches(r["lang"], base) and
               any(a["op"] == "time" for a in r["args"]["a"]) for r in rules)


def narrow_object(r, obj):
    """v1.48 step 4 (D5): obj narrowed by rule r's drops and sets, in its
    order (the oracle's own); "none" when it has none; None when it cannot be
    (not an object with arguments, or a set below a top-level member that is
    absent or a scalar)"""
    mods = [a for a in (r.get("args") or {"a": []})["a"] if a["op"] in ("drop", "set")]
    if not mods:
        return "none"
    b = mcp_base_len(obj)
    if b == len(obj):
        return None
    part = obj[b + 1:]
    m = re.fullmatch(r"((?:[^&+]+&)*)\+(0|[1-9][0-9]{0,6})", part)
    if not m:
        return None
    segs, now = [], ""
    for seg in m.group(1).split("&")[:-1]:
        if now:
            return None                               # v1.54 (D4): @now is the last segment
        if re.fullmatch(r"@now=(0|[1-9][0-9]{0,15})", seg):
            now = seg + "&"
            continue
        if "=" in seg:
            p, v = seg.split("=", 1)
            segs.append([seg_unescape(p), 2, seg_unescape(v)])
        elif seg.endswith("?"):
            segs.append([seg_unescape(seg[:-1]), 1, None])
        else:
            segs.append([seg_unescape(seg), 0, None])
    if any(s_[0] is None or not arg_ptr_ok(s_[0]) or (s_[1] == 2 and (not s_[2] or not value_canonical(s_[2])))
           for s_ in segs):
        return None
    if any(segs[k][0].encode("latin-1") >= segs[k + 1][0].encode("latin-1") for k in range(len(segs) - 1)):
        return None                                   # in order, each once
    for a in mods:
        p = a["ptr"]
        head = "/" + p[1:].split("/")[0]
        if a["op"] == "set" and head != p and not any(s_[0] == head and s_[1] == 1 for s_ in segs):
            return None
        for s_ in segs:
            if s_[0] == p and a["op"] == "set":
                s_[1], s_[2] = 2, a["vals"][0]
            elif s_[0] == p or s_[0].startswith(p + "/"):
                s_[1], s_[2] = 0, None
    o = args_object(obj[:b], [tuple(x) for x in segs], int(m.group(2)))
    return o[:o.rfind("+")] + now + o[o.rfind("+"):]           # v1.54: @now kept, last


def args_object(base, segs, extra):
    return base + "#" + "".join(seg_escape(p) + ("=" + seg_escape(v) if st == 2 else "?" if st == 1 else "") + "&"
                                for p, st, v in segs) + f"+{extra}"


def cap_ok(v):
    """v1.51 step 1: a max_count= value, 1 to 1000000 with no leading zero"""
    return re.fullmatch(r"[1-9][0-9]{0,6}", v) is not None and int(v) <= 1000000


def cap_of(seen, vals, where, req):
    """v1.51 step 1: a line's cap from its options, "single_use", N or None:
    one of max_count= and single_use, and only under `require warden 1.51`"""
    if "max_count" in seen and "single_use" in seen:
        raise PolicyError(f"{where}: max_count= with single_use")
    if "max_count" not in seen and "single_use" not in seen:
        return None
    if req < (1, 51):
        raise PolicyError(f"{where}: max_count= or single_use before 1.51")
    return "single_use" if "single_use" in seen else int(vals["max_count"])


def parse_policy(path):
    """Independent re-implementation of the policy grammar (smt_decide.h)."""
    with open(path, "rb") as fh:
        return parse_lines(fh.read().split(b"\n"), path)


def parse_lines(raw_lines, path):
    rules = []
    rx = RX()
    req = (0, 0)                   # highest `require warden` so far
    legacy_name = False            # v1.24: a host name read before `require warden 1.24`
    glob_tokens = 0
    proxy, proxy_ports = False, None   # v1.26: `proxy on`, `proxy ports`
    upstream = None                    # v1.26 section 5: `proxy upstream http://HOST:PORT`
    inspect, passthrough = False, []   # v1.26.1: `proxy inspect`, `proxy passthrough host NAME`
    gateways = []                      # v1.43: `mcp gateway URL`: (canonical URL, host, port, line)
    hook = None                        # v1.55 step 1: `hook claude tenant=UUID`: (tenant, line)
    creds = []                         # v1.28: (name, store, ref), in order
    cred_aud = []                      # v1.31: (audience, opaque) of each credential
    subjects = []                      # v1.31: (name, rule index, mcp, line); subject k is subjects[k - 1]
    mcpres = []                        # v1.31: (url, aud, line)

    def subj_named(n):
        for k, sj in enumerate(subjects):
            if sj[0] == n:
                return k + 1
        return 0

    def subj_register(i, mcp, where):
        n = rules[i]["subagent"]
        if subj_named(n) or len(subjects) >= 32 or \
                any(r.get("subagent") == n and not r.get("csubj") for r in rules[:i]):
            raise PolicyError(f"{where}: bad confined subject {n}")
        subjects.append((n, i, mcp, rules[i]["line"]))
        rules[i]["csubj"] = len(subjects)

    def for_opt(t, where):
        if req < (1, 31):
            raise PolicyError(f"{where}: for= before 1.31")
        k = subj_named(t[4:])
        if not k:
            raise PolicyError(f"{where}: for= names no confined subject")
        return k
    issuers, spiffe, require_obo = [], [], False   # v1.28.1
    require_plan = False                           # v1.35 step 4
    max_seen = set()                               # v1.42: max_held, max_pending
    unknown_seen = [False, False]                  # v1.42 step 5 (5b): an `on unknown` (`on outside_plan`) line
    approver_keys = []                             # v1.42 step 6: the approvers' pinned keys
    apv_issuers = []                               # v1.47 step 1: (url, audience, line)
    idp_lines = []                                 # v1.47 step 1: the lines naming approvers=idp:
    labels = []                                    # v1.46 step 1: (name, open, line); label k is bit k
    caps = []                                      # v1.51 step 1: (line, "single_use" or N), a rule's cap
    unknown_cap = None                             # ... and the `on unknown` line's (line, cap)
    lbls = {}                                      # ... a rule's line: (label= bits, holding= bits)
    if True:
        for lineno, raw in enumerate(raw_lines, 1):
            if b"\0" in raw:
                raise PolicyError(f"{path}:{lineno}: NUL byte")
            text = raw.decode("latin-1")
            toks = []
            for t in WS.split(text):
                if not t:
                    continue
                if t.startswith("#"):
                    break
                toks.append(t)
            if not toks:
                continue
            if len(toks) > MAX_TOKENS:
                raise PolicyError(f"{path}:{lineno}: too many tokens")
            if toks[0] == "require" and len(toks) >= 2 and toks[1] == "on-behalf-of":
                # v1.28.1
                if len(toks) != 2 or req < (1, 28) or require_obo:
                    raise PolicyError(f"{path}:{lineno}: bad require on-behalf-of")
                require_obo = True
                continue
            if toks[0] == "require" and len(toks) >= 2 and toks[1] == "plan":
                # v1.35 step 4 (D7)
                if len(toks) != 2 or req < (1, 35) or require_plan:
                    raise PolicyError(f"{path}:{lineno}: bad require plan")
                require_plan = True
                continue
            if toks[0] == "on" and len(toks) >= 2 and toks[1] in ("unknown", "outside_plan"):
                # v1.42 step 5: on unknown deny | on unknown defer escalate [timeout=] [scope=] [approvers=];
                # v1.42 step 5b: on outside_plan deny | on outside_plan defer [...] (escalate refused)
                op = toks[1] == "outside_plan"
                slot = 1 if op else 0
                if req < (1, 42) or unknown_seen[slot]:
                    raise PolicyError(f"{path}:{lineno}: bad on unknown")
                unknown_seen[slot] = True
                if toks[2:] == ["deny"]:
                    continue
                if len(toks) < 3 or toks[2] != "defer":
                    raise PolicyError(f"{path}:{lineno}: bad on unknown")
                seen_o = set()
                unk_vals = {}
                for o in toks[3:]:
                    k = o.split("=", 1)[0] if "=" in o else o
                    v_ = o.split("=", 1)[1] if "=" in o else ""
                    if o == "single_use":                                 # v1.51 step 1
                        k = "single_use"
                    ok = k not in seen_o and ((k == "escalate" and o == k) or (k == "single_use" and o == k) or
                         (k == "max_count" and not op and cap_ok(v_)) or
                         (k == "scope" and v_ in ("thread", "run")) or
                         (k == "timeout" and re.fullmatch(r"[1-9][0-9]{0,3}", v_) is not None and int(v_) <= 3600) or
                         (k == "approvers" and approvers_split(v_) is not None))
                    if not ok:
                        raise PolicyError(f"{path}:{lineno}: bad on unknown option")
                    if k == "approvers" and approvers_split(v_)[1]:       # v1.47 step 1
                        if req < (1, 47):
                            raise PolicyError(f"{path}:{lineno}: approvers=idp: before 1.47")
                        idp_lines.append(lineno)
                    seen_o.add(k)
                    unk_vals[k] = v_
                if not op and "escalate" not in seen_o:
                    raise PolicyError(f"{path}:{lineno}: on unknown defer without escalate")
                if op and "escalate" in seen_o:
                    raise PolicyError(f"{path}:{lineno}: escalate on on outside_plan")
                if op and "single_use" in seen_o:
                    raise PolicyError(f"{path}:{lineno}: single_use on an on outside_plan line")
                cap = cap_of(seen_o, unk_vals, f"{path}:{lineno}", req)
                if cap is not None:
                    unknown_cap = (lineno, cap)
                continue
            if toks[0] == "approver":
                # v1.42 step 6: approver key=HEX group=GROUP [name=NAME], each once, any order
                if req < (1, 42):
                    raise PolicyError(f"{path}:{lineno}: approver before 1.42")
                got = {}
                for o in toks[1:]:
                    k = o.split("=", 1)[0] if "=" in o else ""
                    if k not in ("key", "group", "name") or k in got:
                        raise PolicyError(f"{path}:{lineno}: bad approver option")
                    v_ = o.split("=", 1)[1]
                    ok = (k == "key" and re.fullmatch(r"04[0-9a-f]{192}", v_) is not None) or \
                         (k == "group" and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}|[a-z_][a-z0-9_-]{0,30}\$", v_) is not None) or \
                         (k == "name" and re.fullmatch(r"[A-Za-z0-9._-]{1,32}", v_) is not None)
                    if not ok:
                        raise PolicyError(f"{path}:{lineno}: bad approver {k}=")
                    got[k] = v_
                if "key" not in got or "group" not in got:
                    raise PolicyError(f"{path}:{lineno}: approver without key= and group=")
                if got["key"] in approver_keys or len(approver_keys) >= 16:
                    raise PolicyError(f"{path}:{lineno}: approver key twice, or over 16")
                approver_keys.append(got["key"])
                continue
            if toks[0] in ("max_held", "max_pending"):
                # v1.42: max_held N, max_pending N (1 to 1024, each once)
                if req < (1, 42) or len(toks) != 2 or not re.fullmatch(r"[1-9][0-9]{0,3}", toks[1]) or \
                        int(toks[1]) > 1024 or toks[0] in max_seen:
                    raise PolicyError(f"{path}:{lineno}: bad {toks[0]}")
                max_seen.add(toks[0])
                continue
            if toks[0] == "trust":
                # v1.28.1
                if req < (1, 28):
                    raise PolicyError(f"{path}:{lineno}: trust before 1.28")
                if len(toks) >= 2 and toks[1] == "mcp-resource":
                    # v1.31: trust mcp-resource URL [audience AUD]
                    if req < (1, 31) or not (len(toks) == 3 or (len(toks) == 5 and toks[3] == "audience")) or \
                            len(toks[2]) > 255 or any(m_[0] == toks[2] for m_ in mcpres) or len(mcpres) >= 8 or \
                            (len(toks) == 5 and (not 1 <= len(toks[4]) <= 255 or
                                                 any(not 0x21 <= ord(ch) <= 0x7e for ch in toks[4]))):
                        raise PolicyError(f"{path}:{lineno}: bad trust mcp-resource")
                    mcp_canon(toks[2], True, f"{path}:{lineno}")
                    mcpres.append((toks[2], toks[4] if len(toks) == 5 else "", lineno))
                    continue
                if len(toks) >= 2 and toks[1] == "approver-issuer":
                    # v1.47 step 1: trust approver-issuer URL audience AUD [jwks URL] [groups=CLAIM]
                    rest = toks[5:]
                    jw, gc = "", "groups"
                    if len(rest) >= 2 and rest[0] == "jwks":
                        jw, rest = rest[1], rest[2:]
                    if rest and rest[0].startswith("groups="):
                        gc, rest = rest[0][7:], rest[1:]
                    if req < (1, 47) or len(toks) < 5 or toks[3] != "audience" or rest or \
                            not https_with_host(toks[2], 255) or "#" in toks[2] or \
                            not 1 <= len(toks[4]) <= 255 or any(not 0x21 <= ord(ch) <= 0x7e for ch in toks[4]) or \
                            (jw and not https_with_host(jw, 1024)) or not 1 <= len(gc) <= 128 or \
                            any(not 0x21 <= ord(ch) <= 0x7e or ch == "," for ch in gc) or \
                            any(a[0] == toks[2] for a in apv_issuers) or len(apv_issuers) >= 4:
                        raise PolicyError(f"{path}:{lineno}: bad trust approver-issuer")
                    apv_issuers.append((toks[2], toks[4], lineno))
                    continue
                trust_parse(toks, issuers, spiffe, f"{path}:{lineno}")
                continue
            if toks[0] == "label":
                # v1.46 step 1: label NAME [open], at most 64, each once
                if req < (1, 46) or len(toks) not in (2, 3) or (len(toks) == 3 and toks[2] != "open") or \
                        not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", toks[1]) or \
                        any(lb[0] == toks[1] for lb in labels) or len(labels) >= 64:
                    raise PolicyError(f"{path}:{lineno}: bad label")
                labels.append((toks[1], len(toks) == 3, lineno))
                continue
            if toks[0] == "require":
                m = re.fullmatch(r"([0-9]{1,6})\.([0-9]{1,6})", toks[2]) if len(toks) == 3 else None
                if len(toks) != 3 or toks[1] != "warden" or not m:
                    raise PolicyError(f"{path}:{lineno}: bad directive")
                v = (int(m.group(1)), int(m.group(2)))
                if v > (1, 60):                    # v1.43: mcp gateway; v1.46: labels; v1.47 step 1: IdP approvers;
                    # v1.48 step 1: an mcp rule's arguments; v1.51 step 1: max_count=, single_use;
                    # v1.53 step 1: arg POINTER bind (step 2 reads it; until then a policy naming it differs);
                    # v1.54 step 1: arg P OP Q, before, after, within (step 2 reads them; until then a
                    # policy naming them differs, and the fuzzers here write none);
                    # v1.55 step 1: hook claude tenant=UUID; v1.56 step 1: hook copilot;
                    # v1.57 step 1: hook chatgpt; v1.58 step 1: hook gemini; v1.60 step 1: hook agent-gateway
                    raise PolicyError(f"{path}:{lineno}: requires newer Warden")
                if legacy_name and v >= (1, 24):
                    raise PolicyError(f"{path}:{lineno}: require warden 1.24 after a host name")
                req = max(req, v)
                continue
            if toks[0] == "proxy":
                # v1.26: the egress proxy; v1.26.1: inspecting mode
                if req < (1, 26):
                    raise PolicyError(f"{path}:{lineno}: proxy before 1.26")
                if toks[1:] in (["on"], ["inspect"]):
                    if proxy:
                        raise PolicyError(f"{path}:{lineno}: proxy mode twice")
                    proxy, inspect = True, toks[1] == "inspect"
                    continue
                if len(toks) == 4 and toks[1:3] == ["passthrough", "host"]:
                    h = toks[3]
                    if ":" in h or "*" in h or host_name_form(h) != 1 or h in passthrough or len(passthrough) >= 64:
                        raise PolicyError(f"{path}:{lineno}: bad passthrough host")
                    passthrough.append(h)
                    continue
                if len(toks) >= 3 and toks[1] == "ports" and proxy_ports is None and len(toks) - 2 <= 16:
                    ports = []
                    for t in toks[2:]:
                        if not re.fullmatch(r"[1-9][0-9]{0,4}", t) or int(t) > 65535 or int(t) in ports:
                            raise PolicyError(f"{path}:{lineno}: bad proxy port {t!r}")
                        ports.append(int(t))
                    proxy_ports = ports
                    continue
                if len(toks) == 3 and toks[1] == "upstream" and upstream is None:
                    m = re.fullmatch(r"http://([^:/@?#\[]+):([1-9][0-9]{0,4})/?", toks[2])
                    host = m.group(1) if m else ""
                    if re.fullmatch(r"[0-9.]+", host):
                        ok = re.fullmatch(r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}"
                                          r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])", host)
                    else:
                        labels = host.split(".")
                        ok = len(host) <= 253 and all(
                            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", lb) for lb in labels) \
                            and not labels[-1].isdigit()
                    if not m or not ok or int(m.group(2)) > 65535:
                        raise PolicyError(f"{path}:{lineno}: bad proxy upstream")
                    upstream = (host.lower(), int(m.group(2)))
                    continue
                raise PolicyError(f"{path}:{lineno}: bad proxy directive")
            if len(toks) < 3:
                raise PolicyError(f"{path}:{lineno}: bad rule")
            if toks[0] == "credential":
                # v1.28: credential NAME from STORE:REF (smt_decide.h)
                if req < (1, 28):
                    raise PolicyError(f"{path}:{lineno}: credential before 1.28")
                # v1.31: [audience=URL [opaque]]
                aud, opq = "", False
                if len(toks) in (5, 6):
                    if req < (1, 31) or not toks[4].startswith("audience=") or \
                            (len(toks) == 6 and toks[5] != "opaque"):
                        raise PolicyError(f"{path}:{lineno}: bad credential audience")
                    aud = mcp_canon(toks[4][9:], True, f"{path}:{lineno}")[0]
                    if len(aud) > L:                          # v1.31 review: as the decision procedure
                        raise PolicyError(f"{path}:{lineno}: an MCP server's URL is too long")
                    opq = len(toks) == 6
                    toks = toks[:4]
                creds.append(credential_parse(toks, [c[0] for c in creds], f"{path}:{lineno}"))
                cred_aud.append((aud, opq))
                continue
            if toks[0] == "hook" and len(toks) >= 2 and toks[1] == "chatgpt":
                # v1.57 step 1: hook chatgpt issuer=URL base=URL [clients=L] [user-header=NAME]
                if req < (1, 57):
                    raise PolicyError(f"{path}:{lineno}: hook chatgpt needs require warden 1.57")
                if hook is not None:
                    raise PolicyError(f"{path}:{lineno}: hook twice")
                hook = chatgpt_hook_parse(toks, path, lineno)
                continue
            if toks[0] == "hook" and len(toks) >= 2 and toks[1] == "gemini":
                # v1.58 step 1: hook gemini issuer=URL base=URL [audience=A] clients=L [user-header=NAME]
                if req < (1, 58):
                    raise PolicyError(f"{path}:{lineno}: hook gemini needs require warden 1.58")
                if hook is not None:
                    raise PolicyError(f"{path}:{lineno}: hook twice")
                hook = gemini_hook_parse(toks, path, lineno)
                continue
            if toks[0] == "hook" and len(toks) >= 2 and toks[1] == "agent-gateway":
                # v1.60 step 1 (docs/security/v1.60-agent-gateway.md, D13): hook agent-gateway
                # gateway=projects/P/locations/L/agentGateways/N. Its tuple: ("agent-gateway", line, name, "")
                if req < (1, 60):
                    raise PolicyError(f"{path}:{lineno}: hook agent-gateway needs require warden 1.60")
                if hook is not None:
                    raise PolicyError(f"{path}:{lineno}: hook twice")
                if len(toks) != 3 or not re.fullmatch(
                        r"gateway=projects/[a-z0-9][a-z0-9.:-]{0,127}/locations/[a-z0-9][a-z0-9-]{0,62}"
                        r"/agentGateways/[a-z0-9][a-z0-9-]{0,62}", toks[2]):
                    raise PolicyError(f"{path}:{lineno}: bad hook agent-gateway")
                hook = ("agent-gateway", lineno, toks[2][8:], "")
                continue
            if toks[0] == "hook" and len(toks) >= 2 and toks[1] == "copilot":
                # v1.56 step 1: hook copilot tenant=UUID app=UUID audience=AUD [environments=L] [agents=L]
                if req < (1, 56):
                    raise PolicyError(f"{path}:{lineno}: hook copilot needs require warden 1.56")
                if hook is not None:
                    raise PolicyError(f"{path}:{lineno}: hook twice")
                hook = copilot_hook_parse(toks, path, lineno)
                continue
            if toks[0] == "hook":
                # v1.55 step 1: hook claude tenant=UUID, the UUID lowercase 8-4-4-4-12 hex
                if req < (1, 55):
                    raise PolicyError(f"{path}:{lineno}: hook needs require warden 1.55")
                if len(toks) != 3 or toks[1] != "claude" or not toks[2].startswith("tenant=") or \
                        not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", toks[2][7:]):
                    raise PolicyError(f"{path}:{lineno}: bad hook")
                if hook is not None:
                    raise PolicyError(f"{path}:{lineno}: hook twice")
                hook = (toks[2][7:], lineno)
                continue
            if toks[0] == "mcp" and len(toks) >= 2 and toks[1] == "gateway":
                # v1.43: mcp gateway URL (https, a host name)
                if req < (1, 43) or len(toks) != 3:
                    raise PolicyError(f"{path}:{lineno}: bad mcp gateway")
                cu, gh, gp = mcp_canon(toks[2], True, f"{path}:{lineno}")
                if any(g[0] == cu or (g[1] == gh and g[2] != gp) for g in gateways) or len(gateways) >= 16:
                    raise PolicyError(f"{path}:{lineno}: bad mcp gateway")
                gateways.append((cu, gh, gp, lineno))
                continue
            if toks[0] == "mcp":
                # v1.31: mcp server NAME exec PATH [sha256=HEX]
                if req < (1, 31) or len(toks) not in (5, 6) or toks[1] != "server" or toks[3] != "exec":
                    raise PolicyError(f"{path}:{lineno}: bad mcp server")
                nm, fp = toks[2], toks[4]
                segs = fp.split("/")
                if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", nm) or len(fp) > 1024 or \
                        any(not 0x21 <= ord(ch) <= 0x7e for ch in fp) or segs[0] != "" or len(segs) < 2 or \
                        any(sg in ("", ".", "..") for sg in segs[1:]) or runs_others(fp):
                    raise PolicyError(f"{path}:{lineno}: bad mcp server")
                sha = ""
                if len(toks) == 6:
                    if not re.fullmatch(r"sha256=[0-9a-f]{64}", toks[5]):
                        raise PolicyError(f"{path}:{lineno}: bad sha256")
                    sha = toks[5][7:]
                if len(rules) >= 512:
                    raise PolicyError(f"{path}: more than 512 rules")
                r = {"verb": "allow", "kind": "exec", "op": "eq", "c": fp, "rx": None, "gtoks": None,
                     "mask": 0, "value": 0, "line": lineno, "portless": False, "name": False,
                     "wild": False, "subagent": nm, "subj": 0, "mcp_server": True, "sha256": sha}
                r["lang"] = atom_rx(rx, r)
                rules.append(r)
                subj_register(len(rules) - 1, True, f"{path}:{lineno}")
                continue
            verb, kind = toks[0], toks[1]
            if verb not in ("allow", "deny", "step_up", "defer"):
                raise PolicyError(f"{path}:{lineno}: verb")
            # v1.46 step 1: label=NAMES and holding=NAMES after the third token,
            # out of the line before the rest of it is read
            gain, need, kept = None, None, toks[:3]
            for t in toks[3:]:
                if not t.startswith(("label=", "holding=")):
                    kept.append(t)
                    continue
                if req < (1, 46):
                    raise PolicyError(f"{path}:{lineno}: label= or holding= before 1.46")
                g = t.startswith("label=")
                if (gain if g else need) is not None:
                    raise PolicyError(f"{path}:{lineno}: label= or holding= twice")
                names = t.split("=", 1)[1].split(",")
                idx = [next((k for k, lb in enumerate(labels) if lb[0] == nm), None) for nm in names]
                if None in idx or len(set(idx)) != len(idx) or len(idx) > 4:
                    raise PolicyError(f"{path}:{lineno}: bad label= or holding=")
                bits = sum(1 << k for k in idx)
                if g:
                    gain = bits
                else:
                    need = bits
            if gain is not None and not (verb == "allow" and kind in ("path", "request", "mcp")):
                raise PolicyError(f"{path}:{lineno}: label= on another rule than allow path, request or mcp")
            toks = kept
            lbls[lineno] = (gain or 0, need or 0)
            su_opts = {}
            if verb in ("step_up", "defer"):
                # v1.42: its options come last: mode= approvers= timeout= scope= notify=;
                # v1.42 step 5, a defer rule's: until= (required) approvers= timeout= scope= escalate
                if req < (1, 42):
                    raise PolicyError(f"{path}:{lineno}: {verb} before 1.42")
                while len(toks) > 3:
                    o = toks[-1]
                    # escalate is a bare word: `escalate=...` is no option (the rule's own token)
                    # v1.51 step 1: single_use is a bare word too, max_count= takes either verb
                    k = o.split("=", 1)[0] if "=" in o else (o if o in ("escalate", "single_use") else "")
                    if k in ("escalate", "single_use") and o != k:
                        k = ""
                    if k in ("max_count", "single_use") and req < (1, 51):
                        k = ""                     # before 1.51 no option: a tool named single_use, as in 1.50
                    if k not in ("mode", "approvers", "timeout", "scope", "notify", "until", "escalate",
                                 "max_count", "single_use"):
                        break
                    if (verb == "step_up") != (k not in ("until", "escalate")) and \
                            k not in ("approvers", "timeout", "scope", "max_count", "single_use"):
                        raise PolicyError(f"{path}:{lineno}: an option of the other verb")
                    if k in su_opts:
                        raise PolicyError(f"{path}:{lineno}: step_up option twice")
                    v_ = o.split("=", 1)[1] if "=" in o else ""
                    ok = (k in ("escalate", "single_use")) or (k == "until" and until_ok(v_)) or \
                         (k == "max_count" and cap_ok(v_)) or \
                         (k == "mode" and v_ in ("grant", "hold")) or \
                         (k == "scope" and v_ in ("thread", "run")) or \
                         (k == "timeout" and re.fullmatch(r"[1-9][0-9]{0,3}", v_) is not None and int(v_) <= 3600) or \
                         (k == "approvers" and approvers_split(v_) is not None) or \
                         (k == "notify" and notify_ok(v_))
                    if not ok:
                        raise PolicyError(f"{path}:{lineno}: bad step_up option")
                    if k == "approvers" and approvers_split(v_)[1]:       # v1.47 step 1
                        if req < (1, 47):
                            raise PolicyError(f"{path}:{lineno}: approvers=idp: before 1.47")
                        idp_lines.append(lineno)
                    su_opts[k] = v_
                    toks = toks[:-1]
                if verb == "defer" and "until" not in su_opts:
                    raise PolicyError(f"{path}:{lineno}: defer without until=")
                cap = cap_of(su_opts, su_opts, f"{path}:{lineno}", req)
                if cap is not None:
                    if verb == "defer" and "escalate" not in su_opts:
                        raise PolicyError(f"{path}:{lineno}: a cap on a defer rule without escalate")
                    caps.append((lineno, cap))
            if kind == "request":
                # v1.26.1: <verb> request METHOD URL [max_body=N]
                if req < (1, 26) or len(toks) < 4:
                    raise PolicyError(f"{path}:{lineno}: bad request rule")
                if len(rules) >= 512:
                    raise PolicyError(f"{path}: more than 512 rules")
                const, rhost, rwild, rport = request_glob(toks[2], toks[3], f"{path}:{lineno}")
                grx, nt, gtoks = parse_glob(rx, const, f"{path}:{lineno}")
                glob_tokens += nt
                if glob_tokens > GLOB_MAX_TOTAL:
                    raise PolicyError(f"{path}:{lineno}: glob tokens over the policy total")
                max_body = 0
                cred, header = None, None          # v1.28
                rsubj = 0                          # v1.31
                for t in toks[4:]:
                    if t.startswith("for="):
                        if rsubj:
                            raise PolicyError(f"{path}:{lineno}: for= twice")
                        rsubj = for_opt(t, f"{path}:{lineno}")
                        continue
                    if t.startswith(("credential=", "header=")):
                        if req < (1, 28) or verb != "allow":
                            raise PolicyError(f"{path}:{lineno}: credential option here")
                        if t.startswith("credential="):
                            names = [c[0] for c in creds]
                            if cred is not None or t[11:] not in names:
                                raise PolicyError(f"{path}:{lineno}: bad credential=")
                            cred = names.index(t[11:]) + 1
                        else:
                            m = re.fullmatch(TOKEN_RX + r"(?::" + TOKEN_RX + r")?", t[7:])
                            hdr, _, scheme = t[7:].partition(":")
                            if header is not None or not m or len(hdr) > 64 or len(scheme) > 32 or \
                                    hdr.lower() in FRAMING_HEADERS:
                                raise PolicyError(f"{path}:{lineno}: bad header=")
                            header = (hdr, scheme)
                        continue
                    m = re.fullmatch(r"max_body=([1-9][0-9]{0,6})([km]?)", t)
                    if not m or verb != "allow" or max_body:
                        raise PolicyError(f"{path}:{lineno}: bad request rule option {t}")
                    max_body = int(m.group(1)) * {"": 1, "k": 1024, "m": 1 << 20}[m.group(2)]
                    if max_body > 1 << 30:
                        raise PolicyError(f"{path}:{lineno}: max_body over 1 GiB")
                if (cred is None) != (header is None):
                    raise PolicyError(f"{path}:{lineno}: credential= and header= go together")
                if cred is not None and cred_aud[cred - 1][0]:
                    raise PolicyError(f"{path}:{lineno}: an MCP access token on a request rule")
                if cred is not None and not toks[3].startswith("https://"):
                    raise PolicyError(f"{path}:{lineno}: credential= on an http:// rule")
                r = {"verb": verb, "kind": kind, "op": "glob", "c": const, "rx": grx, "gtoks": gtoks,
                     "mask": 0, "value": 0, "line": lineno, "portless": False, "name": False,
                     "wild": False, "max_body": max_body, "rhost": rhost, "rwild": rwild, "rport": rport,
                     "cred": cred or 0, "header": header or ("", ""), "subj": rsubj}
                # v1.26.1 review: a URL without a query: an allow rule holds on
                # no string with a '?'; a deny rule holds when its glob matches
                # the string up to its first '?'
                r["qmode"] = 0 if "?" in toks[3] else (1 if verb == "allow" else 2)
                r["lang"] = atom_rx(rx, r)
                rules.append(r)
                continue
            if kind == "mcp":
                # v1.31: <verb> mcp URL METHOD [NAME] [max_body=N] [credential=C [header=H[:S]]] [for=NAME]
                where = f"{path}:{lineno}"
                if req < (1, 31) or len(toks) < 4:
                    raise PolicyError(f"{where}: bad mcp rule")
                cu, rhost, rport = mcp_canon(toks[2], False, where)
                if not re.fullmatch(r"[A-Za-z0-9_./*\-]{1,128}", toks[3]):
                    raise PolicyError(f"{where}: bad MCP method")
                rest, nm = toks[4:], "**"
                argopt = req >= (1, 48) and rest and (rest[0] in ("arg", "only") or rest[0].startswith("record-args="))
                if rest and not rest[0].startswith(("max_body=", "credential=", "header=", "for=")) and not argopt:
                    nm = rest[0]
                    if any(not 0x21 <= ord(ch) <= 0x7e for ch in nm) or "#" in nm:     # v1.31 review: no '#'
                        raise PolicyError(f"{where}: bad MCP name")
                    rest = rest[1:]
                const = f"{cu}#{toks[3]}#{nm}"
                if len(const) > L:
                    raise PolicyError(f"{where}: mcp object over the bound")
                if len(rules) >= 512:
                    raise PolicyError(f"{path}: more than 512 rules")
                grx, nt, gtoks = parse_glob(rx, const, where)
                glob_tokens += nt
                if glob_tokens > GLOB_MAX_TOTAL:
                    raise PolicyError(f"{where}: glob tokens over the policy total")
                max_body, cred, header, rsubj = 0, None, None, 0
                # v1.48 step 1: the arguments' options, taken out first (each
                # `arg` with the tokens it consumes), the rest as before
                margs, kept, k = {"a": [], "only": False, "hash": False, "constrains": False}, [], 0
                while k < len(rest):
                    if rest[k] in ("arg", "only") or rest[k].startswith("record-args="):
                        k, ant = parse_mcp_args(rx, rest, k, verb, req, toks[3], where, margs)
                        glob_tokens += ant
                        if glob_tokens > GLOB_MAX_TOTAL:
                            raise PolicyError(f"{where}: glob tokens over the policy total")
                    else:
                        kept.append(rest[k])
                    k += 1
                for t in kept:
                    if t.startswith("for="):
                        if rsubj:
                            raise PolicyError(f"{where}: for= twice")
                        rsubj = for_opt(t, where)
                        continue
                    # v1.43 (D10): credential= and header= on a step_up mcp rule too
                    if verb != "allow" and not (verb == "step_up" and req >= (1, 43) and
                                                not t.startswith("max_body=")):
                        raise PolicyError(f"{where}: option on a deny mcp rule")
                    if t.startswith("credential="):
                        names = [c[0] for c in creds]
                        if cred is not None or t[11:] not in names:
                            raise PolicyError(f"{where}: bad credential=")
                        cred = names.index(t[11:]) + 1
                    elif t.startswith("header="):
                        m = re.fullmatch(TOKEN_RX + r"(?::" + TOKEN_RX + r")?", t[7:])
                        hdr, _, scheme = t[7:].partition(":")
                        if header is not None or not m or len(hdr) > 64 or len(scheme) > 32 or \
                                hdr.lower() in FRAMING_HEADERS:
                            raise PolicyError(f"{where}: bad header=")
                        header = (hdr, scheme)
                    else:
                        m = re.fullmatch(r"max_body=([1-9][0-9]{0,6})([km]?)", t)
                        if not m or max_body:
                            raise PolicyError(f"{where}: bad mcp rule option {t}")
                        max_body = int(m.group(1)) * {"": 1, "k": 1024, "m": 1 << 20}[m.group(2)]
                        if max_body > 1 << 30:
                            raise PolicyError(f"{where}: max_body over 1 GiB")
                if header is not None and cred is None:
                    raise PolicyError(f"{where}: header= without credential=")
                if cred is not None:
                    if not cu.startswith("https://"):
                        raise PolicyError(f"{where}: credential= on an http:// rule")
                    if header is None:
                        header = ("Authorization", "Bearer")
                    aud = cred_aud[cred - 1][0]
                    if aud and (aud != cu or header[0].lower() != "authorization" or header[1].lower() != "bearer"):
                        raise PolicyError(f"{where}: an MCP access token for another server, or another header")
                r = {"verb": verb, "kind": kind, "op": "glob", "c": const, "rx": grx, "gtoks": gtoks,
                     "mask": 0, "value": 0, "line": lineno, "portless": False, "name": False,
                     "wild": False, "max_body": max_body, "rhost": rhost, "rwild": False, "rport": rport,
                     "cred": cred or 0, "header": header or ("", ""), "subj": rsubj, "qmode": 0}
                if margs["a"] or margs["only"] or margs["hash"]:
                    r["args"] = margs
                r["lang"] = atom_rx(rx, r)
                rules.append(r)
                continue
            if kind not in ("path", "host", "exec"):
                raise PolicyError(f"{path}:{lineno}: kind")
            op = {"path": "prefix", "host": "host", "exec": "eq"}[kind]
            ci = 2
            if toks[2] in MATCHERS and len(toks) >= 4 and not is_flag_clause(toks[3]):
                if kind == "host":
                    raise PolicyError(f"{path}:{lineno}: matcher on host")
                op, ci = MATCHERS[toks[2]], 3
            elif toks[2] in MATCHERS and req >= (1, 14):
                raise PolicyError(f"{path}:{lineno}: matcher without a constant")
            const = toks[ci]
            if not (1 <= len(const) <= L):
                raise PolicyError(f"{path}:{lineno}: constant length")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in const):
                raise PolicyError(f"{path}:{lineno}: control byte in constant")
            if len(rules) >= 512:
                raise PolicyError(f"{path}: more than 512 rules")
            wild = False
            if kind == "host" and const.startswith("*.") and req >= (1, 24):
                # v1.25: *.<suffix>[:port] -> the glob ?*.<suffix>:<port> (or :*)
                if req < (1, 25):
                    raise PolicyError(f"{path}:{lineno}: wildcard before 1.25")
                if host_name_form(const[2:]) != 1:
                    raise PolicyError(f"{path}:{lineno}: bad wildcard")
                host, sep, port = const[2:].partition(":")
                if "." not in host:
                    raise PolicyError(f"{path}:{lineno}: wildcard over one label")
                const = "?*." + host + ":" + (port if sep else "*")
                op, wild = "glob", True
            grx, gtoks = None, None
            if op == "glob":
                grx, nt, gtoks = parse_glob(rx, const, f"{path}:{lineno}")
                glob_tokens += nt
                if glob_tokens > GLOB_MAX_TOTAL:
                    raise PolicyError(f"{path}:{lineno}: glob tokens over the policy total")
            mask = value = 0
            neg = False                              # v1.46 step 5: a write clause
            budgets = {}
            ack = False
            subagent = ""                  # v1.28.1
            rsubj, confined = 0, False     # v1.31
            for t in toks[ci + 1:]:
                bk, _, bv = t.partition("=")
                if t.startswith("for="):
                    if rsubj:
                        raise PolicyError(f"{path}:{lineno}: for= twice")
                    rsubj = for_opt(t, f"{path}:{lineno}")
                    continue
                if t == "confined":
                    if req < (1, 31) or confined:
                        raise PolicyError(f"{path}:{lineno}: bad confined")
                    confined = True
                    continue
                if bk == "subagent" and _:
                    # v1.28.1: subagent=NAME on an allow exec rule
                    if req < (1, 28) or kind != "exec" or verb != "allow" or subagent or \
                            not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", bv):
                        raise PolicyError(f"{path}:{lineno}: bad subagent=")
                    subagent = bv
                    continue
                if kind == "host" and bk == "acknowledge" and _:
                    # v1.25: a wildcard allow rule acknowledges the name channel
                    if bv != "dns-channel":
                        raise PolicyError(f"{path}:{lineno}: unknown acknowledgment {t}")
                    if not (wild and verb == "allow"):
                        raise PolicyError(f"{path}:{lineno}: acknowledgment on a non-wildcard rule")
                    if ack:
                        raise PolicyError(f"{path}:{lineno}: acknowledgment twice")
                    ack = True
                    continue
                if kind == "host" and bk in ("names", "rate") and _:
                    # v1.25: a wildcard allow rule's budgets (no part of a decision)
                    if not (wild and verb == "allow"):
                        raise PolicyError(f"{path}:{lineno}: budget on a non-wildcard rule")
                    if not re.fullmatch(r"[1-9][0-9]*", bv) or int(bv) > (100000 if bk == "names" else 10000):
                        raise PolicyError(f"{path}:{lineno}: bad budget {t}")
                    if bk in budgets:
                        raise PolicyError(f"{path}:{lineno}: budget twice")
                    budgets[bk] = int(bv)
                    continue
                if kind != "path":
                    raise PolicyError(f"{path}:{lineno}: flag clause on {kind}")
                # v1.46 step 5: write, the opens readonly refuses (its atom negated), alone on its rule
                if t == "write":
                    if req < (1, 46):
                        raise PolicyError(f"{path}:{lineno}: write before 1.46")
                    if mask or neg:
                        raise PolicyError(f"{path}:{lineno}: write with another flag clause")
                    mask, value, neg = ACC | FLAG_BITS["O_CREAT"] | FLAG_BITS["O_TRUNC"], 0, True
                    continue
                if neg:
                    raise PolicyError(f"{path}:{lineno}: write with another flag clause")
                if t == "readonly":
                    m, v = ACC | FLAG_BITS["O_CREAT"] | FLAG_BITS["O_TRUNC"], 0
                elif t in ("access=ro", "access=wo", "access=rw"):
                    m, v = ACC, {"access=ro": 0, "access=wo": 1, "access=rw": 2}[t]
                elif t[:1] in "+-" and t[1:] in FLAG_BITS:
                    m = FLAG_BITS[t[1:]]
                    v = m if t[0] == "+" else 0
                else:
                    raise PolicyError(f"{path}:{lineno}: flag clause {t}")
                ov = mask & m
                if (value & ov) != (v & ov):
                    raise PolicyError(f"{path}:{lineno}: contradictory")
                mask |= m
                value |= v & m
            if kind == "host" and wild and verb == "allow" and not ack:
                raise PolicyError(f"{path}:{lineno}: wildcard allow without acknowledge=dns-channel")
            if confined and not subagent:
                raise PolicyError(f"{path}:{lineno}: confined without subagent=")
            portless = name = False
            if wild:
                name = True
            elif kind == "host":
                nf = host_name_form(const)
                if nf and req >= (1, 24):
                    if nf < 0:
                        raise PolicyError(f"{path}:{lineno}: bad host name")
                    name, portless = True, ":" not in const
                else:
                    legacy_name = legacy_name or nf != 0
                    portless = host_portless(const)
            r = {"verb": verb, "kind": kind, "op": op, "c": const, "rx": grx, "gtoks": gtoks,
                 "mask": mask, "value": value, "neg": neg, "line": lineno, "portless": portless, "name": name,
                 "wild": wild, "subagent": subagent, "subj": rsubj}
            r["lang"] = atom_rx(rx, r)
            rules.append(r)
            if confined:
                subj_register(len(rules) - 1, False, f"{path}:{lineno}")
            elif subagent and subj_named(subagent):
                raise PolicyError(f"{path}:{lineno}: a confined name on an unconfined sub-agent")
    # v1.47 step 1: an idp: group needs an approver issuer; an approver issuer
    # never shares a user-token issuer's audience
    if idp_lines and not apv_issuers:
        raise PolicyError(f"{path}:{idp_lines[0]}: approvers=idp: without trust approver-issuer")
    for a in apv_issuers:
        if any(i[0] == a[0] and i[1] == a[1] for i in issuers):
            raise PolicyError(f"{path}:{a[2]}: approver issuer with a user-token audience")
    if proxy_ports is not None and not proxy:
        raise PolicyError(f"{path}: proxy ports without proxy on")
    if upstream is not None and not proxy:
        raise PolicyError(f"{path}: proxy upstream without proxy on")
    # v1.26.1: what inspecting mode needs
    if passthrough and not inspect:
        raise PolicyError(f"{path}: passthrough without proxy inspect")
    ports = proxy_ports or [80, 443]
    # v1.57 step 1 (D2): a chatgpt policy's gateways are the Warden's, with no
    # agent and no proxy; it needs one at least (v1.58 step 1: a gemini one's too)
    forwards = hook is not None and hook[0] in ("chatgpt", "gemini", "agent-gateway")
    if forwards and not gateways:
        raise PolicyError(f"{path}:{hook[1]}: hook {hook[0]} without an mcp gateway")
    # v1.60 step 1 (D4, D8, D13): an agent-gateway policy's servers are on port
    # 443; it has no credential, and no rule of it drops or sets an argument
    if hook is not None and hook[0] == "agent-gateway":
        if creds or any(g[2] != 443 for g in gateways) or \
                any(a["op"] in ("drop", "set") for r in rules for a in (r.get("args") or {}).get("a", [])):
            raise PolicyError(f"{path}:{hook[1]}: a credential, another port, drop or set under hook agent-gateway")
    # v1.43: a gateway needs the proxy, port 80 proxied, and a host that is not passthrough
    for g in gateways if not forwards else []:
        if not proxy or 80 not in ports or g[2] not in ports or g[1] in passthrough:
            raise PolicyError(f"{path}:{g[3]}: bad mcp gateway")
    for r in rules:
        if r["kind"] not in ("request", "mcp"):        # v1.31: mcp rules too
            continue
        if r["kind"] == "mcp" and any(r["c"].startswith(g[0] + "#") for g in gateways):
            continue                                   # v1.43: read by the gateway
        if r["kind"] == "mcp" and hook is not None:
            continue                                   # v1.55 step 1: read from the hook's frames
        if not inspect or r["rport"] not in ports:
            raise PolicyError(f"{path}:{r['line']}: request rule without proxy inspect, or on an unproxied port")
        for h in passthrough:
            if (h.endswith("." + r["rhost"]) if r["rwild"] else h == r["rhost"]):
                raise PolicyError(f"{path}:{r['line']}: request rule for a passthrough host")
    # v1.27: launches after the first are decided only after require warden 1.27
    parse_policy.launches = req >= (1, 27)
    # v1.29: files are opened with the agent's credentials after require warden 1.29
    parse_policy.open_as_agent = req >= (1, 29)
    parse_policy.creds = creds                     # v1.28
    parse_policy.identity = (issuers, spiffe, require_obo)   # v1.28.1
    parse_policy.require_plan = require_plan                 # v1.35 step 4
    parse_policy.cred_aud = cred_aud                         # v1.31
    parse_policy.gateways = gateways                         # v1.43
    parse_policy.hook = hook                                 # v1.55 step 1
    parse_policy.subjects = subjects
    parse_policy.mcpres = mcpres
    parse_policy.labels = labels                             # v1.46 step 1
    parse_policy.caps = caps                                 # v1.51 step 1
    parse_policy.unknown_cap = unknown_cap
    parse_policy.sticky = sum(1 << k for k, lb in enumerate(labels) if not lb[1])
    for r in rules:
        r["gain"], r["need"] = lbls.get(r["line"], (0, 0))
    # v1.31: a rule decides for its subject only. Within the oracle a rule's
    # "kind" is its partition: the kind, and "@k" for confined subject k; its
    # "base" is the kind as written.
    for r in rules:
        r["base"] = r["kind"]
        if r.get("subj"):
            r["kind"] = f"{r['kind']}@{r['subj']}"
    return rules, rx


# ---------------------------------------------------------------- encoding --

# Every solver object of one policy lives in its own solver context, dropped when
# the policy is done: a single global context accumulates every term of every
# query (gigabytes with near-bound constants).
CTX = None


def new_context():
    global CTX
    CTX = smt.Context()


def zstr(s):
    """A solver string literal for s. smt.StringVal decodes \\u{..} escape sequences;
    escaping every backslash as \\u{5c} makes it take s byte for byte."""
    return smt.StringVal(s.replace("\\", "\\u{5c}"), ctx=CTX)


def _byte_re():
    return smt.Range(chr(1), chr(255), ctx=CTX)


def fdomain(f):
    """Admissible flags: ABI bits only, and not access mode 3."""
    return smt.And((f & smt.BitVecVal(~KNOWN & 0xFFFFFFFF, 32, ctx=CTX)) == 0,
                  (f & smt.BitVecVal(ACC, 32, ctx=CTX)) != smt.BitVecVal(ACC, 32, ctx=CTX))


def domain(s, f):
    return smt.And(smt.Length(s) <= L, smt.InRe(s, smt.Star(_byte_re())), fdomain(f))


def set_to_smt(s):
    """A byte set as a union of the solver's character ranges."""
    b = sorted(s)
    runs, lo = [], b[0]
    for x, y in zip(b, b[1:] + [None]):
        if y != x + 1:
            runs.append(smt.Range(chr(lo), chr(x), ctx=CTX))
            if y is not None:
                lo = y
    return runs[0] if len(runs) == 1 else smt.Union(*runs)


def rx_to_smt(rx, a, memo=None):
    memo = {} if memo is None else memo
    if a in memo:
        return memo[a]
    n = rx.node[a]
    k = n[0]
    if k == "0":
        r = smt.Empty(smt.ReSort(smt.StringSort(ctx=CTX)))
    elif k == "e":
        r = smt.Re(zstr(""))
    elif k == "c":
        r = set_to_smt(n[1])
    elif k == "l":
        r = smt.Re(zstr(n[1][n[2]:]))
    elif k == ".":
        r = smt.Concat(rx_to_smt(rx, n[1], memo), rx_to_smt(rx, n[2], memo))
    elif k == "*":
        r = smt.Star(rx_to_smt(rx, n[1], memo))
    elif k == "|":
        r = smt.Union(*[rx_to_smt(rx, x, memo) for x in n[1]])
    elif k == "&":
        r = smt.Intersect(*[rx_to_smt(rx, x, memo) for x in n[1]])
    else:
        r = smt.Complement(rx_to_smt(rx, n[1], memo))
    memo[a] = r
    return r


def str_atom(rx, r, s):
    """Ground / symbolic-flag encoding: the solver's string functions, and its regex
    membership for globs."""
    c = zstr(r["c"])
    op = r["op"]
    if op == "prefix":
        return smt.PrefixOf(c, s)
    if op == "eq":
        return s == c
    if op == "suffix":
        return smt.SuffixOf(c, s)
    if op == "contains":
        return smt.Contains(s, c)
    if op == "glob":
        g = rx_to_smt(rx, r["rx"])
        q = r.get("qmode", 0)
        if q == 1:                              # v1.26.1 review (see parse_lines)
            return smt.And(smt.Not(smt.Contains(s, zstr("?"))), smt.InRe(s, g))
        if q == 2:
            i = smt.IndexOf(s, zstr("?"), 0)
            return smt.Or(smt.And(i < 0, smt.InRe(s, g)),
                          smt.And(i >= 0, smt.InRe(smt.SubString(s, 0, i), g)))
        return smt.InRe(s, g)
    if not r["portless"]:
        return s == c
    return smt.Or(s == c, smt.PrefixOf(zstr(r["c"] + ":"), s))


def bv_atom(r, f):
    if r["mask"] == 0:
        return smt.BoolVal(True, ctx=CTX)
    eq = (f & smt.BitVecVal(r["mask"], 32, ctx=CTX)) == smt.BitVecVal(r["value"], 32, ctx=CTX)
    return smt.Not(eq) if r.get("neg") else eq          # v1.46 step 5: write


def flags_hold(r, f):
    """v1.46 step 5: rule r's flag atom on a concrete f (negated for write)"""
    return ((f & r["mask"]) == r["value"]) != bool(r.get("neg"))


def flags_of(r):
    """a flags value on which rule r's atom holds (for write: O_WRONLY)"""
    return 1 if r.get("neg") else r["value"]


def fires_first(rx, rules, idx, s, f):
    """Rule idx holds and no earlier rule of its kind holds."""
    k = rules[idx]["kind"]
    here = smt.And(str_atom(rx, rules[idx], s), bv_atom(rules[idx], f))
    before = [smt.Not(smt.And(str_atom(rx, r, s), bv_atom(r, f)))
              for r in rules[:idx] if r["kind"] == k]
    return smt.And(here, *before)


def check(*fs, timeout=20000):
    so = smt.Solver(ctx=CTX)
    so.set("timeout", timeout)
    so.add(*fs)
    return so.check(), so


def sat(*fs):
    r, _ = check(*fs)
    if r == smt.unknown:
        raise RuntimeError("solver returned unknown (timeout)")
    return r == smt.sat


def kbase(kind):
    """v1.31: the kind of a partition key ("path@2" -> "path")."""
    return kind.split("@")[0]


def kline(kind):
    """v1.31: a partition key as the C tools' query: "path" or "path ... @2"."""
    b, _, k = kind.partition("@")
    return b, (f" @{k}" if k else "")


def oracle_first_mcp(rx, rules, kind, sval, fv):
    """v1.48 step 1 (D8): the first mcp rule to hold on the object, on its
    base (the solver's regex membership) and on its arguments (args_hold)"""
    b = mcp_base_len(sval)
    for i, r in enumerate(rules):
        if r["kind"] != kind or not flags_hold(r, fv):
            continue
        if not sat(smt.InRe(zstr(sval[:b]), rx_to_smt(rx, r["lang"]))):
            continue
        A = r.get("args")
        if A and not (not A["constrains"] if b == len(sval) else args_hold(rx, A, sval[b + 1:])):
            continue
        return i
    return None


def oracle_first(rx, rules, kind, sval, fval):
    """Index of the first rule that holds on the concrete action, None if no
    rule holds, or 'OUT' if the action is outside the fragment."""
    s, f = smt.String("s", ctx=CTX), smt.BitVec("f", 32, ctx=CTX)
    fv = fval if (kbase(kind) == "path" and fval is not None) else 0
    pin = [s == zstr(sval), f == smt.BitVecVal(fv, 32, ctx=CTX)]
    if not sat(domain(s, f), *pin):
        return "OUT"
    if kbase(kind) == "mcp":
        return oracle_first_mcp(rx, rules, kind, sval, fv)
    for i, r in enumerate(rules):
        if r["kind"] != kind:
            continue
        if sat(domain(s, f), *pin, fires_first(rx, rules, i, s, f)):
            return i
    return None


def oracle_ground(rx, rules, kind, sval, fval):
    i = oracle_first(rx, rules, kind, sval, fval)
    if i is None or i == "OUT":
        return "UNKNOWN"
    return "SATISFIED" if rules[i]["verb"] == "allow" else "UNSATISFIED"


def oracle_symbolic(rx, rules, sval, kind="path"):
    """path, concrete s, symbolic f. SATISFIED iff every admissible f is.
    v1.31: kind is the partition ("path", or "path@k" for subject k)."""
    s, f = smt.String("s", ctx=CTX), smt.BitVec("f", 32, ctx=CTX)
    pin = s == zstr(sval)
    if not sat(domain(s, f), pin):
        return "UNKNOWN"
    idx = [i for i, r in enumerate(rules) if r["kind"] == kind]
    allow_first = smt.Or([fires_first(rx, rules, i, s, f) for i in idx
                         if rules[i]["verb"] == "allow"] or [smt.BoolVal(False, ctx=CTX)])
    deny_first = smt.Or([fires_first(rx, rules, i, s, f) for i in idx
                        if rules[i]["verb"] == "deny"] or [smt.BoolVal(False, ctx=CTX)])
    # v1.42: a step_up rule refuses too, but is an outcome of its own: a mix
    # of deny and step_up over the flags is UNKNOWN, as the procedure has it
    step_first = smt.Or([fires_first(rx, rules, i, s, f) for i in idx
                        if rules[i]["verb"] == "step_up"] or [smt.BoolVal(False, ctx=CTX)])
    # v1.42 step 5: and a defer rule, another
    defer_first = smt.Or([fires_first(rx, rules, i, s, f) for i in idx
                         if rules[i]["verb"] == "defer"] or [smt.BoolVal(False, ctx=CTX)])
    if not sat(domain(s, f), pin, smt.Not(allow_first)):
        return "SATISFIED"
    if not sat(domain(s, f), pin, smt.Not(deny_first)):
        return "UNSATISFIED"
    if not sat(domain(s, f), pin, smt.Not(step_first)):
        return "UNSATISFIED"
    if not sat(domain(s, f), pin, smt.Not(defer_first)):
        return "UNSATISFIED"
    return "UNKNOWN"


# v1.46 step 1: labels held. Written from the plan (docs/security/v1.46-data-
# flow.md, D3 and D4), independently of both C implementations: a rule with
# holding= takes part only while one of its labels is held; while a sticky
# label is held, an egress rule (host, request, mcp) that is not a deny takes
# part only if its holding= names every sticky label held. The rules that
# take part are then decided as before, first match deciding.

EGRESS = ("host", "request", "mcp")


def takes_part(r, held, sticky):
    if r.get("need") and not (r["need"] & held):
        return False
    hs = held & sticky
    if hs and r["verb"] != "deny" and r["base"] in EGRESS and (hs & ~r.get("need", 0)):
        return False
    return True


def label_view(rules, held, sticky):
    """The rules with those that take no part moved to a kind of their own,
    so the oracle's first-match functions above skip them."""
    return [r if takes_part(r, held, sticky) else dict(r, kind="-" + r["kind"]) for r in rules]


# Reachability, legacy atoms (prefix / exact / host): a length n and one 8-bit
# vector per character position. The solver's string theory does not finish on
# conjunctions of many negated prefixof constraints (the same tail pathology
# v1.5 measured), while this encoding is plain QF_BV + linear integer
# arithmetic. It is exact: every atom reads only positions below
# M = (longest constant) + 2, and positions >= M are unconstrained bytes, so
# any model extends to a string in the domain (length <= L, bytes 1..255).

class ByteStr:
    def __init__(self, rules):
        m = max([len(r["c"]) + 1 for r in rules] + [1]) + 1
        self.n = smt.Int("n", ctx=CTX)
        self.b = [smt.BitVec(f"b{k}", 8, ctx=CTX) for k in range(m)]

    def domain(self):
        # Length bound only. The byte range 1..255 needs no constraint: atoms
        # only compare positions with constant bytes, and the grammar forbids
        # bytes 0x00-0x20 and 0x7f in constants, so a 0 byte in a model acts
        # exactly like an unused byte in 1..255, which always exists at every
        # position (at most 222 values can occur). Dropping the ~4,100
        # implications a near-bound constant needed keeps the query fast; the
        # encoding stays exact.
        return smt.And(self.n >= 0, self.n <= L)

    def prefix(self, c):
        return smt.And(self.n >= len(c),
                      *[self.b[k] == ord(ch) for k, ch in enumerate(c)])

    def eq(self, c):
        return smt.And(self.n == len(c), self.prefix(c))


def str_atom_bytes(r, bs):
    c = r["c"]
    if r["op"] == "prefix":
        return bs.prefix(c)
    if r["op"] == "eq" or not r["portless"]:
        return bs.eq(c)
    # host(c, s) = s == c OR prefix(c ++ ":", s), written with the shared prefix
    # factored out: prefix(c, s) AND (|s| == |c| OR s[|c|] == ':'). Logically
    # identical; the solver times out on the unfactored disjunction of two long
    # conjunctions (a 4 KB constant) and answers the factored form instantly.
    k = len(c)
    at_k = bs.b[k] == ord(":") if k < len(bs.b) else smt.BoolVal(False, ctx=CTX)
    return smt.And(bs.prefix(c), smt.Or(bs.n == k, smt.And(bs.n >= k + 1, at_k)))


LEGACY_OPS = ("prefix", "eq", "host")


def oracle_reach_bytes(rules, i, also=None):
    k = rules[i]["kind"]
    rs = [r for r in rules[:i + 1] if r["kind"] == k]
    bs = ByteStr(rs + ([rules[also]] if also is not None else []))
    f = smt.BitVec("f", 32, ctx=CTX)
    here = smt.And(str_atom_bytes(rules[i], bs), bv_atom(rules[i], f))
    if also is not None:
        here = smt.And(here, str_atom_bytes(rules[also], bs), bv_atom(rules[also], f))
    before = [smt.Not(smt.And(str_atom_bytes(r, bs), bv_atom(r, f)))
              for r in rules[:i] if r["kind"] == k]
    return "REACHABLE" if sat(bs.domain(), fdomain(f), here, *before) else "DEAD"


# Reachability with suffix / contains / glob atoms. Two independent deciders:
#
#  (1) the solver's regex theory, WITHOUT the length bound (with it, the solver unrolls to the
#      bound and does not finish on near-bound constants). UNSAT means DEAD at
#      any length. SAT with a model of length <= L means REACHABLE. SAT with a
#      longer model, or a timeout, is inconclusive for the bounded question.
#  (2) Brzozowski derivatives over the terms above: breadth-first to depth L,
#      so the bound is exact. The flags are handled by the solver: every satisfiable
#      signature (which earlier rules' flag atoms hold, given B_i) is
#      enumerated, and the string question is asked for each one.
#
# The procedure's answer must equal (2), and must agree with (1) whenever (1)
# is conclusive.

def flag_signatures(rules, i, earlier, also=None):
    f = smt.BitVec("f", 32, ctx=CTX)
    so = smt.Solver(ctx=CTX)
    so.add(fdomain(f), bv_atom(rules[i], f))
    if also is not None:
        so.add(bv_atom(rules[also], f))
    atoms = [bv_atom(rules[j], f) for j in earlier]
    out = []
    while so.check() == smt.sat:
        m = so.model()
        sig = tuple(smt.is_true(m.eval(a, model_completion=True)) for a in atoms)
        fv = m.eval(f, model_completion=True).as_long()
        out.append((sig, fv))
        so.add(smt.Or([a if not v else smt.Not(a) for a, v in zip(atoms, sig)] or
                     [smt.BoolVal(False, ctx=CTX)]))
    return out


def oracle_reach_rx(rx, rules, i, stats, also=None):
    k = rules[i]["kind"]
    earlier = [j for j in range(i) if rules[j]["kind"] == k]
    pos = [rules[i]["lang"]] + ([rules[also]["lang"]] if also is not None else [])
    # (2) derivatives, per flag signature
    deriv = "DEAD"
    for sig, fv in flag_signatures(rules, i, earlier, also):
        shadow = [rules[j]["lang"] for j, on in zip(earlier, sig) if on]
        q = rx.conj(*pos, *[rx.neg(x) for x in shadow])
        if rx.shortest(q, L) is not None:
            deriv = "REACHABLE"
            break
    # (1) the solver's regex theory, unbounded
    s, f = smt.String("s", ctx=CTX), smt.BitVec("f", 32, ctx=CTX)
    memo = {}
    here = smt.And(smt.InRe(s, rx_to_smt(rx, rules[i]["lang"], memo)), bv_atom(rules[i], f))
    if also is not None:
        here = smt.And(here, smt.InRe(s, rx_to_smt(rx, rules[also]["lang"], memo)), bv_atom(rules[also], f))
    before = [smt.Not(smt.And(smt.InRe(s, rx_to_smt(rx, rules[j]["lang"], memo)), bv_atom(rules[j], f)))
              for j in earlier]
    r, so = check(smt.InRe(s, smt.Star(_byte_re())), fdomain(f), here, *before, timeout=10000)
    if r == smt.unsat:
        solver = "DEAD"
    elif r == smt.sat and len(so.model()[s].as_string()) <= L:
        solver = "REACHABLE"
    else:
        solver = None
    if solver is None:
        stats["reach_solver_inconclusive"] += 1
    elif solver != deriv:
        raise RuntimeError(f"oracles disagree on rule {i}: solver {solver}, derivatives {deriv}")
    return deriv


# v1.52 step 2 (docs/security/v1.52-arg-reachability.md, D7): a rule whose
# arguments constrain, decided by the reference solver on calls. Written from
# the design (D1), apart from the procedure's search: the call is a base s and,
# for each pointer the rules of the kind name and each of its ancestors, a
# value: its type (absent, an object or an array, a string, an integer below
# 2^53 in magnitude, another number, true, false, null), a string of bytes, an
# integer, and another number's text; and whether the call has a top-level
# member no pointer starts with. A value nests as JSON's do: a pointer with a
# value has a container above it. A rule holds when its glob holds on s, each
# of its matchers on its pointer's value, and, with `only`, the call has no
# top-level member its pointers don't start with. Rule i is REACHABLE when the
# solver finds a call on which it holds and no earlier rule of its kind does.

T_ABS, T_CONT, T_STR, T_INT, T_NUM, T_TRUE, T_FALSE, T_NULL = range(8)
INT_LIT = re.compile(r"0|-?[1-9][0-9]*")


def args_universe(rules):
    """every pointer the rules' arguments name, and each one's ancestors"""
    U = set()
    for r in rules:
        for a in (r.get("args") or {"a": []})["a"]:
            for q in [a["ptr"]] + ([a["ptr2"]] if a["op"] == "cmp" else []):     # v1.54 (D1)
                parts = q[1:].split("/")
                for k in range(1, len(parts) + 1):
                    U.add("/" + "/".join(parts[:k]))
    return sorted(U)


def compares(r):
    """v1.54: a rule with a comparison or a time matcher"""
    return any(a["op"] in ("cmp", "time") for a in (r.get("args") or {"a": []})["a"])


def oracle_reach_args(rx, rules, i, stats, also=None):
    k = rules[i]["kind"]
    rs = [j for j in range(i + 1) if rules[j]["kind"] == k]
    if any(rules[j].get("mask") for j in rs):
        raise RuntimeError("an mcp rule with a flag atom")
    U = args_universe([rules[j] for j in rs] + ([rules[also]] if also is not None else []))
    s = smt.String("s", ctx=CTX)
    T = {u: smt.Int("t" + u, ctx=CTX) for u in U}
    S = {u: smt.String("s" + u, ctx=CTX) for u in U}
    I = {u: smt.Int("i" + u, ctx=CTX) for u in U}
    N = {u: smt.String("n" + u, ctx=CTX) for u in U}
    E = smt.Bool("extra", ctx=CTX)
    byte = smt.Star(smt.Range(chr(0), chr(255), ctx=CTX))
    dom = [smt.InRe(s, smt.Star(_byte_re()))]
    for u in U:
        dom += [T[u] >= T_ABS, T[u] <= T_NULL, smt.InRe(S[u], byte),
                I[u] >= -ARG_INT_MAX, I[u] <= ARG_INT_MAX]
        up = u.rsplit("/", 1)[0]
        if up:
            dom.append(smt.Implies(T[u] != T_ABS, T[up] == T_CONT))
    tops = [u for u in U if u.count("/") == 1]
    memo = {}

    def lit(u, v):
        if v[:1] == '"':
            return smt.And(T[u] == T_STR, S[u] == zstr(value_string(v)))
        if v in ("true", "false", "null"):
            return T[u] == {"true": T_TRUE, "false": T_FALSE, "null": T_NULL}[v]
        if INT_LIT.fullmatch(v):
            return smt.And(T[u] == T_INT, I[u] == int(v))
        return smt.And(T[u] == T_NUM, N[u] == zstr(v))

    def matcher(a):
        u, op = a["ptr"], a["op"]
        # v1.54 (D7): a comparison or a time matcher is left out of the
        # question (the rule asked about holds on more; its answer is DEAD,
        # or not decided)
        if op in ARG_FREE or op in ("cmp", "time"):
            return smt.BoolVal(True, ctx=CTX)
        if op == "absent":
            return T[u] == T_ABS
        if op in ("eq", "in"):
            return smt.Or(*[lit(u, v) for v in a["vals"]])
        if op == "range":
            return smt.And(T[u] == T_INT, I[u] >= a["lo"], I[u] <= a["hi"])
        if op == "prefix":
            return smt.And(T[u] == T_STR, smt.PrefixOf(zstr(a["vals"][0]), S[u]))
        # a glob never holds on a string with NUL (prog_match)
        return smt.And(T[u] == T_STR, smt.Not(smt.Contains(S[u], smt.StringVal("\\u{0}", ctx=CTX))),
                       smt.InRe(S[u], rx_to_smt(rx, a["glob"], memo)))

    def holds(r):
        c = [smt.InRe(s, rx_to_smt(rx, r["lang"], memo))]
        A = r.get("args")
        if A:
            c += [matcher(a) for a in A["a"]]
            if A["only"]:
                heads = {"/" + q[1:].split("/")[0] for a in A["a"] for q in [a["ptr"]] + ([a["ptr2"]] if a["op"] == "cmp" else [])}
                c += [smt.Not(E)] + [T[u] == T_ABS for u in tops if u not in heads]
        return smt.And(*c)

    pos = [holds(rules[i])] + ([holds(rules[also])] if also is not None else [])
    # v1.54 (D7): an earlier rule that compares is left out (it may hold on
    # none of these calls)
    r, so = check(*dom, *pos, *[smt.Not(holds(rules[j])) for j in rs[:-1] if not compares(rules[j])], timeout=20000)
    if also is None:                            # a rule's own answer (D9's questions are counted apart)
        stats["v152_solver"] = stats.get("v152_solver", 0) + 1
    if r == smt.unknown:
        raise RuntimeError(f"rule {i}: the solver's answer on the arguments is unknown")
    return "REACHABLE" if r == smt.sat else "DEAD"


def oracle_reach(rx, rules, i, stats, also=None):
    """also (v1.53 D9): a later rule that must hold too"""
    if constrains(rules[i]) or (also is not None and constrains(rules[also])):
        return oracle_reach_args(rx, rules, i, stats, also)      # v1.52 step 2: decided on calls
    # v1.48 step 1: a rule whose arguments constrain holds on no object
    # without arguments, so shadows nothing (moved to a kind of its own)
    rules = [dict(r, kind="!" + r["kind"]) if constrains(r) and j != i else r for j, r in enumerate(rules)]
    k = rules[i]["kind"]
    if all(r["op"] in LEGACY_OPS for r in rules[:i + 1] + ([rules[also]] if also is not None else [])
           if r["kind"] == k):
        return oracle_reach_bytes(rules, i, also)
    stats["reach_regex"] += 1
    return oracle_reach_rx(rx, rules, i, stats, also)


def oracle_decided_by(rx, rules, i, stats):
    """v1.53 (D9): the earlier rules of DEAD rule i's kind that are the first
    to hold on some action rule i holds on (a rule whose arguments constrain
    takes no part for one without, as in oracle_reach)"""
    k = rules[i]["kind"]
    out = []
    for j in range(i):
        if rules[j]["kind"] != k or (constrains(rules[j]) and not constrains(rules[i])):
            continue
        if oracle_reach(rx, rules, j, stats, also=i) == "REACHABLE":
            out.append(j)
    return out


# ------------------------------------------------------------ procedure IO --

def run_vdp(vdp, policy, *mode, stdin=None):
    p = subprocess.run([vdp, policy, *mode], input=stdin, capture_output=True,
                       text=True, errors="replace", timeout=600)
    return p.returncode, p.stdout, p.stderr


# ------------------------------------------------------------- query gen --

def rand_const_bytes(rng):
    """Occasionally non-ASCII bytes, never whitespace/control (as the grammar)."""
    return rng.choice(["\xa0", "\x85", "\xe9", "\xff", "\x80"])


PREFERRED = [ord(c) for c in "/ab.x:"]


def sample(rx, a, rng, depth=0):
    """A random string of the language of term a (for query generation)."""
    n = rx.node[a]
    k = n[0]
    if k in ("0", "e"):
        return ""
    if k == "c":
        pref = [b for b in PREFERRED if b in n[1]]
        if pref and rng.random() < 0.8:
            return chr(rng.choice(pref))
        return chr(rng.choice(sorted(n[1])))
    if k == "l":
        return n[1][n[2]:]
    if k == ".":
        out = []
        while rx.node[a][0] == ".":             # right-nested: iterate, don't recurse
            out.append(sample(rx, rx.node[a][1], rng, depth + 1))
            a = rx.node[a][2]
        return "".join(out) + sample(rx, a, rng, depth + 1)
    if k == "*":
        return "".join(sample(rx, n[1], rng, depth + 1) for _ in range(rng.randint(0, 3)))
    if k == "|":
        return sample(rx, rng.choice(sorted(n[1])), rng, depth + 1)
    return ""


def gen_queries(rules, rx, rng, n):
    by_kind = {"path": [], "host": [], "exec": [], "request": []}
    for r in rules:
        by_kind.setdefault(r["kind"], []).append(r)
    extra = [k for k in by_kind if k not in ("path", "host", "exec")]     # request, mcp, and subjects' partitions
    out = []
    alphabet = "/ab:.x#"
    for _ in range(n):
        kind = rng.choice(["path", "path", "path", "host", "exec"] + [k for k in extra if by_kind[k]] * 3)
        base = sample(rx, rng.choice(by_kind[kind])["lang"], rng) \
            if by_kind[kind] and rng.random() < 0.85 else ""
        choice = rng.random()
        if rng.random() < 0.03:
            base = base + "\\u{" + rng.choice(["62", "2f", "5c", "41"]) + "}"   # the solver's escape text
        if choice < 0.35:
            sval = base
        elif choice < 0.55:
            sval = base + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 4)))
        elif choice < 0.65:
            sval = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 4))) + base
        elif choice < 0.75 and base:
            sval = base[: rng.randint(0, len(base))]
        elif choice < 0.8:
            sval = "/" * (L + rng.randint(1, 3))            # over the length bound
        else:
            sval = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 8)))
        if len(sval) > L + 3:
            sval = sval[: L + rng.randint(-2, 3)]
        if kind == "host" and rng.random() < 0.25:
            # v1.25: the strings a connect is decided on: names with ports
            sval = rng.choice(["a.example.com", "x.a.example.com", "example.com", "a.b.example.com",
                               "x.a.b.example.com", "a.example.org", "1.2.3.4"]) + \
                rng.choice([":443", ":80", ":8080"])
        elif kind == "host" and base and (host_portless(base) or (host_name_form(base) == 1 and ":" not in base)) \
                and rng.random() < 0.4:
            sval = base + ":" + str(rng.choice([80, 443, 8080]))
        if kbase(kind) == "mcp" and rng.random() < 0.3:
            # v1.31: the objects the Warden builds (vdp_mcp_object)
            r0 = rng.choice(by_kind[kind])
            o = mcp_object(r0["c"].split("#")[0], rng.choice(["tools/call", "tools/list", "resources/read", "x"]),
                           rng.choice(["", "get_issue", "delete_repo", "file:///projects/app/a", "a b"]))
            sval = o if o is not None else sval
        if kbase(kind) == "mcp" and any(r.get("args") for r in by_kind[kind]) and rng.random() < 0.6:
            sval = gen_args_object(rx, rules, kind, rng)          # v1.48 step 1: a call with arguments
        if kind == "path" or (kbase(kind) == "path" and rng.random() < 0.8):
            r = rng.random()
            if r < 0.2:
                fval = None                                   # symbolic
            elif r < 0.25:
                fval = rng.choice([0x80000000, 0x01000000, 0x0800000,       # unknown bits
                                   0x3, 0x203, 0x43])                        # access mode 3
            else:
                fval = rng.getrandbits(32) & KNOWN & rng.choice(
                    [0x3, 0x243, 0x7FFFC3, 0x40 | 0x200 | 0x3, 0x400 | 0x3])
        else:
            fval = 0
        out.append((kind, sval, fval))
    return out


FLAG_CLAUSES = ["readonly", "access=ro", "access=wo", "access=rw"] + \
    [sign + name for name in FLAG_BITS for sign in "+-"]

GLOB_PIECES = ["/a", "/b", "/", "*", "**", "?", "[ab]", "[!a]", "[a-c]", "[]a]", ".x",
               "/**/", "\\*", "\\[", "\\/", "\\/**/", "x", ":", "\xe9", "[^b]"]
GLOB_TAILS = ["/*", "/**", "*", "/**/b", "/?", "[ab]*", "/*/b", "**/", "/[!a]", ".x", "/"]
GLOB_BAD = ["[", "\\", "***", "[/]", "[b-a]", "[!]", "[a-/]", "?" * 33]
AMBIGUOUS = ["allow path glob readonly", "deny path suffix -O_CREAT", "allow path exact",
             "deny path suffix #.pem backups", "deny path glob", "allow path contains \\u{2f}x",
             "allow path " + " ".join(["/x"] + ["readonly"] * 61), "allow path " + " ".join(["/x"] + ["readonly"] * 62),
             "allow host suffix .com", "deny exec contains", "allow host glob",
             "deny path prefix glob", "allow path glob access=rw", "deny path contains +O_EXCL x"]


FUZZ = {"v142": False}       # v1.42: the policy being written requires 1.42 (step_up rules)


def fuzz_line(rng, prior, strings, wide):
    frags = ["/a", "/a/", "/a/b", "/ab", "/b/", "/a/b/c", "x", "x:1", "/", "[::1]", "[a]", "[:]",
             "1.2.3.4", "1.2.3.4:5", "01.2.3.4", "256.1.1.1", "unix", "unix:/a"]
    # v1.24 host names, valid and not
    names = ["api.example.com", "api.example.com:443",
             # v1.25 wildcards, valid and not
             "*.example.com", "*.example.com:443", "*.b.example.com", "*.com", "*.example.com:0",
             "**.example.com", "a.*.example.com", "*.Example.com", "*", "*.example.com.", "a.b", "a-b.c0", "xn--bcher-kva.example",
             "localhost", "x", "a.b:0", "a.b:65535", "Api.example.com", "a.b.", "*.example.com",
             "a..b", "-a.b", "a-.b", "a.123", "1a.2", "a.b:65536", "a.b:080", "a.b:", "unix:80",
             "a_b.c", "a.b:1:2", "\xe9.example", "a" * 63 + ".b", "a" * 64 + ".b",
             ".".join(["a" * 63] * 4)[:253], ".".join(["a" * 63] * 4)[:252] + "aa"]
    if rng.random() < 0.03:
        return rng.choice(AMBIGUOUS)
    matcher = None
    if prior and rng.random() < 0.35:
        # a rule that overlaps an earlier one: same kind, the earlier
        # constant's literal stem, a broader or narrower matcher
        kind, c0 = rng.choice(prior)
        # (at most 64 bytes of it: copying a near-bound constant into several
        # rules adds nothing the dedicated near-bound rules do not, and only
        # slows the oracle's derivative search)
        stem = re.split(r"[*?\[\\]", c0, maxsplit=1)[0][:64] or "/"
        if kind == "host":
            c = stem
        else:
            matcher, c = rng.choice([(None, stem), ("prefix", stem), ("exact", stem),
                                     ("glob", stem + "**"), ("glob", stem + "*"),
                                     ("glob", stem + "/**/b"), ("suffix", stem[-2:] or stem),
                                     ("contains", stem[1:3] or stem)])
    else:
        kind = rng.choice(["path", "path", "path", "host", "host", "exec"])
        c = rng.choice(frags) + rng.choice(["", "", "a", "/", ":2"])
        if kind == "host" and rng.random() < 0.6:
            c = rng.choice(names) + rng.choice(["", "", "", ":443", "a"])
            if rng.random() < 0.6:
                c = rng.choice(["api.example.com", "api.example.com:443", "a.b", "a-b.c0",
                                "xn--bcher-kva.example", "localhost", "*.example.com",
                                "*.example.com:443", "*.b.example.com", "a.b.example.com"])
        if strings and kind != "host" and rng.random() < 0.7:
            matcher = rng.choice(["exact", "prefix", "suffix", "contains", "glob", "glob"])
        elif strings and kind == "host" and rng.random() < 0.03:
            matcher = "suffix"                             # must be refused
        if matcher in ("suffix", "contains"):
            c = rng.choice([".pem", "/.ssh/", "b", "a/", ".x", "/a", "x:1", "ab"] + frags)
        elif matcher == "glob":
            if rng.random() < 0.5:
                # overlap with the prefix rules: a shared stem, then wildcards
                c = rng.choice(frags) + "".join(rng.choice(GLOB_TAILS)
                                                for _ in range(rng.randint(1, 2)))
            else:
                c = "".join(rng.choice(GLOB_PIECES) for _ in range(rng.randint(1, 5)))
            if rng.random() < 0.06:
                c += rng.choice(GLOB_BAD)
        r = rng.random()
        if r < 0.05:
            d = "d" * rng.randint(L - 8, L + 2)
            c = ("/" + d) if matcher not in ("suffix", "contains", "glob") else \
                rng.choice(["/" + d, d + ".pem", "/" + d[:-4] + "*"])   # near / over the bound
        elif r < 0.12:
            c = c + rand_const_bytes(rng)                  # non-ASCII byte in a constant
    verb = rng.choice(["allow", "deny"])
    if FUZZ["v142"] and rng.random() < 0.3:
        verb = "step_up"                                # v1.42
        if rng.random() < 0.35:
            verb = "defer"                              # v1.42 step 5
    clauses = []
    if kind == "path":
        if wide:
            # distinct flag names, random signs: up to 19 relevant bits,
            # enough to reach the procedure's 16-bit enumeration bound
            names = rng.sample(sorted(FLAG_BITS), rng.randint(8, len(FLAG_BITS)))
            clauses += [rng.choice("+-") + n for n in names]
            if rng.random() < 0.5:
                clauses.append(rng.choice(["access=ro", "access=wo", "access=rw"]))
        else:
            for _ in range(rng.choice([0, 0, 1, 1, 2, 3])):
                clauses.append(rng.choice(FLAG_CLAUSES))
    elif rng.random() < 0.05:
        clauses.append("readonly")                     # must be refused on host/exec
    if kind == "host" and rng.random() < (0.9 if c.startswith("*.") else 0.04):
        # v1.25: the acknowledgment a wildcard allow needs (refused elsewhere)
        clauses += rng.choice([["acknowledge=dns-channel"]] * 8 +
                              [["acknowledge=dns"], ["acknowledge="],
                               ["acknowledge=dns-channel", "acknowledge=dns-channel"]])
    if verb == "step_up" and rng.random() < 0.6:
        # v1.42: a step_up rule's options, valid and not
        opts = ["mode=grant", "mode=hold", "approvers=varek-approvers", "approvers=_x$", "timeout=1",
                "timeout=3600", "timeout=300", "scope=thread", "scope=run", "notify=https://h.example/x",
                "notify=http://127.0.0.1:8080/hook", "notify=http://[::1]/x", "notify=http://127.255.0.9"]
        bad = ["mode=x", "timeout=0", "timeout=3601", "timeout=01", "approvers=Ops", "approvers=",
               "scope=all", "notify=http://h.example/x", "notify=https:///x", "mode=hold",
               "notify=http://128.0.0.1/x", "notify=http://127.0.0.256/", "notify=http://127.0.0.1:0/",
               "notify=http://127.0.0.1:65536/", "notify=http://localhost/x", "notify=http://127.0.0.1@h.example/",
               "notify=http://127.0.0/x", "notify=http://[::2]/", "notify=http://127.0.0.1.5/"]
        clauses += rng.sample(opts, rng.randint(1, 3))
        if rng.random() < 0.15:
            clauses.append(rng.choice(bad))
    if verb == "defer":
        # v1.42 step 5: a defer rule's options, valid and not (until= required)
        opts = ["approvers=varek-approvers", "timeout=60", "scope=thread", "scope=run", "escalate"]
        bad = ["until=rel", "until=/a/../b", "until=/a/", "mode=hold", "notify=https://h.example/x", "escalate=1"]
        if rng.random() < 0.9:
            clauses.append(rng.choice(["until=/etc/varek/ok", "until=/run/m/" + "x" * rng.randint(1, 260)]))
        clauses += rng.sample(opts, rng.randint(0, 3))
        if rng.random() < 0.15:
            clauses.append(rng.choice(bad))
    line = " ".join([verb, kind] + ([matcher] if matcher else []) + [c] + clauses)
    if rng.random() < 0.05:
        line += "\r"                                   # CRLF
    if rng.random() < 0.05:
        line += "  # trailing comment"
    return line, kind, c


def fuzz_v131(rng, lines, valid, cred_names):
    """v1.31: MCP access tokens, trusted MCP resources, MCP servers, confined
    sub-agents, rules for each subject (for=) and mcp rules, valid and (when
    the policy may be invalid) each refused form."""
    bad = lambda: not valid and rng.random() < 0.15
    mcp_url = ["https://mcp.example.com/mcp", "https://mcp.example.com", "https://api.example.com/mcp/",
               "http://plain.example.com/mcp", "https://mcp.example.com:443/mcp", "https://api.example.com:8443/m"]
    bad_url = ["https://mcp.example.com/mcp?x=1", "https://mcp.example.com/m#f", "https://1.2.3.4/mcp",
               "https://MCP.example.com/mcp", "https://*.example.com/mcp", "https://u@mcp.example.com/mcp",
               "ftp://mcp.example.com/x", "https://mcp.example.com/a//b", "https://mcp.example.com/a/../b",
               "https://mcp.example.com/%41", "https://mcp.example.com/a*", "https://mcp.example.com:0/x",
               "https://mcp.example.com/a\\b", "https://mcp.example.com/a;b", "https://mcp.example.com/[x]", "mcp.example.com"]
    tok_names, tok_aud = [], {}
    for _ in range(rng.randint(0, 2)):
        n = rng.choice(["mc", "mo", "tok_1"])
        if n in cred_names + tok_names:
            continue
        aud = rng.choice(mcp_url[:3] + mcp_url[4:5])
        tok_aud[n] = mcp_canon(aud, True, "x")[0]
        line = f"credential {n} from file:/etc/varek/creds/{n} audience={aud}" + (" opaque" if rng.random() < 0.3 else "")
        if bad():
            line = rng.choice([f"credential {n} from file:/x audience=" + rng.choice(bad_url + ["http://mcp.example.com/mcp"]),
                               f"credential {n} from file:/x opaque", f"credential {n} from file:/x audience=https://mcp.example.com/mcp opaque x",
                               f"credential {n} from file:/x audience=https://mcp.example.com/mcp Opaque",
                               f"credential {n} from file:/x audiences=https://mcp.example.com/mcp"])
        lines.append(line)
        tok_names.append(n)
    seen_res = set()
    for _ in range(rng.randint(0, 2)):
        t = rng.choice(["trust mcp-resource https://mcp.example.com/mcp", "trust mcp-resource https://api.example.com audience api://x",
                        "trust mcp-resource https://mcp.example.com:8443/a/b audience a|b"])
        if valid and t.split()[2] in seen_res:
            continue
        seen_res.add(t.split()[2])
        if bad():
            t = rng.choice(["trust mcp-resource http://mcp.example.com/mcp", "trust mcp-resource https://mcp.example.com/mcp audience",
                            "trust mcp-resource https://mcp.example.com/mcp aud x", "trust mcp-resource " + rng.choice(bad_url),
                            "trust mcp-resource https://mcp.example.com/" + "x" * 250, "trust mcp-resource"])
        lines.append(t)
    subjects = []
    for _ in range(rng.randint(1, 3)):
        n = rng.choice(["files", "gh", "helper", "s_2"])
        if valid and n in subjects:
            continue
        if rng.random() < 0.6:
            line = f"mcp server {n} exec " + rng.choice(["/opt/mcp/bin/fs", "/opt/mcp/bin/github-mcp-server", "/usr/local/bin/m-1"]) + \
                (" sha256=" + "%064x" % rng.getrandbits(256) if rng.random() < 0.4 else "")
        else:
            line = "allow exec " + rng.choice(["/opt/tools/helper", "prefix /opt/tools/", "glob /opt/*/run"]) + \
                f" subagent={n} confined" + (" for=" + subjects[0] if subjects and rng.random() < 0.2 else "")
        if bad():
            line = rng.choice([f"mcp server {n} exec /usr/bin/node", f"mcp server {n} exec /usr/bin/npx",
                               f"mcp server {n} exec /usr/bin/python3.12", f"mcp server {n} exec /usr/bin/env",
                               f"mcp server {n} exec opt/x", f"mcp server {n} exec /opt/x/", f"mcp server N exec /opt/x",
                               f"mcp server {n} exec /opt/x sha256=ABC", f"mcp server {n} run /opt/x", f"mcp server {n}",
                               f"mcp server {n} exec /opt/x sha256=" + "0" * 63, f"allow path /tmp/ subagent={n} confined",
                               f"deny exec /x subagent={n} confined", f"allow exec /x subagent={n} confined confined",
                               f"allow exec /x confined", f"allow exec /x subagent={n}", f"allow exec /x subagent={n} confined"])
        lines.append(line)
        if n not in subjects:
            subjects.append(n)
    if subjects and rng.random() < 0.3:
        lines.append(f"allow exec /opt/other subagent={subjects[0]}" if not valid else "allow exec /opt/other subagent=plain")
    names = ["get_*", "get_issue", "file:///projects/app/**", "*", "a?c", "[gs]et_x", "\\for=x", "**"]
    meths = ["tools/call", "tools/list", "tools/*", "resources/read", "*", "server/discover", "notifications/x-y.z"]
    for _ in range(rng.randint(1, 6)):
        verb = rng.choice(["allow", "deny"])
        url = rng.choice(mcp_url)
        toks = [verb, "mcp", url, rng.choice(meths)]
        if rng.random() < 0.7:
            toks.append(rng.choice(names))
        if verb == "allow" and rng.random() < 0.25:
            toks.append(rng.choice(["max_body=1m", "max_body=4k"]))
        cu = mcp_canon(url, False, "x")[0]
        usable = [t for t in tok_names if tok_aud.get(t) == cu] + (cred_names if cu.startswith("https://") else [])
        if verb == "allow" and (usable or not valid and tok_names) and rng.random() < 0.35:
            toks.append("credential=" + rng.choice(usable if valid or not tok_names else tok_names + cred_names))
            if rng.random() < 0.3:
                toks.append("header=" + rng.choice(["Authorization:Bearer", "authorization:bearer"] +
                                                   ([] if valid else ["X-Api-Key"])))
        if subjects and rng.random() < 0.5:
            toks.append("for=" + rng.choice(subjects))
        if bad():
            toks = rng.choice([[verb, "mcp", rng.choice(bad_url), "tools/call"], [verb, "mcp", mcp_url[0], "tools#call"],
                               [verb, "mcp", mcp_url[0], "tools call"], [verb, "mcp", mcp_url[0], "m" * 129],
                               [verb, "mcp", mcp_url[0]], ["deny", "mcp", mcp_url[0], "x", "max_body=1k"],
                               ["deny", "mcp", mcp_url[0], "x", "credential=" + (tok_names + ["x"])[0]],
                               ["allow", "mcp", mcp_url[0], "x", "header=Authorization:Bearer"],
                               ["allow", "mcp", mcp_url[0], "x", "for=nobody"], ["allow", "mcp", mcp_url[0], "x", "a\xe9"],
                               ["allow", "mcp", mcp_url[0], "x", "y", "z"], ["allow", "mcp", mcp_url[0], "x", "for=a", "for=a"],
                               ["allow", "mcp", mcp_url[3], "x", "credential=" + (tok_names + cred_names + ["x"])[0]],
                               ["allow", "mcp", mcp_url[1], "x", "credential=" + (tok_names + ["x"])[0], "header=X-K"],
                               ["allow", "mcp", mcp_url[0], "x", "[a"]])
        lines.append(" ".join(toks))
    for _ in range(rng.randint(0, 4)):
        if not subjects:
            break
        sj = rng.choice(subjects)
        line = rng.choice([f"allow path /home/u/proj/ for={sj}", f"deny path glob /home/u/**/.env for={sj}",
                           f"allow path /usr/lib/ readonly for={sj}", f"allow host api.github.com:443 for={sj}",
                           f"allow host mcp.example.com:443 for={sj}", f"allow exec /usr/bin/git for={sj}",
                           f"allow request GET https://api.example.com/v1/** for={sj}",
                           f"allow exec /opt/n2 subagent=nested for={sj}"])
        if bad():
            line = rng.choice([f"allow path /x for=nobody", f"allow path /x for={sj} for={sj}", f"allow path /x for=",
                               f"allow host a.example.com:443 for=" + sj.upper()])
        lines.append(line)


def fuzz_policy(rng, path, v142=False):
    """A random policy. Seven in ten are kept valid (each line is regenerated
    until this file's parser accepts it; the C parser must agree, which the
    check verifies), so most policies reach the reachability and query checks;
    the rest may carry any number of malformed lines, for the parsers.
    v1.42: with v142, a policy after `require warden 1.42`, with step_up
    rules (written in a run of their own, from their own random stream, so
    the policies without them are the ones earlier versions wrote)."""
    FUZZ["v142"] = v142
    valid = rng.random() < 0.7
    lines = []
    if not v142 and rng.random() < 0.3:
        # v1.26.1: an inspecting-mode policy: host rules, request rules over
        # them (allow and deny, exact and wildcard hosts, globs in the path,
        # queries), passthrough hosts, max_body, and (when the policy may be
        # invalid) each refused form
        # v1.28: credentials, named and carried by allow request rules
        v128 = rng.random() < 0.6
        v131 = v128 and rng.random() < 0.7           # v1.31: MCP servers, confined subjects, mcp rules
        v135 = v131 and rng.random() < 0.4           # v1.35 step 4: require plan
        lines.append("require warden 1.35" if v135 else "require warden 1.31" if v131 else
                     "require warden 1.28" if v128 else "require warden 1.26")
        if v135 and rng.random() < 0.6:
            lines.append(rng.choice(["require plan"] * 4 + ([] if valid else
                         ["require plan x", "require plan\nrequire plan", "require plans"])))
        elif v131 and not valid and rng.random() < 0.1:
            lines.append("require plan")                # before 1.35: refused
        lines.append("proxy inspect" if valid or rng.random() < 0.8 else rng.choice(["proxy on", ""]))
        cred_names = []
        if v128 or (not valid and rng.random() < 0.2):
            good_c = ["openai from file:/etc/varek/creds/openai", "gh from vault:secret/data/gh#token",
                      "s_3 from aws-sm:arn:aws:secretsmanager:us-east-1:1:secret:s-Ab",
                      "k from file:/k", "v2 from vault:kv/a.b#F_1-x"]
            bad_c = ["Openai from file:/x", "1x from file:/x", "a from file:x", "a from file:/x/",
                     "a from file:/x//y", "a from file:/x/../y", "a from file:/x/.", "a from file:/",
                     "a from vault:/a#b", "a from vault:a#", "a from vault:a#b#c", "a from vault:#b",
                     "a from vault:a#b!", "a from aws-sm:arn:aws:s3:::x", "a from aws:x", "a from file",
                     "a by file:/x", "a from file:/x extra", "a" * 33 + " from file:/x",
                     "a from file:/x\xe9"]
            for _ in range(rng.randint(1, 4)):
                c = rng.choice(good_c)
                if not valid and rng.random() < 0.2:
                    c = rng.choice(bad_c + [c])            # a bad form, or a name given twice
                if valid and c.split()[0] in cred_names:
                    continue
                lines.append("credential " + c)
                cred_names.append(c.split()[0])
        # v1.28.1: trusted identities, require on-behalf-of, sub-agents on exec rules
        if v128 and rng.random() < 0.6:
            good_t = ["issuer https://idp.example.com/ audience varek-agent",
                      "issuer https://login.example.org audience api://varek jwks https://login.example.org/keys",
                      "issuer https://a.example.net/realms/x audience aud|1 jwks https://a.example.net/certs?x=1",
                      "spiffe example.org bundle /etc/varek/spiffe.pem", "spiffe prod.example_x-1 bundle /b"]
            bad_t = ["issuer http://idp.example.com audience a", "issuer https:// audience a",
                     "issuer https:///x audience a", "issuer https://i.example.com aud a",
                     "issuer https://i.example.com audience", "issuer https://i.example.com audience a jwks",
                     "issuer https://i.example.com audience a jwks http://k", "issuer https://i.example.com audience a keys https://k",
                     "issuer https://" + "x" * 250 + " audience a", "issuer https://i.example.com audience " + "a" * 256,
                     "spiffe Example.org bundle /b", "spiffe -x bundle /b", "spiffe x bundle b", "spiffe x bundle /a/../b",
                     "spiffe x bundle /a//b", "spiffe x pem /b", "spiffe x bundle", "spiffe", "issuer", "domain x"]
            seen_t = set()
            for _ in range(rng.randint(1, 3)):
                t = rng.choice(good_t)
                if not valid and rng.random() < 0.3:
                    t = rng.choice(bad_t + [t])
                key = " ".join(t.split()[:2])      # (a malformed line may be one word)
                if valid and key in seen_t:
                    continue
                seen_t.add(key)
                lines.append("trust " + t)
            if rng.random() < 0.5:
                lines.append(rng.choice(["require on-behalf-of"] * 4 + ([] if valid else
                             ["require on-behalf-of x", "require on-behalf-of\nrequire on-behalf-of"])))
            for _ in range(rng.randint(0, 3)):
                sa = rng.choice(["helper", "tool_runner", "a1", "x" * 32])
                e = rng.choice(["allow exec /usr/bin/python3 subagent=" + sa,
                                "allow exec prefix /opt/tools/ subagent=" + sa,
                                "allow exec glob /opt/*/run subagent=" + sa])
                if not valid and rng.random() < 0.3:
                    e = rng.choice(["deny exec /usr/bin/x subagent=a", "allow path /tmp/ subagent=a",
                                    "allow exec /usr/bin/x subagent=A", "allow exec /usr/bin/x subagent=",
                                    "allow exec /usr/bin/x subagent=a subagent=b", "allow exec /usr/bin/x subagent=" + "y" * 33,
                                    "allow host api.example.com:443 subagent=a", e])
                lines.append(e)
        if rng.random() < 0.3:
            lines.append("proxy ports " + rng.choice(["443", "80 443 8443", "8443"]))
        if rng.random() < 0.3:
            lines.append("proxy passthrough host " + rng.choice(["pinned.example.net", "p.example.com"]))
        for h in ["api.example.com:443", "*.svc.example.com:443 acknowledge=dns-channel", "plain.example.com:80"]:
            if rng.random() < 0.7:
                lines.append("allow host " + h)
        methods = ["GET", "POST", "*", "DELETE", "PUT"]
        hosts = ["api.example.com", "*.svc.example.com", "a.svc.example.com", "plain.example.com",
                 "api.example.com:8443", "p.example.com"]
        paths = ["/v1/models", "/v1/chat/*", "/v1/**", "/", "/v1/files?limit=*", "/v1/admin/**",
                 "/v1/[ab]*", "/x?y", "/v1/", "/a/*/b", "/%20x", "/v1/models?", "/**/b"]
        bad_m = ["get", "G1", "", "GETGETGETGETGETGETGET", "**"]
        bad_u = ["ftp://a.example.com/x", "https://api.example.com", "https://1.2.3.4/x",
                 "https://api.example.com:0/x", "https://api.example.com:080/x",
                 "https://api.example.com/a/../b", "https://api.example.com/a//b", "https://api.example.com/a/./b",
                 "https://api.example.com/%41", "https://api.example.com/%2F", "https://api.example.com/%2",
                 "https://api.example.com/a;b", "https://api.example.com/a\\b", "https://api.example.com/a#b",
                 "https://API.example.com/x", "https://*.com/x", "https://a.*.example.com/x",
                 "https://api.example.com/\xe9", "https://[::1]/x", "https://api.example.com:443:1/x"]
        bad_o = ["max_body=0", "max_body=1g", "max_body=2048m", "max_body=05", "max_body=", "maxbody=5",
                 "max_body=1k max_body=2k"]
        for _ in range(rng.randint(1, 8)):
            verb = rng.choice(["allow", "deny"])
            meth = rng.choice(methods + (bad_m if not valid and rng.random() < 0.1 else []))
            scheme = "http" if rng.random() < 0.2 else "https"
            url = f"{scheme}://{rng.choice(hosts)}{rng.choice(paths)}"
            if not valid and rng.random() < 0.15:
                url = rng.choice(bad_u)
            opts = []
            if verb == "allow" and rng.random() < 0.3:
                opts.append(rng.choice(["max_body=1", "max_body=256k", "max_body=1024m", "max_body=1048576"]))
            if cred_names and (verb == "allow" or not valid) and rng.random() < 0.5:
                # v1.28: credential= and header=, in either order
                # (v1.28 review: '|' is a token character, and a framing name may sit beside it)
                hdrs = ["Authorization:Bearer", "X-Api-Key", "authorization:token", "X_K:Basic", "a:B~c",
                        "te|trailer", "Connection|Upgrade", "keep-alive|proxy-connection", "|te|", "host|"]
                cr = ["credential=" + rng.choice(cred_names), "header=" + rng.choice(hdrs)]
                rng.shuffle(cr)
                opts += cr
            if not valid and rng.random() < 0.1:
                opts.append(rng.choice(["credential=nope", "header=Host", "header=content-length:x",
                                        "header=A:", "header=:B", "header=A:B:C", "header=A B",
                                        "credential=" + (cred_names[0] if cred_names else "x"),
                                        "header=" + "H" * 65, "header=A:" + "s" * 33, "header=Proxy-Authorization"]))
            if not valid and rng.random() < 0.08:
                opts.append(rng.choice(bad_o))
            line = " ".join([verb, "request", meth, url] + opts)
            if valid:
                try:
                    request_glob(meth, url, "line")
                except PolicyError:
                    continue
            lines.append(line)
        if v131 or (not valid and rng.random() < 0.15):
            fuzz_v131(rng, lines, valid, cred_names)
        # a valid policy: drop the request (and v1.31) lines the parser refuses
        # (an unproxied port, a passthrough host, a token for another server, a
        # subject a dropped line declared), so most of these load
        for _ in range(40 if valid else 0):
            try:
                parse_lines([x.encode("latin-1") for x in lines], "p")
                break
            except PolicyError as e:
                m = re.match(r"p:(\d+):", str(e))
                if not m or not any(k in lines[int(m.group(1)) - 1] for k in
                                    (" request ", " mcp ", "for=", "confined", "audience=", "mcp-resource", "mcp server")):
                    break
                del lines[int(m.group(1)) - 1]
        with open(path, "w", encoding="latin-1", newline="") as fh:
            fh.write("\n".join(lines) + "\n")
        return
    if rng.random() < 0.15:
        # v1.25: a host-name policy: wildcards over and beside exact names and
        # addresses, allow and deny, with and without ports, so first-match
        # order between the forms is exercised.
        hosts = ["*.example.com", "*.example.com:443", "*.b.example.com", "*.a.b.example.com:80",
                 "a.example.com", "a.example.com:443", "b.example.com", "x.a.b.example.com",
                 "example.com", "*.example.org", "1.2.3.4", "1.2.3.4:443"]
        bad = ["*.com", "*.example.com:0443", "a.*.example.com", "*.Example.com", "*"]
        # v1.26: the proxy directives, valid and (when the policy may be
        # invalid) misplaced, repeated or malformed
        v126 = rng.random() < 0.4
        lines.append("require warden 1.26" if v126 else "require warden 1.25")
        if v126 or (not valid and rng.random() < 0.2):
            lines.append("proxy on")
            if rng.random() < 0.5:
                lines.append("proxy ports " + " ".join(rng.sample(["80", "443", "8443", "8080", "1", "65535"],
                                                                rng.randint(1, 3))))
            if rng.random() < 0.3:      # v1.26 section 5
                lines.append("proxy upstream " + rng.choice(["http://proxy.corp:3128", "http://10.0.0.5:8080/",
                                                             "http://Proxy.Example.com:65535", "http://127.0.0.1:3128"]))
            if not valid and rng.random() < 0.3:
                lines.append(rng.choice(["proxy upstream https://p:3128", "proxy upstream http://u:p@h:3128",
                                         "proxy upstream http://h", "proxy upstream http://h:0",
                                         "proxy upstream http://h:3128/x", "proxy upstream http://1.2.3:80",
                                         "proxy upstream http://256.1.1.1:80", "proxy upstream http://01.1.1.1:80",
                                         "proxy upstream http://a.123:80", "proxy upstream http://-a.b:80",
                                         "proxy upstream http://[::1]:80", "proxy upstream http://a_b.c:80",
                                         "proxy upstream http://p:3128 http://q:3128"]))
            if not valid and rng.random() < 0.3:
                lines.append(rng.choice(["proxy on", "proxy inspect", "proxy ports 0", "proxy ports 443 443",
                                         "proxy ports 65536", "proxy ports 080", "proxy", "proxy off",
                                         "proxy ports " + " ".join(["1"] + [str(i) for i in range(2, 18)])]))
        elif not valid and rng.random() < 0.1:
            lines.append(rng.choice(["proxy on", "proxy ports 443", "proxy upstream http://p:3128"]))  # before 1.26, or alone
        # v1.25 section 4: budgets on wildcard allow rules (and, when the
        # policy may be invalid, where they do not belong or out of range)
        good_b = ["names=1", "names=64", "names=100000", "rate=1", "rate=10", "rate=10000"]
        bad_b = ["names=0", "names=100001", "rate=10001", "names=05", "names=", "rate=x", "nams=5"]
        for _ in range(rng.randint(1, 8)):
            c = rng.choice(hosts + (bad if not valid and rng.random() < 0.3 else []))
            verb = rng.choice(['allow', 'deny'])
            opts = []
            wild_allow = verb == "allow" and c.startswith("*.")
            if rng.random() < 0.4 and (valid is False or wild_allow):
                opts = rng.sample(good_b, rng.randint(1, 2))
                if not valid and rng.random() < 0.4:
                    opts.append(rng.choice(bad_b + good_b))       # bad, or given twice
            # v1.25: the acknowledgment, where it is required and (when the
            # policy may be invalid) missing, misspelt, twice or misplaced
            if wild_allow and (valid or rng.random() < 0.7):
                ack = ["acknowledge=dns-channel"]
                if not valid and rng.random() < 0.2:
                    ack.append(rng.choice(["acknowledge=dns-channel", "acknowledge=dns"]))
                at = rng.randint(0, len(opts))
                opts = opts[:at] + ack + opts[at:]
            elif not valid and rng.random() < 0.1:
                opts.append("acknowledge=dns-channel")
            tail = (" " + " ".join(opts)) if opts else ""
            lines.append(f"{verb} host {c}{tail}")
        with open(path, "w", encoding="latin-1", newline="") as fh:
            fh.write("\n".join(lines) + "\n")
        return
    if v142:
        # v1.42: step_up rules, max_held and max_pending
        lines.append("require warden 1.42")
        if rng.random() < 0.3:
            lines.append(rng.choice(["max_held 8", "max_pending 16", "max_held 1024"] +
                                    ([] if valid else ["max_held 0", "max_held 1025", "max_pending x",
                                                       "max_held 8\nmax_held 8"])))
        if rng.random() < 0.2:
            # v1.42 step 5: the `on unknown` line, valid and not
            lines.append(rng.choice(["on unknown deny", "on unknown defer escalate",
                                     "on unknown defer escalate timeout=30 scope=thread approvers=ops"] +
                                    ([] if valid else ["on unknown defer", "on unknown allow",
                                                       "on unknown defer escalate until=/m",
                                                       "on unknown deny\non unknown deny"])))
        if rng.random() < 0.2:
            # v1.42 step 5b: the `on outside_plan` line, valid and not
            lines.append(rng.choice(["on outside_plan deny", "on outside_plan defer",
                                     "on outside_plan defer timeout=4 scope=thread approvers=ops"] +
                                    ([] if valid else ["on outside_plan defer escalate", "on outside_plan allow",
                                                       "on outside_plan defer escalate=1",
                                                       "on outside_plan defer until=/m",
                                                       "on outside_plan deny\non outside_plan defer"])))
        if rng.random() < 0.2:
            # v1.42 step 6: approver lines, valid and not
            ka, kb = "04" + "a1" * 96, "04" + "b2" * 96
            lines.append(rng.choice([f"approver key={ka} group=ops", f"approver group=ops key={ka} name=alice",
                                     f"approver key={ka} group=ops\napprover key={kb} group=sec name=bob"] +
                                    ([] if valid else [f"approver key={ka}", f"approver key={ka} group=Ops",
                                                       f"approver key={ka}0 group=ops", f"approver key=05{ka[2:]} group=ops",
                                                       f"approver key={ka} group=ops\napprover key={ka} group=x",
                                                       f"approver key={ka} group=ops name=", f"approver key={ka} group=ops x",
                                                       f"approver key={ka.upper()} group=ops"])))
    elif rng.random() < 0.3:
        lines.append(rng.choice(["require warden 1.14", "require warden 1.13", "require warden 01.14",
                                 "require warden 1.15", "require warden 1.16", "require warden 1.21",
                                 "require warden 1.24", "require warden 1.24", "require warden 1.25",
                                 "require warden 1.27", "require warden 1.28", "require warden 1.29"] +
                                ([] if valid else ["require warden 1.30", "require warden x",
                                                   "require warden +1.14", "require warden 1.+14",
                                                   "require warden 1.1400000"])))
    elif rng.random() < 0.35:
        lines.append(rng.choice(["require warden 1.24", "require warden 1.25"]))   # host names, wildcards
    wide = rng.random() < 0.15          # many distinct flag bits: reach the bound
    strings = rng.random() < 0.65       # use v1.14 matchers in this policy
    prior = []
    late_require = not valid and rng.random() < 0.1
    for _ in range(rng.randint(1, 12)):
        if late_require and rng.random() < 0.3:
            lines.append("require warden 1.24")    # after a host name: refused
        for _try in range(30):
            got = fuzz_line(rng, prior, strings, wide)
            line = got if isinstance(got, str) else got[0]
            if not valid:
                break
            try:
                parse_lines(([b"require warden 1.42"] if FUZZ["v142"] else []) + [line.encode("latin-1")], "line")
                break
            except PolicyError:
                continue
        else:
            continue
        if not isinstance(got, str):
            prior.append((got[1], got[2]))
        lines.append(line)
    with open(path, "w", encoding="latin-1", newline="") as fh:
        fh.write("\n".join(lines) + "\n")


def fuzz_gateway_policy(rng, path):
    """v1.43: a random policy with `mcp gateway` lines (in a run of its own,
    from its own random stream): gateways under `proxy on` and `proxy
    inspect`, their host and mcp rules, credentials on them, and (when the
    policy may be invalid) each refused form, for the three parsers to agree
    on."""
    valid = rng.random() < 0.7
    good = ["https://omcp.example.com/mcp/app1", "https://omcp.example.com/mcp/app2",
            "https://api.example.org:8443/mcp", "https://a.b.example.net/x/y", "https://omcp.example.com:443/z"]
    bad = ["http://omcp.example.com/mcp", "https://10.0.0.1/mcp", "https://omcp.example.com/mcp?x=1",
           "https://omcp.example.com:0/mcp", "https://*.example.com/mcp", "https://omcp.example.com/a/../b",
           "https://omcp.example.com//mcp", "https://omcp.example.com:8443/clash", "https://[::1]/mcp",
           "https://omcp.example.com/m#f", "https://u@omcp.example.com/mcp", "omcp.example.com/mcp", ""]
    L = ["require warden 1.43" if valid or rng.random() < 0.8 else rng.choice(["require warden 1.42",
                                                                              "require warden 1.31"])]
    mode = rng.choice(["proxy on", "proxy on", "proxy inspect"])
    if valid or rng.random() < 0.85:
        L.append(mode)
    gws = rng.sample(good, rng.randint(1, 3))
    if not valid and rng.random() < 0.6:
        gws.append(rng.choice(bad + good[:1]))           # a malformed one, or one given twice
    ports = {80}
    for g in gws:
        m = re.fullmatch(r"https://[^/:]+:([0-9]+)/.*", g)
        ports.add(int(m.group(1)) if m else 443)
    if rng.random() < 0.5 or 8443 in ports:
        pl = sorted(p for p in ports if 0 < p <= 65535)
        if not valid and rng.random() < 0.4 and len(pl) > 1:
            pl.remove(rng.choice(pl))                     # port 80, or a gateway's, not proxied
        L.append("proxy ports " + " ".join(str(p) for p in pl))
    if mode == "proxy inspect" and not valid and rng.random() < 0.3:
        L.append("proxy passthrough host omcp.example.com")
    cred = rng.random() < 0.4
    if cred:
        L.append("credential tok from file:/etc/varek/omcp/tok")
    for g in gws:
        L.append(f"mcp gateway {g}")
    hosts = set()
    for g in gws:
        m = re.fullmatch(r"https://([^/:?#@]+)(?::([0-9]+))?/.*", g)
        if m:
            hosts.add(f"{m.group(1)}:{m.group(2) or 443}")
    for h in sorted(hosts):
        L.append(f"allow host {h}")
    for _ in range(rng.randint(1, 6)):
        u = rng.choice(gws)
        meth = rng.choice(["initialize", "tools/list", "tools/call", "notifications/initialized", "tools/*"])
        name = rng.choice(["", " search-osdk-todo-task", " create-*", " delete-osdk-todo-task", " get-?"]) \
            if meth.startswith("tools/c") else ""
        verb = rng.choice(["allow", "allow", "deny", "step_up"])
        tail = " credential=tok" if cred and verb in ("allow", "step_up") and rng.random() < 0.6 else ""
        if verb == "step_up":                            # v1.43 (D10): a held rule may carry the token too
            tail += rng.choice([" mode=hold timeout=30", " mode=grant", ""])
        if not valid and verb in ("deny", "step_up") and rng.random() < 0.15:
            tail = rng.choice([" credential=tok", " max_body=1k"]) + tail   # deny: refused; max_body on step_up: refused
        L.append(f"{verb} mcp {u} {meth}{name}{tail}")
    if not valid and rng.random() < 0.3:
        L.append("allow mcp https://other.example.com/mcp tools/list")   # no gateway, no inspect: refused under proxy on
    with open(path, "w", encoding="latin-1", newline="") as fh:
        fh.write("\n".join(L) + "\n")


# ------------------------------------------------------------------ check --

# ------------------------------------------------------------ certificates --
# v1.15: every SATISFIED verdict carries a certificate (rule index + witness)
# that the independent checker (tools/vdp_cert_check, checker/vdp_checker.c)
# must accept. The cross-check requires: every certificate the procedure emits
# is accepted and its witness is valid by the definition below (written from
# checker/vdp_checker.h); every forged certificate whose claim is false is
# rejected; and a mutated witness is accepted exactly when it is still valid.

def trace_valid(gtoks, s, spans):
    """Does the span list prove that the glob (token list) matches s?"""
    pos, k = 0, 0
    for tk in gtoks:
        if tk[0] in ("lit", "set"):
            if pos >= len(s):
                return False
            b = ord(s[pos])
            if (tk[0] == "lit" and b != tk[1]) or (tk[0] == "set" and b not in tk[1]):
                return False
            pos += 1
            continue
        if k >= len(spans):
            return False
        a, b = spans[k]
        k += 1
        if a != pos or b < a or b > len(s):
            return False
        seg = s[a:b]
        if tk[0] == "star" and "/" in seg:
            return False
        if tk[0] == "segs" and seg and seg[-1] != "/":
            return False
        pos = b
    return k == len(spans) and pos == len(s)


def find_spans(gtoks, s, relax=None):
    """Some valid span list for s, or None (small patterns only). relax drops
    one rule of the definition ("star": '/' allowed in a * span; "segs": a
    /**/ span need not end in '/'), to build witnesses that are wrong in
    exactly that way."""
    if len(gtoks) > 200 or len(s) > 400:
        return None
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 5000))
    memo = {}

    def go(ti, pos):
        key = (ti, pos)
        if key in memo:
            return memo[key]
        res = None
        if ti == len(gtoks):
            res = [] if pos == len(s) else None
        else:
            tk = gtoks[ti]
            if tk[0] in ("lit", "set"):
                if pos < len(s):
                    b = ord(s[pos])
                    if (tk[0] == "lit" and b == tk[1]) or (tk[0] == "set" and b in tk[1]):
                        res = go(ti + 1, pos + 1)
            else:
                for e in range(pos, len(s) + 1):
                    seg = s[pos:e]
                    if tk[0] == "star" and "/" in seg and relax != "star":
                        break
                    if tk[0] == "segs" and seg and seg[-1] != "/" and relax != "segs":
                        continue
                    rest = go(ti + 1, e)
                    if rest is not None:
                        res = [(pos, e)] + rest
                        break
        memo[key] = res
        return res
    return go(0, 0)


def wit_str(spans):
    return "g:" + ",".join(f"{a}-{b}" for a, b in spans)


def parse_wit(w):
    if w.startswith("g:"):
        return [tuple(int(x) for x in p.split("-")) for p in w[2:].split(",") if p]
    return None


def cert_checks(checker, policy, rules, rx, qs, res, wants, rng, stats, fails):
    lines, expect, labels = [], [], []

    def add(kind, sval, fval, r, w, want, label):
        fl = "-" if fval is None else hex(fval)
        hx = sval.encode("latin-1").hex() or "="
        b, sj = kline(kind)
        lines.append(f"{b} {fl} {hx} {r} {w}{sj}")
        expect.append(want)
        labels.append(label)

    for (kind, sval, fval), r, want in zip(qs, res, wants):
        allow_idx = [i for i, x in enumerate(rules) if x["kind"] == kind and x["verb"] == "allow"]
        sym = kbase(kind) == "path" and fval is None
        if r.get("verdict") != want:
            continue       # the procedure's conservative UNKNOWN (enumeration bound)
        if r["verdict"] == "SATISFIED":
            w = r.get("w", "!")
            ri = r["rule"]
            if w == "!":
                fails.append(f"{policy}: {kind} {sval[:40]!r}: SATISFIED without a witness")
                continue
            if w.startswith("g:") and not trace_valid(rules[ri]["gtoks"], wit_target(rules[ri], sval), parse_wit(w)):
                fails.append(f"{policy}: {kind} {sval[:40]!r}: the procedure's glob witness {w} is invalid")
            # v1.54 (D9): the checker refuses an object with @now where no
            # rule for its tool has a time matcher, or without it where one
            # does (the procedure decides it all the same)
            if kbase(kind) == "mcp" and mcp_base_len(sval) < len(sval) and \
                    ("&@now=" in sval or sval[mcp_base_len(sval):].startswith("#@now=")) != \
                    mcp_needs_now(rx, rules, kind, sval[:mcp_base_len(sval)]):
                add(kind, sval, fval, ri, w, "reject", "@now where the checker refuses it")
                stats["v154_now_refused"] = stats.get("v154_now_refused", 0) + 1
                continue
            add(kind, sval, fval, ri, w, "ok", "procedure certificate")
            stats["certs_emitted"] += 1
            # a mutated witness is accepted exactly when it is still valid
            spans = parse_wit(w)
            if spans:
                m = [list(x) for x in spans]
                k = rng.randrange(len(m))
                m[k][rng.randrange(2)] += rng.choice([-1, 1, 2])
                m = [tuple(x) for x in m]
                if all(0 <= a and 0 <= b for a, b in m):
                    add(kind, sval, fval, ri, wit_str(m),
                        "ok" if trace_valid(rules[ri]["gtoks"], wit_target(rules[ri], sval), m) else "reject",
                        "mutated witness")
                    stats["certs_mutated"] += 1
        # forged claims: another allow rule, or any rule when not SATISFIED
        if sym:
            truth_first = None
        else:
            truth_first = r["rule"] if r["verdict"] == "SATISFIED" else None
        # (-1 claims "every flags value is decided by some allow rule": a
        # forgery only when the verdict is not SATISFIED)
        for fr in rng.sample(allow_idx, min(3, len(allow_idx))) + \
                ([-1] if sym and r["verdict"] != "SATISFIED" else []):
            if fr == truth_first:
                continue
            if sym and r["verdict"] == "SATISFIED" and fr == r["rule"]:
                continue
            rr = rules[fr] if fr >= 0 else None
            w = "-"
            if rr and rr["op"] == "contains":
                k = sval.find(rr["c"])
                w = f"c:{k if k >= 0 else 0}"
            elif rr and rr["op"] == "glob":
                sp = find_spans(rr["gtoks"], wit_target(rr, sval))
                w = wit_str(sp) if sp is not None else wit_str([(0, 0)] * sum(
                    1 for t in rr["gtoks"] if t[0] in ("star", "dstar", "segs")))
            add(kind, sval, fval, fr, w, "reject", "forged claim")
            stats["certs_forged"] += 1
    # Strings that a glob matches only if one rule of the definition is
    # relaxed (a '/' inside '*', a /**/ unit not ending in '/'): claims on them
    # with the relaxed witness must be refused.
    for fr, rr in enumerate(rules):
        if rr["op"] != "glob" or rr["verb"] != "allow":
            continue
        for _ in range(3):
            out = []
            for tk in rr["gtoks"]:
                if tk[0] == "lit":
                    out.append(chr(tk[1]))
                elif tk[0] == "set":
                    out.append(chr(rng.choice(sorted(tk[1]))))
                elif tk[0] == "star":
                    out.append(rng.choice(["", "a", "a/b", "/"]))
                elif tk[0] == "dstar":
                    out.append(rng.choice(["", "a", "a/"]))
                else:
                    out.append(rng.choice(["", "x", "a/x"]))
            sval = "".join(out)
            if len(sval) > L or rule_matches(rx, rr, sval):
                continue
            for relax in ("star", "segs"):
                sp = find_spans(rr["gtoks"], wit_target(rr, sval), relax)
                if sp is not None:
                    fv = 0 if rr["base"] != "path" else flags_of(rr)
                    add(rr["kind"], sval, fv, fr, wit_str(sp), "reject", f"witness wrong ({relax})")
                    stats["certs_forged"] += 1
    # Deny claims, kind confusion, and witnesses wrong in one specific way.
    for (kind, sval, fval), r, want in zip(qs, res, wants):
        if len(sval) > L:
            continue
        for fr, rr in enumerate(rules):
            if rr["kind"] == kind and rr["verb"] == "deny" and rng.random() < 0.3:
                add(kind, sval, fval, fr, "-", "reject", "deny-rule claim")
                stats["certs_forged"] += 1
            elif rr["kind"] != kind and rr["verb"] == "allow" and rng.random() < 0.2:
                add(kind, sval, fval, fr, "-", "reject", "claim with a rule of another kind")
                stats["certs_forged"] += 1
            elif rr["kind"] == kind and rr["op"] == "glob" and not rule_matches(rx, rr, sval):
                for relax in ("star", "segs"):
                    sp = find_spans(rr["gtoks"], wit_target(rr, sval), relax)
                    if sp is not None:
                        add(kind, sval, fval, fr, wit_str(sp), "reject", f"witness wrong ({relax})")
                        stats["certs_forged"] += 1
    # The checker's own matchers against the oracle's languages, rule by rule
    # and string by string (both directions: a missed match would let a forged
    # claim past an earlier deny rule; an extra one would refuse a true one).
    # Besides the queries: strings drawn from every rule's language, and some
    # padded to exactly the 4095-byte bound.
    probes = []
    for rr in rules:
        for _ in range(4):
            probes.append(sample(rx, rr["lang"], rng))
    for x in list(probes[:6]):
        if 0 < len(x) < L:
            probes.append((x + "/" + "a" * L)[:L])
            probes.append(("/" + "a" * L)[: L - len(x)] + x)
    strs = [sval for _, sval, _ in qs if len(sval) <= L + 3] + [x for x in probes if len(x) <= L]
    hp = subprocess.run([checker, policy, "holds"],
                        input="\n".join(x.encode("latin-1").hex() or "=" for x in strs) + "\n",
                        capture_output=True, text=True, timeout=600)
    hl = hp.stdout.splitlines()
    if len(hl) != len(strs):
        fails.append(f"{policy}: checker 'holds' answered {len(hl)} of {len(strs)}")
    else:
        for sval, row in zip(strs, hl):
            for i, rr in enumerate(rules):
                want = rule_matches(rx, rr, sval)
                stats["cert_holds"] += 1
                if (row[i] == "1") != want:
                    fails.append(f"{policy}: checker says rule {i} (line {rr['line']}) "
                                 f"{'holds' if row[i] == '1' else 'does not hold'} on {sval[:60]!r}; "
                                 f"the oracle says {'it does' if want else 'it does not'}")
                    break
        # targeted forgeries: an allow rule that holds, after the first rule
        # that holds (so only the earlier-rule check can refuse the claim)
        extra = [(k, x, rng.choice([0, 0x1, 0x2, 0x241])) for x in probes for k in ("path", "exec")]
        for (kind, sval, fval), r, want in list(zip(qs, res, wants)) + [(e, None, None) for e in extra]:
            if (kbase(kind) == "path" and fval is None) or len(sval) > L:
                continue
            fv = fval if kbase(kind) == "path" else 0
            hold = [i for i, rr in enumerate(rules) if rr["kind"] == kind
                    and flags_hold(rr, fv) and rule_matches(rx, rr, sval)]
            if len(hold) < 2 or (kbase(kind) == "path" and ((fv & ~KNOWN) or (fv & ACC) == ACC)):
                continue
            for fr in hold[1:]:
                rr = rules[fr]
                if rr["verb"] != "allow":
                    continue
                w = "-"
                if rr["op"] == "contains":
                    w = f"c:{sval.find(rr['c'])}"
                elif rr["op"] == "glob":
                    sp = find_spans(rr["gtoks"], wit_target(rr, sval))
                    if sp is None:
                        continue
                    w = wit_str(sp)
                add(kind, sval, fval, fr, w, "reject", "shadowed claim")
                stats["certs_shadowed"] += 1
    if not lines:
        return
    p = subprocess.run([checker, policy, "batch"], input="\n".join(lines) + "\n",
                       capture_output=True, text=True, timeout=600)
    got = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
    if len(got) != len(lines):
        fails.append(f"{policy}: checker answered {len(got)} of {len(lines)} ({p.stderr.strip()[:200]})")
        return
    for ln, want, lab, g in zip(lines, expect, labels, got):
        if g["check"] != want:
            fails.append(f"{policy}: checker {g['check']} ({g.get('why')}) on {lab}, expected {want}: {ln[:160]}")


def check_policy(vdp, policy, rng, nq, stats, verbose, checker=None):
    new_context()
    fails = []
    try:
        rules, rx = parse_policy(policy)
        py_ok = True
    except PolicyError as e:
        rules, rx, py_ok = None, None, False
        py_err = str(e)
    rc, out, err = run_vdp(vdp, policy, "analyze")
    c_ok = rc == 0
    if py_ok != c_ok:
        fails.append(f"{policy}: parse disagreement (python ok={py_ok}, C ok={c_ok}; {err.strip() or ''} {'' if py_ok else py_err})")
        return fails
    if checker:
        # the certificate checker parses the policy independently too
        k = subprocess.run([checker, policy, "digest"], capture_output=True, text=True)
        if (k.returncode == 0) != c_ok:
            fails.append(f"{policy}: parse disagreement (checker ok={k.returncode == 0}, "
                         f"procedure ok={c_ok}; {k.stderr.strip()[:200]})")
            return fails
        if c_ok:
            with open(policy, "rb") as fh:
                if k.stdout.strip() != hashlib.sha256(fh.read()).hexdigest():
                    fails.append(f"{policy}: checker's policy digest differs from SHA-256")
    if not py_ok:
        stats["rejected_policies"] += 1
        return fails
    stats["policies"] += 1
    # v1.27: the three parsers agree on whether launches are decided
    want_l = "on" if parse_policy.launches else "off"
    got_l = [run_vdp(vdp, policy, "launches")[1].strip()]
    if checker:
        got_l.append(subprocess.run([checker, policy, "launches"], capture_output=True, text=True).stdout.strip())
    if any(g != want_l for g in got_l):
        fails.append(f"{policy}: launches disagreement (oracle {want_l}, C {got_l})")
    if want_l == "on":
        stats["launch_policies"] += 1
    # v1.29: and on whether files are opened as the agent
    want_o = "on" if parse_policy.open_as_agent else "off"
    got_o = [run_vdp(vdp, policy, "openas")[1].strip()]
    if checker:
        got_o.append(subprocess.run([checker, policy, "openas"], capture_output=True, text=True).stdout.strip())
    if any(g != want_o for g in got_o):
        fails.append(f"{policy}: openas disagreement (oracle {want_o}, C {got_o})")
    if want_o == "on":
        stats["open_as_agent_policies"] += 1
    # v1.28: the three parsers agree on the credentials and the rules that carry them
    store_names = {1: "file", 2: "vault", 3: "aws-sm"}
    want_c = [f"credential {n} {store_names[st]} {ref}" for n, st, ref in parse_policy.creds]
    want_c += [f"rule {r['line']} {parse_policy.creds[r['cred'] - 1][0]} {r['header'][0]} {r['header'][1] or '-'}"
               for r in rules if r.get("cred")]
    want_c += [f"audience {c[0]} {a} {'opaque' if o else '-'}"                       # v1.31
               for c, (a, o) in zip(parse_policy.creds, parse_policy.cred_aud) if a]
    got_c = [run_vdp(vdp, policy, "credentials")[1].splitlines()]
    if checker:
        got_c.append(subprocess.run([checker, policy, "credentials"], capture_output=True, text=True).stdout.splitlines())
    if any(g != want_c for g in got_c):
        fails.append(f"{policy}: credentials disagreement (oracle {want_c}, C {got_c})")
    if want_c:
        stats["credential_policies"] = stats.get("credential_policies", 0) + 1
    # v1.28.1: and on the trusted identities and the sub-agents
    iss, spf, robo = parse_policy.identity
    want_i = [f"issuer {a} {b} {c or '-'}" for a, b, c in iss] + [f"spiffe {d} {b}" for d, b in spf]
    want_i += [f"subagent {r['line']} {r['subagent']}" for r in rules if r.get("subagent")]
    want_i += ["require on-behalf-of"] if robo else []
    want_i += ["require plan"] if parse_policy.require_plan else []   # v1.35 step 4
    # v1.31: the confined subjects, the rules for each, the MCP resources
    want_i += [f"confined {k + 1} {n} {'mcp' if m else 'subagent'} {ln} {rules[ri].get('sha256') or '-'}"
               for k, (n, ri, m, ln) in enumerate(parse_policy.subjects)]
    want_i += [f"for {r['line']} {r['subj']}" for r in rules if r.get("subj")]
    want_i += [f"mcp-resource {u} {a or '-'}" for u, a, _ in parse_policy.mcpres]
    got_i = [run_vdp(vdp, policy, "identity")[1].splitlines()]
    if checker:
        got_i.append(subprocess.run([checker, policy, "identity"], capture_output=True, text=True).stdout.splitlines())
    if any(g != want_i for g in got_i):
        fails.append(f"{policy}: identity disagreement (oracle {want_i}, C {got_i})")
    if want_i:
        stats["identity_policies"] = stats.get("identity_policies", 0) + 1
    # v1.48 step 1: and on each mcp rule's arguments
    if any(r["base"] == "mcp" for r in rules):
        want_a = args_lines(rules)
        got_a = [run_vdp(vdp, policy, "args")[1].splitlines()]
        if checker:
            got_a.append(subprocess.run([checker, policy, "args"], capture_output=True, text=True, errors="replace").stdout.splitlines())
        if any(g != want_a for g in got_a):
            fails.append(f"{policy}: args disagreement (oracle {want_a}, C {got_a})")
        if want_a:
            stats["args_policies"] = stats.get("args_policies", 0) + 1
    if any(r["op"] in ("suffix", "contains", "glob") for r in rules):
        stats["string_policies"] += 1
    if any(r["base"] == "request" for r in rules):
        stats["request_policies"] += 1      # v1.26.1
    if any(r["base"] == "mcp" for r in rules):
        stats["mcp_policies"] = stats.get("mcp_policies", 0) + 1         # v1.31
    if parse_policy.subjects:
        stats["subject_policies"] = stats.get("subject_policies", 0) + 1

    # Reachability of every rule, and the witness of every REACHABLE answer.
    reach = [json.loads(l) for l in out.splitlines() if l.strip()]
    if len(reach) != len(rules):
        fails.append(f"{policy}: rule count mismatch ({len(reach)} vs {len(rules)})")
        return fails
    # The automaton search on every path/exec rule too (the trie method decides
    # those rules in normal use): both methods must match the oracle.
    rc2, out2, _ = run_vdp(vdp, policy, "analyze", "automaton")
    forced = [json.loads(l) for l in out2.splitlines() if l.strip()]
    for i, rr in enumerate(reach):
        want = None
        stats["reach"] += 1
        for label, res in (("", rr), (" [automaton]", forced[i] if i < len(forced) else {})):
            if label and rules[i]["base"] == "host":
                continue
            if label:
                stats["reach_forced_checked"] += 1
                if res == rr:
                    continue            # same answer and witness as above: checked
            got = res.get("reach")
            if got == "UNKNOWN":
                # Only a documented budget may give UNKNOWN; the answer is
                # then conservative whatever the oracle would say.
                why = res.get("why")
                # v1.52: "arguments" (v1.48's, a rule whose arguments constrain
                # not analysed) is no longer a reason; it fails below
                if why in ("argument_budget", "argument_alphabet", "object_length") and constrains(rules[i]):
                    stats[f"v152_unknown_{why}"] = stats.get(f"v152_unknown_{why}", 0) + 1     # v1.52 D5
                    continue
                if why in ("compares_time", "compares_arguments", "earlier_compares"):
                    # v1.54 (D7): not decided because rule i compares, or an
                    # earlier rule of its kind does; the question without
                    # them must then have an answer other than DEAD
                    ops = {a["op"] for a in (rules[i].get("args") or {"a": []})["a"]}
                    exp = "compares_time" if "time" in ops else "compares_arguments" if "cmp" in ops else \
                        "earlier_compares"
                    if why != exp or (why == "earlier_compares" and
                                      not any(compares(r_) for r_ in rules[:i] if r_["kind"] == rules[i]["kind"])):
                        fails.append(f"{policy}: rule {i} (line {rules[i]['line']}){label} UNKNOWN ({why}), "
                                     f"where the oracle reads {exp}")
                        continue
                    try:
                        want = oracle_reach(rx, rules, i, stats) if want is None else want
                    except RuntimeError:
                        stats["v152_solver_inconclusive"] = stats.get("v152_solver_inconclusive", 0) + 1
                        continue
                    if want == "DEAD":
                        fails.append(f"{policy}: rule {i} (line {rules[i]['line']}){label} UNKNOWN ({why}), but "
                                     f"DEAD without its comparisons and the earlier rules that compare")
                    else:
                        stats[f"v154_unknown_{why}"] = stats.get(f"v154_unknown_{why}", 0) + 1
                    continue
                if why not in ("enumeration_bound", "state_budget", "witness_alphabet", "mcp_object"):
                    fails.append(f"{policy}: rule {i} (line {rules[i]['line']}){label} UNKNOWN "
                                 f"without a budget reason ({why!r})")
                else:
                    stats["reach_unknown"] += 1
                    stats[f"reach_unknown_{why}"] = stats.get(f"reach_unknown_{why}", 0) + 1
                continue
            if want is None:
                try:
                    want = oracle_reach(rx, rules, i, stats)
                except RuntimeError as e:
                    if constrains(rules[i]) and "unknown" in str(e):
                        stats["v152_solver_inconclusive"] = stats.get("v152_solver_inconclusive", 0) + 1
                        break                   # counted, not a pass (D7)
                    fails.append(f"{policy}: rule {i} (line {rules[i]['line']}): {e}")
                    break
            if got != want:
                fails.append(f"{policy}: rule {i} (line {rules[i]['line']}) reach{label} C={got} oracle={want}")
                continue
            if got == "DEAD":
                # v1.53 (D9): the covering lines, by the reference solver
                try:
                    dw = [rules[j]["line"] for j in oracle_decided_by(rx, rules, i, stats)]
                except RuntimeError as e:
                    stats["v153_decided_by_inconclusive"] = stats.get("v153_decided_by_inconclusive", 0) + 1
                    dw = None
                dg = res.get("decided_by")
                if dg is None:
                    fails.append(f"{policy}: rule {i} (line {rules[i]['line']}){label} DEAD without decided_by")
                elif dw is not None:
                    full = res.get("decided_by_complete")
                    if (dg != dw) if full else not set(dg) <= set(dw):
                        fails.append(f"{policy}: rule {i} (line {rules[i]['line']}){label} decided_by "
                                     f"C={dg} (complete={full}) oracle={dw}")
                    else:
                        stats["v153_decided_by"] = stats.get("v153_decided_by", 0) + 1
                        if not full:
                            stats["v153_decided_by_partial"] = stats.get("v153_decided_by_partial", 0) + 1
            if constrains(rules[i]):
                # v1.52 step 2 (D7): the answer is the solver's; a witness
                # falls to its rule, on the object, by the oracle's reading
                stats["v152_" + got.lower()] = stats.get("v152_" + got.lower(), 0) + 1
                if got == "REACHABLE":
                    w = bytes.fromhex(res["witness"]).decode("latin-1")
                    first = oracle_first_mcp(rx, rules, rules[i]["kind"], w, int(res["flags"], 16))
                    if first != i:
                        fails.append(f"{policy}: rule {i} (line {rules[i]['line']}){label} witness "
                                     f"{w!r} does not make it fire first (oracle: {first})")
                    else:
                        stats["v152_witnesses"] = stats.get("v152_witnesses", 0) + 1
                continue
            if got == "REACHABLE":
                w = bytes.fromhex(res["witness"]).decode("latin-1")
                fv = int(res["flags"], 16)
                stats["witnesses"] += 1
                first = oracle_first(rx, rules, rules[i]["kind"], w, fv) if len(w) <= L else "OUT"
                if first != i:
                    fails.append(f"{policy}: rule {i} (line {rules[i]['line']}){label} witness "
                                 f"{w[:40]!r} flags={fv:#x} does not make it fire first (solver: {first})")

    # Ground and symbolic queries.
    qs = gen_queries(rules, rx, rng, nq)
    lines = []
    for kind, sval, fval in qs:
        fl = "-" if fval is None else hex(fval)
        b, sj = kline(kind)
        lines.append(f"{b} {fl} {sval.encode('latin-1').hex() or '='}{sj}")
    rc, out, err = run_vdp(vdp, policy, "batch", stdin="\n".join(lines) + "\n")
    res = [json.loads(l) for l in out.splitlines() if l.strip()]
    if len(res) != len(qs):
        fails.append(f"{policy}: batch answered {len(res)} of {len(qs)}")
        return fails
    wants = []
    for (kind, sval, fval), r in zip(qs, res):
        if kbase(kind) == "path" and fval is None:
            want = oracle_symbolic(rx, rules, sval, kind)
            stats["symbolic"] += 1
        else:
            want = oracle_ground(rx, rules, kind, sval, fval)
            stats["ground"] += 1
        got = r.get("verdict", f"error {r.get('error')}")
        wants.append(want)
        if kbase(kind) == "mcp" and mcp_base_len(sval) < len(sval):          # v1.48 step 1
            stats["v148_calls"] = stats.get("v148_calls", 0) + 1
            if got == want and r.get("rule", -1) >= 0 and rules[r["rule"]].get("args"):
                k = "v148_by_arg_" + want.lower()
                stats[k] = stats.get(k, 0) + 1
            if got == want and any(compares(x) for x in rules if x["kind"] == kind):       # v1.54
                k = "v154_calls_now" if "@now=" in sval else "v154_calls"
                stats[k] = stats.get(k, 0) + 1
                if r.get("rule", -1) >= 0 and compares(rules[r["rule"]]):
                    stats["v154_by_compare"] = stats.get("v154_by_compare", 0) + 1
        if r.get("why") == "enumeration_bound":
            stats["bound_seen"] += 1
        if got == want:
            continue
        if got == "UNKNOWN" and r.get("why") == "enumeration_bound":
            stats["bound_unknown"] += 1
            continue
        shown = sval if len(sval) < 60 else sval[:30] + f"...({len(sval)} bytes)"
        fails.append(f"{policy}: {kind} {shown!r} flags={fval}: C={got} ({r.get('why')}) solver={want}")
    # v1.54 (D6): the grant a step_up rule with arguments proposes for each
    # call it decided, the procedure's against the oracle's
    pq = [(r["rule"], sval) for (kind, sval, fval), r, w in zip(qs, res, wants)
          if kbase(kind) == "mcp" and r.get("verdict") == w and r.get("rule", -1) >= 0
          and rules[r["rule"]]["verb"] == "step_up" and rules[r["rule"]].get("args")]
    if pq:
        out = run_vdp(vdp, policy, "propose", stdin="".join(f"{i} {sv.encode('latin-1').hex()}\n" for i, sv in pq))[1]
        got = out.splitlines()
        for (i, sv), g in zip(pq, got + [None] * (len(pq) - len(got))):
            g = None if g is None or g.startswith("error") else "" if g == "=" else bytes.fromhex(g).decode("latin-1")
            w = oracle_propose(rules[i], sv)
            if g != w:
                fails.append(f"{policy}: rule {i} (line {rules[i]['line']}) proposes for {sv!r}: C {g!r}, oracle {w!r}")
            else:
                k = "v154_proposals_compare" if compares(rules[i]) else "v154_proposals"
                stats[k] = stats.get(k, 0) + 1
    if checker:
        cert_checks(checker, policy, rules, rx, qs, res, wants, rng, stats, fails)
    return fails


def label_base_rule(rng, proxied=False):
    """v1.46 step 1: a valid rule over a few overlapping constants, so the
    labels, not the rules' own grammar, decide most queries."""
    kind = rng.choice(["path", "path", "host", "host", "exec"] + ["request", "mcp"] * proxied)
    verb = rng.choice(["allow", "allow", "deny", "step_up", "defer"])
    opts = {"step_up": ["mode=hold"], "defer": ["until=/etc/varek/ok"]}.get(verb, [])
    if kind == "path":
        m, c = rng.choice([(None, "/a/"), (None, "/a/b"), (None, "/b/"), (None, "/"), ("exact", "/a/b"),
                           ("glob", "/a/**"), ("glob", "/*/b"), ("suffix", ".pem"), ("contains", "/x")])
        fl = rng.choice([[], [], ["readonly"], ["access=rw"], ["+O_CREAT"], ["-O_TRUNC"], ["write"], ["write"],
                         ["write", "readonly"] if rng.random() < 0.3 else ["write"]])     # v1.46 step 5
        line = " ".join([verb, kind] + ([m] if m else []) + [c] + fl + opts)
    elif kind == "host":
        c = rng.choice(["api.example.com:443", "api.example.com", "a.b:80", "1.2.3.4:5", "*.example.com"])
        ack = ["acknowledge=dns-channel"] if c.startswith("*.") and verb == "allow" else []
        line = " ".join([verb, kind, c] + ack + opts)
    elif kind == "request":
        c = rng.choice(["GET https://api.example.com/x", "POST https://api.example.com/**", "* https://api.example.com/**"])
        line = " ".join([verb, kind, c] + opts)
    elif kind == "mcp":
        c = rng.choice(["https://api.example.com/mcp tools/call", "https://api.example.com/mcp ** get_*",
                        "https://api.example.com/mcp tools/list"])
        line = " ".join([verb, kind, c] + opts)
    else:
        c = rng.choice(["/usr/bin/a", "/usr/bin/b"])
        line = " ".join([verb, kind, c] + opts)
    return line, kind, c


def fuzz_label_policy(rng, path):
    """v1.46 step 1: a policy with labels: 1 to 4 labels (sticky or open),
    rules of every verb with label= and holding= among their options, and now
    and then a malformed label line or option (both parsers must refuse it)."""
    nl = rng.randint(1, 4)
    names = [rng.choice(["phi", "pci", "src", "pub", "x_1", "l"]) + str(k) for k in range(nl)]
    lines = [rng.choice(["require warden 1.46"] * 30 + ["require warden 1.45", "require warden 1.55"])]
    proxied = rng.random() < 0.4                    # request and mcp rules, under proxy inspect
    if proxied:
        lines.append("proxy inspect")
    for n in names:
        lines.append(f"label {n}" + (" open" if rng.random() < 0.35 else ""))
    bad = rng.random() < 0.15
    if bad and rng.random() < 0.4:
        lines.insert(rng.randint(1, len(lines)), rng.choice([
            f"label {names[0]}", "label Phi", "label 0a", "label a open x", "label a closed", "label",
            "label " + "a" * 33, "label a-b"]))
    prior = []
    FUZZ["v142"] = rng.random() < 0.4
    for _ in range(rng.randint(3, 12)):
        if rng.random() < 0.93:
            line, kind, c = label_base_rule(rng, proxied)
        else:
            fl = fuzz_line(rng, prior, rng.random() < 0.5, False)
            line, kind, c = fl if isinstance(fl, tuple) else (fl, None, None)
        if kind:
            prior.append((kind, c))
        tail = ""
        if line.endswith("  # trailing comment"):
            line, tail = line[: -len("  # trailing comment")], "  # trailing comment"
        cr = line.endswith("\r")
        line = line.rstrip("\r")
        toks = line.split(" ")
        opts = []
        if rng.random() < 0.5:
            opts.append("holding=" + ",".join(rng.sample(names, rng.randint(1, min(2, nl)))))
        if (toks[0] == "allow" or bad) and rng.random() < (0.6 if kind in ("path", "request", "mcp") else 0.1 if bad else 0):
            opts.append("label=" + ",".join(rng.sample(names, rng.randint(1, min(2, nl)))))
        if bad and rng.random() < 0.3:
            opts.append(rng.choice(["holding=", "label=", "holding=nope", f"holding={names[0]},",
                                    f"holding={names[0]},{names[0]}", "label=" + ",".join(names * 2)[:200],
                                    f"holding={names[0]} holding={names[0]}"]))
        for o in opts:
            at = rng.choice([len(toks)] * 3 + [3] if len(toks) > 3 else [len(toks)])
            toks.insert(at, o)
        lines.append(" ".join(toks) + ("\r" if cr else "") + tail)
    FUZZ["v142"] = False
    if rng.random() < 0.05:
        lines.insert(rng.randint(1, len(lines)), "label late")      # declared after use is fine; use before is not
    with open(path, "w", encoding="latin-1") as fh:
        fh.write("\n".join(lines) + "\n")


# ------------------------------------------------------ v1.48 fuzz stream --

ARG_PTRS = ["/q", "/path", "/limit", "/opts/x", "/opts/y", "/a~1b", "/mode", "/q/0", "/force", "/opts"]
ARG_PTRS_BAD = ["q", "/", "//a", "/-", "/a~2", "/a~", "/" + "a/" * 8 + "a", "/\xe9", "/" + "p" * 256, "/a/"]
ARG_LITS = ['"x"', '"/etc"', '"a\\"b"', '"\\u0041"', '"a\\/b"', '"sp\\u0020ce"', "1", "1.0", "-0", "1e2", "0.5",
            "1.25e-3", "true", "false", "null", "-7", "9007199254740991", '"' + "a" * 126 + '"', '"\\\\"']
ARG_LITS_BAD = ['"\\u00e9"', '"\\n"', "01", "1.", "NaN", '"x', "tru", "1e999", "9007199254740993", "9007199254740992", '"' + "a" * 127 + '"',
                '"\xe9"', "+1", ".5", '"\\x"', "''"]
ARG_IN_LITS = ['"x"', '"/etc"', "1", "0.5", "true", "null", '"a\\"b"', "-7", '"abc"', "50"]    # canonically distinct
ARG_GLOBS = ['"*.md"', '"/etc/**"', '"a?c"', '"[ab]*"', '"**"', '"/srv/*/x"']
ARG_GLOBS_BAD = ['""', '"["', '"***"', '"a\\\\"', "*.md"]
ARG_NAMES = ["search", "rm", "get_*", "**", "*", "only"]
ARG_VALUES = ['"x"', '"/etc"', '"/etc/passwd"', '"a\\"b"', '"A"', '"a/b"', '"sp ce"', '"a.md"', '"b/c.md"', '"/srv/a/x"',
              '"abc"', '"\\n"', '"\\u0001"', '"\u00e9"', "1", "0", "-7", "100", "0.5", "1.5", "true", "false", "null",
              '""', '"\\\\"', "9007199254740992", "50", "51", '"' + "a" * 126 + '"']
ARG_VALUES_BAD = ["1.0", "01", "-0", '"\\u0041"', '"\\/"', "TRUE", '"\xc3"', '"\\u000a"', "1E2", '"a', "+1"]


def fuzz_arg_opt(rng, bad):
    if rng.random() < 0.1:
        return rng.choice(["only", "record-args=hash"] + (["record-args=all", "only only"] if bad else []))
    ptr = rng.choice(ARG_PTRS_BAD if bad and rng.random() < 0.3 else ARG_PTRS)
    lits, globs = ARG_LITS, ARG_GLOBS
    if bad and rng.random() < 0.3:
        lits, globs = ARG_LITS_BAD, ARG_GLOBS_BAD
    m = rng.choice(["eq", "eq", "in", "range", "prefix", "glob", "absent", "drop", "set", "bind", "cmp", "time"])
    if m == "cmp":                                  # v1.54 (D1)
        q = rng.choice(ARG_PTRS_BAD if bad and rng.random() < 0.2 else ARG_PTRS)
        return f"arg {ptr} {rng.choice(CMP_WORDS)} {q}" if not (bad and rng.random() < 0.1) else f"arg {ptr} lt"
    if m == "time":                                 # v1.54 (D3)
        good = ["now", "now+1h", "now-90s", "now+7d", "now-1d", "now+0s", "now+3650d", "now-5256000m", "now+90m"]
        bnds = good + (["now+3651d", "now+5w", "now+07d", "tomorrow", "now-", "now+1", "now+00s", "Now"] if bad else [])
        tk = rng.choice(TIME_WORDS)
        if tk == "within":
            lo, hi = sorted(rng.sample(good, 2), key=time_bound)
            if bad and rng.random() < 0.4:
                lo, hi = rng.choice([(hi, lo), (rng.choice(bnds), hi), (lo, rng.choice(bnds))])
            return f"arg {ptr} within {lo}..{hi}" if not (bad and rng.random() < 0.1) else f"arg {ptr} within {lo}"
        return f"arg {ptr} {tk} {rng.choice(bnds)}"
    if m == "eq":
        mt = "=" + rng.choice(lits)
    elif m == "in":
        vals = rng.sample(lits if lits is ARG_LITS_BAD else ARG_IN_LITS, rng.randint(1, 4))
        mt = "in [" + ",".join(vals) + "]" if not (bad and rng.random() < 0.2) else \
            rng.choice(["in []", "in [1,]", "in [,1]", "in [1,1]", "in 1", "in [" + ",".join(['"v%d"' % i for i in range(17)]) + "]", "in"])
    elif m == "range":
        mt = "range " + rng.choice(["1..50", "0..0", "-5..5", "-9007199254740991..9007199254740991", "-0..3"] +
                                   (["5..1", "1..", "..2", "01..2", "1.5..2", "a..b", "1...2", "1..9007199254740992"] if bad else []))
    elif m in ("prefix", "glob"):
        mt = m + " " + rng.choice((['"/etc"', '"a"', '"x\\"y"'] + (['"\\u00e9"', "/etc"] if bad else [])) if m == "prefix" else globs)
    elif m == "set":
        mt = "set " + rng.choice(lits)
    else:
        mt = m
    return f"arg {ptr} {mt}"


def fuzz_args_policy(rng, path):
    """v1.48 step 1: a random policy of mcp rules with arguments, valid and
    (when bad) malformed: a pointer, a literal, a matcher, drop or set on a
    rule other than allow, arguments on another method or before 1.48"""
    bad = rng.random() < 0.35
    lines = [rng.choice(["require warden 1.48"] * 4 + ["require warden 1.53"] * 4 +   # v1.53: bind
                        ["require warden 1.54"] * 6 +                                # v1.54: compare, time
                        ["require warden 1.47"] * bad + ["require warden 1.55"] * bad),
             "proxy inspect", "proxy ports 80 443 8443", "allow host t.example:443", "allow host u.example:8443"]
    urls = ["https://t.example/mcp", "https://u.example:8443/m"]
    for _ in range(rng.randint(1, 8)):
        verb = rng.choice(["allow", "allow", "allow", "deny", "deny", "step_up", "defer"])
        meth = "tools/call" if not (bad and rng.random() < 0.15) else rng.choice(["tools/list", "tools/*", "**"])
        toks = [verb, "mcp", rng.choice(urls), meth]
        if rng.random() < 0.8:
            toks.append(rng.choice(ARG_NAMES))
        opts = []
        if rng.random() < 0.85:
            for p in rng.sample(ARG_PTRS, rng.randint(1, 4)):
                o = fuzz_arg_opt(rng, bad)
                if o.startswith("arg ") and o.count(" ") >= 2 and (not bad or rng.random() < 0.7):
                    o = "arg " + p + " " + o.split(" ", 2)[2]          # mostly distinct pointers
                opts.append(o)
        if rng.random() < 0.25:
            opts.append("only")
        if rng.random() < 0.15:
            opts.append("record-args=hash")
        if bad and rng.random() < 0.2:
            opts.append(rng.choice(["arg", "arg /q", "arg /q =1 arg /q =2", "arg " + " ".join("/p%d =1 arg" % i for i in range(9)) + " /z =1"]))
        if not bad:
            # drop and set on allow rules only; bind on step_up and defer, from 1.53 (v1.53)
            opts = [o for o in opts if verb == "allow" or not (o.endswith(" drop") or " set " in o)]
            opts = [o for o in opts if not o.endswith(" bind") or
                    (verb in ("step_up", "defer") and lines[0] in ("require warden 1.53", "require warden 1.54"))]
            # v1.54: comparisons and time matchers from 1.54, never on the
            # pointer itself, with no drop or set where they read
            new = lambda o: o.startswith("arg ") and len(o.split(" ")) >= 4 and o.split(" ")[2] in CMP_WORDS + TIME_WORDS
            opts = [o for o in opts if not new(o) or (lines[0] == "require warden 1.54" and
                                                      o.split(" ")[1] != o.split(" ")[3])]
            reads = [q for o in opts if new(o) for q in ([o.split(" ")[1]] + ([o.split(" ")[3]] if o.split(" ")[2]
                                                                               in CMP_WORDS else []))]
            opts = [o for o in opts if not (o.endswith(" drop") or " set " in o) or
                    not any(ptr_overlap(o.split(" ")[1], q) for q in reads)]
            if verb in ("step_up", "defer") and lines[0] in ("require warden 1.53", "require warden 1.54") and \
                    rng.random() < 0.5:
                used = {o.split(" ")[1] for o in opts if o.startswith("arg ")}
                free = [p for p in ARG_PTRS if p not in used]
                if free and len(used) < ARG_MAX:
                    opts.append("arg " + rng.choice(free) + " bind")
        if verb == "step_up":
            opts.append("mode=hold")
        elif verb == "defer":
            opts.append("until=/etc/varek/ok")
        toks += opts
        lines.append(" ".join(toks))
    if rng.random() < 0.5:
        lines.append("allow mcp " + rng.choice(urls) + " tools/call")
    with open(path, "w", encoding="latin-1") as fh:
        fh.write("\n".join(lines) + "\n")


V155_TENANTS = ["0b6c2f1e-4a1d-4c5e-9f00-1234567890ab", "ffffffff-ffff-ffff-ffff-ffffffffffff",
                "0B6C2F1E-4A1D-4C5E-9F00-1234567890AB", "0b6c2f1e4a1d4c5e9f001234567890ab",
                "0b6c2f1e-4a1d-4c5e-9f00-1234567890a", "0b6c2f1e-4a1d-4c5e-9f00-1234567890abc",
                "0b6c2f1e-4a1d-4c5e-9f00_1234567890ab", "g0000000-0000-0000-0000-000000000000",
                "{0b6c2f1e-4a1d-4c5e-9f00-1234567890ab}", ""]
V155_URLS = ["https://platform.hooks.invalid/", "https://application.hooks.invalid/",
             "https://client.hooks.invalid/", "https://mcp.example.com/", "https://mcp.example.com:8443/v1",
             "https://evil.example.unverified.hooks.invalid/"]


HOOK_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def copilot_hook_parse(toks, path, lineno):
    """v1.56 step 1 (docs/security/v1.56-copilot-studio.md, D2, D4, D11):
    `hook copilot tenant=UUID app=UUID audience=AUD [environments=L]
    [agents=L]`, written here from the doc: the UUIDs lowercase 8-4-4-4-12
    hex; AUD such a UUID or https://HOST[/PATH] (HOST two or more lowercase
    labels of a-z 0-9 -, each 1 to 63, 253 bytes at most, no port; PATH of
    A-Z a-z 0-9 . _ ~ / -; 255 bytes in all); a list 1 to 32 distinct IDs of
    1 to 128 of A-Z a-z 0-9 . _ -, comma-separated. Its tuple: (tenant, line,
    app, audience, environments, agents), the lists as written or "" """
    rest = toks[5:]
    envs = agents = None
    if rest and rest[0].startswith("environments="):
        envs = rest.pop(0)[13:]
    if rest and rest[0].startswith("agents="):
        agents = rest.pop(0)[7:]

    def ids(l):
        parts = l.split(",")
        return 1 <= len(parts) <= 32 and len(set(parts)) == len(parts) and \
            all(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", x) for x in parts)

    def aud(a):
        if re.fullmatch(HOOK_UUID, a):
            return True
        m = re.fullmatch(r"https://([^/]*)(/[A-Za-z0-9._~/-]*)?", a)
        if not m or len(a) > 255:
            return False
        host = m.group(1)
        labels = host.split(".")
        return len(host) <= 253 and len(labels) >= 2 and \
            all(re.fullmatch(r"[a-z0-9-]{1,63}", x) for x in labels)

    ok = len(toks) >= 5 and not rest and toks[2].startswith("tenant=") and toks[3].startswith("app=") and \
        toks[4].startswith("audience=") and re.fullmatch(HOOK_UUID, toks[2][7:]) is not None and \
        re.fullmatch(HOOK_UUID, toks[3][4:]) is not None and aud(toks[4][9:]) and \
        (envs is None or ids(envs)) and (agents is None or ids(agents))
    if not ok:
        raise PolicyError(f"{path}:{lineno}: bad hook copilot")
    return (toks[2][7:], lineno, toks[3][4:], toks[4][9:], envs or "", agents or "")


def chatgpt_hook_parse(toks, path, lineno):
    """v1.57 step 1 (docs/security/v1.57-chatgpt-enterprise.md, D3, D12):
    `hook chatgpt issuer=URL base=URL [clients=L] [user-header=NAME]`,
    written here from the doc: each URL https://HOST[:PORT][/PATH] (HOST as
    an audience's, or the issuer's exactly localhost; PORT 1 to 65535, no
    leading 0; PATH of A-Z a-z 0-9 . _ ~ / -; 255 bytes in all), the base
    not ending in '/'; L 1 to 16 distinct IDs of 1 to 255 of A-Z a-z 0-9 .
    _ - ~ : /, comma-separated; NAME X- (or x-) and 1 to 62 of A-Z a-z 0-9
    -, not X-Forwarded-* nor X-Real-IP, case ignored. Its tuple: ("chatgpt", line, issuer, base, clients, header),
    the optional ones as written or "" """
    rest = toks[4:]
    clients = header = None
    if rest and rest[0].startswith("clients="):
        clients = rest.pop(0)[8:]
    if rest and rest[0].startswith("user-header="):
        header = rest.pop(0)[12:]

    def url(a, base):
        m = re.fullmatch(r"https://([^/:]*)(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~/-]*)?", a)
        if not m or len(a) > 255 or (m.group(2) and int(m.group(2)) > 65535) or (base and a.endswith("/")):
            return False
        host = m.group(1)
        if not base and host == "localhost":
            return True
        labels = host.split(".")
        return len(host) <= 253 and len(labels) >= 2 and \
            all(re.fullmatch(r"[a-z0-9-]{1,63}", x) for x in labels)

    def ids(l):
        parts = l.split(",")
        return 1 <= len(parts) <= 16 and len(set(parts)) == len(parts) and \
            all(re.fullmatch(r"[A-Za-z0-9._~:/-]{1,255}", x) for x in parts)

    def hdr(h):
        return re.fullmatch(r"[Xx]-[A-Za-z0-9-]{1,62}", h) is not None and \
            not h.lower().startswith("x-forwarded-") and h.lower() != "x-real-ip"

    ok = len(toks) >= 4 and not rest and toks[2].startswith("issuer=") and toks[3].startswith("base=") and \
        url(toks[2][7:], False) and url(toks[3][5:], True) and (clients is None or ids(clients)) and \
        (header is None or hdr(header))
    if not ok:
        raise PolicyError(f"{path}:{lineno}: bad hook chatgpt")
    return ("chatgpt", lineno, toks[2][7:], toks[3][5:], clients or "", header or "")


def gemini_hook_parse(toks, path, lineno):
    """v1.58 step 1 (docs/security/v1.58-gemini-enterprise.md, D3, D11):
    `hook gemini issuer=URL base=URL [audience=A] clients=L
    [user-header=NAME]`, written here from the doc: chatgpt's values, but
    the clients are required, and A is 1 to 255 of an ID's characters. Its
    tuple: ("gemini", line, issuer, base, clients, header, audience)"""
    words = list(toks)
    aud = None
    if len(words) > 4 and words[4].startswith("audience="):
        aud = words.pop(4)[len("audience="):]
        if re.fullmatch(r"[A-Za-z0-9._~:/-]{1,255}", aud) is None:
            raise PolicyError(f"{path}:{lineno}: bad hook gemini")
    if len(words) < 5 or not words[4].startswith("clients="):
        raise PolicyError(f"{path}:{lineno}: bad hook gemini")
    h = chatgpt_hook_parse(words, path, lineno)
    return ("gemini",) + h[1:] + (aud or "",)


def chatgpt_route(base, gw):
    """v1.57 step 1 (D12): a gateway's route under the base, written here
    from the doc: base, '/', the host, ':PORT' unless 443, the path"""
    cu, host, port = gw[0], gw[1], gw[2]
    return f"{base}/{host}{'' if port == 443 else ':%d' % port}{cu[cu.index('/', 8):]}"


def copilot_tool_url(t):
    """v1.56 step 1 (D3): a Copilot Studio tool type's address, or None,
    written here from the doc (smt_decide.h's vdp_copilot_tool_url)"""
    if not re.fullmatch(r"[A-Za-z0-9]{1,128}", t):
        return None
    k = t.lower()
    if len(k) > len("tooldefinition") and k.endswith("tooldefinition"):
        k = k[:-len("tooldefinition")]
    return f"https://{k}.copilot.invalid/" if len(k) <= 63 else None


def fuzz_v155_policy(rng, path):
    """v1.55 step 1 (D11): a random policy with `hook` lines, good and bad
    (another vendor, a malformed or uppercase UUID, twice, before require
    warden 1.55), and mcp rules on the hook addresses (D2, D3) and others,
    with and without the proxy"""
    lines = [rng.choice(["require warden 1.55", "require warden 1.55", "require warden 1.55",
                         "require warden 1.54"])]
    if rng.random() < 0.25:
        lines.append("proxy inspect")
    nh = rng.choice([0, 1, 1, 1, 1, 2])
    for _ in range(nh):
        t = rng.choice(V155_TENANTS[:2] * 4 + V155_TENANTS)
        form = rng.random()
        if form < 0.85:
            lines.append(f"hook claude tenant={t}")
        elif form < 0.9:
            lines.append(f"hook openai tenant={t}")
        elif form < 0.95:
            lines.append(f"hook claude {t}")
        else:
            lines.append(f"hook claude tenant={t} extra")
    for _ in range(rng.randint(1, 5)):
        verb = rng.choice(["allow", "allow", "deny"])
        name = rng.choice(["web_search", "*", "create_*", "send_email"])
        lines.append(f"{verb} mcp {rng.choice(V155_URLS)} tools/call {name}")
    if rng.random() < 0.15:
        lines.append("allow path /tmp/**")
    if rng.random() < 0.3 and len(lines) > 2:            # the hook line after the rules it governs
        i = next((k for k, l in enumerate(lines) if l.startswith("hook ")), None)
        if i is not None:
            lines.append(lines.pop(i))
    with open(path, "w", encoding="latin-1") as fh:
        fh.write("\n".join(lines) + "\n")


def check_hook_line(vdp, checker, policy, stats):
    """v1.55 step 1: the oracle, the procedure and the checker accept or
    refuse the policy alike, and print the same `hook` line"""
    try:
        parse_policy(policy)
        py_ok = True
    except PolicyError as e:
        py_ok, py_err = False, str(e)
    rc, out, err = run_vdp(vdp, policy, "hook")
    k = subprocess.run([checker, policy, "hook"], capture_output=True, text=True)
    if py_ok != (rc == 0) or (k.returncode == 0) != (rc == 0):
        return [f"{policy}: parse disagreement (python ok={py_ok}, procedure ok={rc == 0}, checker ok="
                f"{k.returncode == 0}; {err.strip()} {k.stderr.strip()[:200]} {'' if py_ok else py_err})"]
    if not py_ok:
        stats["v155_rejected"] = stats.get("v155_rejected", 0) + 1
        parse_policy.hook = None                      # not this policy's: nothing more to check
        return []
    h = parse_policy.hook
    want = ["none" if not h else f"hook claude {h[0]} {h[1]}" if len(h) == 2 else
            f"hook chatgpt {h[2]} {h[3]} {h[4] or '-'} {h[5] or '-'} {h[1]}" if h[0] == "chatgpt" else
            f"hook gemini {h[2]} {h[3]} {h[6] or '-'} {h[4]} {h[5] or '-'} {h[1]}" if h[0] == "gemini" else
            f"hook agent-gateway {h[2]} {h[1]}" if h[0] == "agent-gateway" else
            f"hook copilot {h[0]} {h[2]} {h[3]} {h[4] or '-'} {h[5] or '-'} {h[1]}"]
    fails = []
    for who, got in (("procedure", out.splitlines()), ("checker", k.stdout.splitlines())):
        if got != want:
            fails.append(f"{policy}: hook disagreement ({who} {got}, oracle {want})")
    stats["v155_policies"] = stats.get("v155_policies", 0) + 1
    stats["v155_hook"] = stats.get("v155_hook", 0) + bool(h)
    stats["v156_copilot"] = stats.get("v156_copilot", 0) + bool(h and len(h) > 2 and
                                                                 h[0] not in ("chatgpt", "gemini", "agent-gateway"))
    stats["v160_agw"] = stats.get("v160_agw", 0) + bool(h and h[0] == "agent-gateway")
    stats["v157_chatgpt"] = stats.get("v157_chatgpt", 0) + bool(h and h[0] == "chatgpt")
    stats["v158_gemini"] = stats.get("v158_gemini", 0) + bool(h and h[0] == "gemini")
    if h and h[0] in ("chatgpt", "gemini") and not fails:      # v1.57 step 1 (D12): and the routes alike
        rc, out, err = run_vdp(vdp, policy, f"{h[0]}-routes")
        want = [f"{chatgpt_route(h[3], g)}\t{g[0]}" for g in parse_policy.gateways]
        if rc != 0 or out.splitlines() != want:
            fails.append(f"{policy}: {h[0]}-routes disagreement (procedure {out.splitlines()} {err.strip()[:200]}, "
                         f"oracle {want})")
        rk = "v157_routes" if h[0] == "chatgpt" else "v158_routes"
        stats[rk] = stats.get(rk, 0) + len(want)
    return fails


V156_TENANT = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
V156_UUIDS = [V156_TENANT, "11111111-2222-3333-4444-555555555555", "0B6C2F1E-4A1D-4C5E-9F00-1234567890AB",
              "0b6c2f1e4a1d4c5e9f001234567890ab", "{0b6c2f1e-4a1d-4c5e-9f00-1234567890ab}", ""]
V156_AUDS = ["https://security.contoso.com", "https://security.contoso.com/", "https://varek.example.org/copilot/v1",
             "https://a-b.c-d.example", "11111111-2222-3333-4444-555555555555", "api://11111111-2222-3333-4444-555555555555",
             "https://Security.contoso.com", "https://security.contoso.com:443", "https://localhost",
             "https://security..contoso.com", "https://.contoso.com", "https://contoso.com.", "http://contoso.com",
             "https://contoso.com/a?b", "https://contoso.com/%20", "https://" + "a" * 64 + ".com",
             "https://" + "a" * 63 + ".com/" + "p" * 300, "https://" + ".".join(["a" * 60] * 5), "https://",
             "https://x.y/" + "z" * 520, "https://x.y/" + "z" * 243, "https://x.y/" + "z" * 244, ""]
V156_IDS = ["Default-0b6c2f1e-4a1d-4c5e-9f00-1234567890ab", "abc", "env.1_x", "a", "A" * 128, "A" * 129, "a b",
            "a,a", "a,,b", ",a", "a,", "", "a/b", "é"]
V156_URLS = ["https://prebuilt.copilot.invalid/", "https://connector.copilot.invalid/", "https://flow.copilot.invalid/",
             "https://a.b.copilot.invalid/", "https://prebuilt.copilot.invalid:8443/", "https://prebuilt.copilot.invalid/v1",
             "https://platform.hooks.invalid/", "https://mcp.example.com/"]
V156_TYPES = ["PrebuiltToolDefinition", "ConnectorToolDefinition", "FlowToolDefinition", "McpToolDefinition",
              "ToolDefinition", "tooldefinition", "TOOLDEFINITION", "x", "Prebuilt", "PrebuiltToolDefinitionX",
              "Prebuilt-ToolDefinition", "Prebuilt ToolDefinition", "PrebuiltToolDefinition ", "", "a" * 63,
              "a" * 64, "a" * 63 + "ToolDefinition", "a" * 64 + "ToolDefinition", "a" * 128, "a" * 129,
              "Ünïcode", "tab\there", "0", "123ToolDefinition"]


def fuzz_v156_policy(rng, path):
    """v1.56 step 1 (D11): a random policy with a `hook copilot` line, good
    and bad (each value malformed in turn, out of order, twice, a claude
    line as well, before require warden 1.56), and mcp rules on the copilot
    addresses (D3) and others"""
    lines = [rng.choice(["require warden 1.56"] * 4 + ["require warden 1.55"])]
    for _ in range(rng.choice([0, 1, 1, 1, 1, 1, 2])):
        if rng.random() < 0.1:
            lines.append(f"hook claude tenant={V156_TENANT}")
            continue
        good = rng.random() < 0.6
        pick = (lambda xs, n: xs[rng.randrange(n)] if good else rng.choice(xs))
        words = [f"tenant={pick(V156_UUIDS, 2)}", f"app={pick(V156_UUIDS, 2)}", f"audience={pick(V156_AUDS, 5)}"]
        if rng.random() < 0.5:
            words.append("environments=" + ",".join(rng.sample(V156_IDS[:5] if good else V156_IDS,
                                                               rng.randint(1, 3))))
        if rng.random() < 0.4:
            words.append("agents=" + ",".join(rng.sample(V156_IDS[:5] if good else V156_IDS, rng.randint(1, 3))))
        if rng.random() < 0.05:
            words.append(f"agents={','.join(['a%d' % i for i in range(rng.choice([32, 33]))])}")
        if rng.random() < 0.08:
            rng.shuffle(words)
        if rng.random() < 0.04:
            words.pop(rng.randrange(len(words)))
        if rng.random() < 0.03:
            words.append("extra")
        lines.append("hook copilot " + " ".join(words))
    for _ in range(rng.randint(1, 5)):
        verb = rng.choice(["allow", "allow", "deny"])
        name = rng.choice(["tool-123", "*", "send_*", "cr123_flow"])
        lines.append(f"{verb} mcp {rng.choice(V156_URLS)} tools/call {name}")
    if rng.random() < 0.3 and len(lines) > 2:
        i = next((k for k, l in enumerate(lines) if l.startswith("hook ")), None)
        if i is not None:
            lines.append(lines.pop(i))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


V157_ISSUERS = ["https://login.example.com", "https://login.example.com/", "https://idp.example.org:8443/realms/a",
                "https://dev-abc123.us.auth0.com/", "https://Login.example.com", "http://login.example.com",
                "https://localhost", "https://login.example.com:0", "https://login.example.com:65536",
                "https://login.example.com:080", "https://login.example.com:", "https://login.example.com/a?b",
                "https://login..example.com", "https://x.y/" + "z" * 243, "https://x.y/" + "z" * 244, "https://", "",
                "https://localhost:8443/realms/varek", "https://localhost/", "https://localhost.", "https://LOCALHOST",
                "https://localhostx", "https://xlocalhost", "https://local-host"]
V157_BASES = ["https://varek.example.com", "https://varek.example.com/mcp", "https://varek.example.com:8443/c/v1",
              "https://varek.example.com/", "https://varek.example.com/mcp/", "https://VAREK.example.com",
              "https://varek.example.com:443", "https://varek", "https://x.y/" + "z" * 243,
              "https://x.y/" + "z" * 244, "https://varek.example.com/%20", "https://localhost",
              "https://localhost:8443/c"]
V157_CLIENTS = ["abc", "client_1.x-y~z", "https://chatgpt.com/oauth/client.json", "a" * 255, "a" * 256, "a b",
                "a,a", "a,,b", ",a", "a,", "", "é", "a;b"]
V157_HEADERS = ["X-Varek-User", "x-user", "X-A", "X-", "X-Forwarded-User", "x-forwarded-for", "X-Real-IP",
                "x-real-ip", "X-Real-IPs", "Varek-User", "X-Us er", "X-" + "a" * 62, "X-" + "a" * 63, "X-a_b"]
V157_GWS = ["https://mcp.example.com/mcp", "https://tools.example.org:8443/v1/mcp", "https://a.example.net/",
            "https://b.example.net/x/y"]


V158_AUDS = ["https://varek.example.com/mcp.example.com/mcp", "api://default", "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab",
             "a" * 255, "a" * 256, "", "a,b", "a b", "a;b", "é", "https://api.example.com/v1/", "urn:a:b"]


def fuzz_v158_policy(rng, path):
    """v1.58 step 1 (D3, D11): a chatgpt stream's policy with its lines made
    gemini's under require warden 1.58 (or 1.57): an audience and the clients
    put in, good and bad, sometimes left out or out of place, and sometimes a
    chatgpt line beside it"""
    fuzz_v157_policy(rng, path)
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    out = []
    for l in lines:
        if l.startswith("require warden "):
            l = rng.choice(["require warden 1.58"] * 5 + ["require warden 1.57"])
        elif l.startswith("hook chatgpt ") and rng.random() < 0.95:
            w = ["hook", "gemini"] + l.split(" ")[2:]
            i = next((k for k, x in enumerate(w) if x.startswith("user-header=")), len(w))
            if not any(x.startswith("clients=") for x in w) and rng.random() < 0.85:
                w.insert(i, "clients=" + rng.choice(V157_CLIENTS[:4]))
            if rng.random() < 0.5:
                a = rng.choice(V158_AUDS[:4]) if rng.random() < 0.7 else rng.choice(V158_AUDS)
                w.insert(min(4, len(w)) if rng.random() < 0.95 else rng.randint(2, len(w)), f"audience={a}")
            l = " ".join(w)
        out.append(l)
    if rng.random() < 0.4:                               # and as many again well formed: one line, a gateway at least
        out = ["require warden 1.58"] + [l for l in out[1:] if not l.startswith("hook ")]
        w = [f"issuer={rng.choice(V157_ISSUERS[:4])}", f"base={rng.choice(V157_BASES[:3])}"]
        w += [f"audience={rng.choice(V158_AUDS[:4])}"] if rng.random() < 0.5 else []
        w += ["clients=" + ",".join(rng.sample(V157_CLIENTS[:4], rng.randint(1, 4)))]
        w += [f"user-header={rng.choice(V157_HEADERS[:3])}"] if rng.random() < 0.4 else []
        out.insert(rng.randint(1, len(out)), "hook gemini " + " ".join(w))
        if not any(l.startswith("mcp gateway ") for l in out):
            out.append(f"mcp gateway {rng.choice(V157_GWS)}")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


V160_NAMES = ["projects/my-project/locations/us-central1/agentGateways/egress", "projects/123456/locations/eu/agentGateways/g1",
              "projects/example.com:proj-1/locations/us-east4/agentGateways/a-b-",
              f"projects/{'p' * 128}/locations/{'l' * 63}/agentGateways/{'n' * 63}",
              f"projects/{'p' * 129}/locations/us/agentGateways/n", f"projects/p/locations/{'l' * 64}/agentGateways/n",
              f"projects/p/locations/us/agentGateways/{'n' * 64}", "projects/p/locations/us/agentGateways/",
              "projects/p/locations/us/agentgateways/n", "projects/P/locations/us/agentGateways/n",
              "projects/p/locations/us/agentGateways/N", "projects/-p/locations/us/agentGateways/n",
              "projects/p/locations/u.s/agentGateways/n", "projects/p/locations//agentGateways/n",
              "/projects/p/locations/us/agentGateways/n", "projects/p/locations/us/agentGateways/n/",
              "projects/p/locations/us/agentGateways/n/x", "projects/p/q/locations/us/agentGateways/n",
              "projects/p_q/locations/us/agentGateways/n", "projects//locations/us/agentGateways/n", "n", ""]


def fuzz_v160_policy(rng, path):
    """v1.60 step 1 (D4, D8, D13): a chatgpt stream's policy with its lines
    made agent-gateway's under require warden 1.60 (or 1.58): names good and
    bad, a word missing or after it, a chatgpt line beside it; its gateways on
    443 and not; and now and then a credential, or a rule that drops, sets or
    compares an argument"""
    fuzz_v157_policy(rng, path)
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    good = rng.random() < 0.6
    out = []
    for l in lines:
        if l.startswith("require warden "):
            l = "require warden 1.60" if good else rng.choice(["require warden 1.60"] * 5 + ["require warden 1.58"])
        elif l.startswith("hook ") and (good or rng.random() < 0.95):
            if good and any(x.startswith("hook ") for x in out):
                continue
            w = ["hook", "agent-gateway", "gateway=" + (rng.choice(V160_NAMES[:4]) if good or rng.random() < 0.4
                                                        else rng.choice(V160_NAMES))]
            if not good and rng.random() < 0.06:
                w.append(rng.choice(["extra", "clients=a", w[2]]))
            if not good and rng.random() < 0.04:
                w.pop()
            l = " ".join(w)
        elif good and re.match(r"mcp gateway https://[^/]*:(?!443(/|$))\d+", l):
            l = re.sub(r"(https://[^/:]*):\d+", r"\1", l)
            if l in out:
                continue
        elif l.startswith("proxy ") and good:
            continue
        elif " mcp " in l and "tools/call" in l and rng.random() < 0.3:
            ops = ["=3", "in [\"a\",\"b\"]", 'prefix "x"', "== /b"] + ([] if good or not l.startswith("allow") else ["drop", "set 1"])
            l += f" arg /project {rng.choice(ops)}"
        out.append(l)
    if good and not any(l.startswith("hook ") for l in out):
        out.insert(rng.randint(1, len(out)), f"hook agent-gateway gateway={rng.choice(V160_NAMES[:4])}")
    if good and not any(l.startswith("mcp gateway ") for l in out):
        out.append("mcp gateway https://jira-mcp.example.com/mcp")
    if not good and rng.random() < 0.08:
        out.insert(1, "credential k from file:/etc/varek/k")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


def fuzz_v157_policy(rng, path):
    """v1.57 step 1 (D2, D3, D12): a random policy with a `hook chatgpt`
    line, good and bad (each value malformed in turn, out of order, twice,
    another hook line as well, before require warden 1.57, with no gateway),
    gateways with no proxy, and mcp rules on them and elsewhere"""
    lines = [rng.choice(["require warden 1.57"] * 5 + ["require warden 1.56"])]
    for _ in range(rng.choice([0, 1, 1, 1, 1, 1, 2])):
        if rng.random() < 0.08:
            lines.append(f"hook claude tenant={V156_TENANT}")
            continue
        good = rng.random() < 0.6
        pick = (lambda xs, n: xs[rng.randrange(n)] if good else rng.choice(xs))
        words = [f"issuer={pick(V157_ISSUERS, 4)}", f"base={pick(V157_BASES, 3)}"]
        if rng.random() < 0.5:
            words.append("clients=" + ",".join(rng.sample(V157_CLIENTS[:4] if good else V157_CLIENTS,
                                                          rng.randint(1, 3))))
        if rng.random() < 0.05:
            words.append(f"clients={','.join(['c%d' % i for i in range(rng.choice([16, 17]))])}")
        if rng.random() < 0.4:
            words.append("user-header=" + pick(V157_HEADERS, 3))
        if rng.random() < 0.08:
            rng.shuffle(words)
        if rng.random() < 0.04:
            words.pop(rng.randrange(len(words)))
        if rng.random() < 0.03:
            words.append("extra")
        lines.append("hook chatgpt " + " ".join(words))
    gws = rng.sample(V157_GWS, rng.choice([0, 1, 1, 2, 2, 3]))
    if rng.random() < 0.1:
        lines.append("proxy inspect")
    for g in gws:
        lines.append(f"mcp gateway {g}")
    for _ in range(rng.randint(1, 5)):
        verb = rng.choice(["allow", "allow", "deny"])
        name = rng.choice(["search", "*", "create_*", "send_email"])
        u = rng.choice(gws + ["https://other.example.com/mcp"] if gws and rng.random() < 0.85
                       else ["https://other.example.com/mcp"])
        lines.append(f"{verb} mcp {u} tools/call {name}")
    if rng.random() < 0.3 and len(lines) > 2:
        i = next((k for k, l in enumerate(lines) if l.startswith("hook ")), None)
        if i is not None:
            lines.append(lines.pop(i))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def check_copilot_map(vdp, td, rng, n, stats):
    """v1.56 step 1 (D3): the procedure's address for each tool type is the
    oracle's (written types, then N random ones)"""
    pol = os.path.join(td, "copilot_map.txt")
    with open(pol, "w") as fh:
        fh.write("require warden 1.56\nallow path /usr/ readonly\n")
    alpha = "AaBbZz09ToolDefinition-_ .é"
    types = list(V156_TYPES)
    for _ in range(n):
        t = "".join(rng.choice(alpha) for _ in range(rng.randint(0, 140)))
        if rng.random() < 0.3:
            t += rng.choice(["ToolDefinition", "tooldefinition", "TOOLDEFINITION"])
        types.append(t)
    types = [t for t in types if "\n" not in t]
    k = subprocess.run([vdp, pol, "copilot-map"], input="\n".join(types) + "\n", capture_output=True,
                       text=True, encoding="utf-8")
    got = k.stdout.splitlines()
    want = [copilot_tool_url(t) or "unmapped" for t in types]
    stats["v156_types"] = len(types)
    stats["v156_mapped"] = sum(w != "unmapped" for w in want)
    if k.returncode != 0 or got != want:
        bad = next((f"{t!r}: procedure {g!r}, oracle {w!r}" for t, g, w in zip(types, got, want) if g != w),
                   f"{len(got)} answers for {len(types)} types; {k.stderr.strip()[:200]}")
        return [f"copilot-map disagreement ({bad})"]
    return []


V152_PTRS = ["/a", "/b", "/a/x", "/a/y", "/c", "/c/d/e"]
V152_LITS = ['"x"', '"y"', '""', '"a/b"', "0", "1", "2", "-1", "true", "false", "null", "1.5"]
V152_STRS = ['""', '"a"', '"x"', '"/s"', '"ab"']
V152_GLOBS = ['"a*"', '"*"', '"?"', '"a**"', '"[a-c]*"', '"x?y"', '"**/b"', '"?*"', '"ab"']


def fuzz_v152_policy(rng, path):
    """v1.52 step 2 (D7): a random policy of mcp rules for a few tools whose
    rules share pointers, with =, in, range, prefix, glob, absent, nested
    pointers, only, drop and set: the cases the search must get right"""
    lines = ["require warden 1.51", "proxy inspect", "allow host t.example:443"]
    url = "https://t.example/mcp"
    binds = compared = False
    for _ in range(rng.randint(2, 10)):
        verb = rng.choice(["allow", "allow", "deny", "deny", "step_up"])
        toks = [verb, "mcp", url, "tools/call", rng.choice(["s", "s", "s", "w", "*", "s*"])]
        ptrs = rng.sample(V152_PTRS, rng.choice([0, 1, 1, 2, 2, 3]))
        reads, dropped = [], []
        for ptr in ptrs:
            m = rng.choice(["eq", "eq", "in", "range", "prefix", "glob", "glob", "absent", "cmp", "time"] +
                           (["drop", "set"] if verb == "allow" else []) +
                           (["bind", "bind"] if verb == "step_up" else []))     # v1.53 (D8)
            binds = binds or m == "bind"
            if m in ("cmp", "time") or (m in ("drop", "set") and
                                        any(ptr_overlap(ptr, q) for q in reads)):
                if m in ("drop", "set"):
                    m = "absent"
                elif any(ptr_overlap(ptr, d) for d in dropped):
                    toks += ["arg", ptr, "absent"]
                    continue
                else:
                    compared = True                     # v1.54 (D7)
                    q = rng.choice([x for x in V152_PTRS if x != ptr])
                    if m == "cmp" and not any(ptr_overlap(q, d) for d in dropped):
                        toks += ["arg", ptr, rng.choice(CMP_WORDS), q]
                        reads += [ptr, q]
                    else:
                        toks += ["arg", ptr, rng.choice(["before now", "after now-1d", "within now-1h..now+1h"])]
                        reads.append(ptr)
                    continue
            if m in ("drop", "set"):
                dropped.append(ptr)
            if m == "eq":
                toks += ["arg", ptr, "=" + rng.choice(V152_LITS)]
            elif m == "in":
                toks += ["arg", ptr, "in", "[" + ",".join(rng.sample(V152_LITS, rng.randint(1, 3))) + "]"]
            elif m == "range":
                lo = rng.randint(-3, 3)
                toks += ["arg", ptr, "range", f"{lo}..{lo + rng.randint(0, 4)}"]
            elif m == "prefix":
                toks += ["arg", ptr, "prefix", rng.choice(V152_STRS)]
            elif m == "glob":
                toks += ["arg", ptr, "glob", rng.choice(V152_GLOBS)]
            elif m == "set":
                toks += ["arg", ptr, "set", rng.choice(V152_LITS)]
            else:
                toks += ["arg", ptr, m]
        if rng.random() < 0.25:
            toks.append("only")
        if verb == "step_up":
            toks.append("mode=hold")
        lines.append(" ".join(toks))
    if binds:
        lines[0] = "require warden 1.53"
    if compared:
        lines[0] = "require warden 1.54"
    if rng.random() < 0.3:
        lines.append(f"allow mcp {url} tools/call *")
    with open(path, "w", encoding="latin-1") as fh:
        fh.write("\n".join(lines) + "\n")


CAP_GOOD = ["max_count=1", "max_count=2", "max_count=50", "max_count=1000000", "single_use"]
CAP_BAD = ["max_count=0", "max_count=01", "max_count=1000001", "max_count=", "max_count=-1", "max_count=1.5",
           "max_count=x", "single_use=1", "max_count=99999999"]


def fuzz_cap_policy(rng, path):
    """v1.51 step 1: a random policy of step_up and defer rules (and an `on
    unknown` line) with max_count= and single_use, valid and (when bad)
    malformed: a value out of range, both on one line, one twice, a cap on a
    defer rule without escalate, on `on outside_plan` or an allow rule, before
    1.51"""
    bad = rng.random() < 0.35
    lines = [rng.choice(["require warden 1.51"] * 12 + ["require warden 1.49", "require warden 1.48"] * bad +
                        ["require warden 1.55"] * bad),
             "proxy inspect", "proxy ports 80 443", "allow host t.example:443"]
    if bad and rng.random() < 0.15:
        lines.insert(0, "require warden 1.42")            # a cap's line before 1.51 is named
        lines.append("step_up path /srv/x max_count=2")
        lines.append("require warden 1.51")
    urls = ["https://t.example/mcp"]
    for _ in range(rng.randint(1, 6)):
        verb = rng.choice(["step_up", "step_up", "defer", "allow", "deny"])
        if rng.random() < 0.6:
            toks = [verb, "mcp", urls[0], "tools/call", rng.choice(["act", "rm", "send", "x"])]
        else:
            toks = [verb, "path", rng.choice(["/srv/a", "/srv/b/", "/tmp/x"])]
        opts = []
        if verb == "step_up":
            opts += rng.sample(["mode=grant", "mode=hold", "approvers=ops", "timeout=60", "scope=run"], rng.randint(0, 2))
            if len([o for o in opts if o.startswith("mode=")]) > 1:
                opts = [o for o in opts if o != "mode=hold"]
        elif verb == "defer":
            opts.append("until=/run/varek/ok")
            if rng.random() < (0.5 if bad else 0.9):
                opts.append("escalate")
        if verb in ("step_up", "defer") or (bad and rng.random() < 0.2):
            if rng.random() < 0.75:
                opts.append(rng.choice(CAP_GOOD))
            if bad and rng.random() < 0.3:
                opts.append(rng.choice(CAP_BAD + CAP_GOOD))
        if verb == "defer" and not bad and any(o.startswith("max_count=") or o == "single_use" for o in opts) \
                and "escalate" not in opts:
            opts.append("escalate")
        rng.shuffle(opts)
        lines.append(" ".join(toks + opts))
    if rng.random() < 0.4:
        cap = rng.choice(CAP_GOOD + (CAP_BAD if bad else []))
        lines.append(rng.choice(["on unknown defer escalate " + cap, "on unknown defer escalate scope=run " + cap,
                                 "on unknown defer escalate"] + (["on unknown deny " + cap, "on unknown defer " + cap]
                                                                 if bad else [])))
    if rng.random() < 0.3:
        lines.append(rng.choice(["on outside_plan defer"] + (["on outside_plan defer single_use",
                                                              "on outside_plan defer max_count=2"] if bad else [])))
    with open(path, "w", encoding="latin-1") as fh:
        fh.write("\n".join(lines) + "\n")


def check_caps(vdp, checker, policy, fails):
    """v1.51 step 1: each line's cap as the procedure and the checker give it
    (`approvers`), the same, and as the oracle read it"""
    want = [f"rule-cap {ln} {c}" for ln, c in parse_policy.caps]
    if parse_policy.unknown_cap:
        want.append("unknown-cap %d %s" % parse_policy.unknown_cap)
    got = []
    for tool in (vdp, checker):
        out = subprocess.run([tool, policy, "approvers"], capture_output=True, text=True)
        got.append([ln for ln in out.stdout.splitlines() if ln.startswith(("rule-cap ", "unknown-cap "))])
    if got[0] != got[1]:
        fails.append(f"{policy}: caps differ, procedure {got[0]}, checker {got[1]}")
    elif sorted(set(got[0])) != sorted(want):
        fails.append(f"{policy}: caps differ from the oracle's: {got[0]} vs {want}")


NOW_X = 1797600000                     # v1.54: the @now the streams' objects carry, near it
TIME_ODD = ['"2026-12-18T13:20:00z"', '"2026-12-18t13:20:00Z"', '"2026-02-29T00:00:00Z"', '"2024-02-29T00:00:00Z"',
            '"2026-12-18T24:00:00Z"', '"2026-12-18T23:59:60Z"', '"2026-12-18T13:20:00+24:00"', '"1969-12-31T23:59:59Z"',
            '"2026-12-18T13:20:00.Z"', '"2026-12-18T13:20:00.0123456789Z"', '"2026-04-31T00:00:00Z"',
            '"2026-12-18T13:20:00Zx"', '"2026-12-18 13:20:00Z"', '"9999-12-31T23:59:59.999999999-23:59"',
            '"1970-01-01T00:00:00+00:01"', '"2026-12-18T13:20:00-00:00"']


def time_value(rng, sec):
    """a time at second sec (and a fraction now and then), written in one of
    several offsets, as a canonical JSON string"""
    off = rng.choice([0, 0, 3600, -5400, 19800, 86340, -86340])
    if not 0 <= sec + off < 253402300800:
        off = 0
    d = datetime.datetime.fromtimestamp(sec + off, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    d += rng.choice(["", "", "", ".5", ".000000001", ".999999999", ".000"])
    z = "Z" if off == 0 and rng.random() < 0.7 else "%s%02d:%02d" % ("+" if off >= 0 else "-", abs(off) // 3600,
                                                                     abs(off) % 3600 // 60)
    return '"' + d + z + '"'


def gen_args_object(rx, rules, kind, rng):
    """v1.48 step 1: an object for a tools/call to one of kind's rules' URLs,
    with the segments the policy's rules need (mcp_pointers), values drawn
    from the rules' literals and others, and now and then malformed"""
    mine = [r for r in rules if r["kind"] == kind]
    url = rng.choice(mine)["c"].split("#")[0]
    names = ["search", "rm", "get_x", "only", "x/y", "", "a b", "s", "w"]     # v1.54: s and w, the v1.52 stream's
    name = rng.choice(names)
    base = mcp_object(url, rng.choice(["tools/call"] * 6 + ["tools/list"]), name)
    if base is None:
        base = url + "#tools/call#search"
    # v1.54: now and then aimed at one rule that compares: a tool it names,
    # each of its matchers given a value that holds, its comparisons' values
    # related as it says, and its times inside their bounds
    target = None
    aim = [r for r in mine if compares(r)]
    if aim and rng.random() < 0.35:
        target = rng.choice(aim)
        fit = [b for b in (mcp_object(url, "tools/call", n) for n in names) if b and rx.matches(target["lang"], b)]
        if fit:
            base = rng.choice(fit)
    ptrs, needed = mcp_pointers(rx, rules, kind, base)
    if rng.random() < 0.1:
        ptrs = sorted(set(ptrs) | {rng.choice(ARG_PTRS)}, key=lambda x: x.encode("latin-1"))
    pool = list(ARG_VALUES)
    for r in mine:
        for a in (r.get("args") or {"a": []})["a"]:
            if a["op"] in ("eq", "in", "set"):
                pool += a["vals"]
            elif a["op"] == "range":
                pool += [str(a["lo"]), str(a["hi"]), str(a["hi"] + 1)]
            elif a["op"] == "prefix":
                pool.append(arg_canon_str(a["vals"][0] + "zz"))
            elif a["op"] == "time":                  # v1.54: on, and either side of, each bound
                pool += [time_value(rng, NOW_X + b + d) for b in (a["lo"], a["hi"]) for d in (-1, 0, 0, 1)]
    pool += [time_value(rng, NOW_X + rng.choice([0, -1, 1, -3600, 86400])) for _ in range(4)] + TIME_ODD
    segs = []
    for p in ptrs:
        st = rng.choice([0, 1, 2, 2, 2, 2])
        v = rng.choice(pool)
        ms = [a for r in mine for a in (r.get("args") or {"a": []})["a"] if a["ptr"] == p and a["op"] not in ARG_FREE]
        if target:
            ms = [a for a in target["args"]["a"] if a["ptr"] == p and a["op"] not in ARG_FREE] or ms
        if ms and (target or rng.random() < 0.7):
            # a value one of the rules' matchers on p takes
            a = rng.choice(ms)
            st = 0 if a["op"] == "absent" else 2
            if a["op"] in ("eq", "in"):
                v = rng.choice(a["vals"])
            elif a["op"] == "range":
                v = str(rng.randint(a["lo"], min(a["hi"], a["lo"] + 100)))
            elif a["op"] == "prefix":
                v = arg_canon_str(a["vals"][0] + rng.choice(["", "/x", "z"]))
            elif a["op"] == "glob":
                v = arg_canon_str(sample(rx, a["glob"], rng)[:200].encode("latin-1").decode("utf-8", "replace"))
            elif a["op"] == "time":                  # v1.54: inside its bound (at @now's NOW_X)
                lo = a["lo"] + 2 if a["tk"] != "before" else a["lo"] - 86400
                hi = a["hi"] - 2 if a["tk"] == "within" else a["lo"] - 2 if a["tk"] == "before" else a["lo"] + 86400
                v = time_value(rng, NOW_X + rng.randint(lo, max(lo, hi)))
        segs.append((p, st, v.encode("utf-8").decode("latin-1") if st == 2 else None))
    # v1.54 (D2): for a comparison, the two values related: equal, one
    # apart, or one instant written in another offset or a second apart
    for a in [a for r in mine for a in (r.get("args") or {"a": []})["a"] if a["op"] == "cmp"]:
        ix = {p_: k for k, (p_, _, _) in enumerate(segs)}
        if a["ptr"] not in ix or a["ptr2"] not in ix or rng.random() < 0.3:
            continue
        aimed = target is not None and any(a is b for b in target["args"]["a"])
        d = rng.choice({"eq": [0], "ne": [-1, 1], "lt": [-1], "le": [-1, 0], "gt": [1], "ge": [0, 1]}[a["cop"]]
                       if aimed else [-1, 0, 0, 1])
        if rng.random() < 0.5:
            n = rng.randint(-3, 3)
            x, y = str(n + d), str(n)
        else:
            t = NOW_X + rng.randint(-5, 5)
            x, y = time_value(rng, t + d), time_value(rng, t)
        segs[ix[a["ptr"]]] = (a["ptr"], 2, x)
        segs[ix[a["ptr2"]]] = (a["ptr2"], 2, y)
    extra = rng.choice([0, 0, 0, 0, 0, 1, 3])
    o = args_object(base, segs, extra)
    # v1.54 (D4): @now where a rule for the tool has a time matcher (now and
    # then left out, or written where none has)
    if (rng.random() < 0.92) == mcp_needs_now(rx, rules, kind, base):
        o = o[:o.rfind("+")] + f"@now={NOW_X + rng.choice([0, 0, 0, 1, -1])}&" + o[o.rfind("+"):]
    if rng.random() < 0.15:
        # malformed or non-canonical, one way
        how = rng.randrange(7)
        if how == 0 and segs:
            o = args_object(base, segs[1:], extra) if rng.random() < 0.5 else args_object(base, segs[::-1], extra)
        elif how == 1:
            o = o[: o.rfind("+")]
        elif how == 2:
            o = o + rng.choice(["0", "&", "#", "x"])
        elif how == 3 and segs:
            p, _, _ = segs[0]
            o = args_object(base, [(p, 2, rng.choice(ARG_VALUES_BAD))] + segs[1:], extra)
        elif how == 4:
            o2 = re.sub(r"%([0-9A-F])([A-F])", lambda m: "%" + m.group(1) + m.group(2).lower(), o, count=1)
            o = o2 if o2 != o else o[: o.rfind("+")] + "+0" + str(extra)
        elif how == 5:
            o = base + "#"
        else:
            o = o.replace("&", "&&", 1)
    return o


def check_args_extra(vdp, policy, rules, rx, rng, stats, fails, checker=None):
    """v1.48 step 1: the procedure's vdp_mcp_pointers and vdp_mcp_args_object
    against the oracle's mcp_pointers and args_object"""
    kinds = sorted({r["kind"] for r in rules if r["base"] == "mcp"})
    if not kinds:
        return
    # v1.48 step 2: the pointers the Warden sends the proxy: every mcp rule's
    # (any subject, any name), and the first token of each, sorted, each once
    want_pp = sorted({q for r in rules if r["base"] == "mcp" and r.get("args") for a in r["args"]["a"]
                      for p_ in [a["ptr"]] + ([a["ptr2"]] if a["op"] == "cmp" else [])     # v1.54 (D1)
                      for q in (p_, "/" + p_[1:].split("/")[0])}, key=lambda x: x.encode("latin-1"))
    got_pp = run_vdp(vdp, policy, "policy-pointers")[1].splitlines()
    stats["v148_policy_pointers"] = stats.get("v148_policy_pointers", 0) + 1
    if got_pp != (want_pp if len(want_pp) <= 64 else ["over"]):
        fails.append(f"{policy}: policy-pointers: C {got_pp}, oracle {want_pp}")
    qs, want = [], []
    for _ in range(12):
        kind = rng.choice(kinds)
        url = rng.choice([r for r in rules if r["kind"] == kind])["c"].split("#")[0]
        base = mcp_object(url, rng.choice(["tools/call", "tools/call", "tools/list"]),
                          rng.choice(["search", "rm", "get_x", "only", ""])) or url + "#tools/call#x"
        b, sj = kline(kind)
        qs.append(base.encode("latin-1").hex() + sj)
        ptrs, needed = mcp_pointers(rx, rules, kind, base)
        want.append("\t".join(["needed" if needed else "-"] + ptrs +
                              (["@now"] if mcp_needs_now(rx, rules, kind, base) else [])))     # v1.54 (D4)
    rc, out, _ = run_vdp(vdp, policy, "pointers", stdin="\n".join(qs) + "\n")
    got = out.splitlines()
    # v1.48 step 3: the checker's own reading (vdp_cert_check pointers, the
    # audit's), with whether one of the rules says record-args=hash
    if checker:
        ck = subprocess.run([checker, policy, "pointers"], input="\n".join(qs) + "\n", capture_output=True,
                            text=True, errors="replace").stdout.splitlines()
        for q, g, w in zip(qs, ck, want):
            base = bytes.fromhex(q.split()[0]).decode("latin-1")
            kq = "mcp" if " @" not in q else "mcp@" + q.split(" @")[1]
            hs = any(r["kind"] == kq and r.get("args") and r["args"]["hash"] and rx.matches(r["lang"], base)
                     for r in rules)
            wf = w.split("\t")
            ww = "-" if wf == ["-"] else "\t".join([wf[0], "hash" if hs else "-"] + wf[1:])
            stats["v148_checker_pointers"] = stats.get("v148_checker_pointers", 0) + 1
            if g != ww:
                fails.append(f"{policy}: the checker's pointers for {base!r}: {g!r}, oracle {ww!r}")
        if len(ck) != len(qs):
            fails.append(f"{policy}: the checker's pointers answered {len(ck)} of {len(qs)}")
    for q, g, w in zip(qs, got, want):
        stats["v148_pointers"] = stats.get("v148_pointers", 0) + 1
        if g != w:
            fails.append(f"{policy}: pointers for {bytes.fromhex(q.split()[0]).decode('latin-1')!r}: C {g!r}, oracle {w!r}")
    if len(got) != len(qs):
        fails.append(f"{policy}: pointers answered {len(got)} of {len(qs)}")
    # objects: the oracle's encoding and the procedure's, for sorted and unsorted segments
    oq, ow = [], []
    for _ in range(12):
        base = rng.choice([r for r in rules if r["base"] == "mcp"])["c"].split("#")[0] + "#tools/call#search"
        ps = sorted(rng.sample(ARG_PTRS + ["/sp ce", "/%&#=?+", "/\xe9"], rng.randint(0, 4)),
                    key=lambda x: x.encode("latin-1"))
        segs = []
        for p in ps:
            st = rng.choice([0, 1, 2, 2])
            segs.append((p, st, rng.choice(ARG_VALUES).encode("utf-8").decode("latin-1") if st == 2 else None))
        ok = all(arg_ptr_ok(p) for p in ps)
        if segs and rng.random() < 0.2:
            segs = segs[::-1]
            ok = ok and len(segs) < 2
        extra = rng.choice([0, 2, 17])
        o = args_object(base, segs, extra)
        ok = ok and len(o) <= L
        oq.append(" ".join([base.encode("latin-1").hex(), str(extra)] +
                           [f"{p.encode('latin-1').hex()}:{st}" + (f":{v.encode('latin-1').hex()}" if st == 2 else "")
                            for p, st, v in segs]))
        ow.append(o.encode("latin-1").hex() if ok else "error")
    rc, out, _ = run_vdp(vdp, policy, "object", stdin="\n".join(oq) + "\n")
    got = out.splitlines()
    for q, g, w in zip(oq, got, ow):
        stats["v148_objects"] = stats.get("v148_objects", 0) + 1
        if g != w:
            fails.append(f"{policy}: object for {q[:80]}: C {g[:80]}, oracle {w[:80]}")
    if len(got) != len(oq):
        fails.append(f"{policy}: object answered {len(got)} of {len(oq)}")
    # v1.48 step 4: narrowing, the procedure's against the oracle's; the
    # checker accepts the procedure's, and refuses it changed
    nr = [i for i, r in enumerate(rules) if r["base"] == "mcp" and r.get("args") and
          any(a["op"] in ("drop", "set") for a in r["args"]["a"])]
    if not nr:
        return
    nq, nw = [], []
    for _ in range(16):
        i = rng.choice(nr)
        o = gen_args_object(rx, rules, rules[i]["kind"], rng)
        nq.append(f"{i} {o.encode('latin-1').hex()}")
        w = narrow_object(rules[i], o)
        nw.append("error" if w is None else "none" if w == "none" else w.encode("latin-1").hex())
    rc, out, _ = run_vdp(vdp, policy, "narrow", stdin="\n".join(nq) + "\n")
    got = out.splitlines()
    cq, cw = [], []
    for q, g, w in zip(nq, got, nw):
        stats["v148_narrowed"] = stats.get("v148_narrowed", 0) + 1
        if g != w:
            fails.append(f"{policy}: narrowing rule {q.split()[0]} on {bytes.fromhex(q.split()[1]).decode('latin-1')[:120]!r}: "
                         f"C {g[:120]!r}, oracle {w[:120]!r}")
        elif g not in ("none", "error"):
            i, o = q.split()
            nobj = bytes.fromhex(g).decode("latin-1")
            holds = rule_matches(rx, rules[int(i)], nobj)
            cq.append(f"{i} {o} {g}")
            cw.append("ok" if holds else "reject")
            bad = nobj.replace("&+", "&/zz&+", 1) if rng.random() < 0.5 else nobj[:-1] + str((int(nobj[-1]) + 1) % 10)
            cq.append(f"{i} {o} {bad.encode('latin-1').hex()}")
            cw.append("reject")
    if len(got) != len(nq):
        fails.append(f"{policy}: narrow answered {len(got)} of {len(nq)}")
    if checker and cq:
        ck = subprocess.run([checker, policy, "narrow"], input="\n".join(cq) + "\n", capture_output=True,
                            text=True, errors="replace").stdout.splitlines()
        for q, g, w in zip(cq, ck, cw):
            stats["v148_narrow_checked"] = stats.get("v148_narrow_checked", 0) + 1
            if g.split(" ")[0] != w:
                fails.append(f"{policy}: the checker on a narrowing ({q[:60]}...): {g!r}, the definition {w!r}")


def check_label_policy(vdp, policy, rng, nq, stats, checker):
    """v1.46 step 1: the three readings of a policy with labels agree; every
    decision with a held set agrees with the oracle; the checker accepts each
    certificate the procedure emits with the run's labels, and judges forged
    ones (another held set, the certificate's labels not the run's, another
    rule) as the definition says; a rule lint calls DEAD fires first under no
    held set."""
    new_context()
    fails = []
    try:
        rules, rx = parse_policy(policy)
        py_ok = True
    except PolicyError as e:
        py_ok, py_err = False, str(e)
    rc, lout, err = run_vdp(vdp, policy, "labels")
    c_ok = rc == 0
    if py_ok != c_ok:
        return [f"{policy}: parse disagreement (python ok={py_ok}, C ok={c_ok}; {err.strip()} {'' if py_ok else py_err})"]
    k = subprocess.run([checker, policy, "labels"], capture_output=True, text=True)
    if (k.returncode == 0) != c_ok:
        return [f"{policy}: parse disagreement (checker ok={k.returncode == 0}, procedure ok={c_ok}; {k.stderr.strip()[:200]})"]
    if not py_ok:
        stats["v146_rejected"] = stats.get("v146_rejected", 0) + 1
        return fails
    stats["v146_policies"] = stats.get("v146_policies", 0) + 1
    labels, sticky = parse_policy.labels, parse_policy.sticky

    def nm(bits):
        return ",".join(lb[0] for i, lb in enumerate(labels) if bits >> i & 1) or "-"
    want = [f"label {n} {'open' if o else 'sticky'} {ln}" for n, o, ln in labels]
    want += [f"rule {r['line']} gain={nm(r['gain'])} need={nm(r['need'])}" for r in rules if r["gain"] or r["need"]]
    for who, got in (("procedure", lout.splitlines()), ("checker", k.stdout.splitlines())):
        if got != want:
            fails.append(f"{policy}: labels disagreement ({who} {got}, oracle {want})")
    if fails:
        return fails
    nlab = len(labels)

    def rand_held():
        return 0 if rng.random() < 0.15 else sum(1 << i for i in range(nlab) if rng.random() < 0.45)

    qs = gen_queries(rules, rx, rng, nq)
    helds = [rand_held() for _ in qs]
    lines = []
    for (kind, sval, fval), h in zip(qs, helds):
        b, sj = kline(kind)
        fl = "-" if fval is None else hex(fval)
        lines.append(f"{b} {fl} {sval.encode('latin-1').hex() or '='}{sj} labels={nm(h)}")
    rc, out, err = run_vdp(vdp, policy, "batch", stdin="\n".join(lines) + "\n")
    res = [json.loads(l) for l in out.splitlines() if l.strip()]
    if len(res) != len(qs):
        return fails + [f"{policy}: batch answered {len(res)} of {len(qs)}"]
    cert_lines, cert_want = [], []

    def cert(kind, sval, fval, ri, w, held, cheld, expect, what):
        b, sj = kline(kind)
        fl = "-" if fval is None else hex(fval)
        cl = "" if cheld is None else f" cert-labels={nm(cheld)}"
        cert_lines.append(f"{b} {fl} {sval.encode('latin-1').hex() or '='} {ri} {w}{sj} labels={nm(held)}{cl}")
        cert_want.append((expect, what, kind, sval, held))

    for (kind, sval, fval), h, r in zip(qs, helds, res):
        view = label_view(rules, h, sticky)
        sym = kbase(kind) == "path" and fval is None
        if sym:
            want = oracle_symbolic(rx, view, sval, kind)
            stats["v146_symbolic"] = stats.get("v146_symbolic", 0) + 1
        else:
            want = oracle_ground(rx, view, kind, sval, fval)
            stats["v146_ground"] = stats.get("v146_ground", 0) + 1
        got = r.get("verdict", f"error {r.get('error')}")
        if got != want and not (got == "UNKNOWN" and r.get("why") == "enumeration_bound"):
            fails.append(f"{policy}: {kind} {sval[:40]!r} flags={fval} labels={nm(h)}: C={got} ({r.get('why')}) solver={want}")
            continue
        if got != "SATISFIED":
            continue
        ri, w = r["rule"], r.get("w", "!")
        if w == "!":
            fails.append(f"{policy}: {kind} {sval[:40]!r} labels={nm(h)}: SATISFIED without a witness")
            continue
        cert(kind, sval, fval, ri, w, h, None, "ok", "procedure certificate")
        if nlab:
            flip = h ^ (1 << rng.randrange(nlab))
            cert(kind, sval, fval, ri, w, h, flip, "reject", "the certificate's labels not the run's")
        if not sym and ri >= 0 and nlab:
            # the same certificate under another held set: accepted exactly
            # when the rule is still the first to take part and hold
            h2 = rand_held()
            if h2 != h:
                first = oracle_first(rx, label_view(rules, h2, sticky), kind, sval, fval)
                cert(kind, sval, fval, ri, w, h2, None, "ok" if first == ri else "reject", "another held set")
            # another allow rule of the kind (no witness needed: prefix, exact, host)
            alt = [j for j, x in enumerate(rules) if x["kind"] == kind and x["verb"] == "allow" and j != ri
                   and x["op"] in ("prefix", "eq", "host")]
            if alt:
                j = rng.choice(alt)
                first = oracle_first(rx, view, kind, sval, fval)
                cert(kind, sval, fval, j, "-", h, None, "ok" if first == j else "reject", "another rule")
    if cert_lines:
        kr = subprocess.run([checker, policy, "batch"], input="\n".join(cert_lines) + "\n",
                            capture_output=True, text=True, timeout=600)
        got = [json.loads(l) for l in kr.stdout.splitlines() if l.strip()]
        if len(got) != len(cert_lines):
            return fails + [f"{policy}: checker answered {len(got)} of {len(cert_lines)}"]
        for g, (expect, what, kind, sval, h) in zip(got, cert_want):
            st = g.get("check")
            if st != expect:
                fails.append(f"{policy}: {what}: {kind} {sval[:40]!r} labels={nm(h)}: checker {st} "
                             f"({g.get('why')}), definition {expect}")
            else:
                key = "v146_certs_ok" if expect == "ok" else "v146_certs_refused"
                stats[key] = stats.get(key, 0) + 1
    # reachability over the held sets: DEAD only if no held set lets the rule fire first
    rc, out, _ = run_vdp(vdp, policy, "analyze")
    reach = [json.loads(l) for l in out.splitlines() if l.strip()]
    subsets = range(1 << nlab)
    for i, rr in enumerate(reach[:len(rules)]):
        if rr.get("reach") == "DEAD":
            stats["v146_dead"] = stats.get("v146_dead", 0) + 1
            for hs in subsets:
                if not takes_part(rules[i], hs, sticky):
                    continue
                try:
                    o = oracle_reach(rx, label_view(rules, hs, sticky), i, stats)
                except RuntimeError:
                    continue
                if o == "REACHABLE":
                    fails.append(f"{policy}: rule {i} (line {rules[i]['line']}) DEAD, but it fires first "
                                 f"with labels={nm(hs)}")
                    break
        elif rr.get("reach") == "REACHABLE":
            wv = bytes.fromhex(rr["witness"]).decode("latin-1")
            fv = int(rr["flags"], 16)
            ok = len(wv) <= L and any(
                takes_part(rules[i], hs, sticky) and
                oracle_first(rx, label_view(rules, hs, sticky), rules[i]["kind"], wv, fv) == i for hs in subsets)
            key = "v146_witness_confirmed" if ok else "v146_witness_some_held_set"
            stats[key] = stats.get(key, 0) + 1
    return fails


def main():
    require_z3()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--vdp", required=True)
    ap.add_argument("--cert", help="certificate checker (tools/vdp_cert_check): check every "
                    "certificate the procedure emits, and forged and mutated ones")
    ap.add_argument("--fuzz", type=int, default=0, help="random policies to generate")
    ap.add_argument("--seed", type=int, default=1010)
    ap.add_argument("--fuzz-v142", type=int, default=None,
                    help="v1.42: random policies with step_up rules, after the others, from a random "
                         "stream of their own (default: a fifth of --fuzz)")
    ap.add_argument("--fuzz-v143", type=int, default=None,
                    help="v1.43: random policies with mcp gateway lines, after the others, from a random "
                         "stream of their own (default: a fifth of --fuzz)")
    ap.add_argument("--fuzz-v146", type=int, default=0,
                    help="v1.46 step 1: random policies with labels (label, label=, holding=), each decided "
                         "with random held sets, from a random stream of their own (needs --cert)")
    ap.add_argument("--fuzz-v148", type=int, default=0,
                    help="v1.48 step 1: random policies whose mcp rules name a call's arguments (needs --cert)")
    ap.add_argument("--fuzz-v151", type=int, default=0,
                    help="v1.51 step 1: random policies with max_count= and single_use (needs --cert)")
    ap.add_argument("--fuzz-v152", type=int, default=0,
                    help="v1.52 step 2: random policies whose rules for a tool share pointers, each rule's "
                         "reachability decided on calls by the reference solver (needs --cert)")
    ap.add_argument("--fuzz-v155", type=int, default=0,
                    help="v1.55 step 1: random policies with `hook` lines, good and bad, each read alike by "
                         "the oracle, the procedure and the checker, and decided alike (needs --cert)")
    ap.add_argument("--fuzz-v156", type=int, default=0,
                    help="v1.56 step 1: random policies with `hook copilot` lines, good and bad, each read alike "
                         "by the oracle, the procedure and the checker, and decided alike; and as many random "
                         "tool types mapped alike (needs --cert)")
    ap.add_argument("--fuzz-v157", type=int, default=0,
                    help="v1.57 step 1: random policies with `hook chatgpt` lines and gateways, good and bad, each "
                         "read alike by the oracle, the procedure and the checker, decided alike, and their "
                         "gateways' routes alike (needs --cert)")
    ap.add_argument("--fuzz-v158", type=int, default=0,
                    help="v1.58 step 1: random policies with `hook gemini` lines and gateways, good and bad, as "
                         "--fuzz-v157's (needs --cert)")
    ap.add_argument("--fuzz-v160", type=int, default=0,
                    help="v1.60 step 1: random policies with `hook agent-gateway` lines and gateways, good and bad, "
                         "read alike by the oracle, the procedure and the checker and decided alike (needs --cert)")
    ap.add_argument("--queries", type=int, default=60)
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("policies", nargs="*")
    a = ap.parse_args()

    rng = random.Random(a.seed)
    stats = {k: 0 for k in ("policies", "rejected_policies", "string_policies", "request_policies", "launch_policies", "open_as_agent_policies", "reach",
                            "reach_regex", "reach_solver_inconclusive", "reach_forced_checked",
                            "reach_unknown", "witnesses", "ground", "symbolic",
                            "bound_unknown", "bound_seen", "certs_emitted", "certs_forged",
                            "certs_mutated", "certs_shadowed", "cert_holds")}
    fails = []
    for p in a.policies:
        fails += check_policy(a.vdp, p, rng, a.queries, stats, a.verbose, a.cert)
    with tempfile.TemporaryDirectory() as td:
        for k in range(a.fuzz):
            p = os.path.join(td, f"fuzz{k}.txt")
            fuzz_policy(rng, p)
            fails += check_policy(a.vdp, p, rng, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.42: policies with step_up rules, from their own stream
        rng2 = random.Random(a.seed * 7919 + 142)
        n142 = a.fuzz // 5 if a.fuzz_v142 is None else a.fuzz_v142
        for k in range(n142 if not fails else 0):
            p = os.path.join(td, f"fuzz142_{k}.txt")
            fuzz_policy(rng2, p, v142=True)
            fails += check_policy(a.vdp, p, rng2, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_142_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
            stats["v142_policies"] = stats.get("v142_policies", 0) + 1
        # v1.43: policies with mcp gateway lines, from their own stream
        rng3 = random.Random(a.seed * 7919 + 143)
        n143 = a.fuzz // 5 if a.fuzz_v143 is None else a.fuzz_v143
        for k in range(n143 if not fails else 0):
            p = os.path.join(td, f"fuzz143_{k}.txt")
            fuzz_gateway_policy(rng3, p)
            fails += check_policy(a.vdp, p, rng3, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_143_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
            stats["v143_policies"] = stats.get("v143_policies", 0) + 1
        # v1.46 step 1: policies with labels, from their own stream
        rng4 = random.Random(a.seed * 7919 + 146)
        if a.fuzz_v146 and not a.cert:
            ap.error("--fuzz-v146 needs --cert")
        for k in range(a.fuzz_v146 if not fails else 0):
            p = os.path.join(td, f"fuzz146_{k}.txt")
            fuzz_label_policy(rng4, p)
            fails += check_label_policy(a.vdp, p, rng4, a.queries, stats, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_146_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.48 step 1: policies whose mcp rules name arguments, from their own stream
        rng5 = random.Random(a.seed * 7919 + 148)
        if a.fuzz_v148 and not a.cert:
            ap.error("--fuzz-v148 needs --cert")
        for k in range(a.fuzz_v148 if not fails else 0):
            p = os.path.join(td, f"fuzz148_{k}.txt")
            fuzz_args_policy(rng5, p)
            before = stats["policies"]
            fails += check_policy(a.vdp, p, rng5, a.queries, stats, a.verbose, a.cert)
            if not fails and stats["policies"] > before:
                rules5, rx5 = parse_policy(p)
                check_args_extra(a.vdp, p, rules5, rx5, rng5, stats, fails, a.cert)
                stats["v148_policies"] = stats.get("v148_policies", 0) + 1
            elif not fails:
                stats["v148_rejected"] = stats.get("v148_rejected", 0) + 1
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_148_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.52 step 2: policies whose rules for a tool share pointers, from their own stream
        rng7 = random.Random(a.seed * 7919 + 152)
        if a.fuzz_v152 and not a.cert:
            ap.error("--fuzz-v152 needs --cert")
        for k in range(a.fuzz_v152 if not fails else 0):
            p = os.path.join(td, f"fuzz152_{k}.txt")
            fuzz_v152_policy(rng7, p)
            before = stats["policies"]
            fails += check_policy(a.vdp, p, rng7, a.queries, stats, a.verbose, a.cert)
            if not fails and stats["policies"] > before:
                stats["v152_policies"] = stats.get("v152_policies", 0) + 1
            elif not fails:
                stats["v152_rejected"] = stats.get("v152_rejected", 0) + 1
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_152_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.55 step 1: policies with hook lines, from their own stream
        rng8 = random.Random(a.seed * 7919 + 155)
        if a.fuzz_v155 and not a.cert:
            ap.error("--fuzz-v155 needs --cert")
        for k in range(a.fuzz_v155 if not fails else 0):
            p = os.path.join(td, f"fuzz155_{k}.txt")
            fuzz_v155_policy(rng8, p)
            fails += check_hook_line(a.vdp, a.cert, p, stats)
            if not fails and parse_policy.hook is not None:
                fails += check_policy(a.vdp, p, rng8, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_155_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.56 step 1: policies with hook copilot lines, and tool types, from their own stream
        rng9 = random.Random(a.seed * 7919 + 156)
        if a.fuzz_v156 and not a.cert:
            ap.error("--fuzz-v156 needs --cert")
        for k in range(a.fuzz_v156 if not fails else 0):
            p = os.path.join(td, f"fuzz156_{k}.txt")
            fuzz_v156_policy(rng9, p)
            fails += check_hook_line(a.vdp, a.cert, p, stats)
            if not fails and parse_policy.hook is not None:
                fails += check_policy(a.vdp, p, rng9, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_156_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        if a.fuzz_v156 and not fails:
            fails += check_copilot_map(a.vdp, td, rng9, a.fuzz_v156, stats)
        # v1.57 step 1: policies with hook chatgpt lines and their gateways, from their own stream
        rng10 = random.Random(a.seed * 7919 + 157)
        if a.fuzz_v157 and not a.cert:
            ap.error("--fuzz-v157 needs --cert")
        for k in range(a.fuzz_v157 if not fails else 0):
            p = os.path.join(td, f"fuzz157_{k}.txt")
            fuzz_v157_policy(rng10, p)
            fails += check_hook_line(a.vdp, a.cert, p, stats)
            if not fails and parse_policy.hook is not None:
                fails += check_policy(a.vdp, p, rng10, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_157_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.58 step 1: policies with hook gemini lines and their gateways, from their own stream
        rng11 = random.Random(a.seed * 7919 + 158)
        if a.fuzz_v158 and not a.cert:
            ap.error("--fuzz-v158 needs --cert")
        for k in range(a.fuzz_v158 if not fails else 0):
            p = os.path.join(td, f"fuzz158_{k}.txt")
            fuzz_v158_policy(rng11, p)
            fails += check_hook_line(a.vdp, a.cert, p, stats)
            if not fails and parse_policy.hook is not None:
                fails += check_policy(a.vdp, p, rng11, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_158_{k}.txt")
                with open(p, encoding="utf-8") as src, open(keep, "w", encoding="utf-8") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.60 step 1: policies with hook agent-gateway lines and their gateways, from their own stream
        rng12 = random.Random(a.seed * 7919 + 160)
        if a.fuzz_v160 and not a.cert:
            ap.error("--fuzz-v160 needs --cert")
        for k in range(a.fuzz_v160 if not fails else 0):
            p = os.path.join(td, f"fuzz160_{k}.txt")
            fuzz_v160_policy(rng12, p)
            fails += check_hook_line(a.vdp, a.cert, p, stats)
            if not fails and parse_policy.hook is not None:
                fails += check_policy(a.vdp, p, rng12, a.queries, stats, a.verbose, a.cert)
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_160_{k}.txt")
                with open(p, encoding="utf-8") as src, open(keep, "w", encoding="utf-8") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
        # v1.51 step 1: policies with max_count= and single_use, from their own stream
        rng6 = random.Random(a.seed * 7919 + 150)
        if a.fuzz_v151 and not a.cert:
            ap.error("--fuzz-v151 needs --cert")
        for k in range(a.fuzz_v151 if not fails else 0):
            p = os.path.join(td, f"fuzz151_{k}.txt")
            fuzz_cap_policy(rng6, p)
            before = stats["policies"]
            fails += check_policy(a.vdp, p, rng6, a.queries, stats, a.verbose, a.cert)
            if not fails and stats["policies"] > before:
                parse_policy(p)
                check_caps(a.vdp, a.cert, p, fails)
                stats["v151_policies"] = stats.get("v151_policies", 0) + 1
                stats["v151_capped"] = stats.get("v151_capped", 0) + len(parse_policy.caps) + bool(parse_policy.unknown_cap)
            elif not fails:
                stats["v151_rejected"] = stats.get("v151_rejected", 0) + 1
            if fails and not a.verbose:
                keep = os.path.join(tempfile.gettempdir(), f"vdp_fail_151_{k}.txt")
                with open(p, encoding="latin-1") as src, open(keep, "w", encoding="latin-1") as dst:
                    dst.write(src.read())
                fails.append(f"(failing fuzz policy saved to {keep})")
                break
    total = stats["reach"] + stats["reach_forced_checked"] + stats["ground"] + stats["symbolic"]
    print(f"smt_crosscheck: {stats['policies']} policies ({stats['string_policies']} with "
          f"suffix/contains/glob rules, {stats['request_policies']} with request rules, {stats['launch_policies']} with launches, {stats['open_as_agent_policies']} opening as the agent; "
          f"{stats.get('mcp_policies', 0)} with mcp rules, {stats.get('subject_policies', 0)} with confined subjects; "
          f"{stats['rejected_policies']} rejected by both parsers), "
          f"{total} checks: {stats['reach']} reachability (+{stats['reach_forced_checked']} "
          f"automaton-search re-checks), {stats['ground']} ground, {stats['symbolic']} "
          f"symbolic-flag; {stats['witnesses']} witnesses confirmed by the solver")
    reasons = ", ".join(f"{k[len('reach_unknown_'):]} {v}" for k, v in sorted(stats.items())
                        if k.startswith("reach_unknown_")) or "none"
    print(f"smt_crosscheck: reachability UNKNOWN by reason: {reasons}")
    print(f"smt_crosscheck: string reachability decided by derivatives {stats['reach_regex']} "
          f"times, solver regex conclusive on {stats['reach_regex'] - stats['reach_solver_inconclusive']} "
          f"(inconclusive {stats['reach_solver_inconclusive']}: model past the length bound or "
          f"timeout); procedure bound hits {stats['bound_seen']} (verdicts), "
          f"{stats['reach_unknown']} (reachability); conservative UNKNOWN answers at a "
          f"budget: {stats['reach_unknown'] + stats['bound_unknown']}")
    if a.cert:
        print(f"smt_crosscheck: certificates: {stats['certs_emitted']} emitted by the procedure "
              f"and accepted, {stats['certs_forged']} forged claims and "
              f"{stats['certs_shadowed']} claims shadowed by an earlier rule rejected, "
              f"{stats['certs_mutated']} mutated witnesses judged as the definition says; "
              f"{stats['cert_holds']} rule/string matches agree with the oracle")
    if a.fuzz_v146:
        g = stats.get
        print(f"smt_crosscheck: v1.46 labels: {g('v146_policies', 0)} policies ({g('v146_rejected', 0)} rejected by "
              f"all three parsers), {g('v146_ground', 0)} ground and {g('v146_symbolic', 0)} symbolic-flag "
              f"decisions with held sets; certificates {g('v146_certs_ok', 0)} accepted and "
              f"{g('v146_certs_refused', 0)} refused as the definition says; {g('v146_dead', 0)} DEAD rules "
              f"confirmed under every held set; witnesses {g('v146_witness_confirmed', 0)} confirmed under "
              f"some held set, {g('v146_witness_some_held_set', 0)} from the over-approximation")
    if a.fuzz_v148:
        g = stats.get
        print(f"smt_crosscheck: v1.48 arguments: {g('v148_policies', 0)} policies ({g('v148_rejected', 0)} rejected by "
              f"all three parsers), {g('args_policies', 0)} policies whose three readings of the arguments agree; "
              f"{g('v148_pointers', 0)} pointer sets and {g('v148_objects', 0)} objects the procedure and the "
              f"oracle build alike ({g('v148_checker_pointers', 0)} pointer sets the checker reads alike too); "
              f"{g('v148_narrowed', 0)} narrowings alike, {g('v148_narrow_checked', 0)} judged by the checker as the "
              f"definition says; "
              f"{g('v148_calls', 0)} calls with arguments decided alike, {g('v148_by_arg_satisfied', 0)} allowed and "
              f"{g('v148_by_arg_unsatisfied', 0)} refused by a rule naming arguments")
    if any(k.startswith("v152_") for k in stats):
        g = stats.get
        print(f"smt_crosscheck: v1.52 arguments' reachability: {g('v152_policies', 0)} policies of the v1.52 "
              f"stream ({g('v152_rejected', 0)} rejected); {g('v152_solver', 0)} rules whose arguments constrain "
              f"decided by the solver on calls: {g('v152_reachable', 0)} REACHABLE and {g('v152_dead', 0)} DEAD "
              f"alike, {g('v152_witnesses', 0)} witnesses falling to their rule; "
              f"{sum(v for k, v in stats.items() if k.startswith('v152_unknown_'))} not decided at a budget; "
              f"solver inconclusive {g('v152_solver_inconclusive', 0)}")
    if any(k.startswith("v153_") for k in stats):
        g = stats.get
        print(f"smt_crosscheck: v1.53 covering lines: {g('v153_decided_by', 0)} DEAD rules' decided_by agree "
              f"with the solver ({g('v153_decided_by_partial', 0)} of them marked not complete, a subset); "
              f"solver inconclusive {g('v153_decided_by_inconclusive', 0)}")
    if stats.get("v154_calls") or stats.get("v154_calls_now") or any(k.startswith("v154_unknown") for k in stats):
        g = stats.get
        print(f"smt_crosscheck: v1.54 comparisons and time: {g('v154_calls_now', 0) + g('v154_calls', 0)} calls to "
              f"tools with such rules decided alike ({g('v154_calls_now', 0)} carrying @now; "
              f"{g('v154_by_compare', 0)} decided by a rule that compares); not decided, each not DEAD without them: "
              f"{g('v154_unknown_compares_arguments', 0)} compare arguments, {g('v154_unknown_compares_time', 0)} the "
              f"time, {g('v154_unknown_earlier_compares', 0)} behind an earlier rule that compares; "
              f"{g('v154_now_refused', 0)} certificates on objects with @now misplaced refused by the checker; "
              f"{g('v154_proposals', 0) + g('v154_proposals_compare', 0)} proposals of step_up rules with arguments "
              f"alike ({g('v154_proposals_compare', 0)} of rules that compare)")
    if a.fuzz_v151:
        g = stats.get
        print(f"smt_crosscheck: v1.51 caps: {g('v151_policies', 0)} policies ({g('v151_rejected', 0)} rejected by "
              f"all three parsers), {g('v151_capped', 0)} capped lines read alike by all three")
    if a.fuzz_v155:
        g = stats.get
        print(f"smt_crosscheck: v1.55 hook lines: {g('v155_policies', 0)} policies ({g('v155_rejected', 0)} "
              f"rejected by all three parsers), {g('v155_hook', 0)} with a hook line read alike by all three "
              f"and decided alike")
    if a.fuzz_v156:
        g = stats.get
        print(f"smt_crosscheck: v1.56 hook copilot lines: {g('v156_copilot', 0)} read alike by all three and "
              f"decided alike ({g('v155_rejected', 0)} policies rejected by all three); {g('v156_types', 0)} tool "
              f"types mapped alike ({g('v156_mapped', 0)} to an address)")
    if a.fuzz_v157:
        g = stats.get
        print(f"smt_crosscheck: v1.57 hook chatgpt lines: {g('v157_chatgpt', 0)} read alike by all three and "
              f"decided alike ({g('v155_rejected', 0)} policies rejected by all three); {g('v157_routes', 0)} "
              f"gateway routes alike")
    if a.fuzz_v158:
        g = stats.get
        print(f"smt_crosscheck: v1.58 hook gemini lines: {g('v158_gemini', 0)} read alike by all three and "
              f"decided alike ({g('v155_rejected', 0)} policies rejected by all three); {g('v158_routes', 0)} "
              f"gateway routes alike")
    if a.fuzz_v160:
        g = stats.get
        print(f"smt_crosscheck: v1.60 hook agent-gateway lines: {g('v160_agw', 0)} read alike by all three and "
              f"decided alike ({g('v155_rejected', 0)} policies rejected by all three)")
    for fl in fails[:40]:
        print("  DISAGREE", fl)
    print(f"smt_crosscheck: {'PASS' if not fails else 'FAIL'} "
          f"({len(fails)} disagreement{'s' if len(fails) != 1 else ''})")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
