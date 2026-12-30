#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1.61 (D9): what the node agent's JSON reader (node_json.c) takes and
reads, compared with Python's json on the same documents.

    node_json_compare.py ./tests/node_json_fuzz [N]

N mutated documents (100000 by default) and the ones listed below. The rules
node_json.h adds to RFC 8259 are applied to Python's result here: UTF-8 with
no byte-order mark, no lone surrogate, nesting to 32, at most 512 members an
object, a member name under 4096 bytes, without a NUL, and not given twice
(ASCII case folded, U+017F as s, U+212A as k). 0, or 1 with each difference."""
import json
import re
import struct
import subprocess
import sys

PATHS = [["pid"], ["fds", 0], ["state", "id"], ["state", "pid"], ["state", "bundle"], ["process", "args", 0],
         ["process", "args", 1], ["annotations", "varek.dev/policy"], [""]]
STR = 64                                        # node_json_fuzz.c's
FOLD = str.maketrans({**{chr(c): chr(c + 32) for c in range(65, 91)}, "\u017f": "s", "\u212a": "k"})


class Refused(Exception):
    pass


class Num(str):
    """A number, as written."""


def text(s):
    try:
        return s.encode("utf-8")
    except UnicodeEncodeError:
        raise Refused("a lone surrogate") from None


def members(pairs):
    out = {}
    seen = set()
    if len(pairs) > 512:
        raise Refused("too many members")
    for k, v in pairs:
        if len(text(k)) >= 4096 or "\0" in k:
            raise Refused("a name too long, or with a NUL")
        f = k.translate(FOLD)
        if f in seen:
            raise Refused("a name given twice")
        seen.add(f)
        out[k] = v
    return out


def constant(_):
    raise Refused("not JSON's")


def depth(v):
    if isinstance(v, dict):
        return 1 + max(map(depth, v.values()), default=0)
    if isinstance(v, list):
        return 1 + max(map(depth, v), default=0)
    if isinstance(v, str) and not isinstance(v, Num):
        text(v)
    return 0


def expect(doc):
    try:
        t = doc.decode("utf-8")
        if t.startswith("\ufeff"):
            return "refused"
        v = json.loads(t, object_pairs_hook=members, parse_constant=constant, parse_int=Num, parse_float=Num)
        if depth(v) > 32:
            return "refused"
    except (Refused, ValueError):               # ValueError: json's and the decoder's own
        return "refused"
    out = ["ok"]
    for p in PATHS:
        x = v
        for k in p:
            if isinstance(k, int) and isinstance(x, list) and k < len(x):
                x = x[k]
            elif isinstance(k, str) and isinstance(x, dict) and k in x:
                x = x[k]
            else:
                out.append("-")
                break
        else:
            if isinstance(x, Num):
                n = re.fullmatch(r"0|-?[1-9][0-9]*", x) and len(x) < 32 and -2**63 <= int(x) < 2**63
                out.append("i" + x if n else "v")
            elif isinstance(x, str):
                b = x.encode()
                out.append("s" + b.hex() if len(b) < STR and b"\0" not in b else "v")
            else:
                out.append("v")
    return " ".join(out)


def nest(n):
    return b"[" * n + b"]" * n


LISTED = [b"", b" ", b"null", b"0", b"-0", b"00", b"-", b"1.", b".5", b"1e", b"1E+05", b'""', b'"', b'"\\u00"',
          b'"\\ud83d\\ude00"', b'"\\ud83d\\u0041"', b'"\t"', b"NaN", b"Infinity", b"-Infinity", b"nul", b"[1,]", b"{,}",
          b'{"pid":1}x', b'{"pid":1,"pid":2}', b'{"pid":1,"PID":2}', b'{"ps":1,"p\xc5\xbf":2}', b'{"k":1,"\xe2\x84\xaa":2}',
          b'{"\\u0070id":7}', b'{"PID":7}', b'{"pid":9223372036854775807}', b'{"pid":9223372036854775808}', b'{"pid":-0}',
          b'{"pid":1e3}', b'{"pid":"a\\u0000b"}', b'{"a\\u0000":1}', b'\xef\xbb\xbf{}', b'"\xed\xa0\x80"', b'"\xc0\x80"',
          b'"\xf4\x90\x80\x80"', b'"\xf4\x8f\xbf\xbf"', nest(32), nest(33), b'{"a":' * 32 + b"1" + b"}" * 32,
          b'{"a":' * 33 + b"1" + b"}" * 33, b'{"' + b"n" * 4095 + b'":1}', b'{"' + b"n" * 4096 + b'":1}',
          b"{" + b",".join(b'"%d":0' % i for i in range(512)) + b"}",
          b"{" + b",".join(b'"%d":0' % i for i in range(513)) + b"}",
          b'{"state":{"id":"' + b"x" * 63 + b'"}}', b'{"state":{"id":"' + b"x" * 64 + b'"}}',
          b'{"fds":[]}', b'{"fds":{"0":"a"}}', b'{"process":{"args":["a"]}}', b'{"":[1]}']


def main():
    tool, n = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "100000"
    made = subprocess.run([tool, "make", n], stdout=subprocess.PIPE, check=True).stdout
    docs, i = list(LISTED), 0
    while i < len(made):
        k = struct.unpack_from("<I", made, i)[0]
        docs.append(made[i + 4:i + 4 + k])
        i += 4 + k
    r = subprocess.run([tool, "read"], input=b"".join(struct.pack("<I", len(d)) + d for d in docs),
                       stdout=subprocess.PIPE, check=True).stdout.decode().splitlines()
    if len(r) != len(docs):
        sys.exit("node_json_compare: %d documents, %d answers" % (len(docs), len(r)))
    bad = ok = 0
    for d, got in zip(docs, r):
        want = expect(d)
        ok += want != "refused"
        if got != want:
            bad += 1
            if bad <= 20:
                print("  %r\n    node_json: %s\n    Python:    %s" % (d[:300], got[:200], want[:200]))
    print("node_json_compare: %d documents, %d taken, %d refused; %d read differently" % (len(docs), ok, len(docs) - ok, bad))
    return 1 if bad or not 0 < ok < len(docs) else 0


if __name__ == "__main__":
    sys.exit(main())
