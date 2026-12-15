#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1.54 (docs/security/v1.54-arg-compare.md, D9): the third and fourth
readers of an RFC 3339 time, the audit's (tools/varek_audit.py) and the
cross-check oracle's (tools/smt_crosscheck.py), on the strings
time_fuzz_test emits with the C readers' agreed reading of each: each
Python reader must read a time where they do, and the same instant.

    v1540_time_fuzz.py ./tests/time_fuzz_test N
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import smt_crosscheck  # noqa: E402
import varek_audit  # noqa: E402


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: v1540_time_fuzz.py TIME_FUZZ_TEST N")
    out = subprocess.run([sys.argv[1], "emit", sys.argv[2]], capture_output=True, text=True)
    sys.stderr.write(out.stderr)
    if out.returncode != 0:
        sys.exit("v1540_time_fuzz: the C readers disagree (above)")
    n = read = bad = 0
    for line in out.stdout.splitlines():
        f = line.split("\t")
        s = bytes.fromhex("" if f[0] == "." else f[0]).decode("latin-1")
        want = None if f[1] == "-" else (int(f[1]), int(f[2]))
        n += 1
        read += want is not None
        for name, got in (("the audit", varek_audit.rfc3339_instant(s)), ("the oracle", smt_crosscheck.rfc3339(s))):
            if got != want:
                bad += 1
                if bad <= 5:
                    print(f"v1540_time_fuzz: {name} reads {s!r} as {got}, the C readers as {want}", file=sys.stderr)
    print(f"v1540_time_fuzz: {n} strings ({read} times), the audit's and the oracle's readings against the C "
          f"readers': {bad} disagreements")
    if n != int(sys.argv[2]):
        sys.exit("v1540_time_fuzz: fewer strings than asked for")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
