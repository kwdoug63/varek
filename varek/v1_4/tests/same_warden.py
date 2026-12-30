#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1.59 (docs/security/v1.59-secops-feed.md, D10): the Warden, its helpers
and the checkers are v1.58.0's, so v1.59.0 is released with no 24-hour soak.

tests/same_warden_v1580.json has the SHA-256, at the tag v1.58.0, of every C
file they're built from, of the data they're installed with, and of the part
of the Makefile that builds them. This holds the checkout to it. The one
difference allowed is the release's own number, VDP_WARDEN_REL_MINOR.

v1.59.1 is a security fix to the node agent. The files it changes are named in
V1591, each held to its own SHA-256 there; every other one is still v1.58.0's.

    same_warden.py            check (exit 1, naming what differs)
    same_warden.py --write    write the list again from the tag, in git

It holds for releases 1.58 and 1.59. A release after them says so, and passes:
what it needs is a design's to say.
"""
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(HERE))
LIST = os.path.join(HERE, "tests", "same_warden_v1580.json")
TAG = "v1.58.0"
V1591 = {
    # the release's patch number
    "varek/v1_4/smt_decide.h":
        "99a4ae95043496199852b7284ec1c39cd6a0be32dc622a161ea3f75a5159fe6c",
    # the fix
    "varek/v1_4/warden_node.inc.c":
        "dfcf098bcf18a8261a8a3bbdee808080f3f0a5631feb55a3560ef319aafb9edf",
    # a comment
    "v1_6/execution_plan.h":
        "92fe60d6b8c01ff31b424a7587288833249511bcfd4effb4f560caf3cf54f97b",
    # a comment
    "v1_6/plan_evaluator.c":
        "42f2904fbaa7bb3dcb3dd010077fb038fb7c60e0924b8943103e335704061e91",
    # a comment
    "v1_7/plan_dataflow.h":
        "e655437e5081e4272d96b107a5c25993084ae82d0af4975b08e3b1d8bca2b4c6",
    # a comment
    "varek/v1_4/warden.c":
        "2aca03baac59d2d1c1435d474c82dfcc28400330ff61bc7e7b63f3eb52e2c1c0",
}
MINOR = re.compile(rb"(?m)^(#define VDP_WARDEN_REL_MINOR) \d+$")
OURS = re.compile(r"(?:varek/v1_4/(?:checker/|tools/)?[^/]+\.[ch]|v1_[67]/[^/]+\.[ch]|varek/v1_4/data/[^/]+|varek/v1_4/Makefile)")


def digest(path, data):
    if path.endswith("/smt_decide.h"):
        data, n = MINOR.subn(rb"\1 N", data)
        if n != 1:
            raise SystemExit("same_warden: smt_decide.h has no one VDP_WARDEN_REL_MINOR")
    if path.endswith("/Makefile"):                       # what builds the programs; then come the suites and install
        data, sep, _ = data.partition(b"\ntest-v112:")
        if not sep:
            raise SystemExit("same_warden: the Makefile has no test-v112, which ends the part that builds")
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.run(["git", "-C", REPO, *args], check=True, capture_output=True).stdout


def at_tag():
    names = [n for n in git("ls-tree", "-r", "--name-only", TAG).decode().split("\n") if OURS.fullmatch(n)]
    return {n: digest(n, git("show", f"{TAG}:{n}")) for n in names}


def here():
    out = {}
    for d in ("varek/v1_4", "varek/v1_4/checker", "varek/v1_4/tools", "varek/v1_4/data", "v1_6", "v1_7"):
        for f in sorted(os.listdir(os.path.join(REPO, d))):
            n = f"{d}/{f}"
            if OURS.fullmatch(n) and os.path.isfile(os.path.join(REPO, n)):
                with open(os.path.join(REPO, n), "rb") as fh:
                    out[n] = digest(n, fh.read())
    return out


def differences(want, got):
    return [f"{n}: {'new' if n not in want else 'gone' if n not in got else 'changed'} since {TAG}"
            for n in sorted(set(want) | set(got)) if want.get(n) != got.get(n)]


def main(argv):
    if argv == ["--write"]:
        with open(LIST, "w", encoding="utf-8") as fh:
            json.dump(at_tag(), fh, indent=0, sort_keys=True)
            fh.write("\n")
        return 0
    with open(os.path.join(HERE, "smt_decide.h"), encoding="utf-8") as fh:
        minor = int(re.search(r"(?m)^#define VDP_WARDEN_REL_MINOR (\d+)$", fh.read()).group(1))
    if minor > 59:
        print(f"same_warden: this is release 1.{minor}; v1.59's D10 was for 1.59")
        return 0
    with open(LIST, encoding="utf-8") as fh:
        want = json.load(fh)
    bad = differences({**want, **V1591}, here())
    for d in bad:
        print("  " + d)
    print(f"same_warden: {len(want)} files, " + (f"{len(bad)} neither {TAG}'s nor what v1.59.1 names: such a release needs its 24-hour soak (D10)"
                                                if bad else f"all {TAG}'s but the {len(V1591)} v1.59.1 changes"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
