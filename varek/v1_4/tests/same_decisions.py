#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1.61 (docs/security/v1.61-production-readiness.md, D11): what decides, and
what checks a decision, are v1.60.0's, comments aside. v1.61 changes how the
node agent runs, and nothing it says.

tests/same_decisions_v1600.json has the SHA-256, at the tag v1.60.0, of every
C file of the Warden, its helpers, the decision procedure and the checkers
with its comments taken out and its spaces made one, of the audit, and of the
data they read. This holds the checkout to it. Allowed to differ:

  - the release's own number (VDP_WARDEN_REL_MINOR, VDP_WARDEN_PATCH);
  - NODE, the files that are the node agent, and the three others that changed
    with it, each with why. Their decisions are asked of the same procedure.

    same_decisions.py            check (exit 1, naming what differs)
    same_decisions.py --write    write the list again from the tag, in git

It holds for release 1.61. A release after it says so, and passes: what it
needs is a design's to say.
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import same_warden as sw  # noqa: E402

LIST = os.path.join(sw.HERE, "tests", "same_decisions_v1600.json")
TAG = "v1.60.0"
NUMBER = re.compile(rb"(?m)^(#define VDP_WARDEN_(?:REL_MINOR|PATCH)) \d+")
NODE = {
    "varek/v1_4/warden_node.inc.c": "the node agent",
    "varek/v1_4/node_json.c": "its reader of the runtime's JSON, now a file of its own to be fuzzed",
    "varek/v1_4/node_json.h": "the same",
    "varek/v1_4/warden.c": "under the node agent, a file's facts are written to the agent as the agent's own user",
    "varek/v1_4/warden_oci.c": "a pod's filter, as the runtime is given it: before grammar 1.29 the kernel refuses "
                                "prctl(PR_SET_VMA) itself, where the node agent did (the start that never ended, D7)",
    "varek/v1_4/warden_stub.inc.c": "a pod's loopback, up already, is left as it is (the node agent has no CAP_NET_ADMIN)",
}
AUDIT = "varek/v1_4/tools/varek_audit.py"
# a string or character, kept; or a comment, taken out
TOKEN = re.compile(rb'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*', re.S)


def code(data):
    """a C file with no comments, each run of spaces one"""
    out = TOKEN.sub(lambda m: b" " if m.group().startswith((b"/*", b"//")) else m.group(), data)
    return b" ".join(out.split())


def digest(path, data):
    if path.endswith("/smt_decide.h"):
        data, n = NUMBER.subn(rb"\1 N", data)
        if n != 2:
            raise SystemExit("same_decisions: smt_decide.h has not the two numbers of its release")
    if path.endswith((".c", ".h")):
        data = code(data)
    return hashlib.sha256(data).hexdigest()


def ours(n):
    return n == AUDIT or bool(sw.OURS.fullmatch(n)) and not n.endswith("/Makefile") and n not in NODE


def at_tag():
    names = [n for n in sw.git("ls-tree", "-r", "--name-only", TAG).decode().split("\n") if ours(n)]
    return {n: digest(n, sw.git("show", f"{TAG}:{n}")) for n in names}


def here():
    out = {}
    for d in ("varek/v1_4", "varek/v1_4/checker", "varek/v1_4/tools", "varek/v1_4/data", "v1_6", "v1_7"):
        for f in sorted(os.listdir(os.path.join(sw.REPO, d))):
            n = f"{d}/{f}"
            if ours(n) and os.path.isfile(os.path.join(sw.REPO, n)):
                with open(os.path.join(sw.REPO, n), "rb") as fh:
                    out[n] = digest(n, fh.read())
    return out


def main(argv):
    if argv == ["--write"]:
        with open(LIST, "w", encoding="utf-8") as fh:
            json.dump(at_tag(), fh, indent=0, sort_keys=True)
            fh.write("\n")
        return 0
    with open(os.path.join(sw.HERE, "smt_decide.h"), encoding="utf-8") as fh:
        minor = int(re.search(r"(?m)^#define VDP_WARDEN_REL_MINOR (\d+)$", fh.read()).group(1))
    if minor > 61:
        print(f"same_decisions: this is release 1.{minor}; v1.61's D11 was for 1.61")
        return 0
    with open(LIST, encoding="utf-8") as fh:
        want = json.load(fh)
    got = here()
    bad = [f"{n}: {'new' if n not in want else 'gone' if n not in got else 'changed'} since {TAG}"
           for n in sorted(set(want) | set(got)) if want.get(n) != got.get(n)]
    for d in bad:
        print("  " + d)
    print(f"same_decisions: {len(want)} files, " + (f"{len(bad)} not {TAG}'s (D11)" if bad else f"all {TAG}'s, comments aside"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
