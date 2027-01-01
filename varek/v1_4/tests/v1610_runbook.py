#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1610_runbook.py — v1.61 (D8): docs/operations/runbook.md's commands, run
in its order on a cluster with the charts installed and the pod it names
(v1610_upgrade_kind.sh makes both).

  python3 varek/v1_4/tests/v1610_runbook.py [--list] --team NAMESPACE --pod POD [--out DIR]

Each ```sh block follows a comment that says what CI does with it:
  <!-- ci: names -->         the pod's names: set here, not as written
  <!-- ci: run [retry] [expect="REGEX"] -->   run; exits 0, and prints REGEX
  <!-- ci: agent-again -->   run, AGENT looked up again before and after it
  <!-- ci: last ... -->      run, after everything else
  <!-- ci: upgrade-test -->  run by v1610_upgrade_kind.sh, with its own charts
or says, in its first line, that it is for the node. A block with neither
fails, so that none is added that nothing has run.

The blocks run in one shell, in a directory of OUT's from which the paths they
name are the repository's. Exit status 1 if one failed."""
import argparse
import os
import re
import subprocess
import sys
import textwrap

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
PAGE = os.path.join(ROOT, "docs/operations/runbook.md")


def blocks(text):
    """each ```sh block: (line, what CI does, retry, the pattern, its text)"""
    out = []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        if lines[i].strip() == "```sh":
            at = i + 1
            j = i + 1
            while lines[j].strip() != "```":
                j += 1
            body = textwrap.dedent("\n".join(lines[i + 1:j]))
            m = re.fullmatch(r'\s*<!-- ci: (\S+)( retry)?(?: expect="(.*)")? -->', lines[i - 1])
            if m:
                out.append((at, m.group(1), bool(m.group(2)), m.group(3) or "", body))
            elif body.startswith("# on the node"):
                out.append((at, "node", False, "", body))
            else:
                out.append((at, "?", False, "", body))
            i = j
        i += 1
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="the blocks and what CI does with each; runs none")
    ap.add_argument("--team", default="team-a")
    ap.add_argument("--pod", default="agent")
    ap.add_argument("--out", default="/var/tmp/varek-runbook")
    a = ap.parse_args()
    bs = blocks(open(PAGE).read())
    fail = 0
    known = {"names", "run", "agent-again", "last", "upgrade-test", "node"}
    for at, how, _, _, body in bs:
        if a.list:
            print(f"runbook.md:{at}: {how}: {body.splitlines()[0][:90]}")
        if how not in known:
            print(f"  FAIL   runbook.md:{at}: a block that does not say how CI runs it")
            fail = 1
    if a.list or fail:
        return fail
    os.makedirs(a.out, exist_ok=True)
    os.makedirs(a.out + "/work", exist_ok=True)
    if not os.path.exists(a.out + "/work/varek"):
        os.symlink(ROOT + "/varek", a.out + "/work/varek")
    sh = subprocess.Popen(["bash"], stdin=subprocess.PIPE, text=True, cwd=a.out + "/work")
    done = a.out + "/done"
    if os.path.exists(done):
        os.unlink(done)
    os.mkfifo(done)

    def run(body, name):
        """a block in the one shell, its variables kept; (status, output)"""
        open(f"{a.out}/{name}.sh", "w").write(body + "\n")
        # (any command's failure is the block's, not its last one's alone)
        sh.stdin.write(f"ERR=0; trap 'ERR=$?' ERR; . '{a.out}/{name}.sh' > '{a.out}/{name}.out' 2>&1 < /dev/null; "
                       f"ST=$?; trap - ERR; [ $ST = 0 ] && ST=$ERR; echo $ST > '{done}'\n")
        sh.stdin.flush()
        st = int(open(done).read())
        return st, open(f"{a.out}/{name}.out", errors="replace").read()

    agent = next(b[4] for b in bs if b[4].startswith("AGENT="))
    order = [b for b in bs if b[1] != "last"] + [b for b in bs if b[1] == "last"]
    ran = 0
    for at, how, retry, want, body in order:
        if how in ("node", "upgrade-test"):
            print(f"  -      runbook.md:{at}: {'on the node' if how == 'node' else 'the upgrade test runs it'}")
            continue
        if how == "names":
            body = re.sub(r"(?m)^TEAM=.*$", f"TEAM={a.team}", re.sub(r"(?m)^POD=.*$", f"POD={a.pod}", body))
        if how == "agent-again":
            run(agent, "agent")
        for _ in range(30 if retry else 1):
            st, got = run(body, f"line-{at}")
            _, pat = run(f'printf %s "{want}"', "expect")
            ok = st == 0 and re.search(pat, got) is not None
            if ok or not retry:
                break
            subprocess.run(["sleep", "2"])
        if how == "agent-again" or "delete pod $AGENT" in body:
            run(agent, "agent")
        ran += 1
        print(f"  {'PASS' if ok else 'FAIL'}   runbook.md:{at}: {body.splitlines()[0][:80]}", flush=True)
        if not ok:
            fail = 1
            print(textwrap.indent(f"exit {st}; expected {pat!r}; its output:\n" + got[-1500:], "     "))
    sh.stdin.close()
    sh.wait()
    print(f"v1610_runbook.py: {'FAIL' if fail else 'PASS'} ({ran} blocks run)")
    return fail


sys.exit(main())
