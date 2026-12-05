#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""A stand-in for `varek` in the demo server's tests: `demo` prints what
`varek demo` prints (secops with --you-approve: the held call, then it waits
for `approve` or `deny`) and leaves an evidence folder of the same shape;
`approve` and `deny` answer it. Its answers are files beside this script."""
import json
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BOX = os.path.join(HERE, ".fake_varek")


def demo(argv):
    scenario = argv[0]
    out = argv[argv.index("--out") + 1]
    you = "--you-approve" in argv
    run, pid = secrets.token_hex(16), secrets.token_hex(8)
    ev = os.path.join(out, "%s-20261205-000000" % scenario)
    os.makedirs(os.path.join(ev, "later"))
    print()
    print("VAREK demo: %s   (an illustrative scenario: synthetic data, a scripted agent, no AI model)" % scenario,
          flush=True)
    print("  Policy: the Core pack, unchanged", flush=True)
    decision = None
    if you:
        os.makedirs(BOX, exist_ok=True)
        print()
        print("  The agent's call is held at the kernel, waiting for a person.")
        print("  In a second terminal, run as root:")
        print("      sudo varek pending %s" % run)
        print("      sudo varek approve %s %s --reason \"isolation confirmed\"" % (run, pid))
        print("  or  sudo varek deny %s %s" % (run, pid))
        print("  (it is refused if nobody answers within 120 seconds)", flush=True)
        wait = float(os.environ.get("FAKE_WAIT", "8"))
        t0 = time.time()
        while time.time() - t0 < wait:
            for d in ("approve", "deny"):
                if os.path.exists(os.path.join(BOX, "%s.%s" % (pid, d))):
                    decision = d
            if decision:
                break
            time.sleep(0.05)
    for f in ("warden", "warden.pub", "policy.txt", "verdicts.log", "anchor"):
        with open(os.path.join(ev, f), "w") as fh:
            fh.write("PRIVATE KEY\n" if f == "warden" else "%s\n" % f)
    with open(os.path.join(ev, "later", "verdicts.log"), "w") as fh:
        fh.write(json.dumps({"event": "run_start", "run": run}) + "\n")
    for f in ("policy.txt", "anchor", "warden.pub", "policy_loosened.txt", "refusal_deleted.log",
              "refusal_rewritten.log"):
        with open(os.path.join(ev, "later", f), "w") as fh:
            fh.write("%s\n" % f)
    print()
    print("  #  What the agent tried                                                 VAREK")
    if you:
        print("  5  Isolate production server fin-db-02                                  HELD")
        print("     %s" % {"approve": "approved by root     SATISFIED ran, with the approval on record",
                           "deny": "not approved (denied) UNSATISFIED refused",
                           None: "not approved (timeout) UNSATISFIED refused"}[decision])
    print("  Evidence kept in %s. To audit it again yourself:" % ev)
    print("    cd %s/later && python3 /opt/varek/tools/varek_audit.py --checker /opt/varek/tools/vdp_cert_check \\" % ev)
    print("        --policy policy.txt --pubkey warden.pub --anchor anchor verdicts.log")
    print("  DEMO RESULT: PASS  (6 of 6 steps, 4 of 4 proof checks as expected)", flush=True)
    return 0


def answer(kind, argv):
    run, pid = argv[0], argv[1]
    assert len(run) == 32 and len(pid) == 16 and argv[2] == "--reason"
    with open(os.path.join(BOX, "%s.%s" % (pid, kind)), "w") as fh:
        fh.write(argv[3])
    print("OK %s: %s" % (run[:8], kind))
    return 0


if __name__ == "__main__":
    cmd, rest = sys.argv[1], sys.argv[2:]
    sys.exit(demo(rest) if cmd == "demo" else answer(cmd, rest))
