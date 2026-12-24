#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1580_soak.py: test_v1580.sh section 11: the soak's memory check
(tests/soak_shared/soak_memory.py, docs/security/v1.58-gemini-enterprise.md,
D13) on samples made here and on those of v1.57.0's 24-hour soak: it fails a
Warden that rose by more than 1 MB after the first quarter, or that has no
samples to the end, and no other.

    v1580_soak.py WORKDIR
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "soak_shared"))
import soak_memory  # noqa: E402

OUT = os.path.abspath(sys.argv[1])
os.makedirs(OUT, exist_ok=True)
fails = n = 0


def check(label, ok, detail=""):
    global fails, n
    n += 1
    print(f"  {'PASS' if ok else 'FAIL'}   {label}{'' if ok else ': ' + str(detail)[:600]}")
    fails += not ok


def steps(text, count=144):
    """'1:100 5:120': the value from each of those samples on"""
    at = dict((int(a), int(b)) for a, b in (x.split(":") for x in text.split()))
    out, v = [], None
    for i in range(1, count + 1):
        v = at.get(i, v)
        out.append(v)
    return out


def judge(cols, wardens, hours=24, interval=60, every=600, raw=None):
    p = os.path.join(OUT, "rss.tsv")
    with open(p, "w") as f:
        if raw is not None:
            f.write(raw)
        else:
            f.write("\t".join(["t", *cols]) + "\n")
            for i in range(max(len(v) for v in cols.values())):
                f.write("\t".join([str(1_790_000_000 + i * every)] + [
                    str(v[i]) if i < len(v) and v[i] is not None else "" for v in cols.values()]) + "\n")
    said, problems = [], []
    soak_memory.judge(p, said.append, problems, "X", wardens, hours, interval)
    return problems, "\n".join(said)


print("== 11. the soak's memory check (D13) ==")
W = ["warden_x"]
p, s = judge({"warden_x": steps("1:12000 3:16000 30:20000")}, W)
check("a Warden that takes its memory in the first quarter and keeps it: passes", not p and "+0 kB since" in s, (p, s))
p, _ = judge({"warden_x": steps("1:12000 3:18000 50:18500 140:19024")}, W)
check("... or that rises by exactly 1 MB after it: passes", not p, p)
p, _ = judge({"warden_x": steps("1:12000 3:18000 50:18500 140:19025")}, W)
check("... by 1 kB more: fails, the rise and both values named",
      len(p) == 1 and "rose by 1025 kB" in p[0] and "18000 kB" in p[0] and "19025 kB" in p[0], p)
p, _ = judge({"warden_x": [12000 + 10 * i for i in range(144)]}, W)
check("a slow leak, 10 kB a sample: fails", len(p) == 1 and "rose by 1070 kB" in p[0], p)
p, _ = judge({"warden_x": steps("1:18000 60:30000 140:18000")}, W)
check("a rise that is given back by the end: passes (what is judged is the end)", not p, p)
p, _ = judge({"warden_x": steps("1:12000 3:18000 50:20000 144:0")}, W)
check("a rise, the last sample 0 kB as the Warden ended: fails (0 is no sample)",
      len(p) == 1 and "rose by 2000 kB" in p[0], p)
p, s = judge({"warden_x": steps("1:18000"), "front_x": steps("1:20000 100:60000")}, W)
check("another process that grew: reported with a note, not failed", not p and "it grew by 40000 kB" in s, (p, s))
D157 = {"warden_d": steps("1:17900 2:17980 3:18064 4:18144 53:18240 104:19532"),
        "warden_h": steps("1:11632 2:14976 3:18096 17:18160 34:18192 36:18196 99:18312 144:18396"),
        "warden_j": steps("1:12740 2:16164 9:16168 25:19268 27:19276 34:20408")}
p, _ = judge(D157, list(D157))
check("v1.57.0's 24-hour soak: run D's Warden fails, 1,388 kB in its last three quarters (its table of approvals, "
      "bounded since step 1); H's and J's pass", len(p) == 1 and "warden_d's memory rose by 1388 kB" in p[0], p)
p, _ = judge({"warden_x": steps("1:18000", 100)}, W)
check("samples that end at two thirds of the run: fails, not judged from them", len(p) == 1 and "can't be judged" in p[0],
      p)
p, _ = judge({"warden_x": steps("1:18000"), "warden_y": [None] * 144}, ["warden_x", "warden_y", "warden_z"])
check("a Warden with no samples, or no column: fails", len(p) == 2 and "warden_y" in p[0] and "warden_z" in p[1], p)
p, _ = judge({}, W, raw="")
q, _ = judge({}, W, raw="t\twarden_x\nnot a time\t1\n")
check("an empty or malformed file: fails", len(p) == len(q) == 1, (p, q))
p, s = judge({"warden_x": steps("1:12000 9:19000", 12)}, W, hours=0.1, interval=3, every=30)
check("a trial of 120 turns: reported, and said not to be judged", not p and "reported, not judged" in s, (p, s))
p, s = judge({"warden_x": steps("1:12000 9:19000", 12)}, W, hours=0.1, interval=0.25, every=30)
check("... of 1,440 turns in the same six minutes: judged, and fails", len(p) == 1 and "rose by 7000 kB" in p[0], (p, s))
print()
print(f"v1580_soak: {n} checks, {'all passed' if not fails else 'FAILED'}")
sys.exit(1 if fails else 0)
