# SPDX-License-Identifier: MIT
"""soak_memory.py: the soak's memory check, for every run (v1.58.0,
docs/security/v1.58-gemini-enterprise.md, D13).

A run fails if a Warden's resident memory rises by more than 1 MB (1,024 kB)
between the end of the run's first quarter and its end. Before that it is
warming up: the first turns of each kind take the memory it then keeps. Every other process is reported, as every process
was before v1.58.0.

rss.tsv has a line of names (t, then a process a column) and a line a sample
(seconds, then kB; empty, or 0 as it ends, once the process is gone). A run of fewer than 1,200
turns is reported and not judged: its first quarter is all warm-up (in v1.57.0's
24-hour soak, 1,440 turns, run J's Warden last rose at about turn 340, when
glibc placed a grant's working memory on new pages of its heap; since v1.58.0
that memory goes back to the kernel). In a run
that is judged, a Warden with no samples, or with samples that end early, fails.
"""
LIMIT_KB = 1024
MIN_TURNS = 1200


def judge(path, say, problems, label, wardens, hours, interval, indent=""):
    """rss.tsv at path: each process reported with say(); for each column of
    wardens, a line in problems if it rose too much, or can't be judged"""
    judged = hours * 3600 / interval >= MIN_TURNS
    try:
        lines = open(path).read().splitlines()
        head = lines[0].split("\t")
        rows = [ln.split("\t") for ln in lines[1:]]
        t = [int(r[0]) for r in rows]
    except (OSError, IndexError, ValueError):
        say(f"{indent}memory: no samples ({path})")
        if judged:
            problems.append(f"{label}: no memory samples to judge ({path})")
        return
    for i, name in enumerate(head[1:], 1):
        xs = [(t[k], int(r[i])) for k, r in enumerate(rows) if len(r) > i and r[i].isdigit() and int(r[i])]
        if not xs:
            continue
        kb = [x for _, x in xs]
        s = (f"{indent}memory, {name}: {kb[0]} kB at the start, {max(kb)} kB at most, {kb[-1]} kB at the end "
             f"({len(kb)} samples)")
        if name in wardens and judged:
            t0 = xs[0][0]
            quarter = next((x for at, x in xs if at >= t0 + hours * 900), None)
            if quarter is None or xs[-1][0] - t0 < 0.9 * hours * 3600:
                problems.append(f"{label}: {name}'s memory samples cover {(xs[-1][0] - t0) / 3600:.2f} h of {hours} h: "
                                "its memory can't be judged")
            else:
                rise = kb[-1] - quarter
                s += f"; {rise:+d} kB since the end of the first quarter ({LIMIT_KB} allowed)"
                if rise > LIMIT_KB:
                    problems.append(f"{label}: {name}'s memory rose by {rise} kB from the end of the first quarter "
                                    f"({quarter} kB) to the end ({kb[-1]} kB); {LIMIT_KB} kB allowed")
        elif name not in wardens and kb[-1] > kb[0] + 16384:
            s += f"; note: it grew by {kb[-1] - kb[0]} kB"
        say(s)
    for name in wardens:
        i = head.index(name) if name in head else None
        if judged and (i is None or not any(len(r) > i and r[i].isdigit() and int(r[i]) for r in rows)):
            problems.append(f"{label}: no memory samples of {name}: its memory can't be judged")
    if not judged:
        say(f"{indent}memory: reported, not judged (fewer than {MIN_TURNS:,} turns: the first quarter is warm-up)")
