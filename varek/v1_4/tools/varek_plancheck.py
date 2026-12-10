# SPDX-License-Identifier: MIT
"""
varek_plancheck.py: what `warden POLICY --check-startup --plan PLAN` said
about a plan, read from its standard error (v1.50).

`varek policy check --plan` (tools/varek) and the tool-call gate
(integrations/langchain/varek_gate.py) both decide a plan this way, as
`varek run --plan` would decide it when the run starts: the same decision
procedure, the same certificate check, no agent run and no record written.
This module only reads what the Warden printed; it decides nothing.

The Warden decides every step of the plan. It prints a line for each step
that is not SATISFIED:

  [warden] plan: KIND step "TARGET" is UNSATISFIED|UNKNOWN|HELD: WHY
  [warden] plan: certificate refused for "TARGET": WHY

(TARGET JSON-escaped), then one line for the plan:

  [warden] plan authorized (N actions); ...
  [warden] plan rejected (UNSATISFIED|UNKNOWN...); ...
  [warden] plan load failed: WHY

A Warden that stops before the plan (a policy that would not start here)
prints none of the three.

Python's standard library only.
"""

import json
import re

VERDICTS = ("SATISFIED", "UNSATISFIED", "UNKNOWN")
_STEP = re.compile(r'\[warden\] plan: (\S+) step "((?:[^"\\]|\\.)*)" is ([A-Z]+): (.*)')
_CERT = re.compile(r'\[warden\] plan: certificate refused for "((?:[^"\\]|\\.)*)": (.*)')
_POLICY = re.compile(r"\[warden\] loaded policy .* sha256 ([0-9a-f]{64})\s*$")
_AUTH = re.compile(r"\[warden\] plan authorized \((\d+) actions")
_REJ = re.compile(r"\[warden\] plan rejected \(([A-Z]+)")


def _unescape(s):
    try:
        return json.loads('"' + s + '"')
    except ValueError:
        return s


class PlanCheck:
    """what the Warden said about one plan

    outcome: "authorized", "rejected", "load_failed" or "not_started"
    verdict: SATISFIED only when the plan was authorized, else UNSATISFIED
             or UNKNOWN as the Warden said (UNKNOWN when it did not say)
    steps:   [{"kind", "target", "verdict", "reason"}], one per line the
             Warden printed for a step not SATISFIED (HELD kept as such)
    lines:   those lines, as printed (without "[warden] ")
    detail:  the plan's line (or why the Warden stopped), without "[warden] "
    policy_sha256, n_actions: where the Warden printed them
    """

    def __init__(self):
        self.outcome, self.verdict, self.steps, self.lines = "not_started", "UNKNOWN", [], []
        self.detail, self.policy_sha256, self.n_actions = "", None, None

    def as_dict(self):
        return {"outcome": self.outcome, "verdict": self.verdict, "steps": self.steps,
                "detail": self.detail, "policy_sha256": self.policy_sha256, "n_actions": self.n_actions}


def parse(stderr, returncode):
    """a PlanCheck of the Warden's standard error and exit status"""
    pc = PlanCheck()
    lines = stderr.splitlines()
    for ln in lines:
        m = _POLICY.match(ln)
        if m:
            pc.policy_sha256 = m.group(1)
            continue
        m = _STEP.match(ln)
        if m:
            pc.lines.append(ln[len("[warden] plan: "):])
            v = m.group(3)
            pc.steps.append({"kind": m.group(1), "target": _unescape(m.group(2)),
                             "verdict": v if v in VERDICTS or v == "HELD" else "UNKNOWN", "reason": m.group(4)})
            continue
        m = _CERT.match(ln)
        if m:
            pc.lines.append(ln[len("[warden] plan: "):])
            pc.steps.append({"kind": None, "target": _unescape(m.group(1)), "verdict": "UNKNOWN",
                             "reason": "its certificate is refused: " + m.group(2)})
            continue
        if ln.startswith("[warden] plan load failed"):
            pc.outcome, pc.verdict, pc.detail = "load_failed", "UNKNOWN", ln[len("[warden] "):]
            break
        m = _AUTH.match(ln)
        if m:
            pc.detail = ln[len("[warden] "):]
            pc.n_actions = int(m.group(1))
            # authorized only with the exit status that says so: a line alone is not enough
            if returncode == 0:
                pc.outcome, pc.verdict = "authorized", "SATISFIED"
            else:
                pc.outcome, pc.verdict = "rejected", "UNKNOWN"
            break
        if ln.startswith("[warden] plan rejected"):
            pc.outcome, pc.detail = "rejected", ln[len("[warden] "):]
            m = _REJ.match(ln)
            pc.verdict = "UNSATISFIED" if m and m.group(1) == "UNSATISFIED" else "UNKNOWN"
            break
    if pc.outcome == "not_started":
        why = next((ln for ln in reversed(lines) if ln.startswith("[warden] ")), f"[warden] exit {returncode}")
        pc.detail = why[len("[warden] "):]
    return pc


def paren(detail):
    """what a plan line holds between its first parentheses ("" if none)"""
    return detail.split("(", 1)[1].split(")", 1)[0] if "(" in detail and ")" in detail else ""
