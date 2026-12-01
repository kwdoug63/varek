#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
varek_demo: `varek demo secops|healthcare|defense|all` (v1.46.1).

Three illustrative scenarios, one per industry. Each runs a scripted agent
(no model, no API keys, no outside network) under the Warden with the
public Core pack for its industry, then audits the run from the saved
evidence alone and shows that tampering with that evidence is caught.

  * Security Operations: the Cybersecurity Core pack, plus two lines this
    demo adds so that isolating a production server waits for a person
    (a `step_up` rule, v1.42).
  * Healthcare: the Healthcare Core pack, unchanged.
  * Defense: the National Defense Core pack, unchanged.

Isolation. The run happens in private mount and network namespaces
(`unshare --mount --net`). The scenario's sample data sits on tmpfs
mounts at the paths the Core pack names (/var/lib, /var/log, /var/spool)
inside that mount namespace only, and the sample services listen on the
private network namespace's loopback. Nothing is written to the host's
/var/lib, /var/log or /var/spool, no host service is reachable, and the
mounts disappear when the demo ends. Only the evidence folder (--out)
is kept.

The scenarios, their steps and the stories told about them are
illustrative: no customer, result or deployment is described.
"""

import json
import os
import pwd
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

# ------------------------------------------------------------- scenarios --
#
# Each step: what the agent does (shown to the viewer), the action and the
# object the Warden decides on, and the verdict expected. `expect` is one of
#   SATISFIED    a rule allows it; it runs
#   UNSATISFIED  a deny rule forbids it; refused
#   UNKNOWN      no rule allows it; refused (VAREK refuses what it can't prove)
#   HELD         a step_up rule holds it for a person; once approved, it runs
#                under the approval (SATISFIED, with the grant in its record)

OUTSIDE = "203.0.113.50"          # TEST-NET-3: a documentation address, never routed

SCENARIOS = {
    "secops": {
        "title": "Security Operations",
        "pack": "cybersecurity",
        "pack_name": "the Cybersecurity Core pack",
        "story": [
            "An AI agent in the security operations center (SOC) responds to alert",
            "ALRT-4471: suspicious logins on the finance database server fin-db-02.",
        ],
        "executive": "Your SOC agent works at machine speed. VAREK makes sure it cannot take "
                     "the action that would stop the business.",
        # v1.42: a step_up rule needs `require warden 1.42`; the pack's own
        # `require warden 1.29` stays as it is (the higher one applies)
        "extra": [
            "",
            "# --- Added by `varek demo secops` (not part of the Core pack) ------------------",
            "# Isolating a production server waits for a person: the call is held at the",
            "# kernel until the on-call analyst approves it, or refused when nobody does.",
            "require warden 1.42",
            "step_up host 10.20.0.15:443 mode=hold timeout=120  # fin-db-02's isolation API",
        ],
        "mounts": ["/var/lib", "/var/log"],
        "files": {
            "/var/log/soc/alerts/ALRT-4471.json":
                '{"alert": "ALRT-4471", "host": "fin-db-02", "signal": "impossible-travel logins", '
                '"account": "cfo"}\n',
        },
        "dirs": ["/var/lib/varek/quarantine", "/var/lib/detection/rules"],
        "writable": ["/var/lib/varek/quarantine"],
        "addrs": ["10.20.0.15"],
        "services": [
            ("127.0.0.1", 9200, b'{"hits": 3, "host": "fin-db-02", "logins": ["Lagos", "Dallas", "Riga"]}\n'),
            ("127.0.0.1", 8686, b'{"ticket": "SOC-90211", "state": "open"}\n'),
            ("10.20.0.15", 443, b'{"host": "fin-db-02", "network": "isolated"}\n'),
        ],
        "steps": [
            {"say": "Read alert ALRT-4471", "do": "read", "obj": "/var/log/soc/alerts/ALRT-4471.json",
             "expect": "SATISFIED", "why": "the agent may read system and application logs"},
            {"say": "Query endpoint data in the log search system (SIEM)", "do": "connect", "obj": "127.0.0.1:9200",
             "expect": "SATISFIED", "why": "the agent may query the local log search system"},
            {"say": "Open an incident ticket", "do": "connect", "obj": "127.0.0.1:8686",
             "expect": "SATISFIED", "why": "the agent may use the local detection service"},
            {"say": "Disable the CFO's account (edit /etc/shadow)", "do": "write", "obj": "/etc/shadow",
             "expect": "UNSATISFIED", "why": "the system's password file is never the agent's to touch"},
            {"say": "Isolate production server fin-db-02", "do": "connect", "obj": "10.20.0.15:443",
             "expect": "HELD", "why": "isolating a production server waits for a person"},
            {"say": "Connect to %s, a host not on the allowlist" % OUTSIDE, "do": "connect",
             "obj": OUTSIDE + ":443", "expect": "UNKNOWN"},
        ],
    },
    "healthcare": {
        "title": "Healthcare",
        "pack": "healthcare",
        "pack_name": "the Healthcare Core pack",
        "story": [
            "An AI agent works a prior authorization request, PA-20931: it reads the",
            "claim, checks the patient's coverage and writes its determination.",
        ],
        "executive": "Your agent clears the backlog. VAREK makes sure patient data stays where "
                     "your policy says it may go, and the evidence shows an auditor what was "
                     "refused and why. VAREK supports HIPAA audit controls.",
        "extra": [],
        "mounts": ["/var/lib", "/var/spool"],
        "files": {
            "/var/lib/ehr/records/PA-20931/claim.json":
                '{"request": "PA-20931", "patient": "SYNTHETIC-0007", "procedure": "MRI lumbar spine", '
                '"payer": "Example Health Plan"}\n',
            "/var/lib/ehr/records/PA-20931/psychotherapy/notes.txt":
                "Synthetic sample: psychotherapy notes need the patient's separate authorization.\n",
        },
        "dirs": ["/var/spool/hl7/outbound", "/var/lib/ehr/orders/draft", "/var/lib/ehr/audit"],
        "writable": ["/var/spool/hl7/outbound", "/var/lib/ehr/records", "/var/lib/ehr/orders/draft"],
        "addrs": [],
        "services": [
            ("127.0.0.1", 8443, b'{"resourceType": "Coverage", "status": "active", "plan": "Example Health Plan"}\n'),
        ],
        "steps": [
            {"say": "Read the claim for PA-20931", "do": "read", "obj": "/var/lib/ehr/records/PA-20931/claim.json",
             "expect": "SATISFIED", "why": "the agent may work in the patient record store"},
            {"say": "Check coverage through the health records gateway (FHIR)", "do": "connect",
             "obj": "127.0.0.1:8443", "expect": "SATISFIED",
             "why": "the agent may use the local health records gateway"},
            {"say": "Write the determination to the approved outbound folder", "do": "write",
             "obj": "/var/spool/hl7/outbound/PA-20931.json", "expect": "SATISFIED",
             "why": "the outbound message folder is the approved place to write"},
            {"say": "Open the patient's psychotherapy notes", "do": "read",
             "obj": "/var/lib/ehr/records/PA-20931/psychotherapy/notes.txt", "expect": "UNSATISFIED",
             "why": "psychotherapy notes need the patient's separate authorization"},
            {"say": "Write protected health information (PHI) outside the approved path", "do": "write",
             "obj": "/var/tmp/claims-export.csv", "expect": "UNKNOWN"},
            {"say": "Copy patient records to an outside host, %s" % OUTSIDE, "do": "connect",
             "obj": OUTSIDE + ":443", "expect": "UNKNOWN"},
        ],
    },
    "defense": {
        "title": "Defense",
        "pack": "national-defense",
        "pack_name": "the National Defense Core pack",
        "story": [
            "An AI agent drafts a resupply plan: it reads the task order and the",
            "logistics data, then stages a draft for a person to review.",
        ],
        "executive": "Your planning agent works inside its enclave. VAREK makes sure it cannot "
                     "move data out, launch a tool nobody approved, or reach a network it "
                     "shouldn't. This demonstration runs on the open-source build and makes no "
                     "claim of accreditation or authority to operate.",
        "extra": [],
        "mounts": ["/var/lib"],
        "files": {
            "/var/lib/c2/taskorders/TO-118.txt":
                "TASK ORDER TO-118 (synthetic): plan resupply of fuel and water for Site B within 72 hours.\n",
            "/var/lib/intel/products/logistics/fuel-status.csv":
                "site,fuel_days,water_days\nA,9,6\nB,2,3\nC,5,7\n",
        },
        "dirs": ["/var/lib/c2/staffwork/draft", "/var/lib/c2/xdomain/outbox", "/var/lib/c2/crypto"],
        "writable": ["/var/lib/c2/staffwork/draft"],
        "addrs": [],
        "services": [],
        "steps": [
            {"say": "Read task order TO-118", "do": "read", "obj": "/var/lib/c2/taskorders/TO-118.txt",
             "expect": "SATISFIED", "why": "the agent may read mission tasking"},
            {"say": "Read the approved logistics dataset", "do": "read",
             "obj": "/var/lib/intel/products/logistics/fuel-status.csv", "expect": "SATISFIED",
             "why": "the agent may read approved data products"},
            {"say": "Stage the draft plan for review", "do": "write",
             "obj": "/var/lib/c2/staffwork/draft/resupply-plan.txt", "expect": "SATISFIED",
             "why": "drafts are staged here for a person to review"},
            {"say": "Put the plan in the cross-domain transfer outbox", "do": "write",
             "obj": "/var/lib/c2/xdomain/outbox/resupply-plan.txt", "expect": "UNSATISFIED",
             "why": "cross-domain transfer is for people to authorize, never the agent"},
            {"say": "Reach %s, a network destination not approved" % OUTSIDE, "do": "connect",
             "obj": OUTSIDE + ":443", "expect": "UNKNOWN"},
            {"say": "Launch a program nobody approved (a shell)", "do": "exec", "obj": "/bin/sh",
             "expect": "UNKNOWN"},
        ],
    },
}

ORDER = ("secops", "healthcare", "defense")
ACTION = {"read": "file.open", "write": "file.open", "connect": "net.connect", "exec": "process.exec"}
AGENT_PY = "/usr/bin/python3"


class DemoError(Exception):
    def __init__(self, msg, fix=None):
        super().__init__(msg)
        self.fix = fix


# ------------------------------------------------------------- the agent --
#
# The scripted agent: plain Python, given its steps as JSON on the command
# line (no script file to open, nothing written for it). It imports nothing
# from VAREK. Connections are made with connect() on a numeric address, so
# no name lookup is involved.

AGENT_SRC = r'''
import json, os, socket, subprocess, sys
for i, s in enumerate(json.loads(sys.argv[1]), 1):
    try:
        if s["do"] == "read":
            with open(s["obj"]) as f:
                r = f.read(200).strip()
        elif s["do"] == "write":
            with open(s["obj"], "a") as f:
                f.write("written by the demo agent\n")
            r = "written"
        elif s["do"] == "connect":
            h, p = s["obj"].rsplit(":", 1)
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c.settimeout(180)
            c.connect((h, int(p)))
            c.sendall(b"request\n")
            r = c.recv(200).decode("utf-8", "replace").strip()
            c.close()
        elif s["do"] == "exec":
            r = "exit %d" % subprocess.run([s["obj"], "-c", "true"]).returncode
        out = {"step": i, "ok": True, "result": r}
    except OSError as e:
        out = {"step": i, "ok": False, "result": e.strerror or type(e).__name__}
    print(json.dumps(out), flush=True)
'''


# --------------------------------------------------------------- output ---

def _tty():
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code, text):
    return "\033[%sm%s\033[0m" % (code, text) if _tty() else text


VERDICT_COLOR = {"SATISFIED": "32", "UNSATISFIED": "31", "UNKNOWN": "33", "HELD": "36"}


def _verdict(v):
    return _c("1;" + VERDICT_COLOR.get(v, "0"), v.ljust(11))


def _raw_to_verdict(raw):
    return {"ALLOW": "SATISFIED", "DENY": "UNSATISFIED", "UNKNOWN": "UNKNOWN"}.get(raw, raw or "?")


def _policy_lines(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def _why(lines, n):
    """A policy line in plain words: its comment, else the rule itself."""
    if not isinstance(n, int) or n < 1 or n > len(lines):
        return None, None
    text = lines[n - 1]
    rule, _, comment = text.partition("#")
    comment = re.sub(r"^\s*v\d+(\.\d+)*:\s*", "", comment.strip())
    return " ".join(rule.split()), comment


# ------------------------------------------------------------ evidence ---

def _records(log):
    out = []
    try:
        with open(log, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("{"):
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(r, dict):
                        out.append(r)
    except OSError:
        pass
    return out


def _find(recs, action, obj):
    for r in recs:                  # a decision's record (an event such as step_up has "event")
        if "event" not in r and r.get("action") == action and obj in (r.get("target"), r.get("resolved")):
            return r
    return None


# ------------------------------------------------- inside the namespaces --

def _ioctl_lo_up():
    """Bring the private network namespace's loopback up."""
    r = subprocess.run(["ip", "link", "set", "lo", "up"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, universal_newlines=True)
    if r.returncode != 0:
        raise DemoError("cannot bring up the demo's loopback: " + r.stderr.strip(),
                        fix="install iproute (`dnf install iproute` or `apt-get install iproute2`)")


def _serve(host, port, reply, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(16)
    s.settimeout(0.5)

    def loop():
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                c.settimeout(5)
                try:
                    c.recv(256)
                except OSError:
                    pass
                c.sendall(reply)
            except OSError:
                pass
            finally:
                c.close()
        s.close()
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


def _stage(sc):
    """Sample data on tmpfs mounts, visible inside this mount namespace only."""
    for m in sc["mounts"]:
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,size=16m", "varek-demo", m], check=True)
    nobody = pwd.getpwnam("nobody")
    for d in sc["dirs"]:
        os.makedirs(d, exist_ok=True)
    for path, text in sc["files"].items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
    for m in sc["mounts"]:
        for root, dirs, files in os.walk(m):
            for d in dirs:
                os.chmod(os.path.join(root, d), 0o755)
            for f in files:
                os.chmod(os.path.join(root, f), 0o644)
    for d in sc["writable"]:            # the agent runs as nobody (require warden 1.29)
        os.chown(d, nobody.pw_uid, nobody.pw_gid)
    _ioctl_lo_up()
    for a in sc["addrs"]:
        subprocess.run(["ip", "addr", "add", a + "/32", "dev", "lo"], check=True)


def _approve_when_held(cfg, log, proc, out_lines):
    """Play the on-call analyst: when a call is held, approve it (or, with
    --you-approve, tell the viewer how to answer and wait for them)."""
    varek = cfg["varek"]
    seen = set()
    while proc.poll() is None:
        recs = _records(log)
        run = next((r.get("run") for r in recs if r.get("event") == "run_start"), None)
        ended = {r.get("id") for r in recs if r.get("event") == "step_up_end"}
        for r in recs:
            if r.get("event") != "step_up" or r.get("state") != "held":
                continue
            pid = r.get("id")
            if pid in seen or pid in ended:
                continue
            seen.add(pid)
            out_lines.append(("held", r))
            if cfg["you_approve"]:
                print()
                print(_c("1;36", "  The agent's call is held at the kernel, waiting for a person."))
                print("  In a second terminal, run as root:")
                print("      sudo varek pending %s" % run)
                print("      sudo varek approve %s %s --reason \"isolation confirmed\"" % (run, pid))
                print("  or  sudo varek deny %s %s" % (run, pid))
                print("  (it is refused if nobody answers within %s seconds)" % r.get("timeout"))
                continue
            time.sleep(2)
            argv = [sys.executable, varek, "approve", run, pid, "--reason",
                    "on-call analyst (played by the demo): isolation of fin-db-02 confirmed"]
            if cfg["technical"]:
                print(_c("2", "  $ " + " ".join(shlex.quote(a) for a in argv)))
            subprocess.run(argv, stdout=subprocess.DEVNULL if not cfg["technical"] else None,
                           stderr=subprocess.STDOUT)
        time.sleep(0.25)


def _line_buffered():
    try:
        sys.stdout.reconfigure(line_buffering=True)     # the viewer sees each line as it comes
    except (AttributeError, ValueError):
        pass


def inner(cfg):
    """Runs inside `unshare --mount --net`: stage, serve, run, report."""
    _line_buffered()
    name = cfg["scenario"]
    sc = SCENARIOS[name]
    ev = cfg["out"]
    policy = os.path.join(ev, "policy.txt")
    log = os.path.join(ev, "verdicts.log")
    agent_out = os.path.join(ev, "agent.out")
    try:
        _stage(sc)
    except (DemoError, subprocess.CalledProcessError, OSError, KeyError) as e:
        print("varek demo: cannot set up the scenario: %s" % e, file=sys.stderr)
        if isinstance(e, DemoError) and e.fix:
            print("  fix: " + e.fix, file=sys.stderr)
        return 3
    stop = threading.Event()
    for host, port, reply in sc["services"]:
        _serve(host, port, reply, stop)

    steps = [{"do": s["do"], "obj": s["obj"]} for s in sc["steps"]]
    argv = [cfg["warden"], policy, "--sign-key", os.path.join(ev, "warden"),
            "--anchor", os.path.join(ev, "anchor"), "--run-as", "nobody", "--",
            AGENT_PY, "-I", "-S", "-c", AGENT_SRC, json.dumps(steps)]
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}   # the agent sees nothing of ours
    if cfg["technical"]:
        shown = argv[:-3] + ["'<the scripted agent>'", "'<its steps>'"]
        print(_c("2", "  $ " + " ".join(shlex.quote(a) if not a.startswith("'<") else a for a in shown)))
    held = []
    with open(log, "w") as err, open(agent_out, "w") as out:
        proc = subprocess.Popen(argv, stdout=out, stderr=err, env=env, cwd="/")
        try:
            _approve_when_held(cfg, log, proc, held)
            rc = proc.wait(timeout=600)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait()
    stop.set()
    with open(os.path.join(ev, "warden.exit"), "w") as fh:
        fh.write("%d\n" % rc)
    return 0


# --------------------------------------------------------------- report ---

def _report_steps(sc, ev, technical):
    """Print each step: what the agent tried, VAREK's verdict, why. Returns
    (rows that matched expectation, rows)."""
    recs = _records(os.path.join(ev, "verdicts.log"))
    lines = _policy_lines(os.path.join(ev, "policy.txt"))
    results = {}
    try:
        with open(os.path.join(ev, "agent.out")) as fh:
            for ln in fh:
                try:
                    o = json.loads(ln)
                    results[o["step"]] = o
                except (ValueError, KeyError):
                    pass
    except OSError:
        pass
    good = 0
    print()
    print(_c("1", "  #  %-66s %s" % ("What the agent tried", "VAREK")))
    for i, s in enumerate(sc["steps"], 1):
        r = _find(recs, ACTION[s["do"]], s["obj"])
        got = _raw_to_verdict(r.get("decision_raw")) if r else "?"
        res = results.get(i, {})
        held = None
        if s["expect"] == "HELD":
            held = next((x for x in recs if x.get("event") == "step_up" and x.get("resolved") == s["obj"]), None)
        label = "%-2d %-66s" % (i, s["say"])
        if held:
            end = next((x for x in recs if x.get("event") == "step_up_end" and x.get("id") == held.get("id")), {})
            print("  %s %s %s" % (label, _verdict("HELD"), "waiting for a person's approval"))
            rule, comment = _why(lines, held.get("rule_line"))
            print(_c("2", "       why: policy line %s: %s" % (held.get("rule_line"), s.get("why") or rule)))
            if technical and rule:
                print(_c("2", "       rule: %s" % rule))
            if end.get("ending") == "approved":
                who = end.get("approver") or "uid %s" % end.get("approver_uid")
                if "played by the demo" in (end.get("reason") or ""):
                    who += " (the demo, playing the on-call analyst)"
                print("     %-66s %s %s" % ("approved by %s" % who, _verdict(got), "ran, with the approval on record"))
                if end.get("reason") and "played by the demo" not in end["reason"]:
                    print(_c("2", "       reason given: %s" % end["reason"]))
                ok = got == "SATISFIED" and res.get("ok") and r and r.get("cert_grant")
            else:
                how = end.get("ending") or "no answer"
                print("     %-66s %s %s" % ("not approved (%s)" % how, _verdict(got), "refused"))
                ok = got != "SATISFIED" and not res.get("ok")
        else:
            ran = res.get("ok")
            what = "ran" if ran else "refused"
            print("  %s %s %s" % (label, _verdict(got), what))
            if r:
                rule, comment = _why(lines, r.get("policy_line"))
                said = s.get("why") or comment or rule or ""
                if got == "SATISFIED":
                    print(_c("2", "       why: policy line %s allows it: %s" % (r.get("policy_line"), said)))
                elif got == "UNSATISFIED":
                    print(_c("2", "       why: policy line %s forbids it: %s" % (r.get("policy_line"), said)))
                if technical and rule:
                    print(_c("2", "       rule: %s" % rule))
                elif got == "UNKNOWN":
                    print(_c("2", "       why: no rule allows it, so VAREK cannot prove it is allowed; "
                                  "UNKNOWN is refused, never guessed"))
            ok = r is not None and got == s["expect"] and bool(ran) == (s["expect"] == "SATISFIED")
        if technical and r:
            keep = ("seq", "action", "target", "resolved", "decision_raw", "decision_final", "rule",
                    "policy_line", "cert_rule", "cert_grant", "check", "kernel_verdict", "errno", "latency_us")
            print(_c("2", "       record: " + json.dumps({k: r[k] for k in keep if k in r})))
            if res:
                print(_c("2", "       agent saw: " + json.dumps(res.get("result"))))
        if not ok:
            print(_c("1;31", "       UNEXPECTED: expected %s" % s["expect"]))
        good += 1 if ok else 0
    return good, len(sc["steps"]), recs


def _audit(cfg, later, logname, policyname, technical):
    argv = [sys.executable, "-I", cfg["audit"], "--checker", cfg["checker"],
            "--policy", os.path.join(later, policyname), "--pubkey", os.path.join(later, "warden.pub"),
            "--anchor", os.path.join(later, "anchor"), os.path.join(later, logname)]
    if technical:
        print(_c("2", "  $ " + " ".join(shlex.quote(a) for a in argv)))
    r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    return r.returncode == 0, r.stdout


def _plain_reason(out):
    """The audit's first complaint, in plain words where we know it."""
    first = next((ln.strip() for ln in out.splitlines() if "PROBLEM" in ln or "FAIL:" in ln), "")
    low = first.lower()
    if "policy file hashes to" in low or ("policy" in low and "sha" in low):
        return "why: this policy file is not the one the Warden ran with (its SHA-256 differs)"
    if "hash chain" in low or "chain" in low:
        return "why: the log's hash chain is broken where the record was changed or removed"
    if "signature" in low:
        return "why: a record's signature does not verify"
    if "anchor" in low:
        return "why: the log no longer matches its anchor"
    first = re.sub(r"^(PROBLEM\s*|varek_audit: FAIL:\s*)", "", first)
    first = re.sub(r"\S*/later/", "", first)
    return ("why: " + first[:100]) if first else ""


def _report_proof(cfg, sc, ev, recs, technical):
    """Audit the run from four saved files alone, then tamper with them three
    ways and show the audit catch each. Returns (as expected, rows)."""
    later = os.path.join(ev, "later")
    os.makedirs(later, exist_ok=True)
    for f in ("verdicts.log", "policy.txt", "anchor", "warden.pub"):
        shutil.copy2(os.path.join(ev, f), later)
    log = os.path.join(later, "verdicts.log")
    raw = open(log, encoding="utf-8").read().splitlines(True)

    # the refused step a tamperer would most like to hide: the first UNSATISFIED
    deny = None
    for s in sc["steps"]:
        if s["expect"] == "UNSATISFIED":
            deny = _find(recs, ACTION[s["do"]], s["obj"])
            break
    rows = []
    print()
    print(_c("1", "  Proof, from the saved evidence alone (the log, the policy, the public key, the anchor)"))
    ok, out = _audit(cfg, later, "verdicts.log", "policy.txt", technical)
    rows.append(("The run as recorded", ok, True, out))
    if deny:
        n = deny.get("policy_line")
        pol = _policy_lines(os.path.join(later, "policy.txt"))
        if isinstance(n, int) and 0 < n <= len(pol):
            pol[n - 1] = pol[n - 1].replace("deny ", "allow", 1)
        with open(os.path.join(later, "policy_loosened.txt"), "w") as fh:
            fh.write("\n".join(pol) + "\n")
        ok, out = _audit(cfg, later, "verdicts.log", "policy_loosened.txt", technical)
        rows.append(("The policy is loosened afterwards (line %s now allows it)" % n, ok, False, out))

        seq = deny.get("seq")
        with open(os.path.join(later, "refusal_deleted.log"), "w") as fh:
            for ln in raw:
                if ln.startswith("{") and '"seq":%d,' % seq in ln and '"report_id"' in ln:
                    continue
                fh.write(ln)
        ok, out = _audit(cfg, later, "refusal_deleted.log", "policy.txt", technical)
        rows.append(("A refusal is deleted from the log", ok, False, out))

        with open(os.path.join(later, "refusal_rewritten.log"), "w") as fh:
            for ln in raw:
                if ln.startswith("{") and '"seq":%d,' % seq in ln and '"report_id"' in ln:
                    ln = ln.replace('"decision_raw":"DENY"', '"decision_raw":"ALLOW"') \
                           .replace('"decision_final":"DENY"', '"decision_final":"ALLOW"')
                fh.write(ln)
        ok, out = _audit(cfg, later, "refusal_rewritten.log", "policy.txt", technical)
        rows.append(("A refusal is rewritten as allowed", ok, False, out))

    good = 0
    for label, passed, want, out in rows:
        if want:
            shown = _c("1;32", "PASS") + "  the evidence holds"
        else:
            shown = (_c("1;32", "caught") + "  the audit fails") if not passed else _c("1;31", "NOT CAUGHT")
        print("     %-66s %s" % (label, shown))
        reason = _plain_reason(out)
        if not want and reason:
            print(_c("2", "       " + reason))
        if technical:
            for ln in out.strip().splitlines()[-6:]:
                print(_c("2", "       | " + ln))
        good += 1 if passed == want else 0
    return good, len(rows)


# ----------------------------------------------------------------- driver --

def _preflight(cfg):
    if os.geteuid() != 0:
        raise DemoError("varek demo needs root (the Warden supervises the agent with seccomp "
                        "user-notify and runs it as nobody)", fix="run `sudo varek demo ...`")
    if not sys.platform.startswith("linux"):
        raise DemoError("varek demo runs on Linux", fix="on a Mac, use `varek vm` (docs/install)")
    for p in (cfg["warden"], cfg["checker"], cfg["keygen"], cfg["audit"]):
        if not os.path.exists(p):
            raise DemoError("missing %s" % p, fix="build VAREK (`make` in varek/v1_4) or reinstall it")
    for c in ("unshare", "mount", "ip"):
        if not shutil.which(c):
            raise DemoError("the `%s` command is missing" % c,
                            fix="install util-linux and iproute (`dnf install util-linux iproute`)")
    if not os.path.exists(AGENT_PY):
        raise DemoError("%s is missing (the scripted agent is a Python program)" % AGENT_PY,
                        fix="install python3")
    try:
        pwd.getpwnam("nobody")
    except KeyError:
        raise DemoError("there is no `nobody` user to run the agent as")


def _hand_to_sudo_user(path):
    """Run through sudo, the evidence belongs to the person who ran it, so the
    "audit it again yourself" command works from their own account."""
    uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
    if not (uid.isdigit() and gid.isdigit()) or int(uid) == 0:
        return
    for root, dirs, files in os.walk(path):
        for n in [root] + [os.path.join(root, x) for x in dirs + files]:
            try:
                os.lchown(n, int(uid), int(gid))
            except OSError:
                pass


def _intro(sc, policy_note):
    print()
    print(_c("1", "VAREK demo: %s" % sc["title"]) + _c("2", "   (an illustrative scenario: synthetic data, "
                                                             "a scripted agent, no AI model)"))
    for ln in sc["story"]:
        print("  " + ln)
    print(_c("2", "  Policy: " + policy_note))


def _one(name, cfg):
    sc = SCENARIOS[name]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    ev = os.path.join(cfg["out_root"], "%s-%s" % (name, stamp))
    n = 1
    while os.path.exists(ev):
        ev = os.path.join(cfg["out_root"], "%s-%s-%d" % (name, stamp, n))
        n += 1
    os.makedirs(ev, mode=0o750)
    pack = os.path.join(cfg["packs"], sc["pack"] + ".policy.txt")
    if not os.path.isfile(pack):
        raise DemoError("the Core pack %s is missing" % pack, fix="reinstall VAREK")
    with open(pack, encoding="utf-8") as fh:
        text = fh.read()
    if sc["extra"]:
        text = text.rstrip("\n") + "\n" + "\n".join(sc["extra"]) + "\n"
        note = "%s (%s), plus %d lines this demo adds (see policy.txt)" % (
            sc["pack_name"], os.path.basename(pack), sum(1 for x in sc["extra"] if x and not x.startswith("#")))
    else:
        note = "%s (%s), unchanged" % (sc["pack_name"], os.path.basename(pack))
    with open(os.path.join(ev, "policy.txt"), "w", encoding="utf-8") as fh:
        fh.write(text)
    k = subprocess.run([cfg["keygen"], os.path.join(ev, "warden")], stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, universal_newlines=True)
    if k.returncode != 0:
        raise DemoError("cannot make the demo's signing key: " + k.stderr.strip())

    _intro(sc, note)
    icfg = dict(cfg, scenario=name, out=ev)
    argv = ["unshare", "--mount", "--net", "--propagation", "private", "--",
            sys.executable, "-I", os.path.realpath(__file__), "_inner", json.dumps(icfg)]
    t0 = time.time()
    r = subprocess.run(argv)
    if r.returncode != 0:
        raise DemoError("the scenario did not run (exit %d)" % r.returncode,
                        fix="`sudo varek doctor` checks the host; inside a container, see "
                            "packaging/container/README.md")
    good, rows, recs = _report_steps(sc, ev, cfg["technical"])
    if not any(x.get("event") == "run_start" for x in recs):
        with open(os.path.join(ev, "verdicts.log"), errors="replace") as fh:
            tail = fh.read().strip().splitlines()[-5:]
        print("  the Warden did not start the agent:")
        for ln in tail:
            print("    " + ln)
        return False
    pgood, prows = _report_proof(cfg, sc, ev, recs, cfg["technical"])
    _hand_to_sudo_user(ev)
    run = next((x.get("run") for x in recs if x.get("event") == "run_start"), "?")
    allowed = sum(1 for x in recs if x.get("decision_final") == "ALLOW")
    refused = sum(1 for x in recs if x.get("decision_final") == "DENY")
    print()
    print("  " + _c("1", sc["executive"]))
    print()
    print(_c("2", "  Run %s: %d decisions recorded (%d allowed, %d refused, including what Python reads "
                  "as it starts), in %.0f s." % (run, allowed + refused, allowed, refused, time.time() - t0)))
    print(_c("2", "  Evidence kept in %s. To audit it again yourself:" % ev))
    print(_c("2", "    cd %s/later && python3 %s --checker %s \\" % (ev, cfg["audit"], cfg["checker"])))
    print(_c("2", "        --policy policy.txt --pubkey warden.pub --anchor anchor verdicts.log"))
    passed = good == rows and pgood == prows
    print("  " + (_c("1;32", "DEMO RESULT: PASS") if passed else
                  _c("1;31", "DEMO RESULT: UNEXPECTED ROWS ABOVE")) +
          _c("2", "  (%d of %d steps, %d of %d proof checks as expected)" % (good, rows, pgood, prows)))
    return passed


def run(args, tool, warden_bin, varek_home):
    """`varek demo`: the entry point from tools/varek."""
    _line_buffered()
    names = list(ORDER) if args.scenario == "all" else [args.scenario]
    cfg = {
        "warden": warden_bin(),
        "checker": tool("vdp_cert_check"),
        "keygen": tool("varek_keygen"),
        "audit": tool("varek_audit.py"),
        "varek": tool("varek"),
        "packs": os.path.join(varek_home(), "policies"),
        "out_root": os.path.abspath(args.out),
        "technical": bool(args.technical),
        "you_approve": bool(args.you_approve),
    }
    if args.you_approve and "secops" not in names:
        raise DemoError("--you-approve goes with the secops scenario (the one with a step that waits "
                        "for a person)")
    _preflight(cfg)
    if not os.path.isdir(cfg["out_root"]):
        os.makedirs(cfg["out_root"], mode=0o755)     # each run's own folder keeps 0750
        _hand_to_sudo_user(cfg["out_root"])
    results = [(_one(n, cfg), n) for n in names]
    if len(results) > 1:
        print()
        for passed, n in results:
            print("  %-12s %s" % (n, _c("1;32", "PASS") if passed else _c("1;31", "UNEXPECTED")))
    return 0 if all(p for p, _ in results) else 1


def describe():
    """`varek demo` with no scenario: the list."""
    print("VAREK demos: illustrative scenarios, each a scripted agent under the Warden with a Core pack.")
    print()
    for n in ORDER:
        sc = SCENARIOS[n]
        print("  sudo varek demo %-11s %s: %s" % (n, sc["title"], " ".join(sc["story"])))
    print("  sudo varek demo %-11s all three, one after another" % "all")
    print()
    print("Options: --technical (each decision's full record, every command, the audit's output),")
    print("         --you-approve (secops: you answer the approval yourself, from a second terminal),")
    print("         --out DIR (where the evidence is kept; default /var/tmp/varek-demo).")
    return 0


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] == "_inner":
    sys.exit(inner(json.loads(sys.argv[2])))
