#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1.59 step 1 (docs/security/v1.59-secops-feed.md, D5 (a)): run VAREK's
parser at Google, on every sample, and keep Google's answers.

Google SecOps runs a parser on raw logs without saving either (the Chronicle
API's logTypes.runParser). This sends cbn/default_varek.conf with each file in
cbn/testdata/raw_logs, and compares each event Google answers with the
expected one (cbn/testdata/expected_events): the event tools/varek_secops.py
writes for the same line, with the asset Google makes of a hostname or address.

In Google Cloud Shell, signed in as someone with the permission
chronicle.parsers.runParser (it is in the roles Chronicle API Admin,
roles/chronicle.admin, and Owner, roles/owner), with SECOPS_PROJECT, SECOPS_REGION and
SECOPS_CUSTOMER_ID set:

    python3 integrations/secops/parser/run_parser.py

The token is `gcloud auth print-access-token`'s, or the environment variable
GOOGLE_OAUTH_ACCESS_TOKEN's. Neither it, the project nor the instance is
printed or kept. The answers go to google_answers.json beside this file, with
the SHA-256 of the parser and of each sample file; VAREK's tests hold them to
both. Exit status: 0 every event as expected, 1 not, 2 nothing was run.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "tools"))
import varek_secops as so  # noqa: E402

PARSER = os.path.join(HERE, "cbn", "default_varek.conf")
RAW = os.path.join(HERE, "cbn", "testdata", "raw_logs")
EXPECTED = os.path.join(HERE, "cbn", "testdata", "expected_events")
ANSWERS = os.path.join(HERE, "google_answers.json")


def cases():
    return sorted(n[:-len("_log.json")] for n in os.listdir(RAW) if n.endswith("_log.json"))


def lines(case):
    with open(os.path.join(RAW, case + "_log.json"), encoding="utf-8") as fh:
        return [e["data"] for e in json.load(fh)["raw_logs"]["entries"]]


def expected(case):
    with open(os.path.join(EXPECTED, case + "_events.json"), encoding="utf-8") as fh:
        return [e["event"]["idm"]["readOnlyUdm"] for e in json.load(fh)["events"]]


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def digests():
    """of the files an answer depends on"""
    return {"parser": sha256(PARSER), "samples": {c: sha256(os.path.join(RAW, c + "_log.json")) for c in cases()}}


def same_time(a, b):
    def at(t):
        t = re.sub(r"(\.\d{6})\d+", r"\1", t.replace("Z", "+00:00"))
        t = re.sub(r"\.(\d{1,5})(?=\+)", lambda m: "." + m.group(1).ljust(6, "0"), t)
        return datetime.datetime.fromisoformat(t)
    try:
        return at(a) == at(b)
    except (ValueError, AttributeError):
        return False


def differences(want, got, at="$"):
    if at == "$.metadata" and isinstance(got, dict):       # Google's own: the log type it was run as
        got = {k: v for k, v in got.items() if k != "logType"}
    if isinstance(want, dict) and isinstance(got, dict):
        out = []
        for k in sorted(set(want) | set(got)):
            if k not in want or k not in got:
                out.append(f"{at}.{k}: wanted {json.dumps(want.get(k))}, got {json.dumps(got.get(k))}")
            else:
                out += differences(want[k], got[k], f"{at}.{k}")
        return out
    if at == "$.metadata.eventTimestamp" and same_time(want, got):
        return []
    return [] if want == got and type(want) is type(got) else \
        [f"{at}: wanted {json.dumps(want)}, got {json.dumps(got)}"]


def events_of(result):
    """one runParserResults entry -> its UDM events"""
    evs = (result.get("parsedEvents") or {}).get("events") or []
    return [e.get("event", e) for e in evs]


def compare(case, results):
    """Google's answers for one file's lines -> what differs, a line of text each"""
    want, out = expected(case), []
    if len(results) != len(want):
        return [f"{case}: {len(results)} answers for {len(want)} lines"]
    for i, (w, r) in enumerate(zip(want, results)):
        evs = events_of(r)
        if len(evs) != 1:
            out.append(f"{case} line {i + 1}: {len(evs)} events; {json.dumps(r.get('errors'))[:600]}")
        else:
            out += [f"{case} line {i + 1}: {d}" for d in differences(w, evs[0])]
    return out


def by_field(bad):
    """the differences, one line for each field: how often, and the first"""
    seen = {}
    for d in bad:
        where, _, what = d.partition(": ")
        field, _, how = what.partition(": ")
        seen.setdefault(field if field.startswith("$") else what, []).append((where, how))
    return [f"{f}: {len(v)} times, first in {v[0][0]}: {v[0][1]}" for f, v in seen.items()]


def token(env):
    if env.get("GOOGLE_OAUTH_ACCESS_TOKEN"):
        return env["GOOGLE_OAUTH_ACCESS_TOKEN"]
    try:
        r = subprocess.run(["gcloud", "auth", "print-access-token"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise so.SecOpsError(f"no token: GOOGLE_OAUTH_ACCESS_TOKEN is not set, and gcloud did not run ({type(e).__name__})")
    if r.returncode or not r.stdout.strip():
        raise so.SecOpsError("no token from `gcloud auth print-access-token`: " + r.stderr.strip()[:300])
    return r.stdout.strip()


def ask(url, tok, code, logs, timeout=120):
    def b64(s):
        return base64.b64encode(s.encode("utf-8")).decode()
    body = json.dumps({"parser": {"cbn": b64(code)}, "log": [b64(x) for x in logs], "statedump_allowed": False}).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": "Bearer " + tok, "Content-Type": "application/json", **so.API_HEADERS})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ans = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raise so.SecOpsError(so._refusal(e.code, e.read().decode("utf-8", "replace"), len(logs)))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise so.SecOpsError(f"no answer from the Chronicle API: {getattr(e, 'reason', e)}")
    if not isinstance(ans, dict) or not isinstance(ans.get("runParserResults"), list):
        raise so.SecOpsError("the answer has no runParserResults")
    return ans["runParserResults"]


def main(argv=None, env=None):
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(description="run VAREK's parser at Google on its samples, and keep the answers")
    ap.add_argument("--project", default=env.get("SECOPS_PROJECT") or env.get("GOOGLE_CLOUD_PROJECT"))
    ap.add_argument("--region", default=env.get("SECOPS_REGION") or so.REGION)
    ap.add_argument("--customer-id", default=env.get("SECOPS_CUSTOMER_ID"))
    ap.add_argument("--log-type", default="DUMMY_LOGTYPE",
                    help="the log type to run it as (Google's own check uses DUMMY_LOGTYPE for one not registered yet)")
    ap.add_argument("--endpoint", help="another address of the Chronicle API")
    ap.add_argument("--out", default=ANSWERS, help="where the answers go (google_answers.json beside this file)")
    a = ap.parse_args(argv)
    try:
        if not re.fullmatch(r"[A-Z0-9_]+", a.log_type):
            raise so.SecOpsError(f"--log-type {a.log_type}: capital letters, digits and _")
        url = so.import_url(a.project, a.region, a.customer_id, endpoint=a.endpoint)
        url = url[:-len("/events:import")] + f"/logTypes/{a.log_type}:runParser"
        tok = token(env)
        with open(PARSER, encoding="utf-8") as fh:
            code = fh.read()
        answers, bad, n = {}, [], 0
        for c in cases():
            res = ask(url, tok, code, lines(c))
            d = compare(c, res)
            answers[c] = [{"events": events_of(r), **({"errors": r["errors"]} if r.get("errors") else {})} for r in res]
            n += len(res)
            bad += d
            print(f"{c}: {len(res)} lines, " + ("as expected" if not d else f"{len(d)} differences"))
    except so.SecOpsError as e:
        msg = str(e)
        for private in (a.project, a.customer_id):
            if private:
                msg = msg.replace(private, "...")
        print("run_parser: " + msg, file=sys.stderr)
        return 2
    text = json.dumps({"sha256": digests(), "answers": answers}, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    for private in (a.project, a.customer_id):
        text = text.replace(private, "...")
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    for d in by_field(bad)[:40]:
        print("  " + d[:600])
    print(f"run_parser: {n} lines, " + (f"{len(bad)} differences" if bad else "every event as expected") +
          f"; Google's answers are in {a.out}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
