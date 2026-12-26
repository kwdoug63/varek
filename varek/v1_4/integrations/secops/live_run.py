#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1.59 step 3 (docs/security/v1.59-secops-feed.md, D9): the live run of
VAREK's Google Security Operations feed.

It makes synthetic runs under the Warden, sends them to an instance each way
VAREK can, searches the instance for them, and compares every event found
with the one tools/varek_secops.py makes from the same record.

As root, on a Linux host where the Warden runs, from a source checkout with
the Warden built (make -C varek/v1_4), in this order:

    live_run.py runs DIR            make the runs (a minute or two)
    live_run.py send DIR            send them; writes what should be found
    live_run.py follow DIR          an hour's run, sent as it goes (--minutes)
    live_run.py check DIR           search for them, and compare

DIR is new to `runs`, and somewhere the agent (the user nobody) can enter
every directory above it, such as under /var/tmp.

What it sends:
  feed      1,000 events and more, through the webhook feed
  import    the same kind of run, through logs:import (--log-type)
  udm       the same kind of run, as UDM events (events:import)
  feed-udm  the same kind of run, as UDM events through a second webhook feed,
            of the log type UDM; only with --udm-feed FILE, that feed's settings
  label, dry, wait, changed
            four small runs through the webhook feed, for the five rules: a
            send refused while labelled data is held (and a file refused), a
            dry run's let-through, an approval nobody gave in time, and an
            audit that fails
  follow    `follow`'s run. While it goes on, turn the feed off in the
            instance for some minutes, then on again: the export stops, and
            this resumes it from the position it names until Google has it all

The feed's settings are `varek secops setup`'s. For import, udm and check, set
SECOPS_PROJECT, SECOPS_REGION and SECOPS_CUSTOMER_ID; the token is the
environment's GOOGLE_OAUTH_ACCESS_TOKEN, or the first line of standard input
with --token-stdin:

    gcloud auth print-access-token | gcloud compute ssh VM --command \\
        'sudo SECOPS_PROJECT=... python3 .../live_run.py check DIR --token-stdin'

`check` needs the permission chronicle.events.udmSearch, and `send`
chronicle.logs.import and chronicle.events.import. It prints counts and the
names of fields; no project, instance, key or token. DIR/results.json keeps
the same. Exit status: 0 as it should be, 1 not, 2 nothing was done.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
V = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(V, "tools"))
import varek_secops as so  # noqa: E402

WARDEN, VAREK = os.path.join(V, "warden"), os.path.join(V, "tools", "varek")
AGENT = ["/bin/bash", "--norc", "--noprofile", "-c"]           # bash's builtins: no other program runs
BIG = ("feed", "import", "udm", "feed-udm")
SMALL = ("label", "dry", "wait", "changed")
POLICY = """require warden 1.46
# live_run.py: v1.59's live run
allow path /usr/ readonly
allow path /lib readonly
allow path /lib64 readonly
allow path /etc/ld.so.cache readonly
allow path /etc/ld.so.preload readonly
allow path /etc/nsswitch.conf readonly
allow path /etc/passwd readonly
allow path /etc/group readonly
allow path /dev/tty
"""


class LiveError(Exception):
    pass


def say(s):
    print(s, flush=True)


def load(d, name, default=None):
    try:
        with open(os.path.join(d, name), encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        if default is None:
            raise LiveError(f"no {name} in {d}: run the step before this one")
        return default


def save(d, name, x):
    with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
        json.dump(x, fh, indent=1, sort_keys=True)
        fh.write("\n")


def records(log):
    with open(log, encoding="utf-8", errors="replace") as fh:
        return [json.loads(x) for x in fh if x.startswith("{")]


# ------------------------------------------------------------------- runs --

def warden(d, policy, script, *opts, stdin=subprocess.DEVNULL, wait=True):
    """one run in d: its stream is d/verdicts.log"""
    os.makedirs(d, exist_ok=True)
    out, log = open(os.path.join(d, "agent.out"), "wb"), open(os.path.join(d, "verdicts.log"), "wb")
    p = subprocess.Popen([WARDEN, policy, *opts, "--", *AGENT, script], cwd="/", env={}, stdin=stdin, stdout=out, stderr=log)
    out.close()
    log.close()
    if wait:
        p.wait(timeout=900)
    return p


def write(path, text, mode=0o644):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)


def cmd_runs(a):
    if os.geteuid() != 0:
        raise LiveError("run as root")
    if not os.access(WARDEN, os.X_OK):
        raise LiveError(f"no Warden at {WARDEN}: make -C {V}")
    if os.path.lexists(a.dir):
        raise LiveError(f"{a.dir} exists; give a new directory")
    up = os.path.dirname(a.dir)
    while not os.path.isdir(up):
        up = os.path.dirname(up)
    while up != "/":
        if not os.stat(up).st_mode & 0o001:
            raise LiveError(f"the agent (the user nobody) can't enter {up}: give a directory such as /var/tmp/live159")
        up = os.path.dirname(up)
    files = os.path.join(a.dir, "files")
    os.makedirs(os.path.join(files, "in"))
    for d in (a.dir, files, os.path.join(files, "in")):
        os.chmod(d, 0o755)
    for i in range(20):
        write(f"{files}/in/record-{i:02d}.txt", f"synthetic record {i}\n")
    write(f"{files}/held.txt", "synthetic: a person must approve this\n")
    pol = os.path.join(a.dir, "policy.txt")
    write(pol, POLICY + f"allow path {files}/in/ readonly\n")
    n = a.events
    read = (f"i=0; while [ $i -lt {n} ]; do f=0$((i % 20)); read -r x < {files}/in/record-${{f: -2}}.txt; "
            f"i=$((i + 1)); done")
    for name in BIG:
        warden(os.path.join(a.dir, name), pol, read)
    r = subprocess.run([os.path.join(HERE, "gate_runs.sh"), os.path.join(a.dir, "gate")], capture_output=True, text=True)
    if r.returncode:
        raise LiveError("gate_runs.sh: " + (r.stdout + r.stderr).strip()[-800:])
    wpol = os.path.join(a.dir, "policy_wait.txt")
    write(wpol, POLICY + f"step_up path {files}/held.txt readonly mode=hold timeout=5\n")
    warden(os.path.join(a.dir, "wait"), wpol, f"read -r x < {files}/held.txt")
    warden(os.path.join(a.dir, "changed"), pol, f"read -r x < {files}/in/record-00.txt")
    write(os.path.join(a.dir, "policy_changed.txt"), open(pol).read() + f"allow path {files}/held.txt readonly\n")
    runs = {k: {"log": f"{a.dir}/{'gate/' if k in ('label', 'dry') else ''}{k}/verdicts.log"} for k in BIG + SMALL}
    bad = []
    for k, r in runs.items():
        recs = records(r["log"])
        r["run"] = next((x["run"] for x in recs if x.get("event") == "run_start"), None)
        if not r["run"] or not any(x.get("event") == "run_end" for x in recs):
            bad.append(f"{k}: the run did not start and end")
        elif k in BIG and sum(str(x.get("resolved", "")).startswith(files + "/in/") for x in recs) < n:
            bad.append(f"{k}: fewer than {n} reads decided")
        elif k == "wait" and not any(x.get("event") == "step_up_end" and x.get("ending") == "timeout" for x in recs):
            bad.append("wait: no approval timed out")
    if bad:
        raise LiveError("; ".join(bad) + f" (the Warden's messages are in each run's verdicts.log under {a.dir})")
    runs["changed"]["policy"] = os.path.join(a.dir, "policy_changed.txt")
    save(a.dir, "runs.json", runs)
    say(f"runs: {len(runs)} made in {a.dir}: {', '.join(runs)}. Next: send")
    return 0


# ------------------------------------------------------------- send, follow --

def token(a):
    if a.token_stdin:
        t = sys.stdin.readline().strip()
    else:
        t = os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip()
    if not t:
        raise LiveError("no token: set GOOGLE_OAUTH_ACCESS_TOKEN, or give it on standard input with --token-stdin")
    return t


def private(text, tok=None):
    """text without the instance, the project or the token"""
    for v in (os.environ.get("SECOPS_CUSTOMER_ID"), os.environ.get("SECOPS_PROJECT"), tok):
        if v:
            text = text.replace(v, "...")
    return text


def export(args, tok=None, **kw):
    env = dict(os.environ, NO_COLOR="1", VAREK_CONFIG="/nonexistent/varek.conf")      # these runs' streams aren't signed
    env.pop("GOOGLE_OAUTH_ACCESS_TOKEN", None)
    if tok:
        env["GOOGLE_OAUTH_ACCESS_TOKEN"] = tok
    return subprocess.run([sys.executable, VAREK, "export", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          env=env, **kw)


def should_find(args, raw=True):
    """the UDM events of a run's export, as they should be found. `raw`: sent as raw logs, which Google keeps, so the
    parser puts no copy of the line in the event (ocsf_event)"""
    with tempfile.TemporaryDirectory(prefix="varek-live-") as t:
        out = os.path.join(t, "run.ocsf.jsonl")
        r = export(["--format", "ocsf", *args, "--output", out])
        text = open(out, encoding="utf-8").read() if os.path.exists(out) else ""
    evs = [so.udm(json.loads(x), x) for x in text.splitlines() if x.startswith("{")]
    if not evs:
        raise LiveError("no OCSF events: " + r.stderr.strip()[-500:])
    for e in evs if raw else []:
        e["additional"].pop("ocsf_event", None)
    return evs


def feed_args(a):
    return (["--feed-settings", a.feed_settings] if a.feed_settings else []) + (["--ca", a.ca] if a.ca else [])


def cmd_send(a):
    runs, sent = load(a.dir, "runs.json"), load(a.dir, "sent.json", {})
    only = a.only.split(",") if a.only else [k for k in runs if k != "feed-udm" or a.udm_feed]
    unknown = [k for k in only if k not in runs]
    if unknown:
        raise LiveError(f"--only: one or more of {', '.join(runs)}")
    if "feed-udm" in only and not a.udm_feed:
        raise LiveError("feed-udm needs --udm-feed FILE, the settings of a feed of the log type UDM")
    tok = token(a) if {"import", "udm"} & set(only) else None
    api = ["--format", "secops", "--secops-auth", "token"] + (["--endpoint", a.endpoint] if a.endpoint else [])
    bad = 0
    for k in only:
        if k in sent and sent[k].get("ok"):
            say(f"{k}: already sent")                         # again would be a duplicate, or counted twice
            continue
        r, log = runs[k], runs[k]["log"]
        src = ["--follow", log, "--policy", r["policy"]] if k == "changed" else [log]
        way = {"import": api + ["--secops-content", "raw", "--secops-log-type", a.log_type], "udm": api,
               "feed-udm": ["--format", "secops-feed", "--feed-content", "udm", "--feed-settings", a.udm_feed or ""]
               + (["--ca", a.ca] if a.ca else [])}.get(k) or ["--format", "secops-feed", *feed_args(a)]
        want = should_find(src, raw=k not in ("udm", "feed-udm"))
        t = time.time()
        x = export([*way, *src], tok)
        m = re.search(r"(\d+) events sent to", x.stderr)
        ok = bool(m) and int(m.group(1)) == len(want) and (x.returncode == 0 or k == "changed")
        sent[k] = {"ok": ok, "run": r["run"], "at": time.time(), "seconds": round(time.time() - t, 1), "want": want}
        save(a.dir, "sent.json", sent)
        say(f"{k}: {len(want)} events " + (f"accepted by Google in {sent[k]['seconds']} s" if ok else
                                          "NOT all accepted: " + private(x.stderr.strip()[-700:], tok)))
        bad += not ok
    say("send: " + (f"{bad} not sent; mend it and run send again" if bad else "every run accepted. Next: check, or follow"))
    return 1 if bad else 0


def cmd_follow(a):
    runs, sent = load(a.dir, "runs.json"), load(a.dir, "sent.json", {})
    if os.path.exists(os.path.join(a.dir, "follow")):
        raise LiveError(f"{a.dir}/follow is there already: one follow run for a directory")
    files, end = os.path.join(a.dir, "files"), int(a.minutes * 60)
    rfd, wfd = os.pipe()                                       # never written to: read -t waits on it
    script = (f"i=0; while [ $SECONDS -lt {end} ]; do f=0$((i % 20)); read -r x < {files}/in/record-${{f: -2}}.txt; "
              f"i=$((i + 1)); read -r -t {a.every} x; done")
    p = warden(os.path.join(a.dir, "follow"), os.path.join(a.dir, "policy.txt"), script, stdin=rfd, wait=False)
    os.close(rfd)
    log = os.path.join(a.dir, "follow", "verdicts.log")
    t0 = time.time()
    try:
        while not os.path.getsize(log) or not any(x.get("event") == "run_start" for x in whole(log)):
            if p.poll() is not None or time.time() - t0 > 30:
                raise LiveError(f"the run did not start: see {log}")
            time.sleep(0.2)
        say(f"follow: a run of {a.minutes:g} minutes has started, sent as it goes.")
        say("follow: some minutes from now, turn the feed OFF in Google SecOps (its Feed Enabled toggle). This says when it "
            "sees that; then turn it ON again.")
        args, stops, at = ["--format", "secops-feed", "--follow", log, *feed_args(a)], [], None
        while True:
            r = export(args + (["--from-position", str(at)] if at else []))
            if r.returncode == 0:
                break
            m = re.search(r"those not sent begin at position (\d+)", r.stderr)
            if not m or "HTTP 4" not in r.stderr and "HTTP 5" not in r.stderr and "no answer" not in r.stderr:
                raise LiveError("the export stopped, and not for the feed: " + private(r.stderr.strip()[-700:]))
            if not stops or stops[-1]["at"] != int(m.group(1)):
                say(f"follow: Google stopped taking events; resuming from position {m.group(1)} until it does. Turn the "
                    "feed ON again. It said: " + private(r.stderr.strip().splitlines()[-1])[:300])
                stops.append({"at": int(m.group(1)), "time": time.time(), "tries": 0,
                              "http": (re.findall(r"HTTP (\d+)", r.stderr) or ["none"])[-1]})
            at = int(m.group(1))
            stops[-1]["tries"] += 1
            if time.time() - t0 > end + 60 * a.patience:
                raise LiveError(f"Google has not taken the events from position {at} for {a.patience} minutes after the run")
            time.sleep(a.retry)
        p.wait(timeout=60)
    finally:
        os.close(wfd)
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=30)
    want = [e for e in should_find([log]) if not e["metadata"]["product_log_id"].endswith("/audit")]
    run = next(x["run"] for x in records(log) if x.get("event") == "run_start")
    sent["follow"] = {"ok": True, "run": run, "at": time.time(), "seconds": round(time.time() - t0, 1), "want": want,
                      "stops": stops}
    save(a.dir, "sent.json", sent)
    save(a.dir, "runs.json", {**runs, "follow": {"log": log, "run": run}})
    say(f"follow: {len(want)} events and the audit's accepted; {len(stops)} stop(s), each resumed." +
        ("" if stops else " The feed was never seen off: D9 asks for that too.") + " Next: check")
    return 0 if stops else 1


def whole(log):
    """a growing stream's whole records"""
    with open(log, encoding="utf-8", errors="replace") as fh:
        return [json.loads(x) for x in fh if x.startswith("{") and x.endswith("}\n")]


# ------------------------------------------------------------------ check --

def camel(x):
    """an event in the API's own spelling, as a search answers it (additional's names are VAREK's, kept)"""
    def name(k):
        return re.sub(r"_([a-z0-9])", lambda m: m.group(1).upper(), k)
    if isinstance(x, dict):
        return {name(k): v if k in ("additional", "fields") else camel(v) for k, v in x.items()}
    return [camel(v) for v in x] if isinstance(x, list) else x


def plain(x):
    """additional, whichever way it is written: {name: text}"""
    x = x.get("fields", x) if isinstance(x, dict) else x
    if not isinstance(x, dict):
        return x
    return {k: next(iter(v.values())) if isinstance(v, dict) and len(v) == 1 else v for k, v in x.items()}


def missing(want, got, at=""):
    """what of `want` is not in `got`, a line of text each; what Google adds of its own is not looked at"""
    if at == ".additional":
        want, got = plain(want), plain(got)
    if at == ".metadata.eventTimestamp":
        return [] if instant(want) == instant(got) else [f"{at}: wanted {want}, found {got}"]
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return [f"{at}: not there"]
        return [d for k, v in want.items() for d in
                (missing(v, got[k], f"{at}.{k}") if k in got else [f"{at}.{k}: not there"])]
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) < len(want):
            return [f"{at}: wanted {len(want)}, found {len(got) if isinstance(got, list) else 'none'}"]
        return [d for i, v in enumerate(want) for d in missing(v, got[i], f"{at}[{i}]")]
    return [] if str(want) == str(got) else [f"{at}: wanted {json.dumps(want)[:120]}, found {json.dumps(got)[:120]}"]


def instant(t):
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(?:Z|\+00:00)", str(t))
    return (m.group(1), (m.group(2) or "").ljust(9, "0")) if m else t


def added(want, got, at=""):
    """the names of the fields Google added"""
    if isinstance(got, dict) and at != ".additional":
        w = want if isinstance(want, dict) else {}
        return {x for k, v in got.items() for x in (added(w[k], v, f"{at}.{k}") if k in w else {f"{at}.{k}"})}
    if isinstance(got, list) and isinstance(want, list):
        return {x for i, v in enumerate(got) for x in added(want[i] if i < len(want) else {}, v, f"{at}[]")}
    return set()


def search(a, tok, query, start, end):
    url = so.import_url(os.environ.get("SECOPS_PROJECT"), os.environ.get("SECOPS_REGION") or so.REGION,
                        os.environ.get("SECOPS_CUSTOMER_ID"), so.RAW_API_VERSION, a.endpoint)
    def rfc(t):
        return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    url = url[:-len("/events:import")] + ":udmSearch?" + urllib.parse.urlencode(
        {"query": query, "timeRange.startTime": rfc(start), "timeRange.endTime": rfc(end), "limit": 10000})
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + tok, **so.API_HEADERS})
    try:
        with urllib.request.build_opener(so._NoRedirect).open(req, timeout=120) as r:
            ans = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        if e.code in so.RETRY_STATUS:
            say(f"check: the search was put off (HTTP {e.code}); trying again")
            return None
        raise LiveError(so._refusal(e.code, text, 0).replace("a request of 0 event(s)", "the search"))
    except (urllib.error.URLError, OSError, ValueError) as e:
        say(f"check: no answer to the search ({getattr(e, 'reason', e)}); trying again")
        return None
    if ans.get("moreDataAvailable"):
        raise LiveError("more than 10,000 events were found: check fewer runs at once, with --only")
    return [e.get("udm", e) for e in ans.get("events") or []]


def judge(k, s, found):
    """one sent run against the events found -> (complete, its result)"""
    want = {w["metadata"]["productLogId"]: w for w in map(camel, s["want"])}
    got = {}
    for e in found:
        got.setdefault(str(e.get("metadata", {}).get("productLogId")), []).append(e)
    mine = {i: v for i, v in got.items() if i.startswith(s["run"] + "/")}
    lost = [i for i in want if i not in mine]
    diffs, extra = [], set()
    for i, w in want.items():
        for e in mine.get(i, []):
            diffs += [f"{i.rsplit('/', 1)[1]}{d}" for d in missing(w, e)]
            extra |= added(w, e)
    audit = s["run"] + "/audit"
    unknown = [i for i in mine if i not in want and not (k == "follow" and i == audit)]
    if k == "follow":                                          # its audit names how it was made, and when
        passed = [plain(e.get("additional") or {}).get("varek_audit_passed") for e in mine.get(audit, [])]
        if not passed:
            lost.append(audit)
        elif passed != ["true"]:
            diffs.append(f"audit: varek_audit_passed is {passed}")
    twice = sum(len(v) - 1 for v in mine.values())
    return not lost, {"sent": len(want) + (k == "follow"), "found": len(mine), "lost": len(lost), "twice": twice,
                      "not_sent": len(unknown), "differences": len(diffs), "examples": sorted(set(diffs))[:10],
                      "added_by_google": sorted(extra)}


def cmd_check(a):
    sent = load(a.dir, "sent.json")
    names = [k for k in (a.only.split(",") if a.only else sent) if k in sent and sent[k]["ok"]]
    if not names:
        raise LiveError("nothing to check: no run was sent")
    tok = token(a)
    times = [instant(camel(e)["metadata"]["eventTimestamp"])[0] for k in names for e in sent[k]["want"]]
    def at(t):
        return datetime.datetime.fromisoformat(t + "+00:00").timestamp()
    start, end = at(min(times)) - 120, max(at(max(times)), max(sent[k]["at"] for k in names)) + 120
    query = "metadata.product_log_id = /^(" + "|".join(sent[k]["run"] for k in names) + ")\\//"
    t0, out, seen = time.time(), {}, {}
    while True:
        found = search(a, tok, query, start, end)
        if found is not None:
            for k in names:
                done, out[k] = judge(k, sent[k], found)
                if done:
                    seen.setdefault(k, round(time.time() - sent[k]["at"]))
            say("check: found " + ", ".join(f"{k} {out[k]['found']}/{out[k]['sent']}" for k in names))
        if len(seen) == len(names) or time.time() - t0 >= 60 * a.wait:
            break
        time.sleep(a.interval)
    if not out:
        raise LiveError("no search was answered")
    bad = 0
    for k in names:
        r = out[k]
        r["found_within_seconds_of_sending"] = seen.get(k)
        r["stops"] = [{x: s[x] for x in ("at", "tries", "http")} for s in sent[k].get("stops", [])]
        ok = not (r["lost"] or r["twice"] or r["not_sent"] or r["differences"])
        r["ok"] = ok
        bad += not ok
        say(f"  {'ok  ' if ok else 'NOT '} {k}: {r['sent']} sent, {r['found']} found, {r['lost']} lost, {r['twice']} twice, "
            f"{r['differences']} differences" + (f"; all found {seen[k]} s after sending, or sooner" if k in seen else ""))
        for d in r["examples"]:
            say("       " + d)
    save(a.dir, "results.json", {**load(a.dir, "results.json", {}), **out})
    say("  Google adds: " + (", ".join(sorted({x for r in out.values() for x in r["added_by_google"]})) or "nothing"))
    say("check: " + ("FAIL" if bad else "PASS") + f"; kept in {a.dir}/results.json. The rules and the dashboard are looked at "
        "in the instance.")
    return 1 if bad else 0


# ------------------------------------------------------------------- main --

def main(argv=None):
    ap = argparse.ArgumentParser(description="the live run of VAREK's Google Security Operations feed")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="runs|send|follow|check")

    def add(name, fn, about, *also):
        p = sub.add_parser(name, help=about, description=about)
        p.set_defaults(fn=fn)
        p.add_argument("dir", type=os.path.abspath)
        if "feed" in also:
            p.add_argument("--feed-settings", metavar="FILE", help="the feed's settings (default: varek export's)")
            p.add_argument("--ca", metavar="FILE", help="certificate authorities to trust (default: the system's)")
        if "api" in also:
            p.add_argument("--token-stdin", action="store_true", help="read the access token from standard input")
            p.add_argument("--endpoint", help="another address of the Chronicle API")
            p.add_argument("--only", metavar="RUN,...", help="these runs only")
        return p
    p = add("runs", cmd_runs, "make the runs")
    p.add_argument("--events", type=int, default=1100, help="the files each large run reads (default 1100)")
    p = add("send", cmd_send, "send the runs", "feed", "api")
    p.add_argument("--log-type", default=so.LOG_TYPE, help=f"logs:import's log type (default {so.LOG_TYPE})")
    p.add_argument("--udm-feed", metavar="FILE", help="the settings of a feed of the log type UDM")
    p = add("follow", cmd_follow, "make a run and send it as it goes, through a feed turned off and on again", "feed")
    p.add_argument("--minutes", type=float, default=60, help="the run's length (default 60)")
    p.add_argument("--every", type=float, default=4, help="seconds between its actions (default 4)")
    p.add_argument("--retry", type=float, default=30, help="seconds between tries while the feed is off (default 30)")
    p.add_argument("--patience", type=float, default=60, help="minutes to go on trying after the run (default 60)")
    p = add("check", cmd_check, "search the instance for what was sent, and compare", "api")
    p.add_argument("--wait", type=float, default=30, help="minutes to go on searching (default 30)")
    p.add_argument("--interval", type=float, default=45, help="seconds between searches (default 45: Google allows 60 to "
                   "120 an hour)")
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (LiveError, so.SecOpsError) as e:
        print(f"live_run: {private(str(e))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
