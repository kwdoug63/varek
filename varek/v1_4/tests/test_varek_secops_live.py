# SPDX-License-Identifier: MIT
"""v1.59 step 3 (docs/security/v1.59-secops-feed.md, D9): the live run's
script, integrations/secops/live_run.py, against a stand-in Google that also
runs VAREK's parser (tests/secops_cbn.py) and answers searches. The live run
itself is made at Google."""
import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import secops_cbn as cbn  # noqa: E402
import test_varek_secops_feed as feed  # noqa: E402
from test_varek_secops import BUILT, ROOT, at  # noqa: E402

SCRIPT = os.path.join(HERE, "integrations", "secops", "live_run.py")
spec = importlib.util.spec_from_file_location("live_run", SCRIPT)
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
so = live.so
INSTANCE = "/projects/varek-gke-test/locations/us/instances/cust-1"
needs_runtime = pytest.mark.skipif(not (BUILT and ROOT and sys.platform.startswith("linux")),
                                   reason="needs Linux, root and a built runtime")


class Google(feed.Google):
    """the feed's stand-in, with events:import and udmSearch. `spoil`: what a search does to the events found"""

    def __init__(self):
        super().__init__()
        self.udm, self.spoil, self.searches = [], None, []
        outer, H, prog = self, self.srv.RequestHandlerClass, cbn.program()
        post = H.do_POST

        def do_POST(h):
            if h.path != f"/v1alpha{INSTANCE}/events:import":
                return post(h)
            raw = h.rfile.read(int(h.headers["Content-Length"]))
            if h.headers["Authorization"] != "Bearer tok-1":
                return h.reply(401, "no")
            outer.udm += [live.camel(e["udm"]) for e in json.loads(raw)["inline_source"]["events"]]
            h.reply(200)

        def do_GET(h):
            u = urllib.parse.urlsplit(h.path)
            q = dict(urllib.parse.parse_qsl(u.query))
            if u.path != f"/v1{INSTANCE}:udmSearch":
                return h.reply(404, "not found")
            if h.headers["Authorization"] != "Bearer tok-1" or h.headers["x-app-name"] != "VAREK":
                return h.reply(401, "no")
            outer.searches.append(q)
            runs = re.fullmatch(r"metadata\.product_log_id = /\^\(([0-9a-f|]+)\)\\//", q["query"]).group(1).split("|")
            evs = []
            for line in outer.got:
                e = json.loads(line)
                evs += cbn.parse(prog, line) if "class_uid" in e else [live.camel(e)]
            evs = copy.deepcopy([e for e in evs + outer.udm if e["metadata"]["productLogId"].split("/")[0] in runs])
            for e in evs:
                t = e["metadata"]["eventTimestamp"]
                assert q["timeRange.startTime"] <= t[:19] + "Z" <= q["timeRange.endTime"]
                e["metadata"].update(id="AAA", ingestedTimestamp="2026-12-26T00:00:00Z", logType="VAREK_CUSTOM")
            if outer.spoil:
                evs = outer.spoil(evs)
            data = json.dumps({"events": [{"name": "x", "udm": e} for e in evs]}).encode()
            h.send_response(200)
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            h.wfile.write(data)

        H.do_POST, H.do_GET = do_POST, do_GET


@pytest.fixture
def g():
    x = Google()
    yield x
    x.close()


@pytest.fixture
def d():
    """not pytest's own directory: the agent, nobody, can't enter that"""
    t = tempfile.mkdtemp(prefix="varek-live-", dir="/var/tmp")
    os.chmod(t, 0o755)
    yield os.path.join(t, "r")
    shutil.rmtree(t)


def run(g, *args, env=None, tok="tok-1"):
    if args[0] in ("send", "check"):
        args += ("--endpoint", g.base)                     # never Google's own address
    e = feed.feed_env(g, SECOPS_PROJECT="varek-gke-test", SECOPS_CUSTOMER_ID="cust-1", **(env or {}))
    if tok:
        e["GOOGLE_OAUTH_ACCESS_TOKEN"] = tok
    r = subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True, env=e, timeout=120,
                       input="tok-1\n" if "--token-stdin" in args else "")
    out = r.stdout + r.stderr
    for private in ("varek-gke-test", "cust-1", "tok-1", feed.API, feed.SECRET):
        assert private not in out, out
    return r


# --------------------------------------------------------- the comparison --

def google(e):
    """an event as a search answers it"""
    e = live.camel(e)
    e["metadata"].update(id="AAA", ingestedTimestamp="2026-12-26T00:00:00Z")
    return e


def sent(n=4):
    evs = [so.udm(at(p), "") for p in range(1, n + 1)]
    run_id = evs[0]["metadata"]["product_log_id"].split("/")[0]
    return {"run": run_id, "want": evs}, [google(e) for e in evs]


def test_all_found_and_alike():
    s, found = sent()
    done, r = live.judge("feed", s, found)
    assert done and (r["lost"], r["twice"], r["not_sent"], r["differences"]) == (0, 0, 0, 0)
    assert r["added_by_google"] == [".metadata.id", ".metadata.ingestedTimestamp"]
    found[0]["metadata"]["eventTimestamp"] = found[0]["metadata"]["eventTimestamp"].replace("Z", "000Z")
    found[1]["additional"] = {"fields": {k: {"stringValue": v} for k, v in live.plain(found[1]["additional"]).items()}}
    assert live.judge("feed", s, found)[1]["differences"] == 0


def test_what_is_wrong_is_seen():
    s, found = sent()
    assert live.judge("feed", s, found[1:])[1]["lost"] == 1 and not live.judge("feed", s, found[1:])[0]
    assert live.judge("feed", s, found + found[:1])[1]["twice"] == 1
    odd = copy.deepcopy(found[0])
    odd["metadata"]["productLogId"] = s["run"] + "/999"
    assert live.judge("feed", s, found + [odd])[1]["not_sent"] == 1
    n = 0

    def leaves(x, path=()):
        for k, v in (x.items() if isinstance(x, dict) else enumerate(x)):
            yield from leaves(v, path + (k,)) if isinstance(v, (dict, list)) and v else [path + (k,)]
    for path in leaves(live.camel(s["want"][0])):
        if path == ("metadata", "productLogId"):
            continue
        for change in ("other", None):
            bad = copy.deepcopy(found)
            x = bad[0]
            for k in path[:-1]:
                x = x[k]
            if change:
                x[path[-1]] = change
            else:
                del x[path[-1]]
            assert live.judge("feed", s, bad)[1]["differences"] == 1, path
            n += 1
    assert n > 20


# ------------------------------------------------------------- the script --

def test_it_says_what_it_needs(g, d):
    for args, why in ((["send", d], "runs.json"), (["check", d], "sent.json"), (["runs", os.path.dirname(d)], "exists"),
                      (["follow", d], "runs.json")):
        r = run(g, *args)
        assert r.returncode == 2 and (why in r.stderr or not (BUILT and ROOT)), r.stderr
    os.chmod(os.path.dirname(d), 0o700)
    assert run(g, "runs", d).returncode == 2 and not os.path.exists(d)


@needs_runtime
def test_the_live_run(g, d):
    r = run(g, "runs", d, "--events", "150")
    assert r.returncode == 0, r.stderr
    r = run(g, "send", d, tok=None)
    assert r.returncode == 2 and "no token" in r.stderr and not g.got
    g.answers = [200, (403, "PERMISSION_DENIED on varek-gke-test")]          # feed is taken; import is refused
    r = run(g, "send", d, "--only", "feed,import")
    assert r.returncode == 1 and "import:" in r.stdout and "NOT all accepted" in r.stdout, r.stdout
    assert "PERMISSION_DENIED on ..." in r.stdout, r.stdout
    own = os.path.join(os.path.dirname(d), "udm.conf")
    so.write_feed_settings(own, g.base + feed.FEED, feed.API, feed.SECRET, "raw")
    r = run(g, "send", d, "--udm-feed", own, "--token-stdin", tok=None)
    assert r.returncode == 0 and "feed: already sent" in r.stdout and r.stdout.count("accepted by Google") == 7, r.stdout
    assert len(g.udm) > 150 and sum("class_uid" not in json.loads(x) for x in g.got) > 150       # events:import, and the UDM feed

    r = run(g, "check", d, "--wait", "0")
    assert r.returncode == 0 and "check: PASS" in r.stdout, r.stdout + r.stderr
    res = json.load(open(os.path.join(d, "results.json")))
    assert set(res) == set(live.BIG + live.SMALL) and all(x["ok"] and x["sent"] == x["found"] for x in res.values())
    assert res["changed"]["sent"] == 1
    # the five rules have what they look for among the events found
    by = {k: [live.plain(live.camel(e)["additional"]) for e in v["want"]] for k, v in live.load(d, "sent.json").items()}
    assert any(x.get("varek_labels") and x.get("varek_egress") == "true" for x in by["label"])
    assert any(x.get("varek_mode") == "dry_run" and x.get("varek_decision") == "DENY" for x in by["dry"])
    assert any(x.get("varek_event") == "step_up_end" and x.get("varek_ending") == "timeout" for x in by["wait"])
    assert by["changed"][0]["varek_audit_passed"] == "false"
    # an event Google lost, sent twice, or changed: said, and not a pass
    for spoil, what in ((lambda e: e[1:], "1 lost"), (lambda e: e + e[:1], "1 twice")):
        g.spoil = spoil
        r = run(g, "check", d, "--wait", "0")
        assert r.returncode == 1 and what in r.stdout and "check: FAIL" in r.stdout
    late = []
    g.spoil = lambda e: late.append(1) or (e[5:] if len(late) < 3 else e)            # searchable a little later
    r = run(g, "check", d, "--interval", "0.1")
    assert r.returncode == 0 and len(late) == 3, r.stdout


@needs_runtime
def test_a_feed_turned_off_and_on_again(g, d):
    assert run(g, "runs", d, "--events", "20").returncode == 0

    def switch():
        while len(g.got) < 8:
            time.sleep(0.05)
        g.enabled, n = False, len(g.tries)
        while len(g.tries) < n + 2:                        # refused, and refused again when it is resumed
            time.sleep(0.05)
        g.enabled = True
    threading.Thread(target=switch, daemon=True).start()
    r = run(g, "follow", d, "--minutes", "0.2", "--every", "0.2", "--retry", "0.5", tok=None)
    assert r.returncode == 0 and "Google stopped taking events" in r.stdout and "1 stop(s), each resumed" in r.stdout, \
        r.stdout + r.stderr
    r = run(g, "check", d, "--wait", "0")
    assert r.returncode == 0 and re.search(r"ok   follow: \d+ sent, \d+ found, 0 lost, 0 twice, 0 differences", r.stdout), r.stdout
    (stop,) = json.load(open(os.path.join(d, "results.json")))["follow"]["stops"]
    assert stop["http"] == "403" and stop["tries"] >= 2
    g.spoil = lambda evs: [e for e in evs if not e["metadata"]["productLogId"].endswith("/audit")]
    assert run(g, "check", d, "--wait", "0").returncode == 1


# -------------------------------------------------------------- the guide --

def test_the_guides_commands_are_vareks():
    with open(os.path.join(HERE, "..", "..", "docs", "install", "google-secops.md"), encoding="utf-8") as fh:
        text = fh.read()
    cmds = re.findall(r"varek ((?:export|secops setup)[^`\n]*)", text)
    assert len(cmds) >= 8
    for c in cmds:
        sub = ["secops", "setup"] if c.startswith("secops") else ["export"]
        known = subprocess.run([sys.executable, feed.VAREK, *sub, "--help"], capture_output=True, text=True).stdout
        for opt in re.findall(r"--[a-z-]+", c):
            assert re.search(re.escape(opt) + r"\b", known), (c, opt)
    for path in re.findall(r"/opt/varek/(integrations/[^`\s]+)", text):
        assert os.path.exists(os.path.join(HERE, path)), path
    for link in re.findall(r"\]\((\.\./[^)#]+)\)", text):
        assert os.path.exists(os.path.join(HERE, "..", "..", "docs", "install", link)), link
    # the conditions and rules it names are in the rules' own files
    rules = {f[:-6] for f in os.listdir(os.path.join(HERE, "integrations", "secops", "rules"))}
    assert rules == set(re.findall(r"\| `(varek_[a-z_]+)` \|", text))
