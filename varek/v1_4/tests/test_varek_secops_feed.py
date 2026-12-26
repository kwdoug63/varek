# SPDX-License-Identifier: MIT
"""v1.59 step 2 (docs/security/v1.59-secops-feed.md, D1, D2, D6, D7): VAREK's
OCSF events to Google SecOps as raw logs, through a webhook data feed and
through logs:import, and `varek secops setup`. Google is a stand-in, built
from its published pages; the live run is step 3's."""
import base64
import http.server
import json
import os
import pty
import re
import select
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import secops_cbn as cbn  # noqa: E402
from test_varek_secops import BUILT, DENIED, ROOT, TOOL, VAREK, at  # noqa: E402

so = cbn.so
API, SECRET = "AIzaStandInApiKey0123456789", "stand-in-feed-secret-0123"
FEED = "/v1alpha/projects/123/locations/us/instances/cust-1/feeds/feed-9:importPushLogs"
LOGS = "/v1/projects/varek-gke-test/locations/us/instances/cust-1/logTypes/VAREK_CUSTOM/logs:import"


class Google:
    """a webhook feed and logs:import. `answers`: a status, or a (status, message, headers) or "lost" (taken, no
    answer), for the next requests; then as Google's pages say: 403 for a wrong key or a disabled feed, 413 over
    `too_big` lines. An identical batch is answered 200, and logs:import keeps one of the two and a feed both, as
    Google did on December 26, 2026 (its pages say that it is refused: `refuses`)"""

    def __init__(self, answers=(), too_big=None):
        self.answers, self.too_big = list(answers), too_big
        self.refuses = False
        self.enabled, self.got, self.batches, self.tries = True, [], [], []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, message="", headers=()):
                data = b"{}" if code == 200 else json.dumps(
                    {"error": {"code": code, "status": "STAND_IN", "message": message}}).encode()
                self.send_response(code)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                h = {k.lower(): v for k, v in self.headers.items()}
                outer.tries.append((self.path, h, raw))
                if self.path == FEED:
                    if h.get("x-goog-api-key") != API:
                        return self.reply(400, f"API key not valid: {h.get('x-goog-api-key')}")
                    if h.get("x-webhook-access-key") != SECRET:
                        return self.reply(403, "SECRET_NOT_FOUND")
                    if not outer.enabled:
                        return self.reply(403, "the feed is disabled")
                    lines = raw.decode().split("\n")
                elif self.path == LOGS:
                    if h.get("authorization") != "Bearer tok-1":
                        return self.reply(401, "no")
                    lines = []
                    for x in json.loads(raw)["inline_source"]["logs"]:
                        assert set(x) == {"data", "log_entry_time", "collection_time"}
                        assert x["collection_time"] > x["log_entry_time"]
                        lines.append(base64.b64decode(x["data"]).decode())
                else:
                    return self.reply(404, "not found")
                a = outer.answers.pop(0) if outer.answers else 200
                if a not in (200, "lost"):
                    return self.reply(*(a if isinstance(a, tuple) else (a, "as asked")))
                if outer.too_big and len(lines) > outer.too_big:
                    return self.reply(413, "too large")
                again = lines in outer.batches
                if again and outer.refuses:
                    return self.reply(400, "duplicate batch")
                outer.batches.append(lines)
                if not again or self.path == FEED:
                    outer.got += lines
                if a == "lost":
                    self.close_connection = True
                    return self.connection.close()
                self.reply(200)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def g():
    x = Google()
    yield x
    x.close()


def environ(**env):
    e = {k: v for k, v in os.environ.items() if not k.startswith(("SECOPS_", "GOOGLE_"))}
    return {**e, "NO_PROXY": "127.0.0.1", "SECOPS_FEED_SETTINGS": "/nonexistent/feed.conf", **env}


def feed_env(g, **env):
    return environ(**{"SECOPS_FEED_URL": g.base + FEED, "SECOPS_FEED_API_KEY": API, "SECOPS_FEED_SECRET": SECRET, **env})


def lines(events):
    return "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events)


def run(args, events, env):
    r = subprocess.run([sys.executable, TOOL, *args], input=lines(events), capture_output=True, text=True, env=env, timeout=60)
    assert API not in r.stdout + r.stderr and SECRET not in r.stdout + r.stderr and "tok-1" not in r.stderr
    return r


# ----------------------------------------------------------------- the feed --

def test_the_feed_gets_the_ocsf_lines_as_they_are(g):
    r = run(["--feed", "--batch", "2"], [at(p) for p in range(10, 15)], feed_env(g))
    assert r.returncode == 0, r.stderr
    assert "5 events sent to the feed at 127.0.0.1 in 3 request(s)" in r.stderr
    assert "not yet that it parsed them" in r.stderr                                  # D7: accepted is not parsed
    assert "\n".join(g.got) + "\n" == lines([at(p) for p in range(10, 15)])
    path, h, _ = g.tries[0]
    assert path == FEED and "?" not in path                                           # the keys: headers, not the URL
    assert h["x-app-name"] == "VAREK" and h["user-agent"].startswith("VAREK ") and "authorization" not in h
    prog = cbn.program()                                                              # and the parser reads them
    assert all(cbn.compare(prog, line) == [] for line in g.got)


def test_a_feed_of_the_log_type_udm_gets_the_finished_events(g):
    for args, env in ((["--content", "udm"], {}), ([], {"SECOPS_FEED_CONTENT": "udm"})):
        g.got, g.batches = [], []
        assert run(["--feed", *args], [DENIED], feed_env(g, **env)).returncode == 0
        assert json.loads(g.got[0]) == json.loads(json.dumps(so.udm(DENIED, lines([DENIED]).strip())))
    assert run(["--feed", "--content", "raw"], [DENIED], feed_env(g, SECOPS_FEED_CONTENT="udm")).returncode == 0
    assert json.loads(g.got[-1]) == DENIED


def test_lines_that_are_not_ocsf_are_refused(g):
    for text in ("not json\n", "{}\n", "[1]\n"):
        r = subprocess.run([sys.executable, TOOL, "--feed"], input=text, capture_output=True, text=True, env=feed_env(g))
        assert r.returncode == 2 and "line 1" in r.stderr and not g.tries


def test_a_disabled_feed_ends_the_export_and_the_rest_can_be_sent(g):
    g.answers = [200, (403, "the feed is disabled")]
    r = run(["--feed", "--batch", "2"], [at(p) for p in range(10, 15)], feed_env(g))
    assert r.returncode == 1 and "HTTP 403" in r.stderr and "Check that the feed is enabled" in r.stderr
    assert "2 events sent before; those not sent begin at position 12: `varek export --from-position 12`" in r.stderr
    assert run(["--feed", "--batch", "2"], [at(p) for p in range(12, 15)], feed_env(g)).returncode == 0
    assert [json.loads(x)["unmapped"]["varek"]["position"] for x in g.got] == list(range(10, 15))


def test_wrong_keys_say_what_to_check_and_are_not_repeated(g):
    r = run(["--feed"], [DENIED], feed_env(g, SECOPS_FEED_API_KEY="AIzaAnotherKey999"))
    assert r.returncode == 1 and "HTTP 400" in r.stderr and "both keys" in r.stderr
    assert "AIzaAnotherKey999" not in r.stderr and "API key not valid: ..." in r.stderr
    r = run(["--feed"], [DENIED], feed_env(g, SECOPS_FEED_SECRET="another-secret-1"))
    assert r.returncode == 1 and "SECRET_NOT_FOUND" in r.stderr and "varek secops setup" in r.stderr
    r = run(["--feed"], [DENIED], feed_env(g, SECOPS_FEED_URL=g.base + "/v1alpha/feeds/other:importPushLogs"))
    assert r.returncode == 1 and "HTTP 404" in r.stderr and "Details tab" in r.stderr


def test_a_redirect_is_not_followed(g):
    other = Google()
    try:
        for code in (301, 302, 303, 307, 308):
            g.answers = [(code, "moved", (("Location", other.base + FEED),))]
            r = run(["--feed"], [DENIED], feed_env(g))
            assert r.returncode == 1 and f"HTTP {code}" in r.stderr and "not followed" in r.stderr
            g.answers = [(code, "moved", (("Location", other.base + LOGS),))]
            assert logs(g, [DENIED]).returncode == 1
        assert not other.tries and not g.got
    finally:
        other.close()


def sender(g, slept, retries=5):
    return so.Feed(g.base + FEED, API, SECRET, sleep=slept.append, retries=retries)


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")


def test_after_a_429_it_waits_30_seconds_or_more(g, capsys):
    slept = []
    g.answers = [429, 429, (429, "busy", (("Retry-After", "7"),)), (429, "busy", (("Retry-After", "250"),)), 429]
    sender(g, slept).send(["{}"])
    assert slept == [30.0, 60.0, 120.0, 250.0, 300.0] and g.got == ["{}"]
    assert "waiting 30 seconds" in capsys.readouterr().err
    slept = []
    g.answers = [503, 500, 502]
    sender(g, slept).send(["{1}"])
    assert slept == [1.0, 2.0, 4.0]
    g.answers = [429] * 3
    with pytest.raises(so.SecOpsError, match="HTTP 429"):
        sender(g, slept, retries=2).send(["{2}"])


def test_events_import_waits_as_before(g):
    assert so.Importer.slow_429 is False and so.LogImporter.slow_429 and so.Feed.slow_429


def test_a_batch_whose_answer_was_lost_is_sent_again_and_said(g):
    evs = [at(p) for p in range(1, 4)]
    g.answers = ["lost"]
    r = run(["--feed"], evs, feed_env(g))                                       # a feed keeps both
    assert r.returncode == 0 and len(g.tries) == 2 and "".join(x + "\n" for x in g.got) == lines(evs) * 2
    assert "3 event(s) were sent again after Google gave no clear answer" in r.stderr and "3 events sent to" in r.stderr
    g.got, g.batches, g.tries, g.answers = [], [], [], ["lost"]
    api = so.LogImporter(g.base + LOGS, so.Token("token", {"T": "tok-1"}, "T"), sleep=lambda s: None)
    api.send([api.item(e, json.dumps(e)) for e in evs])                         # logs:import keeps one
    assert len(g.tries) == 2 and len(g.got) == 3 and (api.again, api.unclear) == (0, 0)
    g.tries, g.answers = [], ["lost"]                                           # no try left: it may have them
    r = run(["--feed", "--retries", "0"], [at(p) for p in range(10, 12)], feed_env(g))
    assert r.returncode == 1 and "Google may have taken 2 of the events not sent" in r.stderr and "position 10" in r.stderr
    g.answers = [429]                                                           # a clear answer: not taken
    api = sender(g, [])
    api.send(["{7}"])
    assert (api.again, api.unclear) == (0, 0)
    api = so.Feed("http://127.0.0.1:9" + FEED, API, SECRET, sleep=lambda s: None, retries=1)
    with pytest.raises(so.SecOpsError, match="no answer"):
        api.send(["{}"])                                                        # never connected: nothing was sent
    assert (api.again, api.unclear) == (0, 0)


def test_a_duplicate_refused_as_googles_pages_say(g):
    slept, g.refuses, g.answers = [], True, ["lost"]
    sender(g, slept).send(["{}", "{3}"])                 # sent again, refused as a duplicate: Google has it
    assert g.got == ["{}", "{3}"] and len(g.tries) == 2
    with pytest.raises(so.SecOpsError, match="duplicate batch"):
        sender(g, slept).send(["{}", "{3}"])             # sent for the first time by this export: said


def test_too_large_is_split_and_batches_stay_in_bounds(g):
    g.too_big = 2
    assert run(["--feed"], [at(p) for p in range(1, 8)], feed_env(g)).returncode == 0
    assert "\n".join(g.got) + "\n" == lines([at(p) for p in range(1, 8)])
    g.too_big, g.tries = None, []
    assert run(["--feed", "--max-bytes", "3000"], [at(p) for p in range(20, 40)], feed_env(g)).returncode == 0
    assert len(g.tries) > 5 and all(len(b) <= 3000 for _, _, b in g.tries)
    big = at(99)
    big["file"]["path"] = "/" + "x" * 2000
    r = run(["--feed", "--max-bytes", "2000"], [big], feed_env(g))
    assert r.returncode == 1 and "over --max-bytes 2000" in r.stderr


# ------------------------------------------------------- the feed's settings --

def test_the_endpoint_is_googles_or_refused():
    ok = "/v1alpha/projects/1/locations/us/instances/a-b/feeds/c-d:importPushLogs"
    for host in ("us-chronicle.googleapis.com", "asia-southeast1-chronicle.googleapis.com", "chronicle.googleapis.com",
                 "chronicle.us-east1.rep.googleapis.com", "us-chronicle.googleapis.com:443"):
        assert so.feed_url(f"https://{host}{ok}")
    for bad in ("", "https://", "http://us-chronicle.googleapis.com" + ok, "https://evil.example" + ok,
                "https://us-chronicle.googleapis.com.evil.example" + ok, "https://evilchronicle.googleapis.com" + ok,
                "https://evil.example/x-chronicle.googleapis.com" + ok, "https://us-chronicle.googleapis.com:8443" + ok,
                "https://us-chronicle.googleapis.com@evil.example" + ok, "https://a:b@us-chronicle.googleapis.com" + ok,
                f"https://us-chronicle.googleapis.com{ok}?key=x&secret=y", f"https://us-chronicle.googleapis.com{ok}#x",
                "https://us-chronicle.googleapis.com/v1alpha/x", "https://us-chronicle.googleapis.com:x" + ok,
                "https://acme.backstory.chronicle.security/settings/feeds", "file:///etc/passwd:importPushLogs",
                f"https://us-chronicle.googleapis.com{ok}\r\nX: y", "https://us-chronicle.googleapis.com/a b:importPushLogs"):
        with pytest.raises(so.SecOpsError):
            so.feed_url(bad)
    with pytest.raises(so.SecOpsError) as e:
        so.feed_url(f"https://us-chronicle.googleapis.com{ok}?key=SECRETKEY")
    assert "SECRETKEY" not in str(e.value)


def test_the_settings_file(tmp_path, g):
    p = tmp_path / "feed.conf"
    so.write_feed_settings(str(p), g.base + FEED, API, SECRET, "raw")
    assert p.stat().st_mode & 0o777 == 0o600 and os.listdir(tmp_path) == ["feed.conf"]
    assert run(["--feed", "--feed-settings", str(p)], [DENIED], environ()).returncode == 0
    assert run(["--feed"], [at(2)], environ(SECOPS_FEED_SETTINGS=str(p))).returncode == 0 and len(g.got) == 2
    r = run(["--feed", "--feed-settings", str(p)], [at(3)], environ(SECOPS_FEED_SECRET="another-secret-1"))
    assert r.returncode == 1 and "SECRET_NOT_FOUND" in r.stderr                       # the environment's, first
    for mode in (0o640, 0o604, 0o660):
        p.chmod(mode)
        r = run(["--feed", "--feed-settings", str(p)], [DENIED], environ())
        assert r.returncode == 2 and "chmod 600" in r.stderr
    p.chmod(0o600)
    for text, why in (("SECOPS_FEED_URL\n", "line 1"), ("X=1\n", "line 1"), ("SECOPS_FEED_CONTENT=xml\nSECOPS_FEED_URL=x\n", "raw or udm"),
                      ("SECOPS_FEED_URL=a\nSECOPS_FEED_URL=b\n", "line 2"), (f"SECOPS_FEED_URL={g.base + FEED}\n", "no SECOPS_FEED_API_KEY"),
                      (f"SECOPS_FEED_URL={g.base + FEED}\nSECOPS_FEED_API_KEY=a b c d e f\n", "not a key"),
                      (f"SECOPS_FEED_API_KEY={API}\n", "no SECOPS_FEED_URL")):
        p.write_text(text)
        r = run(["--feed", "--feed-settings", str(p)], [DENIED], environ())
        assert r.returncode == 2 and why in r.stderr, (text, r.stderr)
    r = run(["--feed"], [DENIED], environ())
    assert r.returncode == 2 and "varek secops setup" in r.stderr
    r = run(["--feed", "--feed-settings", str(tmp_path)], [DENIED], environ())
    assert r.returncode == 2


# --------------------------------------------------------- varek secops setup --

# its standard input made its controlling terminal (getpass asks at /dev/tty), then the command
TTY = "import fcntl,os,sys,termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0); os.execv(sys.argv[1], sys.argv[1:])"


def terminal(argv, answers, env):
    """run argv on a terminal, typing each answer when its question is asked -> (exit status, all it showed)"""
    fd, child = pty.openpty()
    proc = subprocess.Popen([sys.executable, "-c", TTY, *argv], stdin=child, stdout=child, stderr=child, env=env,
                            start_new_session=True)
    os.close(child)
    shown, waiting, end = "", list(answers), time.time() + 40
    while time.time() < end:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            shown += data.decode()
        if waiting and waiting[0][0] in shown:
            time.sleep(0.1)                               # getpass turns the echo off just before it asks
            os.write(fd, waiting.pop(0)[1].encode() + b"\n")
    rc = proc.wait(timeout=20)
    os.close(fd)
    return rc, shown


def test_setup_keeps_the_keys_and_sends_a_test_event(g, tmp_path):
    p = tmp_path / "feed.conf"
    asked = [("endpoint URL:", g.base + FEED), ("API key (not shown):", API), ("secret key (not shown):", SECRET),
             ("test event now?", "y")]
    rc, shown = terminal([sys.executable, VAREK, "secops", "setup", "--feed-settings", str(p)], asked, environ())
    assert rc == 0, shown
    assert API not in shown and SECRET not in shown
    assert p.stat().st_mode & 0o777 == 0o600 and f"SECOPS_FEED_SECRET={SECRET}\n" in p.read_text()
    (line,) = g.got
    uid = json.loads(line)["metadata"]["uid"]
    assert re.fullmatch(r"feed-test/[0-9a-f]{16}", uid) and f'product_log_id = "{uid}"' in shown
    (u,) = cbn.parse(cbn.program(), line)                 # what the search in its message finds
    assert u["metadata"]["productLogId"] == uid and u["metadata"]["productName"] == "VAREK"
    assert "action" not in u["securityResult"][0] and cbn.compare(cbn.program(), line) == []
    assert run(["--feed", "--feed-settings", str(p)], [DENIED], environ()).returncode == 0
    # again, over it: a wrong secret is kept, and the test event says so
    asked[2], g.got = ("secret key (not shown):", "another-secret-1"), []
    rc, shown = terminal([sys.executable, VAREK, "secops", "setup", "--feed-settings", str(p), "--feed-content", "udm"],
                         asked, environ())
    assert rc == 1 and "is replaced" in shown and "SECRET_NOT_FOUND" in shown and "another-secret-1" not in shown
    assert "SECOPS_FEED_CONTENT=udm" in p.read_text()


def test_setup_refuses_before_it_writes(g, tmp_path):
    p = tmp_path / "feed.conf"
    argv = [sys.executable, VAREK, "secops", "setup", "--feed-settings", str(p)]
    rc, shown = terminal(argv, [("endpoint URL:", "https://evil.example/x:importPushLogs")], environ())
    assert rc == 1 and "Chronicle API host" in shown and not p.exists()
    rc, shown = terminal(argv, [("endpoint URL:", g.base + FEED), ("API key (not shown):", "short")], environ())
    assert rc == 1 and "not a key" in shown and "short" not in shown and not p.exists()
    r = subprocess.run(argv, input=f"{g.base + FEED}\n{API}\n{SECRET}\n", capture_output=True, text=True, env=environ())
    assert r.returncode == 2 and "at a terminal" in r.stderr and not p.exists()
    rc, shown = terminal([*argv[:-1], "/nonexistent/x/feed.conf"], [], environ())
    assert rc == 2 and "endpoint URL" not in shown


# -------------------------------------------------------------- logs:import --

def logs(g, events, *args):
    return run(["--endpoint", g.base, "--project", "varek-gke-test", "--customer-id", "cust-1", "--auth", "token",
                "--content", "raw", *args], events, environ(GOOGLE_OAUTH_ACCESS_TOKEN="tok-1"))


def test_logs_import_gets_the_ocsf_lines_as_raw_logs(g):
    evs = [at(p) for p in range(10, 15)]
    ahead = at(15)
    ahead["time"] = int(time.time() * 1000) + 60000       # a clock ahead: collected after it, all the same
    r = logs(g, evs + [ahead], "--batch", "4")
    assert r.returncode == 0 and "not yet that it parsed them" in r.stderr, r.stderr
    assert "\n".join(g.got) + "\n" == lines(evs + [ahead]) and len(g.tries) == 2
    assert g.tries[0][1]["x-app-name"] == "VAREK"
    assert json.loads(g.tries[0][2])["inline_source"]["logs"][0]["log_entry_time"] == "2026-11-15T03:01:17.967Z"
    r = logs(g, [DENIED], "--log-type", "VAREK")
    assert r.returncode == 1 and "/logTypes/VAREK/logs:import" in g.tries[-1][0]
    r = logs(g, [DENIED], "--log-type", "../x")
    assert r.returncode == 2 and "the log type" in r.stderr


# ------------------------------------------------------------- varek export --

@pytest.mark.skipif(not (BUILT and ROOT and sys.platform.startswith("linux")),
                    reason="needs Linux, root and a built runtime")
def test_varek_export_sends_a_run_both_ways(g, tmp_path):
    conf = str(tmp_path / "etc" / "varek.conf")

    def varek(*args, **env):
        return subprocess.run([sys.executable, VAREK, *args], text=True, capture_output=True, timeout=180,
                              env=environ(NO_COLOR="1", VAREK_CONFIG=conf, **env))

    assert varek("init", "--pack", "healthcare", "--log-dir", str(tmp_path / "log")).returncode == 0
    assert varek("run", "--", "/bin/sh", "-c", "cat /etc/shadow; true").returncode == 0
    log = str(max((tmp_path / "log").glob("verdicts-*.log")))
    p = tmp_path / "feed.conf"
    so.write_feed_settings(str(p), g.base + FEED, API, SECRET, "raw")
    r = varek("export", "--format", "secops-feed", log, "--feed-settings", str(p))
    assert r.returncode == 0, r.stdout + r.stderr
    fed, prog = list(g.got), cbn.program()
    assert json.loads(fed[-1])["unmapped"]["varek"]["event"] == "audit"
    assert all(cbn.compare(prog, line) == [] for line in fed)
    g.got, g.batches = [], []
    r = varek("export", "--format", "secops-feed", "--follow", log, "--feed-settings", str(p))        # as it goes
    assert r.returncode == 0 and g.got[:-1] == fed[:-1], r.stderr      # the audit's own event names its mode
    assert json.loads(g.got[-1])["unmapped"]["varek"]["audit"]["passed"] is True
    g.got, g.batches = [], []
    r = varek("export", "--format", "secops-feed", log, "--feed-settings", str(p), "--from-position", "3")
    assert r.returncode == 0 and 0 < len(g.got) < len(fed) and g.got == fed[-len(g.got):], r.stderr
    g.got, g.batches = [], []
    r = varek("export", "--format", "secops", "--secops-content", "raw", log, "--endpoint", g.base, "--secops-project",
              "varek-gke-test", "--secops-customer-id", "cust-1", "--secops-auth", "token", GOOGLE_OAUTH_ACCESS_TOKEN="tok-1")
    assert r.returncode == 0 and g.got == fed, r.stdout + r.stderr
    g.enabled = False
    r = varek("export", "--format", "secops-feed", log, "--feed-settings", str(p))
    assert r.returncode == 1 and "Check that the feed is enabled" in r.stderr
    r = varek("export", "--format", "secops-feed", log, "--endpoint", "https://x.example")
    assert r.returncode != 0 and "varek secops setup" in r.stdout + r.stderr
