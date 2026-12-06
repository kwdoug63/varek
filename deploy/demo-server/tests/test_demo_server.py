# SPDX-License-Identifier: MIT
"""The hosted demo server (deploy/demo-server): its access codes, its limits,
and a run from sign-in to the evidence download, with the runner and the web
service in this process and a stand-in for `varek` (fake_varek.py). A real
run, as root with VAREK built, is real_run.py."""
import http.client
import io
import json
import os
import shutil
import socket
import sys
import tarfile
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lib"))
import codes as codes_cli  # noqa: E402
import demo_common  # noqa: E402
import runner as runner_mod  # noqa: E402
import web  # noqa: E402

URL = "https://demo.example.org"
BOX = os.path.join(HERE, ".fake_varek")


@pytest.fixture
def server(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "codes").mkdir(mode=0o700)
    cfg = dict(demo_common.DEFAULTS, url=URL, state_dir=str(state), socket=str(tmp_path / "r.sock"),
               off_file=str(tmp_path / "OFF"), static_dir=os.path.join(os.path.dirname(HERE), "static"),
               varek=[sys.executable, os.path.join(HERE, "fake_varek.py")], listen_port=0, min_free_mb=1)
    shutil.rmtree(BOX, ignore_errors=True)            # fake_varek's answers, from an earlier test
    rsrv, runner = runner_mod.serve(cfg)
    threading.Thread(target=rsrv.serve_forever, daemon=True).start()
    wsrv, app = web.build(cfg)
    threading.Thread(target=wsrv.serve_forever, daemon=True).start()

    class S:
        pass
    s = S()
    s.cfg, s.runner, s.app, s.port = cfg, runner, app, wsrv.server_address[1]
    s.codes = demo_common.Codes(str(state))
    yield s
    wsrv.shutdown()
    rsrv.shutdown()
    rsrv.server_close()


def req(s, method, path, body=None, cookie=None, origin=URL, ip=None):
    c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=20)
    h = {}
    if body is not None:
        h["Content-Type"] = "application/json"
        body = json.dumps(body)
    if origin:
        h["Origin"] = origin
    if cookie:
        h["Cookie"] = "vd_session=" + cookie
    if ip:
        h["X-Forwarded-For"] = ip
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    try:
        data = json.loads(data)
    except ValueError:
        pass
    return r.status, data, r.getheader("Set-Cookie") or "", r


def login(s, code, ip="198.51.100.7"):
    st, data, ck, _ = req(s, "POST", "/api/login", {"code": code}, ip=ip)
    tok = ck.split("vd_session=")[1].split(";")[0] if "vd_session=" in ck else None
    return st, data, tok


def wait_for(s, tok, run, pred, secs=20):
    t0 = time.time()
    while time.time() - t0 < secs:
        st, d, _, _ = req(s, "GET", "/api/run/" + run, cookie=tok)
        assert st == 200, d
        if pred(d):
            return d
        time.sleep(0.1)
    raise AssertionError("timed out: %r" % d)


# ---------------------------------------------------------------- codes ---

def test_codes_are_random_hashed_and_forgiving(tmp_path):
    store = demo_common.Codes(str(tmp_path))
    code = store.add("Acme, CISO", 5, 7)
    assert len(code) == 19 and code.count("-") == 3
    assert all(ch in demo_common.ALPHABET for ch in code.replace("-", ""))
    raw = open(store.path).read()
    assert code not in raw and code.replace("-", "") not in raw and "Acme, CISO" in raw   # only its hash is kept
    assert oct(os.stat(store.path).st_mode & 0o777) == "0o600"
    typed = " " + code.lower().replace("-", " ").replace("0", "o").replace("1", "l") + " "
    assert store.check(typed)[0] == demo_common.code_hash(code)
    assert store.check("AAAA-AAAA-AAAA-AAAA") == (None, None)
    assert store.check("not a code") == (None, None)
    assert len({store.add("", 1, 1) for _ in range(50)}) == 50


def test_codes_runs_expiry_and_revoke(tmp_path):
    store = demo_common.Codes(str(tmp_path))
    now = time.time()
    code = store.add("", 2, 1, now=now)
    h = demo_common.code_hash(code)
    assert store.use(h) and store.use(h) and not store.use(h)       # 2 runs, then used up
    assert store.check(code)[0] == h                                  # still signs in, to say so
    store.give_back(h)
    assert store.use(h)
    later = store.add("", 5, 1, now=now)
    assert store.check(later, now=now + 2 * 86400) == (None, None)   # expired
    assert store.revoke(demo_common.code_hash(later)[:8])["revoked"]
    assert store.check(later) == (None, None)
    assert store.revoke("abc") is None                                # too short to be an ID


def test_codes_command(tmp_path, monkeypatch, capsys):
    cfgfile = tmp_path / "config.json"
    cfgfile.write_text(json.dumps({"url": URL, "state_dir": str(tmp_path)}))
    monkeypatch.setenv("VAREK_DEMO_CONFIG", str(cfgfile))
    assert codes_cli.main(["new", "--note", "Conference", "--count", "3", "--runs", "2", "--days", "1"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 3
    for ln in lines:
        code, link = ln.split()
        assert link == "%s/?code=%s" % (URL, code)
    assert codes_cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert out.count("active") == 3 and out.count("0/2") == 3 and "Conference" in out
    assert codes_cli.main(["revoke", lines[0].split()[0]]) == 0
    assert capsys.readouterr().out.startswith("revoked: Conference")
    assert codes_cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert out.count("revoked") == 1 and out.count("active") == 2


# ------------------------------------------------------------ a whole run ---

def test_a_run_from_sign_in_to_evidence(server):
    s = server
    code = s.codes.add("test", 5, 7)
    st, me, tok = login(s, code)
    assert st == 200 and me["runs_left"] == 5 and tok
    _, _, ck, _ = req(s, "POST", "/api/login", {"code": code})
    assert "HttpOnly" in ck and "Secure" in ck and "SameSite=Strict" in ck
    st, d, _, _ = req(s, "POST", "/api/run", {"scenario": "secops"}, cookie=tok)
    assert st == 200, d
    run = d["run"]
    d = wait_for(s, tok, run, lambda d: d["held"])
    assert "held at the kernel" in d["text"]
    assert "sudo varek" not in d["text"] and "second terminal" not in d["text"]    # the page shows buttons
    st, d, _, _ = req(s, "POST", "/api/run/%s/decide" % run, {"decision": "approve"}, cookie=tok)
    assert st == 200, d
    st, d, _, _ = req(s, "POST", "/api/run/%s/decide" % run, {"decision": "deny"}, cookie=tok)
    assert st == 409                                                                # answered once
    d = wait_for(s, tok, run, lambda d: d["state"] == "done")
    assert d["result"] == "PASS" and d["decision"] == "approve" and d["evidence"]
    assert "approved by root" in d["text"]
    assert "Evidence kept in" not in d["text"] and "/opt/varek" not in d["text"]    # no host paths
    answers = [f for f in os.listdir(BOX) if f.endswith(".approve")]
    assert len(answers) == 1
    reason = open(os.path.join(BOX, answers[0])).read()
    assert reason == "approved by a visitor to the hosted demo"                     # a fixed reason
    st, data, _, r = req(s, "GET", "/api/run/%s/evidence" % run, cookie=tok)
    assert st == 200 and r.getheader("Content-Type") == "application/gzip"
    names = tarfile.open(fileobj=io.BytesIO(data)).getnames()
    base = {n.split("/", 1)[1] for n in names}
    assert base == {"verdicts.log", "policy.txt", "warden.pub", "anchor", "policy_loosened.txt",
                    "refusal_deleted.log", "refusal_rewritten.log", "SHA256SUMS", "README.txt"}
    assert not any(n.endswith("/warden") for n in names)                            # no private key
    out = os.path.join(s.cfg["state_dir"], "runs", run, "out")
    assert not [f for _r, _d, fs in os.walk(out) for f in fs if f == "warden"]       # deleted on disk too
    st, me, _, _ = req(s, "GET", "/api/me", cookie=tok)
    assert me["runs_left"] == 4


def test_a_run_is_its_sessions_alone(server):
    s = server
    tok1 = login(s, s.codes.add("", 5, 7))[2]
    tok2 = login(s, s.codes.add("", 5, 7))[2]
    _, d, _, _ = req(s, "POST", "/api/run", {"scenario": "healthcare"}, cookie=tok1)
    run = d["run"]
    assert req(s, "GET", "/api/run/" + run, cookie=tok2)[0] == 404
    assert req(s, "GET", "/api/run/" + run)[0] == 404
    assert req(s, "GET", "/api/run/%s/evidence" % run, cookie=tok2)[0] == 404
    assert req(s, "GET", "/api/run/%s%%0a/evidence" % run, cookie=tok1)[0] == 404
    assert req(s, "GET", "/api/run/%s/../%s" % (run, run), cookie=tok1)[0] == 404
    assert req(s, "POST", "/api/run/%s/decide" % run, {"decision": "approve"}, cookie=tok2)[0] == 404
    wait_for(s, tok1, run, lambda d: d["state"] == "done")


def test_one_run_at_a_time_and_a_busy_run_isnt_charged(server):
    s = server
    tok1 = login(s, s.codes.add("", 5, 7))[2]
    code2 = s.codes.add("", 5, 7)
    tok2 = login(s, code2)[2]
    _, d, _, _ = req(s, "POST", "/api/run", {"scenario": "secops"}, cookie=tok1)
    run = d["run"]
    wait_for(s, tok1, run, lambda d: d["held"])
    st, d, _, _ = req(s, "POST", "/api/run", {"scenario": "defense"}, cookie=tok2)
    assert st == 503 and d["busy"]
    assert s.codes.get(demo_common.code_hash(code2))["used"] == 0
    st, d, _, _ = req(s, "POST", "/api/run", {"scenario": "defense"}, cookie=tok1)
    assert st == 409                                                    # your own run is still going
    req(s, "POST", "/api/run/%s/decide" % run, {"decision": "deny"}, cookie=tok1)
    d = wait_for(s, tok1, run, lambda d: d["state"] == "done")
    assert d["decision"] == "deny" and "not approved (denied)" in d["text"]


def test_wrong_codes_are_limited(server):
    s = server
    good = s.codes.add("", 5, 7)
    for _ in range(10):
        assert login(s, "AAAA-AAAA-AAAA-AAAA", ip="203.0.113.9")[0] == 403
    assert login(s, good, ip="203.0.113.9")[0] == 429                  # this address must wait an hour
    assert login(s, good, ip="192.0.2.1, 203.0.113.9")[0] == 429      # a forged first entry changes nothing
    assert login(s, good, ip="203.0.113.10")[0] == 200                 # another one needn't


def test_a_post_must_come_from_the_page(server):
    s = server
    code = s.codes.add("", 5, 7)
    assert req(s, "POST", "/api/login", {"code": code}, origin=None)[0] == 403
    assert req(s, "POST", "/api/login", {"code": code}, origin="https://evil.example")[0] == 403
    c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=5)
    c.request("POST", "/api/login", body="code=" + code,
              headers={"Origin": URL, "Content-Type": "application/x-www-form-urlencoded"})
    assert c.getresponse().status == 403
    c.close()
    tok = login(s, code)[2]
    assert req(s, "POST", "/api/run", {"scenario": "secops; reboot"}, cookie=tok)[0] == 400
    assert req(s, "POST", "/api/run", {"scenario": "secops"})[0] == 401


def test_the_kill_switch_the_daily_cap_and_a_revoked_code(server):
    s = server
    code = s.codes.add("", 5, 7)
    tok = login(s, code)[2]
    open(s.cfg["off_file"], "w").close()
    st, d, _, _ = req(s, "POST", "/api/run", {"scenario": "healthcare"}, cookie=tok)
    assert st == 503 and "paused" in d["error"]
    assert req(s, "GET", "/api/me", cookie=tok)[1]["paused"]
    os.remove(s.cfg["off_file"])
    s.cfg["daily_cap"] = 1
    _, d, _, _ = req(s, "POST", "/api/run", {"scenario": "healthcare"}, cookie=tok)
    wait_for(s, tok, d["run"], lambda d: d["state"] == "done")
    st, d, _, _ = req(s, "POST", "/api/run", {"scenario": "healthcare"}, cookie=tok)
    assert st == 503 and "tomorrow" in d["error"]
    s.cfg["daily_cap"] = 60
    s.codes.revoke(code)
    st, d, _, _ = req(s, "POST", "/api/run", {"scenario": "healthcare"}, cookie=tok)
    assert st == 403
    assert s.codes.get(demo_common.code_hash(code))["used"] == 1


def test_the_runner_takes_only_its_fixed_requests(server):
    s = server

    def ask(obj):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.connect(s.cfg["socket"])
            c.sendall((obj if isinstance(obj, str) else json.dumps(obj)).encode() + b"\n")
            return json.loads(c.makefile().readline())
    for bad in ({"op": "start", "scenario": "secops", "run": "../../etc"},
                {"op": "start", "scenario": "secops --technical", "run": "a" * 32},
                {"op": "start", "scenario": ["secops"], "run": "a" * 32},
                {"op": "decide", "run": "a" * 32, "decision": "approve --narrow /etc/passwd"},
                {"op": "exec", "argv": ["/bin/sh"]}, "not json", "[1, 2]"):
        assert ask(bad) == {"ok": False, "error": "bad"}, bad
    assert ask({"op": "decide", "run": "b" * 32, "decision": "approve"})["ok"] is False   # no such run
    assert not os.listdir(os.path.join(s.cfg["state_dir"], "runs"))


def test_old_runs_are_deleted(server):
    s = server
    tok = login(s, s.codes.add("", 5, 7))[2]
    _, d, _, _ = req(s, "POST", "/api/run", {"scenario": "defense"}, cookie=tok)
    run = d["run"]
    wait_for(s, tok, run, lambda d: d["state"] == "done")
    d = os.path.join(s.cfg["state_dir"], "runs", run)
    s.runner.cleanup()
    assert os.path.isdir(d)
    os.utime(d, (time.time() - 25 * 3600,) * 2)
    s.runner.cleanup()
    assert not os.path.exists(d)
    assert req(s, "GET", "/api/run/" + run, cookie=tok)[0] == 410
    assert req(s, "GET", "/api/run/%s/evidence" % run, cookie=tok)[0] == 404


def test_the_runner_refuses_a_folder_the_scenarios_hide(tmp_path):
    for bad in ("/var/lib/varek-demo", "/var/log", "/var/spool/x"):
        cfg = dict(demo_common.DEFAULTS, state_dir=bad, socket=str(tmp_path / "r.sock"))
        with pytest.raises(SystemExit) as e:
            runner_mod.serve(cfg)
        assert "/srv/varek-demo" in str(e.value)


def test_the_page_and_its_headers(server):
    s = server
    st, body, _, r = req(s, "GET", "/")
    assert st == 200 and b"no AI model" in body
    # how to ask for a code: in the sign-in view only (shown and hidden with it), and nothing about the server
    signin = body[body.index(b'<section id="signin"'):]
    signin = signin[:signin.index(b"</section>")]
    assert b"Don't have a code?" in signin and body.count(b"Don't have a code?") == 1
    assert b'href="mailto:support@soberagents.ai?subject=VAREK%20live%20demo%20access%20code"' in signin
    assert b"varek-demo-code" not in body
    # "Audit it yourself" reads as a link and starts collapsed
    assert b'<details>\n        <summary>Audit it yourself <span class="if-closed">(show steps)</span>' in body
    css = req(s, "GET", "/style.css")[1]
    assert b"summary { color: var(--accent); cursor: pointer;" in css and b"summary:hover { text-decoration: underline; }" in css
    csp = r.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert r.getheader("Referrer-Policy") == "no-referrer"      # a sign-in link carries its code
    assert req(s, "GET", "/app.js")[0] == 200 and req(s, "GET", "/style.css")[0] == 200
    assert req(s, "GET", "/../lib/web.py")[0] == 404
    st, d, _, _ = req(s, "GET", "/api/health")
    assert d == {"runner": True, "paused": False}
