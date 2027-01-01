# SPDX-License-Identifier: MIT
"""v1.34 step 9: the node exporter's reaper (tools/varek_node_export.py).
A follower whose stream ends with its run_end is in the whole-stream audit,
minutes for a day's stream: it is given --audit-grace, not --grace. One whose
stream stopped without its run_end (its supervisor gone) is left after
--grace."""
import argparse
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import varek_node_export as nx  # noqa: E402


def dead_pid():
    p = subprocess.Popen(["true"])
    p.wait()
    return p.pid


def exporter(tmp, audit_grace):
    args = argparse.Namespace(output=str(tmp / "out.jsonl"), state=None, grace=0.0, audit_grace=audit_grace)
    return nx.Exporter(args)


def follower(ex, path):
    real, nx.varek_ocsf.main = nx.varek_ocsf.main, lambda argv: time.sleep(30)    # a follower still in its audit
    try:
        p = nx.Follower([], ex.slots, 1, [])
    finally:
        nx.varek_ocsf.main = real
    for fd in p.fds:
        ex.sel.register(fd, nx.selectors.EVENT_READ, p)
    ex.running[str(path)] = (p, dead_pid())
    old = time.time() - 60                         # the stream quiet past QUIET_S
    os.utime(path, (old, old))
    return p


def test_ends_with_run_end(tmp_path):
    s = tmp_path / "c.1.jsonl"
    s.write_text('{"event":"run_start"}\n{"seq":0}\n{"event":"run_end","run":"r"}\n')
    assert nx.ends_with_run_end(str(s))
    s.write_text('{"event":"run_start"}\n{"event":"run_end"}\n{"seq":1}\n')
    assert not nx.ends_with_run_end(str(s))
    assert not nx.ends_with_run_end(str(tmp_path / "missing.jsonl"))


def test_follower_in_its_audit_kept(tmp_path):
    s = tmp_path / "c.1.jsonl"
    s.write_text('{"event":"run_start"}\n{"event":"run_end","run":"r"}\n')
    ex = exporter(tmp_path, audit_grace=3600)
    p = follower(ex, s)
    try:
        for _ in range(3):
            ex.reap()
        assert p.poll() is None and str(s) in ex.running
    finally:
        p.terminate()
        p.wait()


def test_follower_in_its_audit_left_after_audit_grace(tmp_path, capsys):
    s = tmp_path / "c.1.jsonl"
    s.write_text('{"event":"run_start"}\n{"event":"run_end","run":"r"}\n')
    ex = exporter(tmp_path, audit_grace=0)
    p = follower(ex, s)
    ex.reap()
    assert p.poll() is not None and str(s) not in ex.running
    assert "its audit did not end" in capsys.readouterr().err


def test_stream_without_run_end_left_after_grace(tmp_path, capsys):
    s = tmp_path / "c.1.jsonl"
    s.write_text('{"event":"run_start"}\n{"seq":0}\n')
    ex = exporter(tmp_path, audit_grace=3600)
    p = follower(ex, s)
    ex.reap()
    assert p.poll() is not None and str(s) not in ex.running
    assert "without run_end" in capsys.readouterr().err


def test_audits_at_once_and_events_whole(tmp_path, monkeypatch):
    """v1.61 (D6): eight followers, two turns to audit: never more than two
    audit at once, one waiting for its turn is not left, and every line of
    each comes out whole, its last errors on standard error"""
    log = tmp_path / "audits"
    log.write_text("")

    def audit(args, segs):
        with open(log, "a") as f:
            f.write("+\n")
        time.sleep(0.15)
        with open(log, "a") as f:
            f.write("-\n")
        return True

    def follow(argv):
        for i in range(200):
            print(f'{{"stream":"{os.path.basename(argv[1])}","n":{i},"pad":"{"x" * 700}"}}')
        nx.varek_ocsf.audit(None, None)
        print("not verified", file=sys.stderr)
        return 1
    monkeypatch.setattr(nx.varek_ocsf, "audit", audit)
    monkeypatch.setattr(nx.varek_ocsf, "main", follow)
    d = tmp_path / "s"
    d.mkdir()
    pid = dead_pid()
    for i in range(8):
        s = d / f"c{i}.{pid}.jsonl"
        s.write_text('{"event":"run_start"}\n{"event":"run_end","run":"r"}\n')
        os.utime(s, (1, 1))
        (d / f"c{i}.{pid}.policy").write_text("")
    args = argparse.Namespace(output=str(tmp_path / "out"), state=str(tmp_path / "state"), grace=0.0, audit_grace=60,
                              streams=str(d), checker=None, pubkey=None, anchor=None, device=None,
                              max_followers=8, max_audits=2)
    ex = nx.Exporter(args)
    ex.scan()
    for _ in range(200):
        ex.reap()
        if not ex.running:
            break
        ex.pump(0.05)
    assert not ex.running and ex.failed == 8
    at, most = 0, 0
    for x in log.read_text().split():
        at += 1 if x == "+" else -1
        most = max(most, at)
    assert most == 2 and at == 0
    got = [json.loads(x) for x in open(tmp_path / "out")]
    assert len(got) == 8 * 200 and {(e["stream"], e["n"]) for e in got} == {
        (f"c{i}.{pid}.jsonl", n) for i in range(8) for n in range(200)}
    assert len((tmp_path / "state").read_text().split()) == 8
