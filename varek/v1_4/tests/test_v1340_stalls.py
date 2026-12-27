# SPDX-License-Identifier: MIT
"""tests/v1340_pod.py's evidence of a start that hangs: a call killed while it
runs keeps the last two snapshots of its processes; one that ends by itself
keeps nothing."""
import os
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import v1340_pod as pod  # noqa: E402


@pytest.fixture
def call(tmp_path, monkeypatch):
    """a call's directory, a process of its own, and watch() on it"""
    monkeypatch.setattr(pod, "EVERY", 0.2)
    inv, stall = tmp_path / "inv", tmp_path / "stall"
    (inv / "streams").mkdir(parents=True)
    (inv / "agent.log").write_text("the node agent's line\n")
    p = subprocess.Popen(["sleep", "60"], env={"PATH": os.environ["PATH"], "TOKEN": "a-stand-in-secret"})
    (inv / "streams" / ("c.%d.jsonl" % p.pid)).write_text('{"event":"run_start"}\n')
    r, w = os.pipe()

    def run(end):
        t = threading.Timer(1.1, end, [w])
        t.start()
        try:
            return pod.watch(r, b"k", str(stall), p.pid, str(inv), str(tmp_path / "no-cgroup"), ["p.txt", "--", "sleep"]), stall
        finally:
            t.join()
    yield run
    p.kill()
    p.wait()
    os.close(r)


def test_ended_by_itself(call):
    ended, stall = call(lambda w: (os.write(w, b"k"), os.close(w)))
    assert ended and not stall.exists()


def test_killed(call):
    ended, stall = call(os.close)
    assert not ended
    kept = sorted(stall.iterdir())
    assert 1 <= len(kept) <= 2
    text = (kept[-1] / "state.txt").read_text()
    assert "sleep 60" in text and "thread " in text and "a-stand-in-secret" not in text
    assert (kept[-1] / "agent.log").read_text() == "the node agent's line\n"
    assert len(list(kept[-1].glob("c.*.jsonl"))) == 1


def test_signalled_then_ended(call):
    def end(w):
        os.write(w, b"s")
        time.sleep(0.5)             # the end takes a while: no snapshot of it
        os.write(w, b"k")
        os.close(w)
    ended, stall = call(end)
    assert ended and 1 <= len(list(stall.iterdir())) <= 2
