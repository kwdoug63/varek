# SPDX-License-Identifier: MIT
"""v1.59 (D10): tests/same_warden.py, which holds the Warden and the checkers
to v1.58.0's sources"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import same_warden as sw  # noqa: E402


def test_the_warden_and_the_checkers_are_v1580s():
    assert sw.main([]) == 0


def test_the_list_is_the_tags():
    """where git has the tag (a full checkout), the list is what the tag has"""
    if subprocess.run(["git", "-C", sw.REPO, "rev-parse", "-q", "--verify", sw.TAG], capture_output=True).returncode == 0:
        assert sw.at_tag() == sw.json.load(open(sw.LIST))


def test_a_change_is_seen():
    want = sw.here()
    for n in ("varek/v1_4/warden.c", "varek/v1_4/checker/vdp_checker.c", "varek/v1_4/Makefile", "v1_6/pathology.c",
              "varek/v1_4/data/public_suffix_list.dat"):
        with open(os.path.join(sw.REPO, n), "rb") as fh:
            data = fh.read()
        assert sw.digest(n, b" " + data) != want[n]
        assert sw.differences(want, {k: v for k, v in want.items() if k != n}) == [f"{n}: gone since v1.58.0"]
    h = "varek/v1_4/smt_decide.h"
    with open(os.path.join(sw.REPO, h), "rb") as fh:
        data = fh.read()
    assert sw.digest(h, data.replace(b"REL_MINOR 58", b"REL_MINOR 59")) == want[h]         # the release's number only
    assert sw.digest(h, data + b"\n") != want[h]
