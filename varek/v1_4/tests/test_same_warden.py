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
    other = data.replace(b"_REL_MINOR 60\n", b"_REL_MINOR 58\n")
    assert other != data and sw.digest(h, other) == want[h]                                # the release's number only
    assert sw.digest(h, data + b"\n") != want[h]


def test_the_live_runs_results_go_in_together():
    """D9: until the live run's results are in, the release notes, the guide and the integration's README all say so"""
    said = []
    for n, words in (("RELEASE-v1.59.0.md", "*Not finished. This release waits for it"),
                     ("RELEASE-v1.59.0.md", "**The live run:** *to come.*"),
                     ("docs/install/google-secops.md", "**Not yet checked in a live instance.**"),
                     ("varek/v1_4/integrations/secops/README.md", "has been run at Google yet"),
                     ("docs/security/v1.59-secops-feed.md", "**The live run is still to come,**")):
        with open(os.path.join(sw.REPO, n), encoding="utf-8") as fh:
            said.append((n, words in fh.read()))
    assert len({x for _, x in said}) == 1, said


def test_v1600s_live_run_goes_in_together():
    """v1.60 D14: until its live run's results are in, the release notes, the changelog, the guide and the design doc say so"""
    said = []
    for n, words in (("RELEASE-v1.60.0.md", "*Not finished. This release waits for it"),
                     ("RELEASE-v1.60.0.md", "**The live run (D14):** *to come.*"),
                     ("CHANGELOG.md", "## [1.60.0] - Unreleased"),
                     ("docs/install/agent-gateway.md", "wait for the live run"),
                     ("docs/security/v1.60-agent-gateway.md", "The live run and the 24-hour soak are still to come.")):
        with open(os.path.join(sw.REPO, n), encoding="utf-8") as fh:
            said.append((n, words in fh.read()))
    assert len({x for _, x in said}) == 1, said
