# SPDX-License-Identifier: MIT
"""v1.59 (D10): tests/same_warden.py, which holds the Warden and the checkers
to v1.58.0's sources"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import same_decisions as sd  # noqa: E402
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
    other = data.replace(b"_REL_MINOR 61\n", b"_REL_MINOR 58\n")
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


def test_v1600s_soak_goes_in_together():
    """v1.60 D14: until the 24-hour soak's results are in, the release notes, the changelog and the design doc say so"""
    said = []
    for n, words in (("RELEASE-v1.60.0.md", "**The 24-hour soak:** *Not finished. This release waits for it.*"),
                     ("RELEASE-v1.60.0.md", "- **The 24-hour soak:** *to come.*"),
                     ("CHANGELOG.md", "## [1.60.0] - Unreleased"),
                     ("docs/security/v1.60-agent-gateway.md", "The 24-hour soak is still to come.")):
        with open(os.path.join(sw.REPO, n), encoding="utf-8") as fh:
            said.append((n, words in fh.read()))
    assert len({x for _, x in said}) == 1, said


def test_what_decides_and_what_checks_are_v1600s():
    """v1.61 D11: tests/same_decisions.py"""
    assert sd.main([]) == 0
    if subprocess.run(["git", "-C", sw.REPO, "rev-parse", "-q", "--verify", sd.TAG], capture_output=True).returncode == 0:
        assert sd.at_tag() == sw.json.load(open(sd.LIST))


def test_a_comment_is_not_a_change_and_code_is():
    a = b'int f(void) { return 1; } /* one */\n'
    assert sd.code(a) == sd.code(b'/* other */ int f(void) {\n  return 1; }  // x\n')
    assert sd.code(a) != sd.code(a.replace(b"1;", b"2;"))
    assert sd.code(b'char *s = "/* kept */";') == b'char *s = "/* kept */";'
    assert sd.code(b"char c = '\"'; /* x */ char d = '\"';") == b"char c = '\"'; char d = '\"';"
    want = sd.here()
    for n in ("varek/v1_4/smt_decide.c", "varek/v1_4/checker/vdp_checker.c", sd.AUDIT):
        with open(os.path.join(sw.REPO, n), "rb") as fh:
            assert sd.digest(n, fh.read() + b"\nint x;\n") != want[n]
    assert not set(sd.NODE) & set(want)


def test_v1610s_soak_goes_in_together():
    """v1.61: until the 24-hour soak's results are in, the release notes, the changelog and the design doc say so"""
    said = []
    for n, words in (("RELEASE-v1.61.0.md", "**The 24-hour soak:** *Not finished. This release waits for it.*"),
                     ("RELEASE-v1.61.0.md", "- **The 24-hour soak:** *to come.*"),
                     ("CHANGELOG.md", "## [1.61.0] - Unreleased"),
                     ("docs/security/v1.61-production-readiness.md", "The 24-hour soak is still to come.")):
        with open(os.path.join(sw.REPO, n), encoding="utf-8") as fh:
            said.append((n, words in fh.read()))
    assert len({x for _, x in said}) == 1, said
