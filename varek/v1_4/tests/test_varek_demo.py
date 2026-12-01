"""Tests for `varek demo` (v1.46.1, tools/varek_demo.py). Run with `make test-cli`.

The end-to-end tests run each scenario with the real Warden, so they need
Linux, root, a built runtime, util-linux's unshare and iproute; elsewhere
they are skipped. The rest check the scenarios against the Core packs and
the command's output without running an agent.
"""
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # varek/v1_4
VAREK = os.path.join(HERE, "tools", "varek")
sys.path.insert(0, os.path.join(HERE, "tools"))
import varek_demo  # noqa: E402

BUILT = all(os.access(os.path.join(HERE, b), os.X_OK)
            for b in ("warden", "tools/vdp_check", "tools/vdp_cert_check", "tools/varek_keygen"))
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
TOOLS = all(shutil.which(c) for c in ("unshare", "mount", "ip")) and os.path.exists("/usr/bin/python3")
needs_runtime = pytest.mark.skipif(not (BUILT and ROOT and TOOLS and sys.platform.startswith("linux")),
                                   reason="needs Linux, root, a built runtime, unshare and ip")

# The conventions the demo's text follows (handoff of November 30, 2026)
RETIRED = ("pre-execution", "before it runs", "eBPF", "patented", "HIPAA compliant.")


def varek(*args, check=None):
    r = subprocess.run([sys.executable, VAREK, *args], universal_newlines=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ, NO_COLOR="1"))
    if check is not None:
        assert r.returncode == check, (r.returncode, r.stdout, r.stderr)
    return r


def test_demo_listed_in_help():
    assert "demo" in varek("--help", check=0).stdout


def test_demo_without_scenario_lists_them():
    out = varek("demo", check=0).stdout
    for n in ("secops", "healthcare", "defense", "all", "--technical", "--you-approve"):
        assert n in out


def test_unknown_scenario_refused():
    assert varek("demo", "finance").returncode == 2


@pytest.mark.parametrize("name", varek_demo.ORDER)
def test_each_scenario_covers_the_three_verdicts(name):
    expects = [s["expect"] for s in varek_demo.SCENARIOS[name]["steps"]]
    assert {"SATISFIED", "UNSATISFIED", "UNKNOWN"} <= set(expects)
    assert 4 <= len(expects) <= 6


def test_secops_has_the_hold_and_only_it_changes_its_pack():
    for name in varek_demo.ORDER:
        sc = varek_demo.SCENARIOS[name]
        held = [s for s in sc["steps"] if s["expect"] == "HELD"]
        if name == "secops":
            assert len(held) == 1 and any(x.startswith("step_up ") for x in sc["extra"])
        else:
            assert not held and not sc["extra"], "healthcare and defense run their pack unchanged"


@pytest.mark.parametrize("name", varek_demo.ORDER)
def test_scenarios_use_public_core_packs(name):
    pack = os.path.join(HERE, "policies", varek_demo.SCENARIOS[name]["pack"] + ".policy.txt")
    assert os.path.isfile(pack)
    head = open(pack, encoding="utf-8").read(2000)
    assert "Licensed to VAREK Enterprise subscribers" not in head


@pytest.mark.parametrize("name", varek_demo.ORDER)
def test_no_outside_network(name):
    """Every connection the agent makes that is expected to run stays on the
    demo's private namespace (loopback or the one address it adds there); the
    outside host is a documentation address (TEST-NET-3), never dialed."""
    sc = varek_demo.SCENARIOS[name]
    for s in sc["steps"]:
        if s["do"] == "connect":
            host = s["obj"].rsplit(":", 1)[0]
            if s["expect"] in ("SATISFIED", "HELD"):
                assert host.startswith("127.") or host in sc["addrs"], s
            else:
                assert host.startswith("203.0.113."), s


@pytest.mark.parametrize("name", varek_demo.ORDER)
def test_text_follows_conventions(name):
    sc = varek_demo.SCENARIOS[name]
    text = " ".join(sc["story"] + [sc["executive"]] + [s["say"] + " " + s.get("why", "") for s in sc["steps"]])
    for bad in RETIRED:
        assert bad not in text, bad
    assert "illustrative" in open(varek_demo.__file__).read()


@pytest.mark.skipif(not BUILT, reason="needs a built runtime")
@pytest.mark.parametrize("name", varek_demo.ORDER)
def test_scenario_policy_lints(tmp_path, name):
    sc = varek_demo.SCENARIOS[name]
    text = open(os.path.join(HERE, "policies", sc["pack"] + ".policy.txt"), encoding="utf-8").read()
    if sc["extra"]:
        text = text.rstrip("\n") + "\n" + "\n".join(sc["extra"]) + "\n"
    p = tmp_path / "policy.txt"
    p.write_text(text)
    r = subprocess.run([os.path.join(HERE, "tools", "vdp_check"), str(p), "lint"],
                       universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert r.returncode == 0, r.stdout
    assert re.search(r" 0 can never fire", r.stdout), r.stdout


def test_plain_reasons():
    assert "not the one the Warden ran with" in varek_demo._plain_reason(
        "  PROBLEM the policy file hashes to abc, the Warden ran with def")
    assert "hash chain" in varek_demo._plain_reason(
        "varek_audit: FAIL: varek_cyclonedx: /x/later/a.log:3: hash chain broken")


@needs_runtime
@pytest.mark.parametrize("name", varek_demo.ORDER)
def test_demo_runs_and_passes(tmp_path, name):
    r = varek("demo", name, "--out", str(tmp_path), check=0)
    assert "DEMO RESULT: PASS" in r.stdout, r.stdout
    for v in ("SATISFIED", "UNSATISFIED", "UNKNOWN"):
        assert v in r.stdout
    assert r.stdout.count("caught  the audit fails") == 3
    (ev,) = [d for d in tmp_path.iterdir() if d.name.startswith(name + "-")]
    for f in ("verdicts.log", "policy.txt", "warden.pub", "anchor", "agent.out"):
        assert (ev / f).exists(), f
    # the agent saw none of our environment: only PATH and LANG
    start = next(json.loads(ln) for ln in open(ev / "verdicts.log") if ln.startswith('{"event":"run_start"'))
    assert sorted(start["agent_env"]) == ["LANG", "PATH"]
    if name == "secops":
        assert "approved by root" in r.stdout and '"event":"grant"' in (ev / "verdicts.log").read_text()


@needs_runtime
def test_demo_leaves_the_host_untouched(tmp_path):
    before = {p: os.path.exists(p) for p in ("/var/lib/ehr", "/var/log/soc", "/var/spool/hl7", "/var/lib/c2",
                                             "/var/lib/intel", "/var/tmp/claims-export.csv")}
    varek("demo", "all", "--out", str(tmp_path), check=0)
    after = {p: os.path.exists(p) for p in before}
    assert before == after


@needs_runtime
def test_evidence_belongs_to_the_sudo_user(tmp_path):
    """Run as `sudo varek demo`, the person who ran it can open the evidence and
    run the printed audit command from their own account."""
    import pwd
    nobody = pwd.getpwnam("nobody")
    out = tmp_path / "ev"
    env = dict(os.environ, NO_COLOR="1", SUDO_UID=str(nobody.pw_uid), SUDO_GID=str(nobody.pw_gid))
    r = subprocess.run([sys.executable, VAREK, "demo", "defense", "--out", str(out)], universal_newlines=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    assert r.returncode == 0 and "DEMO RESULT: PASS" in r.stdout, r.stdout
    (ev,) = list(out.iterdir())
    for p in [out, ev, ev / "later", ev / "later" / "verdicts.log", ev / "verdicts.log"]:
        assert p.stat().st_uid == nobody.pw_uid, p
    # the audit command it prints, run as that user
    later = ev / "later"
    a = subprocess.run(["runuser", "-u", "nobody", "--", sys.executable, "-I", os.path.join(HERE, "tools", "varek_audit.py"),
                        "--checker", os.path.join(HERE, "tools", "vdp_cert_check"), "--policy", "policy.txt",
                        "--pubkey", "warden.pub", "--anchor", "anchor", "verdicts.log"],
                       cwd=str(later), universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert a.returncode == 0, a.stdout

