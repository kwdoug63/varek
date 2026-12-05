# SPDX-License-Identifier: MIT
"""v1.49 step 6 (docs/security/v1.49-hardware-roots.md, C): varek_cvm_check.py
reads what a guest's kernel says about its confidential VM. Each test hands it
a tree standing in for / (the kernel's log, /proc/cpuinfo, the guest device,
DMI, configfs-tsm), as an AMD SEV-SNP guest, an Intel TDX guest and an
ordinary VM would show them."""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import varek_cvm_check as cvm  # noqa: E402

SNP_LOG = ("[    0.000000] Linux version 6.8.0-1015-gcp\n"
           "[    0.412345] Memory Encryption Features active: AMD SEV SEV-ES SEV-SNP\n"
           "[    0.512345] SEV: Using SNP CPUID table, 31 entries present.\n")
TDX_LOG = "[    0.000000] tdx: Guest detected\n[    0.100000] Memory Encryption Features active: Intel TDX\n"


def tree(tmp_path, log="", flags="fpu vme de", device=None, vendor="Google", product="Google Compute Engine",
         tsm=False):
    root = tmp_path / "root"
    for d in ("proc", "dev", "sys/class/dmi/id"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "kmsg.txt").write_text(log)
    (root / "proc/cpuinfo").write_text(f"processor\t: 0\nflags\t\t: {flags}\n")
    if device:
        (root / "dev" / device).write_text("")
    (root / "sys/class/dmi/id/sys_vendor").write_text(vendor + "\n")
    (root / "sys/class/dmi/id/product_name").write_text(product + "\n")
    if tsm:
        (root / cvm.TSM).mkdir(parents=True)
    return str(root)


def run(root, expect, out, capsys, nonce="n1"):
    rc = cvm.main(["--root", root, "--expect", expect, "--out", str(out), "--nonce", nonce])
    return rc, capsys.readouterr().out, json.load(open(out / "cvm.json"))


def test_an_amd_sev_snp_guest(tmp_path, capsys):
    root = tree(tmp_path, SNP_LOG, "fpu sev sev_es sev_snp", "sev-guest")
    rc, out, res = run(root, "sev-snp", tmp_path / "o", capsys)
    assert rc == 0 and res["result"] == "PASS" and res["platform"] == "sev-snp"
    assert res["evidence"]["device"] == "/dev/sev-guest" and "sev_snp" in res["evidence"]["cpu_flags"]
    assert "Memory Encryption Features active: AMD SEV SEV-ES SEV-SNP" in res["evidence"]["kernel"][0]
    assert res["machine"] == {"sys_vendor": "Google", "product_name": "Google Compute Engine"}
    assert res["inblob_sha512"] == hashlib.sha512(b"n1").hexdigest()
    assert "configfs-tsm" in res["report"]["none"]          # no report interface here: said, not failed
    assert "varek_cvm_check: PASS (expected sev-snp, found sev-snp)" in out
    rc, out, res = run(root, "tdx", tmp_path / "o2", capsys)
    assert rc == 1 and res["result"] == "FAIL" and "FAIL (expected tdx, found sev-snp)" in out


def test_an_intel_tdx_guest(tmp_path, capsys):
    root = tree(tmp_path, TDX_LOG, "fpu tdx_guest", "tdx_guest")
    rc, _, res = run(root, "tdx", tmp_path / "o", capsys)
    assert rc == 0 and res["platform"] == "tdx" and res["evidence"]["device"] == "/dev/tdx_guest"
    assert run(root, "any", tmp_path / "o2", capsys)[0] == 0
    assert run(root, "sev-snp", tmp_path / "o3", capsys)[0] == 1


def test_the_kernel_log_alone_or_the_flags_alone(tmp_path, capsys):
    assert run(tree(tmp_path / "a", SNP_LOG), "sev-snp", tmp_path / "o", capsys)[0] == 0
    assert run(tree(tmp_path / "b", "", "fpu tdx_guest"), "tdx", tmp_path / "o2", capsys)[0] == 0
    # SEV without SNP is not the profile's SEV-SNP
    sev = "[    0.4] Memory Encryption Features active: AMD SEV\n"
    rc, _, res = run(tree(tmp_path / "c", sev, "fpu sev"), "sev-snp", tmp_path / "o3", capsys)
    assert rc == 1 and res["platform"] == "sev"


def test_an_ordinary_vm(tmp_path, capsys):
    root = tree(tmp_path, "[    0.0] Linux version 6.8.0\n", vendor="Amazon EC2", product="m6a.large")
    rc, out, res = run(root, "any", tmp_path / "o", capsys)
    assert rc == 1 and res["platform"] == "none" and "report" not in res
    assert run(root, "none", tmp_path / "o2", capsys)[0] == 0


def test_a_boot_line_dmesg_no_longer_holds_is_read_from_the_journal(monkeypatch):
    """dmesg's ring buffer: on a guest up a day or more, the boot's first lines
    can be gone (EC2, after a 24-hour soak, said "none" with /dev/sev-guest
    present). The journal's copy of this boot's kernel messages is read then."""
    later = "[93600.1] audit: type=1400 apparmor=\"ALLOWED\"\n" * 3
    calls = []

    class R:
        def __init__(self, out):
            self.returncode, self.stdout = 0, out

    def fake(logs):
        def run(cmd, **kw):
            calls.append(cmd[0])
            return R(logs[cmd[0]])
        return run

    monkeypatch.setattr(cvm.subprocess, "run", fake({"dmesg": later, "journalctl": SNP_LOG}))
    log = cvm.kernel_log("/")
    assert calls == ["dmesg", "journalctl"]
    assert "Memory Encryption Features active: AMD SEV SEV-ES SEV-SNP" in log and later in log
    # dmesg holding the line: the journal isn't read
    calls.clear()
    monkeypatch.setattr(cvm.subprocess, "run", fake({"dmesg": SNP_LOG + later, "journalctl": ""}))
    assert "SEV-SNP" in cvm.kernel_log("/") and calls == ["dmesg"]
    calls.clear()
    monkeypatch.setattr(cvm.subprocess, "run", fake({"dmesg": TDX_LOG, "journalctl": ""}))
    assert "tdx: Guest detected" in cvm.kernel_log("/") and calls == ["dmesg"]
    # neither has it: what dmesg said, and no platform from the log
    calls.clear()
    monkeypatch.setattr(cvm.subprocess, "run", fake({"dmesg": later, "journalctl": later}))
    assert cvm.kernel_log("/").count("apparmor") == 6 and calls == ["dmesg", "journalctl"]


def test_the_report_is_bound_to_the_nonce_and_kept_as_it_came(tmp_path, capsys, monkeypatch):
    root = tree(tmp_path, SNP_LOG, "fpu sev_snp", "sev-guest", tsm=True)
    blob = b"\x02\x00\x00\x00" + os.urandom(1180)
    seen = {}
    real_mkdir = os.mkdir

    def mkdir(path, mode=0o777):                        # configfs makes an entry's files: a stand-in does it here
        real_mkdir(path, mode)
        if os.path.dirname(path) != os.path.join(root, cvm.TSM):
            return
        open(os.path.join(path, "outblob"), "wb").write(blob)
        open(os.path.join(path, "provider"), "w").write("sev_guest\n")
        open(os.path.join(path, "generation"), "w").write("1\n")
        seen["entry"] = path
    monkeypatch.setattr(cvm.os, "mkdir", mkdir)
    rc, out, res = run(root, "sev-snp", tmp_path / "o", capsys, nonce="run 7, commit abc")
    assert rc == 0
    assert res["report"] == {"provider": "sev_guest", "generation": "1", "bytes": len(blob),
                             "sha256": hashlib.sha256(blob).hexdigest()}
    assert open(os.path.join(seen["entry"], "inblob"), "rb").read() == hashlib.sha512(b"run 7, commit abc").digest()
    assert open(tmp_path / "o" / "report.bin", "rb").read() == blob
    assert "VAREK doesn't verify it" in out


def test_usage(capsys):
    try:
        cvm.main(["--expect", "sgx"])
    except SystemExit as e:
        assert e.code == 2
    else:
        raise AssertionError("an unknown platform was taken")
