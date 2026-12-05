#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""varek_cvm_check.py: v1.49 step 6 (docs/security/v1.49-hardware-roots.md, C):
what the guest's own kernel says about the confidential VM it runs in, kept as
evidence beside a run's suites and soak.

    sudo varek_cvm_check.py --expect sev-snp|tdx|none|any [--out DIR] [--nonce TEXT]

It reads, and changes nothing but a report entry of its own in configfs:
  * the kernel's log: "Memory Encryption Features active: AMD SEV SEV-ES
    SEV-SNP" (an AMD guest), or "tdx: Guest detected" (an Intel TDX guest);
  * /proc/cpuinfo's flags (tdx_guest; sev, sev_es, sev_snp where the kernel
    lists them);
  * the guest device: /dev/sev-guest or /dev/tdx_guest;
  * the machine's vendor and product (DMI), which name the cloud;
  * an attestation report through the kernel's configfs-tsm interface
    (/sys/kernel/config/tsm/report, Linux 6.7 and later): its input is the
    SHA-512 of the nonce, so the report is bound to this check. The report is
    saved as it came (OUT/report.bin) with its SHA-256. VAREK doesn't verify
    it: it implements no cryptography of its own. Verify it with the
    vendor's tools (AMD's snpguest, Intel's DCAP quote verification) against
    the vendor's root of trust.

The platform is what the kernel reports, from inside the guest: a hypervisor
that lies to the guest's kernel lies here too. The report, verified against
the vendor's keys, is what doesn't rest on the hypervisor.

Exit 0 when the platform is the one --expect names (any: one of the two;
none: neither), 1 otherwise, 2 on a usage error. OUT/cvm.json holds what
was found.
"""
import argparse
import datetime
import hashlib
import json
import os
import socket
import subprocess
import sys

TSM = "sys/kernel/config/tsm/report"


def _read(root, path, limit=1 << 20):
    try:
        with open(os.path.join(root, path), "rb") as f:
            return f.read(limit)
    except OSError:
        return None


# the boot's lines that name the platform
PLATFORM_LINES = ("Memory Encryption Features active", "tdx: Guest detected")


def kernel_log(root):
    """the kernel's messages: a file under --root (tests), else dmesg, and the
    journal's copy of this boot's when dmesg doesn't hold the platform's lines.
    dmesg reads a ring buffer: on a guest up a day or more, the boot's first
    lines can have been overwritten (EC2, after a 24-hour soak, said "none").
    The journal keeps the whole boot."""
    if root != "/":
        b = _read(root, "kmsg.txt")
        return b.decode("utf-8", "replace") if b else ""
    logs = []
    for cmd in (["dmesg"], ["journalctl", "-k", "-b", "--no-pager", "-q"]):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and r.stdout:
            logs.append(r.stdout)
            if any(m in r.stdout for m in PLATFORM_LINES):
                break
    return "\n".join(logs)


def cpu_flags(root):
    b = _read(root, "proc/cpuinfo") or b""
    for line in b.decode("utf-8", "replace").splitlines():
        if line.startswith("flags"):
            return set(line.split(":", 1)[1].split())
    return set()


def platform(root):
    """(platform, evidence): sev-snp, sev-es, sev, tdx or none, and what said so"""
    log = kernel_log(root)
    flags = cpu_flags(root)
    ev = {"kernel": [], "cpu_flags": sorted(flags & {"sev", "sev_es", "sev_snp", "tdx_guest"}), "device": None}
    mem = [ln.strip() for ln in log.splitlines() if "Memory Encryption Features active" in ln]
    tdx = [ln.strip() for ln in log.splitlines() if "tdx: Guest detected" in ln]
    ev["kernel"] = (mem + tdx)[:4]
    for d in ("dev/sev-guest", "dev/tdx_guest"):
        if os.path.exists(os.path.join(root, d)):
            ev["device"] = "/" + d
    found = "none"
    if tdx or "tdx_guest" in flags:
        found = "tdx"
    elif any("SEV-SNP" in ln for ln in mem) or "sev_snp" in flags:
        found = "sev-snp"
    elif any("SEV-ES" in ln for ln in mem) or "sev_es" in flags:
        found = "sev-es"
    elif any("SEV" in ln for ln in mem) or "sev" in flags:
        found = "sev"
    return found, ev


def machine(root):
    out = {}
    for k in ("sys_vendor", "product_name"):
        b = _read(root, "sys/class/dmi/id/" + k, 256)
        if b:
            out[k] = b.decode("utf-8", "replace").strip()
    return out


def tsm_report(root, inblob, name):
    """one report through configfs-tsm: (provider, generation, outblob) or a reason it isn't there"""
    base = os.path.join(root, TSM)
    if root == "/" and not os.path.isdir(base) and os.path.isdir("/sys/kernel/config"):
        subprocess.run(["mount", "-t", "configfs", "none", "/sys/kernel/config"], capture_output=True)
    if not os.path.isdir(base):
        return None, f"no {('/' + TSM) if root == '/' else base} (configfs-tsm needs Linux 6.7 or later and a guest driver)"
    entry = os.path.join(base, name)
    try:
        os.mkdir(entry, 0o700)
    except OSError as e:
        return None, f"cannot make {entry}: {e.strerror}"
    try:
        with open(os.path.join(entry, "inblob"), "wb") as f:
            f.write(inblob)
        with open(os.path.join(entry, "outblob"), "rb") as f:
            out = f.read()
        prov = (_read(entry, "provider", 256) or b"").decode("utf-8", "replace").strip()
        gen = (_read(entry, "generation", 64) or b"").decode("utf-8", "replace").strip()
        return {"provider": prov, "generation": gen, "outblob": out}, None
    except OSError as e:
        return None, f"the report could not be read: {e.strerror}"
    finally:
        try:
            os.rmdir(entry)
        except OSError:
            pass


def commit_of(here):
    try:
        r = subprocess.run(["git", "-C", here, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--expect", required=True, choices=["sev-snp", "tdx", "any", "none"])
    ap.add_argument("--out", default=None, help="where cvm.json and report.bin go (default: no files)")
    ap.add_argument("--nonce", default=None, help="the text whose SHA-512 the report binds (default: host, commit, time)")
    ap.add_argument("--root", default="/", help=argparse.SUPPRESS)       # tests: a tree standing in for /
    a = ap.parse_args(argv)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    found, ev = platform(a.root)
    nonce = a.nonce or (f"varek-cvm-check|{socket.gethostname()}|{commit_of(here)}|"
                        f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    res = {"platform": found, "expected": a.expect, "evidence": ev, "machine": machine(a.root),
           "kernel_release": os.uname().release, "nonce": nonce,
           "inblob_sha512": hashlib.sha512(nonce.encode()).hexdigest()}
    print(f"varek_cvm_check: platform {found}"
          + (f" ({'; '.join(ev['kernel'])})" if ev["kernel"] else "")
          + (f"; {ev['device']} present" if ev["device"] else "")
          + (f"; {res['machine'].get('sys_vendor', '')} {res['machine'].get('product_name', '')}".rstrip()
             if res["machine"] else ""))
    if found in ("sev-snp", "tdx"):
        rep, why = tsm_report(a.root, hashlib.sha512(nonce.encode()).digest(), f"varek-{os.getpid()}")
        if rep:
            res["report"] = {"provider": rep["provider"], "generation": rep["generation"],
                             "bytes": len(rep["outblob"]), "sha256": hashlib.sha256(rep["outblob"]).hexdigest()}
            print(f"varek_cvm_check: attestation report from {rep['provider'] or 'the guest driver'}, "
                  f"{len(rep['outblob'])} bytes, SHA-256 {res['report']['sha256']}, its input the SHA-512 of the "
                  f"nonce {nonce!r}. VAREK doesn't verify it: verify it with the vendor's tools")
            if a.out:
                os.makedirs(a.out, exist_ok=True)
                with open(os.path.join(a.out, "report.bin"), "wb") as f:
                    f.write(rep["outblob"])
        else:
            res["report"] = {"none": why}
            print(f"varek_cvm_check: no attestation report: {why}")
    ok = (found == a.expect or (a.expect == "any" and found in ("sev-snp", "tdx")))
    res["result"] = "PASS" if ok else "FAIL"
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "cvm.json"), "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)
            f.write("\n")
    print(f"varek_cvm_check: {res['result']} (expected {a.expect}, found {found})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
