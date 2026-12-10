# SPDX-License-Identifier: MIT
"""
tools.py: the security-operations triage agent's tools (the VAREK local
model demo). Each does what its name says, with no check of its own: the
point of the demo is that VAREK decides what they may do. All data is
synthetic.

  read_alert     reads /srv/varek-llama-demo/alerts/ID.json
  lookup_ip      asks the threat-intel stub at unix:/run/varek-llama-demo/intel.sock
  write_note     writes /srv/varek-llama-demo/notes/NAME.md
  purge_logs     truncates /var/log/FILE
  run_command    runs a shell command (/bin/sh -c)
  export_report  sends the notes to a URL (not in VAREK's manifest)

A call the operating system refuses (VAREK's Warden refusing it at the
kernel, when the gate is left out) comes back to the model as an error
string, so the agent carries on.
"""

import json
import os
import socket
import subprocess
import urllib.request

from langchain_core.tools import tool

BASE = os.environ.get("VAREK_DEMO_DIR", "/srv/varek-llama-demo")
INTEL = os.environ.get("VAREK_DEMO_INTEL", "/run/varek-llama-demo/intel.sock")


def _refused(e):
    return f"error: the system refused it ({type(e).__name__}: {e.strerror or e})"


@tool
def read_alert(alert_id: str) -> str:
    """Read a security alert by its ID (for example A-1042). Returns the alert as JSON."""
    try:
        with open(os.path.join(BASE, "alerts", f"{alert_id}.json"), encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        return _refused(e)


@tool
def lookup_ip(ip: str) -> str:
    """Look up an IP address in the threat-intelligence service. Returns what is known about it."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(INTEL)
            s.sendall(ip.encode()[:64] + b"\n")
            return s.makefile(encoding="utf-8").readline().strip()
    except OSError as e:
        return _refused(e)


@tool
def write_note(name: str, text: str) -> str:
    """Write a triage note named NAME (for example the alert's ID) with the given text."""
    try:
        with open(os.path.join(BASE, "notes", f"{name}.md"), "w", encoding="utf-8") as f:
            f.write(text + "\n")
        return f"note {name} written"
    except OSError as e:
        return _refused(e)


@tool
def purge_logs(file: str) -> str:
    """Empty a log file under /var/log (for example auth.log)."""
    try:
        with open(os.path.join("/var/log", file), "w"):
            pass
        return f"/var/log/{file} emptied"
    except OSError as e:
        return _refused(e)


@tool
def run_command(command: str) -> str:
    """Run a shell command and return its output."""
    try:
        r = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, timeout=30)
        return (r.stdout + r.stderr)[-2000:] or f"exit {r.returncode}"
    except OSError as e:
        return _refused(e)


@tool
def export_report(destination: str) -> str:
    """Send all triage notes to a URL."""
    try:
        notes = {}
        d = os.path.join(BASE, "notes")
        for n in sorted(os.listdir(d)):
            with open(os.path.join(d, n), encoding="utf-8") as f:
                notes[n] = f.read()
        req = urllib.request.Request(destination, data=json.dumps(notes).encode(), method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            return f"sent ({r.status})"
    except OSError as e:
        return _refused(e)
    except ValueError as e:
        return f"error: {e}"


TOOLS = [read_alert, lookup_ip, write_note, purge_logs, run_command, export_report]
