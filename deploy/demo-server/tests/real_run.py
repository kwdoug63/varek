#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""A real run of the hosted demo, with VAREK itself (not fake_varek.py): the
runner and the web service in this process, the built checkout's `varek`, a
fresh access code, the secops scenario held at the kernel and approved through
the web API, then the evidence archive checked (its SHA256SUMS, no private key)
and audited with varek_audit.py.

Run as root after `make -C varek/v1_4 all` (it needs what `varek demo` needs):

    sudo python3 deploy/demo-server/tests/real_run.py

It prints REAL RUN: PASS, or says what failed and exits 1."""
import http.client
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
V14 = os.path.join(SRC, "varek", "v1_4")
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lib"))
import demo_common  # noqa: E402
import runner as runner_mod  # noqa: E402
import web  # noqa: E402

URL = "https://demo.example.org"


def fail(msg, text=""):
    if text:
        print(text[-4000:])
    print("REAL RUN: FAIL: " + msg)
    sys.exit(1)


def main():
    if os.geteuid() != 0:
        fail("run as root")
    varek = os.path.join(V14, "tools", "varek")
    if not os.path.exists(os.path.join(V14, "warden")):
        fail("build VAREK first: make -C varek/v1_4 all")
    os.makedirs("/srv", mode=0o755, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="varek-demo-real.", dir="/srv")    # where the server keeps it
    os.chmod(tmp, 0o755)
    state = os.path.join(tmp, "state")
    os.makedirs(os.path.join(state, "codes"), mode=0o700)
    cfg = dict(demo_common.DEFAULTS, url=URL, state_dir=state, socket=os.path.join(tmp, "run", "r.sock"),
               off_file=os.path.join(tmp, "OFF"), static_dir=os.path.join(os.path.dirname(HERE), "static"),
               varek=[varek], listen_port=0, min_free_mb=200)
    rsrv, _runner = runner_mod.serve(cfg)
    threading.Thread(target=rsrv.serve_forever, daemon=True).start()
    wsrv, _app = web.build(cfg)
    threading.Thread(target=wsrv.serve_forever, daemon=True).start()
    port = wsrv.server_address[1]
    cookie = {}

    def req(method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        h = {"Origin": URL}
        if body is not None:
            h["Content-Type"] = "application/json"
        if cookie:
            h["Cookie"] = "vd_session=" + cookie["v"]
        c.request(method, path, body=None if body is None else json.dumps(body), headers=h)
        r = c.getresponse()
        data = r.read()
        ck = r.getheader("Set-Cookie") or ""
        if "vd_session=" in ck:
            cookie["v"] = ck.split("vd_session=")[1].split(";")[0]
        c.close()
        if r.getheader("Content-Type", "").startswith("application/json"):
            data = json.loads(data)
        return r.status, data

    code = demo_common.Codes(state).add("real_run.py", 4, 1)
    st, d = req("POST", "/api/login", {"code": code})
    if st != 200 or d.get("runs_left") != 4:
        fail("sign-in: %s %r" % (st, d))
    st, d = req("POST", "/api/run", {"scenario": "secops"})
    if st != 200:
        fail("start: %s %r" % (st, d))
    run = d["run"]
    print("run %s started" % run)

    def until(pred, secs, run):
        t0 = time.time()
        d = {}
        while time.time() - t0 < secs:
            st, d = req("GET", "/api/run/" + run)
            if st != 200:
                fail("poll: %s %r" % (st, d))
            if pred(d):
                return d
            time.sleep(0.5)
        fail("timed out after %d s (state %s)" % (secs, d.get("state")), d.get("text", ""))

    d = until(lambda d: d["held"] or d["state"] == "done", 240, run)
    if not d["held"]:
        fail("the run finished without holding a call", d["text"])
    for hidden in ("sudo varek", "second terminal", "run as root"):
        if hidden in d["text"]:
            fail("the page shows %r" % hidden, d["text"])
    print("held after %.0f s; approving" % (time.time() - d["started"]))
    st, r = req("POST", "/api/run/%s/decide" % run, {"decision": "approve"})
    if st != 200:
        fail("approve: %s %r" % (st, r))
    d = until(lambda d: d["state"] == "done", 300, run)
    print(d["text"])
    if d["result"] != "PASS" or not d["evidence"]:
        fail("result %r, evidence %r" % (d["result"], d["evidence"]))
    for leak in ("Evidence kept in", "/opt/varek", tmp):
        if leak in d["text"]:
            fail("the page shows %r" % leak)
    out = os.path.join(state, "runs", run, "out")
    if [f for _r, _d, fs in os.walk(out) for f in fs if f == "warden"]:
        fail("the private key is still on disk")

    st, blob = req("GET", "/api/run/%s/evidence" % run)
    if st != 200:
        fail("evidence: %s" % st)
    dest = os.path.join(tmp, "download")
    with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
        names = tar.getnames()
        if any(n.startswith("/") or ".." in n.split("/") for n in names):
            fail("odd names in the archive: %r" % names)
        tar.extractall(dest, filter="data")
    if any(n.endswith("/warden") for n in names):
        fail("the archive holds the private key")
    top = os.path.join(dest, names[0].split("/")[0])
    print("archive: %s" % ", ".join(sorted(os.listdir(top))))
    r = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=top, capture_output=True, text=True)
    print(r.stdout.strip())
    if r.returncode:
        fail("SHA256SUMS", r.stderr)
    r = subprocess.run([sys.executable, os.path.join(V14, "tools", "varek_audit.py"),
                        "--checker", os.path.join(V14, "tools", "vdp_cert_check"), "--policy", "policy.txt",
                        "--pubkey", "warden.pub", "--anchor", "anchor", "verdicts.log"],
                       cwd=top, capture_output=True, text=True)
    print(r.stdout.strip()[-3000:])
    if r.returncode:
        fail("varek_audit.py exited %d" % r.returncode, r.stderr)
    for scenario in ("healthcare", "defense"):          # no held call in these two
        st, d = req("POST", "/api/run", {"scenario": scenario})
        if st != 200:
            fail("start %s: %s %r" % (scenario, st, d))
        d = until(lambda d: d["state"] == "done", 300, d["run"])
        last = [ln for ln in d["text"].splitlines() if "DEMO RESULT" in ln]
        print("%s: %s" % (scenario, last[0].strip() if last else "?"))
        if d["result"] != "PASS" or not d["evidence"]:
            fail("%s: result %r, evidence %r" % (scenario, d["result"], d["evidence"]), d["text"])
    st, me = req("GET", "/api/me")
    if me.get("runs_left") != 1:
        fail("runs left %r, not 1" % me.get("runs_left"))
    wsrv.shutdown()
    rsrv.shutdown()
    rsrv.server_close()
    subprocess.run(["rm", "-rf", "--", tmp])
    print("REAL RUN: PASS")


if __name__ == "__main__":
    main()
