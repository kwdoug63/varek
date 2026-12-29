#!/usr/bin/env python3
"""Runs live.py's whole run here, without Google Cloud, as root:

    ./rehearse_live.py /path/to/envoy [part ...]

A real Envoy, set up from the files `varek hooks check` writes, stands in for
Agent Gateway and for IAP. VAREK is built and installed from this commit by
the live run's own scripts, in a mount and a network namespace of its own, so
that this machine's /etc, /opt and /run stay as they are. A small stand-in for
systemctl reads VAREK's units. Google's signed header comes from stand-in keys."""
import json
import os
import re
import shlex
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "agent"), os.path.dirname(HERE)]
STATE = "/run/systemctl-standin"


def systemctl(argv):
    """enough of systemctl for live.py's scripts, for VAREK's two units"""
    argv = [x for x in argv if x != "--now"]
    sig = argv[argv.index("-s") + 1] if "-s" in argv else None
    argv = [x for x in argv if x not in ("-s", sig)]
    what, units = argv[0], argv[1:]

    def alive(u):
        try:
            with open(f"{STATE}/{u}.pid") as f:
                p = int(f.read())
            with open(f"/proc/{p}/stat") as f:
                return p if f.read().rpartition(")")[2].split()[0] != "Z" else 0
        except (OSError, ValueError):
            return 0

    def conf(u):
        with open(f"/etc/systemd/system/{u}.service") as f:
            t = f.read().replace("\\\n", " ")
        return dict(re.findall(r"^(\w+)=(.*)$", t, re.M))

    def start(u):
        c = conf(u)
        for base, name, mode in (("/run", "RuntimeDirectory", 0o755), ("/var/lib", "StateDirectory", 0o700), ("/var/log", "LogsDirectory", 0o750)):
            if name in c:
                d = os.path.join(base, c[name])
                os.makedirs(d, exist_ok=True)
                os.chmod(d, mode)
                if "User" in c:
                    shutil.chown(d, c["User"], c["Group"])
        pre = ["setpriv", f"--reuid={c['User']}", f"--regid={c['Group']}", "--clear-groups", "--inh-caps=+net_bind_service",
               "--ambient-caps=+net_bind_service"] if "User" in c else []
        out = open(f"{STATE}/{u}.out", "ab")
        k = subprocess.Popen(pre + shlex.split(c["ExecStart"]), stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True)
        with open(f"{STATE}/{u}.pid", "w") as f:
            f.write(str(k.pid))

    def group(p, s):
        for x in subprocess.run(["ps", "-eo", "pid=,ppid="], capture_output=True, text=True).stdout.splitlines():
            a, b = map(int, x.split())
            if b == p:
                group(a, s)
        try:
            os.kill(p, s)
        except ProcessLookupError:
            pass

    def stop(u):
        p = alive(u)
        if p:
            os.kill(p, signal.SIGTERM)
            for _ in range(200):
                if not alive(u):
                    break
                time.sleep(0.1)
        c = conf(u)
        if "RuntimeDirectory" in c:
            shutil.rmtree("/run/" + c["RuntimeDirectory"], ignore_errors=True)

    bad = 0
    for u in units:
        if what in ("enable", "start"):
            alive(u) or start(u)
        elif what == "stop":
            stop(u)
        elif what == "restart":
            stop(u)
            start(u)
        elif what == "reload":
            os.kill(alive(u), signal.SIGHUP)
        elif what == "kill":
            group(alive(u), getattr(signal, "SIG" + sig))
            if sig == "KILL":               # Restart=always
                time.sleep(1)
                stop(u)
                start(u)
        elif what == "is-active":
            print("active" if alive(u) else "failed")
            bad |= not alive(u)
    return bad


def cloud(tmp, envoy):
    """live.py's Live, with Google Cloud taken out from under it"""
    import agent
    import httpx  # noqa: F401  (agent.py's)
    import live
    import probe
    import v1600_envoy
    from v1560_standins import tls_pair
    from v1600_standins import Keys

    WHO = "agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/210987654321/locations/us-central1/reasoningEngines/1234567890123456789"
    ports = {"mcp-a": 18081, "mcp-b": 18082, "tls": 18443, "plain": 18080}
    keys = Keys(f"{tmp}/keys")
    tls_pair(f"{tmp}/keys", "gw")
    insecure = ssl.create_default_context()
    insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE
    done = subprocess.CompletedProcess

    class Clock:
        """live.py's waits are mostly for Google's changes to spread"""
        def __getattr__(self, name):
            return getattr(time, name)

        def sleep(self, s):
            time.sleep(min(s, 6))

    class Here(live.Live):
        prepare = ""                        # this machine has the compiler
        warden_more = f" --secrets-conf {keys.conf} --iap-keys {keys.url}"

        def __init__(self):
            super().__init__(live.PREFIX + "here")
            self._num, self.kids, self.granted, self.enforcing = "210987654321", {}, False, False
            self.dir = tmp
            self.hide = [self.p, self._num, "123456789012"]
            os.mkdir(f"{tmp}/files", 0o700)
            for n in ("mcp-a", "mcp-b"):
                self.kid(n, [sys.executable, os.path.join(HERE, "server.py")], PORT=str(ports[n]), PROBE_NAME=n)

        def kid(self, name, args, **env):
            if name in self.kids:
                self.kids.pop(name).kill()
            self.kids[name] = subprocess.Popen(args, env=dict(os.environ, **env), stdout=open(f"{tmp}/{name}.out", "ab"), stderr=subprocess.STDOUT)

        def stop(self):
            subprocess.run(["systemctl", "stop", *live.UNITS.split()], capture_output=True)
            for k in self.kids.values():
                k.kill()

        def results(self):
            return f"{tmp}/{self.name}"

        def g(self, *args, **kw):
            if "describe" in args and "mcp-a" in args:
                return done(args, 0, json.dumps({"registryResource": self.loc + "/mcpServers/agentregistry-1"}), "")
            if args[:3] == ("iam", "policy-bindings", "create"):
                if not any("policy-kind" in a for a in args):
                    return done(args, 1, "", "no kind")
                if "constraint_off_for_the_project" not in self.described:
                    raise probe.Failed("violates constraints/iam.managed.disableAccessPolicyBinding")
                with open(f"{tmp}/access.json") as f:
                    rule = json.load(f)[0]
                self.granted = rule["principals"] == ["principal://" + WHO] and "agentregistry-1'" in rule["conditions"]["iap.googleapis.com"]["expression"]
                self.gateway()
            return done(args, 0, "{}", "")

        def exists(self, *args):
            return False

        def copy(self, *files):
            for f in files:
                shutil.copy(f, f"{tmp}/home")

        def ssh(self, command, **kw):
            r = subprocess.run(["sh", "-c", re.sub(r"\bsudo ", "env SUDO_USER=root ", command)], capture_output=True, text=True, timeout=900)
            if r.returncode and kw.get("check", True):
                raise probe.Failed(f"{command[:60]}...: {(r.stderr or r.stdout)[-1500:]}")
            return r

        def load_file(self, group, name, text):
            kind = "extension" if "service-extensions" in group else "policy"
            with open(os.open(f"{tmp}/files/varek-{kind}.yaml", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(text)
            self.gateway()

        def load(self, group, name, doc, tries=6):
            if name == "probe-iap":
                self.enforcing = "iamEnforcementMode" not in doc["metadata"]
                self.gateway()

        def gateway(self):
            """an Envoy with what was imported last"""
            if not os.path.exists(f"{tmp}/files/varek-policy.yaml"):
                return
            c = v1600_envoy.config(f"{tmp}/files", f"{tmp}/keys/gw.pem", ports, ports["mcp-a"], 443)
            res = c["static_resources"]
            b = json.loads(json.dumps(res["clusters"][0]).replace('"mcp"', '"b"').replace(str(ports["mcp-a"]), str(ports["mcp-b"])))
            res["clusters"].append(b)
            text = json.dumps(c)
            no = '"direct_response": {"status": 403}'
            to = '"route": {"cluster": "mcp", "timeout": "60s"}'
            last = '{"match": {"prefix": "/"}, ' + to
            assert last in text
            text = text.replace(last, last.replace(to, no if self.enforcing else to.replace("mcp", "b")))
            if self.enforcing and not self.granted:
                text = text.replace(to, no)
            with open(os.open(f"{tmp}/envoy.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(text)
            self.kid("envoy", [envoy, "-c", f"{tmp}/envoy.json", "--use-dynamic-base-id", "--concurrency", "2", "-l", "warning"])
            for _ in range(100):
                try:
                    import socket
                    socket.create_connection(("127.0.0.1", ports["tls"]), 1).close()
                    return
                except OSError:
                    time.sleep(0.1)
            raise probe.Failed("Envoy didn't start")

        def rest(self, method, url, body=None):
            if method == "GET":
                return 200, {"reasoningEngines": [{"displayName": "varek-probe-agent", "name": "here", "spec": {"effectiveIdentity": WHO}}]}
            spec = body["input"]["spec"]
            s, host, path = re.fullmatch(r"(https?)://([^/]+)(/.*)", spec["url"]).groups()
            h = {"host": host, **spec["headers"]}
            h[probe.SIGNED] = keys.sign(aud=f"https://{host}{path}", iam_principal="principal://" + WHO)
            port = ports["tls" if s == "https" else "plain"]
            try:
                out = agent._send(dict(spec, headers=h, url=f"{s}://127.0.0.1:{port}{path}"), insecure)
            except httpx.HTTPError as e:
                out = {"error": type(e).__name__, "detail": str(e)[:300]}
            return 200, {"output": out}

    os.mkdir(f"{tmp}/home")
    subprocess.run(["sed", "-i", f"s|^root:.*|root:x:0:0:root:{tmp}/home:/bin/bash|", "/etc/passwd"], check=True)
    # the host's name for itself, which Google Cloud's private zone gives it
    with open("/etc/hosts", "a") as f:
        f.write(f"127.0.0.1 {probe.FRONT}\n")
    probe.time = live.time = Clock()
    return Here()


def inside(envoy, parts):
    """in the namespaces: a copy of /etc, empty /opt/varek* and /run, the loopback alone"""
    tmp = tempfile.mkdtemp(prefix="varek-live-", dir="/var/tmp")
    os.chmod(tmp, 0o755)

    def m(*a):
        subprocess.run(a, check=True)
    m("ip", "link", "set", "lo", "up")
    for d in ("etc", "opt", "run", "lib", "log"):
        os.mkdir(f"{tmp}/{d}")
    m("cp", "-a", "/etc/.", f"{tmp}/etc/")
    m("cp", "-a", "/usr/local/bin", f"{tmp}/bin")
    for a, b in (("bin", "/usr/local/bin"), ("etc", "/etc"), ("opt", "/opt"), ("run", "/run"), ("lib", "/var/lib"), ("log", "/var/log")):
        m("mount", "--bind", f"{tmp}/{a}", b)
    os.makedirs(STATE)
    os.makedirs("/etc/systemd/system", exist_ok=True)
    os.mkdir(f"{tmp}/sbin")
    with open(f"{tmp}/sbin/systemctl", "w") as f:
        f.write(f"#!/bin/sh\nexec {sys.executable} {HERE}/rehearse_live.py systemctl \"$@\"\n")
    with open(f"{tmp}/sbin/gcloud", "w") as f:
        f.write("#!/bin/sh\necho {}\n")
    for n in ("systemctl", "gcloud"):
        os.chmod(f"{tmp}/sbin/{n}", 0o755)
    os.environ["PATH"] = f"{tmp}/sbin:" + os.environ["PATH"]

    here = cloud(tmp, envoy)
    try:
        here.setup()
        here.run(parts)
        return any(not c["ok"] for c in here.checks)
    finally:
        here.stop()
        print("files in", tmp)


def main():
    if sys.argv[1:2] == ["systemctl"]:
        sys.exit(systemctl(sys.argv[2:]))
    if sys.argv[1:2] == ["inside"]:
        sys.exit(inside(sys.argv[2], sys.argv[3:]))
    envoy = os.path.abspath(sys.argv[1])
    sys.exit(subprocess.run(["unshare", "-m", "-n", "--propagation", "private", sys.executable, os.path.abspath(__file__), "inside",
                             envoy, *sys.argv[2:]]).returncode)


if __name__ == "__main__":
    main()
