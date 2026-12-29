#!/usr/bin/env python3
"""v1.60's live run: VAREK itself at a real Agent Gateway
(docs/security/v1.60-agent-gateway.md, D14). It follows the setup guide,
docs/install/agent-gateway.md, on a host in a Google Cloud project made only
for it.

Run it in Google Cloud Shell:

    ./live.py setup   --project varek-agw-live-NNNN
    ./live.py run     --project varek-agw-live-NNNN
    ./live.py cleanup --project varek-agw-live-NNNN

setup can be run again: it makes only what is missing. run writes
results-160-live.json, with no token, secret, account, project ID or project
number in it, and says of each call whether it went as VAREK's design says.
cleanup deletes the project, and so everything in it.
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time

import probe
from probe import FRONT, NET, REGION, SUB_GW, VM, ZONE, Failed, say, sh

PREFIX = "varek-agw-live-"
V14 = os.path.dirname(os.path.dirname(probe.HERE))
POLICY = """\
require warden 1.60
hook agent-gateway gateway={gw}
mcp gateway {a}
allow mcp {a} initialize
allow mcp {a} notifications/initialized
allow mcp {a} tools/list
allow mcp {a} tools/call get_* max_body=1048576
allow mcp {a} tools/call big
allow mcp {a} tools/call stream
allow mcp {a} tools/call update_contact arg /region in ["EU","US"]
step_up mcp {a} tools/call merge_contacts single_use
deny mcp {a} tools/call delete_*
"""
UNITS = "varek-agentgw-warden varek-agentgw-front"
W, F = UNITS.split()
STREAMS = "/var/lib/varek/agentgw"
FLOG = "/var/log/varek-agentgw/front.jsonl"
PARTS = ("dry", "enforce", "sizes", "rotate", "on_purpose", "iap_enforces")
CONSTRAINT = "iam.managed.disableAccessPolicyBinding"


class Live(probe.Probe):
    name = "results-160-live.json"
    prepare = """
cloud-init status --wait >/dev/null 2>&1 || true
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null && apt-get install -yq build-essential libseccomp-dev libssl-dev python3-cryptography >/dev/null
"""
    warden_more = ""                        # the rehearsal's own keys

    def __init__(self, project):
        super().__init__(project)
        self.calls, self.waits, self.described, self.checks, self.log = [], {}, {}, [], []

    def host(self, script, **kw):
        """a script as root on VAREK's host; never anything secret on its command line"""
        b = base64.b64encode(("set -eu\n" + script).encode()).decode()
        return self.ssh(f'sudo bash -c "$(echo {b} | base64 -d)"', **kw)

    def check(self, what, ok, seen=None):
        self.checks.append({"check": what, "ok": bool(ok), "seen": seen})
        say(("PASS  " if ok else "FAIL  ") + what + ("" if ok else f": {str(seen)[:300]}"))
        return ok

    # ---- setup ----

    def setup(self):
        self.network()
        # the guide's section 4: the host needs a way out for Google's keys, and nobody else may reach port 443
        if not self.exists("compute", "routers", "describe", "probe-router", f"--region={REGION}"):
            self.g("compute", "routers", "create", "probe-router", f"--network={NET}", f"--region={REGION}")
        if not self.exists("compute", "routers", "nats", "describe", "probe-nat", "--router=probe-router", f"--region={REGION}"):
            self.g("compute", "routers", "nats", "create", "probe-nat", "--router=probe-router", f"--region={REGION}",
                   "--auto-allocate-nat-external-ips", "--nat-custom-subnet-ip-ranges=probe-sub-vm")
        for n, prio, action, src in (("varek-agentgw-gateway", 900, "ALLOW", SUB_GW), ("varek-agentgw-others", 1000, "DENY", "0.0.0.0/0")):
            if not self.exists("compute", "firewall-rules", "describe", n):
                self.g("compute", "firewall-rules", "create", n, f"--network={NET}", "--direction=INGRESS", f"--priority={prio}",
                       f"--action={action}", "--rules=tcp:443", f"--source-ranges={src}", "--target-tags=probe")
        say("VAREK's host")
        self.vm("ubuntu-2404-lts-amd64", "ubuntu-os-cloud", "e2-standard-2")
        self.retry("the host's SSH", lambda: self.ssh("true"), tries=10)
        self.send()
        self.retry("VAREK's build and installation", lambda: self.host(self.install()), tries=3)
        self.servers()
        self.agent_gateway()
        say("IAP in its dry run")
        self.iap(dry=True)
        self.policy("probe-iap-policy", "probe-iap", "REQUEST_AUTHZ")
        self.agents()
        say("SETUP DONE")

    def send(self):
        """this commit's source and varek-extproc, which needs Go, to the host"""
        src, exe = os.path.join(self.dir, "varek.tgz"), os.path.join(self.dir, "varek-extproc")
        sh(["git", "-C", os.path.dirname(os.path.dirname(V14)), "archive", "--format=tar.gz", "-o", src, "HEAD"])
        sh(["env", "CGO_ENABLED=0", "go", "build", "-C", os.path.join(V14, "extproc"), "-trimpath", "-o", exe, "."])
        self.copy(src, exe)

    def copy(self, *files):
        self.g("compute", "scp", *files, f"{VM}:", f"--zone={ZONE}", "--tunnel-through-iap")

    def install(self):
        """the guide's sections 2 and 3, on the host, with the stream signed"""
        policy = POLICY.format(gw=self.gw, a=self.url("mcp-a") + "/mcp")
        return self.prepare + f"""
home=$(getent passwd "${{SUDO_USER:-root}}" | cut -d: -f6)
rm -rf /opt/varek-src && mkdir -p /opt/varek-src && tar -xzf "$home/varek.tgz" -C /opt/varek-src
make -s -C /opt/varek-src/varek/v1_4 all >/dev/null
install -m 755 "$home/varek-extproc" /opt/varek-src/varek/v1_4/varek-extproc
make -s -C /opt/varek-src/varek/v1_4 install PREFIX=/opt/varek >/dev/null
for u in varek-agentgw varek-secrets; do
  id -u "$u" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$u"
done
if [ ! -e /etc/varek/agentgw.secret ]; then
  install -d -m 0755 /etc/varek && (umask 077; openssl rand -hex 32 > /etc/varek/agentgw.secret) && chown varek-agentgw /etc/varek/agentgw.secret
fi
[ -e /etc/varek/stream.key ] || /opt/varek/tools/varek_keygen /etc/varek/stream.key >/dev/null
cat > /etc/varek/agentgw.policy <<'POLICY'
{policy}POLICY
chmod 644 /etc/varek/agentgw.policy
/opt/varek/tools/vdp_check /etc/varek/agentgw.policy lint
cp /opt/varek/tools/systemd/{W}.service /opt/varek/tools/systemd/{F}.service /etc/systemd/system/
sed -i "s| --dry-run'| --sign-key /etc/varek/stream.key{self.warden_more} --dry-run'|" /etc/systemd/system/{W}.service
grep -q sign-key /etc/systemd/system/{W}.service
systemctl daemon-reload && systemctl enable --now {UNITS}
sleep 3
systemctl is-active {UNITS}
"""

    # ---- the run's pieces ----

    def files(self, extension_only=False):
        """the guide's section 5: varek hooks check writes the files, and they are imported as they are"""
        r = self.host(f"/usr/local/bin/varek hooks check --platform agent-gateway {FRONT} --policy /etc/varek/agentgw.policy "
                      "--secret /etc/varek/agentgw.secret --out /root/agentgw", check=False)
        self.check("varek hooks check on the host", r.returncode == 0 and "varek hooks check: PASS" in r.stdout, r.stdout[-1200:] + r.stderr[-600:])
        for kind, group in (("extension", ["service-extensions", "authz-extensions"]), ("policy", ["network-security", "authz-policies"])):
            text = self.host(f"cat /root/agentgw/varek-{kind}.yaml").stdout
            if kind == "extension":
                m = re.search(r'varek_secret: "([0-9a-f]{64})"', text)
                if not m:
                    raise Failed("the extension's file holds no secret")
                self.private(m[1])
            elif extension_only:
                break
            self.load_file(group, "varek", text)
        self.host("rm -rf /root/agentgw")

    def load_file(self, group, name, text):
        f = os.path.join(self.dir, "import.yaml")
        with open(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as h:
            h.write(text)
        try:
            self.retry(name, lambda: self.g(*group, "import", name, f"--source={f}", f"--location={REGION}"), wait=45, tries=6)
        finally:
            os.remove(f)

    def private(self, *more):
        """what may not be in the results"""
        if not hasattr(self, "hide"):
            who = sh(["gcloud", "config", "get-value", "account"], check=False).stdout.strip()
            above = sh(["gcloud", "projects", "get-ancestors", self.p, "--format=value(id)"], check=False).stdout.split()
            self.hide = [x for x in {self.p, self.num, who, who.split("@")[0], *above} if len(x) > 3]
        self.hide += [x for x in more if x not in self.hide]

    def judge(self, out):
        g = out["got"] if isinstance(out["got"], dict) else {}
        text = str(g.get("text", ""))
        ref = re.search(r"\(varek:([0-9a-f]+):(r?\d+)\)", text)
        out["seen"] = ("reached" if out["reached_server"] else "varek" if ref else f"status {g.get('status', g.get('error', '-'))}")
        if ref:
            out["ref"] = [ref[1], ref[2]]

    def tool(self, phase, what, tool, want=None, args=None, server="mcp-a", **more):
        """want: reached, varek (refused by VAREK, with its reference), a status (nothing reached), or None (only noted)"""
        rpc = more.pop("rpc", None)
        if rpc is None and not more.get("fill") and more.get("http", "POST") == "POST":
            rpc = {"method": "tools/call", "params": {"name": tool, "arguments": args or {}}}
        c = self.call(phase, what, server=server, tool=tool, rpc=rpc, **more)
        if want is not None:
            ok = c["seen"] == want if isinstance(want, str) else c["seen"] in [f"status {s}" for s in want]
            self.check(f"{phase}: {what}: " + (want if isinstance(want, str) else "/".join(map(str, want))), ok, c["seen"])
        return c

    def streams(self):
        """[(file, its records)], a Warden each, in order; and the service's log"""
        text = self.retry("the streams", lambda: self.host(
            f"cd {STREAMS} && for f in $(ls -v hooks.*.jsonl*); do echo \"== $f\"; cat \"$f\"; done; echo '== front'; cat {FLOG}")).stdout
        out = []
        for ln in text.splitlines():
            if ln.startswith("== "):
                out.append((ln[3:], []))
            elif ln.startswith("{") and out:
                try:
                    out[-1][1].append(json.loads(ln))
                except ValueError:          # a line half written
                    pass
        front = out.pop()[1]
        return out, front

    def record_of(self, call, streams=None):
        """VAREK's record of a call, by its trace ID or by the reference in its refusal"""
        trace, ref = call["traceparent"].split("-")[1], call.get("ref")
        for _, rs in streams or self.streams()[0]:
            for r in rs:
                if r.get("event") == "agent_gateway_request" and (r.get("trace_id") == trace or ref == [
                        r["run"], str(r["decision"]) if "decision" in r else f"r{r['agent_gateway_request']}"]):
                    return r
        return None

    def restart(self, phase, what, do):
        """after `do` on the host, a good call has to go through again"""
        self.host(do)
        for _ in range(6):
            if self.call(phase, what, tool="get_contact")["reached_server"]:
                return self.check(f"{phase}: {what}: calls go through", True)
            time.sleep(5)
        return self.check(f"{phase}: {what}: calls go through", False, "not after six tries")

    # ---- the run ----

    def run(self, parts=()):
        if parts:
            self.name = "results-160-live-parts.json"
        a = self.agent()
        if not a:
            raise Failed("no agent: run setup first")
        self.agent_name, self.who = a["name"], "principal://" + a["spec"]["effectiveIdentity"]
        self.private()
        self.began = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for part in parts or PARTS:
            try:
                getattr(self, part)()
            except (Failed, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as e:
                self.check(f"the part `{part}` ran to its end", False, str(e)[-600:])
        self.end()

    def dry(self):
        P = "1 dry run"
        say("as setup leaves it, whatever an earlier run changed")
        self.host(f"grep -q -- --dry-run /etc/systemd/system/{W}.service || {{ sed -i \"s|/etc/varek/stream.key{self.warden_more}'|"
                  f"/etc/varek/stream.key{self.warden_more} --dry-run'|\" /etc/systemd/system/{W}.service; systemctl daemon-reload; }}; "
                  f"rm -f /etc/varek/agentgw.secret.old; systemctl restart {UNITS}; sleep 3; grep -c -- --dry-run /etc/systemd/system/{W}.service")
        self.iap(dry=True)
        self.policy("probe-iap-policy", "probe-iap", "REQUEST_AUTHZ")
        self.files()
        self.until("VAREK is asked", lambda: self.record_of(self.call(P, "is VAREK asked?", tool="get_contact")), 20)
        good = self.tool(P, "an allowed call", "get_contact", "reached")
        r = self.record_of(good) or {}
        self.check("the record names the agent Google's header names, checked with Google's keys", r.get("agent") == self.who,
                   r.get("agent_unverified") or r.get("agent") or "no record")
        self.check("the gateway sends :scheme, and VAREK allows the call", r.get("answer") == "allowed" and r.get("rule") == "mcp_allowed", r)
        bad = self.tool(P, "a call the policy refuses goes on", "delete_contact", "reached")
        r = self.record_of(bad) or {}
        self.check("... and is recorded as not enforced", r.get("dry_run") is True and r.get("rule") == "policy_match" or "enforced" in json.dumps(r), r)
        self.described["dry_run_record"] = r
        self.tool(P, "without TLS", "get_contact", scheme="http")
        self.tool(P, "a server VAREK's policy doesn't name", "get_contact", "reached", server="mcp-b")
        r = self.host(f"/usr/local/bin/varek refusals $(ls -t {STREAMS}/hooks.*.jsonl | head -1) | tail -15", check=False)
        self.check("varek refusals lists it", "delete_contact" in r.stdout, r.stdout[-800:] + r.stderr[-400:])
        self.described["dry_refusals"] = r.stdout[-3000:]

    def enforce(self):
        P = "2 enforcing"
        self.host(f"sed -i \"s| --dry-run'|'|\" /etc/systemd/system/{W}.service; ! grep -q -- \"--dry-run'\" /etc/systemd/system/{W}.service; "
                  f"systemctl daemon-reload && systemctl restart {W}; sleep 3; systemctl is-active {W}")
        t = lambda *x, **y: self.tool(P, *x, **y)
        t("initialize", None, "reached", rpc={"method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "probe", "version": "1"}}})
        t("tools/list", None, "reached", rpc={"method": "tools/list", "params": {}})
        t("an allowed call", "get_contact", "reached", {"id": "7"})
        t("an argument the rule allows", "update_contact", "reached", {"region": "EU"})
        t("an argument it doesn't", "update_contact", "varek", {"region": "CN"})
        t("a tool the policy denies", "delete_contact", "varek", {"id": "7"})
        t("a tool no rule names", "export_all", "varek")
        t("a tool's name with an accent", "exporté", "varek")
        t("a call that needs approval", "merge_contacts", "varek", {"from": "1", "to": "2"})
        r = self.host("/usr/local/bin/varek pending --json", check=False)
        ids = re.findall(r'"id": ?"([0-9a-f]{16})"', r.stdout)
        run = re.findall(r'"run": ?"([0-9a-f]{32})"', r.stdout) or [self.calls[-1].get("ref", [""])[0]]
        self.check("varek pending shows its grant", len(set(ids)) == 1 and run[0], r.stdout[-600:] + r.stderr[-300:])
        if ids and run[0]:
            r = self.host(f"/usr/local/bin/varek approve {run[0]} {ids[0]} --reason live-run", check=False)
            self.check("varek approve", r.returncode == 0, r.stdout[-300:] + r.stderr[-300:])
            t("the same call once approved", "merge_contacts", "reached", {"from": "1", "to": "2"})
            t("... and a second time", "merge_contacts", "varek", {"from": "1", "to": "2"})
        t("a batch", None, "varek", rpc='[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]')
        t("the tool's name twice", None, "varek", rpc='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_contact","name":"delete_contact","arguments":{}}}')
        t("compressed", "get_contact", "varek", gzip=True, headers={"content-encoding": "gzip"})
        t("GET", None, "varek", http="GET")
        t("another path of the server", "get_contact", "varek", path="/other")
        t("without TLS", "get_contact", scheme="http")
        t("in three parts", "get_contact", "reached", pause=0.3)
        t("the server's name in capitals", "delete_contact", "varek", headers={"host": self.url("mcp-a").split("//")[1].upper()})
        t("the server's name with :443", "delete_contact", "varek", headers={"host": self.url("mcp-a").split("//")[1] + ":443"})
        t("to b, Host says a", "delete_contact", "varek", server="mcp-b", headers={"host": self.url("mcp-a").split("//")[1]})
        c = t("the agent sends its own signed header", "get_contact", "reached", headers={probe.SIGNED: "probe.forged.header"})
        r = self.record_of(c) or {}
        self.check("... and the record names the agent all the same", r.get("agent") == self.who, r.get("agent_unverified") or r)

    def sizes(self):
        P = "3 size and time"
        t = lambda *x, **y: self.tool(P, *x, **y)
        t("300 KB", "get_contact", "reached", fill=300000)
        t("900 KB", "get_contact", fill=900000)
        c = t("a stream of five events", "stream", "reached")
        at = c["got"].get("arrived_ms") or [0]
        self.check("... as they come", at[-1] - at[0] > 2500, at)
        t("a 300 KB answer", "big", "reached")
        for i in range(12):
            self.call(P, f"asked {i + 1}", tool="get_contact")
            self.call(P, f"not asked {i + 1}", tool="get_contact", server="mcp-b")
        ms = {k: sorted(c["got"].get("headers_ms", 0) for c in self.calls if c["phase"] == P and c["call"].startswith(k + " "))
              for k in ("asked", "not asked")}
        self.described["median_ms"] = {k: v[len(v) // 2] for k, v in ms.items()}
        say("median, ms:", self.described["median_ms"])

    def rotate(self):
        """the guide's section 8, another secret"""
        P = "4 another secret"
        self.host("cp -p /etc/varek/agentgw.secret /etc/varek/agentgw.secret.old && openssl rand -hex 32 > /etc/varek/agentgw.secret && "
                  f"systemctl reload {F}; sleep 1")
        self.tool(P, "both accepted, the gateway with the old one", "get_contact", "reached")
        self.files(extension_only=True)

        def switched():
            time.sleep(62)
            n = sum(e.get("event") == "old_secret" for e in self.streams()[1])
            for _ in range(3):
                if not self.call(P, "which secret?", tool="get_contact")["reached_server"]:
                    self.check(f"{P}: no call fails", False, "one did")
            return sum(e.get("event") == "old_secret" for e in self.streams()[1]) == n
        self.check(f"{P}: the log shows when the gateway has the new one", self.until("the gateway sends the new secret", switched, 25),
                   "the old one is still sent")
        self.restart(P, "the old one deleted", f"rm /etc/varek/agentgw.secret.old && systemctl reload {F}; sleep 1")

    def on_purpose(self):
        P = "5 stopped on purpose"
        err = (500, 502, 503, 504)
        for what, do, undo in (
                ("the Warden is stopped", f"systemctl stop {W}", f"systemctl start {W}; sleep 3"),
                ("the Warden hangs", f"systemctl kill -s STOP {W}", f"systemctl kill -s CONT {W}; sleep 1"),
                ("the service is stopped", f"systemctl stop {F}", f"systemctl start {F}; sleep 2")):
            self.host(do)
            try:
                self.tool(P, what, "get_contact", err)
                self.tool(P, what + ", another server", "get_contact", "reached", server="mcp-b")
            finally:
                self.restart(P, what + ", then started", undo)
        self.restart(P, "the Warden is killed and systemd starts it again", f"systemctl kill -s KILL {W}; sleep 5; systemctl is-active {W}")
        self.tool(P, "and refuses as before", "delete_contact", "varek")

    def grant(self):
        """the guide's section 6: a Unified Access Policy that lets this agent reach mcp-a alone"""
        r = json.loads(self.g("agent-registry", "services", "describe", "mcp-a", f"--location={REGION}", "--format=json").stdout)
        name = r["registryResource"]
        self.described["registry"] = r
        names = sorted({name, name.replace(f"projects/{self.num}/", f"projects/{self.p}/"), name.replace(f"projects/{self.p}/", f"projects/{self.num}/")})
        f = os.path.join(self.dir, "access.json")
        with open(f, "w") as h:
            json.dump([{"description": "the test agent, to mcp-a", "effect": "ALLOW", "principals": [self.who],
                        "operation": {"permissions": ["iap.googleapis.com/resources.egressViaIAP"]},
                        "conditions": {"iap.googleapis.com": {"expression": " || ".join(
                            f"destination.agent_registry.mcp_server.name == '{n}'" for n in names)}}}], h)
        # a project's owner has not always the right to make one: in this project alone, whoever runs this gets it
        who = sh(["gcloud", "config", "get-value", "account"], check=False).stdout.strip()
        self.g("projects", "add-iam-policy-binding", self.p, f"--member=user:{who}", "--role=roles/iam.accessPolicyAdmin",
               "--condition=None", check=False)

        def make(*args):
            try:
                self.g("iam", *args, "--location=global")
            except Failed as e:
                if not re.search("already.?exists", str(e), re.I):
                    raise
        self.retry("the access policy", lambda: make("access-policies", "create", "probe-access", f"--details-rules={f}"), tries=5)
        bind = lambda: make("policy-bindings", "create", "probe-access", "--policy-kind=ACCESS",
                            f"--policy=projects/{self.p}/locations/global/accessPolicies/probe-access",
                            f"--target-resource=//cloudresourcemanager.googleapis.com/projects/{self.p}")
        try:
            bind()
        except Failed as e:
            self.described["binding_refused"] = str(e)[-800:]
            if not re.search("disableAccessPolicyBinding|constraint|org.?policy", str(e), re.I):
                raise
            say(f"an organization policy stops the binding: turning {CONSTRAINT} off, for this project alone")
            self.g("services", "enable", "orgpolicy.googleapis.com")
            f = os.path.join(self.dir, "constraint.json")
            with open(f, "w") as h:
                json.dump({"name": f"projects/{self.p}/policies/{CONSTRAINT}", "spec": {"rules": [{"enforce": False}]}}, h)
            try:
                self.retry("the organization policy", lambda: self.g("org-policies", "set-policy", f), tries=3)
            except Failed as e:
                raise Failed("this account may not turn the organization policy off for the project. It needs the role "
                             f"Organization Policy Administrator (roles/orgpolicy.policyAdmin) on the organization. {e}")
            self.described["constraint_off_for_the_project"] = True
            self.retry("the binding", bind, tries=10, wait=60)

    def iap_enforces(self):
        P = "6 IAP enforces, access granted"
        self.grant()
        self.iap(dry=False)
        self.policy("probe-iap-policy", "probe-iap", "REQUEST_AUTHZ")
        self.until("IAP refuses the other server", lambda: not self.call(P, "the other server", tool="get_contact", server="mcp-b")["reached_server"], 15)
        self.until("IAP lets the agent reach mcp-a", lambda: self.call(P, "the server", tool="get_contact")["reached_server"], 15)
        self.tool(P, "an allowed call to the server granted", "get_contact", "reached")
        self.tool(P, "one VAREK refuses", "delete_contact", "varek")
        c = self.tool(P, "a server not granted", "get_contact", (403,), server="mcp-b")
        self.check("... which VAREK wasn't asked about", self.record_of(c) is None)
        self.tool(P, "the server's name with :443", "delete_contact", headers={"host": self.url("mcp-a").split("//")[1] + ":443"})
        self.tool(P, "another path of the server", "get_contact", path="/other")

    # ---- the end ----

    def end(self):
        # stopped, so that each stream has its end; then checked as the guide says
        self.host(f"systemctl stop {F} {W}; sleep 2")
        streams, front = self.streams()
        r = self.host(f"""cd {STREAMS}
for f in $(ls -v hooks.*.jsonl); do
  s=$(ls -v "$f"*)
  for more in "" --allow-incomplete; do
    echo "== $f $more"
    python3 /opt/varek/tools/varek_audit.py --policy /etc/varek/agentgw.policy --checker /opt/varek/tools/vdp_cert_check \\
      --pubkey /etc/varek/stream.key.pub $more $s 2>&1 | tail -12 || true
    echo "exit ${{PIPESTATUS[0]}}"
  done
  /opt/varek/tools/varek_ocsf.py --log "$f" --policy /etc/varek/agentgw.policy --checker /opt/varek/tools/vdp_cert_check \\
    --pubkey /etc/varek/stream.key.pub --allow-incomplete -o /tmp/ocsf.out > /tmp/ocsf.err 2>&1 && n=0 || n=$?
  echo "== $f OCSF"; tail -2 /tmp/ocsf.err; echo "exit $n, $(wc -l < /tmp/ocsf.out) events"
done
""", check=False)
        self.described["audits"] = r.stdout
        parts = dict(re.findall(r"^== (.+)\n((?:(?!== ).*\n?)*)", r.stdout, re.M))
        for name, rs in streams:
            if name.rpartition(".")[2] != "jsonl":
                continue
            whole, dry = any(x.get("event") == "run_end" for x in rs), any(x.get("dry_run") is True for x in rs)
            text = parts.get(name + " " if whole else name + " --allow-incomplete", "")
            want = "exit 3" if dry else "exit 0"
            self.check(f"the audit of a {'whole' if whole else 'killed'} {'dry run' if dry else 'enforcing'} stream: {want}",
                       want in text and ("VERIFIED: DRY RUN" in text if dry else True), text[-700:])
        # each call against its record
        asked = [x for _, rs in streams for x in rs if x.get("event") == "agent_gateway_request" and "invalid" not in x.get("authority", "")]
        odd = []
        for c in self.calls:
            x = self.record_of(c, streams)
            c["record"] = {k: x[k] for k in ("answer", "status", "rule", "why", "latency_us", "agent_unverified") if k in x} if x else None
            if "mcp-a" in str(c["got"]) and c["reached_server"] and c["phase"][0] > "1" and (not x or x["answer"] != "allowed"):
                odd.append(c["phase"] + ": " + c["call"])
        self.check("every call that reached the policy's server has VAREK's record of allowing it", not odd, odd)
        us = sorted(x["latency_us"] for x in asked)
        if us:
            self.described["warden_us"] = {"calls": len(us), "p50": us[len(us) // 2], "p99": us[int(len(us) * 0.99)], "max": us[-1]}
        named = [x for x in asked if x.get("agent") == self.who]
        self.described["agents"] = {"records": len(asked), "named_right": len(named), "not_verified": sorted({x["agent_unverified"] for x in asked if "agent_unverified" in x})}
        for n, args in {
            "extension": ("service-extensions", "authz-extensions", "describe", "varek", f"--location={REGION}"),
            "policy": ("network-security", "authz-policies", "describe", "varek", f"--location={REGION}"),
        }.items():
            r = self.g(*args, "--format=json", check=False)
            self.described[n] = json.loads(r.stdout) if r.returncode == 0 else r.stderr[-800:]
        r = self.g("logging", "read", f'resource.type="networkservices.googleapis.com/Gateway" AND timestamp>="{self.began}" '
                   'AND httpRequest.requestUrl:"run.app"', "--limit=300", "--format=json", check=False)
        gate = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else r.stderr[-800:]
        drop = ("chain", "sig", "log_pubkey", "cert_witness")
        self.log = {"streams": [[n, [{k: v for k, v in x.items() if k not in drop} for x in rs]] for n, rs in streams], "front": front}
        self.described["commit"] = sh(["git", "-C", V14, "rev-parse", "HEAD"]).stdout.strip()
        self.save(self.log, gate)
        bad = [c["check"] for c in self.checks if not c["ok"]]
        say(f"CHECKS: {len(self.checks) - len(bad)} of {len(self.checks)} as expected" + "".join(f"\n  not: {b}" for b in bad))
        say(f"RUN DONE: {self.results()}")
        self.host(f"systemctl start {UNITS}", check=False)

    def save(self, log=None, gateway_log=None):
        self.described["checks"] = self.checks
        super().save(log, gateway_log)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("what", choices=["setup", "run", "cleanup"])
    a.add_argument("--project", required=True)
    a.add_argument("--parts", nargs="+", choices=PARTS, default=[], help="run: these alone, after a whole run")
    o = a.parse_args()
    if not re.fullmatch(PREFIX + r"[a-z0-9-]{1,15}", o.project):
        sys.exit(f"The project's ID has to start with {PREFIX}: cleanup deletes the whole project.")
    try:
        getattr(Live(o.project), o.what)(*([o.parts] if o.what == "run" else []))
    except (Failed, OSError, subprocess.TimeoutExpired) as e:
        sys.exit(f"STOPPED: {e}")


if __name__ == "__main__":
    main()
