#!/usr/bin/env python3
"""The v1.60 probe at a real Agent Gateway (docs/security/v1.60-agent-gateway.md).

Run it in Google Cloud Shell, in a Google Cloud project made only for it:

    ./probe.py setup   --project varek-agw-probe-NNNN
    ./probe.py run     --project varek-agw-probe-NNNN
    ./probe.py again   --project varek-agw-probe-NNNN
    ./probe.py third   --project varek-agw-probe-NNNN
    ./probe.py cleanup --project varek-agw-probe-NNNN

setup can be run again: it makes only what is missing. run writes
results-160.json, with no token, account, project ID or project number in it.
again asks what the first run left open, and writes results-160-2.json.
third tries the host rule that again showed is needed (results-160-3.json).
cleanup deletes the project, and so everything in it.
"""
import argparse
import base64
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = "varek-agw-probe-"
REGION, ZONE = "us-central1", "us-central1-a"
NET, VM, VM_IP = "probe-net", "probe-vm", "10.61.1.5"
SUB_GW, SUB_VM = "10.61.0.0/28", "10.61.1.0/28"
DOMAIN, FRONT = "varek-probe.internal.", "authz.varek-probe.internal"
GATEWAY, TEMPLATE, ATTACH = "probe-gateway", "probe-connectivity", "probe-attachment"
DUMMY = "varek-probe-dummy"            # stands in for secrets; it isn't one
LOG = "/var/log/varek-probe.jsonl"
IMAGE = "docker.io/library/python:3.13-slim"
APIS = ("agentidentity agentregistry aiplatform cloudbuild cloudresourcemanager compute dns iam iap "
        "logging networksecurity networkservices run serviceusage storage workloadidentity").split()
ATTRIBUTES = ["request.host", "request.path", "request.method", "request.mcp_method", "connection.sni",
              "connection.client_cert_spiffe_id", "source.address"]
SOME_HEADERS = ["content-type", "content-encoding", "traceparent", "mcp-session-id", "x-varek-probe", "x-varek-nonce"]
SIGNED = "x-goog-iap-egress-jwt-assertion"
NEEDED = [":authority", ":path", ":method", SIGNED]
KEYS = "https://www.gstatic.com/iap/verify/public_key-jwk"


class Failed(Exception):
    pass


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# what gcloud says when Google Cloud Shell has lost its sign-in for a while
SIGNED_OUT = re.compile(r"active account selected|already authenticated account|gcloud auth login"
                        r"|refreshing your current auth tokens|reauthentication", re.I)
paused = 0.0                           # seconds spent waiting for the sign-in


def sh(args, data=None, check=True, timeout=1800, signin=45 * 60):
    global paused
    t0 = time.time()
    while True:
        r = subprocess.run(args, input=data, capture_output=True, text=True, timeout=timeout)
        if args[0] != "gcloud" or not r.returncode or not SIGNED_OUT.search(r.stderr):
            break
        if time.time() - t0 > signin:
            raise Failed("Google Cloud Shell stayed signed out for 45 minutes")
        say("SIGNED OUT: reload the Google Cloud Shell tab and authorize it. Trying again in 20 s; nothing is lost")
        time.sleep(20)
        paused += 20
    if check and r.returncode:
        raise Failed(" ".join(args[:7]) + " ...\n" + (r.stderr or r.stdout).strip()[-1500:])
    return r


class Probe:
    def __init__(self, project):
        self.p = project
        self.dir = os.path.join(os.path.expanduser("~"), "varek-probe")
        os.makedirs(self.dir, exist_ok=True)
        self._num = None
        self._token = ("", 0.0)
        self.loc = f"projects/{project}/locations/{REGION}"
        self.gw = f"{self.loc}/agentGateways/{GATEWAY}"

    # ---- Google Cloud ----

    def g(self, *args, **kw):
        return sh(["gcloud", *args, f"--project={self.p}", "--quiet"], **kw)

    def exists(self, *args):
        r = self.g(*args, "--format=value(name)", check=False)
        if r.returncode == 0:
            return True
        if re.search(r"not.?found|was not found|cannot find|404", r.stderr, re.I):
            return False
        raise Failed(r.stderr.strip()[-1500:])

    @property
    def num(self):
        if not self._num:
            self._num = sh(["gcloud", "projects", "describe", self.p, "--format=value(projectNumber)"]).stdout.strip()
        return self._num

    def url(self, name):
        return f"https://{name}-{self.num}.{REGION}.run.app"

    def rest(self, method, url, body=None):
        code, r = self.rest_once(method, url, body)
        if code == 401 and "UNAUTHENTICATED" in str(r):
            self._token = ("", 0.0)
            code, r = self.rest_once(method, url, body)
        return code, r

    def rest_once(self, method, url, body):
        if time.time() > self._token[1]:
            self._token = (sh(["gcloud", "auth", "print-access-token"]).stdout.strip(), time.time() + 1200)
        q = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                   headers={"authorization": "Bearer " + self._token[0],
                                            "content-type": "application/json", "x-goog-user-project": self.p})
        try:
            with urllib.request.urlopen(q, timeout=180) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, {"http_error": e.read().decode("utf-8", "replace")[:3000]}
        except OSError as e:
            return 0, {"http_error": str(e)}

    def ssh(self, command, **kw):
        return self.g("compute", "ssh", VM, f"--zone={ZONE}", "--tunnel-through-iap", f"--command={command}", **kw)

    def retry(self, what, f, tries=8, wait=30):
        for i in range(tries):
            try:
                return f()
            except (Failed, subprocess.TimeoutExpired) as e:
                if i == tries - 1:
                    raise
                say(f"{what}: not ready, trying again in {wait} s ({str(e).strip().splitlines()[-1][:160]})")
                time.sleep(wait)

    def load(self, group, name, doc, tries=6):
        """Imports a resource from a file, as Google's pages do. JSON is YAML."""
        f = os.path.join(self.dir, name + ".yaml")
        with open(f, "w") as h:
            json.dump(doc, h, indent=1)
        self.retry(name, lambda: self.g(*group, "import", name, f"--source={f}", f"--location={REGION}"), tries=tries, wait=45)

    # ---- the pieces ----

    def extension(self, some=False, headers=None, tries=6):
        d = {"name": "probe-ext", "service": FRONT, "failOpen": False, "timeout": "2s",
             "metadata": {"varek_probe_token": DUMMY, "varek_probe_gateway": self.gw},
             "forwardAttributes": []}
        if some:
            d["forwardHeaders"] = headers or SOME_HEADERS
        # Google refuses a list that holds one attribute it doesn't know, so each
        # is tried alone, once; what it said is kept for the results
        group, f = ["service-extensions", "authz-extensions"], os.path.join(self.dir, "attributes.json")
        if os.path.exists(f):
            with open(f) as h:
                self.attributes = json.load(h)
        else:
            self.attributes = {}
            for a in ATTRIBUTES:
                try:
                    self.load(group, "probe-ext", dict(d, forwardAttributes=[a]), tries=1)
                    self.attributes[a] = "accepted"
                except Failed as e:
                    self.attributes[a] = str(e)[-500:]
                say(f"attribute {a}: {'accepted' if self.attributes[a] == 'accepted' else 'refused'}")
            if "accepted" in self.attributes.values() or all(re.search("attribute", x, re.I) for x in self.attributes.values()):
                with open(f, "w") as h:
                    json.dump(self.attributes, h)
        d["forwardAttributes"] = [a for a, x in self.attributes.items() if x == "accepted"]
        if not d["forwardAttributes"]:
            del d["forwardAttributes"]
        self.load(group, "probe-ext", d, tries=tries)

    def iap(self, dry):
        meta = {"iapPolicyVersion": "V2"}
        if dry:
            meta["iamEnforcementMode"] = "DRY_RUN"
        self.load(["service-extensions", "authz-extensions"], "probe-iap",
                  {"name": "probe-iap", "service": "iap.googleapis.com", "failOpen": False, "timeout": "1s", "metadata": meta})

    def policy(self, name, ext, profile, rules=None):
        d = {"name": name, "target": {"resources": [self.gw]}, "policyProfile": profile, "action": "CUSTOM",
             "customProvider": {"authzExtension": {"resources": [f"{self.loc}/authzExtensions/{ext}"]}}}
        if rules:
            d["httpRules"] = rules
        self.load(["network-security", "authz-policies"], name, d)

    def rules(self, paths=True):
        o = {"hosts": [{"exact": self.url("mcp-a").split("//")[1]}]}
        if paths:
            o["paths"] = [{"prefix": "/mcp"}]
        return [{"to": {"operations": [o]}}]

    def agent(self):
        code, r = self.rest("GET", f"https://{REGION}-aiplatform.googleapis.com/v1/{self.loc}/reasoningEngines")
        if code != 200:
            raise Failed(f"listing agents: {code} {r}")
        for a in r.get("reasoningEngines", []):
            if a.get("displayName") == "varek-probe-agent":
                return a
        return None

    def agent_spec(self):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w:gz") as t:
            for n in ("agent.py", "requirements.txt"):
                t.add(os.path.join(HERE, "agent", n), arcname=n)
        return {"displayName": "varek-probe-agent", "spec": {
            "agentFramework": "custom", "identityType": "AGENT_IDENTITY",
            "sourceCodeSpec": {"inlineSource": {"sourceArchive": base64.b64encode(b.getvalue()).decode()},
                               "pythonSpec": {"version": "3.13", "entrypointModule": "agent",
                                              "entrypointObject": "root_agent", "requirementsFile": "requirements.txt"}},
            "classMethods": [{"name": "query", "api_mode": "", "parameters": {
                "type": "object", "properties": {"spec": {"type": "object"}}, "required": ["spec"]}}],
            "deploymentSpec": {"agentGatewayConfig": {"agentToAnywhereConfig": {"agentGateway": self.gw}},
                               "minInstances": 1, "maxInstances": 1}}}

    def setup(self):
        self.network()
        say("the logging service's VM")
        self.vm("debian-13", "debian-cloud", "e2-small")
        self.front()
        self.servers()
        self.agent_gateway()
        say("the policies: IAP in dry run, and the probe on mcp-a")
        self.iap(dry=True)
        self.policy("probe-iap-policy", "probe-iap", "REQUEST_AUTHZ")
        self.extension()
        self.policy("probe-policy", "probe-ext", "CONTENT_AUTHZ", self.rules())
        self.agents()
        say("SETUP DONE")

    def network(self):
        say("Google APIs")
        self.g("services", "enable", *[a + ".googleapis.com" for a in APIS])
        say("network")
        if not self.exists("compute", "networks", "describe", NET):
            self.retry("network", lambda: self.g("compute", "networks", "create", NET, "--subnet-mode=custom"))
        for n, r in (("probe-sub-gw", SUB_GW), ("probe-sub-vm", SUB_VM)):
            if not self.exists("compute", "networks", "subnets", "describe", n, f"--region={REGION}"):
                self.g("compute", "networks", "subnets", "create", n, f"--network={NET}", f"--range={r}", f"--region={REGION}")
        for n, src, port in (("probe-from-gateway", SUB_GW, 443), ("probe-ssh-iap", "35.235.240.0/20", 22)):
            if not self.exists("compute", "firewall-rules", "describe", n):
                self.g("compute", "firewall-rules", "create", n, f"--network={NET}", "--direction=INGRESS",
                       f"--source-ranges={src}", f"--allow=tcp:{port}", "--target-tags=probe")
        if not self.exists("compute", "network-attachments", "describe", ATTACH, f"--region={REGION}"):
            self.g("compute", "network-attachments", "create", ATTACH, f"--region={REGION}",
                   "--subnets=probe-sub-gw", "--connection-preference=ACCEPT_AUTOMATIC")
        say("private DNS")
        if not self.exists("dns", "managed-zones", "describe", "probe-zone"):
            self.g("dns", "managed-zones", "create", "probe-zone", "--description=VAREK probe", f"--dns-name={DOMAIN}",
                   "--visibility=private", f"--networks={NET}")
        if not self.g("dns", "record-sets", "list", "--zone=probe-zone", f"--name={FRONT}.", "--format=value(name)").stdout.strip():
            self.g("dns", "record-sets", "create", FRONT + ".", "--zone=probe-zone", "--type=A", "--ttl=60", f"--rrdatas={VM_IP}")

    def vm(self, family, project, machine):
        if not self.exists("compute", "instances", "describe", VM, f"--zone={ZONE}"):
            self.g("compute", "instances", "create", VM, f"--zone={ZONE}", f"--machine-type={machine}",
                   f"--image-family={family}", f"--image-project={project}", "--subnet=probe-sub-vm", "--no-address",
                   f"--private-network-ip={VM_IP}", "--no-service-account", "--no-scopes", "--tags=probe")

    def servers(self):
        say("two test servers on Google Cloud Run")
        with open(os.path.join(HERE, "server.py"), "rb") as h:
            code = base64.b64encode(h.read()).decode()
        start = "import os,base64;exec(base64.b64decode(os.environ['PROBE_CODE']))"
        for n in ("mcp-a", "mcp-b"):
            if not self.exists("run", "services", "describe", n, f"--region={REGION}"):
                self.retry(n, lambda n=n: self.g(
                    "run", "deploy", n, f"--region={REGION}", f"--image={IMAGE}", "--command=python3",
                    "--args=^|^-c|" + start, f"--set-env-vars=PROBE_NAME={n},PROBE_CODE={code}",
                    "--no-invoker-iam-check", "--max-instances=2", "--memory=512Mi"))
        if not self.exists("agent-registry", "services", "describe", "mcp-a", f"--location={REGION}"):
            self.g("agent-registry", "services", "create", "mcp-a", f"--location={REGION}", "--display-name=varek-probe-mcp-a",
                   "--mcp-server-spec-type=no-spec", f"--interfaces=url={self.url('mcp-a')}/mcp,protocolBinding=JSONRPC")

    def agent_gateway(self):
        say("the gateway")
        sa = f"serviceAccount:service-{self.num}@gcp-sa-agentgateway.iam.gserviceaccount.com"
        sh(["gcloud", "workload-identity", "service-agents", "generate", "--service=networkservices.googleapis.com",
            "--location=global", f"--project={self.num}", "--quiet"])
        for role in ("agentgateway.serviceAgent", "compute.networkViewer", "dns.reader"):
            self.retry(role, lambda role=role: self.g("projects", "add-iam-policy-binding", self.p, f"--member={sa}",
                                                      f"--role=roles/{role}", "--condition=None"))
        if not self.exists("network-services", "agent-connectivity-templates", "describe", TEMPLATE, f"--location={REGION}"):
            self.load(["network-services", "agent-connectivity-templates"], TEMPLATE, {
                "name": f"projects/{self.num}/locations/{REGION}/agentConnectivityTemplates/{TEMPLATE}",
                "accessPath": "AGENT_TO_ANYWHERE", "deploymentModel": "CENTRALIZED",
                "egressNetworkConfig": {
                    "networkAttachment": f"projects/{self.num}/regions/{REGION}/networkAttachments/{ATTACH}",
                    "dnsPeeringConfig": {"domains": [DOMAIN], "targetNetwork": f"projects/{self.p}/global/networks/{NET}"},
                    "vpcEgress": "PRIVATE_RANGES_ONLY"}})
        if not self.exists("network-services", "agent-gateways", "describe", GATEWAY, f"--location={REGION}"):
            self.load(["network-services", "agent-gateways"], GATEWAY, {
                "name": GATEWAY, "protocols": ["MCP"], "googleManaged": {"governedAccessPath": "AGENT_TO_ANYWHERE"},
                "agentConnectivityTemplate": f"projects/{self.num}/locations/{REGION}/agentConnectivityTemplates/{TEMPLATE}",
                "registries": [f"//agentregistry.googleapis.com/{self.loc}"]})

    def agents(self):
        say("the agent (this takes several minutes)")
        if not self.agent():
            self.retry("agent", self.deploy, tries=3, wait=60)

    def front(self, more=""):
        exe = os.path.join(self.dir, "varek-probe")
        sh(["go", "build", "-C", HERE, "-trimpath", "-o", exe, "."], check=True)
        self.retry("the VM's SSH", lambda: self.ssh("true"), tries=10)
        self.ssh("sudo systemctl stop varek-probe 2>/dev/null; rm -f varek-probe", check=False)
        self.g("compute", "scp", exe, f"{VM}:varek-probe", f"--zone={ZONE}", "--tunnel-through-iap")
        unit = (f"[Service]\\nExecStart=/usr/local/bin/varek-probe -listen :443 -name {FRONT} -log {LOG} "
                f"-mask {self.p},{self.num}{more}\\nRestart=on-failure\\n")
        self.ssh(f"sudo install -m 755 varek-probe /usr/local/bin/varek-probe && printf '{unit}' | "
                 "sudo tee /etc/systemd/system/varek-probe.service >/dev/null && sudo systemctl daemon-reload && "
                 "sudo systemctl start varek-probe && sleep 2 && systemctl is-active varek-probe")

    def deploy(self):
        base = f"https://{REGION}-aiplatform.googleapis.com/v1/"
        code, op = self.rest("POST", base + self.loc + "/reasoningEngines", self.agent_spec())
        if code != 200:
            raise Failed(f"creating the agent: {code} {op.get('http_error', '')}")
        for _ in range(80):
            time.sleep(15)
            code, r = self.rest("GET", base + op["name"])
            if r.get("done"):
                if "error" in r:
                    raise Failed(f"creating the agent: {json.dumps(r['error'])[:1500]}")
                return
        raise Failed("creating the agent: not finished after 20 minutes")

    # ---- the run ----

    def call(self, phase, name, server="mcp-a", path="/mcp", mode=None, tool="echo", http="POST", fill=0, headers=None, scheme=None,
             rpc=None, **more):
        nonce = secrets.token_hex(8)
        h = {"content-type": "application/json", "accept": "application/json, text/event-stream",
             "authorization": "Bearer " + DUMMY, "mcp-protocol-version": "2025-11-25", "x-varek-nonce": nonce,
             "traceparent": f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01"}
        if mode:
            h["x-varek-probe"] = mode
        h.update(headers or {})
        url = self.url(server) + path
        if scheme:
            url = scheme + url[url.index("://"):]
        spec = dict(more, url=url, method=http, headers=h, fill=fill)
        if http == "POST":
            spec["body"] = rpc if isinstance(rpc, str) else json.dumps(dict(rpc, jsonrpc="2.0", id=nonce)) if rpc else json.dumps({"jsonrpc": "2.0", "id": nonce, "method": "tools/call", "params": {
                "name": tool, "arguments": {"note": "probe-original", "fill": "FILL" if fill else ""}}})
        t0 = time.time()
        for i in range(10):
            code, r = self.rest("POST", f"https://{REGION}-aiplatform.googleapis.com/v1/{self.agent_name}:query",
                                {"classMethod": "query", "input": {"spec": spec}})
            if code != 429:                 # Google's limit on calls to the agent: nothing was sent
                break
            say("Google's limit on calls to the agent: trying again in 20 s")
            time.sleep(20)
        out = {"phase": phase, "call": name, "nonce": nonce, "query_status": code, "query_ms": round((time.time() - t0) * 1000),
               "traceparent": h["traceparent"], "sent": {k: v for k, v in spec.items() if k not in ("headers", "body")}}
        out["got"] = r.get("output", r)
        g = out["got"] if isinstance(out["got"], dict) else {}
        text = str(g.get("text", ""))
        out["reached_server"] = '\\"server\\"' in text or '"server"' in text
        out["probe_answered"] = "VAREK probe: refused." in text
        self.calls.append(out)
        self.judge(out)
        say(f"{phase}: {name}: agent query {code}, status {g.get('status', g.get('error', '-'))}, "
            f"server {'reached' if out['reached_server'] else 'not reached'}")
        self.save()
        return out

    def judge(self, out):
        """for the live run (live.py)"""

    def until(self, what, test, minutes=12):
        end = time.time() + minutes * 60 - paused
        while time.time() < end + paused:
            if test():
                self.waits[what] = "seen"
                return True
            time.sleep(25)
        say(f"{what}: not seen after {minutes} minutes; going on")
        self.waits[what] = f"not seen after {minutes} minutes"
        return False

    def probe_log(self):
        text = self.retry("the probe's log", lambda: self.ssh(f"sudo cat {LOG}")).stdout
        return [json.loads(x) for x in text.splitlines() if x.startswith("{")]

    def header_sent(self, nonce, name):
        """Did the probe get this header, on the call with this nonce?"""
        for e in self.probe_log():
            hs = {h["name"].lower(): h["value"] for h in e.get("headers") or []}
            if e["event"] == "request_headers" and hs.get("x-varek-nonce") == nonce:
                return name in hs
        return None

    def run(self):
        a = self.agent()
        if not a:
            raise Failed("no agent: run setup first")
        self.agent_name, self.calls, self.waits, self.described = a["name"], [], {}, {}
        for n, args in {
            "gateway": ("network-services", "agent-gateways", "describe", GATEWAY, f"--location={REGION}"),
            "extension": ("service-extensions", "authz-extensions", "describe", "probe-ext", f"--location={REGION}"),
            "policy": ("network-security", "authz-policies", "describe", "probe-policy", f"--location={REGION}"),
            "registry": ("agent-registry", "services", "describe", "mcp-a", f"--location={REGION}"),
        }.items():
            r = self.g(*args, "--format=json", check=False)
            self.described[n] = json.loads(r.stdout) if r.returncode == 0 else r.stderr[-800:]
        self.described["agent"] = {k: v for k, v in a.get("spec", {}).items() if k in ("effectiveIdentity", "identityType", "deploymentSpec")}

        # as setup leaves it, whatever an earlier run changed
        self.iap(dry=True)
        self.policy("probe-iap-policy", "probe-iap", "REQUEST_AUTHZ")
        self.extension()
        self.ssh("systemctl is-active varek-probe || sudo systemctl start varek-probe", check=False)

        P = "1 all headers"
        self.until("the probe is in the path", lambda: self.call(P, "refuse", mode="refuse")["probe_answered"], 20)
        self.until("all headers arrive", lambda: self.header_sent(self.call(P, "plain")["nonce"], "authorization") is True)
        c = lambda *x, **y: self.call(P, *x, **y)
        c("300 KB", fill=300000)
        c("3 MB", fill=3000000)
        c("in three parts", pause=0.5)
        c("gzip", gzip=True, headers={"content-encoding": "gzip"})
        c("GET", http="GET")
        c("DELETE", http="DELETE")
        c("not a listed path", path="/other")
        c("a server with no policy", server="mcp-b")
        c("refuse with 403", mode="refuse-403")
        c("the service closes cleanly at the headers", mode="close-clean-early")
        c("the service closes cleanly, holding the body", mode="close-clean")
        c("the service closes with an error", mode="close-error")
        c("the service is silent", mode="silent")
        c("the service answers after 4 s", mode="slow")
        c("the service changes the body", mode="change")
        c("the service closes cleanly after the request", mode="close-after-request")
        c("a stream of five events", tool="stream")
        c("a 300 KB answer", tool="big")
        c("to a, Host says b", headers={"host": self.url("mcp-b").split("//")[1]})
        c("to b, Host says a", server="mcp-b", headers={"host": self.url("mcp-a").split("//")[1]})
        for i in range(5):
            c(f"time {i + 1}")

        P = "2 some headers"
        self.extension(some=True)
        self.until("fewer headers arrive", lambda: self.header_sent(self.call(P, "plain")["nonce"], "authorization") is False)
        self.call(P, "refuse", mode="refuse")

        P = "3 only the probe's policy"
        self.g("network-security", "authz-policies", "delete", "probe-iap-policy", f"--location={REGION}")
        say("waiting 4 minutes for the change to reach the gateway")
        time.sleep(240)
        self.call(P, "refuse", mode="refuse")
        self.call(P, "plain")
        self.call(P, "a server with no policy", server="mcp-b")
        self.call(P, "not a listed path", path="/other")

        P = "4 IAP enforces, nothing granted"
        self.iap(dry=False)
        self.policy("probe-iap-policy", "probe-iap", "REQUEST_AUTHZ")
        self.until("IAP refuses", lambda: not self.call(P, "a server with no policy", server="mcp-b")["reached_server"])
        self.call(P, "refuse", mode="refuse")
        self.call(P, "plain")

        P = "5 the service is stopped"
        self.iap(dry=True)
        self.until("IAP is in dry run again", lambda: self.call(P, "a server with no policy", server="mcp-b")["reached_server"])
        log = self.probe_log()
        self.ssh("sudo systemctl stop varek-probe")
        self.call(P, "plain")
        self.call(P, "a server with no policy", server="mcp-b")

        r = self.g("logging", "read", 'resource.type="networkservices.googleapis.com/Gateway"', "--limit=300",
                   "--freshness=6h", "--format=json", check=False)
        self.save(log, json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else r.stderr[-800:])
        say(f"RUN DONE: {self.results()}")

    def keys(self):
        """Google's published keys for IAP's signed headers. They are public."""
        with urllib.request.urlopen(KEYS, timeout=60) as r:
            return r.read().decode()

    def again(self):
        """What the first run left open: a header list that still names the
        server, who the signed header names, other spellings of the host, the
        time a call gains and the largest body."""
        a = self.agent()
        if not a:
            raise Failed("no agent: run setup first")
        self.agent_name, self.calls, self.waits, self.described, self.name = a["name"], [], {}, {}, "results-160-2.json"
        say("the logging service, with Google's published keys")
        f = os.path.join(self.dir, "keys.json")
        with open(f, "w") as h:
            h.write(self.keys())
        with open(f) as h:
            self.described["published_key_ids"] = [k.get("kid") for k in json.load(h)["keys"]]
        self.g("compute", "scp", f, f"{VM}:keys.json", f"--zone={ZONE}", "--tunnel-through-iap")
        self.ssh("sudo install -m 644 keys.json /etc/varek-probe-keys.json")
        self.front(f" -keys /etc/varek-probe-keys.json -agent {a['spec']['effectiveIdentity']}")
        before, began = len(self.probe_log()), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        say("the policy names the host alone, and the header list names the server")
        self.iap(dry=True)
        self.policy("probe-iap-policy", "probe-iap", "REQUEST_AUTHZ")
        self.policy("probe-policy", "probe-ext", "CONTENT_AUTHZ", self.rules(paths=False))
        took, said = list(NEEDED), {}
        try:
            self.extension(some=True, headers=SOME_HEADERS + NEEDED, tries=2)
        except Failed as e:
            said["all"], took = str(e)[-500:], []
            for n in NEEDED:
                try:
                    self.extension(some=True, headers=SOME_HEADERS + [n], tries=1)
                    took.append(n)
                except Failed as e:
                    said[n] = str(e)[-500:]
            self.extension(some=True, headers=SOME_HEADERS + took)
        self.described["headers_accepted"], self.described["headers_refused"] = took, said

        P = "6 a header list that names the server"
        self.until("every path is asked about", lambda: self.call(P, "refuse, another path", path="/other", mode="refuse")["probe_answered"])
        if took:
            self.until("the list arrives", lambda: self.header_sent(self.call(P, "plain")["nonce"], took[0]) is True)
        self.call(P, "refuse", mode="refuse")
        self.call(P, "the agent sends its own signed header", headers={SIGNED: "probe.forged.header"})

        P = "7 other spellings of the server"
        host = self.url("mcp-a").split("//")[1]
        for what, v in (("capitals", host.upper()), ("port 443", host + ":443"), ("a dot at the end", host + "."),
                        ("a dot and port 443", host + ".:443")):
            self.call(P, "Host in " + what if what == "capitals" else "Host with " + what, headers={"host": v})
            self.call(P, "to b, Host a, " + what, server="mcp-b", headers={"host": v})
        for path in ("/mcp/", "//mcp", "/MCP", "/%6dcp", "/other", "/mcp?a=1"):
            self.call(P, "path " + path, path=path)
        self.call(P, "without TLS", scheme="http")

        P = "8 time"
        for i in range(15):
            self.call(P, f"asked {i + 1}")
            self.call(P, f"not asked {i + 1}", server="mcp-b")

        P = "9 size"
        for n in (900_000, 1_040_000, 1_100_000, 2_000_000):
            self.call(P, f"{n} bytes", fill=n)

        self.finish(before, began)

    def finish(self, before, began):
        log = self.probe_log()[before:]
        asked = {h["value"] for e in log for h in e.get("headers") or [] if h["name"].lower() == "x-varek-nonce"}
        for c in self.calls:
            c["asked"] = c["nonce"] in asked
            if "mcp-a" in str(c["got"]) and c["reached_server"] and not c["asked"]:
                say(f"NOTE: {c['phase']}: {c['call']}: reached the server and the service wasn't asked")
        for n, args in {
            "extension": ("service-extensions", "authz-extensions", "describe", "probe-ext", f"--location={REGION}"),
            "policy": ("network-security", "authz-policies", "describe", "probe-policy", f"--location={REGION}"),
        }.items():
            r = self.g(*args, "--format=json", check=False)
            self.described[n] = json.loads(r.stdout) if r.returncode == 0 else r.stderr[-800:]
        r = self.g("logging", "read", f'resource.type="networkservices.googleapis.com/Gateway" AND timestamp>="{began}" '
                   'AND httpRequest.requestUrl:"run.app"', "--limit=300", "--format=json", check=False)
        self.save(log, json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else r.stderr[-800:])
        say(f"RUN DONE: {self.results()}")

    def third(self):
        """The host rule that has to catch every spelling of the server's name,
        and the largest body. `again` found that a port after the name in Host
        got past a rule with the exact name."""
        a = self.agent()
        if not a:
            raise Failed("no agent: run setup first")
        self.agent_name, self.calls, self.waits, self.described, self.name = a["name"], [], {}, {}, "results-160-3.json"
        self.ssh("systemctl is-active varek-probe || sudo systemctl start varek-probe", check=False)
        before, began = len(self.probe_log()), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        host = self.url("mcp-a").split("//")[1]
        say("the policy takes every name that starts with the server's")
        self.policy("probe-policy", "probe-ext", "CONTENT_AUTHZ",
                    [{"to": {"operations": [{"hosts": [{"prefix": host, "ignoreCase": True}]}]}}])

        P = "10 a rule for names that start with the server's"
        self.until("the new rule is in place", lambda: self.call(
            P, "refuse, port 443", mode="refuse", headers={"host": host + ":443"})["probe_answered"])
        for v in (host, host.upper(), host + ":443", host.upper() + ":443", host + ":80", host + ":8443", host + ":0443",
                  host + ":", host + ".", host + ".:443"):
            what = v.replace(host, "NAME").replace(host.upper(), "CAPITALS")
            self.call(P, "Host " + what, headers={"host": v})
            self.call(P, "to b, Host " + what, server="mcp-b", headers={"host": v})
        self.call(P, "a server with no policy", server="mcp-b")

        P = "11 size"
        for n in (900_000, 1_040_000, 1_100_000, 2_000_000):
            self.call(P, f"{n} bytes", fill=n)
        self.finish(before, began)

    name = "results-160.json"

    def results(self):
        return os.path.join(os.path.expanduser("~"), self.name)

    def save(self, log=None, gateway_log=None):
        if not hasattr(self, "hide"):
            who = sh(["gcloud", "config", "get-value", "account"], check=False).stdout.strip()
            above = sh(["gcloud", "projects", "get-ancestors", self.p, "--format=value(id)"], check=False).stdout.split()
            self.hide = [x for x in {self.p, self.num, who, who.split("@")[0], *above} if len(x) > 3]
        doc = {"made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "finished": log is not None,
               "described": self.described, "attributes": getattr(self, "attributes", None), "waits": self.waits, "calls": self.calls, "probe": log, "gateway_log": gateway_log}
        text = json.dumps(clean(doc, self.hide), indent=1)
        for x in self.hide:
            if x.lower() in text.lower():
                raise Failed("a private name would be in the results; nothing written")
        if "eyJ" in text or "ya29." in text:
            raise Failed("a token would be in the results; nothing written")
        with open(self.results(), "w") as h:
            h.write(text)

    def cleanup(self):
        try:
            a = self.agent()
            if a:
                say("deleting the agent")
                self.rest("DELETE", f"https://{REGION}-aiplatform.googleapis.com/v1/{a['name']}?force=true")
        except Failed as e:
            say(f"the agent: {str(e)[:200]} (deleting the project removes it)")
        say("deleting the project")
        sh(["gcloud", "projects", "delete", self.p, "--quiet"])
        r = sh(["gcloud", "projects", "describe", self.p, "--format=value(lifecycleState)"], check=False)
        say(f"CLEANUP DONE: the project is {r.stdout.strip() or 'gone'}")


KEEP = re.compile(r"^(00-)?[0-9a-f]{16,32}(-[0-9a-f]{16}-0[01])?$|^[0-9a-f]{64}$|/traces/[0-9a-f]{32}$")


def clean(v, hide, key=""):
    if isinstance(v, dict):
        return {clean(k, hide): clean(x, hide, k) for k, x in v.items()}
    if isinstance(v, list):
        return [clean(x, hide, key) for x in v]
    if not isinstance(v, str):
        return v
    for x in hide:
        v = re.sub(re.escape(x), "<masked>", v, flags=re.I)
    if KEEP.search(v):
        return v
    if re.search("certificate", key, re.I) or "BEGIN CERTIFICATE" in v:
        return f"<certificate, {len(v)} chars>"
    v = re.sub(r"eyJ[\w-]+\.[\w-]+\.[\w-]*", "<jwt>", v)
    v = re.sub(r"ya29\.[\w.-]+", "<token>", v)
    v = re.sub(r"x{200,}", "<fill>", v)
    v = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", lambda m: m[0] if m[0].startswith("10.61.") else "<address>", v)
    if key in ("text", "latency", "traceparent", "nonce", "sha256", "timestamp", "receiveTimestamp", "insertId", "time"):
        return v
    return re.sub(r"\d{6,}", lambda m: f"<{len(m[0])} digits>", v)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("what", choices=["setup", "run", "again", "third", "cleanup"])
    a.add_argument("--project", required=True)
    o = a.parse_args()
    if not re.fullmatch(PREFIX + r"[a-z0-9-]{1,14}", o.project):
        sys.exit(f"The project's ID has to start with {PREFIX}: cleanup deletes the whole project.")
    try:
        getattr(Probe(o.project), o.what)()
    except (Failed, OSError, subprocess.TimeoutExpired) as e:
        sys.exit(f"STOPPED: {e}")


if __name__ == "__main__":
    main()
