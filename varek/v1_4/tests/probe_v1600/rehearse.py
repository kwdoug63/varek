#!/usr/bin/env python3
"""Runs probe.py's three runs here, without Google Cloud: a real Envoy stands in
for Agent Gateway, with its ext_proc filter in the mode Google's pages name.

    ./rehearse.py /path/to/envoy [run] [again] [third]

It shows that the probe, the test server, the agent and the script work, and
what plain Envoy does in each case. What Google's gateway does is for the live
run to say."""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

import probe

sys.path.insert(0, os.path.join(probe.HERE, "agent"))
import agent  # noqa: E402

ENVOY = os.path.abspath(sys.argv[1])
TMP = tempfile.mkdtemp(prefix="varek-probe-")


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PORTS = {n: port() for n in ("mcp-a", "mcp-b", "a", "b", "front")}
KIDS = {}


def start(name, args, **env):
    KIDS[name] = subprocess.Popen(args, env=dict(os.environ, **env), stdout=open(f"{TMP}/{name}.out", "ab"), stderr=subprocess.STDOUT)


def stop(name):
    k = KIDS.pop(name, None)
    if k:
        k.send_signal(signal.SIGTERM)
        k.wait(20)


def up(p):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", p), 1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise SystemExit(f"nothing listens on {p}; see {TMP}")


def cluster(name, p, tls=False):
    c = {"name": name, "type": "STATIC", "connect_timeout": "2s", "load_assignment": {"cluster_name": name, "endpoints": [
        {"lb_endpoints": [{"endpoint": {"address": {"socket_address": {"address": "127.0.0.1", "port_value": p}}}}]}]}}
    if tls:
        # no validation_context: like Google's gateway, it doesn't check the certificate
        c["transport_socket"] = {"name": "tls", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext", "sni": probe.FRONT}}
        c["typed_extension_protocol_options"] = {"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": {
            "@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
            "explicit_http_config": {"http2_protocol_options": {}}}}
    return c


def config(st):
    ext = "type.googleapis.com/envoy.extensions.filters.http."
    off = {"envoy.filters.http.ext_proc": {"@type": ext + "ext_proc.v3.ExtProcPerRoute", "disabled": True}}

    def routes(c):
        if st["iap"] == "enforce":
            return [{"match": {"prefix": "/"}, "direct_response": {"status": 403}}]
        r = [{"match": {"prefix": st["path"]}, "route": {"cluster": c, "timeout": "60s"}}] if c == "mcp-a" else []
        return r + [{"match": {"prefix": "/"}, "route": {"cluster": c, "timeout": "60s"}, "typed_per_filter_config": off}]

    proc = {"@type": ext + "ext_proc.v3.ExternalProcessor", "message_timeout": "2s", "failure_mode_allow": False,
            "grpc_service": {"envoy_grpc": {"cluster_name": "front"}, "timeout": "60s"},
            "request_attributes": ["request.host", "request.path", "request.method"],
            "metadata_options": {"forwarding_namespaces": {"untyped": ["com.google.authz_extension.probe"]}},
            "processing_mode": {"request_header_mode": "SEND", "response_header_mode": "SEND",
                                "request_body_mode": "FULL_DUPLEX_STREAMED", "response_body_mode": "FULL_DUPLEX_STREAMED",
                                "request_trailer_mode": "SEND", "response_trailer_mode": "SEND"}}
    if st["some"]:
        proc["forward_rules"] = {"allowed_headers": {"patterns": [{"exact": h} for h in st["some"]]}}
    hcm = {"@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
           "stat_prefix": "in", "route_config": {"virtual_hosts": [
               {"name": n, "domains": [f"127.0.0.1:{PORTS[n]}"], "routes": routes("mcp-" + n)} for n in "ab"]},
           "http_filters": [
               {"name": "envoy.filters.http.set_metadata", "typed_config": {"@type": ext + "set_metadata.v3.Config", "metadata": [
                   {"metadata_namespace": "com.google.authz_extension.probe", "value": {"varek_probe_token": probe.DUMMY}}]}},
               {"name": "envoy.filters.http.ext_proc", "typed_config": proc},
               {"name": "envoy.filters.http.router", "typed_config": {"@type": ext + "router.v3.Router"}}]}
    return {"static_resources": {
        "listeners": [{"name": n, "address": {"socket_address": {"address": "127.0.0.1", "port_value": PORTS[n]}},
                       "filter_chains": [{"filters": [{"name": "hcm", "typed_config": hcm}]}]} for n in "ab"],
        "clusters": [cluster("mcp-a", PORTS["mcp-a"]), cluster("mcp-b", PORTS["mcp-b"]), cluster("front", PORTS["front"], True)]}}


class Hurry:
    """probe.py's clock: its waits are for Google's changes to spread."""

    def __getattr__(self, name):
        return getattr(time, name)

    def sleep(self, s):
        time.sleep(min(s, 1))


class Here(probe.Probe):
    """probe.py with Google Cloud taken out from under it."""

    def __init__(self):
        super().__init__("varek-agw-probe-here")
        self.dir, self._num, self.hide = TMP, "123456789012", ["varek-agw-probe-here", "123456789012"]
        self.st = {"iap": "dry", "some": None, "path": "/mcp"}
        self.live = None

    def url(self, name):
        return f"http://127.0.0.1:{PORTS[name[-1]]}"

    def results(self):
        return f"{TMP}/{self.name}"

    def keys(self):
        return '{"keys": []}'

    def front(self, more=""):
        stop("front")
        self.ssh("is-active")

    def gateway(self):
        if self.live != self.st:
            self.live = dict(self.st)
            stop("envoy")
            with open(f"{TMP}/envoy.yaml", "w") as h:
                json.dump(config(self.st), h)
            start("envoy", [ENVOY, "-c", f"{TMP}/envoy.yaml", "--use-dynamic-base-id", "-l", "warning"])
            up(PORTS["a"])

    def load(self, group, name, doc, tries=6):
        if name == "probe-iap":
            self.st["iap"] = "dry" if "iamEnforcementMode" in doc["metadata"] else "enforce"
        if name == "probe-ext":
            self.st["some"] = doc.get("forwardHeaders")
        if name == "probe-policy":
            self.st["path"] = "/mcp" if "paths" in doc["httpRules"][0]["to"]["operations"][0] else "/"
        self.gateway()

    def g(self, *args, **kw):
        return subprocess.CompletedProcess(args, 0, "{}", "")

    def ssh(self, command, **kw):
        if "is-active" in command and "front" not in KIDS:
            start("front", [f"{TMP}/probe", "-listen", f"127.0.0.1:{PORTS['front']}", "-log", f"{TMP}/probe.jsonl",
                            "-mask", ",".join(self.hide)])
            up(PORTS["front"])
        if "stop" in command:
            stop("front")
        text = open(f"{TMP}/probe.jsonl").read() if "cat" in command else ""
        return subprocess.CompletedProcess([], 0, text, "")

    def rest(self, method, url, body=None):
        if method == "GET":
            return 200, {"reasoningEngines": [{"displayName": "varek-probe-agent", "name": "here", "spec": {"effectiveIdentity": "here"}}]}
        return 200, {"output": getattr(agent.root_agent, body["classMethod"])(**json.loads(json.dumps(body["input"])))}


def main():
    probe.time = Hurry()
    subprocess.run(["go", "build", "-C", probe.HERE, "-o", f"{TMP}/probe", "."], check=True)
    for n in ("mcp-a", "mcp-b"):
        start(n, [sys.executable, os.path.join(probe.HERE, "server.py")], PORT=str(PORTS[n]), PROBE_NAME=n)
        up(PORTS[n])
    h = Here()
    try:
        for what in sys.argv[2:] or ("run", "again", "third"):
            if what != "run":
                h.ssh("is-active")
            getattr(h, what)()
    finally:
        for n in list(KIDS):
            stop(n)
    print("files in", TMP)


if __name__ == "__main__":
    main()
