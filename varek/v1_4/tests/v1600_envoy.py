#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1600_envoy.py: what stands around varek-extproc in the tests and in the
soak's run L (docs/security/v1.60-agent-gateway.md, D14): Envoy's
configuration as Google's Agent Gateway, made from the two files `varek hooks
check` writes for Google Cloud, and the MCP server behind it, which notes
every request that reaches it.

As a command, for the soak (tests/soak_shared/soak_l.sh):

    v1600_envoy.py config FILES CERT TLS PLAIN MCP FRONT OUT
        OUT: Envoy's configuration, from FILES/varek-extension.yaml and
        varek-policy.yaml; it listens on the ports TLS (with CERT) and PLAIN
    v1600_envoy.py serve DIR
        until it is killed: the MCP server (its port in DIR/mcp.port, a line
        a request in DIR/got.jsonl) and the host of Google's keys (its address in
        DIR/keys/url; it publishes the keys that DIR/keys/published names)
"""
import hashlib
import http.server
import json
import os
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

BIG = b'{"jsonrpc":"2.0","id":7,"result":"' + os.urandom(1500000).hex().encode() + b'"}'


class Mcp(http.server.BaseHTTPRequestHandler):
    """Notes each request, and answers by the tool's name"""
    protocol_version = "HTTP/1.1"
    got = []
    log = None                              # a file: a line a request goes there, and got stays empty
    token = None                            # with log: the agent's own sign-in, compared and not noted

    def log_message(self, *a):
        pass

    def body(self):
        if "chunked" not in (self.headers.get("transfer-encoding") or "").lower():
            return self.rfile.read(int(self.headers.get("content-length") or 0))
        b = b""
        while True:
            k = int(self.rfile.readline().split(b";")[0], 16)
            if not k:
                while self.rfile.readline().strip():
                    pass
                return b
            b += self.rfile.read(k)
            self.rfile.readline()

    def note(self, b, out, tool):
        h = {k.lower(): v for k, v in self.headers.items()}
        if self.log is None:
            self.got.append({"method": self.command, "path": self.path, "headers": h, "len": len(b),
                             "sha": hashlib.sha256(b).hexdigest()})
            return
        self.log.write(json.dumps({"t": round(time.time(), 3), "method": self.command, "host": h.get("host"),
                                   "path": self.path, "tool": tool, "len": len(b), "sha": hashlib.sha256(b).hexdigest(),
                                   "answer_sha": hashlib.sha256(out).hexdigest(),
                                   "signed_in": h.get("authorization") == self.token}, separators=(",", ":")) + "\n")

    def do_POST(self):
        b = self.body()
        try:
            tool = json.loads(b)["params"]["name"]
        except (ValueError, KeyError, TypeError):
            tool = ""
        events = [b"data: %d\n\n" % i for i in range(4)]
        out = (b"".join(events) if tool == "get_stream" else BIG if tool == "get_big" else
               json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"ok": True}}).encode())
        self.note(b, out, tool)
        if tool == "get_stream":
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            for e in events:
                self.wfile.write(b"%x\r\n%s\r\n" % (len(e), e))
                self.wfile.flush()
                time.sleep(0.3)
            self.wfile.write(b"0\r\n\r\n")
            return
        self.send_response(500 if tool == "get_error" else 200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_DELETE = do_PUT = do_POST


def mcp_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mcp)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def config(files, cert, ports, mcp, front):
    """Envoy as Agent Gateway, from the files made for Google Cloud. ports:
    {"tls": PORT, "plain": PORT}, its listeners; mcp and front: ports."""
    import yaml
    with open(os.path.join(files, "varek-extension.yaml")) as fh:
        ext = yaml.safe_load(fh)
    with open(os.path.join(files, "varek-policy.yaml")) as fh:
        pol = yaml.safe_load(fh)
    t = "type.googleapis.com/envoy.extensions."
    fl = t + "filters.http."
    ns = f"com.google.authz_extension.projects/acme-prod/locations/us-central1/authzExtensions/{ext['name']}"
    off = {"envoy.filters.http.ext_proc": {"@type": fl + "ext_proc.v3.ExtProcPerRoute", "disabled": True}}

    def cluster(name, p, tls=False):
        c = {"name": name, "type": "STATIC", "connect_timeout": "2s", "load_assignment": {"cluster_name": name, "endpoints": [
            {"lb_endpoints": [{"endpoint": {"address": {"socket_address": {"address": "127.0.0.1", "port_value": p}}}}]}]}}
        if tls:         # like Google's gateway, it doesn't check the certificate
            c["transport_socket"] = {"name": "tls", "typed_config": {
                "@type": t + "transport_sockets.tls.v3.UpstreamTlsContext", "sni": ext["service"]}}
            c["typed_extension_protocol_options"] = {"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": {
                "@type": t + "upstreams.http.v3.HttpProtocolOptions",
                "explicit_http_config": {"http2_protocol_options": {}}}}
        return c

    to = {"cluster": "mcp", "timeout": "60s"}
    routes = [{"match": {"prefix": "/", "headers": [{"name": ":authority", "string_match": {
        "prefix": h["prefix"], "ignore_case": h["ignoreCase"]}}]}, "route": to}
        for h in pol["httpRules"][0]["to"]["operations"][0]["hosts"]]
    routes.append({"match": {"prefix": "/"}, "route": to, "typed_per_filter_config": off})
    proc = {"@type": fl + "ext_proc.v3.ExternalProcessor", "message_timeout": ext["timeout"],
            "failure_mode_allow": ext["failOpen"], "grpc_service": {"envoy_grpc": {"cluster_name": "front"}, "timeout": "60s"},
            "metadata_options": {"forwarding_namespaces": {"untyped": [ns]}},
            "forward_rules": {"allowed_headers": {"patterns": [{"exact": h} for h in ext["forwardHeaders"]]}},
            "processing_mode": {"request_header_mode": "SEND", "response_header_mode": "SEND",
                                "request_body_mode": "FULL_DUPLEX_STREAMED", "response_body_mode": "FULL_DUPLEX_STREAMED",
                                "request_trailer_mode": "SEND", "response_trailer_mode": "SEND"}}
    hcm = {"@type": t + "filters.network.http_connection_manager.v3.HttpConnectionManager", "stat_prefix": "in",
           "use_remote_address": True, "http_protocol_options": {"enable_trailers": True},
           "route_config": {"virtual_hosts": [{"name": "all", "domains": ["*"], "routes": routes}]},
           "http_filters": [
               {"name": "envoy.filters.http.set_metadata", "typed_config": {"@type": fl + "set_metadata.v3.Config", "metadata": [
                   {"metadata_namespace": ns, "value": ext["metadata"]}]}},
               {"name": "envoy.filters.http.ext_proc", "typed_config": proc},
               {"name": "envoy.filters.http.router", "typed_config": {"@type": fl + "router.v3.Router"}}]}

    def listener(name):
        ch = {"filters": [{"name": "hcm", "typed_config": hcm}]}
        if name == "tls":
            ch["transport_socket"] = {"name": "tls", "typed_config": {
                "@type": t + "transport_sockets.tls.v3.DownstreamTlsContext", "common_tls_context": {"tls_certificates": [
                    {"certificate_chain": {"filename": cert}, "private_key": {"filename": cert}}]}}}
        return {"name": name, "address": {"socket_address": {"address": "127.0.0.1", "port_value": ports[name]}},
                "filter_chains": [ch]}
    return {"static_resources": {"listeners": [listener("tls"), listener("plain")],
                                 "clusters": [cluster("mcp", mcp), cluster("front", front, True)]}}


def write_config(path, *args):
    """it holds the extension's secret: for its owner alone"""
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(config(*args), fh)


def serve(d):
    from v1560_standins import tls_pair
    from v1600_standins import Keys
    k = Keys(os.path.join(d, "keys"), keep=True)
    tls_pair(os.path.join(d, "keys"), "gw")                    # Envoy's own certificate, by the same CA
    with open(os.path.join(d, "tok")) as fh:
        Mcp.token = "Bearer " + fh.read().strip()
    Mcp.log = open(os.path.join(d, "got.jsonl"), "a", buffering=1)
    srv = mcp_server()
    for name, v in (("keys/url", k.url), ("mcp.port", str(srv.server_port))):
        with open(os.path.join(d, name + ".new"), "w") as fh:
            fh.write(v + "\n")
        os.rename(os.path.join(d, name + ".new"), os.path.join(d, name))
    signal.sigwait({signal.SIGTERM, signal.SIGINT})
    return 0


if __name__ == "__main__":
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
    if sys.argv[1:2] == ["config"] and len(sys.argv) == 9:
        files_, cert_, tls_, plain_, mcp_, front_, out_ = sys.argv[2:]
        write_config(out_, files_, os.path.abspath(cert_), {"tls": int(tls_), "plain": int(plain_)}, int(mcp_), int(front_))
        sys.exit(0)
    if sys.argv[1:2] == ["serve"] and len(sys.argv) == 3:
        sys.exit(serve(sys.argv[2]))
    sys.exit(__doc__)
