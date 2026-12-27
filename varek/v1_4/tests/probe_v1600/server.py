"""The v1.60 probe's MCP test server. It keeps nothing: each answer says what
arrived (names of headers, the body's length and SHA-256), so that the caller
can tell what the gateway passed on. Google Cloud Run runs it from a stock
Python image, so it uses the standard library only."""
import hashlib
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ.get("PROBE_NAME", "server")
LIMIT = 16 << 20


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def chunk(self, b):
        self.wfile.write(b"%x\r\n%s\r\n" % (len(b), b))
        self.wfile.flush()

    def body(self):
        if "chunked" in self.headers.get("transfer-encoding", "").lower():
            out = b""
            while True:
                n = int(self.rfile.readline().split(b";")[0], 16)
                if n == 0:
                    while self.rfile.readline().strip():
                        pass
                    return out
                if len(out) + n > LIMIT:
                    raise ValueError("too long")
                out += self.rfile.read(n)
                self.rfile.readline()
        n = int(self.headers.get("content-length", 0))
        if n > LIMIT:
            raise ValueError("too long")
        return self.rfile.read(n)

    def do_POST(self):
        b = self.body()
        try:
            req = json.loads(b)
        except ValueError:
            req = {}
        if not isinstance(req, dict):
            req = {}
        params = req.get("params")
        tool = params.get("name") if isinstance(params, dict) else None
        seen = {
            "server": NAME, "method": self.command, "host": self.headers.get("host"),
            "path": self.path, "header_names": sorted({k.lower() for k in self.headers}),
            "authorization_is_the_dummy": self.headers.get("authorization") == "Bearer varek-probe-dummy",
            "traceparent": self.headers.get("traceparent"),
            "content_length": self.headers.get("content-length"),
            "bytes": len(b), "sha256": hashlib.sha256(b).hexdigest(),
            "changed": b"probe-changed!" in b,
        }
        if tool == "big":
            seen["fill"] = "x" * 300000

        def answer(**more):
            return json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": {
                "content": [{"type": "text", "text": json.dumps(dict(seen, **more))}]}}).encode()

        self.send_response(200)
        if tool == "stream":
            self.send_header("content-type", "text/event-stream")
            self.send_header("cache-control", "no-store")
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            for i in range(5):
                self.chunk(b"event: message\ndata: " + answer(part=i) + b"\n\n")
                time.sleep(1)
            self.wfile.write(b"0\r\n\r\n")
            return
        out = answer()
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_DELETE = do_POST


if __name__ == "__main__":
    ThreadingHTTPServer(("", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
