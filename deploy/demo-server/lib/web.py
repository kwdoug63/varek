# SPDX-License-Identifier: MIT
"""The hosted demo's web service: the page, and its small JSON API.

It runs as the unprivileged user varek-demo, on 127.0.0.1 behind Caddy (TLS).
It never starts a run itself: it asks the runner (runner.py, root), over the
runner's Unix socket, with a scenario name and a run ID it made.

  POST /api/login               {"code"}: a valid access code starts a session (a cookie)
  GET  /api/me                  the session's code: runs left, its expiry; the run in progress
  POST /api/run                 {"scenario"}: start a run (takes one of the code's runs)
  GET  /api/run/<id>            the run's output so far, and its state
  POST /api/run/<id>/decide     {"decision": "approve" | "deny"}: answer the held call
  GET  /api/run/<id>/evidence   the run's evidence archive, without its private key
  POST /api/logout
  GET  /api/health              is the runner there, is the kill switch on

A run is its session's alone: another session gets 404 for it. Wrong codes
are limited per address and overall. A POST must come from the page itself
(its Origin, and JSON); the cookie is HttpOnly, Secure and SameSite=Strict.
Nothing here logs a code or a query string.
"""
import http.server
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import demo_common  # noqa: E402

RUN_PATH = re.compile(r"^/api/run/([0-9a-f]{32})(/decide|/evidence)?\Z")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
COOKIE = "vd_session"
# the lines `varek demo --you-approve` prints for a person at a terminal; the page shows buttons instead
HIDE_FROM = re.compile(r"^\s*In a second terminal, run as root:")
HIDE_TO = re.compile(r"^\s*\(it is refused if nobody answers")
HELD = re.compile(r"varek approve [0-9a-f]{32} [0-9a-f]{16}")
EVIDENCE_LINE = re.compile(r"^\s*(Evidence kept in |cd .*varek_audit\.py|--policy policy\.txt --pubkey)")


def ask_runner(cfg, req, timeout=40):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(cfg["socket"])
            s.sendall((json.dumps(req) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        return json.loads(buf or b"{}")
    except (OSError, ValueError):
        return {"ok": False, "error": "runner"}


def shown(text):
    """the console as the page shows it: no terminal instructions, no host paths"""
    out, hiding = [], False
    for ln in text.splitlines(True):
        if HIDE_FROM.match(ln):
            hiding = True
        if hiding:
            if HIDE_TO.match(ln):
                hiding = False
            continue
        if EVIDENCE_LINE.match(ln):
            continue
        out.append(ln)
    return "".join(out)


class App:
    def __init__(self, cfg):
        self.cfg = cfg
        self.codes = demo_common.Codes(cfg["state_dir"])
        self.runs_dir = os.path.join(cfg["state_dir"], "runs")
        self.mu = threading.Lock()
        self.sessions = {}      # token -> {"code": hash, "expires": t, "run": id or None}
        self.owner = {}         # run -> token
        self.bad = {}           # ip -> [times]
        self.bad_all = []
        self.origin = "{0.scheme}://{0.netloc}".format(urlsplit(cfg["url"]))

    # ---------------------------------------------------------- limits --
    def _bad_ok(self, ip, now):
        hour = now - 3600
        with self.mu:
            self.bad_all = [t for t in self.bad_all if t > hour]
            mine = [t for t in self.bad.get(ip, []) if t > hour]
            self.bad[ip] = mine
            if len(self.bad) > 10000:
                self.bad = {k: v for k, v in self.bad.items() if v}
            return len(mine) < self.cfg["bad_codes_per_ip_hour"] and \
                len(self.bad_all) < self.cfg["bad_codes_per_hour"]

    def _bad(self, ip, now):
        with self.mu:
            self.bad.setdefault(ip, []).append(now)
            self.bad_all.append(now)

    def session(self, token, now):
        with self.mu:
            s = self.sessions.get(token or "")
            if s and s["expires"] <= now:
                self.sessions.pop(token, None)
                s = None
            return s

    def run_state(self, run):
        try:
            with open(os.path.join(self.runs_dir, run, "state.json"), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    # -------------------------------------------------------- handlers --
    def login(self, ip, body, now):
        if not self._bad_ok(ip, now):
            return 429, {"error": "Too many wrong codes. Try again in an hour."}, None
        h, rec = self.codes.check(body.get("code"), now)
        if h is None:
            self._bad(ip, now)
            return 403, {"error": "That code isn't valid, or has expired."}, None
        token = secrets.token_hex(32)
        with self.mu:
            if len(self.sessions) > 5000:
                self.sessions = {k: v for k, v in self.sessions.items() if v["expires"] > now}
            self.sessions[token] = {"code": h, "expires": now + self.cfg["session_hours"] * 3600, "run": None}
        return 200, self.me(self.sessions[token], now), token

    def owned(self, token, run):
        """the run as this server named it when it started it, if this session did;
        what the visitor's URL says is only compared, never used"""
        with self.mu:
            for r, t in self.owner.items():
                if t == token and r == run:
                    return r
        return None

    def me(self, s, now):
        rec = self.codes.get(s["code"]) or {}
        st = demo_common.Codes.state(rec, now) if rec else "revoked"
        run = s.get("run")
        if run and self.run_state(run) is None:
            run = None
        return {"signed_in": True, "runs_left": max(0, rec.get("runs", 0) - rec.get("used", 0)) if st == "active" else 0,
                "code_state": st, "expires": rec.get("expires"), "run": run,
                "paused": os.path.exists(self.cfg["off_file"])}

    def start(self, token, s, body, now):
        scenario = body.get("scenario")
        if scenario not in demo_common.SCENARIOS:
            return 400, {"error": "Pick one of the three scenarios."}
        cur = s.get("run")
        if cur:
            st = self.run_state(cur)
            if st and st.get("state") == "running":
                return 409, {"error": "Your run is still going."}
        if not self.codes.use(s["code"], now):
            return 403, {"error": "This code has no runs left, or has expired."}
        run = secrets.token_hex(16)
        res = ask_runner(self.cfg, {"op": "start", "scenario": scenario, "run": run})
        if not res.get("ok"):
            self.codes.give_back(s["code"])
            msg = {"busy": "Another visitor's run is going. It takes about two minutes; trying again shortly.",
                   "cap": "Today's runs are used up. Please try again tomorrow.",
                   "off": "The demo is paused just now.",
                   "disk": "The demo is paused just now."}.get(res.get("error"),
                                                                "The run couldn't start. Please try again later.")
            return 503, {"error": msg, "busy": res.get("error") == "busy"}
        with self.mu:
            s["run"] = run
            self.owner[run] = token
        return 200, {"run": run}

    def poll(self, run):
        """the run's output so far (whole; it's a few kilobytes) and its state"""
        if not os.path.isdir(os.path.join(self.runs_dir, run)):
            return 410, {"error": "This run's record has been deleted: runs are kept for %d hours."
                         % self.cfg["keep_hours"]}
        st = self.run_state(run) or {}
        try:
            with open(os.path.join(self.runs_dir, run, "console.txt"), "rb") as fh:
                raw = fh.read(1024 * 1024).decode("utf-8", "replace")
        except OSError:
            raw = ""
        if st.get("state") == "running" and "\n" in raw:
            raw = raw[:raw.rindex("\n") + 1]          # whole lines only, while it's still writing
        held = bool(HELD.search(raw))
        return 200, {"text": shown(raw), "state": st.get("state", "starting"), "scenario": st.get("scenario"),
                     "held": held and st.get("state") == "running" and not st.get("decision"),
                     "decision": st.get("decision"), "result": st.get("result"),
                     "evidence": bool(st.get("archive")), "started": st.get("started")}

    def decide(self, run, body):
        d = body.get("decision")
        if d not in ("approve", "deny"):
            return 400, {"error": "Approve or deny."}
        res = ask_runner(self.cfg, {"op": "decide", "run": run, "decision": d})
        if not res.get("ok"):
            return 409, {"error": "The call isn't waiting for an answer any more."}
        return 200, {"ok": True}


def make_handler(app):
    cfg = app.cfg

    class H(http.server.BaseHTTPRequestHandler):
        server_version = "varek-demo"
        sys_version = ""

        def log_message(self, fmt, *args):         # no paths, no query strings, no codes
            pass

        def _ip(self):
            # Caddy, on this host, adds the visitor's address last
            xff = self.headers.get("X-Forwarded-For", "")
            return xff.split(",")[-1].strip() if xff else self.client_address[0]

        def _send(self, code, body, ctype="application/json", extra=None):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _token(self):
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE and re.match(r"^[0-9a-f]{64}$", v):
                    return v
            return None

        def _cookie(self, token, max_age):
            return {"Set-Cookie": "%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict"
                                  % (COOKIE, token, max_age)}

        def do_GET(self):
            u = urlsplit(self.path)
            now = time.time()
            if u.path in STATIC:
                name, ctype = STATIC[u.path]
                try:
                    data = open(os.path.join(cfg["static_dir"], name), "rb").read()
                except OSError:
                    return self._send(404, {"error": "not found"})
                return self._send(200, data, ctype)
            if u.path == "/api/health":
                ok = ask_runner(cfg, {"op": "ping"}, timeout=5).get("ok", False)
                return self._send(200, {"runner": ok, "paused": os.path.exists(cfg["off_file"])})
            token = self._token()
            s = app.session(token, now)
            if u.path == "/api/me":
                return self._send(200, app.me(s, now) if s else {"signed_in": False})
            m = RUN_PATH.match(u.path)
            if not m or m.group(2) == "/decide":
                return self._send(404, {"error": "not found"})
            run = app.owned(token, m.group(1)) if s else None
            if not run:
                return self._send(404, {"error": "not found"})
            if m.group(2) == "/evidence":
                p = os.path.join(app.runs_dir, run, "evidence.tar.gz")
                try:
                    data = open(p, "rb").read()
                except OSError:
                    return self._send(404, {"error": "not ready"})
                sc = (app.run_state(run) or {}).get("scenario")
                return self._send(200, data, "application/gzip", {
                    "Content-Disposition": 'attachment; filename="varek-demo-%s-%s.tar.gz"'
                                           % (sc if sc in demo_common.SCENARIOS else "run", run[:8])})
            code, body = app.poll(run)
            return self._send(code, body)

        do_HEAD = do_GET

        def do_POST(self):
            u = urlsplit(self.path)
            now = time.time()
            if self.headers.get("Origin") != app.origin or \
                    not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._send(403, {"error": "forbidden"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0 or n > 4096:
                return self._send(413, {"error": "too large"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "bad request"})
            if u.path == "/api/login":
                code, res, token = app.login(self._ip(), body, now)
                return self._send(code, res, extra=self._cookie(token, cfg["session_hours"] * 3600) if token else None)
            token = self._token()
            s = app.session(token, now)
            if u.path == "/api/logout":
                with app.mu:
                    app.sessions.pop(token or "", None)
                return self._send(200, {"ok": True}, extra=self._cookie("", 0))
            if not s:
                return self._send(401, {"error": "Please sign in with your access code."})
            if u.path == "/api/run":
                code, res = app.start(token, s, body, now)
                return self._send(code, res)
            m = RUN_PATH.match(u.path)
            run = app.owned(token, m.group(1)) if m and m.group(2) == "/decide" else None
            if run:
                code, res = app.decide(run, body)
                return self._send(code, res)
            return self._send(404, {"error": "not found"})

    return H


def build(cfg):
    app = App(cfg)

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 64

    srv = Server((cfg["listen_host"], int(cfg["listen_port"])), make_handler(app))
    return srv, app


def main():
    cfg = demo_common.load_config()
    srv, _ = build(cfg)
    print("varek-demo-web: listening on %s:%s for %s" % (cfg["listen_host"], cfg["listen_port"], cfg["url"]),
          flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
