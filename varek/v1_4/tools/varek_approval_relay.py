#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""varek_approval_relay.py — v1.47 step 3 (docs/security/v1.47-approver-identity.md,
D4 and D5): approvals from chat, signed by the company's identity provider.

A small service outside the Warden. It never decides and is never trusted for
identity: the approver is whoever signs in at the IdP, whose ID token the
Warden verifies (step 2). It:

  1. takes a proposal from a run's `notify=` post (POST /notify/TOKEN, the
     path's token a secret of the relay's: the post is warden-notify's), and
     posts a card to the chat with Approve and Deny buttons (Slack:
     chat.postMessage, its blocks plain text, so nothing the agent named can
     format, link or mention);
  2. takes a button press (POST /slack/actions), verified by Slack's request
     signature (v0: HMAC-SHA256 with the app's signing secret over
     "v0:TIMESTAMP:BODY", the timestamp within 300 s), and answers the one who
     pressed it with a link to sign in, which only they see (Slack's
     response_url);
  3. on that link (GET /login/STATE) shows the proposal, the grant's exact
     text, and a link to the IdP: an OpenID Connect authorization code flow
     with PKCE (S256), its nonce D1's digest of the run, the proposal and the
     grant's text, a cookie binding the browser that started it;
  4. on the IdP's answer (GET /callback) checks the state (once, in time) and
     the cookie, exchanges the code (with the PKCE verifier and the client's
     secret) for the ID token, writes `approve ID idp-token -` (or deny) and
     the token to the run's approvers' socket, and shows and posts to the
     card's thread what the Warden answered.

What it holds: the Slack app's signing secret and bot token, the OIDC
client's secret and the notify path's token, each read from a file not open
to others (root's, the relay's group may read), never from the command line
or the environment. It writes no token anywhere but the socket.

  varek_approval_relay.py --config FILE      serve (as its own user)
  varek_approval_relay.py --config FILE --check   read the configuration, fetch the
                                             IdP's discovery document, and exit

The configuration, one `KEY VALUE` a line (# comments):
  listen HOST:PORT                 default 127.0.0.1:8471
  public_url URL                   https://..., where browsers and Slack reach the relay
                                   (http:// only on a loopback address)
  tls_cert FILE / tls_key FILE     serve HTTPS itself (else behind a TLS proxy)
  notify_token_file FILE           the secret in notify=http://HOST:PORT/notify/TOKEN
  socket_dir DIR                   the runs' approvers' sockets; default /run/varek-approve
  ca_file FILE                     a CA bundle for the IdP and Slack (default: the system's)
  slack_signing_secret_file FILE
  slack_bot_token_file FILE
  slack_channel ID                 where cards are posted
  slack_api URL                    default https://slack.com/api
  slack_response_host HOST         response_url's host; default hooks.slack.com
  oidc_issuer URL                  the IdP (its /.well-known/openid-configuration)
  oidc_client_id ID                the relay's client: the audience of
                                   the policy's `trust approver-issuer` line
  oidc_client_secret_file FILE
  oidc_scope SCOPES                default "openid email profile"
"""
import argparse
import base64
import calendar
import hashlib
import hmac
import html
import http.server
import json
import os
import re
import secrets
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

STATE_TTL = 600                       # a sign-in link's life, at most (s)
MAX_STATES = 1024
MAX_PROPOSALS = 4096
MAX_BODY = 65536
SLACK_SKEW = 300                      # Slack's timestamp, within (s)
RUN_RE = re.compile(r"[0-9a-f]{32}")
PROP_RE = re.compile(r"[0-9a-f]{16}")


def log(msg):
    sys.stderr.write("[varek-relay] %s\n" % msg)
    sys.stderr.flush()


class ConfigError(Exception):
    pass


def read_secret(path, what):
    """a secret's file: a regular file no one but its owner and group may
    read, its one line"""
    try:
        st = os.stat(path)
    except OSError as e:
        raise ConfigError("%s: cannot read %s: %s" % (what, path, e.strerror))
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o007:
        raise ConfigError("%s: %s must be a regular file others may not read or write (mode %o)"
                          % (what, path, stat.S_IMODE(st.st_mode)))
    with open(path, encoding="utf-8") as f:
        v = f.read().strip()
    if not v or "\n" in v:
        raise ConfigError("%s: %s must hold one line" % (what, path))
    return v


def load_config(path):
    keys = {"listen", "public_url", "tls_cert", "tls_key", "notify_token_file", "socket_dir", "ca_file",
            "slack_signing_secret_file", "slack_bot_token_file", "slack_channel", "slack_api",
            "slack_response_host", "oidc_issuer", "oidc_client_id", "oidc_client_secret_file", "oidc_scope"}
    c = {"listen": "127.0.0.1:8471", "socket_dir": "/run/varek-approve", "slack_api": "https://slack.com/api",
         "slack_response_host": "hooks.slack.com", "oidc_scope": "openid email profile"}
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except OSError as e:
        raise ConfigError("cannot read %s: %s" % (path, e.strerror))
    seen = set()
    for n, ln in enumerate(lines, 1):
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        k, _, v = ln.partition(" ")
        v = v.strip()
        if k not in keys or not v:
            raise ConfigError("%s:%d: unknown key or no value: %r" % (path, n, ln))
        if k in seen:
            raise ConfigError("%s:%d: %s given twice" % (path, n, k))
        seen.add(k)
        c[k] = v
    need = ["public_url", "notify_token_file", "slack_signing_secret_file", "slack_bot_token_file",
            "slack_channel", "oidc_issuer", "oidc_client_id", "oidc_client_secret_file"]
    miss = [k for k in need if k not in c]
    if miss:
        raise ConfigError("%s: missing %s" % (path, ", ".join(miss)))
    host, _, port = c["listen"].rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ConfigError("listen: HOST:PORT, not %r" % c["listen"])
    c["listen_addr"] = (host.strip("[]"), int(port))
    u = urllib.parse.urlsplit(c["public_url"])
    loop = u.hostname in ("127.0.0.1", "::1", "localhost")
    if u.scheme not in ("https", "http") or (u.scheme == "http" and not loop) or u.query or u.fragment:
        raise ConfigError("public_url: an https:// URL (http:// only on a loopback address), not %r" % c["public_url"])
    c["public_url"] = c["public_url"].rstrip("/")
    if ("tls_cert" in c) != ("tls_key" in c):
        raise ConfigError("tls_cert and tls_key come together")
    iu = urllib.parse.urlsplit(c["oidc_issuer"])
    if iu.scheme != "https" or iu.query or iu.fragment or "#" in c["oidc_issuer"]:
        raise ConfigError("oidc_issuer: an https:// URL, not %r" % c["oidc_issuer"])
    if not re.fullmatch(r"[A-Z0-9]{1,32}", c["slack_channel"]):
        raise ConfigError("slack_channel: a channel's ID (C0123...), not %r" % c["slack_channel"])
    c["notify_token"] = read_secret(c["notify_token_file"], "notify_token_file")
    if len(c["notify_token"]) < 16 or not re.fullmatch(r"[A-Za-z0-9_-]+", c["notify_token"]):
        raise ConfigError("notify_token_file: at least 16 characters of [A-Za-z0-9_-]")
    c["slack_signing_secret"] = read_secret(c["slack_signing_secret_file"], "slack_signing_secret_file")
    c["slack_bot_token"] = read_secret(c["slack_bot_token_file"], "slack_bot_token_file")
    c["oidc_client_secret"] = read_secret(c["oidc_client_secret_file"], "oidc_client_secret_file")
    return c


def d1_nonce(run, prop, text):
    """D1: sha256("varek-approval" NUL run NUL proposal NUL text), the text
    ending in a newline (one added if it has none), as the Warden computes it"""
    if not text.endswith("\n"):
        text += "\n"
    return hashlib.sha256(b"varek-approval\0" + run.encode() + b"\0" + prop.encode() + b"\0" +
                          text.encode("utf-8", errors="surrogateescape")).hexdigest()


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt_claims(tok):
    """an ID token's claims, read for display only (the Warden verifies it)"""
    try:
        p = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except (IndexError, ValueError):
        return {}


class Relay:
    def __init__(self, cfg):
        self.c = cfg
        self.ctx = ssl.create_default_context(cafile=cfg.get("ca_file"))
        self.lock = threading.Lock()
        self.props = {}                   # (run, id) -> the proposal, from its notify= post
        self.states = {}                  # state -> a sign-in in progress
        self.oidc = None

    # --- outbound HTTPS ---------------------------------------------------
    def _open(self, req, timeout=10):
        u = urllib.parse.urlsplit(req.full_url)
        if u.scheme != "https":
            raise urllib.error.URLError("not https: %s" % u.scheme)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.ctx), NoRedirect())
        return opener.open(req, timeout=timeout)

    def discover(self):
        iss = self.c["oidc_issuer"].rstrip("/")
        with self._open(urllib.request.Request(iss + "/.well-known/openid-configuration")) as r:
            d = json.loads(r.read(MAX_BODY))
        if d.get("issuer") != self.c["oidc_issuer"]:
            raise ConfigError("the IdP's discovery document names issuer %r, not %r"
                              % (d.get("issuer"), self.c["oidc_issuer"]))
        for k in ("authorization_endpoint", "token_endpoint"):
            if not isinstance(d.get(k), str) or urllib.parse.urlsplit(d[k]).scheme != "https":
                raise ConfigError("the IdP's discovery document has no https %s" % k)
        if "S256" not in d.get("code_challenge_methods_supported", ["S256"]):
            raise ConfigError("the IdP does not support PKCE's S256")
        self.oidc = d

    def slack(self, method, body):
        req = urllib.request.Request(self.c["slack_api"].rstrip("/") + "/" + method, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json; charset=utf-8",
                                              "Authorization": "Bearer " + self.c["slack_bot_token"]})
        with self._open(req) as r:
            d = json.loads(r.read(MAX_BODY))
        if not d.get("ok"):
            raise urllib.error.URLError("Slack %s: %s" % (method, d.get("error")))
        return d

    def respond(self, url, body):
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.hostname != self.c["slack_response_host"]:
            raise urllib.error.URLError("a response_url not on %s" % self.c["slack_response_host"])
        req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json; charset=utf-8"})
        with self._open(req) as r:
            r.read(MAX_BODY)

    # --- 1. the proposal, from notify= -----------------------------------
    def notify(self, body):
        try:
            d = json.loads(body)
            v = d["varek"]
            run, pid, text = v["run"], v["id"], v["grant"]
        except (ValueError, KeyError, TypeError):
            return 400, "not a notify= post"
        if v.get("event") != "step_up" or not isinstance(run, str) or not RUN_RE.fullmatch(run) or \
                not isinstance(pid, str) or not PROP_RE.fullmatch(pid) or not isinstance(text, str) or not text:
            return 400, "not a step_up proposal"
        p = {"run": run, "id": pid, "text": text, "line": v.get("rule_line"), "mode": v.get("mode"),
             "user": v.get("user"), "subagent": v.get("subagent"), "labels": v.get("labels"),
             "expires": v.get("expires"), "until": v.get("until"), "ts": None, "answered": None,
             "exp": time.time() + STATE_TTL}
        try:
            ex = calendar.timegm(time.strptime(str(v.get("expires")), "%Y-%m-%dT%H:%M:%SZ"))
            p["exp"] = min(ex, time.time() + 86400)
        except (ValueError, OverflowError):
            pass
        with self.lock:
            self._gc()
            if (run, pid) in self.props:
                return 200, "known"
            if len(self.props) >= MAX_PROPOSALS:
                return 503, "too many open proposals"
            self.props[(run, pid)] = p
        try:
            r = self.slack("chat.postMessage", self.card(p))
            p["ts"] = r.get("ts")
        except (OSError, ValueError, urllib.error.URLError) as e:
            log("proposal %s of run %s: the card could not be posted: %s" % (pid, run, e))
            return 502, "the card could not be posted"
        log("proposal %s of run %s: card posted" % (pid, run))
        return 200, "posted"

    def card(self, p):
        def pt(s):
            return {"type": "plain_text", "text": s[:3000], "emoji": False}
        head = "VAREK run %s asks for approval: proposal %s, policy line %s" % (p["run"], p["id"], p["line"])
        ctx = []
        if p.get("labels"):
            ctx.append("releasing data labelled %s" % p["labels"])
        if p.get("user"):
            ctx.append("for %s" % p["user"])
        if p.get("subagent"):
            ctx.append("sub-agent %s" % p["subagent"])
        ctx.append("answer by %s" % p.get("expires"))
        val = "%s:%s" % (p["run"], p["id"])
        return {"channel": self.c["slack_channel"], "text": head, "unfurl_links": False, "unfurl_media": False,
                "blocks": [
                    {"type": "section", "text": pt(head)},
                    {"type": "section", "text": pt(p["text"])},
                    {"type": "context", "elements": [pt("; ".join(ctx))]},
                    {"type": "actions", "elements": [
                        {"type": "button", "text": pt("Approve"), "style": "primary", "action_id": "varek_approve",
                         "value": val},
                        {"type": "button", "text": pt("Deny"), "style": "danger", "action_id": "varek_deny",
                         "value": val}]}]}

    # --- 2. the button press ---------------------------------------------
    def slack_action(self, headers, body):
        ts, sig = headers.get("X-Slack-Request-Timestamp", ""), headers.get("X-Slack-Signature", "")
        if not ts.isdigit() or abs(time.time() - int(ts)) > SLACK_SKEW:
            return 401, "a stale or missing timestamp"
        want = "v0=" + hmac.new(self.c["slack_signing_secret"].encode(), b"v0:" + ts.encode() + b":" + body,
                                hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, sig):
            return 401, "a bad signature"
        try:
            d = json.loads(urllib.parse.parse_qs(body.decode(), strict_parsing=True)["payload"][0])
            a = d["actions"][0]
            act, val, ru, who = a["action_id"], a["value"], d["response_url"], d["user"]["id"]
        except (ValueError, KeyError, IndexError, TypeError, UnicodeDecodeError):
            return 400, "not a block action"
        if d.get("type") != "block_actions" or act not in ("varek_approve", "varek_deny"):
            return 400, "not a VAREK button"
        run, _, pid = str(val).partition(":")
        verb = "approve" if act == "varek_approve" else "deny"
        with self.lock:
            self._gc()
            p = self.props.get((run, pid))
            if p is None or p["answered"]:
                msg = "This proposal is not open (it ended, was answered, or the relay restarted)."
                st = None
            elif len(self.states) >= MAX_STATES:
                msg, st = "Too many sign-ins in progress; try again shortly.", None
            else:
                st = secrets.token_urlsafe(32)
                self.states[st] = {"run": run, "id": pid, "verb": verb, "chat_user": str(who)[:64],
                                   "exp": min(p["exp"], time.time() + STATE_TTL), "used": False,
                                   "cookie": None, "verifier": None}
                msg = None
        if st:
            msg = "To %s proposal %s, sign in: %s/login/%s (this link is yours alone, and works once)" % (
                verb, pid, self.c["public_url"], st)
        try:
            self.respond(ru, {"response_type": "ephemeral", "replace_original": False, "text": msg})
        except (OSError, ValueError, urllib.error.URLError) as e:
            log("proposal %s: the sign-in link could not be sent: %s" % (pid, e))
        log("proposal %s of run %s: %s pressed by %s" % (pid, run, verb, who))
        return 200, ""

    # --- 3. the sign-in --------------------------------------------------
    def login(self, st):
        with self.lock:
            self._gc()
            s = self.states.get(st)
            if s is None or s["used"]:
                return 404, None, None, page("Not found", "This sign-in link has expired or was used.")
            p = self.props.get((s["run"], s["id"]))
            if p is None:
                return 404, None, None, page("Not found", "This proposal is no longer open.")
            s["cookie"] = secrets.token_urlsafe(32)
            s["verifier"] = secrets.token_urlsafe(48)
            cookie, ver = s["cookie"], s["verifier"]
        q = {"response_type": "code", "client_id": self.c["oidc_client_id"],
             "redirect_uri": self.c["public_url"] + "/callback", "scope": self.c["oidc_scope"], "state": st,
             "nonce": d1_nonce(p["run"], p["id"], p["text"]),
             "code_challenge": b64url(hashlib.sha256(ver.encode()).digest()), "code_challenge_method": "S256",
             "prompt": "login"}
        go = self.oidc["authorization_endpoint"] + ("&" if "?" in self.oidc["authorization_endpoint"] else "?") + \
            urllib.parse.urlencode(q)
        body = ("<p>You are about to <b>%s</b> proposal <code>%s</code> of VAREK run <code>%s</code>, policy line %s."
                " The grant, exactly as it would be %s:</p><pre>%s</pre><p><a href=\"%s\">Sign in to %s it</a></p>"
                "<p>Signing in binds your answer to this grant alone.</p>") % (
            html.escape(s["verb"]), html.escape(p["id"]), html.escape(p["run"]), html.escape(str(p["line"])),
            "approved" if s["verb"] == "approve" else "denied", html.escape(p["text"]), html.escape(go),
            html.escape(s["verb"]))
        secure = "; Secure" if self.c["public_url"].startswith("https:") else ""
        return 200, "varek_relay=%s; Path=/callback; HttpOnly; SameSite=Lax; Max-Age=%d%s" % (
            cookie, STATE_TTL, secure), None, page("VAREK approval", body)

    # --- 4. the IdP's answer ---------------------------------------------
    def callback(self, query, cookies):
        q = urllib.parse.parse_qs(query)
        st = (q.get("state") or [""])[0]
        with self.lock:
            s = self.states.get(st)
            if s is None or s["used"] or s["exp"] < time.time() or not s["cookie"]:
                return 400, page("Refused", "This sign-in has expired, was used, or was never started here.")
            if not hmac.compare_digest(cookies.get("varek_relay", ""), s["cookie"]):
                return 400, page("Refused", "This sign-in was started in another browser.")
            s["used"] = True                         # once, whatever follows
            p = self.props.get((s["run"], s["id"]))
        if "error" in q:
            return 400, page("Not signed in", "The identity provider answered: %s"
                             % html.escape((q.get("error") or [""])[0][:200]))
        code = (q.get("code") or [""])[0]
        if not code or p is None:
            return 400, page("Refused", "No code, or the proposal is no longer open.")
        try:
            tok = self.exchange(code, s["verifier"])
        except (OSError, ValueError, KeyError, urllib.error.URLError) as e:
            log("proposal %s: the code exchange failed: %s" % (s["id"], e))
            return 502, page("Refused", "The identity provider did not give an ID token.")
        ans = self.answer(s, tok)
        cl = jwt_claims(tok)
        who = str(cl.get("email") or cl.get("preferred_username") or cl.get("sub") or "?")[:200]
        tok = None
        done = ans == "denied" or ans.startswith("approved ")
        with self.lock:
            if done:
                p["answered"] = ans
        out = "%s %s proposal %s: %s" % (who, "approved" if s["verb"] == "approve" else "denied", s["id"], ans) \
            if done else "%s could not %s proposal %s: %s" % (who, s["verb"], s["id"], ans)
        log("proposal %s of run %s: %s" % (s["id"], s["run"], out))
        if p.get("ts"):
            try:
                self.slack("chat.postMessage", {"channel": self.c["slack_channel"], "thread_ts": p["ts"],
                                                "text": out, "mrkdwn": False})
            except (OSError, ValueError, urllib.error.URLError) as e:
                log("proposal %s: the outcome could not be posted: %s" % (s["id"], e))
        return (200 if done else 403), page("VAREK: " + ("done" if done else "refused"), "<p>%s</p>" % html.escape(out))

    def exchange(self, code, verifier):
        form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code,
                                       "redirect_uri": self.c["public_url"] + "/callback",
                                       "code_verifier": verifier}).encode()
        basic = base64.b64encode(("%s:%s" % (urllib.parse.quote(self.c["oidc_client_id"], safe=""),
                                             urllib.parse.quote(self.c["oidc_client_secret"], safe=""))).encode())
        req = urllib.request.Request(self.oidc["token_endpoint"], data=form,
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "Authorization": "Basic " + basic.decode(), "Accept": "application/json"})
        with self._open(req) as r:
            d = json.loads(r.read(MAX_BODY))
        tok = d["id_token"]
        if not isinstance(tok, str) or tok.count(".") != 2 or len(tok) > 16384:
            raise ValueError("not an ID token")
        return tok

    def answer(self, s, tok):
        path = os.path.join(self.c["socket_dir"], s["run"] + ".sock")
        req = "%s %s idp-token -\n%s\nreason via the approval relay (Slack user %s)\n" % (
            s["verb"], s["id"], tok, s["chat_user"])
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                c.settimeout(20)
                c.connect(path)
                c.sendall(req.encode())
                c.shutdown(socket.SHUT_WR)
                out = b""
                while len(out) < 4096:
                    b = c.recv(4096)
                    if not b:
                        break
                    out += b
        except OSError as e:
            return "refused: the run's approvers' socket: %s" % e.strerror
        return out.decode("utf-8", "replace").strip()[:600] or "refused: no answer"

    def _gc(self):
        now = time.time()
        for k in [k for k, s in self.states.items() if s["exp"] < now]:
            del self.states[k]
        for k in [k for k, p in self.props.items() if p["exp"] < now]:
            del self.props[k]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


def page(title, body):
    return ("<!doctype html><html><head><meta charset=\"utf-8\"><title>%s</title>"
            "<meta name=\"viewport\" content=\"width=device-width\"></head><body><h1>%s</h1>%s</body></html>"
            % (html.escape(title), html.escape(title), body)).encode()


def make_handler(relay):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "varek-relay"
        sys_version = ""
        timeout = 30                      # a client that sends too slowly is dropped

        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=()):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return None
            return self.rfile.read(n)

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            body = self._body()
            if body is None:
                return self._send(413, "too long")
            if path.startswith("/notify/"):
                if not hmac.compare_digest(path[8:], relay.c["notify_token"]):
                    return self._send(404, "not found")
                code, msg = relay.notify(body)
                return self._send(code, msg)
            if path == "/slack/actions":
                code, msg = relay.slack_action(self.headers, body)
                return self._send(code, msg)
            return self._send(404, "not found")

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/health":
                return self._send(200, "ok")
            m = re.fullmatch(r"/login/([A-Za-z0-9_-]{20,64})", u.path)
            if m:
                code, cookie, _, body = relay.login(m[1])
                return self._send(code, body, "text/html; charset=utf-8",
                                  (("Set-Cookie", cookie),) if cookie else ())
            if u.path == "/callback":
                ck = {}
                for part in self.headers.get("Cookie", "").split(";"):
                    k, _, v = part.strip().partition("=")
                    ck.setdefault(k, v)
                code, body = relay.callback(u.query, ck)
                return self._send(code, body, "text/html; charset=utf-8",
                                  (("Set-Cookie", "varek_relay=; Path=/callback; Max-Age=0"),))
            return self._send(404, "not found")
    return H


def main(argv=None):
    ap = argparse.ArgumentParser(description="VAREK's approval relay (v1.47): chat buttons, IdP sign-in")
    ap.add_argument("--config", required=True)
    ap.add_argument("--check", action="store_true", help="read the configuration and the IdP's discovery, then exit")
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config)
        relay = Relay(cfg)
        relay.discover()
    except (ConfigError, OSError, ValueError, urllib.error.URLError) as e:
        log("refusing to start: %s" % e)
        return 2
    if a.check:
        log("configuration and the IdP's discovery read: issuer %s, client %s"
            % (cfg["oidc_issuer"], cfg["oidc_client_id"]))
        return 0
    if os.geteuid() == 0:
        log("refusing to run as root: run it as its own user (its secret files readable by its group)")
        return 2

    class Srv(http.server.ThreadingHTTPServer):
        daemon_threads = True
        address_family = socket.AF_INET6 if ":" in cfg["listen_addr"][0] else socket.AF_INET

    srv = Srv(cfg["listen_addr"], make_handler(relay))
    if "tls_cert" in cfg:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log("listening on %s:%d (%s), cards to Slack channel %s, sign-in at %s"
        % (cfg["listen_addr"][0], srv.server_address[1], "https" if "tls_cert" in cfg else "http",
           cfg["slack_channel"], cfg["oidc_issuer"]))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
