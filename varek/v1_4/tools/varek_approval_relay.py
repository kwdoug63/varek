#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""varek_approval_relay.py — v1.47 step 3 (docs/security/v1.47-approver-identity.md,
D4 and D5): approvals from chat, signed by the company's identity provider.

A small service outside the Warden. It never decides and is never trusted for
identity: the approver is whoever signs in at the IdP, whose ID token the
Warden verifies (step 2). It:

  1. takes a proposal from a run's `notify=` post (POST /notify/TOKEN, the
     path's token a secret of the relay's: the post is warden-notify's), and
     posts a card to each configured chat with Approve and Deny buttons, its
     text plain, so nothing the agent named can format, link or mention
     (Slack: chat.postMessage, plain_text blocks; Teams: the Bot Connector,
     an Adaptive Card whose text is RichTextBlock TextRuns);
  2. takes a button press, and answers the one who pressed it with a link to
     sign in, which only they see:
       Slack (step 3a): POST /slack/actions, verified by Slack's request
       signature (v0: HMAC-SHA256 with the app's signing secret over
       "v0:TIMESTAMP:BODY", the timestamp within 300 s); the link through
       the press's response_url, ephemeral;
       Teams (step 3b): POST /api/messages, an Adaptive Card's Action.Submit,
       verified by the Bot Framework's JWT (RS256 by a key of its OpenID
       metadata that endorses the msteams channel; issuer, audience the bot's
       app ID, time, the serviceUrl claim the activity's; the tenant and
       service URL the relay's own); the link in a one-to-one chat with the
       presser, never in the channel;
  3. on that link (GET /login/STATE) shows the proposal, the grant's exact
     text, and a link to the IdP: an OpenID Connect authorization code flow
     with PKCE (S256), its nonce D1's digest of the run, the proposal and the
     grant's text, a cookie binding the browser that started it;
  4. on the IdP's answer (GET /callback) checks the state (once, in time) and
     the cookie, exchanges the code (with the PKCE verifier and the client's
     secret) for the ID token, writes `approve ID idp-token -` (or deny) and
     the token to the run's approvers' socket, and shows and posts to the
     card's thread what the Warden answered;
  5. (step 4, D7) with an approval's outcome, a Revoke button: pressed, it
     takes the same sign-in, its nonce sha256("varek-revoke" NUL run NUL
     grant id), and writes `revoke-grant GRANT idp-token -`; the Warden takes
     it from an approver of the grant's own rule.
  6. (step 5c, D6) on Kubernetes, a node agent's runs: their proposals come
     from the node's bridge (varek_relay_bridge.py, beside the node agent,
     where notify= posts), signed with a key the relay and the bridges share,
     and naming the node and the bridge's address; each answer goes back to
     that bridge, signed, which writes it to the node agent's endpoint with
     `run RUN` first. A relay on the node itself writes there directly
     (node_approvals).

What it holds: the Slack app's signing secret and bot token, the Teams bot's
app password, the OIDC client's secret, the notify path's token and the
bridges' key, each read from a file not open
to others (root's, the relay's group may read), never from the command line
or the environment. It writes no token anywhere but the socket (or the node's
bridge, which writes it to the node agent's).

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
  node_approvals PATH              (v1.47 step 5c, D6) instead, a node agent's approvals'
                                   endpoint (/run/varek-approve/node.sock): each request
                                   is written there, `run RUN` on the line before it
  bridge_key_file FILE             (step 5c) a cluster's nodes' bridges (varek_relay_bridge.py),
                                   this key shared with them: a proposal a bridge forwards
                                   (POST /bridge/notify/TOKEN, signed) is answered through
                                   that bridge, which writes it to its node's endpoint
  ca_file FILE                     a CA bundle for the IdP and Slack (default: the system's)
  Slack, all three or none:
  slack_signing_secret_file FILE
  slack_bot_token_file FILE
  slack_channel ID                 where cards are posted
  slack_api URL                    default https://slack.com/api
  slack_response_host HOST         response_url's host; default hooks.slack.com
  Teams, the first five or none (Teams needs Python's cryptography package):
  teams_app_id ID                  the bot's Microsoft app ID (the JWT's audience)
  teams_app_password_file FILE     its client secret
  teams_tenant_id ID               the bot's tenant (single-tenant): presses from others are refused
  teams_service_url URL            the Bot Connector's, e.g. https://smba.trafficmanager.net/amer/
  teams_conversation_id ID         the channel's conversation, where cards are posted
  teams_login_url URL              default https://login.microsoftonline.com
  teams_openid_url URL             default https://login.botframework.com/v1/.well-known/openidconfiguration
  teams_issuer ISS                 default https://api.botframework.com
At least one of Slack and Teams.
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
import ipaddress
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
BRIDGE_SKEW = 300                     # a bridge's message's timestamp, within (s)
NODE_RE = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")   # a Kubernetes node's name


def log(msg):
    sys.stderr.write("[varek-relay] %s\n" % msg)
    sys.stderr.flush()


def unix_ask(s, request, cap=None):
    """Send a request on s, a connected approvers' socket, and read the answer
    (to its end, or cap bytes). The Warden answers a peer who may approve
    nothing at once and closes, before the request is sent: the send or a read
    then fails, but the answer waits to be read (v1.58). With no answer the
    failure is raised, and a timeout always is."""
    err, out = None, b""
    try:
        s.sendall(request)
        s.shutdown(socket.SHUT_WR)
    except ConnectionError as e:
        err = e
    try:
        while cap is None or len(out) < cap:
            b = s.recv(65536 if cap is None else cap)
            if not b:
                break
            out += b
    except ConnectionError as e:
        err = err or e
    if err and not out:
        raise err
    return out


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
    keys = {"listen", "public_url", "tls_cert", "tls_key", "notify_token_file", "socket_dir", "node_approvals",
            "bridge_key_file", "ca_file",
            "slack_signing_secret_file", "slack_bot_token_file", "slack_channel", "slack_api",
            "slack_response_host", "oidc_issuer", "oidc_client_id", "oidc_client_secret_file", "oidc_scope",
            "teams_app_id", "teams_app_password_file", "teams_tenant_id", "teams_service_url",
            "teams_conversation_id", "teams_login_url", "teams_openid_url", "teams_issuer"}
    c = {"listen": "127.0.0.1:8471", "socket_dir": "/run/varek-approve", "slack_api": "https://slack.com/api",
         "slack_response_host": "hooks.slack.com", "oidc_scope": "openid email profile",
         "teams_login_url": "https://login.microsoftonline.com",
         "teams_openid_url": "https://login.botframework.com/v1/.well-known/openidconfiguration",
         "teams_issuer": "https://api.botframework.com"}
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
    need = ["public_url", "notify_token_file", "oidc_issuer", "oidc_client_id", "oidc_client_secret_file"]
    miss = [k for k in need if k not in c]
    if miss:
        raise ConfigError("%s: missing %s" % (path, ", ".join(miss)))
    sk = ["slack_signing_secret_file", "slack_bot_token_file", "slack_channel"]
    tk = ["teams_app_id", "teams_app_password_file", "teams_tenant_id", "teams_service_url", "teams_conversation_id"]
    for name, ks in (("Slack", sk), ("Teams", tk)):
        have = [k for k in ks if k in c]
        if have and len(have) != len(ks):
            raise ConfigError("%s: %s needs %s too" % (path, name, ", ".join(k for k in ks if k not in c)))
    c["slack_on"], c["teams_on"] = sk[0] in c, tk[0] in c
    if not c["slack_on"] and not c["teams_on"]:
        raise ConfigError("%s: no chat: configure Slack, Teams or both" % path)
    host, _, port = c["listen"].rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ConfigError("listen: HOST:PORT, not %r" % c["listen"])
    c["listen_addr"] = (host.strip("[]"), int(port))
    u = urllib.parse.urlsplit(c["public_url"])
    loop = u.hostname in ("127.0.0.1", "::1", "localhost")
    if u.scheme not in ("https", "http") or (u.scheme == "http" and not loop) or u.query or u.fragment:
        raise ConfigError("public_url: an https:// URL (http:// only on a loopback address), not %r" % c["public_url"])
    c["public_url"] = c["public_url"].rstrip("/")
    if "socket_dir" in seen and "node_approvals" in c:
        raise ConfigError("socket_dir or node_approvals, not both: a host's runs' sockets, or a node agent's endpoint")
    if "node_approvals" in c and not os.path.isabs(c["node_approvals"]):
        raise ConfigError("node_approvals: an absolute path, not %r" % c["node_approvals"])
    if ("tls_cert" in c) != ("tls_key" in c):
        raise ConfigError("tls_cert and tls_key come together")
    iu = urllib.parse.urlsplit(c["oidc_issuer"])
    if iu.scheme != "https" or iu.query or iu.fragment or "#" in c["oidc_issuer"]:
        raise ConfigError("oidc_issuer: an https:// URL, not %r" % c["oidc_issuer"])
    c["notify_token"] = read_secret(c["notify_token_file"], "notify_token_file")
    if len(c["notify_token"]) < 16 or not re.fullmatch(r"[A-Za-z0-9_-]+", c["notify_token"]):
        raise ConfigError("notify_token_file: at least 16 characters of [A-Za-z0-9_-]")
    if c["slack_on"]:
        if not re.fullmatch(r"[A-Z0-9]{1,32}", c["slack_channel"]):
            raise ConfigError("slack_channel: a channel's ID (C0123...), not %r" % c["slack_channel"])
        c["slack_signing_secret"] = read_secret(c["slack_signing_secret_file"], "slack_signing_secret_file")
        c["slack_bot_token"] = read_secret(c["slack_bot_token_file"], "slack_bot_token_file")
    if c["teams_on"]:
        for k in ("teams_service_url", "teams_login_url", "teams_openid_url"):
            if urllib.parse.urlsplit(c[k]).scheme != "https":
                raise ConfigError("%s: an https:// URL, not %r" % (k, c[k]))
        c["teams_service_url"] = c["teams_service_url"].rstrip("/") + "/"
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", c["teams_tenant_id"]) or \
                not re.fullmatch(r"[0-9a-fA-F-]{36}", c["teams_app_id"]):
            raise ConfigError("teams_app_id and teams_tenant_id: GUIDs")
        try:
            import cryptography  # noqa: F401
        except ImportError:
            raise ConfigError("Teams needs Python's cryptography package (python3-cryptography)")
        c["teams_app_password"] = read_secret(c["teams_app_password_file"], "teams_app_password_file")
    c["oidc_client_secret"] = read_secret(c["oidc_client_secret_file"], "oidc_client_secret_file")
    if "bridge_key_file" in c:
        c["bridge_key"] = read_bridge_key(c["bridge_key_file"])
    return c


# --- step 5c (D6): the nodes' bridges ---------------------------------------
# A bridge (varek_relay_bridge.py) runs beside each node agent. It forwards the
# node's notify= posts to the relay, and writes the relay's answers for that
# node's runs to the node agent's endpoint. Each message between them is
# signed with the key they share: HMAC-SHA256 over
#   "varek-bridge 1" NUL KIND NUL TIMESTAMP NUL NODE NUL ADDRESS NUL BODY
# KIND "notify" (bridge to relay) or "answer" (relay to bridge), the timestamp
# within 300 s, the node the bridge's, the address where the bridge takes
# answers (IP:PORT). The relay answers a proposal only through the bridge that
# brought it; a bridge takes only an answer signed for its own node and
# address, once. Neither decides: each answer still needs an IdP's token,
# which the Warden verifies.

def read_bridge_key(path):
    k = read_secret(path, "bridge_key_file")
    if len(k) < 32:
        raise ConfigError("bridge_key_file: at least 32 characters")
    return k


def bridge_sig(key, kind, ts, node, addr, body):
    m = b"\0".join([b"varek-bridge 1", kind.encode(), ts.encode(), node.encode(), addr.encode(), body])
    return hmac.new(key.encode(), m, hashlib.sha256).hexdigest()


def bridge_addr(s):
    """a bridge's address, IP:PORT or [IPv6]:PORT: (host, port), or None"""
    host, _, port = s.rpartition(":")
    v6 = host.startswith("[") and host.endswith("]")
    try:
        ip = ipaddress.ip_address(host[1:-1] if v6 else host)
    except ValueError:
        return None
    if (ip.version == 6) != v6 or not port.isdigit() or not 0 < int(port) < 65536 or port != str(int(port)):
        return None
    return str(ip), int(port)


def bridge_headers(key, kind, node, addr, body):
    ts = str(int(time.time()))
    return {"X-Varek-Node": node, "X-Varek-Bridge": addr, "X-Varek-Timestamp": ts,
            "X-Varek-Signature": bridge_sig(key, kind, ts, node, addr, body)}


def bridge_verify(key, kind, headers, body):
    """a bridge's message's node and address, if signed with the key and in
    time; else ValueError, saying why"""
    node, addr = headers.get("X-Varek-Node", ""), headers.get("X-Varek-Bridge", "")
    ts, sig = headers.get("X-Varek-Timestamp", ""), headers.get("X-Varek-Signature", "")
    if not NODE_RE.fullmatch(node) or not bridge_addr(addr) or not ts.isdigit() or \
            not re.fullmatch(r"[0-9a-f]{64}", sig):
        raise ValueError("not a bridge's message")
    if abs(time.time() - int(ts)) > BRIDGE_SKEW:
        raise ValueError("its timestamp is not within %d s" % BRIDGE_SKEW)
    if not hmac.compare_digest(sig, bridge_sig(key, kind, ts, node, addr, body)):
        raise ValueError("not signed with the bridges' key")
    return node, addr


def d1_nonce(run, prop, text):
    """D1: sha256("varek-approval" NUL run NUL proposal NUL text), the text
    ending in a newline (one added if it has none), as the Warden computes it"""
    if not text.endswith("\n"):
        text += "\n"
    return hashlib.sha256(b"varek-approval\0" + run.encode() + b"\0" + prop.encode() + b"\0" +
                          text.encode("utf-8", errors="surrogateescape")).hexdigest()


def d7_nonce(run, grant):
    """D7: a revocation's, sha256("varek-revoke" NUL run NUL grant id)"""
    return hashlib.sha256(b"varek-revoke\0" + run.encode() + b"\0" + grant.encode()).hexdigest()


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
        self.bf_tok = (None, 0)           # Teams: the bot's Bot Connector token, and when it ends
        self.bf_keys = (None, 0)          # ... the Bot Framework's signing keys, and when fetched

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
        if self.c["teams_on"]:
            self.bf_fetch_keys()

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
    def notify(self, body, bridge=None):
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
             "exp": time.time() + STATE_TTL, "bridge": bridge}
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
        posted = []
        if self.c["slack_on"]:
            try:
                r = self.slack("chat.postMessage", self.card(p))
                p["ts"] = r.get("ts")
                posted.append("Slack")
            except (OSError, ValueError, urllib.error.URLError) as e:
                log("proposal %s of run %s: the Slack card could not be posted: %s" % (pid, run, e))
        if self.c["teams_on"]:
            try:
                r = self.teams_post(self.c["teams_conversation_id"], None,
                                    {"type": "message", "attachments": [
                                        {"contentType": "application/vnd.microsoft.card.adaptive",
                                         "content": self.teams_card(p)}]})
                p["teams_id"] = r.get("id")
                posted.append("Teams")
            except (OSError, ValueError, KeyError, urllib.error.URLError) as e:
                log("proposal %s of run %s: the Teams card could not be posted: %s" % (pid, run, e))
        if not posted:
            return 502, "the card could not be posted"
        log("proposal %s of run %s: card posted to %s%s" % (pid, run, " and ".join(posted),
                                                            " (through node %s's bridge)" % bridge[0] if bridge else ""))
        return 200, "posted"

    @staticmethod
    def _shown(p):
        head = "VAREK run %s asks for approval: proposal %s, policy line %s" % (p["run"], p["id"], p["line"])
        ctx = []
        if p.get("labels"):
            ctx.append("releasing data labelled %s" % p["labels"])
        if p.get("user"):
            ctx.append("for %s" % p["user"])
        if p.get("subagent"):
            ctx.append("sub-agent %s" % p["subagent"])
        ctx.append("answer by %s" % p.get("expires"))
        return head, ctx

    def teams_card(self, p):
        """an Adaptive Card whose text is TextRuns, which no client renders as
        Markdown (a TextBlock's would be)"""
        head, ctx = self._shown(p)

        def run_(t, **kw):
            return {"type": "RichTextBlock", "inlines": [dict({"type": "TextRun", "text": t[:4000]}, **kw)]}
        data = {"run": p["run"], "id": p["id"]}
        return {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4",
                "body": [run_(head, weight="Bolder"), run_(p["text"], fontType="Monospace"),
                         run_("; ".join(ctx), isSubtle=True)],
                "actions": [{"type": "Action.Submit", "title": "Approve", "style": "positive",
                             "data": dict(data, varek="approve")},
                            {"type": "Action.Submit", "title": "Deny", "style": "destructive",
                             "data": dict(data, varek="deny")}]}

    def card(self, p):
        def pt(s):
            return {"type": "plain_text", "text": s[:3000], "emoji": False}
        head, ctx = self._shown(p)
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
        if d.get("type") != "block_actions" or act not in ("varek_approve", "varek_deny", "varek_revoke"):
            return 400, "not a VAREK button"
        run, _, pid = str(val).partition(":")
        verb = act[6:]
        msg = self.new_state(run, pid, verb, "Slack user %s" % str(who)[:64])
        try:
            self.respond(ru, {"response_type": "ephemeral", "replace_original": False, "text": msg})
        except (OSError, ValueError, urllib.error.URLError) as e:
            log("proposal %s: the sign-in link could not be sent: %s" % (pid, e))
        log("proposal %s of run %s: %s pressed by %s" % (pid, run, verb, who))
        return 200, ""

    def new_state(self, run, pid, verb, chat):
        """a sign-in for a press: the message with its link, for the presser alone"""
        with self.lock:
            self._gc()
            p = self.props.get((run, pid))
            if verb == "revoke":
                if p is None or not p.get("grant") or p.get("revoked"):
                    return "This grant is not live here (it was revoked, or the relay restarted)."
            elif p is None or p["answered"]:
                return "This proposal is not open (it ended, was answered, or the relay restarted)."
            if len(self.states) >= MAX_STATES:
                return "Too many sign-ins in progress; try again shortly."
            st = secrets.token_urlsafe(32)
            self.states[st] = {"run": run, "id": pid, "verb": verb, "chat": chat,
                               "exp": min(p["exp"], time.time() + STATE_TTL), "used": False,
                               "cookie": None, "verifier": None}
        what = "grant %s" % p["grant"][:16] if verb == "revoke" else "proposal %s" % pid
        return "To %s %s, sign in: %s/login/%s (this link is yours alone, and works once)" % (
            verb, what, self.c["public_url"], st)

    # --- 2b. Teams --------------------------------------------------------
    def bf_fetch_keys(self):
        with self._open(urllib.request.Request(self.c["teams_openid_url"])) as r:
            meta = json.loads(r.read(MAX_BODY))
        ju = meta.get("jwks_uri")
        if not isinstance(ju, str) or urllib.parse.urlsplit(ju).scheme != "https":
            raise ConfigError("the Bot Framework's OpenID metadata has no https jwks_uri")
        with self._open(urllib.request.Request(ju)) as r:
            keys = json.loads(r.read(MAX_BODY * 4)).get("keys")
        if not isinstance(keys, list):
            raise ConfigError("the Bot Framework's key set has no keys")
        with self.lock:
            self.bf_keys = (keys, time.time())

    def bf_verify(self, auth, act):
        """the Bot Framework's JWT on an activity: None, or why not"""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        if not auth.startswith("Bearer "):
            return "no bearer token"
        parts = auth[7:].strip().split(".")
        if len(parts) != 3:
            return "not a JWT"
        try:
            hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
            cl = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
            sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        except ValueError:
            return "a malformed JWT"
        if not isinstance(hdr, dict) or not isinstance(cl, dict) or hdr.get("alg") != "RS256":
            return "not RS256"
        kid = hdr.get("kid")

        def find():
            ks = self.bf_keys[0] or []
            return next((k for k in ks if isinstance(k, dict) and k.get("kid") == kid and k.get("kty") == "RSA"), None)
        key = find()
        if key is None and time.time() - self.bf_keys[1] > 60:       # a new key: fetched again, once a minute
            try:
                self.bf_fetch_keys()
            except (OSError, ValueError, ConfigError, urllib.error.URLError) as e:
                log("the Bot Framework's keys could not be fetched: %s" % e)
            key = find()
        if key is None:
            return "signed by an unknown key"
        try:
            n = int.from_bytes(base64.urlsafe_b64decode(key["n"] + "=" * (-len(key["n"]) % 4)), "big")
            e = int.from_bytes(base64.urlsafe_b64decode(key["e"] + "=" * (-len(key["e"]) % 4)), "big")
            rsa.RSAPublicNumbers(e, n).public_key().verify(sig, (parts[0] + "." + parts[1]).encode(),
                                                           padding.PKCS1v15(), hashes.SHA256())
        except (KeyError, TypeError, ValueError, InvalidSignature):
            return "a signature that does not verify"
        if act.get("channelId") not in (key.get("endorsements") or []):
            return "a key that does not endorse channel %r" % act.get("channelId")
        now = time.time()
        if cl.get("iss") != self.c["teams_issuer"]:
            return "issuer %r" % cl.get("iss")
        aud = cl.get("aud")
        if aud != self.c["teams_app_id"] and not (isinstance(aud, list) and self.c["teams_app_id"] in aud):
            return "another audience"
        if type(cl.get("exp")) not in (int, float) or cl["exp"] < now - 300 or \
                (type(cl.get("nbf")) in (int, float) and cl["nbf"] > now + 300):
            return "expired, or not yet valid"
        if cl.get("serviceUrl") != act.get("serviceUrl"):
            return "a serviceUrl claim not the activity's"
        return None

    def teams_token(self):
        with self.lock:
            tok, end = self.bf_tok
        if tok and end > time.time() + 300:
            return tok
        form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.c["teams_app_id"],
                                       "client_secret": self.c["teams_app_password"],
                                       "scope": "https://api.botframework.com/.default"}).encode()
        req = urllib.request.Request("%s/%s/oauth2/v2.0/token" % (self.c["teams_login_url"].rstrip("/"),
                                                                   self.c["teams_tenant_id"]), data=form,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with self._open(req) as r:
            d = json.loads(r.read(MAX_BODY))
        tok = d["access_token"]
        with self.lock:
            self.bf_tok = (tok, time.time() + int(d.get("expires_in", 3600)))
        return tok

    def teams_post(self, conv, reply_to, activity):
        """an activity to a conversation (or in reply to one of its
        activities), through the relay's own service URL alone"""
        url = self.c["teams_service_url"] + "v3/conversations"
        if conv is not None:
            url += "/" + urllib.parse.quote(conv, safe=":@;=._-") + "/activities"
            if reply_to:
                url += "/" + urllib.parse.quote(reply_to, safe=":@;=._-|")
        req = urllib.request.Request(url, data=json.dumps(activity).encode(),
                                     headers={"Content-Type": "application/json; charset=utf-8",
                                              "Authorization": "Bearer " + self.teams_token()})
        with self._open(req) as r:
            return json.loads(r.read(MAX_BODY) or b"{}")

    def teams_action(self, headers, body):
        try:
            act = json.loads(body)
        except ValueError:
            return 400, "not JSON"
        if not isinstance(act, dict):
            return 400, "not an activity"
        why = self.bf_verify(headers.get("Authorization", ""), act)
        if why:
            log("a Teams activity refused: %s" % why)
            return 401, "unauthorized"
        try:
            v, frm = act["value"], act["from"]
            tenant = act["channelData"]["tenant"]["id"]
            verb, run, pid, fid = v["varek"], v["run"], v["id"], frm["id"]
        except (KeyError, TypeError):
            return 200, ""                       # not a VAREK button: nothing to do
        if act.get("type") != "message" or act.get("channelId") != "msteams" or \
                verb not in ("approve", "deny", "revoke"):
            return 200, ""
        if act.get("serviceUrl", "").rstrip("/") + "/" != self.c["teams_service_url"]:
            log("a Teams press from service URL %r, not the relay's" % act.get("serviceUrl"))
            return 403, "another service URL"
        if tenant != self.c["teams_tenant_id"]:
            log("a Teams press from tenant %r, not the relay's" % tenant)
            return 403, "another tenant"
        who = str(frm.get("aadObjectId") or fid)[:64]
        msg = self.new_state(str(run), str(pid), verb, "Teams user %s" % who)
        try:                                     # the link in a one-to-one chat with the presser alone
            conv = self.teams_post(None, None, {"bot": {"id": "28:" + self.c["teams_app_id"]},
                                                "members": [{"id": fid}], "isGroup": False,
                                                "tenantId": self.c["teams_tenant_id"],
                                                "channelData": {"tenant": {"id": self.c["teams_tenant_id"]}}})["id"]
            self.teams_post(conv, None, {"type": "message", "textFormat": "plain", "text": msg})
        except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as e:
            log("proposal %s: the sign-in link could not be sent to %s in a one-to-one chat: %s" % (pid, who, e))
        log("proposal %s of run %s: %s pressed in Teams by %s" % (pid, run, verb, who))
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
             "nonce": d7_nonce(p["run"], p["grant"]) if s["verb"] == "revoke" else d1_nonce(p["run"], p["id"], p["text"]),
             "code_challenge": b64url(hashlib.sha256(ver.encode()).digest()), "code_challenge_method": "S256",
             "prompt": "login"}
        go = self.oidc["authorization_endpoint"] + ("&" if "?" in self.oidc["authorization_endpoint"] else "?") + \
            urllib.parse.urlencode(q)
        if s["verb"] == "revoke":
            body = ("<p>You are about to <b>revoke</b> grant <code>%s</code> of VAREK run <code>%s</code> (proposal "
                    "<code>%s</code>, policy line %s): it will allow nothing more. The grant as approved:</p>"
                    "<pre>%s</pre><p><a href=\"%s\">Sign in to revoke it</a></p>"
                    "<p>Signing in binds your answer to this grant alone.</p>") % (
                html.escape(p["grant"]), html.escape(p["run"]), html.escape(p["id"]), html.escape(str(p["line"])),
                html.escape(p["text"]), html.escape(go))
        else:
            body = ("<p>You are about to <b>%s</b> proposal <code>%s</code> of VAREK run <code>%s</code>, policy line "
                    "%s. The grant, exactly as it would be %s:</p><pre>%s</pre><p><a href=\"%s\">Sign in to %s it</a>"
                    "</p><p>Signing in binds your answer to this grant alone.</p>") % (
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
        revoke = s["verb"] == "revoke"
        done = ans == "revoked" if revoke else (ans == "denied" or ans.startswith("approved "))
        approved = done and ans.startswith("approved ")
        with self.lock:
            if done and revoke:
                p["revoked"] = True
            elif done:
                p["answered"] = ans
                if approved:
                    p["grant"] = ans.split()[1]
        what = "grant %s (proposal %s)" % (p.get("grant", "?")[:16], s["id"]) if revoke else "proposal %s" % s["id"]
        past = {"approve": "approved", "deny": "denied", "revoke": "revoked"}[s["verb"]]
        out = "%s %s %s: %s" % (who, past, what, ans) if done else "%s could not %s %s: %s" % (who, s["verb"], what, ans)
        log("proposal %s of run %s: %s" % (s["id"], s["run"], out))
        val = "%s:%s" % (s["run"], s["id"])
        if p.get("ts"):
            m = {"channel": self.c["slack_channel"], "thread_ts": p["ts"], "text": out, "mrkdwn": False}
            if approved:                         # D7: a Revoke button with the outcome
                m["blocks"] = [{"type": "section", "text": {"type": "plain_text", "text": out[:3000], "emoji": False}},
                               {"type": "actions", "elements": [
                                   {"type": "button", "style": "danger", "action_id": "varek_revoke", "value": val,
                                    "text": {"type": "plain_text", "text": "Revoke", "emoji": False}}]}]
            try:
                self.slack("chat.postMessage", m)
            except (OSError, ValueError, urllib.error.URLError) as e:
                log("proposal %s: the outcome could not be posted to Slack: %s" % (s["id"], e))
        if p.get("teams_id"):
            a = {"type": "message", "textFormat": "plain", "text": out, "replyToId": p["teams_id"]}
            if approved:
                a = {"type": "message", "replyToId": p["teams_id"], "attachments": [
                    {"contentType": "application/vnd.microsoft.card.adaptive", "content": {
                        "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "version": "1.4",
                        "body": [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": out[:4000]}]}],
                        "actions": [{"type": "Action.Submit", "title": "Revoke", "style": "destructive",
                                     "data": {"varek": "revoke", "run": s["run"], "id": s["id"]}}]}}]}
            try:
                self.teams_post(self.c["teams_conversation_id"], p["teams_id"], a)
            except (OSError, ValueError, KeyError, urllib.error.URLError) as e:
                log("proposal %s: the outcome could not be posted to Teams: %s" % (s["id"], e))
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
        # a host's run's approvers' socket; or (step 5c, D6) the node agent's
        # endpoint, which hands the request to the run's supervisor by its first line
        # (step 5c) or the bridge that brought the proposal, for its node's endpoint
        node = self.c.get("node_approvals")
        path = node or os.path.join(self.c["socket_dir"], s["run"] + ".sock")
        with self.lock:
            p = self.props.get((s["run"], s["id"])) or {}
            target = p.get("grant", "") if s["verb"] == "revoke" else s["id"]
            bridge = p.get("bridge")
        verb = "revoke-grant" if s["verb"] == "revoke" else s["verb"]
        req = "%s %s idp-token -\n%s\nreason via the approval relay (%s)\n" % (verb, target, tok, s["chat"])
        if node or bridge:
            req = "run %s\n" % s["run"] + req
        if bridge:
            return self.bridge_answer(bridge, req.encode())
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                c.settimeout(20)
                c.connect(path)
                out = unix_ask(c, req.encode(), 4096)
        except OSError as e:
            return "refused: the run's approvers' socket: %s" % e.strerror
        return out.decode("utf-8", "replace").strip()[:600] or "refused: no answer"

    def bridge_answer(self, bridge, body):
        """the request, to the node's bridge that brought its proposal, signed;
        its answer the node agent's"""
        node, addr = bridge
        host, port = bridge_addr(addr)
        url = "http://%s:%d/answer" % ("[%s]" % host if ":" in host else host, port)
        h = bridge_headers(self.c["bridge_key"], "answer", node, addr, body)
        h["Content-Type"] = "text/plain; charset=utf-8"
        # never through a proxy the environment names: the bridge is on the cluster's network
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with opener.open(urllib.request.Request(url, data=body, headers=h), timeout=25) as r:
                out = r.read(4096)
        except urllib.error.HTTPError as e:
            out = e.read(4096)
        except (OSError, urllib.error.URLError) as e:
            return "refused: node %s's bridge: %s" % (node, getattr(e, "reason", e))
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
            if path.startswith("/bridge/notify/") and "bridge_key" in relay.c:
                if not hmac.compare_digest(path[15:], relay.c["notify_token"]):
                    return self._send(404, "not found")
                try:
                    bridge = bridge_verify(relay.c["bridge_key"], "notify", self.headers, body)
                except ValueError as e:
                    log("a bridge's post refused: %s" % e)
                    return self._send(403, "refused: %s" % e)
                code, msg = relay.notify(body, bridge)
                return self._send(code, msg)
            if path == "/slack/actions" and relay.c["slack_on"]:
                code, msg = relay.slack_action(self.headers, body)
                return self._send(code, msg)
            if path == "/api/messages" and relay.c["teams_on"]:
                code, msg = relay.teams_action(self.headers, body)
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
    chats = ([("Slack channel %s" % cfg["slack_channel"])] if cfg["slack_on"] else []) + \
        (["Teams conversation %s" % cfg["teams_conversation_id"]] if cfg["teams_on"] else [])
    log("listening on %s:%d (%s), cards to %s, sign-in at %s"
        % (cfg["listen_addr"][0], srv.server_address[1], "https" if "tls_cert" in cfg else "http",
           " and ".join(chats), cfg["oidc_issuer"]))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
