#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""varek_hooks.py — v1.55 step 2: the front for Claude Enterprise's inference
hooks (docs/security/v1.55-claude-enterprise.md, D1, D5, D7, D8).

`varek hooks serve` listens on loopback, behind a reverse proxy that holds the
public certificate. For each POST it:

  1. reads the body (up to 64 MiB; Content-Length, or chunked);
  2. checks its Standard Webhooks signature over the raw bytes, against the
     organization's secret (and, during a rotation, the previous one), and
     its time (within 300 s of this host's clock): 401 otherwise, and the
     Warden never sees it;
  3. hands the body, unparsed, to `warden POLICY --decide-hooks SOCKET`
     (warden_hooks.h: struct wh_front_req, with the deadline), and answers
     what the Warden answers;
  4. answers deny itself at --deadline-ms ("VAREK could not decide in
     time"), or when the Warden can't be reached: a slow or absent Warden
     is a refusal, never a failure that the organization's "Allow the
     request" setting would pass.

It makes no decision and parses no frame. `varek hooks check` posts a signed
connection test to the public URL and checks the answer, the certificate and
the time; it can't see the organization's settings, and says so.

v1.56 step 3 (docs/security/v1.56-copilot-studio.md, D1, D2, D7, D8):
`--platform copilot` answers Copilot Studio's two endpoints, POST
{path}/validate and POST {path}/analyze-tool-execution, any api-version. It
checks no signature: it hands the bearer token, the correlation ID, the
api-version and the body to the Warden, which checks the Entra token before
anything is read (401 otherwise), and answers what the Warden answers. At
--deadline-ms (default 700, under Microsoft's 1,000 ms), or with no Warden,
it answers blockAction true itself (reasonCode 6), and /validate an error,
so Copilot Studio's Save fails. `varek hooks check --platform copilot`
checks that both endpoints refuse a request with no token or a bad one, in
time, and, given a real token, that /validate answers OK.

v1.57 step 3 (docs/security/v1.57-chatgpt-enterprise.md, D2 to D4, D7, D8):
`--platform chatgpt` is the MCP server ChatGPT connects to, one route a
gateway of the policy's `hook chatgpt` line (read with vdp_check). It serves
each route's protected-resource metadata (RFC 9728), naming the policy's
issuer. A POST on a route goes to the Warden with its bearer token and its
route, never its body. The Warden checks the token (401 otherwise, with the
challenge that has ChatGPT sign the user in again), then hands back one end
of a connection to warden-proxy. On it the front writes the call (POST, Host,
the body, and only Content-Type, Accept, Mcp-Session-Id and
MCP-Protocol-Version: never Authorization), and relays the answer, JSON or
SSE, unchanged, until --upstream-timeout. A slow or absent Warden is a 503;
the front decides nothing. `varek hooks check --platform chatgpt` checks a
route from outside: refused without OpenAI's client certificate, its
metadata, the 401 challenge with no token and with a bad one, and, given a
token, an initialize answered.

v1.58 step 3 (docs/security/v1.58-gemini-enterprise.md, D2, D4, D9):
`--platform gemini` is the same front for Gemini Enterprise's custom MCP
servers, under the policy's `hook gemini` line: the Warden is asked with a
flag of its own, and the log and the errors name gemini_request. `varek hooks
check --platform gemini` checks, for a .run.app URL (D4 (a), the door on
Google Cloud Run), that calls with no Google ID token, or one Google didn't
sign, never reach VAREK; then what a ChatGPT route is checked for, with
--id-token through the door or --front on VAREK's host; and it prints the
values to enter in Google's console (D9), from the policy and the issuer's
discovery document.

v1.60 step 2 (docs/security/v1.60-agent-gateway.md, D5 to D7): Google's Agent
Gateway speaks Envoy's ext_proc over gRPC, so its front is a program of its
own, varek-extproc. `varek hooks check --platform agent-gateway SERVICE`
writes the two files Google Cloud imports (the extension and the policy that
sends it the calls) from the Warden's policy, asks the running service three
questions as the gateway would (varek-extproc -check), and prints what to
confirm by hand.

Standard library only.
"""
import base64
import hashlib
import hmac
import http.client
import re
import http.server
import ipaddress
import json
import os
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

MAGIC = 0x314B4857                  # warden_hooks.h WH_MAGIC
BODY_MAX = 64 << 20                 # D1: a body up to 64 MiB is read
ANSWER_MAX = 64 << 10               # Anthropic: an answer over 64 KiB is a failure
TOLERANCE_S = 300                   # D7: a timestamp more than 5 minutes off is refused
DEADLINE_MS = 4000                  # D7: under Anthropic's default timeout of 5,000 ms
ID_MAX = 256
# v1.56 step 3: Copilot Studio (warden_hooks.h WH_F_CP_*, struct wh_cp_meta)
CP_VALIDATE, CP_ANALYZE = 1, 2
CP_BODY_MAX = 1 << 20               # D5: the Warden refuses a body over 1 MiB unread
CP_TOKEN_MAX = 16384                # WH_CP_TOKEN_MAX
CP_DEADLINE_MS = 700                # D7: under Microsoft's 1,000 ms, 300 ms for the network
CP_LIMIT_MS = 1000                  # Microsoft: "less than 1,000 ms"
CP_API_VERSION = "2025-05-01"
CP_ENDPOINTS = {"validate": CP_VALIDATE, "analyze-tool-execution": CP_ANALYZE}
# v1.57 step 3: ChatGPT (warden_hooks.h WH_F_GPT, struct wh_gpt_meta); v1.58
# step 3: Gemini, the same request with its own flag (WH_F_GEMINI)
GPT = 4
GEMINI = 8
MCP_FLAG = {"chatgpt": GPT, "gemini": GEMINI}       # the platforms whose MCP server VAREK is
WHO = {"chatgpt": "ChatGPT", "gemini": "Gemini"}
GPT_BODY_MAX = 1 << 20              # D6: a request over 1 MiB is refused unread
GPT_DEADLINE_MS = 1000              # D8: the Warden's answer (the token checked, a connection handed on)
GPT_UPSTREAM_S = 60                 # D8: the MCP server's answer, relayed until then
GPT_ROUTE_MAX = 4615                # WH_GPT_ROUTE_MAX - 1
GPT_SESSION_MAX = 135
GPT_WELL_KNOWN = "/.well-known/oauth-protected-resource"
GEM_REDIRECT = "https://vertexaisearch.cloud.google.com/oauth-redirect"     # Google's pages, both products
# the request's headers the front writes on the connection, as sent (D3: never Authorization)
GPT_PASS = ("Content-Type", "Accept", "Mcp-Session-Id", "MCP-Protocol-Version")


class HooksError(Exception):
    def __init__(self, msg, fix=None):
        super().__init__(msg)
        self.fix = fix


# ---------------------------------------------------------------- the secret

def read_secret(path, who="--secret"):
    """The key a `whsec_` secret file holds. The file is a regular file (not
    a link), owned by this user, readable by no one else (D7)."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise HooksError(f"{who} {path}: {e.strerror}")
    if not stat.S_ISREG(st.st_mode):
        raise HooksError(f"{who} {path}: not a regular file (a link is refused)")
    if st.st_uid != os.geteuid():
        raise HooksError(f"{who} {path}: owned by uid {st.st_uid}, not by this user ({os.geteuid()})",
                         fix=f"chown the file to the user `varek hooks serve` runs as")
    if st.st_mode & 0o077:
        raise HooksError(f"{who} {path}: mode {stat.S_IMODE(st.st_mode):04o}: others can read it",
                         fix=f"chmod 600 {path}")
    try:
        with open(path, "rb") as fh:
            text = fh.read(4096).decode("ascii").strip()
    except (OSError, UnicodeDecodeError) as e:
        raise HooksError(f"{who} {path}: cannot be read as text ({e})")
    if not text.startswith("whsec_"):
        raise HooksError(f"{who} {path}: not a `whsec_` secret (as Claude Enterprise shows it)")
    try:
        key = base64.b64decode(text[6:], validate=True)
    except ValueError:
        raise HooksError(f"{who} {path}: the secret after `whsec_` is not base64")
    if len(key) < 16:
        raise HooksError(f"{who} {path}: the secret is too short ({len(key)} bytes)")
    return key


# ---------------------------------------------------------------- signatures

def sign(key, msg_id, ts, body):
    """Standard Webhooks: v1,base64(HMAC-SHA256(key, "{id}.{ts}.{body}"))"""
    mac = hmac.new(key, f"{msg_id}.{ts}.".encode() + body, hashlib.sha256).digest()
    return "v1," + base64.b64encode(mac).decode()


def _id_ok(s):
    return 0 < len(s) <= ID_MAX and all(0x21 <= ord(c) <= 0x7E for c in s)


def verify(keys, msg_id, ts, sigs, body, now=None):
    """(True, "") when one of the `v1,` values in sigs is the HMAC of
    "{msg_id}.{ts}.{body}" under one of keys, and ts is within 300 s of now;
    else (False, why). Compared in constant time; nothing is parsed first."""
    if msg_id is None or ts is None or sigs is None:
        missing = [n for n, v in (("webhook-id", msg_id), ("webhook-timestamp", ts), ("webhook-signature", sigs))
                   if v is None]
        return False, "no " + " or ".join(missing) + " header"
    if not _id_ok(msg_id):
        return False, "a webhook-id that is not 1 to 256 printable characters"
    if not (0 < len(ts) <= 12 and ts.isascii() and ts.isdigit()):
        return False, "a webhook-timestamp that is not a number of seconds"
    now = time.time() if now is None else now
    off = int(ts) - now
    if abs(off) > TOLERANCE_S:
        return False, f"a webhook-timestamp {abs(off):.0f} s {'ahead of' if off > 0 else 'behind'} this host's clock"
    if len(sigs) > 8192:
        return False, "a webhook-signature header over 8 KiB"
    want = [hmac.new(k, f"{msg_id}.{ts}.".encode() + body, hashlib.sha256).digest() for k in keys]
    seen = False
    ok = False
    for part in sigs.split(" "):
        if not part.startswith("v1,"):
            continue
        seen = True
        try:
            got = base64.b64decode(part[3:], validate=True)
        except ValueError:
            continue
        for w in want:
            ok |= hmac.compare_digest(got, w)          # every value and key compared: no early exit
    if ok:
        return True, ""
    return False, "no v1 signature matches" if seen else "no v1 signature"


# ---------------------------------------------------------------- the Warden

def ask_warden(path, body, deadline, margin_s, flags=0):
    """The Warden's answer (bytes) to body, by deadline (time.time()); the
    Warden is told deadline - margin_s, so it refuses unread a frame that
    waited past it. Raises socket.timeout or OSError or ValueError. v1.56:
    flags CP_VALIDATE or CP_ANALYZE, body then cp_payload's."""
    left = deadline - time.time()
    if left <= 0:
        raise socket.timeout("past the deadline before the Warden was asked")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(left)
        s.connect(path)
        wd = int((deadline - margin_s) * 1000)
        s.sendall(struct.pack("<IIQQ", MAGIC, flags, len(body), wd) + body)
        h = b""
        while len(h) < 4:
            s.settimeout(max(0.001, deadline - time.time()))
            c = s.recv(4 - len(h))
            if not c:
                raise ValueError("the Warden closed the connection without an answer")
            h += c
        n = struct.unpack("<I", h)[0]
        if n > ANSWER_MAX:
            raise ValueError(f"the Warden's answer is {n} bytes, over 64 KiB")
        d = b""
        while len(d) < n:
            s.settimeout(max(0.001, deadline - time.time()))
            c = s.recv(n - len(d))
            if not c:
                raise ValueError("the Warden's answer was cut short")
            d += c
        return d
    finally:
        s.close()


def ask_warden_fd(path, payload, deadline, margin_s, flag=GPT):
    """v1.57 step 3: the Warden's answer to a WH_F_GPT request (v1.58: or a
    WH_F_GEMINI one, flag): (bytes, fd or None), the fd one end of a connection to warden-proxy, passed with the
    answer's length. Raises socket.timeout or OSError or ValueError."""
    left = deadline - time.time()
    if left <= 0:
        raise socket.timeout("past the deadline before the Warden was asked")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    fd = None
    try:
        s.settimeout(left)
        s.connect(path)
        wd = int((deadline - margin_s) * 1000)
        s.sendall(struct.pack("<IIQQ", MAGIC, flag, len(payload), wd) + payload)
        s.settimeout(max(0.001, deadline - time.time()))
        h, anc, _, _ = s.recvmsg(4, socket.CMSG_SPACE(struct.calcsize("i")))
        for lvl, typ, data in anc:
            if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                for k in range(0, len(data) - len(data) % 4, 4):
                    f = struct.unpack("i", data[k:k + 4])[0]
                    if fd is None:
                        fd = f
                    else:
                        os.close(f)                       # one connection an answer: any other is closed
        if not h:
            raise ValueError("the Warden closed the connection without an answer")
        while len(h) < 4:
            s.settimeout(max(0.001, deadline - time.time()))
            c = s.recv(4 - len(h))
            if not c:
                raise ValueError("the Warden's answer was cut short")
            h += c
        n = struct.unpack("<I", h)[0]
        if n > ANSWER_MAX:
            raise ValueError(f"the Warden's answer is {n} bytes, over 64 KiB")
        d = b""
        while len(d) < n:
            s.settimeout(max(0.001, deadline - time.time()))
            c = s.recv(n - len(d))
            if not c:
                raise ValueError("the Warden's answer was cut short")
            d += c
        r, fd = (d, fd), None
        return r
    finally:
        if fd is not None:
            os.close(fd)
        s.close()


def gpt_payload(token, route, session):
    """struct wh_gpt_meta, the token, the route"""
    r = route.encode()
    return struct.pack("<II136s", len(token), len(r), session.encode()[:GPT_SESSION_MAX]) + token + r


def gpt_answer_ok(d, fd, key="chatgpt_request"):
    """(status, JSON) from the Warden's "STATUS JSON", checked: 200 only with
    a connection and its host and path; None if not one the Warden sends. v1.58:
    key names the request's number (gemini_request)"""
    try:
        st, sp, js = d.decode("ascii").partition(" ")
        a = json.loads(js)
    except (UnicodeDecodeError, ValueError):
        return None
    if not sp or st not in ("200", "401", "404", "503") or not isinstance(a, dict):
        return None
    if st == "200":
        h, p = a.get("host"), a.get("path")
        ok = (fd is not None and isinstance(h, str) and re.fullmatch(r"[a-z0-9.-]{1,253}", h) is not None and
              isinstance(p, str) and p.startswith("/") and len(p) < 4096 and
              all(0x21 <= ord(c) <= 0x7E for c in p) and isinstance(a.get(key), int))
        return (200, a) if ok else None
    return (int(st), a) if fd is None and isinstance(a.get("why"), str) else None


def gpt_policy(vdp, policy, plat="chatgpt"):
    """D12: (issuer, base, origin, {route path: route}, {audience, clients})
    from the policy's `hook chatgpt` line (v1.58: or `hook gemini`) and its
    routes, as vdp_check reads them"""
    try:
        h = subprocess.run([vdp, policy, "hook"], capture_output=True, text=True, timeout=60)
        r = subprocess.run([vdp, policy, plat + "-routes"], capture_output=True, text=True, timeout=60)
    except OSError as e:
        raise HooksError(f"cannot run {vdp}: {e.strerror}")
    except subprocess.TimeoutExpired:
        raise HooksError(f"{vdp} took over 60 s to read {policy}")
    w = h.stdout.split()
    # hook chatgpt ISSUER BASE CLIENTS HEADER N; hook gemini ISSUER BASE AUD CLIENTS HEADER N
    if h.returncode != 0 or len(w) != (8 if plat == "gemini" else 7) or w[:2] != ["hook", plat]:
        raise HooksError(f"{policy}: not a policy with a `hook {plat}` line" +
                         (f" ({(h.stderr or r.stderr).strip().splitlines()[-1]})" if (h.stderr or r.stderr).strip() else ""),
                         fix=f"--platform {plat} takes the routes of a policy's `hook {plat} issuer= base=" +
                             (" clients=" if plat == "gemini" else "") + "` line")
    issuer, base = w[2], w[3]
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(base))
    routes = {}
    for line in r.stdout.splitlines():
        route, _, gw = line.partition("\t")
        if r.returncode != 0 or not route.startswith(base + "/") or not gw:
            raise HooksError(f"{policy}: its routes could not be read ({line[:120]!r})")
        routes[route[len(origin):]] = route
    if not routes:
        raise HooksError(f"{policy}: its `hook {plat}` line has no route (no `mcp gateway` line)")
    line = {"audience": w[4], "clients": w[5]} if plat == "gemini" else {"audience": "-", "clients": w[4]}
    return issuer, base, origin, routes, {k: None if v == "-" else v for k, v in line.items()}


def _quoted(s, n=300):
    """a value for an HTTP quoted-string: printable ASCII, no quote or backslash"""
    return "".join(c for c in str(s)[:n] if 0x20 <= ord(c) <= 0x7E and c not in '"\\')


def _tls12(ctx):
    """TLS 1.2 or later on a context this tool makes or is given"""
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def gpt_metadata_path(route_path):
    """RFC 9728: the well-known path between the origin and the route's path"""
    return GPT_WELL_KNOWN + route_path


def gpt_error(msg, rid=None, code=-32000):
    """a JSON-RPC error the front sends itself (D7, D8)"""
    return json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}},
                      separators=(",", ":")).encode()


def answer_ok(d):
    """The Warden's answer, checked as Anthropic will read it: JSON, action
    allow or deny, a deny's reason within 500 characters and its reference
    within 50 of [A-Za-z0-9._:/-]"""
    try:
        a = json.loads(d)
    except ValueError:
        return None
    if not isinstance(a, dict) or a.get("action") not in ("allow", "deny"):
        return None
    if a["action"] == "deny":
        r, ref = a.get("deny_reason"), a.get("reference_id")
        if not isinstance(r, str) or len(r) > 500 or not isinstance(ref, str) or not 0 < len(ref) <= 50 or \
                any(not (c.isascii() and (c.isalnum() or c in "._:/-")) for c in ref):
            return None
    return a


def front_deny(reason, msg_id):
    ref = "varek:front:" + hashlib.sha256((msg_id or "").encode()).hexdigest()[:16]
    return {"action": "deny", "deny_reason": reason, "reference_id": ref}


# ---------------------------------------------------------------- Copilot Studio (v1.56 step 3)

def _printable(s, n):
    """s with anything but printable ASCII as '?', at most n characters"""
    return "".join(c if 0x20 <= ord(c) <= 0x7E else "?" for c in (s or "")[:n])


def cp_payload(token, corr, api, body):
    """struct wh_cp_meta, the token, the body: what the Warden reads after
    struct wh_front_req"""
    return struct.pack("<II72s40s", len(token), 0, corr.encode()[:71], api.encode()[:39]) + token + body


def cp_answer_ok(d, endpoint):
    """(status, JSON) from the Warden's "STATUS JSON", checked as Copilot
    Studio will read it; None if it is not one the Warden sends"""
    try:
        st, sp, js = d.decode("ascii").partition(" ")
        a = json.loads(js)
    except (UnicodeDecodeError, ValueError):
        return None
    if not sp or st not in ("200", "401") or not isinstance(a, dict):
        return None
    if st == "401":
        return (401, a) if isinstance(a.get("errorCode"), str) and isinstance(a.get("message"), str) else None
    if endpoint == CP_VALIDATE:
        return (200, a) if a.get("isSuccessful") is True else None
    if not isinstance(a.get("blockAction"), bool):
        return None
    if a["blockAction"] and not (isinstance(a.get("reasonCode"), int) and isinstance(a.get("reason"), str) and
                                 isinstance(a.get("diagnostics"), str)):
        return None
    return 200, a


def _cp_ref(corr):
    return "varek:front:" + hashlib.sha256((corr or "").encode()).hexdigest()[:16]


def cp_block(reason, code, corr):
    """D6/D7: the front's own block"""
    return {"blockAction": True, "reasonCode": code, "reason": reason,
            "diagnostics": json.dumps({"reference_id": _cp_ref(corr)}, separators=(",", ":"))}


def cp_error(status, code, msg, corr):
    """Microsoft's error shape"""
    return {"errorCode": code, "message": msg, "httpStatus": status,
            "diagnostics": json.dumps({"reference_id": _cp_ref(corr)}, separators=(",", ":"))}


def bearer(values):
    """the token in one Authorization header's values: (token bytes, why);
    b"" when there is none (the Warden refuses it and records that), None
    when the front must refuse it itself"""
    if not values:
        return b"", ""
    if len(values) > 1:
        return None, "more than one Authorization header"
    m = re.fullmatch(r"[Bb][Ee][Aa][Rr][Ee][Rr] +(\S+) *", values[0])
    if not m:
        return b"", ""
    tok = m.group(1).encode("latin-1", "replace")
    if len(tok) > CP_TOKEN_MAX:
        return None, f"a bearer token over {CP_TOKEN_MAX} bytes"
    return tok, ""


# ---------------------------------------------------------------- the server

class Front:
    def __init__(self, a):
        self.a = a
        self.lock = threading.Lock()
        self.keys = []
        if getattr(a, "platform", "claude") == "claude":
            self.load_keys()
        self.log_fh = open(a.log, "a", buffering=1) if a.log else sys.stderr
        self.margin = min(0.25, a.deadline_ms / 4000.0)
        self.counts = {"answered": 0, "refused": 0, "by_front": 0}
        if getattr(a, "platform", "claude") in ("copilot", *MCP_FLAG):
            self.counts["unauthorized"] = 0
        if getattr(a, "platform", "claude") in MCP_FLAG:                    # v1.57 step 3, v1.58 step 3
            self.counts.update(forwarded=0, metadata=0)
            self.issuer, self.base, self.origin, self.routes, _ = a.gpt

    def load_keys(self):
        keys = [read_secret(self.a.secret)]
        # the previous secret is read while its file is there, at the start
        # too, so a service can always name it; the log's "keys" says how many
        if self.a.previous_secret and os.path.lexists(self.a.previous_secret):
            keys.append(read_secret(self.a.previous_secret, "--previous-secret"))
        with getattr(self, "lock", threading.Lock()):
            self.keys = keys

    def log(self, **kw):
        kw = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **kw}
        line = json.dumps(kw, separators=(",", ":"), ensure_ascii=True)
        with self.lock:
            self.log_fh.write(line + "\n")


def _read_chunked(rfile, limit):
    """A chunked body, at most limit bytes; ValueError if malformed or over"""
    out = bytearray()
    while True:
        line = rfile.readline(66)
        if not line.endswith(b"\r\n"):
            raise ValueError("a chunk size line that is malformed or too long")
        size_s = line[:-2].split(b";", 1)[0].strip()
        if not size_s or len(size_s) > 16 or any(c not in b"0123456789abcdefABCDEF" for c in size_s):
            raise ValueError("a chunk size that is not hexadecimal")
        size = int(size_s, 16)
        if size == 0:
            break
        if len(out) + size > limit:
            raise OverflowError
        chunk = rfile.read(size)
        if len(chunk) != size or rfile.read(2) != b"\r\n":
            raise ValueError("a chunk cut short")
        out += chunk
    for _ in range(64):                                  # trailers, ignored
        line = rfile.readline(8194)
        if line == b"\r\n":
            return bytes(out)
        if not line.endswith(b"\r\n"):
            raise ValueError("a trailer that is malformed or too long")
    raise ValueError("too many trailers")


def make_handler(front):
    a = front.a
    mcp = a.platform in MCP_FLAG
    nreq = f"{a.platform}_request"                  # the Warden's number for a request: chatgpt_request, gemini_request

    class H(http.server.BaseHTTPRequestHandler):
        server_version = "varek-hooks"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = 30

        def log_message(self, fmt, *args):         # the front's own log instead
            pass

        def _send(self, code, body, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _refuse(self, code, why, t0, msg_id=None):
            front.log(event="refused", status=code, why=why,
                      **{{"copilot": "correlation_id", "chatgpt": "path", "gemini": "path"}.get(a.platform, "webhook_id"):
                         (msg_id or "")[:ID_MAX]},
                      peer=self.client_address[0] if self.client_address else "", ms=round((time.time() - t0) * 1e3, 1))
            with front.lock:
                front.counts["refused"] += 1
            self._send(code, (why + "\n").encode(), "text/plain; charset=utf-8")

        def do_GET(self):
            if mcp:
                return self._gpt_get(time.time())
            self._refuse(405, "only POST", time.time())

        def _other(self):
            if mcp and urllib.parse.urlsplit(self.path).path in front.routes:
                return self._gpt_405(time.time())
            self._refuse(405, "only POST", time.time())

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _other

        # ---- v1.57 step 3: ChatGPT (D3, D4, D7, D8); v1.58 step 3: Gemini, the same ----

        def _gpt_405(self, t0):
            """a route takes POST only: no SSE stream of the server's own (MCP allows 405)"""
            body = b"a route takes POST only\n"
            front.log(event="refused", status=405, why="not a POST", method=self.command,
                      path=_printable(self.path, 300), ms=round((time.time() - t0) * 1e3, 1))
            with front.lock:
                front.counts["refused"] += 1
            self.send_response(405)
            self.send_header("Allow", "POST")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.close_connection = True

        def _gpt_get(self, t0):
            """RFC 9728: each route's protected-resource metadata, naming the
            policy's issuer (D3); a GET on a route is 405"""
            u = urllib.parse.urlsplit(self.path)
            if u.path in front.routes:
                return self._gpt_405(t0)
            rp = u.path[len(GPT_WELL_KNOWN):] if u.path.startswith(GPT_WELL_KNOWN + "/") else None
            route = front.routes.get(rp) if rp is not None and not u.query else None
            if route is None:
                return self._refuse(404, "not a route's protected-resource metadata", t0, _printable(self.path, 300))
            doc = {"resource": route, "authorization_servers": [front.issuer], "bearer_methods_supported": ["header"],
                   "resource_name": "VAREK: " + route[len(front.base) + 1:]}
            front.log(event="metadata", status=200, path=_printable(u.path, 300), ms=round((time.time() - t0) * 1e3, 1))
            with front.lock:
                front.counts["metadata"] += 1
            self._send(200, json.dumps(doc, separators=(",", ":")).encode())

        def _gpt_challenge(self, route, why_code, desc):
            """D3: 401 with the challenge that has ChatGPT sign the user in
            again (v1.58 D9: Gemini may ignore it). route is the policy's,
            never the request's path"""
            md = _quoted(front.origin + gpt_metadata_path(route[len(front.origin):]), 8192)
            v = f'Bearer resource_metadata="{md}"' + (f', error="{_quoted(why_code, 40)}", '
                                                       f'error_description="{_quoted(desc)}"' if why_code else "")
            body = json.dumps({"error": why_code or "unauthorized", "error_description": desc},
                              separators=(",", ":")).encode()
            self.send_response(401)
            self.send_header("WWW-Authenticate", v)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _gpt_send(self, code, body):
            self._send(code, body)

        def _mcp(self, t0):
            """D2: a call on a route: the Warden checks its token and hands
            back a connection to warden-proxy; the call is written there and
            the answer relayed unchanged"""
            deadline = t0 + a.deadline_ms / 1000.0
            u = urllib.parse.urlsplit(self.path)
            route = front.routes.get(u.path) if not u.query and not u.fragment else None
            rp = _printable(u.path, 300)
            if route is None:
                return self._refuse(404, "not a route of the policy's gateways", t0, _printable(self.path, 300))
            tok, why = bearer(self.headers.get_all("Authorization") or [])
            if tok is None:
                with front.lock:
                    front.counts["unauthorized"] += 1
                front.log(event="unauthorized", path=rp, status=401, by="front", why=why,
                          ms=round((time.time() - t0) * 1e3, 1))
                return self._gpt_challenge(route, "invalid_request", "VAREK refused the request: " + why)
            # the headers written on the connection: printable, one each
            hv = {}
            for k in GPT_PASS:
                vals = self.headers.get_all(k) or []
                if len(vals) > 1 or any(len(v) > 1024 or any(not 0x20 <= ord(c) <= 0x7E for c in v) for v in vals):
                    return self._refuse(400, f"a {k} header that is not one printable value of 1 KiB at most", t0, rp)
                if vals:
                    hv[k] = vals[0].strip()
            sess = hv.get("Mcp-Session-Id", "")
            try:
                body = self._read_body(t0, rp, GPT_BODY_MAX)
                if body is None:
                    return
            except OverflowError:
                front.log(event="answered", path=rp, status=413, by="front", why="over 1 MiB",
                          ms=round((time.time() - t0) * 1e3, 1))
                with front.lock:
                    front.counts["answered"] += 1
                    front.counts["by_front"] += 1
                return self._gpt_send(413, gpt_error("VAREK refused the request: it is over 1 MiB"))
            if not body:
                return self._refuse(400, "a POST with no body", t0, rp)
            by, fd, st, ans = "warden", None, None, None
            try:
                d, fd = ask_warden_fd(a.warden_socket, gpt_payload(tok, route, sess[:GPT_SESSION_MAX]), deadline,
                                      front.margin, MCP_FLAG[a.platform])
                r = gpt_answer_ok(d, fd, nreq)
                if r is None:
                    raise ValueError("its Warden's answer was not one VAREK sends")
                st, ans = r
            except socket.timeout:
                by, st = "front", 503
                ans = {"why": "VAREK could not decide in time"}
            except (OSError, ValueError) as e:
                w = str(e) if isinstance(e, ValueError) and "answer" in str(e) else "its Warden is not running"
                by, st = "front", 503
                ans = {"why": f"VAREK could not decide the request ({w})"}
            n = ans.get(nreq) if isinstance(ans.get(nreq), int) else None
            if st != 200:
                if fd is not None:
                    os.close(fd)
                ms = round((time.time() - t0) * 1e3, 1)
                ref = f" ({nreq} {n})" if n is not None else ""
                if st == 401:
                    with front.lock:
                        front.counts["unauthorized"] += 1
                    front.log(event="unauthorized", path=rp, status=401, by=by, **{nreq: n}, ms=ms)
                    # the token's reason is in the Warden's record, not told to the caller
                    if not tok:
                        return self._gpt_challenge(route, None, "VAREK: a bearer token is required" + ref)
                    return self._gpt_challenge(route, "invalid_token", "VAREK refused the token" + ref)
                front.log(event="answered", path=rp, status=st, by=by, **{nreq: n},
                          why=_printable(ans.get("why"), 400), ms=ms)
                with front.lock:
                    front.counts["answered"] += 1
                    front.counts["by_front"] += by == "front"
                if st == 404:
                    return self._gpt_send(404, gpt_error("VAREK: not a route of the policy's gateways" + ref))
                return self._gpt_send(503, gpt_error(_printable(ans.get("why"), 400) + ref))
            return self._gpt_relay(t0, rp, fd, ans, hv, body)

        def _gpt_relay(self, t0, rp, fd, ans, hv, body):
            """the call written on the Warden's connection, the answer relayed
            unchanged until it closes or --upstream-timeout (D8)"""
            c = socket.socket(fileno=fd)
            until = t0 + a.upstream_timeout
            head = [f"POST {ans['path']} HTTP/1.1", f"Host: {ans['host']}"]
            hv.setdefault("Content-Type", "application/json")
            head += [f"{k}: {v}" for k, v in hv.items()]
            head += [f"Content-Length: {len(body)}", "Connection: close"]
            out = hashlib.sha256()
            sent = 0
            status = None
            why = ""
            try:
                c.settimeout(max(0.001, until - time.time()))
                c.sendall(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body)
                first = b""
                while True:
                    c.settimeout(max(0.001, until - time.time()))
                    b = c.recv(65536)
                    if not b:
                        break
                    if status is None:
                        first += b
                        m = re.match(rb"HTTP/1\.[01] (\d{3})", first[:16])
                        if m:
                            status = int(m.group(1))
                    out.update(b)
                    self.wfile.write(b)
                    self.wfile.flush()
                    sent += len(b)
            except socket.timeout:
                why = f"the MCP server did not answer within {a.upstream_timeout} s"
            except OSError as e:
                why = f"the connection failed ({e.strerror or e})"
            finally:
                c.close()
            self.close_connection = True
            by = "warden"
            if not sent:
                by, status = "front", 504 if why.startswith("the MCP server") else 502
                msg = "VAREK: " + (why or "the connection closed with no answer") + \
                    f" ({nreq} {ans[nreq]})"
                try:
                    self._gpt_send(status, gpt_error(msg))
                except OSError:
                    pass
            front.log(event="answered", path=rp, status=status, by=by, **{nreq: ans[nreq]},
                      proxy_conn=ans.get("proxy_conn"), bytes=len(body), bytes_out=sent,
                      **({"response_sha256": out.hexdigest()} if sent else {}), **({"why": why} if why else {}),
                      ms=round((time.time() - t0) * 1e3, 1))
            with front.lock:
                front.counts["answered"] += 1
                front.counts["forwarded"] += by == "warden"
                front.counts["by_front"] += by == "front"

        def _read_body(self, t0, msg_id, limit=BODY_MAX):
            """the body (up to limit, 64 MiB), or OverflowError; None when refused here"""
            te = self.headers.get_all("Transfer-Encoding") or []
            cl = self.headers.get_all("Content-Length") or []
            if len(cl) > 1 or (cl and te) or len(te) > 1:
                self._refuse(400, "a request with more than one length (Content-Length and Transfer-Encoding)",
                             t0, msg_id)
                return None
            if te and te[0].strip().lower() != "chunked":
                self._refuse(400, "a Transfer-Encoding other than chunked", t0, msg_id)
                return None
            try:
                if te:
                    return _read_chunked(self.rfile, limit)
                if not cl:
                    return b""                                  # Copilot's /validate: no body
                if not cl[0].strip().isdigit() or len(cl[0].strip()) > 12:
                    self._refuse(400, "a Content-Length that is not a number", t0, msg_id)
                    return None
                n = int(cl[0])
                if n > limit:
                    raise OverflowError
                body = self.rfile.read(n)
                if len(body) != n:
                    self._refuse(400, "the body was cut short", t0, msg_id)
                    return None
                return body
            except (ValueError, OSError) as e:
                self._refuse(400, f"a malformed body ({e})", t0, msg_id)
                return None

        def _copilot(self, t0):
            """v1.56 step 3 (D1, D2, D7): Copilot Studio's two endpoints"""
            deadline = t0 + a.deadline_ms / 1000.0
            u = urllib.parse.urlsplit(self.path)
            base = a.path.rstrip("/")
            ep = next((v for k, v in CP_ENDPOINTS.items() if u.path == f"{base}/{k}"), None)
            corr = _printable(self.headers.get("x-ms-correlation-id"), 71)
            if ep is None:
                return self._refuse(404, "not one of Copilot Studio's endpoints (validate, analyze-tool-execution) "
                                         "under the front's path", t0, corr)
            name = "validate" if ep == CP_VALIDATE else "analyze-tool-execution"
            try:
                api = _printable(urllib.parse.parse_qs(u.query).get("api-version", [""])[0], 39)
            except ValueError:
                api = ""
            tok, why = bearer(self.headers.get_all("Authorization") or [])
            if tok is None:
                with front.lock:
                    front.counts["unauthorized"] += 1
                front.log(event="unauthorized", endpoint=name, status=401, by="front", why=why,
                          correlation_id=corr, ms=round((time.time() - t0) * 1e3, 1))
                return self._send(401, json.dumps(cp_error(401, "Unauthorized", f"VAREK refused the request: {why}",
                                                           corr), separators=(",", ":")).encode())
            over = False
            try:
                body = self._read_body(t0, corr)
                if body is None:
                    return
            except OverflowError:
                body, over = b"", True
            if over:
                # D5: refused unread; a block passes nothing, so the token can wait
                ans = cp_block("VAREK refused the request: it is over 64 MiB", 4, corr) if ep == CP_ANALYZE else \
                    cp_error(413, "PayloadTooLarge", "VAREK refused the request: it is over 64 MiB", corr)
                st, by = (200 if ep == CP_ANALYZE else 413), "front"
            else:
                # D5: no more than the Warden needs to see that it is over 1 MiB
                payload = cp_payload(tok, corr, api, body[:CP_BODY_MAX + 1])
                by = "warden"
                try:
                    r = cp_answer_ok(ask_warden(a.warden_socket, payload, deadline, front.margin, flags=ep), ep)
                    if r is None:
                        raise ValueError("its Warden's answer was not one VAREK sends")
                    st, ans = r
                except socket.timeout:
                    by, st = "front", 200 if ep == CP_ANALYZE else 503
                    ans = cp_block("VAREK could not decide in time", 6, corr) if ep == CP_ANALYZE else \
                        cp_error(503, "ServiceUnavailable", "VAREK could not answer in time", corr)
                except (OSError, ValueError) as e:
                    w = str(e) if isinstance(e, ValueError) and "answer" in str(e) else "its Warden is not running"
                    by, st = "front", 200 if ep == CP_ANALYZE else 503
                    ans = cp_block(f"VAREK could not decide the request ({w})", 6, corr) if ep == CP_ANALYZE else \
                        cp_error(503, "ServiceUnavailable", f"VAREK could not answer ({w})", corr)
            ms = round((time.time() - t0) * 1e3, 1)
            if st == 401:
                with front.lock:
                    front.counts["unauthorized"] += 1
                front.log(event="unauthorized", endpoint=name, status=401, by=by, why=_printable(ans.get("message"), 400),
                          correlation_id=corr, api_version=api, ms=ms)
            else:
                kw = {}
                if ep == CP_ANALYZE and st == 200:
                    kw = {"block": ans["blockAction"]}
                    if ans["blockAction"]:
                        kw.update(reason_code=ans.get("reasonCode"), why=_printable(ans.get("reason"), 400))
                elif st != 200:
                    kw = {"why": _printable(ans.get("message"), 400)}
                front.log(event="answered", endpoint=name, status=st, by=by, correlation_id=corr, api_version=api,
                          bytes=len(body), ms=ms, **kw)
                with front.lock:
                    front.counts["answered"] += 1
                    front.counts["by_front"] += by == "front"
            self._send(st, json.dumps(ans, separators=(",", ":")).encode())

        def do_POST(self):
            t0 = time.time()
            if a.platform == "copilot":
                return self._copilot(t0)
            if mcp:
                return self._mcp(t0)
            deadline = t0 + a.deadline_ms / 1000.0
            if urllib.parse.urlsplit(self.path).path != a.path:
                return self._refuse(404, "not the hook's path", t0)
            te = self.headers.get_all("Transfer-Encoding") or []
            cl = self.headers.get_all("Content-Length") or []
            msg_id = self.headers.get("webhook-id")
            if len(cl) > 1 or (cl and te) or len(te) > 1:
                return self._refuse(400, "a request with more than one length (Content-Length and "
                                         "Transfer-Encoding)", t0, msg_id)
            if te and te[0].strip().lower() != "chunked":
                return self._refuse(400, "a Transfer-Encoding other than chunked", t0, msg_id)
            try:
                if te:
                    body = _read_chunked(self.rfile, BODY_MAX)
                else:
                    if not cl or not cl[0].strip().isdigit() or len(cl[0].strip()) > 12:
                        return self._refuse(411, "no Content-Length", t0, msg_id)
                    n = int(cl[0])
                    if n > BODY_MAX:
                        raise OverflowError
                    body = self.rfile.read(n)
                    if len(body) != n:
                        return self._refuse(400, "the body was cut short", t0, msg_id)
            except OverflowError:
                # D7: answered deny unread; it can't be verified, and a deny passes nothing
                front.log(event="answered", status=200, answer="deny", by="front", why="over 64 MiB",
                          webhook_id=(msg_id or "")[:ID_MAX], ms=round((time.time() - t0) * 1e3, 1))
                self._send(200, json.dumps(front_deny("VAREK refused the request: it is over 64 MiB",
                                                      msg_id)).encode())
                return
            except (ValueError, OSError) as e:
                return self._refuse(400, f"a malformed body ({e})", t0, msg_id)
            with front.lock:
                keys = list(front.keys)
            ok, why = verify(keys, msg_id, self.headers.get("webhook-timestamp"),
                             self.headers.get("webhook-signature"), body)
            if not ok:
                return self._refuse(401, why, t0, msg_id)
            by = "warden"
            try:
                ans = answer_ok(ask_warden(a.warden_socket, body, deadline, front.margin))
                if ans is None:
                    by, ans = "front", front_deny("VAREK could not decide the request (its Warden's answer "
                                                  "was not one VAREK sends)", msg_id)
            except socket.timeout:
                by, ans = "front", front_deny("VAREK could not decide in time", msg_id)
            except (OSError, ValueError):
                by, ans = "front", front_deny("VAREK could not decide the request (its Warden is not running)",
                                              msg_id)
            out = json.dumps(ans, separators=(",", ":")).encode()
            front.log(event="answered", status=200, answer=ans["action"], by=by,
                      **({"reference_id": ans["reference_id"], "why": ans["deny_reason"]} if by == "front" else {}),
                      webhook_id=msg_id, bytes=len(body), ms=round((time.time() - t0) * 1e3, 1))
            with front.lock:
                front.counts["answered"] += 1
                front.counts["by_front"] += by == "front"
            self._send(200, out)

    return H


def _loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def start_warden(a):
    """--policy: the Warden, started here, stopped with the front"""
    w = a.warden or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "warden")
    cmd = [w, a.policy, "--decide-hooks", a.warden_socket, "--hooks-streams", a.streams] + \
          (["--dry-run"] if a.dry_run else []) + list(a.warden_arg or [])
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    for _ in range(200):
        if p.poll() is not None:
            raise HooksError(f"the Warden exited ({p.returncode}) before it listened: {' '.join(cmd)}")
        if os.path.exists(a.warden_socket):
            s = socket.socket(socket.AF_UNIX)
            try:
                s.connect(a.warden_socket)
                s.close()
                return p
            except OSError:
                s.close()
        time.sleep(0.05)
    p.terminate()
    raise HooksError("the Warden did not listen within 10 s")


def vdp_path(a):
    return a.vdp_check or os.path.join(os.path.dirname(os.path.abspath(__file__)), "vdp_check")


def serve(a):
    if a.platform == "agent-gateway":
        raise HooksError("Agent Gateway's front is a program of its own, varek-extproc (Google speaks gRPC to it)",
                         fix="varek-extproc -secret FILE -warden-socket SOCKET (make varek-extproc builds it)")
    cp = a.platform == "copilot"
    gpt = a.platform in MCP_FLAG                    # v1.57: chatgpt; v1.58: gemini, the same front
    if a.deadline_ms is None:
        a.deadline_ms = CP_DEADLINE_MS if cp else GPT_DEADLINE_MS if gpt else DEADLINE_MS
    if cp and (a.secret or a.previous_secret):
        raise HooksError("--platform copilot takes no --secret: Copilot Studio sends an Entra token, which the "
                         "Warden checks against the policy's hook copilot line")
    if gpt and (a.secret or a.previous_secret):
        raise HooksError(f"--platform {a.platform} takes no --secret: {WHO[a.platform]} sends each user's token from "
                         "the organization's identity provider, which the Warden checks against the policy's hook "
                         f"{a.platform} line")
    if not gpt and (a.routes_from or a.upstream_timeout is not None):
        raise HooksError("--routes-from and --upstream-timeout go with --platform chatgpt or gemini")
    if gpt:
        if a.upstream_timeout is None:
            a.upstream_timeout = GPT_UPSTREAM_S
        if not 1 <= a.upstream_timeout <= 3600:
            raise HooksError("--upstream-timeout takes 1 to 3600 s")
        if a.policy and a.routes_from:
            raise HooksError("give --policy (the Warden started here) or --routes-from (a Warden started on its "
                             "own), not both")
        if not (a.policy or a.routes_from):
            raise HooksError(f"--platform {a.platform} serves the routes of the policy's hook {a.platform} line: give "
                             "--policy POLICY (the Warden started here) or --routes-from POLICY (the Warden's "
                             "policy, the Warden started on its own)")
        a.gpt = gpt_policy(vdp_path(a), a.policy or a.routes_from, a.platform)
    if not cp and not gpt and not a.secret:
        raise HooksError("--secret FILE is required: the organization's whsec_ secret (Claude Enterprise signs "
                         "each frame with it)")
    host, _, port = a.listen.rpartition(":")
    host = host.strip("[]")
    if not port.isdigit() or not host:
        raise HooksError(f"--listen {a.listen}: give HOST:PORT")
    if not _loopback(host):
        raise HooksError(f"--listen {a.listen}: the front listens on loopback only",
                         fix="put a reverse proxy with the public certificate in front of it (docs/install/" +
                             ("gemini-enterprise.md)" if a.platform == "gemini" else "claude-enterprise-hooks.md)"))
    if gpt and not 100 <= a.deadline_ms <= 3000:
        raise HooksError("--deadline-ms takes 100 to 3000 for ChatGPT and Gemini (the Warden checks a token within "
                         "3 s at most)")
    if cp and not 100 <= a.deadline_ms <= 900:
        raise HooksError("--deadline-ms takes 100 to 900 for Copilot Studio (it waits under 1,000 ms; keep 300 for "
                         "the network)")
    if not 100 <= a.deadline_ms <= 9900:
        raise HooksError("--deadline-ms takes 100 to 9900 (keep it 1,000 under the timeout the Owner sets)")
    if not a.path.startswith("/"):
        raise HooksError("--path is the URL's path, beginning with /")
    if gpt and a.path != "/":
        raise HooksError(f"--platform {a.platform} takes no --path: its paths are the routes under the policy's base=")
    if a.policy and not a.streams:
        raise HooksError("--policy starts the Warden here, and its stream needs a directory: give --streams DIR")
    front = Front(a)
    warden = start_warden(a) if a.policy else None
    srv = _Server((host, int(port)), make_handler(front))
    stop = threading.Event()

    def on_term(sig, frame):
        stop.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    def on_hup(sig, frame):
        if cp or gpt:
            front.log(event="secrets_reloaded", keys=0, why=("Copilot Studio's" if cp else WHO[a.platform] + "'s") +
                      " front holds no secret")
            return
        try:
            front.load_keys()
            front.log(event="secrets_reloaded", keys=len(front.keys))
        except HooksError as e:
            front.log(event="secrets_reload_refused", why=str(e))

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    signal.signal(signal.SIGHUP, on_hup)
    extra = {"issuer": front.issuer, "base": front.base, "routes": sorted(front.routes.values()),
             "upstream_timeout_s": a.upstream_timeout} if gpt else {"path": a.path}
    front.log(event="listening", platform="copilot-studio" if cp else a.platform if gpt else "claude-enterprise",
              listen=f"{host}:{srv.server_address[1]}", warden=a.warden_socket,
              deadline_ms=a.deadline_ms, keys=len(front.keys), pid=os.getpid(), **extra)
    try:
        srv.serve_forever(poll_interval=0.2)
    finally:
        srv.server_close()
        if warden and warden.poll() is None:
            warden.terminate()
            try:
                warden.wait(10)
            except subprocess.TimeoutExpired:
                warden.kill()
        front.log(event="stopped", **front.counts)
    return 0


# ---------------------------------------------------------------- check

def post(url, key, body, msg_id=None, ts=None, sig=None, timeout=10.0, context=None, headers=None):
    """POST body to url signed with key (sig: a header value to send instead;
    "" for none; headers: more, or None to leave one out). (status, body bytes, ms, the peer's certificate or None)"""
    u = urllib.parse.urlsplit(url)
    msg_id = msg_id or "msg_" + uuid.uuid4().hex
    ts = str(int(time.time())) if ts is None else str(ts)
    h = {"Content-Type": "application/json", "webhook-id": msg_id, "webhook-timestamp": ts}
    s = sign(key, msg_id, ts, body) if sig is None else sig
    if s:
        h["webhook-signature"] = s
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}      # a header given as None: not sent
    port = u.port or (443 if u.scheme == "https" else 80)
    if u.scheme == "https":
        c = http.client.HTTPSConnection(u.hostname, port, timeout=timeout,
                                        context=context or ssl.create_default_context())
    else:
        c = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
    t0 = time.time()
    try:
        c.request("POST", u.path or "/", body=body, headers=h)
        r = c.getresponse()
        d = r.read(ANSWER_MAX + 1)
        ms = (time.time() - t0) * 1e3
        cert = c.sock.getpeercert() if u.scheme == "https" and c.sock else None
        return r.status, d, ms, cert
    finally:
        c.close()


def read_token(path, opt="--token"):
    """--token FILE: a bearer token (an Entra access token for the policy's
    application and audience), from a file only its owner can read"""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise HooksError(f"{opt} {path}: {e.strerror}")
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
        raise HooksError(f"{opt} {path}: a regular file readable by its owner only", fix=f"chmod 600 {path}")
    with open(path, "rb") as fh:
        t = fh.read(CP_TOKEN_MAX + 64).strip()
    if t[:7].lower() == b"bearer ":
        t = t[7:].strip()
    if not t or len(t) > CP_TOKEN_MAX or any(c <= 0x20 or c >= 0x7F for c in t):
        raise HooksError(f"{opt} {path}: not one token (printable, at most {CP_TOKEN_MAX} bytes)")
    return t


def cp_post(url, endpoint, token, body=b"", corr=None, timeout=5.0, context=None, api=CP_API_VERSION):
    """POST to {url}/{endpoint}?api-version=..., as Copilot Studio does:
    (status, body bytes, ms, the peer's certificate or None)"""
    u = urllib.parse.urlsplit(url)
    path = (u.path or "/").rstrip("/") + "/" + endpoint + ("?api-version=" + api if api is not None else "")
    h = {"x-ms-correlation-id": corr or str(uuid.uuid4())}
    if body or endpoint != "validate":
        h["Content-Type"] = "application/json"
    if token is not None:
        h["Authorization"] = "Bearer " + (token.decode() if isinstance(token, bytes) else token)
    port = u.port or (443 if u.scheme == "https" else 80)
    if u.scheme == "https":
        c = http.client.HTTPSConnection(u.hostname, port, timeout=timeout,
                                        context=context or ssl.create_default_context())
    else:
        c = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
    t0 = time.time()
    try:
        c.request("POST", path, body=body, headers=h)
        r = c.getresponse()
        d = r.read(ANSWER_MAX + 1)
        ms = (time.time() - t0) * 1e3
        cert = c.sock.getpeercert() if u.scheme == "https" and c.sock else None
        return r.status, d, ms, cert
    finally:
        c.close()


# a token in the right form that no one signed: a front must refuse it
_BAD_TOKEN = ".".join(base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode() for x in (
    {"alg": "RS256", "typ": "JWT", "kid": "varek-check"},
    {"iss": "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0", "aud": "varek-check",
     "exp": 4102444800})) + "." + base64.urlsafe_b64encode(b"\0" * 256).rstrip(b"=").decode()


def check_copilot(a):
    """`varek hooks check --platform copilot` (D8)"""
    u = urllib.parse.urlsplit(a.url)
    tok = read_token(a.token) if a.token else None
    results = []

    def res(ok, what, detail=""):
        results.append(ok)
        print(f"  {'PASS' if ok else 'FAIL'}  {what}" + (f": {detail}" if detail else ""))

    def jget(d):
        try:
            j = json.loads(d) if len(d) <= ANSWER_MAX else None
        except ValueError:
            return None
        return j if isinstance(j, dict) else None

    print(f"varek hooks check --platform copilot {a.url}")
    if u.scheme != "https":
        res(bool(a.allow_http), "the URL is https on port 443", "http" + (" (allowed with --allow-http, for a test)"
                                                                         if a.allow_http else ""))
    else:
        res((u.port or 443) == 443, "the URL is https on port 443", f"port {u.port or 443}")
    if u.query or u.fragment:
        res(False, "the URL is the base URL Copilot Studio is given (no query)", a.url)
    to = a.timeout_ms / 1000.0
    try:
        st, d, ms, cert = cp_post(a.url, "validate", None, timeout=to)
    except ssl.SSLCertVerificationError as e:
        res(False, "the certificate is one a public CA vouches for", e.verify_message or str(e))
        st = None
    except (OSError, http.client.HTTPException) as e:
        res(False, "the endpoint answered", f"{type(e).__name__}: {e}")
        st = None
    if st is not None:
        if u.scheme == "https":
            exp = ssl.cert_time_to_seconds(cert["notAfter"]) if cert and cert.get("notAfter") else 0
            days = (exp - time.time()) / 86400
            res(days > 14, "the certificate is one a public CA vouches for, valid for 14 days or more",
                f"expires in {days:.0f} days")
        j = jget(d)
        res(st == 401 and j is not None and isinstance(j.get("errorCode"), str),
            "/validate with no token is refused (401, Microsoft's error shape)", f"{st} {d[:200].decode('utf-8', 'replace')}")
        worst = ms
        sample = {"plannerContext": {"userMessage": "varek hooks check"},
                  "toolDefinition": {"id": "varek_check", "type": "PrebuiltToolDefinition", "name": "varek check",
                                     "description": "varek hooks check"},
                  "inputValues": {},
                  "conversationMetadata": {"agent": {"id": "varek-check", "tenantId": "", "environmentId": "",
                                                     "isPublished": False}, "conversationId": "varek-check"}}
        body = json.dumps(sample).encode()
        for ep, t, what in (("validate", _BAD_TOKEN, "/validate with a token no one signed"),
                            ("analyze-tool-execution", None, "/analyze-tool-execution with no token"),
                            ("analyze-tool-execution", _BAD_TOKEN, "/analyze-tool-execution with a token no one signed")):
            try:
                st2, d2, ms2, _ = cp_post(a.url, ep, t, body if ep != "validate" else b"", timeout=to)
                worst = max(worst, ms2)
                j2 = jget(d2)
                res(st2 == 401 and j2 is not None and "blockAction" not in j2, f"{what} is refused (401)",
                    f"{st2} {d2[:200].decode('utf-8', 'replace')}")
            except (OSError, http.client.HTTPException) as e:
                res(False, f"{what} is refused (401)", f"{type(e).__name__}: {e}")
        if tok is not None:
            try:
                st3, d3, ms3, _ = cp_post(a.url, "validate", tok, timeout=to)
                worst = max(worst, ms3)
                j3 = jget(d3)
                res(st3 == 200 and j3 is not None and j3.get("isSuccessful") is True,
                    "/validate with --token is answered 200 OK (the token is the policy's tenant, app and audience)",
                    f"{st3} {d3[:300].decode('utf-8', 'replace')}")
            except (OSError, http.client.HTTPException) as e:
                res(False, "/validate with --token", f"{type(e).__name__}: {e}")
        else:
            print("  SKIP  /validate with a real token (give --token FILE: an access token for the app and audience "
                  "of the policy's hook copilot line)")
        res(worst <= CP_LIMIT_MS - 300, f"every answer within {CP_LIMIT_MS - 300} ms (Copilot Studio waits under "
            f"{CP_LIMIT_MS} ms, less the network)", f"the slowest {worst:.0f} ms")
    print("  NOTE  This can't see the environment's settings. In the Power Platform admin center, Security > Threat\n"
          "        detection > Additional threat detection, check by hand, for each environment: the environment is\n"
          "        set up; Set error behavior: Block the query (the default lets every call through while VAREK is\n"
          "        down or slow); the Azure Entra App ID is the policy's app=; and whether Microsoft Defender also\n"
          "        protects it (docs/install/copilot-studio-hooks.md, D8).")
    ok = all(results)
    print(f"varek hooks check: {'PASS' if ok else 'FAIL'} ({sum(results)} of {len(results)})")
    return 0 if ok else 1


def gpt_request(url, method, body=None, headers=None, timeout=5.0, context=None, connect=None, path=None):
    """v1.57 step 3: one request to url (or to connect, HOST:PORT, with url's
    name for TLS), path instead of url's if given: (status, headers with
    lowercase names, body bytes, ms, the peer's certificate or None)"""
    u = urllib.parse.urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    ch, cp_ = (connect.rpartition(":")[0].strip("[]"), int(connect.rpartition(":")[2])) if connect else \
        (u.hostname, port)
    t0 = time.time()
    raw = socket.create_connection((ch, cp_), timeout=timeout)
    try:
        if u.scheme == "https":
            ctx = _tls12(context or ssl.create_default_context())
            sock = ctx.wrap_socket(raw, server_hostname=u.hostname)
            cert = sock.getpeercert()
            c = http.client.HTTPSConnection(u.hostname, port, timeout=timeout, context=ctx)
        else:
            sock, cert = raw, None
            c = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
        c.sock = sock
        h = {"Host": u.netloc}
        h.update(headers or {})
        c.request(method, path or u.path or "/", body=body, headers=h)
        r = c.getresponse()
        d = r.read(ANSWER_MAX + 1)
        ms = (time.time() - t0) * 1e3
        return r.status, {k.lower(): v for k, v in r.getheaders()}, d, ms, cert
    finally:
        raw.close()


def _rpc_result(d):
    """the JSON-RPC answer in a body, JSON or an SSE stream's data line"""
    t = d.decode("utf-8", "replace").strip()
    for x in [t] + [y[5:] for y in t.splitlines() if y.startswith("data:")]:
        try:
            j = json.loads(x)
        except ValueError:
            continue
        if isinstance(j, dict):
            return j
    return None


def discover(issuer, ca_file, timeout):
    """v1.58 step 3 (D9): the issuer's discovery document, as warden-secrets
    asks for it. Raises OSError, http.client.HTTPException or ValueError."""
    ctx = _tls12(ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context())
    st, _, d, _, _ = gpt_request(issuer.rstrip("/") + "/.well-known/openid-configuration", "GET", None,
                                 {"Accept": "application/json"}, timeout, ctx)
    if st != 200:
        raise ValueError(f"answered {st}")
    j = json.loads(d)
    if not isinstance(j, dict):
        raise ValueError("not a JSON object")
    return j


def _https_url(v):
    """v if it is an https URL that can be typed into Google's console"""
    if not isinstance(v, str) or len(v) > 2048 or any(not 0x21 <= ord(c) <= 0x7E for c in v):
        return None
    u = urllib.parse.urlsplit(v)
    return v if u.scheme == "https" and u.hostname else None


def gemini_values(a, issuer, aud, clients, res):
    """D9: what the administrator types into Google's console, from the
    policy (or --issuer and --audience) and the issuer's discovery document"""
    vals = [("Server URL", a.url)]
    doc = None
    if issuer:
        try:
            doc = discover(issuer, a.ca_file, a.timeout_ms / 1000.0)
        except (OSError, http.client.HTTPException, ValueError) as e:
            res(False, "the identity provider's discovery document is read",
                f"{issuer}: {getattr(e, 'verify_message', '') or e or type(e).__name__}")
    if doc is not None:
        az, tk = _https_url(doc.get("authorization_endpoint")), _https_url(doc.get("token_endpoint"))
        res(doc.get("issuer") == issuer and az is not None and tk is not None,
            "the identity provider's discovery document names the policy's issuer, an authorization URL and a token URL",
            f"issuer {_printable(str(doc.get('issuer')), 200)}")
        extra = f"&audience={aud or a.url}"
        if az:
            z = urllib.parse.urlsplit(az)
            # Google takes the authorization URL with no query; its own parameters go in the other field
            vals.append(("Authorization URL", urllib.parse.urlunsplit((z.scheme, z.netloc, z.path, "", ""))))
            extra = ("&" + z.query if z.query else "") + extra
        vals.append(("Authorization URL Parameters", extra + "   (Auth0 reads audience=; Okta and Microsoft Entra ID "
                                                             "don't: leave it out there)"))
        if tk:
            vals.append(("Token URL", tk))
        vals.append(("Client ID", clients.replace(",", " or ") + "   (the policy's clients=)" if clients else
                     "the client you registered for Gemini, which the policy's clients= names"))
        vals.append(("Client Secret", "that client's secret (VAREK never needs it)"))
        sc = doc.get("scopes_supported")
        off = isinstance(sc, list) and "offline_access" in sc
        vals.append(("Scopes", "offline_access" + ("" if off else " (the provider doesn't list it; use its own way to "
                                                                  "give a refresh token)") +
                     ", and any scope the provider needs for this audience"))
        cc = doc.get("code_challenge_methods_supported")
        vals.append(("Enable PKCE Support", "on" if isinstance(cc, list) and "S256" in cc else
                     "off, unless the provider supports it (its document doesn't list S256)"))
        am = doc.get("token_endpoint_auth_methods_supported")
        # RFC 8414: left out, it is client_secret_basic
        vals.append(("Use HTTP Basic Authentication", "on" if not isinstance(am, list) or "client_secret_basic" in am
                     else "off"))
    print("  VALUES  to enter in Google's console (the classic app: a Custom MCP Server data store; the new Gemini:\n"
          "          Library > Connectors > Add MCP Server), OAuth 2.0:")
    for k, v in vals:
        print(f"            {k}: {_printable(v, 4200)}")
    print("          and, at the identity provider, the client's redirect URI:")
    print(f"            {GEM_REDIRECT}")
    if doc is None:
        print("  SKIP  the authorization and token URLs" +
              ("" if issuer else " (give --policy POLICY, or --issuer URL and any --audience)"))
    else:
        hosts = sorted({urllib.parse.urlsplit(v).hostname for k, v in vals if k.endswith("URL")})
        print("          The classic app's organization policy must allow these domains: " + ", ".join(hosts))


def check_mcp(a):
    """`varek hooks check --platform chatgpt` (D4) and, v1.58 step 3,
    `--platform gemini` (D4, D9): a route, from outside"""
    gem = a.platform == "gemini"
    u = urllib.parse.urlsplit(a.url)
    issuer, aud, clients = a.issuer, a.audience, None
    if a.policy:                                    # v1.58: the values to enter, and the route, from the policy
        iss, _, _, routes, line = gpt_policy(vdp_path(a), a.policy, a.platform)
        if a.url not in routes.values():
            raise HooksError(f"{a.url}: not a route of {a.policy}", fix="its routes: " + ", ".join(sorted(routes.values())))
        issuer, aud, clients = iss, line["audience"], line["clients"]
    # D4 (a): a default Google Cloud Run URL, where Gemini also sends a Google ID token
    door = gem and (u.hostname or "").endswith(".run.app")
    idt = read_token(a.id_token, "--id-token").decode() if a.id_token else None
    if idt and not door:
        raise HooksError("--id-token goes with a .run.app URL: Gemini sends a Google ID token to no other")
    tok = read_token(a.token) if a.token else None
    results = []

    def res(ok, what, detail=""):
        results.append(ok)
        print(f"  {'PASS' if ok else 'FAIL'}  {what}" + (f": {detail}" if detail else ""))

    def ctx(cert=False):
        c = _tls12(ssl.create_default_context(cafile=a.ca_file) if a.ca_file else ssl.create_default_context())
        if cert:
            c.load_cert_chain(a.client_cert, a.client_key)
        return c

    print(f"varek hooks check --platform {a.platform} {a.url}")
    if u.scheme != "https":
        res(bool(a.allow_http), "the URL is https on port 443", "http" + (" (allowed with --allow-http, for a test)"
                                                                         if a.allow_http else ""))
    else:
        res((u.port or 443) == 443, "the URL is https on port 443", f"port {u.port or 443}")
    if u.query or u.fragment or not u.path.startswith("/") or u.path == "/":
        res(False, "the URL is a route: the base, then a gateway's host and path, with no query", a.url)
    to = a.timeout_ms / 1000.0
    init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "varek-hooks-check", "version": "1"}}}).encode()
    jh = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    targets = []
    if door:
        # what reaches VAREK's front answers with its challenge or its metadata; Google Cloud Run's own refusal doesn't
        md_path = GPT_WELL_KNOWN + u.path
        for what, h in (("no Google ID token", {}),
                        ("an ID token Google didn't sign", {"X-Serverless-Authorization": "Bearer " + _BAD_TOKEN})):
            try:
                st, hd, d, _, _ = gpt_request(a.url, "POST", init, {**jh, **h, "Authorization": "Bearer " + _BAD_TOKEN},
                                              to, ctx(), a.connect)
                s2, _, _, _, _ = gpt_request(a.url, "GET", None, {"Accept": "application/json", **h}, to, ctx(),
                                              a.connect, path=md_path)
                past = ("resource_metadata=" in hd.get("www-authenticate", "") or b"VAREK" in d or
                        b"the policy's gateways" in d or s2 == 200)
                res(st in (401, 403) and s2 in (401, 403) and not past,
                    f"Google Cloud Run refuses a call with {what}, before VAREK (D4: the service requires "
                    "authentication)", f"answered {st} and {s2}" + (
                        ": the call reached VAREK, so anyone can (deploy with --no-allow-unauthenticated)" if past else
                        ": no such service, or its ingress is internal (then run this from inside the VPC)"
                        if st == 404 else ""))
            except ssl.SSLCertVerificationError as e:
                res(False, "the certificate is one a public CA vouches for", e.verify_message or str(e))
            except (OSError, http.client.HTTPException) as e:
                res(False, "the URL answered", f"{type(e).__name__}: {e}")
    elif gem:
        print("  SKIP  the refusal of a call with no Google ID token (not a .run.app URL: Gemini sends none, and the "
              "user's token is the only check, D4 (b))")
    elif a.no_mtls:
        print("  SKIP  the refusal without OpenAI's client certificate (--no-mtls: the reverse proxy doesn't ask for "
              "one, or the Secure MCP Tunnel brings the calls)")
    elif u.scheme == "https":
        try:
            st, _, d, _, _ = gpt_request(a.url, "POST", init, jh, to, ctx(), a.connect)
            res(st in (400, 403, 421, 495, 496), "without OpenAI's client certificate, the connection is refused "
                "(D4: the reverse proxy asks for one that chains to the OpenAI Connectors CA)",
                f"answered {st}: {d[:120].decode('utf-8', 'replace')}")
        except ssl.SSLCertVerificationError as e:
            res(False, "the certificate is one a public CA vouches for", e.verify_message or str(e))
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected) as e:
            res(True, "without OpenAI's client certificate, the connection is refused (D4)", type(e).__name__)
        except (OSError, http.client.HTTPException) as e:
            res(False, "the URL answered", f"{type(e).__name__}: {e}")
    if u.scheme != "https" or a.no_mtls or a.client_cert or (gem and (idt or not door)):
        sa = {"X-Serverless-Authorization": "Bearer " + idt} if idt else {}
        targets.append(("the URL", lambda m, b, h: gpt_request(a.url, m, b, {**h, **sa}, to, ctx(bool(a.client_cert)),
                                                                a.connect, path=pth[0])))
    if a.front:
        targets.append(("the front", lambda m, b, h: gpt_request(a.front, m, b, {"Host": u.netloc, **h}, to,
                                                                  None, None, path=pth[0])))
    if not targets:
        print("  SKIP  the metadata and the 401 challenge (give " +
              ("--id-token FILE, a Google ID token of an account that may invoke the service" if gem else
               "--client-cert and --client-key that the reverse proxy accepts") +
              ", or --front http://127.0.0.1:PORT on the front's host)")
    md = f"{u.scheme}://{u.netloc}{GPT_WELL_KNOWN}{u.path}"
    pth = [u.path]
    for name, go in targets:
        try:
            if name == "the URL" and u.scheme == "https":
                pth[0] = u.path
                st, _, d, _, cert = go("POST", init, jh)
                exp = ssl.cert_time_to_seconds(cert["notAfter"]) if cert and cert.get("notAfter") else 0
                days = (exp - time.time()) / 86400
                res(days > 14, "the certificate is one a public CA vouches for, valid for 14 days or more",
                    f"expires in {days:.0f} days")
            pth[0] = GPT_WELL_KNOWN + u.path
            st, _, d, _, _ = go("GET", None, {"Accept": "application/json"})
            j = _rpc_result(d) if st == 200 else None
            aus = j.get("authorization_servers") if j else None
            ok = (j is not None and j.get("resource") == a.url and isinstance(aus, list) and aus and
                  all(isinstance(x, str) and x.startswith("https://") for x in aus) and
                  (not issuer or aus == [issuer]))
            res(ok, f"{name}: the route's protected-resource metadata names it and the identity provider (RFC 9728)",
                f"{st} {d[:300].decode('utf-8', 'replace')}")
            pth[0] = u.path
            st, hd, d, _, _ = go("POST", init, jh)
            wa = hd.get("www-authenticate", "")
            res(st == 401 and wa.startswith("Bearer ") and f'resource_metadata="{md}"' in wa,
                f"{name}: with no token, 401 and the challenge naming the metadata" +
                ("" if gem else " (ChatGPT signs the user in)"),
                f"{st} {wa[:300]}")
            st, hd, d, _, _ = go("POST", init, {**jh, "Authorization": "Bearer " + _BAD_TOKEN})
            wa = hd.get("www-authenticate", "")
            res(st == 401 and 'error="invalid_token"' in wa and f'resource_metadata="{md}"' in wa,
                f"{name}: with a token no one signed, 401 invalid_token", f"{st} {wa[:300]}")
            if tok is not None and gem and tok.count(b".") != 2:
                res(False, f"{name}: with --token, a call is allowed", "the token is not a JWT: VAREK can't use an "
                    "identity provider whose access tokens are opaque, as Google's own are (D3)")
            elif tok is not None:
                st, hd, d, _, _ = go("POST", init, {**jh, "Authorization": "Bearer " + tok.decode()})
                j = _rpc_result(d)
                res(st == 200 and j is not None and isinstance(j.get("result"), dict),
                    f"{name}: with --token, initialize is answered by the MCP server (the token is the issuer's, "
                    f"for this route{' or the audience=, from a client of clients=' if gem else ''}, and a rule allows "
                    "initialize)", f"{st} {d[:300].decode('utf-8', 'replace')}")
        except ssl.SSLCertVerificationError as e:
            res(False, f"{name}: the certificate is one a public CA vouches for", e.verify_message or str(e))
        except (OSError, http.client.HTTPException) as e:
            res(False, f"{name} answered", f"{type(e).__name__}: {e}")
    if tok is None and targets:
        print("  SKIP  a call with a real token (give --token FILE: a user's access token from the identity "
              "provider, for this route)")
    if gem:
        gemini_values(a, issuer, aud, clients, res)
        print("  NOTE  This can't see Google's settings or your network. Check by hand: " +
              ("only the Gemini service agent may\n        invoke the Google Cloud Run service (gcloud run services "
               "get-iam-policy, and the project's owners and\n        editors); " if door else "") +
              "the MCP server is not also connected directly;\n        it is reachable from VAREK's host only, and "
              "only VAREK holds its credential (docs/install/gemini-enterprise.md,\n        D8, D14).")
    else:
        print("  NOTE  This can't see ChatGPT's settings or your network. Check by hand: the app is connected with this\n"
              "        URL and OAuth only; the MCP server is not also connected directly; the MCP server is reachable\n"
              "        from VAREK's host only, and only VAREK holds its credential (docs/install/chatgpt-enterprise.md,\n"
              "        D8, D13).")
    ok = all(results)
    print(f"varek hooks check: {'PASS' if ok else 'FAIL'} ({sum(results)} of {len(results)})")
    return 0 if ok else 1


# v1.60 step 2: Agent Gateway. What the extension forwards (D8, D9): what VAREK
# reads, and nothing that opens anything (Authorization is not one)
AGW_HEADERS = (":authority", ":path", ":method", ":scheme", "x-forwarded-proto", "content-type", "content-encoding",
               "mcp-method", "mcp-name", "mcp-protocol-version", "mcp-session-id", "traceparent",
               "x-goog-iap-egress-jwt-assertion")
# Google: "Limited to 10 hosts per Authorization Policy", and four policies a gateway, IAP's
# among them. A policy of VAREK's has at most 16 servers, so two are enough.
AGW_HOSTS = 10
AGW_CERT = "/run/varek-agentgw-front/cert.pem"      # where the unit has varek-extproc write its certificate


def agw_secret(path):
    """D6: the secret the extension's metadata holds, as varek-extproc reads it"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise HooksError(f"--secret {path}: {e.strerror}", fix=f"(umask 077; openssl rand -hex 32 > {path})")
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HooksError(f"--secret {path}: not a regular file")
        if st.st_mode & 0o077:
            raise HooksError(f"--secret {path}: mode {stat.S_IMODE(st.st_mode):04o}: others can read it",
                             fix=f"chmod 600 {path}")
        s = fh.read(4096).decode("ascii", "replace").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", s):
        raise HooksError(f"--secret {path}: not 32 to 256 letters, digits, '-' and '_'",
                         fix=f"(umask 077; openssl rand -hex 32 > {path})")
    return s


def agw_policy(vdp, policy):
    """(the gateway's name, the servers' host names) from the policy, as vdp_check reads it"""
    try:
        h, g = (subprocess.run([vdp, policy, what], capture_output=True, text=True, timeout=60)
                for what in ("hook", "gateways"))
    except OSError as e:
        raise HooksError(f"cannot run {vdp}: {e.strerror}")
    except subprocess.TimeoutExpired:
        raise HooksError(f"{vdp} took over 60 s to read {policy}")
    w = h.stdout.split()
    if h.returncode != 0 or g.returncode != 0 or len(w) != 4 or w[:2] != ["hook", "agent-gateway"]:
        err = (h.stderr or g.stderr).strip()
        raise HooksError(f"{policy}: not a policy with a `hook agent-gateway` line" +
                         (f" ({err.splitlines()[-1]})" if err else ""),
                         fix="`hook agent-gateway gateway=projects/PROJECT/locations/REGION/agentGateways/NAME`")
    hosts = []
    for line in g.stdout.splitlines():
        n = urllib.parse.urlsplit(line).hostname
        if n and n not in hosts:
            hosts.append(n)
    if not hosts:
        raise HooksError(f"{policy}: no `mcp gateway` line, so no server to decide for")
    return w[2], hosts


def agw_files(name, service, secret, gateway, hosts):
    """D5 to D9: [(file name, text)]: the AuthzExtension, and the AuthzPolicies that send it the servers' calls"""
    q = json.dumps                              # a JSON string is a YAML one
    loc = gateway.rpartition("/agentGateways/")[0]
    out = [(name + "-extension.yaml",
            "# Google Cloud, Service Extensions: an AuthzExtension. It holds VAREK's secret (D6):\n"
            "# keep this file, and who can view the extension, to those who run VAREK.\n"
            f"name: {q(name)}\nservice: {q(service)}\n"
            "# Never true: with it, a call goes through whenever VAREK can't be asked (D7).\nfailOpen: false\n"
            f'timeout: "2s"\nmetadata:\n  varek_gateway: {q(gateway)}\n  varek_secret: {q(secret)}\n'
            "# What VAREK reads. Authorization isn't here, so no agent's or user's token is sent (D9).\n"
            "forwardHeaders:\n" + "".join(f"- {q(h)}\n" for h in AGW_HEADERS))]
    groups = [hosts[i:i + AGW_HOSTS] for i in range(0, len(hosts), AGW_HOSTS)]
    for i, g in enumerate(groups):
        n = name if i == 0 else f"{name}-{i + 1}"
        out.append((n + "-policy.yaml",
                    "# Google Cloud, Network Security: an AuthzPolicy. It sends VAREK every call to a host that\n"
                    "# starts with one of these names. It names no path: a call to one it left out would go\n"
                    "# through without VAREK being asked (D5).\n"
                    f"name: {q(n)}\ntarget:\n  resources:\n  - {q(gateway)}\npolicyProfile: CONTENT_AUTHZ\n"
                    f"action: CUSTOM\ncustomProvider:\n  authzExtension:\n    resources:\n"
                    f"    - {q(loc + '/authzExtensions/' + name)}\nhttpRules:\n- to:\n    operations:\n    - hosts:\n" +
                    "".join(f"      - prefix: {q(h)}\n        ignoreCase: true\n" for h in g)))
    return out


def check_agw(a):
    """`varek hooks check --platform agent-gateway SERVICE` (D5 to D7)"""
    m = re.fullmatch(r"((?=.{4,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+)", a.url)
    if not m:
        raise HooksError(f"{a.url}: give the service's DNS name, as Cloud DNS resolves it in the gateway's network "
                         "(varek.example.internal); Google connects to its port 443")
    if not a.policy or not a.secret:
        raise HooksError("give --policy POLICY (the Warden's) and --secret FILE (varek-extproc's)")
    if not re.fullmatch(r"[a-z]([a-z0-9-]{0,58}[a-z0-9])?", a.name):
        raise HooksError(f"--name {a.name}: lowercase letters, digits and '-', at most 60")
    secret = agw_secret(a.secret)
    gateway, hosts = agw_policy(vdp_path(a), a.policy)
    files = agw_files(a.name, a.url, secret, gateway, hosts)
    _, project, _, region, _, gw = gateway.split("/")
    print(f"varek hooks check --platform agent-gateway {a.url}")
    print(f"  the policy's gateway: {gateway}\n  its servers: {', '.join(hosts)}")
    if a.out:
        try:
            os.makedirs(a.out, mode=0o700, exist_ok=True)
            for n, text in files:
                fd = os.open(os.path.join(a.out, n), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as fh:
                    os.fchmod(fd, 0o600)
                    fh.write(text)
        except OSError as e:
            raise HooksError(f"--out {a.out}: {e.strerror}")
        w = f"--location={region} --project={project}"
        at = os.path.join(a.out, "")
        print("  WROTE   the files Google Cloud imports, in Google Cloud Shell or with your own gcloud:")
        for i, (n, _) in enumerate(files):
            kind = "service-extensions authz-extensions" if i == 0 else "network-security authz-policies"
            res = a.name if i == 0 else n[:-len("-policy.yaml")]
            print(f"            gcloud {kind} import {res} \\\n              --source={at}{n} {w}")
        print(f"          {files[0][0]} holds the secret: delete the copy once it is imported.")
    else:
        print("  SKIP  the files Google Cloud imports (give --out DIR)")
    to = a.connect or a.url + ":443"
    cert = a.ca_file or AGW_CERT
    if not os.path.isfile(cert):
        raise HooksError(f"{cert}: no such file. The service writes its certificate there when it starts, and this check "
                         "sends the secret to nothing else",
                         fix="start varek-extproc with -write-cert FILE, and name the FILE with --ca-file")
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = a.extproc or os.path.join(here, "varek-extproc")
    try:
        r = subprocess.run([binary, "-check", to, "-gateway", gateway, "-secret", a.secret,
                            "-cert", cert],
                           capture_output=True, text=True, timeout=60)
    except OSError as e:
        raise HooksError(f"cannot run {binary}: {e.strerror}", fix="make varek-extproc, or name it with --extproc")
    except subprocess.TimeoutExpired:
        raise HooksError(f"{binary} -check {to} took over 60 s")
    print(r.stdout, end="")
    if r.stderr.strip():
        print("  FAIL  " + r.stderr.strip())
    print("  NOTE  This can't see Google Cloud's settings or your network. Confirm by hand:\n"
          f"        1. gcloud service-extensions authz-extensions describe {a.name} --location={region} "
          f"--project={project}\n           shows no failOpen: true, and only the headers in {files[0][0]}.\n"
          f"        2. Identity-Aware Proxy guards the same gateway ({gw}), without DRY_RUN, and allows each agent only\n"
          "           the servers and models it needs. Calls VAREK's policy doesn't match are never sent to VAREK.\n"
          "        3. No other extension on this gateway changes requests: Google doesn't say which runs first.\n"
          "        4. A firewall rule lets only the gateway's network attachment reach the service's port 443.\n"
          "        5. An agent's call that the policy refuses is refused, and the Warden's stream has its record.")
    n, good = r.stdout.count("\n  PASS  ") + r.stdout.startswith("  PASS  "), r.returncode == 0
    bad = r.stdout.count("\n  FAIL  ") + r.stdout.startswith("  FAIL  ") + bool(r.stderr.strip())
    print(f"varek hooks check: {'PASS' if good else 'FAIL'} ({n} of {n + bad})")
    return 0 if good else 1


def check(a):
    """`varek hooks check`: what can be checked from outside, and what can't"""
    agw = a.platform == "agent-gateway"
    if agw:
        no = [o for o, v in (("--client-cert", a.client_cert), ("--client-key", a.client_key), ("--no-mtls", a.no_mtls),
                             ("--id-token", a.id_token), ("--audience", a.audience), ("--front", a.front),
                             ("--issuer", a.issuer), ("--tenant", a.tenant),
                             ("--token", a.token), ("--allow-http", a.allow_http)) if v]
        if no:
            raise HooksError(f"{', '.join(no)}: not with --platform agent-gateway")
        return check_agw(a)
    if a.out or a.extproc:
        raise HooksError("--out and --extproc go with --platform agent-gateway")
    gpt_only = [o for o, v in (("--client-cert", a.client_cert), ("--client-key", a.client_key),
                               ("--no-mtls", a.no_mtls)) if v]
    gem_only = [o for o, v in (("--id-token", a.id_token), ("--policy", a.policy), ("--audience", a.audience)) if v]
    both = [o for o, v in (("--front", a.front), ("--connect", a.connect), ("--ca-file", a.ca_file),
                           ("--issuer", a.issuer)) if v]
    if gem_only and a.platform != "gemini":
        raise HooksError(f"{', '.join(gem_only)}: with --platform gemini only")
    if gpt_only and a.platform == "gemini":
        raise HooksError(f"{', '.join(gpt_only)}: with --platform chatgpt only (Gemini presents no client certificate)")
    if a.platform in MCP_FLAG:
        if a.secret or a.tenant:
            raise HooksError(f"--platform {a.platform} takes no --secret or --tenant (give --token FILE to check a call "
                             "with a user's token)")
        if bool(a.client_cert) != bool(a.client_key):
            raise HooksError("give --client-cert and --client-key together")
        if a.front and not a.front.startswith("http://"):
            raise HooksError("--front is the front's own URL on its host, http://127.0.0.1:PORT")
        if a.policy and (a.issuer or a.audience):
            raise HooksError("--policy gives the issuer and the audience: leave --issuer and --audience out")
        return check_mcp(a)
    if gpt_only + both:
        raise HooksError(f"{', '.join(gpt_only + both)}: with --platform chatgpt" +
                         ("" if gpt_only else " or gemini") + " only")
    if a.platform == "copilot":
        if a.secret or a.tenant:
            raise HooksError("--platform copilot takes no --secret or --tenant (give --token FILE to check /validate "
                             "with a real token)")
        return check_copilot(a)
    if a.token:
        raise HooksError("--token goes with --platform copilot, chatgpt or gemini")
    if not a.secret or not a.tenant:
        raise HooksError("give --secret FILE and --tenant UUID (the organization's whsec_ secret and id)")
    key = read_secret(a.secret)
    u = urllib.parse.urlsplit(a.url)
    results = []

    def res(ok, what, detail=""):
        results.append(ok)
        print(f"  {'PASS' if ok else 'FAIL'}  {what}" + (f": {detail}" if detail else ""))

    print(f"varek hooks check {a.url}")
    if u.scheme != "https":
        res(bool(a.allow_http), "the URL is https on port 443 (Anthropic requires it)",
            "http" + (" (allowed with --allow-http, for a test)" if a.allow_http else ""))
    else:
        res((u.port or 443) == 443, "the URL is https on port 443 (Anthropic requires it)", f"port {u.port or 443}")
    body = json.dumps({"type": "prompt", "tenant_id": a.tenant, "request_id": None,
                       "actor": {"type": "user", "id": None, "email_address": None},
                       "source": {"application": "config-test"}, "session_id": None, "model": None,
                       "messages": [], "metadata": {}}, separators=(",", ":"))
    msg_id = "msg_varekcheck_" + uuid.uuid4().hex
    body = body.replace('"request_id":null', '"request_id":' + json.dumps(msg_id)).encode()
    try:
        st, d, ms, cert = post(a.url, key, body, msg_id=msg_id, timeout=a.timeout_ms / 1000.0)
    except ssl.SSLCertVerificationError as e:
        res(False, "the certificate is one a public CA vouches for", e.verify_message or str(e))
        st = None
    except (OSError, http.client.HTTPException) as e:
        res(False, "the endpoint answered", f"{type(e).__name__}: {e}")
        st = None
    if st is not None:
        if u.scheme == "https":
            exp = ssl.cert_time_to_seconds(cert["notAfter"]) if cert and cert.get("notAfter") else 0
            days = (exp - time.time()) / 86400
            res(days > 14, "the certificate is one a public CA vouches for, valid for 14 days or more",
                f"expires in {days:.0f} days")
        ans = None
        try:
            ans = json.loads(d) if len(d) <= ANSWER_MAX else None
        except ValueError:
            pass
        res(st == 200 and isinstance(ans, dict) and ans.get("action") == "allow",
            "a signed connection test (config-test) is answered 200 allow",
            f"{st} {d[:300].decode('utf-8', 'replace')}")
        res(ms <= a.timeout_ms - 1000, f"answered within the timeout less 1 s ({a.timeout_ms - 1000} ms)",
            f"{ms:.0f} ms")
        try:
            st2, d2, _, _ = post(a.url, key, body, sig="v1," + base64.b64encode(b"\0" * 32).decode(),
                                 timeout=a.timeout_ms / 1000.0)
            res(st2 == 401, "a request with a wrong signature is refused (401)", f"{st2}")
            st3, _, _, _ = post(a.url, key, body, sig="", timeout=a.timeout_ms / 1000.0)
            res(st3 == 401, "an unsigned request is refused (401)", f"{st3}")
        except (OSError, http.client.HTTPException) as e:
            res(False, "the refusals of unsigned requests", f"{type(e).__name__}: {e}")
    print("  NOTE  This can't see the organization's settings. In Claude Enterprise, Data and privacy > Inference\n"
          "        hooks, check by hand: When the endpoint fails: Block the request; Enforce verdicts: on;\n"
          "        Requests inspected: 100%; Members: All members; Check prompts and tool calls and Validate\n"
          "        tool calls: on; Check files: off (docs/install/claude-enterprise-hooks.md, D8).")
    ok = all(results)
    print(f"varek hooks check: {'PASS' if ok else 'FAIL'} ({sum(results)} of {len(results)})")
    return 0 if ok else 1


# ---------------------------------------------------------------- the commands

def add_parser(sub, wrap=lambda f: f):
    hp = sub.add_parser("hooks", help="v1.55 to v1.60: Claude Enterprise's inference hooks, Copilot Studio's "
                                      "threat detection, ChatGPT's and Gemini's custom MCP servers: the front, "
                                      "and a check; Google's Agent Gateway: the check",
                        description="v1.55: Claude Enterprise's inference hooks "
                                    "(docs/security/v1.55-claude-enterprise.md, docs/install/claude-enterprise-hooks.md). "
                                    "v1.56: Copilot Studio's external threat detection, with --platform copilot "
                                    "(docs/security/v1.56-copilot-studio.md, docs/install/copilot-studio-hooks.md). "
                                    "v1.57: ChatGPT's custom MCP servers, with --platform chatgpt "
                                    "(docs/security/v1.57-chatgpt-enterprise.md, docs/install/chatgpt-enterprise.md). "
                                    "v1.58: Gemini Enterprise's custom MCP servers, with --platform gemini "
                                    "(docs/security/v1.58-gemini-enterprise.md, docs/install/gemini-enterprise.md). "
                                    "v1.60: Google's Agent Gateway, with check --platform agent-gateway "
                                    "(docs/install/agent-gateway.md); its front is varek-extproc.")
    hs = hp.add_subparsers(dest="hcmd", metavar="<action>")
    hp.set_defaults(fn=lambda a: (hp.print_help(), 0)[1])
    x = hs.add_parser("serve", help="the front: check each frame's signature and time, have the Warden decide it",
                      description="Listen on loopback behind a reverse proxy; for each signed frame, the Warden "
                                  "(warden POLICY --decide-hooks SOCKET) decides. SIGHUP reads the secrets again. "
                                  "With --platform copilot: Copilot Studio's /validate and /analyze-tool-execution "
                                  "under --path, each with its Entra token, which the Warden checks. With --platform "
                                  "chatgpt or gemini: the MCP server ChatGPT or Gemini connects to, one route a gateway; the Warden "
                                  "checks "
                                  "each user's token, decides each call and forwards it.")
    x.add_argument("--platform", choices=("claude", "copilot", "chatgpt", "gemini", "agent-gateway"), default="claude",
                   help="claude (Claude Enterprise, the default), copilot (Copilot Studio), chatgpt or gemini "
                        "(ChatGPT's or Gemini Enterprise's custom MCP servers)")
    x.add_argument("--secret", metavar="FILE", help="Claude Enterprise: the organization's whsec_ secret (mode 600, "
                   "owned by this user); required")
    x.add_argument("--routes-from", metavar="POLICY", help="ChatGPT and Gemini, with a Warden started on its own: its "
                   "policy, "
                   "whose hook line and gateways give the routes and the issuer (read with vdp_check)")
    x.add_argument("--upstream-timeout", type=int, default=None, metavar="S",
                   help="ChatGPT and Gemini: relay the MCP server's answer for this many seconds at most (default 60)")
    x.add_argument("--vdp-check", metavar="BIN", help=argparse_suppress())
    x.add_argument("--previous-secret", metavar="FILE", help="during a rotation, the old secret, also accepted "
                   "while this file is there; write it, then send SIGHUP; remove it, then SIGHUP, to end it")
    x.add_argument("--warden-socket", required=True, metavar="PATH", help="the Warden's --decide-hooks socket")
    x.add_argument("--listen", default="127.0.0.1:8550", help="loopback HOST:PORT (default 127.0.0.1:8550)")
    x.add_argument("--path", default="/", help="the URL's path the hook posts to (default /); Copilot Studio: the "
                   "base URL's path, under which it posts to validate and analyze-tool-execution")
    x.add_argument("--deadline-ms", type=int, default=None,
                   help="answer deny (Copilot: block) at this many ms (default 4000, 1,000 under the Owner's timeout; "
                        "Copilot Studio: 700; ChatGPT and Gemini: 1000, for the token's check, then 503)")
    x.add_argument("--log", metavar="FILE", help="the front's log, a JSON line a request (default: stderr)")
    x.add_argument("--policy", help="start the Warden here, with this policy (else it is started on its own; "
                                    "ChatGPT and Gemini: then give --routes-from)")
    x.add_argument("--streams", metavar="DIR", help="with --policy: the Warden's --hooks-streams")
    x.add_argument("--dry-run", action="store_true", help="with --policy: the Warden's --dry-run (D10)")
    x.add_argument("--warden", metavar="BIN", help=argparse_suppress())
    x.add_argument("--warden-arg", action="append", metavar="ARG",
                   help="with --policy: one more argument for the Warden, written with = when it begins "
                        "with - (--warden-arg=--sign-key --warden-arg=/etc/varek/sign.key)")
    x.set_defaults(fn=wrap(serve))
    x = hs.add_parser("check", help="post a signed connection test to the public URL; check answer, certificate, "
                                    "time and the refusal of unsigned requests (Copilot Studio: of requests with "
                                    "no token or a bad one)")
    x.add_argument("url", help="the URL set in Claude Enterprise (https, port 443); Copilot Studio: the Endpoint "
                               "link, its base URL; Agent Gateway: the DNS name of varek-extproc's host")
    x.add_argument("--platform", choices=("claude", "copilot", "chatgpt", "gemini", "agent-gateway"), default="claude",
                   help="claude (Claude Enterprise, the default), copilot (Copilot Studio), chatgpt or gemini (a "
                        "route, as ChatGPT or Gemini is given it), agent-gateway (Google's Agent Gateway)")
    x.add_argument("--secret", metavar="FILE", help="Claude Enterprise: the organization's whsec_ secret; Agent "
                   "Gateway: varek-extproc's (required)")
    x.add_argument("--client-cert", metavar="FILE", help="ChatGPT: a client certificate the reverse proxy accepts, "
                   "to check the route behind it")
    x.add_argument("--client-key", metavar="FILE", help="ChatGPT: its key")
    x.add_argument("--front", metavar="URL", help="ChatGPT and Gemini: the front's own URL on its host "
                   "(http://127.0.0.1:PORT), "
                   "to check the metadata and the challenge there too")
    x.add_argument("--no-mtls", action="store_true", help="ChatGPT: the reverse proxy asks for no client certificate "
                   "(the Secure MCP Tunnel), so its refusal is not checked")
    x.add_argument("--connect", metavar="HOST:PORT", help="ChatGPT, Gemini and Agent Gateway: connect here instead (one "
                   "node behind a load balancer), still naming the URL's host")
    x.add_argument("--ca-file", metavar="FILE", help="ChatGPT and Gemini: trust this CA for the URL's "
                   "certificate (an internal CA); Gemini: for the issuer's too; Agent Gateway: "
                   f"varek-extproc's own certificate, which it writes with -write-cert (default {AGW_CERT})")
    x.add_argument("--issuer", metavar="URL", help="ChatGPT and Gemini: the metadata must name this "
                   "issuer, the policy's")
    x.add_argument("--policy", help="Agent Gateway: the Warden's policy (required). Gemini: the Warden's policy, for the route, the issuer, the audience and the "
                   "client, to print the values to enter in Google's console (read with vdp_check)")
    x.add_argument("--audience", metavar="VALUE", help="Gemini, without --policy: its audience=, if it has one")
    x.add_argument("--id-token", metavar="FILE", help="Gemini, a .run.app URL: a Google ID token (mode 600) of an "
                   "account that may invoke the service, to check the route behind it")
    x.add_argument("--vdp-check", metavar="BIN", help=argparse_suppress())
    x.add_argument("--out", metavar="DIR", help="Agent Gateway: write the files Google Cloud imports here (the "
                   "extension's holds the secret)")
    x.add_argument("--name", default="varek", help="Agent Gateway: what the extension and the policy are called in "
                   "Google Cloud (default varek)")
    x.add_argument("--extproc", metavar="BIN", help=argparse_suppress())
    x.add_argument("--tenant", metavar="UUID", help="Claude Enterprise: the organization's id, the policy's tenant= "
                                                    "(required)")
    x.add_argument("--token", metavar="FILE", help="Copilot Studio: an Entra access token for the policy's app and "
                                                   "audience (mode 600), to check that /validate answers OK; "
                                                   "ChatGPT and Gemini: a user's access token for the route, to check "
                                                   "a call")
    x.add_argument("--timeout-ms", type=int, default=5000, help="the timeout the Owner set (default 5000)")
    x.add_argument("--allow-http", action="store_true", help="a test against a front with no TLS")
    x.set_defaults(fn=wrap(check))
    return hp


def argparse_suppress():
    import argparse
    return argparse.SUPPRESS


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(prog="varek_hooks.py")
    sub = p.add_subparsers(dest="cmd", metavar="<command>")
    add_parser(sub)
    a = p.parse_args(["hooks"] + (sys.argv[1:] if argv is None else list(argv)))
    try:
        return a.fn(a) or 0
    except HooksError as e:
        print(f"varek hooks: {e}", file=sys.stderr)
        if e.fix:
            print(f"  fix: {e.fix}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
