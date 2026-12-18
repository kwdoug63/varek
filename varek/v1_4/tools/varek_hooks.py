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

Standard library only.
"""
import base64
import hashlib
import hmac
import http.client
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

def ask_warden(path, body, deadline, margin_s):
    """The Warden's answer (bytes) to body, by deadline (time.time()); the
    Warden is told deadline - margin_s, so it refuses unread a frame that
    waited past it. Raises socket.timeout or OSError or ValueError."""
    left = deadline - time.time()
    if left <= 0:
        raise socket.timeout("past the deadline before the Warden was asked")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(left)
        s.connect(path)
        wd = int((deadline - margin_s) * 1000)
        s.sendall(struct.pack("<IIQQ", MAGIC, 0, len(body), wd) + body)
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


# ---------------------------------------------------------------- the server

class Front:
    def __init__(self, a):
        self.a = a
        self.lock = threading.Lock()
        self.keys = []
        self.load_keys()
        self.log_fh = open(a.log, "a", buffering=1) if a.log else sys.stderr
        self.margin = min(0.25, a.deadline_ms / 4000.0)
        self.counts = {"answered": 0, "refused": 0, "by_front": 0}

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
            front.log(event="refused", status=code, why=why, webhook_id=(msg_id or "")[:ID_MAX],
                      peer=self.client_address[0] if self.client_address else "", ms=round((time.time() - t0) * 1e3, 1))
            with front.lock:
                front.counts["refused"] += 1
            self._send(code, (why + "\n").encode(), "text/plain; charset=utf-8")

        def do_GET(self):
            self._refuse(405, "only POST", time.time())

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET

        def do_POST(self):
            t0 = time.time()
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


def serve(a):
    host, _, port = a.listen.rpartition(":")
    host = host.strip("[]")
    if not port.isdigit() or not host:
        raise HooksError(f"--listen {a.listen}: give HOST:PORT")
    if not _loopback(host):
        raise HooksError(f"--listen {a.listen}: the front listens on loopback only",
                         fix="put a reverse proxy with the public certificate in front of it "
                             "(docs/install/claude-enterprise-hooks.md)")
    if not 100 <= a.deadline_ms <= 9900:
        raise HooksError("--deadline-ms takes 100 to 9900 (keep it 1,000 under the timeout the Owner sets)")
    if not a.path.startswith("/"):
        raise HooksError("--path is the URL's path, beginning with /")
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
        try:
            front.load_keys()
            front.log(event="secrets_reloaded", keys=len(front.keys))
        except HooksError as e:
            front.log(event="secrets_reload_refused", why=str(e))

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    signal.signal(signal.SIGHUP, on_hup)
    front.log(event="listening", listen=f"{host}:{srv.server_address[1]}", path=a.path, warden=a.warden_socket,
              deadline_ms=a.deadline_ms, keys=len(front.keys), pid=os.getpid())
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


def check(a):
    """`varek hooks check`: what can be checked from outside, and what can't"""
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
    hp = sub.add_parser("hooks", help="v1.55: Claude Enterprise's inference hooks: the front, and a check",
                        description="v1.55: Claude Enterprise's inference hooks "
                                    "(docs/security/v1.55-claude-enterprise.md, docs/install/claude-enterprise-hooks.md).")
    hs = hp.add_subparsers(dest="hcmd", metavar="<action>")
    hp.set_defaults(fn=lambda a: (hp.print_help(), 0)[1])
    x = hs.add_parser("serve", help="the front: check each frame's signature and time, have the Warden decide it",
                      description="Listen on loopback behind a reverse proxy; for each signed frame, the Warden "
                                  "(warden POLICY --decide-hooks SOCKET) decides. SIGHUP reads the secrets again.")
    x.add_argument("--secret", required=True, metavar="FILE", help="the organization's whsec_ secret (mode 600, "
                   "owned by this user)")
    x.add_argument("--previous-secret", metavar="FILE", help="during a rotation, the old secret, also accepted "
                   "while this file is there; write it, then send SIGHUP; remove it, then SIGHUP, to end it")
    x.add_argument("--warden-socket", required=True, metavar="PATH", help="the Warden's --decide-hooks socket")
    x.add_argument("--listen", default="127.0.0.1:8550", help="loopback HOST:PORT (default 127.0.0.1:8550)")
    x.add_argument("--path", default="/", help="the URL's path the hook posts to (default /)")
    x.add_argument("--deadline-ms", type=int, default=DEADLINE_MS,
                   help="answer deny at this many ms (default 4000; 1,000 under the Owner's timeout)")
    x.add_argument("--log", metavar="FILE", help="the front's log, a JSON line a request (default: stderr)")
    x.add_argument("--policy", help="start the Warden here, with this policy (else it is started on its own)")
    x.add_argument("--streams", metavar="DIR", help="with --policy: the Warden's --hooks-streams")
    x.add_argument("--dry-run", action="store_true", help="with --policy: the Warden's --dry-run (D10)")
    x.add_argument("--warden", metavar="BIN", help=argparse_suppress())
    x.add_argument("--warden-arg", action="append", metavar="ARG",
                   help="with --policy: one more argument for the Warden, written with = when it begins "
                        "with - (--warden-arg=--sign-key --warden-arg=/etc/varek/sign.key)")
    x.set_defaults(fn=wrap(serve))
    x = hs.add_parser("check", help="post a signed connection test to the public URL; check answer, certificate, "
                                    "time and the refusal of unsigned requests")
    x.add_argument("url", help="the URL set in Claude Enterprise (https, port 443)")
    x.add_argument("--secret", required=True, metavar="FILE", help="the organization's whsec_ secret")
    x.add_argument("--tenant", required=True, metavar="UUID", help="the organization's id (the policy's tenant=)")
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
