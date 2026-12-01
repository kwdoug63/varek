# SPDX-License-Identifier: MIT
"""v1470_standins.py — stand-ins for test_v1470.sh section 3 (v1.47 step 3,
the approval relay): an OpenID Connect provider with the authorization code
flow and PKCE, and Slack's Web API and response URLs, over HTTPS on
localhost (a CA of their own, DIR/ca.pem). Tokens are signed here with the
cryptography package, apart from the C verifier in warden-secrets.

  v1470_standins.py serve DIR      serve; write DIR/port when ready
    /idp/.well-known/openid-configuration   issuer https://localhost:P/idp, with
                                            authorization and token endpoints, S256
    /idp/jwks                               the key
    GET  /idp/authorize    checks the client (DIR/client.json: client_id, secret,
                           redirect_uri), response_type code, S256 and a nonce; the
                           user "signs in" as DIR/user.json (sub, email, groups, ...),
                           or is refused ({"error": ...}); 302 to the redirect URI
                           with a code; each request's parameters to DIR/authorize.log
    POST /idp/token        checks the client's Basic authorization, the code (once),
                           the redirect URI and the PKCE verifier; answers an ID token
                           (aud the client, the nonce, iat now, exp now + 300); each
                           exchange's outcome to DIR/token.log (never the token)
    POST /slack/api/chat.postMessage   Bearer DIR/slack_bot_token; each body to DIR/slack.log, with
                                       the ts answered (ts_answered)
    POST /slack/respond/ANY            each body to DIR/respond.log
"""
import base64, hashlib, http.server, ipaddress, json, os, secrets, ssl, sys, threading, time, urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v1310_as import b64  # noqa: E402

PEM = serialization.Encoding.PEM


def cert(cn, key, issuer, issuer_key, ca, san=None):
    """a certificate Python's strict verification takes (3.13: key
    identifiers, key usage)"""
    import datetime
    t = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(t - datetime.timedelta(minutes=5)).not_valid_after(t + datetime.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                          crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def serve(d):
    ck = ec.generate_private_key(ec.SECP256R1())
    cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "v1470 test CA")])
    open(os.path.join(d, "ca.pem"), "wb").write(cert("v1470 test CA", ck, cn, ck, True).public_bytes(PEM))
    sk = ec.generate_private_key(ec.SECP256R1())
    leaf = cert("localhost", sk, cn, ck, False,
                san=[x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    open(os.path.join(d, "tls.pem"), "wb").write(
        leaf.public_bytes(PEM) + sk.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    key = ec.generate_private_key(ec.SECP256R1())
    n = key.public_key().public_numbers()
    jwks = {"keys": [{"kty": "EC", "kid": "s1", "crv": "P-256", "use": "sig", "alg": "ES256",
                      "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}]}
    codes, lock, ts = {}, threading.Lock(), [1700000000]

    def logj(name, obj):
        with lock, open(os.path.join(d, name), "a") as f:
            f.write(json.dumps(obj) + "\n")

    def mint(claims):
        si = (b64(json.dumps({"alg": "ES256", "typ": "JWT", "kid": "s1"}).encode()) + "." +
              b64(json.dumps(claims).encode())).encode()
        r, s = decode_dss_signature(key.sign(si, ec.ECDSA(hashes.SHA256())))
        return si.decode() + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="application/json", loc=None):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if loc:
                self.send_header("Location", loc)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            base = "https://localhost:%d" % self.server.server_port
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/idp/.well-known/openid-configuration":
                return self._send(200, {"issuer": base + "/idp", "jwks_uri": base + "/idp/jwks",
                                        "authorization_endpoint": base + "/idp/authorize",
                                        "token_endpoint": base + "/idp/token", "response_types_supported": ["code"],
                                        "code_challenge_methods_supported": ["S256"]})
            if u.path == "/idp/jwks":
                return self._send(200, jwks)
            if u.path == "/idp/authorize":
                q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
                logj("authorize.log", q)
                cl = json.load(open(os.path.join(d, "client.json")))
                if q.get("client_id") != cl["client_id"] or q.get("redirect_uri") != cl["redirect_uri"]:
                    return self._send(400, b"unknown client or redirect", "text/plain")
                sep = "&" if "?" in q["redirect_uri"] else "?"
                st = urllib.parse.quote(q.get("state", ""), safe="")
                if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256" or \
                        not q.get("code_challenge") or not q.get("nonce"):
                    return self._send(302, loc=q["redirect_uri"] + sep + "error=invalid_request&state=" + st)
                user = json.load(open(os.path.join(d, "user.json")))
                if "error" in user:
                    return self._send(302, loc=q["redirect_uri"] + sep + "error=" + user["error"] + "&state=" + st)
                code = secrets.token_urlsafe(24)
                with lock:
                    codes[code] = {"client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
                                   "challenge": q["code_challenge"], "nonce": q["nonce"], "user": user,
                                   "base": base}
                return self._send(302, loc=q["redirect_uri"] + sep + "code=" + code + "&state=" + st)
            return self._send(404, b"", "text/plain")

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/idp/token":
                f = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
                cl = json.load(open(os.path.join(d, "client.json")))
                auth = self.headers.get("Authorization", "")
                want = "Basic " + base64.b64encode(("%s:%s" % (cl["client_id"], cl["secret"])).encode()).decode()

                def no(why):
                    logj("token.log", {"ok": False, "why": why})
                    return self._send(400, {"error": "invalid_grant", "error_description": why})
                if auth != want:
                    return no("client authentication")
                with lock:
                    c = codes.pop(f.get("code", ""), None)
                if c is None:
                    return no("unknown or used code")
                if f.get("grant_type") != "authorization_code" or f.get("redirect_uri") != c["redirect_uri"]:
                    return no("grant type or redirect URI")
                v = f.get("code_verifier", "")
                if b64(hashlib.sha256(v.encode()).digest()) != c["challenge"]:
                    return no("PKCE verifier")
                t = int(time.time())
                claims = {"iss": c["base"] + "/idp", "aud": c["client_id"], "iat": t, "exp": t + 300,
                          "nonce": c["nonce"], "jti": "jti-" + secrets.token_hex(8)}
                claims.update(c["user"])
                logj("token.log", {"ok": True, "sub": claims.get("sub"), "nonce": c["nonce"]})
                return self._send(200, {"id_token": mint(claims), "access_token": secrets.token_urlsafe(16),
                                        "token_type": "Bearer", "expires_in": 300})
            if u.path == "/slack/api/chat.postMessage":
                tok = open(os.path.join(d, "slack_bot_token")).read().strip()
                if self.headers.get("Authorization") != "Bearer " + tok:
                    return self._send(200, {"ok": False, "error": "invalid_auth"})
                with lock:
                    ts[0] += 1
                    t = "%d.000100" % ts[0]
                logj("slack.log", dict(json.loads(body), ts_answered=t))
                return self._send(200, {"ok": True, "channel": json.loads(body).get("channel"), "ts": t})
            if u.path.startswith("/slack/respond/"):
                logj("respond.log", json.loads(body))
                return self._send(200, b"ok", "text/plain")
            return self._send(404, b"", "text/plain")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(os.path.join(d, "tls.pem"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    open(os.path.join(d, "port.tmp"), "w").write("%d\n" % srv.server_port)
    os.rename(os.path.join(d, "port.tmp"), os.path.join(d, "port"))
    srv.serve_forever()


if __name__ == "__main__":
    serve(sys.argv[2])
