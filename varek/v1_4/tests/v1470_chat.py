# SPDX-License-Identifier: MIT
"""v1470_chat.py — the chat and the approver's browser, for the approval
relay's tests under the node agent (test_v1340.sh section 20, v1.47 step 5c)
and on a cluster (v1470_kind.sh): a Slack button press, the sign-in link the
relay answers it with, and a browser following that link through the IdP's
sign-in to the relay's callback.

Each is also a function, returning what the command prints (the shared
soak's soak_relay_approver.py imports them, v1.47 step 7).

  v1470_chat.py press RELAY VALUE VERB SECRET RESPONSE_URL
      Slack's request for a button press (varek_VERB, VALUE "RUN:ID"), signed
      v0 with the app's signing secret; prints the relay's HTTP status
  v1470_chat.py link RESPOND_LOG
      the last sign-in link (http(s)://.../login/STATE) answered to a press
  v1470_chat.py browse LOGIN CA [HOST:PORT=ADDR:PORT ...]
      the relay's page, the IdP's sign-in, the callback with the page's
      cookie; prints the callback's status and its text. Each HOST:PORT=
      ADDR:PORT connects to ADDR:PORT for that name (a port-forward), its TLS
      still verified for HOST with CA
"""
import hashlib
import hmac
import html
import http.client
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def press(relay, value, verb, secret, response_url):
    p = {"type": "block_actions", "user": {"id": "U0LEE"}, "response_url": response_url,
         "actions": [{"action_id": "varek_" + verb, "value": value, "type": "button"}]}
    body = urllib.parse.urlencode({"payload": json.dumps(p)}).encode()
    ts = str(int(time.time()))
    sig = "v0=" + hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
    rq = urllib.request.Request(relay.rstrip("/") + "/slack/actions", data=body, headers={
        "Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts,
        "X-Slack-Signature": sig})
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        return op.open(rq, timeout=30).status
    except urllib.error.HTTPError as e:
        return e.code


def link(log):
    try:
        L = [json.loads(ln) for ln in open(log) if ln.strip()]
    except OSError:
        L = []
    m = re.search(r"(https?://\S+/login/[A-Za-z0-9_-]+)", L[-1].get("text", "")) if L else None
    return m[1] if m else ""


class Named(http.client.HTTPSConnection):
    """HTTPS to an address, its certificate verified for a name"""
    def __init__(self, host, port, name, ctx):
        super().__init__(host, port, context=ctx, timeout=30)
        self.name = name

    def connect(self):
        self.sock = self._context.wrap_socket(socket.create_connection((self.host, self.port), self.timeout),
                                              server_hostname=self.name)


def browse(login, ca, maps):
    ctx = ssl.create_default_context(cafile=ca)
    route = dict(m.split("=", 1) for m in maps)

    def get(url, cookie=None):
        u = urllib.parse.urlsplit(url)
        port = u.port or (443 if u.scheme == "https" else 80)
        to = route.get("%s:%d" % (u.hostname, port), "%s:%d" % (u.hostname, port))
        host, _, p = to.rpartition(":")
        if u.scheme == "https":
            c = Named(host, int(p), u.hostname, ctx)
        else:
            c = http.client.HTTPConnection(host, int(p), timeout=30)
        hd = {"Host": u.netloc}
        if cookie:
            hd["Cookie"] = cookie
        c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers=hd)
        r = c.getresponse()
        return r.status, r.headers, r.read().decode("utf-8", "replace")

    st, h, body = get(login)
    if st != 200:
        return "%s %s" % (st, " ".join(re.sub(r"<[^>]+>", " ", body).split()))
    ck = (h.get("Set-Cookie") or "").split(";")[0]
    go = html.unescape(re.search(r'<a href="([^"]+)">Sign in', body)[1])
    st, h, _ = get(go)
    cb = h.get("Location", "")
    if st != 302 or "/callback" not in cb:
        return "idp %s %s" % (st, cb)
    st, h, body = get(cb, ck)
    return "%s %s" % (st, " ".join(re.sub(r"<[^>]+>", " ", html.unescape(body)).split()))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["press"] and len(a) == 6:
        print(press(*a[1:]))
    elif a[:1] == ["link"] and len(a) == 2:
        print(link(a[1]))
    elif a[:1] == ["browse"] and len(a) >= 3:
        print(browse(a[1], a[2], a[3:]))
    else:
        sys.exit(__doc__)
