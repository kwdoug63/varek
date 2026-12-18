#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""fuzz_v1550_front.py — v1.55 step 2: the front's signature check and its
framing (docs/security/v1.55-claude-enterprise.md, D7; Threats: "a bug there
could pass an unsigned frame to the Warden").

  1. verify(): random keys, ids, timestamps and bodies, each signed and then
     changed in one way (a bit of the body, the id or the time; another key;
     another scheme; malformed base64; the right value among wrong ones; the
     previous key; a time past 300 s). verify() must accept exactly the
     unchanged ones within the time, and never raise.
  2. The framing: a live front, its Warden a stand-in that records every body
     it is handed. Random raw HTTP requests (methods, paths, Content-Length
     missing, doubled, short, long or not a number, chunked well and badly,
     both lengths at once, headers missing or doubled, signatures good, bad
     or absent). The stand-in must be handed exactly the requests that were
     well-formed and signed, each once, byte for byte, and the front must
     still answer at the end.

    fuzz_v1550_front.py [--iterations N] [--requests M] [--seed S]
"""
import argparse
import base64
import hashlib
import hmac
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import varek_hooks  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--iterations", type=int, default=20000)
ap.add_argument("--requests", type=int, default=1500)
ap.add_argument("--seed", type=int, default=None)
a = ap.parse_args()
seed = a.seed if a.seed is not None else int.from_bytes(os.urandom(4), "big")
R = random.Random(seed)
bad = []


def rbytes(n):
    return bytes(R.getrandbits(8) for _ in range(n))


def rid():
    alphabet = "".join(chr(c) for c in range(0x21, 0x7F))
    return "".join(R.choice(alphabet) for _ in range(R.randint(1, 40)))


# ---- 1. verify() ----
now = time.time()
counts = {"accepted": 0, "refused": 0}
for i in range(a.iterations):
    k1, k2 = rbytes(R.randint(16, 64)), rbytes(R.randint(16, 64))
    mid, body = rid(), rbytes(R.randint(0, 300))
    ts = str(int(now) + R.randint(-280, 280))
    good = varek_hooks.sign(k1, mid, ts, body)
    m = R.randrange(13)
    keys, sigs, want, b, i_, t_ = [k1], good, True, body, mid, ts
    if m == 1 and body:
        j = R.randrange(len(body))
        b = body[:j] + bytes([body[j] ^ (1 << R.randrange(8))]) + body[j + 1:]
        want = False
    elif m == 2:
        i_ = mid + R.choice("x.-_")
        want = False
    elif m == 3:
        t_ = str(int(ts) + R.choice((-1, 1)))
        want = False
    elif m == 4:
        keys, want = [k2], False
    elif m == 5:
        sigs, want = "v2," + good[3:], False
    elif m == 6:
        sigs, want = "v1," + good[3:-2] + "!!", False
    elif m == 7:
        sigs = " ".join([varek_hooks.sign(k2, mid, ts, body), good, "v1,AAAA"][R.randrange(3):] or [good])
        want = good in sigs.split(" ")
    elif m == 8:
        keys = [k2, k1]                     # the previous secret, during a rotation
    elif m == 9:
        t_ = str(int(now) + R.choice((-1, 1)) * R.randint(301, 10 ** 6))
        sigs, want = varek_hooks.sign(k1, mid, t_, body), False
    elif m == 10:
        sigs, want = good[:-R.randint(1, 8)], False
    elif m == 11:
        sigs, want = "", False
    elif m == 12:
        i_, want = mid + " ", False
    try:
        ok, why = varek_hooks.verify(keys, i_, t_, sigs, b, now=now)
    except Exception as e:  # noqa: BLE001
        bad.append(f"verify raised {type(e).__name__}: {e} (mutation {m})")
        continue
    counts["accepted" if ok else "refused"] += 1
    if ok != want:
        bad.append(f"verify {'accepted' if ok else 'refused'} mutation {m}: id {i_!r} ts {t_} sigs {sigs[:60]!r} ({why})")
        if len(bad) > 20:
            break
print(f"  verify: {a.iterations} cases, {counts['accepted']} accepted, {counts['refused']} refused, "
      f"{len([x for x in bad if x.startswith('verify')])} wrong")

# ---- 2. the framing, against a live front ----
work = tempfile.mkdtemp(prefix="v1550fz.")
os.chmod(work, 0o700)
wsock = os.path.join(work, "w.sock")
seen = []
seen_lock = threading.Lock()
ls = socket.socket(socket.AF_UNIX)
ls.bind(wsock)
ls.listen(64)


def stand_in():
    while True:
        try:
            c, _ = ls.accept()
        except OSError:
            return
        try:
            h = b""
            while len(h) < 24:
                x = c.recv(24 - len(h))
                if not x:
                    break
                h += x
            magic, _, n, _ = struct.unpack("<IIQQ", h)
            d = b""
            while len(d) < n:
                x = c.recv(n - len(d))
                if not x:
                    break
                d += x
            with seen_lock:
                seen.append(d)
            ans = b'{"action":"allow"}'
            c.sendall(struct.pack("<I", len(ans)) + ans)
        except (OSError, struct.error):
            pass
        finally:
            c.close()


threading.Thread(target=stand_in, daemon=True).start()
key = rbytes(32)
sec = os.path.join(work, "secret")
with open(os.open(sec, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as fh:
    fh.write("whsec_" + base64.b64encode(key).decode() + "\n")
s0 = socket.socket()
s0.bind(("127.0.0.1", 0))
port = s0.getsockname()[1]
s0.close()
log = os.path.join(work, "front.log")
fp = subprocess.Popen([sys.executable, os.path.join(HERE, "tools", "varek_hooks.py"), "serve", "--secret", sec,
                       "--warden-socket", wsock, "--listen", f"127.0.0.1:{port}", "--path", "/hook",
                       "--log", log], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        break
    except OSError:
        time.sleep(0.05)


def exchange(raw):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        s.sendall(raw)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            x = s.recv(65536)
            if not x:
                break
            out += x
        return out
    except OSError:
        return b""
    finally:
        s.close()


def chunked(body, good=True):
    out, i = b"", 0
    while i < len(body):
        n = R.randint(1, 64)
        part = body[i:i + n]
        out += b"%x" % len(part) + (b";ext=1" if R.random() < 0.2 else b"") + b"\r\n" + part + b"\r\n"
        i += n
    if not good:
        k = R.randrange(4)
        if k == 0:
            return out + b"zz\r\n"                      # not hex
        if k == 1:
            return out[:-2] + b"0\r\n\r\n" if out else b"5\r\nab\r\n0\r\n\r\n"   # cut short
        if k == 2:
            return out                                   # no last chunk
        return b"1" * 40 + b"\r\n"                       # a size line too long
    return out + b"0\r\n" + (b"X-T: 1\r\n" if R.random() < 0.2 else b"") + b"\r\n"


sent_good = []
classes = {}
for i in range(a.requests):
    body = (b'{"type":"tool_call","n":%d,"r":"' % i) + base64.b64encode(rbytes(R.randint(0, 200))) + b'"}'
    mid, ts = f"msg_fz_{seed}_{i}", str(int(time.time()))
    sig = varek_hooks.sign(key, mid, ts, body)
    method, path, frame_ok, sig_ok = "POST", "/hook", True, True
    hdrs = [("webhook-id", mid), ("webhook-timestamp", ts), ("webhook-signature", sig)]
    k = R.randrange(16)
    payload = body
    if k == 0:
        method, frame_ok = R.choice(["GET", "PUT", "DELETE", "OPTIONS"]), False
    elif k == 1:
        path, frame_ok = R.choice(["/", "/hook/", "/hookx", "/HOOK"]), False
    elif k == 2:
        hdrs.append(("Content-Length", str(len(body))))
        hdrs.append(("Content-Length", str(len(body))))
        frame_ok = False
    elif k == 3:
        hdrs.append(("Content-Length", str(len(body) + R.randint(1, 50))))   # longer than sent: cut short
        frame_ok = False
    elif k == 4:
        hdrs.append(("Content-Length", R.choice(["-1", "1e3", "0x10", "", " ", "99999999999999999"])))
        frame_ok = False
    elif k == 5:
        hdrs.append(("Transfer-Encoding", "chunked"))
        payload = chunked(body, good=True)
    elif k == 6:
        hdrs.append(("Transfer-Encoding", "chunked"))
        payload, frame_ok = chunked(body, good=False), False
    elif k == 7:
        hdrs.append(("Transfer-Encoding", "chunked"))
        hdrs.append(("Content-Length", str(len(body))))
        payload, frame_ok = chunked(body, good=True), False
    elif k == 8:
        hdrs.append(("Transfer-Encoding", R.choice(["gzip", "chunked, gzip", "identity"])))
        frame_ok = False
    elif k == 9:
        drop = R.choice(["webhook-id", "webhook-timestamp", "webhook-signature"])
        hdrs = [h for h in hdrs if h[0] != drop]
        hdrs.append(("Content-Length", str(len(body))))
        sig_ok = False
    elif k == 10:
        hdrs = [(n, v if n != "webhook-signature" else varek_hooks.sign(rbytes(32), mid, ts, body)) for n, v in hdrs]
        hdrs.append(("Content-Length", str(len(body))))
        sig_ok = False
    elif k == 11:
        hdrs.append(("Content-Length", str(len(body))))
        j = R.randrange(len(body))
        payload = body[:j] + bytes([body[j] ^ 1]) + body[j + 1:]           # signed, then changed
        sig_ok = False
    elif k == 12:
        old = str(int(time.time()) - R.randint(301, 5000))
        hdrs = [(n, v) for n, v in hdrs if n not in ("webhook-timestamp", "webhook-signature")]
        hdrs += [("webhook-timestamp", old), ("webhook-signature", varek_hooks.sign(key, mid, old, body)),
                 ("Content-Length", str(len(body)))]
        sig_ok = False
    elif k == 13:
        hdrs.append(("Content-Length", str(len(body))))
        payload = body                                   # well-formed, signed
    elif k == 14:
        hdrs = [(n, v if n != "webhook-signature" else "v1,AAAA " + v + " v2,zz") for n, v in hdrs]
        hdrs.append(("Content-Length", str(len(body))))  # several values, one right
    else:
        raw = rbytes(R.randint(1, 400))                  # not HTTP at all
        exchange(raw)
        classes["garbage"] = classes.get("garbage", 0) + 1
        continue
    if not any(n.lower() in ("content-length", "transfer-encoding") for n, _ in hdrs) and frame_ok:
        hdrs.append(("Content-Length", str(len(body))))
    if R.random() < 0.3:
        hdrs = [(n.upper() if R.random() < 0.5 else n, v) for n, v in hdrs]   # header names in any case
    raw = f"{method} {path} HTTP/1.1\r\nHost: x\r\n".encode() + \
        b"".join(f"{n}: {v}\r\n".encode() for n, v in hdrs) + b"\r\n" + payload
    out = exchange(raw)
    good = frame_ok and sig_ok and method == "POST"
    classes[k] = classes.get(k, 0) + 1
    st = out.split(b" ", 2)[1] if out.startswith(b"HTTP/1.1 ") else b"?"
    if good:
        sent_good.append(body)
        if st != b"200":
            bad.append(f"request {i} (kind {k}) well-formed and signed, answered {st!r}")
    elif st == b"200" and b'"action":"deny"' not in out.split(b"\r\n\r\n", 1)[-1]:
        bad.append(f"request {i} (kind {k}) not well-formed or not signed, answered 200 without a deny: {out[:200]!r}")
    if len(bad) > 20:
        break
time.sleep(0.3)
final = exchange(b"POST /hook HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
fp.terminate()
fp.wait(10)
ls.close()
with seen_lock:
    got = list(seen)
if sorted(got) != sorted(sent_good):
    extra = [x for x in got if x not in sent_good]
    missing = [x for x in sent_good if x not in got]
    bad.append(f"the Warden was handed {len(got)} bodies, {len(sent_good)} were signed and well-formed: "
               f"{len(extra)} it should not have had, {len(missing)} it should have")
if not final.startswith(b"HTTP/1.1 401"):
    bad.append(f"the front did not answer at the end: {final[:100]!r}")
print(f"  framing: {a.requests} requests, {len(sent_good)} well-formed and signed, the Warden handed "
      f"{len(got)}; kinds {dict(sorted(classes.items(), key=str))}")
subprocess.run(["rm", "-rf", work])
for b_ in bad[:20]:
    print("  BAD   " + b_)
print(f"fuzz_v1550_front: {'FAIL' if bad else 'PASS'} (seed {seed})")
sys.exit(1 if bad else 0)
