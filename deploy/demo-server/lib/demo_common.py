# SPDX-License-Identifier: MIT
"""The hosted demo's shared parts: its configuration and its access codes.

Access codes. Each code is 16 characters from Crockford's base32 alphabet
(no I, L, O or U), shown in four groups (K7QM-2XRD-9FHW-TB4N): 80 random
bits from the operating system's generator. Only its SHA-256 is stored, so
someone who reads the store cannot use a code. Each has a note (who it is
for), a number of runs, an expiry, and may be revoked. Typing is forgiving:
case, spaces and dashes don't matter, and O, I and L read as 0, 1 and 1.

The store is one JSON file, written whole (a temporary file, then a rename)
under an exclusive lock, by the web service (a run used) and by
`varek-demo-code` (new, revoke)."""
import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import time

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"     # Crockford base32
CODE_LEN = 16
SCENARIOS = ("secops", "healthcare", "defense")

DEFAULTS = {
    "url": "https://demo.example.org",          # the address visitors use; links and the Origin check
    "listen_host": "127.0.0.1",                 # the web service: Caddy in front, on this host only
    "listen_port": 8080,
    "state_dir": "/srv/varek-demo",             # codes/ (the web service's), runs/ (the runner's); not under
                                                # /var/lib, /var/log or /var/spool, which `varek demo` hides
    "socket": "/run/varek-demo/runner.sock",
    "off_file": "/etc/varek-demo/OFF",          # the kill switch: while it exists, no run starts
    "static_dir": "/opt/varek-demo/static",
    "varek": ["/usr/local/bin/varek"],          # how the runner starts `varek`
    "max_concurrent": 1,                        # runs at once, across all visitors
    "daily_cap": 60,                            # runs a day (UTC), across all visitors
    "run_timeout_s": 600,                       # a run still going after this is stopped
    "keep_hours": 24,                           # each run's folder is deleted after this
    "min_free_mb": 1024,                        # no run starts with less disk free than this
    "session_hours": 8,
    "bad_codes_per_ip_hour": 10,                # wrong codes from one address, an hour
    "bad_codes_per_hour": 200,                  # wrong codes from everyone, an hour
    "default_runs": 5,
    "default_days": 7,
}


def load_config(path=None):
    path = path or os.environ.get("VAREK_DEMO_CONFIG", "/etc/varek-demo/config.json")
    cfg = dict(DEFAULTS)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            cfg.update(json.load(fh))
    if isinstance(cfg["varek"], str):
        cfg["varek"] = [cfg["varek"]]
    return cfg


# --------------------------------------------------------------- codes ---

def new_code():
    raw = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LEN))
    return "-".join(raw[i:i + 4] for i in range(0, CODE_LEN, 4))


def normalize(code):
    """what was typed or pasted, as the code it stands for (None: not a code's shape)"""
    if not isinstance(code, str) or len(code) > 64:
        return None
    s = "".join(ch for ch in code.upper() if ch not in " -\t\r\n")
    s = s.translate(str.maketrans("OIL", "011"))
    if len(s) != CODE_LEN or any(ch not in ALPHABET for ch in s):
        return None
    return s


def code_hash(code):
    n = normalize(code)
    return None if n is None else hashlib.sha256(("varek-demo-code:" + n).encode()).hexdigest()


class Codes:
    """the store: {hash: {note, runs, used, created, expires, revoked, last_used}}"""

    def __init__(self, state_dir):
        self.dir = os.path.join(state_dir, "codes")
        self.path = os.path.join(self.dir, "codes.json")
        self.lock_path = os.path.join(self.dir, "codes.lock")

    @contextlib.contextmanager
    def _locked(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        if os.geteuid() == 0:          # run as root: the lock stays the web service's, as its folder is
            st = os.stat(self.dir)
            os.fchown(fd, st.st_uid, st.st_gid)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _read(self):
        try:
            with open(self.path, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return {}

    def _write(self, data):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        if os.geteuid() == 0:          # run as root: the file stays the web service's, as its folder is
            st = os.stat(self.dir)
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, self.path)

    def add(self, note, runs, days, now=None):
        now = now or time.time()
        code = new_code()
        with self._locked():
            data = self._read()
            data[code_hash(code)] = {"note": note or "", "runs": int(runs), "used": 0, "created": int(now),
                                     "expires": int(now + days * 86400), "revoked": False, "last_used": None}
            self._write(data)
        return code

    def all(self):
        with self._locked():
            return self._read()

    @staticmethod
    def state(rec, now=None):
        now = now or time.time()
        if rec.get("revoked"):
            return "revoked"
        if now >= rec["expires"]:
            return "expired"
        if rec["used"] >= rec["runs"]:
            return "used up"
        return "active"

    def check(self, code, now=None):
        """(hash, record) for a code that may be signed in with (even with its runs used up), else (None, None)"""
        h = code_hash(code)
        if h is None:
            return None, None
        with self._locked():
            rec = self._read().get(h)
        if rec is None or self.state(rec, now) in ("revoked", "expired"):
            return None, None
        return h, rec

    def get(self, h):
        with self._locked():
            return self._read().get(h)

    def use(self, h, now=None):
        """take one run from the code; False when it can't (revoked, expired, used up)"""
        now = now or time.time()
        with self._locked():
            data = self._read()
            rec = data.get(h)
            if rec is None or self.state(rec, now) != "active":
                return False
            rec["used"] += 1
            rec["last_used"] = int(now)
            self._write(data)
        return True

    def give_back(self, h):
        """a run that could not start doesn't count"""
        with self._locked():
            data = self._read()
            rec = data.get(h)
            if rec and rec["used"] > 0:
                rec["used"] -= 1
                self._write(data)

    def revoke(self, code_or_prefix):
        """by the code itself, or by the start of its ID (`list`'s first column, 8 or more characters)"""
        h = code_hash(code_or_prefix)
        with self._locked():
            data = self._read()
            if h is None:
                p = (code_or_prefix or "").strip().lower()
                hits = [k for k in data if len(p) >= 8 and k.startswith(p)]
                h = hits[0] if len(hits) == 1 else None
            if h is None or h not in data:
                return None
            data[h]["revoked"] = True
            self._write(data)
            return data[h]
