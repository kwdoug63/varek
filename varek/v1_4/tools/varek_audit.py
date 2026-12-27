#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
varek_audit.py — re-check a saved Warden verdict stream against its policy
(v1.15), and verify that the stream is the one the Warden wrote (v1.16).

Every file open the Warden authorized carries a certificate (the deciding rule
and a witness), which the Warden's in-line checker accepted before the open
took effect. This tool repeats that check later, from the saved stream and the
policy file alone:

  1. The stream is authenticated as varek_cyclonedx.py does (run id, gap-free
     seq, run_end count, and from v1.16 the hash chain), so the supervised
     AGENT cannot have added, dropped or forged a record.
  1a. v1.16, against whoever HOLDS the log: with --pubkey (the Warden's
     --sign-key public half, from tools/varek_keygen), every signature in the
     stream must verify under that key, and a complete stream must end in a
     signed run_end. Nobody without the private key can then alter, add,
     remove or reorder a record before the last signature, or cut the stream
     short. With --anchor (the Warden's --anchor file, kept where the log's
     holder cannot rewrite it), every signed record in the stream must appear
     in the anchor and every anchored record of this run must appear in the
     stream: history that reached the anchor cannot be rewritten even by the
     key holder. v1.41: the stream says its format in run_start ("log"):
     chain-2 (SHA-384 chain, ECDSA P-384 signatures, the Warden from v1.41) or
     chain-1 (SHA-256, Ed25519, v1.16 to v1.40); both are checked.
     Signatures are verified through the `cryptography` package on the host's
     OpenSSL (tools/varek_ed25519.py), so on a host in FIPS mode by the FIPS
     140-3 validated module. (Through v1.40 they were verified by a pure-Python
     Ed25519, separate from the library that made them; now the Warden signs
     and this verifies with the same validated library, as FIPS requires.)
  2. The policy file given here must hash to the policy_sha256 in run_start:
     the certificates are checked against exactly the text the Warden used.
  3. The only authorizations are certified file opens and the agent's one
     launch exec: any other record that reads ALLOW fails the audit.
  4. Every authorized file open must carry a certificate the checker accepted
     in-line ("check":"ok"), and every such certificate is re-checked now by
     the certificate checker (tools/vdp_cert_check, the same small program the
     Warden runs; it shares no code with the decision procedure).
  5. A stream from the test-only fault-injected Warden is refused.
  6. v1.24, host names: a view the Warden served for /etc/hosts,
     /etc/resolv.conf, /etc/nsswitch.conf or /etc/host.conf (no file opened, so no
     certificate) is accepted only for that path, a read-only open, in a run
     whose policy has host name rules. A connect decided with the resolution
     table must name every candidate it was decided over: each name bound to
     the address dialed by the latest resolution record before it (current, or
     in grace), every name such a record binds to that address present, and no
     host rule before the deciding one holding on any other candidate (the
     checker's own matchers).
  7. v1.25: a connect or send with rule dns_stub (to the Warden's own stub
     resolver, in the agent's network namespace) is accepted only to the stub
     address run_start names. The stub's dns_question records: run_start's
     wildcard budgets are the policy file's; each name charged to a wildcard
     rule is charged once and within its rule's names, rate (60 s) and label
     budgets; budget refusals and questions no rule allows are NXDOMAIN and
     charge nothing; every name looked up on demand was asked for first; a
     NOERROR answer carries only addresses the name's latest resolution lists.
  8. v1.26, the egress proxy: with `proxy on`, a name host rules allow only
     on proxied ports is answered with its synthetic address (A) or no data,
     never looked up or charged; every synthetic_address record gives such a
     name the next address of 198.18.0.0/15, each name and address once; and
     no connect to a synthetic address is dialed. A connect on a proxied
     port is handed to the proxy only as the policy allows; every name:port
     the proxy read is decided once, for a hand-off, and certified when
     allowed, dialing only an address of the name; every connection passed
     to the proxy has one proxy_close after it.

Exit 0 only if all of these hold. The verdict stream is the Warden's stderr
(`warden policy -- agent 2> verdicts.log`). The report's "integrity" line says
how far the stream is protected against its holder: "none" (pre-1.16),
"chain" (edits caught only if the editor did not recompute the chain),
"signed, key not pinned" (pass --pubkey to rely on it), "signed" and
"signed, anchored".

v1.36 (D9): the stream is read once, and no record is kept once the checks
have seen it: the audit's memory is bounded by the policy and the plan, not
by the stream. A stream the node agent rotated is given as its segments, in
order (NAME.jsonl NAME.jsonl.2 ...), or put together in one file.

Usage:
  varek_audit.py --policy POLICY --checker tools/vdp_cert_check
                 [--pubkey KEY.pub|HEX | --node-keys LIST] [--anchor ANCHOR] VERDICTS.LOG [SEGMENT ...]

v1.36 step 9 (D10): under the node agent each node signs with its own key,
listed in the cluster as a VarekNodeKey. --node-keys takes that list
(kubectl get vareknodekeys -o json) in place of --pubkey: the stream's key
must be the one listed for the node its run_start names, and not one
retired before the run began (a key is retired when the node's next is
admitted, at that one's creationTimestamp). The run began when the anchor
host received its run_start, if --anchor holds that; else when run_start
says, by the node's own clock, as the report says.
"""

import argparse
import bisect
import collections
import datetime
import hashlib
import ipaddress
import json
import os
import pickle
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from varek_cyclonedx import StreamError, _iter_log, _version_at_least, LOG_SIG_DOMAIN, LOG_CHAIN_FORMAT, \
    CRED_EVENTS, log_format, pubkey_from_hex  # noqa: E402
import varek_ed25519  # noqa: E402

# Record rules for an authorized file open (the policy decided ALLOW).
AUTHORIZED_OPEN_RULES = ("resolved_fd_injection", "allowed_open_failed", "injection_failed",
                         "open_not_found")   # v1.27: a missing file where the policy allows the read
# v1.17.0: metadata and link lookups (stat, access, readlink) are decided like a
# read-only open and certified the same way.
META_ACTIONS = ("file.stat", "file.access", "file.readlink")
META_RULES = ("metadata_answered", "metadata_not_found", "metadata_failed")
# v1.21: decided connections. Every net.connect the policy allowed carries a
# certificate for the destination the Warden dialed ("resolved": a.b.c.d:port,
# [IPv6]:port or unix:<path>), whatever became of the dial.
CONNECT_RULES = ("dialed_fd_injection", "dialed_in_progress", "dial_failed",
                 "injection_failed", "requester_gone", "already_connected",
                 "socket_option_failed", "too_many_pending", "dialed_descriptor_replaced")
# v1.24: while a policy has host name rules, a read-only open of these paths is
# answered with a view the Warden wrote (no file is opened, so there is no
# certificate): rule -> the path it answers.
VIEW_RULES = {"hosts_view": "/etc/hosts", "resolv_view": "/etc/resolv.conf",
              "nsswitch_view": "/etc/nsswitch.conf", "hostconf_view": "/etc/host.conf",
              "netsvc_view": "/etc/netsvc.conf", "svc_view": "/etc/svc.conf"}
# v1.26.1: in inspecting mode, the trust views: rule -> the paths it answers
TRUST_VIEW_RULES = {"trust_view": ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                                   "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem",
                                   "/etc/varek/run-bundle.pem"),
                    "run_ca_view": ("/etc/varek/run-ca.pem",),
                    "trust_store_view": ("/etc/varek/run-trust.p12",)}
O_CREAT, O_TRUNC = 0o100, 0o1000

# v1.36 (D9): the audit reads the stream once and keeps no record once its
# checks have seen it. What it keeps is bounded by the policy and the plan
# (names, rules, the plan's steps), by what the Warden itself bounds
# (the sub-agents it holds at once, SUB_MAX: v1.36 step 12, each dropped at
# its subagent_ended), and by what is open at a time (connections not yet
# closed, launches not yet settled); the rows it asks the checker about wait
# on disk; each section of the problems keeps the first PROBLEMS_SHOWN (the
# report prints no more) and counts the rest.
PROBLEMS_SHOWN = 50


class Section:
    """One check's problems, in the order the check finds them."""

    def __init__(self):
        self.items, self.n = [], 0

    def append(self, p):
        self.n += 1
        if len(self.items) < PROBLEMS_SHOWN:
            self.items.append(p)

    def clear(self):
        self.items, self.n = [], 0

    def __len__(self):
        return self.n

    def __iter__(self):
        return iter(self.items)


class Problems:
    """The audit's problems: its sections in the order the checks report."""

    def __init__(self, names):
        self.order = list(names)
        self.secs = {n: Section() for n in self.order}

    def __getitem__(self, name):
        return self.secs[name]

    def before(self, name):
        """How many problems the sections before this one hold."""
        return sum(len(self.secs[n]) for n in self.order[:self.order.index(name)])

    def __len__(self):
        return sum(len(s) for s in self.secs.values())

    def shown(self):
        out = []
        for n in self.order:
            out += self.secs[n].items
            if len(out) >= PROBLEMS_SHOWN:
                break
        return out[:PROBLEMS_SHOWN]


class IdSet:
    """A set of integers kept as intervals: small while the ids come close to
    in order (connection ids 1, 2, 3, ..., some still open). v1.36 step 11
    (review): ids scattered over more than IDSET_INTERVALS intervals are kept
    as a set instead (as large, but each added in constant time)."""

    def __init__(self):
        self.lo, self.hi = [], []
        self.big = None

    def __contains__(self, x):
        if self.big is not None:
            return x in self.big
        i = bisect.bisect_right(self.lo, x) - 1
        return i >= 0 and x <= self.hi[i]

    def add(self, x):
        if self.big is not None:
            self.big.add(x)
            return
        if x in self:
            return
        i = bisect.bisect_right(self.lo, x)
        left = i > 0 and self.hi[i - 1] == x - 1
        right = i < len(self.lo) and self.lo[i] == x + 1
        if left and right:
            self.hi[i - 1] = self.hi[i]
            del self.lo[i], self.hi[i]
        elif left:
            self.hi[i - 1] = x
        elif right:
            self.lo[i] = x
        elif len(self.lo) >= IDSET_INTERVALS:
            self.big = {v for l, h in zip(self.lo, self.hi) for v in range(l, h + 1)}
            self.big.add(x)
            self.lo, self.hi = [], []
        else:
            self.lo.insert(i, x)
            self.hi.insert(i, x)

    def __len__(self):
        if self.big is not None:
            return len(self.big)
        return sum(h - l + 1 for l, h in zip(self.lo, self.hi))

    def __bool__(self):
        return bool(self.big) if self.big is not None else bool(self.lo)

    def is_range(self, a, b):
        """exactly a..b"""
        if self.big is not None:
            return len(self.big) == b - a + 1 and min(self.big) == a and max(self.big) == b
        return self.lo == [a] and self.hi == [b]


IDSET_INTERVALS = 4096
DNS_BATCH = 4096                         # the stub's records held before their names are asked
DNS_NAMES_KEPT = 65536                   # the names whose rules are kept


class Spool:
    """Rows to ask the checker, and what each row was asked for, on disk
    until the stream has been read."""

    def __init__(self):
        self.n = 0
        self.rows = tempfile.TemporaryFile("w+", encoding="ascii")
        self.ctx = tempfile.TemporaryFile("w+b")

    def add(self, row, ctx):
        self.rows.write(row + "\n")
        pickle.dump(ctx, self.ctx)
        self.n += 1

    def __len__(self):
        return self.n

    def contexts(self):
        self.ctx.seek(0)
        for _ in range(self.n):
            yield pickle.load(self.ctx)

    def ask(self, checker, policy, mode, extra=()):
        """Run the checker's mode over the rows. Returns (ok, its answers in a
        file, how many, stderr): "holds" answers one word a row, "batch" one
        JSON object a line. v1.42: extra, the grant files a batch's rows may
        name."""
        self.rows.flush()
        self.rows.seek(0)
        out = tempfile.TemporaryFile("w+", encoding="utf-8", errors="surrogateescape")
        err = tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace")
        extra, lst = list(extra), None
        if len(extra) > 64:              # v1.42 step 9: a long run's grants, named in a file (batch @LIST)
            lst = tempfile.NamedTemporaryFile("w", suffix=".grants", encoding="utf-8", errors="surrogateescape",
                                              delete=False)
            lst.write("".join(f + "\n" for f in extra))
            lst.close()
            extra = ["@" + lst.name]
        try:
            rc = subprocess.run([checker, policy, mode, *extra], stdin=self.rows, stdout=out, stderr=err).returncode
        finally:
            if lst is not None:
                os.unlink(lst.name)
        out.seek(0)
        err.seek(0)
        n = 0
        for line in out:
            n += len(line.split()) if mode == "holds" else (1 if line.strip() else 0)
        out.seek(0)
        return rc == 0, out, n, err.read()


def spool_words(fh):
    for line in fh:
        yield from line.split()


class Delay:
    """v1.36 (D9): the records after the last signature of a signed stream
    (or, anchored without a key, after the last record the anchor holds),
    held until the next one seals them: an incomplete stream is audited only
    as far as that. Past HOLD in memory they wait on disk."""

    HOLD = 4096

    def __init__(self):
        self.mem, self.disk, self.ndisk = [], None, 0

    def put(self, item):
        if len(self.mem) < self.HOLD and not self.ndisk:
            self.mem.append(item)
            return
        if self.disk is None:
            self.disk = tempfile.TemporaryFile("w+b")
        pickle.dump(item, self.disk)
        self.ndisk += 1

    def take(self):
        yield from self.mem
        if self.ndisk:
            self.disk.seek(0)
            for _ in range(self.ndisk):
                yield pickle.load(self.disk)
            self.disk.close()
        self.mem, self.disk, self.ndisk = [], None, 0


class Resolutions:
    """v1.24: the resolution records so far: each name's latest, and the
    latest of all (the Warden's table generation)."""

    def __init__(self):
        self.latest, self.last = {}, None

    def add(self, r):
        if isinstance(r.get("name"), str):
            self.latest[r["name"]] = r
            self.last = r

    def of(self, name):
        return self.latest.get(name) if isinstance(name, str) else None


class Count:
    """How many decision records a check has seen, where a check of the
    whole list only asked how many (check_plan_gate)."""

    def __init__(self, n=0):
        self.n = n

    def __len__(self):
        return self.n

    def __bool__(self):
        return self.n > 0


def _addr_of(dest):
    """The address part of a numeric destination: a.b.c.d:port -> a.b.c.d,
    [IPv6]:port -> IPv6."""
    host = dest.rsplit(":", 1)[0]
    return host[1:-1] if host.startswith("[") else host


DEFAULT_NAMES, DEFAULT_RATE, DEFAULT_LABEL = 256, 30, 63    # the Warden's, v1.25


STUB = "127.53.53.53:53"          # the Warden's stub resolver (warden_stub.inc.c)


def stub_of(rs):
    """v1.34 step 4: the stub's address in this run. Under the node agent the
    namespace is the pod's, which its containers share, so the stub takes
    the first address free from 127.53.53.53 to 127.53.53.254 (run_start
    says which); a run the Warden starts itself has its own, at STUB."""
    s = rs.get("dns_stub")
    # review (T5): written as the Warden writes it (%d: no leading zero)
    m = re.fullmatch(r"127\.53\.53\.([1-9]\d{1,2}):53", s) if isinstance(rs.get("node"), dict) and isinstance(s, str) else None
    return s if m and 53 <= int(m.group(1)) <= 254 else STUB


def policy_rules(checker, policy):
    """The policy's rules as the certificate checker parses the file (its
    "rules" mode), one dict each: kind (p|h|e, r: a v1.26.1 request rule),
    allow, name (a host name rule), wild, line, names, rate (0: the
    default), max_body (0: none) and c (the constant).
    v1.25 review: read from the checker, not from this tool's own reading of
    the file, so a policy is read here exactly as the Warden reads it."""
    rq = subprocess.run([checker, policy, "rules"], capture_output=True)
    if rq.returncode != 0:
        raise ValueError(rq.stderr.decode(errors="replace").strip() or "the checker failed")
    # v1.27.1 review: each rule's matcher too (prefix, exact, glob ...), in the same order
    mq = subprocess.run([checker, policy, "matches"], capture_output=True)
    if mq.returncode != 0:
        raise ValueError(mq.stderr.decode(errors="replace").strip() or "the checker failed")
    matches = mq.stdout.decode().split()
    out = []
    for ln in rq.stdout.decode().splitlines():
        f = ln.split()
        if len(f) != 11:
            raise ValueError(f"unexpected checker output {ln!r}")
        out.append({"kind": f[0], "allow": f[1] == "a", "step_up": f[1] == "s", "defer": f[1] == "f", "name": f[2] == "n",
                    "mask": f[3].lstrip("~"), "neg": f[3].startswith("~"),       # v1.46 step 5: ~HEX, a write clause
                     "value": f[4], "wild": f[5] == "w", "line": int(f[6]), "names": int(f[7]),
                     "rate": int(f[8]), "max_body": int(f[9]),
                     "c": "" if f[10] == "=" else bytes.fromhex(f[10]).decode("latin-1")})
    if len(matches) != len(out):
        raise ValueError("the checker's matches and rules differ in number")
    for r, m in zip(out, matches):
        r["match"] = m
    # v1.48 step 4: the mcp rules that narrow a call (drop or set), by the checker's reading
    aq = subprocess.run([checker, policy, "args"], capture_output=True)
    narrows = set()
    if aq.returncode == 0:
        for ln in aq.stdout.decode(errors="replace").splitlines():
            f = ln.split("\t")
            if len(f) >= 4 and f[0] == "arg" and f[3] in ("drop", "set") and f[1].isdigit():
                narrows.add(int(f[1]))
    for r in out:
        r["narrows"] = r["kind"] == "m" and r["line"] in narrows
    # v1.48 step 5 (D6): each mcp rule's matchers, in its order, and `only`
    # (what a step_up rule's proposal must name); v1.54 (D1, D3): a
    # comparison's operator and second pointer, a time matcher's text
    ptrs, only = {}, set()
    if aq.returncode == 0:
        for ln in aq.stdout.decode(errors="replace").splitlines():
            f = ln.split("\t")
            if len(f) >= 4 and f[0] == "arg" and f[1].isdigit():
                ptrs.setdefault(int(f[1]), []).append(
                    {"ptr": f[2], "op": f[3], "cmpop": f[4] if f[3] == "cmp" and len(f) > 5 else None,
                     "ptr2": f[5] if f[3] == "cmp" and len(f) > 5 else None,
                     "time": f[4] if f[3] == "time" and len(f) > 4 else None})
            elif len(f) >= 3 and f[0] == "args" and f[1].isdigit() and f[2] == "only":
                only.add(int(f[1]))
    for r in out:
        if r["kind"] == "m" and (r["line"] in ptrs or r["line"] in only):
            r["arg_spec"] = ptrs.get(r["line"], [])
            r["arg_only"] = r["line"] in only
    return out


def policy_labels(checker, policy):
    """v1.46 step 3: the policy's labels as the checker reads the file (its
    "labels" mode), or None when it declares none: {"names": [NAME, ...]
    (label k is bit k), "index": {NAME: k}, "sticky": MASK, "gain": {LINE:
    MASK} (label=), "need": {LINE: MASK} (holding=)}"""
    q = subprocess.run([checker, policy, "labels"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ValueError(q.stderr.strip() or "the checker failed")
    t = {"names": [], "index": {}, "sticky": 0, "gain": {}, "need": {}}
    for ln in q.stdout.splitlines():
        f = ln.split()
        if len(f) == 4 and f[0] == "label" and f[2] in ("open", "sticky") and f[1] not in t["index"]:
            k = len(t["names"])
            t["names"].append(f[1])
            t["index"][f[1]] = k
            if f[2] == "sticky":
                t["sticky"] |= 1 << k
        elif len(f) == 4 and f[0] == "rule" and f[1].isdigit() and f[2].startswith("gain=") and f[3].startswith("need="):
            for key, v in (("gain", f[2][5:]), ("need", f[3][5:])):
                m = 0
                for nm in ([] if v == "-" else v.split(",")):
                    if nm not in t["index"]:
                        raise ValueError(f"unexpected checker output {ln!r}")
                    m |= 1 << t["index"][nm]
                if m:
                    t[key][int(f[1])] = m
        else:
            raise ValueError(f"unexpected checker output {ln!r}")
    return t if t["names"] else None


def label_names(t, mask):
    """v1.46 step 3: a set as the Warden records it: the names in the
    policy's order, comma-separated ("" for none)"""
    return ",".join(n for k, n in enumerate(t["names"]) if mask >> k & 1) if t else ""


def label_mask(t, names):
    """v1.46 step 3: a recorded set (NAME,NAME... in the policy's order, ""
    for none) as a mask, or None when it is not one"""
    if not isinstance(names, str) or t is None:
        return None
    if names == "":
        return 0
    m, last = 0, -1
    for nm in names.split(","):
        k = t["index"].get(nm)
        if k is None or k <= last:           # unknown, repeated or out of order: not as recorded
            return None
        m |= 1 << k
        last = k
    return m


def takes_part(t, r, held):
    """v1.46 step 3: does rule r (a policy_rules dict) take part with labels
    held (D3, D4)? Written from the plan, as the audit's own reading: a rule
    with holding= takes part only while one of its labels is held; while a
    sticky label is held, an allow, step_up or defer rule of an egress kind
    (host, request, mcp) only if its holding= names every sticky label held.
    A policy without labels: every rule."""
    if t is None:
        return True
    need = t["need"].get(r["line"], 0)
    if need and not need & held:
        return False
    deny = not (r["allow"] or r["step_up"] or r["defer"])
    if r["kind"] in ("h", "r", "m") and not deny and (held & t["sticky"]) & ~need:
        return False
    return True


def policy_approvers(checker, policy):
    """v1.42 step 6: the policy's approver keys, and the approvers= group of
    each rule a grant may be under, as the checker reads the file (its
    "approvers" mode): {"keys": {KEY: (group, name)}, "rules": {LINE: group},
    "unknown": LINE}, a group "" where the rule names none. v1.47 step 1:
    "idp": {LINE: an identity provider's group} (a rule's, or the on unknown
    or on outside_plan line's), "issuers": {URL: (audience, jwks, claim)}.
    v1.51 step 1: "caps": {LINE: N, or "single_use"}, a capped line's cap
    (a rule's, or the on unknown line's)."""
    q = subprocess.run([checker, policy, "approvers"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ValueError(q.stderr.strip() or "the checker failed")
    out = {"keys": {}, "rules": {}, "unknown": 0, "idp": {}, "issuers": {}, "caps": {}}
    for ln in q.stdout.splitlines():
        f = ln.split()
        if len(f) == 5 and f[0] == "approver":
            out["keys"][f[1]] = (f[2], "" if f[3] == "-" else f[3])
        elif len(f) == 3 and f[0] in ("rule", "unknown") and f[1].isdigit():
            out["rules"][int(f[1])] = "" if f[2] == "-" else f[2]
            if f[0] == "unknown":
                out["unknown"] = int(f[1])
        elif len(f) == 3 and f[0] in ("rule-idp", "unknown-idp", "outside-idp") and f[1].isdigit():
            out["idp"][int(f[1])] = f[2]
        elif len(f) == 6 and f[0] == "approver-issuer" and f[1].isdigit():
            out["issuers"][f[2]] = (f[3], "" if f[4] == "-" else f[4], f[5])
        elif len(f) == 3 and f[0] in ("rule-cap", "unknown-cap") and f[1].isdigit() and \
                (f[2] == "single_use" or f[2].isdigit()):
            out["caps"][int(f[1])] = f[2] if f[2] == "single_use" else int(f[2])
        else:
            raise ValueError(f"unexpected checker output {ln!r}")
    return out


def policy_notify(checker, policy):
    """v1.42 step 7: each step_up rule's notify= URL, as the checker reads
    the file (its "notify" mode): {LINE: URL}"""
    q = subprocess.run([checker, policy, "notify"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ValueError(q.stderr.strip() or "the checker failed")
    out = {}
    for ln in q.stdout.splitlines():
        f = ln.split()
        if len(f) != 3 or f[0] != "notify" or not f[1].isdigit():
            raise ValueError(f"unexpected checker output {ln!r}")
        out[int(f[1])] = bytes.fromhex(f[2]).decode("ascii")
    return out


def notify_host(url):
    """v1.42 step 7: a notify= URL's host, as warden-notify reads it (no
    brackets, no port)"""
    m = re.match(r"https?://([^/?#]*)", url)
    hp = m.group(1) if m else ""
    if hp.startswith("["):
        return hp[1:hp.find("]")] if "]" in hp else hp
    return hp.rsplit(":", 1)[0] if ":" in hp else hp


def check_intent(rs, logs, problems):
    """v1.42 step 7: run_start's intent, the user's request: its SHA-256 and
    length those of its text (at most 4 KiB), or of the file it names beside
    the stream (STREAM.intent, at most 1 MiB)"""
    it = rs.get("intent")
    if it is None:
        return
    if not isinstance(it, dict) or not isinstance(it.get("sha256"), str) or \
            not re.fullmatch(r"[0-9a-f]{64}", it["sha256"]) or type(it.get("bytes")) is not int:
        problems.append("run_start's intent is malformed")
        return
    if "text" in it:
        b = it["text"].encode("utf-8", errors="surrogateescape") if isinstance(it["text"], str) else None
        if b is None or "file" in it or len(b) > 4096:
            problems.append("run_start's intent: a text of over 4 KiB, or with a file too")
            return
        where = "its text"
    else:
        f = it.get("file")
        if not isinstance(f, str) or not f or "/" in f or f in (".", "..") or not logs:
            problems.append("run_start's intent names no file beside the stream")
            return
        path = os.path.join(os.path.dirname(os.path.abspath(logs[0])), f)
        try:
            with open(path, "rb") as fh:
                b = fh.read((1 << 20) + 1)
        except OSError as e:
            problems.append(f"run_start's intent: cannot read {path}: {e.strerror}")
            return
        where = path
    if len(b) != it["bytes"] or hashlib.sha256(b).hexdigest() != it["sha256"]:
        problems.append(f"run_start's intent: {where} is not the request the Warden recorded (its SHA-256 or "
                        f"length differs)")


APPROVAL_DOMAIN = b"varek-approval-v1\0"


def approval_verify(kind, key, sig, body):
    """v1.42 step 6: True if sig (DER hex) is key's (the uncompressed P-384
    point, hex) signature of body as kind, over the domain-separated message
    "varek-approval-v1" NUL KIND NUL BODY the Warden verifies"""
    try:
        kb, sb = bytes.fromhex(key), bytes.fromhex(sig)
    except (TypeError, ValueError):
        return False
    return varek_ed25519.verify_p384(kb, APPROVAL_DOMAIN + kind.encode() + b"\0" + body, sb)


def check_plan_approval(meta, apv, plan_file, problems):
    """v1.42 step 6: run_start's plan_approved_by. Its key is one the policy
    pins, its name and group the policy's for that key, its plan_sha256 the
    plan the run decided; with --plan, its signature is verified over the
    plan's bytes (without, it cannot be, and the report says so)."""
    rs = meta.get("run_start", {})
    pa = rs.get("plan_approved_by")
    if pa is None:
        return None
    if not isinstance(pa, dict) or not all(isinstance(pa.get(x), str) for x in ("key", "group", "sig", "plan_sha256")):
        problems.append("run_start's plan_approved_by is not a signed approval the Warden writes")
        return None
    pin = (apv or {}).get("keys", {}).get(pa["key"])
    if pin is None:
        problems.append("the plan's approval is signed by a key the policy does not pin")
        return None
    if (pa["group"], pa.get("name") or "") != pin:
        problems.append(f"the plan's approval names its signer {pa.get('name')!r} of group {pa['group']!r}; the "
                        f"policy pins that key as {pin[1]!r} of group {pin[0]!r}")
    hold = rs.get("hold") or {}
    if hold.get("plan_sha256") and hold["plan_sha256"] != pa["plan_sha256"]:
        problems.append("the plan approved is not the plan the run is held to")
    if plan_file is None:
        return "not verified: give --plan to verify the plan approval's signature over the plan's bytes"
    try:
        with open(plan_file, "rb") as fh:
            body = fh.read()
    except OSError:
        return None                          # check_plan_gate says so
    if hashlib.sha256(body).hexdigest() != pa["plan_sha256"]:
        problems.append(f"the plan {plan_file} is not the plan approved (SHA-256 {pa['plan_sha256']})")
    elif not approval_verify("plan", pa["key"], pa["sig"], body):
        problems.append("the plan's approval signature does not verify over the plan")
    return None


def check_shared_lists(meta, a, problems):
    """v1.25 review: the shared-domain lists. A wildcard allow rule over a
    shared domain must have been refused, whatever lists the Warden was given:
    each is checked again here against the lists this release ships (lint),
    and the lists run_start names must be these unless it says they were not
    (shared_lists_pinned false, an operator's own lists, reported)."""
    rs = meta.get("run_start", {})
    here = os.path.dirname(os.path.abspath(__file__))
    data = os.path.join(here, "..", "data")
    want = {}
    for key, fn in (("psl_sha256", "public_suffix_list.dat"),
                    ("shared_domains_sha256", "varek_shared_domains.txt")):
        try:
            with open(os.path.join(data, fn), "rb") as fh:
                want[key] = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            problems.append(f"cannot read this release's {fn} to check the stream's lists")
            return
    differ = [k for k in want if rs.get(k) != want[k]]
    if differ and rs.get("shared_lists_pinned") is False:
        print(f"varek_audit: note: the Warden checked wildcards against shared-domain lists named "
              f"on its command line, not this release's ({', '.join(differ)})")
    elif differ or rs.get("shared_lists_pinned") is not True:
        problems.append(f"run_start's shared-domain lists ({', '.join(differ) or 'shared_lists_pinned'}) "
                        f"are not this release's, and it does not say so")
    lint = os.path.join(os.path.dirname(os.path.abspath(a.checker)), "vdp_check")
    r = subprocess.run([lint, a.policy, "lint"], capture_output=True, text=True)
    for ln in (r.stdout + r.stderr).splitlines():
        if " is refused: " in ln:
            problems.append(f"the policy has a wildcard the Warden must refuse: {ln.split(': ', 1)[-1]}")


def policy_wildcards(rules):
    """v1.25: each wildcard allow rule: line -> (suffix, names, rate), the
    budgets as written or the defaults. The constant is the glob the parsers
    hold, ?*.<suffix>:<port|*>."""
    out = {}
    for r in rules:
        if r["kind"] == "h" and r["allow"] and r["wild"] and r["c"].startswith("?*."):
            out[r["line"]] = (r["c"][3:].rsplit(":", 1)[0], r["names"] or DEFAULT_NAMES,
                              r["rate"] or DEFAULT_RATE)
    return out


def _marked_read(rec):
    """whether a proxied decision on a connection the proxy reads (a gateway's, or an
    inspected host's) has the `inspected` mark: allowed, or refused only after the
    policy allowed it. `revoked` is written both ways, told apart by decision_raw."""
    return rec.get("rule") not in PROXY_REFUSED_AT_ONCE and \
        (rec.get("rule") != "revoked" or rec.get("decision_raw") == "ALLOW")


def _host_port(c):
    """The port a host rule's constant names, or None (portless, or a glob)."""
    head, sep, port = c.rpartition(":")
    if not sep or not port.isdigit() or int(port) > 65535 or (head.startswith("[") and not head.endswith("]")):
        return None
    return int(port)


def stub_rules(checker, policy, rules, names):
    """For each name, the rule the stub answers it by, as warden_stub.inc.c's
    stub_name_rule decides: name:port for every port a host rule names and
    for one no rule names, decided by the first host rule that holds; an
    exact rule that allows any of them first, else the first wildcard rule
    that allows any. name -> rule index, or None. Asked of the checker."""
    hosts = [i for i, r in enumerate(rules) if r["kind"] == "h"]
    ports = []
    for i in hosts:
        p = _host_port(rules[i]["c"])
        if p is not None and p not in ports:
            ports.append(p)
        if len(ports) >= 63:
            break
    other = 1
    while other in ports and other < 65535:
        other += 1
    ports.append(other)
    names = sorted(names)
    strs = [f"{n}:{p}" for n in names for p in ports]
    if not strs:
        return {}
    h = subprocess.run([checker, policy, "holds"], capture_output=True, text=True,
                       input="\n".join(s.encode().hex() for s in strs) + "\n")
    rows = h.stdout.split()
    if h.returncode != 0 or len(rows) != len(strs):
        raise ValueError("the checker failed on the stub's names")
    out = {}
    for k, n in enumerate(names):
        best = None
        for j in range(len(ports)):
            row = rows[k * len(ports) + j]
            first = next((i for i in hosts if row[i] == "1"), None)
            if first is None or not rules[first]["allow"]:
                continue
            if not rules[first]["wild"]:
                best = first
                break
            if best is None or first < best:
                best = first
        out[n] = best
    return out


def policy_proxy(checker, policy):
    """v1.26: the proxied ports in force (80 and 443 when the policy names
    none), or None without `proxy on`. Asked of the checker."""
    rq = subprocess.run([checker, policy, "proxy"], capture_output=True, text=True)
    f = rq.stdout.split()
    if rq.returncode != 0 or not f or f[0] not in ("on", "off", "inspect"):
        raise ValueError("the checker failed on the policy's proxy directives")
    if f[0] == "off":
        return None
    ends = [f.index(w) for w in ("upstream", "passthrough", "gateway") if w in f]
    ports = f[1:min(ends)] if ends else f[1:]
    return [int(x) for x in ports]


def policy_launches(checker, policy):
    """v1.27: whether launches after the first are decided (require warden
    1.27), as the checker reads the policy."""
    rq = subprocess.run([checker, policy, "launches"], capture_output=True, text=True)
    f = rq.stdout.split()
    if rq.returncode != 0 or f not in (["on"], ["off"]):
        raise ValueError("the checker failed on the policy's launches")
    return f == ["on"]


def policy_openas(checker, policy):
    """v1.29: whether files are opened, and changed by name, as the agent
    (require warden 1.29), as the checker reads the policy."""
    rq = subprocess.run([checker, policy, "openas"], capture_output=True, text=True)
    f = rq.stdout.split()
    if rq.returncode != 0 or f not in (["on"], ["off"]):
        raise ValueError("the checker failed on the policy's openas")
    return f == ["on"]


# v1.29 (D12): the changes by name, each decided as a path with these flags
# (warden_change.inc.c), and the rules of an allowed one
CHANGE_FLAGS = {
    "file.unlink": ("0x201",), "file.rmdir": ("0x201",), "file.mkdir": ("0xc1",),
    "file.rename_from": ("0x202", "0x242"), "file.rename_to": ("0x241", "0x242"),
    "file.chmod": ("0x1",), "file.utime": ("0x1",), "file.truncate": ("0x201",),
    "file.chdir": ("0x10000",),
}
CHANGE_RULES = ("change_done", "change_failed", "chdir_continued")
# v1.29 (step 6): a mkdir of a name that is there, answered EEXIST as the
# kernel would, decided as a lookup (flags 0x0): one the policy allows
# reading (certified), or a directory the policy leads to
MKDIR_EXISTS_RULES = ("mkdir_exists", "mkdir_exists_ancestor")


# v1.29 (section 3, D2): refusals a dry run never lets through; a record of
# one marked "enforced":false is not the Warden's
DRY_NEVER_LET = ("protected_object", "raw_device", "view_write_refused", "change_on_kernel_fs",
                 "resolution_failed", "revoked", "subagent_unattributed", "subagent_threaded",
                 "subagent_same_image", "subagent_limit", "subagent_depth", "subagent_failed",
                 "intent_derivation_failed", "rename_directory_refused", "bad_descriptor",
                 "bad_address", "family_refused", "unspec_refused", "dns_refused",
                 "subagent_env",                                        # v1.31 review
                 "subagent_first_process")                              # v1.36 step 5


class HoldCheck:
    """v1.35 step 4 (D2): a run held to its plan (--hold-to-plan). run_start
    names the plan and its SHA-256; a call refused as outside it (rule
    outside_plan) is one the policy allowed (decision_raw ALLOW, refused
    after), names the same plan, and appears only in a held run."""

    def __init__(self, rs, head, problems):
        hold = rs.get("hold")
        if hold is not None and not (isinstance(hold, dict) and isinstance(hold.get("plan"), str) and
                                     isinstance(hold.get("plan_sha256"), str) and
                                     re.fullmatch(r"[0-9a-f]{64}", hold.get("plan_sha256", ""))):
            head.append(f"run_start's hold {hold!r} is not one the Warden writes")
            hold = None
        self.hold, self.problems = hold, problems
        self.nout = 0                        # the calls refused outside the plan (the report's plan line)

    def rec(self, r):
        if r.get("rule") != "outside_plan":
            return
        self.nout += 1
        hold, problems = self.hold, self.problems
        if hold is None:
            problems.append(f"seq {r.get('seq')}: an outside_plan refusal in a run not held to a plan")
        elif r.get("decision_raw") != "ALLOW" or r.get("decision_final") != "DENY":
            problems.append(f"seq {r.get('seq')}: an outside_plan record is not a refusal of a call the policy "
                            f"allowed ({r.get('decision_raw')}/{r.get('decision_final')})")
        elif r.get("plan") != hold.get("plan"):
            problems.append(f"seq {r.get('seq')}: an outside_plan record names the plan {r.get('plan')!r}, "
                            f"not the run's {hold.get('plan')!r}")


def _seg_unescape(t):
    """an object segment's part, its %XX decoded (uppercase hex only, as the Warden writes it)"""
    out, i, b = bytearray(), 0, t.encode("latin-1")
    while i < len(b):
        if b[i] == 0x25:
            h = b[i + 1:i + 3].decode("latin-1")
            if len(h) != 2 or not re.fullmatch(r"[0-9A-F]{2}", h):
                return None
            out.append(int(h, 16))
            i += 3
        else:
            out.append(b[i])
            i += 1
    return out.decode("utf-8", "surrogateescape")


def obj_segments(obj):
    """an MCP object's arguments part as {pointer: ("v", canonical JSON) |
    ("a", None) absent | ("p", None) an object or an array}, its @now under
    "@now"; None when the object carries no arguments part"""
    parts = obj.split("#", 3) if isinstance(obj, str) else []
    if len(parts) != 4 or not parts[3]:
        return None
    segs = {}
    for sg in parts[3].split("&")[:-1]:
        if "=" in sg:
            k, v = sg.split("=", 1)
            segs[_seg_unescape(k)] = ("v", _seg_unescape(v))
        elif sg.endswith("?"):
            segs[_seg_unescape(sg[:-1])] = ("p", None)
        else:
            segs[_seg_unescape(sg)] = ("a", None)
    return segs


def proposal_args_line(obj, spec, only):
    """v1.48 step 5 (D6): the `allow mcp` line a step_up rule with matchers
    spec (and only) proposes for a call decided on object obj, by D6's
    definition, written independently of the Warden: each pointer as the
    object holds it, `arg P =LITERAL` (the canonical value, a space written
    \\u0020) or `arg P absent`, then ` only`. None when there is no such
    proposal: obj carries no arguments, or a pointer's member is an object
    or an array, or its value is not one a literal can be (printable ASCII,
    at most 128 bytes, no control escape).
    v1.54 (docs/security/v1.54-arg-compare.md, D6): spec is the rule's
    matchers in its order, each {"ptr", "op", "ptr2", "time"}. Each pointer's
    value is named once: a comparison's second pointer right after its first,
    unless another of the rule's matchers names it (then there); a time
    matcher is copied right after its pointer's value (or, the value named
    already, in its own place)."""
    segs = obj_segments(obj)
    if segs is None:
        return None
    url, method, name = obj.split("#", 3)[:3]
    own = {m["ptr"] for m in spec}
    named, words = set(), []

    def value(p_):
        if p_ in named:
            return True
        named.add(p_)
        st, v = segs.get(p_, (None, None))
        if st == "a":
            words.append(f"arg {p_} absent")
        elif st == "v" and v is not None and 0 < len(v.encode("utf-8", "surrogateescape")) <= 128 and \
                all(0x20 <= ord(c) <= 0x7e for c in v) and \
                not (v.startswith('"') and re.search(r'\\[^"\\]', v.replace("\\\\", ""))):
            words.append(f"arg {p_} =" + v.replace(" ", "\\u0020"))
        else:
            return False
        return True

    for m in spec:
        if not value(m["ptr"]):
            return None
        if m["op"] == "time":
            words.append(f"arg {m['ptr']} {m['time']}")
        elif m["op"] == "cmp" and m["ptr2"] not in own and not value(m["ptr2"]):
            return None
    if only:
        words.append("only")
    return " ".join([f"allow mcp {url} {method} {name}"] + words)


# v1.54 (docs/security/v1.54-arg-compare.md, D2, D3, D9): the audit's own
# reading of a comparison and a time matcher, the third beside the
# procedure's and the checker's, written from the design
_RFC3339 = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
                      r"(Z|[+-][0-9]{2}:[0-9]{2})")
_BOUND = re.compile(r"now(?:([+-])([1-9][0-9]{0,6})([smhd]))?")


def rfc3339_instant(text):
    """D3: a time's instant as (seconds since 1970, nanoseconds), or None
    when text (a string's characters) is not a time: YYYY-MM-DDTHH:MM:SS,
    an optional fraction of 1 to 9 digits, then Z or +HH:MM or -HH:MM;
    uppercase T and Z, years 1970 to 9999, real days, no :60"""
    m = _RFC3339.fullmatch(text)
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(m.group(k)) for k in range(1, 7))
    if not (1970 <= y <= 9999 and 1 <= mo <= 12 and h <= 23 and mi <= 59 and sec <= 59):
        return None
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    if not 1 <= d <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[mo - 1]:
        return None
    off = 0
    if m.group(8) != "Z":
        oh, om = int(m.group(8)[1:3]), int(m.group(8)[4:6])
        if oh > 23 or om > 59:
            return None
        off = (oh * 3600 + om * 60) * (1 if m.group(8)[0] == "+" else -1)
    days = (datetime.date(y, mo, d) - datetime.date(1970, 1, 1)).days
    ns = int((m.group(7) or "").ljust(9, "0"))
    return days * 86400 + h * 3600 + mi * 60 + sec - off, ns


def _canon_int(v):
    return re.fullmatch(r"0|-?[1-9][0-9]*", v) is not None and abs(int(v)) < 2 ** 53


def _time_of(v):
    """a canonical JSON value's instant, if it is a string that is a time (a
    time's characters need no escape, so its JSON is the text in quotes)"""
    return rfc3339_instant(v[1:-1]) if len(v) >= 2 and v[0] == '"' and v[-1] == '"' else None


def compare_holds(a, b, op):
    """D2: arg P OP Q on the two segments' states"""
    if a[0] != "v" or b[0] != "v":
        return False
    x, y = a[1], b[1]
    if _canon_int(x) and _canon_int(y):
        x, y = int(x), int(y)
    elif _time_of(x) is not None and _time_of(y) is not None:
        x, y = _time_of(x), _time_of(y)
    elif op in ("eq", "ne"):
        return (x == y) == (op == "eq")
    else:
        return False
    return {"eq": x == y, "ne": x != y, "lt": x < y, "le": x <= y, "gt": x > y, "ge": x >= y}[op]


def _bound(t, now):
    m = _BOUND.fullmatch(t)
    if not m:
        return None
    if not m.group(1):
        return now
    n = int(m.group(2)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(3)]
    if n > 3650 * 86400:
        return None
    return now + n if m.group(1) == "+" else now - n


def time_holds(a, text, now):
    """D3: arg P before T, after T or within T1..T2 (text, as the checker's
    `args` writes it) on P's segment, against @now (whole seconds)"""
    if a[0] != "v" or now is None:
        return False
    t = _time_of(a[1])
    w = text.split(" ", 1)
    if t is None or len(w) != 2:
        return False
    if w[0] == "within":
        lo, _, hi = w[1].partition("..")
        lo, hi = _bound(lo, now), _bound(hi, now)
        return lo is not None and hi is not None and (lo, 0) <= t <= (hi, 0)
    b = _bound(w[1], now)
    if b is None or w[0] not in ("before", "after"):
        return False
    return t < (b, 0) if w[0] == "before" else t > (b, 0)


def matchers_hold(obj, spec):
    """v1.54 (D9): whether each of spec's comparisons and time matchers holds
    on obj, as the audit reads them: None when spec has none, else
    (True, "") or (False, why)"""
    new = [m for m in spec if m["op"] in ("cmp", "time")]
    if not new:
        return None
    segs = obj_segments(obj)
    if segs is None:
        return False, "the object carries no arguments part"
    nv = segs.get("@now")
    now = int(nv[1]) if nv and nv[0] == "v" and re.fullmatch(r"0|[1-9][0-9]{0,15}", nv[1]) else None
    for m in new:
        a = segs.get(m["ptr"], ("a", None))
        if m["op"] == "cmp":
            if not compare_holds(a, segs.get(m["ptr2"], ("a", None)), m["cmpop"]):
                return False, f"arg {m['ptr']} {m['cmpop']} {m['ptr2']} doesn't hold"
        elif not time_holds(a, m["time"], now):
            return False, f"arg {m['ptr']} {m['time']} doesn't hold" + ("" if now is not None else " (no @now)")
    return True, ""


def grant_time_spec(text):
    """the time matchers of a grant's allow line (its third line), as spec
    entries: a grant names no comparison (D6)"""
    lines = text.split("\n") if isinstance(text, str) else []
    allow = [l for l in lines if l.startswith("allow mcp ")]
    if len(allow) != 1:
        return []
    out = []
    for m in re.finditer(r" arg (/\S*) ((?:before|after) now\S*|within now\S*\.\.now\S*)(?= arg | only|$)", allow[0]):
        out.append({"ptr": m.group(1), "op": "time", "ptr2": None, "time": m.group(2), "cmpop": None})
    return out


def allow_line_same(ptext, gtext):
    """v1.53 (D4): an approved text's allow line is its proposal's. Each text
    has exactly one line (split at newlines alone) that starts "allow ",
    and the two are the same, byte for byte. Written from the design, not
    from the Warden's prop_allow_same."""
    def one(t):
        a = [l for l in t.split("\n") if l.startswith("allow ")] if isinstance(t, str) else []
        return a[0] if len(a) == 1 else None
    a = one(ptext)
    return a is not None and a == one(gtext)


class GrantsCheck:
    """v1.42 step 2 (docs/security/v1.42-step-up-defer.md): runtime grants.
    A refusal by a step_up rule names its proposal ("step_up"), recorded by
    the step_up record that follows it; each proposal ends once (approved,
    denied, timeout or abandoned); a grant is its approval's, its id the
    SHA-256 of its text; an ALLOW under a grant names it (cert_grant), within
    its count, its time and its run, and its certificate's two halves are
    re-checked by the checker (MainLoop's rows name the grant's file). The
    checker reads each grant itself: one it refuses fails the batch.

    v1.42 step 4 (scope=run): a call held with scope=run freezes the run.
    run_start says whether it can be frozen (scope_run); a hold with
    scope=run where it cannot is a problem. The freeze is recorded
    (run_frozen) right after the hold that began it, and the thaw
    (run_thawed) only once no call held with scope=run is open, and after
    an approved one is decided again; the run does not end frozen. A call
    refused at once because the run cannot be frozen says why (unheld).

    v1.42 step 5 (DEFER): a deferral (`defer`, held) has a unique id and
    ends once (`defer_end`: resolved, with its marker's SHA-256; timeout;
    escalated, naming the step_up proposal whose record comes next;
    abandoned). A held deferral timed out was refused (its record naming it,
    held) before its ending; one resolved is decided again after its ending,
    allowed only under its marker (cert_defer, defer_marker, the same
    SHA-256). An ALLOW under a marker with no deferral names the marker
    too, and its certificate is re-checked as a defer rule's (MainLoop's row
    ends in `defer`). A deferral with scope=run freezes the run as a held
    step_up call does.

    v1.42 step 5b (on outside_plan defer): a deferral of a call outside the
    run's plan (`"outside_plan":true`) never escalates; it ends resolved by
    a plan extension (plan_extension, the SHA-256 of a plan_extended record
    before it whose verdict is SATISFIED), and its call, decided again after
    that ending, is allowed as any call the plan covers (no marker). Each
    plan_extended record names its text's SHA-256, its verdict and its
    approver.

    v1.42 step 6 (signed approvals): a standing grant (`"standing":true`,
    from --grants) approves no proposal; it is signed (signed_by, sig) by a
    key the policy pins, whose group is the approvers= group of the rule it
    is under (one that names none takes no standing grant), names no run=
    and had not expired when recorded. A runtime grant that carries
    signed_by is signed by a pinned key of the rule's approvers= group, if
    it names one. Each signature is verified over the grant's text, as kind
    grant: a forged or missing one is a problem.

    v1.42 step 7 (notify=): each proposal of a rule with notify= has one
    `notify` record after its step_up record (by the run's end, when it is
    complete), and no other proposal has one: its rule's line, the host of
    the rule's URL and the URL's SHA-256, and an outcome the Warden writes
    (sent: a 2xx status, in 1 or 2 attempts; failed: why; abandoned). The
    user's request (run_start's intent) is in no other record.

    v1.51 step 4 (docs/security/v1.51-grant-count.md, D6): a capped line's
    grants, as the policy's approvers lines give its caps. A grant under a
    capped line has a count within the cap (and so not until alone); under
    single_use it names its run, so no standing grant is under it. One text
    approved for two proposals is joined within the cap, and never under
    single_use. Each use of a capped line's grant is numbered: its
    cert_grant_use the use it is, recounted from the stream, and its
    cert_grant_count the grant's count; a use under an uncapped line has
    neither. D9: a standing grant skipped for its until (grant_skipped) is
    recorded right after run_start, its until passed at run_start's time,
    once; no grant record holds it, and no call is allowed under it.

    v1.53 (docs/security/v1.53-bind.md, D4): in a run of Warden 1.53 or
    later, a grant that approves a proposal (joined or not) has the
    proposal's allow line, byte for byte, so it binds every value the
    proposal names, a bound one included."""

    def __init__(self, run, problems, rs=None, apv=None, nt=None, prules=None):
        self.run, self.problems = run, problems
        self.nt = nt or {}                   # v1.42 step 7: notify= URL by rule line
        self.notes = {}                      # ... proposal id -> its notify outcome
        if self.nt:
            ntr = (rs or {}).get("notify")
            if not isinstance(ntr, dict) or not isinstance(ntr.get("helper_sha256"), str) or \
                    not re.fullmatch(r"[0-9a-f]{64}", ntr["helper_sha256"]):
                problems.append("the policy has notify= rules, and run_start names no warden-notify that posted for them")
        self.apv = apv if apv is not None else {"keys": {}, "rules": {}, "unknown": 0}
        self.d4 = _version_at_least((rs or {}).get("warden"), (1, 53))   # v1.53 (D4)
        self.jtis = set()                    # v1.47 step 2: (issuer, jti or the token's SHA-256) approved with
        sr = (rs or {}).get("scope_run")
        self.can_freeze = isinstance(sr, dict) and sr.get("freeze") is True
        self.frozen = False
        self.await_frz = None                # a hold with scope=run whose run_frozen comes next
        self.runheld = set()                 # held with scope=run, not yet thawed after
        self.replays = set()                 # approved, held with scope=run: decided again before the thaw
        self.defers = {}                     # v1.42 step 5: deferral id -> its state
        self.exts = {}                       # v1.42 step 5b: a plan extension's SHA-256 -> its verdict
        self.await_prop = None               # an escalated deferral's proposal, whose step_up record comes next
        self.ndefer = 0
        self.props = {}                      # id -> {"seq", "ended", "text"}
        self.named = {}                      # proposal id named by a decision -> its seq
        self.named_obj = {}                  # ... -> the object it was decided on (v1.48 step 5)
        # v1.48 step 5 (D6): step_up mcp rules with arguments, by line: (pointers, only)
        self.su_args = {r["line"]: (r["arg_spec"], r["arg_only"]) for r in (prules or [])
                        if r.get("step_up") and r["kind"] == "m" and "arg_spec" in r}
        self.nargprop = 0
        self.grants = {}                     # id -> {"index", "count", "until", "run", "used", "text"}
        self.caps = self.apv.get("caps", {})  # v1.51 step 4 (D6): line -> N, or "single_use"
        self.skipped = {}                    # v1.51 step 4 (D9): a grant_skipped record's grant id -> its file
        self.rs_ts = (rs or {}).get("timestamp_ns")
        self.decided = False                 # ... a decision record seen (grant_skipped comes before any)
        self.dir = None
        self.files = []
        self.nprop = self.nuse = 0

    def _parse(self, text):
        g = {"count": 0, "until": 0, "run": "", "line": None}
        for ln in text.splitlines():
            w = ln.split()
            if len(w) == 3 and w[0] == "step_up" and w[1] == "line" and w[2].lstrip("-").isdigit():
                g["line"] = int(w[2])                       # v1.51 step 4: the line it is under
            elif len(w) == 2 and w[0] == "count" and w[1].isdigit():
                g["count"] = int(w[1])
            elif len(w) == 2 and w[0] == "until":
                try:
                    g["until"] = int(datetime.datetime.strptime(w[1], "%Y-%m-%dT%H:%M:%SZ")
                                     .replace(tzinfo=datetime.timezone.utc).timestamp())
                except ValueError:
                    return None
            elif w and w[0] == "for":
                for x in w[1:]:
                    if x.startswith("run="):
                        g["run"] = x[4:]
        return g

    def _signed(self, gid, text, e, standing, g):
        """v1.42 step 6: a grant's signature, as the Warden checked it"""
        p, what = self.problems, ("standing grant" if standing else "grant")
        sb, sig = e.get("signed_by"), e.get("sig")
        if not isinstance(sb, dict) or not isinstance(sb.get("key"), str) or not isinstance(sig, str):
            p.append(f"{what} {gid[:16]}: no signature")
            return
        pin = self.apv["keys"].get(sb["key"])
        if pin is None:
            p.append(f"{what} {gid[:16]}: signed by a key the policy does not pin")
            return
        if (sb.get("group"), sb.get("name") or "") != pin:
            p.append(f"{what} {gid[:16]}: names its signer {sb.get('name')!r} of group {sb.get('group')!r}; the "
                     f"policy pins that key as {pin[1]!r} of group {pin[0]!r}")
        line = None
        for ln in text.splitlines():
            w = ln.split()
            if len(w) == 3 and w[0] == "step_up" and w[1] == "line" and w[2].isdigit():
                line = int(w[2])
        grp = self.apv["rules"].get(line)
        if grp is None:
            p.append(f"{what} {gid[:16]}: under line {line}, which is no rule a grant may be under")
        elif standing and not grp:
            p.append(f"{what} {gid[:16]}: under line {line}, which names no approvers= group to sign for it")
        elif grp and grp != pin[0]:
            p.append(f"{what} {gid[:16]}: signed by an approver of group {pin[0]!r}; line {line}'s approvers "
                     f"are {grp!r}")
        if standing:
            if g["run"]:
                p.append(f"{what} {gid[:16]}: names a run (run=), which a standing grant does not")
            ts = e.get("timestamp_ns")
            if g["until"] and isinstance(ts, int) and g["until"] * 1_000_000_000 <= ts:
                p.append(f"{what} {gid[:16]}: recorded after its until")
        if not approval_verify("grant", sb["key"], sig,
                               text.encode("utf-8", errors="surrogateescape")):
            p.append(f"{what} {gid[:16]}: its signature does not verify over its text")

    def _idp(self, gid, text, e, prop):
        """v1.47 step 2: a grant approved by an identity provider's ID token
        (D1-D3): its approver line names an issuer the policy trusts to
        approve and the IdP group of the rule it is under, and agrees with
        the record's approver_idp; the token's nonce is D1's, over the run,
        the proposal and the text as approved (the grant's text without that
        line); it was issued within 300 s of the approval and had not
        expired; and no token approved twice in the run. Returns the
        approver ("idp:ISSUER#SUB"), or None for a grant approved otherwise."""
        p = self.problems
        lines = text.splitlines(keepends=True)
        idx = next((i for i in range(len(lines) - 1, -1, -1)
                    if lines[i].split() and not lines[i].split()[0].startswith("#")), None)
        w = lines[idx].split() if idx is not None else []
        ai = e.get("approver_idp")
        if (not w or w[0] != "approver") and ai is None and not str(e.get("approver", "")).startswith("idp:"):
            return None
        g = f"grant {gid[:16]}"
        if not w or w[0] != "approver" or not isinstance(ai, dict):
            p.append(f"{g}: approved from an identity provider, without both its approver line and approver_idp")
            return None
        if prop is None:
            p.append(f"{g}: a standing grant, with an approver from an identity provider")
            return None
        iss = sub = grp = None
        if len(w) == 3 and w[1].startswith("idp:") and "#" in w[1] and w[2].startswith("group="):
            iss, _, sub = w[1][4:].partition("#")
            grp = w[2][6:]
        if not iss or not sub or not grp:
            p.append(f"{g}: a malformed approver line")
            return None
        who = f"idp:{iss}#{sub}"
        if iss not in self.apv.get("issuers", {}):
            p.append(f"{g}: approved by a token from {iss}, which the policy does not trust to approve")
        line = None
        for ln in lines:
            x = ln.split()
            if len(x) == 3 and x[0] == "step_up" and x[1] == "line" and x[2].isdigit():
                line = int(x[2])
        want = self.apv.get("idp", {}).get(line)
        if want is None:
            p.append(f"{g}: approved from an identity provider, under line {line}, which names no IdP group")
        elif grp != want:
            p.append(f"{g}: approved by group {grp!r}; line {line}'s IdP approvers are {want!r}")
        if (ai.get("iss"), ai.get("sub"), ai.get("group")) != (iss, sub, grp) or e.get("approver") != who:
            p.append(f"{g}: its approver_idp or approver does not match its approver line")
        approved = "".join(lines[:idx] + lines[idx + 1:])
        nonce = hashlib.sha256(b"varek-approval\0" + self.run.encode() + b"\0" + str(prop).encode() + b"\0" +
                               approved.encode("utf-8", errors="surrogateescape")).hexdigest()
        if ai.get("nonce") != nonce:
            p.append(f"{g}: its token's nonce is not D1's for this run, proposal {prop} and the text as approved")
        iat, exp, ts = ai.get("iat"), ai.get("exp"), e.get("timestamp_ns")
        if type(iat) is not int or type(exp) is not int or type(ts) is not int:
            p.append(f"{g}: its token's iat or exp, or the record's time, is missing")
        else:
            now = ts // 1_000_000_000
            if iat > now + 60 or now - iat > 302:
                p.append(f"{g}: its token was issued {now - iat} s before the approval, not within 300 s")
            if exp <= now - 2:
                p.append(f"{g}: its token had expired when it approved")
        jti, tsha = ai.get("jti"), ai.get("token_sha256")
        if not (isinstance(tsha, str) and HEX64.fullmatch(tsha)) or (jti is not None and not isinstance(jti, str)):
            p.append(f"{g}: its token's SHA-256 or jti is malformed")
        else:
            k = (iss, jti if jti else tsha)
            if k in self.jtis:
                p.append(f"{g}: approved by a token that approved before in this run")
            self.jtis.add(k)
        return who

    def _grant_end(self, e):
        """v1.47 step 4 (D7): a grant withdrawn before it was used up: once,
        a grant recorded before it, its uses as recorded, by root, a Unix
        approver, or one from an identity provider whose token is checked as
        an approval's, its nonce sha256("varek-revoke" NUL run NUL grant)"""
        p, gid = self.problems, e.get("id")
        g = self.grants.get(gid) if isinstance(gid, str) else None
        if g is None:
            p.append(f"grant_end for {gid!r}, which no grant record before it holds")
            return
        what = f"grant_end for {gid[:16]}"
        if g.get("ended"):
            p.append(f"{what}: recorded twice")
            return
        g["ended"] = True
        if e.get("ending") != "revoked":
            p.append(f"{what}: an ending {e.get('ending')!r} the Warden does not write")
        if e.get("uses") != g["used"]:
            p.append(f"{what}: says {e.get('uses')!r} use(s); the records hold {g['used']}")
        who, uid, ai = e.get("revoker"), e.get("revoker_uid"), e.get("revoker_idp")
        if not isinstance(who, str) or not isinstance(uid, int):
            p.append(f"{what}: no revoker")
            return
        if who == "root" and ai is None:
            if uid != 0:
                p.append(f"{what}: revoked as root by uid {uid}")
            return
        if ai is None:
            if who.startswith("idp:"):
                p.append(f"{what}: revoked from an identity provider, without its token's details")
            return
        if not isinstance(ai, dict):
            p.append(f"{what}: a malformed revoker_idp")
            return
        iss, sub, grp = ai.get("iss"), ai.get("sub"), ai.get("group")
        if who != f"idp:{iss}#{sub}":
            p.append(f"{what}: its revoker does not match its revoker_idp")
        if iss not in self.apv.get("issuers", {}):
            p.append(f"{what}: revoked by a token from {iss!r}, which the policy does not trust to approve")
        line = None
        for ln in str(g.get("text", "")).splitlines():
            x = ln.split()
            if len(x) == 3 and x[0] == "step_up" and x[1] == "line" and x[2].isdigit():
                line = int(x[2])
        want = self.apv.get("idp", {}).get(line)
        if want is None or grp != want:
            p.append(f"{what}: revoked by IdP group {grp!r}; line {line}'s IdP approvers are {want!r}")
        nonce = hashlib.sha256(b"varek-revoke\0" + self.run.encode() + b"\0" + gid.encode()).hexdigest()
        if ai.get("nonce") != nonce:
            p.append(f"{what}: its token's nonce is not D7's for this run and grant")
        iat, exp, ts = ai.get("iat"), ai.get("exp"), e.get("timestamp_ns")
        if type(iat) is not int or type(exp) is not int or type(ts) is not int:
            p.append(f"{what}: its token's iat or exp, or the record's time, is missing")
        else:
            now = ts // 1_000_000_000
            if iat > now + 60 or now - iat > 302:
                p.append(f"{what}: its token was issued {now - iat} s before the revocation, not within 300 s")
            if exp <= now - 2:
                p.append(f"{what}: its token had expired when it revoked")
        jti, tsha = ai.get("jti"), ai.get("token_sha256")
        if not (isinstance(tsha, str) and HEX64.fullmatch(tsha)) or (jti is not None and not isinstance(jti, str)):
            p.append(f"{what}: its token's SHA-256 or jti is malformed")
        else:
            k = (iss, jti if jti else tsha)
            if k in self.jtis:
                p.append(f"{what}: revoked by a token that answered before in this run")
            self.jtis.add(k)

    def _freeze_due(self):
        if self.await_frz is not None and not self.frozen:
            self.problems.append(f"step_up {self.await_frz}: held with scope=run, but no run_frozen follows it")
        self.await_frz = None

    def _prop_due(self):
        if self.await_prop is not None:
            self.problems.append(f"a deferral escalated to proposal {self.await_prop}, whose step_up record does not "
                                 f"follow its ending")
        self.await_prop = None

    def _ended(self, sid):
        x = self.props.get(sid) or self.defers.get(sid)
        return x is None or x["ended"]

    def rec(self, r):
        p = self.problems
        self.decided = True                  # v1.51 step 4 (D9)
        if "intent" in r:                    # v1.42 step 7
            p.append(f"seq {r.get('seq')}: a decision record holds the user's request (intent), which is run_start's alone")
        self._freeze_due()
        self._prop_due()
        self._defer_rec(r)
        if "unheld" in r and (not isinstance(r.get("unheld"), str) or r.get("decision_final") == "ALLOW" or
                              "step_up" not in r):
            p.append(f"seq {r.get('seq')}: an unheld note on a call not refused by a step_up rule")
        if self.replays:                     # v1.42 step 4: an approved call held with scope=run, decided again
            g = self.grants.get(r.get("cert_grant")) if r.get("cert_grant") else None
            if g is not None and self.replays & g["props"]:
                self.replays.discard(next(iter(self.replays & g["props"])))
            elif str(r.get("step_up_why", "")).startswith("held and approved"):
                self.replays.pop()
        if "step_up" in r:
            if r.get("decision_final") == "ALLOW" or r.get("decision_raw") not in ("DENY", "UNKNOWN"):
                p.append(f"seq {r.get('seq')}: a step_up proposal on a call not refused by a step_up rule")
            sid = r.get("step_up")
            if sid != "none":
                if not isinstance(sid, str):
                    p.append(f"seq {r.get('seq')}: a malformed step_up id")
                elif sid in self.props and self.props[sid]["ended"]:
                    p.append(f"seq {r.get('seq')}: names proposal {sid}, which has ended")
                elif r.get("held") is True:
                    # v1.42 step 3: a held call's refusal, recorded when it ends (denied or timeout)
                    pr = self.props.get(sid)
                    if pr is None or not pr["held"] or pr["refused"]:
                        p.append(f"seq {r.get('seq')}: a held call's refusal naming {sid}, which is not a call held "
                                 f"and not yet refused")
                    else:
                        pr["refused"] = True
                elif sid in self.props and self.props[sid]["held"]:
                    p.append(f"seq {r.get('seq')}: names held proposal {sid} without being its refusal")
                elif sid not in self.props:
                    self.named.setdefault(sid, r.get("seq"))
                    self.named_obj.setdefault(sid, r.get("resolved"))
        cg = r.get("cert_grant")
        if cg is None:
            return
        g = self.grants.get(cg)
        if g is None:
            if cg in self.skipped:                          # v1.51 step 4 (D9)
                p.append(f"seq {r.get('seq')}: allowed under grant {cg[:16]}, which was skipped for its until "
                         f"(grant_skipped)")
            else:
                p.append(f"seq {r.get('seq')}: allowed under grant {cg!r}, which no grant record before it holds")
            return
        if r.get("decision_final") != "ALLOW":
            return
        if g.get("ended"):                                  # v1.47 step 4 (D7)
            p.append(f"seq {r.get('seq')}: allowed under grant {cg[:16]}, after its revocation")
        g["used"] += 1
        self.nuse += 1
        ts = r.get("timestamp_ns")
        # v1.54 (D6, D9): each use of a grant that copies its rule's time
        # matchers is within them at that use's @now, as this tool reads them
        gt = grant_time_spec(g.get("text"))
        if gt:
            held = matchers_hold(r.get("resolved"), gt)
            if held is not None and not held[0]:
                p.append(f"seq {r.get('seq')}: allowed under grant {cg[:16]}, whose time matcher doesn't hold on "
                         f"its object: {held[1]}")
        if g["count"] and g["used"] > g["count"]:
            p.append(f"seq {r.get('seq')}: grant {cg[:16]} used {g['used']} times, past its count {g['count']}")
        if g["until"] and (type(ts) is not int or ts // 1000000000 >= g["until"]):
            p.append(f"seq {r.get('seq')}: grant {cg[:16]} used after its time")
        if g["run"] and g["run"] != self.run:
            p.append(f"seq {r.get('seq')}: grant {cg[:16]} is for run {g['run']!r}, not this one")
        self._use(r, cg, g)

    def _use(self, r, cg, g):
        """v1.51 step 4 (D6): a use's number, recounted from the stream, and
        its grant's count, under a capped line; neither under one uncapped"""
        p, seq = self.problems, r.get("seq")
        k, m = r.get("cert_grant_use"), r.get("cert_grant_count")
        if g.get("line") not in self.caps:
            if "cert_grant_use" in r or "cert_grant_count" in r:
                p.append(f"seq {seq}: a use of grant {cg[:16]} numbered, under line {g.get('line')}, which has no cap")
            return
        if type(k) is not int or type(m) is not int:
            p.append(f"seq {seq}: a use of grant {cg[:16]}, under capped line {g['line']}, without its number and "
                     f"its grant's count")
            return
        if k != g["used"]:
            p.append(f"seq {seq}: a use of grant {cg[:16]} numbered {k}; recounted from the stream, it is use "
                     f"{g['used']}")
        if m != g["count"]:
            p.append(f"seq {seq}: a use of grant {cg[:16]} names its count as {m}; the grant's is {g['count']}")

    def _capped(self, gid, g, standing):
        """v1.51 step 4 (D6): a grant under a capped line: a count within the
        cap, and under single_use a run named (no standing grant)"""
        p, cap = self.problems, self.caps.get(g["line"])
        if cap is None:
            return
        n = 1 if cap == "single_use" else cap
        what = "standing grant" if standing else "grant"
        if not g["count"]:
            p.append(f"{what} {gid[:16]}: no count, under line {g['line']}, whose {self._capname(cap)} caps its grants")
        elif g["count"] > n:
            p.append(f"{what} {gid[:16]}: count {g['count']}, past line {g['line']}'s max_count {n}")
        if cap == "single_use" and (standing or not g["run"]):
            p.append(f"{what} {gid[:16]}: under line {g['line']}, which is single_use, "
                     + ("a standing grant" if standing else "naming no run"))

    @staticmethod
    def _capname(cap):
        return "single_use" if cap == "single_use" else f"max_count={cap}"

    def _skipped(self, e):
        """v1.51 step 4 (D9): a standing grant skipped for its until"""
        p, gid = self.problems, e.get("grant")
        if not isinstance(gid, str) or not HEX64.fullmatch(gid) or not isinstance(e.get("file"), str) or \
                e.get("why") != "until passed" or e.get("run") != self.run:
            p.append(f"grant_skipped for {gid!r}: malformed (its grant, file, why or run)")
            return
        what = f"grant_skipped for {gid[:16]}"
        if self.decided or gid in self.grants:
            p.append(f"{what}: recorded after a decision or a grant record, not right after run_start")
        if gid in self.skipped:
            p.append(f"{what}: recorded twice")
        self.skipped[gid] = e["file"]
        try:
            until = int(datetime.datetime.strptime(str(e.get("until")), "%Y-%m-%dT%H:%M:%SZ")
                        .replace(tzinfo=datetime.timezone.utc).timestamp())
        except ValueError:
            p.append(f"{what}: its until is not a time")
            return
        if type(self.rs_ts) is not int or until * 1_000_000_000 > self.rs_ts:
            p.append(f"{what}: its until ({e.get('until')}) had not passed at run_start")

    def _defer_rec(self, r):
        """v1.42 step 5: a decision record's deferral fields"""
        p, d = self.problems, r.get("defer")
        seq = r.get("seq")
        dfo = self.defers.get(d) if isinstance(d, str) else None
        op = dfo is not None and dfo.get("op")            # v1.42 step 5b: released by a plan extension
        if r.get("cert_defer") is True:
            m = r.get("defer_marker")
            if r.get("decision_final") != "ALLOW":
                pass
            elif not isinstance(m, dict) or not isinstance(m.get("path"), str) or \
                    not re.fullmatch(r"[0-9a-f]{64}", str(m.get("sha256", ""))):
                p.append(f"seq {seq}: allowed under a defer rule's marker, which it does not name")
        elif r.get("decision_final") == "ALLOW" and d is not None and d != "none" and not op:
            p.append(f"seq {seq}: allowed after deferral {d!r}, but not under its marker")
        if d is None:
            return
        if d == "none":
            if not isinstance(r.get("defer_why"), str) or r.get("decision_final") == "ALLOW":
                p.append(f"seq {seq}: a defer note on a call not refused")
            return
        df = self.defers.get(d)
        if r.get("held") is True:
            if df is None or df["ended"] or df["refused"] or r.get("decision_final") == "ALLOW":
                p.append(f"seq {seq}: a deferred call's refusal naming {d!r}, which is not a deferral open and not yet "
                         f"refused")
            else:
                df["refused"] = True
            return
        if df is None or df["ending"] != "resolved" or df["decided"]:
            p.append(f"seq {seq}: decided again after deferral {d!r}, which has not ended resolved (or was decided "
                     f"again already)")
            return
        df["decided"] = True
        self.replays.discard(d)
        if r.get("decision_final") == "ALLOW" and not op:
            m = r.get("defer_marker")
            if not isinstance(m, dict) or m.get("sha256") != df["sha"]:
                p.append(f"seq {seq}: allowed after deferral {d}, under a marker other than the one that resolved it")

    def _notify(self, e):
        """v1.42 step 7: a post's outcome"""
        p, sid = self.problems, e.get("id")
        pr = self.props.get(sid)
        if pr is None:
            p.append(f"notify for {sid!r}, which no step_up record before it holds")
            return
        line = pr.get("line")
        if sid in self.notes:
            p.append(f"notify for {sid}: recorded twice")
            return
        self.notes[sid] = e.get("outcome")
        url = self.nt.get(line)
        if url is None:
            p.append(f"notify for {sid}: its rule (line {line}) has no notify=")
            return
        if e.get("rule_line") != line:
            p.append(f"notify for {sid}: names line {e.get('rule_line')!r}; its proposal is line {line}'s")
        if e.get("host") != notify_host(url) or e.get("url_sha256") != hashlib.sha256(url.encode()).hexdigest():
            p.append(f"notify for {sid}: names a host or URL other than line {line}'s notify=")
        if "url" in e:
            p.append(f"notify for {sid}: holds the URL itself")
        out, st, at = e.get("outcome"), e.get("status"), e.get("attempts")
        if out == "sent":
            if type(st) is not int or not 200 <= st <= 299 or at not in (1, 2):
                p.append(f"notify for {sid}: sent, without a 2xx status in 1 or 2 attempts")
        elif out == "failed":
            if not isinstance(e.get("why"), str) or (at is not None and at not in (1, 2)) or \
                    (st is not None and (type(st) is not int or 200 <= st <= 299)):
                p.append(f"notify for {sid}: failed, without why, or with a status or attempts the Warden does not write")
        elif out != "abandoned":
            p.append(f"notify for {sid}: an outcome {out!r} the Warden does not write")

    def ev(self, e):
        p = self.problems
        ev = e.get("event")
        if "intent" in e:                    # v1.42 step 7: in run_start only
            p.append(f"a {ev} record holds the user's request (intent), which is run_start's alone")
        if ev == "notify":                   # v1.42 step 7: written between other records' groups
            self._notify(e)
            return
        if ev != "run_frozen":
            self._freeze_due()
        if not (ev == "step_up" and self.await_prop is not None and e.get("id") == self.await_prop):
            self._prop_due()
        else:
            self.await_prop = None
        if ev == "defer":                     # v1.42 step 5
            did = e.get("id")
            if not isinstance(did, str) or did in self.defers or did in self.props:
                p.append(f"a defer record with a malformed or repeated id {did!r}")
                return
            if e.get("state") != "held":
                p.append(f"defer {did}: a state the Warden does not write")
            sc = e.get("scope")
            self.defers[did] = {"ended": False, "ending": None, "refused": False, "decided": False, "sha": None,
                                "unknown": e.get("unknown") is True, "escalate": e.get("escalate") is True,
                                "op": e.get("outside_plan") is True}
            if e.get("outside_plan") is True and e.get("escalate") is not False:
                p.append(f"defer {did}: outside the plan, and escalating (a plan extension resolves it)")
            self.ndefer += 1
            if sc not in ("run", "thread"):
                p.append(f"defer {did}: held with a scope the Warden does not write ({sc!r})")
            elif sc == "run":
                if not self.can_freeze:
                    p.append(f"defer {did}: held with scope=run, where run_start says the run cannot be frozen")
                self.runheld.add(did)
                if not self.frozen:
                    self.await_frz = did
            return
        if ev == "defer_end":
            did, end = e.get("id"), e.get("ending")
            df = self.defers.get(did)
            if df is None or df["ended"]:
                p.append(f"defer_end for {did!r}, which is not an open deferral")
                return
            df["ended"], df["ending"] = True, end
            if end == "resolved":
                if df["unknown"]:
                    p.append(f"defer_end for {did}: resolved, but nothing resolves a call deferred as UNKNOWN")
                if df["op"]:                         # v1.42 step 5b: by a plan extension
                    ext = e.get("plan_extension")
                    if ext not in self.exts:
                        p.append(f"defer_end for {did}: resolved by a plan extension {ext!r} no plan_extended "
                                 f"record before it holds")
                    elif self.exts[ext] != "SATISFIED":
                        p.append(f"defer_end for {did}: resolved by plan extension {str(ext)[:16]}, which the plan "
                                 f"gate did not authorize ({self.exts[ext]})")
                    sha = None
                else:
                    sha = e.get("marker_sha256")
                    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
                        p.append(f"defer_end for {did}: resolved, with no marker's SHA-256")
                df["sha"] = sha
                if did in self.runheld:
                    self.replays.add(did)
            elif end == "timeout":
                if not df["refused"]:
                    p.append(f"defer_end for {did}: timed out, with no record of its call's refusal before")
            elif end == "escalated":
                sid = e.get("step_up")
                if not df["escalate"]:
                    p.append(f"defer_end for {did}: escalated, but its rule does not escalate")
                if not isinstance(sid, str):
                    p.append(f"defer_end for {did}: escalated to no proposal")
                else:
                    self.await_prop = sid
            elif end != "abandoned":
                p.append(f"defer_end for {did}: an ending {end!r} the Warden does not write")
            return
        if ev == "plan_extended":             # v1.42 step 5b
            sha, vd = e.get("sha256"), e.get("verdict")
            if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha) or not isinstance(vd, str) or \
                    not isinstance(e.get("approver_uid"), int):
                p.append(f"a plan_extended record with a malformed SHA-256, verdict or approver ({sha!r})")
                return
            if vd != "SATISFIED" and self.exts.get(sha) == "SATISFIED":
                return                               # a refused resend of an authorized one keeps it
            self.exts[sha] = vd
            return
        if ev == "run_frozen":               # v1.42 step 4
            self._prop_due()
            if self.frozen:
                p.append("run_frozen while the run was frozen already")
            elif self.await_frz is None or e.get("step_up") != self.await_frz:
                p.append(f"run_frozen for {e.get('step_up')!r}, which is not the hold with scope=run just recorded")
            self.frozen, self.await_frz = True, None
            return
        if ev == "run_thawed":
            if not self.frozen:
                p.append("run_thawed while the run was not frozen")
            for sid in sorted(self.runheld):
                if not self._ended(sid):
                    p.append(f"run_thawed while {sid}, held with scope=run, was still held")
            if self.replays:
                p.append(f"run_thawed before {sorted(self.replays)[0]}, approved and held with scope=run, was "
                         f"decided again")
            self.frozen, self.runheld, self.replays = False, set(), set()
            return
        if ev == "step_up":
            sid = e.get("id")
            if not isinstance(sid, str) or sid in self.props:
                p.append(f"a step_up record with a malformed or repeated id {sid!r}")
                return
            held = e.get("mode") == "hold" and e.get("state") == "held"   # v1.42 step 3: no decision yet
            if not held and self.named.pop(sid, None) is None:
                p.append(f"step_up {sid}: no decision record before it names it")
            if held and sid in self.named:
                p.append(f"step_up {sid}: held, but a decision record before it names it")
            if e.get("mode") not in ("grant", "hold") or e.get("state") not in ("proposed", "held") or \
                    (e.get("mode") == "hold") != (e.get("state") == "held"):
                p.append(f"step_up {sid}: a mode and state the Warden does not write")
            if not isinstance(e.get("proposal"), str):
                p.append(f"step_up {sid}: no proposal")
            # v1.48 step 5 (D6): under a step_up mcp rule with arguments, the
            # proposal names exactly the call's values at that rule's pointers
            obj = e.get("resolved") if held else self.named_obj.pop(sid, None)
            spec = self.su_args.get(e.get("rule_line"))
            if spec and isinstance(e.get("proposal"), str):
                want = proposal_args_line(obj, spec[0], spec[1]) if isinstance(obj, str) else None
                lines = e["proposal"].splitlines()
                if want is None:
                    p.append(f"step_up {sid}: a proposal for a call whose arguments no grant can name as its rule "
                             f"decided them (or recorded by their digest)")
                elif len(lines) < 3 or lines[2] != want:
                    p.append(f"step_up {sid}: its grant does not name the call's arguments as D6 writes them "
                             f"(want {want!r})")
                else:
                    self.nargprop += 1
            self.props[sid] = {"ended": False, "text": e.get("proposal"), "held": held, "refused": False,
                               "line": e.get("rule_line")}
            self.nprop += 1
            if held:                             # v1.42 step 4: its scope
                sc = e.get("scope")
                if sc not in ("run", "thread"):
                    p.append(f"step_up {sid}: held with a scope the Warden does not write ({sc!r})")
                elif sc == "run":
                    if not self.can_freeze:
                        p.append(f"step_up {sid}: held with scope=run, where run_start says the run cannot be frozen")
                    self.runheld.add(sid)
                    if not self.frozen:
                        self.await_frz = sid
        elif ev == "grant":
            gid, text, prop = e.get("id"), e.get("text"), e.get("proposal")
            if not isinstance(text, str) or not isinstance(gid, str) or \
                    hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest() != gid:
                p.append(f"grant {gid!r}: its id is not the SHA-256 of its text")
                return
            standing = e.get("standing") is True              # v1.42 step 6
            if standing:
                prop = None
                if "proposal" in e or "approver_uid" in e:
                    p.append(f"grant {gid[:16]}: a standing grant, which approves no proposal, names one")
            elif prop not in self.props or self.props[prop]["ended"]:
                p.append(f"grant {gid[:16]}: approves {prop!r}, which is not an open proposal")
            elif self.d4 and not allow_line_same(self.props[prop]["text"], text):
                p.append(f"grant {gid[:16]}: approves {prop}, and its allow line is not the proposal's "
                         f"(v1.53 D4: wider than the proposal)")
            if gid in self.skipped:                         # v1.51 step 4 (D9)
                p.append(f"grant {gid[:16]}: recorded, after grant_skipped for it")
            if gid in self.grants:
                old = self.grants[gid]
                if standing or old["standing"] or prop is None or prop in old["props"]:
                    p.append(f"grant {gid[:16]} recorded twice")
                    return
                # v1.42 step 9: the same text approved again, for another open proposal (two proposals of
                # one call made within a second propose the same grant): one grant, its counts summed
                g2 = self._parse(text)
                old["count"] = old["count"] + g2["count"] if old["count"] and g2 and g2["count"] else 0
                cap = self.caps.get(old["line"])                # v1.51 step 4 (D6): joined within the cap
                if cap == "single_use":
                    p.append(f"grant {gid[:16]}: approved again for {prop}, joined, under line {old['line']}, which "
                             f"is single_use (one approval, one call)")
                elif cap is not None and (not old["count"] or old["count"] > cap):
                    p.append(f"grant {gid[:16]}: approved again for {prop}, joined, its count {old['count']} past "
                             f"line {old['line']}'s max_count {cap}")
                old["props"].add(prop)
                if not isinstance(e.get("approver_uid"), int):
                    p.append(f"grant {gid[:16]}: no approver")
                if "signed_by" in e or "sig" in e:
                    self._signed(gid, text, e, False, old)
                who = self._idp(gid, text, e, prop)           # v1.47 step 2
                if who:
                    old.setdefault("idp", {})[prop] = who
                return
            g = self._parse(text)
            if g is None:
                p.append(f"grant {gid[:16]}: its until is not a time")
                return
            if not standing and not isinstance(e.get("approver_uid"), int):
                p.append(f"grant {gid[:16]}: no approver")
            if standing or "signed_by" in e or "sig" in e:
                self._signed(gid, text, e, standing, g)
            self._capped(gid, g, standing)                     # v1.51 step 4 (D6)
            who = self._idp(gid, text, e, prop)                # v1.47 step 2
            g["idp"] = {prop: who} if who else {}
            if self.dir is None:
                self.dir = tempfile.TemporaryDirectory()
            path = os.path.join(self.dir.name, f"g{len(self.files)}.txt")
            with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
                fh.write(text)
            g.update(index=len(self.files), used=0, prop=prop, props={prop}, standing=standing, text=text)
            self.files.append(path)
            self.grants[gid] = g
        elif ev == "grant_end":                             # v1.47 step 4 (D7)
            self._grant_end(e)
        elif ev == "grant_skipped":                         # v1.51 step 4 (D9)
            self._skipped(e)
        elif ev == "step_up_end":
            sid, end = e.get("id"), e.get("ending")
            pr = self.props.get(sid)
            if pr is None or pr["ended"]:
                p.append(f"step_up_end for {sid!r}, which is not an open proposal")
                return
            pr["ended"] = True
            # v1.42 step 3: a held call denied or timed out was refused, recorded before its proposal ends
            if pr["held"] and end in ("denied", "timeout") and not pr["refused"]:
                p.append(f"step_up_end for {sid}: a held call {end}, with no record of its refusal before")
            if pr["held"] and end in ("approved", "abandoned") and pr["refused"]:
                p.append(f"step_up_end for {sid}: {end}, but its held call was refused")
            if end not in ("approved", "denied", "timeout", "abandoned"):
                p.append(f"step_up_end for {sid}: an ending {end!r} the Warden does not write")
            elif end == "approved":
                g = self.grants.get(e.get("grant"))
                if g is None or sid not in g["props"]:
                    p.append(f"step_up_end for {sid}: approved, but no grant record of its approval before it")
                elif sid in g.get("idp", {}) and e.get("approver") != g["idp"][sid]:
                    p.append(f"step_up_end for {sid}: names approver {e.get('approver')!r}; its grant's is "
                             f"{g['idp'][sid]!r}")
                if sid in self.runheld and pr["held"]:
                    self.replays.add(sid)        # v1.42 step 4: decided again before the thaw
            elif end == "denied" and not isinstance(e.get("approver_uid"), int):
                p.append(f"step_up_end for {sid}: denied by no one")

    def finish(self, complete):
        self._freeze_due()
        self._prop_due()
        if complete:
            for did, df in self.defers.items():
                if not df["ended"]:
                    self.problems.append(f"defer {did}: never ended")
        if complete and self.frozen:
            self.problems.append("the run ended frozen (no run_thawed after its last run_frozen)")
        for sid, seq in self.named.items():
            self.problems.append(f"seq {seq}: names proposal {sid}, which no step_up record holds")
        if complete:
            for sid, pr in self.props.items():
                if not pr["ended"]:
                    self.problems.append(f"step_up {sid}: never ended")
                if pr.get("line") in self.nt and sid not in self.notes:     # v1.42 step 7
                    self.problems.append(f"step_up {sid}: under line {pr['line']}'s notify=, with no notify outcome")

    def row(self, rec):
        """MainLoop's certificate row's grant part, or None"""
        if rec.get("cert_defer") is True:                  # v1.42 step 5: a defer rule's certificate
            return " defer"
        cg = rec.get("cert_grant")
        if cg is None:
            return ""
        g = self.grants.get(cg)
        gr, gw = rec.get("cert_grant_rule"), rec.get("cert_grant_witness")
        if g is None or type(gr) is not int or not isinstance(gw, str) or " " in gw or not gw:
            return None
        # v1.51 step 3 (D5): a use's number and the grant's count, under a capped line, for the
        # checker to judge (step 4 recounts them from the stream)
        if "cert_grant_use" in rec or "cert_grant_count" in rec:
            k, m = rec.get("cert_grant_use"), rec.get("cert_grant_count")
            if type(k) is not int or type(m) is not int or k < 0 or m < 0:
                return None
            return f" grant={g['index']}:{gr}:{gw} use={k}/{m}"
        return f" grant={g['index']}:{gr}:{gw}"


PLAN_VERDICTS = ("SATISFIED", "UNSATISFIED", "UNKNOWN")


# step 9 (review): the reasons the basic gate gives on plan_gate (why) for a plan refused with no step
# refused (pathology.c's suppression reasons)
GATE_WHYS = ("cycle", "empty", "capacity", "edge_index")


def gate_passed(r):
    """the gate's record lets the agent start: SATISFIED, and under the flow
    gate its breaker PASS"""
    return isinstance(r, dict) and r.get("verdict") == "SATISFIED" and \
        (r.get("gate") != "flow" or r.get("breaker") == "PASS")


def check_plan_gate(meta, records, problems, plan_file=None, complete=True):
    """v1.35 step 7: the plan gate's records (step 2, D9), with each other,
    with the run and with its hold. A plan_step is a step not SATISFIED
    (UNSATISFIED or UNKNOWN, with its reason), of the gate's plan, written
    before the gate's record; a plan_gate (gate plan or flow) says the
    verdict, once per gate, before any decision record. A refused plan
    starts no agent (no decision record follows), and is refused for a step
    it records (or a plan that could not be read); an authorized one records
    no step refused. v1.43 (D11): a step a step_up rule decides is recorded
    HELD (held for a person, decided by an approver when it is made), with
    its deciding line; it is no reason for a refusal. A held run passed the plan gate, on the plan it is held to, the
    same file by its SHA-256. With plan_file, the plan's SHA-256 is that
    file's. Returns the plan gate's record (or None)."""
    rs = meta.get("run_start", {})
    events = meta.get("plan_events", [])
    gates, steps = {}, []
    for before, r in events:
        where = f"the {r.get('event')} record of plan {r.get('plan')!r}"
        if before:
            problems.append(f"{where} follows {before} decision record(s): the gate decides a plan before the "
                            f"agent starts")
        if not isinstance(r.get("plan"), str) or not r.get("plan"):
            problems.append(f"{where} names no plan")
        if r.get("event") == "plan_step":
            if r.get("decision") not in ("UNSATISFIED", "UNKNOWN", "HELD"):
                problems.append(f"{where}: step {r.get('label')!r} recorded as {r.get('decision')!r} (a "
                                f"plan_step is a step not SATISFIED, or held for a person)")
            if r.get("decision") == "HELD" and not (isinstance(r.get("policy_line"), int) and r["policy_line"] > 0):
                problems.append(f"{where}: step {r.get('label')!r} held for a person names no step_up line")
            if not (isinstance(r.get("label"), str) and isinstance(r.get("kind"), str) and
                    isinstance(r.get("why"), str) and isinstance(r.get("policy_line"), int)):
                problems.append(f"{where}: a plan_step without its label, kind, deciding line and reason")
            if "plan" in gates:
                problems.append(f"{where}: step {r.get('label')!r} after the gate's verdict")
            steps.append(r)
            continue
        g = r.get("gate")
        if g not in ("plan", "flow"):
            problems.append(f"{where}: gate {g!r} is not one the Warden has")
            continue
        if g in gates:
            problems.append(f"{where}: a second {g} gate in one run")
        if r.get("verdict") not in PLAN_VERDICTS:
            problems.append(f"{where}: verdict {r.get('verdict')!r}")
        sha = r.get("plan_sha256")
        if sha is not None and not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
            problems.append(f"{where}: plan_sha256 {sha!r} is not a SHA-256")
        elif sha is None and "error" not in r and _version_at_least(rs.get("warden"), (1, 35)):
            problems.append(f"{where}: no plan_sha256 (the Warden records the plan's SHA-256 from 1.35)")
        if r.get("why") is not None and r.get("why") not in GATE_WHYS:
            problems.append(f"{where}: why {r.get('why')!r} is not a reason the gate gives")
        gates[g] = r
    # step 9 (review): the flow gate (--flow-policy) writes plan_step records too, and its own plan_gate
    gate = gates.get("plan") or gates.get("flow")
    # step 9 (review): a stream cut before the gate's record (--allow-incomplete), no decision after it
    cut = not complete and gate is None and not records
    if steps and gate is None and not cut:
        problems.append(f"{len(steps)} plan_step record(s) and no plan gate's verdict")
    if gate is not None:
        own = [s for s in steps if s.get("plan") == gate.get("plan")]
        if len(own) != len(steps):
            problems.append("a plan_step record names a plan other than the gate's")
        if isinstance(gate.get("actions"), int) and len(steps) > gate["actions"]:
            problems.append(f"{len(steps)} plan_step records for a plan of {gate['actions']} step(s)")
        refused_steps = [x for x in steps if x.get("decision") != "HELD"]
        if gate.get("verdict") == "SATISFIED" and refused_steps:
            problems.append(f"the plan was authorized, and {len(refused_steps)} of its steps are recorded as not "
                            f"SATISFIED")
        if gate.get("verdict") in ("UNSATISFIED", "UNKNOWN"):
            # the reason: a step, the parser's error, the plan's structure (step 9: why, a cycle), or
            # under the flow gate its flow axis (its steps all SATISFIED)
            if not refused_steps and "error" not in gate and gate.get("why") not in GATE_WHYS and \
                    not (gate.get("gate") == "flow" and gate.get("node_axis") == "SATISFIED"):
                problems.append("the plan was refused, and no step of it is recorded as the reason")
    for g, r in gates.items():
        if not gate_passed(r) and records:
            problems.append(f"the {g} gate refused the plan ({r.get('verdict')}"
                            f"{', breaker ' + str(r.get('breaker')) if g == 'flow' else ''}), and the stream "
                            f"holds {len(records)} decision record(s): a refused plan starts no agent")
    hold = rs.get("hold") if isinstance(rs.get("hold"), dict) else None
    if hold is not None:
        if gate is None:
            if not cut:
                problems.append("the run is held to a plan, and no plan gate decided it")
        else:
            if gate.get("plan") != hold.get("plan"):
                problems.append(f"the run is held to {hold.get('plan')!r}, the gate decided {gate.get('plan')!r}")
            if gate.get("plan_sha256") and gate.get("plan_sha256") != hold.get("plan_sha256"):
                problems.append(f"the plan held to (SHA-256 {hold.get('plan_sha256')}) is not the plan the gate "
                                f"decided ({gate.get('plan_sha256')}): it changed between the two")
    if plan_file is not None:
        try:
            with open(plan_file, "rb") as fh:
                want = hashlib.sha256(fh.read()).hexdigest()
        except OSError as e:
            problems.append(f"cannot read the plan {plan_file}: {e.strerror}")
            want = None
        got = (gate or {}).get("plan_sha256") or (hold or {}).get("plan_sha256")
        if want is not None:
            if gate is None and hold is None:
                problems.append(f"--plan {plan_file}: the run decided no plan")
            elif got is None:
                problems.append(f"--plan {plan_file}: the stream records no SHA-256 of its plan to compare")
            elif got != want:
                problems.append(f"the plan {plan_file} hashes to {want}, the run's plan to {got}")
    return gate


_HEX64 = re.compile(r"[0-9a-f]{64}")


def _sign_key_problems(sk, rs):
    """v1.49: run_start's sign_key, as the Warden writes it (warden_hwkey.inc.c)."""
    out = []
    if not isinstance(sk, dict):
        return ["run_start's sign_key is not an object"]
    store = sk.get("store")
    if store not in ("file", "pkcs11", "tpm2"):
        return [f"run_start's sign_key store {store!r} is not one the Warden writes"]
    if "log_pubkey" not in rs:
        out.append("run_start says where its signing key is held, but names no signing key (log_pubkey)")
    allowed = {"store", "hardware_required"}
    if store != "file":
        allowed |= {"provider_module", "provider_module_sha256"}
        for k in ("provider_module", "provider_module_sha256"):
            if not isinstance(sk.get(k), str) or not sk.get(k):
                out.append(f"run_start's sign_key ({store}) has no {k}")
        if isinstance(sk.get("provider_module_sha256"), str) and not _HEX64.fullmatch(sk["provider_module_sha256"]):
            out.append("run_start's sign_key provider_module_sha256 is not a SHA-256")
        if rs.get("crypto_provider") == "fips":
            out.append(f"run_start says the FIPS provider signed, but its key was held in a {store} device, "
                       f"which the Warden refuses in FIPS mode")
    if store == "pkcs11":
        allowed |= {"token_module", "token_module_sha256", "token"}
        for k in ("token_module", "token_module_sha256"):
            if not isinstance(sk.get(k), str) or not sk.get(k):
                out.append(f"run_start's sign_key (pkcs11) has no {k}")
        if isinstance(sk.get("token_module_sha256"), str) and not _HEX64.fullmatch(sk["token_module_sha256"]):
            out.append("run_start's sign_key token_module_sha256 is not a SHA-256")
        tok = sk.get("token")
        if tok is not None and (not isinstance(tok, dict) or set(tok) != {"label", "manufacturer", "model", "serial"}
                                or not all(isinstance(v, str) for v in tok.values())):
            out.append("run_start's sign_key token is not the token's label, manufacturer, model and serial")
    if store == "tpm2":
        allowed |= {"tcti"}
        if not isinstance(sk.get("tcti"), str) or not sk.get("tcti"):
            out.append("run_start's sign_key (tpm2) has no tcti")
    if not isinstance(sk.get("hardware_required"), bool):
        out.append("run_start's sign_key does not say whether a hardware key was required")
    elif sk["hardware_required"] and store == "file":
        out.append("run_start says a hardware key was required, but its key was a key file")
    extra = set(sk) - allowed
    if extra:
        out.append(f"run_start's sign_key has fields the Warden does not write: {', '.join(sorted(extra))}")
    return out


class DryCheck:
    """v1.29 (section 5, D10): a dry run's stream.

    Every record with "enforced":false is in a stream whose run_start says
    mode dry_run, refuses (DENY: the policy's verdict, which the dry run let
    through), and is not of a kind a dry run never lets through; none comes
    after a revocation; run_end says the same mode and counts them. In a
    stream that is not a dry run, no record says enforced:false.
    v1.36 (D9): record by record; a rename's two names are the record before
    or the one after."""

    def __init__(self, rs, sec):
        self.rs, self.dry = rs, rs.get("mode") == "dry_run"
        self.recs, self.dns, self.refused = sec["dry_recs"], sec["dry_dns"], sec["dry_refused"]
        self.revoked = False                 # a revocation so far (ordered by stream line)
        self.n = 0                           # records not enforced, the report's count
        self.prev = None                     # the record before
        self.wait = None                     # a rename's old name let through: its new name is next

    def head(self, meta, problems):
        rs = self.rs
        if rs.get("mode") not in (None, "dry_run"):
            problems.append(f"run_start's mode {rs.get('mode')!r} is not one the Warden writes")
        # v1.33.0: the architecture the Warden ran on (written from v1.33.0; open
        # flags are recorded in VAREK's encoding, x86_64's, on both)
        if "arch" in rs and rs.get("arch") not in ("x86_64", "aarch64"):
            problems.append(f"run_start's arch {rs.get('arch')!r} is not one the Warden writes")
        elif "arch" not in rs and _version_at_least(rs.get("warden"), (1, 33)):
            problems.append(f"run_start names the Warden {rs.get('warden')!r}, which records its architecture, "
                            f"but has none")
        elif "arch" in rs and not _version_at_least(rs.get("warden"), (1, 33)):
            problems.append(f"run_start records an architecture, but names the Warden {rs.get('warden')!r}, "
                            f"which records none")
        # v1.41: the provider that computed the chain and the signatures
        if "crypto_provider" in rs and rs.get("crypto_provider") not in ("fips", "default"):
            problems.append(f"run_start's crypto_provider {rs.get('crypto_provider')!r} is not one the Warden writes")
        elif "crypto_provider" not in rs and _version_at_least(rs.get("warden"), (1, 41)):
            problems.append(f"run_start names the Warden {rs.get('warden')!r}, which records its crypto provider, "
                            f"but has none")
        elif "crypto_provider" in rs and not _version_at_least(rs.get("warden"), (1, 41)):
            problems.append(f"run_start records a crypto provider, but names the Warden {rs.get('warden')!r}, "
                            f"which records none")
        # v1.49: where the signing key is held (written with log_pubkey)
        sk = rs.get("sign_key")
        if sk is not None:
            for pr in _sign_key_problems(sk, rs):
                problems.append(pr)
        end = meta.get("run_end")
        if isinstance(end, dict) and end.get("mode") != rs.get("mode"):
            problems.append(f"run_end's mode {end.get('mode')!r} is not run_start's {rs.get('mode')!r}")

    def ev(self, e):
        if e.get("event") == "revoked":
            self.revoked = True
        elif e.get("event") in ("resolution", "dns_question", "synthetic_address"):
            self.one(e, self.dns)

    def rec(self, r):
        if self.wait is not None:            # the old name's record waits on this one
            self.settle(r)
        self.one(r, self.recs)
        # v1.36 step 7 (D6a): in a pod a dry run refuses a connect the policy
        # refuses (and a name the proxy would relay) all the same, saying so:
        # only in a dry run under the node agent, a refusal of the policy's, enforced
        if "dry_run_refused" in r:
            seq, problems = r.get("seq"), self.refused
            if r.get("dry_run_refused") is not True:
                problems.append(f"seq {seq}: \"dry_run_refused\" is {r.get('dry_run_refused')!r}; the Warden writes only true")
            elif not self.dry or not isinstance(self.rs.get("node"), dict):
                problems.append(f"seq {seq}: a dry run's refusal in a pod, in a run that is not a dry run under the node agent")
            elif (r.get("action") not in ("net.connect", "net.proxy") and not self.listen(r)) or \
                    r.get("decision_final") != "DENY" or "enforced" in r:
                problems.append(f"seq {seq}: a dry run's refusal in a pod that is not a refused connect, proxied name, "
                                f"listen or accept")
        self.prev = r

    # v1.36 step 11 (review): and a listen or an accept, which would be
    # reached from the cluster's network: the system calls' numbers on the
    # Warden's two architectures
    LISTEN = {"x86_64": {50, 43, 288}, "aarch64": {201, 202, 242}}

    def listen(self, r):
        nrs = self.LISTEN.get((self.rs or {}).get("arch"), set())
        t = r.get("target")
        return r.get("action") == "other" and isinstance(t, str) and t.startswith("syscall:") and \
            t[8:].isdigit() and int(t[8:]) in nrs

    def pair(self, r, other):
        """a rename let through: both its names decided and recorded, the old
        then the new (v1.29 review)"""
        seq, act = r.get("seq"), r.get("action")
        want = "file.rename_to" if act == "file.rename_from" else "file.rename_from"
        if not other or other.get("action") != want or other.get("enforced") is not False or \
                other.get("agent_pid") != r.get("agent_pid"):
            self.recs.append(f"seq {seq}: a rename let through without its "
                             f"{'new' if want == 'file.rename_to' else 'old'} name decided and recorded "
                             f"{'next' if want == 'file.rename_to' else 'before it'}")

    def one(self, r, problems):
        if "enforced" not in r:
            return
        seq = r.get("seq", r.get("name"))
        if r.get("enforced") is not False:
            problems.append(f"seq {seq}: \"enforced\" is {r.get('enforced')!r}; the Warden writes only false")
            return
        self.n += 1
        if not self.dry:
            problems.append(f"seq {seq}: a record not enforced, in a run that is not a dry run")
            return
        if r.get("event") == "dns_question":
            if r.get("rule") not in ("no_rule", "wildcard_budget"):
                problems.append(f"seq {seq}: a stub question not enforced with rule {r.get('rule')!r}")
        elif r.get("decision_final") != "DENY":
            problems.append(f"seq {seq}: a record not enforced whose verdict is {r.get('decision_final')!r}: "
                            f"a dry run lets through only what the policy refused")
        if r.get("rule") in DRY_NEVER_LET:
            problems.append(f"seq {seq}: {r.get('rule')} let through: a dry run never lets it through")
        act = r.get("action")
        if act == "file.rename_from" and type(seq) is int:
            self.wait = (r, self.revoked)    # its new name is the next record's
            return
        if act == "file.rename_to" and type(seq) is int:
            self.pair(r, self.prev)
        if self.revoked:
            problems.append(f"seq {seq}: a call let through after the run was revoked")

    def settle(self, nx):
        """the old name's record, with the one after it (or none)"""
        r, late = self.wait
        self.wait = None
        self.pair(r, nx)
        if late:
            self.recs.append(f"seq {r.get('seq')}: a call let through after the run was revoked")

    def finish(self, meta, tail):
        if self.wait is not None:            # the stream ended on a rename's old name
            self.settle(None)
        end = meta.get("run_end")
        if self.dry and isinstance(end, dict) and end.get("not_enforced") != self.n:
            tail.append(f"run_end counts {end.get('not_enforced')!r} calls not enforced; the stream holds {self.n}")
        if not self.dry and isinstance(end, dict) and "not_enforced" in end:
            tail.append("run_end counts calls not enforced in a run that is not a dry run")
        return self.dry


def check_open_as(meta, openas_policy, problems):
    """v1.29 (section 1): run_start's open_as against the policy and the run"""
    rs = meta.get("run_start", {})
    oa = rs.get("open_as")
    if not openas_policy:
        if oa is not None:
            problems.append("run_start says files were opened as the agent, but the policy does not say "
                            "require warden 1.29")
        return
    if not isinstance(oa, dict):
        problems.append("the policy says require warden 1.29, but run_start does not say whom files were "
                        "opened as")
    elif oa.get("agent") is True:
        if not (type(oa.get("uid")) is int and type(oa.get("gid")) is int and oa["uid"] > 0 and oa["gid"] > 0
                and isinstance(oa.get("groups"), list) and all(type(g) is int and g > 0 for g in oa["groups"])):
            problems.append(f"run_start's open_as {oa!r} is malformed (or names root)")
    elif oa != {"agent": False, "why": "run_as_root"}:
        problems.append(f"run_start's open_as {oa!r} is malformed")


def check_baseline(meta, policy, problems):
    """v1.29 (section 2): a baseline's #@ header and run_start's baseline agree"""
    rs = meta.get("run_start", {})
    b = rs.get("baseline")
    try:
        with open(policy, encoding="utf-8", errors="replace") as fh:
            head = [ln.rstrip("\n") for ln in fh.readlines()[:8]]
    except OSError:
        head = []
    hdr = {}
    if head and head[0] == "#@ varek baseline 1":
        for ln in head[1:]:
            if not ln.startswith("#@ "):
                break
            k, _, v = ln[3:].partition(" ")
            hdr[k] = v
    if not hdr and b is None:
        return
    if not hdr:
        problems.append("run_start names a baseline, but the policy file is not one")
        return
    if not isinstance(b, dict):
        problems.append("the policy is a baseline, but run_start does not say so")
        return
    prof = hdr.get("profile", "").split(" ")
    want = {"format": 1, "profile": prof[0] if prof else "", "cwd": hdr.get("cwd"), "home": hdr.get("home"),
            "user": hdr.get("user"), "tmp": hdr.get("tmp"),
            "profile_sha256": prof[1] if len(prof) > 1 and prof[1] != "-" else ""}
    if b != want:
        problems.append(f"run_start's baseline {b!r} is not the policy file's header {want!r}")


class ChangesCheck:
    """v1.29: every change by name is in a run whose policy says require
    warden 1.29; an allowed one carries the flags its kind is decided as; a
    rename's old and new names are recorded together (seq n and n+1, the same
    process and outcome), never one without the other. v1.36 (D9): record by
    record; a rename's two names are the record before or the one after."""

    def __init__(self, openas_policy, problems):
        self.openas, self.problems = openas_policy, problems
        self.prev = self.wait = None

    def rec(self, r):
        if self.wait is not None:
            self.next_of(self.wait, r)
            self.wait = None
        problems = self.problems
        act = r.get("action")
        if act in CHANGE_FLAGS and not self.openas:
            problems.append(f"seq {r.get('seq')}: a change by name ({act}) in a run whose "
                            f"policy does not say require warden 1.29")
        elif act in CHANGE_FLAGS and r.get("decision_final") == "ALLOW":
            self.allowed(r)
        self.prev = r

    def next_of(self, r, nx):
        if not nx or nx.get("action") != "file.rename_to" or nx.get("decision_final") != "ALLOW" or \
                nx.get("agent_pid") != r.get("agent_pid") or nx.get("rule") != r.get("rule"):
            self.problems.append(f"seq {r.get('seq')}: a rename allowed without its new name decided and recorded next")

    def allowed(self, r):
        problems = self.problems
        act, seq = r["action"], r.get("seq")
        if r.get("rule") in MKDIR_EXISTS_RULES:                       # step 6
            if act != "file.mkdir" or r.get("open_flags") != "0x0" or r.get("errno") != 17:
                problems.append(f"seq {seq}: {act} recorded {r.get('rule')}, which the Warden writes only for "
                                f"a mkdir decided as a lookup (0x0) and answered EEXIST")
            return
        if r.get("open_flags") not in CHANGE_FLAGS[act]:
            problems.append(f"seq {seq}: {act} allowed as open flags {r.get('open_flags')!r}, not as its "
                            f"kind is decided ({'/'.join(CHANGE_FLAGS[act])})")
        if (act == "file.chdir") != (r.get("rule") == "chdir_continued"):
            problems.append(f"seq {seq}: {act} allowed with rule {r.get('rule')!r}")
        if act == "file.rename_from":
            if type(seq) is int:
                self.wait = r                # its new name is the next record's
            else:
                self.next_of(r, None)
        if act == "file.rename_to":
            pv = self.prev if type(seq) is int else None
            if not pv or pv.get("action") != "file.rename_from" or pv.get("decision_final") != "ALLOW":
                problems.append(f"seq {seq}: a rename's new name allowed without its old name before it")

    def finish(self):
        if self.wait is not None:
            self.next_of(self.wait, None)
            self.wait = None


def _node_launcher(rs):
    """v1.34: does run_start say a node agent's container ran the launcher
    (varek-init) first?"""
    node = rs.get("node")
    return isinstance(node, dict) and node.get("launcher") is True


V127_RULES = ("exec_allowed", "exec_not_in_ruleset", "exec_no_landlock", "exec_identity_mismatch",
              "exec_identity_unreadable", "open_not_found", "subagent_env")


def check_exec_set(meta, launches, problems, boot=None, bad=None, results=False):
    """v1.27: with launches on, run_start records Landlock (its ABI, or null
    without it) and the launch set, and names a Warden of 1.27 or later;
    without, none of them, and no record or event only launches on writes
    (review findings 4 and 5). v1.36 (D9): of the records, the first of the
    agent's own launch (boot), the first only launches on writes (bad), and
    whether an exec_result was written (results): ExecSetScan."""
    rs = meta.get("run_start", {})
    has = "exec_ruleset" in rs or "landlock" in rs
    w = rs.get("warden")
    if "warden" in rs and not (isinstance(w, str) and re.fullmatch(r"\d+\.\d+\.\d+", w)):
        problems.append(f"run_start names the Warden {w!r}, not a version")
    elif (launches or has) and not _version_at_least(w, (1, 27)):
        problems.append(f"run_start names the Warden {w!r}, but only 1.27 or later decides launches")
    if not launches:
        if has and _node_launcher(rs):
            # v1.34 step 7 (found by the sweep): under the node agent the
            # launcher runs first in every container and applies Landlock,
            # its launch set the container's command alone (and what starts
            # it), whatever the policy says of launches
            ll, ex = rs.get("landlock"), rs.get("exec_ruleset")
            if not _version_at_least(w, (1, 34)):
                problems.append(f"run_start names the launcher, but the Warden {w!r}: only 1.34 or later runs "
                                f"under the node agent")
            if not (isinstance(ll, dict) and type(ll.get("abi")) is int and ll["abi"] >= 1):
                problems.append(f"run_start names the launcher, but its landlock {ll!r} is not an ABI")
            # step 8 review (T4): the command alone, and what starts it: one
            # bootstrap entry, the launch the run's first record names, at
            # most one interpreter, each entry whole
            whys = [e.get("why") for e in ex] if isinstance(ex, list) else []
            if not isinstance(ex, list) or not ex or not all(
                    isinstance(e, dict) and isinstance(e.get("name"), str) and e["name"].startswith("/") and
                    isinstance(e.get("path"), str) and type(e.get("dev")) is int and type(e.get("ino")) is int and
                    isinstance(e.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", e["sha256"]) and
                    e.get("why") in ("bootstrap", "loader", "interpreter") for e in ex) or \
                    whys.count("bootstrap") != 1 or whys.count("interpreter") > 1:
                problems.append("run_start names the launcher, and the policy does not turn launches on, but its "
                                "launch set is not the command alone (and what starts it)")
            elif boot is not None and ex[whys.index("bootstrap")].get("name") != boot.get("target"):
                problems.append(f"run_start's launch set names the bootstrap {ex[whys.index('bootstrap')].get('name')!r}, "
                                f"but the agent's own launch was {boot.get('target')!r}")
        elif has:
            problems.append("run_start records a launch set or Landlock, but the policy does not turn "
                            "launches on (require warden 1.27)")
        if bad is not None:
            problems.append(f"seq {bad.get('seq')}: a record with rule {bad.get('rule')!r}, which "
                            f"only a run with launches on (require warden 1.27) writes")
        if results:
            problems.append("exec_result events, which only a run with launches on writes")
        re_ = meta.get("run_end")
        if isinstance(re_, dict) and "exec_identity_mismatch" in re_:
            problems.append("run_end says exec_identity_mismatch, which only a run with launches on writes")
        return
    ll, ex = rs.get("landlock", "missing"), rs.get("exec_ruleset")
    if not (ll is None or (isinstance(ll, dict) and type(ll.get("abi")) is int and ll["abi"] >= 1)):
        problems.append(f"run_start's landlock {ll!r} is neither null nor an ABI")
    if not isinstance(ex, list) or not all(
            isinstance(e, dict) and isinstance(e.get("name"), str) and isinstance(e.get("path"), str) and
            type(e.get("dev")) is int and type(e.get("ino")) is int and isinstance(e.get("sha256"), str) and
            e.get("why") in ("rule", "loader", "bootstrap", "interpreter") for e in ex):
        problems.append("run_start's exec_ruleset is missing or malformed")
        return
    names = [e["name"] for e in ex]
    if len(set(names)) != len(names):
        problems.append("run_start's launch set holds a name twice")
    if any(not re.fullmatch(r"[0-9a-f]{64}", e["sha256"]) for e in ex):
        problems.append("run_start's launch set holds a SHA-256 that is not 64 hex digits")


O_ACCMODE, O_TRUNC, O_CREAT = 3, 0o1000, 0o100


def path_rule_writable(r):
    """v1.27.1: does an allow path rule let the agent open for writing (an
    access mode of write or read-write, O_TRUNC or O_CREAT)? As the Warden
    reads it (warden_noexec.inc.c): the flags the rule requires, the rest
    free."""
    if r["kind"] != "p" or not (r["allow"] or r.get("step_up") or r.get("defer")):    # v1.42: a step_up rule writes under a grant (step 5: a defer rule under its marker)
        return False
    mask, value = int(r["mask"], 16), int(r["value"], 16)      # the checker prints them in hex
    if r.get("neg"):                                            # v1.46 step 5: a write clause writes
        return True
    for c in (1, 2, O_TRUNC, O_CREAT, 1 | O_TRUNC, 2 | O_TRUNC, 1 | O_CREAT, 2 | O_CREAT,
              O_CREAT | O_TRUNC, 1 | O_CREAT | O_TRUNC, 2 | O_CREAT | O_TRUNC):
        f = (c & ~mask) | value
        if (f & O_ACCMODE) in (1, 2) or f & (O_TRUNC | O_CREAT):
            return True
    return False


def _nx_under(p, d):
    """Is p inside d (or d itself)? As warden_noexec.inc.c's noexec_under."""
    return d == "/" or p == d or p.startswith(d + "/")


def _nx_parent(s):
    sl = s.rfind("/")
    return "/" if sl == 0 else s[:sl] if sl > 0 else s


def noexec_target(r):
    """v1.27.1 review: the directory (or file) a writable path rule's noexec
    mount is for, as warden_noexec.inc.c's noexec_target works it out:
    (target, exact). target None: a rule no directory bounds (the Warden
    refuses to start); "": a rule matching no absolute path (none). exact:
    the rule names one path, so the Warden mounts it, or its directory if it
    is not there (D3)."""
    c, m = r["c"], r.get("match")
    if m in ("suffix", "contains"):
        return None, False
    if m == "exact":
        return (c, True) if c.startswith("/") else ("", False)
    if m == "prefix":
        if not c.startswith("/"):
            return "", False
        return (c[:-1] if len(c) > 1 and c.endswith("/") else _nx_parent(c)), False
    if m == "glob":
        k = 0
        while k < len(c) and c[k] not in "*?[\\":
            k += 1
        if k == 0:
            return None, False
        out = c[:k]
        if not out.startswith("/"):
            return "", False
        if k < len(c):
            sl = out.rfind("/")
            return (out[:1] if sl == 0 else out[:sl]), False
        return (out[:-1] if len(out) > 1 and out.endswith("/") else out), True
    return "", False


def noexec_rule_reaches(r, s, file):
    """v1.29 (step 6): may writable rule r match s, or (a directory) a path
    inside it? As warden_noexec.inc.c's noexec_rule_reaches: every path a
    rule matches starts with its constant before the first wildcard."""
    c, m = r["c"], r.get("match")
    if m == "exact":
        return c.startswith("/") and (c == s if file else _nx_under(c, s))
    if m == "prefix":
        if not c.startswith("/"):
            return False
        stem = c
    elif m == "glob":
        k = 0
        while k < len(c) and c[k] not in "*?[\\":
            k += 1
        if k == 0:
            return True
        stem = c[:k]
        if not stem.startswith("/"):
            return False
    else:
        return True
    return s.startswith(stem) or (not file and stem.startswith(s + "/"))


def check_noexec_exec(meta, rules, openas, problems):
    """v1.29 (step 6): under `require warden 1.29`, run_start's noexec_exec:
    each place inside a directory mounted noexec that keeps exec (for the
    agent's own program or a file of the launch set). Each must be inside
    one listed directory, spelled canonically, and reached by no rule that
    lets the agent write; none of them is recorded under an earlier policy."""
    rs = meta.get("run_start", {})
    nx, ne = rs.get("noexec"), rs.get("noexec_exec")
    if not openas or not isinstance(nx, list):
        if ne is not None:
            problems.append("run_start records places kept executable inside the noexec mounts, but the "
                            "policy does not say require warden 1.29 (or nothing is mounted noexec)")
        return
    if not isinstance(ne, list) or not all(
            isinstance(e, dict) and set(e) <= {"path", "in", "file"} and isinstance(e.get("path"), str)
            and isinstance(e.get("in"), str) and e.get("file", True) is True for e in ne):
        problems.append("run_start's noexec_exec is missing or malformed")
        return
    listed = {e["path"] for e in nx if not e.get("missing")}
    writable = [r for r in rules if path_rule_writable(r)]
    for e in ne:
        p, d = e["path"], e["in"]
        if os.path.normpath(p) != p or p.startswith("//") or not p.startswith("/"):
            problems.append(f"run_start's noexec_exec names {p!r}, which is not spelled as a canonical path")
        elif d not in listed or p == d or not _nx_under(p, d):
            problems.append(f"run_start's noexec_exec keeps {p!r} executable inside {d!r}, which is not a "
                            f"directory run_start's noexec mounts, or does not hold it")
        else:
            hit = [r["line"] for r in writable if noexec_rule_reaches(r, p, bool(e.get("file")))]
            if hit:
                problems.append(f"run_start's noexec_exec keeps {p!r} executable, but policy line {hit[0]} "
                                f"lets the agent write there")


def _open_writes(flags):
    return (flags & O_ACCMODE) in (1, 2) or bool(flags & (O_TRUNC | O_CREAT))


def check_noexec(meta, rules, launches, problems, quiet=False):
    """v1.27.1: with launches on, a Warden of 1.27.1 or later records in
    run_start the directories it mounted noexec ("noexec"), each with the
    policy line of a rule that lets the agent write and that rule's own
    directory (target); null when the operator turned the mounts off
    (--writable-exec), which is reported, not failed. Without launches on,
    no such record.
    v1.27.1 review: each entry is checked against its rule (the directory
    the rule names, spelled canonically, none inside another, "file" only
    for a rule naming one file), every writable rule must be covered by an
    entry, and every open the stream records the agent making for writing
    under a policy rule must be under a listed directory. What the Warden's
    realpath found on the run's host cannot be repeated offline: an entry
    whose path is not its rule's directory as written is refused.
    v1.36 (D9): returns the entries when the records are to be checked
    against them (NoexecLoop, record by record), else None; quiet, it prints
    nothing (asked at run_start)."""
    rs = meta.get("run_start", {})
    has = "noexec" in rs
    if not launches:
        # v1.34: under the node agent's launcher, an empty list (the pod's own
        # mounts are the node agent's D4 check, not the Warden's)
        if has and not (_node_launcher(rs) and rs["noexec"] == []):
            problems.append("run_start records noexec mounts, but the policy does not turn launches on")
        return
    if not has:
        if _version_at_least(rs.get("warden"), (1, 27, 1)):
            problems.append(f"run_start names the Warden {rs.get('warden')!r}, which records its noexec "
                            f"mounts, but has none")
        return
    if not _version_at_least(rs.get("warden"), (1, 27, 1)):
        problems.append(f"run_start records noexec mounts, but names the Warden {rs.get('warden')!r}, "
                        f"which mounts nothing noexec")
        return
    nx = rs["noexec"]
    if nx is None:
        if not quiet:
            print("varek_audit: note: the Warden ran with --writable-exec: files the agent could write "
                  "were not mounted noexec, so they could be mapped executable")
        return
    keys = {"path", "target", "policy_line", "file", "missing"}
    if not isinstance(nx, list) or not all(
            isinstance(e, dict) and set(e) <= keys and isinstance(e.get("path"), str)
            and e["path"].startswith("/") and isinstance(e.get("target"), str)
            and e["target"].startswith("/") and type(e.get("policy_line")) is int
            and e.get("file", True) is True and e.get("missing", True) is True
            for e in nx):
        problems.append("run_start's noexec is malformed")
        return
    paths = [e["path"] for e in nx]
    if len(set(paths)) != len(paths):
        problems.append("run_start's noexec names a directory twice")
    for e in nx:
        p = e["path"]
        if os.path.normpath(p) != p or p.startswith("//"):
            problems.append(f"run_start's noexec names {p!r}, which is not spelled as a canonical path")
        for o in nx:
            if o is not e and o["path"] != p and _nx_under(p, o["path"]):
                problems.append(f"run_start's noexec names {p!r} inside {o['path']!r} (the Warden keeps "
                                f"only the outer)")
    writable = {r["line"]: r for r in rules if path_rule_writable(r)}
    for e in nx:
        p, line = e["path"], e["policy_line"]
        r = writable.get(line)
        if r is None:
            problems.append(f"run_start's noexec mounts {p!r} for policy line {line}, "
                            f"which does not let the agent write")
            continue
        if p == "/":
            problems.append("run_start's noexec mounts /, which the Warden refuses")
        t, exact = noexec_target(r)
        if not t:
            continue                      # reported below, once a rule
        if e["target"] not in ({t, _nx_parent(t)} if exact else {t}):
            problems.append(f"run_start's noexec gives policy line {line}'s directory as "
                            f"{e['target']!r}; the rule's is {t!r}")
        elif e.get("file") and not (exact and e["target"] == t):
            problems.append(f"run_start's noexec marks {p!r} a file, but policy line {line} names no "
                            f"single file there")
        elif e.get("file") and e.get("missing"):
            problems.append(f"run_start's noexec marks {p!r} both a file and not there")
        elif p != e["target"]:
            problems.append(f"run_start's noexec mounts {p!r} for policy line {line}, whose directory is "
                            f"{e['target']!r}: a rule that names its directory through a link (or . or "
                            f"..) matches no path the Warden resolves; name the directory itself")
    for line, r in sorted(writable.items()):
        t, _ = noexec_target(r)
        if t is None:
            problems.append(f"policy line {line} lets the agent write paths no directory bounds, "
                            f"and the Warden refuses to start with it")
        elif t and not any(_nx_under(t, e["target"]) or _nx_under(t, e["path"]) for e in nx):
            problems.append(f"policy line {line} lets the agent write under {t!r}, which run_start's "
                            f"noexec does not list")
    return nx


class ExecSetScan:
    """v1.36 (D9): what check_exec_set reads of the records: the first
    record of the agent's own launch, the first record only launches on
    writes, and whether any exec_result was written."""

    def __init__(self):
        self.boot = self.bad = None
        self.results = False

    def rec(self, r):
        if self.boot is None and r.get("rule") == "bootstrap_exec_allow":
            self.boot = r
        if self.bad is None and r.get("rule") in V127_RULES:
            self.bad = r

    def ev(self, e):
        if e.get("event") == "exec_result":
            self.results = True


class NoexecLoop:
    """v1.27.1: every open the stream records the agent making for writing
    under a policy rule is under a directory run_start's noexec lists
    (check_noexec's last part, record by record)."""

    def __init__(self, nx, problems):
        self.nx, self.problems = nx, problems

    def rec(self, rec):
        if rec.get("action") != "file.open" or type(rec.get("policy_line")) is not int or \
                rec["policy_line"] < 1 or \
                not (rec.get("decision_final") == "ALLOW" or rec.get("kernel_verdict") == "ALLOW"):
            return
        try:
            flags = int(rec.get("open_flags", "0x0"), 16)
        except (TypeError, ValueError):
            return
        res = rec.get("resolved")
        if _open_writes(flags) and isinstance(res, str) and res.startswith("/") and \
                not any(_nx_under(res, e["path"]) for e in self.nx):
            self.problems.append(f"seq {rec.get('seq')}: the agent opened {res!r} for writing, under no "
                                 f"directory run_start's noexec lists")


EXEC_REFUSALS = ("policy_match", "default_deny_unknown", "certificate_refused", "exec_no_landlock",
                 "exec_not_in_ruleset", "exec_unresolved",
                 # v1.27 review: a launch by a thread another thread's launch is ending:
                 # its path cannot be read, or its image (the call is refused, nothing run)
                 "intent_derivation_failed", "exec_identity_unreadable",
                 # v1.28.1 step 3: a sub-agent's launch the Warden could not make one
                 "subagent_threaded", "subagent_limit", "subagent_depth", "subagent_failed",
                 "subagent_same_image",
                 # v1.36 step 5: under the node agent, a sub-agent launched by the container's
                 # first process itself (it stays in the container's group)
                 "subagent_first_process",
                 # v1.31 review: a confined subject launched with a variable that names code
                 "subagent_env",
                 # v1.31 (the shared soak): a launch after the run was revoked (checked
                 # against the revocation with every other call refused as revoked)
                 "revoked",
                 # v1.35 step 9 (review): a launch the policy allows and the run's plan does not name
                 "outside_plan")
SUBAGENT_REFUSALS = ("subagent_threaded", "subagent_limit", "subagent_depth", "subagent_failed", "subagent_env",
                     "subagent_same_image", "subagent_first_process")
EXEC_RESULTS = ("launched", "failed", "gone", "killed")


class LaunchesCheck:
    """v1.27 (step 5), with launches on:
    - the launch set in run_start against the policy: each file admitted by a
      rule is one whose name the first exec rule that holds on it allows, at
      the line recorded; at most one bootstrap entry, the program the agent's
      own launch named, and an interpreter only with it; no file twice;
    - each refused launch asked of the policy again on its name, and each
      refusal only where it can happen (no Landlock only without it; a file
      not in the set only where the policy allows the name);
    - each allowed launch has one exec_result, after it, and no exec_result
      names anything else;
    - a process killed by the identity check: recorded in run_end, and the
      run fails the audit (a process ran what was not decided);
    - no launch is refused as before 1.27 (deny_only_nonfile_v191).
    Asked of the checker. v1.36 (D9): record by record. What it keeps is the
    allowed launches whose exec_result has not come yet (and the last
    DONE_KEPT whose has, for a second one), and the processes killed (each
    a problem already)."""

    ASKED = ("policy_match", "default_deny_unknown", "exec_not_in_ruleset", "exec_no_landlock",
             "certificate_refused") + SUBAGENT_REFUSALS
    DONE_KEPT = 4096

    def __init__(self, checker, policy, rules, rs, sec):
        self.checker, self.policy, self.rules, self.rs = checker, policy, rules, rs
        self.sec = sec
        ex = rs.get("exec_ruleset") if isinstance(rs.get("exec_ruleset"), list) else []
        self.ex = [e for e in ex if isinstance(e, dict)]
        self.first = None                    # the run's first record
        self.boot = None                     # the agent's own launch
        self.nboot = 0
        self.nallowed = self.nrefused = 0
        self.pending = {}                    # seq of an allowed launch -> waiting on its exec_result
        self.done = collections.OrderedDict()   # seq -> exec_results seen (1, or more: a problem)
        self.many = {}                       # seq -> exec_results seen, more than one
        self.killed = 0
        self.kills = {"envk": [], "mism": []}    # [record, the first allowed call after it]
        self.nkills = {"envk": 0, "mism": 0}
        self.after = {}                      # pid -> the kills waiting on an allowed call
        self.asked = Spool()
        self.lt = None                       # v1.46 step 3: the policy's labels, set by start_checks
        for e in self.ex:
            if e.get("why") == "rule":
                self.asked.add(e["name"].encode("utf-8", "surrogateescape").hex() or "=",
                               ("set", e["name"], e.get("policy_line")))

    def rec(self, r):
        if self.first is None:
            self.first = r
        if r.get("rule") == "bootstrap_exec_allow":
            self.nboot += 1
        act, rule, seq = r.get("action"), r.get("rule"), r.get("seq")
        pid = r.get("agent_pid")
        if type(pid) is not int:             # v1.36 step 11 (review): a malformed pid is no key
            pid = None
        if r.get("decision_final") == "ALLOW" and pid in self.after:
            for k in self.after.pop(pid):
                k[1] = seq                   # the first allowed call after the kill
        if rule == "exec_allowed":
            self.pending[seq] = act == "process.exec"
        if act == "process.exec" and rule == "bootstrap_exec_allow":
            if self.boot is None:
                self.boot = r
        elif act == "process.exec":
            if r.get("decision_final") != "ALLOW":
                self.refused(r)
            elif rule == "exec_allowed":
                self.nallowed += 1
        kind = "mism" if rule == "exec_identity_mismatch" else \
            "envk" if rule == "subagent_env" and act != "process.exec" else None
        if kind:
            self.nkills[kind] += 1
            if len(self.kills[kind]) < PROBLEMS_SHOWN:
                k = [r, None]
                self.kills[kind].append(k)
                if type(seq) is int:
                    self.after.setdefault(pid, []).append(k)

    def refused(self, r):
        self.nrefused += 1
        seq, rule = r.get("seq"), r.get("rule")
        A, C = self.sec["launches_a"], self.sec["launches_c"]
        if rule in self.ASKED and not (isinstance(r.get("resolved"), str) and r["resolved"]):
            A.append(f"seq {seq}: a launch refused as {rule!r} without the name it was decided on")
        if rule in self.ASKED and isinstance(r.get("resolved"), str) and r["resolved"]:
            self.asked.add(r["resolved"].encode("utf-8", "surrogateescape").hex() or "=",
                           ("rec", seq, rule, r.get("policy_line"), r.get("_held", 0)))
        rs = self.rs
        if rule == "deny_only_nonfile_v191":
            C.append(f"seq {seq}: a launch refused as before 1.27, but the policy decides launches")
        elif rule == "exec_no_landlock" and rs.get("landlock") is not None:
            C.append(f"seq {seq}: a launch refused for want of Landlock, but run_start records it")
        elif rule == "exec_not_in_ruleset" and rs.get("landlock") is None:      # review finding 5
            C.append(f"seq {seq}: a launch refused as not in the set, but without Landlock the "
                     f"Warden refuses every launch for that")
        if rule in ("exec_not_in_ruleset", "exec_no_landlock", "certificate_refused") + SUBAGENT_REFUSALS and \
                r.get("decision_raw") != "ALLOW":
            C.append(f"seq {seq}: a launch refused as {rule!r}, which follows only a decision to "
                     f"allow it, but the decision was {r.get('decision_raw')!r}")
        elif rule == "exec_unresolved" and r.get("decision_raw") not in ("UNKNOWN", "ALLOW"):
            C.append(f"seq {seq}: a launch refused as unresolved after a decision of "
                     f"{r.get('decision_raw')!r}")
        elif rule == "exec_identity_mismatch":
            pass
        elif rule == "outside_plan" and r.get("decision_raw") != "ALLOW":    # v1.35 step 9 (review)
            C.append(f"seq {seq}: a launch refused as outside the plan, which follows only a decision "
                     f"to allow it, but the decision was {r.get('decision_raw')!r}")
        elif rule not in EXEC_REFUSALS:
            C.append(f"seq {seq}: a launch refused with rule {rule!r}, not one the Warden writes")

    def ev(self, e, pos):
        if e.get("event") != "exec_result":
            return
        if e.get("result") == "killed":
            self.killed += 1                 # review finding 2
        ds = e.get("decision_seq")
        if type(ds) is int and ds < pos and e.get("result") in EXEC_RESULTS:
            if ds in self.pending:
                self.done[ds] = [1, self.pending.pop(ds)]
                if len(self.done) > self.DONE_KEPT:
                    self.done.popitem(last=False)
                return
            if ds in self.done:
                self.done[ds][0] += 1
                if self.done[ds][1]:
                    self.many[ds] = self.done[ds][0]
                return
        self.sec["launches_d"].append(f"an exec_result for seq {ds!r} that is not after an allowed launch, or says "
                                      f"{e.get('result')!r}")

    def finish(self, meta, complete, ndec):
        head, ex = self.sec["launches_head"], self.ex
        boot = self.boot
        # review finding 1: the agent's own launch is the run's first record, and the
        # only one; any other is a launch decided like every later one
        if ndec and (boot is None or self.first is not boot or boot.get("seq") != 0):
            head.append("the agent's own launch (bootstrap_exec_allow) is not the run's first record")
        if self.nboot > 1:
            head.append("more than one record of the agent's own launch")
        ids = [(e.get("dev"), e.get("ino")) for e in ex]
        if len(set(ids)) != len(ids):
            head.append("run_start's launch set holds a file twice")
        whys = [e.get("why") for e in ex]
        # (the bootstrap's own entry may read "rule" when a rule admits it too)
        if whys.count("bootstrap") > 1 or whys.count("interpreter") > 1 or ("interpreter" in whys and boot is None):
            head.append("run_start's launch set has more than one bootstrap or interpreter entry, or an "
                        "interpreter without the agent's own launch")
        if "bootstrap" in whys and boot is not None:
            b = ex[whys.index("bootstrap")]
            if b.get("name") != boot.get("target"):
                head.append(f"run_start's launch set names the bootstrap {b.get('name')!r}, but the agent's "
                            f"own launch was {boot.get('target')!r}")
        if any(not str(e.get("name", "")).startswith("/") for e in ex):
            head.append("run_start's launch set holds a name that is not absolute")
        self.holds(self.sec["launches_b"])
        E = self.sec["launches_e"]
        waiting = sorted([(s, 0) for s, launch in self.pending.items() if launch] if complete else [])
        for seq, n in sorted(waiting + list(self.many.items())):
            E.append(f"seq {seq}: an allowed launch with {n} exec_result records, not one")
        F = self.sec["launches_f"]
        if self.killed and not self.nkills["mism"] and not self.nkills["envk"]:
            F.append(f"{self.killed} exec_result records say killed, but no process was killed by the "
                     f"identity check")
        re_ = meta.get("run_end")
        flag = isinstance(re_, dict) and re_.get("exec_identity_mismatch") is True
        if complete and bool(self.nkills["mism"]) != flag:
            F.append("run_end's exec_identity_mismatch does not match the records")
        H = self.sec["launches_h"]
        for r, later in self.kills["envk"]:
            if r.get("decision_final") != "DENY":
                H.append(f"seq {r.get('seq')}: a subagent_env record that is not a refusal")
            H.append(f"seq {r.get('seq')}: pid {r.get('agent_pid')} was launched as a confined subject with "
                     f"{r.get('env')!r} set (it names code), after its launch was decided; it was killed")
            if later is not None:
                H.append(f"seq {later}: pid {r.get('agent_pid')} was allowed a call after it was killed")
        for _ in range(self.nkills["envk"] - len(self.kills["envk"])):
            H.append("(a process killed for its environment)")
        for r, later in self.kills["mism"]:
            H.append(f"seq {r.get('seq')}: pid {r.get('agent_pid')} ran {r.get('exe')!r}, not a program "
                     f"the Warden decided to run; it was killed (exec_identity_mismatch)")
            if later is not None:
                H.append(f"seq {later}: pid {r.get('agent_pid')} was allowed a call after it was killed")
        for _ in range(self.nkills["mism"] - len(self.kills["mism"])):
            H.append("(a process killed by the identity check)")
        return self.nallowed, self.nrefused

    def holds(self, B):
        if not len(self.asked):
            return
        ok, out, n, err = self.asked.ask(self.checker, self.policy, "holds")
        if not ok or n != len(self.asked):
            B.append(f"checker failed on the launches: {err.strip()}")
            return
        rules = self.rules
        exec_rules = [i for i, r in enumerate(rules) if r["kind"] == "e"]
        lt = self.lt
        # v1.46 step 3: a set entry is admitted under some set the run may hold (none, or each
        # label alone: the Warden's launch set); a refused launch is asked with its replayed set
        sets = [0] + ([1 << k for k in range(len(lt["names"]))] if lt else [])

        def first_under(row, held):
            i = next((i for i in exec_rules if i < len(row) and row[i] == "1" and takes_part(lt, rules[i], held)), None)
            return rules[i] if i is not None else None
        for ctx, row in zip(self.asked.contexts(), spool_words(out)):
            if ctx[0] == "set":                              # a set entry admitted by a rule
                _, name, line = ctx
                if not any(fr is not None and fr["allow"] and fr["line"] == line
                           for fr in (first_under(row, h) for h in sets)):
                    B.append(f"run_start's launch set holds {name!r} as admitted by line "
                             f"{line!r}, which does not allow it")
                continue
            _, seq, rule, line, held = ctx
            fr = first_under(row, held)
            if rule == "default_deny_unknown" and fr is not None:
                B.append(f"seq {seq}: a launch refused as matching no rule, but line {fr['line']} matches it")
            elif rule == "policy_match" and (fr is None or fr["allow"] or fr["line"] != line):
                B.append(f"seq {seq}: a launch refused by line {line!r}, which is not the deny rule "
                         f"that decides it")
            elif rule in ("exec_not_in_ruleset", "exec_no_landlock", "certificate_refused") + SUBAGENT_REFUSALS \
                    and (fr is None or not fr["allow"]):
                B.append(f"seq {seq}: a launch refused as {rule!r}, but the policy does not "
                         f"allow its name")


def policy_inspect(checker, policy):
    """v1.26.1: the policy's passthrough hosts (a list) in inspecting mode,
    or None when the policy does not turn inspecting mode on."""
    rq = subprocess.run([checker, policy, "proxy"], capture_output=True, text=True)
    f = rq.stdout.split()
    if rq.returncode != 0 or not f or f[0] != "inspect":
        return None
    end = f.index("gateway") if "gateway" in f else len(f)       # v1.43: the gateways come last
    return f[f.index("passthrough") + 1:end] if "passthrough" in f else []


def policy_gateways(checker, policy):
    """v1.43: the host:port of each `mcp gateway` (a set), as the checker reads
    the policy: a connection recorded as a gateway's is for one of them."""
    rq = subprocess.run([checker, policy, "proxy"], capture_output=True, text=True)
    f = rq.stdout.split()
    if rq.returncode != 0 or not f:
        raise ValueError("the checker failed on the policy's proxy directives")
    out = set()
    for u in (f[f.index("gateway") + 1:] if "gateway" in f else []):
        m = re.fullmatch(r"https://([^/:]+):([0-9]+)/.*", u)
        if not m:
            raise ValueError("the checker gave a gateway URL not in canonical form")
        out.add(f"{m.group(1)}:{m.group(2)}")
    return out


def policy_gateway_urls(checker, policy):
    """v1.57 step 4: the `mcp gateway` URLs (canonical), in the policy's
    order, as the checker reads the policy (a `hook chatgpt` or `hook gemini`
    policy's, with the proxy off, too)"""
    rq = subprocess.run([checker, policy, "proxy"], capture_output=True, text=True)
    f = rq.stdout.split()
    if rq.returncode != 0 or not f:
        raise ValueError("the checker failed on the policy's proxy directives")
    out = f[f.index("gateway") + 1:] if "gateway" in f else []
    if not all(re.fullmatch(r"https://[^/:]+:[0-9]+/[\x21-\x7e]*", u) for u in out):
        raise ValueError("the checker gave a gateway URL not in canonical form")
    return out


def policy_upstream(checker, policy):
    """v1.26 section 5: the policy's `proxy upstream` as "host:port", or None."""
    rq = subprocess.run([checker, policy, "proxy"], capture_output=True, text=True)
    f = rq.stdout.split()
    return f[f.index("upstream") + 1] if rq.returncode == 0 and "upstream" in f[:-1] else None


SYN_NET = ipaddress.ip_network("198.18.0.0/15")   # the Warden's synthetic addresses (v1.26)
SYN_MAX = 131070
# v1.26 (step 4): the rules of a connect handed to the proxy
HANDOFF_RULES = ("proxy_handoff", "proxy_handoff_in_progress", "proxy_handoff_failed")
# a hand-off that ended otherwise (as a dialed connect can)
HANDOFF_OTHER_RULES = ("already_connected", "socket_option_failed", "too_many_pending", "requester_gone",
                       "injection_failed", "dialed_descriptor_replaced")
# v1.26 review: the rules of a proxied decision the Warden refused
PROXY_REFUSE_RULES = ("policy_match", "default_deny_unknown", "fragment_escape_flags",
                      "fragment_escape_length", "certificate_refused", "wildcard_budget",
                      "resolution_failed", "address_refused", "run_ended", "revoked",   # v1.28: revoked
                      "outside_plan",       # v1.35 step 8: a held run's connection the plan names not (check_hold)
                      "gateway_host")       # v1.43: an `mcp gateway` host reached other than through its gateway
# v1.57.0: those it refused at once. Any other is refused after the policy allowed
# the connection and it was marked as one to read (its name did not resolve, or only
# to an address refused; the run ended or was revoked as it was dialed)
PROXY_REFUSED_AT_ONCE = ("policy_match", "default_deny_unknown", "certificate_refused", "fragment_escape_flags",
                         "fragment_escape_length", "outside_plan",     # v1.35 step 8
                         "gateway_host")
# v1.26 (step 6): the Warden's decision on what the proxy read, when it allowed
PROXY_ALLOW_RULES = ("proxy_dialed", "proxy_dial_failed")
PROXY_KINDS = ("tls", "http", "connect")
CLOSE_WHY = ("closed", "reset", "idle", "run_end", "unreported", "upstream_refused",
             "refused_request", "client_gone",       # v1.26 review: the last two
             "revoked")                              # v1.28 step 4
# v1.26.1 (step 4): an inspected connection's own reasons
TLS_CLOSE_WHY = ("server_tls", "client_tls", "tls_timeout", "max_body")   # step 6: max_body


HEX64 = re.compile(r"[0-9a-f]{64}")


def trust_names(rules, proxy_ports, passthrough):
    """v1.26.1 review: the names the run's CA may sign for, as the Warden's
    trust_names takes them: each allow host name rule's name (a wildcard's
    suffix) reachable on a proxied port, once each, without the passthrough
    hosts (named exactly)."""
    out = []
    for r in rules:
        if r["kind"] != "h" or not r["allow"] or not r["name"]:
            continue
        c = r["c"]
        if r["wild"]:
            head, colon, port = c.rpartition(":")
            if not colon or not head.startswith("?*."):
                continue
            name = head[3:]
        else:
            name, colon, port = c.partition(":")
        if colon and port != "*" and not (port.isdigit() and int(port) in (proxy_ports or [])):
            continue
        if (not r["wild"] and name in (passthrough or [])) or name in out:
            continue
        out.append(name)
    return out


def check_trust(meta, passthrough, problems, rules=(), proxy_ports=None):
    """v1.26.1 (step 3): in inspecting mode run_start records the trust the
    agent was given: the host's bundle and its hash, the run's CA (the hash of
    its DER) and how many names it may sign for, the trust store's hash,
    whether the CA's key was in locked memory, and the policy's passthrough
    hosts; without inspecting mode, none of it."""
    tr = meta.get("run_start", {}).get("trust")
    if passthrough is None:
        if tr is not None:
            problems.append("run_start records a trust setup, but the policy does not turn inspecting mode on")
        return
    ok = isinstance(tr, dict) and isinstance(tr.get("host_bundle"), str) and tr["host_bundle"].startswith("/") \
        and all(isinstance(tr.get(k), str) and HEX64.fullmatch(tr[k])
                for k in ("host_bundle_sha256", "ca_sha256", "trust_store_sha256")) \
        and type(tr.get("host_roots")) is int and tr["host_roots"] > 0 \
        and type(tr.get("ca_names")) is int and tr["ca_names"] >= 0 \
        and type(tr.get("ca_key_locked")) is bool and tr.get("passthrough") == passthrough
    if not ok:
        problems.append(f"run_start's trust {tr!r} is not inspecting mode's (the host's bundle, the "
                        f"run's CA, the trust store, passthrough {passthrough})")
    elif rules and tr["ca_names"] != len(trust_names(rules, proxy_ports, passthrough)):
        problems.append(f"run_start's CA may sign for {tr['ca_names']} name(s), but the policy gives it "
                        f"{len(trust_names(rules, proxy_ports, passthrough))}")


def _inspecting(meta):
    """run_start's proxy is in inspecting mode (review: no crash on a malformed one)."""
    pr = meta.get("run_start", {}).get("proxy")
    return isinstance(pr, dict) and pr.get("mode") == "inspect"


def check_proxy_start(meta, proxy_ports, problems, upstream=None, inspect=False):
    """v1.26 (step 8): with `proxy on` the Warden runs only with its proxy, so
    run_start names it: SNI mode, its listener on 127.0.0.1, an unprivileged
    user, and the policy's proxied ports; without `proxy on`, no proxy."""
    pr = meta.get("run_start", {}).get("proxy")
    # v1.26.1: and the SHA-256 of the warden-proxy that ran, exactly with it
    sha = meta.get("run_start", {}).get("proxy_binary_sha256")
    if proxy_ports is None:
        if pr is not None:
            problems.append("run_start names a proxy, but the policy does not turn it on")
        if sha is not None:
            problems.append("run_start names a proxy binary, but the policy does not turn the proxy on")
        return
    if not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
        problems.append(f"run_start's proxy_binary_sha256 {sha!r} is not a SHA-256")
    lst = pr.get("listen") if isinstance(pr, dict) else None
    if not isinstance(pr, dict) or pr.get("mode") != ("inspect" if inspect else "sni") or not isinstance(lst, str) or \
            not lst.startswith("127.0.0.1:") or _host_port(lst) in (None, 0) or \
            type(pr.get("uid")) is not int or type(pr.get("gid")) is not int or \
            pr.get("uid") == 0 or pr.get("gid") == 0 or pr.get("ports") != proxy_ports or \
            pr.get("upstream") != upstream:
        problems.append(f"run_start's proxy {pr!r} is not the policy's ({'inspecting' if inspect else 'SNI'} "
                        f"mode, an unprivileged user, ports {proxy_ports})")


def check_handoff_rules(checker, policy, rules, handoffs, problems, lt=None):
    """v1.26 (step 8): a connect was handed to the proxy only as the Warden
    decides: over its candidates (the address, then name:port for each name
    it belongs to), the first host rule (policy order) that holds on any of
    them must not be a deny, nor an allow that holds on the address itself (a
    numeric rule: that connect is dialed directly). A synthetic address is
    always handed over. Asked of the checker; handoffs is a Spool of each
    candidate (the record's seq, the candidate's place among its record's,
    the last of them)."""
    if not len(handoffs):
        return
    ok, out, n, err = handoffs.ask(checker, policy, "holds")
    if not ok or n != len(handoffs):
        problems.append(f"checker failed on the hand-offs' candidates: {err.strip()}")
        return
    hosts = [i for i, r in enumerate(rules) if r["kind"] == "h"]
    best = None                           # (rule index, candidate index)
    for (seq, ci, last, held), row in zip(handoffs.contexts(), spool_words(out)):
        first = next((i for i in hosts if row[i] == "1" and takes_part(lt, rules[i], held)), None)   # v1.46 step 3
        if first is not None and (best is None or first < best[0]):
            best = (first, ci)
        if not last:
            continue
        if best is not None:
            r = rules[best[0]]
            if not r["allow"]:
                problems.append(f"seq {seq}: a connect policy line {r['line']} denies was handed "
                                f"to the proxy")
            elif best[1] == 0:
                problems.append(f"seq {seq}: a connect policy line {r['line']} allows by its "
                                f"address was handed to the proxy, not dialed")
        best = None


def policy_credentials(checker, policy):
    """v1.28: the policy's credentials [(name, store, ref)] and the request
    rules that carry one {policy line: (name, header, scheme or None)}, as
    the checker reads them; v1.31: and the MCP tokens' audiences {name:
    (URL, opaque)}."""
    q = subprocess.run([checker, policy, "credentials"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ValueError(q.stderr.strip() or "the checker has no credentials mode")
    creds, rules, auds = [], {}, {}
    for line in q.stdout.splitlines():
        f = line.split(" ")
        if len(f) == 4 and f[0] == "credential":
            creds.append((f[1], f[2], f[3]))
        elif len(f) == 5 and f[0] == "rule" and f[1].isdigit():
            rules[int(f[1])] = (f[2], f[3], None if f[4] == "-" else f[4])
        elif len(f) == 4 and f[0] == "audience":
            auds[f[1]] = (f[2], f[3] == "opaque")     # v1.31: an MCP access token's audience
        elif line.strip():
            raise ValueError(f"an unexpected line from the checker: {line!r}")
    return creds, rules, auds


def policy_identity(checker, policy):
    """v1.28.1: the policy's trusted issuers {iss: (aud, jwks or None)}, trust
    domains {domain: bundle}, sub-agent rules {policy line: name} and
    whether it requires a user, as the checker reads them; v1.31: and the
    MCP resources trusted for the user's token {url: (aud or None, line)}."""
    q = subprocess.run([checker, policy, "identity"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ValueError(q.stderr.strip() or "the checker has no identity mode")
    iss, dom, sub, req, mres = {}, {}, {}, False, {}
    for line in q.stdout.splitlines():
        f = line.split(" ")
        if len(f) == 4 and f[0] == "issuer":
            iss[f[1]] = (f[2], None if f[3] == "-" else f[3])
        elif len(f) == 3 and f[0] == "spiffe":
            dom[f[1]] = f[2]
        elif len(f) == 3 and f[0] == "subagent" and f[1].isdigit():
            sub[int(f[1])] = f[2]
        elif line == "require on-behalf-of":
            req = True
        elif line == "require plan":
            pass                                   # v1.35 step 4b: policy_requires_plan reads it
        elif f[0] == "mcp-resource" and len(f) == 3:                  # v1.31
            mres[f[1]] = None if f[2] == "-" else f[2]
        elif f[0] in ("confined", "for") and len(f) in (3, 6):
            pass                                   # v1.31: policy_confined reads them
        elif line.strip():
            raise ValueError(f"an unexpected line from the checker: {line!r}")
    return iss, dom, sub, req, mres


def policy_requires_plan(checker, policy):
    """v1.35 step 4b (D7): whether the policy says `require plan`, as the
    checker reads it (`identity`)"""
    q = subprocess.run([checker, policy, "identity"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ValueError(q.stderr.strip() or "the checker has no identity mode")
    return "require plan" in q.stdout.splitlines()


def policy_confined(checker, policy):
    """v1.31: the policy's confined subjects {name: subject number}, as the
    checker reads them (`identity`: "confined K NAME mcp|subagent LINE SHA"),
    and the subject each rule is for {policy line: subject number} ("for LINE
    K"; a rule not listed is the agent's, 0)."""
    q = subprocess.run([checker, policy, "identity"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ValueError(q.stderr.strip() or "the checker has no identity mode")
    out, forl = {}, {}
    for line in q.stdout.splitlines():
        f = line.split(" ")
        if len(f) == 6 and f[0] == "confined" and f[1].isdigit():
            out[f[2]] = int(f[1])
        elif len(f) == 3 and f[0] == "for" and f[1].isdigit() and f[2].isdigit():
            forl[int(f[1])] = int(f[2])
    return out, forl


def expected_subject(obo, confined):
    """v1.31: the subject a decision for this chain is made as: the
    innermost sub-agent in it that is confined, else the agent (0). (The
    Warden's attribution: a sub-agent's subject is the one its launch rule
    declares, else its launcher's.)"""
    k = 0
    for t in obo if isinstance(obo, list) else []:
        m = SUBAGENT_TAG.fullmatch(t) if isinstance(t, str) else None
        if m and m.group(1) in confined:
            k = confined[m.group(1)]
    return k


SUBAGENT_TAG = re.compile(r"subagent:([a-z][a-z0-9_]{0,31})#([1-9][0-9]{0,9})")


class SubjectsCheck:
    """v1.31 (section 6): each decision that names a policy line names a
    rule of the subject it was made for: a confined subject's decisions only
    its own `for=` rules, the agent's (and an unconfined sub-agent's) only
    rules without one. The subject is the record's chain's (the Warden's
    attribution), the rule's the policy's, as the checker reads it."""

    def __init__(self, confined, forl, problems):
        self.confined, self.forl, self.problems = confined, forl, problems

    def rec(self, rec):
        line = rec.get("policy_line")
        if "decision_final" not in rec:
            return
        if type(line) is not int:
            # v1.31 review: a line given as a string or a float would pass the check below unseen
            self.problems.append(f"seq {rec.get('seq')}: a decision whose policy_line {line!r} is not an integer")
            return
        if line <= 0:
            return
        ks = expected_subject(rec.get("obo"), self.confined)
        kr = self.forl.get(line, 0)
        if ks != kr:
            self.problems.append(f"seq {rec.get('seq')}: a decision for subject {ks} (its chain {rec.get('obo')!r}) "
                                 f"cites policy line {line}, a rule for subject {kr}: "
                                 f"{'a server' if ks else 'the agent'} is decided by its own rules only")


# v1.31 (section 6): a JWT in compact form, as an MCP or user token is
# (v1.31 review: its JSON may start "{ ", "{\n", "{\r" or "{\t", and a JWE has five parts)
_B64_OBJ = r"(?:eyJ|eyA|ewo|ew0|ewk)[A-Za-z0-9_-]{6,}"
JWT_RX = re.compile(_B64_OBJ + r"\." + _B64_OBJ + r"\.[A-Za-z0-9_-]*|" +
                    _B64_OBJ + r"\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
# fields that hold what the agent sent (its paths, requests, MCP calls and
# names), where a token the agent itself chose to send is its own business
AGENT_FIELDS = ("target", "resolved", "mcp_name", "mcp_url", "rpc_id", "traceparent", "mcp_error", "name",
                "exe", "request_error", "tls_error", "why")


class TokenScan:
    """v1.31 (section 6): no token value anywhere the Warden or its helpers
    write: no JWT in any record of the run outside the fields that echo what
    the agent sent. (The values the run holds are never written: a
    credential is recorded by its placeholder's SHA-256, the user's token
    by its SHA-256.) v1.36 (D9): each record of the run as it is read (no
    second read of the stream)."""

    def __init__(self, problems):
        self.problems = problems

    def line(self, rec, i):
        problems = self.problems

        def walk(v, key, top, where):
            if isinstance(v, dict):
                for k, x in v.items():
                    walk(x, k, False, where)
            elif isinstance(v, list):
                for x in v:
                    walk(x, key, False, where)
            elif isinstance(v, str) and not (top and key in AGENT_FIELDS) and JWT_RX.search(v):
                problems.append(f"{where}: a token value in the stream (field {key!r})")
        # v1.31 review: only a decision (or a DNS question) echoes what the
        # agent sent; the Warden's other records are its own words
        echo = "decision_final" in rec or rec.get("event") == "dns_question"
        for k, x in rec.items():
            walk(x, k, echo, f"line {i}")
JWT_ALGS = ("RS256", "PS256", "ES256", "EdDSA", "RS384", "PS384", "ES384")      # v1.41: the SHA-384 forms


class ChainCheck:
    """v1.28.1 (section 5): who each decision was for. run_start's
    on_behalf_of: a user only verified by an issuer the policy trusts, with
    its audience, not expired at the start (and one if the policy requires
    it); an agent of this run, its SPIFFE ID verified in a trust domain the
    policy trusts, its control group when the policy names a sub-agent; the
    operator, unverified. Every decision record's obo resolves: "user" only
    with a user, then "agent", then each sub-agent after the launch that
    started it (by a rule with that subagent=, from the chain before it),
    never after its launch failed; the proxy's records are their hand-off's.
    finish() returns {sub-agent: decisions}, or None when the Warden predates
    the chain. v1.36 (D9): record by record; what it keeps is the run's
    sub-agents (at most SUB_MAX, the Warden's) and the open connections'
    chains. v1.36 step 12: SUB_MAX is the sub-agents held at once; a released
    one's subagent_ended (once, after it settled, with no sub-agent of its own
    left) drops it, its decisions folded into its name's (done), and no
    decision is for it after, the proxy's on its connections included."""

    def __init__(self, ident, rs, run, sec):
        self.ident, self.rs, self.run, self.sec = ident, rs, run, sec
        iss, dom, subrules, req, mres = ident
        self.subrules = subrules
        self.old = not _version_at_least(rs.get("warden"), (1, 28, 1))
        self.any_obo = False
        obo = rs.get("on_behalf_of")
        self.on = not self.old and isinstance(obo, dict) and isinstance(obo.get("agent"), dict) and \
            obo["agent"].get("run") == run
        user = obo.get("user") if self.on else None
        self.cg = obo["agent"].get("cgroup") if self.on else None
        self.base = ["user", "agent"] if user is not None else ["agent"]
        self.started = {}                # "NAME#n" -> (line of its launch record, the launcher's chain, cgroup)
        # v1.28.1 review: how each launch settled (subagent_settled, once, after
        # its launch); a decision for a sub-agent only after it settled launched
        self.settled = {}                # "NAME#n" -> (line, "launched" | "failed")
        self.count, self.per_name, self.conn_obo = {}, {}, {}
        self.launch_of = {}              # seq -> the sub-agent its record names (an exec_result's launch)
        self.waiting = {}                # sub-agent -> the outcomes its exec_result said, until it settled
        # v1.36 step 12: the released sub-agents, by name: [launches, decisions, fewest, most]
        self.done = {}
        self.children = {}               # sub-agent -> its sub-agents not released
        self.launch_seq = {}             # sub-agent -> its launch record's seq (for launch_of)

    def head(self, problems):
        iss, dom, subrules, req, mres = self.ident
        rs = self.rs
        if self.old:
            if "on_behalf_of" in rs or self.any_obo:
                problems.append("run_start or a record names who a decision was for, but only a Warden of 1.28.1 "
                                "or later records it")
            if req or subrules or iss or dom:
                problems.append("the policy trusts an issuer or a trust domain, requires a user or names a "
                                "sub-agent, which only a Warden of 1.28.1 or later reads")
            return
        obo = rs.get("on_behalf_of")
        if not self.on:
            problems.append("run_start has no on_behalf_of naming this run's agent")
            return
        user, agent, actors = obo.get("user"), obo["agent"], obo.get("actors")
        if user is not None:
            if not isinstance(user, dict):
                problems.append("run_start's user is not an object")
                user = {}
            i, mr = user.get("issuer"), user.get("mcp_resource")
            if mr is not None:
                # v1.31: an issuer found through a trusted MCP resource (the
                # discovery is the helper's; what it found is checked against the
                # policy's line): the line's audience, or its URL as written
                if not isinstance(mr, str) or mr not in mres:
                    problems.append(f"run_start's user was found through MCP resource {mr!r}, which the policy "
                                    f"does not trust")
                elif not (isinstance(i, str) and i.startswith("https://")):
                    problems.append(f"run_start's user's issuer {i!r}, found through {mr}, is not an https URL")
                elif user.get("audience") != (mres[mr] or mr):
                    problems.append(f"run_start's user has the audience {user.get('audience')!r}, not the one "
                                    f"trust mcp-resource {mr} names")
            elif not isinstance(i, str) or i not in iss:
                problems.append(f"run_start's user is vouched for by {i!r}, an issuer the policy does not trust")
            elif user.get("audience") != iss[i][0]:
                problems.append(f"run_start's user has the audience {user.get('audience')!r}, not the one the policy "
                                f"names for {i}")
            if user.get("verified") is not True:
                problems.append("run_start's user is not marked verified")
            if not (isinstance(user.get("subject"), str) and user["subject"]):
                problems.append("run_start's user has no subject")
            if user.get("algorithm") not in JWT_ALGS:
                problems.append(f"run_start's user was verified with {user.get('algorithm')!r}, not one of "
                                f"{', '.join(JWT_ALGS)}")
            if not (isinstance(user.get("token_sha256"), str) and HEX64.fullmatch(user["token_sha256"])):
                problems.append("run_start's user has no token SHA-256")
            t0, exp = rs.get("timestamp_ns"), user.get("expires")
            if type(exp) is not int or type(t0) is not int or exp * 1000000000 <= t0:
                problems.append("run_start's user's token had expired when the run started (or has no expiry)")
            if user.get("on_expiry", "revoke") not in ("revoke", "record"):
                problems.append(f"run_start's user says {user.get('on_expiry')!r} on expiry, not revoke or record")
            if actors is not None and not (isinstance(actors, list) and 0 < len(actors) <= 8 and
                                           all(isinstance(a_, dict) and isinstance(a_.get("subject"), str)
                                               and a_["subject"] for a_ in actors)):
                problems.append("run_start's actors are not a list of 1 to 8, each with a subject")
        elif req:
            problems.append("the policy requires on-behalf-of, but run_start names no user")
        elif actors is not None:
            problems.append("run_start lists actors, but no user")
        if "spiffe_id" in agent:
            d = agent.get("trust_domain")
            if not isinstance(d, str) or d not in dom:
                problems.append(f"the agent's SVID is in {d!r}, a trust domain the policy does not trust")
            elif not (isinstance(agent["spiffe_id"], str) and agent["spiffe_id"].startswith(f"spiffe://{d}/")):
                problems.append("the agent's SPIFFE ID is not in its trust domain")
            if agent.get("verified") is not True or not (isinstance(agent.get("svid_sha256"), str)
                                                           and HEX64.fullmatch(agent["svid_sha256"])):
                problems.append("the agent's SVID is not marked verified, or has no SHA-256")
        cg = agent.get("cgroup")
        if bool(subrules) != isinstance(cg, str):
            problems.append("run_start's agent names a control group, but the policy names no sub-agent" if cg else
                            "the policy names a sub-agent, but run_start's agent has no control group")
        op = rs.get("operator")
        if not (isinstance(op, dict) and type(op.get("uid")) is int and op.get("verified") is False):
            problems.append("run_start has no operator (its uid, marked not verified)")

    def ev(self, e, line):
        event = e.get("event")
        if event in ("proxy_close", "proxy_unreadable"):     # v1.36 step 12 (review): unreadable ends it too
            if type(e.get("proxy_conn")) is int:
                self.conn_obo.pop(e["proxy_conn"], None)
        if not self.on:
            return
        if event == "subagent_ended":
            self.ended(e.get("subagent"))
            return
        if event == "subagent_settled":
            tag = e.get("subagent")
            if not isinstance(tag, str) or e.get("result") not in ("launched", "failed") or tag in self.settled:
                self.sec["chain_settled"].append(f"a subagent_settled event that is malformed, or a second for {tag!r}")
                return
            self.settled[tag] = (line, e["result"])
            for res in self.waiting.pop(tag, []):
                self.outcome(tag, res)
        elif event == "exec_result":
            # each launch's exec_result is its own: the sub-agent its launch
            # record names (by decision_seq), and, once settled, the same outcome
            tag = e.get("subagent")
            want = self.launch_of.pop(e.get("decision_seq"), None) if type(e.get("decision_seq")) is int else None
            if tag != want:
                self.sec["chain_results"].append(f"an exec_result for the launch at seq {e.get('decision_seq')} names "
                                                 f"sub-agent {tag!r}, but that launch started {want!r}")
            elif tag is not None and e.get("result") in ("launched", "failed"):
                if tag in self.settled:
                    self.outcome(tag, e["result"])
                elif len(self.waiting) <= SUB_MAX:
                    self.waiting.setdefault(tag, []).append(e["result"])

    def ended(self, tag):
        """v1.36 step 12: subagent_ended, the Warden released tag"""
        problems = self.sec["chain_ended"]
        st = self.started.get(tag) if isinstance(tag, str) else None
        if st is None:
            problems.append(f"a subagent_ended event for {tag!r}, which is not a sub-agent launched and not "
                            f"yet released")
            return
        if tag not in self.settled:
            problems.append(f"sub-agent {tag} released before its launch settled (subagent_settled)")
        if self.children.get(tag):
            problems.append(f"sub-agent {tag} released while {self.children[tag]} sub-agent(s) it launched were not")
        # a connection still open for it would show as a later decision for
        # it, which rec() refuses (after it was released)
        n = self.count.pop(tag, 0)
        d = self.done.setdefault(tag.rsplit("#", 1)[0], [0, 0, n, n])
        d[0] += 1
        d[1] += n
        d[2], d[3] = min(d[2], n), max(d[3], n)
        del self.started[tag]
        self.settled.pop(tag, None)
        self.waiting.pop(tag, None)
        self.launch_of.pop(self.launch_seq.pop(tag, None), None)
        parent = st[3] if len(st) > 3 else None
        self.children.pop(tag, None)
        if parent is not None and self.children.get(parent):
            self.children[parent] -= 1

    def outcome(self, tag, res):
        if res != self.settled[tag][1]:
            self.sec["chain_results"].append(f"sub-agent {tag}'s exec_result says {res}, but it settled "
                                             f"{self.settled[tag][1]}")

    def rec(self, r, line):
        if "obo" in r:
            self.any_obo = True
        if not self.on:
            return
        problems, base, subrules = self.sec["chain_recs"], self.base, self.subrules
        started, settled = self.started, self.settled
        ob = r.get("obo")
        seq = r.get("seq")
        if "subagent" in r and len(self.launch_of) <= SUB_MAX:
            self.launch_of[seq] = r.get("subagent")
        if r.get("rule") == "subagent_unattributed":
            if ob != [] or r.get("decision_final") != "DENY":
                problems.append(f"seq {seq}: refused as in no group of the run, but not with an empty obo")
            return
        # v1.28.1 review: a call refused because its thread had gone, whose
        # group could not be read either
        if ob == [] and r.get("decision_final") == "DENY" and \
                r.get("rule") in ("intent_derivation_failed", "exec_identity_unreadable", "exec_identity_mismatch"):
            return
        if not (isinstance(ob, list) and all(isinstance(x, str) for x in ob) and ob[:len(base)] == base):
            problems.append(f"seq {seq}: obo {ob!r} does not begin with {base!r}")
            return
        chain = ob[len(base):]
        tags = []
        for k, x in enumerate(chain):
            m = SUBAGENT_TAG.fullmatch(x)
            if not m:
                problems.append(f"seq {seq}: obo names {x!r}, not a sub-agent")
                break
            tag = f"{m.group(1)}#{m.group(2)}"
            st = started.get(tag)
            if st is None:
                # v1.36 step 12: a number already launched, and not held: released
                if int(m.group(2)) <= self.per_name.get(m.group(1), 0):
                    problems.append(f"seq {seq}: a decision for sub-agent {tag} after it was released "
                                    f"(subagent_ended)")
                else:
                    problems.append(f"seq {seq}: a decision for sub-agent {tag} before (or without) a launch that "
                                    f"started it")
                break
            if st[1] != ob[:len(base) + k]:
                problems.append(f"seq {seq}: sub-agent {tag} in a chain other than the one that launched it")
                break
            se = settled.get(tag)
            if se is None:
                problems.append(f"seq {seq}: a decision for sub-agent {tag} before its launch is known to have "
                                f"happened (subagent_settled)")
                break
            if se[1] != "launched":
                problems.append(f"seq {seq}: a decision for sub-agent {tag} after its launch failed")
                break
            tags.append(tag)
        else:
            if tags:
                self.count[tags[-1]] = self.count.get(tags[-1], 0) + 1
        if r.get("rule") in SUBAGENT_REFUSALS and not subrules.get(r.get("policy_line")):
            problems.append(f"seq {seq}: a launch refused as {r.get('rule')!r}, but policy line "
                            f"{r.get('policy_line')} names no sub-agent")
        # a sub-agent's launch: by a rule with that subagent=, numbered in order
        if "subagent" in r:
            tag, pline = r.get("subagent"), r.get("policy_line")
            m = SUBAGENT_TAG.fullmatch(f"subagent:{tag}") if isinstance(tag, str) else None
            if not (r.get("action") == "process.exec" and r.get("rule") == "exec_allowed" and m):
                problems.append(f"seq {seq}: names a sub-agent {tag!r}, but is not an allowed launch")
            elif subrules.get(pline) != m.group(1):
                problems.append(f"seq {seq}: starts sub-agent {tag}, but policy line {pline} names "
                                f"{subrules.get(pline) or 'no sub-agent'}")
            elif int(m.group(2)) != self.per_name.get(m.group(1), 0) + 1 or tag in started:
                problems.append(f"seq {seq}: sub-agent {tag} is not the next launch of {m.group(1)}")
            else:
                self.per_name[m.group(1)] = int(m.group(2))
                want = (self.cg or "") + "".join("/" + t.replace("#", "-") for t in tags + [tag])
                if r.get("cgroup") != want:
                    problems.append(f"seq {seq}: sub-agent {tag}'s control group is {r.get('cgroup')!r}, not {want!r}")
                started[tag] = (line, ob, r.get("cgroup"), tags[-1] if tags else None)
                self.count.setdefault(tag, 0)
                self.launch_seq[tag] = seq                                     # v1.36 step 12
                if tags:
                    self.children[tags[-1]] = self.children.get(tags[-1], 0) + 1
        elif r.get("action") == "process.exec" and r.get("rule") == "exec_allowed" and subrules.get(r.get("policy_line")):
            problems.append(f"seq {seq}: a launch allowed by policy line {r.get('policy_line')}, which names "
                            f"sub-agent {subrules[r.get('policy_line')]}, started none")
        # the proxy's records are for whom the hand-off was
        if r.get("proxy_handoff") is True and type(r.get("proxy_conn")) is int:
            self.conn_obo[r["proxy_conn"]] = ob
        elif r.get("action") in ("net.proxy", "net.request", "net.mcp") and type(r.get("proxy_conn")) is int:
            want = self.conn_obo.get(r["proxy_conn"])
            if want is not None and ob != want:
                problems.append(f"seq {seq}: the proxy's decision on connection {r['proxy_conn']} is for {ob!r}, "
                                f"not {want!r}, whom the agent's connect was for")

    def finish(self):
        self.head(self.sec["chain_head"])
        if self.old:
            return None
        if not self.on:
            return {}
        problems = self.sec["chain_end"]
        for tag, (line, _) in self.settled.items():
            if tag not in self.started or self.started[tag][0] > line:
                problems.append(f"sub-agent {tag} settled, but no launch started it before")
        # a launched sub-agent with no decision of its own counts too (0)
        for tag in self.started:
            if tag not in self.settled or self.settled[tag][1] != "failed":
                self.count.setdefault(tag, 0)
        return SubCounts(self.count, self.done)


class SubCounts(dict):
    """v1.36 step 12: {sub-agent: decisions} for those not released, and, in
    done, the released ones by name: [launches, decisions, fewest, most]"""

    def __init__(self, live, done):
        super().__init__(live)
        self.done = done


def chain_summary(per_sub):
    """v1.30: the sub-agents by name, as the chain line shows them: how many
    were launched and how many decisions they had, with the range per launch
    when it varies (a 24-hour run launches hundreds of each). v1.36 step 12:
    the released ones counted by name, the others one by one."""
    by = {name: list(d) for name, d in getattr(per_sub, "done", {}).items()}
    for tag, n in per_sub.items():
        d = by.setdefault(tag.rsplit("#", 1)[0], [0, 0, n, n])
        d[0] += 1
        d[1] += n
        d[2], d[3] = min(d[2], n), max(d[3], n)
    out = []
    for name in sorted(by):
        k, total, lo, hi = by[name]
        each = f"{lo} each" if lo == hi else f"{lo} to {hi} each"
        out.append(f"{name} {k} launch{'es' if k != 1 else ''}, "
                   f"{total} decision{'s' if total != 1 else ''}"
                   f"{f' ({each})' if k > 1 else ''}")
    return "; ".join(out) if out else "none"


class CredentialsCheck:
    """v1.28 (section 5): run_start lists the policy's credentials (name,
    store, reference, in order; a version, a length, a placeholder's SHA-256;
    the helper's SHA-256), and none when the policy names none. Every
    request that carried a credential was allowed by a rule that names that
    credential and header, and every request such a rule allowed carried it;
    each refused swap follows the allowed request it refused. After
    `revoked` (by root, once) every decision is UNSATISFIED; the proxy's and
    the helper's answers follow it, the proxy holding no value; no lease is
    renewed after the helper revoked them. finish() returns (carried, swaps
    refused, revoked). v1.36 (D9): record by record, in stream order; what
    it keeps is the open connections' requests that carried a credential."""

    def __init__(self, creds, cred_rules, auds, rs, sec, notes, apv_issuers=False):
        self.creds, self.cred_rules, self.auds, self.rs = creds, cred_rules, auds or {}, rs
        self.apv_issuers = apv_issuers       # v1.47 step 2: the policy trusts approver issuers
        self.sec, self.notes = sec, notes
        self.names = {c[0]: c for c in creds}
        obo = rs.get("on_behalf_of") if isinstance(rs.get("on_behalf_of"), dict) else {}
        self.user = obo.get("user") if isinstance(obo.get("user"), dict) else None
        u = self.user
        self.exp_ns = u["expires"] * 1000000000 if u is not None and type(u.get("expires")) is int else None
        self.nrv = self.nex = 0
        self.rv = self.ex = None             # the first revocation, the first expiry of the user's token
        self.rline = self.exline = None
        self.between = 0                     # records and credential events between the expiry and the revocation
        self.prev_ts = None                  # the last timestamp, in stream order
        self.order_bad = False
        self.last_ts = None
        self.allowed_after_expiry = False
        self.carried = 0
        self.allowed_with = {}               # proxy_conn -> {request_seq: (credential, line)}
        self.refused_swaps = 0
        self.rp = self.rl = None
        self.failed_renewal = set()
        self.cur_exp = {}                    # v1.43 (D4): an MCP token's expiry after a re-read

    def after(self, line):
        return self.rline is not None and line > self.rline

    def stamp(self, x, line):
        """v1.28.1 review: the records are in time order (1 s of slack for the
        clock)"""
        t = x.get("timestamp_ns")
        if type(t) is not int:
            return
        if self.prev_ts is not None and t < self.prev_ts - 1000000000 and not self.order_bad:
            self.order_bad = True
            self.sec["cred_time"].append(f"line {line}: a record timestamped before the one before it (the stream is "
                                         f"not in time order)")
        self.prev_ts = t
        self.last_ts = t if self.last_ts is None else max(self.last_ts, t)

    def ev(self, e, line):
        event = e.get("event")
        if event in ("exec_result", "subagent_settled"):
            self.stamp(e, line)
            return
        if event == "proxy_close":
            # v1.28 review: the proxy's refusals for the revocation follow it
            if e.get("why") == "revoked" and not self.after(line):
                self.sec["cred_closes"].append(f"connection {e.get('proxy_conn')!r} closed as revoked, but no "
                                               f"revocation is recorded before it")
            if type(e.get("proxy_conn")) is int:
                self.allowed_with.pop(e["proxy_conn"], None)
            return
        if event == "dns_question":
            # and after it the stub looks nothing up
            if (e.get("rule") == "revoked") != self.after(line):
                self.sec["cred_dns"].append(f"a stub question {'refused as revoked before' if e.get('rule') == 'revoked' else 'answered after'} "
                                            f"the revocation")
            return
        if event not in CRED_EVENTS:
            return
        self.stamp(e, line)
        if event == "revoked":
            self.nrv += 1
            if self.rv is None:
                self.rv, self.rline = e, line
        elif event == "on_behalf_of_expired":
            self.nex += 1
            if self.ex is None:
                self.ex, self.exline = e, line
        if self.ex is not None and self.rline is None and line > self.exline:
            self.between += 1
        self.event(e, line)

    def event(self, e, line):
        problems, notes = self.sec["cred_events"], self.notes
        ev = e.get("event")
        if ev == "credential_refused":
            key = (e.get("proxy_conn"), e.get("request_seq"))
            got = self.allowed_with.get(key[0], {}).get(key[1]) if all(type(k) is int for k in key) else None
            if got is None or got[0] != e.get("credential") or got[1] >= line or not isinstance(e.get("why"), str):
                problems.append(f"a credential_refused for connection {key[0]!r} request {key[1]!r} that follows "
                                f"no allowed request carrying {e.get('credential')!r}")
            self.refused_swaps += 1
        elif ev in ("revocation_proxy", "revocation_leases"):
            if not self.after(line):
                problems.append(f"{ev} without the run being revoked before it")
                return
            if ev == "revocation_proxy":
                if self.rp is not None:
                    problems.append("revocation_proxy recorded more than once")
                self.rp = e
                if e.get("values_held") != 0:
                    problems.append(f"after the revocation the proxy still held {e.get('values_held')!r} "
                                    f"credential value(s)")
            else:
                if self.rl is not None:
                    problems.append("revocation_leases recorded more than once")
                self.rl = line
                if type(e.get("revoked")) is not int or type(e.get("failed")) is not int:
                    problems.append("a malformed revocation_leases record")
                elif e["failed"]:
                    notes.append(f"{e['failed']} Vault lease(s) could not be revoked (they end at their "
                                 f"duration)")
        elif ev in ("credential_reread", "credential_reread_failed"):
            # v1.43 (D4): a file store's token rotated during the run, taken
            # up by the helper and the proxy (or not, and the value in force
            # stays): only a file credential, never after the run's revocation;
            # a re-read MCP token (not opaque) lives past its re-read
            c = self.names.get(e.get("credential"))
            if c is None or c[1] != "file":
                problems.append(f"{ev} for {e.get('credential')!r}, which is not one of the policy's file "
                                f"credentials")
            elif self.after(line):
                problems.append(f"{ev} for {c[0]} after the run was revoked")
            elif ev == "credential_reread_failed":
                if not isinstance(e.get("why"), str):
                    problems.append(f"credential_reread_failed for {c[0]} without why")
                else:
                    notes.append(f"credential {c[0]}: a changed file was not taken up ({e['why']}); the value "
                                 f"in force stayed")
            elif not isinstance(e.get("version"), str) or type(e.get("length")) is not int or e["length"] < 1:
                problems.append(f"credential_reread for {c[0]} without its new version and length")
            else:
                ad = self.auds.get(c[0])
                if ad is not None and not ad[1]:
                    if type(e.get("expires")) is not int or type(e.get("timestamp_ns")) is not int or \
                            e["expires"] * 1000000000 <= e["timestamp_ns"]:
                        problems.append(f"credential_reread for MCP token {c[0]} without an expiry after it")
                        return
                    self.cur_exp[c[0]] = e["expires"]
                elif "expires" in e:
                    problems.append(f"credential_reread for {c[0]} records an expiry, but it is not a JWT MCP token")
        elif ev in ("lease_renewed", "lease_renewal_failed"):
            c = self.names.get(e.get("credential"))
            if c is None or c[1] != "vault":
                problems.append(f"{ev} for {e.get('credential')!r}, which is not one of the policy's Vault "
                                f"credentials")
            elif self.rl is not None and line > self.rl:
                problems.append(f"{ev} for {c[0]} after the helper revoked the run's leases")
            elif c[0] in self.failed_renewal:
                problems.append(f"{ev} for {c[0]} after its renewal failed (a failed renewal is not retried)")
            elif ev == "lease_renewed" and type(e.get("ttl")) is not int:
                problems.append(f"lease_renewed for {c[0]} without its new duration")
            elif ev == "lease_renewal_failed":
                self.failed_renewal.add(c[0])
                notes.append(f"the lease of credential {c[0]} could not be renewed: {e.get('why')}")

    def rec(self, rec, line):
        self.stamp(rec, line)
        if self.ex is not None and self.rline is None and line > self.exline:
            self.between += 1
        # nothing is allowed after the user's token's expiry unless an expiry
        # recorded before it says the run goes on
        if self.exp_ns is not None and not self.allowed_after_expiry and \
                rec.get("decision_final") == "ALLOW" and type(rec.get("timestamp_ns")) is int \
                and rec["timestamp_ns"] > self.exp_ns + 2000000000 and \
                not (self.ex is not None and self.ex.get("action") == "record"):
            self.allowed_after_expiry = True
            self.sec["cred_expiry"].append(f"seq {rec.get('seq')}: allowed after the user's token expired, with no "
                                           f"expiry recorded before it that lets the run go on")
        problems = self.sec["cred_recs"]
        if self.after(line) and rec.get("decision_final") != "DENY":
            problems.append(f"seq {rec.get('seq')}: a decision {rec.get('decision_final')!r} after the run was "
                            f"revoked (every decision after it is UNSATISFIED)")
            return
        # v1.28 review: a refusal for the revocation follows it
        if rec.get("rule") == "revoked" and not self.after(line):
            problems.append(f"seq {rec.get('seq')}: refused as revoked, but no revocation is recorded before it")
            return
        if rec.get("action") not in ("net.request", "net.mcp"):          # v1.31: an MCP call too
            return
        has = "credential" in rec or "credential_header" in rec
        allowed = rec.get("decision_final") == "ALLOW" and \
            rec.get("rule") == ("mcp_allowed" if rec.get("action") == "net.mcp" else "request_allowed")
        want = self.cred_rules.get(rec.get("policy_line")) if allowed else None
        if has:
            if not allowed or want is None or (rec.get("credential"), rec.get("credential_header")) != want[:2]:
                problems.append(f"seq {rec.get('seq')}: a request that carried credential "
                                f"{rec.get('credential')!r} in {rec.get('credential_header')!r}, which its "
                                f"deciding rule (line {rec.get('policy_line')!r}) does not name")
                return
            self.carried += 1
            # v1.31 (section 6): an MCP token only on an allowed MCP call to its server
            ad = self.auds.get(rec.get("credential"))
            if ad is not None and (rec.get("action") != "net.mcp" or rec.get("mcp_url") != ad[0]):
                problems.append(f"seq {rec.get('seq')}: MCP token {rec.get('credential')} (for {ad[0]}) released "
                                f"on {'a call to ' + str(rec.get('mcp_url')) if rec.get('action') == 'net.mcp' else 'a request'}")
                return
            # v1.31: an MCP token is not released past its expiry
            rs = self.rs
            ex = next((e.get("expires") for e in (rs.get("credentials") if isinstance(rs.get("credentials"), list) else []) if isinstance(e, dict)
                       and e.get("name") == rec.get("credential") and "audience" in e), None)
            ex = self.cur_exp.get(rec.get("credential"), ex)              # v1.43 (D4): after a re-read, its expiry
            if type(ex) is int and type(rec.get("timestamp_ns")) is int and rec["timestamp_ns"] >= (ex + 1) * 1000000000:
                problems.append(f"seq {rec.get('seq')}: MCP token {rec.get('credential')} released after its expiry")
            key = (rec.get("proxy_conn"), rec.get("request_seq"))
            if all(type(k) is int for k in key):
                self.allowed_with.setdefault(key[0], {})[key[1]] = (rec["credential"], line)
        elif want is not None:
            problems.append(f"seq {rec.get('seq')}: an allowed request whose rule (line {rec.get('policy_line')}) "
                            f"names credential {want[0]}, recorded without it")

    def head(self, complete, problems):
        rs, creds, auds = self.rs, self.creds, self.auds
        listed = rs.get("credentials")
        # v1.47 step 2: the helper verifies approvers' ID tokens
        if self.apv_issuers and not (isinstance(rs.get("secrets_binary_sha256"), str) and
                                     HEX64.fullmatch(rs["secrets_binary_sha256"])):
            problems.append("the policy trusts approver issuers, and run_start names no warden-secrets that "
                            "verified their tokens")
        if not creds:
            # v1.28.1: the helper also runs to verify the user's token or the
            # agent's SVID (v1.47: or approvers' ID tokens), and is then
            # recorded without credentials
            obo = rs.get("on_behalf_of") if isinstance(rs.get("on_behalf_of"), dict) else {}
            verified = "user" in obo or (isinstance(obo.get("agent"), dict) and "spiffe_id" in obo["agent"])
            # v1.57 step 4 (D3): or ChatGPT's users' tokens, in a ChatGPT hook run (v1.58: or Gemini's)
            verified = verified or (rs.get("mode") == "hooks" and rs.get("platform") in (*GPT_PLATFORMS,))
            # v1.60 step 3 (D9): or the agents' names, in Google's signed header, in an Agent Gateway hook run
            verified = verified or (rs.get("mode") == "hooks" and rs.get("platform") == "agent-gateway")
            if listed is not None or ("secrets_binary_sha256" in rs and not verified and not self.apv_issuers):
                problems.append("run_start lists credentials, but the policy names none")
        elif not isinstance(listed, list) or len(listed) != len(creds):
            problems.append(f"run_start does not list the policy's {len(creds)} credential(s)")
        else:
            if not (isinstance(rs.get("secrets_binary_sha256"), str) and HEX64.fullmatch(rs["secrets_binary_sha256"])):
                problems.append("run_start has credentials but not warden-secrets' SHA-256")
            seen_ph = set()
            for c, e in zip(creds, listed):
                if not isinstance(e, dict) or (e.get("name"), e.get("store"), e.get("ref")) != c:
                    problems.append(f"run_start's credentials are not the policy's (at {c[0]})")
                    break
                ph = e.get("placeholder_sha256")
                ln = e.get("length")
                if not (isinstance(e.get("version"), str) and e["version"] and isinstance(e.get("policy_line"), int)
                        and type(ln) is int and 1 <= ln <= 8192 and isinstance(ph, str) and HEX64.fullmatch(ph)
                        and ph not in seen_ph):
                    problems.append(f"run_start's credential {c[0]} without a version, a length, its policy "
                                    f"line or a placeholder's SHA-256 of its own")
                    break
                seen_ph.add(ph)
                # v1.31: an MCP token says its server; a JWT one, its expiry
                # (in the future when the run started), an opaque one, opaque
                aud = auds.get(c[0])
                t0 = rs.get("timestamp_ns")
                if aud is None:
                    if any(k in e for k in ("audience", "opaque", "expires")):
                        problems.append(f"run_start's credential {c[0]} is listed as an MCP token, which its line "
                                        f"does not say")
                elif e.get("audience") != aud[0] or (e.get("opaque") is True) != aud[1]:
                    problems.append(f"run_start's credential {c[0]} is listed for another server than its line's "
                                    f"{aud[0]}, or opaque where its line is not (or the reverse)")
                elif not aud[1] and not (type(e.get("expires")) is int and type(t0) is int and
                                         e["expires"] * 1000000000 > t0):
                    problems.append(f"run_start's MCP token {c[0]} has no expiry, or had expired when the run started")
                elif aud[1] and "expires" in e:
                    problems.append(f"run_start's opaque MCP token {c[0]} is listed with an expiry")
        if self.nrv > 1:
            problems.append("the run is recorded revoked more than once")
        # v1.28.1 step 4: the user's token's expiry. Once at most, for the user
        # run_start names, at or after its expiry, doing what run_start says; a
        # revocation it makes follows it (unless the run was revoked already).
        user, ex, rv = self.user, self.ex, self.rv
        if self.nex > 1:
            problems.append("the user's token is recorded expired more than once")
        if ex is not None:
            e = ex
            if user is None:
                problems.append("on_behalf_of_expired, but run_start names no user")
            elif e.get("expires") != user.get("expires") or e.get("subject") != user.get("subject") \
                    or e.get("action") != user.get("on_expiry", "revoke"):
                problems.append("on_behalf_of_expired does not match the user run_start names (subject, expiry, "
                                "what is done)")
            elif type(e.get("timestamp_ns")) is not int or type(user.get("expires")) is not int \
                    or e["timestamp_ns"] < user["expires"] * 1000000000:
                problems.append("on_behalf_of_expired is recorded before the token expired")
        by_expiry = rv is not None and rv.get("by") == "on_behalf_of_expiry"
        if rv is not None and by_expiry:
            if ex is None or ex.get("action") != "revoke" or self.exline > self.rline:
                problems.append("the run is recorded revoked for the user's token's expiry, but no expiry that "
                                "revokes is recorded before it")
        elif rv is not None and not (rv.get("by_uid") == 0 and type(rv.get("by_pid")) is int and rv["by_pid"] > 0):
            problems.append("the run is recorded revoked by a peer that is not root, or without who asked")
        if ex is not None and ex.get("action") == "revoke" and rv is None:
            problems.append("the user's token expired and the run should have been revoked, but no revocation "
                            "is recorded")
        self.by_expiry = by_expiry

    def finish(self, complete):
        self.head(complete, self.sec["cred_head"])
        # the expiry is recorded as soon as the token expired, its revocation
        # next, with nothing between; a stream, whole or not, that runs past
        # the expiry records it
        if self.ex is not None and self.rv is not None and self.by_expiry and self.between:
            self.sec["cred_between"].append("records between the token's expiry and the revocation it made (it is "
                                            "made at once)")
        if self.exp_ns is not None and self.ex is None and self.last_ts is not None and \
                self.last_ts > self.exp_ns + 2000000000:
            self.sec["cred_unrecorded"].append("the user's token expired during the run, but its expiry is not "
                                               "recorded (on_behalf_of_expired)")
        if self.rline is not None and complete and self.creds and self.rp is None:
            self.notes.append("the run was revoked, but the proxy never answered that it cleared its values")
        return self.carried, self.refused_swaps, self.rline is not None


def check_dialed_denies(checker, policy, rules, dialed, problems, lt=None):
    """v1.26 review: the Warden dials no address a rule denies: for each
    address a proxied connection dialed (addr:port), the first host rule that
    holds on it must not be a deny. Asked of the checker; dialed is their
    Spool."""
    if not len(dialed):
        return
    ok, out, n, err = dialed.ask(checker, policy, "holds")
    if not ok or n != len(dialed):
        problems.append(f"checker failed on the addresses dialed: {err.strip()}")
        return
    hosts = [i for i, r in enumerate(rules) if r["kind"] == "h"]
    for (seq, d, held), row in zip(dialed.contexts(), spool_words(out)):
        first = next((i for i in hosts if row[i] == "1" and takes_part(lt, rules[i], held)), None)   # v1.46 step 3
        if first is not None and not rules[first]["allow"]:
            problems.append(f"seq {seq}: a proxied connection dialed {d}, which policy line "
                            f"{rules[first]['line']} denies")


REQUEST_REFUSE_RULES = ("policy_match", "default_deny_unknown", "certificate_refused", "max_body",
                        "fragment_escape_length", "revoked",       # v1.28: revoked
                        "mcp_query",                               # v1.31: a POST to an MCP endpoint with a query
                        "mcp_endpoint_variant",                    # review: to another spelling of one
                        "outside_plan")                            # v1.35 step 8: a held run (check_hold)

# v1.31 (section 3): an MCP call's refusals (net.mcp): by the policy, or a
# call the proxy could not read (mcp_unreadable), whose Mcp-Method or
# Mcp-Name header disagrees with its body (mcp_header_mismatch), or whose
# body is over the limit (max_body)
MCP_REFUSE_RULES = ("policy_match", "default_deny_unknown", "certificate_refused", "max_body",
                    "mcp_arguments",              # v1.48 step 3: the arguments a rule needs could not be written
                    "mcp_modify",                 # v1.48 step 4: its rule's drops and sets could not be applied
                    "fragment_escape_length", "revoked", "mcp_unreadable", "mcp_header_mismatch",
                    # step 5: the agent's own bearer token (D6), a credential past its expiry
                    "mcp_token_user", "mcp_token_audience", "mcp_token_expired", "mcp_token_malformed",
                    "credential_expired",
                    "outside_plan")         # v1.35 step 8: a held run's call no step names (check_hold)
MCP_TOKEN_KINDS = ("placeholder", "jwt", "opaque", "malformed")
MCP_BODY_DEFAULT = 1 << 20                 # an mcp rule without max_body=


def mcp_variant(rules, url):
    """v1.31 review: url is an mcp rule's URL but for ASCII case or a
    trailing '/' (and is not that URL): the Warden refuses a POST to it
    (mcp_endpoint_variant). As warden_pxdecide.inc.c's px_mcp_variant."""
    if mcp_endpoint(rules, url) is not None:
        return False
    key = lambda u: (u[:-1] if u.endswith("/") else u).lower()          # noqa: E731
    return any(r["kind"] == "m" and key(r["c"].split("#", 1)[0]) == key(url) for r in rules)


def mcp_endpoint(rules, url):
    """v1.31: the most of a body the proxy reads for a POST to url, if an mcp
    rule (any subject's) names url, else None. An mcp rule's constant is
    <canonical URL>#<METHOD>#<NAME>."""
    ls = [r["max_body"] or MCP_BODY_DEFAULT for r in rules if r["kind"] == "m" and r["c"].startswith(url + "#")]
    return max(ls) if ls else None


UNRESERVED = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def target_problem(t):
    """v1.26.1 review: why a request's target (/path?query) is one the proxy
    must refuse (section 2: a server could read it as another path), or None.
    As proxy_parse.c's target_ok, written again here."""
    if not t.startswith("/"):
        return "a target that is not a path"
    path, q, query = t.partition("?")
    if "?" in query:
        return "more than one '?'"
    segs = path.split("/")[1:]
    for k, sg in enumerate(segs):
        if sg == "" and k < len(segs) - 1:
            return "an empty path segment ('//')"
        if sg in (".", ".."):
            return "a '.' or '..' path segment"
    for i, ch in enumerate(t):
        c = ord(ch)
        if c < 0x21 or c > 0x7e:
            return "a byte outside 0x21-0x7e"
        if ch in "\\;#":
            return "a '\\', ';' or '#'"
        if ch == "%":
            hx = t[i + 1:i + 3]
            if len(hx) != 2 or any(x not in "0123456789abcdefABCDEF" for x in hx):
                return "a bad percent escape"
            v = int(hx, 16)
            if v in (0x2f, 0x5c) or v in UNRESERVED:
                return "a percent escape of '/', '\\' or an unreserved byte"
    return None


class RequestsCheck:
    """v1.26.1 (step 6): every net.request is a request of a connection passed
    on to be inspected, before its close, numbered 1, 2, ... on it, with none
    after a refusal; its object is METHOD scheme://name:port/... for that
    connection's name and port (https, or http for plain HTTP), in a target
    form the proxy reads one way (review); an allowed one's max_body is its
    deciding rule's, its declared length within it, and one refused for
    max_body declared a longer body. Each allowed request with a body has
    one request_body, after it and before its connection's close: a
    declared length sent whole (or "incomplete": less, the connection
    ended), within max_body unless it says it passed it (then it stopped at
    it). v1.36 (D9): in stream order as it comes; what it keeps is the
    connections not yet closed (and the ids of those closed)."""

    def __init__(self, rules, problems, refused, gateways=frozenset(), args=None, narrowed=None, gpt=None):
        self.rules, self.problems, self.refused = rules, problems, refused
        self.gpt = gpt                   # v1.57 step 4: a ChatGPT run's platform, or None (ChatgptCheck checks its routes)
        self.narrowed = narrowed         # v1.48 step 4: each narrowed call, for check_narrowed
        self.args = args                 # v1.48 step 3: each tools/call's object, for check_mcp_arguments
        self.gateways = gateways         # v1.43: the policy's gateways, as host:port
        self.conns = {}                  # proxy_conn -> (position, name:port, scheme): passed on to be inspected
        self.state = {}                  # proxy_conn -> {"next", "refused", "closed", "body": pending or None}
        self.closed_insp = IdSet()       # closed, and passed on to be inspected
        self.closed = IdSet()            # closed
        self.n = 0                       # requests (and MCP calls)

    def rec(self, rec, pos):
        if rec.get("action") == "net.proxy" and rec.get("rule") == "proxy_dialed" and \
                rec.get("inspected") is True and type(rec.get("proxy_conn")) is int and \
                rec["proxy_conn"] not in self.closed_insp:
            # v1.43: a gateway's connection is plain HTTP from the agent, its
            # requests https to the server: only for a gateway the policy names
            gw = rec.get("gateway") is True
            if gw and (rec.get("proxy_kind") != "http" or rec.get("target") not in self.gateways):
                self.problems.append(f"seq {rec.get('seq')}: connection {rec['proxy_conn']} recorded as a gateway's, "
                                     f"for {rec.get('target')!r}, which the policy names no gateway for")
                gw = False
            self.conns.setdefault(rec["proxy_conn"], (pos, rec.get("target"),
                                                      "http" if rec.get("proxy_kind") == "http" and not gw else "https"))
        if rec.get("action") in ("net.request", "net.mcp"):
            self.request(rec, pos)
            # v1.48 step 3: a tools/call's object, for the arguments it must carry
            rs = rec.get("resolved")
            if self.args is not None and rec.get("action") == "net.mcp" and rec.get("mcp_method") == "tools/call" and \
                    isinstance(rs, str) and rs:
                b = mcp_base(rs)
                self.args.add(rs[:b].encode().hex() or "=",
                              {"seq": rec.get("seq"), "obo": rec.get("obo"), "part": rs[b + 1:] if b < len(rs) else None,
                               "hashed": rec.get("args_hashed"), "sha": rec.get("args_sha256"), "rule": rec.get("rule"),
                               "obj": rs, "ts": rec.get("timestamp_ns"), "line": rec.get("policy_line")})
            # v1.26.1 (step 7): a refused request is asked of the policy again
            # (check_refused_requests); v1.48 step 3: not one whose arguments
            # the record holds only the digest of (its object is not recorded)
            if rec.get("decision_final") == "DENY" and rec.get("args_hashed") is not True and \
                    rec.get("rule") in ("policy_match", "default_deny_unknown", "max_body") and \
                    isinstance(rec.get("resolved" if rec.get("action") == "net.mcp" else "target"), str) and \
                    (rec.get("action") == "net.request" or rec.get("resolved")):
                obj = rec["resolved"] if rec.get("action") == "net.mcp" else rec["target"]
                self.refused.add(obj.encode().hex(),
                                 {k: rec.get(k) for k in ("seq", "rule", "policy_line", "obo", "action",
                                                          "body_len", "body_declared", "_held")})

    def ev(self, e):
        event = e.get("event")
        if event not in ("proxy_close", "request_body", "mcp_body"):
            return
        cid = e.get("proxy_conn")
        if type(cid) is not int:
            self.problems.append(f"a {e.get('event')} record with a malformed connection id {cid!r}")
            return
        if event == "mcp_body":                          # v1.48 step 4
            st, rs = self.state.get(cid), e.get("request_seq")
            if cid in self.closed or not st or st.get("narrow") is None or st["narrow"] != rs:
                self.problems.append(f"connection {cid}: an mcp_body for request {rs!r}, which no narrowed call awaits")
                return
            st["narrow"] = None
            if e.get("narrowed") is not True or e.get("sent") not in (True, False):
                self.problems.append(f"connection {cid}: an mcp_body that does not say it was narrowed and sent or not")
            elif e["sent"] and not (type(e.get("body_len")) is int and e["body_len"] >= 0 and
                                    isinstance(e.get("body_sha256"), str) and HEX64.fullmatch(e["body_sha256"])):
                self.problems.append(f"connection {cid}: a narrowed body sent without its length and SHA-256")
            elif not e["sent"]:
                if not isinstance(e.get("why"), str) or not e["why"]:
                    self.problems.append(f"connection {cid}: a narrowed call not sent, without why")
                st["refused"] = True                     # the proxy refused it: the connection takes no more
            return
        if event == "proxy_close":
            st = self.state.pop(cid, None)
            if st and st.get("narrow") is not None and e.get("why") != "unreported":
                self.problems.append(f"connection {cid}: closed with narrowed call {st['narrow']} never reported "
                                     f"(an mcp_body is missing)")
            if st and st["body"] is not None and e.get("why") != "unreported":
                self.problems.append(f"connection {cid}: closed with the body of request {st['body'][0]} never "
                                     f"recorded (a request_body is missing)")
            if cid in self.conns or cid in self.closed_insp:
                self.closed_insp.add(cid)
            self.conns.pop(cid, None)
            self.closed.add(cid)
            return
        self.body(e, cid)

    def body(self, b, cid):
        problems = self.problems
        rs = b.get("request_seq")
        st = self.state.get(cid)
        if cid in self.closed:
            problems.append(f"connection {cid}: a request_body after the connection's close")
            return
        if not st or st["body"] is None or st["body"][0] != rs:
            problems.append(f"a request_body for connection {cid!r} request {rs!r}, which has no body pending")
            return
        _, mb, kind, decl = st["body"]
        ln, exc, inc = b.get("body_len"), b.get("exceeded_max_body") is True, b.get("incomplete") is True
        if type(ln) is not int or ln < 0 or \
                not (isinstance(b.get("body_sha256"), str) and HEX64.fullmatch(b["body_sha256"])):
            problems.append(f"connection {cid}: a request_body without a length and a SHA-256")
        elif exc and (inc or kind != "chunked" or not (mb and ln == mb)):
            problems.append(f"connection {cid}: a body said to pass max_body, at {ln}, not a chunked body "
                            f"stopped at the rule's {mb}")
        elif not exc and mb and ln > mb:
            problems.append(f"connection {cid}: a body of {ln} bytes, over its rule's max_body={mb}")
        elif kind == "length" and not exc and (ln >= decl if inc else ln != decl):
            problems.append(f"connection {cid}: a body of {ln} bytes, where its request declared {decl}"
                            + (" (said incomplete)" if inc else ""))
        st["body"] = None
        if exc:
            st["cut"] = True                             # review: the connection was cut there

    def request(self, rec, pos):
        problems, rules = self.problems, self.rules
        cid = rec.get("proxy_conn")
        if type(cid) is not int:
            problems.append(f"a net.request record with a malformed connection id {cid!r}")
            return
        self.n += 1
        seq, rs = rec.get("seq"), rec.get("request_seq")
        if cid in self.closed and (cid in self.closed_insp or cid in self.conns):
            problems.append(f"seq {seq}: a request of connection {cid} after its close")
            return
        if cid not in self.conns or self.conns[cid][0] >= pos:
            problems.append(f"seq {seq}: a request of connection {cid!r}, which was not passed on to be inspected")
            return
        st = self.state.setdefault(cid, {"next": 1, "refused": False, "closed": False, "body": None})
        if st["refused"]:
            problems.append(f"seq {seq}: a request of connection {cid} after one was refused")
            return
        if st.get("cut"):
            problems.append(f"seq {seq}: a request of connection {cid} after its body passed max_body (it was cut)")
            return
        if rs != st["next"] or st["body"] is not None or st.get("narrow") is not None:
            problems.append(f"seq {seq}: request {rs!r} of connection {cid} out of order, or before the last body")
            return
        st["next"] += 1
        if rec.get("action") == "net.mcp":                 # v1.31
            check_mcp_call(rec, rules, st, self.conns[cid], problems, self.narrowed,
                           (self.gpt + "_token_forwarded",) if self.gpt else ())
            return
        obj, (_, hp, scheme) = rec.get("target"), self.conns[cid]
        m = re.fullmatch(r"([A-Z]{1,20}) " + re.escape(f"{scheme}://{hp}") + r"(/[\x21-\x7e]*)", str(obj))
        if not m or obj != rec.get("resolved") or rec.get("body") not in ("none", "length", "chunked"):
            problems.append(f"seq {seq}: a request object {obj!r} that is not one of connection {cid} ({scheme}://{hp})")
            return
        if self.gpt:                                       # v1.57 step 4: refused off its route (ChatgptCheck)
            st["refused"] = True
            return
        bad = target_problem(m.group(2))
        if bad:
            problems.append(f"seq {seq}: a request object {obj!r} with {bad}, which the proxy must refuse")
            return
        # v1.31: every POST to an MCP endpoint is an MCP call (net.mcp); one
        # with a query is refused as such, and only that is mcp_query
        url, qm, _ = obj.partition(" ")[2].partition("?")
        ep = m.group(1) == "POST" and mcp_endpoint(rules, url) is not None
        if ep and not qm:
            problems.append(f"seq {seq}: a POST to the MCP endpoint {url} decided as a request, not as an MCP call")
            return
        if rec.get("rule") == "mcp_query" and not ep:
            problems.append(f"seq {seq}: a request refused as a POST with a query to an MCP endpoint, which it is not")
            return
        if ep and rec.get("rule") != "mcp_query":
            problems.append(f"seq {seq}: a POST with a query to the MCP endpoint {url} decided by request rules "
                            f"(it is refused, mcp_query)")
            return
        var = m.group(1) == "POST" and mcp_variant(rules, url)
        if var != (rec.get("rule") == "mcp_endpoint_variant") or (var and rec.get("decision_final") != "DENY"):
            problems.append(f"seq {seq}: a request to {url} " + (
                "decided by request rules, but it is another spelling of an MCP endpoint (it is refused, "
                "mcp_endpoint_variant)" if var else "refused as another spelling of an MCP endpoint, which it is not"))
            return
        decl = rec.get("body_declared")
        if (rec["body"] == "length") != (type(decl) is int and decl >= 0):
            problems.append(f"seq {seq}: a request whose body is {rec['body']!r} with a declared length {decl!r}")
            return
        dfin, rule = rec.get("decision_final"), rec.get("rule")
        if dfin == "ALLOW" and rule == "request_allowed":
            cr = rec.get("cert_rule")
            want = rules[cr]["max_body"] if isinstance(cr, int) and 0 <= cr < len(rules) else None
            if want is None or rules[cr]["kind"] != "r" or rec.get("max_body", 0) != want:
                problems.append(f"seq {seq}: an allowed request whose max_body is not its rule's")
                return
            if want and rec["body"] == "length" and decl > want:
                problems.append(f"seq {seq}: an allowed request declaring a body of {decl} bytes, over its "
                                f"rule's max_body={want}")
                return
            if rec["body"] != "none":
                st["body"] = (rs, want, rec["body"], decl)
        elif dfin == "DENY" and rule in REQUEST_REFUSE_RULES:
            st["refused"] = rec.get("enforced") is not False    # v1.29: a dry run let it through
            if rule == "max_body" and rec.get("body") != "length":
                problems.append(f"seq {seq}: a request refused for max_body without a declared length")
        else:
            problems.append(f"seq {seq}: a request decision {dfin!r} with rule {rule!r}, which the Warden does not write")


def mcp_target(url, method, name):
    """v1.60: an MCP call's target as the Warden writes it, URL#METHOD#NAME:
    each byte outside 0x20-0x7e a '?', cut to 4,095 bytes"""
    b = f"{url}#{method}#{name}".encode("utf-8", "surrogatepass")
    return "".join(chr(c) if 0x20 <= c <= 0x7e else "?" for c in b[:4095])


def mcp_unnameable(rec):
    """v1.60: a call that was read, but whose method or name no rule can
    name (a character outside printable ASCII, a '#', or too long), so that
    no object was decided and it is refused: as smt_decide.c's
    vdp_mcp_object. Its target has to be its method's and name's. Until
    v1.60 the audit refused an honest log that held one."""
    u, meth, name = rec.get("mcp_url"), rec.get("mcp_method"), rec.get("mcp_name", "")
    if not isinstance(meth, str) or not isinstance(name, str) or rec.get("decision_final") != "DENY" or \
            rec.get("policy_line") != -1:
        return False
    tg = rec.get("target")
    if rec.get("mcp_fields_cut") is True:                 # its name's end is not in the record
        return isinstance(tg, str) and (len(tg) >= 4095 or not re.fullmatch(r"[\x20-\x7e]*", name) or "#" in name or
                                        "?" in tg[len(f"{u}#{meth}#"):])
    return tg == mcp_target(u, meth, name) and (
        not re.fullmatch(r"[A-Za-z0-9_./-]{1,128}", meth) or not re.fullmatch(r"[\x20-\x22\x24-\x7e]*", name) or
        len(f"{u}#{meth}#{name}") > 4095)


def check_mcp_call(rec, rules, st, conn, problems, narrowed=None, more_refusals=()):
    """v1.31 (section 3): a net.mcp record, in its connection's sequence. Its
    URL is an MCP endpoint of the connection (scheme://name:port/path, no
    query); its target is URL#METHOD#NAME, and the object decided (resolved)
    is the target, or "" for a call that could not be read; its body's
    length and SHA-256 are recorded. Allowed (mcp_allowed): by an mcp rule
    (the certificate re-check confirms it holds), with that rule's max_body
    (MCP_BODY_DEFAULT when it has none) and a body within it. Refused: one
    of MCP_REFUSE_RULES, and the connection takes no more requests."""
    seq, (_, hp, scheme) = rec.get("seq"), conn
    url, tg, rs = rec.get("mcp_url"), rec.get("target"), rec.get("resolved")
    if not isinstance(rec.get("rule"), str):                      # v1.31 review: no crash on a malformed rule
        problems.append(f"seq {seq}: an MCP call whose rule {rec.get('rule')!r} is not a name")
        return
    if not isinstance(url, str) or not re.fullmatch(re.escape(f"{scheme}://{hp}") + r"/[\x21-\x7e]*", url) or \
            "?" in url or target_problem(url[len(f"{scheme}://{hp}"):]) or mcp_endpoint(rules, url) is None:
        problems.append(f"seq {seq}: an MCP call to {url!r}, which is not an MCP endpoint of connection "
                        f"{rec.get('proxy_conn')} ({scheme}://{hp})")
        return
    # v1.48 step 3: a tools/call's object may carry its arguments after the
    # base (check_mcp_arguments checks which)
    if not isinstance(tg, str) or not tg.startswith(url + "#") or tg.count("#") < 2 or \
            not isinstance(rs, str) or (rs and rs != tg and not (rec.get("mcp_method") == "tools/call" and
                                                                 rs.startswith(tg + "#"))):
        problems.append(f"seq {seq}: an MCP call whose object {tg!r} (decided as {rs!r}) is not one of {url}")
        return
    # v1.31 review: only a call that could not be read, or one over the
    # endpoint's own limit before any rule, is recorded with no object decided
    if not rs and not (rec["rule"] in ("mcp_unreadable", "mcp_header_mismatch") or
                       (rec["rule"] == "max_body" and rec.get("policy_line") == -1) or mcp_unnameable(rec)):
        problems.append(f"seq {seq}: an MCP call refused as {rec['rule']!r} with no object decided")
        return
    bl, bh = rec.get("body_len"), rec.get("body_sha256")
    if type(bl) is not int or bl < 0 or not (isinstance(bh, str) and HEX64.fullmatch(bh)):
        problems.append(f"seq {seq}: an MCP call without its body's length and SHA-256")
        return
    tk = rec.get("token")
    if (tk is not None and tk not in MCP_TOKEN_KINDS) or \
            (rec["rule"].startswith("mcp_token_") and tk not in ("jwt", "opaque", "malformed")) or \
            (rec.get("rule") == "mcp_token_malformed") != (tk == "malformed") or \
            (rec.get("rule") in ("mcp_token_audience", "mcp_token_expired") and tk != "jwt"):
        problems.append(f"seq {seq}: an MCP call whose bearer token ({tk!r}) is not one its rule "
                        f"{rec.get('rule')!r} is written for")
        return
    # v1.31 review: the agent's own JWT's expiry, against the decision
    te, ts = rec.get("token_expires"), rec.get("timestamp_ns")
    if tk == "jwt" and type(te) is int and type(ts) is int and (
            (rec["rule"] != "mcp_token_expired" and rec.get("decision_final") == "ALLOW" and te * 10**9 + 10**9 <= ts)
            or (rec["rule"] == "mcp_token_expired" and te * 10**9 > ts + 10**9)):
        problems.append(f"seq {seq}: an MCP call {'allowed with a bearer token that had expired' if rec['rule'] != 'mcp_token_expired' else 'refused as expired with a token that had not'}")
        return
    dfin, rule = rec.get("decision_final"), rec.get("rule")
    if dfin == "ALLOW" and rule == "mcp_allowed":
        cr = rec.get("cert_rule")
        r = rules[cr] if isinstance(cr, int) and 0 <= cr < len(rules) else None
        want = (r["max_body"] or MCP_BODY_DEFAULT) if r is not None else None
        if r is None or r["kind"] != "m" or not rs or rec.get("max_body") != want:
            problems.append(f"seq {seq}: an allowed MCP call whose rule is not an mcp rule, or whose max_body "
                            f"is not its rule's")
        elif bl > want:
            problems.append(f"seq {seq}: an allowed MCP call with a body of {bl} bytes, over its rule's "
                            f"max_body={want}")
        else:
            # v1.48 step 4 (D5): a rule that narrows: the object as narrowed
            # (or its digest), checked by check_narrowed, and the body sent
            # reported after it (mcp_body); any other: neither
            hashed = rec.get("args_hashed") is True
            nr, nh = rec.get("narrowed"), rec.get("narrowed_sha256")
            if not r.get("narrows"):
                if nr is not None or nh is not None:
                    problems.append(f"seq {seq}: an MCP call recorded as narrowed by a rule that narrows nothing")
            elif hashed and not (isinstance(nh, str) and HEX64.fullmatch(nh) and nr is None):
                problems.append(f"seq {seq}: an MCP call its rule narrows, without the narrowed arguments' digest")
            elif not hashed and not (isinstance(nr, str) and nh is None):
                problems.append(f"seq {seq}: an MCP call its rule narrows, recorded without the narrowed object")
            else:
                st["narrow"] = rec.get("request_seq")
                if not hashed and narrowed is not None:
                    narrowed.add(f"{cr} {rs.encode().hex()} {nr.encode().hex()}", {"seq": seq})
    elif dfin == "DENY" and (rule in MCP_REFUSE_RULES or rule in more_refusals):   # v1.57: a ChatGPT run's
        st["refused"] = rec.get("enforced") is not False
        unread = rule in ("mcp_unreadable", "mcp_header_mismatch")
        if unread and (rs or not isinstance(rec.get("mcp_error"), str) or rec.get("enforced") is False):
            problems.append(f"seq {seq}: an MCP call refused as {rule} with an object decided, or without why, "
                            f"or let through")
    else:
        problems.append(f"seq {seq}: an MCP call decision {dfin!r} with rule {rule!r}, which the Warden does not write")


def mcp_base(s):
    """v1.48 step 1 (D8): the length of an MCP object's base, up to its third '#'"""
    k = -1
    for _ in range(3):
        k = s.find("#", k + 1)
        if k < 0:
            return len(s)
    return k


def mcp_arg_pointers(part):
    """v1.48 step 1 (D4): the pointers of an object's arguments part, in
    order, or None when it is not in the object's form"""
    m = re.fullmatch(r"((?:[^&#+]+&)*)\+(0|[1-9][0-9]{0,6})", part)
    if not m:
        return None
    out = []
    for seg in m.group(1).split("&")[:-1]:
        p = seg.split("=", 1)[0] if "=" in seg else seg[:-1] if seg.endswith("?") else seg
        try:
            p = re.sub(r"%([0-9A-F]{2})", lambda x: chr(int(x.group(1), 16)), p)
        except ValueError:
            return None
        out.append(p)
    return out


def check_narrowed(checker, policy, narrowed, problems):
    """v1.48 step 4 (D5): each narrowed object is its call's object with
    exactly its rule's drops and sets, and its rule holds on it, by the
    checker's own reading (`narrow`). Returns how many."""
    if not len(narrowed):
        return 0
    ok, out, n, err = narrowed.ask(checker, policy, "narrow")
    if not ok or n != len(narrowed):
        problems.append(f"checker failed on the narrowed MCP calls: {err.strip()}")
        return 0
    good = 0
    for c, ans in zip(narrowed.contexts(), out):
        if ans.strip() == "ok":
            good += 1
        else:
            problems.append(f"seq {c['seq']}: an MCP call's narrowed object is refused by the checker: "
                            f"{ans.strip()[len('reject '):] or ans.strip()}")
    return good


def check_mcp_arguments(checker, policy, calls, problems, prules=None):
    """v1.48 step 3 (D4, D7): each tools/call's object carries exactly the
    pointers the policy's rules for its subject whose glob holds on its base
    name (and the first token of each), by the checker's own reading
    (`pointers`): an object that left one out could pass a deny rule that
    names it. None: v1.31's object. One a rule says record-args=hash for is
    recorded with its base and the arguments' SHA-256 (args_hashed), and its
    decision is not checked again here; one whose arguments could not be
    written is refused (mcp_arguments). Returns how many carried arguments,
    and how many were hashed.
    v1.54 (docs/security/v1.54-arg-compare.md, D4, D9): `@now` is carried
    exactly where the checker says (its last word), and equals the record's
    timestamp_ns in whole seconds; the comparisons and time matchers of the
    rule that decided the call (its policy_line) hold on its object, as this
    tool reads them (matchers_hold)."""
    if not len(calls):
        return 0, 0, 0
    specs = {r["line"]: r["arg_spec"] for r in (prules or []) if r.get("kind") == "m" and "arg_spec" in r}
    ncompared = 0
    try:
        confined, _ = policy_confined(checker, policy)
    except ValueError as e:
        problems.append(f"checker failed: {e}")
        return 0, 0, 0
    ask = Spool()
    for c, row in zip(calls.contexts(), calls_rows(calls)):
        ask.add(row + f" @{expected_subject(c.get('obo'), confined)}", c)
    ok, out, n, err = ask.ask(checker, policy, "pointers")
    if not ok or n != len(calls):
        problems.append(f"checker failed on the MCP calls' arguments: {err.strip()}")
        return 0, 0, 0
    carried = hashed = 0
    for c, ans in zip(ask.contexts(), out):
        f = ans.rstrip("\n").split("\t")
        seq, part, rule = c["seq"], c["part"], c["rule"]
        if f == ["-"]:
            if part is not None or c["hashed"] is not None:
                problems.append(f"seq {seq}: an MCP call recorded with arguments no rule of the policy names")
            elif rule == "mcp_arguments":
                problems.append(f"seq {seq}: an MCP call refused for its arguments, which no rule needs")
            continue
        if len(f) < 2 or f[0] != "needed":
            problems.append(f"seq {seq}: the checker could not read the MCP call's base ({ans.strip()!r})")
            continue
        want_hash, want = f[1] == "hash", f[2:]
        if rule == "mcp_arguments":
            if part is not None or c["hashed"] is not None:
                problems.append(f"seq {seq}: an MCP call refused for its arguments, recorded with them")
        elif c["hashed"] is True:
            hashed += 1
            if not want_hash or part is not None or not (isinstance(c["sha"], str) and HEX64.fullmatch(c["sha"])):
                problems.append(f"seq {seq}: an MCP call's arguments recorded as a digest, which no rule for it "
                                f"asks (record-args=hash), or without the digest")
        elif want_hash:
            problems.append(f"seq {seq}: an MCP call recorded with the arguments a rule for it says to record "
                            f"only the digest of (record-args=hash)")
        elif part is None or mcp_arg_pointers(part) != want:
            problems.append(f"seq {seq}: an MCP call's object carries the arguments {mcp_arg_pointers(part) if part is not None else None!r}, "
                            f"not the ones the policy's rules for it name ({want!r})")
        else:
            carried += 1
            if "@now" in want:                                   # v1.54 (D4)
                nv = (obj_segments(c["obj"]) or {}).get("@now", (None, None))[1]
                if type(c["ts"]) is not int or nv != str(c["ts"] // 1000000000):
                    problems.append(f"seq {seq}: an MCP call's @now ({nv}) is not its record's time in whole seconds "
                                    f"({c['ts'] // 1000000000 if type(c['ts']) is int else None})")
            spec = specs.get(c["line"]) if type(c["line"]) is int else None
            held = matchers_hold(c["obj"], spec) if spec else None
            if held is not None:                                 # v1.54 (D9)
                ncompared += 1
                if not held[0]:
                    problems.append(f"seq {seq}: decided by line {c['line']}, whose matchers don't all hold on its "
                                    f"object as the audit reads them: {held[1]}")
    return carried, hashed, ncompared


def calls_rows(spool):
    """the rows a Spool was given, in order"""
    spool.rows.flush()
    spool.rows.seek(0)
    for _ in range(spool.n):
        yield spool.rows.readline().rstrip("\n")


def check_refused_requests(checker, policy, rules, refused, problems, lt=None):
    """v1.26.1 (step 7): each refused request is asked of the policy again.
    The first request rule (policy order) that holds on its object decides:
    policy_match must be a deny rule at its policy_line; default_deny_unknown
    must have none; max_body must be an allow rule at its policy_line whose
    max_body is under the declared length. (An allowed request is re-checked
    by its certificate.) Asked of the checker; refused is their Spool."""
    # v1.31: an MCP call too (on the object decided), each by the rules of
    # the subject it was decided for
    if not len(refused):
        return
    try:
        confined, forl = policy_confined(checker, policy)
    except ValueError as e:
        problems.append(f"checker failed: {e}")
        return
    ok, out, n, err = refused.ask(checker, policy, "holds")
    if not ok or n != len(refused):
        problems.append(f"checker failed on the refused requests: {err.strip()}")
        return
    for rec, row in zip(refused.contexts(), spool_words(out)):
        seq, rule, line = rec.get("seq"), rec["rule"], rec.get("policy_line")
        ks = expected_subject(rec.get("obo"), confined)
        kind = "m" if rec.get("action") == "net.mcp" else "r"
        reqs = [i for i, r in enumerate(rules) if r["kind"] == kind and forl.get(r["line"], 0) == ks
                and takes_part(lt, r, rec.get("_held") or 0)]       # v1.46 step 3: with the replayed labels
        first = next((i for i in reqs if row[i] == "1"), None)
        fr = rules[first] if first is not None else None
        if rule == "default_deny_unknown":
            if fr is not None:
                problems.append(f"seq {seq}: a request refused as matching no rule, but policy line "
                                f"{fr['line']} matches it")
        elif rule == "policy_match":
            if fr is None or fr["allow"] or fr["line"] != line:
                problems.append(f"seq {seq}: a request refused by policy line {line!r}, which is not the "
                                f"deny rule that decides it")
        elif kind == "m":                                  # v1.31: the body read, over the rule's limit
            if fr is None or not fr["allow"] or fr["line"] != line or type(rec.get("body_len")) is not int or \
                    rec["body_len"] <= (fr["max_body"] or MCP_BODY_DEFAULT):
                problems.append(f"seq {seq}: an MCP call refused for max_body, but the rule that allows it "
                                f"(line {line!r}) does not limit it below its body's length")
        elif fr is None or not fr["allow"] or fr["line"] != line or not fr["max_body"] or \
                type(rec.get("body_declared")) is not int or rec["body_declared"] <= fr["max_body"]:
            problems.append(f"seq {seq}: a request refused for max_body, but the rule that allows it "
                            f"(line {line!r}) does not limit it below its declared length")


class ClosesCheck:
    """v1.26 (step 7): every proxy_close is of a connection the Warden passed
    to the proxy (proxy_dialed) before it, once; its byte counts and relay
    time (the proxy's report) are present and whole, or absent for
    "unreported"; and in a complete stream every connection passed on is
    closed. v1.36 (D9): as the closes come; what it keeps is each open
    connection's dial, requests and bodies (and the ids of those closed)."""

    def __init__(self, problems):
        self.problems = problems
        self.open = {}                   # proxy_conn -> {"pos", "up", "insp", "allowed", "nrq", "exceeded", "sent"}
        self.closed = IdSet()
        self.n = 0

    def rec(self, rec, pos):
        cid = rec.get("proxy_conn")
        if type(cid) is not int:
            return
        if rec.get("action") == "net.proxy" and rec.get("rule") == "proxy_dialed" \
                and rec.get("decision_final") == "ALLOW" and cid not in self.closed:
            self.open.setdefault(cid, {"pos": pos, "up": "upstream" in rec, "insp": rec.get("inspected") is True,
                                       "allowed": False, "nrq": 0, "exceeded": False, "sent": 0})
        elif rec.get("action") in ("net.request", "net.mcp") and cid in self.open:
            o = self.open[cid]
            o["nrq"] += 1
            if rec.get("decision_final") == "ALLOW" or rec.get("enforced") is False:
                o["allowed"] = True

    def ev(self, e, pos):
        event = e.get("event")
        if event == "request_body":
            o = self.open.get(e.get("proxy_conn")) if type(e.get("proxy_conn")) is int else None
            if o is not None:
                if e.get("exceeded_max_body") is True:
                    o["exceeded"] = True
                if type(e.get("body_len")) is int:
                    o["sent"] += e["body_len"]
            return
        if event != "proxy_close":
            return
        self.n += 1
        problems = self.problems
        cid, why = e.get("proxy_conn"), e.get("why")
        if type(cid) is int and cid in self.closed:
            problems.append(f"connection {cid}: closed twice")
            return
        o = self.open.get(cid) if type(cid) is int else None
        if o is None or o["pos"] >= pos:
            problems.append(f"a proxy_close of connection {cid!r}, which was not passed to the proxy before it")
            return
        del self.open[cid]
        self.closed.add(cid)
        counts = [e.get(k) for k in ("bytes_up", "bytes_down", "relay_ms")]
        # v1.26.1 (step 4): an inspected connection's close says so, with
        # its own reasons; until requests are decided (step 6) nothing was
        # sent to its server, or to its client from the server
        insp = o["insp"]
        if why != "unreported" and (e.get("inspected") is True) != insp:
            problems.append(f"connection {cid}: a close {'not ' if insp else ''}marked inspected, for a "
                            f"connection {'' if insp else 'not '}passed on to be inspected")
            return
        if why in TLS_CLOSE_WHY and not insp:
            problems.append(f"connection {cid}: a close for {why!r}, which only an inspected connection has")
            return
        # v1.26.1 (step 6): an inspected connection sends its server bytes
        # only after a request was allowed; it is cut (max_body) only after
        # a body that passed its rule's max_body
        if insp and why != "unreported" and not o["allowed"] and e.get("bytes_up") != 0:
            problems.append(f"connection {cid}: an inspected connection relayed bytes though no request was allowed")
            return
        # review: the bodies recorded as sent fit in the bytes relayed to the server
        sent = o["sent"]
        if insp and why != "unreported" and type(e.get("bytes_up")) is int and sent > e["bytes_up"]:
            problems.append(f"connection {cid}: request bodies of {sent} bytes recorded as sent, but "
                            f"{e['bytes_up']} bytes relayed")
            return
        if insp and (why == "max_body") != o["exceeded"]:
            problems.append(f"connection {cid}: a close for {why!r}, but a body that passed max_body "
                            f"{'was' if o['exceeded'] else 'was not'} recorded")
            return
        # step 7: the requests it counts are those recorded on it
        nrq = o["nrq"]
        if why != "unreported" and ((insp and e.get("requests") != nrq) or (not insp and "requests" in e)):
            problems.append(f"connection {cid}: a close counting {e.get('requests')!r} requests, "
                            f"but {nrq} were recorded on it")
            return
        if insp and ("server_cert_sha256" in e and not (isinstance(e["server_cert_sha256"], str) and
                                                         HEX64.fullmatch(e["server_cert_sha256"]))):
            problems.append(f"connection {cid}: a server certificate hash that is not one")
            return
        if why not in CLOSE_WHY + TLS_CLOSE_WHY:
            problems.append(f"connection {cid}: a proxy_close for {why!r}")
        elif why == "unreported":
            if any(c is not None for c in counts):
                problems.append(f"connection {cid}: an unreported close with counts")
        elif not all(type(c) is int and c >= 0 for c in counts):
            problems.append(f"connection {cid}: a proxy_close without whole byte counts and relay time")
        elif (why == "upstream_refused") != ("upstream_status" in e) or \
                (why == "upstream_refused" and (type(e["upstream_status"]) is not int or
                                                not 0 <= e["upstream_status"] <= 599 or
                                                200 <= e["upstream_status"] <= 299)):
            problems.append(f"connection {cid}: an upstream refusal without the upstream's status, "
                            f"or a status without one")
        if why == "upstream_refused" and not o["up"]:
            problems.append(f"connection {cid}: refused by an upstream, but not dialed to one")

    def finish(self, complete):
        if complete:
            for cid in sorted(self.open):
                self.problems.append(f"connection {cid}: passed to the proxy but never closed (a proxy_close is "
                                     f"missing)")
        return self.n


class ProxiedCheck:
    """v1.26 (step 6): every net.proxy record (a name:port the proxy read,
    decided by the Warden) is for a hand-off, once each, of a kind the proxy
    reads, decided on the name:port it records; one the Warden dialed names
    the address, which is neither special nor synthetic and is an address of
    the name by the latest resolution record before it (current or in
    grace). v1.36 (D9): as the records come, with the hand-offs so far; what
    it keeps is the hand-offs not yet decided (and the ids of those that
    were), and each name's first charge to a wildcard."""

    def __init__(self, resolutions, problems, dialed_out, upstream=None, exact=None, passthrough=None,
                 gateways=frozenset(), gpt=None):
        self.res, self.problems, self.dialed_out = resolutions, problems, dialed_out
        # v1.57 step 4: a ChatGPT run's connection refused off its route (chatgpt_route; v1.58: gemini_route)
        self.refuse_rules = PROXY_REFUSE_RULES + ((gpt + "_route",) if gpt else ())
        self.upstream, self.exact, self.passthrough = upstream, exact, passthrough
        self.gateways = gateways         # v1.43: the policy's gateways, as host:port
        self.handoffs = IdSet()          # every connection id handed to the proxy so far
        self.port = {}                   # proxy_conn -> the port it was handed over on, until it is decided
        self.seen = IdSet()              # decided
        self.charged = {}                # name -> the earliest time a question charged it as new
        self.n = 0

    def ev(self, e):
        event = e.get("event")
        if event == "dns_question":
            if e.get("new") is True and isinstance(e.get("name"), str) and type(e.get("timestamp_ns")) is int:
                t = self.charged.get(e["name"])
                self.charged[e["name"]] = e["timestamp_ns"] if t is None else min(t, e["timestamp_ns"])
        elif event == "proxy_close":
            if type(e.get("proxy_conn")) is int:      # v1.36 step 11 (review): else ProxiedCheck says so
                self.port.pop(e["proxy_conn"], None)
        elif event == "proxy_unreadable":
            # v1.36 step 12: a hand-off the proxy could not read, refused with
            # nothing dialed: its report in place of a decision, once
            cid = e.get("proxy_conn")
            if type(cid) is not int or cid not in self.handoffs or cid in self.seen:
                self.problems.append(f"a proxy_unreadable record for connection {cid!r}, which is not a hand-off "
                                     f"or was decided already")
                return
            self.seen.add(cid)
            self.port.pop(cid, None)
            if e.get("proxy_kind") not in PROXY_KINDS + ("none",) or not isinstance(e.get("why"), str) \
                    or not e["why"]:
                self.problems.append(f"connection {cid}: a malformed proxy_unreadable record")

    def rec(self, rec, pos):
        if rec.get("proxy_handoff") is True and type(rec.get("proxy_conn")) is int:
            self.handoffs.add(rec["proxy_conn"])
            self.port.setdefault(rec["proxy_conn"], _host_port(str(rec.get("target", ""))))
        if rec.get("action") != "net.proxy":
            return
        self.n += 1
        problems, upstream = self.problems, self.upstream
        seq, cid, tgt = rec.get("seq"), rec.get("proxy_conn"), rec.get("target")
        if type(cid) is not int or cid not in self.handoffs or cid in self.seen:
            problems.append(f"seq {seq}: a proxied decision for connection {cid!r}, which is not "
                            f"a hand-off or was decided already")
            if type(cid) is not int:
                return                    # v1.26 review: no crash on a malformed id
        self.seen.add(cid)
        hport = self.port.pop(cid, None)
        if rec.get("proxy_kind") not in PROXY_KINDS or not isinstance(tgt, str) or \
                tgt != rec.get("resolved") or _host_port(tgt) in (None, 0) or ":" not in tgt or \
                tgt.startswith("["):
            problems.append(f"seq {seq}: a malformed proxied decision ({tgt!r})")
            return
        # v1.26 review: the decision and its rule agree; a refusal dialed
        # nothing (one refused when the run ended may have been dialing)
        dfin, rule = rec.get("decision_final"), rec.get("rule")
        if not ((dfin == "ALLOW" and rule in PROXY_ALLOW_RULES) or
                (dfin == "DENY" and rule in self.refuse_rules and
                 ("dialed" not in rec or rule in ("run_ended", "revoked")))):
            problems.append(f"seq {seq}: a proxied decision {dfin!r} with rule {rule!r}, which the "
                            f"Warden does not write")
            return
        # v1.43: a gateway's connection is plain HTTP to port 80 of a host the
        # policy names a gateway for, decided on the gateway's own port; a
        # gateway_host refusal is of a connection to such a host by another way
        gw = rec.get("gateway") is True
        gw_hosts = {g.rsplit(":", 1)[0] for g in self.gateways}
        if "gateway" in rec and not gw:
            problems.append(f"seq {seq}: a malformed gateway mark")
            return
        if gw and (rec.get("proxy_kind") != "http" or hport not in (None, 80) or tgt not in self.gateways or
                   rule == "gateway_host"):
            problems.append(f"seq {seq}: connection {cid} recorded as a gateway's ({tgt}), which it cannot be")
            return
        if rule == "gateway_host" and (gw or tgt.rsplit(":", 1)[0] not in gw_hosts):
            problems.append(f"seq {seq}: a gateway_host refusal for {tgt}, which is no gateway's host")
            return
        # v1.26 review: decided on the port the agent connected to (a CONNECT
        # names its own)
        if not gw and rec.get("proxy_kind") != "connect" and hport not in (None, _host_port(tgt)):
            problems.append(f"seq {seq}: a proxied decision on {tgt}, not on the port connection "
                            f"{cid} was handed over on ({hport})")
            return
        # v1.26.1: in inspecting mode a host that is not a passthrough host is
        # passed on to be inspected (its requests are then decided one by one)
        name = tgt.rsplit(":", 1)[0]
        insp = rec.get("inspected") is True
        if "inspected" in rec and not insp:
            problems.append(f"seq {seq}: a malformed inspected mark")
            return
        passthrough = self.passthrough
        if gw:                                              # v1.43: a gateway is always read
            if insp != _marked_read(rec):
                problems.append(f"seq {seq}: a gateway's connection {'' if insp else 'not '}recorded as inspected, "
                                f"with rule {rule!r}, which {'was refused before it was' if insp else 'was'}")
                return
        elif passthrough is None and insp:
            problems.append(f"seq {seq}: a proxied decision inspected outside inspecting mode")
            return
        elif passthrough is not None:
            should = name not in passthrough
            if insp != (should and _marked_read(rec)):
                problems.append(f"seq {seq}: in inspecting mode, {name} was {'' if insp else 'not '}inspected, "
                                f"which {'only a host that is not passthrough is' if insp else 'it must be'}")
                return
        # section 5: an allowed decision went to the policy's upstream, if it
        # names one (a refusal never reaches it, and carries none)
        up = rec.get("upstream")
        if dfin != "ALLOW":
            if up is not None:
                problems.append(f"seq {seq}: a refused proxied decision that names an upstream")
            return
        if up != upstream:
            problems.append(f"seq {seq}: a proxied connection via upstream {up!r}, not the policy's "
                            f"({upstream!r})")
            return
        dl = rec.get("dialed")
        if rec.get("rule") == "proxy_dialed" and not isinstance(dl, str):
            problems.append(f"seq {seq}: a proxied connection passed on without the address dialed")
            return
        if dl is None:
            return
        cd = _canonical_dest(dl)
        if upstream is not None:
            # dialed to the upstream: its address (given, or by the latest
            # resolution of its name before this record) and its port; it is
            # the operator's, so loopback and private addresses are allowed
            uhost, uport = upstream.rsplit(":", 1)
            if cd is None or cd[1] != uport or cd[0] in SYN_NET:
                problems.append(f"seq {seq}: a proxied connection dialed {dl!r}, not the upstream {upstream}")
                return
            # v1.26 review: a name only a wildcard allows reached the upstream
            # charged to that wildcard (a question recorded before it)
            name = tgt.rsplit(":", 1)[0]
            t = self.charged.get(name)
            if self.exact is not None and name not in self.exact and \
                    not (t is not None and t <= rec.get("timestamp_ns", 0)):
                problems.append(f"seq {seq}: {name} reached the upstream, but was never charged to a "
                                f"wildcard's budget")
            if str(cd[0]) == uhost:
                return
            if re.fullmatch(r"[0-9.]+", uhost):
                # v1.26 review: an upstream given as an address is dialed as it is
                problems.append(f"seq {seq}: a proxied connection dialed {cd[0]}, not the upstream's "
                                f"address {uhost}")
                return
            last = self.res.of(uhost)
            if last is None or str(cd[0]) not in set(_addrs(last, "addresses")) | set(_addrs(last, "grace")):
                problems.append(f"seq {seq}: a proxied connection dialed {cd[0]}, which the latest "
                                f"resolution of the upstream {uhost} before it does not list")
            return
        if cd is None or int(cd[1]) != _host_port(tgt):
            problems.append(f"seq {seq}: a proxied connection dialed {dl!r}, not on {tgt}'s port")
            return
        if _special(cd[0]) or cd[0] in SYN_NET:
            problems.append(f"seq {seq}: a proxied connection dialed {cd[0]}, a special or synthetic address")
            return
        # v1.26 review: asked of the policy below (no deny on it)
        self.dialed_out.add(dl.encode().hex(), (seq, dl, rec.get("_held", 0)))
        last = self.res.of(name)
        if last is None or str(cd[0]) not in set(_addrs(last, "addresses")) | set(_addrs(last, "grace")):
            problems.append(f"seq {seq}: a proxied connection dialed {cd[0]}, which the latest "
                            f"resolution of {name} before it does not list")


def proxied_only(checker, policy, rules, names, pports):
    """v1.26: the names host rules allow only on proxied ports, as
    warden_synth.inc.c's syn_qualifies decides: name:port for the ports host
    rules name (as stub_rules collects them), the proxied ports, and one port
    in neither; allowed (the first host rule that holds is an allow rule) on
    some proxied port and on no other. A set of names. Asked of the checker."""
    hosts = [i for i, r in enumerate(rules) if r["kind"] == "h"]
    ports = []
    for i in hosts:
        p = _host_port(rules[i]["c"])
        if p is not None and p not in ports:
            ports.append(p)
        if len(ports) >= 63:
            break
    ports += [p for p in pports if p not in ports]
    other = 1
    while other in ports and other < 65535:
        other += 1
    ports.append(other)
    names = sorted(names)
    strs = [f"{n}:{p}" for n in names for p in ports]
    if not strs:
        return set()
    h = subprocess.run([checker, policy, "holds"], capture_output=True, text=True,
                       input="\n".join(s.encode().hex() for s in strs) + "\n")
    rows = h.stdout.split()
    if h.returncode != 0 or len(rows) != len(strs):
        raise ValueError("the checker failed on the synthetic names")
    out = set()
    for k, n in enumerate(names):
        allowed = []
        for j, port in enumerate(ports):
            row = rows[k * len(ports) + j]
            first = next((i for i in hosts if row[i] == "1"), None)
            if first is not None and rules[first]["allow"]:
                allowed.append(port)
        if allowed and all(p in pports for p in allowed):
            out.add(n)
    return out


def check_synthetic(e, given, taken, synth, by_rule, line_of, problems):
    """v1.26: a synthetic_address record (given: name -> address so far, to
    which it is added; taken: their addresses) gives a name allowed only on proxied ports, under the
    rule the stub answers it by, the next address of 198.18.0.0/15 (from
    198.18.0.1), which no other name was given, and the name no other
    address."""
    name, addr, line = e.get("name"), e.get("address"), e.get("policy_line")
    try:
        ip = ipaddress.IPv4Address(addr)
    except (ValueError, TypeError):
        problems.append(f"{name!r}: a synthetic address {addr!r} that is not an IPv4 address")
        return
    if ip not in SYN_NET or ip in (SYN_NET[0], SYN_NET[-1]):
        problems.append(f"{name}: a synthetic address {addr} outside 198.18.0.1-198.19.255.254")
    if int(ip) != int(SYN_NET[0]) + len(given) + 1:
        problems.append(f"{name}: given {addr}, not the next synthetic address")
    if name in given or addr in taken:
        problems.append(f"{name}: a synthetic address given twice ({addr})")
    if name not in synth:
        problems.append(f"{name}: given a synthetic address, but the policy allows it off the "
                        f"proxied ports (or not at all)")
    want = by_rule.get(name)
    if want is None or line != line_of(want):
        problems.append(f"{name}: given a synthetic address under policy line {line}, not the "
                        f"policy's")
    given.setdefault(name, addr)
    taken.add(addr)


class DnsCheck:
    """v1.25: the stub resolver. run_start's budgets and stub are the
    policy's; every question was answered by the rule the policy gives its
    name (asked of the checker); every name charged to a wildcard rule
    ("new") stays within its rule's names and label budgets and is charged
    once; every lookup sent upstream ("upstream": a new name's, or one asked
    again after its TTL) counts against its rule's rate, on the Warden's own
    clock ("mono_ms"), and is answered by a resolution record; a budget
    refusal answered NXDOMAIN; a question no rule allows answered NXDOMAIN and
    charged nothing; a lookup on demand ("dynamic") was asked for and charged;
    a resolution that is not dynamic is of a name a host rule names; and a
    NOERROR answer carried only addresses the name's latest resolution listed.
    finish() returns (questions, budget refusals). v1.36 (D9): as the
    records come; the rule each name is answered by is asked of the checker
    when the name first comes. v1.36 step 11 (review): the agent chooses the
    names, so they are asked DNS_BATCH at a time (the stub's records held
    until their batch is answered, then checked in order), and at most
    DNS_NAMES_KEPT names' rules are kept (past that they are dropped, and a
    name that comes again is asked again)."""

    def __init__(self, rs, checker, policy, rules, sec):
        self.rs, self.checker, self.policy, self.rules, self.sec = rs, checker, policy, rules, sec
        self.failed = None                   # "early" (asking the checker) or "loop"
        self.syn_seen = False
        self.by_rule, self.synth = {}, set()     # name -> rule (asked once a name), names only on proxied ports
        self.asked = set()
        self.q, self.want = [], set()        # the stub's records held, and their names not yet asked
        self.syn_given, self.syn_taken = {}, set()
        self.charged, self.used, self.window, self.pending, self.latest = {}, {}, {}, {}, {}
        self.dry_sent = set()
        self.last_mono = None
        self.nq = self.nb = 0
        try:
            self.start(sec["dns_head"])
        except Exception as e:      # v1.25 review: hostile input gives a verdict, never a traceback
            self.fail(e, keep=False)

    def start(self, problems):
        rs, rules, checker, policy = self.rs, self.rules, self.checker, self.policy
        self.wild = wild = policy_wildcards(rules)
        self.pports = pports = policy_proxy(checker, policy)                      # v1.26
        self.upstream = upstream = policy_upstream(checker, policy)               # v1.26 section 5
        self.exact_names = {r["c"].rsplit(":", 1)[0] if _host_port(r["c"]) is not None else r["c"]
                            for r in rules if r["kind"] == "h" and r["name"] and not r["wild"]}
        if upstream is not None and not re.fullmatch(r"[0-9.]+", upstream.rsplit(":", 1)[0]):
            self.exact_names.add(upstream.rsplit(":", 1)[0])   # v1.26 section 5: its name is resolved like one
        budgets = rs.get("wildcard_budgets")
        if wild or budgets is not None:
            want = sorted([{"policy_line": ln, "names": n, "rate": r, "label": DEFAULT_LABEL}
                           for ln, (_s, n, r) in wild.items()], key=lambda b: b["policy_line"])
            ok = isinstance(budgets, list) and all(
                isinstance(b, dict) and set(b) == {"policy_line", "names", "rate", "label"}
                and all(type(v) is int for v in b.values()) for b in budgets)
            got = sorted(budgets, key=lambda b: b["policy_line"]) if ok else budgets
            if got != want:
                problems.append(f"run_start's wildcard budgets {got!r} are not the policy's {want}")
        # v1.25 review: the stub exists exactly when the policy has a wildcard
        # allow rule (v1.26: or the proxy on and a host name rule), and is always
        # at the same address
        stub = wild or (pports is not None and any(r["kind"] == "h" and r["name"] and not r["wild"]
                                                   for r in rules)) or rs.get("mode") == "dry_run"   # v1.29
        if rs.get("dns_stub") != (stub_of(rs) if stub else None):
            problems.append(f"run_start's dns_stub {rs.get('dns_stub')!r} is not the policy's "
                            f"({stub_of(rs) if stub else 'none'})")
        self.per = {ln: {"names": n, "rate": r, "label": DEFAULT_LABEL} for ln, (_s, n, r) in wild.items()}
        self.dry = rs.get("mode") == "dry_run"                           # v1.29

    def fail(self, e, keep=True):
        """an exception: the stub's records cannot be checked; what was found
        before the names were asked of the checker is kept"""
        if not keep:
            self.sec["dns_syn"].clear()
            self.sec["dns_loop"].clear()
        self.sec["dns_exc"].append(f"the stub resolver's records cannot be checked: {type(e).__name__}: {e}")
        self.failed = "loop" if keep else "early"
        self.nq = self.nb = 0

    def ev(self, e):
        if self.failed == "early" or e.get("event") not in ("resolution", "dns_question", "synthetic_address"):
            return
        if e.get("event") == "synthetic_address" and isinstance(e.get("name"), str) and e.get("name"):
            self.syn_seen = True
        if self.failed:
            return
        self.q.append(e)
        name = e.get("name")
        if e.get("event") in ("dns_question", "synthetic_address") and isinstance(name, str) and name and \
                name not in self.asked:
            self.want.add(name)
        if len(self.q) >= DNS_BATCH:
            self.flush()

    def flush(self):
        """the names held asked of the checker at once (the rule the stub
        answers each by, and whether the policy allows it only on proxied
        ports), then the records held checked in order"""
        q, self.q = self.q, []
        if self.failed:
            return
        if self.want:
            if len(self.asked) + len(self.want) > DNS_NAMES_KEPT:
                self.asked, self.by_rule, self.synth = set(), {}, set()
                self.want = {e["name"] for e in q if e.get("event") in ("dns_question", "synthetic_address")
                             and isinstance(e.get("name"), str) and e["name"]}
            names, self.want = self.want, set()
            try:
                self.by_rule.update(stub_rules(self.checker, self.policy, self.rules, names))
                if self.pports is not None:
                    self.synth |= proxied_only(self.checker, self.policy, self.rules, names, self.pports)
            except Exception as x:
                self.fail(x, keep=False)
                return
            self.asked |= names
        for e in q:
            try:
                self.one(e)
            except Exception as x:
                self.fail(x)
                return

    def one(self, e):
        problems, rules, wild, per = self.sec["dns_loop"], self.rules, self.wild, self.per
        by_rule, synth, pports, upstream = self.by_rule, self.synth, self.pports, self.upstream
        charged, used, window, pending, latest = self.charged, self.used, self.window, self.pending, self.latest
        syn_given, dry_sent, exact_names, dry = self.syn_given, self.dry_sent, self.exact_names, self.dry
        line_of = lambda i: rules[i]["line"] if i is not None else -1    # noqa: E731
        name, ts = e.get("name"), e.get("timestamp_ns")
        if not isinstance(name, str) or (e.get("event") == "resolution" and not name):
            problems.append(f"a {e.get('event')} record without a name")
            return
        if e.get("event") == "synthetic_address":
            check_synthetic(e, syn_given, self.syn_taken, synth, by_rule, line_of, problems)
            return
        if e.get("event") == "resolution":
            a = e.get("a")
            if a in ("retired", "grace_end"):    # no lookup: into grace, or out of it
                latest[name] = e
                return
            if a == "unanswered":                # the run ended before the helper answered
                if name not in pending:
                    problems.append(f"{name}: an unanswered lookup that was never sent")
                pending.pop(name, None)
                return
            if e.get("dynamic") is True:
                if name not in pending:
                    problems.append(f"{name}: looked up on demand with no question sending it upstream")
                if name not in charged and name not in dry_sent:
                    problems.append(f"{name}: looked up on demand but never charged to a rule")
                pending.pop(name, None)
            elif name not in exact_names:
                # v1.25 review: only a name a host rule names is resolved
                # without a question (dropping "dynamic" must not hide one)
                problems.append(f"{name}: resolved, but no host rule names it and no question asked")
            latest[name] = e
            return
        self.nq += 1
        rule, ans, line, mono = e.get("rule"), e.get("answer"), e.get("policy_line"), e.get("mono_ms")
        if type(mono) is not int or (self.last_mono is not None and mono < self.last_mono):
            problems.append(f"{name!r}: a question whose Warden time {mono!r} is missing or earlier "
                            f"than the one before it")
            return
        self.last_mono = mono
        if not isinstance(ans, str) or not isinstance(rule, str) or type(line) is not int:
            problems.append(f"{name!r}: a malformed question record")
            return
        if rule == "revoked":                    # v1.28 review: after `varek revoke`, refused, nothing looked up
            if ans != "refused" or e.get("new") or e.get("upstream") or e.get("synthetic"):
                problems.append(f"{name!r}: a question after the revocation was answered {ans}")
            return
        if e.get("enforced") is False:
            # v1.29: a dry run answers a name the policy refuses (no rule, or
            # past a wildcard's budget) as it would an allowed one: looked up
            # (sent upstream, charged to no rule) or from what was looked up
            # (check_dry checks the run is a dry run)
            if not dry or rule not in ("no_rule", "wildcard_budget") or e.get("synthetic") or \
                    (rule == "no_rule" and (line != -1 or by_rule.get(name) is not None)) or \
                    (rule == "wildcard_budget" and line not in wild) or \
                    (e.get("upstream") is True and ans != "lookup") or \
                    (ans == "lookup" and e.get("upstream") is not True and name not in pending) or \
                    ans == "nxdomain":
                # v1.31 (found by the OCSF tests): a second question (AAAA after A)
                # waits on the lookup the first sent, so it is "lookup" without upstream
                problems.append(f"{name!r}: a question let through by a dry run that is not an answer to "
                                f"a name the policy refuses")
                return
            if rule == "wildcard_budget":
                self.nb += 1
            if e.get("upstream") is True:
                if name in pending:
                    problems.append(f"{name}: sent upstream again while its lookup was outstanding")
                pending[name] = ts if type(ts) is int else 0
            dry_sent.add(name)
            return
        if rule in ("no_rule", "not_a_host_name", "malformed"):
            if ans not in ("nxdomain", "formerr") or e.get("new") or e.get("upstream"):
                problems.append(f"{name!r}: a question no rule allows was answered {ans}")
            if rule == "no_rule" and by_rule.get(name) is not None:
                problems.append(f"{name}: recorded as allowed by no rule, but policy line "
                                f"{line_of(by_rule[name])} allows it")
            return
        # v1.25 review: the rule the question was answered by is the policy's
        want = by_rule.get(name)
        if want is None or line != line_of(want):
            problems.append(f"{name}: answered by policy line {line}, but the policy "
                            f"{'allows it by line ' + str(line_of(want)) if want is not None else 'allows it by no rule'}")
            return
        if rule == "exact_name" and (rules[want]["wild"] or name not in exact_names):
            problems.append(f"{name}: recorded as an exact name, but no exact rule allows it")
            return
        # v1.26: a name allowed only on proxied ports is answered with its
        # synthetic address (A) or no data, and nothing else is done for it
        # (v1.26 step 6: a lookup the Warden sent upstream to dial a proxied
        # connection, "transport":"proxy", is charged as a question and never
        # synthetic, and only of a name the proxy may reach)
        if e.get("transport") == "proxy" and (e.get("synthetic") or pports is None or
                                              (ans == "upstream") != (upstream is not None and ans != "nxdomain")):
            problems.append(f"{name}: a proxied lookup that is synthetic, or with the proxy off")
            return
        if e.get("transport") != "proxy" and \
                (e.get("synthetic") is True) != (name in synth and rule in ("policy_match", "exact_name")):
            problems.append(f"{name}: {'answered with' if e.get('synthetic') else 'not answered with'} "
                            f"a synthetic address, but the policy allows it "
                            f"{'off' if name not in synth else 'only on'} the proxied ports")
            return
        if e.get("synthetic") is True:
            want_a = [syn_given[name]] if e.get("type") == 1 and name in syn_given else []
            if e.get("new") or e.get("upstream") or not (
                    (ans == "noerror" and e.get("addresses") == want_a and
                     (e.get("type") != 1 or name in syn_given)) or
                    (ans == "servfail" and e.get("type") == 1 and name not in syn_given
                     and len(syn_given) >= SYN_MAX)):
                problems.append(f"{name}: a synthetic answer {ans} {e.get('addresses')!r} that is not "
                                f"its synthetic address {want_a!r}, or that charged or sent anything")
            return
        if rule == "wildcard_budget":
            self.nb += 1
            if ans != "nxdomain" or e.get("budget") not in ("names", "rate", "label") or \
                    e.get("new") or e.get("upstream") or line not in wild:
                problems.append(f"{name}: a budget refusal that is not a plain NXDOMAIN of a wildcard rule")
            return
        if rule != "policy_match" and rule != "exact_name":
            problems.append(f"{name}: a question answered by rule {rule!r}")
            return
        b, sfx = per.get(line), wild.get(line, ("",))[0]
        if e.get("new") is True:
            if rule != "policy_match" or b is None:
                problems.append(f"{name}: charged to policy line {line}, not a wildcard allow rule")
                return
            if name in charged:
                problems.append(f"{name}: charged twice")
            charged[name] = line
            if not name.endswith("." + sfx) or len(name) - len(sfx) - 1 > b["label"]:
                problems.append(f"{name}: over policy line {line}'s label budget, or not under *.{sfx}")
            used[line] = used.get(line, 0) + 1
            if used[line] > b["names"]:
                problems.append(f"{name}: policy line {line} charged more than its {b['names']} names")
        if e.get("upstream") is True:
            if b is None or charged.get(name) != line or ans != "lookup":
                problems.append(f"{name}: sent upstream but not charged to wildcard line {line}")
                return
            if name in pending:
                problems.append(f"{name}: sent upstream again while its lookup was outstanding")
            pending[name] = ts if type(ts) is int else 0
            # the Warden's sliding minute: lookups at most 60 s before this one
            w = window.setdefault(line, collections.deque())
            while w and w[0] <= mono - 60000:
                w.popleft()
            if len(w) >= b["rate"]:
                problems.append(f"{name}: policy line {line} sent more than {b['rate']} lookups "
                                f"upstream in a minute")
            w.append(mono)
        elif ans == "lookup" and name not in pending:
            problems.append(f"{name}: waits on a lookup that was never sent")
        if ans == "noerror" and isinstance(e.get("addresses"), list):
            r = latest.get(name)
            have = set((r or {}).get("addresses") or [])
            extra = [x for x in e["addresses"] if not isinstance(x, str) or x not in have]
            if extra:
                problems.append(f"{name}: answered {extra}, which its latest resolution does not list")

    def finish(self, meta):
        self.flush()
        if self.failed == "early":
            return 0, 0
        if self.pports is None and self.syn_seen:
            self.sec["dns_syn"].append("synthetic addresses given, but the policy does not turn the proxy on")
        if self.failed:
            return 0, 0
        # v1.25 review: the Warden answers every lookup it sent upstream with a
        # resolution record, or records it unanswered when the run ends first
        if isinstance(meta.get("run_end"), dict):
            for name in self.pending:
                self.sec["dns_tail"].append(f"{name}: a lookup sent upstream was never answered (a resolution "
                                            f"record is missing)")
        return self.nq, self.nb


_PORT_RE = re.compile(r"(0|[1-9][0-9]{0,4})")


def _ip(text):
    """An address as an ipaddress object, an IPv4-mapped IPv6 address as the
    IPv4 address it names; None if text is not an address."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _canonical_dest(dest):
    """(address, port) of a destination in the Warden's spelling
    (net_decision_string: a.b.c.d:port, or [ipv6]:port in lowercase, no
    leading zeros), or None. The v1.24 review: a port such as 07002 or +7002
    is matched by a portless rule but by no rule written with the port, so a
    forger could use it to slip past a deny."""
    if not isinstance(dest, str) or ":" not in dest:
        return None
    host, _, port = dest.rpartition(":")
    if not _PORT_RE.fullmatch(port) or int(port) > 65535:
        return None
    if host.startswith("[") and host.endswith("]"):
        h = host[1:-1]
        try:
            ip = ipaddress.IPv6Address(h)
        except ValueError:
            return None
        groups = [g for g in h.split(":") if g]
        if h != h.lower() or any(len(g) > 1 and g.startswith("0") and "." not in g for g in groups):
            return None
        return ip, port
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return None
    if str(ip) != host:
        return None
    return ip, port


def _special_v4(o):
    return (o[0] == 0 or o[0] == 127 or (o[0] == 169 and o[1] == 254) or o[0] >= 224
            or o == bytes([100, 100, 100, 200]))


def _special(ip):
    """warden_names.inc.c: special_address. A name never leads to these."""
    o = ip.packed
    if ip.version == 4:
        return _special_v4(o)
    if o[:12] == bytes(12) or ip == ipaddress.ip_address("fd00:ec2::254"):
        return True
    # v1.26 review: IPv4-mapped and IPv4-translated addresses, whatever the
    # IPv4 address (an IPv6 socket to one reaches the IPv4 address)
    if o[:12] in (bytes(10) + b"\xff\xff", bytes(8) + b"\xff\xff\x00\x00"):
        return True
    if o[:12] == bytes.fromhex("0064ff9b") + bytes(8) or o[:6] == bytes.fromhex("0064ff9b0001"):
        return _special_v4(o[12:])
    return ip.is_link_local or ip.is_multicast


def _addrs(r, key):
    v = r.get(key)
    return v if isinstance(v, list) else []


def check_names(rec, pos, resolutions, problems, exact_grace=False):
    """v1.24: a connect decided with the resolution table. Its candidates are
    the address dialed and name:port for each name that address belonged to.
    Each name must be bound to the address by the latest resolution record
    before this record (current, or within its grace). Every name whose
    latest record lists the address, or holds it in grace well before the
    grace ends, must be a candidate. The dialed address and every candidate's
    port must be spelt as the Warden spells them, and the dialed address must
    be the connect's target. resolution_generation must be the latest
    resolution record's. A special address (loopback, link-local, ...) is
    decided on the address alone. Returns the candidates other than the one
    decided on (for the earlier-rule check). resolutions: the resolution
    records before this one (Resolutions)."""
    seq = rec.get("seq")
    cands, dialed, res = rec.get("candidates"), rec.get("dialed"), rec.get("resolved")
    if "candidates_sha256" in rec:
        return check_names_hashed(rec, pos, resolutions, problems)  # v1.25: exact grace
    if not (isinstance(cands, list) and cands and all(isinstance(c, str) for c in cands)
            and isinstance(dialed, str) and cands[0] == dialed and res in cands):
        problems.append(f"seq {seq}: a connect's candidates, dialed address and decided "
                        f"destination do not agree")
        return []
    cd, ct = _canonical_dest(dialed), _canonical_dest(rec.get("target"))
    if cd is None:
        problems.append(f"seq {seq}: the dialed address {dialed!r} is not in the Warden's spelling")
        return []
    if ct is None or _ip(str(ct[0])) != _ip(str(cd[0])) or ct[1] != cd[1]:
        problems.append(f"seq {seq}: dialed {dialed!r}, but the connect's target was "
                        f"{rec.get('target')!r}")
        return []
    addr, port = _ip(str(cd[0])), cd[1]
    ts = rec.get("timestamp_ns")
    if not isinstance(ts, int):
        problems.append(f"seq {seq}: a connect without its time")
        return []
    latest, last = resolutions.latest, resolutions.last     # v1.36 (D9): the table so far
    if last is not None and rec.get("resolution_generation") != last.get("generation"):
        problems.append(f"seq {seq}: decided at table generation {rec.get('resolution_generation')!r}, "
                        f"but the latest resolution record before it is generation "
                        f"{last.get('generation')!r} (a resolution record is missing)")

    def binding(r):
        """'current', 'grace' (surely inside it), 'edge' (within about a
        second of its end, either way), or None."""
        if any(_ip(x) == addr for x in _addrs(r, "addresses") if isinstance(x, str)):
            return "current"
        rt = r.get("timestamp_ns")
        for g in _addrs(r, "grace"):
            if not (isinstance(g, dict) and isinstance(g.get("address"), str)
                    and isinstance(g.get("until_s"), int) and isinstance(rt, int)):
                continue
            if _ip(g["address"]) != addr:
                continue
            # v1.25 review: a 1.25 Warden writes a resolution record when an
            # address's grace ends, before the connect decided at that time;
            # so an address listed in grace is in grace
            if exact_grace:
                return "grace"
            # until_s is rounded up to whole seconds: the Warden's grace ended
            # within the second before `end`
            end = rt + g["until_s"] * 10**9
            if ts <= end - 1200 * 10**6:
                return "grace"
            if ts <= end + 10**9:
                return "edge"
        return None

    if rec.get("special_address") is True or _special(addr):
        if not _special(addr):
            problems.append(f"seq {seq}: marked special_address, but {addr} is not special")
        if rec.get("special_address") is not True or cands != [dialed]:
            problems.append(f"seq {seq}: {addr} is a special address, decided on the address alone, "
                            f"but the record does not say so")
        return [c for c in cands if c != res]
    named = set()
    for c in cands[1:]:
        name, _, cport = c.rpartition(":")
        named.add(name)
        if cport != port:
            problems.append(f"seq {seq}: candidate {c!r} has another port than {dialed!r}")
            continue
        r = latest.get(name)
        if r is None:
            problems.append(f"seq {seq}: candidate {c!r}: no resolution of {name} before it")
            continue
        if binding(r) is None:
            problems.append(f"seq {seq}: candidate {c!r}: {name} did not resolve to {addr} "
                            f"(by its resolution records)")
    for name, r in latest.items():
        if binding(r) in ("current", "grace") and name not in named:
            problems.append(f"seq {seq}: {name} resolved to {addr} but is not a candidate: the "
                            f"connect was not decided on every name of its address")
    return [c for c in cands if c != res]


def check_names_hashed(rec, pos, resolutions, problems):
    """v1.25: a connect whose address belonged to more than 15 names records
    their number and the SHA-256 of all its candidates (the address dialed
    and name:port for each name), sorted and joined with newlines, instead of
    listing them. The candidates are rebuilt here from the resolution records
    before the connect: every name whose latest record lists the address, or
    holds it in grace. v1.25 review: the Warden writes a resolution record
    when an address's grace ends (a grace_end), before the connect decided at
    that time, so an address its latest record lists in grace is in grace:
    there is no guessing from grace rounded to whole seconds, which an agent
    could use to make an honest stream fail. Returns the candidates other than
    the one decided on."""
    seq, dialed, res = rec.get("seq"), rec.get("dialed"), rec.get("resolved")
    n, h, ts = rec.get("candidates_n"), rec.get("candidates_sha256"), rec.get("timestamp_ns")
    if not (isinstance(dialed, str) and isinstance(n, int) and isinstance(h, str)
            and isinstance(ts, int) and isinstance(res, str)):
        problems.append(f"seq {seq}: a connect's hashed candidates are malformed")
        return []
    # as for listed candidates (check_names): the Warden's spelling, the
    # target, the table generation; a special address has no names to hash
    cd, ct = _canonical_dest(dialed), _canonical_dest(rec.get("target"))
    if cd is None or ct is None or _ip(str(ct[0])) != _ip(str(cd[0])) or ct[1] != cd[1]:
        problems.append(f"seq {seq}: dialed {dialed!r} is not in the Warden's spelling, or not the "
                        f"connect's target {rec.get('target')!r}")
        return []
    addr, port = _ip(str(cd[0])), cd[1]
    if _special(addr) or rec.get("special_address"):
        problems.append(f"seq {seq}: hashed candidates for a special address, decided on the address alone")
        return []
    latest, last = resolutions.latest, resolutions.last     # v1.36 (D9): the table so far
    if last is not None and rec.get("resolution_generation") != last.get("generation"):
        problems.append(f"seq {seq}: decided at table generation {rec.get('resolution_generation')!r}, "
                        f"but the latest resolution record before it is generation "
                        f"{last.get('generation')!r} (a resolution record is missing)")
    names = set()
    for name, r in latest.items():
        if any(_ip(x) == addr for x in _addrs(r, "addresses") if isinstance(x, str)) or \
                any(isinstance(g, dict) and isinstance(g.get("address"), str) and _ip(g["address"]) == addr
                    for g in _addrs(r, "grace")):
            names.add(name)
    cands = sorted([dialed] + [f"{x}:{port}" for x in names])
    if len(cands) == n and hashlib.sha256("\n".join(cands).encode()).hexdigest() == h:
        if res not in cands:
            problems.append(f"seq {seq}: decided on {res!r}, which is not a candidate")
            return []
        return [c for c in cands if c != res]
    problems.append(f"seq {seq}: the connect's {n} hashed candidates are not the address's names "
                    f"by the resolution records (it was not decided on every name of {addr})")
    return []


def policy_ancestors(path):
    """The directories an allow rule's literal start leads to (warden.c:
    load_ancestors): lookups on these may be answered without a decision. The
    Warden answers a subset (it also skips any a deny rule covers); a record
    outside this set is a problem. Lines and tokens are split exactly as the
    policy parser does (smt_decide.c): lines on '\\n' only, tokens on ASCII
    whitespace, a token starting with '#' ends the line."""
    import re
    flag = lambda t: t == b"readonly" or t.startswith(b"access=") or t[:3] in (b"+O_", b"-O_")
    out = {"/"}
    with open(path, "rb") as fh:
        data = fh.read()
    for line in data.split(b"\n"):
        toks = []
        for t in re.split(rb"[ \t\r\v\f]+", line):
            if not t:
                continue
            if t.startswith(b"#"):
                break
            toks.append(t)
        if len(toks) < 3 or toks[0] != b"allow" or toks[1] != b"path":
            continue
        m, c = b"prefix", toks[2]
        if toks[2] in (b"exact", b"prefix", b"suffix", b"contains", b"glob") and \
                len(toks) > 3 and not flag(toks[3]):
            m, c = toks[2], toks[3]
        if m in (b"prefix", b"exact"):
            lit = c
        elif m == b"glob":
            k = 0
            while k < len(c) and c[k:k + 1] not in (b"*", b"?", b"[", b"\\"):
                k += 1
            lit = c[:k]
        else:
            continue
        if not lit.startswith(b"/"):
            continue
        for i in range(1, len(lit) + 1):
            if i == len(lit):
                if lit[i - 1:i] == b"/":
                    out.add((lit[:i - 1] or b"/").decode("utf-8", "surrogateescape"))
            elif lit[i:i + 1] == b"/":
                out.add(lit[:i].decode("utf-8", "surrogateescape"))
    return out


def _hex_key(txt):
    """A log public key as the Warden writes it, in lowercase hex: a P-384
    point (194 characters, 04 || X || Y; v1.41) or an Ed25519 key (64; v1.40
    and earlier). Its bytes, or None."""
    if not isinstance(txt, str) or not re.fullmatch(r"04[0-9a-f]{192}|[0-9a-f]{64}", txt):
        return None
    return bytes.fromhex(txt)


def _cli_pubkey(arg):
    """--pubkey: the key's hex (194 characters, P-384; or 64, Ed25519), or a file
    holding it (tools/varek_keygen's .pub)."""
    if os.path.isfile(arg):
        with open(arg) as fh:
            arg = fh.read()
    return _hex_key(arg.strip().lower())


def _rfc3339_ns(t):
    """A Kubernetes timestamp (2026-10-28T12:00:00Z) as nanoseconds since the epoch, or None."""
    import datetime
    try:
        d = datetime.datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None
    return int(d.timestamp()) * 1_000_000_000


def _ns_text(ns):
    import datetime
    return datetime.datetime.fromtimestamp(ns / 1e9, datetime.timezone.utc).isoformat(timespec="seconds")


# v1.49 step 4: the hand-over parser and the chain walk are shared with the
# exporters (tools/varek_keychain.py)
from varek_keychain import HANDOVER_HDR, _handover, _key_chain  # noqa: E402,F401


def _node_keys(path):
    """v1.36 step 9 (D10): --node-keys, the cluster's VarekNodeKey resources
    as `kubectl get vareknodekeys -o json` writes them (a List, or one
    object): {node: [(admitted ns, key, resource name)]}, each node's in the
    order the cluster admitted them; or (None, why)."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as e:
        return None, f"--node-keys {path}: {e}"
    items = doc.get("items") if isinstance(doc, dict) and isinstance(doc.get("items"), list) else [doc]
    keys = {}
    for it in items:
        md = it.get("metadata") if isinstance(it, dict) else None
        sp = it.get("spec") if isinstance(it, dict) else None
        if not isinstance(md, dict) or not isinstance(sp, dict) or it.get("kind", "VarekNodeKey") != "VarekNodeKey":
            return None, f"--node-keys {path}: an item that is not a VarekNodeKey"
        k, t, node = _hex_key(sp.get("publicKey")), _rfc3339_ns(md.get("creationTimestamp")), sp.get("node")
        if k is None or t is None or not isinstance(node, str) or not node:
            return None, (f"--node-keys {path}: VarekNodeKey {md.get('name')!r} has no node, no publicKey "
                          f"(194 hex, P-384; or 64, Ed25519), or no creationTimestamp")
        keys.setdefault(node, []).append((t, k, str(md.get("name"))))
    for v in keys.values():
        v.sort(key=lambda e: (e[0], e[2]))
    return keys, None


class AnchorIndex:
    """v1.36 (D9): this run's anchor lines, by chain value, on disk (SQLite,
    in a temporary file), each with its place in the file and whether its
    signature verified; looked up as the stream's signed records come."""

    def __init__(self):
        self.n = self.nvalid = 0
        try:
            import sqlite3
            self.dir = tempfile.TemporaryDirectory()
            self.db = sqlite3.connect(os.path.join(self.dir.name, "anchor.db"))
            self.db.execute("CREATE TABLE a (id INTEGER PRIMARY KEY, chain TEXT, valid INTEGER, inlog INTEGER, "
                            "line BLOB)")
            self.db.execute("CREATE INDEX a_chain ON a (chain)")
        except ImportError:                  # a Python without SQLite: kept in memory
            self.db, self.mem = None, []

    def add(self, e, valid):
        self.n += 1
        self.nvalid += bool(valid)
        if self.db is None:
            self.mem.append([str(e.get("chain")), valid, False, e])
        else:
            self.db.execute("INSERT INTO a (id, chain, valid, inlog, line) VALUES (?, ?, ?, 0, ?)",
                            (self.n, str(e.get("chain")), 1 if valid else 0, pickle.dumps(e)))

    def take(self, ch):
        """the valid lines that carry this chain value, in file order; marked as
        the stream's"""
        if self.db is None:
            out = [m[3] for m in self.mem if m[1] and m[0] == ch]
            for m in self.mem:
                if m[0] == ch:
                    m[2] = True
            return out
        rows = self.db.execute("SELECT line FROM a WHERE chain = ? AND valid = 1 ORDER BY id", (ch,)).fetchall()
        self.db.execute("UPDATE a SET inlog = 1 WHERE chain = ?", (ch,))
        return [pickle.loads(r[0]) for r in rows]

    def foreign(self):
        """the valid lines whose chain value the stream does not hold, in file order"""
        if self.db is None:
            return (m[3] for m in self.mem if m[1] and not m[2])
        return (pickle.loads(r[0]) for r in
                self.db.execute("SELECT line FROM a WHERE valid = 1 AND inlog = 0 ORDER BY id"))


class Integrity:
    """v1.16: signatures and anchor (log_integrity, as the stream is read).
    signed() takes each checkpoint-type record as the chain reaches it,
    anchor_error() each anchor_error; finish() appends the problems in the
    order log_integrity found them and returns the integrity level for the
    report. sealed (a callback) is told the decision records before each
    record that seals what came before it: a signed one, or (anchored without
    a key) one the anchor holds."""

    def __init__(self, a, sec, sealed):
        self.a, self.sec, self.sealed = a, sec, sealed
        self.rs = None
        self.early = []                      # the signed records before run_start was read (run_start's own)
        self.mode = None                     # "signed", "malformed" (a bad log_pubkey) or None
        self.fmt, self.chained = None, False  # v1.41: the stream's integrity format (start())
        self.unavailable = None              # v1.41: why its signatures cannot be checked on this host
        self.pk = self.pinned = None
        self.nsigned = self.bad = 0
        self.last_event = None
        self.prev = 0                        # the decision records before the last signature
        self.every = None
        self.anchor = None
        self.anchor_errors = Section()
        self.matched_any = False
        self.matched_n = 0
        self.conflicts = 0
        self.end_rx = None
        self.delays = None                   # (min, max, how many)
        self.nlate = 0                       # how many over --max-anchor-delay
        self.sealed_max = None               # anchored without a key: the last record the anchor holds
        self.start_rx = None                 # when the anchor host received run_start (D10)
        self.key_note = None                 # --node-keys: whose key signed the stream
        self.last_ts = None                  # the last signed record's time, the node's (D10)
        self.last_rx = None                  # the latest the anchor host received a record of the run (D10)

    def start(self, rs, run):
        """run_start: the key, the pinned key, checkpoint_every, and the anchor's
        lines for this run"""
        self.rs, self.run = rs, run
        a, head = self.a, self.sec["integ_head"]
        self.fmt = log_format(rs.get("log"))         # v1.41: chain-1 or chain-2
        self.chained = self.fmt is not None
        stream_key = rs.get("log_pubkey")
        if not self.chained:
            return
        if stream_key is not None:
            self.pk = _hex_key(stream_key)
            if self.pk is None or len(self.pk) != self.fmt["key_len"] or \
                    rs.get("sigalg", self.fmt["sigalg"]) != self.fmt["sigalg"]:
                head.append(f"run_start carries a malformed log_pubkey (or one not of its format, "
                            f"{self.fmt['name']}: {self.fmt['sigalg']})")
                self.mode = "malformed"
                return
            self.mode = "signed"
            if a.pubkey:
                self.pinned = _cli_pubkey(a.pubkey)
                if self.pinned is None:
                    head.append("--pubkey is not a public key (194 hex characters, P-384; or 64, Ed25519) "
                                "or a file holding one")
                elif self.pinned != self.pk and a.key_chain:     # v1.49 step 3 (A9)
                    self.follow_chain(rs, head)
                elif self.pinned != self.pk:
                    head.append(f"the stream is signed by {self.pk.hex()}, not by the pinned key "
                                f"{self.pinned.hex()}")
                if a.key_chain and self.pinned is not None:
                    self.check_named_handover(rs, head)
            every = rs.get("checkpoint_every")
            self.every = every if isinstance(every, int) and every >= 1 else None
            self.every_bad = self.every is None
        elif a.pubkey:
            head.append("--pubkey given, but the stream is not signed (the Warden ran "
                        "without --sign-key)")
        elif a.node_keys:
            head.append("--node-keys given, but the stream is not signed (the node agent ran "
                        "without --node-key)")
        if a.anchor:
            self.load_anchor()
        for kind, c in self.early:
            self.take(kind, c)
        self.early = []

    def follow_chain(self, rs, head):
        """v1.49 step 3 (A9): the stream's key, reached from the pinned key
        through hand-overs (--key-chain), is relied on as the pinned key is"""
        a = self.a
        reach, refused, why = _key_chain(a.key_chain, self.pinned.hex(), rs.get("timestamp_ns"))
        if reach is None:
            head.append(why)
            return
        self.chain_refused = refused
        path = reach.get(self.pk.hex())
        if path is None:
            head.append(f"the stream is signed by {self.pk.hex()}, which no chain of valid key hand-overs made "
                        f"before the run reaches from the pinned key {self.pinned.hex()} (--key-chain "
                        f"{a.key_chain}: {len(refused)} refused)")
            for name, w in refused:
                head.append(f"... key hand-over {name}: {w}")
            return
        self.key_note = (f"{self.pk.hex()[:16]}..., reached from the pinned key {self.pinned.hex()[:16]}... "
                         f"through {len(path)} key hand-over(s): " + ", ".join(h["name"] for h in path))
        self.chain_path = path
        self.pinned = self.pk

    def check_named_handover(self, rs, head):
        """v1.49 step 3 (A9): a run_start naming the hand-over that gave the key
        its place: with --key-chain, that hand-over must be in the chain"""
        kh, path = rs.get("key_handover"), getattr(self, "chain_path", None)
        if kh is None or not path:           # the stream's own key pinned: no chain followed
            return
        if not isinstance(kh, dict) or not any(h["sha256"] == kh.get("sha256") and h["old_key"] == kh.get("old_key")
                                               and h["new_key"] == self.pk.hex() for h in path):
            head.append("run_start names a key hand-over (key_handover) that is not in the chain --key-chain "
                        "follows to the stream's key")

    def load_anchor(self):
        """read_anchor, keeping only this run's lines (on disk)"""
        a, skey = self.a, (self.pk if self.mode == "signed" else None)
        self.anchor = AnchorIndex()
        self.other_runs, self.unparsed, self.ignored = set(), 0, 0
        try:
            with open(a.anchor, encoding="utf-8", errors="surrogateescape") as fh:
                for line in fh:
                    try:
                        e = json.loads(line)
                    except ValueError:           # JSONDecodeError, or a huge number
                        self.unparsed += 1
                        continue
                    if not isinstance(e, dict):
                        self.unparsed += 1
                        continue
                    if isinstance(e.get("run"), str):
                        self.other_runs.add(e["run"])
                    if e.get("run") != self.run:
                        continue
                    # Which anchor lines count. In a signed stream, only lines whose
                    # signature verifies (a line appended by someone without the key is
                    # ignored).
                    good = True
                    if skey is not None:
                        ch, sig = str(e.get("chain")), e.get("sig")
                        try:
                            good = isinstance(sig, str) and len(ch) == self.fmt["chain_hex"] and \
                                self.fmt["verify"](skey, self.fmt["domain"] + bytes.fromhex(ch), bytes.fromhex(sig))
                        except ValueError:
                            good = False
                        except varek_ed25519.AlgorithmUnavailable as ex:    # v1.41 (e is the line)
                            good = False
                            if self.unavailable is None:
                                self.unavailable = str(ex)
                                self.sec["integ_aread"].append(f"anchor {a.anchor}: {ex}")
                        if not good:
                            self.ignored += 1
                    self.anchor.add(e, good)
        except OSError as e:
            self.sec["integ_aread"].append(f"anchor {a.anchor}: {e}")
        self.other_runs.discard(self.run)

    def signed(self, kind, c):
        if self.rs is None:
            self.early.append((kind, c))
            return
        self.take(kind, c)

    def take(self, kind, c):
        if kind == "anchor_error":
            self.anchor_errors.append(f"line {c['line']}: the Warden could not anchor a {c['anchoring']} "
                                      f"record (errno {c['errno']})")
            return
        if kind == "sign_error":                 # v1.49 step 2 (A6)
            self.sec["integ_sigs"].append(f"line {c['line']}: the Warden stopped: the signing key "
                                          f"({c.get('store')}) could not sign the {c.get('signing')} after "
                                          f"{c.get('of_records')} decision records ({c.get('error')})")
            return
        if not self.chained or self.mode == "malformed":
            return
        self.last_event = c["event"]
        self.nsigned += 1
        if self.mode == "signed":
            if c["sig"] is None:
                self.sec["integ_sigs"].append(f"line {c['line']}: {c['event']} record is not signed" +
                                              (" (no checkpoint_sig follows it)" if c.get("awaited") else ""))
            else:
                try:
                    good = self.fmt["verify"](self.pk, self.fmt["domain"] + c["chain"], bytes.fromhex(c["sig"]))
                except varek_ed25519.AlgorithmUnavailable as e:
                    good = None                  # v1.41: not checkable here (not a forgery): said once
                    if self.unavailable is None:
                        self.unavailable = str(e)
                        self.sec["integ_sigs"].append(f"line {c['line']}: {e}")
                if good is False:
                    self.bad += 1
                    self.sec["integ_sigs"].append(f"line {c['line']}: {c['event']} signature does not verify")
            if c["sig"]:
                # The Warden signs at least every checkpoint_every decision records. A
                # longer stretch without a signature means checkpoints were removed
                # (possible only at the unsigned end of an incomplete stream).
                if self.every is not None and c["ndec"] - self.prev > self.every:
                    self.sec["integ_gaps"].append(f"line {c['line']}: {c['ndec'] - self.prev} decision records "
                                                  f"since the previous signature, more than checkpoint_every "
                                                  f"({self.every}): checkpoints were removed")
                self.prev = c["ndec"]
                if isinstance(c.get("ts"), int):
                    self.last_ts = c["ts"]
                self.sealed(c["ndec"])
        if self.anchor is not None:
            self.match(c)

    def match(self, c):
        """A record of the stream is anchored if ANY counting line carries its
        chain value with the same event, count and signature; other lines for
        that chain change nothing (the chain value already fixes the record)
        and are noted."""
        ch = c["chain"].hex()
        hit = None
        for e in self.anchor.take(ch):
            if (e.get("event"), e.get("sig"), e.get("records")) == (c["event"], c["sig"], c["records"]):
                if hit is None:
                    hit = e
            else:
                self.conflicts += 1
        if hit is None:
            self.sec["integ_unanchored"].append(f"line {c['line']}: {c['event']} was never anchored")
            return
        self.matched_n += 1
        if hit.get("event") == "run_end" and isinstance(hit.get("received_ns"), int):
            self.end_rx = hit["received_ns"]
        if hit.get("event") == "run_start" and isinstance(hit.get("received_ns"), int):
            self.start_rx = hit["received_ns"]
        if isinstance(hit.get("received_ns"), int):
            self.last_rx = hit["received_ns"] if self.last_rx is None else max(self.last_rx, hit["received_ns"])
        # How late each record reached the anchor host: its receive time (set
        # by the anchor host) against the time in the STREAM's signed record
        # (an anchor line's own timestamp is not trusted).
        if isinstance(hit.get("received_ns"), int) and isinstance(c.get("ts"), int):
            d = (hit["received_ns"] - c["ts"]) / 1e9
            lo, hi, n = self.delays or (d, d, 0)
            self.delays = (min(lo, d), max(hi, d), n + 1)
            if self.a.max_anchor_delay is not None and d > self.a.max_anchor_delay:
                self.nlate += 1
        self.sealed_max = c["ndec"]
        if self.mode != "signed":
            self.sealed(c["ndec"])

    def node_key(self, head):
        """v1.36 step 9 (D10): the stream's key, if the cluster's list holds it
        for the stream's node and it was not retired before the run began;
        else None, with the problem. A key is retired when the node's next
        key is admitted, at that one's creationTimestamp (the cluster's time;
        a key admitted in the same second retires it then, which came first
        not being known). The run began when the anchor host received its
        run_start, if the anchor holds that; else at the time its run_start
        says, the node's own. v1.36 step 11 (review): and no record of the
        run was signed after the key was retired (the latest the anchor host
        received one, else the last signed record's own time), more than
        --clock-slack after: a run left unfinished is not finished later by
        whoever holds the retired key."""
        a, rs = self.a, self.rs or {}
        keys, why = _node_keys(a.node_keys)
        if keys is None:
            head.append(why)
            return None
        node = (rs.get("node") or {}).get("node_name") if isinstance(rs.get("node"), dict) else None
        if not isinstance(node, str):
            head.append("--node-keys given, but the stream's run_start names no node (a node agent without "
                        "--node-name, or not one)")
            return None
        mine = keys.get(node, [])
        at = next((i for i, e in enumerate(mine) if e[1] == self.pk), None)
        if at is None:
            elsewhere = sorted(n for n, v in keys.items() if n != node and any(e[1] == self.pk for e in v))
            head.append(f"the stream is signed by {self.pk.hex()}, which the cluster's list does not hold for node "
                        f"{node}" + (f" (it is {', '.join(elsewhere)}'s)" if elsewhere else ""))
            return None
        admitted, _, name = mine[at]
        nxt = min((e for i, e in enumerate(mine) if i != at and e[0] >= admitted), default=None)
        if self.start_rx is not None:
            began, clock = self.start_rx, "by the anchor host's clock"
        elif isinstance(rs.get("timestamp_ns"), int):
            began, clock = rs["timestamp_ns"], "by the node's own clock: the anchor holds no time it received run_start"
        else:
            head.append("run_start has no timestamp_ns: when the run began is not known")
            return None
        how = "admitted in the same second, which came first not known" if nxt is not None and \
            nxt[0] == admitted else "admitted"
        if nxt is not None and began >= nxt[0]:
            head.append(f"the stream is signed by node {node}'s key {name}, retired at {_ns_text(nxt[0])} when the "
                        f"node's next key ({nxt[2]}) was {how}; the run began at {_ns_text(began)} ({clock}), "
                        f"after")
            return None
        if self.last_rx is not None:
            last, lclock = self.last_rx, "the anchor host received it"
        else:
            last, lclock = self.last_ts, "its own time, the node's: the anchor holds no time it received it"
        if nxt is not None and last is not None and last > nxt[0] + int(a.clock_slack * 1e9):
            head.append(f"the stream is signed by node {node}'s key {name}, retired at {_ns_text(nxt[0])} when the "
                        f"node's next key ({nxt[2]}) was {how}; a record of the run was signed after, at "
                        f"{_ns_text(last)} ({lclock}), past --clock-slack")
            return None
        self.key_note = (f"node {node}'s key {name}, admitted {_ns_text(admitted)}" +
                         (f"; retired at {_ns_text(nxt[0])} (the next key {how}), after the run began at "
                          f"{_ns_text(began)} ({clock}) and its last signed record" if nxt is not None else ""))
        return self.pk

    def finish(self, meta, complete):
        """the rest of log_integrity's checks, its notes printed; the level"""
        a, sec, rs = self.a, self.sec, self.rs or {}
        if meta.get("log") is None:
            if a.pubkey or a.anchor or a.node_keys:      # v1.36 step 11 (review): --node-keys too
                sec["integ_head"].append("the stream is not hash-chained (a pre-1.16 Warden): "
                                         "--pubkey / --node-keys / --anchor cannot be checked")
            return "none (pre-1.16 stream: no hash chain)"
        level = "chain"
        if self.mode == "malformed":
            return level
        if self.mode == "signed":
            if complete and (not self.nsigned or self.last_event != "run_end"):
                sec["integ_end"].append("the stream does not end in a signed run_end")
            if self.every_bad:
                sec["integ_every"].append("run_start of a signed stream has no valid checkpoint_every")
            tail = meta["ndecisions"] - self.prev
            if self.every is not None and tail > self.every:
                sec["integ_tail"].append(f"{tail} decision records after the last signature, more than "
                                         f"checkpoint_every ({self.every}): checkpoints were removed")
            meta["signed_through"] = self.prev
            if a.node_keys:
                self.pinned = self.node_key(sec["integ_head"])
            pinned, pk = self.pinned, self.pk
            level = "signed" if (pinned is not None and pinned == pk and not self.bad) \
                else "signed, key not pinned (pass --pubkey to rely on the signatures)"
            if not complete:
                level += f"; covers the first {self.prev} decision records only"
            if self.key_note:
                print(f"varek_audit: signed with {self.key_note}")
        if a.anchor:
            ap = sec["integ_anchor"]
            # A validly signed anchored record the stream does not hold is evidence
            # the stream was rewritten, unless the anchor host received it after
            # this run's run_end had been anchored (then it was appended later, by
            # someone holding the key, and changes nothing that was anchored).
            late_foreign = 0
            for e in self.anchor.foreign():
                rx = e.get("received_ns")
                if self.end_rx is not None and isinstance(rx, int) and rx > self.end_rx:
                    late_foreign += 1
                    continue
                ap.append(f"anchored {e.get('event')} (records {e.get('records')}) is not in "
                          f"the stream: the stream was rewritten after it was anchored")
            for p in self.anchor_errors:
                ap.append(p)
            for _ in range(len(self.anchor_errors) - len(self.anchor_errors.items)):
                ap.append("(an anchor error)")
            if not self.anchor.nvalid:
                ap.append("the anchor holds nothing for this run")
            if self.ignored:
                print(f"varek_audit: note: {self.ignored} anchor line(s) for this run carry no valid signature "
                      f"and were ignored")
            if self.conflicts:
                print(f"varek_audit: note: {self.conflicts} anchor line(s) repeat a record's chain value with "
                      f"a different event or count; ignored (the chain value fixes the record)")
            if late_foreign:
                print(f"varek_audit: note: {late_foreign} signed anchor line(s) for records the stream "
                      f"does not hold arrived after its run_end was anchored; ignored")
            if self.unparsed:
                print(f"varek_audit: note: {self.unparsed} anchor line(s) are not JSON and were ignored")
            if self.other_runs:
                print(f"varek_audit: note: the anchor also holds {len(self.other_runs)} other run(s); "
                      f"list them with --list-runs")
            # A record received well before it was written means the clocks
            # disagree or the times were changed.
            if self.delays:
                lo, hi, n = self.delays
                print(f"varek_audit: anchoring delay: at most {hi:.1f} s, at least "
                      f"{lo:.1f} s ({n} record(s) with a receive time)")
                if lo < -a.clock_slack:
                    ap.append(f"a record was received {-lo:.1f} s before the stream says it was "
                              f"written: the hosts' clocks disagree, or the times were changed")
                if a.max_anchor_delay is not None and hi > a.max_anchor_delay:
                    ap.append(f"{self.nlate} record(s) reached the anchor more than "
                              f"{a.max_anchor_delay:g} s after they were written (at most "
                              f"{hi:.1f} s): they could have been changed before anchoring")
            elif a.max_anchor_delay is not None:
                ap.append("--max-anchor-delay given, but the anchor has no receive times "
                          "(a v1.16.2 receiver adds them)")
            if not len(sec["integ_aread"]) and not len(sec["integ_unanchored"]) and not len(ap):
                level += ", anchored"
                if rs.get("log_pubkey") is None and not complete:
                    # Anchor only: what reached the anchor is sealed, nothing after it.
                    meta["signed_through"] = self.sealed_max or 0
                    level += f"; covers the first {meta['signed_through']} decision records only"
        return level


def read_anchor(path, problems):
    """The anchor's lines as JSON objects, in file (arrival) order; the set of
    run ids seen; the number of lines that are not JSON objects (ignored:
    anyone who can append could add them)."""
    lines, runs, unparsed = [], set(), 0
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:           # JSONDecodeError, or a huge number
                    unparsed += 1
                    continue
                if not isinstance(e, dict):
                    unparsed += 1
                    continue
                lines.append(e)
                if isinstance(e.get("run"), str):
                    runs.add(e["run"])
    except OSError as e:
        problems.append(f"anchor {path}: {e}")
    return lines, runs, unparsed


def list_runs(path):
    """--list-runs: every run the anchor holds, with its first and last
    records and, from v1.16.2 receivers, when they arrived."""
    import datetime
    problems = []
    lines, _, unparsed = read_anchor(path, problems)
    if problems:
        print(f"varek_audit: {problems[0]}")
        return 1
    runs = {}
    for e in lines:
        r = e.get("run")
        if isinstance(r, str):
            runs.setdefault(r, []).append(e)
    fmt = lambda ns: (datetime.datetime.fromtimestamp(ns / 1e9, datetime.timezone.utc)
                      .isoformat(timespec="seconds") if isinstance(ns, int) else "?")
    print(f"varek_audit: {len(runs)} run(s) in {path}" + (f" ({unparsed} unparsed line(s))" if unparsed else ""))
    for r, es in runs.items():
        evs = [e.get("event") for e in es]
        start = next((e for e in es if e.get("event") == "run_start"), es[0])
        end = next((e for e in reversed(es) if e.get("event") == "run_end"), None)
        print(f"  {r}  started {fmt(start.get('timestamp_ns'))}  "
              f"{'ended ' + fmt(end.get('timestamp_ns')) if end else 'NO run_end'}  "
              f"{evs.count('checkpoint')} checkpoint(s)  "
              f"received {fmt(es[0].get('received_ns'))} .. {fmt(es[-1].get('received_ns'))}")
    # v1.36 step 9 (D10): the keys node agents announced there, each when first received
    seen = {}
    for e in lines:
        if e.get("event") == "node_key" and isinstance(e.get("node"), str) and isinstance(e.get("key"), str):
            seen.setdefault((e["node"], e["key"]), e)
    if seen:
        print(f"varek_audit: {len(seen)} node key(s) announced in {path}")
        for (node, key), e in seen.items():
            print(f"  node {node}  key {key}  announced {fmt(e.get('timestamp_ns'))}  "
                  f"received {fmt(e.get('received_ns'))}")
    return 0


class MainLoop:
    """main's loop over the decision records (v1.36, D9: one record at a
    time): every authorization is a certified open, lookup, connect or
    launch, or one of the Warden's answers the audit checks by itself (a
    lookup of a directory the policy leads to, the stub resolver, a hand-off
    to the proxy, a view). The rows for the checker wait on disk: the
    certificates, the views (each asked whether a deny holds on it), a
    connect's other candidates (whether an earlier rule holds on one), a
    hand-off's candidates."""

    def __init__(self, a, meta, problems, cited, res, prules, rules, names_policy, dry_run, stub_policy,
                 stub_addr, proxy_ports, launches_policy, openas_policy, exact_grace):
        self.a, self.meta, self.problems, self.cited, self.res = a, meta, problems, cited, res
        self.prules, self.rules, self.names_policy, self.dry_run = prules, rules, names_policy, dry_run
        self.stub_policy, self.stub_addr, self.proxy_ports = stub_policy, stub_addr, proxy_ports
        self.launches_policy, self.openas_policy, self.exact_grace = launches_policy, openas_policy, exact_grace
        self.authorized = self.refused = self.lookups = self.connects = self.views = self.stubs = 0
        self.handoffs = self.proxied_ok = self.exec_ok = self.launches = 0
        self.ancestors = self.confined = None
        self.for_lines = {}
        self.handoff_ids = IdSet()       # v1.26: connects handed to the proxy
        self.certs, self.view_recs, self.others, self.handoff_cands = Spool(), Spool(), Spool(), Spool()
        self.nothers = 0                 # connects decided over candidates
        self.grants = None               # v1.42: the run's GrantsCheck
        self.lt = None                   # v1.46 step 3: the policy's labels (policy_labels), or None
        self.gpt = None                  # v1.57 step 4: a ChatGPT run's platform (its connections cite no rule)

    def rec(self, rec, pos):
        a, meta, problems = self.a, self.meta, self.problems
        prules, names_policy, dry_run = self.prules, self.names_policy, self.dry_run
        stub_policy, stub_addr, proxy_ports = self.stub_policy, self.stub_addr, self.proxy_ports
        launches_policy, openas_policy, exact_grace = self.launches_policy, self.openas_policy, self.exact_grace
        allowed = rec.get("decision_final") == "ALLOW" or rec.get("kernel_verdict") == "ALLOW"
        if not allowed:
            if rec.get("rule") == "certificate_refused":
                self.refused += 1                 # the in-line checker stopped it
            return
        if rec.get("action") == "process.exec" and rec.get("rule") == "bootstrap_exec_allow":
            self.launches += 1                    # the agent's own launch, once per run
            if self.launches > 1:
                problems.append(f"seq {rec.get('seq')}: a second launch exec")
            return
        if rec.get("action") in META_ACTIONS + ("file.mkdir",) and \
                rec.get("rule") == ("mkdir_exists_ancestor" if rec.get("action") == "file.mkdir"
                                    else "metadata_ancestor"):
            if self.ancestors is None:
                self.ancestors = policy_ancestors(a.policy)
            if rec.get("resolved") not in self.ancestors:
                problems.append(f"seq {rec.get('seq')}: a lookup answered as a directory the "
                                f"policy leads to, but {rec.get('resolved')!r} is not one")
            elif rec.get("open_flags") != "0x0" or \
                    (rec.get("action") == "file.access" and
                     int(rec.get("access_mode", "7")) & 3):
                problems.append(f"seq {rec.get('seq')}: a lookup answered as a directory the "
                                f"policy leads to, but it asked for more than a read")
            self.lookups += 1
            return
        if rec.get("rule") == "dns_stub" and rec.get("action") in ("net.connect", "net.send"):
            # v1.25: a connect or send to the Warden's own stub resolver (no
            # certificate: it reaches nothing outside the agent's namespace)
            # v1.25 review: only with a wildcard allow rule in the policy, and
            # only to the stub's own address, by target and by what was reached
            ct = _canonical_dest(rec.get("target"))
            if not stub_policy:
                problems.append(f"seq {rec.get('seq')}: a stub connect, but the policy has no "
                                f"wildcard allow rule and no proxy (no stub resolver)")
            elif rec.get("resolved") != stub_addr or ct is None or \
                    f"{_ip(str(ct[0]))}:{ct[1]}" != stub_addr:
                problems.append(f"seq {rec.get('seq')}: a dns_stub record to "
                                f"{rec.get('target')!r} / {rec.get('resolved')!r}, not the stub at {stub_addr}")
            self.stubs += 1
            return
        if rec.get("proxy_handoff") is True or rec.get("rule") in HANDOFF_RULES:
            # v1.26 (step 4): a connect handed to the egress proxy reaches only
            # its listener (no certificate: the proxy's decision on the name
            # the client sends is certified, step 6). Only with the proxy on,
            # for a TCP connect on a proxied port, to the listener run_start
            # names, with a connection id of its own; never one a rule denies.
            seq = rec.get("seq")
            pr = meta.get("run_start", {}).get("proxy")
            tgt = _canonical_dest(rec.get("target"))
            cid = rec.get("proxy_conn")
            if proxy_ports is None or not isinstance(pr, dict):
                problems.append(f"seq {seq}: a connect handed to the proxy, but the proxy is not on")
            elif rec.get("proxy_handoff") is not True or rec.get("action") != "net.connect" or \
                    rec.get("sock") != "tcp" or rec.get("resolved") != pr.get("listen"):
                problems.append(f"seq {seq}: a hand-off that is not a TCP connect to the proxy's "
                                f"listener {pr.get('listen')!r}")
            elif tgt is None or int(tgt[1]) not in proxy_ports:
                problems.append(f"seq {seq}: a hand-off of {rec.get('target')!r}, not on a proxied port")
            elif rec.get("decision_raw") == "DENY" and rec.get("policy_line", -1) != -1 and \
                    tgt[0] not in SYN_NET:
                problems.append(f"seq {seq}: a connect policy line {rec.get('policy_line')} denies "
                                f"was handed to the proxy")
            elif rec.get("rule") not in HANDOFF_RULES + HANDOFF_OTHER_RULES or \
                    _canonical_dest(rec.get("dialed")) is None or \
                    _canonical_dest(rec.get("dialed"))[1] != tgt[1]:
                # v1.26 review: a hand-off's own rule, and the address it was decided on
                problems.append(f"seq {seq}: a hand-off with rule {rec.get('rule')!r} or dialed "
                                f"{rec.get('dialed')!r}, not one the Warden writes")
            elif tgt[0] not in SYN_NET and not isinstance(rec.get("candidates"), list) and \
                    not isinstance(rec.get("candidates_sha256"), str):
                # v1.26 review: every hand-off of a real address is decided over its candidates
                problems.append(f"seq {seq}: a hand-off recorded without its candidates")
            elif tgt[0] not in SYN_NET and isinstance(rec.get("candidates"), list) and \
                    (not rec["candidates"] or rec["candidates"][0] != rec.get("dialed")):
                problems.append(f"seq {seq}: a hand-off whose candidates do not begin with its target")
            elif type(cid) is not int or cid < 1 or cid in self.handoff_ids:
                problems.append(f"seq {seq}: a hand-off without a connection id of its own ({cid!r})")
            else:
                self.handoff_ids.add(cid)
                if tgt[0] not in SYN_NET and isinstance(rec.get("candidates"), list):
                    cands = [c for c in rec["candidates"] if isinstance(c, str)]
                    for ci, c in enumerate(cands):      # asked of the policy below (check_handoff_rules)
                        self.handoff_cands.add(c.encode().hex(), (rec.get("seq"), ci, ci == len(cands) - 1,
                                                                  rec.get("_held", 0)))
            self.handoffs += 1
            return
        if rec.get("action") == "file.open" and (rec.get("rule") in VIEW_RULES or
                                                 rec.get("rule") in TRUST_VIEW_RULES):
            fl = rec.get("open_flags")
            try:
                flv = int(fl, 16)
            except (TypeError, ValueError):
                flv = -1
            trust = rec["rule"] in TRUST_VIEW_RULES        # v1.26.1
            inspecting = _inspecting(meta)
            if trust and not inspecting:
                problems.append(f"seq {rec.get('seq')}: a trust view answered, but run_start's proxy is not "
                                f"in inspecting mode")
            elif trust and rec.get("resolved") not in TRUST_VIEW_RULES[rec["rule"]]:
                problems.append(f"seq {rec.get('seq')}: a {rec['rule']} answered an open of "
                                f"{rec.get('resolved')!r}")
            elif not trust and not names_policy and not dry_run:    # v1.29: a dry run's views
                problems.append(f"seq {rec.get('seq')}: a view answered, but run_start says the "
                                f"policy has no host name rules")
            elif not trust and rec.get("resolved") != VIEW_RULES[rec["rule"]]:
                problems.append(f"seq {rec.get('seq')}: a {rec['rule']} answered an open of "
                                f"{rec.get('resolved')!r}")
            elif flv < 0 or flv & 3 or flv & (O_CREAT | O_TRUNC):
                problems.append(f"seq {rec.get('seq')}: a view answered an open that does not "
                                f"only read ({fl})")
            elif not isinstance(rec.get("view_generation"), int):
                problems.append(f"seq {rec.get('seq')}: a view without its generation")
            else:
                self.view_recs.add(rec["resolved"].encode().hex(), (rec.get("seq"), rec["rule"], rec["resolved"], flv))
            self.views += 1
            return
        # v1.26.1: a read-type lookup of a trust view, answered from the view
        if rec.get("action") in ("file.stat", "file.access") and rec.get("rule") == "view_metadata":
            inspecting = _inspecting(meta)
            if not inspecting or rec.get("resolved") not in TRUST_VIEW_RULES["trust_view"] + \
                    TRUST_VIEW_RULES["run_ca_view"] + TRUST_VIEW_RULES["trust_store_view"]:
                problems.append(f"seq {rec.get('seq')}: a view's metadata answered for {rec.get('resolved')!r}, "
                                f"which is not a trust view of a run in inspecting mode")
            # review: only a read-type lookup is answered (access without
            # W_OK or X_OK), and, as for an open, not where a deny rule holds
            elif rec.get("open_flags") != "0x0" or (rec["action"] == "file.access" and not (
                    isinstance(rec.get("access_mode"), str) and rec["access_mode"].isdigit() and
                    int(rec["access_mode"]) & 3 == 0)):
                problems.append(f"seq {rec.get('seq')}: a view's metadata answered for a lookup that is not "
                                f"read-type ({rec.get('open_flags')!r}, access {rec.get('access_mode')!r})")
            else:
                self.view_recs.add(rec["resolved"].encode().hex(), (rec.get("seq"), rec["rule"], rec["resolved"], 0))
            self.views += 1
            return
        # v1.27 (step 3): a launch the policy allows by its name, onto a file of
        # the launch set (the entry it names: same device, inode and hash), in a
        # run that Landlock holds; certified on the name like an open
        is_exec = rec.get("action") == "process.exec" and rec.get("rule") == "exec_allowed"
        if is_exec:
            seq = rec.get("seq")
            rs = meta.get("run_start", {})
            ex = rs.get("exec_ruleset") if isinstance(rs.get("exec_ruleset"), list) else []
            k = rec.get("exec_set")
            ent = ex[k] if type(k) is int and 0 <= k < len(ex) and isinstance(ex[k], dict) else None
            if not launches_policy:
                problems.append(f"seq {seq}: a launch allowed, but the policy does not turn launches on")
                return
            if not isinstance(rs.get("landlock"), dict):
                problems.append(f"seq {seq}: a launch allowed, but run_start records no Landlock")
                return
            if ent is None or rec.get("exec_dev") != ent.get("dev") or rec.get("exec_ino") != ent.get("ino") \
                    or rec.get("exec_sha256") != ent.get("sha256"):
                problems.append(f"seq {seq}: a launch allowed onto {k!r}, not a file of the launch set "
                                f"as run_start records it")
                return
            if not isinstance(rec.get("resolved"), str) or not rec["resolved"].startswith("/"):
                problems.append(f"seq {seq}: a launch allowed without the absolute name it was decided on")
                return
            self.exec_ok += 1
        is_open = rec.get("action") == "file.open" and rec.get("rule") in AUTHORIZED_OPEN_RULES
        if is_open and rec.get("rule") == "open_not_found":                  # review finding 3
            try:
                fl = int(str(rec.get("open_flags")), 16)
            except ValueError:
                fl = os.O_CREAT
            # v1.29: under require warden 1.29 a create whose directory is missing too
            if not launches_policy or (fl & os.O_CREAT and not openas_policy) or rec.get("errno") != 2 \
                    or rec.get("kernel_verdict") == "ALLOW":
                problems.append(f"seq {rec.get('seq')}: an open recorded as not found, which the Warden "
                                f"writes only with launches on, for an open that does not create, "
                                f"answered ENOENT")
                return
        is_meta = (rec.get("action") in META_ACTIONS and rec.get("rule") in META_RULES) or \
                  (rec.get("action") == "file.mkdir" and rec.get("rule") == "mkdir_exists")   # v1.29
        # v1.29: a change by name, decided as a path with its flags (check_changes)
        is_change = rec.get("action") in CHANGE_FLAGS and rec.get("rule") in CHANGE_RULES
        is_meta = is_meta or is_change
        is_conn = rec.get("action") == "net.connect" and rec.get("rule") in CONNECT_RULES
        # v1.26 (step 6): a name:port the proxy read, allowed: certified as a connect is
        is_proxy = rec.get("action") == "net.proxy" and rec.get("rule") in PROXY_ALLOW_RULES
        # v1.26.1 (step 6): an inspected request, allowed: certified on its object
        is_req = rec.get("action") == "net.request" and rec.get("rule") == "request_allowed"
        is_mcp = rec.get("action") == "net.mcp" and rec.get("rule") == "mcp_allowed"       # v1.31
        is_req = is_req or is_mcp
        if not (is_open or is_meta or is_conn or is_proxy or is_req or is_exec):
            problems.append(f"seq {rec.get('seq')}: an authorization that is not a certified "
                            f"file open, lookup or connect ({rec.get('action')}, rule {rec.get('rule')})")
            return
        if is_meta:
            self.lookups += 1
        elif is_exec:
            pass                               # v1.27: counted above
        elif is_proxy:
            self.proxied_ok += 1
        elif is_conn:
            self.connects += 1
            # v1.26: with the proxy on, the synthetic range is the Warden's: no
            # connect to it is dialed (step 4 hands such a connect to the proxy)
            dd = _canonical_dest(rec.get("dialed") or rec.get("resolved"))
            if proxy_ports is not None and dd is not None and \
                    dd[0] in SYN_NET:
                problems.append(f"seq {rec.get('seq')}: a connect to the synthetic address "
                                f"{dd[0]} was dialed")
            # v1.26 (step 8): with the proxy on, a connect on a proxied port is
            # dialed directly only by a numeric rule, decided on the address
            # itself (the certificate re-check below confirms the rule holds)
            dl8 = rec.get("dialed") or rec.get("target")
            td = _canonical_dest(dl8)
            cr8 = rec.get("cert_rule")
            if proxy_ports is not None and td is not None and int(td[1]) in proxy_ports and (
                    rec.get("resolved") != dl8 or type(cr8) is not int or
                    not 0 <= cr8 < len(prules) or prules[cr8]["name"]):
                problems.append(f"seq {rec.get('seq')}: a connect to {rec.get('target')} on a proxied "
                                f"port was dialed directly, not by a numeric rule")
        else:
            self.authorized += 1
        # v1.48 step 3 (D7): a call whose arguments the record holds only the
        # digest of has no object to check the certificate on (the Warden
        # checked it on the whole object); check_mcp_arguments checks that a
        # rule for it asks for the digest
        if is_mcp and rec.get("args_hashed") is True:
            return
        # v1.57 step 4 (D2): a ChatGPT call's connection is allowed by the
        # `mcp gateway` line its request's route names, not by a rule: no
        # certificate (ChatgptCheck checks it against its forwarded request)
        if is_proxy and self.gpt and rec.get("policy_line") == -1 and "cert_rule" not in rec and \
                type(rec.get(self.gpt + "_request")) is int:
            return
        cr, cw = rec.get("cert_rule"), rec.get("cert_witness")
        if not isinstance(cr, int) or not isinstance(cw, str) or rec.get("check") != "ok":
            problems.append(f"seq {rec.get('seq')}: authorized open of {rec.get('resolved')!r} "
                            f"without an accepted certificate")
            return
        # v1.42 step 5: a grant under the `on unknown` line has no policy rule (cert_rule -1, policy_line -1)
        unk_grant = cr == -1 and rec.get("cert_grant") is not None and rec.get("policy_line") == -1
        if prules and not unk_grant and (type(cr) is not int or not 0 <= cr < len(prules) or
                                         rec.get("policy_line") != prules[cr]["line"]):
            # v1.31 review: the line a decision cites is its certificate's rule's
            self.cited.append(f"seq {rec.get('seq')}: a decision citing policy line {rec.get('policy_line')!r}, "
                            f"but its certificate's rule is "
                            f"{'line ' + str(prules[cr]['line']) if type(cr) is int and 0 <= cr < len(prules) else repr(cr)}")
        s = rec.get("resolved", "")
        fl = rec.get("open_flags")
        if not isinstance(s, str):
            problems.append(f"seq {rec.get('seq')}: a malformed decided destination or path")
            return
        if is_proxy or is_req or is_exec:      # v1.26.1, v1.27: no flags either
            is_conn_like = True
        else:
            is_conn_like = is_conn
        if is_conn and names_policy and not str(rec.get("target", "")).startswith("unix:") \
                and "candidates" not in rec and "candidates_sha256" not in rec:
            # v1.24 review: every connect in a run with name rules is decided
            # over its candidates and says so; one without them is not trusted.
            problems.append(f"seq {rec.get('seq')}: a connect in a run with host name rules, "
                            f"recorded without its candidates")
            return
        if is_conn_like:
            fl = "0x0"                   # host rules carry no flag clause
            if not s:
                problems.append(f"seq {rec.get('seq')}: authorized connect without the "
                                f"destination it was decided on")
                return
        elif not isinstance(fl, str) or not fl.startswith("0x"):
            problems.append(f"seq {rec.get('seq')}: authorized open without its open flags")
            return
        try:
            hx = s.encode("utf-8", errors="surrogateescape").hex() or "="
        except UnicodeEncodeError:
            problems.append(f"seq {rec.get('seq')}: path cannot be encoded")
            return
        if " " in cw or not cw:
            problems.append(f"seq {rec.get('seq')}: malformed certificate witness")
            return
        # v1.31: the certificate is checked as the subject the record's chain
        # makes it (from the policy, not the record), and the record must say so
        if self.confined is None:
            try:
                self.confined, self.for_lines = policy_confined(a.checker, a.policy)
            except ValueError as e:
                problems.append(f"checker failed: {e}")
                self.confined, self.for_lines = {}, {}
        ks = expected_subject(rec.get("obo"), self.confined)
        if rec.get("cert_subject", 0) != ks:
            problems.append(f"seq {rec.get('seq')}: certificate recorded for subject {rec.get('cert_subject', 0)!r}, "
                            f"but the decision was for subject {ks} (its chain {rec.get('obo')!r})")
            return
        gpart = self.grants.row(rec) if self.grants is not None else ""       # v1.42
        if gpart is None:
            problems.append(f"seq {rec.get('seq')}: an ALLOW under a grant without its grant or its certificate's "
                            f"second half")
            return
        # v1.46 step 3: checked with the labels the replay gives (LabelsCheck), not the record's
        lab = f" labels={label_names(self.lt, rec.get('_held', 0)) or '-'}" if self.lt else ""
        self.certs.add(f"{'mcp' if is_mcp else 'request' if is_req else 'exec' if is_exec else 'host' if is_conn_like else 'path'} "
                       f"{fl} {hx} {cr} {cw}" + (f" @{ks}" if ks else "") + gpart + lab, (rec.get("seq"), rec.get("resolved")))
        if is_conn and ("candidates" in rec or "candidates_sha256" in rec):
            try:
                oc = check_names(rec, pos, self.res, problems, exact_grace=exact_grace)
            except (TypeError, ValueError, AttributeError, KeyError) as e:
                problems.append(f"seq {rec.get('seq')}: malformed connect or resolution records ({e})")
                return
            self.nothers += 1
            for c in oc:                         # asked of the policy below: no earlier rule holds on it
                self.others.add(c.encode().hex() or "=", (rec.get("seq"), cr, ks, c, rec.get("_held", 0)))


# ---------------------------------------------------------------- v1.55: hook streams

HOOK_INFO_TYPES = ("platform", "application", "client", "third_party")
HOOK_CALL_DENY_RULES = ("policy_match", "default_deny_unknown", "hook_frame", "hook_tenant", "hook_unmapped",
                        "certificate_refused", "mcp_arguments", "revoked")
HOOK_FRAME_RULES = ("hook_file", "hook_type", "hook_size", "hook_frame_size", "hook_unreadable", "hook_deadline",
                    "hook_tenant")
HOOK_RUN_FIELDS = ("exec_ruleset", "landlock", "baseline", "agent", "agent_env", "noexec", "open_as", "hold",
                   "proxy", "credentials")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def hook_address(rec):
    """v1.55 (D2, D3): a hook call's address, from its tool_info as the
    record gives it, written as a rule names it (canonical, with its port);
    (None, why) when the call maps to none. Read here from the record, not
    taken from its object."""
    t = rec.get("hook_tool_info_type")
    if t in ("platform", "application", "client"):
        return f"https://{t}.hooks.invalid:443/", ""
    if t != "third_party":
        return None, "its tool_info type is missing or not one VAREK knows"
    o = rec.get("hook_origin")
    if not isinstance(o, str):
        return None, "a third_party tool with no origin VAREK can read"
    m = re.fullmatch(r"(https?)://([^:/?#]+)(?::([0-9]+))?", o, re.I if False else 0)
    if not m:
        return None, "its origin is not http(s)://host[:port] alone"
    scheme, host, port = m.group(1), m.group(2), m.group(3)
    if rec.get("hook_verified_origin") is True:
        host = host.lower()
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*", host) or \
                (port is not None and not 0 < int(port) < 65536):
            return None, "its verified origin is not one a rule can name"
        return f"{scheme}://{host}:{int(port) if port else (443 if scheme == 'https' else 80)}/", ""
    host = host.lower()
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return None, "its unverified origin's host is not a host name"
    return f"https://{host}.unverified.hooks.invalid:443/", ""


class HooksCheck:
    """v1.55 (docs/security/v1.55-claude-enterprise.md, D9): a hook stream,
    the Warden's `--decide-hooks` run. Each call's record is in a frame, on
    the address its tool_info gives (D2, D3), with its tool's name; each
    frame's hook_frame record lists exactly its calls' records, in order,
    and its answer is allow exactly when every call in it was allowed (D6)
    (in a dry run, always allow, and the refusals let through are marked);
    a deny names the first refused call and its record (reference_id); no
    webhook-id has two frames (D7); another organization's frame is refused
    before any rule (D4); run_start and run_end are a hook run's. The
    certificates are re-checked by MainLoop, the grants by GrantsCheck, the
    refused calls and the arguments as a proxy's are."""

    def __init__(self, rs, run, policy_tenant, problems, head, tail, refused, args):
        self.rs, self.run, self.tenant = rs, run, policy_tenant
        self.problems, self.head, self.tail = problems, head, tail
        self.refused, self.args = refused, args
        self.dry = rs.get("dry_run") is True
        self.open = {}                   # frame -> [(seq, rec fields)], until its hook_frame record
        self.frames = 0                  # hook_frame records
        self.allowed = self.denied = self.calls = self.calls_ok = self.let_through = 0
        self.prompts = self.tests = self.prompts_refused = 0
        self.ids = set()                 # the webhook-ids of the frames
        self.last_frame = 0
        self.by_rule = {}
        self.check_start()

    def check_start(self):
        rs, head = self.rs, self.head
        if rs.get("platform") != "claude-enterprise":
            head.append(f"run_start's platform {rs.get('platform')!r} is not claude-enterprise")
        t = rs.get("tenant")
        if not (isinstance(t, str) and UUID_RE.fullmatch(t)):
            head.append(f"run_start's tenant {t!r} is not a UUID")
        elif self.tenant is None:
            head.append("the policy has no `hook claude tenant=` line, but the stream is a hook run's")
        elif t != self.tenant:
            head.append(f"run_start's tenant {t} is not the policy's ({self.tenant})")
        if not (isinstance(rs.get("hooks_helper_sha256"), str) and HEX64.fullmatch(rs["hooks_helper_sha256"])):
            head.append("run_start has no hash of the frame parser (hooks_helper_sha256)")
        if type(rs.get("hooks_argument_pointers")) is not int or rs["hooks_argument_pointers"] < 0:
            head.append("run_start does not count the argument pointers the parser was given")
        if "dry_run" in rs and rs["dry_run"] is not True:
            head.append(f"run_start's dry_run {rs['dry_run']!r} is not true (a run that enforces leaves it out)")
        extra = [f for f in HOOK_RUN_FIELDS if f in rs]
        if extra:
            head.append(f"run_start of a hook run carries an agent's fields: {', '.join(extra)}")

    def rec(self, rec, pos):
        seq, problems = rec.get("seq"), self.problems
        self.calls += 1
        if rec.get("action") != "net.mcp" or rec.get("hook") != "claude":
            problems.append(f"seq {seq}: a {rec.get('action')} record in a hook run, which decides only "
                            f"Claude Enterprise's tool calls")
            return
        fr, call = rec.get("hook_frame"), rec.get("hook_call")
        if type(fr) is not int or fr <= self.last_frame or type(call) is not int or call < 1:
            problems.append(f"seq {seq}: a hook call with no place in a frame not yet recorded "
                            f"(hook_frame {fr!r}, hook_call {call!r})")
            return
        if rec.get("agent_pid") != 0:
            problems.append(f"seq {seq}: a hook call recorded with agent pid {rec.get('agent_pid')!r} (no agent runs)")
        lst = self.open.setdefault(fr, [])
        if call != len(lst) + 1:
            problems.append(f"seq {seq}: call {call} of frame {fr} where call {len(lst) + 1} was expected")
        dfin, raw, rule = rec.get("decision_final"), rec.get("decision_raw"), rec.get("rule")
        enforced = rec.get("enforced", True)
        self.by_rule[rule] = self.by_rule.get(rule, 0) + 1
        lst.append({"seq": seq, "call": call, "ok": dfin == "ALLOW", "rule": rule, "name": rec.get("hook_tool_name"),
                    "why": rec.get("hook_why"), "rid": rec.get("hook_request_id"), "enforced": enforced})
        # the decision as a hook writes it
        if dfin == "ALLOW":
            if rule != "mcp_allowed" or raw != "ALLOW":
                problems.append(f"seq {seq}: a hook call allowed by {rule!r} (raw {raw!r}): only an mcp rule allows one")
            if "enforced" in rec:
                problems.append(f"seq {seq}: an allowed hook call marked enforced {rec['enforced']!r}")
            self.calls_ok += 1
        elif dfin == "DENY":
            if rule not in HOOK_CALL_DENY_RULES:
                problems.append(f"seq {seq}: a hook call refused by {rule!r}, which the Warden does not write")
            if not isinstance(rec.get("hook_why"), str) or not rec["hook_why"]:
                problems.append(f"seq {seq}: a refused hook call without why (hook_why)")
            if rule == "hook_frame" and raw != "ALLOW":
                problems.append(f"seq {seq}: a hook call refused for its frame, though it was not allowed itself")
            if any(k in rec for k in ("cert_grant", "cert_grant_use", "cert_witness")):
                problems.append(f"seq {seq}: a refused hook call carrying a certificate or a grant's use "
                                f"(a denied frame spends no grant, D6)")
            if self.dry:
                if enforced is not False:
                    problems.append(f"seq {seq}: a hook call refused in a dry run, not marked as let through")
                else:
                    self.let_through += 1
            elif enforced is not True:
                problems.append(f"seq {seq}: a hook call refused in a run that enforces, marked enforced {enforced!r}")
        else:
            problems.append(f"seq {seq}: a hook call decided {dfin!r}, which the Warden does not write")
        # its address (D2, D3), from its tool_info, and its name
        tg, rs_ = rec.get("target"), rec.get("resolved")
        name = rec.get("hook_tool_name")
        if not isinstance(tg, str) or not isinstance(rs_, str) or not isinstance(name, str):
            problems.append(f"seq {seq}: a hook call without its object, or its tool's name")
            return
        if rule in ("hook_unmapped", "hook_tenant"):
            # no object decided: the call maps to no address, or its tool's
            # name is one a rule can't name (written as it came), or the
            # frame is another organization's (D4)
            addr = hook_address(rec)[0]
            if rs_ or tg not in (f"-#tools/call#{name}",) + ((f"{addr}#tools/call#{name}",) if addr else ()):
                problems.append(f"seq {seq}: a hook call refused as {rule} with an object decided")
            nameable = bool(name) and all(0x20 <= ord(c) <= 0x7e for c in name) and "#" not in name
            if rule == "hook_unmapped" and addr is not None and nameable and \
                    "a rule can name" not in str(rec.get("hook_why")):
                problems.append(f"seq {seq}: a hook call refused as unmapped, but its tool_info maps it to {addr}")
            return
        want, why = hook_address(rec)
        if want is None:
            problems.append(f"seq {seq}: a hook call decided on {tg!r}, but its tool_info maps it to no address ({why})")
            return
        if tg != f"{want}#tools/call#{name}":
            problems.append(f"seq {seq}: a hook call decided on {tg!r}, not on {want}#tools/call#{name} "
                            f"(its tool_info's address, D2, D3)")
            return
        if rs_ != tg and not rs_.startswith(tg + "#"):
            problems.append(f"seq {seq}: a hook call whose object {rs_!r} is not one of {tg!r}")
            return
        # a tool's arguments (v1.48) and a refused call's rule, asked of the checker as a proxy's are
        b = mcp_base(rs_)
        self.args.add(rs_[:b].encode().hex() or "=",
                      {"seq": seq, "obo": rec.get("obo"), "part": rs_[b + 1:] if b < len(rs_) else None,
                       "hashed": rec.get("args_hashed"), "sha": rec.get("args_sha256"), "rule": rule,
                       "obj": rs_, "ts": rec.get("timestamp_ns"), "line": rec.get("policy_line")})
        if dfin == "DENY" and rule in ("policy_match", "default_deny_unknown") and rec.get("args_hashed") is not True:
            self.refused.add(rs_.encode().hex(), {"seq": seq, "rule": rule, "policy_line": rec.get("policy_line"),
                                                 "obo": rec.get("obo"), "action": "net.mcp", "_held": 0})

    def ev(self, e):
        event = e.get("event")
        if event == "hook_prompts":
            vals = [e.get(k) for k in ("prompts", "config_tests", "refused")]
            if any(type(v) is not int or v < 0 for v in vals):
                self.problems.append(f"a hook_prompts record with counts that are not whole numbers: {vals!r}")
            else:
                self.prompts += vals[0]
                self.tests += vals[1]
                self.prompts_refused += vals[2]
            return
        if event != "hook_frame":
            return
        problems = self.problems
        fr = e.get("frame")
        self.frames += 1
        if type(fr) is not int or fr != self.last_frame + 1:
            problems.append(f"frame {fr!r} where frame {self.last_frame + 1} was expected (a frame is missing or repeated)")
            if type(fr) is not int:
                return
        self.last_frame = fr
        calls = self.open.pop(fr, [])
        for k in [k for k in self.open if k < fr]:          # calls left behind by a frame never recorded
            problems.append(f"frame {k}: {len(self.open.pop(k))} call record(s) with no hook_frame record")
        seqs = [c["seq"] for c in calls]
        if e.get("decisions") != seqs or e.get("calls") != len(seqs):
            problems.append(f"frame {fr}: lists the decisions {e.get('decisions')!r} ({e.get('calls')!r} calls), "
                            f"but the stream holds {seqs!r} for it")
        typ, rule, ans = e.get("type"), e.get("rule"), e.get("answer")
        rid = e.get("request_id")
        if isinstance(rid, str):
            if rid in self.ids:
                problems.append(f"frame {fr}: webhook-id {rid!r} decided a second time (D7: a retry is answered "
                                f"from the first, and recorded once)")
            self.ids.add(rid)
            if any(c["rid"] != rid for c in calls):
                problems.append(f"frame {fr}: a call record of another request than the frame's ({rid!r})")
        elif typ != "unreadable":
            problems.append(f"frame {fr}: a {typ!r} frame with no request id")
        t = e.get("tenant")
        if rule != "hook_tenant" and typ not in ("unreadable",) and rule not in ("hook_size", "hook_frame_size") and \
                t != self.tenant:
            problems.append(f"frame {fr}: decided under the policy, but its tenant {t!r} is not the policy's")
        if rule == "hook_tenant" and t == self.tenant:
            problems.append(f"frame {fr}: refused as another organization's, but its tenant is the policy's")
        if rule == "hook_tenant" and any(c["rule"] != "hook_tenant" for c in calls):
            problems.append(f"frame {fr}: another organization's, but a call in it was decided by a rule (D4)")
        if ans not in ("allow", "deny"):
            problems.append(f"frame {fr}: answered {ans!r}")
            return
        # what the calls call for (D6): the first call refused on its own
        # decides; each call allowed in a refused frame is refused with it
        # (hook_frame, naming that call), except in a dry run
        first = next((c for c in calls if not c["ok"] and c["rule"] != "hook_frame"), None)
        for c in calls:
            if c["rule"] == "hook_frame" and (first is None or
                                              c["why"] != f"allowed, but call {first['call']} of the request was refused"):
                problems.append(f"frame {fr}: seq {c['seq']} refused for the frame, but "
                                + ("no call in it was refused on its own" if first is None else
                                   f"not for its first refused call (call {first['call']})"))
        if typ == "tool_call" and rule not in HOOK_FRAME_RULES:
            would = "allow" if first is None else "deny"
            want_rule = "hook_allowed" if first is None else first["rule"]
            if first is not None and not self.dry and any(c["ok"] for c in calls):
                problems.append(f"frame {fr}: refused, but call(s) in it recorded as allowed (D6: each is refused "
                                f"with it, and any grant use given back)")
            if rule != want_rule:
                problems.append(f"frame {fr}: recorded as decided by {rule!r}, but its calls say {want_rule!r}")
        elif typ in ("tool_call", "prompt", "file", "unreadable") or rule in HOOK_FRAME_RULES:
            would = "deny"
            if rule not in HOOK_FRAME_RULES or calls and rule != "hook_tenant":
                problems.append(f"frame {fr}: a {typ!r} frame recorded as {rule!r}, which the Warden does not write")
            if (rule == "hook_file") != (typ == "file") or (rule == "hook_unreadable" and typ != "unreadable") or \
                    (typ == "unreadable" and rule not in ("hook_unreadable", "hook_size", "hook_frame_size")):
                problems.append(f"frame {fr}: a {typ!r} frame refused as {rule!r}")
        else:
            would = "deny"
            if rule != "hook_type":
                problems.append(f"frame {fr}: a frame of type {typ!r} recorded as {rule!r} (an unknown type is refused)")
        if self.dry:
            if ans != "allow" or e.get("enforced") is not False:
                problems.append(f"frame {fr}: in a dry run, answered {ans!r} (enforced {e.get('enforced')!r}): every "
                                f"frame is let through, and says so")
            if "deny_reason" in e or "reference_id" in e:
                problems.append(f"frame {fr}: in a dry run, with a deny's reason or reference")
        else:
            if ans != would:
                problems.append(f"frame {fr}: answered {ans}, but its calls call for {would} (D6)")
            if e.get("enforced") != "by_platform":
                problems.append(f"frame {fr}: enforced {e.get('enforced')!r}; only Claude Enterprise enforces a "
                                f"frame's answer (by_platform)")
            if ans == "allow" and ("deny_reason" in e or "reference_id" in e):
                problems.append(f"frame {fr}: allowed, with a deny's reason or reference")
            if ans == "deny":
                ref, reason = e.get("reference_id"), e.get("deny_reason")
                if not (isinstance(ref, str) and re.fullmatch(r"[A-Za-z0-9._:/-]{1,50}", ref)) or \
                        not (isinstance(reason, str) and 0 < len(reason) <= 500):
                    problems.append(f"frame {fr}: a deny whose reason or reference Claude Enterprise would not take")
                elif first is not None:
                    if ref != f"varek:{self.run}:{first['seq']}":
                        problems.append(f"frame {fr}: its reference {ref!r} is not its first refused call's record "
                                        f"(varek:{self.run}:{first['seq']})")
                    if not reason.startswith(f"VAREK refused {first['name']}"):
                        problems.append(f"frame {fr}: its reason does not name its first refused call "
                                        f"({first['name']!r})")
                elif ref != f"varek:{self.run}:f{fr}":
                    problems.append(f"frame {fr}: its reference {ref!r} is not the frame's (varek:{self.run}:f{fr})")
        if ans == "allow":
            self.allowed += 1
        else:
            self.denied += 1

    def finish(self, meta, complete):
        for k, lst in sorted(self.open.items()):
            (self.tail if complete else self.problems).append(
                f"frame {k}: {len(lst)} call record(s) with no hook_frame record" +
                ("" if complete else " (the stream is incomplete)"))
        end = meta.get("run_end")
        if not isinstance(end, dict):
            return
        if end.get("mode") != "hooks":
            self.tail.append(f"run_end's mode {end.get('mode')!r} is not the hook run's")
        if end.get("frames") != self.frames:
            self.tail.append(f"run_end counts {end.get('frames')!r} frames, the stream holds {self.frames}")
        if type(end.get("helper_restarts")) is not int or end["helper_restarts"] < 0:
            self.tail.append("run_end does not count the frame parser's restarts")
        if self.dry:
            if end.get("dry_run") is not True or end.get("not_enforced") != self.let_through:
                self.tail.append(f"run_end of a dry run counts {end.get('not_enforced')!r} calls let through, the "
                                 f"stream holds {self.let_through}")
        elif "dry_run" in end or "not_enforced" in end:
            self.tail.append("run_end of a run that enforces says it was a dry run")


def hook_line_of(checker, policy):
    """the policy's hook line as the checker reads it (`hook claude TENANT
    LINE`, `hook copilot TENANT APP AUDIENCE ENVS AGENTS LINE`, `hook chatgpt
    ISSUER BASE CLIENTS HEADER LINE`, `hook gemini ISSUER BASE AUDIENCE
    CLIENTS HEADER LINE` or `hook agent-gateway GATEWAY LINE`, "-" for one not given), as its words, or None when
    it has none"""
    r = subprocess.run([checker, policy, "hook"], capture_output=True, text=True)
    if r.returncode != 0:
        raise ValueError(r.stderr.strip() or "the checker could not read the policy's hook line")
    f = r.stdout.split()
    return f if len(f) >= 3 and f[0] == "hook" else None


def hook_tenant_of(checker, policy):
    """the policy's `hook claude tenant=` UUID as the checker reads it, or None"""
    f = hook_line_of(checker, policy)
    return f[2] if f and f[1] == "claude" else None


# ---------------------------------------------------------------- v1.56: Copilot Studio's streams

COPILOT_CALL_DENY_RULES = ("policy_match", "default_deny_unknown", "hook_tenant", "hook_scope", "hook_unmapped",
                           "hook_unreadable", "certificate_refused", "mcp_arguments", "revoked")
COPILOT_FRAME_RULES = ("hook_size", "hook_deadline")      # a tool call refused with no call decided
# the fields a request's records carry about it (each call's and its hook_frame alike)
COPILOT_REQ_FIELDS = ("copilot_correlation_id", "copilot_api_version", "copilot_token_sha256", "copilot_token_version",
                      "copilot_token_app", "copilot_token_sub")
COPILOT_BODY_FIELDS = ("copilot_tool_id", "copilot_tool_type", "copilot_tool_name", "copilot_agent_id",
                       "copilot_agent_tenant", "copilot_environment", "copilot_agent_version", "copilot_published",
                       "copilot_user_id", "copilot_user_tenant", "copilot_trigger_id", "copilot_trigger_schema",
                       "copilot_conversation_id", "copilot_plan_id", "copilot_plan_step_id",
                       "copilot_parent_component_id", "copilot_planner_context_bytes",
                       "copilot_planner_context_sha256")
# D5: what a record may never hold of the planner's context
COPILOT_PLANNER_WORDS = ("userMessage", "thought", "chatHistory", "previousToolOutputs", "plannerContext",
                         "copilot_user_message", "copilot_thought", "copilot_chat_history")


def copilot_address(tool_type):
    """v1.56 (D3): a Copilot Studio tool type's address, as a rule names it
    (canonical, with its port), read here apart from the Warden's
    vdp_copilot_tool_url: the type lowercased, a trailing "tooldefinition"
    dropped, under .copilot.invalid; None when it maps to none"""
    if not isinstance(tool_type, str) or not 1 <= len(tool_type) <= 128 or \
            not re.fullmatch(r"[A-Za-z0-9]+", tool_type):
        return None
    k = tool_type.lower()
    if len(k) > 14 and k.endswith("tooldefinition"):
        k = k[:-14]
    return f"https://{k}.copilot.invalid:443/" if len(k) <= 63 else None


class CopilotCheck:
    """v1.56 (docs/security/v1.56-copilot-studio.md, D9): a Copilot Studio
    stream, the Warden's `--decide-hooks` run under a `hook copilot` line.
    Each request is one hook_frame record, numbered in order. A tool call's
    request decided under the policy has exactly one call record before it,
    on the address its toolDefinition.type gives (D3, read again here), by
    its id, with its token's application the policy's (D2) and its agent in
    the policy's tenant, environments and agents unless refused for them
    before any rule (D4). The frame's answer is allow exactly when its call
    was allowed (D6; in a dry run, always allow, and the refusals let
    through are marked); a block names the call by its tool's name and
    references its record. A request whose token failed is answered
    unauthorized, with no call and nothing of its body (D2); /validate is
    answered ok only with a good token (D1). No record holds the planner's
    context, only its size and digest (D5). Two decisions of one correlation
    ID and plan step are reported (D7). run_start and run_end are a Copilot
    hook run's."""

    def __init__(self, rs, run, line, problems, head, tail, refused, args):
        self.rs, self.run = rs, run
        self.problems, self.head, self.tail = problems, head, tail
        self.refused, self.args = refused, args
        f = line if line and line[1] == "copilot" and len(line) >= 7 else None
        self.tenant, self.app, self.aud = (f[2], f[3], f[4]) if f else (None, None, None)
        self.envs = f[5].split(",") if f and f[5] != "-" else []
        self.agents = f[6].split(",") if f and f[6] != "-" else []
        self.line = f
        self.dry = rs.get("dry_run") is True
        self.pending = []                # the call record(s) not yet in a frame: [(seq, rec)]
        self.frames = self.last_frame = 0
        self.allowed = self.denied = self.calls = self.calls_ok = self.let_through = 0
        self.validates = self.unauthorized = 0
        self.by_rule = {}
        self.steps = {}                  # (correlation ID, plan ID, plan step) -> frames decided
        self.check_start()

    def check_start(self):
        rs, head = self.rs, self.head
        if rs.get("platform") != "copilot-studio":
            head.append(f"run_start's platform {rs.get('platform')!r} is not copilot-studio")
        if self.line is None:
            head.append("the policy has no `hook copilot` line, but the stream is a Copilot Studio hook run's")
            return
        for k, want in (("tenant", self.tenant), ("app", self.app), ("audience", self.aud)):
            if rs.get(k) != want:
                head.append(f"run_start's {k} {rs.get(k)!r} is not the policy's ({want})")
        for k, want in (("environments", self.envs), ("agents", self.agents)):
            got = rs.get(k)
            if (got.split(",") if isinstance(got, str) else [] if got is None else None) != want:
                head.append(f"run_start's {k} {got!r} is not the policy's ({','.join(want) or 'none'})")
        iss, keys = rs.get("entra_issuers"), rs.get("entra_keys")
        t = self.tenant
        if not (isinstance(iss, list) and len(iss) == 2 and all(isinstance(x, str) and x.startswith("https://")
                                                                 for x in iss) and
                iss[0].endswith(f"/{t}/v2.0") and iss[1].endswith(f"/{t}/")):
            head.append(f"run_start's Entra issuers {iss!r} are not the tenant's (AUTHORITY/{t}/v2.0 and STS/{t}/)")
        elif not (isinstance(keys, str) and keys == iss[0][:-len("/v2.0")] + "/discovery/v2.0/keys"):
            head.append(f"run_start's Entra keys {keys!r} are not the v2.0 issuer's tenant's keys")
        for k, what in (("hooks_helper_sha256", "the body parser"), ("secrets_binary_sha256", "warden-secrets")):
            if not (isinstance(rs.get(k), str) and HEX64.fullmatch(rs[k])):
                head.append(f"run_start has no hash of {what} ({k})")
        if type(rs.get("hooks_argument_pointers")) is not int or rs["hooks_argument_pointers"] < 0:
            head.append("run_start does not count the argument pointers the parser was given")
        if "dry_run" in rs and rs["dry_run"] is not True:
            head.append(f"run_start's dry_run {rs['dry_run']!r} is not true (a run that enforces leaves it out)")
        extra = [f for f in HOOK_RUN_FIELDS if f in rs]
        if extra:
            head.append(f"run_start of a hook run carries an agent's fields: {', '.join(extra)}")

    def planner(self, where, r):
        """D5: the planner's context, never in a record"""
        bad = [k for k in r if k in COPILOT_PLANNER_WORDS]
        if bad:
            self.problems.append(f"{where}: holds the planner's context ({', '.join(bad)}), which is never kept (D5)")
        if ("copilot_planner_context_bytes" in r) != ("copilot_planner_context_sha256" in r) or \
                ("copilot_planner_context_sha256" in r and
                 not (isinstance(r["copilot_planner_context_sha256"], str) and
                      HEX64.fullmatch(r["copilot_planner_context_sha256"]) and
                      type(r.get("copilot_planner_context_bytes")) is int and r["copilot_planner_context_bytes"] >= 0)):
            self.problems.append(f"{where}: the planner's context without its size and SHA-256 together (D5)")

    def token(self, where, r):
        """D2: a request decided past its token: the token's hash, version
        and application, the policy's"""
        sha, ver, app = r.get("copilot_token_sha256"), r.get("copilot_token_version"), r.get("copilot_token_app")
        if not (isinstance(sha, str) and HEX64.fullmatch(sha)) or ver not in ("1.0", "2.0"):
            self.problems.append(f"{where}: decided without its token's SHA-256 and version (D2)")
        elif not isinstance(app, str) or app.lower() != str(self.app).lower():
            self.problems.append(f"{where}: decided under a token of the application {app!r}, not the policy's "
                                 f"({self.app}) (D2)")

    def rec(self, rec, pos):
        seq, problems = rec.get("seq"), self.problems
        self.calls += 1
        if rec.get("action") != "net.mcp" or rec.get("hook") != "copilot":
            problems.append(f"seq {seq}: a {rec.get('action')} record in a Copilot Studio hook run, which decides "
                            f"only Copilot Studio's tool calls")
            return
        fr = rec.get("hook_frame")
        if type(fr) is not int or fr <= self.last_frame or "hook_call" in rec or "hook_request_id" in rec:
            problems.append(f"seq {seq}: a Copilot call with no place in a request not yet recorded "
                            f"(hook_frame {fr!r})")
            return
        if self.pending:
            problems.append(f"seq {seq}: a second call record before request {fr}'s hook_frame record (one "
                            f"request, one call, D6)")
        self.pending.append((seq, rec))
        if rec.get("agent_pid") != 0:
            problems.append(f"seq {seq}: a hook call recorded with agent pid {rec.get('agent_pid')!r} (no agent runs)")
        self.planner(f"seq {seq}", rec)
        self.token(f"seq {seq}", rec)
        dfin, raw, rule = rec.get("decision_final"), rec.get("decision_raw"), rec.get("rule")
        enforced = rec.get("enforced", True)
        self.by_rule[rule] = self.by_rule.get(rule, 0) + 1
        if dfin == "ALLOW":
            if rule != "mcp_allowed" or raw != "ALLOW":
                problems.append(f"seq {seq}: a Copilot call allowed by {rule!r} (raw {raw!r}): only an mcp rule "
                                f"allows one")
            if "enforced" in rec:
                problems.append(f"seq {seq}: an allowed hook call marked enforced {rec['enforced']!r}")
            self.calls_ok += 1
        elif dfin == "DENY":
            if rule not in COPILOT_CALL_DENY_RULES:
                problems.append(f"seq {seq}: a Copilot call refused by {rule!r}, which the Warden does not write")
            if not isinstance(rec.get("hook_why"), str) or not rec["hook_why"]:
                problems.append(f"seq {seq}: a refused hook call without why (hook_why)")
            if any(k in rec for k in ("cert_grant", "cert_grant_use", "cert_witness")):
                problems.append(f"seq {seq}: a refused hook call carrying a certificate or a grant's use")
            if self.dry:
                if enforced is not False:
                    problems.append(f"seq {seq}: a hook call refused in a dry run, not marked as let through")
                else:
                    self.let_through += 1
            elif enforced is not True:
                problems.append(f"seq {seq}: a hook call refused in a run that enforces, marked enforced {enforced!r}")
        else:
            problems.append(f"seq {seq}: a hook call decided {dfin!r}, which the Warden does not write")
        # D4: the agent's tenant, environment and agent, before any rule
        at, env, ag = rec.get("copilot_agent_tenant"), rec.get("copilot_environment"), rec.get("copilot_agent_id")
        in_tenant = isinstance(at, str) and at.lower() == str(self.tenant).lower()
        in_scope = (not self.envs or env in self.envs) and (not self.agents or ag in self.agents)
        if rule == "hook_tenant" and in_tenant:
            problems.append(f"seq {seq}: refused as another tenant's, but its agent's tenant is the policy's")
        elif rule == "hook_scope" and (not in_tenant or in_scope):
            problems.append(f"seq {seq}: refused as out of scope, but its agent and environment are in the "
                            f"policy's lists" if in_scope else f"seq {seq}: refused as out of scope, but its "
                            f"agent's tenant is not the policy's (hook_tenant comes first)")
        elif rule not in ("hook_tenant", "hook_scope", "hook_unreadable") and not in_tenant:
            problems.append(f"seq {seq}: decided under the policy, but its agent's tenant {at!r} is not the "
                            f"policy's (D4)")
        elif rule not in ("hook_tenant", "hook_scope", "hook_unreadable") and not in_scope:
            problems.append(f"seq {seq}: decided under the policy, but its agent {ag!r} or environment {env!r} is "
                            f"not in the policy's lists (D4)")
        # D3: its address, from its type, and its id
        tg, rs_ = rec.get("target"), rec.get("resolved")
        tid, ttype = rec.get("copilot_tool_id"), rec.get("copilot_tool_type")
        if not isinstance(tg, str) or not isinstance(rs_, str):
            problems.append(f"seq {seq}: a hook call without its object")
            return
        addr = copilot_address(ttype)
        if rule in ("hook_unmapped", "hook_tenant", "hook_scope", "hook_unreadable"):
            # no object decided
            if rs_ or tg != f"-#tools/call#{tid if isinstance(tid, str) else ''}":
                problems.append(f"seq {seq}: a Copilot call refused as {rule} with an object decided")
            if rule == "hook_unmapped" and addr is not None and isinstance(tid, str) and tid and \
                    all(0x20 < ord(c) < 0x7f for c in tid) and "#" not in tid and \
                    "a rule can name" not in str(rec.get("hook_why")):
                problems.append(f"seq {seq}: a Copilot call refused as unmapped, but its type {ttype!r} maps it "
                                f"to {addr}")
            if rule == "hook_unreadable" and isinstance(tid, str) and tid:
                problems.append(f"seq {seq}: a Copilot call refused as unreadable, though it has an id")
            return
        if addr is None:
            problems.append(f"seq {seq}: a Copilot call decided on {tg!r}, but its type {ttype!r} maps it to no "
                            f"address (D3)")
            return
        if not isinstance(tid, str) or tg != f"{addr}#tools/call#{tid}":
            problems.append(f"seq {seq}: a Copilot call decided on {tg!r}, not on {addr}#tools/call#{tid} "
                            f"(its type's address and its id, D3)")
            return
        if rs_ != tg and not rs_.startswith(tg + "#"):
            problems.append(f"seq {seq}: a hook call whose object {rs_!r} is not one of {tg!r}")
            return
        b = mcp_base(rs_)
        self.args.add(rs_[:b].encode().hex() or "=",
                      {"seq": seq, "obo": rec.get("obo"), "part": rs_[b + 1:] if b < len(rs_) else None,
                       "hashed": rec.get("args_hashed"), "sha": rec.get("args_sha256"), "rule": rule,
                       "obj": rs_, "ts": rec.get("timestamp_ns"), "line": rec.get("policy_line")})
        if dfin == "DENY" and rule in ("policy_match", "default_deny_unknown") and rec.get("args_hashed") is not True:
            self.refused.add(rs_.encode().hex(), {"seq": seq, "rule": rule, "policy_line": rec.get("policy_line"),
                                                 "obo": rec.get("obo"), "action": "net.mcp", "_held": 0})

    def ev(self, e):
        if e.get("event") != "hook_frame":
            return
        problems = self.problems
        fr = e.get("frame")
        self.frames += 1
        if type(fr) is not int or fr != self.last_frame + 1:
            problems.append(f"request {fr!r} where request {self.last_frame + 1} was expected (a request is missing "
                            f"or repeated)")
            if type(fr) is not int:
                return
        self.last_frame = fr
        calls, self.pending = self.pending, []
        where = f"request {fr}"
        if e.get("hook") != "copilot":
            problems.append(f"{where}: a hook_frame record of hook {e.get('hook')!r} in a Copilot Studio run")
        if any(r.get("hook_frame") != fr for _, r in calls):
            problems.append(f"{where}: a call record of another request before it")
        seqs = [s for s, _ in calls]
        if e.get("decisions") != seqs or e.get("calls") != len(seqs):
            problems.append(f"{where}: lists the decisions {e.get('decisions')!r} ({e.get('calls')!r} calls), but "
                            f"the stream holds {seqs!r} for it")
        self.planner(where, e)
        typ, rule, ans = e.get("type"), e.get("rule"), e.get("answer")
        ref, reason = e.get("reference_id"), e.get("deny_reason")
        fref = f"varek:{self.run}:f{fr}"
        want_enf = False if self.dry else "by_platform"
        if e.get("enforced") != want_enf:
            problems.append(f"{where}: enforced {e.get('enforced')!r}, not {want_enf!r}"
                            + (" (a dry run enforces nothing)" if self.dry else " (only Copilot Studio enforces an "
                                                                              "answer)"))
        # D2: a request whose token failed: 401, nothing of its body, nothing decided
        if rule == "hook_token":
            self.unauthorized += 1
            if ans != "unauthorized" or typ not in ("validate", "tool_call") or calls:
                problems.append(f"{where}: refused for its token, but answered {ans!r} ({typ!r}, {len(calls)} "
                                f"call(s) decided)")
            body = [k for k in COPILOT_BODY_FIELDS + COPILOT_REQ_FIELDS[2:] if k in e]
            if body:
                problems.append(f"{where}: refused for its token, but its record holds {', '.join(body)}: a request "
                                f"whose token fails is not read (D2)")
            if ref != fref or not (isinstance(reason, str) and reason.startswith("VAREK refused the request: ")):
                problems.append(f"{where}: refused for its token, without its reason and its reference ({fref})")
            return
        if ans == "unauthorized":
            problems.append(f"{where}: answered unauthorized by {rule!r} (only hook_token is)")
            return
        self.token(where, e)
        for k in COPILOT_REQ_FIELDS + COPILOT_BODY_FIELDS:
            for s, r in calls:
                if r.get(k) != e.get(k):
                    problems.append(f"{where}: its {k} {e.get(k)!r} is not its call's (seq {s}: {r.get(k)!r})")
        if typ == "validate":
            if rule != "hook_validate" or ans != "ok" or calls:
                problems.append(f"{where}: a /validate answered {ans!r} by {rule!r} (D1: ok, by hook_validate, with "
                                f"a good token)")
            else:
                self.validates += 1
            return
        if rule == "hook_validate" or ans == "ok":
            problems.append(f"{where}: a {typ!r} request answered {ans!r} by {rule!r}")
            return
        if ans not in ("allow", "block"):
            problems.append(f"{where}: answered {ans!r}")
            return
        if typ == "unreadable":
            would, name = "block", None
            if rule != "hook_unreadable" or calls:
                problems.append(f"{where}: an unreadable request refused as {rule!r}, or with a call decided")
        elif typ != "tool_call":
            problems.append(f"{where}: a request of type {typ!r}")
            return
        elif rule in COPILOT_FRAME_RULES:
            would, name = "block", None
            if calls:
                problems.append(f"{where}: refused as {rule}, which decides nothing, with a call decided")
        else:
            if len(calls) != 1:
                problems.append(f"{where}: a tool call answered by {rule!r} with {len(calls)} calls decided (one "
                                f"request, one call)")
                return
            c = calls[0][1]
            ok = c.get("decision_final") == "ALLOW"
            would = "allow" if ok else "block"
            want_rule = "hook_allowed" if ok else c.get("rule")
            if rule != want_rule:
                problems.append(f"{where}: recorded as decided by {rule!r}, but its call says {want_rule!r}")
            tn, ti = c.get("copilot_tool_name"), c.get("copilot_tool_id")
            name = tn if isinstance(tn, str) and tn else ti if isinstance(ti, str) else "a tool call"
            k = (e.get("copilot_correlation_id"), e.get("copilot_plan_id"), e.get("copilot_plan_step_id"))
            if k[0] or k[2]:
                self.steps.setdefault(k, []).append(fr)
        if self.dry:
            if ans != "allow":
                problems.append(f"{where}: in a dry run, answered {ans!r}: every request with a good token is let "
                                f"through")
        elif ans != would:
            problems.append(f"{where}: answered {ans}, but its call calls for {would} (D6)")
        if would == "allow":
            if "deny_reason" in e or "reference_id" in e:
                problems.append(f"{where}: allowed, with a block's reason or reference")
        else:
            want_ref = f"varek:{self.run}:{calls[0][0]}" if calls else fref
            if ref != want_ref:
                problems.append(f"{where}: its reference {ref!r} is not {'its call' if calls else 'the request'}'s "
                                f"record ({want_ref})")
            if not (isinstance(reason, str) and 0 < len(reason) <= 700):
                problems.append(f"{where}: a block without its reason")
            elif name is not None and not reason.startswith(f"VAREK refused {name[:200]}: "):
                problems.append(f"{where}: its reason does not name its tool ({name!r})")
        if ans == "allow":
            self.allowed += 1
        else:
            self.denied += 1

    def finish(self, meta, complete):
        if self.pending:
            (self.tail if complete else self.problems).append(
                f"{len(self.pending)} call record(s) with no hook_frame record" +
                ("" if complete else " (the stream is incomplete)"))
        self.twice = {k: v for k, v in self.steps.items() if len(v) > 1}
        end = meta.get("run_end")
        if not isinstance(end, dict):
            return
        if end.get("mode") != "hooks":
            self.tail.append(f"run_end's mode {end.get('mode')!r} is not the hook run's")
        for k, have in (("frames", self.frames), ("validates", self.validates), ("unauthorized", self.unauthorized)):
            if end.get(k) != have:
                self.tail.append(f"run_end counts {end.get(k)!r} {k}, the stream holds {have}")
        if type(end.get("helper_restarts")) is not int or end["helper_restarts"] < 0:
            self.tail.append("run_end does not count the body parser's restarts")
        if self.dry:
            if end.get("dry_run") is not True or end.get("not_enforced") != self.let_through:
                self.tail.append(f"run_end of a dry run counts {end.get('not_enforced')!r} calls let through, the "
                                 f"stream holds {self.let_through}")
        elif "dry_run" in end or "not_enforced" in end:
            self.tail.append("run_end of a run that enforces says it was a dry run")


# ---------------------------------------------------------------- v1.57: ChatGPT's streams (v1.58: and Gemini's)

# v1.58 step 4 (docs/security/v1.58-gemini-enterprise.md, D10): the platforms
# whose calls the Warden forwards, by run_start's platform, as a sentence
# names each. A gemini run's records are a chatgpt run's with gemini_* names.
GPT_PLATFORMS = {"chatgpt": "ChatGPT", "gemini": "Gemini"}
# a PLATFORM_request's answer and the one rule (PLATFORM_...) each is given by (D3, D12)
CHATGPT_ANSWERS = {"forwarded": "forwarded", "unauthorized": "token", "not_found": "route", "refused": "unavailable"}
# what a request's record holds of its token's claims (D3, D10), each PLATFORM_...; never the token
CHATGPT_CLAIMS = ("iss", "sub", "email", "client", "jti_sha256", "token_sha256", "token_exp")
CHATGPT_SKEW_S = 300                     # D3: exp and nbf, with 300 s of skew
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def chatgpt_routes(base, gateways):
    """v1.57 (D12): each gateway's route, in the policy's order, read here
    apart from the Warden's vdp_hook_route: the base, '/', the gateway's
    host, ':PORT' unless it is 443, and its path. [(route or None, gateway)]"""
    out = []
    for g in gateways:
        m = re.fullmatch(r"https://([^/:]+):([0-9]+)(/[\x21-\x7e]*)", g)
        out.append((f"{base}/{m.group(1)}{'' if m.group(2) == '443' else ':' + m.group(2)}{m.group(3)}"
                    if m and isinstance(base, str) else None, g))
    return out


class ChatgptCheck:
    """v1.57 (docs/security/v1.57-chatgpt-enterprise.md, D10): a ChatGPT
    stream, the Warden's `--decide-hooks` run under a `hook chatgpt` line.
    Each request the front passed on is one chatgpt_request record,
    numbered in order, answered by the one rule its answer has. A request
    on no route of the policy is not_found, and nothing of its token is
    read; one whose token failed is unauthorized, without its claims; one
    forwarded has its token's claims, the policy's issuer (D3) and one of
    its clients (if it names any), not past its expiry by more than the
    skew, and its token and jti only as SHA-256s, and is handed a new
    connection. That connection, and only a forwarded request's, carries
    every decision after it: the proxy's (net.proxy), dialed to its route's
    gateway and no other, decided by the `mcp gateway` line itself (no
    certificate: no rule is cited); its calls (net.mcp), at most one, on its
    gateway's URL, by its user (chatgpt_sub), decided as a gateway call (the
    certificate re-checked, the refusals asked again, the arguments read
    again); and its close, with the upstream's status and the SHA-256 of what
    was relayed (that of nothing exactly when nothing was). One the front
    sent no whole request on has a proxy_unreadable record in place of all
    of that. No agent runs,
    so nothing else is decided. run_start and run_end are a ChatGPT hook
    run's.

    v1.58 step 4 (docs/security/v1.58-gemini-enterprise.md, D10): plat
    "gemini" reads a Gemini stream so, under a `hook gemini` line: gemini_*
    for each chatgpt_* above, the line's audience too, and nothing of a
    call's _meta (D6). A run of either holds no field of the other's."""

    def __init__(self, rs, run, line, gateways, problems, head, tail, handoff, plat="chatgpt"):
        self.rs, self.run = rs, run
        self.pl, self.p, self.who = plat, plat + "_", GPT_PLATFORMS[plat]
        self.answers = {a: self.p + r for a, r in CHATGPT_ANSWERS.items()}
        self.foreign = ("chatgpt_", "openai_", "openai/") if plat == "gemini" else ("gemini_",)
        self.problems, self.head, self.tail = problems, head, tail
        self.handoff = handoff               # (connection) -> None: tells the proxy's checks it was handed on
        f = line if line and line[1] == plat and len(line) >= (7 if plat == "gemini" else 6) else None
        self.line = f
        self.issuer, self.base = (f[2], f[3]) if f else (None, None)
        self.audience = None
        if f and plat == "gemini":           # its audience= comes before the clients
            self.audience, f = f[4] if f[4] != "-" else None, f[:4] + f[5:]
        self.clients = f[4].split(",") if f and f[4] != "-" else []
        self.header = f[5] if f and f[5] != "-" else None
        self.gateways = list(gateways or [])
        self.routes = chatgpt_routes(self.base, self.gateways)
        self.gw_of = {r: g for r, g in self.routes if r is not None}
        self.dry = rs.get("dry_run") is True
        self.last = 0                        # the last PLATFORM_request number
        self.last_conn = 0
        self.conn = {}                       # proxy_conn -> {"n", "gw", "sub", "proxy", "mcp", "closed", "dialed"}
        self.n = self.forwarded = self.unauthorized = self.not_found = self.unavailable = 0
        self.calls = self.calls_ok = self.let_through = self.unread = 0
        self.users = set()
        self.check_start()

    def check_start(self):
        rs, head = self.rs, self.head
        if rs.get("platform") != self.pl:
            head.append(f"run_start's platform {rs.get('platform')!r} is not {self.pl}")
        if self.line is None:
            head.append(f"the policy has no `hook {self.pl}` line, but the stream is a {self.who} hook run's")
            return
        for k, want in (("issuer", self.issuer), ("base", self.base), ("audience", self.audience),
                        ("clients", ",".join(self.clients) or None), ("user_header", self.header)):
            if rs.get(k) != want:
                head.append(f"run_start's {k} {rs.get(k)!r} is not the policy's ({want or 'none'})")
        if rs.get("gateways") != self.gateways:
            head.append(f"run_start's gateways {rs.get('gateways')!r} are not the policy's ({self.gateways})")
        want = [{"route": r, "gateway": g} for r, g in self.routes]
        if rs.get("routes") != want or any(r is None for r, _ in self.routes):
            head.append(f"run_start's routes {rs.get('routes')!r} are not the policy's gateways' under its base "
                        f"({[(r, g) for r, g in self.routes]})")
        for k, what in (("hooks_helper_sha256", "the body parser"), ("secrets_binary_sha256", "warden-secrets"),
                        ("proxy_binary_sha256", "warden-proxy")):
            if not (isinstance(rs.get(k), str) and HEX64.fullmatch(rs[k])):
                head.append(f"run_start has no hash of {what} ({k})")
        if type(rs.get("hooks_argument_pointers")) is not int or rs["hooks_argument_pointers"] < 0:
            head.append("run_start does not count the argument pointers the parser was given")
        px = rs.get("proxy")
        if not (isinstance(px, dict) and px.get("mode") == "sni" and type(px.get("pid")) is int and
                type(px.get("uid")) is int and px["uid"] != 0):
            head.append(f"run_start's proxy {px!r} is not the gateways' warden-proxy, running as a user not root")
        if "dry_run" in rs and rs["dry_run"] is not True:
            head.append(f"run_start's dry_run {rs['dry_run']!r} is not true (a run that enforces leaves it out)")
        if self.dry and rs.get("credentials"):
            head.append("run_start of a dry run lists credentials (a dry run takes none)")
        extra = [f for f in HOOK_RUN_FIELDS if f in rs and f not in ("proxy", "credentials")]
        if extra:
            head.append(f"run_start of a hook run carries an agent's fields: {', '.join(extra)}")

    def strangers(self, where, r):
        """v1.58 step 4 (D2, D6): no field of the other platform's"""
        for k in r:
            if k.startswith(self.foreign):
                self.problems.append(f"{where}: holds {k}, which a {self.who} run's records do not")

    def claims(self, where, e, ans):
        """D3: a forwarded request's claims, as the Warden checked them"""
        problems = self.problems
        has = [k for k in (self.p + x for x in CHATGPT_CLAIMS) if k in e]
        if ans in ("unauthorized", "not_found"):
            if has:
                problems.append(f"{where}: answered {ans}, but its record holds {', '.join(has)}: a token that "
                                f"failed, or was not read, has no claims (D3)")
            return
        if ans == "refused" and not has:
            return                           # its token could not be checked
        iss, sub, cl = e.get(self.p + "iss"), e.get(self.p + "sub"), e.get(self.p + "client")
        exp, ts = e.get(self.p + "token_exp"), e.get("timestamp_ns")
        if iss != self.issuer:
            problems.append(f"{where}: taken with a token of the issuer {iss!r}, not the policy's ({self.issuer}) (D3)")
        if not (isinstance(sub, str) and 0 < len(sub) <= 255):
            problems.append(f"{where}: taken with a token without its subject (sub) (D3)")
        if self.clients and cl not in self.clients:
            problems.append(f"{where}: taken with a token of the client {cl!r}, not one of the policy's "
                            f"({','.join(self.clients)}) (D3)")
        if self.p + "client" in e and not (isinstance(cl, str) and cl):
            problems.append(f"{where}: a malformed client")
        if self.p + "email" in e and not (isinstance(e[self.p + "email"], str) and e[self.p + "email"]):
            problems.append(f"{where}: a malformed email")
        for k in (self.p + "token_sha256", self.p + "jti_sha256"):
            if (k in e or k == self.p + "token_sha256") and not (isinstance(e.get(k), str) and HEX64.fullmatch(e[k])):
                problems.append(f"{where}: its token or jti recorded otherwise than as a SHA-256 ({k}) (D10)")
        if type(exp) is not int:
            problems.append(f"{where}: taken without its token's expiry ({self.p}token_exp)")
        elif type(ts) is int and (exp + CHATGPT_SKEW_S) * 10**9 + 10**9 < ts:
            problems.append(f"{where}: taken with a token that expired at {exp}, more than {CHATGPT_SKEW_S} s "
                            f"before it (D3)")

    def ev(self, e, pos):
        event = e.get("event")
        self.strangers(f"a {event} event", e)
        if event == "proxy_close":
            self.close(e)
            return
        if event == "proxy_unreadable":      # v1.58 step 4: in place of its decision (ProxiedCheck: once, a hand-off's)
            c = self.conn.get(e.get("proxy_conn")) if type(e.get("proxy_conn")) is int else None
            if c is not None and c["proxy"] is None:
                c["proxy"] = "unread"
                self.unread += 1
            return
        if event != self.p + "request":
            return
        problems = self.problems
        n = e.get(self.p + "request")
        self.n += 1
        if type(n) is not int or n != self.last + 1:
            problems.append(f"{self.pl}_request {n!r} where request {self.last + 1} was expected (a request is "
                            f"missing or repeated)")
            if type(n) is not int:
                return
        self.last = n
        where = f"{self.pl}_request {n}"
        ans, rule, route, gw = e.get("answer"), e.get("rule"), e.get(self.p + "route"), e.get("mcp_gateway")
        if self.answers.get(ans) != rule or not isinstance(rule, str):
            problems.append(f"{where}: answered {ans!r} by {rule!r}, which the Warden does not write")
            return
        if e.get("dry_run") is not self.dry:
            problems.append(f"{where}: dry_run {e.get('dry_run')!r} in a run that {'is' if self.dry else 'is not'} "
                            f"a dry run")
        if type(e.get("latency_us")) is not int or e["latency_us"] < 0:
            problems.append(f"{where}: without its latency")
        sid = e.get("mcp_session_id")
        if sid is not None and not (isinstance(sid, str) and re.fullmatch(r"[\x21-\x7e]{1,255}", sid)):
            problems.append(f"{where}: a malformed Mcp-Session-Id")
        why = e.get("why")
        if (ans == "forwarded") == (isinstance(why, str) and bool(why)):
            problems.append(f"{where}: answered {ans} {'with' if ans == 'forwarded' else 'without'} why")
        # D12: the route is one of the policy's exactly when it was not not_found
        want_gw = self.gw_of.get(route) if isinstance(route, str) else None
        if ans == "not_found":
            self.not_found += 1
            if want_gw is not None or gw is not None:
                problems.append(f"{where}: answered not_found, but {route!r} is the route of {want_gw or gw}")
        elif want_gw is None:
            problems.append(f"{where}: answered {ans} on {route!r}, which is no route of the policy (D12)")
        elif gw != want_gw:
            problems.append(f"{where}: on the route {route}, recorded for the gateway {gw!r}, not its own "
                            f"({want_gw})")
        self.claims(where, e, ans)
        cid = e.get("proxy_conn")
        if ans != "forwarded":
            if ans == "unauthorized":
                self.unauthorized += 1
            elif ans == "refused":
                self.unavailable += 1
            if cid is not None:
                problems.append(f"{where}: answered {ans}, but handed connection {cid!r} (only a forwarded "
                                f"request is)")
            return
        self.forwarded += 1
        if type(cid) is not int or cid <= self.last_conn or cid in self.conn:
            problems.append(f"{where}: forwarded on connection {cid!r}, not a new one")
            return
        self.last_conn = cid
        sub = e.get(self.p + "sub")
        self.users.add(sub)
        self.conn[cid] = {"n": n, "gw": want_gw, "sub": sub, "proxy": None, "mcp": 0, "closed": False,
                          "dialed": False}
        self.handoff(cid)

    def rec(self, rec, pos):
        seq, problems = rec.get("seq"), self.problems
        act = rec.get("action")
        self.strangers(f"seq {seq}", rec)
        if act not in ("net.proxy", "net.request", "net.mcp"):
            problems.append(f"seq {seq}: a {act} record in a {self.who} hook run, which decides only {self.who}'s calls")
            return
        if rec.get("agent_pid") != 0 or rec.get("obo") != ["agent"]:
            problems.append(f"seq {seq}: a {self.who} call recorded for agent pid {rec.get('agent_pid')!r} "
                            f"({rec.get('obo')!r}): no agent runs")
        cid = rec.get("proxy_conn")
        c = self.conn.get(cid) if type(cid) is int else None
        if c is None or c["closed"]:
            problems.append(f"seq {seq}: a {act} decision on connection {cid!r}, which no forwarded {self.who} request "
                            f"was handed" + (" (it was closed)" if c else ""))
            return
        n, gw = c["n"], c["gw"]
        where = f"seq {seq} ({self.pl}_request {n})"
        if act != "net.request" and rec.get(self.p + "request") != n:
            problems.append(f"{where}: names {self.pl}_request {rec.get(self.p + 'request')!r}, not its connection's")
        m = re.fullmatch(r"https://([^/:]+:[0-9]+)/.*", gw or "")
        hp = m.group(1) if m else None
        dfin, rule = rec.get("decision_final"), rec.get("rule")
        if act == "net.proxy":
            if c["proxy"] is not None:
                problems.append(f"{where}: a second net.proxy decision on connection {cid}")
                return
            c["proxy"] = rule
            if rule == self.p + "route":
                if dfin != "DENY" or rec.get("target") == hp:
                    problems.append(f"{where}: refused as off its route, but decided {dfin!r} on its own gateway "
                                    f"{rec.get('target')!r}")
                return
            if rec.get("target") != hp or rec.get("resolved") != hp:
                problems.append(f"{where}: its connection decided on {rec.get('target')!r}, not on its route's "
                                f"gateway ({hp})")
            if dfin == "ALLOW":
                c["dialed"] = True
                if rule not in PROXY_ALLOW_RULES or rec.get("policy_line") != -1 or rec.get("gateway") is not True or \
                        rec.get("inspected") is not True or any(k in rec for k in ("cert_rule", "cert_witness")):
                    problems.append(f"{where}: its connection allowed by {rule!r} (policy line "
                                    f"{rec.get('policy_line')!r}), not by its `mcp gateway` line as a gateway's, read")
            return
        if c["proxy"] != "proxy_dialed":
            problems.append(f"{where}: a {act} decision on connection {cid}, which was never dialed")
            return
        if act == "net.request":
            # D12: only a request that is not a POST to its gateway is decided as one, and refused
            if dfin != "DENY" or rule != self.p + "route" or rec.get("target") == f"POST {gw}":
                problems.append(f"{where}: a request {rec.get('target')!r} decided {dfin!r} by {rule!r}: on a "
                                f"{self.who} connection only a POST to {gw} is a call, and anything else is refused "
                                f"({self.p}route)")
            return
        c["mcp"] += 1
        self.calls += 1
        if c["mcp"] > 1:
            problems.append(f"{where}: a second MCP call on connection {cid} (one request, one connection)")
        if rec.get("mcp_url") != gw:
            problems.append(f"{where}: an MCP call to {rec.get('mcp_url')!r}, not its route's gateway ({gw})")
        if rec.get(self.p + "sub") != c["sub"]:
            problems.append(f"{where}: an MCP call by {rec.get(self.p + 'sub')!r}, not its request's user "
                            f"({c['sub']!r})")
        for k in ("openai_subject", "openai_session"):
            if k in rec and not (isinstance(rec[k], str) and rec[k]):
                problems.append(f"{where}: a malformed {k}")
        for k in ("openai_user_location", "openai_user_agent", "openai/userLocation", "openai/userAgent"):
            if k in rec:
                problems.append(f"{where}: holds {k}, which is dropped from the record (D6)")
        if "enforced" in rec and (not self.dry or dfin == "ALLOW"):
            problems.append(f"{where}: {'an allowed call' if dfin == 'ALLOW' else 'a refusal in a run that enforces'} "
                            f"marked enforced {rec['enforced']!r}")
        if dfin == "ALLOW":
            self.calls_ok += 1
        elif self.dry and rec.get("enforced") is False:
            self.let_through += 1
        elif self.dry and rule not in ("mcp_unreadable", "mcp_header_mismatch", "max_body", self.p + "token_forwarded"):
            problems.append(f"{where}: an MCP call refused in a dry run, not marked as let through")

    def close(self, e):
        cid = e.get("proxy_conn")
        c = self.conn.get(cid) if type(cid) is int else None
        n = e.get(self.p + "request")
        if c is None:
            self.problems.append(f"a proxy_close of connection {cid!r}, which no forwarded {self.who} request was "
                                 f"handed" + (f" (it names {self.pl}_request {n})" if n is not None else ""))
            return
        where = f"connection {cid} ({self.pl}_request {c['n']})"
        if c["closed"]:
            return                           # ClosesCheck says so
        c["closed"] = True
        if n != c["n"]:
            self.problems.append(f"{where}: its close names {self.pl}_request {n!r}")
        if e.get("why") == "unreported":
            return
        st, sh, down = e.get("upstream_http_status"), e.get("response_sha256"), e.get("bytes_down")
        if type(st) is not int or not 0 <= st <= 999 or not (isinstance(sh, str) and HEX64.fullmatch(sh)):
            self.problems.append(f"{where}: closed without the server's HTTP status and the SHA-256 of the answer "
                                 f"relayed (D6)")
        elif type(down) is int and (down == 0) != (sh == EMPTY_SHA256):
            self.problems.append(f"{where}: {down} byte(s) relayed back, with the SHA-256 of "
                                 f"{'nothing' if sh == EMPTY_SHA256 else 'something'}")

    def finish(self, meta, complete):
        if complete:
            for cid, c in sorted(self.conn.items()):
                if c["dialed"] and not c["closed"]:
                    self.tail.append(f"connection {cid} ({self.pl}_request {c['n']}): dialed, never closed")
                elif c["proxy"] is None:
                    self.tail.append(f"connection {cid} ({self.pl}_request {c['n']}): forwarded, never decided")
        end = meta.get("run_end")
        if not isinstance(end, dict):
            return
        if end.get("mode") != "hooks" or end.get("frames") != 0:
            self.tail.append(f"run_end's mode {end.get('mode')!r} ({end.get('frames')!r} frames) is not a {self.who} "
                             f"hook run's")
        if end.get(self.p + "requests") != self.n:
            self.tail.append(f"run_end counts {end.get(self.p + 'requests')!r} {self.who} requests, the stream holds "
                             f"{self.n}")
        if type(end.get("helper_restarts")) is not int or end["helper_restarts"] < 0:
            self.tail.append("run_end does not count the body parser's restarts")
        if self.dry:
            if end.get("dry_run") is not True or end.get("not_enforced") != self.let_through:
                self.tail.append(f"run_end of a dry run counts {end.get('not_enforced')!r} calls let through, the "
                                 f"stream holds {self.let_through}")
        elif "dry_run" in end or "not_enforced" in end:
            self.tail.append("run_end of a run that enforces says it was a dry run")


# ---------------------------------------------------------------- v1.60: Google's Agent Gateway's streams

AGW_ISSUER = "https://cloud.google.com/iap-egress"
AGW_KEYS = "https://www.gstatic.com/iap/verify/public_key-jwk"
# a request refused before its call was read: the rule, and the HTTP status the agent gets
AGW_UNREAD_RULES = {"agent_gateway_name": 403, "agent_gateway_address": 404, "agent_gateway_server": 404,
                    "agent_gateway_scheme": 403, "agent_gateway_method": 405, "agent_gateway_trailers": 403,
                    "agent_gateway_deadline": 503}
AGW_CALL_DENY_RULES = ("policy_match", "default_deny_unknown", "certificate_refused", "max_body", "mcp_arguments",
                       "fragment_escape_length", "revoked", "mcp_unreadable", "mcp_header_mismatch")
# what no record of such a run holds: no connection is VAREK's, no token or credential is its to take
AGW_FOREIGN = ("chatgpt_", "openai_", "openai/", "gemini_", "copilot_", "hook_", "proxy_", "token", "credential",
               "narrowed", "upstream_")


def agw_address(authority, path):
    """v1.60 (docs/security/v1.60-agent-gateway.md, D4): the server a request
    was for as a rule names it (https://host:443/path), from its host and
    path, read here apart from the Warden's agw_url; None when no rule can
    name it: another port than 443, a name that is not one, a query"""
    if not isinstance(authority, str) or not isinstance(path, str):
        return None
    m = re.fullmatch(r"([A-Za-z0-9._-]*[A-Za-z0-9_-])(?::0*443)?", authority)
    if not m or not re.fullmatch(r"/[\x21-\x3e\x40-\x7e]*", path):
        return None
    return f"https://{m.group(1).lower()}:443{path}"


class AgwCheck:
    """v1.60 step 3 (docs/security/v1.60-agent-gateway.md, D12): an Agent
    Gateway stream, the Warden's `--decide-hooks` run under a `hook
    agent-gateway` line. Each request the gateway asked about is one
    agent_gateway_request record, numbered in order. One refused before its
    call was read (AGW_UNREAD_RULES) has no decision, and its host and path,
    read again here, agree with why. Any other is on one of the policy's
    `mcp gateway` servers, the one its host and path name, and has exactly
    one call record before it, of the same number, server, agent, trace and
    rule, decided as a gateway call (check_mcp_call; the certificate
    re-checked, the refusals asked again, the arguments read again). Its
    answer is "allowed" exactly when its call was, or in a dry run, where the
    refusals let through are marked and only another gateway's request is
    refused; its status is the one its rule has. The agent is named only as
    verified from Google's signed header (D9), which is kept as its SHA-256.
    run_start and run_end are such a run's."""

    def __init__(self, rs, run, line, gateways, prules, problems, head, tail, refused, args):
        self.rs, self.run, self.prules = rs, run, prules or []
        self.problems, self.head, self.tail = problems, head, tail
        self.refused, self.args = refused, args
        self.line = line if line and line[1] == "agent-gateway" and len(line) >= 4 else None
        self.gateway = self.line[2] if self.line else None
        self.servers = list(gateways or [])
        self.dry = rs.get("dry_run") is True
        self.pending = []                    # the call record(s) of a request not yet recorded
        self.n = self.last = 0
        self.allowed = self.refusals = self.calls = self.calls_ok = self.let_through = self.unread_through = 0
        self.agents, self.unverified = set(), 0
        self.check_start()

    def check_start(self):
        rs, head = self.rs, self.head
        if rs.get("platform") != "agent-gateway":
            head.append(f"run_start's platform {rs.get('platform')!r} is not agent-gateway")
        if self.line is None:
            head.append("the policy has no `hook agent-gateway` line, but the stream is an Agent Gateway hook run's")
            return
        if rs.get("gateway") != self.gateway:
            head.append(f"run_start's gateway {rs.get('gateway')!r} is not the policy's ({self.gateway})")
        if rs.get("mcp_gateways") != self.servers:
            head.append(f"run_start's mcp_gateways {rs.get('mcp_gateways')!r} are not the policy's ({self.servers})")
        if rs.get("agent_issuer") != AGW_ISSUER:
            head.append(f"run_start's agent_issuer {rs.get('agent_issuer')!r} is not Google's ({AGW_ISSUER})")
        if not (isinstance(rs.get("agent_keys"), str) and rs["agent_keys"].startswith("https://")):
            head.append(f"run_start's agent_keys {rs.get('agent_keys')!r} is not an https address")
        for k, what in (("hooks_helper_sha256", "the body parser"), ("secrets_binary_sha256", "warden-secrets")):
            if not (isinstance(rs.get(k), str) and HEX64.fullmatch(rs[k])):
                head.append(f"run_start has no hash of {what} ({k})")
        if type(rs.get("hooks_argument_pointers")) is not int or rs["hooks_argument_pointers"] < 0:
            head.append("run_start does not count the argument pointers the parser was given")
        if "dry_run" in rs and rs["dry_run"] is not True:
            head.append(f"run_start's dry_run {rs['dry_run']!r} is not true (a run that enforces leaves it out)")
        extra = [f for f in HOOK_RUN_FIELDS if f in rs]
        if extra:
            head.append(f"run_start of a hook run carries an agent's fields: {', '.join(extra)}")

    def common(self, where, r):
        """what a call's record and its request's have alike"""
        bad = [k for k in r if k.startswith(AGW_FOREIGN)]
        if bad:
            self.problems.append(f"{where}: holds {', '.join(bad)}, which an Agent Gateway run's records do not")
        if "agent_header" in r:
            self.problems.append(f"{where}: holds Google's signed header itself, of which only the SHA-256 is kept (D12)")
        a, u = r.get("agent"), r.get("agent_unverified")
        if ("agent" in r) == ("agent_unverified" in r) or \
                not (isinstance(a, str) and 0 < len(a) <= 255 if "agent" in r else isinstance(u, str) and u):
            self.problems.append(f"{where}: names its agent {a!r}, unverified {u!r}: a request has one or the other (D9)")
        t = r.get("trace_id")
        if "trace_id" in r and not (isinstance(t, str) and re.fullmatch(r"[0-9a-f]{32}", t)):
            self.problems.append(f"{where}: a malformed trace_id")

    def rec(self, rec, pos):
        seq, problems = rec.get("seq"), self.problems
        self.calls += 1
        if rec.get("action") != "net.mcp" or rec.get("hook") != "agent-gateway":
            problems.append(f"seq {seq}: a {rec.get('action')} record in an Agent Gateway hook run, which decides "
                            f"only the calls Agent Gateway asks about")
            return
        n = rec.get("agent_gateway_request")
        where = f"seq {seq} (request {n})"
        if self.pending:
            problems.append(f"{where}: a second call record before request {self.last + 1}'s own record (one request, "
                            f"one call)")
        self.pending.append(rec)
        if rec.get("agent_pid") != 0 or rec.get("obo") != ["agent"]:
            problems.append(f"{where}: recorded for agent pid {rec.get('agent_pid')!r} ({rec.get('obo')!r}): no agent "
                            f"runs here")
        self.common(where, rec)
        dfin, raw, rule = rec.get("decision_final"), rec.get("decision_raw"), rec.get("rule")
        ok = dfin == "ALLOW"
        if not (ok and rule == "mcp_allowed" and raw == "ALLOW") and \
                not (dfin == "DENY" and rule in AGW_CALL_DENY_RULES):
            problems.append(f"{where}: decided {dfin!r} ({raw!r}) by {rule!r}, which the Warden does not write")
            return
        if ok:
            self.calls_ok += 1
            if "enforced" in rec:
                problems.append(f"{where}: an allowed call marked enforced {rec['enforced']!r}")
        else:
            if any(k in rec for k in ("cert_grant", "cert_grant_use", "cert_witness")) and rule != "certificate_refused":
                problems.append(f"{where}: a refused call carrying a certificate or a grant's use")
            if self.dry and rec.get("enforced") is not False:
                problems.append(f"{where}: refused in a dry run, not marked as let through")
            elif self.dry:
                self.let_through += 1
            elif "enforced" in rec:
                problems.append(f"{where}: a refusal in a run that enforces marked enforced {rec['enforced']!r}")
        url, rs_ = rec.get("mcp_url"), rec.get("resolved")
        if url not in self.servers:
            problems.append(f"{where}: a call to {url!r}, which is no `mcp gateway` server of the policy")
            return
        if rule == "max_body" and rec.get("policy_line") == -1:       # over the service's own limit: never read
            if rs_ != "" or rec.get("target") != f"{url}##" or "body_sha256" in rec or rec.get("body_len") != 0 or \
                    not isinstance(rec.get("mcp_error"), str):
                problems.append(f"{where}: refused as over the limit of a request, but recorded with a body or an "
                                f"object read")
            return
        # as a gateway's call, whose checks know no dry run (its refusals are marked above)
        check_mcp_call({k: v for k, v in rec.items() if k != "enforced"}, self.prules, {},
                       (0, url.split("/")[2], "https"), problems)
        if not isinstance(rs_, str) or not rs_:
            return
        meth, name = rec.get("mcp_method"), rec.get("mcp_name")
        if rec.get("target") != mcp_target(url, meth, name if name is not None else "") and \
                rec.get("mcp_fields_cut") is not True:
            problems.append(f"{where}: its object {rec.get('target')!r} is not its method's and name's "
                            f"({meth!r}, {name!r})")
        if meth == "tools/call":
            b = mcp_base(rs_)
            self.args.add(rs_[:b].encode().hex() or "=",
                          {"seq": seq, "obo": rec.get("obo"), "part": rs_[b + 1:] if b < len(rs_) else None,
                           "hashed": rec.get("args_hashed"), "sha": rec.get("args_sha256"), "rule": rule,
                           "obj": rs_, "ts": rec.get("timestamp_ns"), "line": rec.get("policy_line")})
        if not ok and rule in ("policy_match", "default_deny_unknown", "max_body") and rec.get("args_hashed") is not True:
            self.refused.add(rs_.encode().hex(), {"seq": seq, "rule": rule, "policy_line": rec.get("policy_line"),
                                                 "obo": rec.get("obo"), "action": "net.mcp",
                                                 "body_len": rec.get("body_len"), "_held": 0})

    def ev(self, e):
        if e.get("event") != "agent_gateway_request":
            return
        problems = self.problems
        n = e.get("agent_gateway_request")
        self.n += 1
        if type(n) is not int or n != self.last + 1:
            problems.append(f"agent_gateway_request {n!r} where request {self.last + 1} was expected (a request is "
                            f"missing or repeated)")
            if type(n) is not int:
                return
        self.last = n
        calls, self.pending = self.pending, []
        where = f"request {n}"
        self.common(where, e)
        rule, ans, st, url = e.get("rule"), e.get("answer"), e.get("status"), e.get("mcp_gateway")
        if e.get("dry_run") is not self.dry:
            problems.append(f"{where}: dry_run {e.get('dry_run')!r} in a run that {'is' if self.dry else 'is not'} "
                            f"a dry run")
        if type(e.get("latency_us")) is not int or e["latency_us"] < 0:
            problems.append(f"{where}: without its latency")
        sid = e.get("mcp_session_id")
        if "mcp_session_id" in e and not (isinstance(sid, str) and re.fullmatch(r"[\x21-\x7e]{1,255}", sid)):
            problems.append(f"{where}: a malformed Mcp-Session-Id")
        sha = e.get("agent_header_sha256")
        if "agent_header_sha256" in e and not (isinstance(sha, str) and HEX64.fullmatch(sha)):
            problems.append(f"{where}: Google's signed header recorded otherwise than as a SHA-256 (D12)")
        if "agent" in e:
            self.agents.add(e["agent"])
            if sha is None:
                problems.append(f"{where}: names an agent, but no signed header came with it (D9)")
        else:
            self.unverified += 1
        for k in ("method", "authority", "path"):
            if not isinstance(e.get(k), str):
                problems.append(f"{where}: without its {k}")
                return
        addr = agw_address(e["authority"], e["path"])
        gw = addr if addr in self.servers else None
        if url is not None and url != gw:
            problems.append(f"{where}: for {e['authority']}{e['path']}, recorded for the server {url!r}, not its own "
                            f"({gw or addr})")
            return
        why = e.get("why")
        if (rule == "mcp_allowed") == ("why" in e) or ("why" in e and not (isinstance(why, str) and why)):
            problems.append(f"{where}: answered by {rule} {'with' if 'why' in e else 'without'} why")
        if "decision" in e:
            want = self.call(where, e, calls)
        elif calls:
            problems.append(f"{where}: names no decision, but the stream holds the call record {calls[0].get('seq')} "
                            f"before it")
            return
        else:
            want = self.unread(where, e, gw)
        if want is None:
            return
        hard = rule == "agent_gateway_name"                          # D6: refused in a dry run too
        if self.dry and not hard:
            if (ans, st) != ("allowed", 0):
                problems.append(f"{where}: answered {ans!r} ({st!r}) in a dry run, which lets it go on")
            self.unread_through += "decision" not in e
        elif (ans, st) != (("allowed", 0) if want == 0 else ("refused", want)):
            problems.append(f"{where}: answered {ans!r} with status {st!r} by {rule!r}, not "
                            f"{'allowed' if want == 0 else f'refused with {want}'}")
        if ans == "allowed":
            self.allowed += 1
        else:
            self.refusals += 1

    def unread(self, where, e, gw):
        """a request refused before its call was read: its status, or None"""
        rule, meth = e.get("rule"), e.get("method")
        if rule == "agent_gateway_memory":                           # the Warden's own failure, its call read or not
            return e.get("status") if e.get("status") in (200, 403, 413) or self.dry else 403
        if rule not in AGW_UNREAD_RULES:
            self.problems.append(f"{where}: answered by {rule!r} with no call decided, which the Warden does not write")
            return None
        if rule in ("agent_gateway_address", "agent_gateway_server"):
            if gw is not None:
                self.problems.append(f"{where}: refused as for no server of the policy, but {e['authority']}{e['path']} "
                                     f"is {gw}")
        elif rule == "agent_gateway_name":
            if "mcp_gateway" in e:
                self.problems.append(f"{where}: another gateway's request, recorded for a server of this policy's")
        elif "mcp_gateway" not in e:
            self.problems.append(f"{where}: refused by {rule}, without its server")
        if (rule == "agent_gateway_method" and meth == "POST") or \
                (rule in ("agent_gateway_trailers", "agent_gateway_deadline") and meth != "POST"):
            self.problems.append(f"{where}: a {meth} refused by {rule}")
        return AGW_UNREAD_RULES[rule]

    def call(self, where, e, calls):
        """a request whose call was decided: the status its call calls for, or None"""
        problems = self.problems
        if len(calls) != 1 or calls[0].get("seq") != e.get("decision"):
            problems.append(f"{where}: names the decision {e.get('decision')!r}, but the stream holds "
                            f"{[c.get('seq') for c in calls]!r} for it")
            return None
        c = calls[0]
        if e["method"] != "POST":
            problems.append(f"{where}: a {e['method']} whose call was decided (only a POST is one)")
        for k, mine in (("agent_gateway_request", e.get("agent_gateway_request")), ("mcp_url", e.get("mcp_gateway")),
                        ("rule", e.get("rule")), ("agent", e.get("agent")),
                        ("agent_unverified", e.get("agent_unverified")), ("trace_id", e.get("trace_id"))):
            if c.get(k) != mine:
                problems.append(f"{where}: its {k} {mine!r} is not its call's (seq {c.get('seq')}: {c.get(k)!r})")
        if "mcp_error" in c and e.get("why") != c["mcp_error"]:
            problems.append(f"{where}: refused for {e.get('why')!r}, its call for {c['mcp_error']!r}")
        if c.get("decision_final") == "ALLOW":
            return 0
        if c.get("mcp_method") == "tools/call" and c.get("notification") is not True:   # read, so not unread
            return 200                                               # D11: the tool's own error
        return 413 if c.get("rule") == "max_body" else 403

    def finish(self, meta, complete):
        if self.pending:
            (self.tail if complete else self.problems).append(
                f"{len(self.pending)} call record(s) with no agent_gateway_request record" +
                ("" if complete else " (the stream is incomplete)"))
        end = meta.get("run_end")
        if not isinstance(end, dict):
            return
        if end.get("mode") != "hooks" or end.get("frames") != 0:
            self.tail.append(f"run_end's mode {end.get('mode')!r} ({end.get('frames')!r} frames) is not an Agent "
                             f"Gateway hook run's")
        if end.get("agent_gateway_requests") != self.n:
            self.tail.append(f"run_end counts {end.get('agent_gateway_requests')!r} requests, the stream holds {self.n}")
        if type(end.get("helper_restarts")) is not int or end["helper_restarts"] < 0:
            self.tail.append("run_end does not count the body parser's restarts")
        if self.dry:
            if end.get("dry_run") is not True or end.get("not_enforced") != self.let_through:
                self.tail.append(f"run_end of a dry run counts {end.get('not_enforced')!r} calls let through, the "
                                 f"stream holds {self.let_through}")
        elif "dry_run" in end or "not_enforced" in end:
            self.tail.append("run_end of a run that enforces says it was a dry run")


def hooks_start_checks(a, meta, rs, run, sec, res, prules, rules, names_policy, proxy_ports, launches_policy,
                       openas_policy, pcreds=(), pcred_rules=None, pcred_auds=None, cnotes=None):
    """v1.55: run_start says "mode":"hooks": the checks a hook run's records need"""
    k = {}
    try:
        apv = policy_approvers(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["grants"].append(f"cannot read the policy's approver keys: {e}")
        apv = None
    try:
        nt = policy_notify(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["grants"].append(f"cannot read the policy's notify= URLs: {e}")
        nt = None
    k["apv"] = apv
    k["grants"] = GrantsCheck(run, sec["grants"], rs, apv, nt, prules)
    k["loop"] = MainLoop(a, meta, sec["loop"], sec["cited"], res, prules, rules, names_policy, False, False, None,
                         proxy_ports, launches_policy, openas_policy, True)
    k["loop"].grants = k["grants"]
    k["refused_req"], k["mcp_args"] = Spool(), Spool()
    try:
        line = hook_line_of(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["hooks_head"].append(f"checker failed on the policy's hook line: {e}")
        line = None
    if rs.get("platform") == "copilot-studio":                     # v1.56
        k["hooks"] = CopilotCheck(rs, run, line, sec["hooks"], sec["hooks_head"], sec["hooks_tail"],
                                  k["refused_req"], k["mcp_args"])
    elif rs.get("platform") == "agent-gateway":                    # v1.60 step 3
        try:
            urls = policy_gateway_urls(a.checker, a.policy)
        except (OSError, ValueError) as e:
            sec["hooks_head"].append(f"checker failed on the policy's gateways: {e}")
            urls = []
        k["hooks"] = AgwCheck(rs, run, line, urls, prules, sec["hooks"], sec["hooks_head"], sec["hooks_tail"],
                              k["refused_req"], k["mcp_args"])
    elif rs.get("platform") in (*GPT_PLATFORMS,):                  # v1.57 step 4, v1.58 step 4
        return chatgpt_start_checks(a, rs, run, sec, res, prules, k, line, pcreds, pcred_rules, pcred_auds, cnotes)
    else:
        k["hooks"] = HooksCheck(rs, run, line[2] if line and line[1] == "claude" else None, sec["hooks"],
                                sec["hooks_head"], sec["hooks_tail"], k["refused_req"], k["mcp_args"])
    k["recs"] = [lambda r, pos, line: k["grants"].rec(r),
                 lambda r, pos, line: k["loop"].rec(r, pos),
                 lambda r, pos, line: k["hooks"].rec(r, pos)]
    k["evs"] = [lambda e, before, line: k["grants"].ev(e),
                lambda e, before, line: k["hooks"].ev(e)]
    return k


def chatgpt_start_checks(a, rs, run, sec, res, prules, k, line, pcreds, pcred_rules, pcred_auds, cnotes):
    """v1.57 step 4 (D10): a ChatGPT hook run's checks (v1.58: or a Gemini
    one's, by run_start's platform). Its calls are a
    v1.43 gateway's, so the gateway's checks read them as they read an
    agent's (the connections, their requests and calls, their closes, the
    credentials), each connection handed on by its forwarded request
    (ChatgptCheck) where an agent's is by its connect"""
    try:
        urls = policy_gateway_urls(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["proxied"].append(f"checker failed on the policy's gateways: {e}")
        urls = []
    gws = {re.sub(r"^https://([^/]+)/.*$", r"\1", u) for u in urls}
    plat = rs["platform"]
    k["loop"].gpt = plat
    k["dialed"], k["narrowed"] = Spool(), Spool()
    k["proxied"] = ProxiedCheck(res, sec["proxied"], k["dialed"], None, None, None, gws, gpt=plat)
    k["closes"] = ClosesCheck(sec["closes"])
    k["requests"] = RequestsCheck(prules, sec["requests"], k["refused_req"], gws, k["mcp_args"], k["narrowed"],
                                  gpt=plat)
    k["creds"] = CredentialsCheck(list(pcreds or ()), pcred_rules or {}, pcred_auds or {}, rs, sec,
                                  cnotes if cnotes is not None else [], bool(k["apv"] and k["apv"].get("issuers")))

    def handoff(cid):
        k["proxied"].handoffs.add(cid)
        k["proxied"].port.setdefault(cid, 80)
    k["hooks"] = ChatgptCheck(rs, run, line, urls, sec["hooks"], sec["hooks_head"], sec["hooks_tail"], handoff,
                              plat)
    k["recs"] = [lambda r, pos, ln: k["grants"].rec(r),
                 lambda r, pos, ln: k["loop"].rec(r, pos),
                 lambda r, pos, ln: k["hooks"].rec(r, pos),
                 lambda r, pos, ln: k["proxied"].rec(r, pos),
                 lambda r, pos, ln: k["closes"].rec(r, pos),
                 lambda r, pos, ln: k["requests"].rec(r, pos),
                 lambda r, pos, ln: k["creds"].rec(r, ln)]
    k["evs"] = [lambda e, before, ln: k["grants"].ev(e),
                lambda e, before, ln: k["hooks"].ev(e, before),
                lambda e, before, ln: k["proxied"].ev(e),
                lambda e, before, ln: k["closes"].ev(e, before),
                lambda e, before, ln: k["requests"].ev(e),
                lambda e, before, ln: k["creds"].ev(e, ln)]
    return k


def report_hooks(a, meta, sec, k, integrity, run, warden, complete, nrec, prules):
    """v1.55: a hook run's report (main's for an agent's run is report)"""
    k["grants"].finish(complete)
    hk, loop = k["hooks"], k["loop"]
    hk.finish(meta, complete)
    checked = 0
    if len(loop.certs) and not sec.before("certs"):
        ok, out, n, err = loop.certs.ask(a.checker, a.policy, "batch", k["grants"].files)
        if not ok:
            sec["certs"].append(f"checker failed: {err.strip()}")
        else:
            if n != len(loop.certs):
                sec["certs"].append("checker answered a different number of certificates")
            for (seq, resolved), o in zip(loop.certs.contexts(), (json.loads(l) for l in out if l.strip())):
                checked += 1
                if o.get("check") != "ok":
                    sec["certs"].append(f"seq {seq}: certificate for {resolved!r} refused: {o.get('why')}")
    check_refused_requests(a.checker, a.policy, prules, k["refused_req"], sec["refreq"])
    nargs, nhashed, ncompared = check_mcp_arguments(a.checker, a.policy, k["mcp_args"], sec["refreq"], prules)
    if isinstance(hk, ChatgptCheck):                                # v1.57 step 4
        pcloses = k["closes"].finish(complete)
        if prules:
            check_dialed_denies(a.checker, a.policy, prules, k["dialed"], sec["dialed"], None)
        nnarrowed = check_narrowed(a.checker, a.policy, k["narrowed"], sec["refreq"])
        ncarried, nswap_refused, revoked = k["creds"].finish(complete)
        print(f"varek_audit: run {run} (Warden {warden}, {hk.who} hooks{', DRY RUN' if hk.dry else ''}, "
              f"{'complete' if complete else 'INCOMPLETE'}), {nrec} records for {hk.n} requests ({hk.forwarded} "
              f"forwarded, {hk.unauthorized} unauthorized, {hk.not_found} on no route, {hk.unavailable} "
              f"unavailable), {hk.calls} calls ({hk.calls_ok} allowed), {pcloses} closes, {checked} certificates "
              f"re-checked, {len(k['refused_req'])} refusals asked of the policy again")
        print(f"varek_audit: hooks: issuer {hk.issuer}, base {hk.base}"
              + (f", audience {hk.audience}" if hk.audience else "")
              + (f", clients {','.join(hk.clients)}" if hk.clients else "")
              + (f", user header {hk.header}" if hk.header else "")
              + f"; {len(hk.routes)} route(s), {len(hk.users)} user(s)"
              + (f"; {hk.unread} connection(s) ended before a request was read" if hk.unread else "")
              + (f"; {hk.let_through} refused call(s) let through" if hk.dry else ""))
        if nnarrowed:
            print(f"varek_audit: {nnarrowed} call(s) narrowed by their rule's drops and sets, each checked")
        if k["creds"].creds or revoked:
            print(f"varek_audit: credentials: {len(k['creds'].creds)} named, {ncarried} requests carried one, "
                  f"{nswap_refused} swaps refused{', the run was revoked' if revoked else ''}")
    elif isinstance(hk, AgwCheck):                                  # v1.60 step 3
        print(f"varek_audit: run {run} (Warden {warden}, Agent Gateway hooks{', DRY RUN' if hk.dry else ''}, "
              f"{'complete' if complete else 'INCOMPLETE'}), {nrec} call records for {hk.n} requests ({hk.allowed} "
              f"answered go on, {hk.refusals} refused), {hk.calls_ok} calls allowed, {checked} certificates re-checked, "
              f"{len(k['refused_req'])} refusals asked of the policy again")
        print(f"varek_audit: hooks: gateway {hk.gateway}; {len(hk.servers)} server(s), {len(hk.agents)} agent(s) "
              f"verified, {hk.unverified} request(s) whose agent was not"
              + (f"; {hk.let_through} refused call(s) and {hk.unread_through} request(s) refused unread let through"
                 if hk.dry else ""))
        if rs_keys := (hk.rs.get("agent_keys") if hk.rs.get("agent_keys") != AGW_KEYS else None):
            print(f"varek_audit: NOTE the agents' names were checked with the keys at {rs_keys}, not Google's "
                  f"({AGW_KEYS}): the Warden ran with --iap-keys")
    elif isinstance(hk, CopilotCheck):                              # v1.56
        print(f"varek_audit: run {run} (Warden {warden}, Copilot Studio hooks{', DRY RUN' if hk.dry else ''}, "
              f"{'complete' if complete else 'INCOMPLETE'}), {nrec} call records in {hk.frames} requests "
              f"({hk.allowed} answered allow, {hk.denied} block, {hk.validates} validations, {hk.unauthorized} "
              f"unauthorized), {hk.calls_ok} calls allowed, {checked} certificates re-checked, "
              f"{len(k['refused_req'])} refusals asked of the policy again")
        print(f"varek_audit: hooks: tenant {hk.tenant}, app {hk.app}, audience {hk.aud}"
              + (f", environments {','.join(hk.envs)}" if hk.envs else "")
              + (f", agents {','.join(hk.agents)}" if hk.agents else "")
              + (f"; {hk.let_through} refused call(s) let through" if hk.dry else ""))
        if hk.twice:                                                    # D7: reported, not refused
            print(f"varek_audit: NOTE {len(hk.twice)} plan step(s) decided more than once (one correlation ID and "
                  f"plan step): " + "; ".join(f"{c} {p}/{s}: requests {', '.join(map(str, v))}"
                                              for (c, p, s), v in list(hk.twice.items())[:5]))
    else:
        print(f"varek_audit: run {run} (Warden {warden}, hooks{', DRY RUN' if hk.dry else ''}, "
              f"{'complete' if complete else 'INCOMPLETE'}), {nrec} call records in {hk.frames} frames "
              f"({hk.allowed} answered allow, {hk.denied} deny), {hk.calls_ok} calls allowed, {checked} certificates "
              f"re-checked, {len(k['refused_req'])} refusals asked of the policy again")
        print(f"varek_audit: hooks: tenant {meta.get('run_start', {}).get('tenant')}; prompts {hk.prompts}, "
              f"connection tests {hk.tests}, prompts refused {hk.prompts_refused}"
              + (f"; {hk.let_through} refused call(s) let through" if hk.dry else ""))
    if nargs or nhashed:
        print(f"varek_audit: MCP arguments: {nargs} call(s) decided on the arguments the policy names"
              + (f"; {nhashed} recorded as their digest" if nhashed else "")
              + (f"; {ncompared} by a rule that compares" if ncompared else ""))
    print(f"varek_audit: integrity: {integrity}")
    t0 = meta.get("run_start", {}).get("timestamp_ns")
    if isinstance(t0, int):
        import datetime
        when = datetime.datetime.fromtimestamp(t0 / 1e9, datetime.timezone.utc)
        print(f"varek_audit: run started {when.isoformat(timespec='seconds')} "
              f"(policy {meta['run_start'].get('policy_path')!r})")
    for pr in sec.shown():
        print(f"  PROBLEM {pr}")
    if hk.dry and not len(sec):
        more = getattr(hk, "unread_through", 0)                     # v1.60 step 3: refused before their call was read
        print(f"varek_audit: VERIFIED: DRY RUN, NOT ENFORCED ({hk.let_through} call(s) the policy refuses were "
              f"let through{f', and {more} request(s) refused unread' if more else ''})")
        return 3
    print(f"varek_audit: {'PASS' if not len(sec) else 'FAIL'}")
    return 0 if not len(sec) else 1


class LabelsCheck:
    """v1.46 step 3 (docs/security/v1.46-data-flow.md): the run's labels,
    replayed from the stream. Each `label` record must follow, at once (a
    checkpoint may come between), the decision that conferred it: an ALLOW,
    its certificate accepted, by an allow rule whose label= names the labels
    newly held, of a call that confers (an open that can read, a request, an
    MCP call); and each such decision must be followed by its label record
    (none dropped). Each decision names the set it was decided with
    (labels) and how many label records there were then (label_seq): the
    set must be the replay's at that point, and only a connect (recorded once
    dialed) may name an earlier point than the stream's. The replayed set is
    left on each record (_held) for the checks that ask the policy again
    (the certificates, refused requests, a connect's candidates, ...)."""

    CONFER = ("file.open", "net.request", "net.mcp")
    LATE = ("net.connect", "net.proxy")          # recorded once dialed

    def __init__(self, t, problems):
        self.t, self.p = t, problems
        self.sets = [0]                          # the set after k label records
        self.pending = None                      # the decision whose label record comes next
        self.n = 0                               # label records replayed
        self.acq = {}                            # v1.46 step 4: label bit -> the label record that brought it

    def _dropped(self):
        if self.pending is not None:
            seq, new = self.pending[0], self.pending[1]
            self.p.append(f"seq {seq}: an allowed call conferred {label_names(self.t, new)!r}, but no label record "
                          f"follows it (a label dropped)")
            self.pending = None

    def rec(self, r):
        self._dropped()
        held = self.sets[-1]
        r["_held"] = held
        seq = r.get("seq")
        if self.t is None:
            if any(k in r for k in ("labels", "label_seq", "cert_labels")):
                self.p.append(f"seq {seq}: a decision names labels, but the policy declares none")
            return
        ls, k = r.get("labels"), r.get("label_seq")
        lm = label_mask(self.t, ls)
        if lm is None or type(k) is not int:
            self.p.append(f"seq {seq}: a decision without the labels it was decided with (labels, label_seq)")
            return
        if not 0 <= k < len(self.sets):
            self.p.append(f"seq {seq}: a decision made after label record {k}, which the stream does not hold yet")
            return
        r["_held"] = self.sets[k]
        if lm != self.sets[k]:
            self.p.append(f"seq {seq}: a decision made with labels {ls!r}, but the replay gives "
                          f"{label_names(self.t, self.sets[k])!r} after {k} label record(s)")
        elif k < len(self.sets) - 1 and r.get("action") not in self.LATE:
            self.p.append(f"seq {seq}: a decision made with the labels of label record {k}, but the run held "
                          f"{label_names(self.t, held)!r} by then (fewer labels than the replay gives)")
        if ("cert_witness" in r) != ("cert_labels" in r) or \
                ("cert_labels" in r and label_mask(self.t, r["cert_labels"]) != lm):
            self.p.append(f"seq {seq}: a certificate whose labels (cert_labels) are not the decision's")
        # does it confer? as the Warden's lbl_confer
        gain = self.t["gain"].get(r.get("policy_line"), 0)
        if not gain or r.get("decision_final") != "ALLOW" or r.get("check") != "ok" or r.get("enforced") is False \
                or "cert_grant" in r or r.get("cert_defer") or r.get("action") not in self.CONFER:
            return
        if r["action"] == "file.open":
            fl = r.get("open_flags")
            if not isinstance(fl, str) or not fl.startswith("0x") or int(fl, 16) & 3 == 1:
                return                           # an open for writing only confers nothing
        new = gain & ~held
        if new:
            self.pending = (seq, new, r.get("policy_line"), r["action"], r.get("resolved"))

    def _proposal(self, e):
        """v1.46 step 4 (D6): a proposal names the labels it would release (the
        run's set as it is made, its grant's holding line) and the label
        records that brought each"""
        pid = e.get("id")
        held = self.sets[-1]
        text = e.get("proposal") if isinstance(e.get("proposal"), str) else ""
        hl = [ln[8:] for ln in text.splitlines() if ln.startswith("holding ")]
        if self.t is None:
            if "labels" in e or hl:
                self.p.append(f"proposal {pid!r}: names labels, but the policy declares none")
            return
        lm = label_mask(self.t, e.get("labels"))
        if lm is None or lm != held:
            self.p.append(f"proposal {pid!r}: labels {e.get('labels')!r}, but the run held "
                          f"{label_names(self.t, held)!r} when it was made")
            return
        if (hl[0] if len(hl) == 1 else "") != label_names(self.t, held) or len(hl) > 1:
            self.p.append(f"proposal {pid!r}: its grant's holding line is not the labels it releases "
                          f"({label_names(self.t, held) or 'none'})")
        want = [self.acq[k] for k in range(len(self.t["names"])) if held >> k & 1]
        if e.get("label_seqs") != want:
            self.p.append(f"proposal {pid!r}: label_seqs {e.get('label_seqs')!r}, but the label records that "
                          f"brought its labels are {want}")

    def ev(self, e):
        ev = e.get("event")
        if ev == "checkpoint":
            return
        if ev != "label":
            self._dropped()
            if ev == "step_up" and e.get("state") in ("proposed", "held") and isinstance(e.get("proposal"), str):
                self._proposal(e)
            return
        self.n += 1
        if self.t is None:
            self.p.append("a label record, but the policy declares no labels")
            return
        held = self.sets[-1]
        new, after = label_mask(self.t, e.get("labels")), label_mask(self.t, e.get("held"))
        pd, self.pending = self.pending, None
        if e.get("label_seq") != len(self.sets):
            self.p.append(f"label record {e.get('label_seq')!r}: not the next ({len(self.sets)}): one dropped or "
                          f"moved")
        if not new or new & held or after != held | new:
            self.p.append(f"label record {e.get('label_seq')!r}: labels {e.get('labels')!r} and held "
                          f"{e.get('held')!r} are not what it adds to {label_names(self.t, held)!r}")
        if pd is None or e.get("decision_seq") != pd[0]:
            self.p.append(f"label record {e.get('label_seq')!r}: no allowed call by a label= rule right before it "
                          f"(decision_seq {e.get('decision_seq')!r}) confers it")
        elif new != pd[1] or e.get("policy_line") != pd[2] or e.get("action") != pd[3] or e.get("object") != pd[4]:
            self.p.append(f"label record {e.get('label_seq')!r}: not what the call at seq {pd[0]} confers (its "
                          f"labels, rule, action or object)")
        for k in range(len(self.t["names"])):
            if (new or 0) >> k & 1:
                self.acq[k] = len(self.sets)
        self.sets.append(held | (new or 0))

    def finish(self):
        self._dropped()
        return self.n


# v1.36 (D9): the sections of the report's problems, in the order the checks
# find them (main's order before the audit read the stream once)
SECTIONS = (
    "integ_head", "integ_sigs", "integ_end", "integ_every", "integ_gaps", "integ_tail", "integ_aread",
    "integ_unanchored", "integ_anchor",
    "run", "testbuild", "phash", "prules", "pproxy", "plaunch", "execset", "popenas", "changes", "openas",
    "baseline", "dry_head", "dry_recs", "dry_dns", "dry_refused", "dry_tail", "hold_head", "hold", "grants", "plan",
    "noexec", "noexec_loop", "noexec_exec", "noexec_fail", "shared",
    "dns_head", "dns_syn", "dns_loop", "dns_tail", "dns_exc", "hostnames",
    "loop", "views", "certs", "cited", "others",
    "proxy_start", "trust", "handoff", "proxied", "dialed", "closes", "requests", "refreq",
    "hooks_head", "hooks", "hooks_tail",                                   # v1.55: after the certificates
    "pcreds", "cred_head", "cred_time", "cred_between", "cred_expiry", "cred_unrecorded", "cred_recs",
    "cred_events", "cred_closes", "cred_dns",
    "pident", "chain_head", "chain_settled", "chain_recs", "chain_results", "chain_ended", "chain_end",
    "reqplan", "pconf", "subjects", "tokens", "plabels", "labels",
    "launches_head", "launches_a", "launches_b", "launches_c", "launches_d", "launches_e", "launches_f",
    "launches_h",
    "end_proxy", "end_proxied", "end_ids")
SUB_MAX = 1024              # the sub-agents a run holds at once (warden_subagent.inc.c; v1.36 step 12)
PLAN_EVENTS_MAX = 1 << 16   # more plan records than a plan has steps is a problem; kept no further


def main(argv=None):
    ap = argparse.ArgumentParser(description="Re-check a VAREK verdict stream's certificates.")
    ap.add_argument("--policy", help="the policy file the Warden ran with (required to audit)")
    ap.add_argument("--checker", help="tools/vdp_cert_check (required to audit)")
    ap.add_argument("--allow-incomplete", action="store_true",
                    help="audit a stream with no run_end record")
    ap.add_argument("--require-fips", action="store_true",
                    help="v1.41: fail unless run_start, signed under the pinned key, says the stream's hashing "
                         "and signing were the host's FIPS provider's (a Defense build, or a host in FIPS mode)")
    ap.add_argument("--require-hardware-key", action="store_true",
                    help="v1.49: fail unless run_start, signed under the pinned key, says the signing key was held "
                         "in a device (a PKCS#11 token or a TPM), not in a key file")
    ap.add_argument("--allow-test-build", action="store_true",
                    help="audit a stream from the test-only fault-injected Warden (testing)")
    ap.add_argument("--pubkey", help="the Warden's signing public key (194 hex characters, P-384; 64 for an "
                    "Ed25519 key of v1.40 or earlier; or a .pub file from tools/varek_keygen): signatures must "
                    "verify under it")
    ap.add_argument("--key-chain", metavar="DIR", help="v1.49: a directory of key hand-overs (varek_keygen "
                    "--rotate): a stream signed by a key that a chain of valid hand-overs, each made before the run "
                    "began, reaches from --pubkey is relied on as --pubkey is")
    ap.add_argument("--node-keys", metavar="LIST", help="v1.36 (D10): the cluster's VarekNodeKey resources "
                    "(kubectl get vareknodekeys -o json): the stream must be signed by the key listed for its "
                    "node, and not one retired before the run began")
    ap.add_argument("--anchor", help="the Warden's --anchor file: the stream's signed records "
                    "must match it")
    ap.add_argument("--run", help="the run id the stream must carry (run_start's \"run\")")
    ap.add_argument("--plan", help="v1.35: the plan file the run was given: its SHA-256 must be the "
                    "one the plan gate (or the hold) recorded")
    def seconds(v):
        try:
            x = float(v)
        except ValueError:
            x = float("nan")
        if not (x >= 0 and x != float("inf")):
            raise argparse.ArgumentTypeError(f"{v!r}: expected a finite number of seconds >= 0")
        return x
    ap.add_argument("--max-anchor-delay", type=seconds, metavar="SECONDS",
                    help="fail if any record reached the anchor later than this after it was "
                         "written (needs a v1.16.2 receiver's receive times)")
    ap.add_argument("--clock-slack", type=seconds, default=5.0, metavar="SECONDS",
                    help="how far the anchor host's clock may run behind the Warden host's "
                         "(default 5): a record received earlier than that before it was written fails")
    ap.add_argument("--list-runs", action="store_true",
                    help="with --anchor: list every run the anchor holds, then exit")
    ap.add_argument("log", nargs="*", help="the verdict stream; v1.36: a stream the node agent rotated "
                    "is its segments, in order (NAME.jsonl, NAME.jsonl.2, ...)")
    a = ap.parse_args(argv)
    if a.pubkey and a.node_keys:
        ap.error("--pubkey and --node-keys each say which key to rely on: give one")
    if a.key_chain and not a.pubkey:
        ap.error("--key-chain follows hand-overs from the key --pubkey names: give --pubkey")
    if a.list_runs:
        if not a.anchor:
            ap.error("--list-runs needs --anchor")
        return list_runs(a.anchor)
    if not (a.policy and a.checker and a.log):
        ap.error("--policy, --checker and the verdict stream are required")

    sec = Problems(SECTIONS)
    meta = {}
    # what the checks need of the policy, as the checker reads it (each
    # failure reported where main reported it)
    # v1.24 review: whether the policy has host name rules is read from the
    # policy file (the checker's own parse), not taken from run_start.
    try:
        prules = policy_rules(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["prules"].append(f"checker failed on the policy's rules: {e}")
        prules = []
    rules = [[r["kind"], "a" if r["allow"] else "d", "n" if r["name"] else "-", r["mask"], r["value"], r.get("neg", False)]
             for r in prules]
    wild_policy = bool(policy_wildcards(prules))
    # v1.26: the proxy's ports (None: off); the stub also runs with the proxy
    # on and a host name rule
    try:
        proxy_ports = policy_proxy(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["pproxy"].append(f"checker failed on the policy's proxy directives: {e}")
        proxy_ports = None
    # v1.27: launches after the first decided (require warden 1.27)
    try:
        launches_policy = policy_launches(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["plaunch"].append(f"checker failed on the policy's launches: {e}")
        launches_policy = False
    try:
        openas_policy = policy_openas(a.checker, a.policy)          # v1.29
    except (OSError, ValueError) as e:
        sec["popenas"].append(f"checker failed on the policy's openas: {e}")
        openas_policy = False
    names_policy = any(r[0] == "h" and r[2] == "n" for r in rules)
    try:
        passthrough = policy_inspect(a.checker, a.policy)                 # v1.26.1
    except (OSError, ValueError):
        passthrough = None
    try:
        upstream = policy_upstream(a.checker, a.policy)               # section 5
    except (OSError, ValueError):
        upstream = None
    exact_hosts = {r["c"].rsplit(":", 1)[0] if _host_port(r["c"]) is not None else r["c"]
                   for r in prules if r["kind"] == "h" and r["name"] and not r["wild"]}
    cnotes = []                                                                            # v1.28
    try:
        pcreds, pcred_rules, pcred_auds = policy_credentials(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["pcreds"].append(f"checker failed on the policy's credentials: {e}")
        pcreds, pcred_rules, pcred_auds = [], {}, {}
    try:                                                                                   # v1.28.1
        ident = policy_identity(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["pident"].append(f"checker failed on the policy's identities: {e}")
        ident = ({}, {}, {}, False, {})
    try:                                                                                   # v1.31 (section 6)
        confined6, forl6 = policy_confined(a.checker, a.policy)
    except ValueError as e:
        sec["pconf"].append(f"checker failed: {e}")
        confined6, forl6 = {}, {}

    # the stream, once: each record goes to every check that reads it, then
    # is dropped
    res = Resolutions()
    delay = Delay()
    st = {"ndec": 0, "delaying": False}
    checks = {}
    plan_events = []

    def unread(line, e):
        """v1.36 step 11 (review): a record a check could not read fails the
        audit with a problem, not a traceback (and the other checks go on)"""
        sec["run"].append(f"line {line}: a record the audit cannot read ({type(e).__name__}: {e})")

    def feed(item):
        kind, rec, line = item[0], item[1], item[2]
        if kind == "dec":
            pos = st["ndec"]
            st["ndec"] += 1
            for c in checks["recs"]:
                try:
                    c(rec, pos, line)
                except (TypeError, ValueError, KeyError, AttributeError, IndexError) as e:
                    unread(line, e)
            return
        before = item[3]
        event = rec.get("event")
        if event == "resolution":
            res.add(rec)
        if event in ("plan_step", "plan_gate"):
            if len(plan_events) < PLAN_EVENTS_MAX:
                plan_events.append((before, rec))
            else:
                sec["plan"].append("more plan records than a plan has steps")
        for c in checks["evs"]:
            try:
                c(rec, before, line)
            except (TypeError, ValueError, KeyError, AttributeError, IndexError) as e:
                unread(line, e)

    def sealed(ndec):
        """a record that seals what came before it: what waited is audited"""
        for item in delay.take():
            feed(item)

    def rotated():
        """v1.36 (D9): the stream goes on in a segment it was not given"""
        nxt = f"{a.log[0]}.{len(a.log) + 1}"
        if all(p == f"{a.log[0]}.{k}" for k, p in enumerate(a.log[1:], 2)) and os.path.exists(nxt):
            print(f"varek_audit: note: the stream goes on in {nxt} (the node agent rotated it): give its "
                  f"segments in order")

    integ = Integrity(a, sec, sealed)
    tokens = TokenScan(sec["tokens"])
    run = None
    files = []
    try:
        for p in a.log:
            files.append(open(p, encoding="utf-8", errors="surrogateescape", newline="\n"))
        for item in _iter_log(files if len(files) > 1 else files[0], a.allow_incomplete, meta,
                              on_line=tokens.line, on_signed=integ.signed):
            if item[0] == "start":
                rs = item[1]
                run = rs.get("run")
                integ.start(rs, run)
                st["delaying"] = integ.mode == "signed" or \
                    (integ.chained and rs.get("log_pubkey") is None and bool(a.anchor))
                if rs.get("mode") == "hooks":                                  # v1.55: a hook run
                    checks.update(hooks_start_checks(a, meta, rs, run, sec, res, prules, rules, names_policy,
                                                     proxy_ports, launches_policy, openas_policy, pcreds,
                                                     pcred_rules, pcred_auds, cnotes))
                else:
                    checks.update(start_checks(a, meta, rs, run, sec, res, prules, rules, names_policy,
                                               proxy_ports, launches_policy, openas_policy, wild_policy,
                                               passthrough, upstream, exact_hosts, pcreds, pcred_rules,
                                               pcred_auds, cnotes, ident, confined6, forl6))
            elif item[0] in ("dec", "ev"):
                if st["delaying"]:
                    delay.put(item)
                else:
                    feed(item)
    except StreamError as e:
        rotated()
        print(f"varek_audit: FAIL: {e}")
        return 1
    finally:
        for fh in files:
            fh.close()
    meta["log"] = meta.pop("chain", None)
    complete = meta.get("run_end") is not None
    if not complete:
        rotated()
    warden = meta.get("_warden", "?")
    meta["plan_events"] = plan_events

    integrity = integ.finish(meta, complete)
    # v1.49: --require-hardware-key, believed as far as --require-fips is.
    skey = meta.get("run_start", {}).get("sign_key")
    if a.require_hardware_key:
        store = skey.get("store") if isinstance(skey, dict) else None
        if store not in ("pkcs11", "tpm2"):
            sec["integ_head"].append(f"--require-hardware-key: run_start says the stream was signed with "
                                     f"{'a key file' if store == 'file' else 'a key it does not say where it was held'}"
                                     f", not a key held in a device")
        if not integrity.startswith("signed") or "not pinned" in integrity:
            sec["integ_head"].append("--require-hardware-key: where run_start says the key was held is vouched for "
                                     "only by its signature under a pinned key (give --pubkey or --node-keys; the "
                                     "stream must be signed)")
    # v1.41: --require-fips. The provider run_start names is believed as far as
    # run_start's signature, under a key the caller pinned, vouches for it.
    cprov = meta.get("run_start", {}).get("crypto_provider")
    if a.require_fips:
        if cprov != "fips":
            sec["integ_head"].append(f"--require-fips: run_start says the stream's hashing and signing were the "
                                     f"{cprov or 'unrecorded'} provider's, not the host's FIPS provider's")
        if not integrity.startswith("signed") or "not pinned" in integrity:
            sec["integ_head"].append("--require-fips: the provider run_start names is vouched for only by its "
                                     "signature under a pinned key (give --pubkey or --node-keys; the stream "
                                     "must be signed)")
    if a.run and a.run != run:
        sec["run"].append(f"the stream is run {run}, not the run asked for ({a.run})")
    # An incomplete signed stream is audited only as far as its last signature:
    # the records after it could have been written by anyone.
    ndec_all = meta["ndecisions"]
    if not complete and "signed_through" in meta and meta["signed_through"] < ndec_all:
        dropped = ndec_all - meta["signed_through"]
        print(f"varek_audit: note: the last {dropped} decision record(s) follow the last "
              f"signature (the stream is incomplete); they are not audited")
        for item in delay.take():
            if item[0] == "ev":
                feed(item)
    else:
        for item in delay.take():
            feed(item)
    nrec = st["ndec"]
    if meta.get("run_start", {}).get("build") and not a.allow_test_build:
        sec["testbuild"].append(f"the stream comes from a test build ({meta['run_start']['build']}), "
                                f"not a Warden that may supervise a real agent")
    with open(a.policy, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    recorded = meta.get("run_start", {}).get("policy_sha256")
    if not recorded:
        sec["phash"].append("run_start has no policy_sha256 (a pre-v1.15 Warden): nothing to check against")
    elif recorded != digest:
        sec["phash"].append(f"the policy file hashes to {digest}, the Warden ran with {recorded}")
    if "hooks" in checks:                                                         # v1.55
        return report_hooks(a, meta, sec, checks, integrity, run, warden, complete, nrec, prules)
    return report(a, meta, sec, checks, integrity, run, warden, complete, nrec, prules, rules, proxy_ports,
                  launches_policy, openas_policy, wild_policy, names_policy, passthrough, upstream, cnotes)


def start_checks(a, meta, rs, run, sec, res, prules, rules, names_policy, proxy_ports, launches_policy,
                 openas_policy, wild_policy, passthrough, upstream, exact_hosts, pcreds, pcred_rules,
                 pcred_auds, cnotes, ident, confined6, forl6):
    """run_start read: the checks that read the records, each with what it
    needs of run_start and the policy"""
    k = {}
    k["execset"] = ExecSetScan()
    k["changes"] = ChangesCheck(openas_policy, sec["changes"])
    k["dry"] = DryCheck(rs, sec)
    k["hold"] = HoldCheck(rs, sec["hold_head"], sec["hold"])
    try:                                                                  # v1.42 step 6
        apv = policy_approvers(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["grants"].append(f"cannot read the policy's approver keys: {e}")
        apv = None
    k["apv"] = apv
    try:                                                                  # v1.42 step 7
        nt = policy_notify(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["grants"].append(f"cannot read the policy's notify= URLs: {e}")
        nt = None
    check_intent(rs, a.log, sec["grants"])                                # v1.42 step 7
    k["grants"] = GrantsCheck(run, sec["grants"], rs, apv, nt, prules)    # v1.42; v1.48 step 5: prules
    try:                                                                  # v1.27.1
        nx = check_noexec(meta, policy_rules(a.checker, a.policy), launches_policy, Section(), quiet=True)
    except (OSError, ValueError):
        nx = None
    k["noexec"] = NoexecLoop(nx, sec["noexec_loop"]) if nx is not None else None
    k["dns"] = DnsCheck(rs, a.checker, a.policy, prules, sec)                  # v1.25
    stub_policy = wild_policy or (proxy_ports is not None and any(
        r["kind"] == "h" and r["name"] and not r["wild"] for r in prules)) or \
        rs.get("mode") == "dry_run"                                     # v1.29: the stub runs in a dry run
    k["loop"] = MainLoop(a, meta, sec["loop"], sec["cited"], res, prules, rules, names_policy,
                         rs.get("mode") == "dry_run", stub_policy, stub_of(rs), proxy_ports, launches_policy,
                         openas_policy,
                         # v1.25 review: from 1.25 the Warden records the end of every grace
                         _version_at_least(rs.get("warden"), (1, 25)))
    k["loop"].grants = k["grants"]
    k["dialed"] = Spool()
    try:
        gateways = policy_gateways(a.checker, a.policy)                     # v1.43
    except (OSError, ValueError) as e:
        sec["proxied"].append(f"checker failed on the policy's gateways: {e}")
        gateways = frozenset()
    k["proxied"] = ProxiedCheck(res, sec["proxied"], k["dialed"], upstream, exact_hosts, passthrough, gateways)
    k["closes"] = ClosesCheck(sec["closes"])
    k["refused_req"] = Spool()
    k["mcp_args"] = Spool()                                                       # v1.48 step 3
    k["narrowed"] = Spool()                                                       # v1.48 step 4
    k["requests"] = RequestsCheck(prules, sec["requests"], k["refused_req"], gateways, k["mcp_args"], k["narrowed"])
    k["creds"] = CredentialsCheck(pcreds, pcred_rules, pcred_auds, rs, sec, cnotes,
                                  bool(apv and apv.get("issuers")))
    k["chain"] = ChainCheck(ident, rs, run, sec)
    k["subjects"] = SubjectsCheck(confined6, forl6, sec["subjects"])
    k["launches"] = LaunchesCheck(a.checker, a.policy, prules, rs, sec) if launches_policy and prules else None
    # v1.46 step 3: the run's labels, replayed first, so every check after it reads each record's set (_held)
    try:
        k["lt"] = policy_labels(a.checker, a.policy)
    except (OSError, ValueError) as e:
        sec["plabels"].append(f"checker failed on the policy's labels: {e}")
        k["lt"] = None
    k["labels"] = LabelsCheck(k["lt"], sec["labels"])
    k["loop"].lt = k["lt"]
    if k["launches"] is not None:
        k["launches"].lt = k["lt"]
    recs = [lambda r, pos, line: k["labels"].rec(r),
            lambda r, pos, line: k["execset"].rec(r),
            lambda r, pos, line: k["changes"].rec(r),
            lambda r, pos, line: k["dry"].rec(r),
            lambda r, pos, line: k["hold"].rec(r),
            lambda r, pos, line: k["grants"].rec(r),
            lambda r, pos, line: k["loop"].rec(r, pos),
            lambda r, pos, line: k["proxied"].rec(r, pos),
            lambda r, pos, line: k["closes"].rec(r, pos),
            lambda r, pos, line: k["requests"].rec(r, pos),
            lambda r, pos, line: k["creds"].rec(r, line),
            lambda r, pos, line: k["chain"].rec(r, line),
            lambda r, pos, line: k["subjects"].rec(r)]
    if k["noexec"] is not None:
        recs.append(lambda r, pos, line: k["noexec"].rec(r))
    if k["launches"] is not None:
        recs.append(lambda r, pos, line: k["launches"].rec(r))
    evs = [lambda e, before, line: k["labels"].ev(e),
           lambda e, before, line: k["execset"].ev(e),
           lambda e, before, line: k["grants"].ev(e),                     # v1.42
           lambda e, before, line: k["dry"].ev(e),
           lambda e, before, line: k["dns"].ev(e),
           lambda e, before, line: k["proxied"].ev(e),
           lambda e, before, line: k["closes"].ev(e, before),
           lambda e, before, line: k["requests"].ev(e),
           lambda e, before, line: k["creds"].ev(e, line),
           lambda e, before, line: k["chain"].ev(e, line)]
    if k["launches"] is not None:
        evs.append(lambda e, before, line: k["launches"].ev(e, before))
    k["recs"], k["evs"] = recs, evs
    return k


def report(a, meta, sec, k, integrity, run, warden, complete, nrec, prules, rules, proxy_ports,
           launches_policy, openas_policy, wild_policy, names_policy, passthrough, upstream, cnotes):
    """the checks' last parts, in main's order, and the report"""
    if not k:                                # no run_start: _iter_log refused the stream already
        return 1
    check_exec_set(meta, launches_policy, sec["execset"], k["execset"].boot, k["execset"].bad,
                   k["execset"].results)
    k["changes"].finish()
    nlabels = k["labels"].finish()                                       # v1.46 step 3
    check_open_as(meta, openas_policy, sec["openas"])                     # v1.29
    check_baseline(meta, a.policy, sec["baseline"])
    k["grants"].finish(complete)                                          # v1.42
    k["dry"].head(meta, sec["dry_head"])
    dry_run = k["dry"].finish(meta, sec["dry_tail"])
    plan_gate = check_plan_gate(meta, Count(nrec), sec["plan"], a.plan, complete)    # v1.35 step 7
    pa_note = check_plan_approval(meta, k.get("apv"), a.plan, sec["plan"])   # v1.42 step 6
    if pa_note:
        cnotes.append(f"plan approval: {pa_note}")
    try:
        check_noexec(meta, policy_rules(a.checker, a.policy), launches_policy, sec["noexec"])      # v1.27.1
        check_noexec_exec(meta, policy_rules(a.checker, a.policy), openas_policy, sec["noexec_exec"])  # v1.29
    except (OSError, ValueError) as e:
        sec["noexec_fail"].append(f"checker failed on the policy's rules: {e}")
    if wild_policy:
        check_shared_lists(meta, a, sec["shared"])
    questions, budget_hits = k["dns"].finish(meta)
    if (meta.get("run_start", {}).get("host_name_rules") is True) != names_policy:
        sec["hostnames"].append("run_start's host_name_rules does not match the policy file")
    loop = k["loop"]
    # v1.24 review: a view is served unless an explicit deny in the policy
    # holds on its path (and the open's flags): ask the checker which path
    # rules hold, in order.
    if len(loop.view_recs) and rules:
        ok, out, n, err = loop.view_recs.ask(a.checker, a.policy, "holds")
        if not ok or n != len(loop.view_recs):
            sec["views"].append(f"checker failed: {err.strip()}")
        else:
            for (seq, rule, resolved, flv), row in zip(loop.view_recs.contexts(), spool_words(out)):
                for i, r in enumerate(rules):
                    if i < len(row) and row[i] == "1" and r[0] == "p" and \
                            ((flv & int(r[3], 16)) == int(r[4], 16)) != r[5]:      # v1.46 step 5: r[5] a write clause
                        if r[1] != "a":                      # v1.42: or a step_up rule ('s')
                            sec["views"].append(f"seq {seq}: a {rule} served, but policy "
                                                f"rule {i} denies {resolved}")
                        break
    checked = 0
    if len(loop.certs) and not sec.before("certs"):
        ok, out, n, err = loop.certs.ask(a.checker, a.policy, "batch", k["grants"].files)   # v1.42
        if not ok:
            sec["certs"].append(f"checker failed: {err.strip()}")
        else:
            if n != len(loop.certs):
                sec["certs"].append("checker answered a different number of certificates")
            answers = (json.loads(l) for l in out if l.strip())
            for (seq, resolved), o in zip(loop.certs.contexts(), answers):
                checked += 1
                if o.get("check") != "ok":
                    sec["certs"].append(f"seq {seq}: certificate for {resolved!r} refused: {o.get('why')}")
    # v1.24: no earlier host rule holds on any other candidate of a connect
    # decided with names (the checker's own parse and matchers).
    if loop.nothers and not sec.before("others"):
        kq = subprocess.run([a.checker, a.policy, "kinds"], capture_output=True, text=True)
        kinds = kq.stdout.strip() if kq.returncode == 0 else ""
        if not kinds:
            sec["others"].append(f"checker failed: {kq.stderr.strip()}")
        elif len(loop.others):
            ok, out, n, err = loop.others.ask(a.checker, a.policy, "holds")
            if not ok or n != len(loop.others):
                sec["others"].append(f"checker failed: {err.strip()}")
            else:
                # v1.31: a rule's subject, by its policy line
                rline = [r["line"] for r in prules]
                for_lines = loop.for_lines
                for (seq, cr, ksub, c, held), row in zip(loop.others.contexts(), spool_words(out)):
                    early = [i for i in range(min(cr, len(row))) if kinds[i] == "h" and row[i] == "1"
                             and (for_lines.get(rline[i], 0) if i < len(rline) else 0) == ksub
                             and (i >= len(prules) or takes_part(loop.lt, prules[i], held))]     # v1.46 step 3
                    if early:
                        sec["others"].append(f"seq {seq}: rule {early[0]} holds on candidate "
                                             f"{c!r}, before the rule that decided the connect")
    # v1.26 (step 8): the proxy as run_start names it, and each hand-off as the policy decides
    check_proxy_start(meta, proxy_ports, sec["proxy_start"], policy_upstream(a.checker, a.policy),
                      passthrough is not None)
    check_trust(meta, passthrough, sec["trust"], prules, proxy_ports)
    if prules:
        check_handoff_rules(a.checker, a.policy, prules, loop.handoff_cands, sec["handoff"], k["lt"])
    # v1.26 (step 6): the Warden's decisions on what the proxy read
    proxied = k["proxied"].n
    if prules:
        check_dialed_denies(a.checker, a.policy, prules, k["dialed"], sec["dialed"], k["lt"])
    pcloses = k["closes"].finish(complete)                                              # step 7
    nreq = k["requests"].n                                                               # v1.26.1
    if nreq:
        check_refused_requests(a.checker, a.policy, prules, k["refused_req"], sec["refreq"], k["lt"])   # step 7
    nargs, nhashed, ncompared = check_mcp_arguments(a.checker, a.policy, k["mcp_args"], sec["refreq"],
                                                    prules)                                 # v1.48 step 3
    nnarrowed = check_narrowed(a.checker, a.policy, k["narrowed"], sec["refreq"])                # v1.48 step 4
    ncarried, nswap_refused, revoked = k["creds"].finish(complete)                     # v1.28
    per_sub = k["chain"].finish()                                                        # v1.28.1
    try:                                                                                   # v1.35 step 4b
        if policy_requires_plan(a.checker, a.policy) and not isinstance(meta.get("run_start", {}).get("hold"), dict):
            sec["reqplan"].append("the policy says `require plan`, and run_start holds the run to no plan")
    except (OSError, ValueError) as e:
        sec["reqplan"].append(f"checker failed on the policy's identities: {e}")
    nlaunch = nlaunch_refused = 0
    if k["launches"] is not None:                                                         # v1.27
        nlaunch, nlaunch_refused = k["launches"].finish(meta, complete, nrec)
    re_ = meta.get("run_end")
    if isinstance(re_, dict) and re_.get("proxy_failed") is True:                        # review
        sec["end_proxy"].append("run_end says the egress proxy exited or sent a malformed report as the run "
                                "ended: its open connections were not reported")
    if proxied and proxy_ports is None:
        sec["end_proxied"].append("proxied decisions, but the policy does not turn the proxy on")
    # v1.26: every connection id the Warden gave a hand-off is recorded once
    ids = loop.handoff_ids
    if complete and ids and not ids.is_range(1, len(ids)):
        sec["end_ids"].append(f"the hand-offs' connection ids are not 1 to {len(ids)}: one is missing")
    print(f"varek_audit: run {run} (Warden {warden}, {'complete' if complete else 'INCOMPLETE'}), "
          f"{nrec} records, {loop.authorized} authorized file opens, {loop.lookups} lookups, "
          f"{loop.connects} authorized connects, "
          f"{loop.views} host-name views, {loop.stubs} stub resolver connects, {loop.handoffs} proxy hand-offs, "
          f"{proxied} proxied decisions ({loop.proxied_ok} allowed), {pcloses} proxy closes, {nreq} inspected requests, "
          f"{nlaunch} launches allowed ({nlaunch_refused} refused), "
          f"{questions} stub questions ({budget_hits} over a budget), "
          f"{checked} certificates "
          f"re-checked, {loop.refused} refused in-line")
    if nargs or nhashed:                                                                  # v1.48 step 3
        print(f"varek_audit: MCP arguments: {nargs} call(s) decided on the arguments the policy names, each "
              f"object carrying exactly those" + (f"; {nhashed} recorded as their digest (record-args=hash), "
                                                   f"not decided again" if nhashed else "") +
              (f"; {nnarrowed} narrowed by their rule's drops and sets, each checked" if nnarrowed else "") +
              (f"; {ncompared} decided by a rule that compares, its comparisons and time matchers read again "
               f"here (v1.54)" if ncompared else ""))
    if k["lt"]:                                                                           # v1.46 step 3
        print(f"varek_audit: labels: {nlabels} label record(s) replayed; the run held "
              f"{label_names(k['lt'], k['labels'].sets[-1]) or 'none'} at its end")
    if k["creds"].creds or revoked:                                                       # v1.28
        print(f"varek_audit: credentials: {len(k['creds'].creds)} named, {ncarried} requests carried one, "
              f"{nswap_refused} swaps refused{', the run was revoked' if revoked else ''}")
    if per_sub is not None:                                                               # v1.28.1
        ob_ = meta.get("run_start", {}).get("on_behalf_of")
        u = ob_.get("user") if isinstance(ob_, dict) else None
        who = f"on behalf of {u.get('subject')} ({u.get('issuer')})" if isinstance(u, dict) else "no user"
        print(f"varek_audit: chain: {who}; sub-agents: {chain_summary(per_sub)}")
    if plan_gate is not None:                                                             # v1.35 step 7
        hold_ = meta.get("run_start", {}).get("hold")
        nout = k["hold"].nout
        nsteps = sum(1 for _, e in meta.get("plan_events", []) if e.get("event") == "plan_step" and
                     e.get("decision") != "HELD")
        nheld = sum(1 for _, e in meta.get("plan_events", []) if e.get("event") == "plan_step" and
                    e.get("decision") == "HELD")
        print(f"varek_audit: plan: {plan_gate.get('plan')} ({plan_gate.get('actions')} steps"
              f"{', SHA-256 ' + plan_gate['plan_sha256'] if isinstance(plan_gate.get('plan_sha256'), str) else ''}): "
              f"{plan_gate.get('verdict')}"
              f"{f', {nsteps} step(s) not SATISFIED' if nsteps else ''}"
              f"{f', {nheld} held for a person' if nheld else ''}; "
              f"{f'held to it, {nout} call(s) refused outside it' if isinstance(hold_, dict) and gate_passed(plan_gate) else 'to be held to it, but refused' if isinstance(hold_, dict) else 'not held to it'}")
    for n_ in cnotes:
        print(f"varek_audit: note: {n_}")
    print(f"varek_audit: integrity: {integrity}")
    skey = meta.get("run_start", {}).get("sign_key")
    if isinstance(skey, dict) and isinstance(skey.get("store"), str):                   # v1.49
        tok = skey.get("token") if isinstance(skey.get("token"), dict) else None
        where = {"file": "a key file", "pkcs11": "a PKCS#11 token", "tpm2": "a TPM"}.get(skey["store"], skey["store"])
        print(f"varek_audit: signing key: held in {where}"
              f"{' (' + ', '.join(str(tok.get(k, '')) for k in ('label', 'manufacturer', 'model', 'serial')) + ')' if tok else ''}"
              f"{', TCTI ' + str(skey.get('tcti')) if skey.get('tcti') else ''}"
              f"{'; required' if skey.get('hardware_required') is True else ''}")
    cprov = meta.get("run_start", {}).get("crypto_provider")
    if isinstance(cprov, str):                                                           # v1.41
        print(f"varek_audit: crypto provider: {cprov}"
              f"{' (the host FIPS 140-3 validated module)' if cprov == 'fips' else ''}")
    if isinstance(meta.get("run_start", {}).get("arch"), str):                          # v1.33.0
        print(f"varek_audit: architecture: {meta['run_start']['arch']}")
    t0 = meta.get("run_start", {}).get("timestamp_ns")
    if isinstance(t0, int):
        import datetime
        when = datetime.datetime.fromtimestamp(t0 / 1e9, datetime.timezone.utc)
        print(f"varek_audit: run started {when.isoformat(timespec='seconds')} "
              f"(policy {meta['run_start'].get('policy_path')!r})")
    for pr in sec.shown():
        print(f"  PROBLEM {pr}")
    # v1.29 (D10): a dry run that passes is verified and NOT ENFORCED, with
    # an exit code of its own, so a script that reads 0 as "enforced" cannot
    # mistake it
    if dry_run and not len(sec):
        nd = k["dry"].n
        print(f"varek_audit: VERIFIED: DRY RUN, NOT ENFORCED ({nd} call(s) the policy refuses were let through)")
        return 3
    print(f"varek_audit: {'PASS' if not len(sec) else 'FAIL'}")
    return 0 if not len(sec) else 1


if __name__ == "__main__":
    sys.exit(main())
