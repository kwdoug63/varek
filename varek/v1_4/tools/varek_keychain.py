#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""varek_keychain.py: key hand-overs and the chain of them (v1.49, A9).

A hand-over (varek_keygen --rotate; varek_keyspec.h has the format) is seven
lines: VAREK-KEY-HANDOVER-1, old_key, new_key, time_ns, reason, old_sig,
new_sig. Both keys sign the first five lines: the old key vouches for the new
one, and the new one proves it is held.

Shared by the audit (varek_audit.py --key-chain) and the exporters that check
a stream's signatures themselves (varek_cyclonedx.py --key-chain), so both
follow one chain the same way. The signatures are verified through
varek_ed25519.verify_p384 (Python's `cryptography`, the host's OpenSSL).
"""

import hashlib
import os
import re

import varek_ed25519


HANDOVER_HDR = b"VAREK-KEY-HANDOVER-1\n"
_HO_FIELDS = ("old_key", "new_key", "time_ns", "reason", "old_sig", "new_sig")


def _handover(raw):
    """v1.49 step 3 (A9): a key hand-over (varek_keygen --rotate; the format is
    in varek_keyspec.h): exactly seven lines; both keys' signatures over the
    first five. (dict, None) or (None, why)."""
    if len(raw) > 2048 or not raw.startswith(HANDOVER_HDR) or not raw.endswith(b"\n"):
        return None, "not a key hand-over (its first line must be VAREK-KEY-HANDOVER-1)"
    lines = raw[len(HANDOVER_HDR):-1].split(b"\n")
    if len(lines) != 6:
        return None, "a key hand-over has seven lines"
    h = {}
    for name, line in zip(_HO_FIELDS, lines):
        n = name.encode()
        if not line.startswith(n + b" ") or len(line) == len(n) + 1:
            return None, "a key hand-over's lines must be old_key, new_key, time_ns, reason, old_sig, new_sig"
        h[name] = line[len(n) + 1:].decode("ascii", "replace")
    hexok = lambda v, mx: 0 < len(v) <= mx and len(v) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", v)
    if not (hexok(h["old_key"], 194) and hexok(h["new_key"], 194) and re.fullmatch(r"[1-9][0-9]{0,18}", h["time_ns"])
            and re.fullmatch(r"[ -~]{1,200}", h["reason"]) and hexok(h["old_sig"], 230) and hexok(h["new_sig"], 230)):
        return None, "a key hand-over's keys, time, reason or signatures are malformed"
    if h["old_key"] == h["new_key"]:
        return None, "a key hand-over must name two different keys"
    h["time_ns"] = int(h["time_ns"])
    body = raw[:len(raw) - len(lines[4]) - len(lines[5]) - 2]
    for who, sig in (("old", "old_sig"), ("new", "new_sig")):
        try:
            ok = varek_ed25519.verify_p384(bytes.fromhex(h[who + "_key"]), body, bytes.fromhex(h[sig]))
        except ValueError:
            ok = False
        if not ok:
            return None, ("the old key's signature does not verify (the old key did not vouch for the new one)"
                          if who == "old" else
                          "the new key's signature does not verify (the new key is not shown to be held)")
    h["sha256"] = hashlib.sha256(raw).hexdigest()
    return h, None


def _key_chain(path, first, t0):
    """v1.49 step 3 (A9): --key-chain DIR. The keys a chain of valid hand-overs
    in DIR, each made before the run began (t0), reaches from the pinned key
    first: {key hex: [hand-overs from first]}; and the hand-overs refused,
    with why ([(name, why)]); or (None, why)."""
    try:
        names = sorted(os.listdir(path))
    except OSError as e:
        return None, None, f"--key-chain {path}: {e.strerror}"
    good, refused = [], []
    for name in names:
        fp = os.path.join(path, name)
        try:
            if not os.path.isfile(fp) or os.path.islink(fp):
                continue
            with open(fp, "rb") as fh:
                raw = fh.read(4097)
        except OSError as e:
            refused.append((name, e.strerror))
            continue
        if not raw.startswith(HANDOVER_HDR):
            continue                         # not a hand-over: the directory may hold other files
        h, why = _handover(raw)
        if h is None:
            refused.append((name, why))
        elif not isinstance(t0, int) or h["time_ns"] >= t0:
            refused.append((name, "made after the run began"))
        else:
            h["name"] = name
            good.append(h)
    reach = {first: []}
    todo = [first]
    while todo:
        k = todo.pop(0)
        for h in sorted(good, key=lambda h: h["time_ns"]):
            if h["old_key"] == k and h["new_key"] not in reach:
                reach[h["new_key"]] = reach[k] + [h]
                todo.append(h["new_key"])
    return reach, refused, None
