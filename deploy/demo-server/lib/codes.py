# SPDX-License-Identifier: MIT
"""varek-demo-code: make, list and revoke the hosted demo's access codes.

  sudo varek-demo-code new --note "Acme, CISO"             one code: 5 runs, 7 days (the defaults)
  sudo varek-demo-code new --note "Conference" --count 20 --runs 3 --days 2
  sudo varek-demo-code list                                every code: its ID, note, runs, expiry, state
  sudo varek-demo-code revoke K7QM-2XRD-9FHW-TB4N          or by the ID `list` shows

`new` prints each code once, with a link that signs the visitor in. Only the
code's SHA-256 is kept, so it can't be shown again: send it, or make another.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import demo_common  # noqa: E402


def when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "-"


def main(argv=None):
    cfg = demo_common.load_config()
    p = argparse.ArgumentParser(prog="varek-demo-code", description="the hosted demo's access codes")
    sub = p.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new", help="make codes")
    n.add_argument("--note", default="", help="who it's for (kept with the code; shown by `list`)")
    n.add_argument("--runs", type=int, default=cfg["default_runs"], help="runs each code allows (default %(default)s)")
    n.add_argument("--days", type=float, default=cfg["default_days"], help="days until it expires (default %(default)s)")
    n.add_argument("--count", type=int, default=1, help="how many codes (default 1)")
    sub.add_parser("list", help="every code, and how much of it is used")
    r = sub.add_parser("revoke", help="stop a code at once")
    r.add_argument("code", help="the code, or the ID `list` shows")
    a = p.parse_args(argv)
    store = demo_common.Codes(cfg["state_dir"])

    if a.cmd == "new":
        if not (1 <= a.runs <= 100 and 0 < a.days <= 365 and 1 <= a.count <= 500):
            p.error("--runs 1 to 100, --days up to 365, --count 1 to 500")
        url = cfg["url"].rstrip("/")
        for _ in range(a.count):
            code = store.add(a.note, a.runs, a.days)
            print("%s   %s/?code=%s" % (code, url, code))
        print("(%d run%s each, until %s%s)" % (a.runs, "" if a.runs == 1 else "s", when(time.time() + a.days * 86400),
                                               ("; note: " + a.note) if a.note else ""), file=sys.stderr)
        return 0

    if a.cmd == "list":
        data = store.all()
        now = time.time()
        print("%-10s %-9s %-5s %-20s %-20s %s" % ("ID", "STATE", "RUNS", "EXPIRES", "LAST USED", "NOTE"))
        for h, rec in sorted(data.items(), key=lambda kv: kv[1]["created"]):
            print("%-10s %-9s %-5s %-20s %-20s %s" % (
                h[:8], demo_common.Codes.state(rec, now).replace(" ", "-"), "%d/%d" % (rec["used"], rec["runs"]),
                when(rec["expires"]), when(rec.get("last_used")), rec.get("note", "")))
        return 0

    if a.cmd == "revoke":
        rec = store.revoke(a.code)
        if rec is None:
            print("varek-demo-code: no such code (give the code, or 8 or more characters of its ID)", file=sys.stderr)
            return 1
        print("revoked%s" % ((": " + rec["note"]) if rec.get("note") else ""))
        return 0


if __name__ == "__main__":
    sys.exit(main())
