#!/bin/bash
# SPDX-License-Identifier: MIT
#
# gate_runs.sh: two small runs for the SecOps ship gate's three rules that
# `varek demo secops` raises no event for (README.md, "Checked in Google's
# development instance"). Synthetic: the agent is bash's builtins, reading
# files this script makes and connecting to a documentation address
# (203.0.113.50, TEST-NET-3), which the policy refuses.
#
#   label/  a run that reads a file labelled phi, then sends: the send is
#           refused while phi is held (varek_label_egress_refused), and a
#           file the policy denies is refused (varek_action_refused).
#   dry/    the same policy as a dry run: the denied file is let through
#           (varek_dry_run_let_through).
#   policy_changed.txt  label/'s policy with one line added: exporting
#           label/verdicts.log with it and --follow sends one event, the
#           audit's verdict, failed (varek_audit_failed).
#
# Usage, as root, from anywhere:  gate_runs.sh OUT_DIR
# Prints each run's ID. Needs the Warden built (make warden).
set -u
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
WARDEN="$HERE/warden"
OUT="${1:?usage: gate_runs.sh OUT_DIR}"
[ "$(id -u)" = 0 ] || { echo "gate_runs: run as root"; exit 2; }
[ -x "$WARDEN" ] || { echo "gate_runs: no Warden at $WARDEN (make -C $HERE warden)"; exit 2; }
[ -e "$OUT" ] && { echo "gate_runs: $OUT exists; give a new directory"; exit 2; }
mkdir -p "$OUT/files/phi" "$OUT/label" "$OUT/dry"
OUT="$(cd "$OUT" && pwd)"
echo "patient 0001: synthetic record" > "$OUT/files/phi/record.txt"
echo "synthetic: the policy denies this file" > "$OUT/files/closed.txt"
chmod 755 "$OUT" "$OUT/files" "$OUT/files/phi"; chmod 644 "$OUT/files/phi/record.txt" "$OUT/files/closed.txt"

cat > "$OUT/policy.txt" <<EOF
require warden 1.46
# gate_runs.sh: the SecOps ship gate's runs
label phi
allow path /usr/ readonly
allow path /lib readonly
allow path /lib64 readonly
allow path /etc/ld.so.cache readonly
allow path /etc/ld.so.preload readonly
allow path /etc/nsswitch.conf readonly
allow path /etc/passwd readonly
allow path /etc/group readonly
allow path /dev/tty
allow path $OUT/files/phi/ readonly label=phi
deny path $OUT/files/closed.txt
EOF
cp "$OUT/policy.txt" "$OUT/policy_changed.txt"
echo "allow path $OUT/files/closed.txt readonly" >> "$OUT/policy_changed.txt"

# The agent: bash's builtins only (no other program runs), from /, with no
# environment, so its decisions are the ones above.
agent=(/bin/bash --norc --noprofile -c)
cd /
env -i "$WARDEN" "$OUT/policy.txt" -- "${agent[@]}" \
    "read -r x < $OUT/files/phi/record.txt; read -r y < $OUT/files/closed.txt; exec 3<>/dev/tcp/203.0.113.50/443" \
    > "$OUT/label/agent.out" 2> "$OUT/label/verdicts.log"
echo "label: exit $? (1 expected: the agent's last call was refused)"
env -i "$WARDEN" "$OUT/policy.txt" --dry-run -- "${agent[@]}" "read -r y < $OUT/files/closed.txt && echo \"\$y\"" \
    > "$OUT/dry/agent.out" 2> "$OUT/dry/verdicts.log"
echo "dry: exit $? (0 expected: a dry run refuses nothing)"

python3 - "$OUT" <<'PY'
import json, sys
out = sys.argv[1]
def recs(name):
    return [json.loads(l) for l in open(f"{out}/{name}/verdicts.log", errors="replace") if l.startswith("{")]
lab, dry = recs("label"), recs("dry")
closed = f"{out}/files/closed.txt"
ok = [
    ("label: phi held", any(r.get("event") == "label" for r in lab)),
    ("label: the closed file refused", any(r.get("resolved") == closed and r.get("decision_final") == "DENY" for r in lab)),
    ("label: the send refused while phi was held",
     any(r.get("action") == "net.connect" and r.get("target") == "203.0.113.50:443" and r.get("decision_final") == "DENY"
         and r.get("labels") == "phi" for r in lab)),
    ("dry: the closed file let through",
     any(r.get("resolved") == closed and r.get("decision_final") == "DENY" and r.get("enforced") is False for r in dry)),
    ("dry: the agent read it (a directory above OUT_DIR the agent, nobody, can't enter would stop it)",
     "synthetic: the policy denies this file" in open(f"{out}/dry/agent.out").read()),
]
for what, good in ok:
    print(f"  {'ok  ' if good else 'NOT '} {what}")
print(f"label run: {lab[0].get('run')}")
print(f"dry run:   {dry[0].get('run')}")
print("gate_runs: " + ("PASS" if all(g for _, g in ok) else "FAIL"))
sys.exit(0 if all(g for _, g in ok) else 1)
PY
