#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1500.sh — regression test for VAREK v1.50: a cap on a line's grants
# (docs/security/v1.50-grant-count.md). Built in steps; each step adds its
# section.
#
# Step 1, the grammar, in the procedure, the checker and the oracle (no
# Warden code but its refusal; no root):
#   1. max_count=N (1 to 1000000) and single_use on step_up rules, on defer
#      rules with escalate and on the `on unknown` line (D1), read the same
#      by the decision procedure (vdp_check), the certificate checker
#      (vdp_cert_check) and the cross-check's oracle: each form accepted by
#      all three, each line's cap the same in all three (`approvers`'s
#      rule-cap and unknown-cap lines; single_use is max_count=1 and more);
#      each malformed one refused by all three (0, over 1000000, a leading
#      zero, not a number, both on one line, one twice, on a defer rule
#      without escalate, on `on outside_plan`, on an allow or deny rule, on
#      `on unknown` before 1.50). Before 1.50 neither is an option, so a tool
#      named single_use (or max_count=2) is the name it was in 1.49. The
#      grammar is 1.50. The Warden refuses a policy naming a cap at load until
#      step 2 enforces it, and so does --oci-filter; it loads one without.
#      With the cross-check's requirements installed, its v1.50 fuzz stream (--fuzz-v150).
#
# Usage: ./test_v1500.sh   (from varek/v1_4, after `make warden tools/vdp_check tools/vdp_cert_check`)
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
VDP="$HERE/tools/vdp_check"
CERT="$HERE/tools/vdp_cert_check"
WARDEN="$HERE/warden"
fail=0
n=0
pass() { printf '  %-6s %s\n' PASS "$1"; n=$((n + 1)); }
flunk() { printf '  %-6s %s\n' FAIL "$1"; fail=1; }
skip() { printf '  %-6s %s\n' SKIP "$1"; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
oracle_caps() {   # the oracle's caps, as `approvers` prints them, or exit 1 if it refuses the policy
    python3 -c "
import sys; sys.path.insert(0, '$HERE/tools')
import smt_crosscheck as sc
try:
    sc.parse_policy(sys.argv[1])
except sc.PolicyError:
    sys.exit(1)
for ln, c in sc.parse_policy.caps:
    print(f'rule-cap {ln} {c}')
if sc.parse_policy.unknown_cap:
    print('unknown-cap %d %s' % sc.parse_policy.unknown_cap)" "$1" 2>/dev/null
}
caps() { grep -E '^(rule|unknown)-cap ' "$1" || true; }
# accepted NAME POLICY [WANT]: all three read it, each line's cap the same in
# all three (WANT, the caps as `approvers` prints them, `|` between lines)
accepted() {
    printf "$2" > "$T/a.txt"
    if "$VDP" "$T/a.txt" lint > "$T/a.out" 2>&1 && "$CERT" "$T/a.txt" digest > /dev/null 2>&1 &&
       oracle_caps "$T/a.txt" > "$T/a.o" && "$VDP" "$T/a.txt" approvers > "$T/a.ap" && "$CERT" "$T/a.txt" approvers > "$T/a.ac" &&
       cmp -s "$T/a.ap" "$T/a.ac" && caps "$T/a.ap" > "$T/a.p" && cmp -s "$T/a.p" "$T/a.o" &&
       { [ -z "${3+x}" ] || [ "$(tr '\n' '|' < "$T/a.p" | sed 's/|$//')" = "$3" ]; }; then
        pass "$1"
    else
        flunk "$1"; sed 's/^/        /' "$T/a.out"
        for f in ap ac o; do [ -s "$T/a.$f" ] && sed "s/^/        $f: /" "$T/a.$f"; done
    fi
}
# refused NAME POLICY [WHY]: all three refuse it (the procedure saying WHY)
refused() {
    printf "$2" > "$T/r.txt"
    local o; o="$("$VDP" "$T/r.txt" lint 2>&1)"
    if ! "$VDP" "$T/r.txt" lint > /dev/null 2>&1 && ! "$CERT" "$T/r.txt" digest > /dev/null 2>&1 &&
       ! oracle_caps "$T/r.txt" > /dev/null && { [ -z "${3:-}" ] || grep -q -- "$3" <<<"$o"; }; then pass "refused: $1"
    else flunk "refused: $1"; echo "        $o"; fi
}

R='require warden 1.50\n'
P='proxy inspect\nallow host t.example:443\n'
U='https://t.example/mcp'
S="step_up mcp $U tools/call"
D="defer mcp $U tools/call"
echo "== 1. the grammar =="
accepted "max_count=N on a step_up rule" "${R}${P}${S} send max_count=3\n" "rule-cap 4 3"
accepted "single_use on a step_up rule, among its options in any order" \
  "${R}${P}${S} send single_use approvers=ops mode=grant timeout=60\n" "rule-cap 4 single_use"
accepted "max_count=1 and max_count=1000000" "${R}${P}${S} a max_count=1\n${S} b max_count=1000000\n" \
  "rule-cap 4 1|rule-cap 5 1000000"
accepted "on a step_up path rule" "${R}step_up path /srv/x max_count=5\n" "rule-cap 2 5"
accepted "on a defer rule with escalate" "${R}${P}${D} send until=/run/varek/ok escalate max_count=2\n" "rule-cap 4 2"
accepted "... single_use" "${R}${P}${D} send single_use until=/run/varek/ok escalate\n" "rule-cap 4 single_use"
accepted "on the on unknown line" "${R}on unknown defer escalate scope=run max_count=4\nallow path /usr/ readonly\n" \
  "unknown-cap 2 4"
accepted "... single_use" "${R}on unknown defer escalate single_use\nallow path /usr/ readonly\n" "unknown-cap 2 single_use"
accepted "a rule with no cap prints none; one with prints only its own" \
  "${R}${P}${S} a\n${S} b max_count=7\n${S} c mode=hold\n" "rule-cap 5 7"
accepted "before 1.50 a tool named single_use is a name, as in 1.49" "require warden 1.48\n${P}${S} single_use\n" ""
accepted "... and max_count=2, and single_use before a step_up option" \
  "require warden 1.48\n${P}${S} max_count=2\n${S} single_use mode=hold\n" ""
accepted "... and on a defer rule" "require warden 1.48\n${P}${D} single_use until=/run/varek/ok\n" ""
refused "max_count=0" "${R}${P}${S} a max_count=0\n" "max_count= is 1 to 1000000"
refused "max_count=1000001" "${R}${P}${S} a max_count=1000001\n" "max_count= is 1 to 1000000"
refused "max_count=01 (a leading zero)" "${R}${P}${S} a max_count=01\n"
refused "max_count= (empty)" "${R}${P}${S} a max_count=\n"
refused "max_count=-1" "${R}${P}${S} a max_count=-1\n"
refused "max_count=x" "${R}${P}${S} a max_count=x\n"
refused "max_count=1.5" "${R}${P}${S} a max_count=1.5\n"
refused "single_use=1 (single_use takes no value)" "${R}${P}${S} a b single_use=1\n"
refused "max_count= and single_use on one line" "${R}${P}${S} a max_count=1 single_use\n" "give one of them"
refused "max_count= twice" "${R}${P}${S} a max_count=2 max_count=3\n" "an option given twice"
refused "single_use twice" "${R}${P}${S} a single_use single_use\n"
refused "a cap on a defer rule without escalate" "${R}${P}${D} a until=/run/varek/ok max_count=2\n" \
  "a defer rule takes grants only with escalate"
refused "... single_use" "${R}${P}${D} a single_use until=/run/varek/ok\n"
refused "a cap on an allow rule" "${R}${P}allow mcp $U tools/call a max_count=2\n"
refused "... on a deny rule" "${R}${P}deny mcp $U tools/call a single_use x\n"
refused "... on an allow path rule" "${R}allow path /srv/ max_count=2\n"
refused "on on outside_plan" "${R}on outside_plan defer single_use\n" "an outside_plan call is resolved by a plan extension"
refused "... max_count=" "${R}on outside_plan defer max_count=2\n"
refused "on on unknown before 1.50" "require warden 1.48\non unknown defer escalate max_count=2\n" \
  "need .require warden 1.50. before them"
refused "on on unknown deny" "${R}on unknown deny single_use\n"
refused "on unknown, max_count=0" "${R}on unknown defer escalate max_count=0\n"
refused "on unknown, both" "${R}on unknown defer escalate max_count=1 single_use\n"
refused "a cap on a step_up rule with a name, before 1.50 (no option: one token too many)" \
  "require warden 1.48\n${P}${S} send max_count=2\n"
refused "require warden 1.51 (the grammar is 1.50)" "require warden 1.51\n${P}" "requires Warden 1.51; this is 1.50"

# the Warden: caps are enforced from step 2, so a policy naming one is
# refused at load until then (its two readings of each cap compared first)
if [ -x "$WARDEN" ]; then
    printf "${R}${P}${S} send max_count=2\n" > "$T/w1.txt"
    o="$("$WARDEN" "$T/w1.txt" --check-startup 2>&1)"
    ! "$WARDEN" "$T/w1.txt" --check-startup > /dev/null 2>&1 &&
      grep -q "w1.txt:4: max_count= and single_use are not enforced by this Warden yet" <<<"$o" &&
      pass "the Warden refuses a step_up rule's cap at load until step 2" || flunk "the Warden on a rule's cap: $o"
    printf "${R}on unknown defer escalate single_use\nallow path /usr/ readonly\n" > "$T/w2.txt"
    o="$("$WARDEN" "$T/w2.txt" --check-startup 2>&1)"
    ! "$WARDEN" "$T/w2.txt" --check-startup > /dev/null 2>&1 &&
      grep -q "w2.txt:2: max_count= and single_use are not enforced by this Warden yet" <<<"$o" &&
      pass "... and the on unknown line's" || flunk "the Warden on unknown's cap: $o"
    o="$("$WARDEN" "$T/w1.txt" --oci-filter 2>&1)"
    ! grep -q '"defaultAction"' <<<"$o" && grep -q "refusing to start" <<<"$o" && pass "... and so does --oci-filter" ||
      flunk "--oci-filter: $o"
    printf "${R}${P}${S} send mode=hold\nallow path /usr/ readonly\n" > "$T/w3.txt"
    o="$("$WARDEN" "$T/w3.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && pass "... and loads a 1.50 policy without one" || flunk "the Warden on 1.50: $o"
    printf "require warden 1.48\n${P}${S} single_use\nallow path /usr/ readonly\n" > "$T/w4.txt"
    o="$("$WARDEN" "$T/w4.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && pass "... and a 1.48 one whose tool is named single_use" ||
      flunk "the Warden on a tool named single_use: $o"
else
    skip "the Warden's checks (no ./warden)"
fi

# the cross-check's v1.50 stream (tools/requirements-crosscheck.txt)
if python3 -c 'import z3' 2>/dev/null; then
    o="$(python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
         --fuzz-v150 200 --seed 150 --queries 20 2>&1)"
    grep -q "smt_crosscheck: PASS" <<<"$o" &&
      pass "the cross-check: $(grep -o 'v1.50 caps: .*' <<<"$o" | cut -c1-150)" ||
      { flunk "the cross-check's v1.50 stream"; tail -20 <<<"$o" | sed 's/^/        /'; }
else
    skip "the cross-check's v1.50 stream (its requirements not installed: pip install -r tools/requirements-crosscheck.txt)"
fi

echo
[ "$fail" = 0 ] && echo "test_v1500: PASS ($n checks)" || echo "test_v1500: FAIL"
exit "$fail"
