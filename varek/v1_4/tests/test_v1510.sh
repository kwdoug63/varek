#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1510.sh — regression test for VAREK v1.51: a cap on a line's grants
# (docs/security/v1.51-grant-count.md). Built in steps; each step adds its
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
#      `on unknown` before 1.51). Before 1.51 neither is an option, so a tool
#      named single_use (or max_count=2) is the name it was in 1.50. The
#      grammar is 1.51. The Warden loads a policy naming caps (step 2), its two
#      readings of each agreeing, and so does --oci-filter. With the
#      cross-check's requirements installed, its v1.51 fuzz stream
#      (--fuzz-v151).
#
# Step 2, the cap enforced on grants:
#   2. Grants read by both parsers (D2, D3): under max_count=N a count of at
#      most N, and no grant with until alone; under single_use, count 1 and a
#      run named (so no standing grant, which names none); under an uncapped
#      rule every v1.42 form as before; the on unknown line's and a defer
#      rule's caps the same.
#   3. Under a real Warden (root): a standing grant past its rule's cap, with
#      until alone, or under single_use, refuses the start, naming the grant
#      and the rule; one of count 1 under max_count=1 allows its call once,
#      and the audit passes the run. D9: an expired standing grant beside a
#      valid one is skipped and recorded (grant_skipped, after run_start,
#      before any decision), the valid one allows its call, and the audit
#      passes the run; --grants-strict refuses the start, and an expired
#      grant that also fails its signature, names a run or passes its cap
#      still refuses it. Runtime approvals: pending shows each proposal's
#      cap; an approval narrowed past it is refused, with the cap in the
#      answer, and varek approve refuses it itself; one grant text approving
#      two proposals is joined under max_count=2 and a third approval of it
#      refused (v1.53: the proposals are held reads of one file, so one
#      text, with the proposals' own allow line, approves each, D4); under single_use a second approval of one text is refused,
#      and its call is allowed once. D7: an identity provider's approval of
#      a grant narrowed past the cap is refused once its token verifies (a
#      token over the grant as approved), and one as proposed approved.
#
# Step 3, a use's certificate (D5):
#   3. A use under a capped line's grant is recorded with cert_grant_use and
#      cert_grant_count, checked; the audit refuses a stream whose use is
#      numbered past the grant's count, whose count is raised, or which
#      leaves them out, for the checker's reasons.
#   4. The checker (vdp_cert_check batch, use=K/M): a use 1 to the grant's
#      count, of the grant's own count, under a capped line; refused past
#      the count, at 0, with another count, or left out; under an uncapped
#      line none, as in 1.50, and one given refused. (The procedure also
#      skips a grant past its line's cap, D4: defence in depth, as the parsers
#      refuse one before it.)
#
# Step 4, the audit and the exports (D6, D9):
#   3. The audit's own checks, on runs of section 3 and forgeries of them,
#      each re-chained: a use numbered other than its recount, or with a
#      count other than its grant's (the step 3 forgeries, which the audit
#      now refuses before it asks the checker); a grant's count raised past
#      the cap and re-signed with a pinned key, alone and with its use's count
#      changed to match; a grant with until alone inserted under the capped
#      line; the policy swapped for one with a higher cap; two uses of a
#      count 2 grant both numbered 1; a joined grant's record forged to
#      approve a third proposal past max_count=2; a merge forged into a
#      single_use run; a grant_skipped record whose until had not passed at
#      run_start, or after a decision; a call allowed under a skipped grant.
#      The audit passes each run as recorded: two uses of a count 2 grant,
#      two approvals joined within the cap, single_use, D9. (v1.51.0: a
#      joined grant used to its joined count, its uses numbered across both
#      approvals, and the audit passing it; numbered apart, refused. v1.53:
#      held reads, the first released at the first approval as use 1 of 1,
#      the second, joined, as use 2 of 2.)
#   5. The exports: OCSF's grant event carries the grant's count, its line's
#      max_count and single_use, an allowed call's event grant_use and
#      grant_count beside grant, and grant_skipped is an event of its own;
#      Sentinel's GrantUse, GrantCount, GrantMaxCount and GrantSingleUse and
#      SecOps' varek_grant_use, varek_grant_count, varek_max_count and
#      varek_single_use carry them, and Splunk's event. A run under a policy
#      with no cap (require warden 1.49) exports with none of them.
#
# Usage: sudo ./test_v1510.sh   (from varek/v1_4, after `make warden warden-proxy warden-secrets tools/vdp_check
#                                tools/vdp_cert_check tools/varek_keygen`; sections 3 and 5 are skipped without root)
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

R='require warden 1.51\n'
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
accepted "before 1.51 a tool named single_use is a name, as in 1.50" "require warden 1.48\n${P}${S} single_use\n" ""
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
refused "on on unknown before 1.51" "require warden 1.48\non unknown defer escalate max_count=2\n" \
  "need .require warden 1.51. before them"
refused "on on unknown deny" "${R}on unknown deny single_use\n"
refused "on unknown, max_count=0" "${R}on unknown defer escalate max_count=0\n"
refused "on unknown, both" "${R}on unknown defer escalate max_count=1 single_use\n"
refused "a cap on a step_up rule with a name, before 1.51 (no option: one token too many)" \
  "require warden 1.48\n${P}${S} send max_count=2\n"
refused "require warden 1.56 (the grammar is 1.55)" "require warden 1.56\n${P}" "requires Warden 1.56; this is 1.55"

# the Warden: caps are enforced from step 2, so it loads a policy naming
# them (its two readings of each cap compared first)
if [ -x "$WARDEN" ]; then
    printf "${R}${P}${S} send max_count=2\n${S} rm single_use\non unknown defer escalate max_count=3\nallow path /usr/ readonly\n" > "$T/w1.txt"
    o="$("$WARDEN" "$T/w1.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && ! grep -q "differently" <<<"$o" &&
      pass "the Warden loads a policy with caps, its two readings of them agreeing (step 2)" || flunk "the Warden on caps: $o"
    o="$("$WARDEN" "$T/w1.txt" --oci-filter 2>&1)"
    grep -q '"defaultAction"' <<<"$o" && pass "... and so does --oci-filter" || flunk "--oci-filter: $o"
    printf "require warden 1.48\n${P}${S} single_use\nallow path /usr/ readonly\n" > "$T/w4.txt"
    o="$("$WARDEN" "$T/w4.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && pass "... and a 1.48 one whose tool is named single_use" ||
      flunk "the Warden on a tool named single_use: $o"
else
    skip "the Warden's checks (no ./warden)"
fi

# the cross-check's v1.51 stream (tools/requirements-crosscheck.txt)
if python3 -c 'import z3' 2>/dev/null; then
    o="$(python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
         --fuzz-v151 200 --seed 150 --queries 20 2>&1)"
    grep -q "smt_crosscheck: PASS" <<<"$o" &&
      pass "the cross-check: $(grep -o 'v1.51 caps: .*' <<<"$o" | cut -c1-150)" ||
      { flunk "the cross-check's v1.51 stream"; tail -20 <<<"$o" | sed 's/^/        /'; }
else
    skip "the cross-check's v1.51 stream (its requirements not installed: pip install -r tools/requirements-crosscheck.txt)"
fi

echo "== 2. grants under a cap, in both parsers =="
# gok NAME LINE RULE BODY / gbad NAME LINE RULE BODY WHY: a grant under policy
# line LINE read by both parsers, or refused by both (the procedure saying WHY)
printf "${R}${P}${S} a max_count=2\n${S} b single_use\n${S} c\non unknown defer escalate max_count=1\n${D} d until=/run/varek/ok escalate max_count=1\n" > "$T/g.pol"
gtext() { printf "grant\nstep_up line $1\n$2\n$3" > "$T/g.txt"; }
gok() {
    gtext "$2" "$3" "$4"
    if "$VDP" "$T/g.pol" batch "$T/g.txt" < /dev/null > /dev/null 2>&1 && "$CERT" "$T/g.pol" grant "$T/g.txt" > /dev/null 2>&1
    then pass "$1"; else flunk "$1: $("$VDP" "$T/g.pol" batch "$T/g.txt" < /dev/null 2>&1 | head -1) / $("$CERT" "$T/g.pol" grant "$T/g.txt" 2>&1 | head -1)"; fi
}
gbad() {
    gtext "$2" "$3" "$4"
    local o; o="$("$VDP" "$T/g.pol" batch "$T/g.txt" < /dev/null 2>&1)"
    if ! "$VDP" "$T/g.pol" batch "$T/g.txt" < /dev/null > /dev/null 2>&1 && ! "$CERT" "$T/g.pol" grant "$T/g.txt" > /dev/null 2>&1 &&
       grep -q -- "$5" <<<"$o"; then pass "refused: $1"
    else flunk "refused: $1: $o / $("$CERT" "$T/g.pol" grant "$T/g.txt" 2>&1 | head -1)"; fi
}
FU="until 2030-01-01T00:00:00Z"
MA="allow mcp $U tools/call a"
gok  "max_count=2: count 1" 4 "$MA" "count 1\n"
gok  "... count 2, with until" 4 "$MA" "count 2\n$FU\n"
gbad "... count 3" 4 "$MA" "count 3\n" "count 3 past the rule's max_count 2 (line 4)"
gbad "... until alone (no count)" 4 "$MA" "$FU\n" "no count under line 4"
gok  "single_use: count 1 for a run (a runtime grant)" 5 "allow mcp $U tools/call b" "for run=0123456789abcdef0123456789abcdef\ncount 1\n"
gbad "... naming no run (a standing grant, for any run)" 5 "allow mcp $U tools/call b" "count 1\n" "line 5 is single_use"
gbad "... count 2" 5 "allow mcp $U tools/call b" "for run=0123456789abcdef0123456789abcdef\ncount 2\n" "past the rule's max_count 1"
gbad "... until alone" 5 "allow mcp $U tools/call b" "for run=0123456789abcdef0123456789abcdef\n$FU\n" "no count under line 5"
gok  "an uncapped rule: until alone, as in 1.42" 6 "allow mcp $U tools/call c" "$FU\n"
gok  "... count 1000000" 6 "allow mcp $U tools/call c" "count 1000000\n"
gok  "on unknown max_count=1: count 1" 7 "allow mcp $U tools/call z" "count 1\n"
gbad "... count 2" 7 "allow mcp $U tools/call z" "count 2\n" "past the rule's max_count 1 (line 7)"
gok  "a defer rule with escalate, max_count=1: count 1" 8 "allow mcp $U tools/call d" "count 1\n"
gbad "... until alone" 8 "allow mcp $U tools/call d" "$FU\n" "no count under line 8"

echo "== 3. under a real Warden (as root) =="
if [ "$(id -u)" != 0 ] || ! command -v setpriv > /dev/null || [ ! -x "$WARDEN" ]; then
    skip "section 3 needs root, setpriv and ./warden"
else
W="$T/w"; mkdir -p "$W/bin" "$W/data" "$W/k" "$W/g"; chmod 755 "$T" "$W" "$W/bin" "$W/data"; chmod 700 "$W/k"
for f in r s t; do echo "$f" > "$W/data/$f.csv"; chmod 644 "$W/data/$f.csv"; done
cat > "$W/bin/one.sh" <<'AG'
# one try at each file named; say what each got
for f in "$@"; do if read -r l < "$f"; then echo "$f: ok $l"; else echo "$f: no"; fi; done
AG
cat > "$W/bin/loop.sh" <<'AG'
# N rounds, a try at each file named a round, a quarter second apart
n="$1"; shift
for i in $(seq 1 "$n"); do
  for f in "$@"; do if read -r l < "$f"; then echo "$i $f: ok"; else echo "$i $f: no"; fi; done
  sleep 0.25
done
AG
# v1.53 (D4): readers of one file at once, each read held (mode=hold) until
# decided, so one call has several open proposals (a joined grant's case)
cat > "$W/bin/par.sh" <<'AG'
n="$1"; f="$2"
for i in $(seq 1 "$n"); do ( if read -r l < "$f"; then echo "$i $f: ok"; else echo "$i $f: no"; fi ) & sleep 0.3; done
wait
AG
cat > "$W/bin/apv.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode()); s.shutdown(socket.SHUT_WR)
out = b""
while True:
    b = s.recv(65536)
    if not b: break
    out += b
sys.stdout.write(out.decode())
PY
chmod 755 "$W/bin/"*
KG="$HERE/tools/varek_keygen"
groupadd -f vk1510 2>/dev/null
"$KG" "$W/k/ops" > /dev/null
KO="$(cat "$W/k/ops.pub")"
BASE="require warden 1.51\nallow path /usr/ readonly\nallow path /lib readonly\nallow path /lib64 readonly\nallow path /etc/ readonly\nallow path $W/bin/ readonly\nallow exec /usr/bin/sleep\nallow exec /usr/bin/seq\napprover key=$KO group=vk1510 name=ops1\n"
HB="$(printf '%b' "$BASE" | wc -l)"; L1=$((HB + 1))
U2="$(date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ)"; UP="$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)"
sgrant() {   # sgrant NAME TEXT: $W/g/NAME.grant, signed with ops
    printf '%b' "$2" > "$W/g/$1.grant"; rm -f "$W/g/$1.grant.sig"
    "$KG" --sign grant "$W/k/ops" "$W/g/$1.grant" > /dev/null
}
gclear() { rm -f "$W/g/"*; }
recs() { python3 -c "import json,sys; rs=[json.loads(l) for l in open(sys.argv[1]) if l.startswith('{')]; sys.exit(0 if $2 else 1)" "$1"; }
check() { if "${@:2}"; then pass "$1"; else flunk "$1"; fi; }
audit_ok() { python3 "$HERE/tools/varek_audit.py" --policy "$1" --checker "$CERT" "$2" > "$2.audit" 2>&1; }
refuse_start() {   # refuse_start LABEL POLICY WORDS [ARGS...]: a start with --grants $W/g refused, for its reason
    local lab="$1" pol="$2" words="$3"; shift 3
    "$WARDEN" "$pol" --grants "$W/g" "$@" -- /bin/true > "$W/rf.out" 2>&1
    if grep -q "refusing to start" "$W/rf.out" && grep -qF -- "$words" "$W/rf.out" && ! grep -q '"event":"run_start"' "$W/rf.out"
    then pass "refused at start: $lab"; else flunk "refused at start: $lab: $(grep warden "$W/rf.out" | tail -2)"; fi
}
GR="allow path exact $W/data/r.csv readonly"
printf "${BASE}step_up path $W/data/ approvers=vk1510 timeout=30 max_count=1\n" > "$W/m1.txt"
printf "${BASE}step_up path $W/data/ approvers=vk1510 timeout=30 single_use\n" > "$W/su.txt"

# standing grants under a cap
gclear; sgrant a "grant\nstep_up line $L1\n$GR\ncount 3\nuntil $U2\n"
refuse_start "a standing grant of count 3 under max_count=1 (the grant and the rule named)" "$W/m1.txt" "count 3 past the rule's max_count 1 (line $L1)"
gclear; sgrant a "grant\nstep_up line $L1\n$GR\nuntil $U2\n"
refuse_start "... one with until alone" "$W/m1.txt" "no count under line $L1"
gclear; sgrant a "grant\nstep_up line $L1\n$GR\ncount 1\n"
refuse_start "a standing grant under single_use" "$W/su.txt" "line $L1 is single_use"
gclear; sgrant a "grant\nstep_up line $L1\n$GR\ncount 1\nuntil $U2\n"
"$WARDEN" "$W/m1.txt" --grants "$W/g" -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv" "$W/data/r.csv" > "$W/s1.out" 2> "$W/s1.log"
SGID="$(sha256sum "$W/g/a.grant" | cut -c1-64)"
[ "$(grep -c 'r.csv: ok' "$W/s1.out")" = 1 ] && [ "$(grep -c 'r.csv: no' "$W/s1.out")" = 1 ] &&
  pass "a standing grant of count 1 under max_count=1: its call allowed once, the same call again refused" ||
  flunk "standing count 1: $(cat "$W/s1.out") / $(grep warden "$W/s1.log" | tail -2)"
check "... the first under the grant (cert_grant, checked), the second a proposal" recs "$W/s1.log" \
  "len([r for r in rs if r.get('cert_grant') == '$SGID' and r.get('decision_final') == 'ALLOW' and r.get('check') == 'ok']) == 1 and [r for r in rs if r.get('step_up') and r.get('decision_final') == 'DENY']"
audit_ok "$W/m1.txt" "$W/s1.log" && pass "... and the audit passes the run" || flunk "audit s1: $(grep PROBLEM "$W/s1.log.audit" | head -2)"
check "step 3 (D5): the use's record carries cert_grant_use 1 and cert_grant_count 1, checked" recs "$W/s1.log" \
  "[r for r in rs if r.get('cert_grant') == '$SGID' and r.get('cert_grant_use') == 1 and r.get('cert_grant_count') == 1 and r.get('check') == 'ok']"
sforge() {   # sforge LABEL LOG POLICY PYTHON WORDS: the audit fails the forged stream for its reason
    local lab="$1" log="$2" pol="$3" py="$4" words="$5"
    rm -f "$W/f.log"
    if ! (cd "$HERE/tests" && python3 v1270_forge.py "$log" "$W/f.log" "$py") > "$W/f.out" 2>&1; then
        flunk "forged: $lab (the forgery failed: $(tail -1 "$W/f.out"))"
    elif python3 "$HERE/tools/varek_audit.py" --policy "$pol" --checker "$CERT" "$W/f.log" > "$W/f.out" 2>&1; then
        flunk "forged: $lab (the audit passed it)"
    elif grep -qF -- "$words" "$W/f.out"; then pass "forged: $lab"
    else flunk "forged: $lab (not for its own reason: $(grep '^  PROBLEM' "$W/f.out" | head -2 | tr '\n' ' '))"; fi
}
UR="[r for r in recs if isinstance(r, dict) and r.get('cert_grant') == '$SGID'][0]"
# (from step 4 the audit's own recount refuses these first, so the checker,
# asked only of a stream whose grants hold, is not; section 4 asks it directly)
sforge "a use numbered 2 of a grant of count 1" "$W/s1.log" "$W/m1.txt" "$UR['cert_grant_use'] = 2" \
  "numbered 2; recounted from the stream, it is use 1"
sforge "a use's count raised to 2" "$W/s1.log" "$W/m1.txt" "$UR['cert_grant_count'] = 2" "names its count as 2; the grant's is 1"
sforge "a use under a capped line without its number" "$W/s1.log" "$W/m1.txt" "del $UR['cert_grant_use']; del $UR['cert_grant_count']" \
  "without its number and its grant's count"

# step 4 (D6): the audit's own checks of a capped line's grants and uses
GREC="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant' and r.get('id') == '$SGID'][0]"
mkdir -p "$W/fg"; chmod 755 "$W/fg"
fgrant() {   # fgrant NAME TEXT: $W/fg/NAME.grant, signed with ops (a pinned key); FID its id
    printf '%b' "$2" > "$W/fg/$1.grant"; rm -f "$W/fg/$1.grant.sig"
    "$KG" --sign grant "$W/k/ops" "$W/fg/$1.grant" > /dev/null
    FID="$(sha256sum "$W/fg/$1.grant" | cut -c1-64)"
}
retext() {   # retext NAME: python setting the grant record's text, id and signature to $W/fg/NAME.grant's, its uses to its id
    echo "g = $GREC; g['text'] = open('$W/fg/$1.grant').read(); g['id'] = '$FID'; g['sig'] = [l.split()[1] for l in open('$W/fg/$1.grant.sig') if l.startswith('sig ')][0]; [r.__setitem__('cert_grant', '$FID') for r in recs if isinstance(r, dict) and r.get('cert_grant') == '$SGID']"
}
check "... (a standing grant's sig is its .sig file's sig line, as the forgeries below write it)" recs "$W/s1.log" \
  "[r for r in rs if r.get('event') == 'grant' and r.get('id') == '$SGID'][0]['sig'] == [l.split()[1] for l in open('$W/g/a.grant.sig') if l.startswith('sig ')][0]"
fgrant up "grant\nstep_up line $L1\n$GR\ncount 2\nuntil $U2\n"
sforge "a grant's count raised past the cap, re-signed with a pinned approver key" "$W/s1.log" "$W/m1.txt" "$(retext up)" \
  "count 2, past line $L1's max_count 1"
sforge "... and its use's count changed to match it" "$W/s1.log" "$W/m1.txt" "$UR['cert_grant_count'] = 2; $(retext up)" \
  "count 2, past line $L1's max_count 1"
sigok() {   # no problem in the forged stream's audit but its cap's (any other printed)
    ! grep "signature does not verify\|no signature\|not the SHA-256 of its text\|recounted from the stream\|names its count" "$W/f.out" | sed 's/^/        /' | grep .
}
check "... its signature and id hold, and its use matches it: refused for the cap alone" sigok
fgrant uo "grant\nstep_up line $L1\nallow path exact $W/data/s.csv readonly\nuntil $U2\n"
sforge "a standing grant with until alone inserted under the capped line" "$W/s1.log" "$W/m1.txt" \
  "import copy; g = $GREC; h = copy.deepcopy(g); h.update(text=open('$W/fg/uo.grant').read(), id='$FID', file='uo.grant', sig=[l.split()[1] for l in open('$W/fg/uo.grant.sig') if l.startswith('sig ')][0]); recs.insert(recs.index(g) + 1, h)" \
  "no count, under line $L1, whose max_count=1 caps its grants"
check "... its signature and id hold: refused for the cap alone" sigok
printf "${BASE}step_up path $W/data/ approvers=vk1510 timeout=30 max_count=3\n" > "$W/m3.txt"
sforge "the policy swapped after the run for one with a higher cap" "$W/s1.log" "$W/m3.txt" "pass" "the policy file hashes to"
printf "${BASE}step_up path $W/data/ approvers=vk1510 timeout=30 max_count=2\n" > "$W/m2.txt"
gclear; sgrant a "grant\nstep_up line $L1\n$GR\ncount 2\nuntil $U2\n"
"$WARDEN" "$W/m2.txt" --grants "$W/g" -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv" "$W/data/r.csv" "$W/data/r.csv" > "$W/s2.out" 2> "$W/s2.log"
S2ID="$(sha256sum "$W/g/a.grant" | cut -c1-64)"
[ "$(grep -c 'r.csv: ok' "$W/s2.out")" = 2 ] && audit_ok "$W/m2.txt" "$W/s2.log" &&
  recs "$W/s2.log" "[r.get('cert_grant_use') for r in rs if r.get('cert_grant') == '$S2ID'] == [1, 2] and all(r.get('cert_grant_count') == 2 for r in rs if r.get('cert_grant') == '$S2ID')" &&
  pass "a standing grant of count 2 under max_count=2: two uses, numbered 1 and 2 of 2, and the audit passes the run" ||
  flunk "count 2: $(cat "$W/s2.out") / $(grep PROBLEM "$W/s2.log.audit" | head -2)"
sforge "two uses of one grant both numbered 1 (each within the checker's arithmetic)" "$W/s2.log" "$W/m2.txt" \
  "[r for r in recs if isinstance(r, dict) and r.get('cert_grant') == '$S2ID'][1]['cert_grant_use'] = 1" \
  "numbered 1; recounted from the stream, it is use 2"

# D9: an expired standing grant is skipped, not fatal
gclear; sgrant a "grant\nstep_up line $L1\n$GR\ncount 1\nuntil $U2\n"
sgrant old "grant\nstep_up line $L1\nallow path exact $W/data/s.csv readonly\ncount 1\nuntil $UP\n"
OLDID="$(sha256sum "$W/g/old.grant" | cut -c1-64)"
"$WARDEN" "$W/m1.txt" --grants "$W/g" -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv" "$W/data/s.csv" > "$W/d9.out" 2> "$W/d9.log"
grep -q "r.csv: ok" "$W/d9.out" && grep -q "s.csv: no" "$W/d9.out" &&
  grep -q "old.grant: its until ($UP) has passed: skipped" "$W/d9.log" &&
  pass "D9: an expired standing grant beside a valid one: the run starts, the valid grant allows its call, the expired one nothing" ||
  flunk "D9: $(cat "$W/d9.out") / $(grep warden "$W/d9.log" | tail -3)"
check "... recorded after run_start as grant_skipped (its id, file, why, until), before any decision" recs "$W/d9.log" \
  "[r for r in rs if r.get('event') == 'grant_skipped' and r['grant'] == '$OLDID' and r['file'] == 'old.grant' and r['why'] == 'until passed' and r['until'] == '$UP'] and next(k for k, r in enumerate(rs) if r.get('event') == 'run_start') < next(k for k, r in enumerate(rs) if r.get('event') == 'grant_skipped') < next(k for k, r in enumerate(rs) if 'decision_final' in r) and not [r for r in rs if r.get('cert_grant') == '$OLDID']"
audit_ok "$W/m1.txt" "$W/d9.log" && pass "... and the audit passes the run (step 4 checks the skip)" || flunk "audit d9: $(grep PROBLEM "$W/d9.log.audit" | head -2)"
SK="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant_skipped'][0]"
sforge "a grant_skipped record for a grant whose until had not passed at run_start" "$W/d9.log" "$W/m1.txt" "$SK['until'] = '$U2'" \
  "its until ($U2) had not passed at run_start"
sforge "a call recorded as allowed under a skipped grant" "$W/d9.log" "$W/m1.txt" \
  "[r for r in recs if isinstance(r, dict) and r.get('cert_grant') and r.get('decision_final') == 'ALLOW'][0]['cert_grant'] = '$OLDID'" \
  "which was skipped for its until (grant_skipped)"
sforge "a grant_skipped record after a decision" "$W/d9.log" "$W/m1.txt" \
  "s = $SK; recs.remove(s); recs.insert(recs.index([r for r in recs if isinstance(r, dict) and 'decision_final' in r][0]) + 1, s)" \
  "not right after run_start"
refuse_start "D9: with --grants-strict, an expired standing grant still refuses the start" "$W/m1.txt" "old.grant: its until has passed (--grants-strict)" --grants-strict
gclear; sgrant old "grant\nstep_up line $L1\nallow path exact $W/data/s.csv readonly\ncount 1\nuntil $UP\n"; sed -i 's/count 1/count 2/' "$W/g/old.grant"
refuse_start "D9: an expired grant that also fails its signature" "$W/m1.txt" "the signature does not verify"
gclear; sgrant old "grant\nstep_up line $L1\nallow path exact $W/data/s.csv readonly\nfor run=0123456789abcdef0123456789abcdef\ncount 1\nuntil $UP\n"
refuse_start "D9: ... that names a run" "$W/m1.txt" "a standing grant names no run"
gclear; sgrant old "grant\nstep_up line $L1\nallow path exact $W/data/s.csv readonly\ncount 2\nuntil $UP\n"
refuse_start "D9: ... that is past its rule's cap" "$W/m1.txt" "count 2 past the rule's max_count 1"
gclear

# runtime approvals under a cap
SOCK=""; RUN=""
lstart() {   # lstart POLICY OUT N FILES...: loop.sh under the Warden, in the background; SOCK and RUN
    local pol="$1" out="$2"; shift 2
    "$WARDEN" "$pol" -- /bin/bash "$W/bin/loop.sh" "$@" > "$out.out" 2> "$out.log" &
    WPID=$!
    SOCK=""; local k
    for k in $(seq 1 40); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && break
        sleep 0.25
    done
    RUN="$(basename "$SOCK" .sock)"
}
apv() { python3 -I "$W/bin/apv.py" "$SOCK" "$(printf '%b' "$1")"; }
lstartp() {  # lstartp POLICY OUT N FILE: par.sh under the Warden (N held reads of FILE); SOCK and RUN
    local pol="$1" out="$2"; shift 2
    "$WARDEN" "$pol" -- /bin/bash "$W/bin/par.sh" "$@" > "$out.out" 2> "$out.log" &
    WPID=$!
    SOCK=""; local k
    for k in $(seq 1 40); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && break
        sleep 0.25
    done
    RUN="$(basename "$SOCK" .sock)"
}
pline() {   # the open proposals' allow line (v1.53 D4: an approval keeps it)
    apv pending | python3 -c '
import json, sys
ps = [json.loads(l) for l in sys.stdin if l.startswith("{")]
ls = {x for p in ps if "proposal" in p for x in p["proposal"].split("\n") if x.startswith("allow ")}
print(ls.pop() if len(ls) == 1 else "")'
}
props() {   # props N: wait up to 10 s for N open proposals; their ids, one a line, by object
    local k
    for k in $(seq 1 40); do
        local o; o="$(apv pending | python3 -c '
import json, sys
ps = [json.loads(l) for l in sys.stdin if l.startswith("{")]
ps = [p for p in ps if p.get("id") and "proposal" in p]
for p in sorted(ps, key=lambda p: p["proposal"]): print(p["id"])' 2>/dev/null)"
        [ "$(grep -c . <<<"$o")" -ge "$1" ] && { echo "$o"; return 0; }
        sleep 0.25
    done
    return 1
}
LQ=$((HB))                                      # the step_up rule's line: no approver line in these
B2="$(printf '%b' "$BASE" | grep -v '^approver ')"
printf "%s\nstep_up path $W/data/ timeout=60 max_count=2 mode=hold\n" "$B2" > "$W/r2.txt"
printf "%s\nstep_up path $W/data/ timeout=60 single_use mode=hold\n" "$B2" > "$W/r1.txt"
LQ=$(( $(wc -l < "$W/r2.txt") ))
UN="$(date -u -d '+40 seconds' +%Y-%m-%dT%H:%M:%SZ)"
lstartp "$W/r2.txt" "$W/q2" 3 "$W/data/r.csv"
mapfile -t PR < <(props 3)
[ "${#PR[@]}" = 3 ] && pass "max_count=2: three reads of one file held, three proposals open" || flunk "proposals: ${PR[*]} / $(tail -3 "$W/q2.log")"
GL="$(pline)"
G="grant\nstep_up line $LQ\n$GL\nfor run=RUNID\ncount 1\nuntil $UN\n"
o="$(apv pending)"
grep -q '"max_count":2' <<<"$o" && ! grep -q '"single_use"' <<<"$o" && pass "... pending shows each one's cap (max_count 2)" || flunk "pending: $o"
GT="${G//RUNID/$RUN}"
o="$(apv "approve ${PR[0]}\n${GT//count 1/count 3}")"
grep -q "refused: grant:5: count 3 past the rule's max_count 2 (line $LQ)" <<<"$o" &&
  pass "an approval narrowed to count 3 is refused, with the cap in the answer" || flunk "count 3: $o"
printf '%b' "${GT//count 1/count 3}" > "$W/n3.grant"
o="$("$HERE/tools/varek" approve "$RUN" "${PR[0]}" --narrow "$W/n3.grant" 2>&1)"
grep -q "count 3 is past policy line $LQ's max_count 2" <<<"$o" && pass "... and varek approve refuses it itself, before sending" || flunk "varek approve: $o"
o1="$(apv "approve ${PR[0]}\n$GT")"; o2="$(apv "approve ${PR[1]}\n$GT")"; o3="$(apv "approve ${PR[2]}\n$GT")"
grep -q '^approved' <<<"$o1" && grep -q '^approved' <<<"$o2" &&
  grep -q "joined, its count 3 would pass the rule's max_count 2 (line $LQ)" <<<"$o3" &&
  pass "one grant text approving two proposals: joined (count 2) under max_count=2; a third approval of it refused" ||
  flunk "joined: $o1 / $o2 / $o3"
kill "$WPID" 2> /dev/null; wait "$WPID" 2> /dev/null
audit_ok "$W/r2.txt" "$W/q2.log" && pass "... and the audit passes the run, the two approvals joined within the cap" ||
  flunk "audit q2: $(grep PROBLEM "$W/q2.log.audit" | head -2)"
GJ="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant']"
sforge "... the joined grant's second record forged to approve a third proposal, past the cap" "$W/q2.log" "$W/r2.txt" \
  "import copy; g = $GJ[-1]; h = copy.deepcopy(g); h['proposal'] = '${PR[2]}'; recs.insert(recs.index(g) + 1, h)" \
  "joined, its count 3 past line $LQ's max_count 2"

# v1.51.0: the joined grant used. One text approved for two proposals is one
# grant (one id) of the two counts joined; its uses are numbered across both
# approvals, of the joined count, and the Warden's count, the audit's recount
# and the cap agree
lstartp "$W/r2.txt" "$W/q3" 2 "$W/data/r.csv"
mapfile -t PR < <(props 2)
UN="$(date -u -d '+40 seconds' +%Y-%m-%dT%H:%M:%SZ)"
GT="$(printf '%s' "grant\nstep_up line $LQ\n$(pline)\nfor run=$RUN\ncount 1\nuntil $UN\n")"
o1="$(apv "approve ${PR[0]}\n$GT")"; o2="$(apv "approve ${PR[1]}\n$GT")"
for k in $(seq 1 40); do [ "$(grep -c "r.csv: ok" "$W/q3.out" 2>/dev/null)" -ge 2 ] && break; sleep 0.25; done
sleep 1
kill "$WPID" 2> /dev/null; wait "$WPID" 2> /dev/null
nok="$(grep -c "r.csv: ok" "$W/q3.out")"
grep -q '^approved' <<<"$o1" && grep -q '^approved' <<<"$o2" && [ "$nok" = 2 ] &&
  pass "the joined grant (count 1, approved twice under max_count=2): its two counts used, two reads, no third" ||
  flunk "joined, used: $o1 / $o2 / $nok reads"
uses="$(python3 -c '
import json, sys
for l in open(sys.argv[1]):
    if not l.startswith("{"): continue
    r = json.loads(l)
    if "cert_grant_use" in r: print(r["cert_grant_use"], r["cert_grant_count"])' "$W/q3.log" | tr '\n' ' ')"
# (v1.53: held reads of one file, each released at its own approval: use 1
# of the count then, 1, and use 2 of the count the second approval joined, 2)
[ "$uses" = "1 1 2 2 " ] && pass "... the Warden numbers its uses across the grant: use 1 of 1, then, joined, use 2 of 2" ||
  flunk "the joined grant's uses as the Warden numbered them: $uses"
audit_ok "$W/r2.txt" "$W/q3.log" && pass "... and the audit passes the run, its recount the Warden's" ||
  flunk "audit q3: $(grep PROBLEM "$W/q3.log.audit" | head -3)"
sforge "... the joined grant's second use numbered as the old Warden did, 1 of 1 (each approval counted apart)" \
  "$W/q3.log" "$W/r2.txt" \
  "u = [r for r in recs if isinstance(r, dict) and 'cert_grant_use' in r][-1]; u['cert_grant_use'] = 1; u['cert_grant_count'] = 1" \
  "names its count as 1; the grant's is 2"

lstartp "$W/r1.txt" "$W/q1" 2 "$W/data/r.csv"
mapfile -t PR < <(props 2)
o="$(apv pending)"
grep -q '"max_count":1,"single_use":true' <<<"$o" && pass "single_use: pending shows it" || flunk "pending: $o"
UN="$(date -u -d '+40 seconds' +%Y-%m-%dT%H:%M:%SZ)"
G="grant\nstep_up line $LQ\n$(pline)\nfor run=RUNID\ncount 1\nuntil $UN\n"
GT="${G//RUNID/$RUN}"
o1="$(apv "approve ${PR[0]}\n$GT")"; o2="$(apv "approve ${PR[1]}\n$GT")"
grep -q '^approved' <<<"$o1" && grep -q "line $LQ is single_use, and this grant's text was approved already this run" <<<"$o2" &&
  pass "... the same grant text approving a second proposal is refused (one approval, one call)" || flunk "single_use twice: $o1 / $o2"
sleep 1
kill "$WPID" 2> /dev/null; wait "$WPID" 2> /dev/null
[ "$(grep -c 'r.csv: ok' "$W/q1.out")" = 1 ] && pass "... and its call is allowed once" || flunk "single_use calls: $(grep -c 'r.csv: ok' "$W/q1.out")"
audit_ok "$W/r1.txt" "$W/q1.log" && pass "... and the audit passes the run" || flunk "audit q1: $(grep PROBLEM "$W/q1.log.audit" | head -2)"
sforge "a v1.42 step 9 merge forged into a single_use run (the grant's text approving the second proposal too)" "$W/q1.log" "$W/r1.txt" \
  "import copy; g = $GJ[0]; h = copy.deepcopy(g); h['proposal'] = '${PR[1]}'; recs.insert(recs.index(g) + 1, h)" \
  "joined, under line $LQ, which is single_use"

# D7: an approval from an identity provider whose grant is past the cap,
# refused after its token verifies (test_v1470's stand-in provider)
WS="$HERE/warden-secrets"
if [ ! -x "$WS" ] || ! python3 -c 'import cryptography' 2> /dev/null; then
    skip "an approval from an identity provider (needs warden-secrets and Python's cryptography package)"
else
    A="$W/as"; mkdir -p "$A" "$W/p"; chmod 700 "$A"
    python3 "$HERE/tests/v1310_as.py" serve "$A" > "$A/as.log" 2>&1 &
    ASP=$!
    for _ in $(seq 100); do [ -s "$A/port" ] && break; sleep 0.1; done
    ISS="https://localhost:$(cat "$A/port")/oidc"
    printf 'oidc_ca = %s/ca.pem\n' "$A" > "$A/conf"; chmod 600 "$A/conf"
    { printf "%s\ntrust approver-issuer %s audience varek-approvals\n" "$B2" "$ISS"
      printf "step_up path %s/data/ approvers=idp:leads timeout=60 max_count=1\n" "$W"; } > "$W/i1.txt"
    LI="$(wc -l < "$W/i1.txt")"
    env -i PATH=/usr/bin:/bin timeout 120 "$WARDEN" "$W/i1.txt" --secrets-conf "$A/conf" -- \
        /bin/bash "$W/bin/loop.sh" 240 "$W/data/r.csv" > "$W/i1.out" 2> "$W/i1.log" &
    WPID=$!
    for _ in $(seq 80); do grep -q '"event":"step_up"' "$W/i1.log" 2> /dev/null && break; sleep 0.25; done
    RUN="$(grep -o '"event":"run_start","run":"[0-9a-f]*"' "$W/i1.log" | head -1 | grep -o '[0-9a-f]\{32\}')"
    SOCK="/run/varek-approve/$RUN.sock"
    python3 -I - "$W/i1.log" "$W/p" <<'PY'
import json, os, sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{") and '"event":"step_up"' in l:
        r = json.loads(l)
        open(os.path.join(sys.argv[2], "a.id"), "w").write(r["id"])
        open(os.path.join(sys.argv[2], "a.txt"), "w").write(r["proposal"])
        break
PY
    PA="$(cat "$W/p/a.id" 2> /dev/null)"
    sed 's/^count 1$/count 2/' "$W/p/a.txt" > "$W/p/a2.txt"
    nonce() { python3 -I -c 'import hashlib, sys
print(hashlib.sha256(b"varek-approval\0" + sys.argv[1].encode() + b"\0" + sys.argv[2].encode() + b"\0" + open(sys.argv[3], "rb").read()).hexdigest())' "$RUN" "$1" "$2"; }
    tok() {
        python3 "$HERE/tests/v1310_as.py" mint "$A" "$ISS" varek-approvals 300 \
          "{\"sub\": \"00u1abc\", \"email\": \"lee@example.test\", \"preferred_username\": \"lee\", \"groups\": [\"leads\"], \"nonce\": \"$1\"}"
    }
    say() {   # say ID TOKEN [TEXT FILE]: approve ID with the token (and the grant as approved), as uid 65533
        { printf 'approve %s idp-token -\n%s\n' "$1" "$2"; [ -n "${3:-}" ] && cat "$3"; } |
        timeout 20 setpriv --reuid=65533 --regid=65533 --clear-groups python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); s.shutdown(socket.SHUT_WR)
out = b""
while True:
    b = s.recv(4096)
    if not b:
        break
    out += b
print(out.decode().strip())' "$SOCK"
    }
    o="$(say "$PA" "$(tok "$(nonce "$PA" "$W/p/a2.txt")")" "$W/p/a2.txt")"
    grep -q "^refused: grant:[0-9]*: count 2 past the rule's max_count 1 (line $LI)" <<<"$o" &&
      pass "D7: an identity provider's approval of a grant past the cap is refused, its token verified (over the grant as approved)" ||
      flunk "IdP past the cap: $o"
    o="$(say "$PA" "$(tok "$(nonce "$PA" "$W/p/a.txt")")")"
    grep -q '^approved [0-9a-f]\{64\}$' <<<"$o" && pass "... and approved as proposed (count 1), by the same provider" || flunk "IdP as proposed: $o"
    kill "$WPID" "$ASP" 2> /dev/null; wait "$WPID" 2> /dev/null
fi

fi

echo "== 4. step 3: a use's certificate (D5) =="
printf 'require warden 1.51\nstep_up path /srv/data/ max_count=2\nstep_up path /srv/one/ single_use\nstep_up path /srv/free/\nstep_up path /srv/three/ max_count=3\n' > "$T/c.pol"
printf 'grant\nstep_up line 2\nallow path exact /srv/data/r.csv readonly\ncount 2\n' > "$T/c0.txt"
printf 'grant\nstep_up line 3\nallow path exact /srv/one/x readonly\nfor run=0123456789abcdef0123456789abcdef\ncount 1\n' > "$T/c1.txt"
printf 'grant\nstep_up line 4\nallow path exact /srv/free/y readonly\ncount 5\n' > "$T/c2.txt"
printf 'grant\nstep_up line 5\nallow path exact /srv/three/z readonly\ncount 1\n' > "$T/c3.txt"
hx() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }
o="$(printf 'path 0 %s\n' "$(hx /srv/data/r.csv)" | "$VDP" "$T/c.pol" batch "$T/c0.txt" "$T/c1.txt" "$T/c2.txt")"
grep -q '"verdict":"SATISFIED","rule":0,"line":2.*"grant":0,"grant_rule":0' <<<"$o" &&
  pass "a read under a capped line's grant: SATISFIED under it" || flunk "capped grant: $o"
cchk() { printf '%s\n' "$2" | "$CERT" "$T/c.pol" batch "$T/c0.txt" "$T/c1.txt" "$T/c2.txt" "$T/c3.txt"; }
cok()  { o="$(cchk "$1" "$2")"; grep -q '"check":"ok"' <<<"$o" && pass "checker accepts: $1" || flunk "checker accepts: $1: $o"; }
crej() { o="$(cchk "$1" "$2")"; grep -q '"check":"reject"' <<<"$o" && grep -qF -- "$3" <<<"$o" && pass "checker refuses: $1 ($3)" || flunk "checker refuses: $1: $o"; }
CR="$(hx /srv/data/r.csv)"; CX="$(hx /srv/one/x)"; CY="$(hx /srv/free/y)"; CZ="$(hx /srv/three/z)"
cok  "use 1 of 2 under max_count=2" "path 0 $CR 0 - grant=0:0:- use=1/2"
cok  "use 2 of 2" "path 0 $CR 0 - grant=0:0:- use=2/2"
crej "use 3 of 2" "path 0 $CR 0 - grant=0:0:- use=3/2" "the use's number is not 1 to the grant's count"
crej "use 0 of 2" "path 0 $CR 0 - grant=0:0:- use=0/2" "the use's number is not 1 to the grant's count"
crej "a count of 3 claimed for a grant of count 2" "path 0 $CR 0 - grant=0:0:- use=3/3" "the use's count is not the grant's"
crej "a use under a capped line with no number" "path 0 $CR 0 - grant=0:0:-" "without its number and the grant's count"
# v1.51.0: a text of count 1 approved for two (or three) proposals, joined: its uses numbered of the joined count
cok  "a joined grant: use 2 of 2, the text's count 1 approved twice" "path 0 $CZ 3 - grant=3:0:- use=2/2"
cok  "... use 3 of 3, approved three times, within max_count=3" "path 0 $CZ 3 - grant=3:0:- use=3/3"
crej "... a joined count of 4, past max_count=3" "path 0 $CZ 3 - grant=3:0:- use=1/4" "the grant's count passes its line's cap"
crej "... a count of 4 for a grant of count 2 under max_count=2 (joined, past the cap)" "path 0 $CR 0 - grant=0:0:- use=1/4" "the grant's count passes its line's cap"
cok  "single_use: use 1 of 1" "path 0 $CX 1 - grant=1:0:- use=1/1"
crej "... use 2 of 1" "path 0 $CX 1 - grant=1:0:- use=2/1" "the use's number is not 1 to the grant's count"
cok  "an uncapped line: no number, as in 1.50" "path 0 $CY 2 - grant=2:0:-"
crej "... a number under it" "path 0 $CY 2 - grant=2:0:- use=1/5" "a use's number under a line with no cap"
o="$(cchk x "path 0 $CY 2 - use=1/5")"
grep -q '"check":"error","why":"bad use"' <<<"$o" && pass "use= without grant= is a bad input line" || flunk "use without grant: $o"
o="$(cchk x "path 0 $CR 0 - grant=0:0:- use=1-2")"
grep -q '"check":"error","why":"bad use"' <<<"$o" && pass "... and use= not K/M" || flunk "use not K/M: $o"

echo "== 5. step 4: the exports (D6) =="
if [ ! -s "${W:-/nonexistent}/s1.log" ]; then
    skip "section 5 exports section 3's runs (root)"
else
ocsf() {   # ocsf POLICY LOG: LOG.ocsf, the run exported (its audit passed)
    python3 "$HERE/tools/varek_ocsf.py" --log "$2" --policy "$1" --checker "$CERT" > "$2.ocsf" 2> "$2.ocsf.err"
}
evs() {   # evs LOG.ocsf PYTHON: exit 0 if PYTHON holds, with ev (each event), v (each one's unmapped.varek), sen, so, spl
    python3 -c "
import json, sys
sys.path.insert(0, '$HERE/tools')
import varek_secops as so, varek_sentinel as sen, varek_splunk as spl
ev = [json.loads(l) for l in open(sys.argv[1])]
v = [e['unmapped']['varek'] for e in ev]
of = lambda name: [e for e in ev if e['unmapped']['varek'].get('event') == name]
sys.exit(0 if $2 else 1)" "$1"
}
if ocsf "$W/m1.txt" "$W/s1.log"; then
    check "OCSF, max_count=1: the grant event carries its count, its line's max_count and single_use (false)" evs "$W/s1.log.ocsf" \
      "[x for x in v if x.get('event') == 'grant' and x['grant'] == '$SGID' and x['count'] == 1 and x['max_count'] == 1 and x['single_use'] is False]"
    check "... the call allowed under it carries grant_use 1 and grant_count 1 beside grant" evs "$W/s1.log.ocsf" \
      "[x for x in v if x.get('grant') == '$SGID' and x.get('grant_use') == 1 and x.get('grant_count') == 1 and x.get('decision_final') == 'ALLOW']"
    check "... Sentinel: GrantUse, GrantCount on the call's row; GrantMaxCount, GrantSingleUse on the grant's" evs "$W/s1.log.ocsf" \
      "[r for r in map(sen.row, ev) if r.get('GrantUse') == 1 and r.get('GrantCount') == 1] and [r for r in map(sen.row, of('grant')) if r['GrantMaxCount'] == 1 and r['GrantSingleUse'] is False and r['GrantCount'] == 1]"
    check "... SecOps: varek_grant_use, varek_grant_count, varek_max_count, varek_single_use; Splunk's event carries them" evs "$W/s1.log.ocsf" \
      "[a for a in (so.udm(e)['additional'] for e in ev) if a.get('varek_grant_use') == '1' and a.get('varek_grant_count') == '1'] and [a for a in (so.udm(e)['additional'] for e in of('grant')) if a['varek_max_count'] == '1' and a['varek_single_use'] == 'false'] and [h for h in map(spl.hec_event, ev) if h['event']['unmapped']['varek'].get('grant_use') == 1]"
else
    flunk "OCSF export of the max_count=1 run: $(tail -2 "$W/s1.log.ocsf.err")"
fi
if ocsf "$W/r1.txt" "$W/q1.log"; then
    check "OCSF, single_use: the grant event's max_count 1 and single_use true; SecOps and Sentinel the same" evs "$W/q1.log.ocsf" \
      "[x for x in v if x.get('event') == 'grant' and x['max_count'] == 1 and x['single_use'] is True and x['count'] == 1] and [r for r in map(sen.row, of('grant')) if r['GrantSingleUse'] is True] and [a for a in (so.udm(e)['additional'] for e in of('grant')) if a['varek_single_use'] == 'true']"
else
    flunk "OCSF export of the single_use run: $(tail -2 "$W/q1.log.ocsf.err")"
fi
if ocsf "$W/m1.txt" "$W/d9.log"; then
    check "OCSF, D9: grant_skipped an event of its own (its grant, file, why and until), and in Sentinel and SecOps" evs "$W/d9.log.ocsf" \
      "[x for x in v if x.get('event') == 'grant_skipped' and x['grant'] == '$OLDID' and x['file'] == 'old.grant' and x['why'] == 'until passed' and x['until'] == '$UP'] and [r for r in map(sen.row, of('grant_skipped')) if r['EventName'] == 'varek.grant_skipped'] and [a for a in (so.udm(e)['additional'] for e in of('grant_skipped')) if a['varek_event'] == 'grant_skipped']"
else
    flunk "OCSF export of the D9 run: $(tail -2 "$W/d9.log.ocsf.err")"
fi
# a policy with no cap (require warden 1.49): its run exports as before, no field of v1.51's in any event
printf "$(sed 's/require warden 1.51/require warden 1.49/' <<<"$BASE")step_up path $W/data/ approvers=vk1510 timeout=30\n" > "$W/u.txt"
gclear; sgrant a "grant\nstep_up line $L1\n$GR\ncount 1\nuntil $U2\n"
"$WARDEN" "$W/u.txt" --grants "$W/g" -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv" > "$W/u.out" 2> "$W/u.log"
UID1="$(sha256sum "$W/g/a.grant" | cut -c1-64)"; gclear
if grep -q "r.csv: ok" "$W/u.out" && ocsf "$W/u.txt" "$W/u.log"; then
    check "a run with no cap (a 1.49 policy): its use unnumbered, no v1.51 field in any OCSF, Sentinel or SecOps event" evs "$W/u.log.ocsf" \
      "[x for x in v if x.get('grant') == '$UID1' and x.get('decision_final') == 'ALLOW'] and not [x for x in v if set(x) & {'grant_use', 'grant_count', 'max_count', 'single_use', 'count'}] and not [r for r in map(sen.row, ev) if [k for k in r if k.startswith('Grant')]] and not [a for a in (so.udm(e)['additional'] for e in ev) if set(a) & {'varek_grant_use', 'varek_grant_count', 'varek_max_count', 'varek_single_use'}]"
else
    flunk "the uncapped run: $(cat "$W/u.out") / $(tail -2 "$W/u.log.ocsf.err" 2> /dev/null)"
fi
fi

echo
[ "$fail" = 0 ] && echo "test_v1510: PASS ($n checks)" || echo "test_v1510: FAIL"
exit "$fail"
