#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1480.sh — regression test for VAREK v1.48: an MCP call's arguments
# (docs/security/v1.48-mcp-arguments.md). Built in steps; each step adds its
# section.
#
# Step 1, the grammar and the decision, in the procedure, the checker and the
# oracle (no Warden code but its refusal; no root):
#   1. An mcp tools/call rule's `arg POINTER MATCHER` (=LITERAL, in [...],
#      range LO..HI, prefix "S", glob "P", absent; drop and set on allow
#      rules), `only` and `record-args=hash`, read the same by the decision
#      procedure (vdp_check), the certificate checker (vdp_cert_check) and the
#      cross-check's oracle: each form accepted by all three, the three
#      readings of its arguments identical (literals in their canonical
#      form); each malformed one refused by all three (before 1.48, on another
#      method, a pointer RFC 6901 or D2 refuses, a pointer twice, a ninth
#      matcher, a literal not printable ASCII or not JSON, an integer beyond
#      2^53, a value twice in a list, a bad range, an empty or malformed glob,
#      drop or set on a rule other than allow, an unknown matcher). Before
#      1.48 a tool named "only" or "arg" is a name, as it was. The grammar is
#      1.48. lint names each rule whose arguments constrain as not analysed
#      (until 1.52.0, which decides them: test_v1520.sh).
#      Calls with arguments (D4's object) decided as the plan says by the
#      procedure; the checker accepts each certificate and refuses claims the
#      arguments or an earlier rule defeat; its matchers agree. (Step 5: a
#      grant's arguments, below.) The Warden refuses a policy whose drops and
#      sets overlap at load, and so does --oci-filter. With z3: the cross-check's
#      v1.48 fuzz stream (--fuzz-v148), every reading, decision, certificate,
#      pointer set and object against the oracle.
#
# Step 2, warden-proxy's reading of a tools/call's arguments (no root):
#   2. NFC (mcp_nfc.c) as Python's unicodedata has it, on every assigned code
#      point and 100,000 combining sequences; the tables as
#      tools/gen_nfc_tables.py writes them from this Python, when its Unicode
#      is theirs, and otherwise holding every entry of the older version's
#      tables unchanged (Unicode's stability policy; RHEL 9's and Amazon
#      Linux 2023's Python have Unicode 13.0). The arguments read at pointers (mcp_args.c, after mj_call)
#      as Python's json reads them, NFC'd: 3,000 calls spelled at random
#      (escapes, whitespace, member order), with pointers into them and
#      beside them; each value written in canonical JSON by the Warden's
#      functions (vdp_mcp_json_str, vdp_mcp_json_canon) and read back the
#      same, numbers of 2^53 or beyond refused. 100,000 mutated bodies under
#      ASan and UBSan: no crash, and every body mj_call reads, ma_resolve
#      reads too. The pointers the Warden sends the proxy (every mcp rule's,
#      and their first tokens; over 64 refused).
#
# Step 3, calls decided on their arguments under a real Warden (root):
#   3. In gateway mode (v1.43), against the Ontology MCP stand-in: calls with
#      arguments allowed (=, in, prefix, range, glob, a value spelled with
#      escapes and spaces, 3.0 as 3) and refused (another value, absent, no
#      arguments, a member beyond `only`, out of range, the deny rule's
#      prefix first); arguments that are not an object, and a number of 2^53
#      or beyond, refused as mcp_arguments; a member named twice, unreadable.
#      The server gets exactly the allowed calls. Each record's object
#      carries the arguments, canonical; record-args=hash records their
#      SHA-256 and the base instead. The audit passes the run, each object
#      carrying exactly the pointers its rules name, and refuses each forgery
#      for its reason (a deny rule's pointer left out, a value changed, a
#      digest no rule asks for, a value a rule says to hash). The Warden
#      loads a policy naming arguments (its two readings agreeing), on a
#      step_up rule too (step 5).
#
# Step 4, MODIFY (D5), in the same run and in section 2:
#      drop and set narrow the body the server gets (a member dropped, one
#      set in place, one added); the record holds the object and the narrowed
#      one, and each narrowed body is reported (mcp_body), its SHA-256 the one
#      the server got; a set below a scalar is refused by the Warden
#      (mcp_modify), one below an array by the proxy, which says so. The audit
#      checks each narrowing by the checker's own reading, and refuses a
#      narrowed object changed, one left out, and a body report dropped. The
#      Warden loads a rule with drop and set, and refuses one whose drops and
#      sets overlap. Section 2: the proxy's narrowing (ma_rewrite) against
#      Python's dicts, each result read again as a call; the mutation fuzz
#      narrows each body it reads.
#
# Step 6, the exports (section 4): section 3's runs exported as OCSF, every
#      event valid OCSF 1.9.0; each call's arguments in api.request.data as
#      decided (decoded, in the object's order, absent members, other_members),
#      the digest alone for record-args=hash (the arguments in no event), a
#      narrowed call's narrowed form and the body sent (the SHA-256 the server
#      got), a body the proxy could not narrow (status Failure); SecOps'
#      varek_mcp_* fields and Sentinel's McpArguments and McpNarrowed; an
#      approved call's arguments and grant.
#
# Step 5, approvals carry arguments (D6), in section 1 (tests/v1480_grants.py)
# and section 3:
#      The proposal's arguments (vdp_mcp_grant_args): each pointer the
#      step_up rule names, as the call holds it (=LITERAL, a space as
#      \u0020, '"' and '\' escaped) or absent, and only; none for a value no
#      literal can be (a control byte, outside ASCII, over 128 bytes) or an
#      object or array member. Each proposal read by both C parsers as a
#      grant that allows the call it was made for and not another value, its
#      certificate's second half accepted by the checker. An approver's
#      narrowing (in, a first token, only) read by both; refused by both:
#      drop, set, record-args=, a pointer the step_up rule does not name,
#      arguments under `on unknown`. Live, in gateway mode: a step_up rule
#      refuses a call and proposes a grant naming its value (with a space and
#      quotes) and an absent member; `varek pending` shows them decoded;
#      approvals naming another pointer, or setting one, are refused; root
#      approves, and the same call is allowed once under it while another
#      value is refused and proposed with its own; an approver's line that
#      widens that one to a list is refused (from 1.53: an approval's allow
#      line is the proposal's, v1.53 D4), and approved as proposed, its value
#      is allowed once; a value no literal can be,
#      and a call whose arguments are recorded by their digest, are refused
#      with no proposal; notify='s post shows the arguments; the server gets
#      exactly the approved calls. The audit passes the run (each proposal
#      naming its call's arguments as D6 writes them, re-derived), and refuses
#      a proposal wider than its call and a call under the grant with another
#      value.
#
# Usage: ./test_v1480.sh   (from varek/v1_4, after `make warden warden-proxy warden-secrets warden-notify
#                           tools/vdp_check tools/vdp_cert_check tests/mcp_args_test`)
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
oracle_args() {   # the oracle's reading of the arguments, or exit 1 if it refuses the policy
    python3 -c "
import sys; sys.path.insert(0, '$HERE/tools')
import smt_crosscheck as sc
try:
    rules, rx = sc.parse_policy(sys.argv[1])
except sc.PolicyError:
    sys.exit(1)
out = sc.args_lines(rules)
if out:
    print('\n'.join(out))" "$1" 2>/dev/null
}
# accepted NAME POLICY [WANT]: all three read it, their readings of the
# arguments the same (and WANT, a line of them, among them)
accepted() {
    printf "$2" > "$T/a.txt"
    if "$VDP" "$T/a.txt" lint > "$T/a.out" 2>&1 && "$CERT" "$T/a.txt" digest > /dev/null 2>&1 &&
       oracle_args "$T/a.txt" > "$T/a.o" && "$VDP" "$T/a.txt" args > "$T/a.p" && "$CERT" "$T/a.txt" args > "$T/a.c" &&
       cmp -s "$T/a.p" "$T/a.c" && cmp -s "$T/a.p" "$T/a.o" && { [ -z "${3:-}" ] || grep -qxF -- "$(printf "$3")" "$T/a.p"; }; then
        pass "$1"
    else
        flunk "$1"; sed 's/^/        /' "$T/a.out"
        for f in p c o; do [ -s "$T/a.$f" ] && sed "s/^/        $f: /" "$T/a.$f"; done
    fi
}
# refused NAME POLICY [WHY]: all three refuse it (the procedure saying WHY)
refused() {
    printf "$2" > "$T/r.txt"
    local o; o="$("$VDP" "$T/r.txt" lint 2>&1)"
    if ! "$VDP" "$T/r.txt" lint > /dev/null 2>&1 && ! "$CERT" "$T/r.txt" digest > /dev/null 2>&1 &&
       ! oracle_args "$T/r.txt" > /dev/null && { [ -z "${3:-}" ] || grep -q -- "$3" <<<"$o"; }; then pass "refused: $1"
    else flunk "refused: $1"; echo "        $o"; fi
}
hx() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

R='require warden 1.48\n'
P='proxy inspect\nallow host t.example:443\n'
M='allow mcp https://t.example/mcp tools/call'
echo "== 1. the grammar and the decision =="
accepted "=LITERAL: a string, numbers, true, false, null" \
  "${R}${P}${M} search arg /q =\"x\" arg /n =1.50 arg /m =-0 arg /e =1e2 arg /b =true arg /f =false arg /z =null\n" \
  'arg\t4\t/n\teq\t1.5'
accepted "... literals in canonical form: \\\\u0041, \\\\/ and a space as \\\\u0020; -0 as 0, 1e2 as 100" \
  "${R}${P}${M} search arg /q =\"\\\\u0041\\\\/b\\\\u0020c\" arg /m =-0 arg /e =1e2\n" 'arg\t4\t/q\teq\t"A/b c"'
accepted "in [...]: strings and numbers, a comma inside a string" \
  "${R}${P}${M} search arg /mode in [\"fast\",\"a,b\",1,0.25,true]\n" 'arg\t4\t/mode\tin\t"fast"\t"a,b"\t1\t0.25\ttrue'
accepted "range LO..HI, to 2^53 - 1 either way" \
  "${R}${P}${M} search arg /limit range 1..50 arg /k range -9007199254740991..9007199254740991\n" \
  'arg\t4\t/k\trange\t-9007199254740991..9007199254740991'
accepted "prefix and glob (a path glob), absent" \
  "${R}${P}${M} fs_read arg /path prefix \"/srv/\" arg /name glob \"*.md\" arg /force absent\n" 'arg\t4\t/name\tglob\t*.md'
accepted "drop and set on an allow rule, only and record-args=hash" \
  "${R}${P}${M} search arg /debug drop arg /lang set \"en\" only record-args=hash\n" 'args\t4\tonly\thash'
accepted "deeper pointers, RFC 6901's ~0 and ~1, eight tokens, eight matchers" \
  "${R}${P}${M} x arg /a/b =1 arg /a~1b =2 arg /a~0b =3 arg /1/2/3/4/5/6/7/8 =4 arg /e =5 arg /f =6 arg /g =7 arg /h =8\n"
accepted "on deny, step_up and defer rules (their matchers), the name left out" \
  "${R}${P}deny mcp https://t.example/mcp tools/call arg /path prefix \"/etc\"\nstep_up mcp https://t.example/mcp tools/call rm arg /r =true mode=hold\ndefer mcp https://t.example/mcp tools/call x only until=/run/varek/ok\n"
accepted "a pointer of 256 bytes, a literal of 128 canonical bytes" \
  "${R}${P}${M} x arg /$(printf 'p%.0s' $(seq 255)) =\"$(printf 'a%.0s' $(seq 126))\"\n"
accepted "before 1.48 a tool named only or arg is a name, as it was" \
  "require warden 1.47\n${P}${M} only\n${M} arg\n"
refused "arg before 1.48" "require warden 1.47\n${P}${M} x arg /q =1\n" "need .require warden 1.48."
refused "only before 1.48 (after a name)" "require warden 1.47\n${P}${M} x only\n"
refused "arguments on tools/list" "${R}${P}allow mcp https://t.example/mcp tools/list arg /q =1\n" "on a tools/call rule only"
refused "... on tools/* (a method glob)" "${R}${P}allow mcp https://t.example/mcp tools/* x only\n"
refused "a pointer without '/'" "${R}${P}${M} x arg q =1\n" "a pointer is RFC 6901's"
refused "a pointer \"/\" (an empty token)" "${R}${P}${M} x arg / =1\n"
refused "a pointer with an empty token" "${R}${P}${M} x arg /a//b =1\n"
refused "a pointer to the array's end (\"-\")" "${R}${P}${M} x arg /a/- =1\n"
refused "'~' not before 0 or 1" "${R}${P}${M} x arg /a~2 =1\n"
refused "nine tokens" "${R}${P}${M} x arg /1/2/3/4/5/6/7/8/9 =1\n"
refused "a pointer of 257 bytes" "${R}${P}${M} x arg /$(printf 'p%.0s' $(seq 256)) =1\n"
refused "a pointer twice" "${R}${P}${M} x arg /q =1 arg /q =2\n" "a pointer is named once a rule"
refused "a ninth matcher" "${R}${P}${M} x arg /a =1 arg /b =1 arg /c =1 arg /d =1 arg /e =1 arg /f =1 arg /g =1 arg /h =1 arg /i =1\n" "at most 8"
refused "a literal outside printable ASCII (\\\\u00e9)" "${R}${P}${M} x arg /q =\"\\\\u00e9\"\n" "a literal is a JSON scalar"
refused "... a control character (\\\\n)" "${R}${P}${M} x arg /q =\"a\\\\nb\"\n"
refused "a number with a leading zero" "${R}${P}${M} x arg /q =01\n"
refused "1. (not JSON)" "${R}${P}${M} x arg /q =1.\n"
refused "NaN" "${R}${P}${M} x arg /q =NaN\n"
refused "1e999 (infinite)" "${R}${P}${M} x arg /q =1e999\n"
accepted "an integer of 2^53 - 1" "${R}${P}${M} x arg /q =9007199254740991 arg /r =-9007199254740991\n"
refused "an integer of 2^53" "${R}${P}${M} x arg /q =9007199254740992\n"
refused "2^53 + 1 (as a double it reads as 2^53)" "${R}${P}${M} x arg /q =9007199254740993\n"
refused "9007199254740991.5 (as a double it reads as 2^53)" "${R}${P}${M} x arg /q =9007199254740991.5\n"
refused "a literal of 129 canonical bytes" "${R}${P}${M} x arg /q =\"$(printf 'a%.0s' $(seq 127))\"\n"
refused "an unterminated string" "${R}${P}${M} x arg /q =\"x\n"
refused "an empty =" "${R}${P}${M} x arg /q =\n"
refused "in []" "${R}${P}${M} x arg /q in []\n"
refused "in [1,]" "${R}${P}${M} x arg /q in [1,]\n"
refused "in [1,1.0] (a value twice, canonically)" "${R}${P}${M} x arg /q in [1,1.0]\n" "a value given twice"
refused "in, seventeen values" "${R}${P}${M} x arg /q in [$(seq -s, 1 17)]\n" "at most 16"
refused "in without brackets" "${R}${P}${M} x arg /q in 1\n"
refused "range HI..LO" "${R}${P}${M} x arg /q range 5..1\n" "range LO..HI"
refused "range with a leading zero" "${R}${P}${M} x arg /q range 01..2\n"
refused "range of a fraction" "${R}${P}${M} x arg /q range 1.5..2\n"
refused "range to 2^53" "${R}${P}${M} x arg /q range 1..9007199254740992\n"
refused "prefix without quotes" "${R}${P}${M} x arg /q prefix /etc\n" "a JSON string"
refused "glob \"\"" "${R}${P}${M} x arg /q glob \"\"\n" "an empty pattern"
refused "glob \"[\"" "${R}${P}${M} x arg /q glob \"[\"\n"
refused "drop on a deny rule" "${R}${P}deny mcp https://t.example/mcp tools/call x arg /q drop\n" "on allow rules only"
refused "set on a step_up rule" "${R}${P}step_up mcp https://t.example/mcp tools/call x arg /q set 1 mode=hold\n"
refused "set without its literal" "${R}${P}${M} x arg /q set\n"
refused "an unknown matcher" "${R}${P}${M} x arg /q regex \"a.*\"\n" "a matcher is"
refused "arg without a matcher" "${R}${P}${M} x arg /q\n" "need: arg POINTER MATCHER"
refused "only twice" "${R}${P}${M} x only only\n" "only given twice"
refused "record-args=all" "${R}${P}${M} x record-args=all\n" "record-args=hash"
refused "record-args= twice" "${R}${P}${M} x record-args=hash record-args=hash\n"
refused "require warden 1.59 (the grammar is 1.58)" "require warden 1.59\n${P}" "requires Warden 1.59; this is 1.58"
printf "${R}${P}${M} search arg /q prefix \"a\"\n${M} search\n" > "$T/l.txt"
o="$("$VDP" "$T/l.txt" lint 2>&1)"
! grep -q "not decided" <<<"$o" && grep -q "3 rules, 0 can never fire$" <<<"$o" &&
  pass "lint: a rule whose arguments constrain is decided (since 1.52.0), and the rule after it" ||
  flunk "lint: $o"

# Decisions on D4's object: "<URL>#tools/call#<name>#" its segments, each
# with '&', then +N
cat > "$T/d.txt" <<'EOF'
require warden 1.48
proxy inspect
allow host t.example:443
deny mcp https://t.example/mcp tools/call fs_write arg /path prefix "/etc"
allow mcp https://t.example/mcp tools/call fs_write arg /path glob "/srv/**" arg /mode in ["append","create"] only
allow mcp https://t.example/mcp tools/call search arg /limit range 1..50 arg /debug absent
allow mcp https://t.example/mcp tools/call search arg /q drop
allow mcp https://t.example/mcp tools/list
EOF
B='https://t.example:443/mcp#tools/call#fs_write'; S='https://t.example:443/mcp#tools/call#search'
# OBJECT, the verdict and line, what it shows
cat > "$T/cases" <<EOF
$B#/mode="append"&/path="/srv/a/b"&+0	SATISFIED 5	a call the allow rule's matchers all take
$B#/mode="append"&/path="/etc/passwd"&+0	UNSATISFIED 4	the deny rule's prefix, first
$B#/mode="append"&/path="/srv/a/b"&+1	UNKNOWN -1	only: a member beyond the rule's
$B#/mode&/path="/srv/a"&+0	UNKNOWN -1	in: the member absent
$B#/mode="delete"&/path="/srv/a"&+0	UNKNOWN -1	in: a value not listed
$B	UNKNOWN -1	v1.31's object: rules whose arguments constrain hold on none
$B#/mode="append"&/path="\\/srv/a"&+0	UNKNOWN -1	a value not in canonical form: the part holds nothing
$B#/path="/srv/a"&/mode="append"&+0	UNKNOWN -1	segments out of order
$B#/mode="append"&/path="/srv/a"&	UNKNOWN -1	no +N
$S#/debug&/limit=10&/q="x"&+0	SATISFIED 6	range and absent
$S#/debug=true&/limit=10&/q?&+2	SATISFIED 7	absent refused; a rule whose arguments only drop holds
$S#/debug&/limit=51&/q="x"&+0	SATISFIED 7	range refused
$S	SATISFIED 7	v1.31's object: a rule that only drops holds
https://t.example:443/mcp#tools/list#x#junk	SATISFIED 8	a plain rule decides on the base (D8)
EOF
: > "$T/q"; while IFS=$'\t' read -r o w d; do echo "mcp 0 $(hx "$o")" >> "$T/q"; done < "$T/cases"
"$VDP" "$T/d.txt" batch < "$T/q" > "$T/res"
k=0
while IFS=$'\t' read -r o w d; do
    k=$((k + 1))
    r="$(sed -n "${k}p" "$T/res")"
    got="$(python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print(r["verdict"], r["line"])' "$r")"
    [ "$got" = "$w" ] && pass "decided: $d ($w)" || flunk "decided: $d: want $w, got $r"
done < "$T/cases"
# the certificates: the procedure's accepted; claims the arguments or an earlier rule defeat refused
q=($(cut -d' ' -f3 "$T/q"))
printf 'mcp 0 %s 2 g:\nmcp 0 %s 3 g:\nmcp 0 %s 4 g:\nmcp 0 %s 5 g:37-38\nmcp 0 %s 2 g:\nmcp 0 %s 4 g:\nmcp 0 %s 2 g:\n' \
  "${q[0]}" "${q[9]}" "${q[10]}" "${q[13]}" "${q[1]}" "${q[9]}" "${q[5]}" | "$CERT" "$T/d.txt" batch > "$T/c"
want='ok ok ok ok reject:arguments reject:earlier reject:arguments'
got="$(python3 -c '
import json, sys
out = []
for l in open(sys.argv[1]):
    r = json.loads(l)
    w = r.get("why", "")
    out.append(r["check"] + ("" if r["check"] == "ok" else ":arguments" if "arguments" in w else ":earlier" if "earlier" in w else ":" + w))
print(" ".join(out))' "$T/c")"
[ "$got" = "$want" ] && pass "the checker: the procedure's certificates accepted; claims its arguments or an earlier rule defeat refused" ||
  flunk "the checker: want $want, got $got"
printf '%s\n' "${q[0]}" "${q[5]}" "${q[10]}" "${q[13]}" | "$CERT" "$T/d.txt" holds > "$T/h"
[ "$(tr '\n' ' ' < "$T/h")" = "001000 000000 000010 000001 " ] && pass "the checker's matchers, rule by rule, on the objects" ||
  flunk "the checker's holds: $(tr '\n' ' ' < "$T/h")"

# step 5 (D6): a grant's arguments, in both C parsers: the proposal's, an
# approver's narrowing, and the forms refused
o="$(python3 "$HERE/tests/v1480_grants.py" "$VDP" "$CERT" "$T" 2>&1)"
while read -r l; do
    case "$l" in PASS\ *) pass "${l#PASS }";; FAIL\ *) flunk "${l#FAIL }";; *) flunk "v1480_grants.py: $l";; esac
done <<<"$o"

# the Warden: arguments are decided from step 3 (it loads a policy naming
# them, its two readings of each rule's arguments agreeing); drop and set
# rewrite them from step 4, so a policy naming them is refused until then
if [ -x "$WARDEN" ]; then
    cp "$T/d.txt" "$T/d2.txt"
    o="$("$WARDEN" "$T/d2.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && ! grep -q "read this rule differently" <<<"$o" &&
      pass "the Warden loads a policy naming arguments, its two readings of them agreeing (step 3)" || flunk "the Warden: $o"
    printf "${R}${P}${M} search arg /q drop arg /lang set \"en\"\n" > "$T/w4.txt"
    o="$("$WARDEN" "$T/w4.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && pass "... and one with drop and set (step 4)" || flunk "the Warden on drop: $o"
    printf "${R}${P}${M} search arg /opts drop arg /opts/x set 1\n" > "$T/w2.txt"
    o="$("$WARDEN" "$T/w2.txt" --check-startup 2>&1)"
    ! "$WARDEN" "$T/w2.txt" --check-startup > /dev/null 2>&1 && grep -q "one under the other: refusing to start" <<<"$o" &&
      pass "... and refuses a rule that narrows one pointer and another under it (their order would decide)" ||
      flunk "the Warden on overlapping drops: $o"
    printf "${R}${P}step_up mcp https://t.example/mcp tools/call rm arg /r =true mode=hold\n" > "$T/w3.txt"
    o="$("$WARDEN" "$T/w3.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" &&
      pass "... and one whose step_up rule names arguments (its grant names them: step 5)" || flunk "the Warden on step_up: $o"
    o="$("$WARDEN" "$T/w2.txt" --oci-filter 2>&1)"
    ! grep -q '"defaultAction"' <<<"$o" && grep -q "refusing to start" <<<"$o" && pass "... and so does --oci-filter" ||
      flunk "--oci-filter: $o"
    printf "${R}allow path /usr/ readonly\n" > "$T/w.txt"
    o="$("$WARDEN" "$T/w.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && pass "... and loads a 1.48 policy without them" || flunk "the Warden on 1.48: $o"
else
    skip "the Warden's checks (no ./warden)"
fi

# the cross-check's v1.48 stream (z3)
if python3 -c 'import z3' 2>/dev/null; then
    o="$(python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
         --fuzz-v148 60 --seed 148 --queries 40 2>&1)"
    grep -q "smt_crosscheck: PASS" <<<"$o" &&
      pass "the cross-check: $(grep -o 'v1.48 arguments: .*' <<<"$o" | cut -c1-150)..." ||
      { flunk "the cross-check's v1.48 stream"; tail -20 <<<"$o" | sed 's/^/        /'; }
else
    skip "the cross-check's v1.48 stream (no z3: pip install -r tools/requirements-crosscheck.txt)"
fi

echo "== 2. the proxy reads a call's arguments =="
MA="$HERE/tests/mcp_args_test"
if [ ! -x "$MA" ]; then
    skip "section 2 (make tests/mcp_args_test)"
else
    o="$(python3 "$HERE/tests/v1480_args_ref.py" "$MA" nfc 2>&1)"
    grep -q "^PASS" <<<"$o" && pass "NFC: $(sed 's/^PASS: //' <<<"$o")" || flunk "NFC: $o"
    want_v="$(sed -n 's/^#define MN_UNICODE_VERSION "\(.*\)"/\1/p' "$HERE/mcp_nfc_tables.h")"
    if [ "$(python3 -c 'import unicodedata; print(unicodedata.unidata_version)')" = "$want_v" ]; then
        python3 "$HERE/tools/gen_nfc_tables.py" | cmp -s - "$HERE/mcp_nfc_tables.h" &&
          pass "the NFC tables are as tools/gen_nfc_tables.py writes them (Unicode $want_v)" ||
          flunk "mcp_nfc_tables.h differs from what tools/gen_nfc_tables.py writes"
    else
        # another Unicode here: Unicode's stability policy keeps every entry
        # of the older version's tables, unchanged, in the newer one's
        o="$(python3 "$HERE/tools/gen_nfc_tables.py" | python3 -c '
import re, sys
def entries(t):
    out = {}
    for name in ("mn_ccc", "mn_dec", "mn_comp"):
        body = re.search(name + r"\[\d+\] = \{(.*?)\};", t, re.S).group(1)
        out[name] = set(re.findall(r"\{([^{}]*)\}", body))
    return out, re.search(r"MN_UNICODE_VERSION \"([0-9.]+)\"", t).group(1)
here, hv = entries(sys.stdin.read())
ours, ov = entries(open(sys.argv[1]).read())
key = lambda v: tuple(map(int, v.split(".")))
old, new = (here, ours) if key(hv) < key(ov) else (ours, here)
missing = {n: len(old[n] - new[n]) for n in old}
print(("same" if not any(missing.values()) else "DIFFERENT %s" % missing), hv, ov)' "$HERE/mcp_nfc_tables.h" 2>&1)"
        grep -q "^same " <<<"$o" &&
          pass "the NFC tables (Unicode $want_v) keep every entry of this Python's (Unicode $(cut -d' ' -f2 <<<"$o")), or this Python's keep theirs" ||
          flunk "the NFC tables against this Python's: $o"
    fi
    o="$(python3 "$HERE/tests/v1480_args_ref.py" "$MA" 3000 1480 "$VDP" 2>&1)"
    if ! grep -q "FAIL" <<<"$o" && [ "$(grep -c '^PASS' <<<"$o")" = 2 ]; then
        while read -r l; do pass "${l#PASS: }"; done <<<"$o"
    else flunk "the arguments read: $o"; fi
    o="$(python3 "$HERE/tests/v1480_args_ref.py" "$MA" rewrite 3000 1480 2>&1)"           # step 4
    grep -q "^PASS" <<<"$o" && pass "${o#PASS: }" || flunk "the narrowing (ma_rewrite): $o"
    o="$("$MA" fuzz 100000 2>&1)"
    grep -q ": PASS" <<<"$o" && pass "$(sed 's/^mcp_args_test: //; s/: PASS$//' <<<"$o")" || flunk "the mutated bodies: $(tail -3 <<<"$o")"
    printf "${R}${P}${M} x arg /q =1 arg /opts/x/y =2\n${M} y arg /path prefix \"/a\" arg /opts/z absent only\nallow mcp https://t.example/mcp tools/list\n" > "$T/pp.txt"
    o="$("$VDP" "$T/pp.txt" policy-pointers | tr '\n' ' ')"
    [ "$o" = "/opts /opts/x/y /opts/z /path /q " ] &&
      pass "the pointers the Warden sends the proxy: every mcp rule's, and their first tokens, sorted ($o)" ||
      flunk "policy-pointers: $o"
    { printf "${R}${P}"; for i in $(seq 0 8); do printf "${M} t$i"; for j in $(seq 0 7); do printf " arg /p$i/q$j =1"; done; printf "\n"; done; } > "$T/pp2.txt"
    o="$("$VDP" "$T/pp2.txt" policy-pointers)"
    [ "$o" = "over" ] && pass "... more than 64 in all: over (the Warden refuses to start)" || flunk "policy-pointers over 64: $o"
fi

echo "== 3. calls decided on their arguments, under a real Warden (gateway mode) =="
WP="$HERE/warden-proxy"
WS="$HERE/warden-secrets"
if [ "$(id -u)" != 0 ] || [ ! -x "$WARDEN" ] || [ ! -x "$WP" ] || [ ! -x "$WS" ] || ! command -v openssl > /dev/null; then
    skip "section 3 (needs root, the warden, warden-proxy, warden-secrets and openssl)"
else
    X="$(mktemp -d /tmp/varek_v1480.XXXXXX)"; chmod 755 "$X"
    SRV=""
    trap 'kill $SRV 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $T $X" || rm -rf "$T" "$X"' EXIT
    HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
    PS=$(python3 "$HERE/tests/free_port.py")
    ( cd "$X" &&
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tca.key -out tca.pem -days 2 \
          -subj "/CN=VAREK v1.48 test root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" &&
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout s.key -out s.csr -subj "/CN=omcp.example.com" &&
      printf 'subjectAltName=DNS:omcp.example.com\nextendedKeyUsage=serverAuth\n' > s.ext &&
      openssl x509 -req -in s.csr -CA tca.pem -CAkey tca.key -CAcreateserial -out s.pem -days 1 -extfile s.ext ) > "$T/certs.log" 2>&1
    cat "$(python3 -c 'import ssl; print(ssl.get_default_verify_paths().openssl_cafile)')" "$X/tca.pem" > "$X/bundle.pem"
    chmod 644 "$X"/*.pem
    TOKV="omcp-token-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf '%s\n' "$TOKV" > "$X/tok"; chmod 600 "$X/tok"
    python3 "$HERE/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS" --token "$TOKV" --log "$T/got.jsonl" \
        --tls "$X/s.pem" "$X/s.key" > "$T/srv.log" 2>&1 &
    SRV=$!
    DP=$(python3 "$HERE/tests/free_port.py")
    printf '{"omcp.example.com": {"ttl": 30, "a": ["%s"]}}\n' "$HOSTIP" > "$T/zone.json"
    python3 "$HERE/tests/dns_test_server.py" --port "$DP" --zone "$T/zone.json" --log "$T/q.log" --ready "$T/ready" > /dev/null 2>&1 &
    SRV="$SRV $!"
    for _ in $(seq 50); do
        [ -e "$T/ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $PS), 0.2)" 2>/dev/null && break
        sleep 0.1
    done
    cp "$HERE/tests/v1480_args_agent.py" "$X/agent.py"; chmod 644 "$X/agent.py"
    U="https://omcp.example.com:$PS/mcp/app1"
    POL="$T/args.policy"
    {
        printf 'require warden 1.48\nproxy on\nproxy ports 80 %s\ncredential tok from file:%s/tok\n' "$PS" "$X"
        printf 'mcp gateway %s\nallow host omcp.example.com:%s\n' "$U" "$PS"
        printf 'allow mcp %s initialize credential=tok\n' "$U"
        printf 'allow mcp %s notifications/initialized credential=tok\n' "$U"
        printf 'allow mcp %s tools/call search-osdk-todo-task arg /project_id ="p1" credential=tok\n' "$U"
        printf 'allow mcp %s tools/call create-osdk-todo-task arg /project_id in ["p1","p2"] arg /title prefix "ok-" arg /priority range 1..5 only credential=tok\n' "$U"
        printf 'deny mcp %s tools/call delete-osdk-todo-task arg /task_id prefix "t1"\n' "$U"
        printf 'allow mcp %s tools/call delete-osdk-todo-task arg /task_id glob "t*" credential=tok\n' "$U"
        printf 'allow mcp %s tools/call get-overdue-osdk-todo-tasks record-args=hash credential=tok\n' "$U"
        # step 4 (D5): drop and set narrow the body the server gets
        printf 'allow mcp %s tools/call modify-osdk-todo-task-status arg /task_id in ["t3","t4"] arg /status set "closed" arg /note drop credential=tok\n' "$U"
        printf 'allow mcp %s tools/call archive-osdk-todo-task arg /meta/x set 1 credential=tok\n' "$U"
        printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ld.so.cache readonly\n'
        printf 'allow path exact %s/agent.py readonly\nallow path exact %s/calls.json readonly\n' "$X" "$X"
    } > "$POL"
    # TAG, the tool, its arguments as sent, and what the policy says
    cat > "$X/calls.json" <<'JSON'
[["search_p1", "search-osdk-todo-task", "{\"project_id\":\"p1\"}"],
 ["search_escaped", "search-osdk-todo-task", "{ \"project_id\" : \"\\u0070\\u0031\" }"],
 ["search_p2", "search-osdk-todo-task", "{\"project_id\":\"p2\"}"],
 ["search_absent", "search-osdk-todo-task", "{}"],
 ["search_none", "search-osdk-todo-task", null],
 ["search_array", "search-osdk-todo-task", "[\"p1\"]"],
 ["search_dup", "search-osdk-todo-task", "{\"project_id\":\"p1\",\"project_id\":\"p2\"}"],
 ["create_ok", "create-osdk-todo-task", "{\"project_id\":\"p2\",\"title\":\"ok-runbook\",\"priority\":3}"],
 ["create_float", "create-osdk-todo-task", "{\"priority\":3.0,\"title\":\"ok-x\",\"project_id\":\"p1\"}"],
 ["create_extra", "create-osdk-todo-task", "{\"project_id\":\"p2\",\"title\":\"ok-x\",\"priority\":3,\"owner\":\"eve\"}"],
 ["create_range", "create-osdk-todo-task", "{\"project_id\":\"p2\",\"title\":\"ok-x\",\"priority\":9}"],
 ["create_title", "create-osdk-todo-task", "{\"project_id\":\"p2\",\"title\":\"no-x\",\"priority\":1}"],
 ["create_big", "create-osdk-todo-task", "{\"project_id\":\"p2\",\"title\":\"ok-x\",\"priority\":9007199254740993}"],
 ["delete_t1", "delete-osdk-todo-task", "{\"task_id\":\"t1\"}"],
 ["delete_t2", "delete-osdk-todo-task", "{\"task_id\":\"t2\"}"],
 ["overdue", "get-overdue-osdk-todo-tasks", "{\"as_of\":\"2026-12-01\"}"],
 ["modify_set", "modify-osdk-todo-task-status", "{\"task_id\":\"t3\",\"status\":\"open\",\"note\":\"reopen it\"}"],
 ["modify_add", "modify-osdk-todo-task-status", "{ \"task_id\" : \"t4\" }"],
 ["modify_other", "modify-osdk-todo-task-status", "{\"task_id\":\"t1\",\"status\":\"open\"}"],
 ["archive_scalar", "archive-osdk-todo-task", "{\"meta\":5}"],
 ["archive_array", "archive-osdk-todo-task", "{\"meta\":[1]}"]]
JSON
    chmod 644 "$X/calls.json"
    env -i PATH=/usr/bin:/bin timeout 180 "$WARDEN" "$POL" --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/agent.py" "$X/calls.json" > "$T/a.out" 2> "$T/a.log"
    cut -c1-150 "$T/a.out" | sed 's/^/     /'
    said() { grep "^CALL $1 " "$T/a.out" | grep -q "$2"; }
    rec() { python3 - "$T/a.log" "$1" <<'PY'
import json, sys
recs = [json.loads(l[l.index("{"):]) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
M = [r for r in recs if r.get("action") == "net.mcp"]
def by(tool, n=0):
    return [r for r in M if r.get("mcp_name") == tool][n]
sys.exit(0 if eval(sys.argv[2], {"json": json, "R": recs, "M": M, "by": by}) else 1)
PY
    }
    check() { if "${@:2}"; then pass "$1"; else flunk "$1"; fi; }
    for t in search_p1 search_escaped create_ok create_float delete_t2 overdue modify_set modify_add; do
        check "allowed ($t): the server answered it" said "$t" "HTTP/1.1 200 OK"
    done
    for t in search_p2 search_absent search_none search_array search_dup create_extra create_range create_title create_big delete_t1 modify_other archive_scalar archive_array; do
        check "refused ($t): 403" said "$t" "HTTP/1.1 403 Forbidden"
    done
    check "the server got exactly the allowed calls" python3 -c "
import json, sys
got = [json.loads(l) for l in open('$T/got.jsonl')]
names = sorted(r.get('name') for r in got if r.get('method') == 'tools/call')
sys.exit(0 if names == sorted(['search-osdk-todo-task'] * 2 + ['create-osdk-todo-task'] * 2 + ['delete-osdk-todo-task', 'get-overdue-osdk-todo-tasks'] + ['modify-osdk-todo-task-status'] * 2) else 1)"
    got() { python3 - "$T/got.jsonl" "$1" <<'PY'
import json, sys
G = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
C = [r for r in G if r.get("method") == "tools/call"]
sys.exit(0 if eval(sys.argv[2], {"C": C, "json": json}) else 1)
PY
    }
    check "narrowed (set and drop): the server got status closed, and no note" got \
      "[r['arguments'] for r in C if r['name'] == 'modify-osdk-todo-task-status'][0] == {'task_id': 't3', 'status': 'closed'}"
    check "... and status added where the call had none" got \
      "[r['arguments'] for r in C if r['name'] == 'modify-osdk-todo-task-status'][1] == {'task_id': 't4', 'status': 'closed'}"
    check "an allowed call's object carries its arguments, canonical (\\\\u0070\\\\u0031 as \"p1\", the spaces gone)" rec \
      "by('search-osdk-todo-task', 1)['resolved'].endswith('#tools/call#search-osdk-todo-task#/project_id=\"p1\"&+0') and by('search-osdk-todo-task', 1)['rule'] == 'mcp_allowed'"
    check "... 3.0 decided as the integer 3, the pointers in order, +0 (only)" rec \
      "by('create-osdk-todo-task', 1)['resolved'].endswith('#/priority=3&/project_id=\"p1\"&/title=\"ok-x\"&+0')"
    check "a member beyond the rule's (only): +1, refused by no rule" rec \
      "by('create-osdk-todo-task', 2)['resolved'].endswith('&+1') and by('create-osdk-todo-task', 2)['decision_final'] == 'DENY'"
    check "the deny rule's prefix decided delete t1 (its policy line)" rec \
      "by('delete-osdk-todo-task', 0)['rule'] == 'policy_match' and by('delete-osdk-todo-task', 0)['policy_line'] == 11"
    check "absent and no arguments: refused, the pointer written absent (/project_id&)" rec \
      "by('search-osdk-todo-task', 3)['resolved'].endswith('#/project_id&+0') and by('search-osdk-todo-task', 4)['resolved'].endswith('#/project_id&+0')"
    check "arguments that are not an object, and a number of 2^53 or beyond: refused as mcp_arguments" rec \
      "by('search-osdk-todo-task', 5)['rule'] == 'mcp_arguments' and by('create-osdk-todo-task', 5)['rule'] == 'mcp_arguments'"
    check "a body with a member named twice: unreadable (the proxy's parser)" rec \
      "any(r['rule'] == 'mcp_unreadable' for r in M)"
    check "record-args=hash: the record holds the base and the arguments' SHA-256, not them" rec \
      "by('get-overdue-osdk-todo-tasks')['args_hashed'] is True and len(by('get-overdue-osdk-todo-tasks')['args_sha256']) == 64 and by('get-overdue-osdk-todo-tasks')['resolved'].endswith('#get-overdue-osdk-todo-tasks') and '2026-12-01' not in json.dumps(by('get-overdue-osdk-todo-tasks'))"
    check "the token is in no record" sh -c "! grep -q '$TOKV' '$T/a.log' '$T/a.out'"
    check "a narrowed call's record holds its object and the narrowed one" rec \
      "by('modify-osdk-todo-task-status')['resolved'].endswith('#/note=\"reopen%20it\"&/status=\"open\"&/task_id=\"t3\"&+0') and by('modify-osdk-todo-task-status')['narrowed'].endswith('#/note&/status=\"closed\"&/task_id=\"t3\"&+0')"
    check "... and each narrowed body sent is reported (mcp_body), its SHA-256 the one the server got" python3 -c "
import json, sys
R = [json.loads(l[l.index('{'):]) for l in open('$T/a.log', errors='replace') if l.startswith('{')]
B = [r for r in R if r.get('event') == 'mcp_body' and r.get('sent') is True]
G = [json.loads(l) for l in open('$T/got.jsonl') if l.strip()]
S = [r['body_sha256'] for r in G if r.get('name') == 'modify-osdk-todo-task-status']
sys.exit(0 if len(B) == 2 and [b['body_sha256'] for b in B] == S else 1)"
    check "a set below a scalar: refused by the Warden (mcp_modify)" rec \
      "by('archive-osdk-todo-task', 0)['rule'] == 'mcp_modify' and 'narrowed' not in by('archive-osdk-todo-task', 0)"
    check "a set below an array: allowed by the Warden, refused by the proxy, which says so (mcp_body, not sent)" rec \
      "by('archive-osdk-todo-task', 1)['decision_final'] == 'ALLOW' and any(r.get('event') == 'mcp_body' and r.get('sent') is False and 'not an object' in r.get('why', '') for r in R)"
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$POL" --checker "$CERT" "$T/a.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" && grep -q "MCP arguments: 17 call(s)" <<<"$o" && grep -q "1 recorded as their digest" <<<"$o" &&
      grep -q "3 narrowed by their rule's drops and sets, each checked" <<<"$o" &&
      pass "the audit passes the run: $(grep -o 'MCP arguments: .*' <<<"$o")" ||
      flunk "audit: $(grep -E 'PROBLEM|MCP arguments|FAIL' <<<"$o" | head -4)"
    qforge() {   # qforge LABEL PYTHON WORDS: the audit fails the forged stream for its reason
        (cd "$HERE/tests" && python3 v1270_forge.py "$T/a.log" "$T/f.log" "$2") > /dev/null 2>&1
        if python3 "$HERE/tools/varek_audit.py" --policy "$POL" --checker "$CERT" "$T/f.log" > "$T/f.out" 2>&1; then
            flunk "forged: $1 (the audit passed it)"
        elif grep -qF -- "$3" "$T/f.out"; then pass "forged: $1"
        else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$T/f.out" | head -2 | tr '\n' ' '))"; fi
    }
    D1="[r for r in recs if isinstance(r, dict) and r.get('action') == 'net.mcp' and r.get('mcp_name') == 'delete-osdk-todo-task'][0]"
    S1="[r for r in recs if isinstance(r, dict) and r.get('action') == 'net.mcp' and r.get('mcp_name') == 'search-osdk-todo-task'][0]"
    OV="[r for r in recs if isinstance(r, dict) and r.get('action') == 'net.mcp' and r.get('mcp_name') == 'get-overdue-osdk-todo-tasks'][0]"
    qforge "an object without the pointer a deny rule names (delete t1 claimed allowed)" \
      "$D1['resolved'] = $D1['resolved'].split('#/')[0] + '#+1'; $D1['decision_final'] = 'ALLOW'; $D1['rule'] = 'mcp_allowed'" \
      "not the ones the policy's rules for it name"
    qforge "an allowed call's value changed (p2 for p1)" "$S1['resolved'] = $S1['resolved'].replace('\"p1\"', '\"p2\"')" \
      "certificate"
    qforge "a call's arguments hashed that no rule says to hash" \
      "$S1['args_hashed'] = True; $S1['args_sha256'] = '0' * 64; $S1['resolved'] = $S1['resolved'].split('#/')[0]" \
      "which no rule for it asks"
    MS="[r for r in recs if isinstance(r, dict) and r.get('action') == 'net.mcp' and r.get('mcp_name') == 'modify-osdk-todo-task-status'][0]"
    qforge "a narrowed object changed (status open, not the rule's closed)" \
      "$MS['narrowed'] = $MS['narrowed'].replace('closed', 'open')" "refused by the checker"
    qforge "a narrowing call recorded without its narrowed object" "$MS.pop('narrowed')" "without the narrowed object"
    qforge "a narrowed call's body report dropped (mcp_body)" \
      "recs[:] = [r for r in recs if not (isinstance(r, dict) and r.get('event') == 'mcp_body')]" "an mcp_body is missing"
    qforge "a hashed call recorded with its arguments" \
      "$OV.pop('args_hashed'); $OV.pop('args_sha256'); $OV['resolved'] += '#+1'" "only the digest of"

    # step 5 (D6): approvals carry arguments. A step_up rule refuses a call at
    # once and proposes a grant naming the values its pointers hold; root
    # approves it, and the same call again is allowed under it, once; the
    # same tool with another value is not.
    NR="$T/hook.log"
    python3 -I - "$T/hook.port" "$NR" > /dev/null 2>&1 <<'PY' &
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with open(sys.argv[2], "a") as f:
            f.write(json.dumps({"path": self.path, "body": b.decode("utf-8", "replace")}) + "\n")
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(s.server_address[1]))
s.serve_forever()
PY
    SRV="$SRV $!"
    for _ in $(seq 40); do [ -s "$T/hook.port" ] && break; sleep 0.1; done
    NP="$(cat "$T/hook.port" 2>/dev/null)"
    APOL="$T/approve.policy"
    {
        printf 'require warden 1.48\nproxy on\nproxy ports 80 %s\ncredential tok from file:%s/tok\n' "$PS" "$X"
        printf 'mcp gateway %s\nallow host omcp.example.com:%s\n' "$U" "$PS"
        printf 'allow mcp %s initialize credential=tok\n' "$U"
        printf 'allow mcp %s notifications/initialized credential=tok\n' "$U"
        printf 'step_up mcp %s tools/call close-osdk-todo-task arg /task_id prefix "t" arg /reason absent credential=tok mode=grant timeout=120 notify=http://127.0.0.1:%s/services/T0/B0/x\n' "$U" "$NP"
        printf 'step_up mcp %s tools/call purge-osdk-todo-tasks arg /before prefix "2" record-args=hash credential=tok mode=grant timeout=120\n' "$U"
        printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ld.so.cache readonly\n'
        printf 'allow path exact %s/agent.py readonly\nallow path exact %s/calls2.json readonly\n' "$X" "$X"
    } > "$APOL"
    python3 - "$X/calls2.json" <<'PY'
import json, sys
A = json.dumps({"task_id": 't7 "x"', "note": "n"})
calls = [["close_a", "close-osdk-todo-task", A], ["WAIT", "approved_a", None],
         ["close_a2", "close-osdk-todo-task", A], ["close_a3", "close-osdk-todo-task", A],
         ["close_b", "close-osdk-todo-task", json.dumps({"task_id": "t8"})],
         ["close_c", "close-osdk-todo-task", json.dumps({"task_id": "té"})],
         ["purge", "purge-osdk-todo-tasks", json.dumps({"before": "2026-01-01"})],
         ["WAIT", "approved_b", None],
         ["close_t8", "close-osdk-todo-task", json.dumps({"task_id": "t8"})],
         ["close_t8b", "close-osdk-todo-task", json.dumps({"task_id": "t8"})]]
json.dump(calls, open(sys.argv[1], "w"))
PY
    chmod 644 "$X/calls2.json"
    cat > "$T/apv.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode())
s.shutdown(socket.SHUT_WR)
o = b""
while True:
    b = s.recv(65536)
    if not b:
        break
    o += b
sys.stdout.write(o.decode())
PY
    bsaid() { grep "^CALL $1 " "$T/b.out" | grep -q "$2"; }
    apv() { python3 -I "$T/apv.py" "$SOCK" "$(printf '%b' "$1")"; }
    apvr() { python3 -I "$T/apv.py" "$SOCK" "$1"; }      # as given: a grant's literals hold backslashes
    props() { apv pending | python3 -c 'import json,sys; print(json.dumps([json.loads(l) for l in sys.stdin if l.startswith("{") and "\"id\"" in l]))'; }
    mkfifo "$T/fifo"
    env -i PATH=/usr/bin:/bin timeout 180 "$WARDEN" "$APOL" --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/agent.py" "$X/calls2.json" < "$T/fifo" > "$T/b.out" 2> "$T/b.log" &
    WPID=$!
    exec 7> "$T/fifo"
    SOCK=""
    for _ in $(seq 60); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$T/b.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && grep -q "^CALL close_a " "$T/b.out" && break
        sleep 0.25
    done
    RUN="$(basename "$SOCK" .sock)"
    P1="$(props)"
    check "refused at once (mode=grant), with a proposal" bsaid close_a "HTTP/1.1 403 Forbidden"
    check "the proposal names the call's arguments: the value with its space and quotes, and the absent one" python3 -c "
import json, sys
p = json.loads(sys.argv[1])
want = 'allow mcp https://omcp.example.com:$PS/mcp/app1 tools/call close-osdk-todo-task arg /task_id =\"t7\\\\u0020\\\\\"x\\\\\"\" arg /reason absent'
sys.exit(0 if len(p) == 1 and p[0]['proposal'].split('\n')[2] == want and p[0]['rule_line'] == 9 else 1)" "$P1"
    ID1="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])[0]["id"])' "$P1" 2>/dev/null)"
    o="$(python3 "$HERE/tools/varek" pending "$RUN" 2>&1)"
    grep -qF 'approving allows this call on these arguments:' <<<"$o" && grep -qF '/task_id = "t7 \"x\""' <<<"$o" &&
      grep -qF '/reason absent' <<<"$o" && pass "varek pending shows them, decoded: /task_id = \"t7 \\\"x\\\"\", /reason absent" ||
      flunk "varek pending: $o"
    PT="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])[0]["proposal"])' "$P1")"
    o="$(apvr "approve $ID1"$'\n'"$(sed '3s|$| arg /note ="n"|' <<<"$PT")")"
    grep -q "refused: .*a grant's pointer is one its step_up rule names" <<<"$o" &&
      pass "an approval naming a pointer the step_up rule does not is refused" || flunk "approve with /note: $o"
    o="$(apvr "approve $ID1"$'\n'"$(sed '3s|arg /reason absent|arg /reason set "x"|' <<<"$PT")")"
    grep -q "refused: .*drops and sets nothing" <<<"$o" && pass "... and one that sets a member" || flunk "approve with set: $o"
    o="$(apv "approve $ID1\nreason test_v1480")"
    grep -q "^approved [0-9a-f]\{64\}$" <<<"$o" && pass "root approves it as proposed" || flunk "approve: $o"
    echo go >&7
    for _ in $(seq 60); do grep -q "^CALL purge " "$T/b.out" && break; sleep 0.25; done
    check "the same call again: allowed under the grant" bsaid close_a2 "HTTP/1.1 200 OK"
    check "... once (count 1): the third is refused" bsaid close_a3 "HTTP/1.1 403 Forbidden"
    check "another value (t8): refused, the grant names t7" bsaid close_b "HTTP/1.1 403 Forbidden"
    P3="$(props)"
    ID3="$(python3 -c '
import json, sys
p = [x for x in json.loads(sys.argv[1]) if "=\"t8\"" in x["proposal"]]
print(p[0]["id"] if len(p) == 1 else "")' "$P3" 2>/dev/null)"
    [ -n "$ID3" ] && pass "... and proposed with its own value (arg /task_id =\"t8\")" || flunk "no proposal for t8: $P3"
    T3="$(python3 -c 'import json,sys; print([x for x in json.loads(sys.argv[1]) if x["id"] == sys.argv[2]][0]["proposal"])' "$P3" "$ID3" 2>/dev/null)"
    o="$(apvr "approve $ID3"$'\n'"$(sed '3s|arg /task_id ="t8"|arg /task_id in ["t8","t9"]|' <<<"$T3")")"
    grep -q "refused: wider than the proposal: its allow line is not the proposal's" <<<"$o" &&
      pass "an approver's line that widens it to a list (in [\"t8\",\"t9\"]) is refused (v1.53 D4)" || flunk "approve widened: $o"
    o="$(apv "approve $ID3\nreason test_v1480")"
    grep -q "^approved [0-9a-f]\{64\}$" <<<"$o" && pass "... and approved as proposed" || flunk "approve t8: $o"
    echo go >&7
    exec 7>&-
    wait "$WPID"
    check "its value under its grant (t8): allowed" bsaid close_t8 "HTTP/1.1 200 OK"
    check "... once" bsaid close_t8b "HTTP/1.1 403 Forbidden"
    brec() { python3 - "$T/b.log" "$1" <<'PY'
import json, sys
R = [json.loads(l[l.index("{"):]) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
M = [r for r in R if r.get("action") == "net.mcp" and r.get("mcp_method") == "tools/call"]
sys.exit(0 if eval(sys.argv[2], {"json": json, "R": R, "M": M}) else 1)
PY
    }
    check "a value no literal can be (t\\u00e9): refused, no proposal, the record says why" brec \
      "[r for r in M if 't%C3%A9' in r['resolved']][0].get('step_up') == 'none' and 'printable ASCII' in [r for r in M if 't%C3%A9' in r['resolved']][0].get('step_up_why', '')"
    check "arguments recorded by their digest (record-args=hash): refused, no proposal (it would name them)" brec \
      "[r for r in M if r.get('mcp_name') == 'purge-osdk-todo-tasks'][0].get('step_up') == 'none' and 'digest' in [r for r in M if r.get('mcp_name') == 'purge-osdk-todo-tasks'][0].get('step_up_why', '') and '2026-01-01' not in json.dumps(R)"
    check "the allowed calls name their grant (cert_grant), both halves checked" brec \
      "[r.get('cert_grant') is not None and r.get('check') == 'ok' for r in M if r['decision_final'] == 'ALLOW'] == [True, True]"
    check "the server got exactly the two approved calls, as sent" got \
      "[r['arguments'] for r in C if r['name'] == 'close-osdk-todo-task'] == [{'task_id': 't7 \"x\"', 'note': 'n'}, {'task_id': 't8'}]"
    check "notify=: the post's line shows the arguments (Slack's escaping), its grant the exact proposal" python3 - "$NR" "$T/b.log" "$ID1" <<'PY'
import json, sys
posts = [json.loads(l) for l in open(sys.argv[1])]
R = [json.loads(l[l.index("{"):]) for l in open(sys.argv[2], errors="replace") if l.startswith("{")]
prop = [r for r in R if r.get("event") == "step_up" and r.get("id") == sys.argv[3]][0]["proposal"]
b = [json.loads(p["body"]) for p in posts if sys.argv[3] in p["body"]][0]
sys.exit(0 if 'arg /task_id ="t7\\u0020\\"x\\"" arg /reason absent' in b["text"] and b["varek"]["grant"] == prop
         and b["mrkdwn"] is False else 1)
PY
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$APOL" --checker "$CERT" "$T/b.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" && pass "the audit passes the run: each call within its grant, each grant within its step_up rule" ||
      flunk "audit (approvals): $(grep -E 'PROBLEM|FAIL' <<<"$o" | head -4)"
    bforge() {   # bforge LABEL PYTHON WORDS: the audit fails the forged approvals stream for its reason
        (cd "$HERE/tests" && python3 v1270_forge.py "$T/b.log" "$T/fb.log" "$2") > /dev/null 2>&1
        if python3 "$HERE/tools/varek_audit.py" --policy "$APOL" --checker "$CERT" "$T/fb.log" > "$T/fb.out" 2>&1; then
            flunk "forged: $1 (the audit passed it)"
        elif grep -qF -- "$3" "$T/fb.out"; then pass "forged: $1"
        else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$T/fb.out" | head -2 | tr '\n' ' '))"; fi
    }
    SU1="[r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up' and r.get('id') == '$ID1'][0]"
    bforge "a proposal wider than its call (the value left out for the rule's own prefix)" \
      "$SU1['proposal'] = $SU1['proposal'].replace('arg /task_id =\"t7\\\\u0020\\\\\"x\\\\\"\"', 'arg /task_id prefix \"t\"')" \
      "does not name the call's arguments as D6 writes them"
    A2="[r for r in recs if isinstance(r, dict) and r.get('action') == 'net.mcp' and r.get('cert_grant')][0]"
    bforge "a call allowed under the grant with another value (t6 for t7)" \
      "$A2['resolved'] = $A2['resolved'].replace('t7', 't6')" "certificate"
fi

echo "== 4. the exports carry the arguments (v1.48 step 6) =="
if [ ! -s "${T:-/nonexistent}/a.log" ] || [ ! -s "$T/b.log" ]; then
    skip "section 4 (needs section 3's runs)"
else
    for r in a b; do
        pol="$POL"; [ "$r" = b ] && pol="$APOL"
        python3 "$HERE/tools/varek_ocsf.py" --log "$T/$r.log" --policy "$pol" --checker "$CERT" --output "$T/$r.ocsf" > "$T/$r.ocsf.out" 2>&1 \
          && python3 "$HERE/tests/ocsf_validate.py" "$T/$r.ocsf" > "$T/$r.ocsf.val" 2>&1 \
          && pass "section 3's run $r exported as OCSF, every event valid OCSF 1.9.0" ||
          flunk "ocsf $r: $(tail -2 "$T/$r.ocsf.out" "$T/$r.ocsf.val")"
    done
    # ocs RUN EXPR: EXPR over that run's OCSF events (E), with call(tool, n) its n-th tools/call event and
    # data(tool, n) that call's api.request.data; the exporters imported
    ocs() { python3 -I - "$T/$1.ocsf" "$HERE/tools" "$2" "$T/got.jsonl" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[2])
import varek_secops, varek_sentinel
E = [json.loads(l) for l in open(sys.argv[1])]
G = [json.loads(l) for l in open(sys.argv[4]) if l.strip()]
def call(tool, n=0):
    return [e for e in E if e.get("api", {}).get("operation") == "tools/call" and
            (e.get("resources") or [{}])[0].get("name") == tool][n]
def data(tool, n=0):
    return call(tool, n)["api"].get("request", {}).get("data")
sys.exit(0 if eval(sys.argv[3]) else 1)
PY
    }
    check "an allowed call's arguments in api.request.data, as decided (\\u0070\\u0031 as \"p1\"), no member beyond them" ocs a \
      "data('search-osdk-todo-task', 1) == {'arguments': [{'pointer': '/project_id', 'value': 'p1'}], 'other_members': 0}"
    check "... each pointer in the object's order, 3.0 as the integer 3" ocs a \
      "data('create-osdk-todo-task', 1)['arguments'] == [{'pointer': '/priority', 'value': 3}, {'pointer': '/project_id', 'value': 'p1'}, {'pointer': '/title', 'value': 'ok-x'}]"
    check "a refused call's too: an absent member, and one beyond only (other_members 1)" ocs a \
      "data('search-osdk-todo-task', 3)['arguments'] == [{'pointer': '/project_id', 'absent': True}] and data('create-osdk-todo-task', 2)['other_members'] == 1 and call('create-osdk-todo-task', 2)['action'] == 'Denied'"
    check "record-args=hash: the digest alone, the arguments in no event" ocs a \
      "set(data('get-overdue-osdk-todo-tasks')) == {'arguments_sha256'} and len(data('get-overdue-osdk-todo-tasks')['arguments_sha256']) == 64 and '2026-12-01' not in open(sys.argv[1]).read()"
    check "a narrowed call: as decided and as narrowed, and the body sent (its SHA-256 the one the server got)" ocs a \
      "(lambda d: d['arguments'][0] == {'pointer': '/note', 'value': 'reopen it'} and d['narrowed']['arguments'] == [{'pointer': '/note', 'absent': True}, {'pointer': '/status', 'value': 'closed'}, {'pointer': '/task_id', 'value': 't3'}] and d['sent']['sha256'] == [g['body_sha256'] for g in G if g.get('name') == 'modify-osdk-todo-task-status'][0])(data('modify-osdk-todo-task-status'))"
    check "... one the proxy could not narrow: allowed, the refusal in sent, the status Failure" ocs a \
      "(lambda c: c['action'] == 'Allowed' and c['status'] == 'Failure' and 'not an object' in c['api']['request']['data']['sent']['refused'])(call('archive-osdk-todo-task', 1))"
    check "SecOps: varek_mcp_arguments (JSON), varek_mcp_arguments_sha256, varek_mcp_narrowed, varek_mcp_sent_sha256" ocs a \
      "(lambda u, h, m: json.loads(u['additional']['varek_mcp_arguments']) == data('search-osdk-todo-task', 1) and len(h['additional']['varek_mcp_arguments_sha256']) == 64 and 'varek_mcp_arguments' not in h['additional'] and m['additional']['varek_mcp_narrowed'] == 'true' and m['additional']['varek_mcp_sent_sha256'] == data('modify-osdk-todo-task-status')['sent']['sha256'])(varek_secops.udm(call('search-osdk-todo-task', 1)), varek_secops.udm(call('get-overdue-osdk-todo-tasks')), varek_secops.udm(call('modify-osdk-todo-task-status')))"
    check "Sentinel: McpArguments and McpNarrowed" ocs a \
      "(lambda r, s: r['McpArguments'] == data('modify-osdk-todo-task-status') and r['McpNarrowed'] is True and s['McpArguments'] == data('search-osdk-todo-task', 1) and 'McpNarrowed' not in s)(varek_sentinel.row(call('modify-osdk-todo-task-status')), varek_sentinel.row(call('search-osdk-todo-task', 1)))"
    check "an approved call (v1.48 step 5): its arguments decoded (t7 \"x\"), its grant named" ocs b \
      "(lambda c: c['api']['request']['data']['arguments'][1] == {'pointer': '/task_id', 'value': 't7 \"x\"'} and c['action'] == 'Allowed' and c['unmapped']['varek'].get('grant'))(call('close-osdk-todo-task', 1))"
fi

echo
if [ "$fail" = 0 ]; then echo "test_v1480: PASS ($n checks)"; else echo "test_v1480: FAIL"; fi
exit "$fail"
