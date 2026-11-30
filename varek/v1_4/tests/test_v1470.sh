#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1470.sh — regression test for VAREK v1.47: approvers from an identity
# provider (docs/security/v1.47-approver-identity.md). Built in steps; each
# step adds its section.
#
# Step 1, the grammar, in the procedure, the checker and the oracle (no
# Warden code but its refusal; no root):
#   1. `trust approver-issuer URL audience AUD [jwks URL] [groups=CLAIM]`,
#      `approvers=idp:GROUP` (alone, or beside a Unix group, on step_up and
#      defer rules and the on unknown and on outside_plan lines), read the
#      same by the decision procedure (vdp_check), the certificate checker
#      (vdp_cert_check) and the cross-check's oracle: each form accepted by
#      all three, each malformed one refused by all three (before 1.47, an
#      idp: group with no approver issuer, an issuer twice or a fifth, an
#      approver issuer with an audience user tokens are trusted for, two
#      groups of one kind, an empty or over-long group, a bad claim, an
#      issuer with '#'); the two C readings listed the same (approvers);
#      the grammar is 1.47. A grant's `approver idp:ISSUER#SUB group=GROUP`
#      line, read by both C parsers: its last line, of an issuer the policy
#      trusts for approvals, of the idp: group of the line its `step_up line`
#      names; each malformed or misplaced one refused by both. The Warden
#      loads a 1.47 policy, its two readings agreeing, and refuses one naming
#      an approver from an identity provider until step 2 verifies them; so
#      does --oci-filter.
#
# Usage: ./test_v1470.sh   (from varek/v1_4, after `make warden tools/vdp_check tools/vdp_cert_check`)
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
VDP="$HERE/tools/vdp_check"
CERT="$HERE/tools/vdp_cert_check"
WARDEN="$HERE/warden"
fail=0
n=0
pass() { printf '  %-6s %s\n' PASS "$1"; n=$((n + 1)); }
flunk() { printf '  %-6s %s\n' FAIL "$1"; fail=1; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
oracle_ok() {   # does the cross-check's oracle read the policy?
    python3 -c "
import sys; sys.path.insert(0, '$HERE/tools')
import smt_crosscheck as sc
try:
    sc.parse_policy(sys.argv[1])
except sc.PolicyError:
    sys.exit(1)" "$1" 2>/dev/null
}
# accepted NAME POLICY: all three read it, and the two C parsers list the same approvers
accepted() {
    printf "$2" > "$T/a.txt"
    if "$VDP" "$T/a.txt" lint > "$T/a.out" 2>&1 && "$CERT" "$T/a.txt" digest > /dev/null 2>&1 && oracle_ok "$T/a.txt" &&
       [ "$("$VDP" "$T/a.txt" approvers)" = "$("$CERT" "$T/a.txt" approvers)" ]; then pass "$1"
    else flunk "$1"; sed 's/^/        /' "$T/a.out"; fi
}
# refused NAME POLICY [WHY]: all three refuse it (the procedure saying WHY)
refused() {
    printf "$2" > "$T/r.txt"
    local o; o="$("$VDP" "$T/r.txt" lint 2>&1)"
    if ! "$VDP" "$T/r.txt" lint > /dev/null 2>&1 && ! "$CERT" "$T/r.txt" digest > /dev/null 2>&1 && ! oracle_ok "$T/r.txt" &&
       { [ -z "${3:-}" ] || grep -q -- "$3" <<<"$o"; }; then pass "refused: $1"
    else flunk "refused: $1"; echo "        $o"; fi
}
# gok NAME POLICY GRANT / gbad NAME POLICY GRANT [WHY]: both C parsers read (refuse) the grant
gok() {
    printf "$2" > "$T/gp.txt"; printf "$3" > "$T/g"
    if "$VDP" "$T/gp.txt" grant "$T/g" > "$T/g.out" 2>&1 && "$CERT" "$T/gp.txt" grant "$T/g" > /dev/null 2>&1; then pass "$1"
    else flunk "$1"; sed 's/^/        /' "$T/g.out"; "$CERT" "$T/gp.txt" grant "$T/g" 2>&1 | sed 's/^/        /'; fi
}
gbad() {
    printf "$2" > "$T/gp.txt"; printf "$3" > "$T/g"
    local o; o="$("$VDP" "$T/gp.txt" grant "$T/g" 2>&1)"
    if ! "$VDP" "$T/gp.txt" grant "$T/g" > /dev/null 2>&1 && ! "$CERT" "$T/gp.txt" grant "$T/g" > /dev/null 2>&1 &&
       { [ -z "${4:-}" ] || grep -q -- "$4" <<<"$o"; }; then pass "refused grant: $1"
    else flunk "refused grant: $1"; echo "        $o"; fi
}

R='require warden 1.47\n'
I='trust approver-issuer https://idp.example.com/oauth2/default audience varek-approvals\n'
L='allow path /usr/ readonly\n'
echo "== 1. the grammar =="
accepted "trust approver-issuer, and a step_up rule whose approvers are an IdP group" \
  "${R}${I}${L}step_up path /srv/data/ approvers=idp:privacy-leads\n"
accepted "... with jwks and groups= (Entra ID's roles claim)" \
  "${R}trust approver-issuer https://login.example.com/t/v2.0 audience api://varek jwks https://login.example.com/t/keys groups=roles\n${L}step_up path /srv/data/ approvers=idp:Approvers.Privacy\n"
accepted "a Unix group and an IdP group on one rule, in either order" \
  "${R}${I}${L}step_up path /srv/a/ approvers=varek-approvers,idp:leads\nstep_up path /srv/b/ approvers=idp:leads,ops\n"
accepted "an IdP group as an identity provider writes one (a GUID, CN=..., a URL)" \
  "${R}${I}${L}step_up path /srv/a/ approvers=idp:a7f3e0c2-1b2c-4d5e-8f90-123456789abc\nstep_up path /srv/b/ approvers=idp:CN=Leads,ops\nstep_up path /srv/c/ approvers=idp:https://example.com/groups/leads\n"
accepted "a defer rule with escalate, the on unknown and on outside_plan lines, each with an IdP group" \
  "${R}${I}${L}defer path /srv/d/ until=/run/varek/m escalate approvers=idp:oncall\non unknown defer escalate approvers=idp:oncall\non outside_plan defer approvers=ops,idp:planners\n"
accepted "an issuer trusted for user tokens too, with an audience of its own for approvals" \
  "${R}trust issuer https://idp.example.com/oauth2/default audience varek-users\n${I}${L}step_up path /srv/data/ approvers=idp:leads\n"
accepted "four approver issuers" \
  "${R}trust approver-issuer https://a.example.com audience x\ntrust approver-issuer https://b.example.com audience x\ntrust approver-issuer https://c.example.com audience x\ntrust approver-issuer https://d.example.com audience x\n${L}step_up path /srv/data/ approvers=idp:leads\n"
accepted "an approver issuer and no rule naming an IdP group yet" "${R}${I}${L}step_up path /srv/data/ approvers=ops\n"
accepted "an IdP group of 128 bytes" "${R}${I}${L}step_up path /srv/data/ approvers=idp:$(printf 'g%.0s' $(seq 128))\n"
refused "trust approver-issuer before 1.47" "require warden 1.46\n${I}${L}" "needs .require warden 1.47."
refused "approvers=idp: before 1.47" "require warden 1.46\n${L}step_up path /srv/data/ approvers=idp:leads\n"
refused "... on the on unknown line" "require warden 1.46\n${L}on unknown defer escalate approvers=idp:oncall\n"
refused "an IdP group with no trust approver-issuer" "${R}${L}step_up path /srv/data/ approvers=idp:leads\n" \
  "needs a .trust approver-issuer. line"
refused "... on the on outside_plan line" "${R}${L}on outside_plan defer approvers=idp:planners\n" "needs a .trust approver-issuer. line"
refused "an approver issuer trusted twice" "${R}${I}${I}${L}"
refused "a fifth approver issuer" \
  "${R}trust approver-issuer https://a.example.com audience x\ntrust approver-issuer https://b.example.com audience x\ntrust approver-issuer https://c.example.com audience x\ntrust approver-issuer https://d.example.com audience x\ntrust approver-issuer https://e.example.com audience x\n${L}"
refused "an approver issuer with the audience user tokens are trusted for (a user's token could approve)" \
  "${R}trust issuer https://idp.example.com/oauth2/default audience varek\ntrust approver-issuer https://idp.example.com/oauth2/default audience varek\n${L}" "a user's token could approve"
refused "... the approver line first" \
  "${R}trust approver-issuer https://idp.example.com/oauth2/default audience varek\ntrust issuer https://idp.example.com/oauth2/default audience varek\n${L}"
refused "two IdP groups" "${R}${I}${L}step_up path /srv/data/ approvers=idp:a,idp:b\n"
refused "two Unix groups" "${R}${I}${L}step_up path /srv/data/ approvers=ops,dev\n"
refused "three groups" "${R}${I}${L}step_up path /srv/data/ approvers=ops,idp:a,dev\n"
refused "an empty part" "${R}${I}${L}step_up path /srv/data/ approvers=,idp:a\n"
refused "a trailing comma" "${R}${I}${L}step_up path /srv/data/ approvers=idp:a,\n"
refused "an empty IdP group" "${R}${I}${L}step_up path /srv/data/ approvers=idp:\n"
refused "an IdP group of 129 bytes" "${R}${I}${L}step_up path /srv/data/ approvers=idp:$(printf 'g%.0s' $(seq 129))\n"
refused "an IdP group as approver key's group= (a Unix group only)" \
  "${R}${I}approver key=04$(printf '%0192d' 0) group=idp:leads\n${L}"
refused "an empty groups= claim" "${R}trust approver-issuer https://idp.example.com audience x groups=\n${L}"
refused "a groups= claim with a comma" "${R}trust approver-issuer https://idp.example.com audience x groups=a,b\n${L}"
refused "groups= before jwks" "${R}trust approver-issuer https://idp.example.com audience x groups=g jwks https://idp.example.com/k\n${L}"
refused "an issuer with '#'" "${R}trust approver-issuer https://idp.example.com/#x audience x\n${L}"
refused "an http:// issuer" "${R}trust approver-issuer http://idp.example.com audience x\n${L}"
refused "no audience" "${R}trust approver-issuer https://idp.example.com\n${L}"
refused "jwks without its URL" "${R}trust approver-issuer https://idp.example.com audience x jwks\n${L}"
refused "a token after them" "${R}trust approver-issuer https://idp.example.com audience x groups=g extra\n${L}"
refused "require warden 1.48 (the grammar is 1.47)" "require warden 1.48\n${L}"

# grants: the approver line, read by both C parsers
GP="${R}${I}${L}step_up path /srv/x/ approvers=ops,idp:leads\nstep_up path /srv/y/ approvers=ops\non unknown defer escalate approvers=idp:oncall\n"
G1='grant\nstep_up line 4\nallow path exact /srv/x/a readonly\ncount 1\n'
AP='approver idp:https://idp.example.com/oauth2/default#00u1abcdEFGH group=leads\n'
gok "a grant's approver line, its last, from the policy's approver issuer and of the rule's IdP group" "$GP" "${G1}${AP}"
gok "... blank lines and a comment after it" "$GP" "${G1}${AP}\n# approved in chat\n\n"
gok "... under the on unknown line, of its IdP group" "$GP" \
  'grant\nstep_up line 6\nallow path exact /srv/z/q readonly\ncount 1\napprover idp:https://idp.example.com/oauth2/default#u group=oncall\n'
gok "a subject of any printable bytes (a '#' in it too)" "$GP" \
  "${G1}approver idp:https://idp.example.com/oauth2/default#a#b\\\\\"c group=leads\n"
gbad "the approver line not the last" "$GP" 'grant\nstep_up line 4\nallow path exact /srv/x/a readonly\napprover idp:https://idp.example.com/oauth2/default#u group=leads\ncount 1\n' "a grant's last"
gbad "two approver lines" "$GP" "${G1}${AP}${AP}"
gbad "an issuer the policy does not trust for approvals" "$GP" "${G1}approver idp:https://other.example.com#u group=leads\n" \
  "not a .trust approver-issuer."
gbad "a group not the rule's" "$GP" "${G1}approver idp:https://idp.example.com/oauth2/default#u group=oncall\n" "not the idp: group"
gbad "a rule that names no IdP group" "$GP" 'grant\nstep_up line 5\nallow path exact /srv/y/a readonly\ncount 1\napprover idp:https://idp.example.com/oauth2/default#u group=leads\n'
gbad "no subject" "$GP" "${G1}approver idp:https://idp.example.com/oauth2/default# group=leads\n"
gbad "no '#'" "$GP" "${G1}approver idp:https://idp.example.com/oauth2/default group=leads\n"
gbad "no group=" "$GP" "${G1}approver idp:https://idp.example.com/oauth2/default#u\n"
gbad "not idp:" "$GP" "${G1}approver https://idp.example.com/oauth2/default#u group=leads\n"
gbad "a token after it" "$GP" "${G1}approver idp:https://idp.example.com/oauth2/default#u group=leads x\n"

# the Warden: a 1.47 policy loads; one naming an approver from an IdP is refused until step 2
printf "${R}${L}step_up path /srv/data/ approvers=ops mode=hold timeout=60\n" > "$T/w.txt"
o="$("$WARDEN" "$T/w.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && pass "the Warden loads a 1.47 policy, its two readings agreeing" || flunk "the Warden on 1.47: $o"
printf "${R}${I}${L}step_up path /srv/data/ approvers=ops,idp:leads mode=hold timeout=60\n" > "$T/w2.txt"
o="$("$WARDEN" "$T/w2.txt" --check-startup 2>&1)"
grep -q ":2: approvers from an identity provider .* are verified from v1.47 step 2; refusing to start" <<<"$o" && \
  ! grep -q "read .* differently" <<<"$o" \
  && pass "it refuses one naming an approver from an identity provider until step 2 (fails closed), its readings agreeing" \
  || flunk "the Warden on an IdP approver: $o"
printf "${R}${I}${L}step_up path /srv/data/ approvers=ops mode=hold timeout=60\n" > "$T/w3.txt"
o="$("$WARDEN" "$T/w3.txt" --check-startup 2>&1)"
grep -q ":2: approvers from an identity provider" <<<"$o" && pass "... a trust approver-issuer line alone too" || flunk "the Warden on an issuer alone: $o"
o="$("$WARDEN" "$T/w3.txt" --oci-filter 2>&1)"
grep -q "approvers from an identity provider" <<<"$o" && pass "... and --oci-filter, for the node agent" || flunk "--oci-filter: $o"

echo
[ "$fail" = 0 ] && echo "test_v1470: PASS ($n checks)" || echo "test_v1470: FAIL"
exit "$fail"
