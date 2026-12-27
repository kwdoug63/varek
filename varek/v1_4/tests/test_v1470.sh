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
#      loads a 1.47 policy, its two readings agreeing, one naming an approver
#      from an identity provider too (from step 2); --oci-filter carries one
#      for the node agent (from step 5).
#
# Step 2, approvers' ID tokens verified (root, warden-secrets, and Python's
# cryptography package for the stand-in IdP, tests/v1310_as.py):
#   2. One run whose agent's three reads each propose a grant under
#      `approvers=idp:leads`. `approve ID idp-token -`, the token on the next
#      line: refused for a peer with no token, the agent's own user, a token
#      whose signature does not verify, of another audience or issuer, with
#      no nonce or another proposal's, from outside the group, issued over
#      300 s ago or in the future, or expired; approved by a token bound to
#      the proposal (D1) from any other user, its grant naming the approver
#      idp:ISSUER#SUB and its approver line; a token's jti refused the second
#      time (D3); a narrowed grant approved by a token over the narrowed
#      text, and refused by one over the proposal's; a denial by a token. The
#      agent's reads follow the answers. No token is in the stream. The audit
#      passes the run, and refuses each forgery of an IdP approval for its own
#      reason (the nonce, the token's age, the approver line, the jti, the
#      rule's group, step_up_end's approver).
#
# Step 3a, the approval relay (tools/varek_approval_relay.py), against
# stand-ins for an OpenID Connect provider and Slack (tests/v1470_standins.py):
#   3. The relay refuses to run as root, a secret's file others may read, and
#      an issuer whose discovery it cannot read; --check reads both. A run's
#      notify= posts reach it (a wrong path token refused), and it posts each
#      proposal's card: the grant's exact text as plain text, Approve and
#      Deny. A button press with a bad or stale Slack signature is refused and
#      unanswered; a signed one answers the presser alone with a sign-in link.
#      The browser's sign-in at the IdP (D1's nonce, PKCE's S256) approves:
#      the page and the card's thread show the Warden's answer. The link and
#      the callback work once; a callback without the browser's cookie is
#      refused; a user outside the group is refused by the Warden, and told
#      why; a sign-in the IdP refuses answers nothing; Deny denies. The
#      agent's reads follow; the grants name the IdP's subject; the audit
#      passes; the relay, as its own user, logs and holds on its command line
#      no token or secret.
#
# Step 3b, the relay for Teams, against stand-ins for the Bot Framework (its
# OpenID metadata and keys, the token endpoint, the Bot Connector):
#   4. A Teams configuration missing a part, and one with no chat, are
#      refused; --check reads a Teams-only one. Each proposal's card goes to
#      the channel through the Bot Connector, with the bot's client-credentials
#      token: an Adaptive Card, the grant's exact text a TextRun (no
#      Markdown), Approve and Deny. A press is refused (401) with no token, a
#      key the Bot Framework does not publish or that does not endorse msteams,
#      another audience or issuer, an expired token, a serviceUrl claim not the
#      activity's; and (403) from another service URL or tenant; none is
#      answered. A verified press is answered in a one-to-one chat with the
#      presser, never in the channel; signing in approves, the outcome posted
#      in reply to the card; Deny denies. The reads follow, the grant names the
#      Teams user who routed it, the audit passes, and no token or secret is
#      in the relay's log or Teams'.
#
# Step 4, revocation (D7):
#   5. root revokes a live grant with `varek revoke-grant` (the run's control
#      socket); a grant no longer live (revoked, used up) and a malformed id
#      are refused. On the approvers' socket a user who is not the rule's
#      approver, and the agent's own user, may not revoke; a token bound to
#      the approval rather than the revocation, or from outside the group, is
#      refused; one bound to it (D7's nonce, sha256("varek-revoke" NUL run
#      NUL grant)) revokes. Through the relay, an approval's outcome carries a
#      Revoke button; pressed, its sign-in (D7's nonce) revokes, and a second
#      press gets no link. The revoked grants allow nothing; each revocation
#      is recorded once (`grant_end`, ending revoked, its uses and who); the
#      audit passes, and refuses each forgery for its reason (the uses, twice,
#      root's uid, the nonce, a jti reused, a use after the revocation).
#   6. Step 6, the exports: section 5's run exported as OCSF (every event
#      valid OCSF 1.9.0). An approval from an identity provider names the
#      IdP's subject as its actor (the issuer its domain, the name, email,
#      the rule's IdP group, the token's jti), not the relay's or the
#      socket's peer, whose uid is kept apart; its proposal's ending the
#      same person. Each revocation is an event of its own (grant_end): the
#      grant, its call, the uses, root or the IdP's subject. SecOps (the
#      principal's user, varek_approver, varek_idp_issuer), Sentinel
#      (UserId, Approver, IdpIssuer) and OpenTelemetry carry the person.
#
# Usage: ./test_v1470.sh   (from varek/v1_4, after `make warden warden-secrets tools/vdp_check tools/vdp_cert_check`;
#                           as root for section 2)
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
refused "require warden 1.59 (the grammar is 1.58)" "require warden 1.59\n${L}"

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

# the Warden: a 1.47 policy loads, one naming an approver from an IdP too (step 2); the node agent refuses it (step 5)
printf "${R}${L}step_up path /srv/data/ approvers=ops mode=hold timeout=60\n" > "$T/w.txt"
o="$("$WARDEN" "$T/w.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && pass "the Warden loads a 1.47 policy, its two readings agreeing" || flunk "the Warden on 1.47: $o"
printf "${R}${I}${L}step_up path /srv/data/ approvers=ops,idp:leads mode=hold timeout=60\n" > "$T/w2.txt"
o="$("$WARDEN" "$T/w2.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && ! grep -q "read .* differently" <<<"$o" \
  && pass "... one naming an approver from an identity provider too (step 2), its readings agreeing" \
  || flunk "the Warden on an IdP approver: $o"
o="$("$WARDEN" "$T/w2.txt" --oci-filter 2>&1)"
grep -q '"defaultAction"' <<<"$o" && ! grep -q "approvers from an identity provider" <<<"$o" \
  && pass "--oci-filter carries it, for the node agent (step 5: its approvals' endpoint)" || flunk "--oci-filter: $o"

echo "== 2. approvers' ID tokens, verified =="
WS="$HERE/warden-secrets"
if [ "$(id -u)" != 0 ] || [ ! -x "$WS" ] || ! python3 -c 'import cryptography' 2> /dev/null; then
    skip "section 2 (needs root, warden-secrets and Python's cryptography package)"
else
    W="$(mktemp -d /tmp/varek_v1470.XXXXXX)"; chmod 755 "$W"
    A="$(mktemp -d /tmp/varek_v1470a.XXXXXX)"           # the stand-in IdP's keys and the conf: root's
    trap 'kill $ASP $WPID 2> /dev/null; [ -n "${KEEP:-}" ] && echo "kept $W $A" || rm -rf "$T" "$W" "$A"' EXIT
    python3 "$HERE/tests/v1310_as.py" serve "$A" > "$A/as.log" 2>&1 &
    ASP=$!
    for _ in $(seq 100); do [ -s "$A/port" ] && break; sleep 0.1; done
    ISS="https://localhost:$(cat "$A/port")/oidc"
    printf 'oidc_ca = %s/ca.pem\n' "$A" > "$A/conf"; chmod 600 "$A/conf"
    mkdir -p "$W/a" "$W/data" "$W/m" "$W/p"
    for f in a b c; do echo "file $f" > "$W/data/$f"; done
    chmod 644 "$W/data"/*
    cat > "$W/a/ag.py" <<'PY'
import os, sys, time
d, go = sys.argv[1], sys.argv[2]
def rd(n):
    try:
        return open(os.path.join(d, n)).read().strip()
    except OSError as e:
        return "no %d" % e.errno
for n in "abc":
    print("first", n, rd(n), flush=True)
for _ in range(600):
    if os.path.exists(go):
        break
    time.sleep(0.25)
for n in "abc":
    print("second", n, rd(n), flush=True)
PY
    chmod 644 "$W/a/ag.py"
    { printf 'require warden 1.47\ntrust approver-issuer %s audience varek-approvals\n' "$ISS"
      printf 'allow path /usr/ readonly\nallow path /lib/ readonly\nallow path /lib64/ readonly\nallow path /etc/ readonly\n'
      printf 'allow path %s/a/ readonly\nallow path %s/m/ readonly\n' "$W" "$W"
      printf 'step_up path %s/data/ approvers=idp:leads timeout=120\n' "$W"; } > "$W/p.txt"
    PL=9                                                   # the step_up rule's line
    env -i PATH=/usr/bin:/bin timeout 170 "$WARDEN" "$W/p.txt" --secrets-conf "$A/conf" -- \
        /usr/bin/python3 "$W/a/ag.py" "$W/data" "$W/m/go" > "$W/r.out" 2> "$W/r.log" &
    WPID=$!
    # the run, its socket, and each read's proposal: $W/p/X.id, its text $W/p/X.txt
    for _ in $(seq 120); do [ "$(grep -c '"event":"step_up"' "$W/r.log" 2> /dev/null)" -ge 3 ] && break; sleep 0.25; done
    RUN="$(grep -o '"event":"run_start","run":"[0-9a-f]*"' "$W/r.log" | head -1 | grep -o '[0-9a-f]\{32\}')"
    SOCK="/run/varek-approve/$RUN.sock"
    python3 -I - "$W/r.log" "$W/p" <<'PY'
import json, os, re, sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{") and '"event":"step_up"' in l:
        r = json.loads(l)
        m = re.search(r"/data/([abc]) ", r["proposal"])
        if m:
            open(os.path.join(sys.argv[2], m[1] + ".id"), "w").write(r["id"])
            open(os.path.join(sys.argv[2], m[1] + ".txt"), "w").write(r["proposal"])
PY
    [ -n "$RUN" ] && [ -S "$SOCK" ] && [ -s "$W/p/a.id" ] && [ -s "$W/p/b.id" ] && [ -s "$W/p/c.id" ] \
      && pass "a run under approvers=idp:leads starts, warden-secrets with it, and its three reads propose grants" \
      || flunk "the run: $(grep '^\[' "$W/r.log" | tail -4)"
    PA="$(cat "$W/p/a.id" 2> /dev/null)"; PB="$(cat "$W/p/b.id" 2> /dev/null)"; PC="$(cat "$W/p/c.id" 2> /dev/null)"
    # nonce ID FILE: D1's, over the run, the proposal and the text in FILE
    nonce() { python3 -I -c 'import hashlib, sys
print(hashlib.sha256(b"varek-approval\0" + sys.argv[1].encode() + b"\0" + sys.argv[2].encode() + b"\0" + open(sys.argv[3], "rb").read()).hexdigest())' "$RUN" "$1" "$2"; }
    # tok NONCE [CLAIMS [ISS [AUD [EXP]]]]: an ID token from the stand-in, of subject 00u1abc in group leads
    tok() {
        local c='{"sub": "00u1abc", "email": "lee@example.test", "preferred_username": "lee", "groups": ["leads", "eng"]'
        [ "$1" != - ] && c="$c, \"nonce\": \"$1\""
        [ -n "${2:-}" ] && c="$c, $2"
        python3 "$HERE/tests/v1310_as.py" mint "$A" "${3:-$ISS}" "${4:-varek-approvals}" "${5:-300}" "$c}"
    }
    # say UID VERB ID TOKEN [MORE]: the Warden's answer to `VERB ID idp-token -` sent as UID (the token on stdin, never argv)
    say() {
        local u="$1" v="$2" id="$3" t="$4" more="${5:-}"
        { printf '%s %s idp-token -\n%s\n' "$v" "$id" "$t"; [ -n "$more" ] && printf "$more"; } |
        timeout 20 setpriv --reuid="$u" --regid="$u" --clear-groups python3 -I -c '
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
    NA="$(nonce "$PA" "$W/p/a.txt")"; NB="$(nonce "$PB" "$W/p/b.txt")"; NC="$(nonce "$PC" "$W/p/c.txt")"
    o="$(printf 'approve %s\n' "$PA" | timeout 20 setpriv --reuid=65533 --regid=65533 --clear-groups python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); s.shutdown(socket.SHUT_WR)
print(s.recv(4096).decode().strip())' "$SOCK")"
    grep -q "^refused" <<<"$o" && pass "a peer with no token is refused (the rule names no Unix group)" || flunk "no token: $o"
    o="$(say 65534 approve "$PA" "$(tok "$NA")")"
    grep -q "not an approver in this run\|the agent's own user may not approve" <<<"$o" \
      && pass "the agent's own user is refused, with a token bound to the proposal too" || flunk "the agent: $o"
    GOOD="$(tok "$NA")"
    BADSIG="$(python3 -I -c 'import base64, json, sys
h, p, s = sys.argv[1].split(".")
c = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
c["groups"] = ["leads", "admins"]
print(h + "." + base64.urlsafe_b64encode(json.dumps(c).encode()).rstrip(b"=").decode() + "." + s)' "$GOOD")"
    o="$(say 65533 approve "$PA" "$BADSIG")"
    grep -q "refused: the approver's token" <<<"$o" && pass "a token whose claims were changed (its signature does not verify) is refused" || flunk "bad signature: $o"
    o="$(say 65533 approve "$PA" "$(tok "$NA" "" "" other-audience)")"
    grep -q "refused: the approver's token" <<<"$o" && pass "... one of another audience" || flunk "audience: $o"
    o="$(say 65533 approve "$PA" "$(tok "$NA" "" "https://localhost:$(cat "$A/port")/as")")"
    grep -q "refused: the approver's token" <<<"$o" && pass "... one from an issuer the policy does not trust to approve" || flunk "issuer: $o"
    o="$(say 65533 approve "$PA" "$(tok -)")"
    grep -q "^refused" <<<"$o" && pass "... one with no nonce" || flunk "no nonce: $o"
    o="$(say 65533 approve "$PA" "$(tok "$NB")")"
    grep -q "nonce is not this proposal's" <<<"$o" && pass "... one bound to another proposal (D1)" || flunk "another proposal's nonce: $o"
    o="$(say 65533 approve "$PA" "$(tok "$NA" '"groups": ["eng"]')")"
    grep -q "not in the IdP group leads" <<<"$o" && pass "... one whose subject is not in the rule's IdP group" || flunk "group: $o"
    o="$(say 65533 approve "$PA" "$(tok "$NA" "\"iat\": $(( $(date +%s) - 400 ))")")"
    grep -q "more than 300 s ago" <<<"$o" && pass "... one issued more than 300 s ago (D3)" || flunk "old iat: $o"
    o="$(say 65533 approve "$PA" "$(tok "$NA" "\"iat\": $(( $(date +%s) + 200 ))")")"
    grep -q "^refused" <<<"$o" && grep -q "future\|iat" <<<"$o" && pass "... one issued in the future" || flunk "future iat: $o"
    o="$(say 65533 approve "$PA" "$(tok "$NA" "" "" "" -5)")"
    grep -q "^refused" <<<"$o" && grep -qi "expired" <<<"$o" && pass "... one expired" || flunk "expired: $o"
    GA="$(tok "$NA" '"jti": "jti-once"')"
    o="$(say 65533 approve "$PA" "$GA" 'reason ok in chat\n')"
    GIDA="$(sed -n 's/^approved \([0-9a-f]\{64\}\)$/\1/p' <<<"$o")"
    [ -n "$GIDA" ] && pass "a token bound to the proposal, of the group, approves it, brought by any user but the agent's" || flunk "approve: $o"
    o="$(say 65533 approve "$PB" "$(tok "$NB" '"jti": "jti-once"')")"
    grep -q "answered once already" <<<"$o" && pass "a token with a jti used before in the run is refused (D3)" || flunk "jti reuse: $o"
    U="$(date -u -d '+45 seconds' +%Y-%m-%dT%H:%M:%SZ)"
    sed "s/^until .*/until $U/" "$W/p/b.txt" > "$W/p/b2.txt"
    o="$(say 65533 approve "$PB" "$(tok "$NB")" "reason narrowed\n$(sed 's/%/%%/g' "$W/p/b2.txt" | sed ':a;N;$!ba;s/\n/\\n/g')\n")"
    grep -q "nonce is not this proposal's" <<<"$o" && pass "a narrowed grant with a token over the proposal's text is refused (a fresh sign-in)" || flunk "narrowed, old nonce: $o"
    o="$(say 65533 approve "$PB" "$(tok "$(nonce "$PB" "$W/p/b2.txt")")" "reason narrowed\n$(sed 's/%/%%/g' "$W/p/b2.txt" | sed ':a;N;$!ba;s/\n/\\n/g')\n")"
    GIDB="$(sed -n 's/^approved \([0-9a-f]\{64\}\)$/\1/p' <<<"$o")"
    [ -n "$GIDB" ] && pass "... and approved with a token over the narrowed text" || flunk "narrowed: $o"
    o="$(say 65533 deny "$PC" "$(tok "$NC")" 'reason not this one\n')"
    [ "$o" = denied ] && pass "a token bound to the proposal denies it" || flunk "deny: $o"
    touch "$W/m/go"
    wait "$WPID"
    grep -q '^second a file a$' "$W/r.out" && grep -q '^second b file b$' "$W/r.out" && grep -q '^second c no 13$' "$W/r.out" \
      && pass "the agent's reads follow the answers: a and b allowed under their grants, c refused" || flunk "reads: $(cat "$W/r.out")"
    recs() { python3 -I - "$W/r.log" "$1" <<'PY'
import json, sys
rs = [json.loads(l) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
sys.exit(0 if eval(sys.argv[2], {"rs": rs}) else 1)
PY
    }
    check() { if "${@:2}"; then pass "$1"; else flunk "$1"; fi; }
    check "the grant names its approver idp:ISSUER#SUB, the peer that brought the token, and the token's details" recs \
      "[g for g in rs if g.get('event') == 'grant' and g['id'] == '$GIDA' and g['approver'] == 'idp:$ISS#00u1abc' and g['approver_uid'] == 65533 and g['approver_idp']['group'] == 'leads' and g['approver_idp']['email'] == 'lee@example.test' and g['approver_idp']['username'] == 'lee' and g['approver_idp']['jti'] == 'jti-once' and g['approver_idp']['nonce'] == '$NA' and len(g['approver_idp']['token_sha256']) == 64 and g['approver_idp']['alg'] == 'ES256' and g['text'].endswith('approver idp:$ISS#00u1abc group=leads\\n')]"
    check "the narrowed grant holds the narrowed text, then the approver line" recs \
      "[g for g in rs if g.get('event') == 'grant' and g['id'] == '$GIDB' and g['text'] == open('$W/p/b2.txt').read() + 'approver idp:$ISS#00u1abc group=leads\\n']"
    check "the proposals end approved, approved and denied, each naming the approver" recs \
      "sorted((r['id'], r['ending'], r.get('approver')) for r in rs if r.get('event') == 'step_up_end' and r['ending'] != 'abandoned') == sorted([('$PA', 'approved', 'idp:$ISS#00u1abc'), ('$PB', 'approved', 'idp:$ISS#00u1abc'), ('$PC', 'denied', 'idp:$ISS#00u1abc')])"
    check "the allowed reads name their grants" recs \
      "{r.get('cert_grant') for r in rs if r.get('decision_final') == 'ALLOW' and '/data/' in str(r.get('resolved'))} == {'$GIDA', '$GIDB'}"
    check "no token is in the stream (the signature of the one that approved)" sh -c "! grep -qF -- '${GA##*.}' '$W/r.log'"
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$W/p.txt" --checker "$CERT" "$W/r.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" && pass "the audit passes the run (issuer, group, nonce, age and jti of each IdP approval)" \
      || flunk "audit: $(grep PROBLEM <<<"$o" | head -3)"
    qforge() {   # qforge LABEL PYTHON WORDS [POLICY]: the audit fails the forged stream for its reason
        (cd "$HERE/tests" && python3 v1270_forge.py "$W/r.log" "$W/f.log" "$2") > /dev/null 2>&1
        if python3 "$HERE/tools/varek_audit.py" --policy "${4:-$W/p.txt}" --checker "$CERT" "$W/f.log" > "$W/f.out" 2>&1; then
            flunk "forged: $1 (the audit passed it)"
        elif grep -qF -- "$3" "$W/f.out"; then pass "forged: $1"
        else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$W/f.out" | head -2 | tr '\n' ' '))"; fi
    }
    G="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant' and r['id'] == '$GIDA'][0]"
    G2="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant' and r['id'] == '$GIDB'][0]"
    qforge "an IdP grant's nonce changed" "$G['approver_idp']['nonce'] = '$NB'" "its token's nonce is not D1's"
    qforge "... its token's iat made older" "$G['approver_idp']['iat'] -= 1000" "not within 300 s"
    qforge "... its token's exp before the approval" "$G['approver_idp']['exp'] = $G['approver_idp']['iat']" "had expired"
    qforge "... its subject changed (not its approver line's)" "$G['approver_idp']['sub'] = 'mallory'" "does not match its approver line"
    qforge "... its approver_idp dropped" "del $G['approver_idp']" "without both its approver line and approver_idp"
    qforge "... a second grant with the first's jti" "$G2['approver_idp']['jti'] = 'jti-once'" "approved before in this run"
    qforge "... a proposal's ending naming another approver" \
      "[r.__setitem__('approver', 'idp:$ISS#mallory') for r in recs if isinstance(r, dict) and r.get('event') == 'step_up_end' and r['id'] == '$PA']" \
      "names approver"
    sed "s/approvers=idp:leads/approvers=idp:other/" "$W/p.txt" > "$W/p_other.txt"
    qforge "... the rule's IdP group not the grant's (the audit under a policy naming another)" "pass" "line $PL's IdP approvers are 'other'" "$W/p_other.txt"
    { sed -n 1p "$W/p.txt"; echo "trust approver-issuer https://idp.example.com audience varek-approvals"; sed -n '3,$p' "$W/p.txt"; } > "$W/p_iss.txt"
    qforge "... an issuer the policy does not trust to approve" "pass" "which the policy does not trust to approve" "$W/p_iss.txt"
fi

echo "== 3. the approval relay: Slack and an IdP's sign-in =="
RELAY="$HERE/tools/varek_approval_relay.py"
if [ "$(id -u)" != 0 ] || [ ! -x "$WS" ] || ! python3 -c 'import cryptography' 2> /dev/null; then
    skip "section 3 (needs root, warden-secrets and Python's cryptography package)"
else
    X="$(mktemp -d /tmp/varek_v1470x.XXXXXX)"; chmod 755 "$X"   # the run's tree: the agent's, readable
    S="$(mktemp -d /tmp/varek_v1470s.XXXXXX)"                   # the stand-ins' keys and logs: root's
    Q="$(mktemp -d /tmp/varek_v1470q.XXXXXX)"; chmod 755 "$Q"   # the relay's configuration and secrets
    RU=65532                                                    # the relay's own user (and group)
    trap 'kill $ASP $WPID $SSP $RPID $WPID3 2> /dev/null; [ -n "${KEEP:-}" ] && echo "kept ${W:-} ${A:-} $X $S $Q" || rm -rf "$T" "${W:-}" "${A:-}" "$X" "$S" "$Q"' EXIT
    python3 "$HERE/tests/v1470_standins.py" serve "$S" > "$S/serve.log" 2>&1 &
    SSP=$!
    for _ in $(seq 100); do [ -s "$S/port" ] && break; sleep 0.1; done
    SP="$(cat "$S/port")"; ISS3="https://localhost:$SP/idp"
    RP=$(python3 "$HERE/tests/free_port.py"); RB="http://127.0.0.1:$RP"
    NTOK="nt$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    SSEC="ss$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    CSEC="cs$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    BOT="xoxb-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf '%s\n' "$BOT" > "$S/slack_bot_token"
    printf '{"client_id": "varek-relay", "secret": "%s", "redirect_uri": "%s/callback"}\n' "$CSEC" "$RB" > "$S/client.json"
    lee() { printf '{"sub": "00u1lee", "email": "lee@example.test", "preferred_username": "lee", "groups": [%s]}\n' "$1" > "$S/user.json"; }
    lee '"leads"'
    for f in notify:"$NTOK" signing:"$SSEC" bot:"$BOT" client:"$CSEC"; do
        printf '%s\n' "${f#*:}" > "$Q/${f%%:*}"; chown "0:$RU" "$Q/${f%%:*}"; chmod 640 "$Q/${f%%:*}"
    done
    cp "$S/ca.pem" "$Q/ca.pem"; chmod 644 "$Q/ca.pem"
    # the relay from a copy its user can read (the checkout may not be: CI's is in the runner's home)
    cp "$RELAY" "$Q/relay.py"; chmod 644 "$Q/relay.py"; RELAY="$Q/relay.py"
    { printf 'listen 127.0.0.1:%s\npublic_url %s\nnotify_token_file %s/notify\nca_file %s/ca.pem\n' "$RP" "$RB" "$Q" "$Q"
      printf 'slack_signing_secret_file %s/signing\nslack_bot_token_file %s/bot\nslack_channel C0APPROVE\n' "$Q" "$Q"
      printf 'slack_api https://localhost:%s/slack/api\nslack_response_host localhost\n' "$SP"
      printf 'oidc_issuer %s\noidc_client_id varek-relay\noidc_client_secret_file %s/client\n' "$ISS3" "$Q"; } > "$Q/relay.conf"
    chmod 644 "$Q/relay.conf"
    asrelay() { setpriv --reuid=$RU --regid=$RU --clear-groups "$@"; }
    # A relay in the background is started without the function: $! would be the
    # shell that runs it, and the relay would outlive the test, holding its port.
    o="$(python3 -I "$RELAY" --config "$Q/relay.conf" 2>&1)"
    grep -q "refusing to run as root" <<<"$o" && pass "the relay refuses to run as root" || flunk "relay as root: $o"
    cp "$Q/relay.conf" "$Q/bad.conf"; printf 'x\n' > "$Q/wr"; chmod 644 "$Q/wr"; sed -i "s|^oidc_client_secret_file .*|oidc_client_secret_file $Q/wr|" "$Q/bad.conf"
    o="$(asrelay python3 -I "$RELAY" --config "$Q/bad.conf" --check 2>&1)"
    grep -q "others may not read or write" <<<"$o" && pass "... and a secret's file others may read" || flunk "world-readable secret: $o"
    sed "s|^oidc_issuer .*|oidc_issuer https://localhost:$SP/oidc|" "$Q/relay.conf" > "$Q/bad2.conf"
    o="$(asrelay python3 -I "$RELAY" --config "$Q/bad2.conf" --check 2>&1)"
    grep -q "refusing to start" <<<"$o" && pass "... and an issuer whose discovery it cannot read" || flunk "no discovery: $o"
    o="$(asrelay python3 -I "$RELAY" --config "$Q/relay.conf" --check 2>&1)"
    grep -q "discovery read: issuer $ISS3" <<<"$o" && pass "--check reads the configuration and the IdP's discovery, as its own user" || flunk "--check: $o"
    setpriv --reuid=$RU --regid=$RU --clear-groups python3 -I "$RELAY" --config "$Q/relay.conf" > "$Q/relay.log" 2>&1 &
    RPID=$!
    for _ in $(seq 100); do curl -s "$RB/health" > /dev/null 2>&1 && break; sleep 0.1; done
    # the run: three reads under approvers=idp:leads, each proposed and posted to the relay
    mkdir -p "$X/a" "$X/data" "$X/m"
    for f in a b c; do echo "file $f" > "$X/data/$f"; done
    chmod 644 "$X/data"/*
    cp "$W/a/ag.py" "$X/a/ag.py"                                # section 2's agent
    chmod 644 "$X/a/ag.py"
    printf 'oidc_ca = %s/ca.pem\n' "$S" > "$S/conf"; chmod 600 "$S/conf"
    { printf 'require warden 1.47\ntrust approver-issuer %s audience varek-relay\n' "$ISS3"
      printf 'allow path /usr/ readonly\nallow path /lib/ readonly\nallow path /lib64/ readonly\nallow path /etc/ readonly\n'
      printf 'allow path %s/a/ readonly\nallow path %s/m/ readonly\n' "$X" "$X"
      printf 'step_up path %s/data/ approvers=idp:leads notify=%s/notify/%s timeout=120\n' "$X" "$RB" "$NTOK"; } > "$X/p.txt"
    env -i PATH=/usr/bin:/bin timeout 170 "$WARDEN" "$X/p.txt" --secrets-conf "$S/conf" -- \
        /usr/bin/python3 "$X/a/ag.py" "$X/data" "$X/m/go" > "$X/r.out" 2> "$X/r.log" &
    WPID3=$!
    for _ in $(seq 160); do [ "$(cat "$S/slack.log" 2> /dev/null | wc -l)" -ge 3 ] && break; sleep 0.25; done
    RUN3="$(grep -o '"event":"run_start","run":"[0-9a-f]*"' "$X/r.log" | head -1 | grep -o '[0-9a-f]\{32\}')"
    mkdir -p "$X/p"
    python3 -I - "$X/r.log" "$X/p" <<'PY'
import json, os, re, sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{") and '"event":"step_up"' in l:
        r = json.loads(l)
        m = re.search(r"/data/([abc]) ", r["proposal"])
        if m:
            open(os.path.join(sys.argv[2], m[1] + ".id"), "w").write(r["id"])
            open(os.path.join(sys.argv[2], m[1] + ".txt"), "w").write(r["proposal"])
PY
    QA="$(cat "$X/p/a.id" 2> /dev/null)"; QB="$(cat "$X/p/b.id" 2> /dev/null)"; QC="$(cat "$X/p/c.id" 2> /dev/null)"
    slk() { python3 -I - "$S/slack.log" "$1" "$RUN3" "$X/p" <<'PY'
import json, os, sys
L = [json.loads(l) for l in open(sys.argv[1])]
run, pd = sys.argv[3], sys.argv[4]
def text(n):
    return open(os.path.join(pd, n + ".txt")).read()
def pid(n):
    return open(os.path.join(pd, n + ".id")).read()
def card(n):
    return [m for m in L if "blocks" in m and m["blocks"][-1]["elements"][0]["value"] == run + ":" + pid(n)][0]
sys.exit(0 if eval(sys.argv[2], {"L": L, "run": run, "text": text, "pid": pid, "card": card}) else 1)
PY
    }
    check "each proposal's notify= post reaches the relay, which posts a card to the channel" \
      slk "len([m for m in L if 'blocks' in m]) == 3 and all(m['channel'] == 'C0APPROVE' for m in L)"
    check "... the grant's exact text, as plain text (no formatting, link or mention), with Approve and Deny" \
      slk "all(any(b['type'] == 'section' and b['text'] == {'type': 'plain_text', 'text': text(n), 'emoji': False} for b in card(n)['blocks']) and [(e['action_id'], e['value']) for e in card(n)['blocks'][-1]['elements']] == [('varek_approve', run + ':' + pid(n)), ('varek_deny', run + ':' + pid(n))] for n in 'abc')"
    o="$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @"$S/client.json" "$RB/notify/wrongtoken0000000000")"
    [ "$o" = 404 ] && pass "a post to the notify path with another token is refused" || flunk "notify with a wrong token: $o"
    # press ID VERB [SECRET [AGE]]: Slack's request for a button press, signed; prints the relay's status
    N=0
    press() {
        N=$((N + 1))
        python3 -I - "$RB" "$RUN3:$1" "$2" "${3:-$SSEC}" "${4:-0}" "https://localhost:$SP/slack/respond/$N" <<'PY'
import hashlib, hmac, json, sys, time, urllib.parse, urllib.request, urllib.error
rb, val, verb, sec, age, ru = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6]
p = {"type": "block_actions", "user": {"id": "U0LEE"}, "response_url": ru,
     "actions": [{"action_id": "varek_" + verb, "value": val, "type": "button"}]}
body = urllib.parse.urlencode({"payload": json.dumps(p)}).encode()
ts = str(int(time.time()) - age)
sig = "v0=" + hmac.new(sec.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
rq = urllib.request.Request(rb + "/slack/actions", data=body, headers={
    "Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig})
try:
    print(urllib.request.urlopen(rq, timeout=20).status)
except urllib.error.HTTPError as e:
    print(e.code)
PY
    }
    link() { python3 -I -c 'import json, re, sys
L = [json.loads(l) for l in open(sys.argv[1])]
m = re.search(r"(http://\S+/login/\S+)", L[-1]["text"]) if L else None
print(m[1] if m else "")' "$S/respond.log"; }
    # browse LOGIN [nocookie|replay]: a browser: the relay's page, the IdP's sign-in, the callback; prints status and text
    browse() { python3 -I - "$1" "${2:-}" "$S/ca.pem" <<'PY'
import html, re, ssl, sys, urllib.error, urllib.request
login, mode, ca = sys.argv[1], sys.argv[2], sys.argv[3]
ctx = ssl.create_default_context(cafile=ca)
class N(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None
op = urllib.request.build_opener(N(), urllib.request.HTTPSHandler(context=ctx))
def get(u, ck=None):
    rq = urllib.request.Request(u, headers={"Cookie": ck} if ck else {})
    try:
        r = op.open(rq, timeout=30)
    except urllib.error.HTTPError as e:
        r = e
    return r.status if hasattr(r, "status") else r.code, r.headers, r.read().decode("utf-8", "replace")
st, h, body = get(login)
if st != 200:
    print(st, re.sub(r"<[^>]+>", " ", body)); sys.exit()
ck = (h.get("Set-Cookie") or "").split(";")[0]
go = html.unescape(re.search(r'<a href="([^"]+)">Sign in', body)[1])
st, h, _ = get(go)
cb = h.get("Location", "")
if st != 302 or "/callback" not in cb:
    print("idp", st, cb); sys.exit()
st, h, body = get(cb, None if mode == "nocookie" else ck)
if mode == "replay":
    st, h, body = get(cb, ck)
print(st, " ".join(re.sub(r"<[^>]+>", " ", html.unescape(body)).split()))
PY
    }
    [ "$(press "$QA" approve "${SSEC}x")" = 401 ] && pass "a button press with a bad signature is refused (401)" || flunk "bad signature"
    [ "$(press "$QA" approve "$SSEC" 400)" = 401 ] && pass "... one signed more than 300 s ago" || flunk "stale timestamp"
    [ ! -s "$S/respond.log" ] && pass "... and neither is answered" || flunk "a refused press was answered"
    [ "$(press "$QA" approve)" = 200 ] && L1="$(link)" && [ -n "$L1" ] \
      && pass "a signed press answers the presser alone (response_url, ephemeral) with a sign-in link" || flunk "press: $(tail -1 "$S/respond.log" 2> /dev/null)"
    check "... ephemeral, not replacing the card" sh -c "tail -1 '$S/respond.log' | grep -q '\"response_type\": \"ephemeral\", \"replace_original\": false'"
    o="$(browse "$L1")"
    grep -q "^200 .*lee@example.test approved proposal $QA: approved [0-9a-f]\{64\}" <<<"$o" \
      && pass "the sign-in at the IdP approves it: the Warden's answer shown" || flunk "approve a: $o"
    NA3="$(python3 -I -c 'import hashlib, sys
print(hashlib.sha256(b"varek-approval\0" + sys.argv[1].encode() + b"\0" + sys.argv[2].encode() + b"\0" + open(sys.argv[3], "rb").read()).hexdigest())' "$RUN3" "$QA" "$X/p/a.txt")"
    check "the IdP was asked with D1's nonce, PKCE's S256 and the relay's client" sh -c \
      "tail -1 '$S/authorize.log' | python3 -I -c 'import json, sys; q = json.loads(sys.stdin.read()); sys.exit(0 if q[\"nonce\"] == \"$NA3\" and q[\"code_challenge_method\"] == \"S256\" and len(q[\"code_challenge\"]) == 43 and q[\"client_id\"] == \"varek-relay\" and q[\"redirect_uri\"] == \"$RB/callback\" and q[\"prompt\"] == \"login\" else 1)'"
    check "... and the code exchanged with the verifier and the client's secret" sh -c "tail -1 '$S/token.log' | grep -q '\"ok\": true'"
    check "the outcome is posted to the card's thread" slk "L[-1].get('thread_ts') == card('a')['ts_answered'] and 'approved proposal ' + pid('a') in L[-1]['text']"
    o="$(browse "$L1")"
    grep -q "^404" <<<"$o" && pass "the sign-in link works once" || flunk "link reuse: $o"
    press "$QA" approve > /dev/null
    grep -q "is not open" <<<"$(tail -1 "$S/respond.log")" && pass "a press on an answered proposal gets no link" || flunk "answered press: $(tail -1 "$S/respond.log")"
    press "$QB" approve > /dev/null; L2="$(link)"
    o="$(browse "$L2" nocookie)"
    grep -q "^400 .*started in another browser" <<<"$o" && pass "a callback without the browser's cookie is refused (login CSRF)" || flunk "no cookie: $o"
    lee '"eng"'
    o="$(browse "$L2")"
    grep -q "^403 .*could not approve proposal $QB: refused: the approver is not in the IdP group leads" <<<"$o" \
      && pass "a signed-in user outside the rule's group: the Warden refuses, and the page says why" || flunk "not in group: $o"
    check "... posted to the thread too" slk "'could not approve proposal ' + pid('b') in L[-1]['text']"
    lee '"leads"'
    press "$QB" approve > /dev/null; L2="$(link)"
    o="$(browse "$L2" replay)"
    grep -q "^400 .*expired, was used" <<<"$o" && pass "a callback replayed is refused (the state once)" || flunk "replay: $o"
    grep -q "approved proposal $QB: approved" <<<"$(tail -1 "$S/slack.log")" \
      && pass "... after its first use approved, by a user in the group" || flunk "b approved: $(tail -1 "$S/slack.log")"
    printf '{"error": "access_denied"}\n' > "$S/user.json"
    press "$QC" deny > /dev/null; L3="$(link)"
    o="$(browse "$L3")"
    grep -q "^400 .*access_denied" <<<"$o" && pass "a sign-in the IdP refuses answers nothing" || flunk "IdP refused: $o"
    lee '"leads"'
    press "$QC" deny > /dev/null; L3="$(link)"
    o="$(browse "$L3")"
    grep -q "^200 .*lee@example.test denied proposal $QC: denied" <<<"$o" && pass "Deny, signed in, denies" || flunk "deny: $o"
    touch "$X/m/go"
    wait "$WPID3"
    grep -q '^second a file a$' "$X/r.out" && grep -q '^second b file b$' "$X/r.out" && grep -q '^second c no 13$' "$X/r.out" \
      && pass "the agent's reads follow: a and b allowed, c refused" || flunk "reads: $(cat "$X/r.out")"
    recs3() { python3 -I - "$X/r.log" "$1" <<'PY'
import json, sys
rs = [json.loads(l) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
sys.exit(0 if eval(sys.argv[2], {"rs": rs}) else 1)
PY
    }
    check "the grants name the IdP's subject, and the relay's reason with the chat user who routed it" recs3 \
      "len([g for g in rs if g.get('event') == 'grant' and g['approver'] == 'idp:$ISS3#00u1lee' and g['approver_uid'] == $RU and g['reason'] == 'via the approval relay (Slack user U0LEE)']) == 2"
    # the three proposals' posts were sent; c's second read, after its denial, proposes again, and that
    # post is sent or (the run ending first) abandoned
    check "each proposal's notify= post recorded sent (a later one's sent or abandoned)" recs3 \
      "{r['id'] for r in rs if r.get('event') == 'notify' and r['outcome'] == 'sent'} >= {'$QA', '$QB', '$QC'} and all(r['outcome'] in ('sent', 'abandoned') for r in rs if r.get('event') == 'notify')"
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$X/p.txt" --checker "$CERT" "$X/r.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" && pass "the audit passes the run" || flunk "audit: $(grep PROBLEM <<<"$o" | head -3)"
    # a JWT is eyJ... "." eyJ...: what Slack or Teams got has sign-in links, whose random codes hold "eyJ" now and then
    JWT='eyJ[A-Za-z0-9_-]*[.]eyJ'
    check "the relay wrote no token, secret or code to its log" sh -c \
      "! grep -q 'eyJ\|$SSEC\|$CSEC\|$BOT\|$NTOK' '$Q/relay.log' && ! grep -q '$JWT' '$S/slack.log' '$S/respond.log'"
    RLP="$(pgrep -u "$RU" -f "$Q/relay.py --config $Q/relay.conf" | head -1)"
    check "... and holds none on its command line" sh -c "[ -n '$RLP' ] && ! tr '\0' ' ' < /proc/$RLP/cmdline | grep -q '$SSEC\|$CSEC\|$BOT\|$NTOK'"
    check "... running as its own user (the run's approvers' socket takes it: it is not the agent's)" sh -c "[ -n '$RLP' ] && [ \"\$(stat -c %u /proc/$RLP)\" = $RU ]"
fi

echo "== 4. the approval relay: Teams =="
if [ "$(id -u)" != 0 ] || [ ! -x "$WS" ] || ! python3 -c 'import cryptography' 2> /dev/null || [ -z "${Q:-}" ]; then
    skip "section 4 (needs root, warden-secrets, Python's cryptography package, and section 3's stand-ins)"
else
    Y="$(mktemp -d /tmp/varek_v1470y.XXXXXX)"; chmod 755 "$Y"
    trap 'kill $ASP $WPID $SSP $RPID $WPID3 $RPID4 $WPID4 2> /dev/null; [ -n "${KEEP:-}" ] && echo "kept ${W:-} ${A:-} $X $S $Q $Y" || rm -rf "$T" "${W:-}" "${A:-}" "$X" "$S" "$Q" "$Y"' EXIT
    APP=6f1c0c3a-1b2d-4e5f-8a9b-0c1d2e3f4a5b; TEN=0b6f2a4e-9c8d-4b7a-a1e2-3d4c5b6a7f80
    SVC="https://localhost:$SP/teams/"; CONV="19:approvers@thread.tacv2"
    TPW="tp$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf '{"app_id": "%s", "password": "%s", "tenant": "%s"}\n' "$APP" "$TPW" "$TEN" > "$S/teams_app.json"
    printf '%s\n' "$TPW" > "$Q/teamspw"; chown "0:$RU" "$Q/teamspw"; chmod 640 "$Q/teamspw"
    RP4=$(python3 "$HERE/tests/free_port.py"); [ "$RP4" = "$RP" ] && RP4=$((RP4 + 1)); RB4="http://127.0.0.1:$RP4"
    printf '{"client_id": "varek-relay", "secret": "%s", "redirect_uri": "%s/callback"}\n' "$CSEC" "$RB4" > "$S/client.json"
    { printf 'listen 127.0.0.1:%s\npublic_url %s\nnotify_token_file %s/notify\nca_file %s/ca.pem\n' "$RP4" "$RB4" "$Q" "$Q"
      printf 'teams_app_id %s\nteams_app_password_file %s/teamspw\nteams_tenant_id %s\n' "$APP" "$Q" "$TEN"
      printf 'teams_service_url %s\nteams_conversation_id %s\n' "$SVC" "$CONV"
      printf 'teams_login_url https://localhost:%s/aad\nteams_openid_url https://localhost:%s/bf/.well-known/openidconfiguration\n' "$SP" "$SP"
      printf 'oidc_issuer %s\noidc_client_id varek-relay\noidc_client_secret_file %s/client\n' "$ISS3" "$Q"; } > "$Q/teams.conf"
    chmod 644 "$Q/teams.conf"
    sed '/^teams_tenant_id/d' "$Q/teams.conf" > "$Q/tbad.conf"
    o="$(asrelay python3 -I "$RELAY" --config "$Q/tbad.conf" --check 2>&1)"
    grep -q "Teams needs teams_tenant_id too" <<<"$o" && pass "a Teams configuration missing a part is refused" || flunk "partial Teams: $o"
    { grep '^listen\|^public_url\|^notify\|^ca_file\|^oidc_' "$Q/teams.conf"; } > "$Q/nochat.conf"
    o="$(asrelay python3 -I "$RELAY" --config "$Q/nochat.conf" --check 2>&1)"
    grep -q "no chat: configure Slack, Teams or both" <<<"$o" && pass "... and one with no chat" || flunk "no chat: $o"
    o="$(asrelay python3 -I "$RELAY" --config "$Q/teams.conf" --check 2>&1)"
    grep -q "discovery read" <<<"$o" && pass "--check reads a Teams-only configuration, the Bot Framework's keys with it" || flunk "Teams --check: $o"
    setpriv --reuid=$RU --regid=$RU --clear-groups python3 -I "$RELAY" --config "$Q/teams.conf" > "$Q/relay4.log" 2>&1 &
    RPID4=$!
    for _ in $(seq 100); do curl -s "$RB4/health" > /dev/null 2>&1 && break; sleep 0.1; done
    o="$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary '{}' "$RB4/slack/actions")"
    [ "$o" = 404 ] && pass "a Teams-only relay takes no Slack press" || flunk "Slack endpoint on a Teams-only relay: $o"
    mkdir -p "$Y/a" "$Y/data" "$Y/m" "$Y/p"
    for f in a b c; do echo "file $f" > "$Y/data/$f"; done
    chmod 644 "$Y/data"/*; cp "$W/a/ag.py" "$Y/a/ag.py"; chmod 644 "$Y/a/ag.py"
    { printf 'require warden 1.47\ntrust approver-issuer %s audience varek-relay\n' "$ISS3"
      printf 'allow path /usr/ readonly\nallow path /lib/ readonly\nallow path /lib64/ readonly\nallow path /etc/ readonly\n'
      printf 'allow path %s/a/ readonly\nallow path %s/m/ readonly\n' "$Y" "$Y"
      printf 'step_up path %s/data/ approvers=idp:leads notify=%s/notify/%s timeout=120\n' "$Y" "$RB4" "$NTOK"; } > "$Y/p.txt"
    env -i PATH=/usr/bin:/bin timeout 170 "$WARDEN" "$Y/p.txt" --secrets-conf "$S/conf" -- \
        /usr/bin/python3 "$Y/a/ag.py" "$Y/data" "$Y/m/go" > "$Y/r.out" 2> "$Y/r.log" &
    WPID4=$!
    tposts() { python3 -I -c 'import json, sys
print(len([l for l in open(sys.argv[1]) if json.loads(l).get("kind") == "post" and json.loads(l)["conv"] == sys.argv[2]]))' "$S/teams.log" "$CONV" 2> /dev/null || echo 0; }
    for _ in $(seq 160); do [ "$(tposts)" -ge 3 ] && break; sleep 0.25; done
    RUN4="$(grep -o '"event":"run_start","run":"[0-9a-f]*"' "$Y/r.log" | head -1 | grep -o '[0-9a-f]\{32\}')"
    python3 -I - "$Y/r.log" "$Y/p" <<'PY'
import json, os, re, sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{") and '"event":"step_up"' in l:
        r = json.loads(l)
        m = re.search(r"/data/([abc]) ", r["proposal"])
        if m:
            open(os.path.join(sys.argv[2], m[1] + ".id"), "w").write(r["id"])
            open(os.path.join(sys.argv[2], m[1] + ".txt"), "w").write(r["proposal"])
PY
    TA="$(cat "$Y/p/a.id" 2> /dev/null)"; TC="$(cat "$Y/p/c.id" 2> /dev/null)"
    tlog() { python3 -I - "$S/teams.log" "$1" "$RUN4" "$Y/p" "$CONV" <<'PY'
import json, os, sys
L = [json.loads(l) for l in open(sys.argv[1])]
run, pd, conv = sys.argv[3], sys.argv[4], sys.argv[5]
def text(n):
    return open(os.path.join(pd, n + ".txt")).read()
def pid(n):
    return open(os.path.join(pd, n + ".id")).read()
def card(n):
    return [m for m in L if m.get("kind") == "post" and m["conv"] == conv and
            m["body"]["attachments"][0]["content"]["actions"][0]["data"]["id"] == pid(n)][0]
sys.exit(0 if eval(sys.argv[2], {"L": L, "run": run, "text": text, "pid": pid, "card": card, "conv": conv,
                                 "json": json}) else 1)
PY
    }
    check "the bot's token comes from the tenant's token endpoint, by client credentials" sh -c "grep -q '\"ok\": true' '$S/bftoken.log'"
    check "each proposal's card is posted to the channel's conversation through the Bot Connector" \
      tlog "all(card(n)['body']['attachments'][0]['contentType'] == 'application/vnd.microsoft.card.adaptive' for n in 'abc')"
    check "... an Adaptive Card: the grant's exact text as a TextRun (no Markdown), Approve and Deny submitting the run and proposal" \
      tlog "all(any(b['type'] == 'RichTextBlock' and b['inlines'][0] == {'type': 'TextRun', 'text': text(n), 'fontType': 'Monospace'} for b in card(n)['body']['attachments'][0]['content']['body']) and [(a['type'], a['data']) for a in card(n)['body']['attachments'][0]['content']['actions']] == [('Action.Submit', {'run': run, 'id': pid(n), 'varek': 'approve'}), ('Action.Submit', {'run': run, 'id': pid(n), 'varek': 'deny'})] and not any(b['type'] == 'TextBlock' for b in card(n)['body']['attachments'][0]['content']['body']) for n in 'abc')"
    # tpress PID VERB [KEY [KID [AUD [CLAIM_SVC [EXP [ACT_SVC [TENANT [EXTRA_CLAIMS [NOAUTH]]]]]]]]]: a press, its JWT minted here; the relay's status
    tpress() {
        local pid="$1" verb="$2" key="${3:-bf1}" kid="${4:-bf1}" aud="${5:-$APP}" csvc="${6:-$SVC}" exp="${7:-300}"
        local asvc="${8:-$SVC}" ten="${9:-$TEN}" extra="${10:-}" noauth="${11:-}"
        local jwt; jwt="$(python3 "$HERE/tests/v1470_standins.py" mintbf "$S" "$key" "$kid" "$aud" "$csvc" "$exp" "$extra")"
        python3 -I - "$RB4/api/messages" "$jwt" "$noauth" "$RUN4" "$pid" "$verb" "$asvc" "$ten" "$CONV" <<'PY'
import json, sys, urllib.error, urllib.request
url, jwt, noauth, run, pid, verb, svc, ten, conv = sys.argv[1:10]
act = {"type": "message", "channelId": "msteams", "serviceUrl": svc, "id": "1700000000123",
       "from": {"id": "29:lee", "aadObjectId": "aad-lee-0001", "name": "Lee"}, "conversation": {"id": conv},
       "channelData": {"tenant": {"id": ten}}, "value": {"varek": verb, "run": run, "id": pid}}
h = {"Content-Type": "application/json"}
if not noauth:
    h["Authorization"] = "Bearer " + jwt
try:
    print(urllib.request.urlopen(urllib.request.Request(url, data=json.dumps(act).encode(), headers=h), timeout=20).status)
except urllib.error.HTTPError as e:
    print(e.code)
PY
    }
    nlinks() { python3 -I -c 'import json, sys
print(len([l for l in open(sys.argv[1]) if json.loads(l).get("kind") in ("create",) ]))' "$S/teams.log"; }
    [ "$(tpress "$TA" approve bf1 bf1 "$APP" "$SVC" 300 "$SVC" "$TEN" "" noauth)" = 401 ] && pass "a press with no Bot Framework token is refused (401)" || flunk "no token"
    [ "$(tpress "$TA" approve rogue bf1)" = 401 ] && pass "... one signed by a key the Bot Framework does not publish" || flunk "rogue key"
    [ "$(tpress "$TA" approve bf2 bf2)" = 401 ] && pass "... one by a key that does not endorse the msteams channel" || flunk "endorsement"
    [ "$(tpress "$TA" approve bf1 bf1 00000000-0000-0000-0000-000000000000)" = 401 ] && pass "... one for another bot (audience)" || flunk "audience"
    [ "$(tpress "$TA" approve bf1 bf1 "$APP" "$SVC" 300 "$SVC" "$TEN" '{"iss": "https://sts.windows.net/x/"}')" = 401 ] && pass "... one from another issuer" || flunk "issuer"
    [ "$(tpress "$TA" approve bf1 bf1 "$APP" "$SVC" -400)" = 401 ] && pass "... one expired" || flunk "expired"
    [ "$(tpress "$TA" approve bf1 bf1 "$APP" "https://other.example/")" = 401 ] && pass "... one whose serviceUrl claim is not the activity's" || flunk "serviceUrl claim"
    [ "$(tpress "$TA" approve bf1 bf1 "$APP" "https://other.example/" 300 "https://other.example/")" = 403 ] \
      && pass "... one from a service URL not the relay's (no reply goes elsewhere)" || flunk "foreign service URL"
    [ "$(tpress "$TA" approve bf1 bf1 "$APP" "$SVC" 300 "$SVC" 11111111-2222-3333-4444-555555555555)" = 403 ] \
      && pass "... one from another tenant" || flunk "other tenant"
    [ "$(nlinks)" = 0 ] && pass "... and none is answered" || flunk "a refused press was answered"
    [ "$(tpress "$TA" approve)" = 200 ] && pass "a verified press is accepted" || flunk "good press"
    check "... answered in a one-to-one chat with the presser alone (the bot's tenant), not in the channel" \
      tlog "[m for m in L if m.get('kind') == 'create'][-1]['body']['members'] == [{'id': '29:lee'}] and L[-1]['kind'] == 'post' and L[-1]['conv'] == 'a:1on1-29:lee' and '/login/' in L[-1]['body']['text'] and L[-1]['body']['textFormat'] == 'plain' and not any('/login/' in json.dumps(m) for m in L if m.get('conv') == conv)"
    tlink() { python3 -I -c 'import json, re, sys
L = [json.loads(l) for l in open(sys.argv[1])]
m = re.search(r"(http://\S+/login/\S+)", L[-1]["body"].get("text", "")) if L else None
print(m[1] if m else "")' "$S/teams.log"; }
    o="$(browse "$(tlink)")"
    grep -q "^200 .*lee@example.test approved proposal $TA: approved [0-9a-f]\{64\}" <<<"$o" \
      && pass "the sign-in at the IdP approves it" || flunk "Teams approve: $o"
    check "the outcome is posted in reply to the card, with a Revoke button (step 4)" \
      tlog "L[-1]['kind'] == 'reply' and L[-1]['conv'] == conv and L[-1]['reply_to'] == card('a')['id'] and 'approved proposal ' + pid('a') in L[-1]['body']['attachments'][0]['content']['body'][0]['inlines'][0]['text'] and L[-1]['body']['attachments'][0]['content']['actions'][0]['data'] == {'varek': 'revoke', 'run': run, 'id': pid('a')}"
    tpress "$TC" deny > /dev/null
    o="$(browse "$(tlink)")"
    grep -q "^200 .*denied proposal $TC: denied" <<<"$o" && pass "Deny in Teams, signed in, denies" || flunk "Teams deny: $o"
    touch "$Y/m/go"
    wait "$WPID4"
    grep -q '^second a file a$' "$Y/r.out" && grep -q '^second b no 13$' "$Y/r.out" && grep -q '^second c no 13$' "$Y/r.out" \
      && pass "the agent's reads follow: a allowed; b (unanswered) and c (denied) refused" || flunk "reads: $(cat "$Y/r.out")"
    check "the grant names the IdP's subject, and the Teams user who routed it" sh -c \
      "grep '\"event\":\"grant\"' '$Y/r.log' | grep -q '\"approver\":\"idp:$ISS3#00u1lee\".*\"reason\":\"via the approval relay (Teams user aad-lee-0001)\"'"
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$Y/p.txt" --checker "$CERT" "$Y/r.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" && pass "the audit passes the run" || flunk "audit: $(grep PROBLEM <<<"$o" | head -3)"
    check "the relay wrote no token or secret to its log, and Teams got none" sh -c \
      "! grep -q 'eyJ\|$TPW\|$CSEC\|$NTOK' '$Q/relay4.log' && ! grep -q '$JWT\|$TPW' '$S/teams.log'"
fi

echo "== 5. revoking a grant (D7) =="
if [ "$(id -u)" != 0 ] || [ ! -x "$WS" ] || ! python3 -c 'import cryptography' 2> /dev/null || [ -z "${Q:-}" ]; then
    skip "section 5 (needs root, warden-secrets, Python's cryptography package, and sections 2 and 3's stand-ins)"
else
    Z="$(mktemp -d /tmp/varek_v1470z.XXXXXX)"; chmod 755 "$Z"
    trap 'kill $ASP $WPID $SSP $RPID $WPID3 $RPID4 $WPID4 $RPID5 $WPID5 2> /dev/null; [ -n "${KEEP:-}" ] && echo "kept ${W:-} ${A:-} $X $S $Q ${Y:-} $Z" || rm -rf "$T" "${W:-}" "${A:-}" "$X" "$S" "$Q" "${Y:-}" "$Z"' EXIT
    # both stand-in IdPs: section 2's (tokens minted here) and section 3's (the relay's sign-in)
    cat "$A/ca.pem" "$S/ca.pem" > "$S/both.pem"; printf 'oidc_ca = %s/both.pem\n' "$S" > "$S/conf5"; chmod 600 "$S/conf5"
    RP5=$(python3 "$HERE/tests/free_port.py"); while [ "$RP5" = "$RP" ] || [ "$RP5" = "${RP4:-0}" ]; do RP5=$((RP5 + 1)); done
    RB5="http://127.0.0.1:$RP5"
    printf '{"client_id": "varek-relay", "secret": "%s", "redirect_uri": "%s/callback"}\n' "$CSEC" "$RB5" > "$S/client.json"
    sed -e "s|^listen .*|listen 127.0.0.1:$RP5|" -e "s|^public_url .*|public_url $RB5|" "$Q/relay.conf" > "$Q/relay5.conf"
    chmod 644 "$Q/relay5.conf"
    setpriv --reuid=$RU --regid=$RU --clear-groups python3 -I "$RELAY" --config "$Q/relay5.conf" > "$Q/relay5.log" 2>&1 &
    RPID5=$!
    for _ in $(seq 100); do curl -s "$RB5/health" > /dev/null 2>&1 && break; sleep 0.1; done
    lee '"leads"'
    mkdir -p "$Z/a" "$Z/data" "$Z/m" "$Z/p"
    for f in a b c d; do echo "file $f" > "$Z/data/$f"; done
    chmod 644 "$Z/data"/*
    cat > "$Z/a/ag.py" <<'PY'
import os, sys, time
d, m = sys.argv[1], sys.argv[2]
def rd(n):
    try:
        return open(os.path.join(d, n)).read().strip()
    except OSError as e:
        return "no %d" % e.errno
for step, names in (("s1", "abcd"), ("s2", "d"), ("s3", "abc")):
    for _ in range(600):
        if os.path.exists(os.path.join(m, step)):
            break
        time.sleep(0.25)
    for n in names:
        print(step, n, rd(n), flush=True)
PY
    chmod 644 "$Z/a/ag.py"
    { printf 'require warden 1.47\ntrust approver-issuer %s audience varek-approvals\n' "$ISS"
      printf 'trust approver-issuer %s audience varek-relay\n' "$ISS3"
      printf 'allow path /usr/ readonly\nallow path /lib/ readonly\nallow path /lib64/ readonly\nallow path /etc/ readonly\n'
      printf 'allow path %s/a/ readonly\nallow path %s/m/ readonly\n' "$Z" "$Z"
      printf 'step_up path %s/data/ approvers=idp:leads notify=%s/notify/%s timeout=120\n' "$Z" "$RB5" "$NTOK"; } > "$Z/p.txt"
    env -i PATH=/usr/bin:/bin timeout 200 "$WARDEN" "$Z/p.txt" --secrets-conf "$S/conf5" -- \
        /usr/bin/python3 "$Z/a/ag.py" "$Z/data" "$Z/m" > "$Z/r.out" 2> "$Z/r.log" &
    WPID5=$!
    for _ in $(seq 60); do grep -q '"event":"run_start"' "$Z/r.log" 2> /dev/null && break; sleep 0.25; done
    touch "$Z/m/s1"
    for _ in $(seq 160); do [ "$(grep -c '"event":"step_up"' "$Z/r.log" 2> /dev/null)" -ge 4 ] && break; sleep 0.25; done
    RUN5="$(grep -o '"event":"run_start","run":"[0-9a-f]*"' "$Z/r.log" | head -1 | grep -o '[0-9a-f]\{32\}')"
    SOCK5="/run/varek-approve/$RUN5.sock"
    python3 -I - "$Z/r.log" "$Z/p" <<'PY'
import json, os, re, sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{") and '"event":"step_up"' in l:
        r = json.loads(l)
        m = re.search(r"/data/([abcd]) ", r["proposal"])
        if m:
            open(os.path.join(sys.argv[2], m[1] + ".id"), "w").write(r["id"])
            open(os.path.join(sys.argv[2], m[1] + ".txt"), "w").write(r["proposal"])
PY
    ZA="$(cat "$Z/p/a.id" 2> /dev/null)"; ZB="$(cat "$Z/p/b.id" 2> /dev/null)"
    ZC="$(cat "$Z/p/c.id" 2> /dev/null)"; ZD="$(cat "$Z/p/d.id" 2> /dev/null)"
    # ask UID: the Warden's answer, on the run's approvers' socket, to the request on stdin
    ask() { timeout 20 setpriv --reuid="$1" --regid="$1" --clear-groups python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); s.shutdown(socket.SHUT_WR)
out = b""
while True:
    b = s.recv(4096)
    if not b:
        break
    out += b
print(out.decode().strip())' "$SOCK5"; }
    d7() { python3 -I -c 'import hashlib, sys
print(hashlib.sha256(b"varek-revoke\0" + sys.argv[1].encode() + b"\0" + sys.argv[2].encode()).hexdigest())' "$RUN5" "$1"; }
    d1z() { python3 -I -c 'import hashlib, sys
print(hashlib.sha256(b"varek-approval\0" + sys.argv[1].encode() + b"\0" + sys.argv[2].encode() + b"\0" + open(sys.argv[3], "rb").read()).hexdigest())' "$RUN5" "$1" "$2"; }
    gid() { sed -n 's/^approved \([0-9a-f]\{64\}\)$/\1/p' <<<"$1"; }
    GA="$(gid "$(printf 'approve %s\nreason root\n' "$ZA" | ask 0)")"
    GD="$(gid "$(printf 'approve %s\nreason root\n' "$ZD" | ask 0)")"
    [ -n "$GA" ] && [ -n "$GD" ] && pass "root approves two proposals (the rule names no Unix group): grants $(cut -c1-8 <<<"$GA"), $(cut -c1-8 <<<"$GD")" \
      || flunk "root's approvals: $GA $GD"
    touch "$Z/m/s2"
    for _ in $(seq 80); do grep -q '^s2 d ' "$Z/r.out" && break; sleep 0.25; done
    grep -q '^s2 d file d$' "$Z/r.out" && pass "one grant is used (its count 1)" || flunk "the read under GD: $(grep '^s2' "$Z/r.out")"
    o="$(python3 "$HERE/tools/varek" revoke-grant "$RUN5" "$GA" --reason "changed our minds" 2>&1)"
    grep -q "grant $(cut -c1-16 <<<"$GA") revoked: it allows nothing more" <<<"$o" \
      && pass "root revokes the other with varek revoke-grant (the run's control socket)" || flunk "varek revoke-grant: $o"
    o="$(python3 "$HERE/tools/varek" revoke-grant "$RUN5" "$GA" 2>&1)"
    grep -q "no live grant of that id" <<<"$o" && pass "... a second time is refused: it is no longer live" || flunk "revoke twice: $o"
    o="$(python3 "$HERE/tools/varek" revoke-grant "$RUN5" "$GD" 2>&1)"
    grep -q "no live grant of that id" <<<"$o" && pass "... and a grant used up is not live either" || flunk "revoke used-up: $o"
    o="$(printf 'revoke-grant 1234\n' | ask 0)"
    grep -q "need: revoke-grant GRANT-ID" <<<"$o" && pass "a malformed grant id is refused" || flunk "bad id: $o"
    # an approval by section 2's IdP, then revocations of it (say, section 2's, on this run's socket)
    SOCK="$SOCK5"
    GB="$(gid "$(say 65533 approve "$ZB" "$(tok "$(d1z "$ZB" "$Z/p/b.txt")")")")"
    [ -n "$GB" ] && pass "an IdP approval makes a third grant" || flunk "IdP approval in section 5"
    o="$(printf 'revoke-grant %s\n' "$GB" | ask 4242)"
    grep -q "refused: only root may approve" <<<"$o" && pass "a user who is not the rule's approver may not revoke it" || flunk "uid 4242 revokes: $o"
    o="$(say 65534 revoke-grant "$GB" "$(tok "$(d7 "$GB")")")"
    grep -q "^refused" <<<"$o" && pass "... nor the agent's own user, with a token" || flunk "agent revokes: $o"
    o="$(say 65533 revoke-grant "$GB" "$(tok "$(d1z "$ZB" "$Z/p/b.txt")")")"
    grep -q "nonce is not this revocation's (D7)" <<<"$o" && pass "a token bound to the approval, not the revocation, is refused" || flunk "approval nonce: $o"
    o="$(say 65533 revoke-grant "$GB" "$(tok "$(d7 "$GB")" '"groups": ["eng"]')")"
    grep -q "not in the IdP group leads" <<<"$o" && pass "... and one from outside the rule's IdP group" || flunk "group: $o"
    o="$(say 65533 revoke-grant "$GB" "$(tok "$(d7 "$GB")" '"jti": "jti-revoke"')" 'reason no longer needed\n')"
    [ "$o" = revoked ] && pass "a token bound to the revocation (D7), of the rule's group, revokes it" || flunk "IdP revoke: $o"
    # from the relay: Slack's Approve, then the Revoke button with the outcome
    N=100
    RB_SAVE="$RB"; RB="$RB5"; RUN3_SAVE="$RUN3"; RUN3="$RUN5"
    press "$ZC" approve > /dev/null; o="$(browse "$(link)")"
    GC="$(grep -o 'approved [0-9a-f]\{64\}' <<<"$o" | cut -d' ' -f2)"
    [ -n "$GC" ] && pass "an approval through the relay (Slack) makes a fourth grant" || flunk "relay approval: $o"
    check "... its outcome posted with a Revoke button" sh -c \
      "tail -1 '$S/slack.log' | python3 -I -c 'import json, sys; m = json.loads(sys.stdin.read()); sys.exit(0 if m[\"blocks\"][-1][\"elements\"][0][\"action_id\"] == \"varek_revoke\" and m[\"blocks\"][-1][\"elements\"][0][\"value\"] == \"$RUN5:$ZC\" else 1)'"
    [ "$(press "$ZC" revoke)" = 200 ] && L5="$(link)" && [ -n "$L5" ] && pass "pressing Revoke answers with a sign-in link" || flunk "revoke press"
    o="$(browse "$L5")"
    grep -q "^200 .*lee@example.test revoked grant $(cut -c1-16 <<<"$GC") (proposal $ZC): revoked" <<<"$o" \
      && pass "signing in revokes it: the page says so" || flunk "relay revoke: $o"
    check "... the IdP asked with D7's nonce for that grant" sh -c \
      "tail -1 '$S/authorize.log' | grep -q '\"nonce\": \"$(d7 "$GC")\"'"
    check "... and the thread told" sh -c "tail -1 '$S/slack.log' | grep -q 'revoked grant $(cut -c1-16 <<<"$GC")'"
    press "$ZC" revoke > /dev/null
    grep -q "not live here" <<<"$(tail -1 "$S/respond.log")" && pass "a second Revoke press gets no link" || flunk "second revoke press: $(tail -1 "$S/respond.log")"
    RB="$RB_SAVE"; RUN3="$RUN3_SAVE"
    touch "$Z/m/s3"
    wait "$WPID5"
    grep -q '^s3 a no 13$' "$Z/r.out" && grep -q '^s3 b no 13$' "$Z/r.out" && grep -q '^s3 c no 13$' "$Z/r.out" \
      && pass "the three revoked grants allow nothing: each read is refused" || flunk "reads after revocation: $(grep '^s3' "$Z/r.out")"
    recs5() { python3 -I - "$Z/r.log" "$1" <<'PY'
import json, sys
rs = [json.loads(l) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
E = [r for r in rs if r.get("event") == "grant_end"]
sys.exit(0 if eval(sys.argv[2], {"rs": rs, "E": E}) else 1)
PY
    }
    check "each revocation is recorded once, ending revoked, with its uses (0) and who" recs5 \
      "sorted((e['id'], e['ending'], e['uses'], e['revoker']) for e in E) == sorted([('$GA', 'revoked', 0, 'root'), ('$GB', 'revoked', 0, 'idp:$ISS#00u1abc'), ('$GC', 'revoked', 0, 'idp:$ISS3#00u1lee')])"
    check "... root's with its reason; an IdP revoker's with the token's details (D7's nonce), never the token" recs5 \
      "[e for e in E if e['id'] == '$GA'][0]['reason'] == 'changed our minds' and [e for e in E if e['id'] == '$GA'][0]['revoker_uid'] == 0 and [e for e in E if e['id'] == '$GB'][0]['revoker_idp']['nonce'] == '$(d7 "$GB")' and [e for e in E if e['id'] == '$GB'][0]['revoker_idp']['jti'] == 'jti-revoke' and [e for e in E if e['id'] == '$GB'][0]['reason'] == 'no longer needed' and all('token' not in e.get('revoker_idp', {}) for e in E)"
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$Z/p.txt" --checker "$CERT" "$Z/r.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" && pass "the audit passes the run" || flunk "audit: $(grep PROBLEM <<<"$o" | head -3)"
    zforge() {   # zforge LABEL PYTHON WORDS: the audit fails the forged stream for its reason
        (cd "$HERE/tests" && python3 v1270_forge.py "$Z/r.log" "$Z/f.log" "$2") > /dev/null 2>&1
        if python3 "$HERE/tools/varek_audit.py" --policy "$Z/p.txt" --checker "$CERT" "$Z/f.log" > "$Z/f.out" 2>&1; then
            flunk "forged: $1 (the audit passed it)"
        elif grep -qF -- "$3" "$Z/f.out"; then pass "forged: $1"
        else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$Z/f.out" | head -2 | tr '\n' ' '))"; fi
    }
    EA="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant_end' and r['id'] == '$GA'][0]"
    EB="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant_end' and r['id'] == '$GB'][0]"
    zforge "a revocation's uses changed" "$EA['uses'] = 1" "says 1 use(s); the records hold 0"
    zforge "... recorded twice" "recs.insert(recs.index($EA) + 1, dict($EA))" "recorded twice"
    zforge "... as root by another uid" "$EA['revoker_uid'] = 1000" "revoked as root by uid 1000"
    zforge "... an IdP revocation's nonce the approval's" "$EB['revoker_idp']['nonce'] = '$(d1z "$ZB" "$Z/p/b.txt")'" "nonce is not D7's"
    zforge "... its token's jti the approval's" "$EB['revoker_idp']['jti'] = [r for r in recs if isinstance(r, dict) and r.get('event') == 'grant' and r['id'] == '$GB'][0]['approver_idp']['jti']" "answered before in this run"
    zforge "a used grant revoked before its use" \
      "g = [r for r in recs if isinstance(r, dict) and r.get('event') == 'grant' and r['id'] == '$GD'][0]; recs.insert(recs.index(g) + 1, dict($EA, id='$GD'))" \
      "after its revocation"
fi

echo "== 6. the exports name the person (v1.47 step 6) =="
if [ -z "${Z:-}" ] || [ ! -s "$Z/r.log" ] || [ -z "${GC:-}" ]; then
    skip "section 6 (needs section 5's run)"
else
    python3 "$HERE/tools/varek_ocsf.py" --log "$Z/r.log" --policy "$Z/p.txt" --checker "$CERT" --output "$Z/r.ocsf" > "$Z/r.ocsf.out" 2>&1 \
      && python3 "$HERE/tests/ocsf_validate.py" "$Z/r.ocsf" > "$Z/r.ocsf.val" 2>&1 \
      && pass "section 5's run exported as OCSF, every event valid OCSF 1.9.0" || flunk "ocsf: $(tail -2 "$Z/r.ocsf.out" "$Z/r.ocsf.val")"
    # ocs EXPR: EXPR over the run's OCSF events (E), with ev(event, field, value), the exporters imported
    ocs() { python3 -I - "$Z/r.ocsf" "$HERE/tools" "$1" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[2])
import varek_secops, varek_sentinel, varek_otel
E = [json.loads(l) for l in open(sys.argv[1])]
def ev(name, k=None, val=None):
    return [e for e in E if e["unmapped"]["varek"].get("event") == name and (k is None or e["unmapped"]["varek"].get(k) == val)]
def otel(e):
    return {a["key"]: list(a["value"].values())[0] for a in varek_otel.log_record(e)["attributes"]}
sys.exit(0 if eval(sys.argv[3]) else 1)
PY
    }
    check "a grant the relay's sign-in approved: its actor the IdP's subject (issuer, name, email, IdP group, the token's jti), not the relay's uid" ocs \
      "(lambda g: g['actor']['user'] == {'uid': '00u1lee', 'uid_alt': 'idp:$ISS3#00u1lee', 'name': 'lee', 'domain': '$ISS3', 'type_id': 1, 'type': 'User', 'email_addr': 'lee@example.test', 'groups': [{'name': 'idp:leads'}], 'credential_uid': g['unmapped']['varek']['approver_idp']['jti']} and g['unmapped']['varek']['approver_peer_uid'] == $RU and g['unmapped']['varek']['approver'] == 'idp:$ISS3#00u1lee')(ev('grant', 'grant', '$GC')[0])"
    check "... the token's details in the event (nonce, jti, SHA-256), never the token" ocs \
      "(lambda v: set(v['approver_idp']) >= {'iss', 'sub', 'nonce', 'jti', 'token_sha256', 'iat', 'exp'} and 'token' not in v['approver_idp'])(ev('grant', 'grant', '$GC')[0]['unmapped']['varek'])"
    check "... its proposal's ending, approved by the same person (the email from the grant before it)" ocs \
      "(lambda s: s['actor']['user']['uid'] == '00u1lee' and s['actor']['user'].get('email_addr') == 'lee@example.test' and s['message'].startswith('approved by lee'))([e for e in ev('step_up_end', 'ending', 'approved') if e['unmapped']['varek'].get('grant') == '$GC'][0])"
    check "a grant approved on the approvers' socket with a token: the subject of section 2's IdP, the peer apart" ocs \
      "(lambda g: g['actor']['user']['uid'] == '00u1abc' and g['actor']['user']['domain'] == '$ISS' and g['unmapped']['varek']['approver_peer_uid'] == 65533)(ev('grant', 'grant', '$GB')[0])"
    check "... and root's approval as before (uid 0, root)" ocs \
      "(lambda g: g['actor']['user']['uid'] == '0' and g['actor']['user']['name'] == 'root' and 'uid_alt' not in g['actor']['user'])(ev('grant', 'grant', '$GA')[0])"
    check "each revocation an event of its own (grant_end): the grant, its proposal and call, the uses, who" ocs \
      "len(ev('grant_end')) == 3 and all(e['class_uid'] == 6002 and e['activity_id'] == 99 and e['unmapped']['varek']['ending'] == 'revoked' and e['unmapped']['varek']['uses'] == 0 and e['unmapped']['varek'].get('step_up') and e['unmapped']['varek'].get('object') for e in ev('grant_end'))"
    check "... root's: by uid 0, its reason; the IdP revokers': by their subjects, the token's details" ocs \
      "(lambda a, b, c: a['actor']['user']['uid'] == '0' and a['unmapped']['varek']['reason'] == 'changed our minds' and a['message'].startswith('grant $(cut -c1-16 <<<"$GA") revoked by root, after 0 use(s)') and b['actor']['user']['uid'] == '00u1abc' and b['unmapped']['varek']['revoker_idp']['jti'] == 'jti-revoke' and c['actor']['user']['uid_alt'] == 'idp:$ISS3#00u1lee')(ev('grant_end', 'grant', '$GA')[0], ev('grant_end', 'grant', '$GB')[0], ev('grant_end', 'grant', '$GC')[0])"
    check "SecOps: the subject as the principal's user, their email and name; varek_approver and varek_idp_issuer" ocs \
      "(lambda u: u['principal']['user'] == {'userid': '00u1lee', 'user_display_name': 'lee', 'email_addresses': ['lee@example.test']} and u['additional']['varek_approver'] == 'idp:$ISS3#00u1lee' and u['additional']['varek_idp_issuer'] == '$ISS3')(varek_secops.udm(ev('grant', 'grant', '$GC')[0]))"
    check "... and a revocation's revoker (varek_approver root)" ocs \
      "varek_secops.udm(ev('grant_end', 'grant', '$GA')[0])['additional']['varek_approver'] == 'root'"
    check "Sentinel: UserId the subject, Approver and IdpIssuer" ocs \
      "(lambda r: (r['UserId'], r['Approver'], r['IdpIssuer'], r['EventName']) == ('00u1lee', 'idp:$ISS3#00u1lee', '$ISS3', 'varek.grant'))(varek_sentinel.row(ev('grant', 'grant', '$GC')[0]))"
    check "OpenTelemetry: user.id, user.email, varek.approver, varek.idp.issuer" ocs \
      "(lambda o: (o['user.id'], o['user.email'], o['varek.approver'], o['varek.idp.issuer']) == ('00u1lee', 'lee@example.test', 'idp:$ISS3#00u1lee', '$ISS3'))(otel(ev('grant', 'grant', '$GC')[0]))"
fi

echo
[ "$fail" = 0 ] && echo "test_v1470: PASS ($n checks)" || echo "test_v1470: FAIL"
exit "$fail"
