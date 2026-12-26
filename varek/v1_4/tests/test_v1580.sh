#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1580.sh — VAREK v1.58.0: Gemini Enterprise's calls to custom MCP
# servers decided and forwarded by the Warden
# (docs/security/v1.58-gemini-enterprise.md).
#
#   1. the grammar (D2, D3, D11), step 1: the Warden reports 1.58.0 or later,
#      require warden 1.58 loads and 1.59 is refused; `hook gemini issuer=URL
#      base=URL [audience=VALUE] clients=ID,... [user-header=X-NAME]` read
#      alike by both parsers and printed back by each, with each optional
#      value (an audience as Auth0, Okta and Entra ID name one), at the
#      longest each may be; refused by both before 1.58, twice, with a
#      chatgpt, claude or copilot line too, with no `mcp gateway` line, with
#      no clients=, with each value malformed in turn, out of order, missing
#      one, or with a word after it; its gateways need no proxy, and it may
#      name credentials; a grant's mcp line is read under the line; each
#      gateway's route; the Warden refuses a gemini policy when it checks a
#      run's start or runs an agent (--decide-hooks takes it: section 3);
#      lint: a rule on no gateway, on a hook address, and a rule but an mcp rule can never fire, and an
#      audience= shared by several gateways is noted; the cross-check's v1.58
#      stream (the oracle, the procedure and the checker read the line alike,
#      decide its policy's calls alike, and give each gateway the same route).
#   2. the Warden's fixes (D12), step 1: the tables of hand-offs and of
#      capped approvals, bounded, answer as unbounded models do
#      (tests/tables_test.c); a call under a single_use line, proposed,
#      approved, made and asked for again within one second, and two such
#      calls held within one second: each approval taken, each allowing one
#      read, the audit passing, and the Warden's heap within 2 MB, a grant's
#      working memory given back (tests/v1580_single_use.py; v1.57.0 refused
#      the second approval, and its heap kept 6.7 MB). Step 2: an approval that reaches the Warden with
#      an identical call from another process goes to the held call it was
#      given for (tests/v1580_twin.py; until v1.58 the other took it); a
#      person who may approve nothing reads the Warden's reason in `varek`,
#      the approval relay and its bridge, though the Warden closed before
#      their request was read (tests/v1580_refused.py; until v1.58 it could be
#      "Broken pipe").
#   3. to 5. step 2 (tests/v1570_chatgpt.py ... gemini, as root, with a
#      stand-in OIDC provider over TLS on localhost, the v1.43 MCP stand-in
#      over TLS behind a test DNS server and CA): test_v1570.sh's sections 2
#      to 4 under a gemini policy, its front's flag WH_F_GEMINI and its
#      records gemini_*: every refusal and answer v1.57 has, nothing of a
#      call's _meta recorded; and what differs (D3): the client read from azp,
#      client_id, cid or appid, a token in which any two of them differ
#      refused though the policy names both, and one malformed; with
#      audience=, a token's aud must hold it on every route, and its resource
#      claim is not enough; the platforms' fronts get no answer from one
#      another's Warden; no record of a gemini run names another platform.
#   6. to 8. step 3, the same script: the front (`varek hooks serve --platform
#      gemini`) as test_v1570.sh's sections 5 and 6 test ChatGPT's; then the
#      door (D4): tools/gemini-door's nginx configuration behind a stand-in
#      Google Cloud Run that asks for a Google ID token, and both of the
#      nginx configurations of docs/install/gemini-enterprise.md, run by the
#      machine's nginx as they are given (skipped, and said, without one;
#      with VAREK_DOOR_IMAGE=1, as in CI, the door is the image its
#      Dockerfile builds, run by docker): a
#      call from Gemini's service agent with a user's token over 8 KiB goes
#      through all of it, one with no ID token or another customer's never
#      reaches VAREK, the ID token stops at the door, no token is logged, and a
#      host with another certificate gets nothing; `varek hooks check
#      --platform gemini`: a service open to anyone, a wrong account, a wrong
#      audience, an opaque token and a provider whose document is wrong each
#      FAIL, and it prints the values to enter in Google's console (D9).
#   9. step 4, `varek audit` and the OCSF export (D10; tests/v1570_audit.py
#      ... gemini), as test_v1570.sh's section 8, on sections 3 to 8's
#      streams: each passes; a run whose front sent nothing on connections it
#      was handed passes, each counted; run_start's audience another than the
#      policy's, or none, a field of another platform's or of a call's _meta,
#      and each forgery of v1.57's are refused; the export names Gemini, by
#      Google, as the client application.
#   10. step 4, the cross-check (tests/v1570_cross.py ... gemini), as
#      test_v1570.sh's section 9: 240 random calls through a hook gemini
#      Warden and a local agent's gateway run: the same decisions.
#   11. step 4, the soak's memory check (D13; tests/v1580_soak.py): a Warden
#      that rises by more than 1 MB after a run's first quarter fails it.
#
#   test_v1580.sh VDP_CHECK VDP_CERT_CHECK WARDEN
set -u
VDP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
CERT="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
WARDEN="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d)"; chmod 755 "$OUT"
fail=0 n=0
pass()  { printf '  PASS   %s\n' "$1"; n=$((n + 1)); }
flunk() { printf '  FAIL   %s\n' "$1"; fail=1; n=$((n + 1)); }
skip()  { printf '  SKIP   %s\n' "$1"; }
trap '[ -n "${KEEP:-}" ] && echo "kept $OUT" || rm -rf "$OUT"' EXIT

# the slow parts, run beside section 1
XC="$OUT/xc.log"
( python3 -c 'import z3' 2>/dev/null || exit 77
  python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
      --fuzz-v158 100 --seed 158 --queries 12 ) > "$XC" 2>&1 &
XCP=$!
"$HERE/tests/tables_test" > "$OUT/tables.log" 2>&1 &
TBP=$!
if [ -x "$WARDEN" ] && [ "$(id -u)" = 0 ]; then
    python3 "$HERE/tests/v1580_single_use.py" "$WARDEN" "$CERT" "$OUT/su-grant" grant > "$OUT/su-grant.log" 2>&1 &
    SGP=$!
    python3 -I "$HERE/tests/v1580_twin.py" "$WARDEN" "$CERT" "$OUT/su-twin" > "$OUT/su-twin.log" 2>&1 &
    TWP=$!
    python3 "$HERE/tests/v1580_single_use.py" "$WARDEN" "$CERT" "$OUT/su-hold" hold > "$OUT/su-hold.log" 2>&1 &
    SHP=$!
fi
if [ -x "$WARDEN" ] && [ "$(id -u)" = 0 ] && python3 -I -c 'import cryptography' 2>/dev/null; then
    mkdir -p "$OUT/gemini"; chmod 755 "$OUT/gemini"
    python3 -I "$HERE/tests/v1570_chatgpt.py" "$WARDEN" "$OUT/gemini" gemini > "$OUT/gemini.log" 2>&1 &
    GMP=$!
fi

IS='https://login.example.com'
BA='https://varek.example.com'
CL='0oa1b2c3'
H="hook gemini issuer=$IS base=$BA"
HC="$H clients=$CL"
GU='https://jira-mcp.internal/mcp'
G="mcp gateway $GU"
A="allow mcp $GU tools/call create_issue arg /project in [\"ENG\",\"OPS\"]"
pol() { printf "require warden $2\n$3" > "$OUT/$1.txt"; }
lint() { "$VDP" "$OUT/$1.txt" lint 2>&1; }
# both NAME VERSION BODY WANT [WORDS]: read alike by both parsers (both print
# WANT), or refused by both (WANT 2, and lint names WORDS)
both() {
    pol "$1" "$2" "$3"
    local a b; a="$("$VDP" "$OUT/$1.txt" hook 2>&1)"; local ra=$?
    b="$("$CERT" "$OUT/$1.txt" hook 2>&1)"; local rb=$?
    if [ "$4" = 2 ]; then
        [ "$ra" = 2 ] && [ "$rb" != 0 ] && { [ -z "${5:-}" ] || grep -qF -- "$5" <<<"$(lint "$1")"; }
    else
        [ "$ra" = 0 ] && [ "$rb" = 0 ] && [ "$a" = "$4" ] && [ "$b" = "$4" ]
    fi
}
reads()   { both "$1" 1.58 "$2" "$3" && pass "$4" || flunk "$4: $("$VDP" "$OUT/$1.txt" hook 2>&1) / $("$CERT" "$OUT/$1.txt" hook 2>&1)"; }
refused() { both "$1" 1.58 "$2" 2 "$3" && pass "refused by both: $4" || flunk "$4: $(lint "$1")"; }

echo "== 1. the grammar =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 58, 0) else 1)' "$v" &&
  pass "the Warden reports 1.58.0 or later" || flunk "version: $v"
both g158 1.58 'allow path /usr/ readonly\n' none && pass "require warden 1.58 loads" || flunk "require warden 1.58: $(lint g158)"
both g159 1.59 'allow path /usr/ readonly\n' 2 "requires Warden 1.59; this is 1.58" &&
  pass "require warden 1.59 is refused (the grammar is 1.58)" || flunk "require warden 1.59: $(lint g159)"

reads g1 "$HC\n$G\n$A\n" "hook gemini $IS $BA - $CL - 2" "hook gemini read alike by both parsers, and printed back"
CS='abc_1.x-y~z,0b6c2f1e-4a1d-4c5e-9f00-1234567890ab'
reads g2 "$G\n$A\n$H audience=api://default clients=$CS user-header=X-Varek-User\n" \
  "hook gemini $IS $BA api://default $CS X-Varek-User 4" \
  "... with audience= (Okta's api://default), two clients and user-header=, after the rules it governs"
reads g3 "$HC user-header=x-user\n$G\n$A\n" "hook gemini $IS $BA - $CL x-user 2" "... with user-header= and no audience="
for au in "$BA/jira-mcp.internal/mcp" https://api.example.com/v1/ 0b6c2f1e-4a1d-4c5e-9f00-1234567890ab \
          api://0b6c2f1e-4a1d-4c5e-9f00-1234567890ab; do
    reads g4 "$H audience=$au clients=$CL\n$G\n$A\n" "hook gemini $IS $BA $au $CL - 2" "... with an audience of $au"
done
I2='https://dev-abc123.us.auth0.com/'
B2='https://varek.example.org:8443/c/v1_~a.b-c'
reads g5 "hook gemini issuer=$I2 base=$B2 clients=a\n$G\n$A\n" "hook gemini $I2 $B2 - a - 2" \
  "... with an issuer ending in '/', and a base with a port and a path"
U255="https://x.y/$(printf 'z%.0s' $(seq 243))"
I255="$(printf 'A%.0s' $(seq 255))"
X64="X-$(printf 'a%.0s' $(seq 62))"
L15="$(python3 -c 'print(",".join("c%d" % i for i in range(15)))')"
reads g6 "hook gemini issuer=$U255 base=$U255 audience=$I255 clients=$L15,$I255 user-header=$X64\n$G\n$A\n" \
  "hook gemini $U255 $U255 $I255 $L15,$I255 $X64 2" \
  "... with an issuer, a base, an audience and a client ID of 255 bytes, 16 clients and a header of 64"

both b157 1.57 "$HC\n$G\n$A\n" 2 "\`hook gemini\` needs \`require warden 1.58\` before it" &&
  pass "refused by both under require warden 1.57" || flunk "b157: $(lint b157)"
refused tw "$HC\n$HC\n$G\n$A\n" "\`hook\` given twice (line 2)" "the line twice"
refused gc "$HC\nhook chatgpt issuer=$IS base=$BA\n$G\n$A\n" "\`hook\` given twice (line 2)" "a chatgpt line as well (one hook a policy)"
refused cg "hook chatgpt issuer=$IS base=$BA\n$HC\n$G\n$A\n" "\`hook\` given twice (line 2)" "... before it"
refused cl "hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab\n$HC\n$G\n$A\n" "\`hook\` given twice (line 2)" "a claude line as well"
refused cp "$HC\nhook copilot tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab app=11111111-2222-3333-4444-555555555555 audience=$BA\n$G\n$A\n" \
  "\`hook\` given twice (line 2)" "a copilot line as well"
refused ng "$HC\nallow mcp $GU tools/call create_issue\n" "\`hook gemini\` needs an \`mcp gateway\` line: the servers Gemini's calls" \
  "no mcp gateway line: Gemini's calls are forwarded to the gateways (D2)"
N='need: hook gemini issuer=<https URL> base=<https URL>'
refused nc "$H\n$G\n$A\n" "$N" "no clients=: nothing else says whose Gemini calls (D3)"
refused n2 "$H audience=a user-header=X-U\n$G\n$A\n" "$N" "... with an audience and a header"
UI='an issuer is https://HOST[:PORT][/PATH]'
UB='a base is https://HOST[:PORT][/PATH]'
for bad in http://login.example.com https://Login.example.com https://login 'https://login..example.com' \
           https://example.com:0 https://example.com:65536 https://example.com:080 'https://example.com/a?b' \
           https:// "${U255}z"; do
    refused bi "hook gemini issuer=$bad base=$BA clients=$CL\n$G\n$A\n" "$UI" "an issuer of ${bad:0:40}"
    refused bb "hook gemini issuer=$IS base=$bad clients=$CL\n$G\n$A\n" "$UB" "a base of ${bad:0:40}"
done
refused bs "hook gemini issuer=$IS base=$BA/ clients=$CL\n$G\n$A\n" "$UB" "a base ending in '/' (a route adds one)"
refused bk "hook gemini issuer=$IS base=https://localhost:8443 clients=$CL\n$G\n$A\n" "$UB" "a base on localhost (Gemini reaches it from outside)"
UA='audience= is 1 to 255 of'
for bad in '' 'a,b' 'a;b' 'a?b' "${I255}B"; do
    refused ba "$H audience=$bad clients=$CL\n$G\n$A\n" "$UA" "an audience of '${bad:0:20}'"
done
LI='clients= is 1 to 16 IDs'
for bad in '' 'a,,b' 'a,' 'a;b' 'abc,abc' "${I255}B" "$L15,x,y"; do
    refused le "$H clients=$bad\n$G\n$A\n" "$LI" "clients of '${bad:0:20}'"
done
HD='user-header= is X- and 1 to 62'
for bad in Varek-User X- X-Forwarded-User x-REAL-ip X-a_b "${X64}a"; do
    refused hd "$HC user-header=$bad\n$G\n$A\n" "$HD" "a user header of ${bad:0:30}"
done
refused o1 "hook gemini base=$BA issuer=$IS clients=$CL\n$G\n$A\n" "$N" "base= before issuer="
refused o2 "$HC audience=a\n$G\n$A\n" "$N" "audience= after clients="
refused o3 "$H user-header=X-U clients=a\n$G\n$A\n" "$N" "user-header= before clients="
refused o4 "$HC extra\n$G\n$A\n" "$N" "a word after it"
refused o5 "$HC clients=b\n$G\n$A\n" "$N" "clients= twice"
refused o6 "hook gemini\n$G\n$A\n" "$N" "the words alone"
refused o7 "hook gemini issuer=$IS clients=$CL\n$G\n$A\n" "$N" "no base="
refused o8 "hook google issuer=$IS base=$BA clients=$CL\n$G\n$A\n" "hook gemini issuer=<https URL>" "hook google (lint names the four)"

reads cr "$HC\n$G\nmcp gateway https://tools.example.org:8443/v1/mcp\ncredential jira from file:/etc/varek/creds/jira audience=$GU\nallow mcp $GU tools/call create_issue credential=jira\n" \
  "hook gemini $IS $BA - $CL - 2" "a gemini policy's gateways need no proxy, and it may name credentials (D11)"
pol gr 1.58 "$H audience=api://default clients=$L15,$I255 user-header=$X64\n$G\nstep_up mcp $GU tools/call send_* approvers=ops mode=grant\n"
printf "grant\nstep_up line 4\nallow mcp $GU tools/call send_a\ncount 1\n" > "$OUT/gr.grant"
a="$("$VDP" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"; b="$("$CERT" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"
grep -qF '"ok":true,"step_up_line":4,"rules":1' <<<"$a" && [ "$b" = '{"grant":"ok"}' ] &&
  pass "a grant's mcp line is read under the policy's gemini line, by both parsers" || flunk "grant: $a / $b"

pol rt 1.58 "hook gemini issuer=$IS base=$BA/c clients=$CL\n$G\nmcp gateway https://tools.example.org:8443/v1/mcp\nmcp gateway https://a.example.net:443/\n$A\n"
o="$("$VDP" "$OUT/rt.txt" gemini-routes 2>&1)"
want="$BA/c/jira-mcp.internal/mcp	https://jira-mcp.internal:443/mcp
$BA/c/tools.example.org:8443/v1/mcp	https://tools.example.org:8443/v1/mcp
$BA/c/a.example.net/	https://a.example.net:443/"
[ "$o" = "$want" ] && pass "each gateway's route, as a chatgpt policy's: the base, '/', the host, the port unless 443, the path" ||
  flunk "the routes: $(diff <(echo "$want") <(echo "$o") | head -8)"
o="$("$VDP" "$OUT/rt.txt" chatgpt-routes 2>&1)"; r=$?
[ "$r" = 1 ] && grep -qF "the policy has no \`hook chatgpt\` line" <<<"$o" &&
  pass "... and none as a chatgpt policy's" || flunk "chatgpt-routes on a gemini policy: $r $o"

if [ -x "$WARDEN" ]; then
    pol w1 1.58 "$HC\n$G\n$A\n"
    for how in "--check-startup" "-- /bin/true"; do
        # shellcheck disable=SC2086
        o="$(timeout 10 "$WARDEN" "$OUT/w1.txt" $how 2>&1)"; r=$?
        [ "$r" != 0 ] && grep -qF "w1.txt:2: \`hook gemini\` makes this a policy for Gemini Enterprise's calls to custom MCP servers, decided and forwarded with no agent" <<<"$o" &&
          grep -qF "refusing to start" <<<"$o" &&
          pass "the Warden refuses a gemini policy with $how (--decide-hooks takes it: section 3)" || flunk "the Warden on a gemini policy: $o"
    done
    pol w2 1.58 "proxy inspect\n$G\n$A\nallow path /usr/ readonly\n"
    o="$("$WARDEN" "$OUT/w2.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && ! grep -q "read .* differently" <<<"$o" &&
      pass "... and loads the same rules without the line, its two readings agreeing" || flunk "the Warden: $o"
else
    skip "the Warden's checks (no ./warden)"
fi

pol l1 1.58 "$HC\n$G\n$A\nallow mcp https://other.example.com/mcp tools/call *\nallow mcp https://prebuilt.copilot.invalid/ tools/call *\nallow mcp https://platform.hooks.invalid/ tools/call *\nallow path /tmp/**\n"
o="$(lint l1)"
grep -qxF "$OUT/l1.txt:5: mcp rule can never fire: a \`hook gemini\` policy's calls are on its \`mcp gateway\` servers only, and this rule names none of them" <<<"$o" &&
  grep -qF "$OUT/l1.txt:6: mcp rule can never fire: prebuilt.copilot.invalid is a Copilot Studio tool address" <<<"$o" &&
  grep -qF "$OUT/l1.txt:7: mcp rule can never fire: platform.hooks.invalid is a Claude Enterprise hook address" <<<"$o" &&
  grep -qxF "$OUT/l1.txt:8: path rule can never fire: a policy with a \`hook\` line decides only mcp rules" <<<"$o" &&
  grep -q "5 rules, 4 can never fire" <<<"$o" &&
  pass "lint: in a gemini policy, a rule on no gateway, a copilot or Claude hook address, or a path can never fire" || flunk "l1: $o"
AN="note: with audience=, a user's token is accepted on each of this policy's 2 gateways' routes"
pol l2 1.58 "$H audience=api://default clients=$CL\n$G\nmcp gateway https://tools.example.org:8443/v1/mcp\n$A\ndeny mcp https://tools.example.org:8443/v1/mcp tools/call delete_*\n"
o="$(lint l2)"; r=$?
[ "$r" = 0 ] && grep -qF "l2.txt:2: $AN" <<<"$o" && grep -q "2 rules, 0 can never fire" <<<"$o" &&
  pass "lint notes an audience= that several gateways share (D3)" || flunk "l2: $o"
pol l3 1.58 "$H audience=api://default clients=$CL\n$G\n$A\n"
pol l4 1.58 "$HC\n$G\nmcp gateway https://tools.example.org:8443/v1/mcp\n$A\nallow mcp https://tools.example.org:8443/v1/mcp tools/call x\n"
! grep -q "with audience=" <<<"$(lint l3; lint l4)" && pass "... and none for one gateway, or with no audience=" || flunk "l3, l4: $(lint l3; lint l4)"

wait "$XCP"; r=$?
if [ "$r" = 77 ]; then
    skip "the cross-check's v1.58 stream (its requirements not installed: pip install -r tools/requirements-crosscheck.txt)"
elif grep -q "smt_crosscheck: PASS" "$XC"; then
    pass "the cross-check: $(grep -o 'v1.58 hook gemini lines: .*' "$XC" | cut -c1-170)"
else
    flunk "the cross-check's v1.58 stream"; tail -20 "$XC" | sed 's/^/        /'
fi

echo
echo "== 2. the Warden's fixes (D12) =="
wait "$TBP"; r=$?
sed 's/^  \(PASS\|FAIL\) .*/&/' "$OUT/tables.log"
k="$(grep -c '^  PASS' "$OUT/tables.log")"; n=$((n + k))
[ "$r" = 0 ] && [ "$k" = 5 ] || flunk "tests/tables_test: exit $r, $k of 5 checks passed"
if [ -n "${SGP:-}" ]; then
    wait "$SGP" && pass "single_use, asked for again within the same second: $(head -1 "$OUT/su-grant.log")" ||
      flunk "single_use, mode=grant: $(tr '\n' ' ' < "$OUT/su-grant.log" | cut -c1-600)"
    wait "$SHP" && pass "... and two such calls held at once: $(head -1 "$OUT/su-hold.log")" ||
      flunk "single_use, mode=hold: $(tr '\n' ' ' < "$OUT/su-hold.log" | cut -c1-600)"
else
    skip "single_use under a live Warden (needs root and ./warden)"
fi
if [ -n "${TWP:-}" ]; then
    wait "$TWP" && pass "an approval that arrives with an identical call goes to the held call it was given for: $(head -1 "$OUT/su-twin.log")" ||
      flunk "a held call and its twin: $(tr '\n' ' ' < "$OUT/su-twin.log" | cut -c1-600)"
fi
o="$(python3 -I "$HERE/tests/v1580_refused.py" 2>&1)"; r=$?
grep -v '^v1580_refused:' <<<"$o"
k="$(sed -n 's/^v1580_refused: \([0-9]*\) checks.*/\1/p' <<<"$o")"
n=$((n + ${k:-0}))
[ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || echo "  FAIL   tests/v1580_refused.py did not finish"; }

echo
# 3 to 5: step 2; 6 to 8: step 3 (tests/v1570_chatgpt.py prints its own sections)
if [ -n "${GMP:-}" ]; then
    wait "$GMP"; r=$?
    grep -v '^v1570_gemini:' "$OUT/gemini.log"
    k="$(sed -n 's/^v1570_gemini: \([0-9]*\) checks.*/\1/p' "$OUT/gemini.log")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1570_chatgpt.py gemini did not finish"; tail -5 "$OUT/gemini.log"; }; }
else
    skip "sections 3 to 10 (they need root, ./warden, warden-proxy, warden-hooks and warden-secrets built, and the cryptography package)"
fi

# 9 to 11: step 4 (each script prints its own section)
part() {     # part NAME PID: a script run in the background, its output in NAME.log, its checks counted
    wait "$2"; r=$?
    grep -v "^$1:" "$OUT/$1.log"
    k="$(sed -n "s/^$1: \([0-9]*\) checks.*/\1/p" "$OUT/$1.log")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/$1.py did not finish"; tail -5 "$OUT/$1.log"; }; }
}
if [ -n "${GMP:-}" ]; then
    python3 -I "$HERE/tests/v1570_audit.py" "$OUT/gemini" "$OUT/audit" gemini > "$OUT/v1570_audit.log" 2>&1 &
    AUP=$!
    # SEED=N repeats one
    python3 -I "$HERE/tests/v1570_cross.py" "$WARDEN" "$OUT/cross" gemini > "$OUT/v1570_cross.log" 2>&1 &
    CRP=$!
    part v1570_audit "$AUP"
    part v1570_cross "$CRP"
fi
python3 -I "$HERE/tests/v1580_soak.py" "$OUT/soak" > "$OUT/v1580_soak.log" 2>&1 &
part v1580_soak $!

[ "$fail" = 0 ] && echo "test_v1580: all $n passed" || echo "test_v1580: FAILED ($n checks)"
exit "$fail"
