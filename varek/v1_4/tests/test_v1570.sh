#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1570.sh — VAREK v1.57.0: ChatGPT's calls to custom MCP servers
# decided and forwarded by the Warden (docs/security/v1.57-chatgpt-enterprise.md).
#
#   1. the grammar (D2, D3, D12), step 1: the Warden reports 1.57.0 or
#      later, require warden 1.57 loads and 1.59 is refused; `hook chatgpt
#      issuer=URL base=URL [clients=ID,...] [user-header=X-NAME]` read alike
#      by both parsers and printed back by each, with each optional value, a
#      port and a path, at the longest each may be; refused by both before
#      1.57, twice, with a claude or a copilot line too, with no `mcp gateway`
#      line, with each value malformed in turn (a URL over http, in
#      uppercase, a single label (an issuer may be localhost), an empty
#      label, port 0, 65536 or with a leading 0, a query, over 255 bytes; a
#      base on localhost or ending in '/'; a client
#      list empty, with an empty ID, a semicolon, an ID twice, 17 IDs or one
#      of 256 bytes; a header without X-, X- alone, X-Forwarded-* or
#      X-Real-IP in either case, an underscore, over 64 bytes), out of order,
#      missing one, or with a word after it; a chatgpt policy's gateways need
#      no proxy, and it may name credentials; a grant's mcp line is read under
#      the line; each gateway's route under the base (443 left out, another
#      port kept, the path kept); the Warden refuses a chatgpt policy running
#      an agent (it runs under --decide-hooks: section 2), and loads the
#      same rules without the line; lint: a rule on no gateway, on
#      a copilot or a Claude hook address, and a rule but an mcp rule can
#      never fire, and rules on the gateways can, with no host rule; the
#      cross-check's v1.57 stream (the oracle, the procedure and the checker
#      read the line alike, decide its policy's calls alike, and give each
#      gateway the same route).
#   2. to 4. step 2 (tests/v1570_chatgpt.py, as root, with a stand-in OIDC
#      provider over TLS on localhost, the v1.43 MCP stand-in over TLS behind
#      a test DNS server and CA): what a chatgpt policy can't have under
#      --decide-hooks, and the proxy's and names' options only with one; the
#      run_start; the token (D3), each of 16 bad ones refused (401, 404 or
#      503, recorded, nothing forwarded) and 5 taken (its resource claim,
#      300 s of skew, client_id, an aud list); the socket's framing; calls
#      (D5 to D7): forwarded with the credential and the user header, never
#      the user's token; the server's answer and session relayed; _meta's
#      openai/subject and openai/session recorded; a denied tool, one no rule
#      names, an argument outside its rule's, and step_up rules of both modes
#      refused at once as the tool's error naming the record (a grant
#      proposed); another method's -32000 in a 403; an Authorization or user
#      header, another path, Host or method, and a second request on a
#      connection, refused unforwarded; records (D6, D10): one chatgpt_request
#      per request, linked to its net.proxy, net.mcp and proxy_close (the
#      server's status and the SHA-256 of the bytes relayed), no token or
#      credential in the stream; run_end's count; the dry run.
#   5. to 7. step 3 (the same script, as root): `varek hooks serve --platform
#      chatgpt`, with its own Warden (--policy) and with one started on its
#      own (--routes-from); what it refuses to start with; one route per
#      gateway, the protected-resource metadata (RFC 9728) for each, and 404
#      for anything else; 405 for another method; the 401 challenge naming
#      the metadata, with error="invalid_token" for a token the Warden
#      refuses, and from the front for two Authorization headers; 400 for a
#      query, an empty body or a header twice, 413 over 1 MiB; calls through
#      the front: only the allowed headers written on, the server's answer
#      relayed byte for byte (its SHA-256 the proxy_close's), D7's answers,
#      chunked bodies; 503 with no Warden, one that doesn't answer by the
#      deadline, or one that hands on no connection; 504 past
#      --upstream-timeout and 502 for a connection closed unanswered; the
#      front's log and counts; `varek policy suggest` on the stream; `varek
#      hooks check --platform chatgpt` through a stand-in reverse proxy that
#      asks for a client certificate from a stand-in OpenAI CA: PASS with
#      one, a token and --front, FAIL with another CA's, FAIL where no
#      certificate is asked for unless --no-mtls, FAIL on another issuer;
#      and a signed run (--sign-key), for section 8. v1.58 step 4: a
#      connection its front sends no whole request on, or that is unused when
#      the Warden stops, is recorded.
#   8. step 4 (tests/v1570_audit.py): `varek_audit` on those streams (D10):
#      each request numbered, answered by its answer's rule, on a route of the
#      policy or not_found, a token that failed with no claims and no
#      connection, a forwarded one with the policy's issuer and a client of
#      its clients=, not expired past the skew, its token and jti only as
#      SHA-256s; each connection a forwarded request's, dialed to its route's
#      gateway by the gateway line, at most one call on it, by its user,
#      decided as a gateway call (certificates re-checked, refusals asked
#      again, arguments and narrowing read again), its close with the
#      server's status and the answer's SHA-256; run_start and run_end a
#      ChatGPT run's; the dry run verified, not enforced; the signed run
#      under its pinned key. Then 27 forgeries, each refused. The OCSF export
#      (each call an API Activity event, the IdP's user the actor, ChatGPT the
#      client, the upstream the destination; each request an event), valid
#      OCSF 1.9.0 and --verify'd.
#   9. step 4 (tests/v1570_cross.py): the cross-check. tests/v1550_cross.py's
#      calls and rules (written ones and 60 random ones, SEED=N repeats a
#      run), decided by a local agent's proxy run and, on the same MCP server
#      at the same address, by a ChatGPT Warden, each call a ChatGPT request
#      with a token for the server's route and the agent's body byte for
#      byte: the same object (the address and the arguments read), verdict,
#      rule, rule text and arguments' SHA-256 under record-args=hash; the
#      server sent the same calls, byte for byte; the stream audited.
#
#   test_v1570.sh VDP_CHECK VDP_CERT_CHECK WARDEN
set -u
VDP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
CERT="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
WARDEN="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d)"
fail=0 n=0
pass()  { printf '  PASS   %s\n' "$1"; n=$((n + 1)); }
flunk() { printf '  FAIL   %s\n' "$1"; fail=1; n=$((n + 1)); }
skip()  { printf '  SKIP   %s\n' "$1"; }
trap '[ -n "${KEEP:-}" ] && echo "kept $OUT" || rm -rf "$OUT"' EXIT
IS='https://login.example.com'
BA='https://varek.example.com'
H="hook chatgpt issuer=$IS base=$BA"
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
refused() { both "$1" 1.57 "$2" 2 "$3" && pass "refused by both: $4" || flunk "$4: $(lint "$1")"; }

echo "== 1. the grammar =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 57, 0) else 1)' "$v" &&
  pass "the Warden reports 1.57.0 or later" || flunk "version: $v"
both g157 1.57 'allow path /usr/ readonly\n' none && pass "require warden 1.57 loads" || flunk "require warden 1.57: $(lint g157)"
both g159 1.59 'allow path /usr/ readonly\n' 2 "requires Warden 1.59; this is 1.58" &&
  pass "require warden 1.59 is refused (the grammar is 1.58)" || flunk "require warden 1.59: $(lint g159)"

both c1 1.57 "$H\n$G\n$A\n" "hook chatgpt $IS $BA - - 2" &&
  pass "hook chatgpt read alike by both parsers, and printed back" || flunk "c1: $("$VDP" "$OUT/c1.txt" hook 2>&1) / $("$CERT" "$OUT/c1.txt" hook 2>&1)"
CL='abc_1.x-y~z,https://chatgpt.com/oauth/client.json'
both c2 1.57 "$G\n$A\n$H clients=$CL user-header=X-Varek-User\n" "hook chatgpt $IS $BA $CL X-Varek-User 4" &&
  pass "... with clients= and user-header=, after the rules it governs" || flunk "c2: $("$VDP" "$OUT/c2.txt" hook 2>&1)"
both c3 1.57 "$H user-header=x-user\n$G\n$A\n" "hook chatgpt $IS $BA - x-user 2" &&
  pass "... with user-header= alone, in lowercase" || flunk "c3: $(lint c3)"
I2='https://dev-abc123.us.auth0.com/'
B2='https://varek.example.org:8443/c/v1_~a.b-c'
both c4 1.57 "hook chatgpt issuer=$I2 base=$B2 clients=a\n$G\n$A\n" "hook chatgpt $I2 $B2 a - 2" &&
  pass "... with an issuer ending in '/', and a base with a port and a path" || flunk "c4: $(lint c4)"
U255="https://x.y/$(printf 'z%.0s' $(seq 243))"
both c5 1.57 "hook chatgpt issuer=$U255 base=$U255\n$G\n$A\n" "hook chatgpt $U255 $U255 - - 2" &&
  pass "... with an issuer and a base of 255 bytes, the most warden-secrets holds" || flunk "c5: $(lint c5)"
L16="$(python3 -c 'print(",".join("c%d" % i for i in range(16)))')"
I255="$(printf 'A%.0s' $(seq 255))"
X64="X-$(printf 'a%.0s' $(seq 62))"
both c6 1.57 "$H clients=$L16,$I255 user-header=$X64\n$G\n$A\n" 2 "clients= is 1 to 16 IDs" &&
both c6 1.57 "$H clients=${L16#c0,},$I255 user-header=$X64\n$G\n$A\n" "hook chatgpt $IS $BA ${L16#c0,},$I255 $X64 2" &&
  pass "... with 16 clients, a client ID of 255 bytes and a header of 64 (17 clients refused)" || flunk "c6: $(lint c6)"

both b156 1.56 "$H\n$G\n$A\n" 2 "\`hook chatgpt\` needs \`require warden 1.57\` before it" &&
  pass "refused by both under require warden 1.56" || flunk "b156: $(lint b156)"
refused tw "$H\n$H\n$G\n$A\n" "\`hook\` given twice (line 2)" "the line twice"
refused cl "hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab\n$H\n$G\n$A\n" "\`hook\` given twice (line 2)" \
  "a claude line as well (one hook a policy)"
refused cp "$H\nhook copilot tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab app=11111111-2222-3333-4444-555555555555 audience=$BA\n$G\n$A\n" \
  "\`hook\` given twice (line 2)" "a copilot line as well"
refused ng "$H\nallow mcp $GU tools/call create_issue\n" "\`hook chatgpt\` needs an \`mcp gateway\` line" \
  "no mcp gateway line: ChatGPT's calls are forwarded to the gateways (D2)"
UI='an issuer is https://HOST[:PORT][/PATH]'
UB='a base is https://HOST[:PORT][/PATH]'
for bad in http://login.example.com https://Login.example.com https://login 'https://login..example.com' \
           https://.example.com https://example.com. https://example.com:0 https://example.com:65536 \
           https://example.com:080 https://example.com: 'https://example.com/a?b' 'https://example.com/%%20' \
           https:// "https://x.y/$(printf 'z%.0s' $(seq 244))" "https://$(printf 'a%.0s' $(seq 64)).com"; do
    refused bi "hook chatgpt issuer=$bad base=$BA\n$G\n$A\n" "$UI" "an issuer of ${bad:0:40}"
    refused bb "hook chatgpt issuer=$IS base=$bad\n$G\n$A\n" "$UB" "a base of ${bad:0:40}"
done
refused bs "hook chatgpt issuer=$IS base=$BA/\n$G\n$A\n" "$UB" "a base ending in '/' (a route adds one)"
for bad in https://LOCALHOST https://localhost. https://localhostx https://xlocalhost; do
    refused bl "hook chatgpt issuer=$bad base=$BA\n$G\n$A\n" "$UI" "an issuer of $bad"
done
refused bk "hook chatgpt issuer=$IS base=https://localhost:8443\n$G\n$A\n" "$UB" \
  "a base on localhost (ChatGPT reaches it from outside)"
IL='https://localhost:8443/realms/varek'
both il 1.57 "hook chatgpt issuer=$IL base=$BA\n$G\n$A\n" "hook chatgpt $IL $BA - - 2" &&
  pass "... but an issuer may be on localhost (a Keycloak beside the Warden)" || flunk "il: $(lint il)"
refused bp "hook chatgpt issuer=$IS base=$BA/mcp/\n$G\n$A\n" "$UB" "a base with a path ending in '/'"
LI='clients= is 1 to 16 IDs'
refused le "$H clients=\n$G\n$A\n" "$LI" "an empty client list"
refused lc "$H clients=a,,b\n$G\n$A\n" "$LI" "an empty client ID"
refused lt "$H clients=a,\n$G\n$A\n" "$LI" "a client list ending in a comma"
refused ls "$H clients=a\;b\n$G\n$A\n" "$LI" "a client ID with a semicolon"
refused ld "$H clients=abc,abc\n$G\n$A\n" "$LI" "a client ID twice"
refused l2 "$H clients=${I255}B\n$G\n$A\n" "$LI" "a client ID of 256 bytes"
HD='user-header= is X- and 1 to 62'
for bad in Varek-User X- X-Forwarded-User x-forwarded-for X-Real-IP x-REAL-ip X-a_b "${X64}a"; do
    refused hd "$H user-header=$bad\n$G\n$A\n" "$HD" "a user header of ${bad:0:30}"
done
both hr 1.57 "$H user-header=X-Real-IPs\n$G\n$A\n" "hook chatgpt $IS $BA - X-Real-IPs 2" &&
  pass "... and X-Real-IPs is not X-Real-IP" || flunk "hr: $(lint hr)"
N='need: hook chatgpt issuer=<https URL> base=<https URL>'
refused o1 "hook chatgpt base=$BA issuer=$IS\n$G\n$A\n" "$N" "base= before issuer="
refused o2 "$H user-header=X-U clients=a\n$G\n$A\n" "$N" "user-header= before clients="
refused o3 "hook chatgpt issuer=$IS\n$G\n$A\n" "$N" "no base="
refused o4 "$H extra\n$G\n$A\n" "$N" "a word after it"
refused o5 "$H clients=a clients=b\n$G\n$A\n" "$N" "clients= twice"
refused o6 "hook chatgpt\n$G\n$A\n" "$N" "the words alone"
refused o7 "$H clients=a b\n$G\n$A\n" "$N" "a client list with a space"

both np 1.57 "$H\n$G\nmcp gateway https://tools.example.org:8443/v1/mcp\n$A\n" "hook chatgpt $IS $BA - - 2" &&
  ! grep -q "proxy" "$OUT/np.txt" &&
  pass "a chatgpt policy's gateways need no proxy, nor their ports proxied: the Warden forwards, with no agent (D2)" ||
  flunk "np: $(lint np)"
both cr 1.57 "$H\n$G\ncredential jira from file:/etc/varek/creds/jira audience=$GU\nallow mcp $GU tools/call create_issue credential=jira\n" \
  "hook chatgpt $IS $BA - - 2" &&
  pass "... and may name credentials, attached to the calls it forwards (D12)" || flunk "cr: $(lint cr)"
pol gr 1.57 "$H\n$G\nstep_up mcp $GU tools/call send_* approvers=ops mode=grant\n"
printf "grant\nstep_up line 4\nallow mcp $GU tools/call send_a\ncount 1\n" > "$OUT/gr.grant"
a="$("$VDP" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"; b="$("$CERT" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"
grep -qF '"ok":true,"step_up_line":4,"rules":1' <<<"$a" && [ "$b" = '{"grant":"ok"}' ] &&
  pass "a grant's mcp line is read under the policy's chatgpt line, by both parsers" || flunk "grant: $a / $b"

# the routes (D12): written cases; the cross-check below routes random ones
pol rt 1.57 "hook chatgpt issuer=$IS base=$BA/c\n$G\nmcp gateway https://tools.example.org:8443/v1/mcp\nmcp gateway https://a.example.net:443/\n$A\n"
o="$("$VDP" "$OUT/rt.txt" chatgpt-routes 2>&1)"
want="$BA/c/jira-mcp.internal/mcp	https://jira-mcp.internal:443/mcp
$BA/c/tools.example.org:8443/v1/mcp	https://tools.example.org:8443/v1/mcp
$BA/c/a.example.net/	https://a.example.net:443/"
[ "$o" = "$want" ] &&
  pass "each gateway's route: the base, '/', the host, the port unless 443, the path (D12)" ||
  flunk "the routes: $(diff <(echo "$want") <(echo "$o") | head -8)"
o="$("$VDP" "$OUT/g157.txt" chatgpt-routes 2>&1)"; r=$?
[ "$r" = 1 ] && grep -qF "the policy has no \`hook chatgpt\` line" <<<"$o" &&
  pass "... and a policy without the line has none" || flunk "routes without the line: $r $o"

if [ -x "$WARDEN" ]; then
    pol w1 1.57 "$H\n$G\n$A\n"
    o="$("$WARDEN" "$OUT/w1.txt" --check-startup 2>&1)"; r=$?
    [ "$r" != 0 ] && grep -qF "w1.txt:2: \`hook chatgpt\` makes this a policy for ChatGPT's calls to custom MCP servers" <<<"$o" &&
      grep -qF "refusing to start" <<<"$o" &&
      pass "a Warden running an agent refuses a chatgpt policy" || flunk "the Warden on a chatgpt policy: $o"
    pol w2 1.57 "proxy inspect\n$G\n$A\nallow path /usr/ readonly\n"
    o="$("$WARDEN" "$OUT/w2.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && ! grep -q "read .* differently" <<<"$o" &&
      pass "... and loads the same rules without the line, its two readings agreeing" || flunk "the Warden: $o"
else
    skip "the Warden's checks (no ./warden)"
fi

pol l1 1.57 "$H\n$G\n$A\nallow mcp https://other.example.com/mcp tools/call *\nallow mcp https://prebuilt.copilot.invalid/ tools/call *\nallow mcp https://platform.hooks.invalid/ tools/call *\nallow path /tmp/**\n"
o="$(lint l1)"
grep -qxF "$OUT/l1.txt:5: mcp rule can never fire: a \`hook chatgpt\` policy's calls are on its \`mcp gateway\` servers only, and this rule names none of them" <<<"$o" &&
  grep -qF "$OUT/l1.txt:6: mcp rule can never fire: prebuilt.copilot.invalid is a Copilot Studio tool address" <<<"$o" &&
  grep -qF "$OUT/l1.txt:7: mcp rule can never fire: platform.hooks.invalid is a Claude Enterprise hook address" <<<"$o" &&
  grep -qxF "$OUT/l1.txt:8: path rule can never fire: a policy with a \`hook\` line decides only mcp rules" <<<"$o" &&
  grep -q "5 rules, 4 can never fire" <<<"$o" &&
  pass "lint: in a chatgpt policy, a rule on no gateway, a copilot or Claude hook address, or a path can never fire" ||
  flunk "l1: $o"
pol l2 1.57 "$H\n$G\nmcp gateway https://tools.example.org:8443/v1/mcp\n$A\ndeny mcp https://tools.example.org:8443/v1/mcp tools/call delete_*\nstep_up mcp $GU tools/call send_* approvers=ops mode=grant\n"
o="$(lint l2)"; r=$?
[ "$r" = 0 ] && grep -q "3 rules, 0 can never fire" <<<"$o" &&
  pass "lint: a chatgpt policy's rules on its gateways need no host rule, and can fire" || flunk "l2: $o"

# the cross-check's v1.57 stream (tools/requirements-crosscheck.txt)
if python3 -c 'import z3' 2>/dev/null; then
    o="$(python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
         --fuzz-v157 150 --seed 157 --queries 20 2>&1)"
    grep -q "smt_crosscheck: PASS" <<<"$o" &&
      pass "the cross-check: $(grep -o 'v1.57 hook chatgpt lines: .*' <<<"$o" | cut -c1-170)" ||
      { flunk "the cross-check's v1.57 stream"; tail -20 <<<"$o" | sed 's/^/        /'; }
else
    skip "the cross-check's v1.57 stream (its requirements not installed: pip install -r tools/requirements-crosscheck.txt)"
fi

echo
# 2 to 7: steps 2 and 3 (tests/v1570_chatgpt.py prints its own sections; as
# root, with a stand-in OIDC provider and MCP server over TLS)
if [ "$(id -u)" != 0 ] || [ ! -x "$WARDEN" ]; then
    skip "sections 2 to 7 (they need root and ./warden, warden-proxy, warden-hooks and warden-secrets built)"
elif ! python3 -I -c 'import cryptography' 2>/dev/null; then
    skip "sections 2 to 7 (the cryptography package, for the stand-in provider's tokens)"
else
    o="$(python3 -I "$HERE/tests/v1570_chatgpt.py" "$WARDEN" "$OUT/chatgpt" 2>&1)"; r=$?
    printf '%s\n' "$o" | grep -v '^v1570_chatgpt:'
    k="$(sed -n 's/^v1570_chatgpt: \([0-9]*\) checks.*/\1/p' <<<"$o")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1570_chatgpt.py did not finish"; tail -5 <<<"$o"; }; }

    # 8: step 4, the audit and the OCSF export of those streams (tests/v1570_audit.py)
    o="$(python3 -I "$HERE/tests/v1570_audit.py" "$OUT/chatgpt" "$OUT/audit" 2>&1)"; r=$?
    printf '%s\n' "$o" | grep -v '^v1570_audit:'
    k="$(sed -n 's/^v1570_audit: \([0-9]*\) checks.*/\1/p' <<<"$o")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1570_audit.py did not finish"; tail -5 <<<"$o"; }; }
    echo

    # 9: step 4, the cross-check against a local agent's proxy run (tests/v1570_cross.py; SEED=N repeats one)
    o="$(python3 -I "$HERE/tests/v1570_cross.py" "$WARDEN" "$OUT/cross" 2>&1)"; r=$?
    printf '%s\n' "$o" | grep -v '^v1570_cross:'
    k="$(sed -n 's/^v1570_cross: \([0-9]*\) checks.*/\1/p' <<<"$o")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1570_cross.py did not finish"; tail -5 <<<"$o"; }; }
    echo
fi

[ "$fail" = 0 ] && echo "test_v1570: all $n passed" || echo "test_v1570: FAILED ($n checks)"
exit "$fail"
