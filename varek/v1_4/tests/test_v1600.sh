#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1600.sh — VAREK v1.60.0: the calls Google's Agent Gateway asks VAREK
# about, decided by the Warden (docs/security/v1.60-agent-gateway.md).
#
#   1. the grammar (D13), step 1: the Warden reports 1.60.0 or later, require
#      warden 1.60 loads and 1.61 is refused; `hook agent-gateway
#      gateway=projects/P/locations/L/agentGateways/N` read alike by both
#      parsers and printed back by each, at the longest each part may be;
#      refused by both before 1.60, twice, with another platform's line too,
#      with no `mcp gateway` line, with a credential, with drop or set, with a
#      server on another port than 443, and with each part malformed; a
#      grant's mcp line is read under the line; lint: a rule on no server of
#      the policy's, and a rule but an mcp rule, can never fire; the
#      cross-check's v1.60 stream (the oracle, the procedure and the checker
#      read the line alike and decide its policy's calls alike).
#   2. to 5. step 1 (tests/v1600_agentgw.py, as root, with a stand-in for the
#      host of Google's keys over TLS on localhost), the Warden driven as step
#      2's front will: the gateway's name; the server's address in every
#      spelling, matched or refused; the call's headers, body and size; each
#      verb's answer; Google's signed header checked, with every way it can
#      be wrong recorded and none changing a decision, no check waiting for a
#      fetch, a stopped or dead warden-secrets not stopping the Warden; a
#      grant approved and used; a dry run; messages no front would send.
#
#   6. to 9. step 2 (tests/v1600_extproc.py, as root): varek-extproc between a
#      real Envoy, in the mode Google's gateway uses, and a real Warden.
#      varek hooks check --platform agent-gateway and the files it writes for
#      Google Cloud, which Envoy is then set up from; the calls, whole and
#      refused; every way VAREK can fail, each an error with nothing at the
#      server; a dry run. They need varek-extproc (make varek-extproc) and
#      Envoy: VAREK_ENVOY=PATH, or VAREK_ENVOY=image, which takes it from the
#      image below with docker.
#
#   10. step 3 (tests/v1600_audit.py): varek audit and the OCSF export on
#      sections 2 to 5's streams, then forged copies, each refused.
#   11. step 3 (tests/v1600_cross.py, as root): the cross-check. The same calls
#      decided under the same rules by a local agent's proxy run and by an
#      Agent Gateway Warden: the same objects, verdicts, rules and bodies.
#      Uses port 443 of this host; SEED=N repeats one.
#
#   test_v1600.sh VDP_CHECK VDP_CERT_CHECK WARDEN
set -u
# Envoy 1.40.0: envoyproxy/envoy:distroless-v1.40.0
ENVOY_IMAGE=envoyproxy/envoy@sha256:23b72ac1fa94908b2ca7ebf194cc6083cd0d4913210c7d7453e4b2008ca26c84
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
xc() {       # xc SEED: half of the cross-check's v1.60 stream
    python3 -c 'import z3' 2>/dev/null || exit 77
    python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
        --fuzz-v160 50 --seed "$1" --queries 12
}
( xc 160 ) > "$OUT/xc160.log" 2>&1 &
XC1=$!
( xc 161 ) > "$OUT/xc161.log" 2>&1 &
XC2=$!
if [ -x "$WARDEN" ] && [ "$(id -u)" = 0 ] && python3 -I -c 'import cryptography' 2>/dev/null; then
    mkdir -p "$OUT/agw"; chmod 755 "$OUT/agw"
    python3 -I "$HERE/tests/v1600_agentgw.py" "$WARDEN" "$OUT/agw" > "$OUT/v1600_agentgw.log" 2>&1 &
    AGP=$!
fi

GN='projects/acme-prod/locations/us-central1/agentGateways/egress-1'
H="hook agent-gateway gateway=$GN"
GU='https://crm-mcp.example.com/mcp'
G="mcp gateway $GU"
A="allow mcp $GU tools/call get_*"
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
reads()   { both "$1" 1.60 "$2" "$3" && pass "$4" || flunk "$4: $("$VDP" "$OUT/$1.txt" hook 2>&1) / $("$CERT" "$OUT/$1.txt" hook 2>&1)"; }
refused() { both "$1" 1.60 "$2" 2 "$3" && pass "refused by both: $4" || flunk "$4: $(lint "$1") / $("$CERT" "$OUT/$1.txt" hook 2>&1)"; }

echo "== 1. the grammar =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 60, 0) else 1)' "$v" &&
  pass "the Warden reports 1.60.0 or later" || flunk "version: $v"
both g160 1.60 'allow path /usr/ readonly\n' none && pass "require warden 1.60 loads" || flunk "require warden 1.60: $(lint g160)"
both g161 1.61 'allow path /usr/ readonly\n' 2 "requires Warden 1.61; this is 1.60" &&
  pass "require warden 1.61 is refused" || flunk "require warden 1.61: $(lint g161)"

reads g1 "$H\n$G\n$A\n" "hook agent-gateway $GN 2" "hook agent-gateway read alike by both parsers, and printed back"
reads g2 "$G\nmcp gateway https://docs.example.com:443/v1/mcp\n$A\n$H\n" "hook agent-gateway $GN 5" "... after the rules it governs, with two servers"
r() { printf "%0.s$1" $(seq "$2"); }
LG="projects/$(r p 128)/locations/$(r l 63)/agentGateways/$(r n 63)"
reads g3 "hook agent-gateway gateway=$LG\n$G\n$A\n" "hook agent-gateway $LG 2" "... each part of the name at its longest"
reads g4 "hook agent-gateway gateway=projects/example.com:proj-1/locations/global/agentGateways/7\n$G\n$A\n" \
  "hook agent-gateway projects/example.com:proj-1/locations/global/agentGateways/7 2" "... a domain-scoped project, by name; a location of global"
reads g5 "hook agent-gateway gateway=projects/123456789012/locations/us-central1/agentGateways/a\n$G\n$A\n" \
  "hook agent-gateway projects/123456789012/locations/us-central1/agentGateways/a 2" "... and a project by its number"

both b158 1.58 "$H\n$G\n$A\n" 2 "\`hook agent-gateway\` needs \`require warden 1.60\` before it" &&
  pass "refused by both under require warden 1.58" || flunk "b158: $(lint b158)"
T='`hook` given twice (line 2)'
refused tw "$H\n$H\n$G\n$A\n" "$T" "the line twice"
refused gm "$H\nhook gemini issuer=https://login.example.com base=https://varek.example.com clients=a\n$G\n$A\n" "$T" "a gemini line as well"
refused gt "hook chatgpt issuer=https://login.example.com base=https://varek.example.com\n$H\n$G\n$A\n" "$T" "... a chatgpt line before it"
refused cl "hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab\n$H\n$G\n$A\n" "$T" "... a claude line"
refused cp "$H\nhook copilot tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab app=11111111-2222-3333-4444-555555555555 audience=https://varek.example.com\n$G\n$A\n" \
  "$T" "... a copilot line"
refused ng "$H\n$A\n" "" "no mcp gateway line: no server to decide for"
refused cr "$H\n$G\ncredential crm from file:/etc/varek/creds/crm audience=$GU\nallow mcp $GU tools/call get_x credential=crm\n" "" \
  "a credential: nothing is added to a call"
refused dr "$H\n$G\n$A drop /ssn\n" "" "drop: a call goes on as it was sent or not at all"
refused se "$H\n$G\n$A set /limit 5\n" "" "... and set"
refused po "$H\nmcp gateway https://crm-mcp.example.com:8443/mcp\nallow mcp https://crm-mcp.example.com:8443/mcp tools/call x\n" "" \
  "a server on a port that is not 443"
N='need: hook '
refused n1 "hook agent-gateway\n$G\n$A\n" "$N" "the words alone"
refused n2 "$H extra\n$G\n$A\n" "$N" "a word after it"
refused n3 "hook agent-gateway $GN\n$G\n$A\n" "$N" "no gateway="
refused n4 "hook agent_gateway gateway=$GN\n$G\n$A\n" "agent-gateway gateway=" "another spelling of the platform (lint names it)"
for bad in '' "/$GN" "$GN/" "$GN/x" "//networkservices.googleapis.com/$GN" \
           projects/P/locations/l/agentGateways/n projects/p/locations/L/agentGateways/n projects/p/locations/l/agentGateways/N \
           projects//locations/l/agentGateways/n projects/p/locations//agentGateways/n projects/p/locations/l/agentGateways/ \
           projects/-p/locations/l/agentGateways/n projects/p/locations/-l/agentGateways/n projects/p/locations/l/agentGateways/-n \
           projects/p/locations/l/agentgateways/n projects/p/zones/l/agentGateways/n projects/p/locations/l/gateways/n \
           projects/p/locations/l.x/agentGateways/n projects/p/locations/l/agentGateways/n_1 'projects/p/locations/l/agentGateways/*' \
           "projects/$(r p 129)/locations/l/agentGateways/n" "projects/p/locations/$(r l 64)/agentGateways/n" \
           "projects/p/locations/l/agentGateways/$(r n 64)"; do
    refused bn "hook agent-gateway gateway=$bad\n$G\n$A\n" "" "a gateway of '${bad:0:62}'"
done

pol gr 1.60 "hook agent-gateway gateway=$LG\n$G\nstep_up mcp $GU tools/call send_* approvers=ops mode=grant\n"
printf "grant\nstep_up line 4\nallow mcp $GU tools/call send_a\ncount 1\n" > "$OUT/gr.grant"
a="$("$VDP" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"; b="$("$CERT" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"
grep -qF '"ok":true,"step_up_line":4,"rules":1' <<<"$a" && [ "$b" = '{"grant":"ok"}' ] &&
  pass "a grant's mcp line is read under the policy's line, by both parsers" || flunk "grant: $a / $b"

pol l1 1.60 "$H\n$G\n$A\nallow mcp https://other.example.com/mcp tools/call *\nallow path /tmp/**\n"
o="$(lint l1)"
grep -qF "l1.txt:5: mcp rule can never fire: a \`hook agent-gateway\` policy's calls are on its \`mcp gateway\` servers only" <<<"$o" &&
  grep -qF "l1.txt:6: path rule can never fire: a policy with a \`hook\` line decides only mcp rules" <<<"$o" &&
  grep -q "3 rules, 2 can never fire" <<<"$o" &&
  pass "lint: a rule on a server the policy does not name, or a path, can never fire" || flunk "l1: $o"

for s in "160 $XC1" "161 $XC2"; do
    wait "${s#* }"; r=$?
    l="$OUT/xc${s% *}.log"
    if [ "$r" = 77 ]; then
        skip "the cross-check's v1.60 stream (its requirements not installed: pip install -r tools/requirements-crosscheck.txt)"
    elif grep -q "smt_crosscheck: PASS" "$l"; then
        pass "the cross-check, seed ${s% *}: $(grep -o 'v1.60 hook agent-gateway lines: .*' "$l" | cut -c1-170)"
    else
        flunk "the cross-check's v1.60 stream, seed ${s% *}"; tail -20 "$l" | sed 's/^/        /'
    fi
done

echo
# 2 to 5: tests/v1600_agentgw.py prints its own sections
part() {     # part NAME PID: a script run in the background, its output in NAME.log, its checks counted
    wait "$2"; r=$?
    grep -v "^$1:" "$OUT/$1.log"
    k="$(sed -n "s/^$1: \([0-9]*\) checks.*/\1/p" "$OUT/$1.log")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/$1.py did not finish"; tail -5 "$OUT/$1.log"; }; }
}
if [ -n "${AGP:-}" ]; then
    part v1600_agentgw "$AGP"
    python3 -I "$HERE/tests/v1600_audit.py" "$OUT/agw" "$OUT/audit" > "$OUT/v1600_audit.log" 2>&1 &
    AUP=$!
    if [ -x "$HERE/warden-proxy" ] && command -v openssl > /dev/null; then
        python3 -I "$HERE/tests/v1600_cross.py" "$WARDEN" "$OUT/cross" > "$OUT/v1600_cross.log" 2>&1 &
        CRP=$!
    fi
else
    skip "sections 2 to 5 and 10 (they need root, ./warden, warden-hooks and warden-secrets built, and the cryptography package)"
fi

echo
ENVOY="${VAREK_ENVOY:-}"
if [ "$ENVOY" = image ]; then
    ENVOY="$OUT/envoy"
    if c="$(docker create "$ENVOY_IMAGE" 2> "$OUT/docker.log")" && docker cp "$c:/usr/local/bin/envoy" "$ENVOY" > /dev/null; then
        docker rm "$c" > /dev/null
    else
        flunk "Envoy could not be taken from its image: $(tail -3 "$OUT/docker.log")"
        ENVOY=
    fi
fi
if [ -n "${AGP:-}" ] && [ -n "$ENVOY" ] && [ -x "$HERE/varek-extproc" ] && python3 -I -c 'import yaml' 2>/dev/null; then
    mkdir -p "$OUT/ext"; chmod 755 "$OUT/ext"
    python3 -I "$HERE/tests/v1600_extproc.py" "$WARDEN" "$HERE/varek-extproc" "$ENVOY" "$OUT/ext" > "$OUT/v1600_extproc.log" 2>&1 &
    part v1600_extproc $!
else
    skip "sections 6 to 9 (they need what 2 to 5 do, varek-extproc built, PyYAML, and VAREK_ENVOY)"
fi

echo
[ -z "${AUP:-}" ] || part v1600_audit "$AUP"
echo
if [ -n "${CRP:-}" ]; then
    part v1600_cross "$CRP"
else
    skip "section 11 (it needs what sections 2 to 5 do, warden-proxy built, and openssl)"
fi

[ "$fail" = 0 ] && echo "test_v1600: all $n passed" || echo "test_v1600: FAILED ($n checks)"
exit "$fail"
