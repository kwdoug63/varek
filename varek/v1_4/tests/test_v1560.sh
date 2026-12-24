#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1560.sh — VAREK v1.56.0: Copilot Studio's tool calls decided by the
# Warden (docs/security/v1.56-copilot-studio.md).
#
#   1. the grammar and the mapping (D2, D3, D4, D11), step 1: the Warden
#      reports 1.56.0 or later, require warden 1.56 loads and 1.59 is
#      refused; `hook copilot tenant=UUID app=UUID audience=AUD
#      [environments=LIST] [agents=LIST]` read alike by both parsers and
#      printed back by each, with each optional list and an audience that is
#      a URL with a path or a UUID; refused by both before 1.56, twice, with
#      a claude line too, with each value malformed in turn (the UUIDs in
#      uppercase or without dashes; an audience over http, with a port, in
#      uppercase, a single label, an empty label, a query, over 255 bytes; a
#      list empty, with an empty ID, a space, a slash, an ID twice, 33 IDs or
#      one of 129 bytes), out of order, missing one, or with a word after
#      it; a copilot policy's mcp rules need no proxy, and a grant's mcp line
#      is read under the line; the Warden refuses a copilot policy running an
#      agent, and under --decide-hooks with no warden-secrets to check its
#      tokens (making no socket), and loads the same rules
#      without the line; lint: a rule on a .copilot.invalid address without
#      the line, a rule on any other address with it, a copilot address no
#      tool maps to (two labels, another port, another path) and a rule but
#      an mcp rule can never fire, and a copilot policy's rules on the tool
#      addresses can; the mapping of a tool's type to its address, written
#      cases; the cross-check's v1.56 stream (the oracle, the procedure and
#      the checker read the line alike, decide a copilot policy's calls
#      alike, and map tool types alike).
#   2. to 4. step 2 (tests/v1560_copilot.py, as root, with a stand-in Entra
#      serving the tenant's keys over TLS): the start (the Entra options, the
#      run_start); the token on /validate and analyze, good (v2.0, v1.0, the
#      tenant's other key) and each of 22 bad ones (401, recorded, nothing
#      read or decided, no token in the stream); keys that can't be fetched;
#      the mapping, inputValues and matchers, unmapped and unreadable
#      requests, each reasonCode and its reason, diagnostics' reference;
#      plannerContext hashed, never kept; a body over 1 MiB; the tenant,
#      environments= and agents=; the deadline; the socket's framing; a
#      step_up's grant approved and used once; the dry run.
#   5. to 7. step 3 (tests/v1560_front.py): `varek hooks serve --platform
#      copilot` before the Warden, driven by the stand-in Copilot Studio
#      (tests/v1560_standins.py): both endpoints under --path, the token,
#      api-version and correlation ID handed on, 404, 405, Authorization
#      headers, chunked bodies, a body over 1 MiB, the deadline with a Warden
#      that doesn't answer and with none, nothing of the token or the
#      planner's context in the log; `varek hooks check --platform copilot`
#      with and without a token; a dry run, `varek policy suggest` drafting
#      rules with each tool's name, the draft enforcing, `varek refusals`.
#   8. step 4 (tests/v1560_audit.py): `varek_audit` on the streams of
#      sections 2 to 7 and a signed run (each call's address read again from
#      its type, its token's application, its agent's tenant and scope, each
#      request's answer, reason and reference, the 401s and validations, the
#      planner's context never kept, run_end's counts; two decisions of one
#      plan step reported), forged copies of them refused, the OCSF export
#      (the Entra user as actor, the agent as ai_agent).
#   9. step 4 (tests/v1560_cross.py): the cross-check. tests/v1550_cross.py's
#      proxy run, and the same calls as Copilot Studio requests for a
#      connector's tool: with the address set aside, the same objects byte
#      for byte, verdicts, rules, rule texts and arguments' SHA-256.
#
#   test_v1560.sh VDP_CHECK VDP_CERT_CHECK WARDEN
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
T='0b6c2f1e-4a1d-4c5e-9f00-1234567890ab'
AP='11111111-2222-3333-4444-555555555555'
AU='https://security.contoso.com'
H="hook copilot tenant=$T app=$AP audience=$AU"
P='https://prebuilt.copilot.invalid/'
A="allow mcp $P tools/call tool-123 arg /bcc absent"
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
refused() { both "$1" 1.56 "$2" 2 "$3" && pass "refused by both: $4" || flunk "$4: $(lint "$1")"; }

echo "== 1. the grammar and the mapping =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 56, 0) else 1)' "$v" &&
  pass "the Warden reports 1.56.0 or later" || flunk "version: $v"
both g156 1.56 'allow path /usr/ readonly\n' none && pass "require warden 1.56 loads" || flunk "require warden 1.56: $(lint g156)"
both g159 1.59 'allow path /usr/ readonly\n' 2 "requires Warden 1.59; this is 1.58" &&
  pass "require warden 1.59 is refused (the grammar is 1.58 from v1.58.0)" || flunk "require warden 1.59: $(lint g159)"

both c1 1.56 "$H\n$A\n" "hook copilot $T $AP $AU - - 2" &&
  pass "hook copilot read alike by both parsers, and printed back" || flunk "c1: $("$VDP" "$OUT/c1.txt" hook 2>&1) / $("$CERT" "$OUT/c1.txt" hook 2>&1)"
E="Default-$T,4f1d2c3b-0000-4000-8000-00000000abcd"
both c2 1.56 "$A\n$H environments=$E agents=cr123_agent.v2,9a8b-x\n" "hook copilot $T $AP $AU $E cr123_agent.v2,9a8b-x 3" &&
  pass "... with environments= and agents=, after the rules it governs" || flunk "c2: $("$VDP" "$OUT/c2.txt" hook 2>&1)"
both c3 1.56 "$H agents=a\n$A\n" "hook copilot $T $AP $AU - a 2" &&
  pass "... with agents= alone" || flunk "c3: $(lint c3)"
both c4 1.56 "hook copilot tenant=$T app=$AP audience=$AP\n$A\n" "hook copilot $T $AP $AP - - 2" &&
  pass "... with an audience that is the application's UUID" || flunk "c4: $(lint c4)"
both c5 1.56 "hook copilot tenant=$T app=$AP audience=https://varek.example.org/copilot/v1_~a.b-c/\n$A\n" \
  "hook copilot $T $AP https://varek.example.org/copilot/v1_~a.b-c/ - - 2" &&
  pass "... with an audience that has a path" || flunk "c5: $(lint c5)"
A255="https://x.y/$(printf 'z%.0s' $(seq 243))"
both c6 1.56 "hook copilot tenant=$T app=$AP audience=$A255\n$A\n" "hook copilot $T $AP $A255 - - 2" &&
  pass "... with an audience of 255 bytes, the most warden-secrets holds" || flunk "c6: $(lint c6)"
L32="$(python3 -c 'print(",".join("a%d" % i for i in range(32)))')"
I128="$(printf 'A%.0s' $(seq 128))"
both c6 1.56 "$H environments=$L32 agents=$I128\n$A\n" "hook copilot $T $AP $AU $L32 $I128 2" &&
  pass "... with 32 environments and an agent ID of 128 bytes" || flunk "c6: $(lint c6)"

both b155 1.55 "$H\n$A\n" 2 "\`hook copilot\` needs \`require warden 1.56\` before it" &&
  pass "refused by both under require warden 1.55" || flunk "b155: $(lint b155)"
refused tw "$H\n$H\n$A\n" "\`hook\` given twice (line 2)" "the line twice"
refused cl "hook claude tenant=$T\n$H\n$A\n" "\`hook\` given twice (line 2)" "a claude line as well (one hook a policy, D11)"
UU='a tenant is a UUID in lowercase hex'
AA='an app is a UUID in lowercase hex'
AD='an audience is https://HOST[/PATH]'
refused tu "hook copilot tenant=0B6C2F1E-4A1D-4C5E-9F00-1234567890AB app=$AP audience=$AU\n$A\n" "$UU" "a tenant in uppercase"
refused tn "hook copilot tenant=0b6c2f1e4a1d4c5e9f001234567890ab app=$AP audience=$AU\n$A\n" "$UU" "a tenant without its dashes"
refused au "hook copilot tenant=$T app={$AP} audience=$AU\n$A\n" "$AA" "an app in braces"
refused ae "hook copilot tenant=$T app= audience=$AU\n$A\n" "$AA" "an empty app"
for bad in http://security.contoso.com https://security.contoso.com:443 https://Security.contoso.com https://localhost \
           'https://security..contoso.com' https://.contoso.com https://contoso.com. 'https://contoso.com/a?b' \
           'https://contoso.com/%%20' "api://$AP" https:// "https://x.y/$(printf 'z%.0s' $(seq 244))" \
           "https://$(printf 'a%.0s' $(seq 64)).com"; do
    refused aud "hook copilot tenant=$T app=$AP audience=$bad\n$A\n" "$AD" "an audience of ${bad:0:40}"
done
LI='environments= is 1 to 32 IDs'
refused le "$H environments=\n$A\n" "$LI" "an empty list"
refused lc "$H environments=a,,b\n$A\n" "$LI" "an empty ID in a list"
refused lt "$H environments=a,\n$A\n" "$LI" "a list ending in a comma"
refused ls "$H environments=a/b\n$A\n" "$LI" "an ID with a slash"
refused ld "$H environments=abc,abc\n$A\n" "$LI" "an ID twice"
refused l33 "$H environments=$L32,a32\n$A\n" "$LI" "33 IDs"
refused gl "$H agents=${I128}B\n$A\n" "agents= is 1 to 32 IDs" "an agent ID of 129 bytes"
N='need: hook copilot tenant=<Entra tenant UUID> app=<application UUID> audience=<URL or UUID>'
refused o1 "hook copilot app=$AP tenant=$T audience=$AU\n$A\n" "$N" "app= before tenant="
refused o2 "$H agents=a environments=b\n$A\n" "$N" "agents= before environments="
refused o3 "hook copilot tenant=$T app=$AP\n$A\n" "$N" "no audience="
refused o4 "$H extra\n$A\n" "$N" "a word after it"
refused o5 "$H environments=a environments=b\n$A\n" "$N" "environments= twice"
refused o6 "hook copilot\n$A\n" "$N" "the words alone"

both np 1.56 "$H\n$A\n" "hook copilot $T $AP $AU - - 2" && ! grep -q "proxy" "$OUT/np.txt" &&
  pass "a copilot policy's mcp rules need no proxy: they are read from Copilot Studio's requests (D1)" || flunk "np: $(lint np)"
pol gr 1.56 "$H environments=e1 agents=a1\nstep_up mcp $P tools/call send_* approvers=ops mode=grant\n"
printf "grant\nstep_up line 3\nallow mcp $P tools/call send_a\ncount 1\n" > "$OUT/gr.grant"
a="$("$VDP" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"; b="$("$CERT" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"
grep -qF '"ok":true,"step_up_line":3,"rules":1' <<<"$a" && [ "$b" = '{"grant":"ok"}' ] &&
  pass "a grant's mcp line is read under the policy's copilot line, by both parsers" || flunk "grant: $a / $b"

if [ -x "$WARDEN" ]; then
    pol w1 1.56 "$H\n$A\n"
    o="$("$WARDEN" "$OUT/w1.txt" --check-startup 2>&1)"; r=$?
    [ "$r" != 0 ] && grep -qF "w1.txt:2: \`hook copilot\` makes this a policy for Copilot Studio's tool calls" <<<"$o" &&
      grep -qF "a Warden running an agent refuses it; refusing to start" <<<"$o" &&
      pass "a Warden running an agent refuses a copilot policy (D11)" || flunk "the Warden on a copilot policy: $o"
    mkdir -p "$OUT/sock" && chmod 755 "$OUT/sock"
    o="$(timeout 20 "$WARDEN" "$OUT/w1.txt" --decide-hooks "$OUT/sock/h.sock" --secrets-bin "$OUT/no-such" 2>&1)"; r=$?
    [ "$r" != 0 ] && [ "$r" != 124 ] && grep -qF "warden-secrets: cannot open $OUT/no-such" <<<"$o" &&
      [ ! -e "$OUT/sock/h.sock" ] && ! grep -q '"event":"run_start"' <<<"$o" &&
      pass "--decide-hooks with a copilot policy and no warden-secrets to check its tokens refuses to start, making no socket" ||
      flunk "--decide-hooks: $r $o"
    pol w2 1.56 "proxy inspect\nallow host prebuilt.copilot.invalid:443\n$A\nallow path /usr/ readonly\n"
    o="$("$WARDEN" "$OUT/w2.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && ! grep -q "read .* differently" <<<"$o" &&
      pass "... and loads the same rules without the line, its two readings agreeing" || flunk "the Warden: $o"
else
    skip "the Warden's checks (no ./warden)"
fi

pol l1 1.56 "proxy inspect\n$A\nallow mcp https://connector.copilot.invalid/ tools/call *\n"
o="$(lint l1)"
grep -qxF "$OUT/l1.txt:3: mcp rule can never fire: prebuilt.copilot.invalid is a Copilot Studio tool address, and the policy has no \`hook copilot\` line" <<<"$o" &&
  grep -qF "$OUT/l1.txt:4: mcp rule can never fire: connector.copilot.invalid is a Copilot Studio tool address" <<<"$o" &&
  grep -q "2 rules, 2 can never fire" <<<"$o" &&
  pass "lint: a rule on a .copilot.invalid address without the line can never fire (D11)" || flunk "l1: $o"
pol l2 1.56 "$H\n$A\nallow mcp https://mcp.example.com/ tools/call *\nallow mcp https://platform.hooks.invalid/ tools/call *\nallow path /tmp/**\n"
o="$(lint l2)"
grep -qxF "$OUT/l2.txt:4: mcp rule can never fire: Copilot Studio names no server, so a \`hook copilot\` policy's calls are on https://KIND.copilot.invalid/ addresses only" <<<"$o" &&
  grep -qF "$OUT/l2.txt:5: mcp rule can never fire: platform.hooks.invalid is a Claude Enterprise hook address" <<<"$o" &&
  grep -qxF "$OUT/l2.txt:6: path rule can never fire: a policy with a \`hook\` line decides only mcp rules" <<<"$o" &&
  grep -q "4 rules, 3 can never fire" <<<"$o" &&
  pass "lint: in a copilot policy, a rule on a server's address, a Claude hook address or a path can never fire (D3)" || flunk "l2: $o"
pol l3 1.56 "$H\n$A\nallow mcp https://a.b.copilot.invalid/ tools/call *\nallow mcp https://flow.copilot.invalid:8443/ tools/call *\nallow mcp https://flow.copilot.invalid/v1 tools/call *\n"
o="$(lint l3)"
[ "$(grep -c "mcp rule can never fire: no tool maps to it; a Copilot Studio tool's address is https://KIND.copilot.invalid/" <<<"$o")" = 3 ] &&
  grep -q "4 rules, 3 can never fire" <<<"$o" &&
  pass "lint: a copilot address no tool maps to (two labels, another port, another path) can never fire" || flunk "l3: $o"
pol l4 1.56 "$H\n$A\nallow mcp https://connector.copilot.invalid/ tools/call *\nstep_up mcp https://flow.copilot.invalid/ tools/call send_* approvers=ops mode=grant\n"
o="$(lint l4)"; r=$?
[ "$r" = 0 ] && grep -q "3 rules, 0 can never fire" <<<"$o" &&
  pass "lint: a copilot policy's rules on tool addresses need no host rule, and can fire" || flunk "l4: $o"

# the mapping (D3): written cases; the cross-check below maps random ones
m="$(printf '%s\n' PrebuiltToolDefinition ConnectorToolDefinition ToolDefinition Flow 'Prebuilt ToolDefinition' \
     'Prebuilt-ToolDefinition' '' "$(printf 'a%.0s' $(seq 63))ToolDefinition" "$(printf 'a%.0s' $(seq 64))" \
     "$(printf 'a%.0s' $(seq 129))" 'Ünï' | "$VDP" "$OUT/g156.txt" copilot-map 2>&1)"
want="https://prebuilt.copilot.invalid/
https://connector.copilot.invalid/
https://tooldefinition.copilot.invalid/
https://flow.copilot.invalid/
unmapped
unmapped
unmapped
https://$(printf 'a%.0s' $(seq 63)).copilot.invalid/
unmapped
unmapped
unmapped"
[ "$m" = "$want" ] &&
  pass "the mapping: a type lowercased, ToolDefinition dropped, letters and digits only, a label at most (D3)" ||
  flunk "the mapping: $(diff <(echo "$want") <(echo "$m") | head -8)"

# the cross-check's v1.56 stream (tools/requirements-crosscheck.txt)
if python3 -c 'import z3' 2>/dev/null; then
    o="$(python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
         --fuzz-v156 150 --seed 156 --queries 20 2>&1)"
    grep -q "smt_crosscheck: PASS" <<<"$o" &&
      pass "the cross-check: $(grep -o 'v1.56 hook copilot lines: .*' <<<"$o" | cut -c1-170)" ||
      { flunk "the cross-check's v1.56 stream"; tail -20 <<<"$o" | sed 's/^/        /'; }
else
    skip "the cross-check's v1.56 stream (its requirements not installed: pip install -r tools/requirements-crosscheck.txt)"
fi

echo
# 2 to 7: steps 2 and 3 (tests/v1560_copilot.py and tests/v1560_front.py print
# their own sections; as root, with a stand-in Entra over TLS)
if [ "$(id -u)" != 0 ] || [ ! -x "$WARDEN" ]; then
    skip "sections 2 to 9 (they need root and ./warden, warden-hooks and warden-secrets built)"
elif ! python3 -I -c 'import cryptography' 2>/dev/null; then
    skip "sections 2 to 9 (the cryptography package, for the stand-in Entra's tokens)"
else
    o="$(python3 -I "$HERE/tests/v1560_copilot.py" "$WARDEN" "$OUT/copilot" 2>&1)"; r=$?
    printf '%s\n' "$o" | grep -v '^v1560_copilot:'
    k="$(sed -n 's/^v1560_copilot: \([0-9]*\) checks.*/\1/p' <<<"$o")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1560_copilot.py did not finish"; tail -5 <<<"$o"; }; }
    echo
    # 5 to 7: step 3 (tests/v1560_front.py prints its own sections)
    o="$(python3 -I "$HERE/tests/v1560_front.py" "$WARDEN" "$OUT/front" 2>&1)"; r=$?
    printf '%s\n' "$o" | grep -v '^v1560_front:'
    k="$(sed -n 's/^v1560_front: \([0-9]*\) checks.*/\1/p' <<<"$o")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1560_front.py did not finish"; tail -5 <<<"$o"; }; }
    echo
    # 8: step 4, the audit and the OCSF export (tests/v1560_audit.py)
    o="$(python3 -I "$HERE/tests/v1560_audit.py" "$OUT/copilot" "$OUT/front" "$OUT/audit" "$WARDEN" 2>&1)"; r=$?
    printf '%s\n' "$o" | grep -v '^v1560_audit:'
    k="$(sed -n 's/^v1560_audit: \([0-9]*\) checks.*/\1/p' <<<"$o")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1560_audit.py did not finish"; tail -5 <<<"$o"; }; }
    echo
    # 9: step 4, the cross-check against a proxy run (tests/v1560_cross.py; SEED=N repeats one)
    o="$(python3 -I "$HERE/tests/v1560_cross.py" "$WARDEN" "$OUT/cross" 2>&1)"; r=$?
    printf '%s\n' "$o" | grep -v '^v1560_cross:'
    k="$(sed -n 's/^v1560_cross: \([0-9]*\) checks.*/\1/p' <<<"$o")"
    n=$((n + ${k:-0}))
    [ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1560_cross.py did not finish"; tail -5 <<<"$o"; }; }
fi

echo
[ "$fail" = 0 ] && echo "test_v1560: all $n passed" || echo "test_v1560: FAILED ($n checks)"
exit "$fail"
