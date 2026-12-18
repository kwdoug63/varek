#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1550.sh — VAREK v1.55.0: Claude Enterprise's inference hooks decided
# by the Warden (docs/security/v1.55-claude-enterprise.md).
#
#   1. the grammar (D4, D11), step 1a: the Warden reports 1.55.0 or later,
#      require warden 1.55 loads and 1.57 is refused (1.56 from v1.56.0); `hook claude
#      tenant=UUID` read alike by both parsers and printed back by each,
#      before or after the rules; refused by both before 1.55, twice, with a
#      UUID in uppercase, without its dashes, a digit short or long, in
#      braces, with a letter past f or an underscore, for another vendor,
#      without tenant=, or with a word after it; a hook policy's mcp rules
#      need no proxy (they are read from its frames), and without the line
#      they still do; a grant's mcp line is read under the hook line; a Warden running an agent refuses a hook policy, and
#      loads the same policy without the line; lint: a rule on a
#      .hooks.invalid address in a policy without the line, and a rule but
#      an mcp rule in a policy with it, can never fire, and a hook policy of
#      mcp rules has none that can't; the cross-check's v1.55 stream (the
#      oracle, the procedure and the checker read the line alike, and decide
#      a hook policy's calls alike).
#   2 to 4. step 1b's `warden POLICY --decide-hooks SOCKET`, driven as the
#      front will drive it (tests/v1550_hooks.py): 2. the start (refused
#      for a policy without the line, with a path rule, with set, with an
#      agent, without warden-hooks, at a file that is not a socket) and the
#      mapping (D2, D3: each tool_info type's address, a verified origin's
#      own, an unverified one's on .unverified.hooks.invalid, the calls
#      that map to none refused, arguments read at the policy's pointers);
#      3. frames (D4 to D7): a frame allowed only when every call is, the
#      reason and reference naming the first refused, 64 calls and not 65,
#      another organization's refused before any rule, prompts allowed and
#      counted, files and unknown types refused, unreadable frames refused,
#      a retry answered from the cache, warden-hooks confined (65534,
#      seccomp, no capability) and started again when killed, the front's
#      user checked (SO_PEERCRED, --hooks-front-uid); 4. grants and records
#      (D6, D9, D10): a step_up call refused with its grant proposed, then
#      allowed once approved, a single_use grant not spent by a frame that
#      is denied, a defer refused at once, each record carrying the frame's
#      fields and none of them in the object, a dry run allowing every
#      frame, --hooks-streams and --sign-key.
#   5 to 7. step 2's front, `varek hooks serve`, driven over HTTP by the
#      stand-in sender (tests/v1550_front.py): 5. the front (D1, D7): a
#      signature good, wrong, changed, absent, among several values, by the
#      previous secret and then refused once its file is gone and SIGHUP
#      sent; stale and future times; a retry recorded once; prompts and
#      connection tests allowed and counted, files and unknown types denied;
#      64 MiB read and decided, a byte over it denied unread; chunked bodies,
#      and two lengths refused; the log; a Warden too slow, wrong or absent
#      answered deny by the front within its deadline; a listen address not
#      loopback, a deadline past 9,900 ms and secret files others can read,
#      links, another's or not whsec_ refused; then a short fuzz of the
#      signature check and the framing (make fuzz-hooks-front for longer);
#      6. `varek hooks check` (D8) against the front, with a wrong secret,
#      over http and for another organization; 7. a dry run (D10) allowing
#      every frame, `varek policy suggest` drafting its rules, and the
#      draft, enforcing, allowing what the dry run saw; `varek refusals` on
#      both streams.
#   8. step 3's audit (tests/v1550_audit.py, D9): the streams sections 2
#      to 7 wrote pass (certificates re-checked, refusals asked again, each
#      call's address read again from its tool_info, a dry run verified and
#      not enforced, a signed stream under its pinned key); the OCSF export
#      (each call an API Activity event with who asked, valid, verified); a
#      Warden whose clock crosses UTC midnight (libfaketime; skipped
#      without it) writing two segments the audit passes; forged copies,
#      their chain made to agree, are refused: a frame's answer changed, a
#      call's record removed, a webhook-id decided twice, a grant spent by a
#      denied frame, a connector's origin changed, a refusal marked let
#      through, another organization in run_start, and an actor changed
#      (by the signatures; under the pinned key when signed again).
#   9. step 3's cross-check (tests/v1550_cross.py, D2 and D9; section 2's
#      item): the same tools/call calls, their arguments the same bytes,
#      decided by a run's proxy (gateway mode, over TLS to a stand-in MCP
#      server) and by --decide-hooks from that server's origin, verified:
#      29 written and 60 random (SEED=N to repeat a run), each with the same
#      object, verdict, rule and arguments' SHA-256 both ways. Needs root,
#      warden-proxy, warden-secrets and openssl; skipped without them.
#
#   test_v1550.sh VDP_CHECK VDP_CERT_CHECK WARDEN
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
P='https://platform.hooks.invalid/'
A="allow mcp $P tools/call web_search"
pol() { printf "require warden $2\n$3" > "$OUT/$1.txt"; }
lint() { "$VDP" "$OUT/$1.txt" lint 2>&1; }
# hook NAME VERSION BODY WANT: read alike by both parsers (both print WANT),
# or refused by both (WANT 2, and lint names WORDS)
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
refused() { both "$1" 1.55 "$2" 2 "$3" && pass "refused by both: $4" || flunk "$4: $(lint "$1")"; }

echo "== 1. the grammar =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 55, 0) else 1)' "$v" &&
  pass "the Warden reports 1.55.0 or later" || flunk "version: $v"
both g155 1.55 'allow path /usr/ readonly\n' none && pass "require warden 1.55 loads" || flunk "require warden 1.55: $(lint g155)"
both g157 1.57 'allow path /usr/ readonly\n' 2 "requires Warden 1.57; this is 1.56" &&
  pass "require warden 1.57 is refused (the grammar is 1.56 from v1.56.0)" || flunk "require warden 1.57: $(lint g157)"

both h1 1.55 "hook claude tenant=$T\n$A\n" "hook claude $T 2" &&
  pass "hook claude tenant= read alike by both parsers, and printed back" || flunk "h1: $("$VDP" "$OUT/h1.txt" hook 2>&1) / $("$CERT" "$OUT/h1.txt" hook 2>&1)"
both h2 1.55 "$A\nallow mcp https://mcp.example.com/ tools/call *\nhook claude tenant=$T\n" "hook claude $T 4" &&
  pass "... after the rules it governs, its line read alike" || flunk "h2: $("$VDP" "$OUT/h2.txt" hook 2>&1)"
both h3 1.55 "hook claude tenant=ffffffff-ffff-ffff-ffff-ffffffffffff\n$A\n" "hook claude ffffffff-ffff-ffff-ffff-ffffffffffff 2" &&
  pass "... with every digit f" || flunk "h3: $(lint h3)"

both b154 1.54 "hook claude tenant=$T\n$A\n" 2 "\`hook\` needs \`require warden 1.55\` before it" &&
  pass "refused by both under require warden 1.54" || flunk "b154: $(lint b154)"
refused tw "hook claude tenant=$T\nhook claude tenant=$T\n$A\n" "\`hook\` given twice (line 2)" "the line twice (D11)"
refused tw2 "hook claude tenant=$T\nhook claude tenant=ffffffff-ffff-ffff-ffff-ffffffffffff\n$A\n" "given twice" \
  "two organizations (D4: two need two Wardens)"
U='a tenant is a UUID in lowercase hex'
refused uc "hook claude tenant=0B6C2F1E-4A1D-4C5E-9F00-1234567890AB\n$A\n" "$U" "a UUID in uppercase"
refused nd "hook claude tenant=0b6c2f1e4a1d4c5e9f001234567890ab\n$A\n" "$U" "a UUID without its dashes"
refused sh "hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890a\n$A\n" "$U" "a UUID a digit short"
refused lg "hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890abc\n$A\n" "$U" "a UUID a digit long"
refused br "hook claude tenant={0b6c2f1e-4a1d-4c5e-9f00-1234567890ab}\n$A\n" "$U" "a UUID in braces"
refused gx "hook claude tenant=g0000000-0000-0000-0000-000000000000\n$A\n" "$U" "a letter past f"
refused us "hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00_1234567890ab\n$A\n" "$U" "an underscore for a dash"
refused em "hook claude tenant=\n$A\n" "$U" "an empty tenant"
N='need: hook claude tenant=<organization UUID>'
refused ov "hook openai tenant=$T\n$A\n" "$N" "another vendor"
refused nt "hook claude $T\n$A\n" "$N" "the UUID without tenant="
refused xw "hook claude tenant=$T extra\n$A\n" "$N" "a word after it"
refused bare "hook\n$A\n" "$N" "the word alone"

both np 1.55 "hook claude tenant=$T\n$A\n" "hook claude $T 2" && ! grep -q "proxy" "$OUT/np.txt" &&
  pass "a hook policy's mcp rules need no proxy: they are read from its frames (D1)" || flunk "np: $(lint np)"
both nh 1.55 "$A\n" 2 "an mcp rule without \`proxy inspect\`" &&
  pass "... and without the line they still do" || flunk "nh: $(lint nh)"
pol gr 1.55 "hook claude tenant=$T\nstep_up mcp https://mcp.example.com/ tools/call send_* approvers=ops mode=grant\n"
printf 'grant\nstep_up line 3\nallow mcp https://mcp.example.com/ tools/call send_a\ncount 1\n' > "$OUT/gr.grant"
a="$("$VDP" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"; b="$("$CERT" "$OUT/gr.txt" grant "$OUT/gr.grant" 2>&1)"
grep -qF '"ok":true,"step_up_line":3,"rules":1' <<<"$a" && [ "$b" = '{"grant":"ok"}' ] &&
  pass "a grant's mcp line is read under the policy's hook line, by both parsers (no proxy needed)" || flunk "grant: $a / $b"

if [ -x "$WARDEN" ]; then
    pol w1 1.55 "hook claude tenant=$T\n$A\n"
    o="$("$WARDEN" "$OUT/w1.txt" --check-startup 2>&1)"; r=$?
    [ "$r" != 0 ] && grep -qF "w1.txt:2: \`hook claude\` makes this a policy for Claude Enterprise's inference hooks" <<<"$o" &&
      grep -qF "a Warden running an agent refuses it; refusing to start" <<<"$o" &&
      pass "a Warden running an agent refuses a hook policy (D11)" || flunk "the Warden on a hook policy: $o"
    pol w2 1.55 "proxy inspect\nallow host platform.hooks.invalid:443\n$A\nallow path /usr/ readonly\n"
    o="$("$WARDEN" "$OUT/w2.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && ! grep -q "read .* differently" <<<"$o" &&
      pass "... and loads the same rules without the line, its two readings agreeing" || flunk "the Warden: $o"
else
    skip "the Warden's checks (no ./warden)"
fi

pol l1 1.55 "proxy inspect\n$A\nallow mcp https://evil.example.unverified.hooks.invalid/ tools/call *\n"
o="$(lint l1)"
grep -qxF "$OUT/l1.txt:3: mcp rule can never fire: platform.hooks.invalid is a Claude Enterprise hook address, and the policy has no \`hook claude\` line" <<<"$o" &&
  grep -qF "$OUT/l1.txt:4: mcp rule can never fire: evil.example.unverified.hooks.invalid is a Claude Enterprise hook address" <<<"$o" &&
  grep -q "2 rules, 2 can never fire" <<<"$o" &&
  pass "lint: a rule on a .hooks.invalid address without the line can never fire (D11)" || flunk "l1: $o"
pol l2 1.55 "hook claude tenant=$T\n$A\nallow path /tmp/**\n"
o="$(lint l2)"
grep -qxF "$OUT/l2.txt:4: path rule can never fire: a policy with a \`hook\` line decides only mcp rules" <<<"$o" &&
  grep -q "2 rules, 1 can never fire" <<<"$o" &&
  pass "lint: in a hook policy, a rule but an mcp rule can never fire" || flunk "l2: $o"
pol l3 1.55 "hook claude tenant=$T\n$A\nallow mcp https://application.hooks.invalid/ tools/call *\nallow mcp https://mcp.example.com/ tools/call *\n"
o="$(lint l3)"; r=$?
[ "$r" = 0 ] && grep -q "3 rules, 0 can never fire" <<<"$o" &&
  pass "lint: a hook policy's mcp rules need no host rule (no connection is made for them)" || flunk "l3: $o"

# the cross-check's v1.55 stream (tools/requirements-crosscheck.txt)
if python3 -c 'import z3' 2>/dev/null; then
    o="$(python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --fuzz 0 --fuzz-v142 0 --fuzz-v143 0 \
         --fuzz-v155 120 --seed 155 --queries 20 2>&1)"
    grep -q "smt_crosscheck: PASS" <<<"$o" &&
      pass "the cross-check: $(grep -o 'v1.55 hook lines: .*' <<<"$o" | cut -c1-160)" ||
      { flunk "the cross-check's v1.55 stream"; tail -20 <<<"$o" | sed 's/^/        /'; }
else
    skip "the cross-check's v1.55 stream (its requirements not installed: pip install -r tools/requirements-crosscheck.txt)"
fi

echo
# 2 to 4: step 1b (tests/v1550_hooks.py prints its own sections)
o="$(python3 -I "$HERE/tests/v1550_hooks.py" "$WARDEN" "$OUT/hooks" 2>&1)"; r=$?
printf '%s\n' "$o" | grep -v '^v1550_hooks:'
k="$(sed -n 's/^v1550_hooks: \([0-9]*\) checks.*/\1/p' <<<"$o")"
n=$((n + ${k:-0}))
[ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1550_hooks.py did not finish"; tail -5 <<<"$o"; }; }

echo
# 5 to 7: step 2 (tests/v1550_front.py prints its own sections)
o="$(python3 -I "$HERE/tests/v1550_front.py" "$WARDEN" "$OUT/front" 2>&1)"; r=$?
printf '%s\n' "$o" | grep -v '^v1550_front:'
k="$(sed -n 's/^v1550_front: \([0-9]*\) checks.*/\1/p' <<<"$o")"
n=$((n + ${k:-0}))
[ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1550_front.py did not finish"; tail -5 <<<"$o"; }; }
echo
# 8: step 3 (tests/v1550_audit.py, on what 2 to 7 wrote)
o="$(python3 -I "$HERE/tests/v1550_audit.py" "$OUT/hooks" "$OUT/front" "$OUT/audit" "$WARDEN" 2>&1)"; r=$?
printf '%s\n' "$o" | grep -v '^v1550_audit:'
k="$(sed -n 's/^v1550_audit: \([0-9]*\) checks.*/\1/p' <<<"$o")"
n=$((n + ${k:-0}))
[ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1550_audit.py did not finish"; tail -5 <<<"$o"; }; }
echo
# 9: step 3's cross-check (tests/v1550_cross.py)
o="$(python3 -I "$HERE/tests/v1550_cross.py" "$WARDEN" "$OUT/cross" 2>&1)"; r=$?
printf '%s\n' "$o" | grep -v '^v1550_cross:'
k="$(sed -n 's/^v1550_cross: \([0-9]*\) checks.*/\1/p' <<<"$o")"
n=$((n + ${k:-0}))
[ "$r" = 0 ] && [ -n "$k" ] || { fail=1; [ -n "$k" ] || { echo "  FAIL   tests/v1550_cross.py did not finish"; tail -5 <<<"$o"; }; }
o="$(python3 -I "$HERE/tests/fuzz_v1550_front.py" --iterations 5000 --requests 300 2>&1)"
grep -q "fuzz_v1550_front: PASS" <<<"$o" &&
  pass "the front fuzzed: $(sed -n 's/^  verify: //p' <<<"$o" | cut -c1-60); $(sed -n 's/^  framing: \(.*the Warden handed [0-9]*\).*/\1/p' <<<"$o")" ||
  { flunk "the front fuzzed"; tail -12 <<<"$o" | sed 's/^/        /'; }

echo
[ "$fail" = 0 ] && echo "test_v1550: all $n passed" || echo "test_v1550: FAILED ($n checks)"
exit "$fail"
