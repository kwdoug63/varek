#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1511.sh — VAREK v1.51.1: lint says what it could not decide, and which
# arguments an approval can't bind (docs/security/v1.51.1-lint.md).
#
#   1. the version: the Warden reports 1.51.1 or later; the grammar stays 1.51;
#   2. the summary (D1): a policy every rule of which is decided lints with
#      1.51.0's last line, byte for byte; rules not decided are counted after
#      the words before them ("N rules, D can never fire, U not decided"), in
#      lint and in the Warden's load summary; lint's exit status as in 1.51.0
#      (since 1.52.0 lint decides rules with arg matchers, so the rules left
#      undecided here are ones whose search over the arguments hits its
#      budget: docs/security/v1.52-arg-reachability.md);
#   3. the note (D2): a step_up rule for a tool gets one note for each pointer
#      another rule for the same tool decides on and it doesn't name, with the
#      line and a matcher for the type that rule tests; none when it names
#      them, none for another tool, a glob tool name against a rule written the
#      same; the Warden prints it at load; it doesn't change lint's exit status;
#   4. nothing else changes: the JSON analysis carries no note and no new key,
#      with a rule not decided among its rules (decisions, records and certificates: every older suite, and
#      `make crosscheck`).
#
#   test_v1511.sh VDP_CHECK WARDEN
set -u
VDP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
WARDEN="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d)"
fail=0 n=0
pass()  { printf '  PASS   %s\n' "$1"; n=$((n + 1)); }
flunk() { printf '  FAIL   %s\n' "$1"; fail=1; n=$((n + 1)); }
trap '[ -n "${KEEP:-}" ] && echo "kept $OUT" || rm -rf "$OUT"' EXIT
H='require warden 1.51\nproxy inspect\nallow host t.example:443\n'
U='https://t.example/mcp'
lint() { "$VDP" "$1" lint 2>&1; }
rc()   { "$VDP" "$1" lint > /dev/null 2>&1; echo $?; }
load() { "$WARDEN" "$1" -- /bin/true 2>&1; }

echo "== 1. the version =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 51, 1) else 1)' "$v" &&
  pass "the Warden reports 1.51.1 or later" || flunk "version: $v"
printf 'require warden 1.55\nallow path /usr/ readonly\n' > "$OUT/r152.txt"
printf 'require warden 1.51\nallow path /usr/ readonly\n' > "$OUT/r151.txt"
[ "$(rc "$OUT/r152.txt")" = 2 ] && [ "$(rc "$OUT/r151.txt")" = 0 ] &&
  pass "the grammar is 1.51 or later (1.54 from v1.54.0): 1.51 loads, require warden 1.55 refused" || flunk "grammar: $(lint "$OUT/r152.txt")"

echo "== 2. the summary (D1) =="
printf 'require warden 1.51\nallow path /usr/ readonly\nallow path /tmp/\n' > "$OUT/clean.txt"
o="$(lint "$OUT/clean.txt")"
[ "$(tail -1 <<<"$o")" = "$OUT/clean.txt: 2 rules, 0 can never fire" ] && [ "$(rc "$OUT/clean.txt")" = 0 ] &&
  pass "every rule decided: the last line as in 1.51.0, byte for byte, exit 0" || flunk "clean: $o"
# budget N: 62 rules for tool s that no call gets past without a search over
# 2^30 picks, then N rules after them the search gives up on (not decided)
budget() {
    printf "$H"
    for k in $(seq -w 0 29); do printf 'deny mcp %s tools/call s arg /x glob "v%s*" arg /y prefix "v%s"\n' "$U" "$k" "$k"; done
    for c in $(seq 0 31); do
        printf 'deny mcp %s tools/call s' "$U"
        for b in 0 1 2 3 4; do printf ' arg /p%d =%d' "$b" $(( (c >> (4 - b)) & 1 )); done
        printf '\n'
    done
    for t in $(seq 1 "$1"); do
        printf 'allow mcp %s tools/call s arg /x glob "v*" arg /y glob "v*"' "$U"
        for b in 0 1 2 3 4; do printf ' arg /p%d range 0..1' "$b"; done
        printf '\n'
    done
}
budget 2 > "$OUT/two.txt"
o="$(lint "$OUT/two.txt")"
[ "$(tail -1 <<<"$o")" = "$OUT/two.txt: 65 rules, 0 can never fire, 2 not decided" ] && [ "$(rc "$OUT/two.txt")" = 0 ] &&
  pass "two rules not decided: '65 rules, 0 can never fire, 2 not decided', exit 0" || flunk "two: $o"
grep -q ' 0 can never fire' <<<"$o" && pass "... and a match on ' 0 can never fire' still holds" || flunk "match: $o"
[ "$(grep -c 'reachability not decided' <<<"$o")" = 2 ] && pass "... each undecided rule's own line, as in 1.51.0" || flunk "lines: $o"
{ printf 'deny path /etc/\nallow path /etc/ld.so.cache readonly\n'; budget 1; } > "$OUT/dead.txt"
o="$(lint "$OUT/dead.txt")"
[ "$(tail -1 <<<"$o")" = "$OUT/dead.txt: 66 rules, 1 can never fire, 1 not decided" ] && [ "$(rc "$OUT/dead.txt")" = 1 ] &&
  pass "a dead rule and an undecided one: '1 can never fire, 1 not decided', exit 1 as in 1.51.0" || flunk "dead: $o"
o="$(load "$OUT/clean.txt")"
grep -q "loaded policy .* with 2 rules (0 can never fire), sha256" <<<"$o" &&
  pass "the Warden's load summary, every rule decided: as in 1.51.0" || flunk "load clean: $o"
o="$(load "$OUT/two.txt")"
grep -q "loaded policy .* with 65 rules (0 can never fire, 2 not decided), sha256" <<<"$o" &&
  pass "... two undecided: '(0 can never fire, 2 not decided)'" || flunk "load two: $o"
o="$(load "$OUT/dead.txt")"
grep -q "loaded policy .* with 66 rules (1 can never fire, 1 not decided), sha256" <<<"$o" &&
  pass "... a dead rule and an undecided one: '(1 can never fire, 1 not decided)'" || flunk "load dead: $o"

echo "== 3. the note (D2) =="
printf "${H}deny mcp $U tools/call send arg /recipient prefix \"evil\"\nallow mcp $U tools/call send arg /n range 1..9 arg /flag =true arg /cc drop\nstep_up mcp $U tools/call send arg /target prefix \"\" mode=hold\nallow mcp $U tools/call *\n" > "$OUT/n1.txt"
o="$(lint "$OUT/n1.txt")"
grep -qF "n1.txt:6: note: an approval under this step_up rule can't bind /recipient, which line 4 decides on; to let it, name /recipient on this rule (as line 4 matches it: arg /recipient prefix \"\" holds on any string)" <<<"$o" &&
  pass "a string the step_up rule doesn't name: the note, the line, prefix \"\"" || flunk "string: $o"
grep -qF "n1.txt:6: note: an approval under this step_up rule can't bind /n, which line 5 decides on; to let it, name /n on this rule (as line 5 matches it: arg /n range -9007199254740991..9007199254740991 holds on any integer)" <<<"$o" &&
  pass "an integer: the full range" || flunk "integer: $o"
grep -qF "n1.txt:6: note: an approval under this step_up rule can't bind /flag, which line 5 decides on; to let it, name /flag on this rule" <<<"$o" &&
  ! grep -F "bind /flag" <<<"$o" | grep -q 'holds on' && pass "=true: the note without a matcher" || flunk "true: $o"
grep -qF "can't bind /cc, which line 5 decides on" <<<"$o" && pass "a drop counts" || flunk "drop: $o"
[ "$(grep -c "note: an approval under" <<<"$o")" = 4 ] && pass "... four notes, one a pointer, all on the step_up rule's line" || flunk "count: $o"
! grep -q "can't bind /target" <<<"$o" && pass "none for the pointer it names" || flunk "named: $o"
[ "$(rc "$OUT/n1.txt")" = 0 ] && pass "the notes don't change lint's exit status (0)" || flunk "exit: $(rc "$OUT/n1.txt")"
o="$(load "$OUT/n1.txt")"
[ "$(grep -c "n1.txt:6: note: an approval under this step_up rule can't bind" <<<"$o")" = 4 ] &&
  pass "the Warden prints the same four notes at load" || flunk "load notes: $o"
printf "${H}deny mcp $U tools/call send arg /recipient prefix \"evil\"\nstep_up mcp $U tools/call send arg /recipient prefix \"\" arg /target prefix \"\" mode=hold\n" > "$OUT/n2.txt"
! grep -q "note: an approval under" <<<"$(lint "$OUT/n2.txt")" && pass "a step_up rule naming every pointer: no note" ||
  flunk "named all: $(lint "$OUT/n2.txt")"
printf "${H}deny mcp $U tools/call other arg /recipient prefix \"evil\"\nstep_up mcp $U tools/call send arg /target prefix \"\" mode=hold\n" > "$OUT/n3.txt"
! grep -q "note: an approval under" <<<"$(lint "$OUT/n3.txt")" && pass "a rule for another tool: no note" ||
  flunk "other tool: $(lint "$OUT/n3.txt")"
printf "${H}deny mcp $U tools/call send* arg /recipient prefix \"evil\"\ndeny mcp $U tools/call send_mail arg /bcc prefix \"x\"\nstep_up mcp $U tools/call send* mode=hold\n" > "$OUT/n4.txt"
o="$(lint "$OUT/n4.txt")"
grep -q "n4.txt:6: note: an approval under this step_up rule can't bind /recipient, which line 4" <<<"$o" &&
  ! grep -q "can't bind /bcc" <<<"$o" &&
  pass "a glob tool name: against the rule written the same, not against an exact one" || flunk "glob: $o"
printf "${H}deny mcp $U tools/call send* arg /recipient prefix \"evil\"\nstep_up mcp $U tools/call send_mail mode=hold\n" > "$OUT/n5.txt"
grep -q "n5.txt:5: note: an approval under this step_up rule can't bind /recipient, which line 4" <<<"$(lint "$OUT/n5.txt")" &&
  pass "an exact tool name: against a glob that holds on it, and a step_up rule naming no argument" ||
  flunk "exact: $(lint "$OUT/n5.txt")"
printf "${H}deny mcp $U tools/call send arg /recipient prefix \"evil\"\nstep_up mcp $U tools/list mode=hold\n" > "$OUT/n6.txt"
! grep -q "note: an approval under" <<<"$(lint "$OUT/n6.txt")" && pass "a step_up rule for another method: no note" ||
  flunk "method: $(lint "$OUT/n6.txt")"

echo "== 4. nothing else changes =="
a="$("$VDP" "$OUT/n1.txt" analyze)"
grep -q '"note\|bind' <<<"$a" && flunk "analyze: $a" ||
  { [ "$(grep -c '"kind":"mcp".*"reach":"REACHABLE"' <<<"$a")" = 4 ] && pass "the JSON analysis: no note in it, each mcp rule REACHABLE (since 1.52.0, the arg rules too)" || flunk "analyze: $a"; }
a="$a
$("$VDP" "$OUT/two.txt" analyze)"
keys="$(python3 -c 'import json,sys; print(" ".join(sorted({k for l in sys.stdin for k in json.loads(l)})))' <<<"$a")"
[ "$keys" = "flags index kind line reach verb why witness" ] && pass "... and its keys are 1.51.0's: $keys" || flunk "keys: $keys"

echo
[ "$fail" = 0 ] && echo "test_v1511: PASS ($n checks)" || { echo "test_v1511: FAIL"; exit 1; }
