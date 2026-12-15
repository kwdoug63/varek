#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1520.sh — VAREK v1.52.0: lint decides whether a rule with arguments
# can fire (docs/security/v1.52-arg-reachability.md).
#
#   1. decided (D1, D2, D6): the Warden reports 1.52.0 and the grammar stays
#      1.51 (D8); each of the design's examples is DEAD, with
#      lint's warning and exit 1; a rule left a gap by earlier ones is
#      REACHABLE, its witness in the gap; absent against a value, `in`
#      against `=`, a glob against a prefix, nesting, `only` against `only`
#      with and without room, `drop` and `set`, a string with NUL and one
#      that starts with a control byte; a rule without arguments is decided
#      as before (D3); the Warden counts a dead rule with arguments at load;
#   2. witnesses (D4): every REACHABLE witness of section 1, decided as an
#      mcp query (`vdp_check POLICY batch`), falls to its rule;
#   3. bounds (D5): a policy built to exhaust the search on 30 rules gives
#      "the search over the arguments hit its budget" for each, counts them as
#      not decided, and lints and loads within 30 seconds;
#   4. unchanged (D3): on section 1's policies and 60 random ones mixing
#      rules with and without arguments for the same tools, every rule
#      without constraining arguments gets the same answer and witness as
#      with the rules whose arguments constrain taken out (each made a
#      comment, so the lines keep their numbers); the JSON analysis's keys
#      are 1.51.1's, and (v1.53, D9, additive) a DEAD rule's decided_by and
#      decided_by_complete.
#
#   test_v1520.sh VDP_CHECK WARDEN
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
# reach FILE LINE: the rule's answer, and its witness's arguments part
reach() {
    "$VDP" "$1" analyze | python3 -c '
import json, sys
for l in sys.stdin:
    d = json.loads(l)
    if d.get("line") != int(sys.argv[1]): continue
    w = bytes.fromhex(d["witness"]).decode("latin1").split("#", 3) if "witness" in d else []
    print(d["reach"], w[3] if len(w) == 4 else d.get("why", ""))' "$2"
}
pol() { printf "$H$2" > "$OUT/$1.txt"; }
WITS="$OUT/wits"
: > "$WITS"
# expect NAME LINE WANT [ARGS]: the rule's answer (and its witness's arguments part)
expect() {
    local got
    got="$(reach "$OUT/$1.txt" "$2")"
    if [ "${got%% *}" = "$3" ] && { [ $# -lt 4 ] || [ "${got#* }" = "$4" ]; }; then
        pass "$1: line $2 $3${4:+ ($4)}"
    else
        flunk "$1: line $2: want $3${4:+ ($4)}, got '$got'"
    fi
    [ "$3" = REACHABLE ] && echo "$1 $2" >> "$WITS"
}

echo "== 1. decided =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 52, 0) else 1)' "$v" &&
  pass "the Warden reports 1.52.0 or later" || flunk "version: $v"
printf 'require warden 1.55\nallow path /usr/ readonly\n' > "$OUT/r152.txt"
[ "$("$VDP" "$OUT/r152.txt" lint > /dev/null 2>&1; echo $?)" = 2 ] && pass "1.52 added no grammar (D8; 1.53 and 1.54 do): require warden 1.55 refused" ||
  flunk "grammar: $("$VDP" "$OUT/r152.txt" lint 2>&1)"
rm -f "$OUT/r152.txt"
# the design's three examples
pol why "deny mcp $U tools/call fs_write arg /path prefix \"/etc\"\nstep_up mcp $U tools/call fs_write arg /path prefix \"/etc/hosts\"\nallow mcp $U tools/call search arg /limit range 1..50\ndeny mcp $U tools/call search arg /limit range 10..20\nallow mcp $U tools/call opt arg /opts absent arg /opts/force =true\n"
expect why 4 REACHABLE '/path="/etc"&+0'
expect why 5 DEAD
expect why 6 REACHABLE '/limit=1&+0'
expect why 7 DEAD
expect why 8 DEAD
o="$(lint "$OUT/why.txt")"
grep -q "why.txt:5: step_up mcp glob https://t.example:443/mcp#tools/call#fs_write can never fire" <<<"$o" &&
  grep -q "why.txt:7: deny mcp .* can never fire" <<<"$o" && grep -q "why.txt:8: allow mcp .* can never fire" <<<"$o" &&
  [ "$(tail -1 <<<"$o")" = "$OUT/why.txt: 6 rules, 3 can never fire" ] && [ "$(rc "$OUT/why.txt")" = 1 ] &&
  pass "lint: each example's warning, '6 rules, 3 can never fire', exit 1" || flunk "lint: $o"
o="$("$WARDEN" "$OUT/why.txt" -- /bin/true 2>&1)"
grep -q "loaded policy .* with 6 rules (3 can never fire)" <<<"$o" &&
  pass "the Warden's load summary counts them" || flunk "load: $(grep loaded <<<"$o")"
# a gap left by earlier rules
pol gap "allow mcp $U tools/call s arg /n range 1..10\ndeny mcp $U tools/call s arg /n range 12..50\nstep_up mcp $U tools/call s arg /n range 5..40\n"
expect gap 6 REACHABLE '/n=11&+0'
pol cov "allow mcp $U tools/call s arg /n range 1..10\ndeny mcp $U tools/call s arg /n range 11..50\nstep_up mcp $U tools/call s arg /n range 5..40\n"
expect cov 6 DEAD
# absent against a value
pol abs "deny mcp $U tools/call s arg /x absent\nallow mcp $U tools/call s arg /x absent\nallow mcp $U tools/call s arg /x =1\n"
expect abs 5 DEAD
expect abs 6 REACHABLE '/x=1&+0'
# in against =
pol in "deny mcp $U tools/call s arg /m =\"a\"\ndeny mcp $U tools/call s arg /m =\"b\"\nallow mcp $U tools/call s arg /m in [\"a\",\"b\"]\nallow mcp $U tools/call s arg /m in [\"a\",\"c\"]\n"
expect in 6 DEAD
expect in 7 REACHABLE '/m="c"&+0'
# a glob against a prefix
pol glob "deny mcp $U tools/call w arg /p prefix \"/srv\"\nallow mcp $U tools/call w arg /p glob \"/srv/**\"\nallow mcp $U tools/call w arg /p glob \"/sr*\"\n"
expect glob 5 DEAD
expect glob 6 REACHABLE '/p="/sr"&+0'
# nesting: a value under an absent member; one under a member's value
pol nest "deny mcp $U tools/call s arg /a/b =1\nallow mcp $U tools/call s arg /a/b in [1,2]\nallow mcp $U tools/call s arg /a absent\nallow mcp $U tools/call s arg /a =3 arg /a/b =1\n"
expect nest 5 REACHABLE '/a?&/a/b=2&+0'
expect nest 6 REACHABLE '/a&/a/b&+0'
expect nest 7 DEAD
# only against only: the same pointers (no room), one more (room)
pol only "deny mcp $U tools/call s arg /a =1 only\nallow mcp $U tools/call s arg /a =1 only\nallow mcp $U tools/call s arg /a =1 arg /b prefix \"\" only\nallow mcp $U tools/call s arg /a =1\n"
expect only 5 DEAD
expect only 6 REACHABLE '/a=1&/b=""&+0'
expect only 7 REACHABLE '/a=1&/b&+1'
# drop and set constrain nothing: a later rule for the tool can never fire
pol drop "allow mcp $U tools/call s arg /x drop arg /y set 1\nallow mcp $U tools/call s arg /x =1\n"
expect drop 5 DEAD
# a string with NUL: no glob holds on it, a prefix does
pol nul "deny mcp $U tools/call w arg /p glob \"a*\"\ndeny mcp $U tools/call w arg /p glob \"a**\"\nallow mcp $U tools/call w arg /p prefix \"a\"\n"
expect nul 6 REACHABLE '/p="a\u0000"&+0'
# a value whose first byte no printable character can be: a control byte,
# which the witness escapes (a high byte, never valid alone, is not chosen)
pol ctl "deny mcp $U tools/call s arg /p glob \"[\\\\u0020-.]**\"\ndeny mcp $U tools/call s arg /p glob \"[0-~]**\"\ndeny mcp $U tools/call s arg /p prefix \"/\"\nallow mcp $U tools/call s arg /p glob \"?**\"\n"
expect ctl 7 REACHABLE '/p="\u0001"&+0'
# D3: a rule without arguments, decided as before
pol d3 "deny mcp $U tools/call s arg /x prefix \"\"\nallow mcp $U tools/call s\ndeny mcp $U tools/call t\nallow mcp $U tools/call t arg /x =1\n"
expect d3 5 REACHABLE
expect d3 7 DEAD

echo "== 2. witnesses =="
while read -r name line; do
    w="$("$VDP" "$OUT/$name.txt" analyze | python3 -c '
import json, sys
for l in sys.stdin:
    d = json.loads(l)
    if d.get("line") == int(sys.argv[1]): print(d["witness"])' "$line")"
    got="$(printf 'mcp - %s\n' "$w" | "$VDP" "$OUT/$name.txt" batch | python3 -c 'import json, sys; print(json.loads(sys.stdin.read())["line"])')"
    [ "$got" = "$line" ] && pass "$name: line $line's witness falls to line $line" || flunk "$name: line $line's witness falls to $got"
done < "$WITS"

echo "== 3. bounds =="
python3 - "$OUT/budget.txt" "$U" <<'EOF'
import itertools, sys
out, U = sys.argv[1], sys.argv[2]
L = ["require warden 1.51\nproxy inspect\nallow host t.example:443\n"]
# 30 rules each easy to make fail, in a way of its own, then a core of 32
# that no call gets past: the search backtracks through 2^30 picks
for k in range(30):
    L.append(f'deny mcp {U} tools/call s arg /x glob "v{k}*" arg /y prefix "v{k}"\n')
for c in itertools.product([0, 1], repeat=5):
    L.append(f"deny mcp {U} tools/call s " + " ".join(f"arg /p{k} ={v}" for k, v in enumerate(c)) + "\n")
for t in range(30):
    L.append(f'allow mcp {U} tools/call s arg /x glob "v*" arg /y glob "v*" ' +
             " ".join(f"arg /p{k} range 0..1" for k in range(5)) + "\n")
open(out, "w").write("".join(L))
EOF
s=$(date +%s)
o="$(lint "$OUT/budget.txt")"
e=$(date +%s)
[ "$(grep -c 'reachability not decided (the search over the arguments hit its budget)' <<<"$o")" = 30 ] &&
  [ "$(tail -1 <<<"$o")" = "$OUT/budget.txt: 93 rules, 20 can never fire, 30 not decided" ] &&
  pass "the budget: 30 rules not decided, each with its reason, and counted" || flunk "budget: $(tail -3 <<<"$o")"
[ $((e - s)) -le 30 ] && pass "... lint within 30 s ($((e - s)) s)" || flunk "lint took $((e - s)) s"
s=$(date +%s)
o="$("$WARDEN" "$OUT/budget.txt" -- /bin/true 2>&1)"
e=$(date +%s)
grep -q "loaded policy .* with 93 rules (20 can never fire, 30 not decided)" <<<"$o" && [ $((e - s)) -le 30 ] &&
  pass "... the Warden loads it within 30 s ($((e - s)) s), its summary the same" || flunk "load ($((e - s)) s): $(grep loaded <<<"$o")"

echo "== 4. unchanged =="
python3 - "$OUT" <<'EOF'
import random, sys
out, U = sys.argv[1], "https://t.example/mcp"
rng = random.Random(1520)
ptrs = ["/a", "/b", "/a/x", "/c"]
for k in range(60):
    L = ["require warden 1.51", "proxy inspect", "allow host t.example:443"]
    for _ in range(rng.randint(3, 12)):
        verb = rng.choice(["allow", "deny", "step_up"])
        t = [verb, "mcp", U, rng.choice(["tools/call", "tools/call", "tools/*", "*"])]
        if t[3] == "tools/call":
            t.append(rng.choice(["s", "w", "s*", "*", "?"]))
            for p in rng.sample(ptrs, rng.choice([0, 0, 1, 2])):
                t += ["arg", p] + rng.choice([["=1"], ["prefix", '"a"'], ["glob", '"a*"'], ["absent"], ["range", "0..3"]])
            if len(t) > 5 and rng.random() < 0.2:
                t.append("only")
        if verb == "step_up":
            t.append("mode=hold")
        L.append(" ".join(t))
    open(f"{out}/mix{k:02d}.txt", "w").write("\n".join(L) + "\n")
EOF
# an answer per line: its reach and its witness (or why), but for the lines given
answers() {
    python3 -c '
import json, sys
skip = set(int(x) for x in sys.argv[1].split())
for l in sys.stdin:
    d = json.loads(l)
    if d["line"] not in skip: print(d["line"], d["reach"], d.get("witness", d.get("why", "")))' "$1"
}
bad=0 cmp=0
for f in "$OUT"/*.txt; do
    case "$f" in */budget.txt) continue ;; esac
    # the lines of the rules whose arguments constrain (vdp_check's args reading)
    cl="$("$VDP" "$f" args | awk -F'\t' '($1 == "args" && $3 == "only") || ($1 == "arg" && $4 != "drop" && $4 != "set" && $4 != "bind") {print $2}' | sort -un | tr '\n' ' ')"
    [ -n "$cl" ] || continue
    awk -v cl=" $cl" 'index(cl, " " NR " ") {print "# taken out"; next} {print}' "$f" > "$f.d3"
    got="$("$VDP" "$f" analyze | answers "$cl")"
    want="$("$VDP" "$f.d3" analyze | answers "")"
    cmp=$((cmp + 1))
    [ "$got" = "$want" ] || { bad=$((bad + 1)); echo "    $(basename "$f"): $(diff <(echo "$want") <(echo "$got") | head -3 | tr '\n' ' ')"; }
done
[ "$bad" = 0 ] && [ "$cmp" -ge 50 ] &&
  pass "on $cmp policies, every rule without constraining arguments: the same answer and witness as without the rules that have them" ||
  flunk "D3: $bad of $cmp policies differ"
keys="$(for f in "$OUT"/mix*.txt "$OUT/budget.txt"; do "$VDP" "$f" analyze; done |
  python3 -c 'import json,sys; print(" ".join(sorted({k for l in sys.stdin for k in json.loads(l)})))')"
[ "$keys" = "decided_by decided_by_complete flags index kind line reach verb why witness" ] &&
  pass "the JSON analysis's keys are 1.51.1's and v1.53's decided_by, decided_by_complete (D9): $keys" || flunk "keys: $keys"

echo
[ "$fail" = 0 ] && echo "test_v1520: PASS ($n checks)" || echo "test_v1520: FAIL"
exit "$fail"
