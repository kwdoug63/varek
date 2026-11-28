#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1460.sh — regression test for VAREK v1.46: data flow across calls
# (docs/security/v1.46-data-flow.md). Built in steps; each step adds its
# section.
#
# Step 1, the grammar and the decision, in the procedure, the checker and the
# oracle (no Warden code but its refusal; no root):
#   1. `label NAME [open]`, label= and holding=, read the same by the decision
#      procedure (vdp_check), the certificate checker (vdp_cert_check) and
#      the cross-check's oracle: each form accepted by all three, each
#      malformed one refused by all three (before 1.46, a bad or repeated
#      name, 65 labels, an undeclared or repeated name in an option, an
#      option given twice, label= on a rule that confers nothing); the
#      grammar is 1.46; the Warden compares the two readings and refuses a
#      policy that declares labels until step 2 holds the run's set, and
#      loads one at 1.46 that declares none; lint's notes.
#   2. The decision with labels held (vdp_decide_lbl): a holding= rule takes
#      part only while one of its labels is held, for every kind; while a
#      sticky label is held only the egress rules (host, request, mcp) that
#      name it decide, a deny rule always taking part, an open label
#      changing nothing, two sticky labels needing a rule that names both;
#      paths and launches are not egress; step_up and defer rules alike;
#      symbolic flags; the decision without labels is v1.43's.
#   3. Certificates: each certificate the procedure emits carries the held
#      set and the checker accepts it with the run's; the checker refuses
#      each forged one (the certificate's labels not the run's, a rule that
#      takes no part with the labels held, a sticky label's egress allowed
#      by a rule that does not name it, a rule an earlier holding= rule
#      shadows, an undeclared label), and its openable check finds a path a
#      holding= rule opens.
#   4. The oracle: tools/smt_crosscheck.py --fuzz-v146, random policies with
#      labels decided with random held sets, against the procedure and the
#      checker (both parsers, every verdict and every certificate).
#
# Usage: ./test_v1460.sh   (from varek/v1_4, after `make warden tools/vdp_check tools/vdp_cert_check`)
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
hx() { printf %s "$1" | od -An -tx1 | tr -d ' \n'; }
oracle_ok() {   # does the cross-check's oracle read the policy?
    python3 -c "
import sys; sys.path.insert(0, '$HERE/tools')
import smt_crosscheck as sc
try:
    sc.parse_policy(sys.argv[1])
except sc.PolicyError:
    sys.exit(1)" "$1" 2>/dev/null
}

# accepted NAME POLICY: all three read it, and the two C parsers list the same labels
accepted() {
    printf "$2" > "$T/a.txt"
    if "$VDP" "$T/a.txt" lint > "$T/a.out" 2>&1 && "$CERT" "$T/a.txt" digest > /dev/null 2>&1 && oracle_ok "$T/a.txt" &&
       [ "$("$VDP" "$T/a.txt" labels)" = "$("$CERT" "$T/a.txt" labels)" ]; then pass "$1"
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

R='require warden 1.46\n'
echo "== 1. the grammar =="
accepted "label lines, sticky and open" "${R}label phi\nlabel pub open\nallow path /tmp/\n"
accepted "label= on allow path, request and mcp rules" "${R}proxy inspect\nlabel phi\nallow path /data/ readonly label=phi\nallow request GET https://api.example.com/** label=phi\nallow mcp https://api.example.com/mcp tools/call label=phi\nallow host api.example.com:443\n"
accepted "holding= on every verb and kind" "${R}proxy inspect\nlabel phi\nallow path /tmp/ holding=phi\ndeny host *.other.example holding=phi\nstep_up host api.example.com:443 holding=phi mode=hold\ndefer exec /usr/bin/x holding=phi until=/etc/varek/ok\ndeny request POST https://api.example.com/** holding=phi\nallow host m.example.com:443 holding=phi\ndeny mcp https://api.example.com/mcp tools/call holding=phi\n"
accepted "the options anywhere after the constant: before a step_up rule's own, between them, after" "${R}label phi\nlabel pci\nstep_up path /a/ holding=phi mode=hold timeout=60\nstep_up path /b/ mode=hold holding=phi timeout=60\nstep_up path /c/ mode=hold timeout=60 holding=phi\nallow path /d/ label=phi readonly holding=pci\n"
accepted "four names in an option, both options on one rule" "${R}label a\nlabel b\nlabel c\nlabel d\nallow path /x/ label=a,b,c,d holding=d,c,b,a\n"
MANY="$R"; for i in $(seq 0 63); do MANY="${MANY}label l$i\n"; done
accepted "64 labels, the last usable" "${MANY}allow path /x/ label=l63 holding=l0,l63\n"
accepted "a 32-byte name" "${R}label a2345678901234567890123456789_b\nallow path /x/ label=a2345678901234567890123456789_b\n"
refused "label before 1.46"                 'require warden 1.43\nlabel phi\n'                       "needs \`require warden 1.46\`"
refused "holding= before 1.46"              'require warden 1.43\nallow path /x holding=phi\n'      "need \`require warden 1.46\`"
refused "require warden 1.47 (the grammar is 1.46)" 'require warden 1.47\n'                         "requires Warden 1.47; this is 1.46"
refused "a name in upper case"              "${R}label Phi\n"                                         "a label's name"
refused "a name starting with a digit"      "${R}label 0a\n"                                          "a label's name"
refused "a name with a '-'"                 "${R}label a-b\n"                                         "a label's name"
refused "a 33-byte name"                    "${R}label a23456789012345678901234567890123\n"            "a label's name"
refused "label NAME closed"                 "${R}label a closed\n"                                    "need: label NAME \[open\]"
refused "label NAME open more"              "${R}label a open x\n"                                    "need: label NAME \[open\]"
refused "label alone"                       "${R}label\n"                                             "need: label NAME \[open\]"
refused "a label declared twice"            "${R}label a\nlabel a open\n"                             "declared once"
refused "65 labels"                         "${MANY}label l64\n"                                      "more than 64 labels"
refused "holding= an undeclared label"      "${R}label a\nallow path /x holding=b\n"                  "no label has that name"
refused "label= a label declared after it"  "${R}allow path /x label=a\nlabel a\n"                    "no label has that name"
refused "holding= empty"                    "${R}label a\nallow path /x holding=\n"                   "1 to 4 labels"
refused "holding= with a trailing ','"      "${R}label a\nallow path /x holding=a,\n"                 "1 to 4 labels"
refused "holding= with an empty name"       "${R}label a\nlabel b\nallow path /x holding=a,,b\n"      "1 to 4 labels"
refused "a name twice in one option"        "${R}label a\nallow path /x label=a,a\n"                  "named once"
refused "five names in one option"          "${R}label a\nlabel b\nlabel c\nlabel d\nlabel e\nallow path /x holding=a,b,c,d,e\n" "1 to 4 labels"
refused "holding= given twice"              "${R}label a\nallow path /x holding=a holding=a\n"        "holding= given twice"
refused "label= given twice"                "${R}label a\nlabel b\nallow path /x label=a label=b\n"   "label= given twice"
refused "label= on a deny rule"             "${R}label a\ndeny path /x label=a\n"                     "label= is on allow path, request and mcp rules only"
refused "label= on a step_up rule"          "${R}label a\nstep_up path /x label=a\n"                  "label= is on allow path"
refused "label= on a defer rule"            "${R}label a\ndefer path /x until=/etc/varek/ok label=a\n" "label= is on allow path"
refused "label= on a host rule"             "${R}label a\nallow host api.example.com:443 label=a\n"   "label= is on allow path"
refused "label= on an exec rule"            "${R}label a\nallow exec /usr/bin/x label=a\n"            "label= is on allow path"
refused "label= on an mcp server line"      "${R}label a\nmcp server s exec /usr/bin/srv label=a\n"
# a grant's rules name no labels (release under labels is step 4)
printf "${R}label phi\nstep_up path /srv/ mode=hold\n" > "$T/gp.txt"
for o in holding=phi label=phi; do
    printf 'grant\nstep_up line 3\nallow path /srv/a %s\ncount 1\n' "$o" > "$T/g.txt"
    ! "$VDP" "$T/gp.txt" grant "$T/g.txt" > /dev/null 2>&1 && ! "$CERT" "$T/gp.txt" grant "$T/g.txt" > /dev/null 2>&1 \
      && pass "both parsers refuse $o in a grant's rule" || flunk "$o in a grant"
done
printf 'grant\nstep_up line 3\nallow path /srv/a\ncount 1\n' > "$T/g.txt"
"$VDP" "$T/gp.txt" grant "$T/g.txt" > /dev/null 2>&1 && "$CERT" "$T/gp.txt" grant "$T/g.txt" > /dev/null 2>&1 \
  && pass "... and read a grant under a 1.46 policy's step_up rule" || flunk "a grant under a 1.46 policy"
printf "${R}label phi\nlabel pub open\nallow path /data/ readonly label=phi\nallow host api.example.com:443 holding=phi\n" > "$T/w.txt"
o="$("$WARDEN" "$T/w.txt" --check-startup 2>&1)"
grep -q "labels (\`label\`, label=, holding=) need v1.46 step 2" <<<"$o" && grep -q ":2: labels" <<<"$o" && ! grep -q "differently" <<<"$o" \
  && pass "the Warden refuses a policy with labels until step 2 (its two parsers agreeing first): fails closed" \
  || flunk "the Warden on labels: $o"
printf "${R}allow path /tmp/\nallow path /usr/ readonly\n" > "$T/w0.txt"
o="$("$WARDEN" "$T/w0.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && pass "... and loads a 1.46 policy that declares none" || flunk "the Warden on a 1.46 policy: $o"
o="$("$VDP" "$T/w.txt" labels)"
[ "$o" = "$(printf 'label phi sticky 2\nlabel pub open 3\nrule 4 gain=phi need=-\nrule 5 gain=- need=phi')" ] && [ "$o" = "$("$CERT" "$T/w.txt" labels)" ] \
  && pass "both parsers list the labels and the rules that name them alike" || flunk "labels listing: $o / $("$CERT" "$T/w.txt" labels)"
printf "${R}label phi\nlabel pub open\nlabel src\nallow path /data/ readonly label=phi\nallow path /src/ readonly label=src\nallow path /tmp/ holding=pub\nallow host api.example.com:443 holding=src\n" > "$T/l.txt"
o="$("$VDP" "$T/l.txt" lint 2>&1)"
grep -q ":3: note: label pub is declared, but no rule confers it" <<<"$o" && pass "lint notes a label no rule confers" || flunk "lint, unconferred: $o"
grep -q ":7: note: no rule confers a label this rule's holding= names: it never takes part" <<<"$o" && pass "lint notes a holding= rule that never takes part" || flunk "lint, never takes part: $o"
grep -q ":2: note: while phi is held, no host, request or mcp rule but a deny takes part" <<<"$o" && ! grep -q "while src is held" <<<"$o" \
  && pass "lint notes a sticky label under which every egress is refused (and not one with an exception)" || flunk "lint, sticky: $o"

echo "== 2. the decision =="
cat > "$T/p.txt" <<'EOF'
require warden 1.46
proxy inspect
label phi
label pci
label pub open
allow path /data/phi/ readonly label=phi
allow path /data/pub/ readonly label=pub
deny path /tmp/out/ holding=phi
allow path /tmp/
deny host evil.example.com:443
allow host api.internal.example:443 holding=phi
allow host both.example:443 holding=phi,pci
step_up host approve.example:443 holding=phi mode=hold
allow host example.com:443
allow host api.example.com:443
allow host api.example.com:443 holding=phi
allow request GET https://api.example.com/y holding=phi
allow request GET https://api.example.com/**
deny exec /usr/bin/curl holding=phi
allow exec /usr/bin/curl
EOF
"$VDP" "$T/p.txt" lint > /dev/null 2>&1 && pass "the policy loads" || flunk "the policy: $("$VDP" "$T/p.txt" lint 2>&1)"
q() { printf '%s %s %s %s\n' "$1" "$2" "$(hx "$3")" "${4:+labels=$4}" | "$VDP" "$T/p.txt" batch; }
v() {   # v LABEL KIND FLAGS STRING LABELS WANT: the verdict line matches WANT
    local o; o="$(q "$2" "$3" "$4" "$5")"
    grep -q -- "$6" <<<"$o" && pass "$1" || flunk "$1: $o"
}
v "no label held: an egress rule without holding= decides (v1.43's decision)"     host - example.com:443 ""      '"verdict":"SATISFIED","rule":[0-9]*,"line":14'
v "no label held: a holding= rule takes no part"                                   host - api.internal.example:443 "" '"verdict":"UNKNOWN".*no_rule'
v "phi held: its holding= rule decides"                                            host - api.internal.example:443 phi '"verdict":"SATISFIED","rule":[0-9]*,"line":11'
v "phi held (sticky): a host rule that does not name it takes no part"             host - example.com:443 phi      '"verdict":"UNKNOWN".*no_rule'
v "... the first rule that names it decides, not an earlier one that does not"      host - api.example.com:443 phi  '"verdict":"SATISFIED","rule":[0-9]*,"line":16'
v "... a deny rule always takes part"                                              host - evil.example.com:443 phi '"verdict":"UNSATISFIED","rule":[0-9]*,"line":10.*"verb":"deny"'
v "... a step_up rule that names it decides (refused, the rule a step_up rule)"    host - approve.example:443 phi  '"verdict":"UNSATISFIED","rule":[0-9]*,"line":13.*"verb":"step_up"'
v "... and takes no part without it"                                               host - approve.example:443 ""   '"verdict":"UNKNOWN"'
v "pub held (open): it changes nothing for egress"                                 host - example.com:443 pub      '"verdict":"SATISFIED","rule":[0-9]*,"line":14'
v "phi and pci held: a rule naming one sticky label only takes no part"           host - api.internal.example:443 phi,pci '"verdict":"UNKNOWN"'
v "... one naming both decides"                                                    host - both.example:443 phi,pci '"verdict":"SATISFIED","rule":[0-9]*,"line":12'
v "... and it also takes part with phi alone (holding= is any of its labels)"      host - both.example:443 phi     '"verdict":"SATISFIED","rule":[0-9]*,"line":12'
v "phi and pub held: an open label does not need naming"                           host - api.internal.example:443 phi,pub '"verdict":"SATISFIED","rule":[0-9]*,"line":11'
v "request rules are egress: phi held, the one that names it"                      request - "GET https://api.example.com:443/y" phi '"verdict":"SATISFIED","rule":[0-9]*,"line":17'
v "... another request takes no part"                                              request - "GET https://api.example.com:443/z" phi '"verdict":"UNKNOWN"'
v "... without phi, the request rule without holding= decides"                     request - "GET https://api.example.com:443/y" "" '"verdict":"SATISFIED","rule":[0-9]*,"line":18'
v "paths are not egress: phi held, an allow path rule without holding= decides"    path 0 /tmp/a phi               '"verdict":"SATISFIED","rule":[0-9]*,"line":9'
v "... a holding= deny path rule takes part with phi"                              path 0 /tmp/out/x phi           '"verdict":"UNSATISFIED","rule":[0-9]*,"line":8.*"verb":"deny"'
v "... and not without it"                                                         path 0 /tmp/out/x ""            '"verdict":"SATISFIED"'
v "... with symbolic flags too"                                                    path - /tmp/out/x phi           '"verdict":"UNSATISFIED","rule":2'
v "launches are not egress: phi held, the holding= deny decides"                   exec 0 /usr/bin/curl phi        '"verdict":"UNSATISFIED","rule":[0-9]*,"line":19'
v "... without it, the allow"                                                      exec 0 /usr/bin/curl ""         '"verdict":"SATISFIED","rule":[0-9]*,"line":20'
o="$(q host - example.com:443 nope)"
grep -q '"error":"bad labels"' <<<"$o" && pass "a label the policy does not declare is an error" || flunk "unknown label: $o"
o="$(printf 'host - %s\n' "$(hx example.com:443)" | "$VDP" "$T/w0.txt" batch)"
grep -q '"verdict":"UNKNOWN"' <<<"$o" && pass "a policy without labels decides as before" || flunk "no labels: $o"

echo "== 3. certificates =="
chk() { printf '%s\n' "$1" | "$CERT" "$T/p.txt" batch; }
ok()  { local o; o="$(chk "$2")"; grep -q '"check":"ok"' <<<"$o" && pass "checker accepts: $1" || flunk "checker accepts: $1: $o"; }
rej() { local o; o="$(chk "$2")"; grep -q '"check":"reject"' <<<"$o" && grep -q -- "$3" <<<"$o" \
          && pass "checker refuses: $1 ($(sed 's/.*"why":"\(.*\)"}/\1/' <<<"$o"))" || flunk "checker refuses: $1: $o"; }
# the procedure's certificates, checked as it emits them
emitted=0; bad=0
while read -r kind fl s lb; do
    s="$(printf '%b' "$s")"
    o="$(q "$kind" "$fl" "$s" "$lb")"
    r="$(sed -n 's/.*"rule":\([-0-9]*\).*/\1/p' <<<"$o")"; w="$(sed -n 's/.*"w":"\([^"]*\)".*/\1/p' <<<"$o")"
    c="$(chk "$kind $fl $(hx "$s") $r $w${lb:+ labels=$lb}")"
    emitted=$((emitted + 1)); grep -q '"check":"ok"' <<<"$c" || { bad=1; echo "        $kind $s $lb: $o / $c"; }
done <<'EOF'
host - api.internal.example:443 phi
host - api.example.com:443 phi
host - both.example:443 phi,pci
host - example.com:443 pub
host - example.com:443
request - GET\x20https://api.example.com:443/y phi
path 0 /tmp/a phi
path - /tmp/a phi,pci
path 0 /data/phi/r.csv
exec 0 /usr/bin/curl pci
EOF
[ "$bad" = 0 ] && pass "the checker accepts each of the procedure's $emitted certificates with the run's labels" || flunk "the procedure's certificates"
# the rules by index: 5 api.internal.example (holding=phi), 8 example.com, 9 and 10
# api.example.com (without, and with holding=phi), 3 allow path /tmp/
H="$(hx api.internal.example:443)"; E="$(hx example.com:443)"; A="$(hx api.example.com:443)"; O="$(hx /tmp/out/x)"
ok  "a holding= rule's certificate with its label held"            "host - $H 5 - labels=phi"
rej "the certificate's labels are not the run's (none carried)"    "host - $H 5 - labels=phi cert-labels=" "the certificate's labels are not the run's"
rej "the certificate's labels are not the run's (another set)"     "host - $E 8 - labels=pub cert-labels=phi,pub" "the certificate's labels are not the run's"
rej "a holding= rule without its label held"                       "host - $H 5 -" "takes no part with the labels held"
rej "phi held: an egress rule that does not name it"               "host - $E 8 - labels=phi" "takes no part with the labels held"
rej "phi and pci held: a rule that names phi only"                 "host - $H 5 - labels=phi,pci" "takes no part"
rej "phi held: the earlier api.example.com rule, which does not name it" "host - $A 9 - labels=phi" "takes no part"
ok  "... the later one, which does"                                "host - $A 10 - labels=phi"
ok  "... and without phi, the earlier"                             "host - $A 9 -"
rej "... but not the later one (no label held)"                    "host - $A 10 -" "takes no part"
rej "phi held: an allow past a holding= deny that holds"           "path 0 $O 3 - labels=phi" "an earlier rule holds"
ok  "... accepted with no label held"                              "path 0 $O 3 -"
rej "... with symbolic flags too"                                  "path - $O 3 - labels=phi" "denied"
o="$(chk "host - $E 8 - labels=nope")"
grep -q '"check":"error","why":"bad labels"' <<<"$o" && pass "checker: a label the policy does not declare is an error" || flunk "checker, undeclared label: $o"
o="$(chk "host - $E 8 - labels=phi grant=0:0:-")"
grep -q '"check":"error","why":"labels with grants"' <<<"$o" && pass "checker: labels with a grant are an error until step 4" || flunk "checker, labels with grants: $o"
# openable: a path a holding= rule opens is openable (some held set opens it)
printf "${R}label k\nallow path /keys/ holding=k\n" > "$T/o.txt"
o="$(printf '/keys/sign.key\n/other\n' | "$CERT" "$T/o.txt" openable)"
grep -q '^openable /keys/sign.key' <<<"$o" && grep -q '^closed /other' <<<"$o" \
  && pass "the checker's openable check finds a path only a holding= rule opens (the Warden's key check)" || flunk "openable: $o"

echo "== 4. the oracle (--fuzz-v146) =="
if python3 -c "import z3" 2>/dev/null; then
    o="$(python3 "$HERE/tools/smt_crosscheck.py" --vdp "$VDP" --cert "$CERT" --seed 146 --fuzz-v146 60 --queries 40 2>&1)"
    grep -q "smt_crosscheck: PASS" <<<"$o" && pass "60 random policies with labels: $(grep -o '[0-9]* policies ([0-9]* rejected' <<<"$o" | head -1) by all three), every verdict and certificate as the oracle has it" \
      || { flunk "the oracle"; tail -20 <<<"$o" | sed 's/^/        /'; }
else
    printf '  %-6s %s\n' SKIP "the oracle (z3 not installed: pip install -r tools/requirements-crosscheck.txt)"
fi

echo
[ "$fail" = 0 ] && echo "test_v1460: PASS ($n checks)" || echo "test_v1460: FAIL"
exit "$fail"
