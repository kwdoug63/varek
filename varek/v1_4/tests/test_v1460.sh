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
#      grammar is 1.46; the Warden compares the two readings and loads a
#      policy that declares labels (step 2), with a rule a grant may be under
#      (step_up, escalate) too (step 4); lint's notes.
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
# Step 2, the Warden holds the run's labels (section 5, as root):
#   5. Before a labelled read the old allow host rule decides and a
#      holding=phi exception takes no part; after it, the old rule takes no
#      part (D4) and the exception decides; the label record follows the
#      read's own, once; each decision names the set it was decided with
#      (labels, label_seq, cert_labels); an open label changes nothing and an
#      open for writing only confers nothing; a sub-agent's read and a
#      confined stdio MCP server's read label the run (D1); at the egress
#      proxy a request rule and an MCP call confer, and with two sticky labels
#      held a rule naming one alone is refused; a policy without labels
#      records as before.
#
# Step 3, the audit replays the labels (section 6, as root):
#   6. The audit passes each run of section 5, its label records replayed,
#      and a run whose only route to a name is a holding= rule; it refuses
#      each forgery for its own reason: a label record dropped, moved before
#      its read, naming another call, or its set edited; a decision's labels
#      edited, made with fewer labels than the replay gives, or naming a label
#      record not written yet; a certificate's labels dropped; a send D4
#      refused rewritten as allowed by the old rule (the checker refuses its
#      certificate with the replayed set); labels in a run whose policy
#      declares none.
#
# Step 4, release by a person (sections 4b and 7, the second as root):
#   4b. A grant's `holding NAME[,NAME...]` line read by both parsers, each
#      malformed one refused by both (given twice, a label the policy lacks,
#      a name twice, none, under a policy without labels); a grant applies
#      only while the run holds exactly the labels it names (one without the
#      line releases none, one under phi does not apply once pci is held too);
#      the checker accepts each grant's certificate with the run's set and
#      refuses it with another.
#   7. A send a step_up rule with holding=phi refuses, phi held, is proposed
#      under phi (its holding line), and varek pending shows how phi was
#      acquired (its rule, its object, its label record); approved, the send
#      goes once, the label still held; a grant approved under phi does not
#      apply once pci is held too (the send is proposed again under both);
#      mode=hold alike; the records (each proposal's labels and label_seqs)
#      and the audit, which refuses a proposal's labels, label_seqs or holding
#      line edited; varek policy suggest writes a send refused while phi was
#      held with holding=phi, never active, with a step_up rule beside it,
#      and --label NAME=DIR a read under DIR with label=NAME.
#
# Step 5, writes (sections 4c and 8, the second as root):
#   4c. The write flag (an open readonly refuses: access=wo, access=rw, or a
#      read with O_CREAT or O_TRUNC) read by all three parsers on path rules,
#      alone on its rule, after require warden 1.46; refused before 1.46, with
#      another flag clause, twice, or on a host rule. While phi is held,
#      `deny path / write holding=phi` refuses each open that writes and no
#      read (O_RDONLY|O_APPEND included); an exception before it allows; with
#      no label held, the old rule decides; the checker lists it as ~MASK.
#   8. Under the Warden: a write allowed before phi is read is refused after
#      it (a new file, an append), the scratch exception allows, a read of
#      what was written before goes on; each write decided while phi is held
#      is recorded with it; the audit passes.
#
# Step 6, exports and documents (section 9, as root):
#   9. Run A exported as OCSF (every event valid OCSF 1.9.0): its label
#      record an Application Lifecycle event naming the label, the set held,
#      the policy line and the object; the send refused while phi was held
#      with labels phi and egress, the one before it with none; SecOps,
#      Splunk, Sentinel and OpenTelemetry carry both.
#
# Step 7, the release (sections 10 and 11, as root):
#  10. Robustness: a policy declaring 64 labels (D7's limit); 16 reads confer
#      them all, four each, after which no send goes (no rule can name 64);
#      the 16 label records and the audit's replay; a policy of VDP_MAX_RULES
#      rules, all but the base's under holding=, read by all three and one
#      rule more refused by all three; under the Warden, its last rule takes
#      part once phi is held.
#  11. AARM's conformance tests for R2 and R3, data flow, in mode=hold: a
#      send allowed before a read of labelled data is refused at once after
#      it (no proposal, no hold), an unlabelled read changing nothing; the
#      send a step_up rule under phi decides is held in the kernel, its grant
#      under phi, and approved goes on; every decision after the read made
#      with phi, the audit replaying it; a context entry (the label record)
#      edited or dropped is detected.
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
T="${KEEP_T:-$(mktemp -d)}"; trap '[ -n "${KEEP_T:-}" ] || rm -rf "$T"' EXIT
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
refused "require warden 1.49 (the grammar is 1.48)" 'require warden 1.49\n'                         "requires Warden 1.49; this is 1.48"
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
grep -q "startup checks passed" <<<"$o" && ! grep -q "differently" <<<"$o" \
  && pass "the Warden loads a policy with labels (step 2), its two parsers agreeing" || flunk "the Warden on labels: $o"
for g in "step_up path /srv/ mode=grant" "defer path /srv/ until=/etc/varek/ok escalate" "on unknown defer escalate"; do
    printf "${R}label phi\nallow path /data/ readonly label=phi\n%s\n" "$g" > "$T/w4.txt"
    o="$("$WARDEN" "$T/w4.txt" --check-startup 2>&1)"
    grep -q "startup checks passed" <<<"$o" && ! grep -q "a rule a grant may be under" <<<"$o" \
      && pass "... and one with labels and \`${g%% path*}\` (step 4: a grant is decided with the run's labels)" \
      || flunk "labels with $g: $o"
done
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

echo "== 4b. step 4: release by a person: grants under labels (the grammar, the decision, certificates) =="
printf "${R}label phi\nlabel pci\nallow path /data/ readonly label=phi\nstep_up host api.example.com:443 holding=phi mode=grant\nstep_up host both.example.com:443 holding=phi,pci mode=grant\n" > "$T/gp4.txt"
gtxt() { printf "grant\nstep_up line %s\nallow host %s\n%bcount 1\n" "$1" "$2" "$3"; }
gtxt 5 api.example.com:443 "holding phi\n" > "$T/g4a.txt"         # grant 0: released under phi
gtxt 5 api.example.com:443 "" > "$T/g4b.txt"                      # grant 1: no holding line
gtxt 6 both.example.com:443 "holding pci,phi\n" > "$T/g4c.txt"    # grant 2: under phi and pci (any order)
for g in g4a g4b g4c; do
    "$VDP" "$T/gp4.txt" grant "$T/$g.txt" > /dev/null 2>&1 && "$CERT" "$T/gp4.txt" grant "$T/$g.txt" > /dev/null 2>&1 \
      || flunk "a grant both parsers read: $g"
done
pass "both parsers read a grant with a holding line (and without one), under a policy with labels"
gbad() {   # gbad LABEL HOLDING-LINES POLICY WHY: both parsers refuse the grant, the procedure saying WHY
    printf "grant\nstep_up line 5\nallow host api.example.com:443\n${2}count 1\n" > "$T/gx.txt"
    local o; o="$("$VDP" "${3:-$T/gp4.txt}" grant "$T/gx.txt" 2>&1)"
    if ! "$VDP" "${3:-$T/gp4.txt}" grant "$T/gx.txt" > /dev/null 2>&1 && ! "$CERT" "${3:-$T/gp4.txt}" grant "$T/gx.txt" > /dev/null 2>&1 \
       && grep -q -- "$4" <<<"$o"; then pass "both parsers refuse a grant with $1"; else flunk "grant with $1: $o"; fi
}
gbad "holding twice"                 'holding phi\nholding pci\n'  "" "\`holding\` given twice"
gbad "a label the policy lacks"      'holding nope\n'              "" "no label of the policy has that name"
gbad "a label named twice"           'holding phi,phi\n'           "" "a label named twice"
gbad "holding with no name"          'holding\n'                   "" "need: holding NAME"
gbad "an empty name"                 'holding phi,\n'              "" "need: holding NAME"
printf "${R}allow path /x readonly\nallow path /y readonly\nallow path /z readonly\nstep_up host api.example.com:443 mode=grant\n" > "$T/gp0.txt"
gbad "holding under a policy without labels" 'holding phi\n' "$T/gp0.txt" "a policy that declares no labels"
HA="$(hx api.example.com:443)"; HB="$(hx both.example.com:443)"
gq4() { printf 'host - %s %s\n' "$1" "$2" | "$VDP" "$T/gp4.txt" batch "$T/g4a.txt" "$T/g4b.txt" "$T/g4c.txt"; }
o="$(gq4 "$HA" labels=phi)"
grep -q '"verdict":"SATISFIED".*"grant":0' <<<"$o" && pass "phi held: the grant released under phi allows the call" || flunk "grant under phi: $o"
o="$(gq4 "$HA" labels=)"
grep -q '"verdict":"UNKNOWN"' <<<"$o" && pass "... no label held: its step_up rule takes no part, and no grant applies" || flunk "no labels: $o"
o="$(gq4 "$HB" labels=phi,pci)"
grep -q '"verdict":"SATISFIED".*"grant":2' <<<"$o" && pass "phi and pci held: the grant released under both allows the call" || flunk "both: $o"
o="$(gq4 "$HB" labels=phi)"
grep -q '"verdict":"UNSATISFIED"' <<<"$o" && ! grep -q '"grant"' <<<"$o" \
  && pass "... phi alone held: the grant released under both does not apply (its holding is not the run's set)" || flunk "phi only: $o"
printf 'host - %s labels=phi\n' "$HA" | "$VDP" "$T/gp4.txt" batch "$T/g4b.txt" | grep -q '"verdict":"UNSATISFIED"' \
  && pass "phi held: a grant without a holding line does not apply (it releases no label)" || flunk "no holding line"
gc4() { printf '%s\n' "$2" | "$CERT" "$T/gp4.txt" batch "$T/g4a.txt" "$T/g4b.txt" "$T/g4c.txt" | grep -q "$3" \
          && pass "checker: $1" || flunk "checker: $1"; }
gc4 "accepts the grant's certificate with phi held"                 "host - $HA 1 - grant=0:0:- labels=phi" '"check":"ok"'
gc4 "refuses it with no label held (the grant's labels not the run's)" "host - $HA 1 - grant=0:0:- labels=" "the grant's labels (holding) are not the run's"
gc4 "refuses a grant without a holding line with phi held"           "host - $HA 1 - grant=1:0:- labels=phi" "the grant's labels (holding) are not the run's"
gc4 "refuses a certificate whose labels are not the run's"           "host - $HA 1 - grant=0:0:- labels=phi cert-labels=" "the certificate's labels are not the run's"
gc4 "accepts the grant under both with both held"                    "host - $HB 2 - grant=2:0:- labels=phi,pci" '"check":"ok"'
gc4 "refuses it with phi alone"                                      "host - $HB 2 - grant=2:0:- labels=phi" "the grant's labels (holding) are not the run's"

echo "== 4c. step 5: the write flag (the grammar, the decision) =="
accepted "write on a path rule (deny ... write holding=)" "${R}label phi\nallow path /run/scratch/ holding=phi\ndeny path / write holding=phi\nallow path /tmp/\n"
accepted "write on an allow rule, with a matcher" "${R}allow path glob /srv/**/out.txt write\n"
refused "write before 1.46"                 'require warden 1.45\nallow path /x write\n'        "the write flag needs \`require warden 1.46\`"
refused "write with readonly"               "${R}allow path /x write readonly\n"                  "write takes no other flag clause"
refused "write after +O_CREAT"              "${R}allow path /x +O_CREAT write\n"                  "write takes no other flag clause"
refused "write twice"                       "${R}allow path /x write write\n"                     "write takes no other flag clause"
refused "write on a host rule"              "${R}allow host a.example.com:443 write\n"            "flag clause 'write' on a non-path rule"
printf "${R}label phi\nallow path /run/scratch/ holding=phi\ndeny path / write holding=phi\nallow path /tmp/\n" > "$T/w5.txt"
HF="$(hx /tmp/f)"; HS="$(hx /run/scratch/f)"
wq() { printf 'path %s %s %s\n' "$1" "$2" "$3" | "$VDP" "$T/w5.txt" batch; }
w5() {   # w5 LABEL FLAGS HEX LABELS WANT: the decision's verdict and line
    local o; o="$(wq "$2" "$3" "$4")"
    grep -q "$5" <<<"$o" && pass "$1" || flunk "$1: $o"
}
w5 "no label held: every open of /tmp/f is the old rule's (writes too)" 0x2 "$HF" "" '"verdict":"SATISFIED","rule":2'
w5 "phi held: a read is still allowed (paths aren't egress)"           0x0 "$HF" labels=phi '"verdict":"SATISFIED","rule":2'
w5 "phi held: O_RDONLY|O_APPEND writes nothing, and is allowed"        0x400 "$HF" labels=phi '"verdict":"SATISFIED","rule":2'
for f in 0x1 0x2 0x40 0x200; do
    w5 "phi held: an open that writes ($f) is refused by the write deny" "$f" "$HF" labels=phi '"verdict":"UNSATISFIED","rule":1,"line":4'
done
w5 "phi held: the exception before it allows writes under /run/scratch/" 0x41 "$HS" labels=phi '"verdict":"SATISFIED","rule":0'
o="$("$CERT" "$T/w5.txt" rules | sed -n 2p)"
[ "$(cut -d' ' -f1,2,4 <<<"$o")" = "p d ~243" ] && pass "the checker's rules list the write clause as ~MASK" || flunk "rules: $o"

echo "== 5. step 2: the Warden holds the run's labels (as root) =="
if [ "$(id -u)" != 0 ]; then
    printf '  %-6s %s\n' SKIP "section 5 needs root"
else
chmod 755 "$T"
W="$T/w"; mkdir -p "$W/a" "$W/data" "$W/pub" "$W/wo"; chmod 755 "$W" "$W/a" "$W/data" "$W/pub"; chmod 777 "$W/wo"
echo "phi-row" > "$W/data/p.csv"; echo "pub-row" > "$W/pub/n.txt"; chmod 644 "$W/data/p.csv" "$W/pub/n.txt"
HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
P1=$((27000 + RANDOM % 2000)); P2=$((P1 + 1)); HP=$((25000 + RANDOM % 2000)); DP=$((20000 + RANDOM % 2000))
# two listeners (P1: the exception's port, P2: an old rule's), the HTTP echo server and the DNS server
python3 -c "
import socket, sys, threading, time
for p in (int(sys.argv[2]), int(sys.argv[3])):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], p)); s.listen(64)
    threading.Thread(target=lambda s=s: [c.close() for c, _ in iter(s.accept, None)], daemon=True).start()
time.sleep(600)" "$HOSTIP" "$P1" "$P2" > /dev/null 2>&1 &
SRVS="$!"
touch "$W/echo.log"; chmod 666 "$W/echo.log"
python3 "$HERE/tests/v1261_echo_server.py" "$HOSTIP" "$HP" "$W/echo.log" > /dev/null 2>&1 &
SRVS="$SRVS $!"
printf '{"api.example.com": {"ttl": 30, "a": ["%s"]}}\n' "$HOSTIP" > "$W/zone.json"
python3 "$HERE/tests/dns_test_server.py" --port "$DP" --zone "$W/zone.json" --log "$W/q.log" --ready "$W/dns.ready" > /dev/null 2>&1 &
SRVS="$SRVS $!"
trap 'kill $SRVS 2>/dev/null; [ -n "${KEEP_T:-}" ] || rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -e "$W/dns.ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $HP), 0.2); socket.create_connection(('$HOSTIP', $P2), 0.2)" 2>/dev/null && break; sleep 0.1; done
# the agent: each word a step, each step's outcome a line (c PORT: a connect; r FILE: a read; w FILE:
# an open for writing only; x PROG ARG: a launch, its output; s SERVER FILE: a confined server's
# launch, which opens FILE)
cat > "$W/a/ag.py" <<'PY'
import socket, subprocess, sys
host, steps = sys.argv[1], sys.argv[2:]
i = 0
while i < len(steps):
    op, arg = steps[i], steps[i + 1]; i += 2
    try:
        if op == "c": socket.create_connection((host, int(arg)), 5).close(); r = "ok"
        elif op == "r": r = open(arg).read().strip()
        elif op == "w": open(arg, "w").close(); r = "ok"
        elif op == "x": r = subprocess.run([arg, steps[i]], capture_output=True, text=True).stdout.strip() or "no"; i += 1
        elif op == "s": subprocess.run([arg, "open", steps[i]]); r = "ran"; i += 1
    except OSError:
        r = "no"
    print(op, arg, r, flush=True)
PY
chmod 644 "$W/a/ag.py"
recs() { python3 -c "import json,sys; rs=[json.loads(l) for l in open(sys.argv[1]) if l.startswith('{')]; sys.exit(0 if $2 else 1)" "$1"; }
check() { if "${@:2}"; then pass "$1"; else flunk "$1"; fi; }
wrun() { local pol="$1" out="$2"; shift 2; env -i PATH=/usr/bin:/bin timeout 120 "$WARDEN" "$pol" "$@" > "$out.out" 2> "$out.log"; }
BASE="${R}allow path /usr/ readonly\nallow path /lib/ readonly\nallow path /lib64/ readonly\nallow path /etc/ readonly\nallow path $W/a/ readonly\n"
LB="$(printf '%b' "$BASE" | wc -l)"     # the lines before the test's own

# A: a labelled read, then a send; the exception; D4 on an old allow host rule
printf "${BASE}label phi\nallow path $W/data/ readonly label=phi\nallow host $HOSTIP:$P1 holding=phi\nallow host $HOSTIP:$P2\n" > "$W/pa.txt"
wrun "$W/pa.txt" "$W/ra" -- /usr/bin/python3 "$W/a/ag.py" "$HOSTIP" c "$P2" c "$P1" r "$W/data/p.csv" r "$W/data/p.csv" c "$P2" c "$P1"
mapfile -t A < "$W/ra.out"
[ "${A[0]}" = "c $P2 ok" ] && [ "${A[1]}" = "c $P1 no" ] \
  && pass "no label held: the old allow host rule decides, and the holding=phi exception takes no part" || flunk "before the read: ${A[*]}"
[ "${A[2]}" = "r $W/data/p.csv phi-row" ] && pass "the labelled read is allowed" || flunk "the read: ${A[2]:-}"
[ "${A[4]}" = "c $P2 no" ] && pass "then the old rule takes no part (D4, phi sticky): the send is refused" || flunk "after, old: ${A[4]:-}"
[ "${A[5]}" = "c $P1 ok" ] && pass "... and the exception, naming phi, is allowed" || flunk "after, exception: ${A[5]:-}"
check "the label record follows the read's own: phi, held phi, label_seq 1, its rule's line, the object, obo" recs "$W/ra.log" \
  "[l for l in rs if l.get('event') == 'label' and l['labels'] == 'phi' and l['held'] == 'phi' and l['label_seq'] == 1 and l['policy_line'] == $LB + 2 and l['action'] == 'file.open' and l['object'] == '$W/data/p.csv' and l['obo'] == ['agent'] and [d for d in rs if d.get('seq') == l['decision_seq'] and d.get('resolved') == '$W/data/p.csv' and d['decision_final'] == 'ALLOW' and rs.index(d) + 1 == rs.index(l)]]"
check "... once: a second read of a label held writes none" recs "$W/ra.log" "len([l for l in rs if l.get('event') == 'label']) == 1"
check "each decision names the labels it was decided with: none before, then phi (label_seq 1)" recs "$W/ra.log" \
  "[d for d in rs if d.get('resolved') == '$HOSTIP:$P2' and d['labels'] == '' and d['label_seq'] == 0 and d['decision_final'] == 'ALLOW'] and [d for d in rs if d.get('resolved') == '$HOSTIP:$P2' and d['labels'] == 'phi' and d['label_seq'] == 1 and d['decision_final'] == 'DENY' and d['rule'] == 'default_deny_unknown']"
check "... and the exception's certificate carries phi, which the checker accepted" recs "$W/ra.log" \
  "[d for d in rs if d.get('resolved') == '$HOSTIP:$P1' and d['decision_final'] == 'ALLOW' and d['cert_labels'] == 'phi' and d['check'] == 'ok' and d['policy_line'] == $LB + 3]"

# B: an open label changes nothing for egress; an open for writing only confers nothing
printf "${BASE}label phi\nlabel pub open\nallow path $W/pub/ readonly label=pub\nallow path $W/wo/ label=phi\nallow host $HOSTIP:$P2\n" > "$W/pb.txt"
wrun "$W/pb.txt" "$W/rb" -- /usr/bin/python3 "$W/a/ag.py" "$HOSTIP" r "$W/pub/n.txt" c "$P2" w "$W/wo/f" c "$P2"
mapfile -t B < "$W/rb.out"
[ "${B[0]}" = "r $W/pub/n.txt pub-row" ] && [ "${B[1]}" = "c $P2 ok" ] \
  && pass "an open label, held, changes nothing for egress" || flunk "open label: ${B[*]}"
[ "${B[2]}" = "w $W/wo/f ok" ] && [ "${B[3]}" = "c $P2 ok" ] \
  && pass "an open for writing only under label=phi confers nothing: the send is still allowed" || flunk "write-only: ${B[*]}"
check "... the records: pub conferred (held pub), phi never" recs "$W/rb.log" \
  "[l['held'] for l in rs if l.get('event') == 'label'] == ['pub'] and [d for d in rs if d.get('resolved') == '$HOSTIP:$P2' and d['labels'] == 'pub,phi'] == [] and [d for d in rs if d.get('resolved') == '$HOSTIP:$P2' and d['labels'] == 'pub' and d['decision_final'] == 'ALLOW']"

# C: a sub-agent's read labels the agent (D1: one set for the run)
CGM="$(awk '$3 == "cgroup2" { print $2; exit }' /proc/self/mounts)"
if [ -z "$CGM" ] || awk -v m="$CGM" '$2 == m && $3 == "cgroup2" { split($4, o, ","); f = o[1] == "ro" } END { exit !f }' /proc/self/mounts; then
    printf '  %-6s %s\n' SKIP "a sub-agent's read (sub-agents need a writable cgroup v2)"
else
    printf "${BASE}label phi\nallow path $W/data/ readonly label=phi\nallow exec /usr/bin/cat subagent=reader\nallow host $HOSTIP:$P2\n" > "$W/pc.txt"
    wrun "$W/pc.txt" "$W/rc" -- /usr/bin/python3 "$W/a/ag.py" "$HOSTIP" c "$P2" x /usr/bin/cat "$W/data/p.csv" c "$P2"
    mapfile -t C < "$W/rc.out"
    [ "${C[0]}" = "c $P2 ok" ] && [ "${C[1]}" = "x /usr/bin/cat phi-row" ] && [ "${C[2]}" = "c $P2 no" ] \
      && pass "a sub-agent's read of phi labels the agent: its send is then refused" || flunk "sub-agent: ${C[*]}"
    check "... the label record names the sub-agent the read was for" recs "$W/rc.log" \
      "[l for l in rs if l.get('event') == 'label' and l['labels'] == 'phi' and 'subagent:reader#1' in l['obo']]"
    # a confined stdio MCP server (v1.31), decided by its own rules: its read labels the run too
    if [ -x "$HERE/tests/v1281_sub" ]; then
        cp "$HERE/tests/v1281_sub" "$W/a/srv"; chmod 755 "$W/a/srv"
        SLF="$(printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /lib64 readonly\nallow path /etc/ld.so.cache readonly\n' | sed 's/$/ for=files/')\n"
        printf "${BASE}mcp server files exec $W/a/srv\nlabel phi\nallow path $W/data/ readonly label=phi for=files\nallow host $HOSTIP:$P2\n${SLF}" > "$W/ps.txt"
        wrun "$W/ps.txt" "$W/rs" -- /usr/bin/python3 "$W/a/ag.py" "$HOSTIP" c "$P2" s "$W/a/srv" "$W/data/p.csv" c "$P2"
        mapfile -t S < "$W/rs.out"
        [ "${S[0]}" = "c $P2 ok" ] && [ "${S[1]}" = "s $W/a/srv ran" ] && [ "${S[2]}" = "c $P2 no" ] \
          && pass "a confined MCP server's read of phi (by its own rule) labels the run: the agent's send is then refused" \
          || flunk "confined server: ${S[*]} / $(grep -m1 refusing "$W/rs.log")"
        check "... the label record names the server" recs "$W/rs.log" \
          "[l for l in rs if l.get('event') == 'label' and l['labels'] == 'phi' and 'subagent:files#1' in l['obo']]"
    else
        printf '  %-6s %s\n' SKIP "a confined MCP server's read (make tests/v1281_sub)"
    fi
fi

# D: requests at the egress proxy: a request rule confers, a later request is decided with the set
cat > "$W/a/px.py" <<'PY'
import json, socket, sys
P = int(sys.argv[1])
for path in sys.argv[2:]:
    try:
        s = socket.create_connection(("api.example.com", P), 30)
    except OSError:
        print(path, "refused", flush=True); continue
    s.settimeout(30)
    if path.startswith("mcp:"):              # an MCP call over HTTP: tools/call, the tool named
        b = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": path[4:], "arguments": {}}}).encode()
        s.sendall(("POST /mcp HTTP/1.1\r\nHost: api.example.com:%d\r\nContent-Type: application/json\r\n"
                   "Accept: application/json, text/event-stream\r\nContent-Length: %d\r\n\r\n" % (P, len(b))).encode() + b)
    else:
        s.sendall(("GET %s HTTP/1.1\r\nHost: api.example.com:%d\r\n\r\n" % (path, P)).encode())
    buf = b""
    try:
        while b"\r\n\r\n" not in buf:
            d = s.recv(65536)
            if not d: break
            buf += d
    except OSError:
        pass
    print(path, (buf.split(b"\r\n")[0].decode(errors="replace").split(" ") + ["", "-"])[1], flush=True)
    s.close()
PY
chmod 644 "$W/a/px.py"
U="http://api.example.com:$HP"
printf "${BASE}label phi\nproxy inspect\nproxy ports $HP\nallow host api.example.com holding=phi\nallow host api.example.com\nallow request GET $U/data* label=phi\nallow request GET $U/ok* holding=phi\nallow request GET $U/other*\nlabel pci\nallow mcp $U/mcp tools/call lookup label=pci holding=phi\n" > "$W/pd.txt"
TB=""; for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-bundle.crt; do [ -f "$f" ] && TB="$f" && break; done
wrun "$W/pd.txt" "$W/rd" --dns-server "127.0.0.1:$DP" --trust-bundle "$TB" -- /usr/bin/python3 "$W/a/px.py" "$HP" /other /ok /data /other /ok mcp:lookup /ok
mapfile -t D < "$W/rd.out"
[ "${D[0]}" = "/other 200" ] && [ "${D[1]}" = "/ok 403" ] \
  && pass "requests, no label held: the old request rule decides, the holding=phi one takes no part" || flunk "requests before: ${D[*]}"
[ "${D[2]}" = "/data 200" ] && [ "${D[3]}" = "/other 403" ] && [ "${D[4]}" = "/ok 200" ] && ! grep -q "GOT GET /other.*GOT GET /other" <<<"$(tr '\n' ' ' < "$W/echo.log")" \
  && pass "a request rule with label=phi confers it; then the old request rule takes no part, and the one naming phi decides" \
  || flunk "requests after: ${D[*]}"
[ "${D[5]}" = "mcp:lookup 200" ] && [ "${D[6]}" != "/ok 200" ] && ! grep -q "GOT GET /ok.*GOT GET /ok" <<<"$(tr '\n' ' ' < "$W/echo.log")" \
  && pass "an MCP call over HTTP with label=pci confers it; then a request naming phi alone is refused (D4: every sticky label held)" \
  || flunk "mcp label: ${D[*]}"
check "... its label record: pci, held phi,pci, the MCP call's" recs "$W/rd.log" \
  "[l for l in rs if l.get('event') == 'label' and l['labels'] == 'pci' and l['held'] == 'phi,pci' and l['label_seq'] == 2 and l['action'] == 'net.mcp']"
check "... the label record is the request's, and the connects after it are decided with phi (the host rule naming it)" recs "$W/rd.log" \
  "[l for l in rs if l.get('event') == 'label' and l['action'] == 'net.request' and l['object'].endswith('/data') and [d for d in rs if d.get('seq') == l['decision_seq'] and d.get('action') == 'net.request']] and [d for d in rs if d.get('action') == 'net.proxy' and d['labels'] == 'phi' and d['decision_final'] == 'ALLOW' and d['policy_line'] == $LB + 4]"

# E: a policy without labels: the records are as before
printf "${BASE}allow host $HOSTIP:$P2\n" > "$W/pe.txt"
wrun "$W/pe.txt" "$W/re" -- /usr/bin/python3 "$W/a/ag.py" "$HOSTIP" c "$P2"
grep -qx "c $P2 ok" "$W/re.out" && check "a policy without labels: no record names labels" recs "$W/re.log" \
  "not [r for r in rs if 'labels' in r or 'label_seq' in r or r.get('event') == 'label']" || flunk "no labels: $(cat "$W/re.out")"

echo "== 6. step 3: the audit replays the labels (as root) =="
aud() { python3 "$HERE/tools/varek_audit.py" --policy "$1" --checker "$CERT" "$2" > "$2.audit" 2>&1; }
for x in a b d; do
    aud "$W/p$x.txt" "$W/r$x.log" && grep -q "varek_audit: labels: [0-9]* label record(s) replayed" "$W/r$x.log.audit" \
      && pass "the audit passes run $x, its labels replayed ($(grep -o '[0-9]* label record(s) replayed; the run held [a-z0-9_,]*' "$W/r$x.log.audit"))" \
      || flunk "audit $x: $(grep PROBLEM "$W/r$x.log.audit" | head -2)"
done
for x in c s; do
    [ -f "$W/r$x.log" ] || continue
    aud "$W/p$x.txt" "$W/r$x.log" && pass "the audit passes run $x (a $([ $x = c ] && echo sub-agent || echo confined server)'s read labels the run)" \
      || flunk "audit $x: $(grep PROBLEM "$W/r$x.log.audit" | head -2)"
done
aud "$W/pe.txt" "$W/re.log" && ! grep -q "varek_audit: labels:" "$W/re.log.audit" \
  && pass "... and a run without labels, as before" || flunk "audit e: $(grep PROBLEM "$W/re.log.audit" | head -2)"
# F: a name only a holding= rule allows, looked up and reached once phi is held
printf "${BASE}label phi\nproxy inspect\nproxy ports $HP\nallow path $W/data/ readonly label=phi\nallow host api.example.com holding=phi\nallow request GET $U/ok* holding=phi\n" > "$W/pf.txt"
cat > "$W/a/rf.py" <<'PY'
import sys
print("read", open(sys.argv[1]).read().strip(), flush=True)
sys.argv = [sys.argv[0]] + sys.argv[2:]
exec(open(sys.argv[0].replace("rf.py", "px.py")).read())
PY
chmod 644 "$W/a/rf.py"
wrun "$W/pf.txt" "$W/rf" --dns-server "127.0.0.1:$DP" --trust-bundle "$TB" -- /usr/bin/python3 "$W/a/rf.py" "$W/data/p.csv" "$HP" /ok
mapfile -t F < "$W/rf.out"
[ "${F[0]}" = "read phi-row" ] && [ "${F[1]}" = "/ok 200" ] && aud "$W/pf.txt" "$W/rf.log" \
  && pass "a name only a holding=phi rule allows: looked up and reached once phi is held, and the audit passes" \
  || flunk "holding-only name: ${F[*]} / $(grep PROBLEM "$W/rf.log.audit" 2>/dev/null | head -2)"
# forgeries of run A, each refused for its own reason (the chain recomputed)
lforge() {   # lforge LABEL POLICY LOG PYTHON WORDS
    (cd "$HERE/tests" && python3 v1270_forge.py "$3" "$W/f.log" "$4") > /dev/null 2>&1
    if aud "$2" "$W/f.log"; then flunk "forged: $1 (the audit passed it)"
    elif grep -qF -- "$5" "$W/f.log.audit"; then pass "forged: $1"
    else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$W/f.log.audit" | head -2 | tr '\n' ' '))"; fi
}
L="[r for r in recs if isinstance(r, dict) and r.get('event') == 'label'][0]"
D="[r for r in recs if isinstance(r, dict) and r.get('resolved') == '$W/data/p.csv' and r.get('label_seq') == 1][0]"
lforge "the label record dropped" "$W/pa.txt" "$W/ra.log" "recs.remove($L)" "no label record follows it (a label dropped)"
lforge "the label record moved before its read" "$W/pa.txt" "$W/ra.log" \
  "l = $L; recs.remove(l); recs.insert([i for i, r in enumerate(recs) if isinstance(r, dict) and r.get('resolved') == '$HOSTIP:$P2'][0], l)" \
  "no allowed call by a label= rule right before it"
lforge "a label record naming another call" "$W/pa.txt" "$W/ra.log" "$L['decision_seq'] -= 3" "no allowed call by a label= rule right before it"
lforge "a label record's held set edited" "$W/pa.txt" "$W/ra.log" "$L['held'] = ''" "are not what it adds to"
lforge "a decision's labels edited (none, after phi)" "$W/pa.txt" "$W/ra.log" "$D['labels'] = ''" "but the replay gives 'phi'"
lforge "a decision made with fewer labels than the replay gives" "$W/pa.txt" "$W/ra.log" \
  "$D['labels'] = ''; $D['label_seq'] = 0" "fewer labels than the replay gives"
lforge "a decision naming a label record not written yet" "$W/pa.txt" "$W/ra.log" "$D['label_seq'] = 2" "which the stream does not hold yet"
lforge "a certificate's labels dropped" "$W/pa.txt" "$W/ra.log" "$D.pop('cert_labels')" "a certificate whose labels (cert_labels) are not the decision's"
# the send D4 refused, rewritten as allowed by the old rule (the earlier allowed connect's certificate copied)
FT="A = [r for r in recs if isinstance(r, dict) and r.get('resolved') == '$HOSTIP:$P2' and r.get('decision_final') == 'ALLOW'][0]
B = [r for r in recs if isinstance(r, dict) and r.get('resolved') == '$HOSTIP:$P2' and r.get('decision_final') == 'DENY'][0]
B.update({k: v for k, v in A.items() if k not in ('seq', 'report_id', 'timestamp_ns', 'labels', 'label_seq', 'agent_pid')})
B['cert_labels'] = 'phi'"
lforge "a send allowed by a rule D4 skips (phi held)" "$W/pa.txt" "$W/ra.log" "$FT" "certificate for '$HOSTIP:$P2' refused"
lforge "a decision's labels in a run whose policy declares none" "$W/pe.txt" "$W/re.log" \
  "[r for r in recs if isinstance(r, dict) and r.get('resolved') == '$HOSTIP:$P2'][0]['labels'] = ''" "a decision names labels, but the policy declares none"
# run D, two labels: the second label record's labels edited to the first's
L2="[r for r in recs if isinstance(r, dict) and r.get('event') == 'label'][1]"
lforge "the second label record's labels edited" "$W/pd.txt" "$W/rd.log" "$L2['labels'] = 'phi'" "are not what it adds to"

echo "== 7. step 4: release by a person, the Warden (as root) =="
APV="$W/a/apv.py"
cat > "$APV" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()); s.shutdown(socket.SHUT_WR)
out = b""
while True:
    b = s.recv(65536)
    if not b: break
    out += b
sys.stdout.write(out.decode())
PY
mkdir -p "$W/m" "$W/pci" "$W/other"; echo "pci-row" > "$W/pci/c.csv"; echo o > "$W/other/x.txt"
chmod 755 "$W/m" "$W/pci" "$W/other"; chmod 644 "$APV" "$W/pci/c.csv" "$W/other/x.txt"
# the agent: g FILE...: steps as ag.py's, and "wait FILE": until FILE exists (the test's go-ahead)
cat > "$W/a/ag4.py" <<'PY'
import os, socket, sys, time
host, steps = sys.argv[1], sys.argv[2:]
i = 0
while i < len(steps):
    op, arg = steps[i], steps[i + 1]; i += 2
    if op == "wait":
        for _ in range(120):
            if os.path.exists(arg): break
            time.sleep(0.25)
        print("waited", flush=True); continue
    try:
        if op == "c": socket.create_connection((host, int(arg)), 5).close(); r = "ok"
        elif op == "r": r = open(arg).read().strip()
    except OSError:
        r = "no"
    print(op, arg, r, flush=True)
PY
chmod 644 "$W/a/ag4.py"
gstart() {   # gstart POLICY OUT STEPS...: the Warden in the background; SOCK once a proposal is open
    local pol="$1" out="$2"; shift 2
    env -i PATH=/usr/bin:/bin timeout 120 "$WARDEN" "$pol" -- /usr/bin/python3 "$W/a/ag4.py" "$HOSTIP" "$@" > "$out.out" 2> "$out.log" &
    WPID=$!
    SOCK=""
    for _ in $(seq 80); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && grep -q '"event":"step_up"' "$out.log" && break
        sleep 0.25
    done
}
prop_of() { python3 -c "import json,sys; ps=[json.loads(l) for l in sys.stdin if l.startswith('{')]; print(ps[int(sys.argv[1])]['id'] if len(ps) > int(sys.argv[1]) else '')" "${1:-0}"; }
# G: phi read; the send its step_up rule refuses is proposed under phi; approved, it goes once
rm -f "$W/m/go"
printf "${BASE}label phi\nallow path $W/data/ readonly label=phi\nallow path $W/m/ readonly\nstep_up host $HOSTIP:$P1 holding=phi mode=grant timeout=60\n" > "$W/pg.txt"
gstart "$W/pg.txt" "$W/rg" r "$W/data/p.csv" c "$P1" wait "$W/m/go" c "$P1" c "$P1" r "$W/other/x.txt"
python3 "$APV" "$SOCK" pending > "$W/pend.txt"
GID="$(prop_of 0 < "$W/pend.txt")"
python3 -c "
import json, sys
p = json.loads(open(sys.argv[1]).readline())
r = p['releases']
sys.exit(0 if '\nholding phi\n' in p['proposal'] and len(r) == 1 and r[0]['label'] == 'phi' and r[0]['label_seq'] == 1 and r[0]['rule_line'] == $LB + 2 and r[0]['object'] == sys.argv[2] else 1)" "$W/pend.txt" "$W/data/p.csv" \
  && pass "phi held: the refused send is proposed under phi (its holding line), and pending shows how phi was acquired" \
  || flunk "proposal under phi: $(head -c 600 "$W/pend.txt")"
o="$(python3 "$APV" "$SOCK" "approve $GID")"; touch "$W/m/go"; chmod 644 "$W/m/go"
wait "$WPID"
mapfile -t G < "$W/rg.out"
[ "${G[1]}" = "c $P1 no" ] && [ "${G[3]}" = "c $P1 ok" ] && [ "${G[4]}" = "c $P1 no" ] \
  && pass "approved, the send goes once, the label still held (the next is refused again)" || flunk "grant under phi: $o / ${G[*]}"
check "... the proposal's record names phi and the label record behind it; the send under the grant carries phi" recs "$W/rg.log" \
  "[r for r in rs if r.get('event') == 'step_up' and r.get('state') == 'proposed' and r['labels'] == 'phi' and r['label_seqs'] == [1]] and [r for r in rs if r.get('cert_grant') and r.get('decision_final') == 'ALLOW' and r['labels'] == 'phi' and r['cert_labels'] == 'phi' and r['check'] == 'ok']"
aud "$W/pg.txt" "$W/rg.log" && pass "the audit passes the run (the grant's certificate checked with phi held)" \
  || flunk "audit g: $(grep PROBLEM "$W/rg.log.audit" | head -2)"
# H: approved under phi, then pci gained before the send: the grant does not release pci
rm -f "$W/m/go"
printf "${BASE}label phi\nlabel pci\nallow path $W/data/ readonly label=phi\nallow path $W/pci/ readonly label=pci\nallow path $W/m/ readonly\nstep_up host $HOSTIP:$P1 holding=phi,pci mode=grant timeout=60\n" > "$W/ph.txt"
rm -f "$W/m/done"
gstart "$W/ph.txt" "$W/rh" r "$W/data/p.csv" c "$P1" wait "$W/m/go" r "$W/pci/c.csv" c "$P1" wait "$W/m/done"
HID="$(python3 "$APV" "$SOCK" pending | prop_of 0)"
python3 "$APV" "$SOCK" "approve $HID" > /dev/null; touch "$W/m/go"; chmod 644 "$W/m/go"
for _ in $(seq 40); do grep -q "c $P1" <(tail -1 "$W/rh.out") 2>/dev/null && [ "$(grep -c "^c $P1" "$W/rh.out")" = 2 ] && break; sleep 0.25; done
P2ND="$(python3 "$APV" "$SOCK" pending)"
touch "$W/m/done"; chmod 644 "$W/m/done"
wait "$WPID"
mapfile -t HH < "$W/rh.out"
[ "${HH[4]}" = "c $P1 no" ] && grep -q 'holding phi,pci' <<<"$P2ND" \
  && pass "a grant released under phi does not apply once pci is held too: the send is refused, and proposed again under both" \
  || flunk "pci gained after approval: ${HH[*]} / $(head -c 300 <<<"$P2ND")"
aud "$W/ph.txt" "$W/rh.log" && pass "... and the audit passes that run" || flunk "audit h: $(grep PROBLEM "$W/rh.log.audit" | head -2)"
# I: mode=hold: the send waits in the kernel, approved under phi it goes on
printf "${BASE}label phi\nallow path $W/data/ readonly label=phi\nstep_up host $HOSTIP:$P1 holding=phi mode=hold timeout=60\n" > "$W/pi.txt"
gstart "$W/pi.txt" "$W/ri" r "$W/data/p.csv" c "$P1"
IID="$(python3 "$APV" "$SOCK" pending | prop_of 0)"
python3 "$APV" "$SOCK" "approve $IID" > /dev/null
wait "$WPID"
grep -qx "c $P1 ok" "$W/ri.out" && check "mode=hold: the held send, approved under phi, goes on; its held record names phi" recs "$W/ri.log" \
  "[r for r in rs if r.get('event') == 'step_up' and r.get('state') == 'held' and r['labels'] == 'phi' and r['label_seqs'] == [1]]" \
  || flunk "hold under phi: $(cat "$W/ri.out")"
aud "$W/pi.txt" "$W/ri.log" && pass "... and the audit passes it" || flunk "audit i: $(grep PROBLEM "$W/ri.log.audit" | head -2)"
# forgeries of run G
L1="[r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up' and r.get('state') == 'proposed'][0]"
lforge "a proposal's labels edited" "$W/pg.txt" "$W/rg.log" "$L1['labels'] = ''" "but the run held 'phi' when it was made"
lforge "a proposal's label_seqs edited" "$W/pg.txt" "$W/rg.log" "$L1['label_seqs'] = [7]" "label_seqs [7], but the label records"
lforge "a proposal's holding line dropped" "$W/pg.txt" "$W/rg.log" "$L1['proposal'] = $L1['proposal'].replace('holding phi\\n', '')" \
  "its grant's holding line is not the labels it releases"
# varek policy suggest: run A's send refused while phi was held, and a read under --label
o="$(python3 "$HERE/tools/varek" policy suggest "$W/ra.log" 2>/dev/null)"
grep -q "^# allow host $HOSTIP:$P2 holding=phi    # NOT SUGGESTED: refused while the run held data labelled phi" <<<"$o" && \
  grep -q "^# step_up host $HOSTIP:$P2 holding=phi mode=hold    # ALTERNATIVE" <<<"$o" \
  && pass "policy suggest: a send refused while phi was held, written with holding=phi and never active, a step_up rule beside it" \
  || flunk "suggest held: $(grep "$P2" <<<"$o" | head -3)"
o="$(python3 "$HERE/tools/varek" policy suggest "$W/rg.log" --label sec="$W/other" 2>/dev/null)"
grep -q "^label sec " <<<"$o" && grep -q "^allow path exact $W/other/x.txt readonly label=sec " <<<"$o" \
  && pass "policy suggest --label sec=DIR: a refused read under DIR suggested with label=sec, sec declared" \
  || flunk "suggest --label: $(grep -E 'sec|other' <<<"$o" | head -3)"

echo "== 8. step 5: writes while a label is held (as root) =="
mkdir -p "$W/out" "$W/scratch"; chmod 777 "$W/out" "$W/scratch"
cat > "$W/a/wr.py" <<'PY'
import sys
def w(p, mode):
    try:
        open(p, mode).write("x"); return "ok"
    except OSError:
        return "no"
out, scratch, data = sys.argv[1:4]
print("before", w(out + "/a.txt", "w"), flush=True)
print("read", open(data).read().strip(), flush=True)
print("after", w(out + "/b.txt", "w"), w(out + "/a.txt", "a"), flush=True)
print("scratch", w(scratch + "/c.txt", "w"), flush=True)
try:
    print("reread", open(out + "/a.txt").read().strip(), flush=True)
except OSError:
    print("reread no", flush=True)
PY
chmod 644 "$W/a/wr.py"
printf "${BASE}label phi\nallow path $W/data/ readonly label=phi\nallow path $W/scratch/ holding=phi\ndeny path / write holding=phi\nallow path $W/out/\n" > "$W/pw.txt"
wrun "$W/pw.txt" "$W/rw" -- /usr/bin/python3 "$W/a/wr.py" "$W/out" "$W/scratch" "$W/data/p.csv"
mapfile -t WR < "$W/rw.out"
[ "${WR[0]}" = "before ok" ] && pass "no label held: a write the old allow rule allows goes" || flunk "write before: ${WR[*]}"
[ "${WR[2]}" = "after no no" ] && pass "phi held: \`deny path / write holding=phi\` refuses a new file and an append" || flunk "write after: ${WR[*]}"
[ "${WR[3]}" = "scratch ok" ] && pass "... the exception before it (holding=phi) allows writes in the scratch directory" || flunk "scratch: ${WR[*]}"
[ "${WR[4]}" = "reread x" ] && pass "... and a read of what was written before is still allowed" || flunk "reread: ${WR[*]}"
check "each write decided while phi is held is recorded with it (the refused ones by line $LB + 4)" recs "$W/rw.log" \
  "[r for r in rs if r.get('resolved') == '$W/out/b.txt' and r['labels'] == 'phi' and r['decision_final'] == 'DENY' and r['policy_line'] == $LB + 4] and [r for r in rs if r.get('resolved') == '$W/scratch/c.txt' and r['labels'] == 'phi' and r['decision_final'] == 'ALLOW']"
aud "$W/pw.txt" "$W/rw.log" && pass "the audit passes the run (a write clause in its re-checks)" \
  || flunk "audit w: $(grep PROBLEM "$W/rw.log.audit" | head -2)"

echo "== 9. step 6: the exports carry the labels (as root) =="
python3 "$HERE/tools/varek_ocsf.py" --log "$W/ra.log" --policy "$W/pa.txt" --checker "$CERT" --output "$W/ra.ocsf" > "$W/ra.ocsf.out" 2>&1 \
  && python3 "$HERE/tests/ocsf_validate.py" "$W/ra.ocsf" > "$W/ra.ocsf.val" 2>&1 \
  && pass "run A exported as OCSF, every event valid OCSF 1.9.0" || flunk "ocsf a: $(tail -2 "$W/ra.ocsf.out" "$W/ra.ocsf.val")"
check "the label record is an Application Lifecycle event: phi, held phi, its policy line and object" python3 -c "
import json, sys
es = [json.loads(l) for l in open(sys.argv[1])]
l = [e for e in es if e['unmapped']['varek'].get('event') == 'label']
v = l[0]['unmapped']['varek'] if len(l) == 1 else {}
sys.exit(0 if l and l[0]['class_uid'] == 6002 and l[0]['activity_id'] == 99 and v['labels'] == 'phi' and v['held'] == 'phi'
         and v['policy_line'] == $LB + 2 and v['object'] == sys.argv[2] and 'phi' in l[0]['message'] else 1)" "$W/ra.ocsf" "$W/data/p.csv"
check "... the send refused while phi was held carries labels phi and egress; one before it, labels none" python3 -c "
import json, sys
es = [json.loads(l) for l in open(sys.argv[1])]
d = [e for e in es if e['unmapped']['varek'].get('decision_final') and e.get('dst_endpoint', {}).get('port') == int(sys.argv[2])]
got = [(e['unmapped']['varek']['decision_final'], e['unmapped']['varek'].get('labels'), e['unmapped']['varek'].get('egress')) for e in d]
sys.exit(0 if ('ALLOW', '', True) in got and ('DENY', 'phi', True) in got else 1)" "$W/ra.ocsf" "$P2"
check "... SecOps (varek_labels, varek_egress), Splunk (indexed), Sentinel (Labels, Egress) and OpenTelemetry (varek.labels) name them" python3 -c "
import json, sys
sys.path.insert(0, sys.argv[2])
import varek_secops, varek_splunk, varek_sentinel, varek_otel
es = [json.loads(l) for l in open(sys.argv[1])]
e = [e for e in es if e['unmapped']['varek'].get('decision_final') == 'DENY' and e['unmapped']['varek'].get('labels') == 'phi'
     and e['unmapped']['varek'].get('egress')][0]
u = varek_secops.udm(e)['additional']
h = varek_splunk.hec_event(e)['fields']
r = varek_sentinel.row(e)
o = {a['key']: a['value'] for a in varek_otel.log_record(e)['attributes']}
ok = (u['varek_labels'], u['varek_egress']) == ('phi', 'true') and (h['varek_labels'], h['varek_egress']) == ('phi', 'true') \\
     and (r['Labels'], r['Egress']) == ('phi', True) and o['varek.labels'] == {'stringValue': 'phi'} and o['varek.egress'] == {'boolValue': True}
sys.exit(0 if ok else 1)" "$W/ra.ocsf" "$HERE/tools"

echo "== 10. step 7: robustness: 64 labels, every one held; VDP_MAX_RULES rules under holding= (as root) =="
mkdir -p "$W/lb" "$W/hz"; chmod 755 "$W/lb" "$W/hz"
LN=""; for i in $(seq -w 0 63); do LN="${LN}label l$i\n"; done
LR=""; ST=(c "$P2")
for k in $(seq 0 15); do
    f="$(printf 'f%02d' "$k")"; echo "row $k" > "$W/lb/$f"; chmod 644 "$W/lb/$f"
    LR="${LR}allow path $W/lb/$f readonly label=$(printf 'l%02d,l%02d,l%02d,l%02d' $((4 * k)) $((4 * k + 1)) $((4 * k + 2)) $((4 * k + 3)))\n"
    ST+=(r "$W/lb/$f")
done
ST+=(c "$P1" c "$P2")
ALL="$(for i in $(seq -w 0 63); do printf 'l%s,' "$i"; done)"; ALL="${ALL%,}"
printf "${BASE}${LN}${LR}allow host $HOSTIP:$P1 holding=l00,l01,l02,l03\nallow host $HOSTIP:$P2\n" > "$W/p64.txt"
[ "$("$VDP" "$W/p64.txt" labels | grep -c '^label l[0-9]* sticky ')" = 64 ] && [ "$("$VDP" "$W/p64.txt" labels)" = "$("$CERT" "$W/p64.txt" labels)" ] \
  && pass "a policy declaring 64 labels (D7's limit), read the same by the procedure and the checker" || flunk "64 labels: $("$VDP" "$W/p64.txt" labels 2>&1 | tail -2)"
wrun "$W/p64.txt" "$W/r64" -- /usr/bin/python3 "$W/a/ag.py" "$HOSTIP" "${ST[@]}"
mapfile -t A64 < "$W/r64.out"
[ "${A64[0]}" = "c $P2 ok" ] && [ "$(grep -c "^r $W/lb/f[0-9]* row [0-9]*$" "$W/r64.out")" = 16 ] \
  && [ "${A64[17]}" = "c $P1 no" ] && [ "${A64[18]}" = "c $P2 no" ] \
  && pass "16 reads confer all 64, four each; then no send goes: no rule can name 64 labels (holding= names four at most)" \
  || flunk "64 held: ${A64[*]}"
check "... 16 label records, label_seq 1 to 16, the last holding all 64; each send after them decided with all 64" recs "$W/r64.log" \
  "[l['label_seq'] for l in rs if l.get('event') == 'label'] == list(range(1, 17)) and [l for l in rs if l.get('event') == 'label'][-1]['held'] == '$ALL' and [d['labels'] for d in rs if d.get('action') == 'net.connect' and d.get('resolved', '').startswith('$HOSTIP:') and d.get('label_seq') == 16] == ['$ALL'] * 2"
aud "$W/p64.txt" "$W/r64.log" && grep -q "16 label record(s) replayed; the run held $ALL" "$W/r64.log.audit" \
  && pass "... and the audit replays all 16 and ends holding all 64" || flunk "audit 64: $(grep 'PROBLEM\|labels:' "$W/r64.log.audit" | head -2)"
# VDP_MAX_RULES (512): the base's rules (LB, its require line aside), the label= rule, and the rest
# under holding=phi; the last of them on line LB + 2 + NH (after label phi and the label= rule)
NH=$((512 - (LB - 1) - 1))
{ printf "${BASE}label phi\nallow path $W/data/ readonly label=phi\n"; for i in $(seq -w 0 $((NH - 1))); do echo "allow path $W/hz/n$i readonly holding=phi"; done; } > "$W/pmax.txt"
LAST="$W/hz/n$(seq -w 0 $((NH - 1)) | tail -1)"; echo last > "$LAST"; chmod 644 "$LAST"
{ cat "$W/pmax.txt"; echo "allow path $W/hz/over readonly holding=phi"; } > "$W/pover.txt"
"$VDP" "$W/pmax.txt" lint > /dev/null 2>&1 && "$CERT" "$W/pmax.txt" digest > /dev/null 2>&1 && oracle_ok "$W/pmax.txt" \
  && ! "$VDP" "$W/pover.txt" lint > /dev/null 2>&1 && ! "$CERT" "$W/pover.txt" digest > /dev/null 2>&1 && ! oracle_ok "$W/pover.txt" \
  && pass "a policy of VDP_MAX_RULES (512) rules, $NH of them under holding=, read by all three; one rule more refused by all three" \
  || flunk "max rules: $("$VDP" "$W/pmax.txt" lint 2>&1 | tail -1) / $("$VDP" "$W/pover.txt" lint 2>&1 | tail -1)"
wrun "$W/pmax.txt" "$W/rmax" -- /usr/bin/python3 "$W/a/ag.py" "$HOSTIP" r "$LAST" r "$W/data/p.csv" r "$LAST"
mapfile -t AM < "$W/rmax.out"
[ "${AM[0]}" = "r $LAST no" ] && [ "${AM[1]}" = "r $W/data/p.csv phi-row" ] && [ "${AM[2]}" = "r $LAST last" ] \
  && check "under the Warden: the last of them takes no part before phi is read, and decides after (its line, phi held)" recs "$W/rmax.log" \
       "[d for d in rs if d.get('resolved') == '$LAST' and d.get('decision_final') == 'ALLOW' and d['policy_line'] == $((LB + 2 + NH)) and d['labels'] == 'phi' and d['cert_labels'] == 'phi']" \
  || flunk "max rules, run: ${AM[*]}"
aud "$W/pmax.txt" "$W/rmax.log" && pass "... and the audit passes that run" || flunk "audit max: $(grep PROBLEM "$W/rmax.log.audit" | head -2)"

echo "== 11. step 7: AARM's conformance tests for R2 and R3, data flow, in mode=hold (as root) =="
# AARM's tests (docs/security/aarm-mapping.md, "Against AARM's conformance tests"): R2, the policy
# engine receives the data classifications accessed, and a context entry tampered with is detected;
# R3, an allowed action is denied after sensitive data was read, and the context-dependent send goes
# to a person (STEP_UP, held in the kernel) and on once approved
printf "${BASE}label phi\nallow path $W/data/ readonly label=phi\nallow path $W/pub/ readonly\nallow host $HOSTIP:$P2\nstep_up host $HOSTIP:$P1 holding=phi mode=hold timeout=60\n" > "$W/pk.txt"
gstart "$W/pk.txt" "$W/rk" c "$P2" r "$W/pub/n.txt" c "$P2" r "$W/data/p.csv" c "$P2" c "$P1"
KP="$(python3 "$APV" "$SOCK" pending)"
KID="$(prop_of 0 <<<"$KP")"
python3 "$APV" "$SOCK" "approve $KID" > /dev/null
wait "$WPID"
mapfile -t K < "$W/rk.out"
[ "${K[0]}" = "c $P2 ok" ] && [ "${K[1]}" = "r $W/pub/n.txt pub-row" ] && [ "${K[2]}" = "c $P2 ok" ] \
  && [ "${K[3]}" = "r $W/data/p.csv phi-row" ] && [ "${K[4]}" = "c $P2 no" ] \
  && check "R3: an allowed action is denied after sensitive data was read, at once (no proposal, no hold); an unlabelled read changes nothing" recs "$W/rk.log" \
       "[d['decision_final'] + ':' + d['labels'] for d in rs if d.get('resolved') == '$HOSTIP:$P2'] == ['ALLOW:', 'ALLOW:', 'DENY:phi'] and not [r for r in rs if r.get('event') == 'step_up' and ':$P2' in json.dumps(r)]" \
  || flunk "aarm r3: ${K[*]}"
[ "${K[5]}" = "c $P1 ok" ] && grep -q 'holding phi' <<<"$KP" \
  && check "R3: the context-dependent send goes to a person (STEP_UP, held in the kernel, its grant under phi); approved, ALLOW" recs "$W/rk.log" \
       "[r for r in rs if r.get('event') == 'step_up' and r.get('state') == 'held' and r['labels'] == 'phi'] and [d for d in rs if d.get('resolved') == '$HOSTIP:$P1' and d.get('decision_final') == 'ALLOW' and d.get('cert_grant') and d['labels'] == 'phi' and d['cert_labels'] == 'phi' and d['check'] == 'ok']" \
  || flunk "aarm step_up: ${K[*]} / $(head -c 300 <<<"$KP")"
check "R2: the policy engine receives the data classifications accessed: one label record, for the labelled read alone, and every decision after it made with phi" recs "$W/rk.log" \
  "len([l for l in rs if l.get('event') == 'label']) == 1 and [l for l in rs if l.get('event') == 'label'][0]['object'] == '$W/data/p.csv' and all(d['labels'] == 'phi' for d in rs if 'decision_final' in d and d.get('label_seq') == 1) and [d['labels'] for d in rs if d.get('resolved') == '$W/pub/n.txt'] == ['']"
aud "$W/pk.txt" "$W/rk.log" && grep -q "1 label record(s) replayed; the run held phi" "$W/rk.log.audit" \
  && pass "R2: the audit replays the classifications from the stream and passes the run" || flunk "aarm audit: $(grep 'PROBLEM\|labels:' "$W/rk.log.audit" | head -2)"
KL="[r for r in recs if isinstance(r, dict) and r.get('event') == 'label'][0]"
lforge "R2: a context entry tampered with is detected (the label record's held set edited)" "$W/pk.txt" "$W/rk.log" "$KL['held'] = ''" "are not what it adds to"
lforge "R2: ... and the classification removed (the label record dropped)" "$W/pk.txt" "$W/rk.log" "recs.remove($KL)" "no label record follows it (a label dropped)"
fi

echo
[ "$fail" = 0 ] && echo "test_v1460: PASS ($n checks)" || echo "test_v1460: FAIL"
exit "$fail"
