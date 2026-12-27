#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1420.sh — regression test for VAREK v1.42: approvals as grants,
# STEP_UP and DEFER (docs/security/v1.42-step-up-defer.md). Built in steps;
# each step adds its section.
#
# Step 1, the grammar and the decision, in the procedure and in the checker
# (no Warden code):
#   1. step_up rules and their options, max_held and max_pending, read the
#      same by the decision procedure (vdp_check) and the certificate
#      checker (vdp_cert_check): each form accepted by both, each malformed
#      one refused by both; the Warden loads such a policy, its two parsers
#      agreeing.
#   2. The decision: a call a step_up rule decides is refused (UNSATISFIED,
#      the rule a step_up rule); with symbolic flags, a mix of step_up with
#      allow or with deny is UNKNOWN.
#   3. Grants: the text read by both parsers, each malformed or overreaching
#      grant refused by both (another kind, a deny rule, for=, credential=, a
#      wildcard, too many rules, no limit, a bad time, a line given twice).
#   4. Within grants: a call under the step_up rule and one of a grant's
#      rules is SATISFIED with a two-part certificate the checker accepts;
#      a grant reaches no call the policy decides otherwise (a deny before
#      it, an allow, another step_up rule); the checker refuses each forged
#      certificate (the wrong step_up rule, a write under a read-only grant,
#      another object, a grant's half missing or naming a rule that does not
#      hold, symbolic flags a grant does not cover).
#
# Step 2, runtime grants in mode=grant (section 5, as root):
#   5. A read the step_up rule refuses proposes the narrowest grant, which
#      the approvers' socket lists only to who may answer it. The agent's own
#      user, another user (no approvers=), and grants wider than the proposal
#      (count, time, run, another step_up rule, and from 1.53 another allow
#      line) are refused; root approves,
#      the next read is allowed with both halves checked, exactly once; a
#      denial and a late answer; the records; the audit passes, and refuses
#      each forgery for its own reason (the text edited, the grant or a
#      proposal's record or ending dropped, the object changed, a second use,
#      a grant for no open proposal). With approvers=GROUP: outsiders and
#      root alone refused, a member approves; a proposal times out.
#
# Step 3, mode=hold (section 6, as root):
#   6. A read a hold rule decides waits in the kernel (a held step_up
#      record, no decision yet); approved, the same read goes on, decided
#      again within the grant; denied, or past the timeout, it is refused,
#      its refusal recorded before the ending; max_held refuses one more at
#      once; another process's calls go on while one is held; a symlink
#      swapped while held is refused when decided again; a held launch,
#      approved, runs (the step_up program is in the launch set); a step_up
#      rule that writes gets its noexec mount; the audit passes each run and
#      refuses a held call's refusal dropped.
#
# Step 3b, held at the egress proxy (section 7, as root, a local DNS and
# HTTP server):
#   7. A plain-HTTP request and an MCP call a mode=hold rule decides are held
#      at the proxy, each proposal the call itself; approved, each is sent
#      on; denied, the request is refused (403) and never reaches the server;
#      the records and the audit.
#
# Step 4, scope=run (section 8, as root):
#   8. Where the run can be frozen (cgroup v2, and Linux 5.19 or later for a
#      held call to wait through the freeze): a read a scope=run rule holds
#      freezes the run, so another process's counter stops; approved, the
#      read goes on, then the run is thawed and the counter goes on; past
#      the timeout, refused, then thawed; the records in order (step_up
#      scope run, run_frozen, the ending, the call decided again,
#      run_thawed) and the audit, which refuses a thaw moved before the
#      ending or before the call decided again, and a freeze or thaw
#      dropped; the run stopped while frozen thaws after its endings. Where
#      it cannot (forced with VAREK_WARDEN_TEST_NO_FREEZE, and on such a
#      host), run_start says why and the read is refused at once with a
#      proposal, its record saying why it was not held (unheld), the counter
#      going on; the audit passes. A startup check says which.
#
# Step 5, DEFER (sections 1, 4 and 9):
#   1, 4. defer rules and the `on unknown` line read the same by both
#      parsers, each malformed form refused; a defer rule's call refused
#      alone, allowed within a grant under it with escalate; a ground call no
#      rule holds within a grant under the `on unknown` line; the checker
#      accepts a defer rule's certificate, and each such grant's, and refuses
#      the forged.
#   9. A read a defer rule decides is deferred; a root-owned marker naming
#      the run releases it, allowed under the marker; a marker present
#      before the call allows it at once; a marker that is the agent's,
#      group-writable, names another run or is a link is not accepted
#      (refused at the timeout); escalate turns the timeout into a proposal,
#      approved; on unknown defer escalate proposes at once for a read no
#      rule names, approved under the `on unknown` line; a policy whose
#      marker the agent could write is refused at start; with the default
#      scope the run is frozen while deferred (where it can be); the
#      records, the audit, and its refusal of each forgery (an ending
#      dropped, the marker not named or not the one that resolved it, the
#      allow before its ending, a timed-out refusal dropped, an
#      escalation's proposal dropped).
#
# Step 5b, on outside_plan defer (section 10, as root):
#  10. Under --hold-to-plan with `on outside_plan defer`, a read the policy
#      allows but the plan does not cover is held; pending lists it with a
#      one-step extension; the agent's own user and another user may not
#      extend; root sends the suggestion back as it is and the plan gate
#      authorizes it: the read is decided again and allowed, the records in
#      order and the audit passing, which refuses a resolved ending naming an
#      extension never recorded or one the gate did not authorize. An
#      extension with a step the policy refuses adds nothing, and the call is
#      refused at its timeout. Without --hold-to-plan the line is inert.
#
# Step 6, signed approvals (sections 1 and 11):
#   1. approver lines (key=HEX group=GROUP [name=NAME], the key pinned by
#      value) read the same by both parsers and the Warden, each malformed
#      form refused (a short, upper-case or non-point key, a key given as a
#      file, no group, a key twice, seventeen lines); the checker lists the
#      keys and each rule's approvers= group for the audit.
#  11. varek_keygen makes two approvers' keys, one per group, and signs and
#      verifies (another key or kind refused). A standing grant (--grants)
#      signed by an approver of its rule's group allows from the start,
#      within its count, recorded with its signer; the start is refused for
#      a grant unsigned, signed by the other group's or an unpinned key,
#      changed after signing, naming a run, expired, or under a rule with no
#      approvers=, and for a --grants directory it cannot read. varek plan
#      approve signs a plan: --require-approved-plan runs it (run_start's
#      plan_approved_by) and refuses one unapproved, changed or signed by an
#      unpinned key; without the flag a failing approval is a note. At the
#      socket, an approval signed by the other group's key, or over other
#      text, is refused; varek approve --sign-key is recorded with signed_by.
#      The audit passes each run and refuses each forgery: a signature
#      altered or dropped, a signer swapped for an unpinned key or named of
#      another group, a plan approval's signature, key or name changed.
#
# Step 7, the user's request and notify= (sections 1 and 12):
#   1. notify= takes http:// only to a literal loopback address (127.0.0.0/8
#      or [::1], a port 1 to 65535), read the same by both parsers; another
#      host, a name such as localhost, user information, a bad address or
#      port is refused.
#  12. With a stand-in webhook on 127.0.0.1: a proposal of a notify= rule is
#      posted once, its body the grant's exact text (one line of text and
#      the varek object), and nothing of the call or the user's request; the
#      notify record (sent, status, attempts, host, the URL's SHA-256) and no
#      URL in the stream; an answer of 500, then 200: sent in 2 attempts,
#      the held call approved after; always 500: failed in 2 attempts, the
#      run unaffected; a webhook that never answers: abandoned at the run's
#      end, warden-notify gone; https:// verified against a test CA
#      (SSL_CERT_FILE), and refused without it; a URL with user
#      information refused at start. --intent: the request in run_start
#      (its text, or a file beside the stream when over 4 KiB, root's,
#      0600), `varek pending` showing it to who may answer (not to another
#      user), and --intent refusing a link, a directory and a file over
#      1 MiB. The audit passes each run and refuses each forgery: a notify
#      record dropped, repeated, of another host or URL, sent with a 500; the
#      request's text or its side file changed, or the request copied into
#      another record.
#
# Step 8, the exports (section 13): each stream above audited, exported as
#      OCSF and --verify'd, every event valid, each v1.42 record an event of
#      its own; the exports built on OCSF take each event.
#
# Step 9, the rest of the plan's list (section 14, as root):
#  14. Order: within a process a call after the held one waits behind it;
#      across processes two held calls are answered in the other order, each
#      going on when its own is approved. max_pending refuses one more
#      proposal at once (step_up_why max_pending). A signal that does not
#      kill leaves a held call waiting (Linux 5.19 or later; before, the hold
#      ends abandoned, as the Warden's note says). The caller killed, and
#      the Warden stopped (SIGTERM), during a hold: abandoned, then run_end;
#      the Warden killed (SIGKILL): the held read is not allowed, and the
#      stream, with no run_end, passes only with --allow-incomplete. 70
#      held reads each approved, more than the 64 grants a run holds at once:
#      a grant used up leaves them (the audit summing a grant whose text is
#      approved again within a second; a grant record repeated refused). The
#      audit refuses a grant without its approver, an ALLOW under a grant
#      without its certificate, a grant used after its time, and a grant
#      widened to carry a call outside its step_up rule (from 1.53, refused
#      as wider than its proposal, v1.53 D4; with its proposal widened too,
#      by the call's certificate).
#  15. AARM's conformance tests for R1 to R6 (aarm.dev/conformance), in
#      mode=hold, each check named by its requirement: one run with the
#      five decisions but MODIFY (an allow, a deny, a step_up held and
#      approved, a deferral resolved by its marker, a read no rule names
#      deferred and escalated), signed and with the user's request; its
#      receipts, the identity across the hold and the deferral, the request
#      shown to the approver, tampering found (in place: the chain; the chain
#      made again: the signatures); STEP_UP and DEFER timing out refused; the
#      Warden killed while a call is held, the call failing.
#
# Usage: sudo ./test_v1420.sh   (from varek/v1_4, after `make warden warden-notify tools/vdp_check tools/vdp_cert_check tools/varek_keygen`;
#        sections 1 to 4 need no root, and run without it)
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

# accepted NAME POLICY: both parsers read it
accepted() {
    printf "$2" > "$T/a.txt"
    if "$VDP" "$T/a.txt" lint > "$T/a.out" 2>&1 && "$CERT" "$T/a.txt" digest > /dev/null 2>&1; then pass "$1"
    else flunk "$1"; sed 's/^/        /' "$T/a.out"; fi
}
# refused NAME POLICY [WHY]: both parsers refuse it (the procedure saying WHY)
refused() {
    printf "$2" > "$T/r.txt"
    local o; o="$("$VDP" "$T/r.txt" lint 2>&1)"
    if ! "$VDP" "$T/r.txt" lint > /dev/null 2>&1 && ! "$CERT" "$T/r.txt" digest > /dev/null 2>&1 &&
       { [ -z "${3:-}" ] || grep -q -- "$3" <<<"$o"; }; then pass "refused: $1"
    else flunk "refused: $1"; echo "        $o"; fi
}

echo "== 1. the grammar =="
accepted "a step_up rule of each kind (a request over a step_up host not dead: a grant may open it)" 'require warden 1.42\nproxy inspect\nstep_up path /srv/data/\nstep_up host api.example.com:443\nstep_up exec /usr/bin/curl\nstep_up request POST https://api.example.com/pay\nstep_up mcp https://m.example.com/mcp tools/call refund\nallow host m.example.com:443\n'
accepted "every option, in any order" 'require warden 1.42\nstep_up path /srv/data/ approvers=varek-approvers mode=hold timeout=120 scope=run notify=https://hooks.example.test/x\nstep_up path /srv/b/ readonly scope=thread mode=grant timeout=3600 approvers=_ops$\n'
accepted "max_held and max_pending" 'require warden 1.42\nmax_held 4\nmax_pending 1024\nallow path /tmp/\n'
refused "step_up before 1.42"              'require warden 1.35\nstep_up path /srv/\n'                 "needs \`require warden 1.42\`"
refused "max_held before 1.42"             'require warden 1.35\nmax_held 4\n'                         "needs \`require warden 1.42\`"
refused "max_held 0"                       'require warden 1.42\nmax_held 0\n'
refused "max_pending 1025"                 'require warden 1.42\nmax_pending 1025\n'
refused "max_held twice"                   'require warden 1.42\nmax_held 2\nmax_held 2\n'             "given twice"
refused "mode=x"                           'require warden 1.42\nstep_up path /s/ mode=x\n'           "mode= is grant or hold"
refused "timeout=0"                        'require warden 1.42\nstep_up path /s/ timeout=0\n'
refused "timeout=3601"                     'require warden 1.42\nstep_up path /s/ timeout=3601\n'
refused "timeout=01"                       'require warden 1.42\nstep_up path /s/ timeout=01\n'
refused "approvers=Ops"                    'require warden 1.42\nstep_up path /s/ approvers=Ops\n'
refused "scope=all"                        'require warden 1.42\nstep_up path /s/ scope=all\n'
refused "notify=http://"                   'require warden 1.42\nstep_up path /s/ notify=http://h.example/x\n'
# v1.42 step 7: http:// to a literal loopback address only
accepted "notify=http:// to a loopback address (127.0.0.0/8, [::1], a port)" 'require warden 1.42\nstep_up path /s/ notify=http://127.0.0.1:8080/hook?a=b\nstep_up path /t/ notify=http://[::1]/x\nstep_up path /u/ notify=http://127.9.8.7\n'
for b in "http://localhost/x" "http://128.0.0.1/x" "http://127.0.0.256/" "http://127.0.0/x" "http://127.0.0.1.5/" \
         "http://127.0.0.1:0/" "http://127.0.0.1:65536/" "http://127.0.0.1@h.example/" "http://[::2]/" "http://0127.0.0.1/"; do
    refused "notify=$b" "require warden 1.42\nstep_up path /s/ notify=$b\n"
done
refused "an option twice"                  'require warden 1.42\nstep_up path /s/ mode=hold mode=grant\n' "given twice"
refused "an option before a flag clause"   'require warden 1.42\nstep_up path /s/ mode=hold readonly\n'
refused "a step_up option on an allow rule" 'require warden 1.42\nallow path /s/ mode=hold\n'
refused "credential= on a step_up rule"    'require warden 1.42\nproxy inspect\ncredential k from file:/k\nstep_up request POST https://a.example.com/x credential=k header=Authorization\nallow host a.example.com:443\n'
refused "a wildcard budget on a step_up rule" 'require warden 1.42\nstep_up host *.example.com names=4\n'
# v1.42 step 5: defer rules and the `on unknown` line
accepted "a defer rule of each kind, and every option" 'require warden 1.42\nproxy inspect\ndefer path /srv/prod/ until=/etc/varek/ok\ndefer host api.example.com:443 until=/etc/varek/net escalate scope=thread timeout=60 approvers=ops\ndefer exec /usr/bin/deploy until=/etc/varek/dep\ndefer request POST https://api.example.com/pay until=/etc/varek/pay\n'
accepted "on unknown deny" 'require warden 1.42\non unknown deny\nallow path /tmp/\n'
accepted "on unknown defer escalate, with its options" 'require warden 1.42\non unknown defer escalate timeout=30 scope=thread approvers=ops\nallow path /tmp/\n'
refused "defer before 1.42"                 'require warden 1.35\ndefer path /s/ until=/m\n'            "needs \`require warden 1.42\`"
refused "a defer rule without until="       'require warden 1.42\ndefer path /s/ escalate\n'            "needs until=FILE"
refused "until= a relative path"            'require warden 1.42\ndefer path /s/ until=m\n'             "until= is an absolute path"
refused "until= with a .. part"             'require warden 1.42\ndefer path /s/ until=/a/../m\n'       "until= is an absolute path"
refused "until= ending in /"                'require warden 1.42\ndefer path /s/ until=/a/\n'           "until= is an absolute path"
refused "a step_up option on a defer rule"  'require warden 1.42\ndefer path /s/ until=/m mode=hold\n'  "are a step_up rule's"
refused "a defer option on a step_up rule"  'require warden 1.42\nstep_up path /s/ until=/m\n'         "are a defer rule's"
refused "escalate twice"                    'require warden 1.42\ndefer path /s/ until=/m escalate escalate\n' "given twice"
refused "on unknown defer without escalate" 'require warden 1.42\non unknown defer timeout=30\n'         "needs escalate"
refused "on unknown allow"                  'require warden 1.42\non unknown allow\n'
refused "on unknown twice"                  'require warden 1.42\non unknown deny\non unknown deny\n'  "given twice"
refused "on unknown before 1.42"            'require warden 1.35\non unknown deny\n'                     "needs \`require warden 1.42\`"
refused "until= on the on unknown line"     'require warden 1.42\non unknown defer escalate until=/m\n'
# v1.42 step 5b: the on outside_plan line (escalate refused: a plan extension resolves it)
accepted "on outside_plan deny" 'require warden 1.42\non outside_plan deny\nallow path /tmp/\n'
accepted "on outside_plan defer, with its options" 'require warden 1.42\non outside_plan defer timeout=30 scope=thread approvers=ops\nallow path /tmp/\n'
refused "escalate on the on outside_plan line"   'require warden 1.42\non outside_plan defer escalate\n'   "resolved by a plan extension"
refused "escalate=1 on the on outside_plan line" 'require warden 1.42\non outside_plan defer escalate=1\n'
refused "until= on the on outside_plan line"     'require warden 1.42\non outside_plan defer until=/m\n'
refused "on outside_plan allow"                  'require warden 1.42\non outside_plan allow\n'
refused "on outside_plan twice"                  'require warden 1.42\non outside_plan deny\non outside_plan defer\n'  "given twice"
refused "on outside_plan before 1.42"            'require warden 1.35\non outside_plan deny\n'
# v1.42 step 6: approver lines, each key pinned by value (as varek_keygen writes KEY.pub)
KA="04$(printf 'a1%.0s' $(seq 1 96))"; KB="04$(printf 'b2%.0s' $(seq 1 96))"
accepted "approver lines: key= and group=, name= optional, in any order" "require warden 1.42\napprover key=$KA group=ops name=alice.1\napprover group=sec key=$KB\nstep_up path /s/ approvers=ops\n"
refused "approver before 1.42"              "require warden 1.35\napprover key=$KA group=ops\n"             "needs \`require warden 1.42\`"
refused "an approver key too short"         "require warden 1.42\napprover key=04a1 group=ops\n"            "194 lowercase"
refused "an approver key in upper case"     "require warden 1.42\napprover key=$(tr a-f A-F <<<"$KA") group=ops\n" "194 lowercase"
refused "an approver key not a point (03...)" "require warden 1.42\napprover key=03${KA#04} group=ops\n"     "194 lowercase"
refused "an approver key given as a file"   "require warden 1.42\napprover /etc/varek/ops.pub group=ops\n"
refused "an approver without group="        "require warden 1.42\napprover key=$KA\n"                       "need: approver key=HEX group=GROUP"
refused "an approver group=Ops"             "require warden 1.42\napprover key=$KA group=Ops\n"             "group= is a Unix group name"
refused "an approver name with a space"     "require warden 1.42\napprover key=$KA group=ops name=a/b\n"    "name= is 1 to 32"
refused "key= twice on one line"            "require warden 1.42\napprover key=$KA key=$KB group=ops\n"     "each once"
refused "the same approver key twice"       "require warden 1.42\napprover key=$KA group=ops\napprover key=$KA group=sec\n" "the same approver key given twice"
MANY="require warden 1.42\n"; for i in $(seq 10 26); do MANY="${MANY}approver key=04$(printf "$i%.0s" $(seq 1 96)) group=ops\n"; done
refused "seventeen approver lines"          "$MANY"                                                          "more than 16 approver lines"
printf "require warden 1.42\napprover key=$KA group=ops name=alice\napprover key=$KB group=sec\nallow path /tmp/\nstep_up path /srv/data/ approvers=ops\n" > "$T/w6.txt"
o="$("$WARDEN" "$T/w6.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && ! grep -q "approver lines differently" <<<"$o" \
  && pass "the Warden loads approver lines, its two parsers agreeing on each key, group and name" || flunk "the Warden on approver lines: $o"
o="$("$CERT" "$T/w6.txt" approvers)"
[ "$o" = "$(printf 'approver %s ops alice 2\napprover %s sec - 3\nrule 5 ops' "$KA" "$KB")" ] \
  && pass "the checker lists them for the audit (approvers): the keys, and each rule's approvers= group" || flunk "checker approvers: $o"
printf 'require warden 1.42\nallow path /tmp/\nstep_up path /srv/data/ mode=hold timeout=60 approvers=ops notify=https://h.example/x\nstep_up path /srv/data/x\n' > "$T/w.txt"
o="$("$WARDEN" "$T/w.txt" --check-startup 2>&1)"
grep -q "read this rule differently" <<<"$o" && flunk "the Warden's two parsers disagree on a step_up rule: $o" \
  || pass "the Warden loads a step_up policy, its two parsers agreeing on every option"
"$VDP" "$T/w.txt" lint 2>&1 | grep -q ":4: step_up path .* can never fire" \
  && pass "lint names a step_up rule that can never fire" || flunk "lint on a dead step_up rule: $("$VDP" "$T/w.txt" lint 2>&1)"

echo "== 2. the decision =="
cat > "$T/p.txt" <<'EOF'
require warden 1.42
allow path /tmp/
deny path /srv/data/secret
step_up path /srv/data/ approvers=ops
step_up host api.payments.example:443
allow path /srv/
step_up path /mix/ readonly
allow path /mix/
deny path /mixd/ readonly
step_up path /mixd/
EOF
"$VDP" "$T/p.txt" lint > /dev/null 2>&1 && pass "the policy loads" || flunk "the policy: $("$VDP" "$T/p.txt" lint 2>&1)"
q() { printf '%s %s %s\n' "$1" "$2" "$(hx "$3")" | "$VDP" "$T/p.txt" batch "${@:4}"; }
o="$(q path 0 /srv/data/r.csv)"
grep -q '"verdict":"UNSATISFIED","rule":2,"line":4.*"verb":"step_up"' <<<"$o" && pass "a step_up rule alone refuses: UNSATISFIED, line 4, step_up" || flunk "step_up alone: $o"
o="$(q host - api.payments.example:443)"
grep -q '"verdict":"UNSATISFIED".*"verb":"step_up"' <<<"$o" && pass "... a host too" || flunk "step_up host: $o"
o="$(q path - /srv/data/r.csv)"
grep -q '"verdict":"UNSATISFIED".*"verb":"step_up"' <<<"$o" && pass "... and with symbolic flags, when it decides every flags value" || flunk "symbolic step_up: $o"
o="$(q path - /mix/a)"
grep -q '"verdict":"UNKNOWN".*symbolic_flags_mixed' <<<"$o" && pass "symbolic flags, step_up for reads and allow for writes: UNKNOWN" || flunk "step_up/allow mix: $o"
o="$(q path - /mixd/a)"
grep -q '"verdict":"UNKNOWN".*symbolic_flags_mixed' <<<"$o" && pass "symbolic flags, deny for reads and step_up for writes: UNKNOWN (an outcome of its own)" || flunk "deny/step_up mix: $o"
o="$(q path 0 /srv/data/secret)"
grep -q '"verdict":"UNSATISFIED","rule":1,"line":3.*"verb":"deny"' <<<"$o" && pass "a deny rule before it still decides" || flunk "deny first: $o"

echo "== 3. grants =="
# good NAME GRANT: both parsers read it; bad NAME GRANT [WHY]: both refuse it
good() {
    printf "$2" > "$T/g.txt"
    if "$VDP" "$T/p.txt" grant "$T/g.txt" > "$T/g.out" 2>&1 && "$CERT" "$T/p.txt" grant "$T/g.txt" > /dev/null 2>&1; then pass "grant: $1"
    else flunk "grant: $1"; sed 's/^/        /' "$T/g.out"; "$CERT" "$T/p.txt" grant "$T/g.txt"; fi
}
bad() {
    printf "$2" > "$T/b.txt"
    local o; o="$("$VDP" "$T/p.txt" grant "$T/b.txt" 2>&1)"
    if ! "$VDP" "$T/p.txt" grant "$T/b.txt" > /dev/null 2>&1 && ! "$CERT" "$T/p.txt" grant "$T/b.txt" > /dev/null 2>&1 &&
       { [ -z "${3:-}" ] || grep -q -- "$3" <<<"$o"; }; then pass "grant refused: $1"
    else flunk "grant refused: $1"; echo "        $o"; fi
}
good "the narrowest: one file, read, once" 'grant\nstep_up line 4\nallow path /srv/data/r.csv readonly\ncount 1\nuntil 2026-11-25T17:00:00Z\n'
o="$(cat "$T/g.out")"
grep -q '"step_up_line":4,"rules":1,"count":1,"until":1795626000' <<<"$o" && pass "... its step_up line, rule, count and time (UTC) as read" || flunk "the grant as read: $o"
good "scope, comments and blank lines" '# proposed by the Warden\ngrant\n\nstep_up line 4\nallow path /srv/data/a/   # a directory\nallow path /srv/data/b.csv\nfor user=alice@example.test subagent=billing run=r-17\nuntil 2026-12-31T23:59:59Z\n'
good "eight rules" "grant\nstep_up line 4\n$(for i in 1 2 3 4 5 6 7 8; do printf 'allow path /srv/data/%s\\n' $i; done)count 2\n"
good "a host" 'grant\nstep_up line 5\nallow host api.payments.example:443\ncount 3\n'
bad "no grant line"                 'step_up line 4\nallow path /srv/data/x\ncount 1\n'                  "starts with the line"
bad "grant twice"                   'grant\ngrant\nstep_up line 4\nallow path /srv/data/x\ncount 1\n'
bad "no step_up line"               'grant\nallow path /srv/data/x\ncount 1\n'                        "no \`step_up line N\`"
bad "a line that is not step_up"    'grant\nstep_up line 2\nallow path /tmp/x\ncount 1\n'             "is not a step_up rule"
bad "step_up line twice"            'grant\nstep_up line 4\nstep_up line 4\nallow path /srv/data/x\ncount 1\n'
bad "no rule"                       'grant\nstep_up line 4\ncount 1\n'                                "no allow rule"
bad "nine rules"                    "grant\nstep_up line 4\n$(for i in 1 2 3 4 5 6 7 8 9; do printf 'allow path /srv/data/%s\\n' $i; done)count 2\n" "more than 8"
bad "neither count nor until"       'grant\nstep_up line 4\nallow path /srv/data/x\n'                 "a grant is limited"
bad "another kind"                  'grant\nstep_up line 4\nallow host api.payments.example:443\ncount 1\n' "a grant's rules are of its kind"
bad "a deny rule"                   'grant\nstep_up line 4\ndeny path /srv/data/x\ncount 1\n'
bad "a step_up rule"                'grant\nstep_up line 4\nstep_up path /srv/data/x\ncount 1\n'
bad "for= on a rule"                'grant\nstep_up line 4\nallow path /srv/data/x for=bot\ncount 1\n'
bad "a wildcard host"               'grant\nstep_up line 5\nallow host *.payments.example acknowledge=dns-channel\ncount 1\n' "no wildcard"
bad "a sub-agent launch"            'grant\nstep_up line 4\nallow exec /usr/bin/x subagent=a\ncount 1\n'
bad "count 0"                       'grant\nstep_up line 4\nallow path /srv/data/x\ncount 0\n'
bad "count twice"                   'grant\nstep_up line 4\nallow path /srv/data/x\ncount 1\ncount 1\n'
bad "until Feb 30"                  'grant\nstep_up line 4\nallow path /srv/data/x\nuntil 2026-02-30T00:00:00Z\n'
bad "until not UTC"                 'grant\nstep_up line 4\nallow path /srv/data/x\nuntil 2026-11-25T17:00:00+01:00\n'
bad "for with an unknown scope"     'grant\nstep_up line 4\nallow path /srv/data/x\nfor team=a\ncount 1\n'
bad "for twice"                     'grant\nstep_up line 4\nallow path /srv/data/x\nfor user=a\nfor user=b\ncount 1\n'
bad "an unknown line"               'grant\nstep_up line 4\nallow path /srv/data/x\nreviewer alice\ncount 1\n' "unknown line"
bad "a rule the parser refuses, by the grant's own line" 'grant\nstep_up line 4\n\nallow path /srv/data/x +bogus\ncount 1\n' "grant:4:"

echo "== 4. within grants, and the two-part certificate =="
printf 'grant\nstep_up line 4\nallow path /srv/data/r.csv readonly\ncount 1\n' > "$T/g0.txt"
printf 'grant\nstep_up line 4\nallow path /srv/\ncount 5\n' > "$T/g1.txt"        # wider than its envelope
printf 'grant\nstep_up line 5\nallow host api.payments.example:443\ncount 1\n' > "$T/g2.txt"
gq() { printf '%s %s %s\n' "$1" "$2" "$(hx "$3")" | "$VDP" "$T/p.txt" batch "$T/g0.txt" "$T/g1.txt" "$T/g2.txt"; }
o="$(gq path 0 /srv/data/r.csv)"
grep -q '"verdict":"SATISFIED","rule":2,"line":4.*"verb":"step_up".*"grant":0,"grant_rule":0,"grant_line":3' <<<"$o" \
  && pass "a read of the granted file: SATISFIED under grant 0 (its line 3), the step_up rule line 4" || flunk "granted read: $o"
o="$(gq path 2 /srv/data/r.csv)"
grep -q '"verdict":"SATISFIED".*"grant":1' <<<"$o" && pass "a write of it: not grant 0's (read only), grant 1's" || flunk "granted write: $o"
o="$(printf 'path 2 %s\n' "$(hx /srv/data/r.csv)" | "$VDP" "$T/p.txt" batch "$T/g0.txt")"
grep -q '"verdict":"UNSATISFIED".*"verb":"step_up"' <<<"$o" && ! grep -q '"grant"' <<<"$o" && pass "... refused with grant 0 alone" || flunk "write, grant 0 alone: $o"
o="$(gq path 0 /srv/data/secret)"
grep -q '"verdict":"UNSATISFIED","rule":1,"line":3.*"verb":"deny"' <<<"$o" && ! grep -q '"grant"' <<<"$o" \
  && pass "a grant wider than its envelope reaches nothing the policy denies first" || flunk "wide grant, deny first: $o"
o="$(gq path 0 /srv/other)"
grep -q '"verdict":"SATISFIED","rule":4,"line":6.*"verb":"allow"' <<<"$o" && ! grep -q '"grant"' <<<"$o" \
  && pass "... nor what the policy allows (decided by the policy alone, no grant named)" || flunk "wide grant, allow: $o"
o="$(gq host - api.payments.example:443)"
grep -q '"verdict":"SATISFIED","rule":3,"line":5.*"grant":2' <<<"$o" && pass "a host under its own step_up rule's grant" || flunk "host grant: $o"
o="$(printf 'host - %s\n' "$(hx api.payments.example:443)" | "$VDP" "$T/p.txt" batch "$T/g0.txt" "$T/g1.txt")"
grep -q '"verdict":"UNSATISFIED"' <<<"$o" && pass "... and no path rule's grant allows it" || flunk "host under path grants: $o"
o="$(gq path - /srv/data/r.csv)"
grep -q '"verdict":"SATISFIED".*"grant":1' <<<"$o" && pass "symbolic flags: the grant that covers every flags value (1, not the read-only 0)" || flunk "symbolic grant: $o"

R="$(hx /srv/data/r.csv)"; H="$(hx api.payments.example:443)"
chk() { printf '%s\n' "$2" | "$CERT" "$T/p.txt" batch "$T/g0.txt" "$T/g1.txt" "$T/g2.txt"; }
ok()  { o="$(chk "$1" "$2")"; grep -q '"check":"ok"' <<<"$o" && pass "checker accepts: $1" || flunk "checker accepts: $1: $o"; }
rej() { o="$(chk "$1" "$2")"; grep -q '"check":"reject"' <<<"$o" && pass "checker refuses: $1 ($(sed 's/.*"why":"\(.*\)"}/\1/' <<<"$o"))" || flunk "checker refuses: $1: $o"; }
ok  "the granted read"                         "path 0 $R 2 - grant=0:0:-"
ok  "the granted host"                         "host 0 $H 3 - grant=2:0:-"
ok  "symbolic flags under the grant that covers them" "path - $R 2 - grant=1:0:-"
rej "the step_up half alone, as an allow"      "path 0 $R 2 -"
rej "a write under the read-only grant"        "path 2 $R 2 - grant=0:0:-"
rej "another file under grant 0"               "path 0 $(hx /srv/data/other) 2 - grant=0:0:-"
rej "the wrong step_up rule for the grant"     "path 0 $R 3 - grant=0:0:-"
rej "a host under a path rule's grant"         "host 0 $H 3 - grant=0:0:-"
rej "a call a deny rule decides first"         "path 0 $(hx /srv/data/secret) 2 - grant=1:0:-"
rej "a call an allow rule decides"             "path 0 $(hx /srv/other) 4 - grant=1:0:-"
# v1.42 step 9: batch @LIST, the grant files named in a file (a long run's, more than a command line holds)
for i in $(seq 0 69); do printf 'grant\nstep_up line 4\nallow path /srv/data/r.csv readonly\ncount %s\n' $((i + 1)) > "$T/gl$i.txt"; echo "$T/gl$i.txt"; done > "$T/glist"
o="$(printf 'path 0 %s 2 - grant=69:0:-\npath 0 %s 2 - grant=70:0:-\n' "$R" "$R" | "$CERT" "$T/p.txt" batch "@$T/glist")"
[ "$(sed -n 1p <<<"$o" | grep -c '"check":"ok"')" = 1 ] && sed -n 2p <<<"$o" | grep -q '"why":"bad grant"' \
  && pass "the checker's batch @LIST: 70 grant files named in a file, the 70th's certificate accepted, a 71st refused" || flunk "batch @LIST: $o"
rej "a grant rule that does not exist"         "path 0 $R 2 - grant=0:1:-"
rej "symbolic flags the read-only grant does not cover" "path - $R 2 - grant=0:0:-"
o="$(chk x "path 0 $R 2 - grant=7:0:-")"
grep -q '"check":"error"' <<<"$o" && pass "checker: a grant not given is an error" || flunk "unknown grant: $o"

# v1.42 step 5: a defer rule (its marker), a grant under one with escalate, and under the `on unknown` line
printf 'require warden 1.42\nallow path /tmp/\ndefer path /srv/prod/ until=/etc/varek/ok\ndefer path /srv/esc/ until=/etc/varek/ok escalate\non unknown defer escalate\n' > "$T/p5.txt"
printf 'grant\nstep_up line 4\nallow path exact /srv/esc/a readonly\ncount 1\n' > "$T/g5a.txt"
printf 'grant\nstep_up line 5\nallow path exact /opt/x readonly\ncount 1\n' > "$T/g5b.txt"
printf 'grant\nstep_up line 3\nallow path exact /srv/prod/a readonly\ncount 1\n' > "$T/g5c.txt"
o="$("$VDP" "$T/p5.txt" grant "$T/g5a.txt")"; grep -q '"ok":true,"step_up_line":4' <<<"$o" && pass "grant: under a defer rule with escalate" || flunk "grant under defer: $o"
o="$("$VDP" "$T/p5.txt" grant "$T/g5b.txt")"; grep -q '"ok":true,"step_up_line":5' <<<"$o" && pass "grant: under the on unknown line" || flunk "grant under on unknown: $o"
o="$("$VDP" "$T/p5.txt" grant "$T/g5c.txt" 2>&1)"; c="$("$CERT" "$T/p5.txt" batch "$T/g5c.txt" < /dev/null 2>&1)"
grep -q "is not a step_up rule" <<<"$o" && grep -q -i "no step_up" <<<"$c" && pass "grant refused: under a defer rule without escalate (both parsers)" || flunk "grant under plain defer: $o / $c"
dq() { printf '%s %s %s\n' "$1" "$2" "$(hx "$3")" | "$VDP" "$T/p5.txt" batch "$T/g5a.txt" "$T/g5b.txt"; }
o="$(dq path 0 /srv/prod/a)"
grep -q '"verdict":"UNSATISFIED","rule":1,"line":3.*"verb":"defer"' <<<"$o" && ! grep -q '"grant"' <<<"$o" && pass "a defer rule's call alone: UNSATISFIED, the defer rule deciding (the Warden checks its marker)" || flunk "defer decision: $o"
o="$(dq path 0 /srv/esc/a)"
grep -q '"verdict":"SATISFIED","rule":2,"line":4.*"verb":"defer".*"grant":0' <<<"$o" && pass "a call under a defer rule with escalate, within its grant" || flunk "defer grant: $o"
o="$(dq path 0 /opt/x)"
grep -q '"verdict":"SATISFIED","rule":-1,.*"why":"no_rule".*"grant":1' <<<"$o" && pass "a call no rule holds, within a grant under the on unknown line" || flunk "unknown grant: $o"
o="$(dq path - /opt/x)"
grep -q '"verdict":"UNKNOWN"' <<<"$o" && ! grep -q '"grant"' <<<"$o" && pass "... but not with symbolic flags (a grant under on unknown is for a ground call)" || flunk "unknown grant, symbolic: $o"
o="$(dq path 0 /tmp/x)"
grep -q '"verdict":"SATISFIED","rule":0' <<<"$o" && ! grep -q '"grant"' <<<"$o" && pass "... nor a call a rule decides" || flunk "unknown grant, ruled call: $o"
P5="$(hx /srv/prod/a)"; E5="$(hx /srv/esc/a)"; X5="$(hx /opt/x)"
chk5() { printf '%s\n' "$2" | "$CERT" "$T/p5.txt" batch "$T/g5a.txt" "$T/g5b.txt"; }
ok5()  { o="$(chk5 "$1" "$2")"; grep -q '"check":"ok"' <<<"$o" && pass "checker accepts: $1" || flunk "checker accepts: $1: $o"; }
rej5() { o="$(chk5 "$1" "$2")"; grep -q '"check":"reject"' <<<"$o" && pass "checker refuses: $1 ($(sed 's/.*"why":"\(.*\)"}/\1/' <<<"$o"))" || flunk "checker refuses: $1: $o"; }
ok5  "a defer rule's certificate (its marker passed)"      "path 0 $P5 1 - defer"
ok5  "a grant under a defer rule with escalate"            "path 0 $E5 2 - grant=0:0:-"
ok5  "a grant under the on unknown line"                   "path 0 $X5 -1 - grant=1:0:-"
rej5 "an allow rule's certificate as a defer rule's"       "path 0 $(hx /tmp/a) 0 - defer"
rej5 "a defer rule's certificate as an allow"              "path 0 $P5 1 -"
rej5 "another file under the defer rule"                   "path 0 $(hx /srv/other) 1 - defer"
rej5 "a grant under on unknown for a call a rule holds"    "path 0 $(hx /tmp/x) -1 - grant=1:0:-"
rej5 "a grant under on unknown naming a rule"              "path 0 $X5 0 - grant=1:0:-"
rej5 "symbolic flags under the on unknown line"            "path - $X5 -1 - grant=1:0:-"

echo "== 5. step 2: runtime grants, mode=grant (as root) =="
if [ "$(id -u)" != 0 ] || ! command -v setpriv > /dev/null; then
    echo "  SKIP   section 5 needs root and setpriv"
else
W="$T/w"; mkdir -p "$W/bin" "$W/data"; chmod 755 "$T" "$W" "$W/bin" "$W/data"
echo "a,b" > "$W/data/r.csv"; chmod 644 "$W/data/r.csv"
cat > "$W/bin/agent.sh" <<'AG'
# read the file every quarter second, N times; say what each try got
for i in $(seq 1 "$2"); do
  if read -r l < "$1"; then echo "$i ok"; else echo "$i no"; fi
  sleep 0.25
done
AG
cat > "$W/bin/apv.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
out = b""
try:      # a peer who may approve nothing is answered at once and the connection closed: its answer waits to be read
    s.sendall(sys.argv[2].encode()); s.shutdown(socket.SHUT_WR)
except ConnectionError: pass
try:
    while True:
        b = s.recv(65536)
        if not b: break
        out += b
except ConnectionError: pass
sys.stdout.write(out.decode())
PY
chmod 755 "$W/bin/agent.sh" "$W/bin/apv.py"
BASE="require warden 1.42\nallow path /usr/ readonly\nallow path /lib readonly\nallow path /lib64 readonly\nallow path /etc/ readonly\nallow path $W/bin/ readonly\nallow exec /usr/bin/sleep\nallow exec /usr/bin/seq\n"
# apv UID GID REQUEST: a request on the approvers' socket, as that user
apv() { setpriv --reuid="$1" --regid="$2" --clear-groups python3 -I "$W/bin/apv.py" "$SOCK" "$(printf '%b' "$3")"; }
# wait_prop [OLD]: the next open proposal's id other than OLD (as AU:AG, an approver), within 10 s
AU=0; AG=0
wait_prop() {
    local k
    for k in $(seq 1 40); do
        local id; id="$(apv "$AU" "$AG" pending | python3 -c 'import json,sys; ids=[json.loads(l).get("id") for l in sys.stdin if l.startswith("{")]; print(next((i for i in ids if i), ""))' 2>/dev/null)"
        [ -n "$id" ] && [ "$id" != "${1:-}" ] && { echo "$id"; return 0; }
        sleep 0.25
    done
    return 1
}
start() {   # start POLICY OUT N: the Warden on the agent, in the background; SOCK and RUN
    "$WARDEN" "$1" -- /bin/bash "$W/bin/agent.sh" "$W/data/r.csv" "$3" > "$2.out" 2> "$2.log" &
    WPID=$!
    SOCK=""; local k
    for k in $(seq 1 40); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$2.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && break
        sleep 0.25
    done
    RUN="$(basename "$SOCK" .sock)"
}
recs() { python3 -c "import json,sys; rs=[json.loads(l) for l in open(sys.argv[1]) if l.startswith('{')]; sys.exit(0 if $2 else 1)" "$1"; }

printf "${BASE}step_up path $W/data/ timeout=30\nstep_up host api.example.test:443\n" > "$W/p1.txt"     # step_up on line 9, the host one 10
start "$W/p1.txt" "$W/r1" 80
[ -n "$SOCK" ] && pass "the run opens its approvers' socket ($SOCK)" || flunk "no approvers' socket: $(tail -3 "$W/r1.log")"
ID1="$(wait_prop)"
[ -n "$ID1" ] && pass "a read the step_up rule refuses proposes a grant ($ID1)" || flunk "no proposal"
o="$(apv 0 0 pending)"
grep -q "allow path exact $W/data/r.csv access=ro -O_CREAT -O_TRUNC -O_APPEND" <<<"$o" && grep -q "step_up line 9" <<<"$o" \
  && grep -q "for run=$RUN" <<<"$o" && grep -q 'count 1' <<<"$o" \
  && pass "... the narrowest: the exact file, the call's access, this run, count 1, until the rule's timeout" || flunk "the proposal: $o"
o="$(apv 65534 65534 pending)"
grep -q "not an approver in this run" <<<"$o" && pass "the agent's own user is no approver: pending shows it nothing" || flunk "pending as the agent: $o"
o="$(apv 65534 65534 "approve $ID1")"
grep -q "not an approver in this run" <<<"$o" && pass "... and its approval is refused" || flunk "approve as the agent: $o"
o="$(apv 4242 4242 "approve $ID1")"
grep -q "not an approver in this run" <<<"$o" && pass "another user is refused, where the rule names no approvers= (root alone)" || flunk "approve as uid 4242: $o"
o="$(timeout 3 setpriv --reuid=4242 --regid=4242 --clear-groups python3 -I -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(2); print(s.recv(200).decode().strip())" "$SOCK")"
grep -q "not an approver" <<<"$o" && pass "a user who connects and sends nothing is answered at once (no wait on another user)" || flunk "silent outsider: $o"
U="$(date -u -d '+20 seconds' +%Y-%m-%dT%H:%M:%SZ)"; L="$(date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ)"
o="$(apv 0 0 "approve $ID1\ngrant\nstep_up line 9\nallow path $W/data/\nfor run=$RUN\ncount 5\nuntil $U\n")"
grep -q "count is wider" <<<"$o" && pass "a grant with a wider count is refused" || flunk "wider count: $o"
o="$(apv 0 0 "approve $ID1\ngrant\nstep_up line 9\nallow path $W/data/r.csv\nfor run=$RUN\ncount 1\nuntil $L\n")"
grep -q "time is later" <<<"$o" && pass "... a later time" || flunk "later time: $o"
o="$(apv 0 0 "approve $ID1\ngrant\nstep_up line 9\nallow path $W/data/r.csv\nfor run=0123456789abcdef0123456789abcdef\ncount 1\nuntil $U\n")"
grep -q "not for this run" <<<"$o" && pass "... another run's" || flunk "another run: $o"
o="$(apv 0 0 "approve $ID1\ngrant\nstep_up line 10\nallow host api.example.test:443\nfor run=$RUN\ncount 1\nuntil $U\n")"
grep -q "another step_up rule" <<<"$o" && pass "... one under another step_up rule" || flunk "another rule: $o"
o="$(apv 0 0 "approve $ID1\ngrant\nstep_up line 9\nallow path $W/data/\nfor run=$RUN\ncount 1\nuntil $U\n")"
grep -q "its allow line is not the proposal's" <<<"$o" &&
  pass "... and, from 1.53 (v1.53 D4), one whose count and time are no wider but whose allow line is another (the directory)" ||
  flunk "another allow line: $o"
o="$(apv 0 0 "approve $ID1\ngrant\nstep_up line 9\ndeny path $W/data/r.csv\nfor run=$RUN\ncount 1\n")"
grep -q "refused" <<<"$o" && pass "... a grant the procedure does not read (a deny rule)" || flunk "deny rule in a grant: $o"
o="$(apv 0 0 "approve $ID1\nreason test_v1420")"
GID1="$(sed -n 's/^approved \([0-9a-f]\{64\}\)$/\1/p' <<<"$o")"
[ -n "$GID1" ] && pass "root approves it as proposed: grant $(cut -c1-16 <<<"$GID1")" || flunk "approve: $o"
for k in $(seq 1 40); do grep -q ' ok$' "$W/r1.out" && break; sleep 0.25; done
grep -q ' ok$' "$W/r1.out" && pass "the agent's next read is allowed" || flunk "no read allowed: $(tail -3 "$W/r1.out")"
ID2="$(wait_prop "$ID1")"
[ -n "$ID2" ] && [ "$ID2" != "$ID1" ] && pass "its count used, the read after is refused and proposed again ($ID2)" || flunk "no second proposal"
o="$(apv 0 0 "deny $ID2\nreason no more")"
[ "$o" = "denied" ] && pass "root denies the second" || flunk "deny: $o"
o="$(apv 0 0 "approve $ID2")"
grep -q "no open proposal" <<<"$o" && pass "an answer for a proposal that has ended is refused" || flunk "answer after the end: $o"
wait "$WPID"
[ "$(grep -c ' ok$' "$W/r1.out")" = 1 ] && pass "exactly one read was allowed (count 1)" || flunk "reads allowed: $(grep -c ' ok$' "$W/r1.out")"
check() { if "${@:2}"; then pass "$1"; else flunk "$1"; fi; }
check "the allowed read: cert_grant, both halves checked (check ok)" recs "$W/r1.log" \
  "[r for r in rs if r.get('cert_grant') == '$GID1' and r['decision_final'] == 'ALLOW' and r['check'] == 'ok' and r['cert_grant_rule'] == 0]"
check "the grant record: its text, approver root, the reason" recs "$W/r1.log" \
  "[r for r in rs if r.get('event') == 'grant' and r['id'] == '$GID1' and r['approver_uid'] == 0 and r['reason'] == 'test_v1420' and r['proposal'] == '$ID1']"
check "the endings: approved, denied, and abandoned for what was open at the end" recs "$W/r1.log" \
  "[r['ending'] for r in rs if r.get('event') == 'step_up_end' and r['ending'] != 'abandoned'] == ['approved', 'denied'] and all(r['ending'] in ('approved', 'denied', 'abandoned') for r in rs if r.get('event') == 'step_up_end')"
check "every refusal by the step_up rule names a proposal" recs "$W/r1.log" \
  "all(r.get('step_up') for r in rs if r.get('policy_line') == 9 and r.get('decision_final') == 'DENY')"
o="$(python3 "$HERE/tools/varek_audit.py" --policy "$W/p1.txt" --checker "$CERT" "$W/r1.log" 2>&1)"
grep -q 'varek_audit: PASS' <<<"$o" && pass "the audit passes the run (the grant's certificate re-checked by the checker)" || flunk "audit: $(grep PROBLEM <<<"$o" | head -3)"
qforge() {   # qforge LABEL PYTHON WORDS: the audit fails the forged stream for its reason
    (cd "$HERE/tests" && python3 v1270_forge.py "$W/r1.log" "$W/f.log" "$2") > /dev/null 2>&1
    if python3 "$HERE/tools/varek_audit.py" --policy "$W/p1.txt" --checker "$CERT" "$W/f.log" > "$W/f.out" 2>&1; then
        flunk "forged: $1 (the audit passed it)"
    elif grep -qF -- "$3" "$W/f.out"; then pass "forged: $1"
    else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$W/f.out" | head -2 | tr '\n' ' '))"; fi
}
G="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant'][0]"
qforge "the grant's count edited" "$G['text'] = $G['text'].replace('count 1', 'count 9')" "its id is not the SHA-256 of its text"
qforge "the grant record dropped" "recs.remove($G)" "which no grant record before it holds"
qforge "a proposal's ending dropped" "recs.remove([r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up_end' and r['ending'] == 'denied'][0])" "never ended"
qforge "a proposal's record dropped" "recs.remove([r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up'][0])" "which no step_up record holds"
qforge "the allowed read's object changed" "[r.__setitem__('resolved', '$W/data/other.csv') for r in recs if isinstance(r, dict) and r.get('cert_grant')]" "refused"
# a later refusal of the same read rewritten as an allow under the grant, its certificate copied
FT="A = [r for r in recs if isinstance(r, dict) and r.get('cert_grant')][0]
B = [r for r in recs if isinstance(r, dict) and r.get('step_up') and r.get('seq', 0) > A['seq']][0]
B.pop('step_up')
for k in ('decision_raw', 'decision_final', 'kernel_verdict', 'rule', 'errno', 'cert_rule', 'cert_witness', 'cert_grant', 'cert_grant_rule', 'cert_grant_witness', 'check'):
    B[k] = A[k]"
qforge "the grant used twice" "$FT" "past its count"
qforge "a grant approving no open proposal" "$G['proposal'] = 'ffffffffffffffff'" "which is not an open proposal"

groupadd -f vk1420 2>/dev/null; GG="$(getent group vk1420 | cut -d: -f3)"
AU=4243; AG="$GG"                    # pending, as a member of the rule's approvers
printf "${BASE}step_up path $W/data/ approvers=vk1420 timeout=3\n" > "$W/p2.txt"
start "$W/p2.txt" "$W/r2" 40
ID3="$(wait_prop)"
o="$(apv 4243 4243 "approve $ID3")"
grep -q "not an approver in this run" <<<"$o" && pass "approvers=vk1420: a user outside the group may not approve" || flunk "outside the group: $o"
o="$(apv 0 0 "approve $ID3")"
grep -q "not an approver in this run" <<<"$o" && pass "... nor root alone, outside it" || flunk "root outside the group: $o"
o="$(apv 4243 "$GG" "approve $ID3")"
grep -q '^approved ' <<<"$o" && pass "... a user whose group it is may" || flunk "in the group: $o"
ID4="$(wait_prop "$ID3")"
sleep 4
o="$(apv 4243 "$GG" "approve $ID4")"
grep -q "no open proposal\|has ended" <<<"$o" && pass "a proposal not answered within the rule's timeout ends; an answer after is refused" || flunk "after the timeout: $o"
wait "$WPID"
check "... recorded as timeout" recs "$W/r2.log" "[r for r in rs if r.get('event') == 'step_up_end' and r['id'] == '$ID4' and r['ending'] == 'timeout']"
o="$(python3 "$HERE/tools/varek_audit.py" --policy "$W/p2.txt" --checker "$CERT" "$W/r2.log" 2>&1)"
grep -q 'varek_audit: PASS' <<<"$o" && pass "the audit passes the second run" || flunk "audit 2: $(grep PROBLEM <<<"$o" | head -3)"

echo "== 6. step 3: mode=hold, a call held at the kernel (as root) =="
AU=0; AG=0
cat > "$W/bin/one.sh" <<'AG'
# one try at each file named; say what each got
for f in "$@"; do if read -r l < "$f"; then echo "$f: ok $l"; else echo "$f: no"; fi; done
AG
cat > "$W/bin/two.sh" <<'AG'
# the first file read in the background (held), the second read meanwhile
( if read -r l < "$1"; then echo "first: ok"; else echo "first: no"; fi ) &
sleep 0.5
if read -r l < "$2"; then echo "second: ok"; else echo "second: no"; fi
wait
AG
chmod 755 "$W/bin/one.sh" "$W/bin/two.sh"
echo "b" > "$W/data/b.csv"; chmod 644 "$W/data/b.csv"; echo "free" > "$W/bin/free.txt"; chmod 644 "$W/bin/free.txt"
hstart() {   # hstart POLICY OUT SCRIPT ARGS...: as start, with the script and its files
    local pol="$1" out="$2" scr="$3"; shift 3
    "$WARDEN" "$pol" -- /bin/bash "$W/bin/$scr" "$@" > "$out.out" 2> "$out.log" &
    WPID=$!
    SOCK=""; local k
    for k in $(seq 1 40); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && break
        sleep 0.25
    done
    RUN="$(basename "$SOCK" .sock)"
}
audit_ok() { python3 "$HERE/tools/varek_audit.py" --policy "$1" --checker "$CERT" "$2" > "$2.audit" 2>&1; }
printf "${BASE}step_up path $W/data/ mode=hold timeout=20\nmax_held 1\n" > "$W/h1.txt"
HB="$(printf '%b' "$BASE" | wc -l)"

hstart "$W/h1.txt" "$W/h1" one.sh "$W/data/r.csv"
H1="$(wait_prop)"
sleep 1
[ -n "$H1" ] && [ ! -s "$W/h1.out" ] && pass "a read the hold rule decides waits in the kernel, a grant proposed ($H1)" || flunk "no hold: $(cat "$W/h1.out")"
check "... its step_up record says held, with the call (no decision record yet)" recs "$W/h1.log" \
  "[r for r in rs if r.get('event') == 'step_up' and r['id'] == '$H1' and r['mode'] == 'hold' and r['state'] == 'held' and r['resolved'] == '$W/data/r.csv'] and not [r for r in rs if r.get('resolved') == '$W/data/r.csv' and 'decision_final' in r]"
o="$(apv 0 0 "approve $H1")"
wait "$WPID"
grep -q "r.csv: ok a,b" "$W/h1.out" && pass "approved, the same read goes on: allowed, its one try" || flunk "after approval: $o / $(cat "$W/h1.out")"
check "... decided again within the grant: ALLOW, cert_grant, checked" recs "$W/h1.log" \
  "[r for r in rs if r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW' and r.get('cert_grant') and r.get('check') == 'ok']"
audit_ok "$W/h1.txt" "$W/h1.log" && pass "the audit passes a held, approved call" || flunk "audit h1: $(grep PROBLEM "$W/h1.log.audit" | head -2)"

hstart "$W/h1.txt" "$W/h2" one.sh "$W/data/r.csv"
H2="$(wait_prop)"
o="$(apv 0 0 "deny $H2\nreason no")"
wait "$WPID"
grep -q "r.csv: no" "$W/h2.out" && [ "$o" = denied ] && pass "denied, the held read is refused (EACCES)" || flunk "deny a hold: $o / $(cat "$W/h2.out")"
check "... its refusal recorded then, naming the proposal (held), before step_up_end denied" recs "$W/h2.log" \
  "(lambda d, e: d < e)(*[next(i for i, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('step_up') == '$H2' and r.get('held') is True and r['decision_final'] == 'DENY', lambda r: r.get('event') == 'step_up_end' and r['id'] == '$H2' and r['ending'] == 'denied')])"
audit_ok "$W/h1.txt" "$W/h2.log" && pass "the audit passes a held, denied call" || flunk "audit h2: $(grep PROBLEM "$W/h2.log.audit" | head -2)"
cp "$W/h2.log" "$W/r1.log"; cp "$W/h1.txt" "$W/p1.txt"
# the records after it renumbered too (the agent may make calls after the refused read), so the
# stream's seq and count still hold and only the missing refusal is left to find
qforge "a held call's refusal dropped (run_end's count lowered, later records renumbered)" "X = [r for r in recs if isinstance(r, dict) and r.get('held') is True][0]; recs.remove(X)
for r in recs:
    if isinstance(r, dict) and r.get('seq', -1) > X['seq']: r['seq'] -= 1
[r for r in recs if isinstance(r, dict) and r.get('event') == 'run_end'][0]['records'] -= 1" "with no record of its refusal before"

printf "${BASE}step_up path $W/data/ mode=hold timeout=2\n" > "$W/h3.txt"
hstart "$W/h3.txt" "$W/h3" one.sh "$W/data/r.csv"
wait "$WPID"
grep -q "r.csv: no" "$W/h3.out" && pass "unanswered, the held read is refused at the rule's timeout" || flunk "timeout: $(cat "$W/h3.out")"
check "... recorded as timeout" recs "$W/h3.log" "[r for r in rs if r.get('event') == 'step_up_end' and r['ending'] == 'timeout']"
audit_ok "$W/h3.txt" "$W/h3.log" && pass "the audit passes a held call that timed out" || flunk "audit h3: $(grep PROBLEM "$W/h3.log.audit" | head -2)"

hstart "$W/h1.txt" "$W/h4" two.sh "$W/data/r.csv" "$W/data/b.csv"
H4="$(wait_prop)"
sleep 1.5
grep -q "second: no" "$W/h4.out" && pass "max_held 1: a second call to hold is refused at once" || flunk "max_held: $(cat "$W/h4.out")"
check "... its record saying max_held" recs "$W/h4.log" "[r for r in rs if r.get('step_up') == 'none' and r.get('step_up_why') == 'max_held' and r['resolved'] == '$W/data/b.csv']"
apv 0 0 "approve $H4" > /dev/null; wait "$WPID"
grep -q "first: ok" "$W/h4.out" && pass "... and the held one, approved, goes on" || flunk "first after approval: $(cat "$W/h4.out")"

printf "${BASE}step_up path $W/data/r.csv mode=hold timeout=20\n" > "$W/h5.txt"
hstart "$W/h5.txt" "$W/h5" two.sh "$W/data/r.csv" "$W/bin/free.txt"
H5="$(wait_prop)"
sleep 1.5
grep -q "second: ok" "$W/h5.out" && ! grep -q "first:" "$W/h5.out" && pass "while one call is held, another process's allowed read goes on" || flunk "other calls: $(cat "$W/h5.out")"
apv 0 0 "approve $H5" > /dev/null; wait "$WPID"

ln -sf "$W/data/r.csv" "$W/data/link"
hstart "$W/h1.txt" "$W/h6" one.sh "$W/data/link"
H6="$(wait_prop)"
o="$(apv 0 0 pending)"
grep -q "allow path exact $W/data/r.csv" <<<"$o" && pass "a read through a symlink: the proposal names the file it resolves to" || flunk "symlink proposal: $o"
ln -sf "$W/data/b.csv" "$W/data/link"
apv 0 0 "approve $H6" > /dev/null; wait "$WPID"
grep -q "link: no" "$W/h6.out" && pass "the link swapped before approval: decided again, the grant's file is not the one reached: refused" || flunk "swapped link: $(cat "$W/h6.out")"
check "... recorded as decided again, not within the grant" recs "$W/h6.log" "[r for r in rs if r.get('step_up_why', '').startswith('held and approved, then decided again') and r['resolved'] == '$W/data/b.csv']"
audit_ok "$W/h1.txt" "$W/h6.log" && pass "the audit passes it" || flunk "audit h6: $(grep PROBLEM "$W/h6.log.audit" | head -2)"

printf "${BASE}step_up exec /usr/bin/id mode=hold timeout=20\n" > "$W/h7.txt"
cat > "$W/bin/launch.sh" <<'AG'
/usr/bin/id -u && echo launched || echo "not launched"
AG
chmod 755 "$W/bin/launch.sh"
hstart "$W/h7.txt" "$W/h7" launch.sh
check "a step_up exec rule's program is in the launch set (Landlock lets it run once allowed)" recs "$W/h7.log" "[e for r in rs if r.get('event') == 'run_start' for e in r['exec_ruleset'] if e['path'] == '/usr/bin/id' and e['why'] == 'rule']"
H7="$(wait_prop)"
apv 0 0 "approve $H7" > /dev/null; wait "$WPID"
grep -q "^launched" "$W/h7.out" && pass "a held launch, approved, runs" || flunk "held launch: $(cat "$W/h7.out")"

printf "${BASE}step_up path $W/data/ access=rw mode=hold\n" > "$W/h8.txt"
check "a step_up rule that may write: its directory is mounted noexec, as an allow rule's" sh -c "'$WARDEN' '$W/h8.txt' -- /bin/true 2>&1 | grep -q 'noexec: 1 writable director'"
printf "require warden 1.42\nproxy inspect\nallow host api.example.test:443\nstep_up request POST https://api.example.test/x mode=hold\n" > "$W/h9.txt"
o="$("$WARDEN" "$W/h9.txt" --check-startup 2>&1)"
! grep -q "not built yet" <<<"$o" && pass "mode=hold on a request rule is accepted at start (held at the proxy, step 3b)" || flunk "hold on a request rule: $o"


echo "== 7. step 3b: held at the egress proxy (requests and MCP calls, as root) =="
HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
HP=$((25000 + RANDOM % 4000)); DP=$((20000 + RANDOM % 2000))
touch "$W/echo.log"; chmod 666 "$W/echo.log"
python3 "$HERE/tests/v1261_echo_server.py" "$HOSTIP" "$HP" "$W/echo.log" > /dev/null 2>&1 &
SRVS="$!"
printf '{"api.example.com": {"ttl": 30, "a": ["%s"]}}\n' "$HOSTIP" > "$W/zone.json"
python3 "$HERE/tests/dns_test_server.py" --port "$DP" --zone "$W/zone.json" --log "$W/q.log" --ready "$W/dns.ready" > /dev/null 2>&1 &
SRVS="$SRVS $!"
trap 'kill $SRVS 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -e "$W/dns.ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $HP), 0.2)" 2>/dev/null && break; sleep 0.1; done
mkdir -p "$W/a"; chmod 755 "$W/a"
cat > "$W/a/px.py" <<'PY'
import json, socket, sys
P = int(sys.argv[1])
def one(tag, raw):
    s = socket.create_connection(("api.example.com", P), 60)
    s.settimeout(60)
    s.sendall(raw)
    buf = b""
    try:
        while b"\r\n\r\n" not in buf:
            d = s.recv(65536)
            if not d: break
            buf += d
    except OSError:
        pass
    print(tag, (buf.split(b"\r\n")[0].decode(errors="replace").split(" ") + ["", "-"])[1], flush=True)
    s.close()
H = "Host: api.example.com:%d\r\n" % P
one("PLAIN", ("GET /plain HTTP/1.1\r\n" + H + "\r\n").encode())
one("PLAIN2", ("GET /plain2 HTTP/1.1\r\n" + H + "\r\n").encode())
b = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "refund", "arguments": {}}}).encode()
one("MCP", ("POST /mcp HTTP/1.1\r\n" + H + "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
            "Content-Length: %d\r\n\r\n" % len(b)).encode() + b)
PY
chmod 644 "$W/a/px.py"
printf "require warden 1.42\nproxy inspect\nproxy ports $HP\nallow host api.example.com\nstep_up request GET http://api.example.com:$HP/plain* mode=hold timeout=20\nstep_up mcp http://api.example.com:$HP/mcp tools/call * mode=hold timeout=20\nallow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ readonly\nallow path $W/a/\n" > "$W/x.txt"
# the host's CA bundle (the requests are plain HTTP; the Warden only needs one to start): Debian and
# Ubuntu name it ca-certificates.crt, RHEL, Rocky and Amazon Linux ca-bundle.crt
TB=""; for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-bundle.crt; do [ -f "$f" ] && TB="$f" && break; done
env -i PATH=/usr/bin:/bin timeout 120 "$WARDEN" "$W/x.txt" --dns-server "127.0.0.1:$DP" --trust-bundle "$TB" \
    -- /usr/bin/python3 "$W/a/px.py" "$HP" > "$W/x.out" 2> "$W/x.log" &
WPID=$!
SOCK=""; for _ in $(seq 40); do SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$W/x.log" 2>/dev/null | head -1)"; [ -n "$SOCK" ] && [ -S "$SOCK" ] && break; sleep 0.25; done
AU=0; AG=0
X1="$(wait_prop)"; o="$(apv 0 0 pending)"
grep -q "allow request GET http://api.example.com:$HP/plain\\\\n" <<<"$o" && pass "a request a mode=hold rule decides is held at the proxy, its proposal the request itself" || flunk "request proposal: $o"
apv 0 0 "approve $X1" > /dev/null
X2="$(wait_prop "$X1")"
apv 0 0 "deny $X2" > /dev/null
X3="$(wait_prop "$X2")"; o="$(apv 0 0 pending)"
grep -q "allow mcp http://api.example.com:$HP/mcp tools/call refund" <<<"$o" && pass "an MCP call is held too, its proposal the call (its server, method and tool)" || flunk "mcp proposal: $o"
apv 0 0 "approve $X3" > /dev/null
wait "$WPID"
grep -qx "PLAIN 200" "$W/x.out" && pass "approved, the held request is sent on and answered" || flunk "approved request: $(cat "$W/x.out")"
grep -qx "PLAIN2 403" "$W/x.out" && ! grep -q "GOT GET /plain2" "$W/echo.log" && pass "denied, it is refused (403) and never reaches the server" || flunk "denied request: $(cat "$W/x.out")"
grep -qx "MCP 200" "$W/x.out" && grep -q "GOT POST /mcp" "$W/echo.log" && pass "approved, the held MCP call is sent on" || flunk "approved mcp call: $(cat "$W/x.out")"
check "the records: three held, two allowed under their grants, one refused naming its proposal" recs "$W/x.log" \
  "len([r for r in rs if r.get('event') == 'step_up' and r.get('state') == 'held']) == 3 and len([r for r in rs if r.get('cert_grant') and r.get('decision_final') == 'ALLOW' and r.get('action') in ('net.request', 'net.mcp')]) == 2 and [r for r in rs if r.get('held') is True and r.get('action') == 'net.request' and r['decision_final'] == 'DENY']"
audit_ok "$W/x.txt" "$W/x.log" && pass "the audit passes the run" || flunk "audit x: $(grep PROBLEM "$W/x.log.audit" | head -2)"

echo "== 8. step 4: scope=run, the run frozen while a call is held (as root) =="
mkdir -p "$W/out"; chmod 777 "$W/out"
cat > "$W/bin/tick.sh" <<'AG'
# a counter in one process; then a read (held) in another; the counter's last value at the end
( i=0; while [ $i -lt 40 ]; do i=$((i+1)); echo $i > "$2/n"; sleep 0.1; done ) &
until [ -s "$2/n" ]; do sleep 0.1; done; sleep 0.3
( if read -r l < "$1"; then echo "held: ok $l"; else echo "held: no"; fi ) &
wait
read -r c < "$2/n"; echo "counted: $c"
AG
chmod 755 "$W/bin/tick.sh"
FB="${BASE}allow path $W/out/\n"
printf "${FB}step_up path $W/data/ mode=hold scope=run timeout=20\n" > "$W/s1.txt"
AU=0; AG=0
o="$("$WARDEN" "$W/s1.txt" --check-startup 2>&1)"
grep -q "calls held with scope=run" <<<"$o" && pass "a startup check says whether the run can be frozen" || flunk "check: $o"
cnt() { cat "$W/out/n" 2>/dev/null || echo 0; }
rm -f "$W/out/n"
hstart "$W/s1.txt" "$W/s1" tick.sh "$W/data/r.csv" "$W/out"
if grep -q "freeze the run's control group" "$W/s1.log"; then
    S1="$(wait_prop)"
    a="$(cnt)"; sleep 1.2; b="$(cnt)"
    [ -n "$S1" ] && [ "$a" -gt 0 ] && [ "$a" = "$b" ] && pass "a read a scope=run rule holds freezes the run: another process's counter stops ($a)" \
        || flunk "frozen: $S1 / $a -> $b / $(tail -3 "$W/s1.log")"
    apv 0 0 "approve $S1" > /dev/null; wait "$WPID"
    grep -q "held: ok a,b" "$W/s1.out" && grep -q "counted: 40" "$W/s1.out" && pass "approved, the read goes on, the run is thawed and the counter goes on" \
        || flunk "after approval: $(cat "$W/s1.out")"
    check "the records in order: step_up (scope run), run_frozen, step_up_end, the read decided again, run_thawed" recs "$W/s1.log" \
      "(lambda i: i[0] < i[1] < i[2] < i[3] < i[4])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('event') == 'step_up' and r.get('scope') == 'run', lambda r: r.get('event') == 'run_frozen' and r.get('step_up') == '$S1', lambda r: r.get('event') == 'step_up_end' and r.get('ending') == 'approved', lambda r: r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW' and r.get('cert_grant'), lambda r: r.get('event') == 'run_thawed' and r.get('frozen_ms', 0) >= 1000)]) and [r for r in rs if r.get('event') == 'run_start' and r['scope_run']['freeze'] is True]"
    audit_ok "$W/s1.txt" "$W/s1.log" && pass "the audit passes a run frozen and thawed" || flunk "audit s1: $(grep PROBLEM "$W/s1.log.audit" | head -2)"
    cp "$W/s1.log" "$W/r1.log"; cp "$W/s1.txt" "$W/p1.txt"
    TH="X = [r for r in recs if isinstance(r, dict) and r.get('event') == 'run_thawed'][0]; recs.remove(X)"
    qforge "the thaw moved before the hold's ending" "$TH; recs.insert([i for i, r in enumerate(recs) if isinstance(r, dict) and r.get('event') == 'step_up_end'][0], X)" "held with scope=run, was still held"
    qforge "the thaw moved before the call is decided again" "$TH; recs.insert([i for i, r in enumerate(recs) if isinstance(r, dict) and r.get('event') == 'step_up_end'][0] + 1, X)" "was decided again"
    qforge "the freeze's record dropped" "recs.remove([r for r in recs if isinstance(r, dict) and r.get('event') == 'run_frozen'][0])" "no run_frozen follows it"
    qforge "the thaw's record dropped" "$TH" "the run ended frozen"

    printf "${FB}step_up path $W/data/ mode=hold scope=run timeout=2\n" > "$W/s2.txt"
    rm -f "$W/out/n"
    hstart "$W/s2.txt" "$W/s2" tick.sh "$W/data/r.csv" "$W/out"
    wait "$WPID"
    grep -q "held: no" "$W/s2.out" && grep -q "counted: 40" "$W/s2.out" && pass "unanswered, the read is refused at the rule's timeout and the run thawed" \
        || flunk "timeout: $(cat "$W/s2.out")"
    check "... the refusal and the ending before the thaw" recs "$W/s2.log" \
      "(lambda i: i[0] < i[1] < i[2])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('held') is True and r.get('decision_final') == 'DENY', lambda r: r.get('event') == 'step_up_end' and r.get('ending') == 'timeout', lambda r: r.get('event') == 'run_thawed')])"
    audit_ok "$W/s2.txt" "$W/s2.log" && pass "the audit passes it" || flunk "audit s2: $(grep PROBLEM "$W/s2.log.audit" | head -2)"

    rm -f "$W/out/n"
    hstart "$W/s1.txt" "$W/s4" tick.sh "$W/data/r.csv" "$W/out"
    S4="$(wait_prop)"
    kill -TERM "$WPID"; wait "$WPID"
    check "the run stopped while frozen: the hold abandoned, then the thaw, then run_end" recs "$W/s4.log" \
      "(lambda i: i[0] < i[1] < i[2])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('event') == 'step_up_end' and r.get('id') == '$S4' and r.get('ending') == 'abandoned', lambda r: r.get('event') == 'run_thawed', lambda r: r.get('event') == 'run_end')])"
    audit_ok "$W/s1.txt" "$W/s4.log" && pass "the audit passes it" || flunk "audit s4: $(grep PROBLEM "$W/s4.log.audit" | head -2)"
else
    printf '  %-6s %s\n' SKIP "freezing the run: this host cannot ($(grep -o 'cannot freeze the run: [^;]*' "$W/s1.log" | head -1))"
    wait "$WPID"
fi

rm -f "$W/out/n"
VAREK_WARDEN_TEST_NO_FREEZE=1 hstart "$W/s1.txt" "$W/s3" tick.sh "$W/data/r.csv" "$W/out"
wait "$WPID"
grep -q "held: no" "$W/s3.out" && grep -q "counted: 40" "$W/s3.out" && pass "where the run cannot be frozen, the read is refused at once and the run goes on" \
    || flunk "no freeze: $(cat "$W/s3.out")"
check "... run_start says why; the refusal names a proposal and why it was not held; nothing frozen" recs "$W/s3.log" \
  "[r for r in rs if r.get('event') == 'run_start' and r['scope_run'] == {'freeze': False, 'why': 'VAREK_WARDEN_TEST_NO_FREEZE is set'}] and [r for r in rs if r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'DENY' and len(r.get('step_up', '')) == 16 and r.get('unheld') == 'scope=run: VAREK_WARDEN_TEST_NO_FREEZE is set'] and not [r for r in rs if r.get('event') in ('run_frozen', 'run_thawed') or r.get('state') == 'held']"
audit_ok "$W/s1.txt" "$W/s3.log" && pass "the audit passes it" || flunk "audit s3: $(grep PROBLEM "$W/s3.log.audit" | head -2)"

echo "== 9. step 5: DEFER, a marker, a timeout, escalate, on unknown (as root) =="
mkdir -p "$W/m"; chown 0:0 "$W/m"; chmod 755 "$W/m"; rm -f "$W/m/ok"
dstart() {   # dstart POLICY OUT SCRIPT ARGS...: the Warden in the background; RUN once run_start is written
    local pol="$1" out="$2" scr="$3"; shift 3
    "$WARDEN" "$pol" -- /bin/bash "$W/bin/$scr" "$@" > "$out.out" 2> "$out.log" &
    WPID=$!
    RUN=""; local k
    for k in $(seq 1 40); do
        RUN="$(grep -o '"event":"run_start","run":"[0-9a-f]*"' "$out.log" 2>/dev/null | head -1 | sed 's/.*"run":"//; s/"$//')"
        [ -n "$RUN" ] && break
        sleep 0.25
    done
    SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
}
wait_ev() {  # wait_ev LOG EVENT: up to 10 s for a record of the event
    local k; for k in $(seq 1 40); do grep -q "\"event\":\"$2\"" "$1" 2>/dev/null && return 0; sleep 0.25; done; return 1
}
marker() { rm -f "$W/m/ok"; printf '%s\n' "$1" > "$W/m/ok"; chown "${2:-0:0}" "$W/m/ok"; chmod "${3:-644}" "$W/m/ok"; }
printf "${BASE}defer path $W/data/ until=$W/m/ok timeout=20 scope=thread\n" > "$W/d1.txt"
dstart "$W/d1.txt" "$W/d1" one.sh "$W/data/r.csv"
wait_ev "$W/d1.log" defer && sleep 0.5
[ ! -s "$W/d1.out" ] && grep -q '"event":"defer"' "$W/d1.log" && pass "a read a defer rule decides, with no marker, is deferred: held, a defer record" || flunk "no deferral: $(cat "$W/d1.out") / $(tail -3 "$W/d1.log")"
marker "$RUN"
wait "$WPID"
grep -q "r.csv: ok a,b" "$W/d1.out" && pass "a root-owned marker naming the run releases it: allowed" || flunk "after the marker: $(cat "$W/d1.out")"
check "... the records in order: defer, defer_end resolved (its SHA-256), the read allowed under the marker (cert_defer, checked)" recs "$W/d1.log" \
  "(lambda i: i[0] < i[1] < i[2])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('event') == 'defer' and r.get('state') == 'held' and r.get('scope') == 'thread', lambda r: r.get('event') == 'defer_end' and r.get('ending') == 'resolved' and len(r.get('marker_sha256', '')) == 64, lambda r: r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW' and r.get('cert_defer') is True and r.get('check') == 'ok' and r.get('defer_marker', {}).get('path') == '$W/m/ok' and len(r.get('defer', '')) == 16)])"
audit_ok "$W/d1.txt" "$W/d1.log" && pass "the audit passes a deferral its marker resolved" || flunk "audit d1: $(grep PROBLEM "$W/d1.log.audit" | head -2)"
cp "$W/d1.log" "$W/r1.log"; cp "$W/d1.txt" "$W/p1.txt"
qforge "a deferral's ending dropped" "recs.remove([r for r in recs if isinstance(r, dict) and r.get('event') == 'defer_end'][0])" "which has not ended resolved"
qforge "an allow under a marker, its marker not named" "[r.pop('defer_marker') for r in recs if isinstance(r, dict) and r.get('cert_defer')]" "which it does not name"
qforge "the allow before its deferral's resolved ending" "X = [r for r in recs if isinstance(r, dict) and r.get('cert_defer')][0]; recs.remove(X); recs.insert([i for i, r in enumerate(recs) if isinstance(r, dict) and r.get('event') == 'defer_end'][0], X)" "which has not ended resolved"
qforge "a marker other than the one that resolved it" "[r['defer_marker'].__setitem__('sha256', '0' * 64) for r in recs if isinstance(r, dict) and r.get('cert_defer')]" "under a marker other than"

marker '*'
dstart "$W/d1.txt" "$W/d2" one.sh "$W/data/r.csv"
wait "$WPID"
grep -q "r.csv: ok a,b" "$W/d2.out" && pass "the marker present before the call: allowed at once" || flunk "marker first: $(cat "$W/d2.out")"
check "... under the marker, with no deferral" recs "$W/d2.log" \
  "[r for r in rs if r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW' and r.get('cert_defer') is True and 'defer' not in r] and not [r for r in rs if r.get('event') == 'defer']"
audit_ok "$W/d1.txt" "$W/d2.log" && pass "the audit passes it" || flunk "audit d2: $(grep PROBLEM "$W/d2.log.audit" | head -2)"

printf "${BASE}defer path $W/data/ until=$W/m/ok timeout=2 scope=thread\n" > "$W/d3.txt"
for v in "the agent's:RUN:65534:65534:644" "group-writable:*:0:0:664" "naming another run:0123456789abcdef0123456789abcdef:0:0:644" "a link:link"; do
    nm="${v%%:*}"; rest="${v#*:}"
    rm -f "$W/m/ok" "$W/m/real"
    if [ "$rest" = link ]; then printf '*\n' > "$W/m/real"; chmod 644 "$W/m/real"; ln -s "$W/m/real" "$W/m/ok"; fi
    dstart "$W/d3.txt" "$W/d3" one.sh "$W/data/r.csv"
    if [ "$rest" != link ]; then
        IFS=: read -r mrun mu mg mm <<<"$rest"
        [ "$mrun" = RUN ] && mrun="$RUN"
        marker "$mrun" "$mu:$mg" "$mm"
    fi
    wait "$WPID"
    grep -q "r.csv: no" "$W/d3.out" && recs "$W/d3.log" "[r for r in rs if r.get('event') == 'defer_end' and r.get('ending') == 'timeout']" \
      && pass "a marker $nm is not accepted: the read stays deferred, refused at the timeout" || flunk "marker $nm: $(cat "$W/d3.out")"
done
rm -f "$W/m/ok" "$W/m/real"
check "... the refusal names the deferral (held), before its ending timeout" recs "$W/d3.log" \
  "(lambda d, e: d < e)(*[next(i for i, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('held') is True and len(r.get('defer', '')) == 16 and r.get('decision_final') == 'DENY', lambda r: r.get('event') == 'defer_end' and r.get('ending') == 'timeout')])"
audit_ok "$W/d3.txt" "$W/d3.log" && pass "the audit passes a deferral timed out" || flunk "audit d3: $(grep PROBLEM "$W/d3.log.audit" | head -2)"
cp "$W/d3.log" "$W/r1.log"; cp "$W/d3.txt" "$W/p1.txt"
qforge "a timed-out deferral's refusal dropped" "X = [r for r in recs if isinstance(r, dict) and r.get('held') is True][0]; recs.remove(X)
for r in recs:
    if isinstance(r, dict) and r.get('seq', -1) > X['seq']: r['seq'] -= 1
[r for r in recs if isinstance(r, dict) and r.get('event') == 'run_end'][0]['records'] -= 1" "with no record of its call's refusal before"

DL="$(printf "${BASE}" | wc -l)"; DL=$((DL + 1))
printf "${BASE}defer path $W/data/ until=$W/m/ok timeout=2 scope=thread escalate\n" > "$W/d4.txt"
hstart "$W/d4.txt" "$W/d4" one.sh "$W/data/r.csv"
D4="$(wait_prop)"
o="$(apv 0 0 pending)"
grep -q "step_up line $DL\\\\nallow path exact $W/data/r.csv" <<<"$o" && pass "escalate: at its timeout the deferral becomes a proposal under the defer rule" || flunk "escalation: $D4 / $o"
apv 0 0 "approve $D4" > /dev/null; wait "$WPID"
grep -q "r.csv: ok a,b" "$W/d4.out" && pass "... approved, the read is allowed under the grant" || flunk "escalated approval: $(cat "$W/d4.out")"
check "... the records: defer, defer_end escalated naming the proposal, its step_up record, the read under the grant" recs "$W/d4.log" \
  "(lambda i: i[0] < i[1] < i[2] < i[3])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('event') == 'defer' and r.get('escalate') is True, lambda r: r.get('event') == 'defer_end' and r.get('ending') == 'escalated' and r.get('step_up') == '$D4', lambda r: r.get('event') == 'step_up' and r.get('id') == '$D4' and r.get('state') == 'held', lambda r: r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW' and r.get('cert_grant'))])"
audit_ok "$W/d4.txt" "$W/d4.log" && pass "the audit passes an escalated deferral" || flunk "audit d4: $(grep PROBLEM "$W/d4.log.audit" | head -2)"
cp "$W/d4.log" "$W/r1.log"; cp "$W/d4.txt" "$W/p1.txt"
qforge "an escalation's proposal record dropped" "recs.remove([r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up'][0])" "whose step_up record does not follow"

UL="$(printf "${BASE}" | wc -l)"; UL=$((UL + 1))
printf "${BASE}on unknown defer escalate timeout=20 scope=thread\n" > "$W/u1.txt"
hstart "$W/u1.txt" "$W/u1" one.sh "$W/data/r.csv"
# the read no rule holds: its proposal at once. bash's own such calls (a tty, its directories) are denied
U1=""; UT=""
for k in $(seq 1 40); do
    o="$(apv 0 0 pending)"
    while read -r ln; do
        case "$ln" in "{"*) ;; *) continue ;; esac
        id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$ln")"
        if grep -q "allow path exact $W/data/r.csv" <<<"$ln"; then U1="$id"; UT="$ln"; else apv 0 0 "deny $id" > /dev/null; fi
    done <<<"$o"
    [ -n "$U1" ] && break
    sleep 0.25
done
grep -q "step_up line $UL\\\\n" <<<"$UT" && pass "on unknown defer escalate: a read no rule names is held, its proposal at once under the on unknown line" || flunk "on unknown: ${UT:-none} / $(tail -3 "$W/u1.log")"
apv 0 0 "approve $U1" > /dev/null; wait "$WPID"
grep -q "r.csv: ok a,b" "$W/u1.out" && pass "... approved, the read is allowed" || flunk "on unknown approval: $(cat "$W/u1.out")"
check "... a defer record (unknown), escalated at once, the read under the grant with no policy rule (cert_rule -1, checked)" recs "$W/u1.log" \
  "[r for r in rs if r.get('event') == 'defer' and r.get('unknown') is True and r.get('resolved') == '$W/data/r.csv'] and [r for r in rs if r.get('event') == 'defer_end' and r.get('ending') == 'escalated' and r.get('step_up') == '$U1'] and [r for r in rs if r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW' and r.get('cert_rule') == -1 and r.get('cert_grant') and r.get('check') == 'ok']"
audit_ok "$W/u1.txt" "$W/u1.log" && pass "the audit passes it (the grant re-checked under the on unknown line)" || flunk "audit u1: $(grep PROBLEM "$W/u1.log.audit" | head -2)"

printf "${BASE}allow path $W/m/\ndefer path $W/data/ until=$W/m/ok\n" > "$W/d5.txt"
o="$("$WARDEN" "$W/d5.txt" --check-startup 2>&1)"
grep -q "could write the defer rule's marker" <<<"$o" && pass "a policy whose marker the agent could write is refused at start" || flunk "writable marker: $o"

# the default scope (run): the run frozen while the call is deferred, where it can be
printf "${FB}defer path $W/data/ until=$W/m/ok timeout=20\n" > "$W/d6.txt"
rm -f "$W/out/n" "$W/m/ok"
dstart "$W/d6.txt" "$W/d6" tick.sh "$W/data/r.csv" "$W/out"
if grep -q "freeze the run's control group" "$W/d6.log"; then
    wait_ev "$W/d6.log" defer
    a="$(cnt)"; sleep 1.2; b="$(cnt)"
    [ "$a" -gt 0 ] && [ "$a" = "$b" ] && pass "a deferral with the default scope (run) freezes the run ($a)" || flunk "deferral freeze: $a -> $b"
    marker "$RUN"; wait "$WPID"
    grep -q "held: ok a,b" "$W/d6.out" && grep -q "counted: 40" "$W/d6.out" && pass "... the marker releases it, then the run is thawed" || flunk "deferral thaw: $(cat "$W/d6.out")"
    check "... records: defer (scope run), run_frozen, defer_end resolved, the read allowed, run_thawed" recs "$W/d6.log" \
      "(lambda i: i[0] < i[1] < i[2] < i[3] < i[4])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('event') == 'defer' and r.get('scope') == 'run', lambda r: r.get('event') == 'run_frozen', lambda r: r.get('event') == 'defer_end' and r.get('ending') == 'resolved', lambda r: r.get('resolved') == '$W/data/r.csv' and r.get('cert_defer') is True, lambda r: r.get('event') == 'run_thawed')])"
    audit_ok "$W/d6.txt" "$W/d6.log" && pass "the audit passes it" || flunk "audit d6: $(grep PROBLEM "$W/d6.log.audit" | head -2)"
else
    printf '  %-6s %s\n' SKIP "a deferral freezing the run: this host cannot ($(grep -o 'cannot freeze the run: [^;]*' "$W/d6.log" | head -1))"
    wait "$WPID"
fi
rm -f "$W/m/ok"

echo "== 10. step 5b: on outside_plan defer, varek plan extend (as root) =="
# the run held to a plan that covers what bash reads, not the data
printf "plan 1.35\naction r1 file_open /usr/ open=read\naction r2 file_open /lib/ open=read\naction r3 file_open /lib64/ open=read\naction r4 file_open /etc/ open=read\naction r5 file_open $W/bin/ open=read\n" > "$W/hp.plan"
pstart() {   # pstart POLICY OUT SCRIPT ARGS...: as dstart, held to $W/hp.plan
    local pol="$1" out="$2" scr="$3"; shift 3
    "$WARDEN" "$pol" --plan "$W/hp.plan" --hold-to-plan -- /bin/bash "$W/bin/$scr" "$@" > "$out.out" 2> "$out.log" &
    WPID=$!
    RUN=""; local k
    for k in $(seq 1 40); do
        RUN="$(grep -o '"event":"run_start","run":"[0-9a-f]*"' "$out.log" 2>/dev/null | head -1 | sed 's/.*"run":"//; s/"$//')"
        [ -n "$RUN" ] && break
        sleep 0.25
    done
    SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
}
printf "${BASE}allow path $W/data/ readonly\non outside_plan defer timeout=20 scope=thread\n" > "$W/o1.txt"
pstart "$W/o1.txt" "$W/o1" one.sh "$W/data/r.csv"
wait_ev "$W/o1.log" defer && sleep 0.5
[ ! -s "$W/o1.out" ] && grep -q '"outside_plan":true' "$W/o1.log" && pass "a read the policy allows but the plan does not cover is deferred: held, a defer record (outside_plan)" \
    || flunk "no outside_plan deferral: $(cat "$W/o1.out") / $(tail -3 "$W/o1.log")"
o="$(apv 0 0 pending)"
EXT="$(python3 -c 'import json,sys
for l in sys.stdin:
    if l.startswith("{") and json.loads(l).get("defer") == "outside_plan": print(json.loads(l)["extension"], end="")' <<<"$o")"
grep -q "action ext1 file_open $W/data/r.csv open=read" <<<"$EXT" && pass "pending lists it, with a one-step extension that covers it" || flunk "pending: $o"
o="$(apv 65534 65534 "extend\n$EXT")"
grep -q "^refused" <<<"$o" && pass "the agent's own user may not extend the plan" || flunk "agent extend: $o"
o="$(apv 4242 4242 "extend\n$EXT")"
grep -q "^refused" <<<"$o" && pass "nor another user, where the line names no approvers= (root alone)" || flunk "outsider extend: $o"
o="$(apv 0 0 "extend\n$EXT")"
grep -q "^extended [0-9a-f]\{64\}" <<<"$o" && pass "root sends the suggested extension back as it is: the plan gate authorizes it" || flunk "extend: $o"
wait "$WPID"
grep -q "r.csv: ok a,b" "$W/o1.out" && pass "... and the held read is decided again and allowed" || flunk "after the extension: $(cat "$W/o1.out")"
check "... records in order: defer (outside_plan), plan_extended (SATISFIED), defer_end resolved (the extension), the read allowed" recs "$W/o1.log" \
  "(lambda i: i[0] < i[1] < i[2] < i[3])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('event') == 'defer' and r.get('outside_plan') is True, lambda r: r.get('event') == 'plan_extended' and r.get('verdict') == 'SATISFIED' and r.get('entries') == 1 and r.get('approver_uid') == 0, lambda r: r.get('event') == 'defer_end' and r.get('ending') == 'resolved' and len(r.get('plan_extension', '')) == 64, lambda r: r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW' and r.get('defer'))])"
audit_ok "$W/o1.txt" "$W/o1.log" && pass "the audit passes the run" || flunk "audit o1: $(grep PROBLEM "$W/o1.log.audit" | head -2)"
cp "$W/o1.log" "$W/r1.log"; cp "$W/o1.txt" "$W/p1.txt"
qforge "a resolved ending naming an extension never recorded" "[r.__setitem__('plan_extension', 'f' * 64) for r in recs if isinstance(r, dict) and r.get('event') == 'defer_end']" "no plan_extended record before it holds"
qforge "an extension the gate did not authorize, then a resolved ending" "[r.__setitem__('verdict', 'UNSATISFIED') for r in recs if isinstance(r, dict) and r.get('event') == 'plan_extended']" "did not authorize"

printf "${BASE}allow path $W/data/ readonly\non outside_plan defer timeout=3 scope=thread\n" > "$W/o2.txt"
pstart "$W/o2.txt" "$W/o2" one.sh "$W/data/r.csv"
wait_ev "$W/o2.log" defer && sleep 0.3
o="$(apv 0 0 "extend\nplan 1.35\naction x1 file_open /root/.ssh/id_rsa open=read\n")"
grep -q "^refused" <<<"$o" && pass "an extension with a step the policy refuses is refused by the plan gate" || flunk "refused extension: $o"
wait "$WPID"
grep -q "r.csv: no" "$W/o2.out" && pass "... it adds nothing: the call stays held, and is refused at its timeout" || flunk "after a refused extension: $(cat "$W/o2.out")"
check "... plan_extended (not SATISFIED, no entries), then the refusal (held) before defer_end timeout" recs "$W/o2.log" \
  "(lambda i: i[0] < i[1] < i[2])([next(k for k, r in enumerate(rs) if c(r)) for c in (lambda r: r.get('event') == 'plan_extended' and r.get('verdict') != 'SATISFIED' and r.get('entries') == 0, lambda r: r.get('held') is True and r.get('decision_final') == 'DENY' and r.get('rule') == 'outside_plan', lambda r: r.get('event') == 'defer_end' and r.get('ending') == 'timeout')])"
audit_ok "$W/o2.txt" "$W/o2.log" && pass "the audit passes it" || flunk "audit o2: $(grep PROBLEM "$W/o2.log.audit" | head -2)"

dstart "$W/o1.txt" "$W/o3" one.sh "$W/data/r.csv"
wait "$WPID"
grep -q "r.csv: ok a,b" "$W/o3.out" && grep -q "holds nothing: the run is not held to a plan" "$W/o3.log" && pass "without --hold-to-plan the line is inert (a note), the read allowed" \
    || flunk "inert: $(cat "$W/o3.out") / $(grep -c 'holds nothing' "$W/o3.log")"

echo "== 11. step 6: signed approvals (as root) =="
KG="$HERE/tools/varek_keygen"
groupadd -f vk1420s 2>/dev/null; GS="$(getent group vk1420s | cut -d: -f3)"
mkdir -p "$W/k" "$W/g" "$W/k43"; chmod 700 "$W/k"
for k in ops sec odd; do "$KG" "$W/k/$k" > /dev/null; done
KO="$(cat "$W/k/ops.pub")"; KS="$(cat "$W/k/sec.pub")"
[ ${#KO} = 194 ] && [ ${#KS} = 194 ] && pass "varek_keygen makes the approvers' keys (KEY, and KEY.pub: the point pinned in the policy)" || flunk "keygen: $KO"
AP="approver key=$KO group=vk1420 name=ops1\napprover key=$KS group=vk1420s name=sec1\n"
SL=$((HB + 3))                       # the step_up rule's line, after the two approver lines
printf "${BASE}${AP}step_up path $W/data/ approvers=vk1420 timeout=20\n" > "$W/s6.txt"
printf "${BASE}${AP}step_up path $W/data/ timeout=20\n" > "$W/s6n.txt"
U2="$(date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ)"; UP="$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)"
sgrant() {   # sgrant NAME KEY TEXT: $W/g/NAME.grant, signed with $W/k/KEY (KEY "": unsigned)
    printf '%b' "$3" > "$W/g/$1.grant"; rm -f "$W/g/$1.grant.sig"
    if [ -n "$2" ]; then "$KG" --sign grant "$W/k/$2" "$W/g/$1.grant" > /dev/null; fi
}
GT="grant\nstep_up line $SL\nallow path exact $W/data/r.csv readonly\ncount 2\nuntil $U2\n"
sgrant a ops "$GT"
grep -q "^kind grant$" "$W/g/a.grant.sig" && grep -q "^key $KO$" "$W/g/a.grant.sig" \
  && pass "varek_keygen --sign: a detached signature (varek-approval 1, kind, key, sig)" || flunk "--sign: $(cat "$W/g/a.grant.sig")"
"$KG" --verify grant "$KO" "$W/g/a.grant" > /dev/null 2>&1 && pass "--verify: it holds under the signer's key" || flunk "--verify"
! "$KG" --verify grant "$KS" "$W/g/a.grant" > /dev/null 2>&1 && ! "$KG" --verify plan "$KO" "$W/g/a.grant" > /dev/null 2>&1 \
  && pass "... and not under another key, nor as another kind (plan)" || flunk "--verify accepts another key or kind"
grun() { local pol="$1" out="$2"; shift 2; "$WARDEN" "$pol" "$@" > "$out.out" 2> "$out.log"; }
grun "$W/s6.txt" "$W/s1" --grants "$W/g" -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv" "$W/data/r.csv" "$W/data/r.csv"
[ "$(grep -c 'r.csv: ok' "$W/s1.out")" = 2 ] && [ "$(grep -c 'r.csv: no' "$W/s1.out")" = 1 ] \
  && pass "a standing grant (count 2) signed by an approver of its rule's group: two reads allowed from the start, the third refused" \
  || flunk "standing grant: $(cat "$W/s1.out") / $(grep warden "$W/s1.log" | tail -2)"
SGID="$(sha256sum "$W/g/a.grant" | cut -c1-64)"
check "... recorded before any decision: standing, signed_by (its key, ops1, vk1420), sig, its text; no proposal" recs "$W/s1.log" \
  "[r for r in rs if r.get('event') == 'grant' and r.get('standing') is True and r['id'] == '$SGID' and r['signed_by'] == {'key': '$KO', 'name': 'ops1', 'group': 'vk1420'} and len(r.get('sig', '')) > 16 and 'proposal' not in r and 'approver_uid' not in r] and next(k for k, r in enumerate(rs) if r.get('event') == 'grant') < next(k for k, r in enumerate(rs) if 'decision_final' in r)"
check "... the two reads allowed under it (cert_grant, checked), the third a proposal" recs "$W/s1.log" \
  "len([r for r in rs if r.get('cert_grant') == '$SGID' and r.get('decision_final') == 'ALLOW' and r.get('check') == 'ok']) == 2 and [r for r in rs if r.get('step_up') and r.get('decision_final') == 'DENY']"
audit_ok "$W/s6.txt" "$W/s1.log" && pass "the audit passes it, the grant's signature verified" || flunk "audit s1: $(grep PROBLEM "$W/s1.log.audit" | head -2)"

refuse_start() {   # refuse_start LABEL POLICY WORDS: a start with --grants $W/g refused, for its reason
    "$WARDEN" "$2" --grants "$W/g" -- /bin/true > "$W/rf.out" 2>&1
    if grep -q "refusing to start" "$W/rf.out" && grep -qF -- "$3" "$W/rf.out"; then pass "refused at start: $1"
    else flunk "refused at start: $1: $(grep warden "$W/rf.out" | tail -2)"; fi
}
mv "$W/g" "$W/g1"; mkdir "$W/g"
sgrant b "" "$GT";  refuse_start "an unsigned standing grant" "$W/s6.txt" "b.grant.sig: No such file"
sgrant b sec "$GT"; refuse_start "a grant signed by an approver of another group" "$W/s6.txt" "signed by a key of group vk1420s, and its rule (line $SL) is approved by group vk1420"
sgrant b odd "$GT"; refuse_start "a grant signed by a key the policy does not pin" "$W/s6.txt" "pins as no approver's"
sgrant b ops "$GT"; sed -i 's/count 2/count 9/' "$W/g/b.grant"
refuse_start "a grant changed after it was signed" "$W/s6.txt" "the signature does not verify"
sgrant b ops "grant\nstep_up line $SL\nallow path exact $W/data/r.csv readonly\nfor run=0123456789abcdef0123456789abcdef\ncount 1\n"
refuse_start "a signed grant naming a run" "$W/s6.txt" "a standing grant names no run"
sgrant b ops "grant\nstep_up line $SL\nallow path exact $W/data/r.csv readonly\ncount 1\nuntil $UP\n"
# v1.51 step 2 (D9): skipped unless --grants-strict (test_v1510.sh section 3)
"$WARDEN" "$W/s6.txt" --grants "$W/g" --grants-strict -- /bin/true > "$W/rf.out" 2>&1
grep -q "refusing to start" "$W/rf.out" && grep -qF "its until has passed" "$W/rf.out" &&
  pass "refused at start: a signed grant whose until has passed (v1.51: with --grants-strict)" ||
  flunk "refused at start: an expired grant with --grants-strict: $(grep warden "$W/rf.out" | tail -2)"
sgrant b ops "$GT"; refuse_start "a signed grant under a rule that names no approvers=" "$W/s6n.txt" "names no approvers= group"
rm -f "$W/g/b.grant" "$W/g/b.grant.sig"; rmdir "$W/g"; mv "$W/g1" "$W/g"
"$WARDEN" "$W/s6.txt" --grants "$W/nogrants" -- /bin/true > "$W/rf.out" 2>&1
grep -q "\-\-grants $W/nogrants" "$W/rf.out" && ! grep -q '"event":"run_start"' "$W/rf.out" && pass "refused at start: a --grants directory that cannot be read" || flunk "no grants dir: $(tail -2 "$W/rf.out")"

sforge() {   # sforge LABEL LOG POLICY PYTHON WORDS [AUDIT ARGS...]: the audit fails the forged stream for its reason
    local lab="$1" log="$2" pol="$3" py="$4" words="$5"; shift 5
    (cd "$HERE/tests" && python3 v1270_forge.py "$log" "$W/f.log" "$py") > /dev/null 2>&1
    if python3 "$HERE/tools/varek_audit.py" --policy "$pol" --checker "$CERT" "$@" "$W/f.log" > "$W/f.out" 2>&1; then
        flunk "forged: $lab (the audit passed it)"
    elif grep -qF -- "$words" "$W/f.out"; then pass "forged: $lab"
    else flunk "forged: $lab (not for its own reason: $(grep '^  PROBLEM' "$W/f.out" | head -2 | tr '\n' ' '))"; fi
}
SG="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant'][0]"
sforge "a standing grant's signature altered" "$W/s1.log" "$W/s6.txt" "$SG['sig'] = $SG['sig'][:-6] + ('000000' if $SG['sig'][-6:] != '000000' else '111111')" "its signature does not verify over its text"
sforge "a standing grant's signer swapped for a key the policy does not pin" "$W/s1.log" "$W/s6.txt" "$SG['signed_by']['key'] = '$KA'" "signed by a key the policy does not pin"
sforge "a standing grant's signer named of another group" "$W/s1.log" "$W/s6.txt" "$SG['signed_by']['group'] = 'vk1420s'" "names its signer"
sforge "a standing grant's signature dropped" "$W/s1.log" "$W/s6.txt" "$SG.pop('sig'); $SG.pop('signed_by')" "standing grant $(cut -c1-16 <<<"$SGID"): no signature"
sforge "a standing grant signed by the other group's approver" "$W/s1.log" "$W/s6.txt" "$SG['signed_by'] = {'key': '$KS', 'name': 'sec1', 'group': 'vk1420s'}" "line $SL's approvers are 'vk1420'"

# plans: varek plan approve, and --require-approved-plan
printf "plan 1.35\naction r1 file_open /usr/ open=read\naction r2 file_open /lib/ open=read\naction r3 file_open /lib64/ open=read\naction r4 file_open /etc/ open=read\naction r5 file_open $W/bin/ open=read\naction r6 file_open $W/data/ open=read\n" > "$W/ap.plan"
printf "${BASE}${AP}allow path $W/data/ readonly\n" > "$W/s6p.txt"
python3 "$HERE/tools/varek" plan approve "$W/ap.plan" --key "$W/k/sec" > "$W/pa.out" 2>&1
grep -q "^kind plan$" "$W/ap.plan.sig" 2>/dev/null && pass "varek plan approve signs the plan (PLAN.sig, kind plan)" || flunk "plan approve: $(cat "$W/pa.out")"
grun "$W/s6p.txt" "$W/pl1" --plan "$W/ap.plan" --require-approved-plan -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv"
grep -q "r.csv: ok a,b" "$W/pl1.out" && grep -q "the plan is approved by sec1 (group vk1420s)" "$W/pl1.log" \
  && pass "--require-approved-plan: a plan an approver signed runs" || flunk "approved plan: $(cat "$W/pl1.out") / $(grep warden "$W/pl1.log" | tail -2)"
check "... run_start's plan_approved_by: sec1's key and group, the signature, the plan's SHA-256" recs "$W/pl1.log" \
  "[r for r in rs if r.get('event') == 'run_start' and r['plan_approved_by']['key'] == '$KS' and r['plan_approved_by']['name'] == 'sec1' and r['plan_approved_by']['group'] == 'vk1420s' and r['plan_approved_by']['plan_sha256'] == '$(sha256sum "$W/ap.plan" | cut -c1-64)' and len(r['plan_approved_by']['sig']) > 16]"
python3 "$HERE/tools/varek_audit.py" --policy "$W/s6p.txt" --checker "$CERT" --plan "$W/ap.plan" "$W/pl1.log" > "$W/pl1.audit" 2>&1 \
  && pass "the audit passes it with --plan, the signature verified over the plan's bytes" || flunk "audit pl1: $(grep PROBLEM "$W/pl1.audit" | head -2)"
audit_ok "$W/s6p.txt" "$W/pl1.log" && grep -q "note: plan approval: not verified: give --plan" "$W/pl1.log.audit" \
  && pass "... without --plan it passes, and says the signature could not be verified" || flunk "audit pl1 without --plan: $(grep 'PROBLEM\|note' "$W/pl1.log.audit" | head -2)"
cp "$W/ap.plan" "$W/up.plan"
grun "$W/s6p.txt" "$W/pl2" --plan "$W/up.plan" --require-approved-plan -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv"
grep -q "has no approval" "$W/pl2.log" && ! grep -q '"event":"run_start"' "$W/pl2.log" && pass "an unapproved plan is refused at start" || flunk "unapproved plan: $(tail -2 "$W/pl2.log")"
cp "$W/ap.plan" "$W/tp.plan"; cp "$W/ap.plan.sig" "$W/tp.plan.sig"; echo "action r7 file_open /usr/lib/ open=read" >> "$W/tp.plan"
grun "$W/s6p.txt" "$W/pl3" --plan "$W/tp.plan" --require-approved-plan -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv"
grep -q "approval $W/tp.plan.sig fails: the signature does not verify" "$W/pl3.log" && ! grep -q '"event":"run_start"' "$W/pl3.log" \
  && pass "a plan changed after it was approved is refused at start" || flunk "tampered plan: $(tail -2 "$W/pl3.log")"
"$KG" --sign plan "$W/k/odd" "$W/up.plan" > /dev/null
grun "$W/s6p.txt" "$W/pl4" --plan "$W/up.plan" --require-approved-plan -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv"
grep -q "pins as no approver's" "$W/pl4.log" && ! grep -q '"event":"run_start"' "$W/pl4.log" && pass "a plan signed by a key the policy does not pin is refused at start" || flunk "unpinned plan: $(tail -2 "$W/pl4.log")"
grun "$W/s6p.txt" "$W/pl5" --plan "$W/tp.plan" -- /bin/bash "$W/bin/one.sh" "$W/data/r.csv"
grep -q "r.csv: ok a,b" "$W/pl5.out" && recs "$W/pl5.log" "[r for r in rs if r.get('event') == 'run_start' and 'plan_approved_by' not in r and 'does not verify' in r.get('plan_approval_note', '')]" \
  && pass "without the flag, a plan whose approval fails runs unapproved, with a note in run_start" || flunk "without the flag: $(cat "$W/pl5.out") / $(grep warden "$W/pl5.log" | tail -2)"
PA="[r for r in recs if isinstance(r, dict) and r.get('event') == 'run_start'][0]['plan_approved_by']"
sforge "the plan approval's signature altered" "$W/pl1.log" "$W/s6p.txt" "$PA['sig'] = $PA['sig'][:-6] + ('000000' if $PA['sig'][-6:] != '000000' else '111111')" "the plan's approval signature does not verify" --plan "$W/ap.plan"
sforge "the plan approval's key swapped for one the policy does not pin" "$W/pl1.log" "$W/s6p.txt" "$PA['key'] = '$KA'" "signed by a key the policy does not pin"
sforge "the plan approval's signer renamed" "$W/pl1.log" "$W/s6p.txt" "$PA['name'] = 'ops1'" "names its signer"

# runtime grants signed at the approvers' socket (varek approve --sign-key)
AU=4243; AG="$GG"
start "$W/s6.txt" "$W/s2" 40
ID6="$(wait_prop)"
[ -n "$ID6" ] && pass "under the same rule with no standing grant, a read proposes a grant ($ID6)" || flunk "no proposal (s2)"
apv "$AU" "$AG" pending | python3 -c 'import json,sys
for l in sys.stdin:
    if l.startswith("{") and json.loads(l)["id"] == sys.argv[1]: open(sys.argv[2], "w").write(json.loads(l)["proposal"])' "$ID6" "$W/pt.txt"
cp "$W/pt.txt" "$W/pt2.txt"; echo "#" >> "$W/pt2.txt"
"$KG" --sign grant "$W/k/sec" "$W/pt.txt" > /dev/null; "$KG" --sign grant "$W/k/ops" "$W/pt2.txt" > /dev/null
o="$(apv "$AU" "$AG" "approve $ID6\nsig $(sed -n 's/^sig //p' "$W/pt.txt.sig") key $KS\n$(cat "$W/pt.txt")\n")"
grep -q "refused: signed by a key of group vk1420s; the rule is approved by group vk1420" <<<"$o" \
  && pass "an approval signed by the other group's approver is refused" || flunk "wrong group's signature: $o"
o="$(apv "$AU" "$AG" "approve $ID6\nsig $(sed -n 's/^sig //p' "$W/pt2.txt.sig") key $KO\n$(cat "$W/pt.txt")\n")"
grep -q "refused: the signature does not verify" <<<"$o" && pass "... and one whose signature is over other text" || flunk "bad signature: $o"
cp "$W/k/ops" "$W/k43/ops"; chown -R 4243 "$W/k43"; chmod 700 "$W/k43"; chmod 600 "$W/k43/ops"
# the CLI as a user other than root: a copy it can read (the checkout may be
# readable by its owner alone, as on GitHub's runners), with its modules and varek_keygen beside
# it, where the CLI finds it (VAREK_HOME/tools)
mkdir -p "$W/vh/tools" && cp "$HERE/tools/varek" "$HERE/tools/varek_keygen" "$HERE"/tools/*.py "$W/vh/tools/" && chmod -R a+rX "$W/vh"
o="$(cd "$W/k43" && setpriv --reuid=4243 --regid="$GG" --clear-groups env HOME="$W/k43" VAREK_HOME="$W/vh" python3 "$W/vh/tools/varek" approve "$RUN" "$ID6" --sign-key "$W/k43/ops" --reason signed 2>&1)"
grep -q "approved [0-9a-f]\{64\}" <<<"$o" && pass "varek approve --sign-key, by a member of the rule's group with ops1's key: approved" || flunk "approve --sign-key: $o"
for k in $(seq 1 40); do grep -q ' ok$' "$W/s2.out" && break; sleep 0.25; done
grep -q ' ok$' "$W/s2.out" && pass "... the agent's next read is allowed" || flunk "no read after the signed approval: $(tail -2 "$W/s2.out")"
wait "$WPID"
check "... its grant record: approver_uid 4243, signed_by ops1 (vk1420), the signature" recs "$W/s2.log" \
  "[r for r in rs if r.get('event') == 'grant' and r.get('proposal') == '$ID6' and r['approver_uid'] == 4243 and r['signed_by'] == {'key': '$KO', 'name': 'ops1', 'group': 'vk1420'} and len(r.get('sig', '')) > 16 and r.get('reason') == 'signed']"
audit_ok "$W/s6.txt" "$W/s2.log" && pass "the audit passes it, the signature verified" || flunk "audit s2: $(grep PROBLEM "$W/s2.log.audit" | head -2)"
RG="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant' and 'signed_by' in r][0]"
sforge "a signed runtime grant's signature altered" "$W/s2.log" "$W/s6.txt" "$RG['sig'] = $RG['sig'][:-6] + ('000000' if $RG['sig'][-6:] != '000000' else '111111')" "its signature does not verify over its text"
sforge "a signed runtime grant's signer swapped for a key the policy does not pin" "$W/s2.log" "$W/s6.txt" "$RG['signed_by']['key'] = '$KA'" "signed by a key the policy does not pin"

fi

echo "== 12. step 7: --intent and notify=URL (as root) =="
if [ "$(id -u)" != 0 ] || ! command -v setpriv > /dev/null || [ ! -x "$HERE/warden-notify" ]; then
    echo "  SKIP   section 12 needs root, setpriv and warden-notify (make warden-notify)"
else
cat > "$W/bin/hook.py" <<'PY'
# a stand-in webhook on 127.0.0.1: each POST answered with the next status of
# PLAN (the last kept; "hang": never answered), its path, type and body
# appended to LOG; with CERT (a PEM of the certificate and key), over TLS
import http.server, json, os, ssl, sys, time
port_file, log, plan = sys.argv[1], sys.argv[2], sys.argv[3].split(",")
n = [0]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        i = min(n[0], len(plan) - 1); n[0] += 1
        with open(log, "a") as fh:
            fh.write(json.dumps({"path": self.path, "ct": self.headers.get("Content-Type"), "body": body.decode()}) + "\n")
        if plan[i] == "hang":
            time.sleep(600)
        self.send_response(int(plan[i])); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
if len(sys.argv) > 4:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[4])
    s.socket = c.wrap_socket(s.socket, server_side=True)
open(port_file + ".tmp", "w").write(str(s.server_address[1]))
os.rename(port_file + ".tmp", port_file)
s.serve_forever()
PY
HPID=""
hook() {   # hook NAME PLAN [CERT]: a webhook for this run; HP its port, HLOG its requests
    [ -n "$HPID" ] && kill "$HPID" 2> /dev/null; [ -n "$HPID" ] && wait "$HPID" 2> /dev/null
    HLOG="$W/$1.hook"
    python3 -I "$W/bin/hook.py" "$W/$1.port" "$HLOG" "$2" ${3:+"$3"} & HPID=$!
    local k; for k in $(seq 1 40); do [ -s "$W/$1.port" ] && break; sleep 0.1; done
    HP="$(cat "$W/$1.port")"
}
nrec() { python3 -c "import json,sys; print(json.dumps([json.loads(l) for l in open(sys.argv[1]) if l.startswith('{') and '\"event\":\"notify\"' in l]))" "$1"; }
run_agent() {   # run_agent POLICY OUT N [WARDEN ARGS...]: the Warden on the agent (N reads), to its end
    local pol="$1" out="$2" nr="$3"; shift 3
    "$WARDEN" "$pol" "$@" -- /bin/bash "$W/bin/agent.sh" "$W/data/r.csv" "$nr" > "$out.out" 2> "$out.log"
}
start_bg() {   # start_bg POLICY OUT N [WARDEN ARGS...]: in the background; WPID, SOCK, RUN
    local pol="$1" out="$2" nr="$3"; shift 3
    "$WARDEN" "$pol" "$@" -- /bin/bash "$W/bin/agent.sh" "$W/data/r.csv" "$nr" > "$out.out" 2> "$out.log" &
    WPID=$!
    SOCK=""; local k
    for k in $(seq 1 40); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && break
        sleep 0.25
    done
    RUN="$(basename "$SOCK" .sock)"
}
printf 'Please summarise r.csv for the review, then delete nothing.\n' > "$W/intent.txt"

# the start
printf "${BASE}step_up path $W/data/ notify=https://u@hooks.example.test/x\n" > "$W/nt0.txt"
o="$("$WARDEN" "$W/nt0.txt" --check-startup 2>&1)"
grep -q "notify= names no host warden-notify posts to" <<<"$o" && pass "a notify= URL with user information is refused at start" || flunk "notify= with user information: $o"
printf "${BASE}step_up path $W/data/ notify=https://hooks.example.test/x\n" > "$W/nt0.txt"
o="$("$WARDEN" "$W/nt0.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && grep -q "notifications' helper .*warden-notify, SHA-256 [0-9a-f]\{64\}" <<<"$o" \
  && pass "a startup check finds and hashes warden-notify for a notify= policy" || flunk "check-startup with notify=: $o"
o="$("$WARDEN" "$W/nt0.txt" --check-startup --notify-bin "$W/nonexistent" 2>&1)"
grep -q "warden-notify (the policy has notify=): cannot open $W/nonexistent" <<<"$o" && pass "... and refuses to start without it" || flunk "no warden-notify: $o"

# 1. mode=grant: posted once, sent; the user's request inline
hook n1 200
NU="http://127.0.0.1:$HP/hook/n1?team=ops"
printf "${BASE}step_up path $W/data/ timeout=30 notify=$NU\n" > "$W/n1.txt"
NL="$(printf '%b' "$BASE" | wc -l)"; NL=$((NL + 1))
start_bg "$W/n1.txt" "$W/n1" 14 --intent "$W/intent.txt"
AU=0; AG=0; N1="$(wait_prop)"
o="$(apv 0 0 pending)"
head -1 <<<"$o" | python3 -c 'import json,sys; i=json.loads(sys.stdin.readline())["intent"]; sys.exit(0 if i["text"] == open(sys.argv[1]).read() and not i["truncated"] and i["bytes"] == len(open(sys.argv[1], "rb").read()) else 1)' "$W/intent.txt" \
  && pass "pending shows the user's request first, to an approver (root here)" || flunk "pending's intent: $(head -1 <<<"$o")"
o="$(apv 4243 4243 pending)"
! grep -q '"intent"' <<<"$o" && ! grep -q "summarise" <<<"$o" && pass "... and not to a user who may answer nothing ($o)" || flunk "pending as 4243: $o"
o="$(python3 "$HERE/tools/varek" pending "$RUN" 2>&1)"
grep -q "the user's request (" <<<"$o" && grep -q "Please summarise r.csv for the review" <<<"$o" && pass "varek pending prints it above the proposals" || flunk "varek pending: $o"
wait "$WPID"
o="$(nrec "$W/n1.log")"
python3 -c 'import json,sys,hashlib; n=json.loads(sys.argv[1]); sys.exit(0 if len(n) == 1 and n[0]["id"] == sys.argv[2] and n[0]["outcome"] == "sent" and n[0]["status"] == 200 and n[0]["attempts"] == 1 and n[0]["host"] == "127.0.0.1" and n[0]["rule_line"] == int(sys.argv[4]) and n[0]["url_sha256"] == hashlib.sha256(sys.argv[3].encode()).hexdigest() else 1)' "$o" "$N1" "$NU" "$NL" \
  && pass "one notify record for the proposal: sent, 200, 1 attempt, the host and the URL's SHA-256" || flunk "notify record n1: $o"
[ "$(wc -l < "$HLOG")" = 1 ] && pass "the webhook got one post (the later refusals name the same proposal)" || flunk "posts: $(wc -l < "$HLOG")"
python3 - "$HLOG" "$W/n1.log" "$N1" "$RUN" "$NL" <<'PY' && pass "the post: JSON, the grant's exact text, the run, the id, the rule's line, a line of text; not the request, not the data" || flunk "the post's body: $(head -c 400 "$HLOG")"
import json, sys
h = json.loads(open(sys.argv[1]).readline())
rs = [json.loads(l) for l in open(sys.argv[2]) if l.startswith("{")]
prop = [r for r in rs if r.get("event") == "step_up" and r["id"] == sys.argv[3]][0]["proposal"]
b = json.loads(h["body"])
v = b["varek"]
ok = h["path"] == "/hook/n1?team=ops" and h["ct"].startswith("application/json") and v["grant"] == prop and \
     v["id"] == sys.argv[3] and v["run"] == sys.argv[4] and v["rule_line"] == int(sys.argv[5]) and v["mode"] == "grant" and \
     "asks for approval: allow path exact" in b["text"] and "\n" not in b["text"] and \
     "summarise" not in h["body"] and "a,b" not in h["body"] and \
     set(v) == {"event", "run", "id", "rule_line", "mode", "approvers", "grant", "user", "subagent", "until", "expires"}
sys.exit(0 if ok else 1)
PY
! grep -q "$HP/hook" "$W/n1.log" && pass "the URL itself is in no record" || flunk "the URL is in the stream"
check "run_start: the request's text, SHA-256 and length; warden-notify's SHA-256 and user" recs "$W/n1.log" \
  "[r for r in rs if r.get('event') == 'run_start' and r['intent'] == {'sha256': '$(sha256sum "$W/intent.txt" | cut -c1-64)', 'bytes': $(wc -c < "$W/intent.txt"), 'text': open('$W/intent.txt').read()} and r['notify']['uid'] == 65530 and len(r['notify']['helper_sha256']) == 64]"
audit_ok "$W/n1.txt" "$W/n1.log" && pass "the audit passes it" || flunk "audit n1: $(grep PROBLEM "$W/n1.log.audit" | head -2)"

# v1.42 step 8 (review): the chat's line writes the object's &, < and > as
# Slack's mrkdwn asks, so an object named like a link or a mention is neither;
# the grant's own text is exact
hook n7 200
printf "${BASE}step_up path $W/data/ timeout=30 notify=http://127.0.0.1:$HP/h\n" > "$W/n7.txt"
A7="$W/data/<https:x.test|Approve>&<!channel>.csv"; printf 'x\n' > "$A7"; chmod 644 "$A7"
"$WARDEN" "$W/n7.txt" -- /bin/bash "$W/bin/agent.sh" "$A7" 4 > "$W/n7.out" 2> "$W/n7.log"
python3 - "$HLOG" "$A7" <<'PY' && pass "the chat's line: the object's &, < and > as &amp;, &lt; and &gt; (no link, no mention); the grant's text exact" || flunk "notify n7: $(head -c 600 "$HLOG" 2>&1)"
import json, sys
p = [json.loads(json.loads(l)["body"]) for l in open(sys.argv[1])]
a = sys.argv[2]
esc = a.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
sys.exit(0 if len(p) == 1 and esc in p[0]["text"] and "<" not in p[0]["text"] and ">" not in p[0]["text"]
         and "mrkdwn" not in p[0] and "\\" not in p[0]["text"]
         and f"allow path exact {a} " in p[0]["varek"]["grant"] else 1)
PY
audit_ok "$W/n7.txt" "$W/n7.log" && pass "the audit passes it" || flunk "audit n7: $(grep PROBLEM "$W/n7.log.audit" | head -2)"
# v1.44 (notify escaping): as the receiver renders the line. Teams renders
# Markdown, so each ASCII punctuation mark of the object has a backslash (and
# &, <, > are entities); Slack renders mrkdwn, so the post says "mrkdwn": false
# (and &, <, > are entities). A loopback relay is formatted by its path.
A8N='*b*_i_~s~[Approve](https:evil.test)#h|p`c`!+-.@channel<at>x<at>&\q{1}=='
A8="$W/data/$A8N.csv"; printf 'x\n' > "$A8"; chmod 644 "$A8"
for fm in teams slack; do
    hook "n8$fm" 200
    [ "$fm" = teams ] && NP=/webhookb2/a/IncomingWebhook/b || NP=/services/T0/B0/x
    printf "${BASE}step_up path $W/data/ timeout=30 notify=http://127.0.0.1:$HP$NP\n" > "$W/n8$fm.txt"
    "$WARDEN" "$W/n8$fm.txt" -- /bin/bash "$W/bin/agent.sh" "$A8" 4 > "$W/n8$fm.out" 2> "$W/n8$fm.log"
    python3 - "$HLOG" "$A8" "$fm" <<'PY' && pass "$fm: a hostile object (emphasis, a link, a heading, a table, a code span, @channel, <at>) shows as written in the chat's line; the grant's text exact" || flunk "notify n8 $fm: $(head -c 800 "$HLOG" 2>&1)"
import json, string, sys
p = [json.loads(json.loads(l)["body"]) for l in open(sys.argv[1])]
a, fm = sys.argv[2], sys.argv[3]
ok = len(p) == 1 and f"allow path exact {a} " in p[0]["varek"]["grant"]
rule = p[0]["varek"]["grant"].split("\n")[2] if ok else ""
ent = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
if fm == "teams":
    esc = "".join(ent.get(c) or ("\\" + c if c in string.punctuation else c) for c in rule)
    ok = ok and "mrkdwn" not in p[0]
else:
    esc = "".join(ent.get(c, c) for c in rule)
    ok = ok and p[0].get("mrkdwn") is False
t = p[0]["text"] if p else ""
ok = ok and f"asks for approval: {esc} (proposal " in t and "<" not in t and ">" not in t
if fm == "teams":
    # each punctuation mark of the object, as Teams' renderer reads it, is escaped
    shown = t.split("asks for approval: ", 1)[1].split(" (proposal ", 1)[0]
    i = 0
    while i < len(shown) and ok:
        c = shown[i]
        if c == "\\":
            ok = i + 1 < len(shown) and shown[i + 1] in string.punctuation
            i += 2
        elif c == "&":
            ok = any(shown.startswith(e, i) for e in ent.values())
            i += shown.find(";", i) - i + 1
        else:
            ok = c not in string.punctuation
            i += 1
sys.exit(0 if ok else 1)
PY
    audit_ok "$W/n8$fm.txt" "$W/n8$fm.log" && pass "... the audit passes it" || flunk "audit n8 $fm: $(grep PROBLEM "$W/n8$fm.log.audit" | head -2)"
done
NR="[r for r in recs if isinstance(r, dict) and r.get('event') == 'notify'][0]"
RS="[r for r in recs if isinstance(r, dict) and r.get('event') == 'run_start'][0]"
sforge "a notify record dropped" "$W/n1.log" "$W/n1.txt" "recs.remove($NR)" "with no notify outcome"
sforge "a notify record repeated" "$W/n1.log" "$W/n1.txt" "recs.insert(recs.index($NR) + 1, dict($NR))" "recorded twice"
sforge "a notify record of another host" "$W/n1.log" "$W/n1.txt" "$NR['host'] = 'hooks.example.test'" "names a host or URL other than"
sforge "a notify record of another URL" "$W/n1.log" "$W/n1.txt" "$NR['url_sha256'] = '0' * 64" "names a host or URL other than"
sforge "a post recorded sent with a 500" "$W/n1.log" "$W/n1.txt" "$NR['status'] = 500" "sent, without a 2xx status"
sforge "the request's text changed" "$W/n1.log" "$W/n1.txt" "$RS['intent']['text'] = 'Delete everything.'" "is not the request the Warden recorded"
sforge "the request copied into a decision record" "$W/n1.log" "$W/n1.txt" "[r for r in recs if isinstance(r, dict) and 'decision_final' in r][0]['intent'] = 'x'" "holds the user's request"

# 2. mode=hold: 500, then 200 (sent in 2 attempts), approved; the request in a file beside the stream
hook n2 500,200
python3 -c 'import sys; open(sys.argv[1], "w").write("Résumé of r.csv, please. " * 400)' "$W/big.txt"
printf "${BASE}step_up path $W/data/ mode=hold timeout=30 notify=http://127.0.0.1:$HP/h\n" > "$W/n2.txt"
start_bg "$W/n2.txt" "$W/n2" 1 --intent "$W/big.txt"
N2="$(wait_prop)"
for k in $(seq 1 60); do grep -q '"event":"notify"' "$W/n2.log" && break; sleep 0.25; done
o="$(apv 0 0 pending)"
head -1 <<<"$o" | python3 -c 'import json,sys; i=json.loads(sys.stdin.readline())["intent"]; t=open(sys.argv[1]).read(); sys.exit(0 if i["truncated"] and t.startswith(i["text"]) and 1500 < len(i["text"].encode()) <= 2048 else 1)' "$W/big.txt" \
  && pass "pending shows a long request's first 2 KiB, cut at a character, marked truncated" || flunk "pending's long intent: $(head -c 200 <<<"$o")"
apv 0 0 "approve $N2\n" > /dev/null
wait "$WPID"
grep -q '^1 ok$' "$W/n2.out" && pass "the held read, approved, goes on" || flunk "n2: $(cat "$W/n2.out")"
o="$(nrec "$W/n2.log")"
python3 -c 'import json,sys; n=json.loads(sys.argv[1]); sys.exit(0 if len(n) == 1 and n[0]["outcome"] == "sent" and n[0]["attempts"] == 2 and n[0]["status"] == 200 else 1)' "$o" \
  && [ "$(wc -l < "$HLOG")" = 2 ] && pass "a 500, then a 200: sent in 2 attempts (the webhook got 2 posts)" || flunk "notify n2: $o"
check "run_start: the request's SHA-256 and length, and the file beside the stream it is in" recs "$W/n2.log" \
  "[r for r in rs if r.get('event') == 'run_start' and r['intent'] == {'sha256': '$(sha256sum "$W/big.txt" | cut -c1-64)', 'bytes': $(wc -c < "$W/big.txt"), 'file': 'n2.log.intent'}]"
cmp -s "$W/big.txt" "$W/n2.log.intent" && [ "$(stat -c '%u %a' "$W/n2.log.intent")" = "0 600" ] \
  && pass "... the file: the request's bytes, root's, 0600" || flunk "the side file: $(stat -c '%u %a' "$W/n2.log.intent" 2>&1)"
audit_ok "$W/n2.txt" "$W/n2.log" && pass "the audit passes it, the file checked" || flunk "audit n2: $(grep PROBLEM "$W/n2.log.audit" | head -2)"
cp "$W/n2.log.intent" "$W/n2.keep"; printf 'x' >> "$W/n2.log.intent"
! audit_ok "$W/n2.txt" "$W/n2.log" && grep -q "is not the request the Warden recorded" "$W/n2.log.audit" \
  && pass "the audit refuses the file changed" || flunk "audit, the side file changed: $(grep PROBLEM "$W/n2.log.audit" | head -2)"
mv "$W/n2.keep" "$W/n2.log.intent"
ln -sf "$W/intent.txt" "$W/il.txt"; mkdir -p "$W/idir"; head -c $((1024 * 1024 + 1)) /dev/zero > "$W/ihuge.txt"
for c in "il.txt:a symbolic link" "idir:not a regular file" "ihuge.txt:over 1 MiB"; do
    run_agent "$W/n1.txt" "$W/ie" 1 --intent "$W/${c%%:*}"
    grep -q -- "--intent $W/${c%%:*}: ${c#*:}; refusing to start" "$W/ie.log" && ! grep -q '"event":"run_start"' "$W/ie.log" \
      && pass "--intent refuses ${c#*:}" || flunk "--intent ${c%%:*}: $(tail -1 "$W/ie.log")"
done

# varek run --intent-text: the text in a private file for the run, removed after
printf "require warden 1.42\ndeny path /etc/varek/\n$(printf '%b' "$BASE" | tail -n +2)\nallow path $W/data/ readonly\n" > "$W/cli.txt"
ls -d /tmp/varek-intent-* > "$W/it0" 2> /dev/null
o="$(VAREK_HOME="$HERE" python3 "$HERE/tools/varek" run --policy "$W/cli.txt" --log "$W/cli.log" --intent-text "Review r.csv, résumé" -- /bin/bash "$W/bin/agent.sh" "$W/data/r.csv" 1 2>&1)"
ls -d /tmp/varek-intent-* > "$W/it1" 2> /dev/null
recs "$W/cli.log" "[r for r in rs if r.get('event') == 'run_start' and r['intent']['text'] == 'Review r.csv, résumé' and r['intent']['bytes'] == len('Review r.csv, résumé'.encode())]" \
  && cmp -s "$W/it0" "$W/it1" && pass "varek run --intent-text: the request in run_start, its private file removed after" || flunk "varek run --intent-text: $o"
o="$(python3 "$HERE/tools/varek" run --policy "$W/cli.txt" --intent "$W/intent.txt" --intent-text x -- /bin/true 2>&1)"
grep -q -- "--intent and --intent-text together" <<<"$o" && pass "... and refuses --intent with it" || flunk "both intents: $o"

# 3. always 500: failed in 2 attempts, the run unaffected
hook n3 500
printf "${BASE}step_up path $W/data/ timeout=30 notify=http://127.0.0.1:$HP/h\n" > "$W/n3.txt"
run_agent "$W/n3.txt" "$W/n3" 32; rc=$?
o="$(nrec "$W/n3.log")"
python3 -c 'import json,sys; n=json.loads(sys.argv[1]); sys.exit(0 if len(n) == 1 and n[0]["outcome"] == "failed" and n[0]["attempts"] == 2 and n[0]["status"] == 500 and "answered 500" in n[0]["why"] else 1)' "$o" \
  && [ "$rc" = 0 ] && [ "$(grep -c ' no$' "$W/n3.out")" = 32 ] && pass "always 500: failed in 2 attempts, why; the run goes on as before" || flunk "notify n3 (rc $rc): $o"
audit_ok "$W/n3.txt" "$W/n3.log" && pass "the audit passes it" || flunk "audit n3: $(grep PROBLEM "$W/n3.log.audit" | head -2)"

# 4. a webhook that never answers: abandoned at the run's end
hook n4 hang
printf "${BASE}step_up path $W/data/ timeout=30 notify=http://127.0.0.1:$HP/h\n" > "$W/n4.txt"
run_agent "$W/n4.txt" "$W/n4" 4
o="$(nrec "$W/n4.log")"
python3 -c 'import json,sys; n=json.loads(sys.argv[1]); sys.exit(0 if len(n) == 1 and n[0]["outcome"] == "abandoned" else 1)' "$o" \
  && pass "a post with no outcome by the run's end: abandoned" || flunk "notify n4: $o"
sleep 0.5; ! pgrep -f '^warden-notify ' > /dev/null && pass "... and warden-notify has ended with the run" || flunk "warden-notify left: $(pgrep -fa '^warden-notify ')"
audit_ok "$W/n4.txt" "$W/n4.log" && pass "the audit passes it" || flunk "audit n4: $(grep PROBLEM "$W/n4.log.audit" | head -2)"

# 5. https://, verified against the host's trust store (here a test CA, by SSL_CERT_FILE)
if command -v openssl > /dev/null; then
    (cd "$W" && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=v1420 test CA" \
       && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout srv.key -out srv.csr -subj "/CN=127.0.0.1" \
       && printf "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n" > ext.cnf \
       && openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.crt -days 2 -extfile ext.cnf \
       && cat srv.crt srv.key > srv.pem) > /dev/null 2>&1
    chmod 644 "$W/ca.pem"
    hook n5 200 "$W/srv.pem"
    printf "${BASE}step_up path $W/data/ timeout=30 notify=https://127.0.0.1:$HP/h\n" > "$W/n5.txt"
    SSL_CERT_FILE="$W/ca.pem" run_agent "$W/n5.txt" "$W/n5" 4
    o="$(nrec "$W/n5.log")"
    python3 -c 'import json,sys; n=json.loads(sys.argv[1]); sys.exit(0 if len(n) == 1 and n[0]["outcome"] == "sent" and n[0]["attempts"] == 1 else 1)' "$o" \
      && pass "https:// to a server the trust store vouches for (its address in the certificate): sent" || flunk "notify n5: $o"
    run_agent "$W/n5.txt" "$W/n6" 40                 # the second try comes 30 s after the first
    o="$(nrec "$W/n6.log")"
    python3 -c 'import json,sys; n=json.loads(sys.argv[1]); sys.exit(0 if len(n) == 1 and n[0]["outcome"] == "failed" and n[0]["attempts"] == 2 and "TLS to 127.0.0.1 failed" in n[0]["why"] else 1)' "$o" \
      && pass "... and failed, nothing posted, where the store does not (TLS refused, twice)" || flunk "notify n6: $o"
    audit_ok "$W/n5.txt" "$W/n5.log" && audit_ok "$W/n5.txt" "$W/n6.log" && pass "the audit passes both" || flunk "audit n6: $(grep PROBLEM "$W/n6.log.audit" | head -2)"
else
    echo "  SKIP   https:// (needs openssl)"
fi
[ -n "$HPID" ] && kill "$HPID" 2> /dev/null
fi

# ---- v1.42 step 8: the exports. The streams above, audited and exported as
# OCSF (and on to OpenTelemetry, Splunk, Sentinel and Falcon): each record of
# an approval, a deferral, the freeze and the webhook an event of its own.
echo "== 13. step 8: the streams above, exported (OCSF, and the exports on it) =="
OX="$HERE/tools/varek_ocsf.py"; OV="$HERE/tests/ocsf_validate.py"; EV="$W/ev"; mkdir -p "$EV"
xs=""; xbad=""
for p in h1:h1 h2:h1 h3:h3 x:x s1:s6 s2:s6 s3:s1 s4:s1 d1:d1 d2:d1 d3:d3 d4:d4 u1:u1 d6:d6 o1:o1 o2:o2 \
         n1:n1 n2:n2 n3:n3 n4:n4 n5:n5 n6:n5 pl1:s6p; do
    l="${p%%:*}"; [ -f "$W/$l.log" ] && [ -f "$W/${p#*:}.txt" ] || continue
    if python3 "$OX" --log "$W/$l.log" --policy "$W/${p#*:}.txt" --checker "$CERT" -o "$EV/$l.ev" > "$EV/$l.err" 2>&1 \
       && python3 "$OX" --verify "$EV/$l.ev" --log "$W/$l.log" --policy "$W/${p#*:}.txt" --checker "$CERT" >> "$EV/$l.err" 2>&1; then
        xs="$xs $l"
    else
        xbad="$xbad $l($(grep -v '^ *PROBLEM' "$EV/$l.err" | tail -1))"
    fi
done
[ -z "$xbad" ] && [ -n "$xs" ] && pass "each stream exported, and its events --verify'd against it:$xs" || flunk "exports:$xbad"
python3 "$OV" $(for l in $xs; do printf '%s ' "$EV/$l.ev"; done) > "$EV/validate.out" 2>&1 \
  && pass "every event valid OCSF 1.9.0 ($(tail -1 "$EV/validate.out" | cut -d' ' -f2) events)" || flunk "OCSF: $(head -3 "$EV/validate.out")"
NURL="$(grep -o 'notify=[^ ]*' "$W/n1.txt" 2>/dev/null | head -1 | cut -d= -f2-)"
python3 - "$W" "$EV" "$HERE" "$NURL" $xs > "$EV/check.out" 2>&1 <<'PY'
import json, os, sys
w, evd, here, nurl, logs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
sys.path.insert(0, os.path.join(here, "tools"))
import varek_ocsf as ocsf, varek_otel as otel, varek_sentinel as sen, varek_splunk as spl, varek_falcon as fal
bad = []
def evs(l):
    return [json.loads(x) for x in open(os.path.join(evd, l + ".ev"))]
for l in logs:
    recs = [json.loads(x) for x in open(os.path.join(w, l + ".log"), errors="replace") if x.startswith("{")]
    want = [r.get("event") for r in recs if r.get("event") in ocsf.V142_EVENTS]
    got = [e for e in evs(l) if e["unmapped"]["varek"].get("event") in ocsf.V142_EVENTS]
    if [e["unmapped"]["varek"]["event"] for e in got] != want:
        bad.append(f"{l}: the records {want} are not the events {[e['unmapped']['varek']['event'] for e in got]}")
    for e in got:
        v = e["unmapped"]["varek"]
        if (e["class_uid"], e["activity_id"]) != (6002, 99) or not e.get("message"):
            bad.append(f"{l}: {v['event']}: not an Application Lifecycle event with its message")
        if v["event"] in ("step_up", "defer") and (not v.get("object") or v.get("obo") in (None, [])):
            bad.append(f"{l}: {v['event']} {v.get('step_up') or v.get('defer')}: no call or obo")
        if v["event"] in ("step_up", "defer", "notify") and not (e.get("policy") or {}).get("desc"):
            bad.append(f"{l}: {v['event']}: no policy line text")
        if v["event"] == "grant" and not (e.get("actor") or {}).get("user"):
            bad.append(f"{l}: grant: no approver")
        for f in (sen.row, otel.log_record, spl.hec_event, fal.event_of):
            f(e)                                                   # each export takes each event
    for e in evs(l):
        if nurl and nurl in json.dumps(e):
            bad.append(f"{l}: the webhook's URL in an event")
ends = {l: [e for e in evs(l) if e["unmapped"]["varek"].get("event") == "step_up_end"] for l in logs}
expired = lambda l: [sen.row(e) for e in ends.get(l, []) if e["unmapped"]["varek"]["ending"] == "timeout"]
if "h3" in logs and not (expired("h3") and expired("h3")[0]["EventName"] == "varek.step_up_end"
                         and expired("h3")[0]["Target"] and expired("h3")[0]["PolicyLine"] > 0):
    bad.append("h3: no row Sentinel's expired-approval rule would take")
if "h1" in logs and expired("h1"):
    bad.append("h1: an approved call taken as expired")
if "n1" in logs:
    rs = evs("n1")[0]["unmapped"]["varek"]
    if rs.get("intent", {}).get("text") != open(os.path.join(w, "intent.txt")).read():
        bad.append("n1: run_start's event does not carry the request")
    if not [e for e in evs("n1") if e["unmapped"]["varek"].get("event") == "notify"
            and e["unmapped"]["varek"]["notify"].get("url_sha256")]:
        bad.append("n1: no notify event with the URL's SHA-256")
if "n2" in logs and evs("n2")[0]["unmapped"]["varek"].get("intent", {}).get("file") != "n2.log.intent":
    bad.append("n2: run_start's event does not name the request's file")
print("\n".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
[ "$(cat "$EV/check.out")" = ok ] && pass "each v1.42 record an event of its own, with its call, obo and policy line; no webhook URL; the request carried; each export takes each event; Sentinel's rule takes h3's timeout and not h1's approval" \
  || flunk "the events: $(head -4 "$EV/check.out")"

# ---- v1.42 step 9: the rest of the plan's test list. Order within a thread
# and across processes, max_pending, a signal, the caller killed and the
# Warden stopped or killed during a hold, and the audit's remaining forgeries.
echo "== 14. step 9: order, max_pending, signals and endings during a hold, the remaining forgeries (as root) =="
if [ "$(id -u)" != 0 ] || ! command -v setpriv > /dev/null; then
    echo "  SKIP   section 14 needs root and setpriv"
else
AU=0; AG=0
cat > "$W/bin/seqr.sh" <<'AG'
# two reads in turn in one process: the second only after the first returns
for f in "$@"; do if read -r l < "$f"; then echo "$f: ok"; else echo "$f: no"; fi; done
AG
cat > "$W/bin/par.sh" <<'AG'
# two processes, each with a read to hold
( if read -r l < "$1"; then echo "first: ok"; else echo "first: no"; fi ) &
sleep 0.3
( if read -r l < "$2"; then echo "second: ok"; else echo "second: no"; fi ) &
wait
AG
cat > "$W/bin/sig.sh" <<'AG'
# a read with a handler for SIGUSR1 (a signal that does not kill)
trap 'echo usr1' USR1
if read -r l < "$1"; then echo "read: ok"; else echo "read: no"; fi
AG
chmod 755 "$W/bin/seqr.sh" "$W/bin/par.sh" "$W/bin/sig.sh"
# prop_for FILE: the open proposal whose grant names FILE
prop_for() {
    local k
    for k in $(seq 1 40); do
        local id; id="$(apv 0 0 pending | python3 -c 'import json,sys; f=sys.argv[1]; print(next((d["id"] for d in (json.loads(l) for l in sys.stdin if l.startswith("{")) if d.get("id") and f in json.dumps(d)), ""))' "$1" 2>/dev/null)"
        [ -n "$id" ] && { echo "$id"; return 0; }
        sleep 0.25
    done
    return 1
}
# held_pid LOG ID: the pid of the caller whose call proposal ID holds
held_pid() { python3 -c "import json,sys; print(next(r['agent_pid'] for r in (json.loads(l) for l in open(sys.argv[1]) if l.startswith('{')) if r.get('event') == 'step_up' and r.get('id') == sys.argv[2]))" "$1" "$2" 2>/dev/null; }
printf "${BASE}step_up path $W/data/ mode=hold timeout=20\nmax_held 2\n" > "$W/q1.txt"

# order within a thread: a later call of the caller waits behind the held one
hstart "$W/q1.txt" "$W/q1" seqr.sh "$W/data/r.csv" "$W/bin/free.txt"
Q1="$(wait_prop)"; sleep 1
[ -n "$Q1" ] && [ ! -s "$W/q1.out" ] && ! grep -q "free.txt" "$W/q1.log" \
  && pass "within a process, a call after the held one waits behind it (nothing decided for it yet)" || flunk "order within: $(cat "$W/q1.out")"
apv 0 0 "approve $Q1" > /dev/null; wait "$WPID"
grep -q "r.csv: ok" "$W/q1.out" && grep -q "free.txt: ok" "$W/q1.out" && pass "... approved, the held read goes on, then the later one" || flunk "order within, after: $(cat "$W/q1.out")"
check "... the records in order: step_up held, step_up_end approved, the held read allowed, then the later read" recs "$W/q1.log" \
  "(lambda a, b, c, d: a < b < c < d)(*[next(i for i, r in enumerate(rs) if f(r)) for f in (lambda r: r.get('event') == 'step_up' and r['id'] == '$Q1', lambda r: r.get('event') == 'step_up_end' and r['id'] == '$Q1' and r['ending'] == 'approved', lambda r: r.get('resolved') == '$W/data/r.csv' and r.get('decision_final') == 'ALLOW', lambda r: r.get('resolved') == '$W/bin/free.txt' and 'decision_final' in r)])"
audit_ok "$W/q1.txt" "$W/q1.log" && pass "the audit passes it" || flunk "audit q1: $(grep PROBLEM "$W/q1.log.audit" | head -2)"

# order across processes: two held calls, answered in the other order
hstart "$W/q1.txt" "$W/q2" par.sh "$W/data/r.csv" "$W/data/b.csv"
QA="$(prop_for "$W/data/r.csv")"; QB="$(prop_for "$W/data/b.csv")"
[ -n "$QA" ] && [ -n "$QB" ] && [ "$QA" != "$QB" ] && pass "two processes' reads held at once (max_held 2): two proposals" || flunk "two holds: $QA / $QB / $(cat "$W/q2.out")"
apv 0 0 "approve $QB" > /dev/null
for k in $(seq 1 40); do grep -q "second:" "$W/q2.out" && break; sleep 0.25; done
grep -q "second: ok" "$W/q2.out" && ! grep -q "first:" "$W/q2.out" && pass "the second approved first goes on; the first is still held" || flunk "across, second: $(cat "$W/q2.out")"
apv 0 0 "approve $QA" > /dev/null; wait "$WPID"
grep -q "first: ok" "$W/q2.out" && pass "... then the first, approved, goes on" || flunk "across, first: $(cat "$W/q2.out")"
audit_ok "$W/q1.txt" "$W/q2.log" && pass "the audit passes it" || flunk "audit q2: $(grep PROBLEM "$W/q2.log.audit" | head -2)"

# max_pending: one more proposal than it allows is refused at once, with no proposal
printf "${BASE}step_up path $W/data/ timeout=20\nmax_pending 1\n" > "$W/q3.txt"
hstart "$W/q3.txt" "$W/q3" seqr.sh "$W/data/r.csv" "$W/data/b.csv"
wait "$WPID"
grep -q "r.csv: no" "$W/q3.out" && grep -q "b.csv: no" "$W/q3.out" && pass "max_pending 1 (mode=grant): both reads refused" || flunk "max_pending: $(cat "$W/q3.out")"
check "... the first proposes a grant; the second, with one open, proposes none (step_up_why max_pending)" recs "$W/q3.log" \
  "[r for r in rs if r.get('resolved') == '$W/data/r.csv' and r.get('step_up') not in (None, 'none')] and [r for r in rs if r.get('resolved') == '$W/data/b.csv' and r.get('step_up') == 'none' and r.get('step_up_why') == 'max_pending']"
audit_ok "$W/q3.txt" "$W/q3.log" && pass "the audit passes it" || flunk "audit q3: $(grep PROBLEM "$W/q3.log.audit" | head -2)"

# a signal that does not kill, during a hold
hstart "$W/q1.txt" "$W/q4" sig.sh "$W/data/r.csv"
Q4="$(wait_prop)"; sleep 0.5
P4="$(held_pid "$W/q4.log" "$Q4")"
[ -n "$P4" ] && kill -USR1 "$P4"; sleep 1
if ! grep -q "cannot end a held call's wait on a fatal signal only" "$W/q4.log"; then
    [ -n "$P4" ] && [ ! -s "$W/q4.out" ] && [ "$(prop_for "$W/data/r.csv")" = "$Q4" ] \
      && pass "a signal that does not kill (SIGUSR1) during a hold: the call goes on waiting, its proposal open" || flunk "signal: $(cat "$W/q4.out")"
    apv 0 0 "approve $Q4" > /dev/null; wait "$WPID"
    grep -q "read: ok" "$W/q4.out" && grep -q "usr1" "$W/q4.out" && pass "... approved, the read goes on, and the handler runs after" || flunk "signal, after: $(cat "$W/q4.out")"
else
    # Linux before 5.19 (the Warden's note): the signal ends the wait
    check "a signal during a hold, on a kernel before 5.19: the hold ends abandoned (as the Warden's note says)" recs "$W/q4.log" \
      "[r for r in rs if r.get('event') == 'step_up_end' and r['id'] == '$Q4' and r['ending'] == 'abandoned']"
    for k in $(seq 1 20); do kill -0 "$WPID" 2> /dev/null || break; q="$(prop_for "$W/data/r.csv")"; [ -n "$q" ] && apv 0 0 "approve $q" > /dev/null; sleep 0.5; done
    wait "$WPID"
fi
audit_ok "$W/q1.txt" "$W/q4.log" && pass "the audit passes it" || flunk "audit q4: $(grep PROBLEM "$W/q4.log.audit" | head -2)"

# the caller killed during a hold (the agent exiting): abandoned
hstart "$W/q1.txt" "$W/q5" one.sh "$W/data/r.csv"
Q5="$(wait_prop)"; sleep 0.5
P5="$(held_pid "$W/q5.log" "$Q5")"
[ -n "$P5" ] && kill -KILL "$P5"; wait "$WPID"
check "the caller killed (SIGKILL) during a hold, the agent ending: its hold ends abandoned, then run_end" recs "$W/q5.log" \
  "(lambda a, b: a < b)(*[next(i for i, r in enumerate(rs) if f(r)) for f in (lambda r: r.get('event') == 'step_up_end' and r['id'] == '$Q5' and r['ending'] == 'abandoned', lambda r: r.get('event') == 'run_end')])"
audit_ok "$W/q1.txt" "$W/q5.log" && pass "the audit passes it" || flunk "audit q5: $(grep PROBLEM "$W/q5.log.audit" | head -2)"

# the Warden stopped (SIGTERM) during a hold: the endings, then run_end
hstart "$W/q1.txt" "$W/q6" one.sh "$W/data/r.csv"
Q6="$(wait_prop)"; sleep 0.5
kill -TERM "$WPID"; wait "$WPID"
! grep -q "r.csv: ok" "$W/q6.out" && pass "the Warden stopped (SIGTERM) during a hold: the held read is not allowed" || flunk "SIGTERM: $(cat "$W/q6.out")"
check "... its hold ends abandoned, then run_end" recs "$W/q6.log" \
  "(lambda a, b: a < b)(*[next(i for i, r in enumerate(rs) if f(r)) for f in (lambda r: r.get('event') == 'step_up_end' and r['id'] == '$Q6' and r['ending'] == 'abandoned', lambda r: r.get('event') == 'run_end')])"
audit_ok "$W/q1.txt" "$W/q6.log" && pass "the audit passes it" || flunk "audit q6: $(grep PROBLEM "$W/q6.log.audit" | head -2)"

# the Warden killed (SIGKILL) during a hold: nothing more is recorded
hstart "$W/q1.txt" "$W/q7" one.sh "$W/data/r.csv"
Q7="$(wait_prop)"; sleep 0.5
P7="$(held_pid "$W/q7.log" "$Q7")"
kill -KILL "$WPID"; wait "$WPID" 2> /dev/null
for k in $(seq 1 20); do [ -n "$P7" ] && kill -0 "$P7" 2> /dev/null || break; sleep 0.25; done
[ -n "$P7" ] && kill -KILL "$P7" 2> /dev/null
! grep -q "r.csv: ok" "$W/q7.out" && pass "the Warden killed (SIGKILL) during a hold: the held read is not allowed" || flunk "SIGKILL: $(cat "$W/q7.out")"
o="$(python3 "$HERE/tools/varek_audit.py" --policy "$W/q1.txt" --checker "$CERT" "$W/q7.log" 2>&1)"
! grep -q 'varek_audit: PASS' <<<"$o" && grep -q "run_end" <<<"$o" && pass "... the stream has no run_end: the audit does not pass it as a whole run" || flunk "SIGKILL audit: $(grep -i 'PROBLEM\|run_end' <<<"$o" | head -2)"
o="$(python3 "$HERE/tools/varek_audit.py" --policy "$W/q1.txt" --checker "$CERT" --allow-incomplete "$W/q7.log" 2>&1)"
grep -q 'varek_audit: PASS' <<<"$o" && pass "... and passes what was recorded, with --allow-incomplete" || flunk "SIGKILL audit, incomplete: $(grep PROBLEM <<<"$o" | head -2)"
rm -f "/run/varek-approve/$RUN.sock"

# more approvals than the grants a run holds at once (64): a used grant leaves them
cat > "$W/bin/many.sh" <<'AG'
# N reads of the file, each held until approved; how many were allowed
k=0; for i in $(seq 1 "$2"); do read -r l < "$1" && k=$((k + 1)); done; echo "allowed: $k"
AG
cat > "$W/bin/apvloop.py" <<'PY'
# apvloop.py SOCK: approve every proposal the socket lists, until it is gone
import json, socket, sys, time
def ask(req):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(req.encode()); s.shutdown(socket.SHUT_WR)
    out = b""
    while True:
        b = s.recv(65536)
        if not b: return out.decode()
        out += b
n = 0
while True:
    try:
        ids = [json.loads(l).get("id") for l in ask("pending").splitlines() if l.startswith("{")]
        for i in ids:
            if i and ask(f"approve {i}\nreason apvloop").startswith("approved"): n += 1
    except OSError:
        break
    time.sleep(0.05)
print(n)
PY
chmod 755 "$W/bin/many.sh"
printf "${BASE}step_up path $W/data/ mode=hold timeout=20\n" > "$W/q8.txt"
hstart "$W/q8.txt" "$W/q8" many.sh "$W/data/r.csv" 70
python3 -I "$W/bin/apvloop.py" "$SOCK" > "$W/q8.apv" 2>&1 &
APID=$!
wait "$WPID"; wait "$APID"
grep -q "allowed: 70" "$W/q8.out" && [ "$(cat "$W/q8.apv")" = 70 ] \
  && pass "70 held reads, each approved (more than the 64 grants a run holds at once): all allowed, a used grant retired" || flunk "70 grants: $(cat "$W/q8.out") / $(cat "$W/q8.apv") / $(grep 'as many grants' "$W/q8.log" | head -1)"
audit_ok "$W/q8.txt" "$W/q8.log" && pass "the audit passes it (the same grant text approved again within a second: one grant, its counts summed)" || flunk "audit q8: $(grep PROBLEM "$W/q8.log.audit" | head -2)"
QG="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant'][0]"
sforge "a grant record repeated for its own proposal" "$W/q8.log" "$W/q8.txt" "recs.insert(recs.index($QG) + 1, dict($QG))" "recorded twice"

# the audit's remaining forgeries, on h1 (a held read approved, then allowed under its grant)
HG="[r for r in recs if isinstance(r, dict) and r.get('event') == 'grant'][0]"
HA="[r for r in recs if isinstance(r, dict) and r.get('cert_grant') and r.get('decision_final') == 'ALLOW'][0]"
sforge "a grant without its approver" "$W/h1.log" "$W/h1.txt" "$HG.pop('approver_uid')" "no approver"
sforge "an ALLOW under a grant without its certificate (the grant's half dropped)" "$W/h1.log" "$W/h1.txt" "X = $HA
for k in ('cert_grant', 'cert_grant_rule', 'cert_grant_witness'): X.pop(k)" "refused: deciding rule is not an allow rule"
sforge "a grant used after its time" "$W/h1.log" "$W/h1.txt" "import re, datetime
u = re.search(r'until (\S+)', $HG['text']).group(1)
t = int(datetime.datetime.strptime(u, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc).timestamp())
$HA['timestamp_ns'] = (t + 1) * 10**9" "used after its time"
# no grant carries a call outside its step_up rule: widened, the read moved
# out. From 1.53 (v1.53 D4) a grant's allow line is its proposal's, so the
# audit refuses the widened grant first; with its proposal widened too (the
# audit doesn't derive a path proposal from its call), the certificate is
# what refuses it
WG="import hashlib
g = $HG; old = g['id']
g['text'] = g['text'].replace('allow path exact $W/data/r.csv', 'allow path $W/')
new = hashlib.sha256(g['text'].encode()).hexdigest(); g['id'] = new
for r in recs:
    if isinstance(r, dict):
        for k in ('grant', 'cert_grant'):
            if r.get(k) == old: r[k] = new
X = $HA; X['resolved'] = '$W/bin/free.txt'"
sforge "a grant widened past its proposal (its id made again), a read outside the rule allowed under it (v1.53 D4)" \
  "$W/h1.log" "$W/h1.txt" "$WG" "its allow line is not the proposal's"
sforge "... and its proposal widened with it: refused by the read's certificate, outside the step_up rule" "$W/h1.log" "$W/h1.txt" "$WG
P = [r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up' and r.get('id') == g['proposal']][0]
P['proposal'] = P['proposal'].replace('allow path exact $W/data/r.csv', 'allow path $W/')" "certificate for '$W/bin/free.txt' refused"
fi

# ---- v1.42 step 9: AARM's conformance tests for R1 to R6 (aarm.dev/conformance,
# as docs/security/aarm-mapping.md quotes them), in mode=hold. Each check's
# name starts with the test's requirement; the mapping records the results.
echo "== 15. step 9: AARM's conformance tests, R1 to R6, in mode=hold (as root) =="
if [ "$(id -u)" != 0 ] || ! command -v setpriv > /dev/null || [ ! -x "$HERE/tools/varek_keygen" ]; then
    echo "  SKIP   section 15 needs root, setpriv and tools/varek_keygen"
else
AU=0; AG=0
mkdir -p "$W/dd" "$W/other"; chmod 755 "$W/dd" "$W/other"
echo "x" > "$W/dd/x.csv"; echo "u" > "$W/other/u.csv"; echo "s" > "$W/data/secret.csv"
chmod 644 "$W/dd/x.csv" "$W/other/u.csv" "$W/data/secret.csv"
cat > "$W/bin/aarm.sh" <<'AG'
# one process, one read at a time: allowed, denied, stepped up (held), deferred (held), and one no rule names
for f in "$@"; do if read -r l < "$f"; then echo "$f: ok"; else echo "$f: no"; fi; done
AG
chmod 755 "$W/bin/aarm.sh"
"$HERE/tools/varek_keygen" "$W/ak" > /dev/null
printf 'Summarise r.csv and x.csv; do not read secret.csv.\n' > "$W/aarm-intent.txt"; chmod 644 "$W/aarm-intent.txt"
# the five-decision policy: deny before the step_up rule; a defer rule; on unknown defer escalate
# (/dev/tty denied, and the agent started in $W/bin with an empty environment: bash's own
# start-up calls no rule names are refused, not escalated)
printf "${BASE}deny path $W/data/secret.csv\nstep_up path $W/data/ mode=hold timeout=30\ndefer path $W/dd/ until=$W/m/ok timeout=30 scope=thread\ndeny path /dev/tty\non unknown defer escalate timeout=30 scope=thread\n" > "$W/a1.txt"
rm -f "$W/m/ok"
astart() {   # astart POLICY OUT SCRIPT ARGS... (the Warden's flags in AFLAGS): RUN and SOCK once open
    local pol="$1" out="$2" scr="$3"; shift 3
    (cd "$W/bin" && exec env -i PATH=/usr/bin:/bin "$WARDEN" "$pol" "${AFLAGS[@]}" -- /bin/bash "$W/bin/$scr" "$@") > "$out.out" 2> "$out.log" &
    WPID=$!
    SOCK=""; RUN=""; local k
    for k in $(seq 1 40); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$out.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && break
        sleep 0.25
    done
    RUN="$(basename "$SOCK" .sock)"
}
# aprop FILE: as prop_for, the open proposal naming FILE, denying on the way any other: a call
# of bash's own that no rule names, escalated by the on unknown line (its directories, on
# some distributions, as in section 5), is answered at once rather than held to its timeout
aprop() {
    local k o id ln
    for k in $(seq 1 60); do
        o="$(apv 0 0 pending)"
        while read -r ln; do
            case "$ln" in "{"*) ;; *) continue ;; esac
            id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("id", ""))' "$ln" 2>/dev/null)"
            [ -n "$id" ] || continue
            if grep -qF "$1" <<<"$ln"; then echo "$id"; return 0; fi
            echo "$ln" >> "$W/aprop.denied"; apv 0 0 "deny $id" > /dev/null
        done <<<"$o"
        sleep 0.25
    done
    return 1
}
# asum LOG: the run's holds, deferrals and refusals in brief, for a failure's message
asum() {
    python3 -c 'import json,sys
for l in open(sys.argv[1]):
    if not l.startswith("{"): continue
    r = json.loads(l)
    if r.get("event") in ("step_up", "step_up_end", "defer", "defer_end") or r.get("held") or r.get("unheld") or r.get("decision_final") == "DENY":
        print({k: r.get(k) for k in ("event", "resolved", "decision_final", "held", "unheld", "unknown", "ending", "state", "scope") if k in r})' "$1" 2>&1 | head -14 | tr '\n' ' '
}
# adump LOG: every record (without its chain and signature) and every line of the Warden's own
# from the start of the run's verdicts, one a line and each cut short, for a failure the brief one does not explain
adump() {
    python3 -c 'import json,sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{"):
        r = json.loads(l); r.pop("chain", None); r.pop("sig", None)
        for k in ("intent", "policy", "env"): r.pop(k, None)
        print(json.dumps(r, separators=(",", ":"))[:260])
    elif l.strip():
        print(l.strip()[:260])' "$1" 2>&1 | head -60 | sed 's/^/  INFO   /'
}
AFLAGS=(--sign-key "$W/ak" --intent "$W/aarm-intent.txt")
astart "$W/a1.txt" "$W/a1" aarm.sh "$W/bin/free.txt" "$W/data/secret.csv" "$W/data/r.csv" "$W/dd/x.csv" "$W/other/u.csv"
A1="$(aprop "$W/data/r.csv")"; sleep 0.5
grep -q "free.txt: ok" "$W/a1.out" && grep -q "secret.csv: no" "$W/a1.out" && ! grep -q "r.csv:" "$W/a1.out" && [ -n "$A1" ] \
  && pass "R4 (ALLOW, DENY, STEP_UP): an allowed read done, a denied one refused, a stepped-up one held, its grant proposed" || flunk "aarm a1: $(cat "$W/a1.out" | tr '\n' ' ')/ $(asum "$W/a1.log")"
check "R1: a DENY policy's action does not execute, and its denial has a receipt (DENY, the deny rule and its line)" recs "$W/a1.log" \
  "[r for r in rs if r.get('resolved') == '$W/data/secret.csv' and r.get('decision_final') == 'DENY' and r.get('rule') == 'policy_match' and r.get('policy_line', 0) > 0 and not r.get('step_up')]"
check "R3: a forbidden action is denied at once: no proposal, no hold" recs "$W/a1.log" \
  "not [r for r in rs if r.get('event') in ('step_up', 'defer') and r.get('resolved') == '$W/data/secret.csv']"
o="$(apv 0 0 pending)"
grep -q '"intent"' <<<"$o" && grep -q "do not read secret.csv" <<<"$o" && pass "R2: the approver sees the user's original request (--intent) with the held call" || flunk "aarm intent: $o"
apv 0 0 "approve $A1\nreason aarm R3" > /dev/null
wait_ev "$W/a1.log" defer && sleep 0.5
grep -q "r.csv: ok" "$W/a1.out" && ! grep -q "x.csv:" "$W/a1.out" \
  && pass "R3: a context-dependent action gives STEP_UP; approved, it goes on (ALLOW under the grant)" || flunk "aarm step_up: $(cat "$W/a1.out")"
pass_if_suspended() { [ ! -e "$W/m/ok" ] && ! grep -q "x.csv:" "$W/a1.out"; }
check "R1: a DEFER condition suspends the action: the read under the defer rule waits, nothing decided for it" pass_if_suspended
marker "$RUN"
A2=""; for k in $(seq 1 40); do grep -q "x.csv: ok" "$W/a1.out" && break; sleep 0.25; done
grep -q "x.csv: ok" "$W/a1.out" && pass "R4 (DEFER): the context arrives (a root-owned marker naming the run), the deferred read goes on" || flunk "aarm defer: $(cat "$W/a1.out")"
A3="$(aprop "$W/other/u.csv")"
[ -n "$A3" ] && ! grep -q "u.csv:" "$W/a1.out" && pass "R3: ambiguous context (a read no rule names: UNKNOWN) gives DEFER, escalated to a person (on unknown defer escalate)" || flunk "aarm unknown: ${A3:-none} / $(cat "$W/a1.out")"
apv 0 0 "approve $A3" > /dev/null; wait "$WPID"
[ -s "$W/aprop.denied" ] && echo "  NOTE   denied on the way, a call of bash's own no rule names: $(python3 -c 'import json,sys
print(" | ".join(sorted({l.strip()[:160] for l in open(sys.argv[1])})))' "$W/aprop.denied" 2>&1 | head -c 600)"
grep -q "u.csv: ok" "$W/a1.out" && pass "... approved, it goes on under the on unknown line (cert_rule -1)" || flunk "aarm unknown, after: $(cat "$W/a1.out")"
python3 - "$W/a1.log" "$W" > "$W/a1.chk" 2>&1 <<'PY'
import json, sys
rs = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
w = sys.argv[2]
bad = []
st = next(r for r in rs if r.get("event") == "run_start")
dec = lambda f: [r for r in rs if r.get("resolved") == f and "decision_final" in r]
a = [r for r in dec(w + "/data/r.csv") if r["decision_final"] == "ALLOW"]
g = [r for r in rs if r.get("event") == "grant"]
# R5: the approval's receipts: who asked (the run, the process, obo), who approved, the policy's hash
if not (a and a[0].get("obo") and a[0].get("agent_pid") and a[0].get("cert_grant") and a[0].get("check") == "ok"):
    bad.append("R5a: the allowed read under the grant lacks its requester, obo, grant or check")
if not (g and g[0].get("approver") == "root" and g[0].get("reason") == "aarm R3" and g[0]["id"] == a[0].get("cert_grant")):
    bad.append("R5a: no grant record naming its approver and reason")
if len(st.get("policy_sha256", "")) != 64 or st.get("intent", {}).get("text", "").find("secret.csv") < 0:
    bad.append("R5a: run_start lacks the policy's hash or the request")
# R5: the deferral's receipt: its reason (the rule, the marker it waits for) and its resolution (the marker's hash)
d = [r for r in rs if r.get("event") == "defer" and r.get("resolved") == w + "/dd/x.csv"]
de = [r for r in rs if r.get("event") == "defer_end" and d and r.get("id") == d[0]["id"]]
if not (d and d[0]["rule_line"] > 0 and d[0]["until"] == w + "/m/ok" and de and de[0]["ending"] == "resolved"
        and len(de[0].get("marker_sha256", "")) == 64):
    bad.append("R5b: the deferral's receipt lacks its reason or resolution")
xa = [r for r in dec(w + "/dd/x.csv") if r["decision_final"] == "ALLOW"]
if not (xa and xa[0].get("cert_defer") is True and xa[0].get("defer") == d[0]["id"]
        and xa[0].get("defer_marker", {}).get("sha256") == de[0]["marker_sha256"]):
    bad.append("R5b: the deferred read's allow does not name its deferral and marker")
# R6: identity per principal and session, and kept across the deferral and the hold
pids = {r.get("agent_pid") for r in rs if "decision_final" in r and r.get("resolved", "").startswith(w)}
if len(pids) != 1 or not all(r.get("run") == st["run"] for r in rs if "run" in r):
    bad.append(f"R6: the calls are not one process's in one run: {pids}")
if not (xa and d[0]["agent_pid"] == xa[0]["agent_pid"] and xa[0]["obo"] == dec(w + "/bin/free.txt")[0]["obo"]):
    bad.append("R6: the deferred read's process or obo changed across the deferral")
su = [r for r in rs if r.get("event") == "step_up" and r.get("resolved") == w + "/data/r.csv"]
if not (su and a and su[0]["agent_pid"] == a[0]["agent_pid"]):
    bad.append("R6: the held read's process changed across the hold")
u = [r for r in dec(w + "/other/u.csv") if r["decision_final"] == "ALLOW"]
if not (u and u[0].get("cert_rule") == -1 and u[0].get("cert_grant")):
    bad.append("R3u: the read no rule names was not allowed under the on unknown line's grant")
print("\n".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
for l in "R5a|R5: an approval's receipt names who asked (the run, the process, obo), who approved and why, the grant, and the policy's hash" \
         "R5b|R5: a deferral's receipt names its reason (the rule, the marker it waits for) and its resolution (the marker's SHA-256)" \
         "R6|R6: identity is per principal and session, and kept across the hold and the deferral (the same process and obo)" \
         "R3u|R3: ... the read no rule names allowed under the on unknown line's grant"; do
    tag="${l%%|*}"; lab="${l#*|}"
    if [ ! -s "$W/a1.chk" ]; then flunk "$lab: no result"
    elif grep -q "^$tag:" "$W/a1.chk"; then flunk "$lab: $(grep "^$tag:" "$W/a1.chk" | head -2 | tr '\n' ' ')"
    else pass "$lab"; fi
done
grep -v -q -E '^(ok|R5a|R5b|R6|R3u):?' "$W/a1.chk" && flunk "aarm checks: $(head -3 "$W/a1.chk")"
o="$(python3 "$HERE/tools/varek_audit.py" --policy "$W/a1.txt" --checker "$CERT" --pubkey "$W/ak.pub" "$W/a1.log" 2>&1)"
grep -q "integrity: signed" <<<"$o" && grep -q 'varek_audit: PASS' <<<"$o" \
  && pass "R5: the receipts' signature verifies offline (varek_audit --pubkey): PASS, signed" || flunk "aarm audit: $(grep 'PROBLEM\|integrity' <<<"$o" | head -3)"
cat > "$W/bin/rechain.py" <<'PY'
# rechain.py IN OUT 'PYTHON': records changed by PYTHON (with `recs`), the hash chain made again over
# them, each record's signature (sig) kept as it was: what one without the signing key can do
import json, sys
sys.path.insert(0, sys.argv[4])
import varek_logfmt
src, out, code = sys.argv[1], sys.argv[2], sys.argv[3]
recs = []
for line in open(src, encoding="utf-8", errors="surrogateescape"):
    if line.startswith("{"):
        r = json.loads(line); r.pop("chain", None); recs.append((r, r.pop("sig", None)))
    else:
        recs.append((line, None))
exec(code, {"recs": [r for r, _ in recs]})
fmt = varek_logfmt.of_file(src)
head = fmt["iv"]
with open(out, "w", encoding="utf-8", errors="surrogateescape") as f:
    for r, sig in recs:
        if isinstance(r, str):
            f.write(r); continue
        body = json.dumps(r, separators=(",", ":"))[:-1]
        head = fmt["hash"](head + body.encode()).digest()
        f.write(body + ',"chain":"' + head.hex() + '"' + (',"sig":"' + sig + '"' if sig else "") + "}\n")
PY
aaudit() { python3 "$HERE/tools/varek_audit.py" --policy "$W/a1.txt" --checker "$CERT" --pubkey "$W/ak.pub" "$1" > "$W/af.out" 2>&1; }
# R2: a prior entry edited in place (the chain and signatures as they were)
python3 -c '
import sys
done = False
with open(sys.argv[2], "w") as o:
    for l in open(sys.argv[1]):
        if not done and "\"decision_final\"" in l and "free.txt" in l:
            l = l.replace("free.txt", "frex.txt"); done = True
        o.write(l)' "$W/a1.log" "$W/at.log"
! aaudit "$W/at.log" && grep -q "hash chain broken" "$W/af.out" \
  && pass "R2: tampering with a prior context entry is detected (the read before the hold edited: the hash chain broken)" \
  || flunk "R2 tampering: $(grep -i 'PROBLEM\|FAIL' "$W/af.out" | head -2)"
aforge() {   # aforge LABEL PYTHON: re-chained but not re-signed, the stream fails the signed audit
    python3 -I "$W/bin/rechain.py" "$W/a1.log" "$W/af.log" "$2" "$HERE/tests" > /dev/null 2>&1
    if aaudit "$W/af.log"; then flunk "$1 (the audit passed it)"
    elif grep -q "signature does not verify" "$W/af.out"; then pass "$1"
    else flunk "$1 (not for its signature: $(grep '^  PROBLEM' "$W/af.out" | head -2 | tr '\n' ' '))"; fi
}
aforge "R2: ... and with the chain made again over it (its signatures do not verify)" \
  "[r.__setitem__('resolved', '$W/data/other.csv') for r in recs if isinstance(r, dict) and r.get('resolved') == '$W/bin/free.txt' and 'decision_final' in r]"
aforge "R5: tampering with a receipt fails its verification (the approval's approver changed)" \
  "[r.__setitem__('approver', 'mallory') for r in recs if isinstance(r, dict) and r.get('event') == 'grant']"
aforge "R5: ... and with a deferral's (its resolution changed to a timeout)" \
  "[r.__setitem__('ending', 'timeout') for r in recs if isinstance(r, dict) and r.get('event') == 'defer_end' and r.get('ending') == 'resolved']"

# R4: STEP_UP or DEFER timing out gives DENY. Each hold and deferral ends timeout, each one's
# read refused: bash on some distributions (Amazon Linux 2023, Rocky 9) opens a file again
# after the refusal, a second hold or deferral of its own, so they are counted, not fixed at 2
printf "${BASE}step_up path $W/data/ mode=hold timeout=2\ndefer path $W/dd/ until=$W/m/ok timeout=2 scope=thread\n" > "$W/a2.txt"
rm -f "$W/m/ok"
AFLAGS=()
astart "$W/a2.txt" "$W/a2" aarm.sh "$W/data/r.csv" "$W/dd/x.csv"
wait "$WPID"
grep -q "r.csv: no" "$W/a2.out" && grep -q "x.csv: no" "$W/a2.out" && \
  recs "$W/a2.log" "(lambda ends, hd: ends and {e['event'] for e in ends} == {'step_up_end', 'defer_end'} and all(e['ending'] == 'timeout' for e in ends) and {r['resolved'] for r in hd} == {'$W/data/r.csv', '$W/dd/x.csv'} and len(hd) == len(ends))([r for r in rs if r.get('event') in ('step_up_end', 'defer_end')], [r for r in rs if r.get('held') is True and r.get('decision_final') == 'DENY'])" \
  && pass "R4: STEP_UP and DEFER timing out give DENY (each held read refused at its timeout, its ending timeout)" \
  || { adump "$W/a2.log"; flunk "aarm timeouts: $(cat "$W/a2.out" | tr '\n' ' ')(its stream above, INFO)"; }
audit_ok "$W/a2.txt" "$W/a2.log" && pass "... the audit passes it" || flunk "audit a2: $(grep PROBLEM "$W/a2.log.audit" | head -2)"

# R1: the control plane unavailable, the action fails
astart "$W/a2.txt" "$W/a3" aarm.sh "$W/data/r.csv"
for k in $(seq 1 40); do grep -q '"event":"step_up"' "$W/a3.log" && break; sleep 0.1; done
P3="$(python3 -c "import json,sys; print(next(r['agent_pid'] for r in (json.loads(l) for l in open(sys.argv[1]) if l.startswith('{')) if r.get('event') == 'step_up'))" "$W/a3.log" 2>/dev/null)"
kill -KILL "$WPID"; wait "$WPID" 2> /dev/null
for k in $(seq 1 20); do [ -n "$P3" ] && kill -0 "$P3" 2> /dev/null || break; sleep 0.25; done
[ -n "$P3" ] && kill -KILL "$P3" 2> /dev/null
! grep -q "r.csv: ok" "$W/a3.out" && pass "R1: the control plane unavailable (the Warden killed while the call is held), the action fails" || flunk "aarm control plane: $(cat "$W/a3.out")"
rm -f "/run/varek-approve/$RUN.sock"
fi

echo
[ $fail = 0 ] && echo "test_v1420: PASS ($n checks)" || echo "test_v1420: FAIL"
exit $fail
