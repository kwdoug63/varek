#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1530.sh — VAREK v1.53.0: an approval binds an argument its rule
# doesn't decide on (docs/security/v1.53-bind.md).
#
#   1. the grammar (D1, D2, D7): the Warden reports 1.53.0 or later,
#      require warden 1.53 loads and 1.59 is refused (1.58 from v1.58.0);
#      `arg P bind` read alike by both parsers on step_up and defer
#      tools/call rules; refused by both before
#      1.53, on allow and deny rules, on a pointer named twice and as a
#      ninth matcher; the Warden loads a policy that binds, its two readings
#      agreeing;
#   2. decisions unchanged (D3, D5) and
#   3. proposals and grants (D3, D4), in the procedure and the checker:
#      tests/v1530_bind.py (its own header lists them); and live, under a
#      Warden (root): a call under a rule that binds is refused with a
#      proposal naming the bound value; D4: an approval leaving the bound
#      pointer out, naming another value or another object is refused, one
#      with the proposal's allow line and an earlier until accepted; the call
#      is allowed once under its grant, another value refused and proposed
#      with its own, an absent one proposed absent (a call with no arguments
#      too, its object written with the bound pointer absent); an object as
#      the bound value refused with no proposal; the server gets exactly the
#      approved calls. D4 for a path is test_v1420.sh's, for an argument a
#      rule decides on test_v1480.sh's, joined approvals test_v1510.sh's;
#   5. the audit (D8, D4): it passes the live run, and fails it with a
#      proposal's bound pointer left out, and with a grant whose allow line
#      leaves out what its proposal binds (the call within the grant);
#   4. lint (D5): v1.51.1's note isn't printed for a bound pointer; under
#      1.53 its hint says to bind, under 1.51 it is 1.51.1's byte for byte;
#      neither changes the summary or the exit status;
#   6. the covering lines (D9): after each DEAD warning, which stays byte for
#      byte, lint names the earlier lines that decide the rule's actions
#      first: on v1.52's examples, by the trie and the automaton searches,
#      on flags and on a host wildcard; two lines when two cover it; not a line that overlaps it
#      only where a still-earlier line decides; "(and perhaps others: not
#      decided)" past the budget; none, with the reason, for a rule that
#      holds on nothing; analyze's decided_by and decided_by_complete, on
#      DEAD rules only; the Warden's load summary unchanged.
#
#   test_v1530.sh VDP_CHECK VDP_CERT_CHECK WARDEN
set -u
VDP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
CERT="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
WARDEN="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d)"
fail=0 n=0
pass()  { printf '  PASS   %s\n' "$1"; n=$((n + 1)); }
flunk() { printf '  FAIL   %s\n' "$1"; fail=1; n=$((n + 1)); }
trap '[ -n "${KEEP:-}" ] && echo "kept $OUT" || rm -rf "$OUT"' EXIT
H='proxy inspect\nallow host t.example:443\n'
U='https://t.example/mcp'
S="step_up mcp $U tools/call send"
pol() { printf "require warden $2\n$H$3" > "$OUT/$1.txt"; }
# both NAME VERSION BODY WANT: read alike by both parsers (WANT 0) or refused by both (WANT 2, and its words)
both() {
    pol "$1" "$2" "$3"
    local a b; a="$("$VDP" "$OUT/$1.txt" lint 2>&1)"; local ra=$?
    b="$("$CERT" "$OUT/$1.txt" args 2>&1)"; local rb=$?
    if [ "$4" = 0 ]; then
        [ "$ra" = 0 ] && [ "$rb" = 0 ] && [ "$("$VDP" "$OUT/$1.txt" args)" = "$b" ]
    else
        [ "$ra" = 2 ] && [ "$rb" != 0 ] && { [ -z "${5:-}" ] || grep -qF -- "$5" <<<"$a"; }
    fi
}

echo "== 1. the grammar =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 53, 0) else 1)' "$v" &&
  pass "the Warden reports 1.53.0 or later" || flunk "version: $v"
both g153 1.53 'allow path /usr/ readonly\n' 0 && pass "require warden 1.53 loads" || flunk "require warden 1.53"
both g159 1.59 'allow path /usr/ readonly\n' 2 "requires Warden 1.59; this is 1.58" &&
  pass "require warden 1.59 is refused (the grammar is 1.53 or later: 1.58 from v1.58.0)" || flunk "require warden 1.59: $(lint 2>&1)"
both s 1.53 "$S arg /amount range 1..500 arg /recipient bind arg /cc bind mode=hold\n" 0 &&
  grep -q $'arg\t4\t/recipient\tbind' <<<"$("$CERT" "$OUT/s.txt" args)" &&
  pass "bind on a step_up rule, beside a matcher: read alike by both parsers" || flunk "step_up bind: $("$VDP" "$OUT/s.txt" lint 2>&1)"
both d 1.53 "defer mcp $U tools/call send arg /recipient bind until=/run/varek/ok escalate\n" 0 &&
  pass "... on a defer rule (its escalation proposes a grant)" || flunk "defer bind: $("$VDP" "$OUT/d.txt" lint 2>&1)"
both o 1.53 "$S arg /recipient bind only\n" 0 && pass "... with only" || flunk "bind only: $("$VDP" "$OUT/o.txt" lint 2>&1)"
both r152 1.52 "$S arg /recipient bind\n" 2 "bind needs \`require warden 1.53\` before it" &&
  pass "refused by both before 1.53" || flunk "bind under 1.52: $("$VDP" "$OUT/r152.txt" lint 2>&1)"
both al 1.53 "allow mcp $U tools/call send arg /recipient bind\n" 2 "on step_up and defer rules only" &&
  pass "refused by both on an allow rule (D2: no approval is proposed there)" || flunk "allow bind: $("$VDP" "$OUT/al.txt" lint 2>&1)"
both de 1.53 "deny mcp $U tools/call send arg /recipient bind\n" 2 "on step_up and defer rules only" &&
  pass "... and on a deny rule" || flunk "deny bind: $("$VDP" "$OUT/de.txt" lint 2>&1)"
both tw 1.53 "$S arg /recipient prefix \"a\" arg /recipient bind\n" 2 "a pointer is named once a rule" &&
  pass "... on a pointer the rule decides on (named once; deciding on it binds it)" || flunk "twice: $("$VDP" "$OUT/tw.txt" lint 2>&1)"
both n9 1.53 "$S arg /a bind arg /b bind arg /c bind arg /d bind arg /e bind arg /f bind arg /g bind arg /h bind arg /i bind\n" 2 \
  "at most 8 arg matchers a rule" && pass "... as a ninth matcher (bindings count toward the 8)" || flunk "ninth: $("$VDP" "$OUT/n9.txt" lint 2>&1)"
both bv 1.53 "$S arg /recipient bind \"x\"\n" 2 && pass "... with a value after it (bind takes none)" || flunk "bind value: $("$VDP" "$OUT/bv.txt" lint 2>&1)"
pol w 1.53 "$S arg /amount range 1..500 arg /recipient bind mode=hold\nallow path /usr/ readonly\n"
o="$("$WARDEN" "$OUT/w.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && ! grep -q "read this rule differently" <<<"$o" &&
  pass "the Warden loads a policy that binds, its two readings agreeing" || flunk "the Warden: $o"

echo "== 2, 3. decisions unchanged; proposals and grants =="
mkdir -p "$OUT/py"
o="$(python3 "$HERE/tests/v1530_bind.py" "$VDP" "$CERT" "$OUT/py" 2>&1)"
while read -r l; do
    case "$l" in PASS\ *) pass "${l#PASS }";; FAIL\ *) flunk "${l#FAIL }";; *) flunk "v1530_bind.py: $l";; esac
done <<<"$o"

echo "== 3, live. proposals and approvals under a Warden (D3, D4) =="
WP="$HERE/warden-proxy"
WS="$HERE/warden-secrets"
if [ "$(id -u)" != 0 ] || [ ! -x "$WP" ] || [ ! -x "$WS" ] || ! command -v openssl > /dev/null; then
    echo "  SKIP   the live part (needs root, warden-proxy, warden-secrets and openssl)"
else
    X="$(mktemp -d /tmp/varek_v1530.XXXXXX)"; chmod 755 "$X"
    SRV=""
    trap 'kill $SRV 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $OUT $X" || rm -rf "$OUT" "$X"' EXIT
    HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
    PS=$(python3 "$HERE/tests/free_port.py")
    ( cd "$X" &&
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tca.key -out tca.pem -days 2 \
          -subj "/CN=VAREK v1.53 test root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" &&
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout s.key -out s.csr -subj "/CN=omcp.example.com" &&
      printf 'subjectAltName=DNS:omcp.example.com\nextendedKeyUsage=serverAuth\n' > s.ext &&
      openssl x509 -req -in s.csr -CA tca.pem -CAkey tca.key -CAcreateserial -out s.pem -days 1 -extfile s.ext ) > "$OUT/certs.log" 2>&1
    cat "$(python3 -c 'import ssl; print(ssl.get_default_verify_paths().openssl_cafile)')" "$X/tca.pem" > "$X/bundle.pem"
    chmod 644 "$X"/*.pem
    TOKV="omcp-token-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf '%s\n' "$TOKV" > "$X/tok"; chmod 600 "$X/tok"
    python3 "$HERE/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS" --token "$TOKV" --log "$OUT/got.jsonl" \
        --tls "$X/s.pem" "$X/s.key" > "$OUT/srv.log" 2>&1 &
    SRV=$!
    DP=$(python3 "$HERE/tests/free_port.py")
    printf '{"omcp.example.com": {"ttl": 30, "a": ["%s"]}}\n' "$HOSTIP" > "$OUT/zone.json"
    python3 "$HERE/tests/dns_test_server.py" --port "$DP" --zone "$OUT/zone.json" --log "$OUT/q.log" --ready "$OUT/ready" > /dev/null 2>&1 &
    SRV="$SRV $!"
    for _ in $(seq 50); do
        [ -e "$OUT/ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $PS), 0.2)" 2>/dev/null && break
        sleep 0.1
    done
    cp "$HERE/tests/v1480_args_agent.py" "$X/agent.py"; chmod 644 "$X/agent.py"
    LU="https://omcp.example.com:$PS/mcp/app1"
    LP="$OUT/live.policy"
    {
        printf 'require warden 1.53\nproxy on\nproxy ports 80 %s\ncredential tok from file:%s/tok\n' "$PS" "$X"
        printf 'mcp gateway %s\nallow host omcp.example.com:%s\n' "$LU" "$PS"
        printf 'allow mcp %s initialize credential=tok\n' "$LU"
        printf 'allow mcp %s notifications/initialized credential=tok\n' "$LU"
        printf 'step_up mcp %s tools/call mail-* arg /subject prefix "r" arg /to bind credential=tok mode=grant timeout=120\n' "$LU"
        printf 'step_up mcp %s tools/call ping arg /id bind credential=tok mode=grant timeout=120\n' "$LU"
        printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ld.so.cache readonly\n'
        printf 'allow path exact %s/agent.py readonly\nallow path exact %s/calls.json readonly\n' "$X" "$X"
    } > "$LP"
    python3 - "$X/calls.json" <<'PY'
import json, sys
A = json.dumps({"subject": "re", "to": "a@x.example"})
B = json.dumps({"subject": "re", "to": "b@x.example"})
calls = [["send_a", "mail-send", A], ["WAIT", "approved_a", None],
         ["send_a2", "mail-send", A], ["send_a3", "mail-send", A],
         ["send_b", "mail-send", B],
         ["send_none", "mail-send", json.dumps({"subject": "re"})],
         ["send_obj", "mail-send", json.dumps({"subject": "re", "to": {"a": 1}})],
         ["ping_none", "ping", None],
         ["WAIT", "approved_b", None],
         ["send_b2", "mail-send", B], ["send_b3", "mail-send", B]]
json.dump(calls, open(sys.argv[1], "w"))
PY
    chmod 644 "$X/calls.json"
    cat > "$OUT/apv.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode())
s.shutdown(socket.SHUT_WR)
o = b""
while True:
    b = s.recv(65536)
    if not b:
        break
    o += b
sys.stdout.write(o.decode())
PY
    said() { grep "^CALL $1 " "$OUT/b.out" | grep -q "$2"; }
    check() { if "${@:2}"; then pass "$1"; else flunk "$1"; fi; }
    apv() { python3 -I "$OUT/apv.py" "$SOCK" "$(printf '%b' "$1")"; }
    apvr() { python3 -I "$OUT/apv.py" "$SOCK" "$1"; }
    props() { apv pending | python3 -c 'import json,sys; print(json.dumps([json.loads(l) for l in sys.stdin if l.startswith("{") and "\"id\"" in l]))'; }
    # prop PROPS WORDS FIELD: the open proposal whose text holds WORDS, its FIELD
    prop() { python3 -c '
import json, sys
p = [x for x in json.loads(sys.argv[1]) if sys.argv[2] in x["proposal"]]
print(p[0][sys.argv[3]] if len(p) == 1 else "")' "$1" "$2" "$3" 2>/dev/null; }
    mkfifo "$OUT/fifo"
    env -i PATH=/usr/bin:/bin timeout 180 "$WARDEN" "$LP" --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/agent.py" "$X/calls.json" < "$OUT/fifo" > "$OUT/b.out" 2> "$OUT/b.log" &
    WPID=$!
    exec 7> "$OUT/fifo"
    SOCK=""
    for _ in $(seq 60); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$OUT/b.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && grep -q "^CALL send_a " "$OUT/b.out" && break
        sleep 0.25
    done
    P1="$(props)"
    LA="allow mcp $LU tools/call mail-send arg /subject =\"re\" arg /to =\"a@x.example\""
    check "a call under a rule that binds /to: refused at once (mode=grant), with a proposal" said send_a "HTTP/1.1 403 Forbidden"
    ID1="$(prop "$P1" "$LA" id)"
    [ -n "$ID1" ] && pass "... its allow line names the bound value: $LA" || flunk "proposal: $P1"
    PT="$(prop "$P1" "$LA" proposal)"
    o="$(apvr "approve $ID1"$'\n'"$(sed '3s| arg /to ="a@x.example"||' <<<"$PT")")"
    grep -q "refused: wider than the proposal: its allow line is not the proposal's" <<<"$o" &&
      pass "D4: an approval that leaves the bound pointer out is refused, wider than the proposal" || flunk "bound pointer left out: $o"
    o="$(apvr "approve $ID1"$'\n'"$(sed '3s|="a@x.example"|="b@x.example"|' <<<"$PT")")"
    grep -q "refused: wider than the proposal: its allow line is not the proposal's" <<<"$o" &&
      pass "... and one that names another value (b@x.example)" || flunk "another value: $o"
    o="$(apvr "approve $ID1"$'\n'"$(sed '3s|tools/call mail-send|tools/call mail-other|' <<<"$PT")")"
    grep -q "refused: wider than the proposal: its allow line is not the proposal's" <<<"$o" &&
      pass "... and one that names another object (mail-other, which the rule's mail-* also holds on)" || flunk "another object: $o"
    o="$(apv "approve $ID1\nreason test_v1530")"
    grep -q "^approved [0-9a-f]\{64\}$" <<<"$o" && pass "approved as proposed" || flunk "approve: $o"
    echo go >&7
    for _ in $(seq 60); do grep -q "^WAIT approved_b " "$OUT/b.out" && break; sleep 0.25; done
    check "the same call again: allowed under the grant" said send_a2 "HTTP/1.1 200 OK"
    check "... once (count 1)" said send_a3 "HTTP/1.1 403 Forbidden"
    check "another value at the bound pointer (b@x.example): refused" said send_b "HTTP/1.1 403 Forbidden"
    P2="$(props)"
    LB="allow mcp $LU tools/call mail-send arg /subject =\"re\" arg /to =\"b@x.example\""
    IDB="$(prop "$P2" "$LB" id)"
    [ -n "$IDB" ] && pass "... and proposed with its own value" || flunk "no proposal for b: $P2"
    [ -n "$(prop "$P2" "$LU tools/call mail-send arg /subject =\"re\" arg /to absent" id)" ] &&
      pass "the bound pointer absent: proposed with arg /to absent" || flunk "no proposal for absent: $P2"
    # the Warden writes the bound pointer into every call's object (D3), so a
    # call with no arguments member is read as {} and its grant binds the
    # absence; the object with no arguments part is section 3's, in the procedure
    [ -n "$(prop "$P2" "$LU tools/call ping arg /id absent" id)" ] &&
      pass "a call with no arguments (ping, its rule binding /id alone): proposed with arg /id absent" || flunk "no proposal for ping: $P2"
    TB="$(prop "$P2" "$LB" proposal)"
    UB="$(sed -n 's/^until //p' <<<"$TB")"
    UL="$(date -u -d "$UB - 30 seconds" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"
    o="$(apvr "approve $IDB"$'\n'"$(sed "s|^until .*|until $UL|" <<<"$TB")")"
    [ -n "$UB" ] && [ -n "$UL" ] && grep -q "^approved [0-9a-f]\{64\}$" <<<"$o" &&
      pass "D4: an approval with the proposal's allow line and an earlier until is accepted (narrowed, not widened)" ||
      flunk "narrowed approval: until $UB -> $UL: $o"
    echo go >&7
    exec 7>&-
    wait "$WPID"
    check "its value under its grant (b@x.example): allowed" said send_b2 "HTTP/1.1 200 OK"
    check "... once" said send_b3 "HTTP/1.1 403 Forbidden"
    brec() { python3 - "$OUT/b.log" "$1" <<'PY'
import json, sys
R = [json.loads(l[l.index("{"):]) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
M = [r for r in R if r.get("action") == "net.mcp" and r.get("mcp_method") == "tools/call"]
sys.exit(0 if eval(sys.argv[2], {"json": json, "R": R, "M": M}) else 1)
PY
    }
    check "a bound value no literal can be (an object): refused, no proposal, the record says why" brec \
      "[(r['decision_final'], r.get('step_up'), bool(r.get('step_up_why'))) for r in M if r.get('mcp_name') == 'mail-send'][5] == ('DENY', 'none', True)"
    check "the server got exactly the two approved calls" python3 - "$OUT/got.jsonl" <<'PY'
import json, sys
C = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
C = [r for r in C if r.get("method") == "tools/call"]
sys.exit(0 if [r["arguments"]["to"] for r in C] == ["a@x.example", "b@x.example"] else 1)
PY

    echo "== 5. the audit (D4, D8) =="
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$LP" --checker "$CERT" "$OUT/b.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" &&
      pass "the audit passes the run: each proposal names its bound values, each grant has its proposal's allow line" ||
      flunk "audit: $(grep -E 'PROBLEM|FAIL' <<<"$o" | head -4)"
    # bforge LABEL PYTHON WORDS: the audit fails the forged stream, for its own reason
    bforge() {
        (cd "$HERE/tests" && python3 v1270_forge.py "$OUT/b.log" "$OUT/fb.log" "$2") > /dev/null 2>&1
        if python3 "$HERE/tools/varek_audit.py" --policy "$LP" --checker "$CERT" "$OUT/fb.log" > "$OUT/fb.out" 2>&1; then
            flunk "forged: $1 (the audit passed it)"
        elif grep -qF -- "$3" "$OUT/fb.out"; then pass "forged: $1"
        else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$OUT/fb.out" | head -2 | tr '\n' ' '))"; fi
    }
    SU="[r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up' and 'a@x.example' in r.get('proposal', '')][0]"
    bforge "a proposal with its bound pointer left out" \
      "$SU['proposal'] = $SU['proposal'].replace(' arg /to =\"a@x.example\"', '')" \
      "step_up $ID1: its grant does not name the call's arguments"
    # the first grant's text without its bound pointer, its id (the text's
    # SHA-256) changed in the records that name it: the call under it is
    # within it, so the D4 check alone refuses it
    bforge "a grant whose allow line leaves out the bound pointer its proposal names (D4)" "
import hashlib
g = [r for r in recs if isinstance(r, dict) and r.get('event') == 'grant'][0]
old = g['id']
g['text'] = g['text'].replace(' arg /to =\"a@x.example\"', '')
g['id'] = hashlib.sha256(g['text'].encode()).hexdigest()
for r in recs:
    if isinstance(r, dict):
        for k in ('grant', 'cert_grant'):
            if r.get(k) == old:
                r[k] = g['id']" \
      "approves $ID1, and its allow line is not the proposal's"
fi

echo "== 4. lint =="
D="deny mcp $U tools/call send arg /recipient prefix \"evil\"\n"
pol l1 1.53 "$S arg /amount range 1..500 arg /recipient bind\n$D"
o="$("$VDP" "$OUT/l1.txt" lint 2>&1)"; r=$?
! grep -q "note:" <<<"$o" && [ "$r" = 0 ] && grep -q "3 rules, 0 can never fire$" <<<"$o" &&
  pass "a pointer the step_up rule binds: no note (v1.51.1's), the summary and exit as before" || flunk "bound: $o"
pol l2 1.53 "$S arg /amount range 1..500\n$D"
o="$("$VDP" "$OUT/l2.txt" lint 2>&1)"; r=$?
grep -qF "l2.txt:4: note: an approval under this step_up rule can't bind /recipient, which line 5 decides on; to let it, add arg /recipient bind to this rule (it binds the value without deciding on it)" <<<"$o" &&
  [ "$r" = 0 ] && grep -q "3 rules, 0 can never fire$" <<<"$o" &&
  pass "left out under 1.53: the note's hint says to bind it; the summary and exit unchanged" || flunk "hint 1.53: $o"
pol l3 1.51 "$S arg /amount range 1..500\n$D"
o="$("$VDP" "$OUT/l3.txt" lint 2>&1)"
grep -qF "l3.txt:4: note: an approval under this step_up rule can't bind /recipient, which line 5 decides on; to let it, name /recipient on this rule (as line 5 matches it: arg /recipient prefix \"\" holds on any string)" <<<"$o" &&
  pass "... under 1.51, where bind can't be written: 1.51.1's note, byte for byte" || flunk "hint 1.51: $o"
pol l4 1.53 "$S arg /recipient bind\nstep_up mcp $U tools/call send arg /amount range 1..9\n$D"
o="$("$VDP" "$OUT/l4.txt" lint 2>&1)"
grep -qF "l4.txt:5: note: an approval under this step_up rule can't bind /recipient, which line 6 decides on;" <<<"$o" &&
  ! grep -q "l4.txt:5: note:.*line 4" <<<"$o" &&
  pass "another rule's bind is not a decision: the note names the rule that decides (line 6), not the one that binds" ||
  flunk "bind elsewhere: $o"

echo "== 6. the covering lines (D9) =="
# cover NAME LINE WANT: lint's second line for DEAD rule LINE, after "NAME.txt:LINE: "
cover() {
    local o; o="$("$VDP" "$OUT/$1.txt" lint 2>&1)"
    if [ "$(grep -c "^$OUT/$1.txt:$2: " <<<"$o")" = 2 ] &&
       grep -A1 "^$OUT/$1.txt:$2: .* can never fire (every action it matches is decided by an earlier rule, or it matches no string within the length bound)$" <<<"$o" |
         tail -1 | grep -qxF "$OUT/$1.txt:$2: $3"; then
        pass "$1: line $2: $3"
    else
        flunk "$1: line $2: want '$3', got: $(grep "^$OUT/$1.txt:$2: " <<<"$o")"
    fi
}
H2="require warden 1.51\n$H"
# v1.52's examples (test_v1520.sh)
printf "$H2""deny mcp $U tools/call fs_write arg /path prefix \"/etc\"\nstep_up mcp $U tools/call fs_write arg /path prefix \"/etc/hosts\"\nallow mcp $U tools/call search arg /limit range 1..50\ndeny mcp $U tools/call search arg /limit range 10..20\nallow mcp $U tools/call opt arg /opts absent arg /opts/force =true\n" > "$OUT/why.txt"
cover why 5 "decided first by line 4"
cover why 7 "decided first by line 6"
cover why 8 "decided first by no line: it matches no action within the length bound"
printf "$H2""deny mcp $U tools/call s arg /x absent\nallow mcp $U tools/call s arg /x absent\n" > "$OUT/abs.txt"
cover abs 5 "decided first by line 4"
printf "$H2""deny mcp $U tools/call w arg /p prefix \"/srv\"\nallow mcp $U tools/call w arg /p glob \"/srv/**\"\n" > "$OUT/glob.txt"
cover glob 5 "decided first by line 4"
printf "$H2""deny mcp $U tools/call s arg /a =1 only\nallow mcp $U tools/call s arg /a =1 only\n" > "$OUT/only.txt"
cover only 5 "decided first by line 4"
printf "$H2""allow mcp $U tools/call s arg /x drop arg /y set 1\nallow mcp $U tools/call s arg /x =1\n" > "$OUT/drop.txt"
cover drop 5 "decided first by line 4"
printf "$H2""deny mcp $U tools/call s arg /x prefix \"\"\nallow mcp $U tools/call s\ndeny mcp $U tools/call t\nallow mcp $U tools/call t arg /x =1\n" > "$OUT/d3.txt"
cover d3 7 "decided first by line 6"
printf "$H2""deny mcp $U tools/call s arg /a/b =1\nallow mcp $U tools/call s arg /a =3 arg /a/b =1\n" > "$OUT/nest.txt"
cover nest 5 "decided first by no line: it matches no action within the length bound"
# two lines cover it: arguments, and paths by flags
printf "$H2""allow mcp $U tools/call s arg /n range 1..10\ndeny mcp $U tools/call s arg /n range 11..50\nstep_up mcp $U tools/call s arg /n range 5..40\n" > "$OUT/cov.txt"
cover cov 6 "decided first by lines 4, 5"
printf "$H2""deny mcp $U tools/call s arg /m =\"a\"\ndeny mcp $U tools/call s arg /m =\"b\"\nallow mcp $U tools/call s arg /m in [\"a\",\"b\"]\n" > "$OUT/in.txt"
cover in 6 "decided first by lines 4, 5"
printf "allow path /data/ readonly\ndeny path /data/\nallow path /data/f\n" > "$OUT/flags.txt"
cover flags 3 "decided first by lines 1, 2"
# a line that overlaps it only where a still-earlier line decides: not named
printf "$H2""allow mcp $U tools/call s arg /n range 1..10\ndeny mcp $U tools/call s arg /n range 1..10\ndeny mcp $U tools/call s arg /n range 11..50\nstep_up mcp $U tools/call s arg /n range 5..40\n" > "$OUT/still.txt"
cover still 5 "decided first by line 4"
cover still 7 "decided first by lines 4, 6"
printf "allow path /usr/ readonly\nallow path /usr/lib/ readonly\ndeny path /usr/lib/x readonly\n" > "$OUT/trie.txt"
cover trie 3 "decided first by line 1"
printf "deny path glob /tmp/*.sh\nallow path glob /tmp/**\nallow path glob /tmp/a*.sh readonly\n" > "$OUT/auto.txt"
cover auto 3 "decided first by line 1"
# hosts (the trie, with a wildcard): a name's port and a wildcard's suffix
# meet on the strings reachability reads, so line 1 is named too
printf "require warden 1.25\nallow host example.com\ndeny host *.example.com\ndeny host *.a.example.com:80\n" > "$OUT/host.txt"
cover host 4 "decided first by lines 2, 3"
# past the budget (test_v1520.sh's construction): a rule DEAD under a line
# without arguments, after a line the same as it whose search hits the budget
python3 - "$OUT/budget.txt" "$U" <<'EOF'
import itertools, sys
out, U = sys.argv[1], sys.argv[2]
L = ["require warden 1.51\nproxy inspect\nallow host t.example:443\n"]
for k in range(30):
    L.append(f'deny mcp {U} tools/call s arg /x glob "v{k}*" arg /y prefix "v{k}"\n')
for c in itertools.product([0, 1], repeat=5):
    L.append(f"deny mcp {U} tools/call s " + " ".join(f"arg /p{k} ={v}" for k, v in enumerate(c)) + "\n")
B = f'allow mcp {U} tools/call s arg /x glob "v*" arg /y glob "v*" ' + " ".join(f"arg /p{k} range 0..1" for k in range(5)) + "\n"
open(out, "w").write("".join(L + [B, f"deny mcp {U} tools/call s\n", B]))
EOF
o="$("$VDP" "$OUT/budget.txt" lint 2>&1)"
grep -q "budget.txt:68: decided first by lines 4, 5, .*, 65 (and perhaps others: not decided)$" <<<"$o" &&
  grep -q "budget.txt:66: reachability not decided (the search over the arguments hit its budget)" <<<"$o" &&
  [ "$(tail -1 <<<"$o")" = "$OUT/budget.txt: 66 rules, 21 can never fire, 1 not decided" ] &&
  pass "past the budget: '(and perhaps others: not decided)'; the summary counts as before" ||
  flunk "budget: $(grep 'budget.txt:6[68]' <<<"$o")"
# analyze: decided_by on DEAD rules only, as line numbers
keys() {
    "$VDP" "$OUT/$1.txt" analyze | python3 -c '
import json, sys
for l in sys.stdin:
    d = json.loads(l)
    if d["line"] == int(sys.argv[1]) or ("decided_by" in d and d["reach"] != "DEAD"):
        print(d["reach"], d.get("decided_by"), d.get("decided_by_complete"))' "$2"
}
[ "$(keys cov 6)" = "DEAD [4, 5] True" ] && [ "$(keys still 7)" = "DEAD [4, 6] True" ] &&
  [ "$(keys why 8)" = "DEAD [] True" ] && [ "$(keys why 4)" = "REACHABLE None None" ] &&
  [ "$(keys budget 68 | cut -c1-14)" = "DEAD [4, 5, 6," ] && [ "$(keys budget 68 | awk '{print $NF}')" = False ] &&
  [ "$(keys budget 66)" = "UNKNOWN None None" ] &&
  pass "analyze: decided_by (lines) and decided_by_complete on DEAD rules only" ||
  flunk "analyze: $(keys cov 6) / $(keys why 8) / $(keys budget 68 | tail -c 40)"
o="$("$WARDEN" "$OUT/cov.txt" -- /bin/true 2>&1)"
grep -q "loaded policy .* with 4 rules (1 can never fire)" <<<"$o" && ! grep -q "decided first" <<<"$o" &&
  pass "the Warden's load messages unchanged" || flunk "load: $(grep -i 'loaded\|decided' <<<"$o")"

echo
[ "$fail" = 0 ] && echo "test_v1530: PASS ($n checks)" || echo "test_v1530: FAIL"
exit "$fail"
