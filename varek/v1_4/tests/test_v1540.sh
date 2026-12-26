#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1540.sh — VAREK v1.54.0: one argument compared with another, and an
# argument compared with the time (docs/security/v1.54-arg-compare.md).
#
#   1. the grammar (D1, D3, D5, D8): the Warden reports 1.54.0 or later,
#      require warden 1.54 loads and 1.59 is refused (1.58 from v1.58.0); arg P OP Q and before, after
#      and within read alike by both parsers, on every verb; refused by both
#      before 1.54, P compared with itself, Q not a pointer, OP with no Q,
#      another word, a bound past 3650 days, in another unit or with a
#      leading zero, within's bounds reversed, a pointer named twice (but
#      one =LITERAL with one time matcher), a ninth matcher, drop or set on a
#      pointer a comparison or time matcher reads (either order), and on the
#      `on unknown` line; the Warden loads a policy that compares, its two
#      readings agreeing;
#   2. comparisons (D2), 3. time (D3, D4, D9) and 4. proposals and grants
#      (D6), in the procedure and the checker: tests/v1540_compare.py (its
#      own header lists them); and live, under a Warden (root): two times
#      compared as instants across offsets, two integers as numbers, an
#      integer and a string not ordered; a time inside within's bounds
#      allowed, past them or not a time refused; @now in the object exactly
#      for a tool whose rules compare with the time, equal to the record's
#      time in whole seconds; an object for a tool without the new matchers
#      as before (no @now); a held call's proposal copying its time matcher;
#      an approval dropping it refused; a held call approved while its time
#      holds allowed, one approved after its bound passed refused (decided
#      again at its release, with the release's time); the server gets
#      exactly the allowed calls;
#   lint (D5, D7): "reachability not decided" with each reason, an earlier
#      rule that compares; a DEAD rule that compares stays DEAD, its
#      covering lines not decided; the deny note; rules without the new
#      matchers as in 1.53.
#
#   test_v1540.sh VDP_CHECK VDP_CERT_CHECK WARDEN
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
A="allow mcp $U tools/call x"
pol() { printf "require warden $2\n$H$3" > "$OUT/$1.txt"; }
# both NAME VERSION BODY WANT [WORDS]: read alike by both parsers (WANT 0) or refused by both (WANT 2, and its words)
both() {
    pol "$1" "$2" "$3"
    local a b; a="$("$VDP" "$OUT/$1.txt" args 2>&1)"; local ra=$?
    b="$("$CERT" "$OUT/$1.txt" args 2>&1)"; local rb=$?
    if [ "$4" = 0 ]; then
        [ "$ra" = 0 ] && [ "$rb" = 0 ] && [ "$a" = "$b" ]
    else
        [ "$ra" = 2 ] && [ "$rb" != 0 ] && { [ -z "${5:-}" ] || grep -qF -- "$5" <<<"$a"; }
    fi
}
lint() { "$VDP" "$OUT/$1.txt" lint 2>&1; }

echo "== 1. the grammar =="
v="$(NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$HERE/tools/varek" version 2>&1)"
python3 -c 'import re,sys; m=re.search(r"VAREK Warden  (\d+)\.(\d+)\.(\d+)", sys.argv[1]); sys.exit(0 if m and tuple(map(int, m.groups())) >= (1, 54, 0) else 1)' "$v" &&
  pass "the Warden reports 1.54.0 or later" || flunk "version: $v"
both g154 1.54 'allow path /usr/ readonly\n' 0 && pass "require warden 1.54 loads" || flunk "require warden 1.54"
both g159 1.59 'allow path /usr/ readonly\n' 2 "requires Warden 1.59; this is 1.58" &&
  pass "require warden 1.59 is refused (the grammar is 1.54 or later: 1.58 from v1.58.0)" || flunk "require warden 1.59: $(lint g159)"
for op in eq ne lt le gt ge; do
    both "c$op" 1.54 "$A arg /end $op /start\n" 0 && grep -qF "$(printf 'arg\t4\t/end\tcmp\t%s\t/start' "$op")" <<<"$("$CERT" "$OUT/c$op.txt" args)" ||
      { flunk "arg /end $op /start: $(lint "c$op")"; continue; }
    [ "$op" = ge ] && pass "arg P OP Q, each of eq ne lt le gt ge: read alike by both parsers"
done
both tm 1.54 "$A arg /a before now+1h\nallow mcp $U tools/call y arg /b after now-90s\nallow mcp $U tools/call z arg /c within now-7d..now\n" 0 &&
  grep -qF "$(printf 'arg\t6\t/c\ttime\twithin now-7d..now')" <<<"$("$CERT" "$OUT/tm.txt" args)" &&
  pass "before T, after T, within T1..T2: read alike by both parsers" || flunk "time: $(lint tm)"
both vb 1.54 "deny mcp $U tools/call x arg /a lt /b\nstep_up mcp $U tools/call y arg /a before now mode=hold\ndefer mcp $U tools/call z arg /a ge /b until=/run/varek/ok escalate\n$A arg /a gt /b arg /c drop arg /d set 1\n" 0 &&
  pass "... on every verb (deny, step_up, defer, allow beside drop and set)" || flunk "verbs: $(lint vb)"
both pr 1.54 "$A arg /a =\"2026-12-18T13:20:00Z\" arg /a before now+1d\n" 0 &&
  pass "one =LITERAL and one time matcher on a pointer (a proposal's shape, D6)" || flunk "pair: $(lint pr)"
both b153 1.53 "$A arg /a lt /b\n" 2 "lt needs \`require warden 1.54\` before it" &&
  both t153 1.53 "$A arg /a within now..now+1d\n" 2 "within needs \`require warden 1.54\` before it" &&
  pass "refused by both before 1.54 (a comparison, a time matcher)" || flunk "1.53: $(lint b153) / $(lint t153)"
# refused NAME BODY WORDS LABEL
refused() { both "$1" 1.54 "$2" 2 "$3" && pass "refused by both: $4" || flunk "$4: $(lint "$1")"; }
refused self "$A arg /a lt /a\n" "a pointer compared with itself" "P compared with itself"
refused nq "$A arg /a lt b\n" "compares with a second pointer" "Q not a pointer"
refused noq "$A arg /a lt\n" "need: arg POINTER lt POINTER" "OP with no Q"
refused wd "$A arg /a cmp /b\n" "eq|ne|lt|le|gt|ge POINTER, before T, after T or within T1..T2" "another word (the error lists the new ones)"
refused far "$A arg /a before now+3651d\n" "at most 3650 days" "a bound past 3650 days"
refused unit "$A arg /a before now+5w\n" "a whole number of s, m, h or d" "a bound in weeks"
refused lz "$A arg /a after now-07d\n" "a whole number of s, m, h or d" "a bound with a leading zero"
refused rev "$A arg /a within now+1d..now\n" "its first bound is after its second" "within's bounds reversed"
refused tw "$A arg /a before now arg /a after now\n" "a pointer is named once a rule" "a pointer named twice (two time matchers)"
refused tw2 "$A arg /a =1 arg /a lt /b\n" "a pointer is named once a rule" "... a literal and a comparison"
refused n9 "$A arg /a =1 arg /b =1 arg /c =1 arg /d =1 arg /e =1 arg /f =1 arg /g =1 arg /h =1 arg /i lt /a\n" \
  "at most 8 arg matchers a rule" "a ninth matcher (a comparison counts)"
refused dq "$A arg /b drop arg /a lt /b\n" "which its own comparison reads" "drop on Q (D5)"
refused sq "$A arg /a lt /b arg /b/c set 1\n" "so it can't be dropped or set" "set inside Q, after the comparison (D5)"
refused dt "$A arg /t/x drop arg /t before now\n" "which its own comparison reads" "drop inside a pointer a time matcher reads (D5)"
refused ou "on unknown deny arg /a lt /b\n" "need: on unknown deny" "a comparison on the \`on unknown\` line"
pol w 1.54 "$A arg /end ge /start arg /at within now-1h..now+1h\nstep_up mcp $U tools/call s arg /at after now-1d arg /n lt /m mode=hold\nallow path /usr/ readonly\n"
o="$("$WARDEN" "$OUT/w.txt" --check-startup 2>&1)"
grep -q "startup checks passed" <<<"$o" && ! grep -q "read this rule differently" <<<"$o" &&
  pass "the Warden loads a policy that compares, its two readings agreeing" || flunk "the Warden: $o"

echo "== 2, 3, 4. comparisons, time, proposals and grants =="
mkdir -p "$OUT/py"
o="$(python3 "$HERE/tests/v1540_compare.py" "$VDP" "$CERT" "$OUT/py" 2>&1)"
while read -r l; do
    case "$l" in PASS\ *) pass "${l#PASS }";; FAIL\ *) flunk "${l#FAIL }";; *) flunk "v1540_compare.py: $l";; esac
done <<<"$o"

echo "== 2, 3, 4, live. comparisons and the time under a Warden (D2, D4, D6) =="
WP="$HERE/warden-proxy"
WS="$HERE/warden-secrets"
if [ "$(id -u)" != 0 ] || [ ! -x "$WP" ] || [ ! -x "$WS" ] || ! command -v openssl > /dev/null; then
    echo "  SKIP   the live part (needs root, warden-proxy, warden-secrets and openssl)"
else
    X="$(mktemp -d /tmp/varek_v1540.XXXXXX)"; chmod 755 "$X"
    SRV=""
    trap 'kill $SRV 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $OUT $X" || rm -rf "$OUT" "$X"' EXIT
    HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
    PS=$(python3 "$HERE/tests/free_port.py")
    ( cd "$X" &&
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tca.key -out tca.pem -days 2 \
          -subj "/CN=VAREK v1.54 test root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" &&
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
    BOUND=25                                  # remind's time matcher: after now-${BOUND}s
    {
        printf 'require warden 1.54\nproxy on\nproxy ports 80 %s\ncredential tok from file:%s/tok\n' "$PS" "$X"
        printf 'mcp gateway %s\nallow host omcp.example.com:%s\n' "$LU" "$PS"
        printf 'allow mcp %s initialize credential=tok\n' "$LU"
        printf 'allow mcp %s notifications/initialized credential=tok\n' "$LU"
        printf 'allow mcp %s tools/call book arg /end ge /start credential=tok\n' "$LU"
        printf 'allow mcp %s tools/call sched arg /at within now-1h..now+1h credential=tok\n' "$LU"
        printf 'step_up mcp %s tools/call remind arg /at after now-%ds arg /n lt /m credential=tok mode=hold timeout=120\n' "$LU" "$BOUND"
        printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ld.so.cache readonly\n'
        printf 'allow path exact %s/agent.py readonly\nallow path exact %s/calls.json readonly\n' "$X" "$X"
    } > "$LP"
    T0=$(date -u +%s)
    python3 - "$X/calls.json" "$T0" <<'PY'
import datetime, json, sys
t0 = int(sys.argv[2])
iso = lambda s, off=0: datetime.datetime.fromtimestamp(s + off, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + (
    "Z" if off == 0 else "%s%02d:%02d" % ("+" if off > 0 else "-", abs(off) // 3600, abs(off) % 3600 // 60))
calls = [["book_t", "book", json.dumps({"start": "2026-12-18T10:00:00Z", "end": "2026-12-18T11:30:00+01:00"})],
         ["book_t_bad", "book", json.dumps({"start": "2026-12-18T10:00:00Z", "end": "2026-12-18T10:30:00+01:00"})],
         ["book_i", "book", '{"start": 3, "end": 5}'],
         ["book_i_bad", "book", '{"start": 5, "end": 3}'],
         ["book_mixed", "book", '{"start": 3, "end": "5"}'],
         ["book_absent", "book", '{"end": 5}'],
         ["sched_now", "sched", json.dumps({"at": iso(t0, 5400)})],
         ["sched_late", "sched", json.dumps({"at": iso(t0 + 7200)})],
         ["sched_bad", "sched", json.dumps({"at": "2026-02-30T00:00:00Z"})],
         ["sched_int", "sched", json.dumps({"at": t0})],
         ["remind_1", "remind", json.dumps({"at": iso(t0), "n": 1, "m": 2})],
         ["WAIT", "late", None],
         ["remind_2", "remind", json.dumps({"at": iso(t0), "n": 1, "m": 3})]]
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
    prop() { python3 -c '
import json, sys
p = [x for x in json.loads(sys.argv[1]) if sys.argv[2] in x["proposal"]]
print(p[0][sys.argv[3]] if len(p) == 1 else "")' "$1" "$2" "$3" 2>/dev/null; }
    # waitprop WORDS: the open proposal whose text holds WORDS, once there is one
    waitprop() { local p; for _ in $(seq 80); do p="$(props)"; [ -n "$(prop "$p" "$1" id)" ] && { echo "$p"; return; }; sleep 0.25; done; echo "[]"; }
    mkfifo "$OUT/fifo"
    env -i PATH=/usr/bin:/bin timeout 180 "$WARDEN" "$LP" --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/agent.py" "$X/calls.json" < "$OUT/fifo" > "$OUT/b.out" 2> "$OUT/b.log" &
    WPID=$!
    exec 7> "$OUT/fifo"
    SOCK=""
    for _ in $(seq 60); do
        SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$OUT/b.log" 2>/dev/null | head -1)"
        [ -n "$SOCK" ] && [ -S "$SOCK" ] && break
        sleep 0.25
    done
    TA="$(python3 -c 'import datetime,sys; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$T0")"
    L1="allow mcp $LU tools/call remind arg /at =\"$TA\" arg /at after now-${BOUND}s arg /n =1 arg /m =2"
    P1="$(waitprop "$L1")"
    ID1="$(prop "$P1" "$L1" id)"
    [ -n "$ID1" ] && pass "a held call's proposal copies its time matcher after its value, and names both values compared: $L1" ||
      flunk "proposal: $P1"
    PT="$(prop "$P1" "$L1" proposal)"
    o="$(apvr "approve $ID1"$'\n'"$(sed "3s| arg /at after now-${BOUND}s||" <<<"$PT")")"
    grep -q "refused: grant:3: /at: a grant keeps each time matcher its step_up rule has" <<<"$o" &&
      pass "D6: an approval that drops the time matcher is refused, wider than the proposal" || flunk "time dropped: $o"
    o="$(apv "approve $ID1\nreason test_v1540")"
    grep -q "^approved [0-9a-f]\{64\}$" <<<"$o" && pass "approved as proposed, while its time holds" || flunk "approve: $o"
    # the second held call is sent a few seconds before its bound passes (the
    # agent's client waits 15 s for an answer), and approved just after
    for _ in $(seq 60); do grep -q "^CALL remind_1 " "$OUT/b.out" && break; sleep 0.25; done
    while [ "$(date -u +%s)" -lt $((T0 + BOUND - 4)) ]; do sleep 0.25; done
    echo go >&7
    L2="allow mcp $LU tools/call remind arg /at =\"$TA\" arg /at after now-${BOUND}s arg /n =1 arg /m =3"
    P2="$(waitprop "$L2")"
    ID2="$(prop "$P2" "$L2" id)"
    [ -n "$ID2" ] && pass "a second held call, its proposal open" || flunk "proposal 2: $P2"
    while [ "$(date -u +%s)" -le $((T0 + BOUND + 1)) ]; do sleep 0.5; done
    o="$(apv "approve $ID2\nreason test_v1540 late")"
    grep -q "^approved [0-9a-f]\{64\}$" <<<"$o" && pass "... approved after its bound passed (now-${BOUND}s is past its /at)" ||
      flunk "approve late: $o"
    exec 7>&-
    wait "$WPID"
    check "two times compared as instants across offsets (11:30+01:00 ge 10:00Z): allowed" said book_t "HTTP/1.1 200 OK"
    check "... 10:30+01:00 ge 10:00Z (09:30Z): refused" said book_t_bad "HTTP/1.1 403 Forbidden"
    check "two integers compared as numbers (5 ge 3): allowed" said book_i "HTTP/1.1 200 OK"
    check "... 3 ge 5: refused" said book_i_bad "HTTP/1.1 403 Forbidden"
    check "an integer and a string are not ordered (\"5\" ge 3): refused" said book_mixed "HTTP/1.1 403 Forbidden"
    check "Q absent: refused" said book_absent "HTTP/1.1 403 Forbidden"
    check "a time within now-1h..now+1h (now, written +01:30): allowed" said sched_now "HTTP/1.1 200 OK"
    check "... two hours on: refused" said sched_late "HTTP/1.1 403 Forbidden"
    check "... not a time (30 February): refused" said sched_bad "HTTP/1.1 403 Forbidden"
    check "... an integer, not a time: refused" said sched_int "HTTP/1.1 403 Forbidden"
    check "the held call approved while its time holds: allowed at its release" said remind_1 "HTTP/1.1 200 OK"
    check "the held call approved after its bound passed: refused at its release (decided again with the release's time)" \
      said remind_2 "HTTP/1.1 403 Forbidden"
    brec() { python3 - "$OUT/b.log" "$1" <<'PY'
import json, sys
R = [json.loads(l[l.index("{"):]) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
M = [r for r in R if r.get("action") == "net.mcp" and r.get("mcp_method") == "tools/call"]
def now(r):
    o = r.get("resolved", "")
    s = [x for x in o.split("#")[-1].split("&") if x.startswith("@now=")]
    return int(s[0][5:]) if len(s) == 1 else None
sys.exit(0 if eval(sys.argv[2], {"json": json, "R": R, "M": M, "now": now}) else 1)
PY
    }
    check "@now in the object of each call to a tool whose rules compare with the time (sched, remind), equal to its record's time in whole seconds" brec \
      "len([r for r in M if r.get('mcp_name') in ('sched', 'remind')]) >= 6 and all(now(r) is not None and now(r) == r['timestamp_ns'] // 10**9 for r in M if r.get('mcp_name') in ('sched', 'remind'))"
    check "... and in no other: book's objects as 1.53 writes them (#/end=..&/start=..&+0)" brec \
      "[r['resolved'].split('#')[-1] for r in M if r.get('mcp_name') == 'book'][:2] == ['/end=\"2026-12-18T11:30:00%2B01:00\"&/start=\"2026-12-18T10:00:00Z\"&+0', '/end=\"2026-12-18T10:30:00%2B01:00\"&/start=\"2026-12-18T10:00:00Z\"&+0']"
    check "the late release's record: its @now past the bound, later than the hold's (the proposal's record)" brec \
      "(lambda x: len(x) >= 2 and x[-1] > x[0] and x[-1] > $T0 + $BOUND)([now(r) for r in R if '#remind#' in (r.get('resolved') or '') and '/m=3' in r['resolved']])"
    check "the server got exactly the allowed calls (book twice, sched once, remind once)" python3 - "$OUT/got.jsonl" <<'PY'
import json, sys
C = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
C = [r["name"] if "name" in r else r.get("params", {}).get("name") for r in C if r.get("method") == "tools/call"]
sys.exit(0 if C == ["book", "book", "sched", "remind"] else 1)
PY

    echo "== 5. the audit (D4, D6, D9) =="
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$LP" --checker "$CERT" "$OUT/b.log" 2>&1)"
    grep -q 'varek_audit: PASS' <<<"$o" && grep -q "4 decided by a rule that compares" <<<"$o" &&
      pass "the audit passes the run: @now where the checker says and equal to each record's time, each proposal's copied time matcher, the four calls a comparing rule decided read again" ||
      flunk "audit: $(grep -E 'PROBLEM|FAIL|MCP arguments' <<<"$o" | head -4)"
    # bforge LABEL PYTHON WORDS: the audit fails the forged stream, for its own reason
    bforge() {
        (cd "$HERE/tests" && python3 v1270_forge.py "$OUT/b.log" "$OUT/fb.log" "$2") > /dev/null 2>&1
        if python3 "$HERE/tools/varek_audit.py" --policy "$LP" --checker "$CERT" "$OUT/fb.log" > "$OUT/fb.out" 2>&1; then
            flunk "forged: $1 (the audit passed it)"
        elif grep -qF -- "$3" "$OUT/fb.out"; then pass "forged: $1"
        else flunk "forged: $1 (not for its own reason: $(grep '^  PROBLEM' "$OUT/fb.out" | head -2 | tr '\n' ' '))"; fi
    }
    SC="[r for r in recs if isinstance(r, dict) and r.get('mcp_name') == 'sched' and r.get('decision_final') == 'ALLOW'][0]"
    bforge "@now changed (a second later than the record's time)" \
      "import re; $SC['resolved'] = re.sub(r'@now=([0-9]+)', lambda m: '@now=%d' % (int(m.group(1)) + 1), $SC['resolved'])" \
      "is not its record's time in whole seconds"
    bforge "@now removed" \
      "import re; $SC['resolved'] = re.sub(r'@now=[0-9]+&', '', $SC['resolved'])" \
      "not the ones the policy's rules for it name (['/at', '@now'])"
    bforge "the record's time and @now moved together, two hours on, past the within bound" "
import re
r = $SC
r['timestamp_ns'] += 7200 * 10**9
r['resolved'] = re.sub(r'@now=([0-9]+)', lambda m: '@now=%d' % (int(m.group(1)) + 7200), r['resolved'])" \
      "whose matchers don't all hold on its object as the audit reads them: arg /at within now-1h..now+1h doesn't hold"
    BC="[r for r in recs if isinstance(r, dict) and r.get('mcp_name') == 'book' and r.get('decision_final') == 'ALLOW'][0]"
    bforge "a book call's /end moved before its /start (its comparison no longer holds)" \
      "$BC['resolved'] = $BC['resolved'].replace('11:30:00%2B01:00', '10:30:00%2B01:00')" \
      "arg /end ge /start doesn't hold"
    SU="[r for r in recs if isinstance(r, dict) and r.get('event') == 'step_up' and '/m =2' in r.get('proposal', '')][0]"
    bforge "a proposal with its copied time matcher dropped (D6)" \
      "$SU['proposal'] = $SU['proposal'].replace(' arg /at after now-${BOUND}s', '')" \
      "its grant does not name the call's arguments as D6 writes them"
    bforge "a grant with its copied time matcher dropped, its id the new text's (D6, D4)" "
import hashlib
g = [r for r in recs if isinstance(r, dict) and r.get('event') == 'grant'][0]
old = g['id']
g['text'] = g['text'].replace(' arg /at after now-${BOUND}s', '')
g['id'] = hashlib.sha256(g['text'].encode()).hexdigest()
for r in recs:
    if isinstance(r, dict):
        for k in ('grant', 'cert_grant'):
            if r.get(k) == old:
                r[k] = g['id']" \
      "its allow line is not the proposal's"
    bforge "a grant used past its copied bound (the use's time and @now moved a minute on)" "
import re
r = [r for r in recs if isinstance(r, dict) and r.get('cert_grant') and r.get('decision_final') == 'ALLOW'][0]
r['timestamp_ns'] += 60 * 10**9
r['resolved'] = re.sub(r'@now=([0-9]+)', lambda m: '@now=%d' % (int(m.group(1)) + 60), r['resolved'])" \
      "whose time matcher doesn't hold on its object: arg /at after now-${BOUND}s doesn't hold"
fi

echo "== 5. the time-parser fuzz target (D9) =="
o="$(make -s -C "$HERE" fuzz-time TF_N=200000 TF_PY_N=50000 2>&1)"; r=$?
[ "$r" = 0 ] && grep -q "^time_fuzz_test: 200000 strings, [0-9]* read as times by both readers, 0 disagreements$" <<<"$o" &&
  grep -q "^v1540_time_fuzz: 50000 strings ([0-9]* times), the audit's and the oracle's readings against the C readers': 0 disagreements$" <<<"$o" &&
  pass "the four RFC 3339 readers (the procedure's and the checker's under ASan and UBSan, the audit's, the oracle's) agree on 200,000 near-times and mutated times" ||
  flunk "fuzz-time: $(tail -4 <<<"$o")"

echo "== lint (D5, D7) =="
# notdecided NAME LINE REASON
notdecided() {
    grep -qxF "$OUT/$1.txt:$2: reachability not decided ($3)" <<<"$(lint "$1")" &&
      pass "$1: line $2: not decided ($3)" || flunk "$1: line $2: want ($3), got: $(lint "$1")"
}
pol r1 1.54 "$A arg /a lt /b\n$A arg /a before now\n$A arg /a =1\nallow mcp $U tools/call y arg /a =1\nallow mcp $U tools/call * arg /a =2\n"
notdecided r1 4 "it compares two arguments, which this analysis doesn't decide"
notdecided r1 5 "it compares an argument with the time, which this analysis doesn't decide"
E="an earlier rule compares two arguments or an argument with the time, so whether it decides this rule's calls first is not decided"
notdecided r1 6 "$E"
notdecided r1 8 "$E"
o="$(lint r1)"; r=$?
! grep -q "^$OUT/r1.txt:7: " <<<"$o" && [ "$r" = 0 ] && grep -q "6 rules, 0 can never fire, 4 not decided$" <<<"$o" &&
  pass "... a rule for another tool (y), which no earlier comparing rule's glob meets: decided (no line); the summary counts 4 not decided" ||
  flunk "r1 line 7: $o"
pol r2 1.54 "$A arg /a range 1..2\n$A arg /a range 1..2 arg /b gt /a\n"
o="$(lint r2)"
grep -q "^$OUT/r2.txt:5: .* can never fire" <<<"$o" && grep -qxF "$OUT/r2.txt:5: the lines that decide it first are not decided" <<<"$o" &&
  pass "a DEAD rule that compares stays DEAD (the rest of it is), its covering lines not decided" || flunk "r2: $o"
pol r3 1.54 "deny mcp $U tools/call x arg /a lt /b\n$A\n"
grep -qF "$OUT/r3.txt:4: note: this deny rule refuses only calls on which its comparisons hold:" <<<"$(lint r3)" &&
  pass "the deny note (D5): calls on which its comparisons don't hold fall through" || flunk "deny note: $(lint r3)"
pol r4 1.53 "deny mcp $U tools/call x arg /a prefix \"e\"\n$A arg /a prefix \"e\"\n"
pol r5 1.54 "deny mcp $U tools/call x arg /a prefix \"e\"\n$A arg /a prefix \"e\"\n"
[ "$(lint r4 | sed "s|$OUT/r4.txt||")" = "$(lint r5 | sed "s|$OUT/r5.txt||")" ] && grep -q "can never fire" <<<"$(lint r4)" &&
  pass "rules without the new matchers: lint's answers as in 1.53, byte for byte" || flunk "r4/r5: $(lint r4) / $(lint r5)"

echo
[ "$fail" = 0 ] && echo "test_v1540: all $n passed" || echo "test_v1540: FAILED ($n checks)"
exit "$fail"
