#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# soak_h.sh — run H of the shared soak (v1.55.0,
# docs/security/v1.55-claude-enterprise.md, D13): Claude Enterprise's hooks.
# The front (`varek hooks serve`, as tools/systemd's units run it but on one
# host) starts `warden --decide-hooks` with the stream in DIR/streams, signed;
# agent_h.py, a stand-in for Anthropic's sender, posts its signed frames, a
# turn every interval; soak_approver.py, as root, approves each grant a
# step_up call proposes; varek_ocsf.py follows the stream the whole run.
# soak.sh runs it beside runs A to G; it can also run on its own (a trial of
# run H alone), judged by soak_check_h.py:
#
#   sudo varek/v1_4/tests/soak_shared/soak_h.sh --hours 0.1 --interval 3 --out DIR [--sign-key KEY]
#   python3 varek/v1_4/tests/soak_shared/soak_check_h.py --dir DIR --hours 0.1 --interval 3
#
# Without --sign-key it makes a key of its own (DIR/sec/h.key), so the
# stream is always signed (D13, point 1). It writes DIR/: policy.txt,
# front.jsonl (the front's log), streams/hooks.PID.jsonl[.N] (the Warden's
# stream, a segment a UTC day), agent.jsonl (the sender's posts),
# approvals.jsonl, events.jsonl (OCSF), rss.tsv.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V14="$(cd "$HERE/../.." && pwd)"
HOURS=24 INTERVAL=60 OUT="" KEY=""
while [ $# -gt 0 ]; do
    case "$1" in
        --hours) HOURS="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --sign-key) KEY="$2"; shift 2 ;;
        *) echo "soak_h.sh: unknown option $1"; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo "soak_h.sh: run as root (the approver answers on the Warden's socket as root)"; exit 2; }
[ -n "$OUT" ] || { echo "soak_h.sh: give --out DIR"; exit 2; }
for b in warden warden-hooks tools/varek_keygen tools/vdp_cert_check; do
    [ -x "$V14/$b" ] || { echo "soak_h.sh: build first: make -C $V14 all"; exit 2; }
done
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
    echo "soak_h.sh: $OUT is not empty: give run H a directory of its own"; exit 2
fi
SECS=$(python3 -c "print(int(float('$HOURS') * 3600))")
mkdir -p "$OUT/streams" "$OUT/sec"
chmod 755 "$OUT"; chmod 700 "$OUT/sec" "$OUT/streams"
T="0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
P="https://platform.hooks.invalid/"
C="https://mcp.example.com/"
cat > "$OUT/policy.txt" <<EOF
# the shared soak, run H (soak_h.sh): v1.55.0's Claude Enterprise hooks
require warden 1.55
hook claude tenant=$T
allow mcp $P tools/call web_search
allow mcp $P tools/call web_fetch arg /url prefix "https://"
allow mcp $C tools/call get_issue
deny mcp $C tools/call delete_repo
allow mcp $C tools/call create_task arg /status ne /prior_status arg /due within now..now+30d
step_up mcp $P tools/call code_execution mode=hold single_use timeout=600
EOF
chmod 644 "$OUT/policy.txt"
if [ -z "$KEY" ]; then
    KEY="$OUT/sec/h.key"
    "$V14/tools/varek_keygen" "$KEY" > "$OUT/keygen.out" 2>&1 || { cat "$OUT/keygen.out"; exit 1; }
fi
python3 - "$OUT/sec/secret" <<'PY'
import base64, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, ("whsec_" + base64.b64encode(os.urandom(32)).decode() + "\n").encode())
PY
PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 -I "$V14/tools/varek_hooks.py" serve --secret "$OUT/sec/secret" --previous-secret "$OUT/sec/previous" \
    --warden-socket "$OUT/sec/w.sock" --listen "127.0.0.1:$PORT" --log "$OUT/front.jsonl" \
    --policy "$OUT/policy.txt" --streams "$OUT/streams" --warden-arg=--sign-key "--warden-arg=$KEY" \
    > "$OUT/front.out" 2> "$OUT/front.err" &
WFR=$!
for _ in $(seq 200); do
    grep -q '"event":"listening"' "$OUT/front.jsonl" 2>/dev/null && break
    kill -0 "$WFR" 2>/dev/null || break
    sleep 0.1
done
ST="$(ls "$OUT"/streams/hooks.*.jsonl 2>/dev/null | head -1)"
if ! grep -q '"event":"listening"' "$OUT/front.jsonl" 2>/dev/null || [ -z "$ST" ]; then
    cat "$OUT/front.err"; echo "soak_h.sh: the front or its Warden did not start"; kill "$WFR" 2>/dev/null; exit 1
fi
WPID="$(pgrep -f "^$V14/warden $OUT/policy.txt --decide-hooks" | head -1)"
python3 "$HERE/soak_approver.py" --log "$ST" --pid "$WFR" --out "$OUT/approvals.jsonl" > "$OUT/approver.out" 2>&1 &
WAP=$!
python3 "$V14/tools/varek_ocsf.py" --follow "$ST" --policy "$OUT/policy.txt" --checker "$V14/tools/vdp_cert_check" \
    -o "$OUT/events.jsonl" > "$OUT/ocsf.out" 2>&1 &
WO=$!
SAMPLE=$(python3 -c "print(max(int(10 * float('$INTERVAL')), 30))")
( printf 't\tfront_h\twarden_h\n'
  rss() { [ -n "$1" ] && ps -o rss= -p "$1" 2>/dev/null | tr -d ' '; }
  while kill -0 "$WFR" 2>/dev/null; do
      printf '%s\t%s\t%s\n' "$(date +%s)" "$(rss "$WFR")" "$(rss "$WPID")"
      sleep "$SAMPLE"
  done ) > "$OUT/rss.tsv" &
WR=$!
echo "soak_h.sh: run H, $HOURS h, a turn every $INTERVAL s, the front on 127.0.0.1:$PORT, into $OUT"
python3 "$HERE/agent_h.py" --url "http://127.0.0.1:$PORT/" --secret "$OUT/sec/secret" --previous "$OUT/sec/previous" \
    --front-log "$OUT/front.jsonl" --tenant "$T" --approvals "$OUT/approvals.jsonl" --interval "$INTERVAL" \
    --seconds "$SECS" --out "$OUT/agent.jsonl" > "$OUT/agent.out" 2>&1
RH=$?
kill -TERM "$WFR" 2>/dev/null
wait "$WFR"; RF=$?
wait "$WAP" 2>/dev/null
for _ in $(seq 60); do kill -0 "$WO" 2>/dev/null || break; sleep 1; done
kill "$WO" 2>/dev/null
kill "$WR" 2>/dev/null
[ -e "$KEY.pub" ] && cp "$KEY.pub" "$OUT/h.key.pub"
echo "soak_h.sh: run H finished (the sender exit $RH, the front exit $RF)"
