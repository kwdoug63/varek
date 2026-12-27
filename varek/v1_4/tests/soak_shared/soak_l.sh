#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# soak_l.sh: run L of the shared soak (v1.60.0,
# docs/security/v1.60-agent-gateway.md, D14): the calls Google's Agent Gateway
# asks VAREK about. A real Envoy stands in for the gateway, set up from the two
# files `varek hooks check --platform agent-gateway` writes for Google Cloud
# (tests/v1600_envoy.py). It asks varek-extproc about each request, and
# varek-extproc asks the Warden (`warden --decide-hooks`), its stream signed in
# DIR/streams, both started as tools/systemd's units start them but for their
# users. Behind Envoy is an MCP server that notes what reaches it; beside it
# is a stand-in for the host of Google's keys. agent_l.py sends the agent's
# calls every interval; soak_approver.py, as root, approves each grant a
# step_up call proposes; varek_ocsf.py follows the stream the whole run.
#
# Half-way, the extension's secret changes as the guide says: varek-extproc
# takes the old one and the new, a second Envoy starts with the new one and
# gets the calls, then the old one is taken away. The first Envoy runs on to
# the end with the old secret, which must open nothing any more.
#
# soak.sh runs it beside runs A to K; it can also run on its own (a trial of
# run L alone), judged by soak_check_l.py:
#
#   sudo varek/v1_4/tests/soak_shared/soak_l.sh --hours 0.1 --interval 3 --out DIR [--envoy image|PATH] [--sign-key KEY]
#   python3 varek/v1_4/tests/soak_shared/soak_check_l.py --dir DIR --hours 0.1 --interval 3
#
# --envoy: Envoy's program, or image (the default): Envoy 1.40.0 taken with
# docker from its published image, by its digest (tests/v1600_envoy.sh).
# Without --sign-key it makes a key of its own (DIR/sec/l.key), so the stream
# is always signed. It writes DIR/: policy.txt, front.jsonl (varek-extproc's
# log), streams/hooks.PID.jsonl[.N] (the Warden's stream, a segment a UTC day),
# agent.jsonl (what the agent sent and got), up/got.jsonl (what reached the MCP
# server), approvals.jsonl, events.jsonl (OCSF), rss.tsv, rotation.jsonl,
# check1.out and check2.out (varek hooks check, before the calls and half-way).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V14="$(cd "$HERE/../.." && pwd)"
HOURS=24 INTERVAL=60 OUT="" KEY="" ENVOY=image
while [ $# -gt 0 ]; do
    case "$1" in
        --hours) HOURS="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --sign-key) KEY="$2"; shift 2 ;;
        --envoy) ENVOY="$2"; shift 2 ;;
        *) echo "soak_l.sh: unknown option $1"; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo "soak_l.sh: run as root (the Warden starts warden-secrets as its own user; the approver answers on its socket as root)"; exit 2; }
[ -n "$OUT" ] || { echo "soak_l.sh: give --out DIR"; exit 2; }
for b in warden warden-hooks warden-secrets varek-extproc tools/varek_keygen tools/vdp_cert_check; do
    [ -x "$V14/$b" ] || { echo "soak_l.sh: build first: make -C $V14 all varek-extproc (it needs Go)"; exit 2; }
done
python3 -I -c 'import cryptography, yaml' 2>/dev/null ||
    { echo "soak_l.sh: the stand-ins need Python's cryptography and yaml packages (apt-get install python3-cryptography python3-yaml)"; exit 2; }
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
    echo "soak_l.sh: $OUT is not empty: give run L a directory of its own"; exit 2
fi
SECS=$(python3 -c "print(int(float('$HOURS') * 3600))")
mkdir -p "$OUT/streams" "$OUT/sec" "$OUT/up/keys"
OUT="$(cd "$OUT" && pwd)"
chmod 755 "$OUT" "$OUT/up" "$OUT/up/keys"; chmod 700 "$OUT/sec" "$OUT/streams"
ENVOY="$("$V14/tests/v1600_envoy.sh" "$OUT/sec" "$ENVOY" 2> "$OUT/envoy.err")" ||
    { cat "$OUT/envoy.err"; echo "soak_l.sh: no Envoy"; exit 1; }
PIDS="" WFR="" WWD=""
stop() { for p in $PIDS $WFR $WWD; do kill "$p" 2>/dev/null; done; }
trap stop EXIT
fail() { echo "soak_l.sh: $1"; exit 1; }
port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
listens() { python3 -c "import socket; socket.create_connection(('127.0.0.1', $1), 0.5)" 2>/dev/null; }
secret() { ( umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$1" ); }

# the MCP server and the host of Google's keys
python3 -c 'import secrets; print("the-agents-own-" + secrets.token_hex(12))' > "$OUT/up/tok"; chmod 600 "$OUT/up/tok"
python3 -I "$V14/tests/v1600_envoy.py" serve "$OUT/up" > "$OUT/up.out" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 200); do [ -s "$OUT/up/mcp.port" ] && break; sleep 0.1; done
[ -s "$OUT/up/mcp.port" ] || { cat "$OUT/up.out"; fail "the stand-ins did not start"; }

names() { python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import v1600_standins as s; print(getattr(s, sys.argv[2]))' "$V14/tests" "$1"; }
S1="$(names S1)" S2="$(names S2)"
cat > "$OUT/policy.txt" <<EOF
# the shared soak, run L (soak_l.sh): v1.60.0's calls from Google's Agent Gateway
require warden 1.60
hook agent-gateway gateway=$(names GWN)
mcp gateway $S1
mcp gateway $S2
allow mcp $S1 initialize
allow mcp $S1 tools/list
allow mcp $S1 tools/call get_* max_body=1048576
allow mcp $S1 tools/call update_contact arg /region in ["EU","US"]
deny mcp $S1 tools/call delete_*
step_up mcp $S1 tools/call pay arg /currency in ["EUR"] single_use timeout=600
allow mcp $S2 tools/call search arg /q prefix "public"
EOF
chmod 644 "$OUT/policy.txt"
if [ -z "$KEY" ]; then
    KEY="$OUT/sec/l.key"
    "$V14/tools/varek_keygen" "$KEY" > "$OUT/keygen.out" 2>&1 || { cat "$OUT/keygen.out"; exit 1; }
fi
[ -e "$KEY.pub" ] && cp "$KEY.pub" "$OUT/l.key.pub"

# the Warden, then varek-extproc
WS="$OUT/sec/w.sock"
"$V14/warden" "$OUT/policy.txt" --decide-hooks "$WS" --hooks-streams "$OUT/streams" --hooks-front-uid 0 \
    --sign-key "$KEY" --secrets-conf "$OUT/up/keys/conf" --iap-keys "$(cat "$OUT/up/keys/url")" > "$OUT/warden.out" 2>&1 &
WWD=$!
for _ in $(seq 200); do [ -S "$WS" ] && break; kill -0 "$WWD" 2>/dev/null || break; sleep 0.1; done
ST="$(ls "$OUT"/streams/hooks.*.jsonl 2>/dev/null | head -1)"
[ -S "$WS" ] && [ -n "$ST" ] || { cat "$OUT/warden.out"; fail "the Warden did not start"; }
SPID="$(pgrep -f '^warden-secrets ' | awk -v w="$WWD" '$1 > w' | sort -n | head -1)"
secret "$OUT/sec/secret"
FP="$(port)"
"$V14/varek-extproc" -listen "127.0.0.1:$FP" -warden-socket "$WS" -secret "$OUT/sec/secret" -previous-secret "$OUT/sec/secret.old" \
    -write-cert "$OUT/front.pem" -deadline-ms 1000 -log "$OUT/front.jsonl" > "$OUT/front.out" 2>&1 &
WFR=$!
for _ in $(seq 100); do listens "$FP" && break; kill -0 "$WFR" 2>/dev/null || break; sleep 0.1; done
listens "$FP" || { cat "$OUT/front.out"; fail "varek-extproc did not start"; }

# gateway N: varek hooks check writes the files for Google Cloud and asks the
# service its questions; an Envoy starts from the files. TLSP, PLAINP, EPID.
gateway() {
    NO_COLOR=1 VAREK_CONFIG=/nonexistent python3 "$V14/tools/varek" hooks check --platform agent-gateway varek.example.internal \
        --policy "$OUT/policy.txt" --secret "$OUT/sec/secret" --extproc "$V14/varek-extproc" --ca-file "$OUT/front.pem" \
        --connect "127.0.0.1:$FP" --out "$OUT/sec/google$1" > "$OUT/check$1.out" 2>&1 || return 1
    TLSP="$(port)" PLAINP="$(port)"
    python3 -I "$V14/tests/v1600_envoy.py" config "$OUT/sec/google$1" "$OUT/up/keys/gw.pem" "$TLSP" "$PLAINP" \
        "$(cat "$OUT/up/mcp.port")" "$FP" "$OUT/sec/envoy$1.json" || return 1
    "$ENVOY" -c "$OUT/sec/envoy$1.json" --use-dynamic-base-id --concurrency 2 -l warning > "$OUT/envoy$1.log" 2>&1 &
    EPID=$!
    for _ in $(seq 300); do listens "$TLSP" && listens "$PLAINP" && return 0; kill -0 "$EPID" 2>/dev/null || return 1; sleep 0.1; done
    return 1
}
ports() { printf '%s\n' "$1" > "$OUT/ports.new" && mv "$OUT/ports.new" "$OUT/ports"; }
gateway 1 || { cat "$OUT/check1.out"; tail -5 "$OUT/envoy1.log" 2>/dev/null; fail "the first gateway did not start"; }
E1=$EPID; PIDS="$PIDS $E1"
A="{\"tls\": $TLSP, \"plain\": $PLAINP}"
ports "{\"now\": $A}"

python3 "$HERE/soak_approver.py" --log "$ST" --pid "$WWD" --out "$OUT/approvals.jsonl" > "$OUT/approver.out" 2>&1 &
WAP=$!
python3 "$V14/tools/varek_ocsf.py" --follow "$ST" --policy "$OUT/policy.txt" --checker "$V14/tools/vdp_cert_check" \
    -o "$OUT/events.jsonl" > "$OUT/ocsf.out" 2>&1 &
WO=$!
SAMPLE=$(python3 -c "print(max(int(10 * float('$INTERVAL')), 30))")
( printf 't\tfront_l\twarden_l\tsecrets_l\tenvoy_l\n'
  rss() { [ -n "$1" ] && ps -o rss= -p "$1" 2>/dev/null | tr -d ' '; }
  while kill -0 "$WWD" 2>/dev/null; do
      printf '%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$(rss "$WFR")" "$(rss "$WWD")" "$(rss "$SPID")" "$(rss "$E1")"
      sleep "$SAMPLE"
  done ) > "$OUT/rss.tsv" &
PIDS="$PIDS $!"
echo "soak_l.sh: run L, $HOURS h, a turn every $INTERVAL s, Envoy on 127.0.0.1:$TLSP, varek-extproc on 127.0.0.1:$FP, into $OUT"
python3 -I "$HERE/agent_l.py" --dir "$OUT" --interval "$INTERVAL" --seconds "$SECS" > "$OUT/agent.out" 2>&1 &
WAG=$!

# half-way: another secret (D6), in the guide's order
note() { printf '{"t": %s, "event": "%s"}\n' "$(date +%s.%N)" "$1" >> "$OUT/rotation.jsonl"; }
reloaded() {   # N: the service has said so N times
    for _ in $(seq 100); do [ "$(grep -c '"event":"reloaded"' "$OUT/front.jsonl")" -ge "$1" ] && return 0; sleep 0.1; done; return 1
}
sleep "$((SECS / 2))"
mv "$OUT/sec/secret" "$OUT/sec/secret.old"; secret "$OUT/sec/secret"
kill -HUP "$WFR"
if reloaded 1 && note both && gateway 2; then
    E2=$EPID; PIDS="$PIDS $E2"
    B="{\"tls\": $TLSP, \"plain\": $PLAINP}"
    ports "{\"now\": $B}"; note new_gateway
    # a turn under way may still use the first gateway: let it end
    sleep "$(python3 -c "print(max(30, int(3 * float('$INTERVAL'))))")"
    rm -f "$OUT/sec/secret.old"
    kill -HUP "$WFR"
    reloaded 2 && note new_only && ports "{\"now\": $B, \"old\": $A}"
else
    note failed; echo "soak_l.sh: the second gateway did not start (check2.out, envoy2.log)"
fi

wait "$WAG"; RL=$?
kill -TERM "$WFR" 2>/dev/null; wait "$WFR"; RF=$?
kill -TERM "$WWD" 2>/dev/null; wait "$WWD"; RW=$?
wait "$WAP" 2>/dev/null
for _ in $(seq 60); do kill -0 "$WO" 2>/dev/null || break; sleep 1; done
kill "$WO" 2>/dev/null
WFR="" WWD=""
stop
trap - EXIT
rm -f "$OUT/sec/envoy"                      # 100 MB, when it was taken from the image
echo "soak_l.sh: run L finished (the agent exit $RL, varek-extproc exit $RF, the Warden exit $RW)"
[ "$RL$RF$RW" = 000 ]
