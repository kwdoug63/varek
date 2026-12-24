#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# soak_j.sh — run J of the shared soak (v1.57.0,
# docs/security/v1.57-chatgpt-enterprise.md, D14): ChatGPT's custom MCP
# servers. A stand-in OIDC provider (tests/v1570_standins.py idp) serves its
# discovery document and two keys over TLS with a CA of its own; a stand-in
# MCP server (tests/v1430_omcp_server.py) is the upstream, over TLS on the
# host's address, named omcp.example.com by tests/dns_test_server.py; the
# front (`varek hooks serve --platform chatgpt`, as tools/systemd's units run
# it but on one host) starts `warden --decide-hooks` with the stream in
# DIR/streams, signed, users' tokens checked by warden-secrets against that
# provider; a stand-in reverse proxy (v1570_standins.py rproxy) holds the
# public name's certificate and asks for a client certificate from a
# stand-in OpenAI Connectors CA; agent_j.py, a stand-in for ChatGPT, posts
# through it every interval; soak_approver.py, as root, approves each grant
# a step_up call proposes; varek_ocsf.py follows the stream the whole run.
# soak.sh runs it beside runs A to I; it can also run on its own (a trial of
# run J alone), judged by soak_check_j.py:
#
#   sudo varek/v1_4/tests/soak_shared/soak_j.sh --hours 0.1 --interval 3 --out DIR [--sign-key KEY]
#   python3 varek/v1_4/tests/soak_shared/soak_check_j.py --dir DIR --hours 0.1 --interval 3
#
# v1.58.0: run K, Gemini Enterprise's custom MCP servers, is this script with
# --platform gemini (soak_k.sh, which says what differs).
#
# Without --sign-key it makes a key of its own (DIR/sec/j.key), so the
# stream is always signed. It writes DIR/: policy.txt, front.jsonl (the
# front's log), streams/hooks.PID.jsonl[.N] (the Warden's stream, a segment
# a UTC day), agent.jsonl (the sender's posts), got.jsonl (what the MCP
# server was sent), approvals.jsonl, events.jsonl (OCSF), rss.tsv, idp/ (the
# provider's CA, keys and issuer), rp/ (the stand-in PKI, rproxy.jsonl: each
# handshake), up/ (the server's certificate, the trust bundle).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V14="$(cd "$HERE/../.." && pwd)"
HOURS=24 INTERVAL=60 OUT="" KEY="" PLAT=chatgpt
while [ $# -gt 0 ]; do
    case "$1" in
        --hours) HOURS="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --sign-key) KEY="$2"; shift 2 ;;
        --platform) PLAT="$2"; shift 2 ;;
        *) echo "soak_j.sh: unknown option $1"; exit 2 ;;
    esac
done
case "$PLAT" in
    chatgpt) L=j BASE="https://varek.example.com" AUD="" REQ=1.57 WHAT="v1.57.0's ChatGPT custom MCP servers"
             DOOR="the reverse proxy" ;;
    gemini)  L=k BASE="https://varek-gemini-door-123456789012.us-central1.run.app" AUD="api://varek-soak" REQ=1.58
             WHAT="v1.58.0's Gemini Enterprise custom MCP servers" DOOR="the Google Cloud Run stand-in" ;;
    *) echo "soak_j.sh: --platform chatgpt or gemini, not $PLAT"; exit 2 ;;
esac
ME="soak_$L.sh" RUN="run $(echo "$L" | tr a-z A-Z)" CLIENT="$PLAT-connector-1"
[ "$(id -u)" = 0 ] || { echo "$ME: run as root (the Warden starts warden-secrets and warden-proxy as their own users; the approver answers on its socket as root)"; exit 2; }
[ -n "$OUT" ] || { echo "$ME: give --out DIR"; exit 2; }
for b in warden warden-hooks warden-secrets warden-proxy tools/varek_keygen tools/vdp_cert_check; do
    [ -x "$V14/$b" ] || { echo "$ME: build first: make -C $V14 all"; exit 2; }
done
python3 -I -c 'import cryptography' 2>/dev/null ||
    { echo "$ME: the stand-ins need Python's cryptography package (apt-get install python3-cryptography)"; exit 2; }
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
    echo "$ME: $OUT is not empty: give $RUN a directory of its own"; exit 2
fi
SECS=$(python3 -c "print(int(float('$HOURS') * 3600))")
mkdir -p "$OUT/streams" "$OUT/sec" "$OUT/idp" "$OUT/rp" "$OUT/up"
chmod 755 "$OUT" "$OUT/idp" "$OUT/up"; chmod 700 "$OUT/sec" "$OUT/streams" "$OUT/rp"
PIDS=""
stop() { for p in $PIDS; do kill "$p" 2>/dev/null; done; }
trap stop EXIT

# the MCP server: its certificate from a test CA (in the Warden's --trust-bundle), on the host's address
python3 -I "$V14/tests/v1570_standins.py" upstream "$OUT/up" > "$OUT/up.out" 2>&1 ||
    { cat "$OUT/up.out"; echo "$ME: no certificate for the MCP server"; exit 1; }
HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
PS=$(python3 -c "import socket; s = socket.socket(); s.bind(('$HOSTIP', 0)); print(s.getsockname()[1])")
DP=$(python3 -I "$V14/tests/v1570_standins.py" dnsport)     # free on UDP and TCP
[ -n "$DP" ] || { echo "$ME: no free port for the DNS stand-in"; exit 1; }
python3 -c "import os, sys; print('omcp-token-' + os.urandom(12).hex())" > "$OUT/up/tok"
chmod 600 "$OUT/up/tok"
python3 -I "$V14/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS" --path /mcp/app1 \
    --token "$(cat "$OUT/up/tok")" --log "$OUT/got.jsonl" --tls "$OUT/up/s.pem" "$OUT/up/s.key" \
    > /dev/null 2> "$OUT/up/srv.log" &
WUP=$!; PIDS="$PIDS $WUP"
printf '{"omcp.example.com": {"ttl": 30, "a": ["%s"]}}\n' "$HOSTIP" > "$OUT/up/zone.json"
python3 -I "$V14/tests/dns_test_server.py" --port "$DP" --zone "$OUT/up/zone.json" --ready "$OUT/up/dns.ready" \
    > "$OUT/up/dns.log" 2>&1 &
WDN=$!; PIDS="$PIDS $WDN"
# the stand-in provider: its discovery document and keys over TLS, until the run ends
python3 -I "$V14/tests/v1570_standins.py" idp "$OUT/idp" "$CLIENT" > "$OUT/idp.out" 2>&1 &
WID=$!; PIDS="$PIDS $WID"
for _ in $(seq 200); do
    [ -s "$OUT/idp/iss" ] && [ -e "$OUT/up/dns.ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $PS), 0.2)" 2>/dev/null && break
    sleep 0.1
done
[ -s "$OUT/idp/iss" ] || { cat "$OUT/idp.out"; echo "$ME: the stand-in provider did not start"; exit 1; }
[ -e "$OUT/up/dns.ready" ] || { cat "$OUT/up/dns.log"; echo "$ME: the DNS stand-in did not start"; exit 1; }
python3 -c "import socket; socket.create_connection(('$HOSTIP', $PS), 1)" 2>/dev/null ||
    { cat "$OUT/up/srv.log"; echo "$ME: the MCP server did not start"; exit 1; }
ISS="$(cat "$OUT/idp/iss")"
GU="https://omcp.example.com:$PS/mcp/app1"
ROUTE="$BASE/omcp.example.com:$PS/mcp/app1"
cat > "$OUT/policy.txt" <<EOF
# the shared soak, $RUN ($ME): $WHAT
require warden $REQ
hook $PLAT issuer=$ISS base=$BASE ${AUD:+audience=$AUD }clients=$CLIENT user-header=X-Varek-User
credential tok from file:$OUT/up/tok audience=$GU opaque
mcp gateway $GU
allow mcp $GU initialize credential=tok
allow mcp $GU notifications/initialized credential=tok
allow mcp $GU tools/list credential=tok
allow mcp $GU tools/call search-osdk-todo-task arg /project_id in ["ENG","OPS"] arg /debug drop credential=tok
allow mcp $GU tools/call get-overdue-osdk-todo-tasks credential=tok
deny mcp $GU tools/call delete-osdk-todo-task
step_up mcp $GU tools/call create-osdk-todo-task arg /project_id in ["ENG"] credential=tok single_use timeout=600
EOF
chmod 644 "$OUT/policy.txt"
if [ -z "$KEY" ]; then
    KEY="$OUT/sec/$L.key"
    "$V14/tools/varek_keygen" "$KEY" > "$OUT/keygen.out" 2>&1 || { cat "$OUT/keygen.out"; exit 1; }
fi
PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 -I "$V14/tools/varek_hooks.py" serve --platform "$PLAT" --warden-socket "$OUT/sec/w.sock" \
    --listen "127.0.0.1:$PORT" --log "$OUT/front.jsonl" \
    --policy "$OUT/policy.txt" --streams "$OUT/streams" --warden-arg=--sign-key "--warden-arg=$KEY" \
    "--warden-arg=--secrets-conf" "--warden-arg=$OUT/idp/conf" \
    "--warden-arg=--dns-server" "--warden-arg=127.0.0.1:$DP" \
    "--warden-arg=--trust-bundle" "--warden-arg=$OUT/up/bundle.pem" \
    > "$OUT/front.out" 2> "$OUT/front.err" &
WFR=$!
for _ in $(seq 300); do
    grep -q '"event":"listening"' "$OUT/front.jsonl" 2>/dev/null && break
    kill -0 "$WFR" 2>/dev/null || break
    sleep 0.1
done
ST="$(ls "$OUT"/streams/hooks.*.jsonl 2>/dev/null | head -1)"
if ! grep -q '"event":"listening"' "$OUT/front.jsonl" 2>/dev/null || [ -z "$ST" ]; then
    cat "$OUT/front.err"; echo "$ME: the front or its Warden did not start"
    kill "$WFR" 2>/dev/null; exit 1
fi
# the reverse proxy: the public name's certificate, a client certificate from the stand-in OpenAI CA; or
# (gemini) the stand-in Google Cloud Run service, which asks for the organization's Google ID token
if [ "$PLAT" = gemini ]; then
    python3 -I "$V14/tests/v1570_standins.py" cloudrun "$OUT/rp" "$PORT" "${BASE#https://}" > "$OUT/rp.out" 2>&1 &
else
    python3 -I "$V14/tests/v1570_standins.py" rproxy "$OUT/rp" "$PORT" > "$OUT/rp.out" 2>&1 &
fi
WRP=$!; PIDS="$PIDS $WRP"
for _ in $(seq 200); do [ -s "$OUT/rp/port" ] && break; sleep 0.1; done
[ -s "$OUT/rp/port" ] || { cat "$OUT/rp.out"; echo "$ME: $DOOR did not start"; kill "$WFR"; exit 1; }
RPP="$(cat "$OUT/rp/port")"
WPID="$(pgrep -f "^$V14/warden $OUT/policy.txt --decide-hooks" | head -1)"
# warden-secrets and warden-proxy leave the Warden (their parent is init):
# the first of each name forked after the Warden
SPID="$(pgrep -f '^warden-secrets ' | awk -v w="${WPID:-0}" '$1 > w' | sort -n | head -1)"
PPID_="$(pgrep -f '^warden-proxy ' | awk -v w="${WPID:-0}" '$1 > w' | sort -n | head -1)"
python3 "$HERE/soak_approver.py" --log "$ST" --pid "$WFR" --out "$OUT/approvals.jsonl" > "$OUT/approver.out" 2>&1 &
WAP=$!
python3 "$V14/tools/varek_ocsf.py" --follow "$ST" --policy "$OUT/policy.txt" --checker "$V14/tools/vdp_cert_check" \
    -o "$OUT/events.jsonl" > "$OUT/ocsf.out" 2>&1 &
WO=$!
SAMPLE=$(python3 -c "print(max(int(10 * float('$INTERVAL')), 30))")
( printf 't\tfront_%s\twarden_%s\tsecrets_%s\tproxy_%s\n' "$L" "$L" "$L" "$L"
  rss() { [ -n "$1" ] && ps -o rss= -p "$1" 2>/dev/null | tr -d ' '; }
  while kill -0 "$WFR" 2>/dev/null; do
      printf '%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$(rss "$WFR")" "$(rss "$WPID")" "$(rss "$SPID")" "$(rss "$PPID_")"
      sleep "$SAMPLE"
  done ) > "$OUT/rss.tsv" &
WR=$!; PIDS="$PIDS $WR"
echo "$ME: $RUN, $HOURS h, a turn every $INTERVAL s, $DOOR on 127.0.0.1:$RPP to the front on 127.0.0.1:$PORT, the route $ROUTE, into $OUT"
python3 -I "$HERE/agent_j.py" --url "https://127.0.0.1:$RPP" --pki "$OUT/rp" --idp "$OUT/idp" --client "$CLIENT" \
    --platform "$PLAT" ${AUD:+--audience "$AUD"} --route "$ROUTE" --approvals "$OUT/approvals.jsonl" --interval "$INTERVAL" --seconds "$SECS" \
    --out "$OUT/agent.jsonl" > "$OUT/agent.out" 2>&1
RJ=$?
kill -TERM "$WFR" 2>/dev/null
wait "$WFR"; RF=$?
wait "$WAP" 2>/dev/null
for _ in $(seq 60); do kill -0 "$WO" 2>/dev/null || break; sleep 1; done
kill "$WO" 2>/dev/null
stop
trap - EXIT
[ -e "$KEY.pub" ] && cp "$KEY.pub" "$OUT/$L.key.pub"
echo "$ME: $RUN finished (the sender exit $RJ, the front exit $RF)"
