#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# soak.sh — the v1.43 soak (docs/security/v1.43-palantir-ontology-mcp.md, D7): the
# Palantir Ontology MCP integration in gateway mode for 24 hours, against the
# stand-in server (tests/v1430_omcp_server.py, over TLS), then soak_check.py
# judges the run.
#
#   The policy is the one `varek mcp tools --gateway --credential` writes, its tool
#   list fetched through a VAREK run. Each turn the agent (soak_agent.py) makes the
#   recorded run's five calls: a read; a write the approver (soak_approver.py)
#   approves; one it refuses; one nobody answers (timeout=3); a tool no rule names.
#   Every tenth turn three probes around the gateway. The token is a JWT for the
#   server, replaced every --rotate seconds the way omcp_token.py does it (a new
#   file renamed over the old); each lives two rotations, so a rotation the run
#   missed would show as refused calls within the hour.
#
# Run as root, from a checkout with the Warden built (make -C varek/v1_4 all), with
# openssl and python3:
#
#   sudo bash varek/v1_4/tests/soak_v1430/soak.sh [--hours 24] [--interval 60] \
#       [--rotate 1800] [--out DIR] [--sign-key KEY]
#
# It writes DIR/d/ and, at the end, DIR/report.txt. It holds the terminal for the
# whole run: start it with setsid nohup (README.md).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V14="$(cd "$HERE/../.." && pwd)"
HOURS=24 INTERVAL=60 ROTATE=1800 OUT="" KEY=""
while [ $# -gt 0 ]; do
    case "$1" in
        --hours) HOURS="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --rotate) ROTATE="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --sign-key) KEY="$2"; shift 2 ;;
        *) echo "unknown option $1"; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo "soak.sh: run as root (the Warden and its proxy need it)"; exit 2; }
[ "$ROTATE" -ge 70 ] 2>/dev/null || { echo "soak.sh: --rotate is at least 70 s (a token must have over 60 s left)"; exit 2; }
for b in warden warden-proxy warden-secrets tools/vdp_cert_check tools/vdp_check; do
    [ -x "$V14/$b" ] || { echo "soak.sh: build first: make -C $V14 all"; exit 2; }
done
PY=/usr/bin/python3
[ -x "$PY" ] || PY="$(command -v python3)"
OUT="${OUT:-/var/tmp/varek-soak-v1430-$(date +%Y%m%d-%H%M%S)}"
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
    echo "soak.sh: $OUT is not empty: give the soak a directory of its own (--out)"; exit 2
fi
D="$OUT/d"; AG="$D/agent"
mkdir -p "$AG/clients"
chmod 755 "$OUT" "$D" "$AG" "$AG/clients"
cp "$HERE/soak_agent.py" "$AG/"; cp "$V14/integrations/palantir/clients/omcp_agent.py" "$AG/clients/"
chmod 644 "$AG/soak_agent.py" "$AG/clients/omcp_agent.py"
PIDS=""
trap 'kill $PIDS 2>/dev/null' EXIT

# --- the server, its certificate, DNS ----------------------------------------------
HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
PS=$((43000 + RANDOM % 5000))
U="https://omcp.example.com:$PS/mcp/app1"
DAYS=$(python3 -c "import math; print(math.ceil(float('$HOURS') / 24) + 1)")
( cd "$D" &&
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days "$DAYS" \
      -subj "/CN=VAREK v1.43 soak root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" &&
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout srv.key -out srv.csr -subj "/CN=omcp.example.com" &&
  printf 'subjectAltName=DNS:omcp.example.com\nextendedKeyUsage=serverAuth\n' > srv.ext &&
  openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days "$DAYS" -extfile srv.ext ) \
    > "$D/certs.log" 2>&1 || { echo "soak.sh: openssl failed (d/certs.log)"; exit 1; }
chmod 600 "$D/ca.key" "$D/srv.key"
cat "$(python3 -c 'import ssl; print(ssl.get_default_verify_paths().openssl_cafile)')" "$D/ca.pem" > "$D/bundle.pem"
chmod 644 "$D/bundle.pem"
# the tokens: one for each rotation, each a JWT for the server living two rotations from its own
NTOK=$(python3 -c "import math; print(math.ceil(float('$HOURS') * 3600 / $ROTATE) + 2)")
python3 - "$U" "$ROTATE" "$NTOK" "$D/tokens" <<'PY'
import base64, json, os, sys, time
url, rot, n, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
e = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
now = int(time.time())
with open(out, "w") as f:
    for i in range(n):
        f.write(e({"alg": "ES256", "typ": "JWT"}) + "." + e({"aud": url, "exp": now + (i + 2) * rot, "n": i,
                                                               "jti": os.urandom(8).hex()}) + ".c2ln\n")
PY
chmod 600 "$D/tokens"
TARGS=(); while read -r t; do TARGS+=(--token "$t"); done < "$D/tokens"
python3 "$V14/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS" "${TARGS[@]}" --sse \
    --log "$D/server.jsonl" --tls "$D/srv.pem" "$D/srv.key" > "$D/server.out" 2>&1 &
PIDS="$PIDS $!"
DP=$((20000 + RANDOM % 20000))
printf '{"omcp.example.com": {"ttl": 300, "a": ["%s"]}}\n' "$HOSTIP" > "$D/zone.json"
python3 "$V14/tests/dns_test_server.py" --port "$DP" --zone "$D/zone.json" --log "$D/dns.log" --ready "$D/dns.ready" \
    > /dev/null 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 100); do
    [ -e "$D/dns.ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $PS), 0.2)" 2>/dev/null && break
    sleep 0.1
done
rot() { printf '%s\n' "$1" > "$D/omcp.tok.new"; chmod 600 "$D/omcp.tok.new"; mv "$D/omcp.tok.new" "$D/omcp.tok"; }
rot "$(sed -n 1p "$D/tokens")"

# --- the policy, as `varek mcp tools` writes it, its list fetched through a run ---------
POL="$D/policy.txt"
VAREK_HOME="$V14" python3 "$V14/tools/varek" mcp tools "$U" --token-file "$D/omcp.tok" --gateway \
    --credential omcp --credential-from "file:$D/omcp.tok" --timeout 30 \
    --trust-bundle "$D/bundle.pem" --dns-server "127.0.0.1:$DP" --log "$D/fetch.log" -o "$POL.w" > "$D/fetch.out" 2>&1 ||
    { cat "$D/fetch.out"; echo "soak.sh: varek mcp tools failed"; exit 1; }
{
    sed -e "s/\(tools\/call delete-osdk-todo-task .*\)timeout=30/\1timeout=3/" "$POL.w"
    echo "deny path /etc/varek/"
    for d in /usr/ /lib/ /lib64/ /etc/; do echo "allow path $d readonly"; done
    echo "allow path exact $AG readonly"
    echo "allow path $AG/ readonly"
} > "$POL"
chmod 644 "$POL"
WOPTS=(--dns-server "127.0.0.1:$DP" --trust-bundle "$D/bundle.pem")
[ -n "$KEY" ] && WOPTS+=(--sign-key "$KEY")

# --- the run ------------------------------------------------------------------------
echo "soak.sh: $HOURS h, a turn each ${INTERVAL}s, the token replaced each ${ROTATE}s, in $OUT (started $(TZ=America/Chicago date '+%Y-%m-%d %H:%M %Z'))"
env -i PATH=/usr/bin:/bin HOME=/nonexistent OMCP_GATEWAY_URL="http://omcp.example.com/mcp/app1" \
    "$V14/warden" "$POL" "${WOPTS[@]}" -- "$PY" -I "$AG/soak_agent.py" --hours "$HOURS" --interval "$INTERVAL" \
    --server-port "$PS" > "$D/agent.jsonl" 2> "$D/verdicts.log" &
WPID=$!
PIDS="$PIDS $WPID"
SOCK=""; for _ in $(seq 100); do SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$D/verdicts.log" 2>/dev/null | head -1)"; [ -n "$SOCK" ] && [ -S "$SOCK" ] && break; sleep 0.2; done
[ -n "$SOCK" ] || { echo "soak.sh: the run opened no approvers' socket (d/verdicts.log)"; exit 1; }
python3 "$HERE/soak_approver.py" "$SOCK" > "$D/approver.jsonl" 2> "$D/approver.err" &
PIDS="$PIDS $!"
# the rotations, as omcp_token.py makes them
( i=2; while sleep "$ROTATE"; do
      t="$(sed -n "${i}p" "$D/tokens")"; [ -n "$t" ] || break
      rot "$t"; printf '%s\t%s\n' "$(date +%s)" "$i"; i=$((i + 1))
  done ) > "$D/rotations.tsv" &
RPID=$!
PIDS="$PIDS $RPID"
SID=$(ps -o sid= -p "$WPID" | tr -d ' ')
( printf 't\twarden\tproxy\tsecrets\tagent\n'
  rss() { [ -n "$1" ] && awk '/^VmRSS/ {print $2}' "/proc/$1/status" 2>/dev/null || echo -; }
  while sleep 300; do
      px=$(pgrep -s "$SID" -f '^warden-proxy [0-9]+:[0-9]+$' | head -1); ws=$(pgrep -s "$SID" -f 'warden-secrets' | head -1)
      ag=$(pgrep -P "$WPID" -f 'soak_agent\.py' | head -1)
      printf '%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$(rss "$WPID")" "$(rss "$px")" "$(rss "$ws")" "$(rss "$ag")"
  done ) > "$D/rss.tsv" &
PIDS="$PIDS $!"
wait "$WPID"
echo "$?" > "$D/exit"
kill "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null   # no rotation after the run

# --- the judgement ----------------------------------------------------------------------
python3 "$HERE/soak_check.py" --dir "$OUT" --v14 "$V14" --hours "$HOURS" --interval "$INTERVAL" ${KEY:+--sign-key "$KEY"} \
    | tee "$OUT/report.txt"
exit "${PIPESTATUS[0]}"
