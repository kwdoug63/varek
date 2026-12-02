#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# latency_v1480.sh — v1.48's latency figures (make latency-v1480), written to
# tests/latency_v1.48.0.txt (docs/security/v1.48-mcp-arguments.md, step 7):
# what deciding an MCP call on its arguments, and narrowing one, costs.
#
# MCP tools/call through the Warden's MCP gateway (v1.43) to the Ontology MCP
# stand-in over TLS on this host's address, as test_v1480.sh's section 3
# runs them. Four runs a round, alternated within each round so drift
# between them cancels, RL rounds of N calls each, one kept-alive connection:
#   v1.47         the v1.47.0 Warden (built from its tag, or from REF, into a
#                 scratch directory), a rule that names no arguments: the
#                 call decided on its method and name (v1.31's object);
#   v1.48         this Warden, the same policy;
#   v1.48, args   this Warden, a rule naming three arguments (in, range,
#                 prefix): the proxy reads them, the Warden writes and
#                 decides the canonical object, the checker checks it;
#   v1.48, narrow the same, the rule also dropping one argument and setting
#                 another: the Warden narrows the object, the checker
#                 confirms it, and the proxy rewrites the body.
# Every call carries the same four arguments. Reported: as the agent sees
# each call (the medians of the rounds' p50 and p90, in us), and the
# Warden's own time per decision (the median of the rounds' p50 of the
# decision records' latency_us). Run as root. Without git or the v1.47.0
# commit, the v1.47 column is left out.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$HERE/../.." && pwd)"
N="${N:-500}" RL="${RL:-9}"
REF="${REF:-v1.47.0}"
OUT="${OUT:-$HERE/tests/latency_v1.48.0.txt}"
[ "$(id -u)" = 0 ] || { echo "latency_v1480: run as root"; exit 2; }
T="$(mktemp -d /tmp/varek_lat1480.XXXXXX)"; chmod 755 "$T"
PIDS=""
trap 'kill $PIDS 2>/dev/null; rm -rf "$T"' EXIT

# the v1.47.0 Warden: its tag, or (before the tag) its release commit
W147=""
if command -v git > /dev/null; then
    r="$REF"
    git -C "$TOP" rev-parse -q --verify "$r^{commit}" > /dev/null 2>&1 || r=f784ab1ec0672219f248b11fb0bdeaf0829d0a41
    if git -C "$TOP" rev-parse -q --verify "$r^{commit}" > /dev/null 2>&1; then
        mkdir -p "$T/v147"
        if git -C "$TOP" archive "$r" varek/v1_4 v1_6 v1_7 | tar -x -C "$T/v147" \
           && make -C "$T/v147/varek/v1_4" warden warden-proxy warden-secrets > "$T/v147.build" 2>&1; then
            W147="$T/v147/varek/v1_4/warden"
            REFNAME="$r"
        else
            echo "latency_v1480: the v1.47.0 Warden did not build; its column is left out" >&2
            tail -5 "$T/v147.build" >&2 || true
        fi
    else
        echo "latency_v1480: neither $REF nor v1.47.0's release commit is here; the v1.47 column is left out" >&2
    fi
fi

# the stand-ins: the server's certificate, the server, DNS
HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
PS=$((43000 + RANDOM % 5000)) DP=$((20000 + RANDOM % 20000))
( cd "$T" &&
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 \
      -subj "/CN=VAREK latency v1.48 root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" &&
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout s.key -out s.csr -subj "/CN=omcp.example.com" &&
  printf 'subjectAltName=DNS:omcp.example.com\nextendedKeyUsage=serverAuth\n' > s.ext &&
  openssl x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out s.pem -days 1 -extfile s.ext ) > "$T/certs.log" 2>&1
cat "$(python3 -c 'import ssl; print(ssl.get_default_verify_paths().openssl_cafile)')" "$T/ca.pem" > "$T/bundle.pem"
chmod 644 "$T"/*.pem
TOK="omcp-lat-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf '%s\n' "$TOK" > "$T/tok"; chmod 600 "$T/tok"
python3 "$HERE/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS" --token "$TOK" --tls "$T/s.pem" "$T/s.key" \
    > "$T/srv.log" 2>&1 &
PIDS="$PIDS $!"
printf '{"omcp.example.com": {"ttl": 300, "a": ["%s"]}}\n' "$HOSTIP" > "$T/zone.json"
python3 "$HERE/tests/dns_test_server.py" --port "$DP" --zone "$T/zone.json" --log "$T/q.log" --ready "$T/ready" > /dev/null 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 50); do
    [ -e "$T/ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $PS), 0.2)" 2>/dev/null && break
    sleep 0.1
done

# the agent: initialize, then N tools/call on one kept-alive connection; prints "p50 p90 ok" in us
cat > "$T/agent.py" <<'PY'
import json, os, socket, statistics, sys, time
H, N = "omcp.example.com", int(sys.argv[1])
TOK = os.environ.get("VAREK_CRED_TOK", "")
s, sess = None, ""
def req(body):
    global s
    raw = json.dumps(body).encode()
    head = ("POST /mcp/app1 HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nAccept: application/json\r\n"
            "Authorization: Bearer %s\r\n%sContent-Length: %d\r\n\r\n" % (H, TOK, "Mcp-Session-Id: %s\r\n" % sess if sess else "", len(raw)))
    if s is None:
        s = socket.create_connection((H, 80), 30)
    s.sendall(head.encode() + raw)
    buf = b""
    while b"\r\n\r\n" not in buf:
        x = s.recv(65536)
        if not x:
            raise OSError("closed")
        buf += x
    h, buf = buf.split(b"\r\n\r\n", 1)
    hd = {k.strip().lower(): v.strip() for k, _, v in (l.decode("latin-1").partition(":") for l in h.split(b"\r\n")[1:])}
    ln = int(hd.get("content-length", "0"))
    while len(buf) < ln:
        buf += s.recv(65536)
    if hd.get("connection", "").lower() == "close":
        s.close(); s = None
    return int(h.split(b" ")[1]), hd
st, hd = req({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "lat", "version": "1"}}})
sess = hd.get("mcp-session-id", "")
req({"jsonrpc": "2.0", "method": "notifications/initialized"})
ts, ok = [], 0
for i in range(N + 20):
    t = time.perf_counter()
    try:
        st, _ = req({"jsonrpc": "2.0", "id": 10 + i, "method": "tools/call", "params": {"name": "search-osdk-todo-task",
                     "arguments": {"project_id": "p1", "limit": 5, "q": "a runbook", "note": "x"}}})
    except OSError:
        s, st = None, 0
    if i >= 20:
        ts.append((time.perf_counter() - t) * 1e6)
        ok += st == 200
ts.sort()
print(round(ts[len(ts) // 2]), round(ts[int(len(ts) * 0.9)]), ok)
PY
chmod 644 "$T/agent.py"
U="https://omcp.example.com:$PS/mcp/app1"
H143="require warden 1.43\nproxy on\nproxy ports 80 $PS\ncredential tok from file:$T/tok\nmcp gateway $U\nallow host omcp.example.com:$PS\nallow mcp $U initialize credential=tok\nallow mcp $U notifications/initialized credential=tok\n"
P="allow path /usr/ readonly\nallow path /lib readonly\nallow path /lib64 readonly\nallow path /etc/ld.so.cache readonly\nallow path exact $T/agent.py readonly\n"
M="allow mcp $U tools/call search-osdk-todo-task"
printf "${H143}${M} credential=tok\n${P}" > "$T/p147.txt"
printf "$(sed 's/1\.43/1.48/' <<<"$H143")${M} arg /project_id in [\"p1\",\"p2\"] arg /limit range 1..100 arg /q prefix \"a\" credential=tok\n${P}" > "$T/pargs.txt"
printf "$(sed 's/1\.43/1.48/' <<<"$H143")${M} arg /project_id in [\"p1\",\"p2\"] arg /q prefix \"a\" arg /note drop arg /limit set 10 credential=tok\n${P}" > "$T/pnarrow.txt"
chmod 644 "$T"/*.txt

# one WARDEN POLICY TAG: N calls; append "p50 p90 ok decide_p50" to $T/lat-TAG
one() {
    local w="$1" pol="$2" tag="$3" o
    o="$(env -i PATH=/usr/bin:/bin "$w" "$pol" --dns-server "127.0.0.1:$DP" --trust-bundle "$T/bundle.pem" -- \
          /usr/bin/python3 "$T/agent.py" "$N" 2> "$T/rec")"
    local d; d="$(python3 -c '
import json, statistics, sys
recs = [json.loads(l[l.index("{"):]) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
v = [r["latency_us"] for r in recs if r.get("action") == "net.mcp" and r.get("mcp_name") == "search-osdk-todo-task"
     and r.get("decision_final") == "ALLOW" and isinstance(r.get("latency_us"), (int, float))]
n = sum(1 for r in recs if r.get("action") == "net.mcp" and r.get("narrowed"))
print(statistics.median(v) if v else "nan", n)' "$T/rec")"
    echo "$o $d" >> "$T/lat-$tag"
}
for i in $(seq "$RL"); do
    [ -n "$W147" ] && one "$W147" "$T/p147.txt" v147
    one "$HERE/warden" "$T/p147.txt" v148
    one "$HERE/warden" "$T/pargs.txt" v148args
    one "$HERE/warden" "$T/pnarrow.txt" v148narrow
done
# col TAG: "p50 / p90 / decide" medians over the rounds, the calls answered and the narrowed records
col() {
    [ -s "$T/lat-$1" ] || { echo "-"; return; }
    python3 -c '
import statistics, sys
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
med = lambda k: statistics.median(float(r[k]) for r in rows if r[k] != "nan")
print("%6.0f %6.0f %6.1f   %d/%d calls answered, %d narrowed" % (med(0), med(1), med(3), sum(int(r[2]) for r in rows),
      int(sys.argv[2]) * len(rows), sum(int(r[4]) for r in rows)))' "$T/lat-$1" "$N"
}
{
    echo "# v1.48.0 latency (tests/latency_v1480.sh, N=$N, RL=$RL), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# host: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) CPU(s), kernel $(uname -r)"
    echo "# MCP tools/call through the MCP gateway to a stand-in server over TLS on this host, one kept-alive"
    echo "# connection; the medians of $RL rounds' p50 and p90 as the agent saw each call, and of their p50 of"
    echo "# the Warden's own time per decision (latency_us); in microseconds"
    echo
    echo "                                        p50    p90  decide"
    [ -n "$W147" ] && echo "v1.47 ($REFNAME), no arguments named:    $(col v147)"
    echo "v1.48, no arguments named:             $(col v148)"
    echo "v1.48, three arguments decided:        $(col v148args)"
    echo "v1.48, decided and narrowed:           $(col v148narrow)"
} > "$OUT"
cat "$OUT"
