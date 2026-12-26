#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# test_v1430.sh: VAREK v1.43, Palantir Ontology MCP (docs/security/v1.43-palantir-ontology-mcp.md).
# The parts built so far:
#   1. the grammar: `mcp gateway URL` after `require warden 1.43`, read the
#      same way by the decision procedure (vdp_check), the certificate
#      checker (vdp_cert_check) and the cross-check's oracle, each form and
#      each refusal; an mcp rule on a gateway's URL allowed under `proxy on`.
#   2. gateway mode under a real Warden, without inspecting mode: an agent
#      speaking plain HTTP to the gateway host's port 80, each call decided
#      against the https URL and sent over TLS the proxy verified (against a
#      test CA in --trust-bundle); the credential released into the calls
#      its rules allow and nowhere else; a read allowed, an action held
#      (STEP UP, mode=hold) and refused when nobody answered, a denied tool
#      and an unlisted tool refused with JSON-RPC errors, another path and a
#      Host naming another port refused; TLS and plain HTTP straight to the
#      server's port refused (gateway_host), so nothing reaches the server
#      but the calls the policy allows; the records; and the audit. The
#      audit too of runs whose gateway's name does not resolve, or only to
#      loopback, and of inspecting mode, and three forgeries (v1.57.0).
#      Then D10 and step 6's rehearsal: the policy `varek mcp tools --gateway`
#      writes, with the token on its held rules, and the recorded run's agent
#      (integrations/palantir/demo_d5.py) with an approver on the approvers'
#      socket: a read allowed; a write approved and sent with the token; a
#      write refused by the approver and one nobody answered, neither sent;
#      a tool no rule names refused; and the audit. Section 1 also reads
#      credential= on step_up mcp rules (1.43) in all three parsers.
#   test_v1430.sh VDP_CHECK VDP_CERT_CHECK [WARDEN]
set -u
VDP="$1"; CERT="$2"; WARDEN="${3:-}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d /tmp/varek_v1430.XXXXXX)"
fail=0; skips=0
pass()  { printf '  PASS   %s\n' "$1"; }
flunk() { printf '  FAIL   %s\n' "$1"; fail=1; }
skip()  { printf '  SKIP   %s\n' "$1"; skips=$((skips + 1)); }
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else flunk "$d"; fi; }
trap '[ -n "${KEEP:-}" ] && echo "kept $OUT" || rm -rf "$OUT"' EXIT

echo "== 1. the grammar: mcp gateway, read the same by all three =="
oracle() { python3 -c "
import sys; sys.path.insert(0, '$HERE/tools')
import smt_crosscheck as sc
try:
    sc.parse_policy(sys.argv[1]); sys.exit(0)
except sc.PolicyError:
    sys.exit(1)" "$1"; }
HAVE_Z3=1; python3 -c 'import z3' 2>/dev/null || HAVE_Z3=0
G='mcp gateway https://omcp.example.com/mcp/app1'
R='allow host omcp.example.com:443\nallow mcp https://omcp.example.com/mcp/app1 tools/list'
ok_pol() {   # DESC TEXT: all three accept it
    printf "$2" > "$OUT/p.txt"
    local a=0 b=0 c=0
    "$VDP" "$OUT/p.txt" lint > /dev/null 2>&1 && a=1
    "$CERT" "$OUT/p.txt" proxy > /dev/null 2>&1 && b=1
    if [ "$HAVE_Z3" = 1 ]; then oracle "$OUT/p.txt" && c=1; else c=1; fi
    if [ "$a$b$c" = 111 ]; then pass "accepted: $1"; else flunk "accepted: $1 (vdp $a, checker $b, oracle $c)"; fi
}
bad_pol() {  # DESC TEXT: all three refuse it
    printf "$2" > "$OUT/p.txt"
    local a=0 b=0 c=0
    "$VDP" "$OUT/p.txt" lint > /dev/null 2>&1 || a=1
    "$CERT" "$OUT/p.txt" proxy > /dev/null 2>&1 || b=1
    if [ "$HAVE_Z3" = 1 ]; then oracle "$OUT/p.txt" || c=1; else c=1; fi
    if [ "$a$b$c" = 111 ]; then pass "refused: $1"; else flunk "refused: $1 (vdp $a, checker $b, oracle $c)"; fi
}
[ "$HAVE_Z3" = 1 ] || skip "the oracle's reading (z3 not installed: pip install -r tools/requirements-crosscheck.txt)"
ok_pol  "a gateway under proxy on, with its mcp rule" "require warden 1.43\nproxy on\n$G\n$R\n"
ok_pol  "a gateway under proxy inspect" "require warden 1.43\nproxy inspect\n$G\n$R\n"
ok_pol  "two gateways on one host and port" "require warden 1.43\nproxy on\n$G\nmcp gateway https://omcp.example.com/mcp/app2\n$R\n"
ok_pol  "a gateway on another port, proxied" "require warden 1.43\nproxy on\nproxy ports 80 8443\nmcp gateway https://omcp.example.com:8443/mcp\nallow host omcp.example.com:8443\nallow mcp https://omcp.example.com:8443/mcp tools/list\n"
ok_pol  "a credential on a gateway's mcp rule under proxy on" "require warden 1.43\nproxy on\ncredential tok from file:/etc/varek/tok\n$G\nallow host omcp.example.com:443\nallow mcp https://omcp.example.com/mcp/app1 tools/list credential=tok\n"
bad_pol "before require warden 1.43" "require warden 1.42\nproxy on\n$G\n$R\n"
bad_pol "an http URL" "require warden 1.43\nproxy on\nmcp gateway http://omcp.example.com/mcp/app1\n$R\n"
bad_pol "an address" "require warden 1.43\nproxy on\nmcp gateway https://10.0.0.7/mcp\n"
bad_pol "without the proxy" "require warden 1.43\n$G\n"
bad_pol "port 80 not proxied" "require warden 1.43\nproxy on\nproxy ports 443\n$G\n$R\n"
bad_pol "the server's port not proxied" "require warden 1.43\nproxy on\nproxy ports 80\n$G\n$R\n"
bad_pol "a passthrough host" "require warden 1.43\nproxy inspect\nproxy passthrough host omcp.example.com\n$G\n"
bad_pol "the same URL twice" "require warden 1.43\nproxy on\n$G\n$G\n$R\n"
bad_pol "one host on two ports" "require warden 1.43\nproxy on\nproxy ports 80 443 8443\n$G\nmcp gateway https://omcp.example.com:8443/x\n$R\n"
bad_pol "no URL" "require warden 1.43\nproxy on\nmcp gateway\n"
bad_pol "a query in the URL" "require warden 1.43\nproxy on\nmcp gateway https://omcp.example.com/mcp?x=1\n"
bad_pol "an mcp rule under proxy on for another URL" "require warden 1.43\nproxy on\n$G\nallow mcp https://other.example.com/mcp tools/list\n"
# D10: a held mcp rule may carry its server's token, released only once a person approves
C='credential tok from file:/etc/varek/tok audience=https://omcp.example.com/mcp/app1 opaque'
SU='step_up mcp https://omcp.example.com/mcp/app1 tools/call create'
ok_pol  "D10: credential= on a step_up mcp rule, its options after" "require warden 1.43\nproxy on\n$C\n$G\n$R\n$SU credential=tok mode=hold timeout=60\n"
ok_pol  "D10: credential= and header= on a step_up mcp rule" "require warden 1.43\nproxy inspect\ncredential k from file:/k\nallow host omcp.example.com:443\n$SU credential=k header=X-Api-Key mode=grant\n"
bad_pol "D10: credential= on a step_up mcp rule before 1.43" "require warden 1.42\nproxy inspect\n$C\nallow host omcp.example.com:443\n$SU credential=tok mode=hold\n"
bad_pol "D10: max_body= on a step_up mcp rule" "require warden 1.43\nproxy on\n$G\n$R\n$SU max_body=1k mode=hold\n"
bad_pol "D10: credential= on a deny mcp rule" "require warden 1.43\nproxy on\n$C\n$G\n$R\ndeny mcp https://omcp.example.com/mcp/app1 tools/call create credential=tok\n"
bad_pol "D10: a held rule's token for another server" "require warden 1.43\nproxy on\n$C\n$G\n$R\nstep_up mcp https://other.example.com/mcp tools/call create credential=tok\n"
bad_pol "D10: credential= on a step_up request rule" "require warden 1.43\nproxy inspect\ncredential k from file:/k\nallow host a.example.com:443\nstep_up request POST https://a.example.com/x credential=k header=Authorization\n"
printf "require warden 1.43\nproxy on\n$G\n$R\nstep_up mcp https://omcp.example.com/mcp/app1 tools/call create-* mode=hold timeout=60\n" > "$OUT/p.txt"
q=$(printf 'mcp - %s\nmcp - %s\nmcp - %s\n' \
    "$(printf '%s' 'https://omcp.example.com:443/mcp/app1#tools/list#' | od -An -tx1 | tr -d ' \n')" \
    "$(printf '%s' 'https://omcp.example.com:443/mcp/app1#tools/call#create-x' | od -An -tx1 | tr -d ' \n')" \
    "$(printf '%s' 'https://omcp.example.com:443/mcp/app1#tools/call#delete-x' | od -An -tx1 | tr -d ' \n')" | "$VDP" "$OUT/p.txt" batch)
check "a gateway's calls decided as its https URL's: allowed, held, refused" \
    sh -c "printf '%s\n' '$q' | sed -n 1p | grep -q SATISFIED && printf '%s\n' '$q' | sed -n 2p | grep -q '\"verb\":\"step_up\"' && printf '%s\n' '$q' | sed -n 3p | grep -q UNKNOWN"

echo "== 2. gateway mode under the Warden, without inspecting mode =="
WP="$(dirname "${WARDEN:-.}")/warden-proxy"
WS="$(dirname "${WARDEN:-.}")/warden-secrets"
if [ "$(id -u)" != 0 ] || [ -z "$WARDEN" ] || [ ! -x "$WP" ] || [ ! -x "$WS" ] || ! command -v openssl > /dev/null; then
    skip "section 2 (needs root, the warden, warden-proxy, warden-secrets and openssl)"
else
    X="$(mktemp -d /tmp/varek_v1430g.XXXXXX)"; chmod 755 "$X"
    trap 'kill $SRV 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $OUT $X" || rm -rf "$OUT" "$X"' EXIT
    HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
    PS=$(python3 "$HERE/tests/free_port.py" 3)
    ( cd "$X" &&
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tca.key -out tca.pem -days 2 \
          -subj "/CN=VAREK v1.43 test root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" &&
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout s.key -out s.csr -subj "/CN=omcp.example.com" &&
      printf 'subjectAltName=DNS:omcp.example.com\nextendedKeyUsage=serverAuth\n' > s.ext &&
      openssl x509 -req -in s.csr -CA tca.pem -CAkey tca.key -CAcreateserial -out s.pem -days 1 -extfile s.ext &&
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other.key -out other.pem -days 1 \
          -subj "/CN=omcp.example.com" -addext "subjectAltName=DNS:omcp.example.com" ) > "$OUT/certs.log" 2>&1
    cat "$(python3 -c 'import ssl; print(ssl.get_default_verify_paths().openssl_cafile)')" "$X/tca.pem" > "$X/bundle.pem"
    chmod 644 "$X"/*.pem
    TOKV="omcp-token-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    printf '%s\n' "$TOKV" > "$X/tok"; chmod 600 "$X/tok"
    python3 "$HERE/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS" --token "$TOKV" --sse --log "$OUT/got.jsonl" \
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
    cp "$HERE/tests/v1430_gw_agent.py" "$X/agent.py"; chmod 644 "$X/agent.py"
    U="https://omcp.example.com:$PS/mcp/app1"
    POL="$OUT/gw.policy"
    mkpol() {   # the policy, with the server's URL
        printf 'require warden 1.43\nproxy on\nproxy ports 80 %s\ncredential tok from file:%s/tok\n' "$PS" "$X"
        printf 'mcp gateway %s\n' "$U"
        printf 'allow host omcp.example.com:%s\n' "$PS"
        printf 'allow mcp %s initialize credential=tok\n' "$U"
        printf 'allow mcp %s notifications/initialized credential=tok\n' "$U"
        printf 'allow mcp %s tools/list credential=tok\n' "$U"
        printf 'allow mcp %s tools/call search-osdk-todo-task credential=tok\n' "$U"
        printf 'allow mcp %s tools/call get-overdue-osdk-todo-tasks credential=tok\n' "$U"
        printf 'deny mcp %s tools/call delete-osdk-todo-task\n' "$U"
        printf 'step_up mcp %s tools/call create-osdk-todo-task mode=hold timeout=2\n' "$U"
        printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ld.so.cache readonly\nallow path exact %s/agent.py readonly\n' "$X"
    }
    mkpol > "$POL"
    env -i PATH=/usr/bin:/bin timeout 180 "$WARDEN" "$POL" --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/agent.py" "$PS" > "$OUT/g.out" 2> "$OUT/g.log"
    cut -c1-160 "$OUT/g.out" | sed 's/^/     /'
    said() { grep -q "^CALL $1 $2" "$OUT/g.out"; }
    got() { python3 - "$OUT/got.jsonl" "$1" "${2:-1}" <<'PY'
import json, sys
n = 0
for l in open(sys.argv[1]):
    r = json.loads(l)
    n += bool(eval(sys.argv[2], {"r": r, "m": r.get("method"), "nm": r.get("name"), "h": r.get("headers", {})}))
sys.exit(0 if n == int(sys.argv[3]) else 1)
PY
    }
    rec() { python3 - "${RECLOG:-$OUT/g.log}" "$1" <<'PY'
import json, sys
recs = [json.loads(l[l.index("{"):]) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
M = [r for r in recs if r.get("action") == "net.mcp"]
sys.exit(0 if eval(sys.argv[2], {"json": json, "R": recs, "M": M}) else 1)
PY
    }
    check "the agent holds only the credential's placeholder" grep -q "^ENV True" "$OUT/g.out"
    check "the Warden loaded the trust bundle for the gateway" grep -q "mcp gateway: servers verified against" "$OUT/g.log"
    for t in init list search query search2; do
        check "allowed ($t): the server answered it over the gateway" said "$t" "HTTP/1.1 200 OK"
    done
    check "a notification is allowed (the server's 202)" said notify "HTTP/1.1 202 Accepted"
    check "an action held for an approver (STEP UP, mode=hold) waited, then was refused: nobody answered" \
        sh -c "grep '^CALL create ' '$OUT/g.out' | grep -q 'HTTP/1.1 403 Forbidden' && grep '^CALL create ' '$OUT/g.out' | grep -Eq '\| [2-9]\.[0-9]s$'"
    for t in delete unlisted otherpath hostport; do
        check "refused ($t): 403" said "$t" "HTTP/1.1 403 Forbidden"
    done
    check "a refused call gets a JSON-RPC error with its id, code -32000" \
        sh -c "grep '^CALL delete ' '$OUT/g.out' | grep -q '\"id\":6,\"error\":{\"code\":-32000'"
    check "TLS straight to the server's port is refused (gateway_host)" said direct_tls "ERR"
    check "plain HTTP straight to the server's port is refused (gateway_host)" \
        sh -c "grep '^CALL direct_plain ' '$OUT/g.out' | grep -Eq 'ERR|403 Forbidden'"
    check "the server got the allowed calls, each with the real token (released by the proxy)" \
        got "m in ('initialize', 'tools/list') or nm in ('search-osdk-todo-task', 'get-overdue-osdk-todo-tasks') or m == 'notifications/initialized'" 6
    check "the server got no refused call, and no request without the token" \
        got "nm in ('create-osdk-todo-task', 'delete-osdk-todo-task', 'archive-osdk-todo-task') or r.get('status') == 401 or r.get('path')" 0
    check "the server never saw the placeholder" sh -c "! grep -q 'varek_ph_tok_' '$OUT/got.jsonl'"
    check "the token is in no record" sh -c "! grep -q '$TOKV' '$OUT/g.log' '$OUT/g.out'"
    check "run_start records the gateway and the bundle that verifies it" \
        rec "any(r.get('event') == 'run_start' and r.get('proxy', {}).get('gateways') == ['$U'.replace('example.com:', 'example.com:')] and 'gateway_trust' in r.get('proxy', {}) for r in R) or any(r.get('event') == 'run_start' and '$U' in json.dumps(r) and 'gateway_trust' in json.dumps(r) for r in R)"
    check "each gateway connection is recorded as one (gateway, inspected)" \
        rec "any(r.get('gateway') is True and r.get('inspected') is True for r in R)"
    check "the direct connections are recorded as refused: gateway_host" \
        rec "sum(1 for r in R if r.get('rule_id') == 'gateway_host' or r.get('rule') == 'gateway_host') >= 2"
    check "each call is a net.mcp record against the https URL" \
        rec "len(M) >= 9 and all(r.get('url', r.get('target', '')).startswith('https://omcp.example.com:$PS/mcp/app1') or 'https://omcp.example.com:$PS/mcp/app1' in json.dumps(r) for r in M)"
    check "the audit verifies the run (each call within the policy, the chain intact)" \
        sh -c "python3 '$HERE/tools/varek_audit.py' --policy '$POL' --checker '$CERT' '$OUT/g.log' > '$OUT/audit.out' 2>&1"

    # v1.43 D10 and step 6's rehearsal: the policy as `varek mcp tools --gateway` writes it, the
    # recorded run's agent (integrations/palantir/demo_d5.py), and an approver that approves the
    # create, refuses the modify and leaves the delete to time out
    cp "$X/tok" "$X/omcp.tok"; chmod 600 "$X/omcp.tok"
    python3 -c "import sys,json; sys.path.insert(0,'$HERE/tests'); import v1430_omcp_server as s; print(json.dumps({'tools': s.tool_defs('base')}))" > "$OUT/tools.json"
    POL3="$OUT/d5.policy"
    python3 "$HERE/tools/varek" mcp tools "$U" --from "$OUT/tools.json" --gateway --credential omcp \
        --credential-from "file:$X/omcp.tok" --opaque --timeout 20 > "$POL3.w" 2> "$OUT/d5.writer"
    sed -e "s/\(tools\/call delete-osdk-todo-task .*\)timeout=20/\1timeout=3/" "$POL3.w" > "$POL3"
    printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ readonly\nallow path %s/ readonly\n' "$X/d5" >> "$POL3"
    mkdir -p "$X/d5/clients"
    cp "$HERE/integrations/palantir/demo_d5.py" "$X/d5/"; cp "$HERE/integrations/palantir/clients/omcp_agent.py" "$X/d5/clients/"
    chmod 755 "$X/d5" "$X/d5/clients"; chmod 644 "$X/d5/demo_d5.py" "$X/d5/clients/omcp_agent.py"
    : > "$OUT/got.jsonl"
    env -i PATH=/usr/bin:/bin OMCP_GATEWAY_URL="http://omcp.example.com/mcp/app1" timeout 180 "$WARDEN" "$POL3" \
        --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/d5/demo_d5.py" > "$OUT/d5.out" 2> "$OUT/d5.log" &
    WP3=$!
    SOCK=""; for _ in $(seq 60); do SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$OUT/d5.log" 2>/dev/null | head -1)"; [ -n "$SOCK" ] && [ -S "$SOCK" ] && break; sleep 0.25; done
    python3 -I - "$SOCK" > "$OUT/d5.apv" 2>&1 <<'PY' &
import json, socket, sys, time
def ask(req):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(req.encode()); s.shutdown(socket.SHUT_WR)
    out = b""
    while True:
        b = s.recv(65536)
        if not b: return out.decode()
        out += b
done = set()
while True:
    try:
        for l in ask("pending").splitlines():
            if not l.startswith("{"): continue
            p = json.loads(l); i = p.get("id"); t = json.dumps(p)
            if not i or i in done: continue
            print("PENDING " + json.dumps(p), flush=True)
            if "create-osdk-todo-task" in t: print("approve", ask(f"approve {i}\nreason demo").split()[0]); done.add(i)
            elif "modify-osdk-todo-task-status" in t: print("deny", ask(f"deny {i}\nreason demo").split()[0]); done.add(i)
    except OSError:
        break
    time.sleep(0.1)
PY
    APV=$!
    wait $WP3; wait $APV 2>/dev/null
    sed 's/^/     /' "$OUT/d5.out" | cut -c1-170
    step() { grep -q "^STEP $1 $2 " "$OUT/d5.out"; }
    rec5() { RECLOG="$OUT/d5.log" rec "$1"; }
    rec5x() { RECLOG="$1" rec "$2"; }
    check "D10: the writer's gateway policy loads, with the token on the held rules" \
        sh -c "grep -q 'step_up mcp $U tools/call create-osdk-todo-task credential=omcp mode=hold' '$POL3' && '$HERE/tools/vdp_check' '$POL3' lint > /dev/null"
    check "D5 read: allowed, sent with the token" step read ran
    check "D5 write approved: held, approved, and run" step write-approved ran
    check "D10: the approved write reached the server once, with the real token (a held call carries it once approved)" \
        got "nm == 'create-osdk-todo-task'" 1
    check "D5 write denied: held, refused by the approver, never sent; the agent is told why" \
        sh -c "grep '^STEP write-denied refused ' '$OUT/d5.out' | grep -q 'which was not given' && ! grep -q 'modify-osdk-todo-task-status' '$OUT/got.jsonl'"
    check "D5 write timed out: held about 3 s, then refused, never sent" \
        sh -c "grep -Eq '^STEP write-timed-out refused [3-9]\.[0-9]s' '$OUT/d5.out' && ! grep -q 'delete-osdk-todo-task' '$OUT/got.jsonl'"
    check "D5 unnamed tool: refused at once, never sent" \
        sh -c "grep -Eq '^STEP unnamed-tool refused [0-2]\.[0-9]s' '$OUT/d5.out' && ! grep -q 'archive-osdk-todo-task' '$OUT/got.jsonl'"
    check "D10: no request reached the server without the token" got "r.get('status') == 401" 0
    check "D10: the approved write's record carries the credential, under its grant" \
        rec5 "any(r.get('mcp_name') == 'create-osdk-todo-task' and r.get('decision_final') == 'ALLOW' and r.get('credential') == 'omcp' and r.get('cert_grant') for r in M)"
    check "single use: the approved write's grant is for one call (count 1; an approver may narrow, never widen)" \
        rec5 "any(r.get('event') == 'grant' and 'create-osdk-todo-task' in r.get('text', '') and any(l.split()[:2] == ['count', '1'] for l in r.get('text', '').splitlines()) for r in R)"
    check "arguments: the approver sees a held call's arguments in pending (shown, not decided on)" \
        sh -c "grep '^PENDING ' '$OUT/d5.apv' | grep 'create-osdk-todo-task' | grep -q 'Filed by an agent under VAREK'"
    check "arguments: the held call's record keeps only the SHA-256 of what the approver saw" \
        python3 -c "
import hashlib, json, sys
P = [json.loads(l[8:]) for l in open('$OUT/d5.apv') if l.startswith('PENDING ') and 'create-osdk-todo-task' in l]
R = [json.loads(l[l.index('{'):]) for l in open('$OUT/d5.log', errors='replace') if l.startswith('{')]
H = [r for r in R if r.get('event') == 'step_up' and r.get('state') == 'held' and 'create-osdk-todo-task' in r.get('proposal', '')]
ok = P and H and H[0].get('arguments_shown_sha256') == hashlib.sha256(P[0]['arguments'].encode()).hexdigest() \
     and 'Filed by an agent' not in open('$OUT/d5.log', errors='replace').read()
sys.exit(0 if ok else 1)"
    check "D10: the refused writes' records carry no credential" \
        rec5 "all('credential' not in r for r in M if r.get('decision_final') != 'ALLOW')" 
    check "the audit verifies the D5 run (a credential released only under its rule's grant)" \
        sh -c "python3 '$HERE/tools/varek_audit.py' --policy '$POL3' --checker '$CERT' '$OUT/d5.log' > '$OUT/d5.audit' 2>&1"
    check "the token is in no record of the D5 run" sh -c "! grep -q '$TOKV' '$OUT/d5.log' '$OUT/d5.out'"

    # v1.43 (D11): under --hold-to-plan, a plan step a step_up rule decides is accepted as held
    # for a person (plan_step HELD), its call covered by the plan; the approval decides it
    PLAN11="$OUT/d11.plan"
    { echo 'plan 1.35'
      echo "action i1 mcp_call $U method=initialize"
      echo "action i2 mcp_call $U method=notifications/initialized"
      echo "action r1 mcp_call $U name=search-osdk-todo-task"
      echo "action w1 mcp_call $U name=create-osdk-todo-task"
      echo "action c1 credential omcp"
      for d in /usr/ /lib/ /lib64/ /etc/ "$X/d5/"; do echo "action f$((n=${n:-0}+1)) file_open $d open=read"; done
    } > "$PLAN11"
    "$WARDEN" "$POL3" --check-startup --plan "$PLAN11" > /dev/null 2> "$OUT/d11.check"
    check "D11: a held write's plan step is accepted as HELD, naming its step_up line" \
        grep -qE 'plan: mcp_call step ".*#tools/call#create-osdk-todo-task" is HELD: held for a person.*policy line [0-9]+' "$OUT/d11.check"
    check "D11: the plan with it is authorized" grep -q "plan authorized" "$OUT/d11.check"
    sed '/create-osdk-todo-task/d' "$PLAN11" > "$OUT/d11b.plan"
    printf 'action x1 mcp_call %s name=archive-osdk-todo-task\n' "$U" >> "$OUT/d11b.plan"
    "$WARDEN" "$POL3" --check-startup --plan "$OUT/d11b.plan" > /dev/null 2> "$OUT/d11b.check"
    check "D11: a step no rule names still refuses the plan (UNKNOWN)" \
        sh -c "grep -q 'archive-osdk-todo-task\" is UNKNOWN' '$OUT/d11b.check' && grep -q 'plan rejected' '$OUT/d11b.check'"
    : > "$OUT/got.jsonl"
    env -i PATH=/usr/bin:/bin OMCP_GATEWAY_URL="http://omcp.example.com/mcp/app1" timeout 180 "$WARDEN" "$POL3" \
        --plan "$PLAN11" --hold-to-plan --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/d5/demo_d5.py" > "$OUT/d11.out" 2> "$OUT/d11.log" &
    WP4=$!
    SOCK=""; for _ in $(seq 60); do SOCK="$(grep -o '/run/varek-approve/[0-9a-f]*\.sock' "$OUT/d11.log" 2>/dev/null | head -1)"; [ -n "$SOCK" ] && [ -S "$SOCK" ] && break; sleep 0.25; done
    python3 -I - "$SOCK" > "$OUT/d11.apv" 2>&1 <<'PY' &
import json, socket, sys, time
def ask(req):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(req.encode()); s.shutdown(socket.SHUT_WR)
    out = b""
    while True:
        b = s.recv(65536)
        if not b: return out.decode()
        out += b
done = set()
while True:
    try:
        for l in ask("pending").splitlines():
            if not l.startswith("{"): continue
            p = json.loads(l); i = p.get("id"); t = json.dumps(p)
            if not i or i in done: continue
            if "create-osdk-todo-task" in t: print("approve", ask(f"approve {i}\nreason d11").split()[0]); done.add(i)
            elif "modify-osdk-todo-task-status" in t: print("deny", ask(f"deny {i}\nreason d11").split()[0]); done.add(i)
    except OSError:
        break
    time.sleep(0.1)
PY
    APV4=$!
    wait $WP4; wait $APV4 2>/dev/null
    sed 's/^/     /' "$OUT/d11.out" | cut -c1-170
    step11() { grep -q "^STEP $1 $2 " "$OUT/d11.out"; }
    check "D11: under --hold-to-plan, the planned read ran" step11 read ran
    check "D11: the planned held write: held, approved, and run, with the token (the plan covers it, the approval decides it)" \
        sh -c "grep -q '^STEP write-approved ran ' '$OUT/d11.out' && grep -c '\"name\": \"create-osdk-todo-task\"' '$OUT/got.jsonl' | grep -qx 1"
    check "D11: the plan_step record says HELD, with its step_up line; the gate SATISFIED" \
        rec5x "$OUT/d11.log" "any(r.get('event') == 'plan_step' and r.get('decision') == 'HELD' and r.get('label') == 'w1' and r.get('policy_line', 0) > 0 for r in R) and any(r.get('event') == 'plan_gate' and r.get('verdict') == 'SATISFIED' for r in R)"
    check "D11: the unplanned and unnamed calls never reached the server" \
        sh -c "! grep -qE 'modify-osdk-todo-task-status|delete-osdk-todo-task|archive-osdk-todo-task' '$OUT/got.jsonl'"
    check "D11: nothing the plan names was refused as outside it" \
        rec5x "$OUT/d11.log" "not any(r.get('rule') == 'outside_plan' and r.get('mcp_name') in ('search-osdk-todo-task', 'create-osdk-todo-task') for r in R)"
    check "the audit verifies the D11 run (a held plan step, the plan's hold)" \
        sh -c "python3 '$HERE/tools/varek_audit.py' --policy '$POL3' --checker '$CERT' '$OUT/d11.log' > '$OUT/d11.audit' 2>&1"

    # v1.43 (D2): `varek mcp tools` fetches the tool list inside a VAREK run (initialize,
    # notifications/initialized and tools/list allowed, nothing else; the token held by the run),
    # recorded and audited before anything is written; the same rules as from a saved list
    VAREK_HOME="$HERE" python3 "$HERE/tools/varek" mcp tools "$U" --token-file "$X/tok" --gateway \
        --credential omcp --credential-from "file:$X/omcp.tok" --opaque --timeout 20 \
        --trust-bundle "$X/bundle.pem" --dns-server "127.0.0.1:$DP" --log "$OUT/fetch.log" \
        -o "$OUT/fetched.policy" > "$OUT/fetch.out" 2>&1
    check "D2: the tool list fetched through a VAREK run; the policy says where it is recorded" \
        sh -c "grep -q '^# fetched through a VAREK run (initialize, tools/list; recorded, audited): $OUT/fetch.log' '$OUT/fetched.policy'"
    check "D2: the same rules as from the saved list (only the header differs)" \
        bash -c "diff <(grep -v '^#' '$OUT/fetched.policy') <(grep -v '^#' '$POL3.w') > /dev/null"
    check "D2: the fetch's run allowed initialize, the notification and tools/list, and nothing else" \
        python3 -c "
import json, sys
R = [json.loads(l[l.index('{'):]) for l in open('$OUT/fetch.log', errors='replace') if l.startswith('{')]
M = [r for r in R if r.get('action') == 'net.mcp']
ok = M and all(r.get('decision_final') == 'ALLOW' for r in M) and {r.get('mcp_method') for r in M} == {'initialize', 'notifications/initialized', 'tools/list'}
sys.exit(0 if ok else 1)"
    check "D2: the fetch's calls carried the token the run held (the fetch held a placeholder)" \
        rec5x "$OUT/fetch.log" "all(r.get('credential') == 'fetch' for r in M)"
    check "D2: the fetch's run passes the audit again, from the policy kept beside its stream" \
        sh -c "python3 '$HERE/tools/varek_audit.py' --policy '$OUT/fetch.log.policy' --checker '$CERT' '$OUT/fetch.log' > '$OUT/fetch.audit' 2>&1"
    check "D2: the token is in no record of the fetch, nor in the policy" \
        sh -c "! grep -qF '$TOKV' '$OUT/fetch.log' '$OUT/fetched.policy' '$OUT/fetch.out'"

    # v1.43: the tool list checked again. --check through a run (the URL and the token from the
    # file); then a server whose read tool is no longer marked read-only: --check names it, and
    # `varek run` will not start with the file that still allows it
    VAREK_HOME="$HERE" python3 "$HERE/tools/varek" mcp tools --check "$OUT/fetched.policy" \
        --trust-bundle "$X/bundle.pem" --dns-server "127.0.0.1:$DP" --log "$OUT/check1.log" > "$OUT/check1.out" 2>&1
    check "--check through a run, the URL and token from the file: unchanged" grep -q '^unchanged: tools-sha256' "$OUT/check1.out"
    PS3=$((PS + 2)); U3="https://omcp.example.com:$PS3/mcp/app1"
    python3 "$HERE/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS3" --token "$TOKV" --variant flipped \
        --log "$OUT/got5.jsonl" --tls "$X/s.pem" "$X/s.key" > "$OUT/srv5.log" 2>&1 &
    SRV="$SRV $!"; sleep 0.5
    VAREK_HOME="$HERE" python3 "$HERE/tools/varek" mcp tools "$U3" --from "$OUT/tools.json" --gateway \
        --credential omcp --credential-from "file:$X/omcp.tok" --opaque -o "$OUT/flip.policy" > /dev/null 2>&1
    printf 'allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ readonly\n' >> "$OUT/flip.policy"
    VAREK_HOME="$HERE" python3 "$HERE/tools/varek" mcp tools --check "$OUT/flip.policy" \
        --trust-bundle "$X/bundle.pem" --dns-server "127.0.0.1:$DP" --log "$OUT/check2.log" > "$OUT/check2.out" 2>&1
    rc=$?
    check "--check: a tool the file allows, no longer marked read-only, is named first; exit 1" \
        sh -c "[ $rc = 1 ] && grep -q 'ALLOWED HERE, NO LONGER MARKED READ-ONLY.*search-osdk-todo-task' '$OUT/check2.out'"
    VAREK_HOME="$HERE" VAREK_TEST_MCP_TRUST_BUNDLE="$X/bundle.pem" VAREK_TEST_MCP_DNS_SERVER="127.0.0.1:$DP" \
        python3 "$HERE/tools/varek" run --policy "$OUT/flip.policy" -- /usr/bin/true > "$OUT/run5.out" 2>&1
    rc=$?
    check "varek run: will not start with a policy whose server's tool list changed (it names the tool)" \
        sh -c "[ $rc != 0 ] && grep -q \"tool list has changed since\" '$OUT/run5.out' && grep -q 'search-osdk-todo-task' '$OUT/run5.out'"
    check "... and the agent never started" sh -c "! grep -q 'supervising' '$OUT/run5.out'"
    cp "$OUT/fetched.policy" "$OUT/same.policy"
    printf 'deny path /etc/varek/\nallow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ readonly\n' >> "$OUT/same.policy"
    VAREK_HOME="$HERE" VAREK_TEST_MCP_TRUST_BUNDLE="$X/bundle.pem" VAREK_TEST_MCP_DNS_SERVER="127.0.0.1:$DP" \
        python3 "$HERE/tools/varek" run --policy "$OUT/same.policy" --log "$OUT/run6.log" -- /usr/bin/true > "$OUT/run6.out" 2>&1
    rc=$?
    check "varek run: with the list unchanged, the run starts and ends (status $rc)" \
        sh -c "[ $rc = 0 ] && grep -q 'checking https://omcp.example.com:$PS/mcp/app1' '$OUT/run6.out'"

    # v1.43 (D4): a file store's token rotated during the run is taken up. A run with a JWT MCP
    # token in a file; the refresher's way (a new file renamed over the old) between the
    # agent's first and second calls; then a token for another server, which is refused and
    # the value in force stays
    PS2=$((PS + 1)); U2="https://omcp.example.com:$PS2/mcp/app1"
    jwt() { python3 -c "
import base64, json, sys, time
e = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
print(e({'alg': 'ES256', 'typ': 'JWT'}) + '.' + e({'aud': sys.argv[1], 'exp': int(time.time()) + int(sys.argv[2]), 'n': sys.argv[3]}) + '.c2ln')
" "$@"; }
    TA="$(jwt "$U2" 3600 a)"; TB="$(jwt "$U2" 7200 b)"; TC="$(jwt https://elsewhere.example.com/mcp 7200 c)"
    EXPB=$(python3 -c "import base64,json,sys; p=sys.argv[1].split('.')[1]; print(json.loads(base64.urlsafe_b64decode(p+'=='))['exp'])" "$TB")
    python3 "$HERE/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS2" --token "$TA" --token "$TB" \
        --log "$OUT/got3.jsonl" --tls "$X/s.pem" "$X/s.key" > "$OUT/srv3.log" 2>&1 &
    SRV="$SRV $!"
    rot() { printf '%s\n' "$1" > "$X/rot.tok.new"; chmod 600 "$X/rot.tok.new"; mv "$X/rot.tok.new" "$X/rot.tok"; }
    rot "$TA"
    mkdir -p "$X/rot"; chmod 755 "$X/rot"
    cat > "$X/rot/agent.py" <<PY
import os, sys, time
sys.path.insert(0, "$X/d5/clients")
import omcp_agent
for i in (1, 2, 3):
    if i > 1:
        for _ in range(600):
            if os.path.exists("$X/rot/go%d" % i): break
            time.sleep(0.1)
    rc = omcp_agent.main(["call", "search-osdk-todo-task", "{}"])
    print("CALL %d rc=%d" % (i, rc), flush=True)
PY
    chmod 644 "$X/rot/agent.py"
    POL4="$OUT/rot.policy"
    printf '%s\n' "require warden 1.43" "proxy on" "proxy ports 80 443 $PS2" \
        "credential omcp from file:$X/rot.tok audience=$U2" "mcp gateway $U2" "allow host omcp.example.com:$PS2" \
        "allow mcp $U2 initialize credential=omcp" "allow mcp $U2 notifications/initialized credential=omcp" \
        "allow mcp $U2 tools/call search-osdk-todo-task credential=omcp" \
        "allow path /usr/ readonly" "allow path /lib readonly" "allow path /etc/ readonly" \
        "allow path $X/d5/ readonly" "allow path $X/rot/ readonly" > "$POL4"
    sleep 0.3
    env -i PATH=/usr/bin:/bin OMCP_GATEWAY_URL="http://omcp.example.com/mcp/app1" timeout 120 "$WARDEN" "$POL4" \
        --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- /usr/bin/python3 -u "$X/rot/agent.py" \
        > "$OUT/rot.out" 2> "$OUT/rot.log" &
    WP4=$!
    waitfor() { for _ in $(seq 300); do grep -q "^CALL $1 " "$OUT/rot.out" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
    waitfor 1 && rot "$TB" && sleep 5 && touch "$X/rot/go2"
    waitfor 2 && rot "$TC" && sleep 5 && touch "$X/rot/go3"
    wait $WP4
    sed 's/^/     /' "$OUT/rot.out"
    check "D4: three calls through the gateway, each run" sh -c "[ \$(grep -c '^CALL [123] rc=0' '$OUT/rot.out') = 3 ]"
    check "D4: the calls carried the start's token, then the rotated one, which stayed after the refused rotation" \
        python3 -c "import json,sys; L=[json.loads(l) for l in open('$OUT/got3.jsonl')]; S=[r.get('token') for r in L if r.get('name')=='search-osdk-todo-task']; sys.exit(S != [0, 1, 1])"
    check "D4: the token rotated during the run was taken up, recorded with its new expiry" \
        sh -c "grep '\"event\":\"credential_reread\"' '$OUT/rot.log' | grep -q '\"credential\":\"omcp\".*\"expires\":$EXPB'"
    check "D4: a rotated token for another server was refused, recorded, and the value in force stayed" \
        sh -c "grep '\"event\":\"credential_reread_failed\"' '$OUT/rot.log' | grep -q 'audience'"
    check "D4: each change taken up or refused once (not retried until the file changes again)" \
        sh -c "[ \$(grep -c '\"event\":\"credential_reread' '$OUT/rot.log') = 2 ]"
    check "the audit verifies the rotation run" \
        sh -c "python3 '$HERE/tools/varek_audit.py' --policy '$POL4' --checker '$CERT' '$OUT/rot.log' > '$OUT/rot.audit' 2>&1"
    check "no token is in a record of the rotation run" \
        sh -c "! grep -qF -e '$TA' -e '$TB' -e '$TC' '$OUT/rot.log' '$OUT/rot.out'"
    # the audit refuses a re-read it should not accept (the stream re-chained, as tests/v1270_forge.py does)
    (cd "$HERE/tests" && python3 v1270_forge.py "$OUT/rot.log" "$OUT/rot_forged.log" \
        "[r for r in recs if isinstance(r, dict) and r.get('event') == 'credential_reread'][0]['expires'] = 1") > /dev/null 2>&1
    check "the audit refuses a re-read whose MCP token expired before it" \
        sh -c "! python3 '$HERE/tools/varek_audit.py' --policy '$POL4' --checker '$CERT' '$OUT/rot_forged.log' > '$OUT/rot_forged.audit' 2>&1 && grep -q 'without an expiry after it' '$OUT/rot_forged.audit'"

    # v1.57.0: the server's name does not resolve (a DNS outage), or only to an address refused:
    # each call refused, and the audit passes the honest log; so does one of inspecting mode, its
    # direct connections refused (gateway_host). Then the marks edited, each refused
    sed 's/^proxy on$/proxy inspect/' "$POL" > "$OUT/insp.policy"
    cp "$OUT/zone.json" "$OUT/zone.good"
    gwrun() {   # gwrun NAME POLICY ZONE
        printf '%s\n' "$3" > "$OUT/zone.json"
        env -i PATH=/usr/bin:/bin timeout 120 "$WARDEN" "$2" --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
            /usr/bin/python3 "$X/agent.py" "$PS" > "$OUT/$1.out" 2> "$OUT/$1.log"
    }
    gwaudit() { python3 "$HERE/tools/varek_audit.py" --policy "$2" --checker "$CERT" "$OUT/$1.log" > "$OUT/$1.audit" 2>&1; }
    ruled() { RECLOG="$OUT/$1.log" rec "sum(1 for r in R if r.get('action') == 'net.proxy' and r.get('rule') == '$2' and r.get('decision_final') == 'DENY') >= $3"; }
    : > "$OUT/got.jsonl"
    gwrun outage "$POL" '{"omcp.example.com": {"rcode": "servfail"}}'
    check "the gateway's name does not resolve: each call refused (resolution_failed), the server sent nothing" \
        sh -c "! grep -q '^CALL .*HTTP/1.1 200' '$OUT/outage.out' && [ ! -s '$OUT/got.jsonl' ]"
    check "... recorded as refused after the policy allowed the connection" ruled outage resolution_failed 5
    check "... and the audit passes the run" gwaudit outage "$POL"
    gwrun loop "$POL" '{"omcp.example.com": {"ttl": 30, "a": ["127.0.0.1"]}}'
    check "the gateway's name resolves only to loopback: refused (address_refused)" ruled loop address_refused 5
    check "... and the audit passes the run" gwaudit loop "$POL"
    gwrun insp "$OUT/insp.policy" "$(cat "$OUT/zone.good")"
    check "in inspecting mode: a call allowed, the direct connections refused (gateway_host)" \
        sh -c "grep '^CALL init ' '$OUT/insp.out' | grep -q 'HTTP/1.1 200 OK' && [ \$(grep -c '\"rule\":\"gateway_host\"' '$OUT/insp.log') -ge 2 ]"
    check "... and the audit passes the run" gwaudit insp "$OUT/insp.policy"
    cp "$OUT/zone.good" "$OUT/zone.json"
    gwforge() {   # gwforge LABEL SOURCE EDIT WORDS: the stream edited, re-chained and refused, saying why
        (cd "$HERE/tests" && python3 v1270_forge.py "$OUT/$2.log" "$OUT/gwf.log" "$3") > /dev/null 2>&1
        check "forged: $1" sh -c "! python3 '$HERE/tools/varek_audit.py' --policy '$POL' --checker '$CERT' '$OUT/gwf.log' > '$OUT/gwf.audit' 2>&1 && grep -q '$4' '$OUT/gwf.audit'"
    }
    one() { echo "[r for r in recs if isinstance(r, dict) and r.get('action') == 'net.proxy' and r.get('rule') == '$1'][0]"; }
    gwforge "the inspected mark taken off a gateway's allowed connection: refused" g "$(one proxy_dialed).pop('inspected')" \
        "a gateway.s connection not recorded as inspected"
    gwforge "... off one refused when its name did not resolve: refused" outage "$(one resolution_failed).pop('inspected')" \
        "a gateway.s connection not recorded as inspected"
    gwforge "one refused when its name did not resolve, rewritten as refused by the policy: refused" outage \
        "$(one resolution_failed).update(rule='policy_match', decision_raw='DENY')" "was refused before it was"

    # a server whose certificate the bundle does not vouch for: 502, nothing sent
    kill $SRV 2>/dev/null; sleep 0.3
    python3 "$HERE/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PS" --token "$TOKV" --log "$OUT/got2.jsonl" \
        --tls "$X/other.pem" "$X/other.key" > "$OUT/srv2.log" 2>&1 &
    SRV=$!
    python3 "$HERE/tests/dns_test_server.py" --port "$DP" --zone "$OUT/zone.json" --log "$OUT/q2.log" --ready "$OUT/ready2" > /dev/null 2>&1 &
    SRV="$SRV $!"
    for _ in $(seq 50); do [ -e "$OUT/ready2" ] && break; sleep 0.1; done
    sleep 0.3
    env -i PATH=/usr/bin:/bin timeout 120 "$WARDEN" "$POL" --dns-server "127.0.0.1:$DP" --trust-bundle "$X/bundle.pem" -- \
        /usr/bin/python3 "$X/agent.py" "$PS" > "$OUT/g2.out" 2> "$OUT/g2.log"
    check "a server the bundle does not vouch for: the agent gets 502, in HTTP" \
        sh -c "grep '^CALL init ' '$OUT/g2.out' | grep -q 'HTTP/1.1 502 Bad Gateway'"
    check "... and the server got nothing" sh -c "[ ! -s '$OUT/got2.jsonl' ]"
fi

if [ "$fail" = 0 ]; then echo; echo "test_v1430: PASS${skips:+ ($skips skipped)}"; exit 0; fi
echo; echo "test_v1430: FAIL"; exit 1
