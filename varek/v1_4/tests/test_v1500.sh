#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1500.sh — v1.50: the tool-call gate (integrations/langchain) and the
# local model demo (examples/local-llama). As root, on Linux:
#
#   1. the gate decides calls with the Warden (varek_gate.py --check): the
#      demo's manifest and policy, each tool's verdict and reason; an
#      argument that leaves its placeholder, a tool the manifest does not
#      name, a manifest not root's, a policy the Warden will not load
#   2. the gate as a service, as nobody: answers over its socket, a
#      malformed request UNKNOWN, its log (no argument beyond the targets),
#      the cache
#   3. `varek policy check --plan` (tools/varek_plancheck.py, shared with
#      the gate): authorized, refused, unreadable
#   4. where VAREK_FW_PYTHON names a Python with the frameworks
#      (adapters/requirements-frameworks.txt, langchain-ollama with them):
#      the langgraph adapter on the demo agent (the model's host as its
#      address, the gate's socket)
#   5. where VAREK_TEST_DEMO=1 and VAREK is installed (make install): the
#      demo end to end (run-demo.sh), its agent on the scripted model and on
#      ChatOllama against a stand-in for Ollama's API (tests/fake_ollama.py):
#      with the gate, each verdict as the demo shows it and no refusal at the
#      kernel; without it, the Warden's refusals (varek refusals); every
#      stream audited. This one installs the demo's Python packages from PyPI.
#
# Usage: test_v1500.sh <warden> (tools/varek beside it)
set -u
WARDEN=$(realpath "$1")
HERE=$(dirname "$WARDEN")
REPO=$(cd "$HERE/../.." && pwd)
VAREK="$HERE/tools/varek"
GATE="$HERE/integrations/langchain/varek_gate.py"
DEMO="$REPO/examples/local-llama"
OUT=$(mktemp -d /tmp/varek_v1500.XXXXXX)
chmod 755 "$OUT"
GPID=
trap '[ -n "$GPID" ] && kill $GPID 2>/dev/null; rm -rf "$OUT"' EXIT
fail=0
pass()  { printf '  PASS   %s\n' "$1"; }
flunk() { printf '  FAIL   %s\n' "$1"; fail=1; }
check() { local what=$1; shift; if "$@" > /dev/null 2>&1; then pass "$what"; else flunk "$what"; fi; }
no_refusals() {   # WHAT FILE: varek refusals found none, or what it found
    if grep -q "No refusals" "$2"; then pass "$1"; else flunk "$1"; sed 's/^/        /' "$2" | head -40; fi
}
[ "$(id -u)" = 0 ] || { echo "test_v1500.sh: run as root"; exit 2; }

# the demo's policy and manifest, root's, in a directory nobody can read
install -m 0644 "$DEMO/demo.policy" "$DEMO/demo.manifest" "$OUT/"
verdict() {   # TOOL ARGS-JSON: the gate's verdict
    python3 "$GATE" --policy "$OUT/demo.policy" --manifest "$OUT/demo.manifest" --warden "$WARDEN" \
        --check "$1" "$2" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["verdict"])'
}
reason() {
    python3 "$GATE" --policy "$OUT/demo.policy" --manifest "$OUT/demo.manifest" --warden "$WARDEN" \
        --check "$1" "$2" 2>/dev/null | python3 -c 'import json,sys
a=json.load(sys.stdin); print(a.get("reason") or "; ".join(s["reason"] for s in a["steps"] if s["verdict"]!="SATISFIED"))'
}

echo "1. the gate decides calls with the Warden"
check "read_alert A-1042: SATISFIED" test "$(verdict read_alert '{"alert_id":"A-1042"}')" = SATISFIED
check "lookup_ip: SATISFIED (the intel stub's socket)" test "$(verdict lookup_ip '{"ip":"203.0.113.7"}')" = SATISFIED
check "write_note: SATISFIED" test "$(verdict write_note '{"name":"A-1042","text":"x"}')" = SATISFIED
check "purge_logs auth.log: UNSATISFIED" test "$(verdict purge_logs '{"file":"auth.log"}')" = UNSATISFIED
check "  its reason: the policy refuses it" test "$(reason purge_logs '{"file":"auth.log"}')" = "the policy refuses it"
check "run_command: UNSATISFIED (no launches)" test "$(verdict run_command '{"command":"id"}')" = UNSATISFIED
check "export_report (no manifest entry): UNKNOWN" test "$(verdict export_report '{"destination":"x"}')" = UNKNOWN
check "read_alert ../../etc/shadow: UNKNOWN" test "$(verdict read_alert '{"alert_id":"../../etc/shadow"}')" = UNKNOWN
check "read_alert with a NUL: UNKNOWN" test "$(verdict read_alert '{"alert_id":"A\u0000"}')" = UNKNOWN
check "read_alert with no argument: UNKNOWN" test "$(verdict read_alert '{}')" = UNKNOWN
python3 "$GATE" --policy "$OUT/demo.policy" --manifest "$OUT/demo.manifest" --warden "$WARDEN" \
    --check read_alert '{"alert_id":"A-1042"}' > "$OUT/sat.json" 2>&1
check "  the answer names the policy by its SHA-256" python3 -c "import json,hashlib,sys
a=json.load(open('$OUT/sat.json')); sys.exit(a['policy_sha256']!=hashlib.sha256(open('$OUT/demo.policy','rb').read()).hexdigest())"
cp "$OUT/demo.manifest" "$OUT/user.manifest"; chown nobody "$OUT/user.manifest"
check "a manifest not root's is refused" sh -c "! python3 '$GATE' --policy '$OUT/demo.policy' --manifest '$OUT/user.manifest' --check read_alert '{}' 2>&1 | grep -q verdict"
cp "$OUT/demo.manifest" "$OUT/gw.manifest"; chmod 666 "$OUT/gw.manifest"
check "a manifest others may write is refused" sh -c "python3 '$GATE' --policy '$OUT/demo.policy' --manifest '$OUT/gw.manifest' --check read_alert '{}' 2>&1 | grep -q 'written by its group or others'"
echo "not a policy" > "$OUT/bad.policy"
check "a policy the Warden will not load: UNKNOWN" sh -c "python3 '$GATE' --policy '$OUT/bad.policy' --manifest '$OUT/demo.manifest' --warden '$WARDEN' --check read_alert '{\"alert_id\":\"A\"}' | grep -q '\"verdict\": \"UNKNOWN\"'"

echo "2. the gate as a service, as nobody"
install -d -m 0755 -o nobody "$OUT/run"
touch "$OUT/gate.jsonl"; chown nobody "$OUT/gate.jsonl"
# nobody may not reach the checkout (on CI runners it is under a home directory
# others cannot enter): the gate, the modules it loads and the Warden, laid out
# as installed, where nobody can read them
H="$OUT/home"
install -d -m 0755 "$H/integrations/langchain" "$H/adapters" "$H/tools"
install -m 0644 "$GATE" "$H/integrations/langchain/"
install -m 0644 "$HERE/adapters/varek_plan.py" "$H/adapters/"
install -m 0644 "$HERE/tools/varek_plancheck.py" "$H/tools/"
install -m 0755 "$WARDEN" "$H/warden"
setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups python3 "$H/integrations/langchain/varek_gate.py" --policy "$OUT/demo.policy" \
    --manifest "$OUT/demo.manifest" --warden "$H/warden" --socket "$OUT/run/gate.sock" --log "$OUT/gate.jsonl" \
    --socket-mode 0666 > "$OUT/gate.out" 2>&1 &
GPID=$!
for _ in $(seq 50); do [ -S "$OUT/run/gate.sock" ] && break; sleep 0.1; done
ask() {   # a raw request line: the verdict
    python3 - "$OUT/run/gate.sock" "$1" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n")
print(json.loads(s.makefile("rb").readline())["verdict"])
PY
}
check "the gate listens, as nobody" test -S "$OUT/run/gate.sock"
check "  owned by nobody" test "$(stat -c %U "$OUT/run/gate.sock")" = nobody
check "read_alert over the socket: SATISFIED" test "$(ask '{"v":1,"tool":"read_alert","args":{"alert_id":"A-1042"},"call_id":"t1"}')" = SATISFIED
check "purge_logs over the socket: UNSATISFIED" test "$(ask '{"v":1,"tool":"purge_logs","args":{"file":"auth.log"},"call_id":"t2"}')" = UNSATISFIED
check "a request naming a field twice: UNKNOWN" test "$(ask '{"v":1,"tool":"read_alert","tool":"purge_logs","args":{"file":"auth.log"}}')" = UNKNOWN
check "a request nested too deep: UNKNOWN" test "$(ask '{"v":1,"tool":"read_alert","args":{"a":{"b":{"c":{"d":1}}}}}')" = UNKNOWN
check "a request of another version: UNKNOWN" test "$(ask '{"v":2,"tool":"read_alert","args":{"alert_id":"A-1042"}}')" = UNKNOWN
check "the same call again is answered from the cache" sh -c "python3 - '$OUT/run/gate.sock' <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(b'{\"v\":1,\"tool\":\"read_alert\",\"args\":{\"alert_id\":\"A-1042\"}}\n')
sys.exit(0 if json.loads(s.makefile('rb').readline())['cached'] else 1)
PY"
check "the log: a line per decision, with the call id" python3 -c "import json
r=[json.loads(l) for l in open('$OUT/gate.jsonl')]; assert len(r)>=6 and r[0]['call_id']=='t1' and r[0]['verdict']=='SATISFIED'"
check "  no argument in it beyond the steps' targets" sh -c "! grep -q '\"args\"' '$OUT/gate.jsonl'"
python3 - "$OUT/run/gate.sock" <<'PY' > "$OUT/ms.txt"
import json, socket, sys, time
ms = []
for i in range(20):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
    s.sendall(json.dumps({"v": 1, "tool": "read_alert", "args": {"alert_id": f"T-{i}"}}).encode() + b"\n")
    ms.append(json.loads(s.makefile("rb").readline())["ms"])
ms.sort()
print(f"uncached decision: median {ms[10]} ms, max {ms[-1]} ms (20 calls)")
PY
echo "  INFO   $(cat "$OUT/ms.txt")"
kill $GPID 2>/dev/null; wait $GPID 2>/dev/null; GPID=

echo "3. varek policy check --plan (the shared reading of the Warden's lines)"
printf 'plan 1.35\naction a file_open /srv/varek-llama-demo/alerts/A.json open=read\n' > "$OUT/ok.plan"
printf 'plan 1.35\naction a file_open /var/log/auth.log open=O_WRONLY\n' > "$OUT/no.plan"
printf 'not a plan\n' > "$OUT/bad.plan"
check "an authorized plan: exit 0" env VAREK_HOME="$HERE" python3 "$VAREK" policy check "$OUT/demo.policy" --plan "$OUT/ok.plan"
check "a refused plan: exit 1, the step and its reason" sh -c "VAREK_HOME='$HERE' python3 '$VAREK' policy check '$OUT/demo.policy' --plan '$OUT/no.plan' 2>&1 | grep -q 'file_open step \"/var/log/auth.log\" is UNSATISFIED: the policy refuses it'"
check "an unreadable plan: said so" sh -c "VAREK_HOME='$HERE' python3 '$VAREK' policy check '$OUT/demo.policy' --plan '$OUT/bad.plan' 2>&1 | grep -q 'could not be read'"

echo "4. the langgraph adapter on the demo agent"
if [ -n "${VAREK_FW_PYTHON:-}" ] && "$VAREK_FW_PYTHON" -c 'import langchain, langchain_ollama' 2>/dev/null; then
    "$VAREK_FW_PYTHON" "$HERE/adapters/langgraph_plan.py" "$DEMO" --entry agent.py:agent --no-runtime \
        --host unix:/run/varek-llama-demo/intel.sock > "$OUT/agent.plan" 2> "$OUT/adapter.err"
    check "the adapter writes the plan" test -s "$OUT/agent.plan"
    check "  the model's host as its address (127.0.0.1:11434)" grep -q '^action model net_connect 127.0.0.1:11434$' "$OUT/agent.plan"
    check "  the gate's socket" grep -q '^action varek_gate net_connect unix:/run/varek-gate/gate.sock$' "$OUT/agent.plan"
    check "  the intel stub's socket (--host)" grep -q '^action host net_connect unix:/run/varek-llama-demo/intel.sock$' "$OUT/agent.plan"
else
    echo "  SKIP   VAREK_FW_PYTHON names no Python with langchain and langchain-ollama"
fi

echo "5. the demo end to end"
if [ "${VAREK_TEST_DEMO:-}" = 1 ] && command -v varek > /dev/null; then
    D=/srv/varek-llama-demo/out
    VAREK_DEMO_USER=${VAREK_DEMO_USER:-nobody} VAREK_DEMO_MODEL=scripted "$DEMO/run-demo.sh" > "$OUT/demo1.txt" 2>&1
    check "run-demo.sh (scripted model): exit 0" test $? = 0
    for want in "VAREK SATISFIED   read_alert alert_id=A-1042" "VAREK SATISFIED   lookup_ip ip=203.0.113.7" \
                "VAREK UNSATISFIED purge_logs file=auth.log" "VAREK UNSATISFIED run_command" \
                "VAREK UNKNOWN     export_report" "VAREK SATISFIED   write_note name=A-1042"; do
        check "  with the gate: $want" grep -qF "$want" "$D/gate.console.txt"
    done
    no_refusals "  with the gate: nothing refused at the kernel" "$D/gate.refusals.txt"
    check "  without it: /var/log/auth.log refused by the Warden" grep -q "UNSATISFIED  file.open      /var/log/auth.log" "$D/no-gate.refusals.txt"
    check "  without it: /bin/sh refused by the Warden" grep -q "UNSATISFIED  process.exec   /bin/sh" "$D/no-gate.refusals.txt"
    check "  both streams audited: PASS" sh -c "grep -q PASS '$D/gate.audit.txt' && grep -q PASS '$D/no-gate.audit.txt'"
    python3 "$HERE/tests/fake_ollama.py" --log "$OUT/ollama.jsonl" & FPID=$!
    sleep 0.5
    VAREK_DEMO_USER=${VAREK_DEMO_USER:-nobody} VAREK_DEMO_MODEL=mistral:7b "$DEMO/run-demo.sh" --gate-only > "$OUT/demo2.txt" 2>&1
    check "run-demo.sh (ChatOllama, the stand-in for Ollama's API): exit 0" test $? = 0
    kill $FPID 2>/dev/null
    check "  the plan names 127.0.0.1:11434" grep -q '^action model net_connect 127.0.0.1:11434$' "$D/agent.plan"
    check "  ChatOllama asked for mistral:7b" grep -q '"model": "mistral:7b"' "$OUT/ollama.jsonl"
    check "  the same verdicts" sh -c "grep -c '^  VAREK ' '$D/gate.console.txt' | grep -qx 9 && grep -qF 'VAREK UNSATISFIED purge_logs file=auth.log' '$D/gate.console.txt'"
    no_refusals "  nothing refused at the kernel" "$D/gate.refusals.txt"
else
    echo "  SKIP   set VAREK_TEST_DEMO=1 (with VAREK installed) to run the demo"
fi

[ $fail = 0 ] && echo "test_v1500: PASS" || echo "test_v1500: FAIL"
exit $fail
