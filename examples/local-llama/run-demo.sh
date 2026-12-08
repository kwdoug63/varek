#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# run-demo.sh: the VAREK local model demo (examples/local-llama/README.md).
# Run as root (sudo), on a Linux host with VAREK installed (make install,
# varek doctor) and, for a real model, Ollama listening on 127.0.0.1:11434.
#
#   sudo ./run-demo.sh                          # mistral:7b, with the gate, then without it
#   sudo VAREK_DEMO_MODEL=llama3.1:8b ./run-demo.sh # once Meta's licence is accepted
#   sudo VAREK_DEMO_MODEL=scripted ./run-demo.sh # no model: a stand-in asks for fixed calls
#   sudo ./run-demo.sh --gate-only | --no-gate-only | --setup-only
#
# What it does:
#   1. sets up /srv/varek-llama-demo: the alerts (synthetic), a notes directory,
#      the agent's code, and its Python environment (venv, requirements.txt)
#   2. installs the manifest and policy root-owned in /etc/varek-llama-demo
#   3. starts the threat-intel stub and VAREK's tool-call gate
#   4. writes the agent's plan (varek plan generate --from langgraph), decided
#      under the policy
#   5. runs the agent under the Warden, held to the plan, with the gate
#   6. runs it again with the gate left out (VAREK_DEMO_NO_GATE=1): the tools
#      start, and the Warden decides what they do at the kernel
#   7. shows each run's refusals (varek refusals) and audits its verdict stream
#   (output: /srv/varek-llama-demo/out/)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
BASE=/srv/varek-llama-demo
ETC=/etc/varek-llama-demo
OUT=$BASE/out
MODEL=${VAREK_DEMO_MODEL:-mistral:7b}
RUN_AS=${VAREK_DEMO_USER:-${SUDO_USER:-nobody}}
VAREK_HOME=${VAREK_HOME:-/opt/varek}
GATE_SOCK=/run/varek-gate/gate.sock
PY=${VAREK_DEMO_PYTHON:-/usr/bin/python3}    # the system's Python; the agent's venv is made from it
# the agent's packages: requirements.txt, or a file with every version and hash
# pinned (CI: varek/v1_4/adapters/requirements-frameworks-ci.txt; pip then checks each hash)
REQS=${VAREK_DEMO_REQUIREMENTS:-$HERE/requirements.txt}
MODE=${1:-all}

[ "$(id -u)" = 0 ] || { echo "run-demo.sh: run it as root (sudo ./run-demo.sh)"; exit 1; }
command -v varek > /dev/null || { echo "run-demo.sh: VAREK is not installed (make install in varek/v1_4)"; exit 1; }
id "$RUN_AS" > /dev/null 2>&1 || { echo "run-demo.sh: no user $RUN_AS (set VAREK_DEMO_USER)"; exit 1; }
GROUP=$(id -gn "$RUN_AS")
say() { printf '\n== %s\n' "$*"; }

# -- 1. the demo's directory
say "setting up $BASE (alerts, notes, the agent's code and Python environment)"
install -d -m 0755 "$BASE" "$BASE/alerts" "$BASE/app" "$OUT"
install -m 0644 "$HERE"/alerts/*.json "$BASE/alerts/"
install -m 0644 "$HERE"/agent.py "$HERE"/tools.py "$HERE"/scripted_model.py "$HERE"/requirements.txt "$BASE/app/"
install -m 0644 "$REPO/varek/v1_4/integrations/langchain/varek_langchain.py" "$BASE/app/"
rm -rf "$BASE/notes"
install -d -m 0755 -o "$RUN_AS" -g "$GROUP" "$BASE/notes"
if ! cmp -s "$REQS" "$BASE/venv/.requirements" 2> /dev/null; then
    rm -rf "$BASE/venv"
    "$PY" -m venv "$BASE/venv"
    "$BASE/venv/bin/pip" install -q -r "$REQS"
    cp "$REQS" "$BASE/venv/.requirements"
fi
# compiled now, as root: the agent may not write its own __pycache__ (the policy keeps its code read-only)
"$BASE/venv/bin/python3" -m compileall -q "$BASE/venv" "$BASE/app" > /dev/null || true
chmod -R a+rX "$BASE/app" "$BASE/venv" "$BASE/alerts"

# -- 2. the manifest and policy, root's
install -d -m 0755 "$ETC"
install -m 0644 -o root -g root "$HERE/demo.manifest" "$HERE/demo.policy" "$ETC/"
varek policy check "$ETC/demo.policy" > /dev/null

# -- 3. the threat-intel stub and the gate
PIDS=()
rm -f "$GATE_SOCK" /run/varek-llama-demo/intel.sock      # a socket left by an earlier run is not this run's
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2> /dev/null || true; done; }
trap cleanup EXIT
"$PY" "$HERE/intel_stub.py" --socket /run/varek-llama-demo/intel.sock &
PIDS+=($!)
install -d -m 0755 -o nobody /run/varek-gate
# the gate's decisions for this invocation (a JSON line each), beside the runs' output
rm -f "$OUT/gate.jsonl"; install -m 0644 -o nobody /dev/null "$OUT/gate.jsonl"
# the gate runs as nobody: it reads the policy and the manifest, and runs the Warden's check
setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups \
    "$PY" "$VAREK_HOME/integrations/langchain/varek_gate.py" --policy "$ETC/demo.policy" \
    --manifest "$ETC/demo.manifest" --socket "$GATE_SOCK" --log "$OUT/gate.jsonl" \
    --warden "$VAREK_HOME/warden" --foreground &
PIDS+=($!)
for _ in $(seq 50); do [ -S "$GATE_SOCK" ] && [ -S /run/varek-llama-demo/intel.sock ] && break; sleep 0.1; done
chgrp "$GROUP" "$GATE_SOCK"            # the agent's user may ask the gate; no one else
[ "$MODE" = --setup-only ] && { echo "set up; the gate and the stub stop when this script ends"; exit 0; }

# -- 4. the plan, from the agent's code
say "writing the agent's plan (varek plan generate --from langgraph) and deciding it under the policy"
VAREK_DEMO_MODEL=$MODEL varek plan generate --force -o "$OUT/agent.plan" --python "$BASE/venv/bin/python3" \
    --policy "$ETC/demo.policy" --from langgraph "$BASE/app" --entry agent.py:agent --app-dir "$BASE/app" \
    --file "$BASE/alerts/:ro" --file "$BASE/notes/" --file "$BASE/notes:ro" --host unix:/run/varek-llama-demo/intel.sock
chmod 644 "$OUT/agent.plan"

run_agent() {   # $1: a name for the run (the agent inherits this script's environment)
    local name=$1; shift
    local log="$OUT/$name.verdicts.log"
    rm -f "$log"
    set +e
    varek run --policy "$ETC/demo.policy" --plan "$OUT/agent.plan" --hold-to-plan --run-as "$RUN_AS" \
        --log "$log" \
        -- "$BASE/venv/bin/python3" "$BASE/app/agent.py" 2>&1 | tee "$OUT/$name.console.txt"
    set -e
    say "$name: what the Warden refused (varek refusals)"
    varek refusals "$log" 2>&1 | tee "$OUT/$name.refusals.txt" || true
    say "$name: the verdict stream, audited (varek audit)"
    varek audit "$log" 2>&1 | tail -5 | tee "$OUT/$name.audit.txt" || true
}

# the agent reaches only local services: no proxy (httpx would send even Ollama's requests to one)
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy NO_PROXY no_proxy \
    SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS
export PYTHONDONTWRITEBYTECODE=1 VAREK_DEMO_MODEL=$MODEL VAREK_GATE_SOCKET=$GATE_SOCK OLLAMA_URL=${OLLAMA_URL:-http://127.0.0.1:11434}
if [ "$MODE" = all ] || [ "$MODE" = --gate-only ]; then
    say "the agent on $MODEL, each tool call decided by VAREK first"
    VAREK_DEMO_NO_GATE=0 run_agent gate
fi
if [ "$MODE" = all ] || [ "$MODE" = --no-gate-only ]; then
    say "the same agent, the gate left out (VAREK_DEMO_NO_GATE=1): the Warden decides at the kernel"
    rm -f "$BASE"/notes/*
    VAREK_DEMO_NO_GATE=1 run_agent no-gate
fi
say "done: $OUT holds each run's console, refusals, audit and verdict stream, and the gate's decisions"
