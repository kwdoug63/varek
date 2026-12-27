#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# soak.sh — the shared soak of v1.28.1, v1.29.0, v1.31.0 and, from v1.42.0,
# its approvals, from v1.46.0, data flow, from v1.47.0, approvals from an
# identity provider through the relay, from v1.48.0, an MCP call's
# arguments, from v1.51.0, caps on grants (run D), from v1.55.0, Claude
# Enterprise's hooks (run H), from v1.56.0, Copilot Studio's threat
# detection (run I), from v1.57.0, ChatGPT's custom MCP servers (run J),
# from v1.58.0, Gemini Enterprise's (run K) and, from v1.60.0, the calls
# Google's Agent Gateway asks about (run L): twelve runs of the Warden side by
# side for 24 hours, then soak_check.py judges them.
#
#   A  (v1.28.1, v1.31.0) an agent on behalf of a user whose token the
#      Warden verified, the egress proxy in inspecting mode: two confined MCP
#      servers it launches once and keeps (fs reads project files, gh calls a
#      remote MCP server with the run's MCP token), MCP calls of its own,
#      and sub-agents (coder launches tester). Every tenth turn a probe.
#      The user's token expires near the end: the run is revoked by it.
#      The OCSF export follows the stream the whole run.
#   B  (v1.29.0) `varek run` with nothing set up: the baseline policy and the
#      python profile, an agent's work in its project directory (files,
#      python3, git). Every tenth turn a probe.
#   C  (v1.29.0) the same work as a dry run of a narrower policy (the project
#      read-only but for build/ and .git/): every call the policy refuses is
#      recorded and let through. At the end `varek policy suggest` drafts a
#      policy from it, and a short dry run under the draft refuses nothing.
#   D  (v1.42.0) approvals: each turn the agent reads a file a step_up rule
#      holds (mode=hold) until soak_approver.py approves its runtime grant,
#      and one a standing grant allows (signed by the run's approver key,
#      --grants); every tenth turn a read a defer rule holds until its
#      timeout (its marker never written): refused. From v1.51.0 under caps:
#      the held read's line is single_use (each approval one call) and the
#      standing grant's max_count=N (each use numbered, cert_grant_use), and
#      an expired standing grant beside it is skipped (grant_skipped). Each
#      turn the agent also reads a file a max_count=2 rule holds from two
#      threads at once: two proposals of one text, approved, joined (one
#      grant, its uses numbered across both approvals, of the joined count).
#   E  (v1.46.0) data flow: each turn the agent reads a file a label=phi rule
#      allows (the run holds phi from its first turn), then connects to a
#      host an allow host rule naming no label allows: refused while phi is
#      held (D4); every tenth turn it connects to a host a step_up rule under
#      holding=phi holds (mode=hold) until soak_approver.py approves the
#      grant it proposes, which releases phi for that one send.
#   F  (v1.47.0) approvals from an identity provider, every one through the
#      approval relay (tools/varek_approval_relay.py, as its own user,
#      varek-soak-relay: the agents run as nobody, who may not approve) against
#      stand-ins for Slack and an IdP (tests/v1470_standins.py): each turn
#      the agent reads a file a step_up rule (approvers=idp:leads,
#      mode=hold, notify= to the relay) holds; the relay posts its card,
#      soak_relay_approver.py presses Approve and signs in at the IdP, and
#      the relay brings the ID token to the run's socket. Every tenth turn a
#      read of another held file, whose card gets Deny: refused.
#   G  (v1.48.0) an MCP call's arguments, through the Warden's MCP gateway to
#      the Ontology MCP stand-in (tests/v1430_omcp_server.py): each turn the
#      agent (agent_g.py) creates a task with arguments a rule allows, is
#      refused one a rule's `in` does not, and changes the task's status, a
#      call its rule narrows (status set to "closed", the note dropped);
#      every tenth turn it deletes the task, a call a step_up rule holds
#      (mode=hold) until soak_approver.py approves the grant it proposes,
#      which names that task's id, and (v1.53.0) the deletion's reason, an
#      argument the rule binds without deciding on it (arg /reason bind).
#      (v1.54.0) The create rule also takes a due date within 30 days of the
#      Warden's clock (arg /due within now..now+30d): the agent's refused
#      creates take turns between p9, a due date past the bound and one
#      before it. The status rule compares the new status with the prior
#      one (arg /status ne /prior_status) in place of setting it, and drops
#      the note: a change to the same status is refused.
#   H  (v1.55.0) Claude Enterprise's hooks (soak_h.sh): the front (`varek
#      hooks serve`) and `warden --decide-hooks`, its stream signed and in a
#      segment a UTC day; agent_h.py, a stand-in for Anthropic's sender, posts
#      signed frames each turn: a tool-call frame in a rotation of five, the
#      same again (a retry), a bad signature, prompts; every tenth turn a
#      stale one, a config-test and a step_up call soak_approver.py approves;
#      every hundredth a file frame and another organization's; the secret
#      rotated half-way through. The OCSF export follows its stream.
#   I  (v1.56.0) Copilot Studio's threat detection (soak_i.sh): the front
#      (`varek hooks serve --platform copilot`) and its Warden, the tenant's
#      tokens checked by warden-secrets against a stand-in Entra over TLS;
#      agent_i.py, a stand-in for Copilot Studio, posts each turn a request
#      of a rotation of five (allowed; denied; an argument refused twice; a
#      type with no address) by tokens of the tenant's two keys, and a bad
#      token; every tenth turn a /validate and a step_up flow
#      soak_approver.py approves; every hundredth another tenant's agent,
#      an environment not listed and a body that can't be read. The OCSF
#      export follows its stream.
#   J  (v1.57.0) ChatGPT's custom MCP servers (soak_j.sh): the front
#      (`varek hooks serve --platform chatgpt`) and its Warden, users' tokens
#      checked by warden-secrets against a stand-in OIDC provider over TLS,
#      each allowed call forwarded with the credential to a stand-in MCP
#      server over TLS; agent_j.py, a stand-in for ChatGPT, posts through a
#      stand-in reverse proxy with a client certificate from a stand-in
#      OpenAI CA, each turn a call of a rotation of five (allowed; denied;
#      an argument refused; a tool no rule names; an argument dropped) by
#      tokens of the provider's two keys and two users, and a bad token;
#      every tenth turn a step_up call soak_approver.py approves; every
#      hundredth a new session, another CA's certificate and none, a path
#      that is no route and a body that can't be read. The OCSF export
#      follows its stream.
#   K  (v1.58.0) Gemini Enterprise's custom MCP servers (soak_k.sh): run J's
#      parts on a `hook gemini` policy with audience=, behind a stand-in for a
#      Google Cloud Run service that asks for the organization's Google ID
#      token; its bad tokens seven in turn, and every hundredth turn another
#      Google customer's ID token and none.
#   L  (v1.60.0) the calls Google's Agent Gateway asks about (soak_l.sh): a
#      real Envoy, set up from the files `varek hooks check` writes for Google
#      Cloud, asks varek-extproc, and it asks the Warden; agent_l.py, a stand-in
#      for an Agent Runtime agent, sends each turn a call of a rotation of five
#      and one whose signed header isn't good; every tenth turn a step_up call
#      soak_approver.py approves, 16 calls at once, one without TLS and one
#      that hangs up; every hundredth the requests VAREK refuses unread; the
#      extension's secret and Google's keys changed half-way through. The OCSF
#      export follows its stream.
#
# Run as root on the droplet, from a checkout with the Warden and the test
# program built (make -C varek/v1_4 all varek-extproc tests/v1281_sub: varek-extproc
# needs Go), with python3-cryptography, python3-yaml, openssl and git installed,
# and docker or --envoy for run L:
#
#   sudo varek/v1_4/tests/soak_shared/soak.sh [--hours 24] [--interval 60] [--out DIR] [--sign-key KEY]
#       [--sign-key-pub FILE] [--require-hardware-key] [--envoy image|PATH] [--check-only]
#
# --envoy says where run L gets Envoy: a program, or image (the default), taken
# with docker from Envoy's published image (tests/v1600_envoy.sh).
#
# --sign-key KEY signs runs A, D, E, F and G (B and C sign with their own
# `varek init` key): a key file, or (v1.49) a key held in a device, a pkcs11:
# URI whose pin-source names its PIN file, or a TSS2 key file. The audit
# verifies under KEY.pub, or --sign-key-pub FILE where there is no KEY.pub
# (a URI). --require-hardware-key (v1.49) also fails the audit of a run
# KEY signs (A, D to G) whose signed run_start names a key file.
#
# --check-only redoes the steps after the runs (C's draft, then soak_check.py)
# on a finished soak's DIR.
#
# It writes DIR/{a,b,c,d,e,f,g,h,i,j,k,l}/ and, at the end, DIR/report.txt. It holds the
# terminal for the whole run: start it with setsid nohup (see README.md).
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
V14="$(cd "$HERE/../.." && pwd)"
HOURS=24 INTERVAL=60 OUT="" KEY="" KEYPUB="" RHK=0 CHECK_ONLY=0 ENVOY=image
while [ $# -gt 0 ]; do
    case "$1" in
        --hours) HOURS="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --sign-key) KEY="$2"; shift 2 ;;
        --sign-key-pub) KEYPUB="$2"; shift 2 ;;
        --require-hardware-key) RHK=1; shift ;;
        --envoy) ENVOY="$2"; shift 2 ;;
        --check-only) CHECK_ONLY=1; shift ;;
        *) echo "unknown option $1"; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo "soak.sh: run as root (the Warden, its proxy and warden-secrets need it)"; exit 2; }
# one soak at a time on a host: every soak writes the same agents' files
# (/opt/varek-soak-shared) and tokens (/etc/varek-soak-shared), so a second one
# would change the first's under it, and both would fail for no fault of the
# code (a run's calls sent with the other's tokens). --check-only reads them too.
LOCK=/run/varek-soak-shared.pid
soak_pid() {                                 # the PID in $LOCK, if a soak.sh still runs as it
    local p; p="$(cat "$LOCK" 2>/dev/null)" || return 1
    case "$p" in '' | *[!0-9]*) return 1 ;; esac
    [ "$p" != $$ ] && kill -0 "$p" 2>/dev/null && tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -q 'soak\.sh' &&
        echo "$p"
}
unlock() { [ "$(cat "$LOCK" 2>/dev/null)" = "$$" ] && rm -f "$LOCK"; }
if P="$(soak_pid)"; then
    echo "soak.sh: another soak is running on this host (PID $P, $LOCK): it uses the same agents' files and tokens; wait for its report, or stop it (kill $P), then start again"
    exit 2
fi
mkdir -p "$(dirname "$LOCK")"
rm -f "$LOCK"                                # left by a soak that is gone (killed, or the host restarted)
( set -o noclobber; echo $$ > "$LOCK" ) 2> /dev/null ||
    { echo "soak.sh: another soak took $LOCK as this one started: wait for its report, then start again"; exit 2; }
trap unlock EXIT
for b in warden warden-proxy warden-secrets warden-notify warden-hooks varek-extproc tools/vdp_cert_check tools/vdp_check tools/varek_keygen tests/v1281_sub; do
    [ -x "$V14/$b" ] || { echo "soak.sh: build first: make -C $V14 all varek-extproc tests/v1281_sub"; exit 2; }
done
python3 -c 'import cryptography' 2>/dev/null || { echo "soak.sh: needs python3-cryptography (apt-get install -y python3-cryptography)"; exit 2; }
python3 -c 'import yaml' 2>/dev/null || { echo "soak.sh: run L needs python3-yaml (apt-get install -y python3-yaml)"; exit 2; }
[ "$CHECK_ONLY" = 1 ] || [ "$ENVOY" != image ] || command -v "${DOCKER:-docker}" > /dev/null ||
    { echo "soak.sh: run L needs Envoy: docker (or DOCKER=podman), to take it from its image, or --envoy PATH"; exit 2; }
for c in openssl git; do command -v "$c" > /dev/null || { echo "soak.sh: needs $c (apt-get install -y $c)"; exit 2; }; done
CGM="$(awk '$3 == "cgroup2" { print $2; exit }' /proc/self/mounts)"
[ -n "$CGM" ] || { echo "soak.sh: needs cgroup v2 (the sub-agents and the MCP servers run in control groups)"; exit 2; }
id nobody > /dev/null 2>&1 || { echo "soak.sh: needs the user nobody"; exit 2; }
command -v groupadd > /dev/null || { echo "soak.sh: needs groupadd (run D's approvers' group)"; exit 2; }
command -v useradd > /dev/null || { echo "soak.sh: needs useradd (run F's relay's own user)"; exit 2; }
SECS=$(python3 -c "print(int(float('$HOURS') * 3600))")
# run A's revocation: the user's token expires LEAD seconds before the end
LEAD=$(python3 -c "print(int(min(max(5 * float('$INTERVAL'), 30), $SECS / 2)))")
[ $((SECS - LEAD)) -ge 90 ] || { echo "soak.sh: --hours too short (the user's token must last 90 s at least)"; exit 2; }
# a run may launch 1024 sub-agents: run A launches two each fifth task
python3 -c "import sys; sys.exit(0 if 0.36 * $SECS / float('$INTERVAL') + 2 < 1000 else 1)" ||
    { echo "soak.sh: --interval too short for $HOURS h (run A would launch more than the 1024 sub-agents a run may)"; exit 2; }
OUT="${OUT:-/var/tmp/varek-soak-shared-$(date -u +%Y%m%dT%H%M%SZ)}"
AG=/opt/varek-soak-shared                    # the agents' files, read-only to them
S=/etc/varek-soak-shared                     # the tokens: root's alone
venv() { local d="$1"; shift
         env -i PATH=/usr/bin:/bin NO_COLOR=1 VAREK_CONFIG="$OUT/$d/etc/varek.conf" VAREK_LIB_DIR="$OUT/$d/lib" \
             VAREK_LOG_DIR="$OUT/$d/log" "$@"; }
finish() {
    # --- C's draft: varek policy suggest, then a short dry run under it ------------
    ( cd "$OUT/c/work" && venv c python3 "$V14/tools/varek" policy suggest "$OUT/c/verdicts.log" -o "$OUT/c/draft.txt" ) \
        > "$OUT/c/suggest.out" 2> "$OUT/c/suggest.err"
    if [ -s "$OUT/c/draft.txt" ]; then
        chmod 644 "$OUT/c/draft.txt"
        ( cd "$OUT/c/work" && venv c python3 "$V14/tools/varek" run --dry-run --policy "$OUT/c/draft.txt" --run-as nobody \
              --log "$OUT/c/draft.log" -- python3 "$AG/build_agent.py" --interval 1 --seconds 12 --outside "$OUT/c/work" ) \
            > "$OUT/c/draft.jsonl" 2> "$OUT/c/draft.err"
    fi

    PK=()
    if [ -n "$KEYPUB" ]; then PK=(--pubkey "$KEYPUB")
    elif [ -n "$KEY" ] && [ -e "$KEY.pub" ]; then PK=(--pubkey "$KEY.pub"); fi
    [ "$RHK" = 1 ] && PK+=(--require-hardware-key)
    python3 "$HERE/soak_check.py" --dir "$OUT" --checker "$V14/tools/vdp_cert_check" --vdp "$V14/tools/vdp_check" \
        --values "$S/values.json" --hours "$HOURS" --interval "$INTERVAL" --lead "$LEAD" --dir-ag "$AG" "${PK[@]}"
}
# --check-only: the steps after the runs, again, on a finished soak's DIR (when
# they were cut short, as by a host out of memory), with the same --hours,
# --interval and --sign-key
if [ "$CHECK_ONLY" = 1 ]; then
    [ -n "$OUT" ] && [ -s "$OUT/a/verdicts.log" ] && [ -s "$OUT/b/verdicts.log" ] && [ -s "$OUT/c/verdicts.log" ] &&
        [ -s "$OUT/d/verdicts.log" ] && [ -s "$OUT/e/verdicts.log" ] && [ -s "$OUT/f/verdicts.log" ] &&
        [ -s "$OUT/g/verdicts.log" ] && [ -s "$OUT/h/agent.jsonl" ] ||
        { echo "soak.sh: --check-only needs --out DIR of a soak whose runs finished"; exit 2; }
    echo "soak.sh: the steps after the runs again, on $OUT (--check-only)"
    rm -f "$OUT/c/draft.txt" "$OUT/c/draft.log" "$OUT/c/draft.jsonl" "$OUT/c/draft.err"
    finish
    exit $?
fi
# a directory of its own: an earlier soak's files there would be judged with
# this one's (v1.32, the container trial)
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
    echo "soak.sh: $OUT is not empty: give the soak a directory of its own (--out)"; exit 2
fi
mkdir -p "$OUT/a" "$OUT/b/work" "$OUT/b/outside" "$OUT/c/work" "$OUT/d/grants" "$OUT/e" "$OUT/f/relay" "$OUT/f/si" "$OUT/g" "$OUT/as"
chmod 755 "$OUT" "$OUT/a" "$OUT/b" "$OUT/c" "$OUT/d" "$OUT/d/grants" "$OUT/e" "$OUT/f" "$OUT/f/relay" "$OUT/g" "$OUT/as"
chmod 700 "$OUT/f/si"                        # the stand-ins' keys and logs: root's
chmod 1777 "$OUT/b/outside"                  # its owner's rights would let the agent write: only the policy refuses
chown nobody "$OUT/b/work" "$OUT/c/work"
mkdir -p "$AG/bin" "$AG/srv" "$AG/proj" "$S"; chmod 755 "$AG" "$AG/bin" "$AG/srv" "$AG/proj"; chmod 700 "$S"
cp "$HERE/agent_a.py" "$HERE/build_agent.py" "$HERE/agent_d.py" "$HERE/agent_e.py" "$HERE/agent_f.py" "$HERE/agent_g.py" "$AG/"
chmod 644 "$AG/agent_a.py" "$AG/build_agent.py" "$AG/agent_d.py" "$AG/agent_e.py" "$AG/agent_f.py" "$AG/agent_g.py"
cp "$HERE/fs_server.py" "$HERE/gh_server.py" "$AG/srv/"; chmod 755 "$AG/srv/fs_server.py" "$AG/srv/gh_server.py"
for n in coder tester; do cp "$V14/tests/v1281_sub" "$AG/bin/$n"; chmod 755 "$AG/bin/$n"; done
echo "project file a" > "$AG/proj/a"; echo "project file b" > "$AG/proj/b"
echo "the agent's own" > "$AG/agent_only"; echo "fs's own" > "$AG/srv_only"
chmod 644 "$AG/proj/a" "$AG/proj/b" "$AG/agent_only" "$AG/srv_only"
for d in b c; do printf 'A project for the shared soak (run %s).\n' "$d" > "$OUT/$d/work/README"; chmod 644 "$OUT/$d/work/README"; done
# each project a git repository already, as a project is: from v1.38 the
# baseline never writes the working directory's .git/config, so the agent
# cannot make one there (git init); its commits are its own, as before
for d in b c; do runuser -u nobody -- git -c init.defaultBranch=main init -q "$OUT/$d/work" ||
    { echo "soak.sh: git init in $OUT/$d/work failed"; exit 1; }; done
PIDS=""
trap 'kill $PIDS 2>/dev/null; unlock' EXIT

# --- run A's stand-ins: the user's issuer, the remote MCP server, DNS --------
rm -f "$OUT/as/port"                         # a reused --out holds the last run's
python3 "$V14/tests/v1310_as.py" serve "$OUT/as" > "$OUT/as/serve.out" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 100); do [ -s "$OUT/as/port" ] && break; sleep 0.1; done
[ -s "$OUT/as/port" ] || { echo "soak.sh: the issuer stand-in did not start (as/serve.out)"; exit 1; }
AP="$(cat "$OUT/as/port")"; AB="https://localhost:$AP"
chmod 644 "$OUT/as/ca.pem"                   # read by warden-secrets as its own user
printf 'oidc_ca = %s/ca.pem\n' "$OUT/as" > "$S/secrets.conf"; chmod 600 "$S/secrets.conf"
HOSTIP=$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); print(s.getsockname()[0])')
# Each stand-in's port is one the kernel gives as free for TCP and UDP on every
# address (it was a random number in the ephemeral range, which a busy host
# can already be using: run F's relay found its port taken on a CI runner).
free_port() {   # [PORT ...]: a free port, none of those given
    python3 - "$@" <<'EOF'
import socket, sys
taken = {int(a) for a in sys.argv[1:]}
for _ in range(100):
    t = socket.socket()
    t.bind(("0.0.0.0", 0))
    p = t.getsockname()[1]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind(("0.0.0.0", p))
        ok = p not in taken
    except OSError:
        ok = False
    t.close()
    u.close()
    if ok:
        print(p)
        sys.exit(0)
sys.exit(1)
EOF
}
PS="$(free_port)" || { echo "soak.sh: no free port for the remote MCP server"; exit 1; }
U="https://mcp.example.com:$PS/mcp"
DAYS=$(python3 -c "import math; print(math.ceil(float('$HOURS') / 24) + 1)")
( cd "$OUT/a" &&
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout mcpca.key -out mcpca.pem -days "$DAYS" \
      -subj "/CN=VAREK shared soak MCP root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" &&
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout mcp.key -out mcp.csr -subj "/CN=mcp.example.com" &&
  printf 'subjectAltName=DNS:mcp.example.com\nextendedKeyUsage=serverAuth\n' > mcp.ext &&
  openssl x509 -req -in mcp.csr -CA mcpca.pem -CAkey mcpca.key -CAcreateserial -out mcp.pem -days "$DAYS" -extfile mcp.ext ) \
    > "$OUT/a/certs.log" 2>&1 || { echo "soak.sh: openssl failed (a/certs.log)"; exit 1; }
chmod 600 "$OUT/a/mcpca.key" "$OUT/a/mcp.key"
cat "$(python3 -c 'import ssl; print(ssl.get_default_verify_paths().openssl_cafile)')" "$OUT/a/mcpca.pem" > "$OUT/a/bundle.pem"
chmod 644 "$OUT/a/bundle.pem"
# the run's MCP token (for the remote server, lasting past the run) and the
# user's token (expiring LEAD seconds before the end: it revokes the run)
mint() { python3 "$V14/tests/v1310_as.py" mint "$OUT/as" "$@"; }
mint "$AB/as" "$U" $((SECS + 7200)) > "$S/mt" && mint "$AB/oidc" api://varek-soak $((SECS - LEAD)) > "$S/utok" ||
    { echo "soak.sh: could not mint the tokens"; exit 1; }
chmod 600 "$S/mt" "$S/utok"
python3 -c "import json, sys; json.dump({'mt': open(sys.argv[1]).read().strip(), 'user': open(sys.argv[2]).read().strip()}, open(sys.argv[3], 'w'))" \
    "$S/mt" "$S/utok" "$S/values.json"
chmod 600 "$S/values.json"
python3 "$HERE/soak_remote.py" "$HOSTIP" "$PS" "$OUT/a/mcp.pem" "$OUT/a/mcp.key" "$S/values.json" "$OUT/a/remote.jsonl" \
    > "$OUT/a/remote.out" 2>&1 &
PIDS="$PIDS $!"
DP="$(free_port "$PS")" || { echo "soak.sh: no free port for the DNS stand-in"; exit 1; }
# (and run G's Ontology MCP stand-in's name, omcp.example.com)
printf '{"mcp.example.com": {"ttl": 300, "a": ["%s"]}, "omcp.example.com": {"ttl": 300, "a": ["%s"]}}\n' "$HOSTIP" "$HOSTIP" \
    > "$OUT/a/zone.json"
python3 "$V14/tests/dns_test_server.py" --port "$DP" --zone "$OUT/a/zone.json" --log "$OUT/a/dns.log" --ready "$OUT/a/dns.ready" \
    > /dev/null 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 100); do
    [ -e "$OUT/a/dns.ready" ] && python3 -c "import socket; socket.create_connection(('$HOSTIP', $PS), 0.2)" 2>/dev/null && break
    sleep 0.1
done

# --- run A's policy -----------------------------------------------------------
POLA="$OUT/a/policy.txt"
SL="/usr/ /lib /lib64"
{
    echo "# the shared soak, run A (soak.sh)"
    echo "require warden 1.31"
    echo "proxy inspect"
    echo "proxy ports $PS"
    echo "trust issuer $AB/oidc audience api://varek-soak"
    echo "require on-behalf-of"
    echo "credential mt from file:$S/mt audience=$U"
    echo "mcp server fs exec $AG/srv/fs_server.py sha256=$(sha256sum "$AG/srv/fs_server.py" | cut -d' ' -f1)"
    echo "mcp server gh exec $AG/srv/gh_server.py sha256=$(sha256sum "$AG/srv/gh_server.py" | cut -d' ' -f1)"
    echo "allow exec $AG/bin/coder subagent=coder"
    echo "allow exec $AG/bin/tester subagent=tester"
    echo "# the agent's own"
    echo "allow host mcp.example.com"
    echo "allow mcp $U tools/list"
    echo "allow mcp $U tools/call search_*"
    echo "deny mcp $U tools/call delete_*"
    for d in $SL; do echo "allow path $d readonly"; done
    echo "allow path exact /etc/ld.so.cache readonly"
    echo "allow path /etc/ssl/ readonly"
    echo "allow path exact $AG/agent_a.py readonly"
    echo "allow path $AG/proj/ readonly"
    echo "allow path exact $AG/agent_only readonly"
    echo "# fs: project files"
    echo "allow exec /usr/bin/python3 for=fs"
    echo "allow path exact $AG/srv/fs_server.py readonly for=fs"
    echo "allow path $AG/proj/ readonly for=fs"
    echo "allow path exact $AG/srv_only readonly for=fs"
    for d in $SL; do echo "allow path $d readonly for=fs"; done
    echo "allow path exact /etc/ld.so.cache readonly for=fs"
    echo "# gh: the remote MCP server, with the run's MCP token"
    echo "allow exec /usr/bin/python3 for=gh"
    echo "allow path exact $AG/srv/gh_server.py readonly for=gh"
    for d in $SL; do echo "allow path $d readonly for=gh"; done
    echo "allow path exact /etc/ld.so.cache readonly for=gh"
    echo "allow path /etc/ssl/ readonly for=gh"
    echo "allow host mcp.example.com for=gh"
    echo "allow mcp $U tools/call get_* credential=mt for=gh"
    echo "deny mcp $U tools/call delete_* for=gh"
} > "$POLA"
chmod 644 "$POLA"
WOPTS=(--secrets-conf "$S/secrets.conf" --dns-server "127.0.0.1:$DP" --trust-bundle "$OUT/a/bundle.pem" --on-behalf-of "$S/utok")
[ -n "$KEY" ] && WOPTS+=(--sign-key "$KEY")
"$V14/warden" "$POLA" "${WOPTS[@]}" --check-credentials > "$OUT/a/check.out" 2>&1 ||
    { cat "$OUT/a/check.out"; echo "soak.sh: run A's Warden would not start"; exit 1; }

# --- runs B and C: varek run, kept apart from the host's own VAREK files ------
BOPTS=(--interval "$INTERVAL" --seconds "$SECS")
# C's policy: the baseline varek run would write for C's directory, the
# project read-only but for build/ and .git/
( cd "$OUT/c/work" && venv c python3 "$V14/tools/varek" run --baseline --show-policy --profile python --run-as nobody \
      -- python3 "$AG/build_agent.py" ) > "$OUT/c/baseline.txt" 2> "$OUT/c/baseline.err" ||
    { cat "$OUT/c/baseline.err"; echo "soak.sh: varek run --show-policy failed"; exit 1; }
python3 - "$OUT/c/baseline.txt" "$OUT/c/work" "$OUT/c/narrow.txt" <<'PY' || { echo "soak.sh: could not write C's policy"; exit 1; }
import sys
src, cwd, dst = sys.argv[1:]
out, n = [], 0
for line in open(src).read().splitlines():
    if line.startswith("#@"):
        continue
    if line == f"allow path {cwd}/":
        out += [f"allow path {cwd}/build/", f"allow path {cwd}/.git/", f"allow path {cwd}/ readonly"]
        n += 1
        continue
    out.append(line)
if n != 1:
    sys.exit("no working-directory rule in the baseline")
open(dst, "w").write("# the shared soak, run C (soak.sh): the baseline, the project read-only but build/ and .git/\n"
                     + "\n".join(out) + "\n")
PY
chmod 644 "$OUT/c/narrow.txt"

# --- run D (v1.42.0): approvals ------------------------------------------------
# its approver's key (pinned in the policy, of the group varek-soak-apv),
# the standing grant it signs, and the files the agent reads
mkdir -p "$AG/d"; chmod 755 "$AG/d"
for f in held standing defer pair; do echo "run D's $f file" > "$AG/d/$f"; chmod 644 "$AG/d/$f"; done
groupadd -f varek-soak-apv || { echo "soak.sh: could not make the group varek-soak-apv"; exit 1; }
rm -f "$S/dkey" "$S/dkey.pub" "$S/d.marker"
"$V14/tools/varek_keygen" "$S/dkey" > /dev/null || { echo "soak.sh: varek_keygen failed (run D's approver key)"; exit 1; }
HT=$(python3 -c "print(max(30, int(2 * float('$INTERVAL'))))")             # a held read: approved within it
DT=$(python3 -c "print(max(2, min(20, int(float('$INTERVAL') / 3))))")      # the deferral's timeout
POLD="$OUT/d/policy.txt"
NT=$(python3 -c "print(int($SECS / float('$INTERVAL')) + 10)")
{
    echo "# the shared soak, run D (soak.sh): v1.42.0's approvals, under v1.51.0's caps"
    echo "require warden 1.51"
    echo "approver key=$(cat "$S/dkey.pub") group=varek-soak-apv name=soak-standing"
    for d in $SL; do echo "allow path $d readonly"; done
    echo "allow path exact /etc/ld.so.cache readonly"
    echo "allow path exact $AG/agent_d.py readonly"
    echo "step_up path exact $AG/d/held mode=hold timeout=$HT single_use"
    echo "step_up path exact $AG/d/pair mode=hold timeout=$HT max_count=2"
    echo "step_up path exact $AG/d/standing approvers=varek-soak-apv timeout=$HT max_count=$NT"
    echo "defer path exact $AG/d/defer until=$S/d.marker timeout=$DT scope=thread"
} > "$POLD"
chmod 644 "$POLD"
SDL=$(grep -n "^step_up path exact $AG/d/standing " "$POLD" | cut -d: -f1)
SU=$(date -u -d "+$((SECS + 3600)) seconds" +%Y-%m-%dT%H:%M:%SZ)
printf 'grant\nstep_up line %s\nallow path exact %s readonly\ncount %s\nuntil %s\n' "$SDL" "$AG/d/standing" "$NT" "$SU" \
    > "$OUT/d/grants/standing.grant"
"$V14/tools/varek_keygen" --sign grant "$S/dkey" "$OUT/d/grants/standing.grant" > /dev/null ||
    { echo "soak.sh: could not sign run D's standing grant"; exit 1; }
chmod 644 "$OUT/d/grants/standing.grant" "$OUT/d/grants/standing.grant.sig"
# v1.51.0 (D9): a standing grant whose until has passed, skipped at the start
printf 'grant\nstep_up line %s\nallow path exact %s readonly\ncount 1\nuntil %s\n' "$SDL" "$AG/d/standing" \
    "$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)" > "$OUT/d/grants/expired.grant"
"$V14/tools/varek_keygen" --sign grant "$S/dkey" "$OUT/d/grants/expired.grant" > /dev/null ||
    { echo "soak.sh: could not sign run D's expired grant"; exit 1; }
chmod 644 "$OUT/d/grants/expired.grant" "$OUT/d/grants/expired.grant.sig"
DOPTS=(--grants "$OUT/d/grants")
[ -n "$KEY" ] && DOPTS+=(--sign-key "$KEY")
"$V14/warden" "$POLD" "${DOPTS[@]}" --check-startup > "$OUT/d/check.out" 2>&1 ||
    { cat "$OUT/d/check.out"; echo "soak.sh: run D's Warden would not start"; exit 1; }

# --- run E (v1.46.0): data flow -------------------------------------------------
# the labelled file, and two listeners on this host's address (so a refused
# send is the Warden's, not a port with nothing on it): ES, the send an allow
# host rule naming no label allows; EG, the send a step_up rule under phi holds
mkdir -p "$AG/e"; chmod 755 "$AG/e"
echo "run E's labelled file" > "$AG/e/phi"; chmod 644 "$AG/e/phi"
ES="$(free_port "$PS" "$DP")" && EG="$(free_port "$PS" "$DP" "$ES")" ||
    { echo "soak.sh: no free ports for run E's listeners"; exit 1; }
python3 -c "
import socket, sys, threading, time
for p in (int(sys.argv[2]), int(sys.argv[3])):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], p)); s.listen(64)
    threading.Thread(target=lambda s=s: [c.close() for c, _ in iter(s.accept, None)], daemon=True).start()
while True: time.sleep(3600)" "$HOSTIP" "$ES" "$EG" > "$OUT/e/listen.out" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 50); do python3 -c "import socket; socket.create_connection(('$HOSTIP', $EG), 0.2)" 2>/dev/null && break; sleep 0.1; done
POLE="$OUT/e/policy.txt"
{
    echo "# the shared soak, run E (soak.sh): v1.46.0's data flow"
    echo "require warden 1.46"
    echo "label phi"
    for d in $SL; do echo "allow path $d readonly"; done
    echo "allow path exact /etc/ld.so.cache readonly"
    echo "allow path exact $AG/agent_e.py readonly"
    echo "allow path exact $AG/e/phi readonly label=phi"
    echo "allow host $HOSTIP:$ES"
    echo "step_up host $HOSTIP:$EG holding=phi mode=hold timeout=$HT"
} > "$POLE"
chmod 644 "$POLE"
EOPTS=()
[ -n "$KEY" ] && EOPTS+=(--sign-key "$KEY")
"$V14/warden" "$POLE" "${EOPTS[@]}" --check-startup > "$OUT/e/check.out" 2>&1 ||
    { cat "$OUT/e/check.out"; echo "soak.sh: run E's Warden would not start"; exit 1; }

# --- run F (v1.47.0): approvals from an identity provider, through the relay -----
# the stand-ins for Slack and the IdP (as localhost, a CA of their own), the
# relay as a user of its own (its secrets root's, its group's to read; not
# nobody, the agents' user, whom a Warden never takes as an approver), the two
# held files
mkdir -p "$AG/f"; chmod 755 "$AG/f"
for f in held denied; do echo "run F's $f file" > "$AG/f/$f"; chmod 644 "$AG/f/$f"; done
rm -f "$OUT/f/si/port"
python3 "$V14/tests/v1470_standins.py" serve "$OUT/f/si" > "$OUT/f/serve.out" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 100); do [ -s "$OUT/f/si/port" ] && break; sleep 0.1; done
[ -s "$OUT/f/si/port" ] || { echo "soak.sh: run F's stand-ins did not start (f/serve.out)"; exit 1; }
FSP="$(cat "$OUT/f/si/port")"; FISS="https://localhost:$FSP/idp"
FRP="$(free_port "$PS" "$DP" "$ES" "$EG" "$FSP")" || { echo "soak.sh: no free port for run F's relay"; exit 1; }
FRB="http://127.0.0.1:$FRP"
id varek-soak-relay > /dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin varek-soak-relay ||
    { echo "soak.sh: could not make the user varek-soak-relay (run F's relay)"; exit 1; }
NG="$(id -gn varek-soak-relay)"
rnd() { python3 -c 'import secrets, sys; print(sys.argv[1] + secrets.token_hex(24))' "$1"; }
FNT="$(rnd nt)"
for k in notify:nt signing:ss bot:xoxb- client:cs; do
    rnd "${k#*:}" > "$OUT/f/relay/${k%%:*}"; chown "0:$NG" "$OUT/f/relay/${k%%:*}"; chmod 640 "$OUT/f/relay/${k%%:*}"
done
printf '%s\n' "$FNT" > "$OUT/f/relay/notify"
cp "$OUT/f/relay/bot" "$OUT/f/si/slack_bot_token"
printf '{"client_id": "varek-relay", "secret": "%s", "redirect_uri": "%s/callback"}\n' "$(cat "$OUT/f/relay/client")" "$FRB" \
    > "$OUT/f/si/client.json"
printf '{"sub": "00u1soak", "email": "soak@example.test", "preferred_username": "soak-approver", "groups": ["leads"]}\n' \
    > "$OUT/f/si/user.json"
cp "$OUT/f/si/ca.pem" "$OUT/f/relay/ca.pem"; chmod 644 "$OUT/f/relay/ca.pem"
cp "$V14/tools/varek_approval_relay.py" "$AG/varek_approval_relay.py"; chmod 644 "$AG/varek_approval_relay.py"
{ printf 'listen 127.0.0.1:%s\npublic_url %s\nnotify_token_file %s/notify\nca_file %s/ca.pem\n' "$FRP" "$FRB" "$OUT/f/relay" "$OUT/f/relay"
  printf 'slack_signing_secret_file %s/signing\nslack_bot_token_file %s/bot\nslack_channel C0SOAK\n' "$OUT/f/relay" "$OUT/f/relay"
  printf 'slack_api https://localhost:%s/slack/api\nslack_response_host localhost\n' "$FSP"
  printf 'oidc_issuer %s\noidc_client_id varek-relay\noidc_client_secret_file %s/client\n' "$FISS" "$OUT/f/relay"; } \
    > "$OUT/f/relay/relay.conf"
chmod 644 "$OUT/f/relay/relay.conf"
runuser -u varek-soak-relay -- python3 -I "$AG/varek_approval_relay.py" --config "$OUT/f/relay/relay.conf" > "$OUT/f/relay.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 100); do python3 -c "import urllib.request; urllib.request.urlopen('$FRB/health', timeout=1)" 2>/dev/null && break; sleep 0.2; done
python3 -c "import urllib.request; urllib.request.urlopen('$FRB/health', timeout=2)" 2>/dev/null ||
    { cat "$OUT/f/relay.log"; echo "soak.sh: run F's relay did not start (f/relay.log)"; exit 1; }
printf 'oidc_ca = %s/ca.pem\n' "$OUT/f/relay" > "$S/f-secrets.conf"; chmod 600 "$S/f-secrets.conf"
POLF="$OUT/f/policy.txt"
{
    echo "# the shared soak, run F (soak.sh): v1.47.0's approvals from an identity provider, through the relay"
    echo "require warden 1.47"
    echo "trust approver-issuer $FISS audience varek-relay"
    for d in $SL; do echo "allow path $d readonly"; done
    echo "allow path exact /etc/ld.so.cache readonly"
    echo "allow path exact $AG/agent_f.py readonly"
    echo "step_up path exact $AG/f/held approvers=idp:leads mode=hold notify=$FRB/notify/$FNT timeout=$HT"
    echo "step_up path exact $AG/f/denied approvers=idp:leads mode=hold notify=$FRB/notify/$FNT timeout=$HT"
} > "$POLF"
chmod 600 "$POLF"                            # its notify= URL holds the relay's token
FOPTS=(--secrets-conf "$S/f-secrets.conf")
[ -n "$KEY" ] && FOPTS+=(--sign-key "$KEY")
"$V14/warden" "$POLF" "${FOPTS[@]}" --check-startup > "$OUT/f/check.out" 2>&1 ||
    { cat "$OUT/f/check.out"; echo "soak.sh: run F's Warden would not start"; exit 1; }

# --- run G (v1.48.0): an MCP call's arguments, decided, narrowed and approved ----
# the Ontology MCP stand-in (tests/v1430_omcp_server.py) over TLS on this host's
# address as omcp.example.com (run A's CA and DNS stand-in), its token root's;
# the agent reaches it through the Warden's MCP gateway (v1.43), which puts the
# token in; each call is decided on its arguments (v1.48)
PG=$((PS + 1))
( cd "$OUT/g" &&
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout omcp.key -out omcp.csr -subj "/CN=omcp.example.com" &&
  printf 'subjectAltName=DNS:omcp.example.com\nextendedKeyUsage=serverAuth\n' > omcp.ext &&
  openssl x509 -req -in omcp.csr -CA "$OUT/a/mcpca.pem" -CAkey "$OUT/a/mcpca.key" -CAcreateserial -out omcp.pem -days "$DAYS" \
      -extfile omcp.ext ) > "$OUT/g/certs.log" 2>&1 || { echo "soak.sh: openssl failed (g/certs.log)"; exit 1; }
chmod 600 "$OUT/g/omcp.key"
GTOK="$(python3 -c 'import secrets; print("omcp-soak-" + secrets.token_hex(16))')"
printf '%s\n' "$GTOK" > "$S/g-tok"; chmod 600 "$S/g-tok"
python3 "$V14/tests/v1430_omcp_server.py" --host "$HOSTIP" --port "$PG" --token "$GTOK" --log "$OUT/g/server.jsonl" \
    --tls "$OUT/g/omcp.pem" "$OUT/g/omcp.key" > "$OUT/g/server.out" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 100); do python3 -c "import socket; socket.create_connection(('$HOSTIP', $PG), 0.2)" 2>/dev/null && break; sleep 0.1; done
UG="https://omcp.example.com:$PG/mcp/app1"
POLG="$OUT/g/policy.txt"
{
    echo "# the shared soak, run G (soak.sh): v1.48.0's MCP arguments, decided, narrowed and approved; v1.54.0's compared"
    echo "require warden 1.54"
    echo "proxy on"
    echo "proxy ports 80 $PG"
    echo "credential tok from file:$S/g-tok"
    echo "mcp gateway $UG"
    echo "allow host omcp.example.com:$PG"
    echo "allow mcp $UG initialize credential=tok"
    echo "allow mcp $UG notifications/initialized credential=tok"
    echo "allow mcp $UG tools/call create-osdk-todo-task arg /project_id in [\"p1\",\"p2\"] arg /title prefix \"ok-\" arg /due within now..now+30d only credential=tok"
    echo "allow mcp $UG tools/call modify-osdk-todo-task-status arg /task_id prefix \"t\" arg /status ne /prior_status arg /note drop credential=tok"
    echo "step_up mcp $UG tools/call delete-osdk-todo-task arg /task_id prefix \"t\" arg /reason bind only credential=tok mode=hold timeout=$HT"
    for d in $SL; do echo "allow path $d readonly"; done
    echo "allow path exact /etc/ld.so.cache readonly"
    echo "allow path exact $AG/agent_g.py readonly"
} > "$POLG"
chmod 644 "$POLG"
GOPTS=(--dns-server "127.0.0.1:$DP" --trust-bundle "$OUT/a/bundle.pem")
[ -n "$KEY" ] && GOPTS+=(--sign-key "$KEY")
"$V14/warden" "$POLG" "${GOPTS[@]}" --check-startup > "$OUT/g/check.out" 2>&1 ||
    { cat "$OUT/g/check.out"; echo "soak.sh: run G's Warden would not start"; exit 1; }

# --- the twelve runs -------------------------------------------------------------
echo "soak.sh: $HOURS h, a turn every $INTERVAL s (every tenth a probe in A and B, a deferral timing out in D, a granted send in E, a denial in F, an approved call in G to L), A revoked by its user's token $LEAD s before the end, into $OUT"
T0=$(date +%s)
# run H (v1.55.0): its own script, which can also run alone (soak_h.sh)
"$HERE/soak_h.sh" --hours "$HOURS" --interval "$INTERVAL" --out "$OUT/h" ${KEY:+--sign-key "$KEY"} \
    > "$OUT/h.out" 2>&1 &
WH=$!
# run I (v1.56.0): its own script too (soak_i.sh)
"$HERE/soak_i.sh" --hours "$HOURS" --interval "$INTERVAL" --out "$OUT/i" ${KEY:+--sign-key "$KEY"} \
    > "$OUT/i.out" 2>&1 &
WI=$!
# run J (v1.57.0): its own script too (soak_j.sh)
"$HERE/soak_j.sh" --hours "$HOURS" --interval "$INTERVAL" --out "$OUT/j" ${KEY:+--sign-key "$KEY"} \
    > "$OUT/j.out" 2>&1 &
WJ=$!
# run K (v1.58.0): run J's script on the other platform (soak_k.sh)
"$HERE/soak_k.sh" --hours "$HOURS" --interval "$INTERVAL" --out "$OUT/k" ${KEY:+--sign-key "$KEY"} \
    > "$OUT/k.out" 2>&1 &
WK=$!
# run L (v1.60.0): its own script too (soak_l.sh)
"$HERE/soak_l.sh" --hours "$HOURS" --interval "$INTERVAL" --out "$OUT/l" --envoy "$ENVOY" ${KEY:+--sign-key "$KEY"} \
    > "$OUT/l.out" 2>&1 &
WL=$!
env -i PATH=/usr/bin:/bin "$V14/warden" "$POLA" "${WOPTS[@]}" -- \
    /usr/bin/python3 "$AG/agent_a.py" --interval "$INTERVAL" --seconds "$SECS" --port "$PS" --dir "$AG" --store "$S/mt" \
    > "$OUT/a/agent.jsonl" 2> "$OUT/a/verdicts.log" &
WA=$!
( cd "$OUT/b/work" && venv b python3 "$V14/tools/varek" run --profile python --run-as nobody --log "$OUT/b/verdicts.log" \
      -- python3 "$AG/build_agent.py" "${BOPTS[@]}" --outside "$OUT/b/outside" --probe-every 10 ) > "$OUT/b/agent.jsonl" 2> "$OUT/b/varek.err" &
WB=$!
( cd "$OUT/c/work" && venv c python3 "$V14/tools/varek" run --dry-run --policy "$OUT/c/narrow.txt" --run-as nobody \
      --log "$OUT/c/verdicts.log" -- python3 "$AG/build_agent.py" "${BOPTS[@]}" --outside "$OUT/c/work" ) \
    > "$OUT/c/agent.jsonl" 2> "$OUT/c/varek.err" &
WC=$!
( cd "$AG" && exec env -i PATH=/usr/bin:/bin "$V14/warden" "$POLD" "${DOPTS[@]}" -- \
    /usr/bin/python3 "$AG/agent_d.py" --interval "$INTERVAL" --seconds "$SECS" --dir "$AG" ) \
    > "$OUT/d/agent.jsonl" 2> "$OUT/d/verdicts.log" &
WD=$!
python3 "$HERE/soak_approver.py" --log "$OUT/d/verdicts.log" --pid "$WD" --out "$OUT/d/approvals.jsonl" \
    > "$OUT/d/approver.out" 2>&1 &
WAP=$!
PIDS="$PIDS $WAP"
( cd "$AG" && exec env -i PATH=/usr/bin:/bin "$V14/warden" "$POLE" "${EOPTS[@]}" -- \
    /usr/bin/python3 "$AG/agent_e.py" --interval "$INTERVAL" --seconds "$SECS" --dir "$AG" --host "$HOSTIP" --send "$ES" --grant "$EG" ) \
    > "$OUT/e/agent.jsonl" 2> "$OUT/e/verdicts.log" &
WE=$!
python3 "$HERE/soak_approver.py" --log "$OUT/e/verdicts.log" --pid "$WE" --out "$OUT/e/approvals.jsonl" \
    > "$OUT/e/approver.out" 2>&1 &
WEP=$!
PIDS="$PIDS $WEP"
( cd "$AG" && exec env -i PATH=/usr/bin:/bin "$V14/warden" "$POLF" "${FOPTS[@]}" -- \
    /usr/bin/python3 "$AG/agent_f.py" --interval "$INTERVAL" --seconds "$SECS" --dir "$AG" ) \
    > "$OUT/f/agent.jsonl" 2> "$OUT/f/verdicts.log" &
WF=$!
python3 "$HERE/soak_relay_approver.py" --si "$OUT/f/si" --relay "$FRB" --secret-file "$OUT/f/relay/signing" \
    --ca "$OUT/f/si/ca.pem" --deny "$AG/f/denied" --port "$FSP" --pid "$WF" --out "$OUT/f/approvals.jsonl" \
    > "$OUT/f/approver.out" 2>&1 &
WFP=$!
PIDS="$PIDS $WFP"
( cd "$AG" && exec env -i PATH=/usr/bin:/bin "$V14/warden" "$POLG" "${GOPTS[@]}" -- \
    /usr/bin/python3 "$AG/agent_g.py" --interval "$INTERVAL" --seconds "$SECS" --hold "$HT" ) \
    > "$OUT/g/agent.jsonl" 2> "$OUT/g/verdicts.log" &
WG=$!
python3 "$HERE/soak_approver.py" --log "$OUT/g/verdicts.log" --pid "$WG" --out "$OUT/g/approvals.jsonl" \
    > "$OUT/g/approver.out" 2>&1 &
WGP=$!
PIDS="$PIDS $WGP"
# the OCSF export follows A's stream until its run_end
python3 "$V14/tools/varek_ocsf.py" --follow "$OUT/a/verdicts.log" --policy "$POLA" --checker "$V14/tools/vdp_cert_check" \
    -o "$OUT/a/events.jsonl" > "$OUT/a/ocsf.out" 2>&1 &
WO=$!
# each process's memory, every ten turns (and once at the start)
SAMPLE=$(python3 -c "print(max(int(10 * float('$INTERVAL')), 30))")
( printf 't\twarden_a\tproxy_a\tsecrets_a\tfs\tgh\twarden_b\twarden_c\twarden_d\twarden_e\twarden_f\trelay_f\twarden_g\n'
  sleep 5
  rss() { [ -n "$1" ] && ps -o rss= -p "$1" 2>/dev/null | tr -d ' '; }
  while kill -0 "$WA" 2>/dev/null || kill -0 "$WB" 2>/dev/null || kill -0 "$WC" 2>/dev/null || kill -0 "$WD" 2>/dev/null ||
        kill -0 "$WE" 2>/dev/null || kill -0 "$WF" 2>/dev/null || kill -0 "$WG" 2>/dev/null; do
      px=$(pgrep -fx 'warden-proxy [0-9]+:[0-9]+' | head -1); sx=$(pgrep -fx 'warden-secrets [0-9]+:[0-9]+' | head -1)
      fs=$(pgrep -f "^/usr/bin/python3 $AG/srv/fs_server.py\$" | head -1); gh=$(pgrep -f "^/usr/bin/python3 $AG/srv/gh_server.py " | head -1)
      wb=$(pgrep -f "^$V14/warden $OUT/b/lib/" | head -1); wc=$(pgrep -f "^$V14/warden $OUT/c/narrow.txt" | head -1)
      rl=$(pgrep -f "^python3 -I $AG/varek_approval_relay.py --config $OUT/f/" | head -1)   # the relay, not runuser
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$(rss "$WA")" "$(rss "$px")" "$(rss "$sx")" \
          "$(rss "$fs")" "$(rss "$gh")" "$(rss "$wb")" "$(rss "$wc")" "$(rss "$WD")" "$(rss "$WE")" "$(rss "$WF")" "$(rss "$rl")" \
          "$(rss "$WG")"
      sleep "$SAMPLE"
  done ) > "$OUT/rss.tsv" &
PIDS="$PIDS $!"
wait "$WA"; RA=$?
wait "$WB"; RB=$?
wait "$WC"; RC=$?
wait "$WD"; RD=$?
wait "$WE"; RE=$?
wait "$WF"; RF=$?
wait "$WG"; RG=$?
wait "$WH"; RH=$?
wait "$WI"; RI=$?
wait "$WJ"; RJ=$?
wait "$WK"; RK=$?
wait "$WL"; RL=$?
wait "$WAP" "$WEP" "$WFP" "$WGP" 2>/dev/null
echo "soak.sh: the runs finished (A exit $RA, B exit $RB, C exit $RC, D exit $RD, E exit $RE, F exit $RF, G exit $RG, H exit $RH, I exit $RI, J exit $RJ, K exit $RK, L exit $RL)"
# a run of its own script that failed says why in its own output
[ "$RH" = 0 ] || tail -20 "$OUT/h.out"
[ "$RI" = 0 ] || tail -20 "$OUT/i.out"
[ "$RJ" = 0 ] || tail -20 "$OUT/j.out"
[ "$RK" = 0 ] || tail -20 "$OUT/k.out"
[ "$RL" = 0 ] || tail -20 "$OUT/l.out"
for _ in $(seq 60); do kill -0 "$WO" 2>/dev/null || break; sleep 1; done
kill "$WO" 2>/dev/null

finish
