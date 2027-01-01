#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1340.sh — VAREK v1.34 step 2: the node agent
# (docs/security/v1.34-kubernetes.md). A container runc starts under the
# Warden's filter in OCI's form, its listenerPath the node agent's socket
# (warden POLICY --node-agent SOCKET --node-streams DIR):
#   1. the node agent's options: --node-streams required, no agent, no check;
#   2. a container, its command a static probe (tests/v1340_probe.c), as user
#      65534 with no new privileges and a read-only root: a read the policy
#      allows, one it does not name, one it allows of a file only root may
#      read (opened as the container's user), a write it does not allow, its own
#      /proc/self (in the container's /proc), a connect and a second launch,
#      each decided in the container's view; its stream (DIR/<container>...):
#      run_start names the container, its command and user; the command is
#      the first launch; the runtime's own calls before it are counted;
#   3. a second container under the same node agent, its own stream;
#   4. refused at the start, the container ended: a policy with what this
#      step does not carry (a host-name rule), a command named without an
#      absolute path, a container with new privileges allowed, a container
#      holding capabilities (step 7), a container running as root;
#   5. the listener (review): a supervisor killed ends its container; a
#      socket in a directory others can reach is
#      refused; a state sent by a process that is not the runtime, with a
#      descriptor that is not a seccomp listener, naming a process, is
#      refused and that process is not killed; the node agent told to stop
#      (v1.60.1): its container ended, its stream too; the node agent and the
#      supervisor killed together: the next node agent ends the container.
# Step 3 (the launcher, varek_init.c; policies by name; D4):
#   6. the filter in OCI's form (warden POLICY --oci-filter) is step 1's,
#      rule for rule, with the pod's four entries; a node agent with a
#      directory of policies and the launcher; a container whose command is
#      /varek/init -- /probe launch, under a policy that decides launches: the
#      launcher applies the launch set, a program the policy allows runs, one
#      it does not and a copy written to /work (noexec) are refused, an i386
#      call kills the whole process (without the launcher, only its thread);
#      a policy that decides no launch, with the launcher; refused: no policy
#      name, a name with no file, a bad name, /varek/init not the node's
#      launcher, a writable root, a writable mount without noexec, a volume
#      mounted twice, the launcher under a node agent that has none, decided
#      launches without the launcher; the launcher with no view refuses.
# Step 4 (D5, the pod's network):
#   7. a network namespace standing in for a pod's (10.77.0.1 on its
#      loopback, a DNS server and an HTTP server in it), the container's
#      resolv.conf naming that DNS server: under a policy naming a host and a
#      wildcard, the hosts view gives the name's address (resolved through
#      the pod's DNS server, from the pod's network), a GET to it is dialed
#      from there, a connect to an address no name has is refused, the stub is
#      named by the resolv.conf view and answers a wildcard name, which is
#      then reached; a second container in the same pod gets the stub at the
#      next address; the audit accepts both streams; with the proxy on, the
#      name's synthetic address reaches the server through the proxy, and a
#      name no rule allows gets no address.
# Step 5 (D7, D8):
#   6 (more). the policies of the pod's namespace (POLICY_DIR/<namespace>/),
#      the policy copied beside the stream (read-only) and run from there; a
#      container without the plugin's SHA-256 of its policy, or with another
#      one, refused;
#   8. evidence: a node agent signing with the node's key and anchoring; two
#      containers: the audit verifies each stream with the node's public key
#      and the anchor, which holds both runs' checkpoints; the streams root's
#      (0600), the policies read-only; the node exporter
#      (tools/varek_node_export.py) gives both runs as OCSF.
# v1.35 step 4c (D11):
#   9. plans under the node agent: --oci-filter with the pod's plan
#      (--plan) or none (--no-plan, refused under `require plan`), a plan
#      with a step the node agent does not carry refused; a pod's plan
#      (varek.dev/plan) decided in the container's view and the run held to
#      it (a read no step covers refused, outside_plan), the plan copied
#      beside the stream, run_start naming it, the audit; refused: no plan
#      under `require plan`, a plan the policy does not allow, an mcp_call
#      step, another SHA-256 or none, no such plan, one policy file.
# v1.36 step 4 (docs/security/v1.36-kubernetes-parity.md, D1 and D2):
#  10. credentials under the node agent: --oci-filter against the cluster's
#      VarekCredential list (given, refused for another namespace or another
#      source, the names in its output); a container whose policy names a
#      file store in a Secret's volume (a link into ..data) under
#      --node-credentials, and one a Vault store that listens on the node's
#      loopback only (warden-secrets reaches it from the node's network, not
#      the pod's): each fetched, the proxy holding it, the container's
#      placeholder (VAREK_CRED_<NAME>, as the NRI plugin sets it) the one
#      run_start records; a plan's credential step carried; refused: a
#      credential not given to the namespace, from another source, a file
#      outside the directory, no placeholder, two, a malformed one, one
#      policy file.
# v1.36 step 5 (D3, D4):
#  11. sub-agents and confined MCP servers under the node agent: a sub-agent
#      and a confined server (mcp server NAME exec PATH), each launched by a
#      child of the container's first process: each in a group the
#      supervisor made below the container's own (as the launched process
#      reads its /proc/self/cgroup), each call attributed to it (obo), the
#      server held to its own rules, each launch settled; --oci-filter
#      carries the policy, and a plan's subagent steps and an mcp_call to a
#      stdio server (UNKNOWN, the plan refused, as on a host); refused: a
#      sub-agent launched by the container's first process itself
#      (subagent_first_process), a policy that could write the container's
#      control groups.
# v1.36 step 6 (D5):
#  12. the on-behalf-of chain under the node agent: a pod naming its user's
#      token (varek.dev/on-behalf-of), its Secret volume where the kubelet
#      keeps it (a stand-in kubelet directory, KEY -> ..data/KEY), and the
#      agent's SVID from a stand-in varek-svid (asked by the container's
#      process id, the node agent's own SPIFFE ID left out): each verified by
#      warden-secrets as on a host, run_start naming the user and the
#      agent's SPIFFE ID, the copies gone once read, the audit; --oci-filter
#      carries `require on-behalf-of`; refused: no token under `require
#      on-behalf-of`, no volume on the node, a key that leads out of it, a
#      token not root's, an expired token, an SVID SPIRE does not give, the
#      chain given to the node agent itself.
# v1.36 step 7 (D6, D7, D7b):
#  13. the dry run, flow policies and trust bundles under the node agent,
#      each the pod's VarekPolicy's (the plugin's annotations): a dry run
#      (--oci-filter --dry-run's filter) lets through a read and a launch
#      the policy refuses (the launcher's set /), refuses a connect all the
#      same (dry_run_refused), and the audit verifies it as a dry run and
#      refuses a forged dry_run_refused; a flow policy copied beside the
#      stream and held to the plugin's SHA-256, its gate deciding the pod's
#      plan, its breaker's table the node's (--node-flow-state), counting
#      across containers by the session namespace/service account; a trust
#      bundle, a key of the node's ConfigMap (--node-trust-bundles, laid out
#      as the kubelet lays a projected volume out), the roots run_start
#      records; refused: a dry run with a plan or credentials, a flow policy
#      without a service account, a plan, its SHA-256 or --node-flow-state, a
#      trust bundle not in the ConfigMap, under a node agent with none, or
#      not a key; each given to the node agent itself.
# v1.36 step 8 (D9):
#  14. the stream in segments: a node agent rotating at 64 KiB, each segment
#      beginning with a signed checkpoint naming it and the chain value the
#      one before ended on; the audit takes them in order or put together,
#      and refuses one left out, out of order or re-chained.
# v1.36 step 9 (D10):
#  15. a key for each node: --node-key made at the node agent's first start
#      (0400, its public key beside it or apart, --node-key-pub), announced
#      to the anchor, the same
#      key at the next start; each stream signed with it, run_start naming
#      the node (--node-name); the audit with the cluster's list
#      (--node-keys): the node's key signed, another node's refused, a key
#      retired before the run began refused (by the node's clock, or by the
#      anchor host's receive time); refused at the start: a key's directory
#      others may write, a key others may read, one that is not a key.
# v1.36.3 (docs/security/v1.36.3-bundle-confirmation.md, D1 to D4, D7):
#  16. the container a connection names: a stand-in runtime naming another
#      container (its id, its bundle) for a process in a cgroup of its own,
#      by each way the node agent takes a runtime (ended and read, reaped,
#      in a mount namespace of its own): refused, the process not ended, no
#      stream under that id; a bundle outside the runtime's directory, or
#      named through a link: refused; the state's annotations not its
#      bundle's config.json's: refused in its supervisor.
# v1.46 step 7 (docs/security/v1.46-data-flow.md, D1):
#  17. labels per container run: --oci-filter carries a policy declaring
#      labels; in a container, a read whose rule has label=phi confers phi
#      (its label record right after its decision, the read itself decided
#      with none held) and the connect after it is refused, as the rule
#      allowing it names no label (D4), where the same policy without
#      label= lets it through; the audit replays it; a second container
#      under the same node agent begins its run with none held.
#  18. approvals under the node agent (v1.47 step 5, D6): --oci-filter
#      carries a policy with an approver from an identity provider; the node
#      agent opens its approvals' endpoint (--node-approvals, 0666). A
#      container's read under a step_up rule proposes a grant, its notify=
#      post made from the node; the endpoint refuses a request naming no run,
#      or a run not on the node, and one that names none within 2 s (others
#      served meanwhile), and the run's supervisor one with no token
#      or a token bound to no proposal of it; a token bound to the proposal
#      approves it through the endpoint, and the container's next read is
#      allowed (the grant naming the IdP's subject; the audit passes). Under
#      mode=hold the read is held in the kernel until approved so, then goes on.
#  19. standing grants and approved plans under the node agent (v1.47 step
#      5b, D6), as the NRI plugin writes them: a pod's VarekGrant for its
#      policy, signed by an approver it pins, allows from the start (recorded
#      as a host's --grants, the audit passing); another policy's is left
#      alone; one that does not verify refuses the container. Under
#      --require-approved-plan a pod whose VarekPlan carries its approval runs
#      (run_start's plan_approved_by), and one with none, or changed after
#      it, is refused.
#  20. the approval relay and a node's bridge (v1.47 step 5c, D6), as the
#      chart runs them, each as its own user: a container's proposal, its
#      notify= post made from the node to the bridge, which forwards it to
#      the relay, signed; the relay's Slack card (stand-ins for Slack and an
#      IdP, tests/v1470_standins.py); the Approve press and the approver's
#      sign-in (tests/v1470_chat.py); the relay's answer to the bridge, which
#      writes it to the node agent's endpoint with `run RUN` first; the
#      container's next read allowed, the grant naming the IdP's subject.
#      The bridge refuses an answer not signed with the key, signed for
#      another node, or taken already; the relay a forwarded post not signed
#      with it. A Revoke press's sign-in goes through the bridge too.
#
#   test_v1340.sh VDP_CHECK VDP_CERT_CHECK WARDEN [VAREK_INIT]
set -u
CERT="${2:-}"
[ -n "$CERT" ] && CERT="$(cd "$(dirname "$CERT")" && pwd)/$(basename "$CERT")"
WARDEN="${3:-}"
[ -n "$WARDEN" ] && WARDEN="$(cd "$(dirname "$WARDEN")" && pwd)/$(basename "$WARDEN")"
LAUNCHER="${4:-}"
[ -n "$LAUNCHER" ] && LAUNCHER="$(cd "$(dirname "$LAUNCHER")" && pwd)/$(basename "$LAUNCHER")"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
fail=0 skips=0
pass()  { printf '  PASS   %s\n' "$1"; }
flunk() { printf '  FAIL   %s\n' "$1"; fail=1; }
skip()  { printf '  SKIP   %s\n' "$1"; skips=$((skips + 1)); }
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else flunk "$d"; fi; }
RUNC="${RUNC:-$(command -v runc || true)}"
[ -z "$RUNC" ] && [ -x /usr/libexec/crio/runc ] && RUNC=/usr/libexec/crio/runc
B="" AGENTS="" SERVERS="" CGROOT=/sys/fs/cgroup/varek-v1340
cleanup() {
    for a in $AGENTS $SERVERS; do kill "$a" 2>/dev/null; done
    [ -n "$B" ] && [ -e "$B/netns" ] && umount "$B/netns" 2>/dev/null
    if [ -n "$B" ]; then for c in "$B"/state/*; do [ -e "$c" ] && "$RUNC" --root "$B/state" delete -f "${c##*/}" >/dev/null 2>&1; done; fi
    # v1.36.3: the containers' cgroups (D1), the deepest first
    [ -n "$B" ] && [ -d "$CGROOT" ] && find "$CGROOT" -depth -type d -exec rmdir {} \; 2>/dev/null
    [ -n "${KEEP:-}" ] && echo "kept $B" || { [ -n "$B" ] && rm -rf "$B"; }
}
trap cleanup EXIT

echo "== 1. the node agent's options =="
if [ -z "$WARDEN" ]; then skip "the options (needs the warden binary)"; else
    check "--node-agent without --node-streams is refused" sh -c "'$WARDEN' /dev/null --node-agent /tmp/x.sock; [ \$? = 2 ]"
    check "... and with an agent to start" sh -c "'$WARDEN' /dev/null --node-agent /tmp/x.sock --node-streams /tmp -- /bin/true; [ \$? = 2 ]"
    check "... and with --writable-exec (a pod's mounts are checked: D4)" sh -c \
        "'$WARDEN' /dev/null --node-agent /tmp/x.sock --node-streams /tmp --writable-exec; [ \$? = 2 ]"
    check "--node-launcher without --node-agent is refused" sh -c "'$WARDEN' /dev/null --node-launcher /bin/true -- /bin/true; [ \$? = 2 ]"
    check "--oci-filter with an agent to start is refused" sh -c "'$WARDEN' /dev/null --oci-filter -- /bin/true; [ \$? = 2 ]"
    check "--node-bundle-root without --node-agent is refused (v1.36.3)" sh -c \
        "'$WARDEN' /dev/null --node-bundle-root /run/x -- /bin/true; [ \$? = 2 ]"
    check "... and one that is not an absolute path" sh -c \
        "'$WARDEN' /dev/null --node-agent /tmp/x.sock --node-streams /tmp --node-bundle-root run/x; [ \$? = 2 ]"
fi

case "$(uname -m)" in x86_64) ARCH=SCMP_ARCH_X86_64 ;; aarch64) ARCH=SCMP_ARCH_AARCH64 ;; *) ARCH="" ;; esac
# v1.36.3 (D1): the node agent confirms a container by its cgroup, cgroup v2's
if [ "$(id -u)" != 0 ] || [ -z "$WARDEN" ] || [ -z "$RUNC" ] || [ -z "$ARCH" ] || ! command -v python3 >/dev/null ||
   [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" != cgroup2fs ] ||
   ! gcc -static -O2 -o /tmp/varek_v1340_probe.$$ "$HERE/tests/v1340_probe.c" -lpthread 2>/dev/null ||
   ! gcc -O2 -I"$HERE" -o /tmp/varek_v1340_ocif.$$ "$HERE/tests/v1340_oci_filter.c" -lseccomp 2>/dev/null ||
   ! gcc -O2 -o /tmp/varek_v1340_rt.$$ "$HERE/tests/v1340_runtime.c" 2>/dev/null; then
    rm -f /tmp/varek_v1340_probe.$$ /tmp/varek_v1340_ocif.$$ /tmp/varek_v1340_rt.$$
    skip "containers under the node agent (need root, cgroup v2, the warden, runc, python3, a static gcc and libseccomp)"
    echo; [ "$fail" = 0 ] && echo "test_v1340: PASS ($skips skipped)" || echo "test_v1340: FAIL"; [ "$fail" = 0 ]; exit
fi
B="$(mktemp -d /tmp/varek_v1340.XXXXXX)"; chmod 755 "$B"
mkdir -p "$B/streams" "$B/state" "$B/f" "$B/rootfs/data" "$B/rootfs/proc" "$B/rootfs/dev" "$B/rootfs/tmp"
mkdir -m 700 "$B/s"                          # the sockets' directory: root's alone
mkdir -p "$B/bundles" "$CGROOT"                  # v1.36.3: the runtime's bundles (D2), the containers' cgroups (D1)
mv /tmp/varek_v1340_probe.$$ "$B/rootfs/probe"; mv /tmp/varek_v1340_ocif.$$ "$B/ocif"; mv /tmp/varek_v1340_rt.$$ "$B/rt"
chmod 755 "$B/rootfs/probe"
echo "allowed content" > "$B/rootfs/data/allowed"; echo "secret" > "$B/rootfs/data/denied"; chmod 644 "$B/rootfs/data/"*
echo "root's" > "$B/rootfs/data/rootonly"; chmod 600 "$B/rootfs/data/rootonly"
"$B/ocif" 1 "$B/f" > /dev/null || { flunk "the filter's OCI form"; exit 1; }
printf 'allow path /data/allowed readonly\nallow path /data/rootonly readonly\nallow path /proc/self/status readonly\n' > "$B/p.txt"
printf 'require warden 1.24\nallow path /data/allowed readonly\nallow host example.com:443\n' > "$B/p_names.txt"

# a bundle: NAME POLICY-SOCKET ARGV0 NNP [UID]
bundle() {
    mkdir -p "$B/bundles/v1340-$1" && (cd "$B/bundles/v1340-$1" && "$RUNC" spec >/dev/null)
    python3 - "$B/bundles/v1340-$1/config.json" "$B/f/oci.json" "$2" "$3" "$4" "$ARCH" "$B/rootfs" "${5:-65534}" "${6:-}" <<'PY'
import json, sys
cfg, flt, sock, argv0, nnp, arch, root, uid, caps = sys.argv[1:]
c = json.load(open(cfg)); f = json.load(open(flt))
f.pop("warden_badarch", None); f["architectures"] = [arch]
for s in f["syscalls"]: s.pop("nr", None)
d = cfg.split("/")[-2]
f["listenerPath"] = sock; f["listenerMetadata"] = "varek-test/b-" + d[len("v1340-"):]
c["linux"]["cgroupsPath"] = "/varek-v1340/" + d      # v1.36.3 (D1): its own cgroup, named by its id
c["process"].update(terminal=False, args=argv0.split(), env=["PATH=/"], user={"uid": int(uid), "gid": int(uid)},
                    noNewPrivileges=nnp == "1", cwd="/")
c["root"] = {"path": root, "readonly": True}
c["linux"]["seccomp"] = f
if caps != "caps":   # as a pod's securityContext drops them (runc's own spec keeps three)
    c["process"]["capabilities"] = {k: [] for k in ("bounding", "effective", "permitted", "inheritable", "ambient")}
json.dump(c, open(cfg, "w"))
PY
}
# an agent: NAME POLICY [OPTION...]
# v1.61 (D1): with the capabilities the chart gives it, and no other
CAPS="sys_admin,sys_ptrace,sys_chroot,setuid,setgid,kill,dac_read_search,setpcap,net_bind_service"
agent() {
    local n="$1" pol="$2"
    shift 2
    mkdir -p "$B/streams-$n"
    setpriv --bounding-set "-all,+${CAPS//,/,+}" --inh-caps=-all "$WARDEN" "$pol" --node-agent "$B/s/$n.sock" --node-streams "$B/streams-$n" --node-bundle-root "$B/bundles" "$@" \
        > "$B/$n.log" 2>&1 &
    AGENTS="$AGENTS $!"
    for _ in $(seq 50); do [ -S "$B/s/$n.sock" ] && return 0; sleep 0.1; done
    return 1
}
# timeout's TERM goes to runc, which passes it to the container's first
# process, which ignores it: -k kills runc 10 s later, and the container
# is deleted, so a stuck one fails its own check, not the whole suite
run() {
    local rc
    (cd "$B/bundles/v1340-$1" && timeout -k 10 60 "$RUNC" --root "$B/state" run "v1340-$1" > "$B/$1.out" 2>&1); rc=$?
    echo "$rc" > "$B/$1.rc"
    case "$rc" in 124|137) "$RUNC" --root "$B/state" delete -f "v1340-$1" > /dev/null 2>&1 ;; esac
    sleep 0.5
}
stream() { ls "$B/streams-$1"/v1340-$2.*.jsonl 2>/dev/null | head -1; }
# diag RUN AGENT: why a run's check failed. Its first two lines follow the
# FAIL line, which the node-agent sweep copies into the job's log with the two
# lines after it (the artifact is not where every reader can fetch it); the
# rest goes to this log: the container's output, the node agent's log, its
# streams. The run's directory is gone after the suite, so this is all there is.
diag() {
    local n="$1" a="$2" s
    printf '     why: rc=%s; the container said: %s\n' "$(cat "$B/$n.rc" 2>/dev/null || echo '?')" \
        "$(grep -v '^$' "$B/$n.out" 2>/dev/null | tail -3 | tr '\n' '|' | cut -c1-200)"
    printf '     agent: %s\n' "$(grep -v '^$' "$B/$a.log" 2>/dev/null | tail -3 | tr '\n' '|' | cut -c1-220)"
    echo "     -- $n's output"; sed 's/^/        /' "$B/$n.out" 2>/dev/null
    echo "     -- the node agent's log ($a), its last 40 lines"; tail -40 "$B/$a.log" 2>/dev/null | sed 's/^/        /'
    echo "     -- its streams"; ls -l "$B/streams-$a" 2>/dev/null | sed 's/^/        /'
    s="$(stream "$a" "$n")"
    [ -n "$s" ] && { echo "     -- $n's stream, its first 3000 bytes"; head -c 3000 "$s" | sed 's/^/        /'; echo; }
    return 0
}
said() { grep -qx "$2" "$B/$1.out"; }
rec() { python3 - "$(stream "$1" "$2")" "$3" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
sys.exit(0 if eval(sys.argv[2], {"R": recs, "S": [r for r in recs if r.get("event") == "run_start"],
                                  "E": [r for r in recs if r.get("event") == "run_end"]}) else 1)
PY
}

# v1.36.3 (D1, D2): the stand-in runtime with a bundle and a cgroup of the
# container's own, as a runtime gives one: SOCKET ID MODE [CGROUP-ID [BUNDLE]]
rtrun() {
    local id="$2" cg="${4:-$2}" bd="${5:-$B/bundles/$2}"
    mkdir -p "$CGROOT/$cg"
    [ -e "$bd" ] || mkdir -p "$bd"
    [ -e "$bd/config.json" ] || echo '{"annotations":{}}' > "$bd/config.json"
    VAREK_RT_BUNDLE="$bd" VAREK_RT_CGROUP="varek-v1340/$cg" "$B/rt" "$1" "$2" "$3"
}

echo "== 2. a container under the node agent =="
check "the node agent listens" agent a "$B/p.txt"
bundle one "$B/s/a.sock" /probe 1
run one
sed 's/^/     /' "$B/one.out"
check "the container's command ran (the first launch)" grep -q '^read_allowed:' "$B/one.out"
check "a read the policy allows" said one "read_allowed: ok allowed content"
check "a read it does not name is refused" said one "read_denied: EACCES"
check "a write it does not allow is refused" said one "write_allowed: EACCES"
check "a file it allows that only root may read: refused (opened as the container's user)" said one "read_rootonly: EACCES"
# v1.61: the answer is written into the container's memory, whose file is its user's own (0600)
check "a lookup (stat) of a file the policy allows is answered" said one "stat_allowed: ok $(stat -c %s "$B/rootfs/data/allowed") bytes"
check "its own /proc/self, in the container's /proc" sh -c "grep -q '^proc_self: ok Name:' '$B/one.out'"
check "a connect with no rule is refused" said one "connect: EACCES"
check "a second launch is refused (launches not decided)" said one "exec_again: EACCES"
S1="$(stream a one)"
check "its stream, named by the container" test -s "$S1"
check "run_start names the container, its command, its user, and that files are opened as it" rec a one \
    'S and S[0]["node"]["container"] == "v1340-one" and S[0]["node"]["command"] == "/probe" and S[0]["node"]["uid"] == 65534 and S[0]["node"]["metadata"] == "varek-test/b-one" and S[0]["node"]["opens_as_agent"] is True'
check "the command is the first launch" rec a one 'any(r.get("rule") == "bootstrap_exec_allow" and r.get("target") == "/probe" for r in R)'
check "the refused read is decided by name in the container's view" rec a one \
    'any(r.get("target") == "/data/denied" and r.get("resolved") == "/data/denied" and r.get("decision_final") == "DENY" for r in R)'
check "run_end counts the runtime's own calls before the command" rec a one 'E and E[0]["runtime_calls_before_exec"] > 0 and E[0]["exit_status"] == -1'

echo "== 3. a second container under the same node agent =="
bundle two "$B/s/a.sock" /probe 1
run two
check "it ran, decided the same" said two "read_denied: EACCES"
# (it failed in CI, December 11, 2026, with nothing kept to say why)
grep -qx "read_denied: EACCES" "$B/two.out" || diag two a
check "its own stream" sh -c "[ -s '$(stream a two)' ] && [ '$(stream a two)' != '$S1' ]"

echo "== 4. refused at the start, the container ended =="
check "a second node agent, with a host-name rule in its policy" agent n "$B/p_names.txt"
bundle names "$B/s/n.sock" /probe 1
run names
check "a policy naming hosts, in a container whose resolv.conf names no nameserver: refused, the container ended" sh -c \
    "! grep -q '^read_allowed' '$B/names.out' && grep -q 'names no IPv4 nameserver' '$(stream n names)'"
bundle rel "$B/s/a.sock" probe 1
run rel
check "a command named without an absolute path: refused" sh -c \
    "! grep -q '^read_allowed' '$B/rel.out' && grep -q 'must be named by an absolute path' '$(stream a rel)'"
bundle nnp "$B/s/a.sock" /probe 0
run nnp
check "a container with new privileges allowed: refused" sh -c \
    "! grep -q '^read_allowed' '$B/nnp.out' && grep -q 'without no_new_privs' '$(stream a nnp)'"
# step 7 (found by the sweep): capabilities, which runc's own spec gives a
# user other than root (a pod's are dropped, capabilities: drop: [ALL])
bundle caps "$B/s/a.sock" /probe 1 65534 caps
run caps
check "a container holding capabilities: refused, naming them" sh -c \
    "! grep -q '^read_allowed' '$B/caps.out' && grep -q 'the container holds capabilities (effective' '$(stream a caps)'"
bundle root "$B/s/a.sock" /probe 1 0
run root
check "a container running as root: refused" sh -c \
    "! grep -q '^read_allowed' '$B/root.out' && grep -q 'runs as root' '$(stream a root)'"

echo "== 5. the listener =="
bundle wait "$B/s/a.sock" "/probe wait" 1
( run wait ) &
for _ in $(seq 100); do grep -q '^waiting' "$B/wait.out" 2>/dev/null && break; sleep 0.1; done
SUP="$(stream a wait | sed 's/.*\.\([0-9]*\)\.jsonl$/\1/')"
[ -n "$SUP" ] && kill -9 "$SUP"
for _ in $(seq 100); do [ -s "$B/wait.rc" ] && break; sleep 0.1; done
check "a supervisor killed: its container ended (the listener holds the container)" sh -c \
    "grep -q '^waiting' '$B/wait.out' && [ -s '$B/wait.rc' ] && grep -q 'supervisor $SUP ended (signal 9): its container ended' '$B/a.log'"
# v1.60.1: no container outlives its supervisor, whichever way the node agent ends
rest() {   # NAME: a container of its own node agent NAME, waiting under it
    agent "$1" "$B/p.txt" && AG="${AGENTS##* }" || return 1
    bundle "$1" "$B/s/$1.sock" "/probe wait" 1
    ( run "$1" ) &
    for _ in $(seq 100); do grep -q '^waiting' "$B/$1.out" 2>/dev/null && break; sleep 0.1; done
    SUP="$(stream "$1" "$1" | sed 's/.*\.\([0-9]*\)\.jsonl$/\1/')"
    grep -q '^waiting' "$B/$1.out" && [ -n "$SUP" ] && [ -s "$B/s/$1.sock.$SUP.live" ]
}
ended() { for _ in $(seq 60); do [ -s "$B/$1.rc" ] && return 0; sleep 0.1; done; return 1; }
notes() { ls "$B/s/" | grep -c "^$1\.sock\..*\.live\$"; }
check "a container under a node agent of its own, noted beside its socket" rest stopd
kill -TERM "$AG"
check "the node agent told to stop (SIGTERM, as at an upgrade): its container ended" ended stopd
for _ in $(seq 50); do kill -0 "$AG" 2>/dev/null || break; sleep 0.1; done
check "... the node agent gone, its note too" sh -c "! kill -0 $AG 2>/dev/null && [ $(notes stopd) = 0 ]"
check "... the stream ended (run_end), and the audit accepts it" sh -c "tail -5 '$(stream stopd stopd)' | grep -q '\"event\":\"run_end\"' &&
    python3 '$HERE/tools/varek_audit.py' --policy '$B/p.txt' --checker '$CERT' '$(stream stopd stopd)'"
check "another container under a node agent of its own" rest crash
kill -9 "$AG" "$SUP"; sleep 0.5
check "the node agent and the supervisor killed together: the container runs on (nothing is left to end it)" sh -c "[ ! -s '$B/crash.rc' ]"
sleep 300 & VICTIM=$!
printf '%s %s 1\n' "$(cat /proc/sys/kernel/random/boot_id)" "$VICTIM" > "$B/s/crash.sock.1.live"
printf 'x %s %s\n' "$VICTIM" "$(sed 's/.*) //' /proc/$VICTIM/stat | cut -d' ' -f20)" > "$B/s/crash.sock.2.live"
printf 'y\n' > "$B/s/other.sock.3.live"
rm -f "$B/s/crash.sock"
check "the node agent started again" agent crash "$B/p.txt"
check "... ends the container the one before left, and says so" sh -c "[ -s '$B/crash.rc' ] || sleep 2; [ -s '$B/crash.rc' ] &&
    grep -q 'ran on without its supervisor' '$B/crash.log'"
check "... not a process that has its number since (another start time, another boot)" kill -0 "$VICTIM"
check "... its notes gone, another node agent's left" sh -c "[ $(notes crash) = 0 ] && [ -e '$B/s/other.sock.3.live' ]"
kill "$VICTIM"; rm -f "$B/s/other.sock.3.live"
# v1.61 (D3): the runtime's connections are read side by side
cat > "$B/hold.py" <<'EOF'
# hold.py SOCKET N SECS [drip]: N connections that send nothing (drip: a byte
# each 0.5 s), held SECS after "held" is printed
import socket, sys, time
c = []
for _ in range(int(sys.argv[2])):
    s = socket.socket(socket.AF_UNIX)
    s.connect(sys.argv[1])
    c.append(s)
print("held", flush=True)
end = time.time() + float(sys.argv[3])
while time.time() < end:
    time.sleep(0.5)
    if sys.argv[4:] == ["drip"]:
        for s in c:
            try:
                s.send(b" ", socket.MSG_NOSIGNAL)
            except OSError:
                pass
EOF
starts() {   # NAME N SECS [drip]: container NAME's milliseconds to its first line, N silent connections before it
    python3 "$B/hold.py" "$B/s/side.sock" "$2" "$3" ${4:-} > "$B/hold.out" 2>&1 & local h=$!
    for _ in $(seq 50); do grep -q held "$B/hold.out" && break; sleep 0.1; done
    sleep 0.3
    bundle "$1" "$B/s/side.sock" "/probe wait" 1
    local t0; t0=$(date +%s%3N)
    ( run "$1" ) &
    for _ in $(seq 200); do grep -q '^waiting' "$B/$1.out" 2>/dev/null && break; sleep 0.05; done
    MS=$(( $(date +%s%3N) - t0 ))
    kill "$h" 2>/dev/null; wait "$h" 2>/dev/null
    grep -q '^waiting' "$B/$1.out"
}
check "a node agent for connections side by side" agent side "$B/p.txt"; SIDE="${AGENTS##* }"
starts side1 10 20 && [ "$MS" -lt 3000 ] && pass "ten connections that send nothing hold no container up (it ran after $MS ms)" ||
    flunk "a container behind ten silent connections: $MS ms"
starts side2 10 20 drip && [ "$MS" -lt 3000 ] && pass "... nor ten sending a space each half second ($MS ms)" ||
    flunk "a container behind ten slow connections: $MS ms"
starts side3 64 20 && [ "$MS" -gt 3000 ] && pass "all 64 places taken: a container waits for one, and runs ($MS ms)" ||
    flunk "a container behind 64 silent connections: $MS ms"
check "... each silent one ended after its own 5 s, ignored" sh -c "[ \$(grep -c 'without one descriptor and a whole state; ignored' '$B/side.log') -ge 84 ]"
SIDEFD="$(ls /proc/$SIDE/fd | wc -l)"
check "... none of their descriptors kept (the node agent has $SIDEFD)" [ "$SIDEFD" -lt 40 ]
kill -TERM "$SIDE"
for n in side1 side2 side3; do check "... container $n ended with the node agent" ended $n; done
mkdir -m 755 "$B/open"
"$WARDEN" "$B/p.txt" --node-agent "$B/open/x.sock" --node-streams "$B/streams" > "$B/open.log" 2>&1; orc=$?
check "a socket in a directory others can reach: refused at the start" sh -c \
    "[ $orc != 0 ] && grep -q 'must be root.s, with no access for others' '$B/open.log' && [ ! -S '$B/open/x.sock' ]"
sleep 300 & VICTIM=$!
python3 - "$B/s/a.sock" "$VICTIM" > "$B/forge.out" 2>&1 <<'PY'
import json, os, socket, sys
r, w = os.pipe()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
st = {"ociVersion": "1.2.1", "fds": ["seccompFd"], "pid": int(sys.argv[2]), "metadata": "",
      "state": {"ociVersion": "1.2.1", "id": "forged", "status": "creating", "pid": int(sys.argv[2]), "bundle": "/nonexistent"}}
socket.send_fds(s, [json.dumps(st).encode()], [r])
s.close()
PY
# (the node agent's line, waited for: a loaded host takes more than a second)
for _ in $(seq 100); do grep -q 'a connection refused: the descriptor' "$B/a.log" && break; sleep 0.1; done
check "a state from a process that is not the runtime: refused" grep -q 'a connection refused: the descriptor sent is not a seccomp listener' "$B/a.log"
check "... and the process it names is not killed" kill -0 "$VICTIM"
# the peer read as the connection is taken: under containerd runc create
# sends the state and ends, its shim reaps it, and its child is the shim's
# (kind, in CI); tests/v1340_runtime.c stands in for both, the node agent
# stopped until the runtime has ended. Ended but not yet
# reaped (a zombie, its parent read): taken, its supervisor going on to the
# bundle the stand-in lacks, and said in the node agent's log. Reaped
# before it could be read (nothing of it then ties it to the process it
# names, review): v1.36 step 12, the process's first call on the listener
# sent ties them (crun under CRI-O, OpenShift's runtime, is reaped so when
# two containers start together); until then nothing is done for it, and a
# container not tied so is refused, not ended
rtrun "$B/s/a.sock" gone zombie > "$B/rt.out" 2>&1; rrc=$?
for _ in $(seq 100); do cat "$B"/streams-a/gone.*.jsonl 2>/dev/null | grep -q 'container gone refused' && break; sleep 0.1; done
check "a runtime that ended once it sent the state, not yet reaped: its child taken" sh -c \
    "[ $rrc = 0 ] && cat '$B'/streams-a/gone.*.jsonl | grep -q \"container gone refused: the container's command must be named by an absolute path\""
check "... and the node agent's log says it was taken by the runtime's parent" \
    grep -q "the runtime (pid [0-9]*) ended before it could be read; its container's process $(head -1 "$B/rt.out" 2>/dev/null) taken by the runtime's parent" "$B/a.log"
rtrun "$B/s/a.sock" reaped reaped > "$B/rt2.out" 2>&1; rrc2=$?
P2="$(head -1 "$B/rt2.out" 2>/dev/null)"
for _ in $(seq 100); do grep -q "the process the state names ($P2) ended before a call came" "$B/a.log" && break; sleep 0.1; done
check "a runtime reaped before it could be read, its child making no call: not taken (it waits for its first call)" \
    grep -q "the runtime (pid [0-9]*) was reaped before it could be read: its container's process $P2 waits for its first call" "$B/a.log"
check "... nothing done for it until then (no stream), it ending before a call: refused, and not ended by the node agent" sh -c \
    "[ $rrc2 = 0 ] && grep -q 'and the process the state names ($P2) ended before a call came on the listener sent: refused' '$B/a.log' &&
     grep -qx 'alive yes' '$B/rt2.out' && ! ls '$B'/streams-a/reaped.* > /dev/null 2>&1"
# v1.36 step 12: the same, its child calling once it has sent its listener
# (as a container's init does, ahead of its command): taken by that call,
# its supervisor going on to the bundle the stand-in lacks
rtrun "$B/s/a.sock" called reaped-call > "$B/rt4.out" 2>&1; rrc4=$?
P4="$(head -1 "$B/rt4.out" 2>/dev/null)"
for _ in $(seq 100); do cat "$B"/streams-a/called.*.jsonl 2>/dev/null | grep -q 'container called refused' && break; sleep 0.1; done
check "a runtime reaped before it could be read, its child calling: taken by its first call (the kernel's tie)" \
    grep -q "the runtime (pid [0-9]*) was reaped before it could be read; its container's process $P4 taken by its first call" "$B/a.log"
check "... its supervisor set up after it (its stream), the call held for it" sh -c \
    "[ $rrc4 = 0 ] && cat '$B'/streams-a/called.*.jsonl | grep -q \"container called refused: the container's command must be named by an absolute path\""
# the runtime in a mount namespace of its own, read while it runs (runc
# 1.2 and later as it creates a container: the matrix's containerd cells,
# pods started together), its child calling: taken by that call
rtrun "$B/s/a.sock" privns private-call > "$B/rt9.out" 2>&1; rrc9=$?
P9="$(head -1 "$B/rt9.out" 2>/dev/null)"
for _ in $(seq 100); do cat "$B"/streams-a/privns.*.jsonl 2>/dev/null | grep -q 'container privns refused' && break; sleep 0.1; done
check "a runtime read in a mount namespace of its own, its child calling: taken by its first call" \
    grep -q "the runtime (pid [0-9]*) ran in a mount namespace of its own; its container's process $P9 taken by its first call" "$B/a.log"
check "... its supervisor set up after it (its stream)" sh -c \
    "[ $rrc9 = 0 ] && cat '$B'/streams-a/privns.*.jsonl | grep -q \"container privns refused: the container's command must be named by an absolute path\""
# a root process that reaches the socket names another process (under a
# filter of its own, the shim's child) and sends a listener of its own
# child's, which calls, then ends at once: refused at that call, the
# process it named not ended, no stream
rtrun "$B/s/a.sock" forged2 forged > "$B/rt5.out" 2>&1; rrc5=$?
P5="$(head -1 "$B/rt5.out" 2>/dev/null)"
for _ in $(seq 100); do grep -q "not from the process the state names ($P5)" "$B/a.log" && break; sleep 0.1; done
check "a state naming another process, sent with a listener of its own: refused at the first call (not that process's)" \
    grep -q "and the first call on the listener sent came from process [0-9]* (thread [0-9]*), not from the process the state names ($P5): refused" "$B/a.log"
check "... the process it named not ended, nothing done for it (no stream)" sh -c \
    "[ $rrc5 = 0 ] && grep -qx 'alive yes' '$B/rt5.out' && ! ls '$B'/streams-a/forged2.* > /dev/null 2>&1"
# a node agent waiting 2.5 s for a first call (VAREK_WARDEN_TEST_TIE_MS), one
# container at a time (VAREK_WARDEN_TEST_TIES): no call in that time, refused
# (not ended); a second while one waits, refused (not ended)
VAREK_WARDEN_TEST_TIE_MS=2500 VAREK_WARDEN_TEST_TIES=1 agent t "$B/p.txt"
rtrun "$B/s/t.sock" quiet reaped > "$B/rt6.out" 2>&1; rrc6=$?
P6="$(head -1 "$B/rt6.out" 2>/dev/null)"
check "a container reaped before it could be read, no call within the time: refused, not ended" sh -c \
    "[ $rrc6 = 0 ] && grep -q 'and no call came on the listener sent within 2500 ms: nothing ties it to the process the state names ($P6), refused' '$B/t.log' &&
     grep -qx 'alive yes' '$B/rt6.out' && ! ls '$B'/streams-t/quiet.* > /dev/null 2>&1"
rtrun "$B/s/t.sock" first reaped > "$B/rt7.out" 2>&1 &
RT7=$!
for _ in $(seq 100); do grep -q "its container's process $(head -1 "$B/rt7.out" 2>/dev/null) waits for its first call" "$B/t.log" 2>/dev/null && break; sleep 0.1; done
rtrun "$B/s/t.sock" second reaped-call > "$B/rt8.out" 2>&1; rrc8=$?
wait "$RT7"
P8="$(head -1 "$B/rt8.out" 2>/dev/null)"
check "a second while one waits for its first call (at most 1): refused, not ended" sh -c \
    "[ $rrc8 = 0 ] && grep -q '1 waiting for their first call (at most 1): the process the state names ($P8) not ended' '$B/t.log' &&
     grep -qx 'alive yes' '$B/rt8.out' && ! ls '$B'/streams-t/second.* > /dev/null 2>&1"
# ended, its parent not where the runtime runs (another mount namespace):
# what another root process's zombie would show; refused
unshare -m "$B/rt" "$B/s/a.sock" elsewhere zombie > "$B/rt3.out" 2>&1; rrc3=$?
for _ in $(seq 100); do grep -q "the runtime's process the peer leaves" "$B/a.log" && break; sleep 0.1; done
check "a runtime that ended, its parent in another mount namespace: refused" sh -c \
    "[ $rrc3 = 0 ] && grep -q \"the runtime's process the peer leaves (it ended before it could be read) (pid [0-9]*, rt) is not in the node's mount namespace\" '$B/a.log' && ! ls '$B'/streams-a/elsewhere.* > /dev/null 2>&1"
# a peer sending a byte a second: let go at 5 s for the whole state (review:
# 5 s a read let it hold the listener), and the next connection served
python3 - "$B/s/a.sock" > "$B/slow.out" 2>&1 <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
t0 = time.monotonic()
try:
    for _ in range(12):
        s.send(b"{")
        time.sleep(1)
except OSError:
    pass
print("held %.1f" % (time.monotonic() - t0))
PY
check "a peer sending a byte a second: let go within 5 s of the whole state" sh -c \
    "awk '/^held/ { exit !(\$2 < 8) }' '$B/slow.out'"
# a peer in another mount namespace, from its start
python3 - "$B/s/a.sock" "$VICTIM" > "$B/peer.out" 2>&1 <<'PY'
import ctypes, json, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.unshare(0x00020000) != 0:    # CLONE_NEWNS
    sys.exit("unshare: " + os.strerror(ctypes.get_errno()))
r, w = os.pipe()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
st = {"ociVersion": "1.2.1", "fds": ["seccompFd"], "pid": int(sys.argv[2]), "metadata": "",
      "state": {"ociVersion": "1.2.1", "id": "peer", "status": "creating", "pid": int(sys.argv[2]), "bundle": "/nonexistent"}}
socket.send_fds(s, [json.dumps(st).encode()], [r])
s.shutdown(socket.SHUT_WR)    # the state whole, as the runtime's (it reads to the end)
s.settimeout(10)
try:
    s.recv(1)    # alive until the node agent has read the peer and closed
except OSError:
    pass
PY
for _ in $(seq 100); do grep -q "is not in the node's mount namespace nor the node agent's" "$B/a.log" && break; sleep 0.1; done
check "a peer in another mount namespace: refused" \
    grep -q "a connection refused: the peer (pid [0-9]*, python3) is not in the node's mount namespace nor the node agent's (not the node's runtime" "$B/a.log"
kill "$VICTIM" 2>/dev/null
check "the node agent is still listening" sh -c "kill -0 ${AGENTS%% *} 2>/dev/null || kill -0 \$(echo $AGENTS | cut -d' ' -f1)"

echo "== 6. the launcher, policies by name, decided launches (step 3) =="
if [ -z "$LAUNCHER" ] || [ ! -x "$LAUNCHER" ] || ! printf 'int main(void){return 0;}\n' | gcc -static -O2 -x c -o "$B/rootfs/ok" - 2>/dev/null; then
    skip "the launcher (needs varek-init, built by make varek-init, and a static gcc)"
else
    cp "$B/rootfs/ok" "$B/rootfs/no"; ln "$B/rootfs/ok" "$B/rootfs/ok2"
    cp "$LAUNCHER" "$B/varek-init"; cp "$LAUNCHER" "$B/other-init"; chmod 755 "$B/varek-init" "$B/other-init"
    mkdir -p "$B/rootfs/varek" "$B/rootfs/work" "$B/rootfs/work2"; touch "$B/rootfs/varek/init"
    mkdir -m 777 "$B/work"
    # step 5: the policies of the pod's namespace (team-a), as the plugin writes them
    mkdir -m 755 "$B/pol" "$B/pol/team-a"
    P="$B/pol/team-a"
    cp "$B/p.txt" "$P/plain.policy"
    printf 'require warden 1.29\nallow path /data/allowed readonly\nallow path /ok readonly\nallow path /work/\nallow exec /ok\nallow exec /ok2\n' > "$P/launch.policy"
    chmod 644 "$P/"*.policy
    "$WARDEN" "$P/launch.policy" --oci-filter > "$B/f/launch.json" 2>/dev/null
    "$WARDEN" "$P/plain.policy" --oci-filter > "$B/f/plain.json" 2>/dev/null
    check "--oci-filter: the filter step 1 measured, rule for rule; then Landlock, and every call it names no rule for notified" \
        python3 - "$B/f/oci.json" "$B/f/launch.json" <<'PY'
import json, sys
a, b = (json.load(open(x)) for x in sys.argv[1:3])
for s in a["syscalls"]: s.pop("nr", None)
n = len(a["syscalls"])
ruled = {x for s in a["syscalls"] for x in s["names"]}
rest = b["syscalls"][n + 1:]
sys.exit(0 if a["syscalls"] == b["syscalls"][:n] and a["defaultAction"] == b["defaultAction"] and b["defaultErrnoRet"] == 1 and
         b["syscalls"][n] == {"names": ["landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self"],
                              "action": "SCMP_ACT_ALLOW", "args": []} and
         all(len(e["names"]) == 1 and e["action"] == "SCMP_ACT_NOTIFY" and not e["args"] and e["names"][0] not in ruled for e in rest) and
         "seccomp" in {e["names"][0] for e in rest} else 1)
PY
    check "... before 1.29, fstatfs among them (runc's last steps call it; the Warden's filter admits it from 1.29)" python3 -c \
        'import json, sys; sys.exit(0 if {"names": ["fstatfs"], "action": "SCMP_ACT_NOTIFY", "args": []} in json.load(open(sys.argv[1]))["syscalls"] else 1)' "$B/f/plain.json"
    # v1.61 (D7): the start that never ended. Go's runtime, in runc, may name a
    # memory area between loading the filter and handing its listener over
    "$WARDEN" "$P/plain.policy" --oci-filter --dry-run > "$B/f/plain-dry.json" 2>/dev/null
    for f in "plain refused" "plain-dry allowed"; do
        check "... and prctl(PR_SET_VMA) before 1.29, with a listener nobody reads yet: ${f#* } at once, not waited for (${f% *})" \
            timeout 20 python3 "$HERE/tests/v1610_vma_name.py" "$B/f/${f% *}.json" "${f#* }"
    done
    if gcc -O2 -I"$HERE" -o "$B/bpfrun" "$HERE/tests/v1340_bpf_run.c" "$HERE/warden_oci.c" -lseccomp 2>/dev/null; then
        check "the node agent's BPF interpreter answers as step 1's, on the Warden's filter (before 1.29 and from it)" sh -c \
            "python3 '$HERE/tests/v1340_bpf_check.py' '$B/bpfrun' 0 '$B' && python3 '$HERE/tests/v1340_bpf_check.py' '$B/bpfrun' 1 '$B'"
    else
        flunk "tests/v1340_bpf_run.c builds"
    fi
    # a bundle with the launcher: NAME SOCKET FILTER POLICY-NAME|- ARGS [OPTION...]
    #   rw-root, work-exec (/work without noexec), twice (/work2: /work's directory again, read-only),
    #   other-init (another copy of the launcher at /varek/init); step 5: the annotations the
    #   plugin adds (the pod's namespace team-a, the policy's SHA-256), or no-sha, bad-sha
    lbundle() {
        local name="$1" sock="$2" filt="$3" ann="$4" args="$5"
        shift 5
        mkdir -p "$B/bundles/v1340-$name" && (cd "$B/bundles/v1340-$name" && "$RUNC" spec >/dev/null)
        python3 - "$B/bundles/v1340-$name/config.json" "$filt" "$sock" "$ARCH" "$B" "$ann" "$args" "$@" <<'PY'
import json, sys
cfg, flt, sock, arch, B, ann, args = sys.argv[1:8]
opts = set(sys.argv[8:])
c = json.load(open(cfg)); f = json.load(open(flt))
f.pop("varekCredentials", None)      # v1.36 step 4: the plugin's, not the runtime's
d = cfg.split("/")[-2]
f["architectures"] = [arch]; f["listenerPath"] = sock; f["listenerMetadata"] = "varek-test/b-" + d[len("v1340-"):]
# v1.36.3 (D1): its own cgroup, named by its id, below its pod's when it names one
pu = [o[4:] for o in opts if o.startswith("uid=")]
c["linux"]["cgroupsPath"] = "/varek-v1340/" + ("pod" + pu[0] + "/" if pu else "") + d
c["process"].update(terminal=False, args=args.split(), env=["PATH=/"], user={"uid": 65534, "gid": 65534},
                    noNewPrivileges=True, cwd="/")
# v1.36 step 4: env=NAME=VALUE, as the NRI plugin sets a credential's placeholder
c["process"]["env"] += [o[4:] for o in sorted(opts) if o.startswith("env=")]
c["root"] = {"path": B + "/rootfs", "readonly": "rw-root" not in opts}
c["linux"]["seccomp"] = f
c["process"]["capabilities"] = {k: [] for k in ("bounding", "effective", "permitted", "inheritable", "ambient")}
if ann != "-":
    import hashlib, os
    pf = B + "/pol/team-a/" + ann + ".policy"
    sha = hashlib.sha256(open(pf, "rb").read()).hexdigest() if os.path.isfile(pf) else "0" * 64
    c["annotations"] = {"varek.dev/policy": ann, "varek.dev/pod-namespace": "team-a"}
    # v1.36 step 6: uid=UID (varek.dev/pod-uid, the plugin's), obo=SECRET (varek.dev/on-behalf-of)
    for o in opts:
        if o.startswith("uid="): c["annotations"]["varek.dev/pod-uid"] = o[4:]
        if o.startswith("obo="): c["annotations"]["varek.dev/on-behalf-of"] = o[4:]
    if "no-sha" not in opts: c["annotations"]["varek.dev/policy-sha256"] = "f" * 64 if "bad-sha" in opts else sha
    # v1.35 step 4c: the pod's plan (plan=NAME), as the plugin adds it, or plan-no-sha, plan-bad-sha
    for o in opts:
        if o.startswith("plan="):
            pl = B + "/pol/team-a/" + o[5:] + ".plan"
            c["annotations"]["varek.dev/plan"] = o[5:]
            psha = hashlib.sha256(open(pl, "rb").read()).hexdigest() if os.path.isfile(pl) else "0" * 64
            if "plan-no-sha" not in opts: c["annotations"]["varek.dev/plan-sha256"] = "e" * 64 if "plan-bad-sha" in opts else psha
    # v1.36 step 7: the VarekPolicy's dry run (dry), trust bundle (trust=KEY) and flow policy (flow: the
    # SHA-256 of POLICY.flow, or flow-bad-sha), and the pod's service account (sa=NAME), as the plugin adds them
    if "dry" in opts: c["annotations"]["varek.dev/dry-run"] = "true"
    for o in opts:
        if o.startswith("trust="): c["annotations"]["varek.dev/trust-bundle"] = o[6:]
        if o.startswith("sa="): c["annotations"]["varek.dev/service-account"] = o[3:]
    if "flow" in opts or "flow-bad-sha" in opts:
        ff = B + "/pol/team-a/" + ann + ".flow"
        c["annotations"]["varek.dev/flow-sha256"] = "d" * 64 if "flow-bad-sha" in opts else \
            hashlib.sha256(open(ff, "rb").read()).hexdigest() if os.path.isfile(ff) else "0" * 64
for m in c["mounts"]:
    if m["destination"] == "/dev": m["options"].append("noexec")      # as the NRI plugin makes it
c["mounts"].append({"destination": "/varek/init", "type": "bind", "source": B + ("/other-init" if "other-init" in opts else "/varek-init"),
                    "options": ["bind", "ro", "nosuid", "nodev"]})
c["mounts"].append({"destination": "/work", "type": "bind", "source": B + "/work",
                    "options": ["rbind", "rw", "nosuid", "nodev"] + ([] if "work-exec" in opts else ["noexec"])})
if "cg2" in opts:     # v1.36 step 5: the cgroup filesystem as a cgroup v2 node mounts it (on a hybrid host too)
    for m in c["mounts"]:
        if m["destination"] == "/sys/fs/cgroup": m.update(type="cgroup2", source="cgroup2")
if "twice" in opts:
    c["mounts"].append({"destination": "/work2", "type": "bind", "source": B + "/work", "options": ["rbind", "ro", "nosuid", "nodev"]})
for o in opts:     # v1.36 step 11 (review): the pod's varek-obo volume mounted in the container (mount-obo=UID)
    if o.startswith("mount-obo="):
        c["mounts"].append({"destination": "/t", "type": "bind", "options": ["rbind", "ro", "nosuid", "nodev"],
                            "source": B + "/kubelet/pods/" + o[10:] + "/volumes/kubernetes.io~secret/varek-obo"})
json.dump(c, open(cfg, "w"))
PY
    }
    # refused at the start: AGENT NAME WHY (a pattern in its stream); the command never ran
    refused() { ! grep -q '^read_allowed\|^launch_ok\|^varek-init: Landlock' "$B/$2.out" && grep -q "$3" "$(stream "$1" "$2")"; }
    check "a node agent with a directory of policies and the launcher" agent l "$B/pol" --node-launcher "$B/varek-init"
    lbundle launch "$B/s/l.sock" "$B/f/launch.json" launch "/varek/init -- /probe launch"
    run launch
    sed 's/^/     /' "$B/launch.out"
    check "the launcher applied the launch set and ran the command" \
        grep -q '^varek-init: Landlock ABI [0-9]*, a launch set of [0-9]* file(s) applied; running /probe$' "$B/launch.out"
    check "a program the policy allows to launch ran" said launch "launch_ok: ran"
    check "... and its hardlink, which the policy allows too (each name given to Landlock)" said launch "launch_ok2: ran"
    check "one it does not allow: refused" said launch "launch_no: EACCES"
    check "a copy written to /work (noexec) and launched: refused" sh -c \
        "grep -qx 'copy: ok' '$B/launch.out' && grep -qx 'launch_written: EACCES' '$B/launch.out'"
    if [ "$ARCH" = SCMP_ARCH_X86_64 ]; then
        check "an i386 call from a second thread kills the whole process (the launcher's filter)" said launch "arch32: process killed"
        bundle archx "$B/s/a.sock" "/probe arch" 1
        run archx
        check "... without the launcher, only its thread (the runtime's filter: what the launcher adds)" said archx "arch32: thread only"
    fi
    check "run_start: the policy by its name, the launcher, the launch set built in the container's view" rec l launch \
        'S and S[0]["node"]["policy"] == "launch" and S[0]["node"]["launcher"] is True and {"/probe", "/ok"} <= {e["path"] for e in S[0]["exec_ruleset"]} and "/no" not in {e["path"] for e in S[0]["exec_ruleset"]} and S[0]["noexec"] and S[0]["noexec"][0]["path"] == "/work" and {"/probe", "/ok", "/ok2"} <= set(S[0]["node"]["launch_paths"])'
    check "the command is the first launch; the launcher's own calls let through, counted" rec l launch \
        '[r for r in R if r.get("rule") == "bootstrap_exec_allow"][0]["target"] == "/probe" and E and E[0]["launcher_calls_before_exec"] > 0'
    check "the launches recorded: /ok allowed, /no and the copy refused" rec l launch \
        'any(r.get("action") == "process.exec" and r.get("target") == "/ok" and r.get("decision_final") == "ALLOW" for r in R) and all(any(r.get("action") == "process.exec" and r.get("target") == t and r.get("decision_final") == "DENY" for r in R) for t in ("/no", "/work/copy"))'
    lbundle plain "$B/s/l.sock" "$B/f/plain.json" plain "/varek/init -- /probe"
    run plain
    check "a policy that decides no launch, with the launcher: the command ran, a second launch refused" sh -c \
        "grep -qx 'read_allowed: ok allowed content' '$B/plain.out' && grep -qx 'exec_again: EACCES' '$B/plain.out'"
    check "... its launch set the command alone" rec l plain '[e["why"] for e in S[0]["exec_ruleset"]] == ["bootstrap"] and S[0]["node"]["policy"] == "plain"'
    PC="$(stream l plain | sed 's/\.jsonl$/.policy/')"
    check "the policy, from the pod's namespace, copied beside the stream (read-only) and run from there (step 5)" sh -c \
        "cmp -s '$PC' '$P/plain.policy' && [ \"\$(stat -c %a '$PC')\" = 400 ] && grep -q '\"policy_path\":\"$PC\"' '$(stream l plain)'"
    # step 7 (found by the sweep): the audit takes the launcher's launch set
    # (the command alone) and Landlock under a policy that decides no launch
    if [ -n "$CERT" ]; then
        check "... and the audit accepts its stream (the launcher's launch set, under a policy without launches)" \
            python3 "$HERE/tools/varek_audit.py" --policy "$PC" --checker "$CERT" "$(stream l plain)"
    fi
    lbundle nosha "$B/s/l.sock" "$B/f/plain.json" plain "/varek/init -- /probe" no-sha; run nosha
    check "a container without the plugin's SHA-256 of its policy: refused" refused l nosha 'not given its filter by VAREK.s NRI plugin'
    lbundle badsha "$B/s/l.sock" "$B/f/plain.json" plain "/varek/init -- /probe" bad-sha; run badsha
    check "... with another one (the policy changed after the plugin wrote the filter): refused" refused l badsha 'is not the one the NRI plugin wrote'
    check "... the runtime's calls its filter names no rule for let through before the command, refused after (counted)" rec l plain \
        'E and E[0]["runtime_calls_before_exec"] > 0 and E[0]["calls_not_admitted"] >= 0'
    lbundle noname "$B/s/l.sock" "$B/f/plain.json" - "/varek/init -- /probe"; run noname
    check "a container that names no policy: refused" refused l noname 'names no policy'
    lbundle unknown "$B/s/l.sock" "$B/f/plain.json" nosuch "/varek/init -- /probe"; run unknown
    check "a policy name with no file: refused" refused l unknown 'no policy named nosuch'
    lbundle badname "$B/s/l.sock" "$B/f/plain.json" Bad_Name "/varek/init -- /probe"; run badname
    check "a name not of a-z, 0-9 and -: refused" refused l badname 'is not 1 to 63 of'
    lbundle other "$B/s/l.sock" "$B/f/launch.json" launch "/varek/init -- /probe launch" other-init; run other
    check "/varek/init not the node's launcher (another copy of it): refused" refused l other "not the node's launcher"
    lbundle rwroot "$B/s/l.sock" "$B/f/launch.json" launch "/varek/init -- /probe launch" rw-root; run rwroot
    check "D4: a writable root: refused" refused l rwroot 'root file system is writable'
    lbundle workexec "$B/s/l.sock" "$B/f/launch.json" launch "/varek/init -- /probe launch" work-exec; run workexec
    check "D4: a writable mount without noexec: refused" refused l workexec 'writable mount /work is not noexec'
    lbundle twice "$B/s/l.sock" "$B/f/launch.json" launch "/varek/init -- /probe launch" twice; run twice
    check "D4: a volume mounted twice, once writable: refused" refused l twice 'mount /work2 allows execution and shows files its writable mount /work'
    lbundle nol "$B/s/a.sock" "$B/f/plain.json" plain "/varek/init -- /probe"; run nol
    check "the launcher's command under a node agent with no launcher: refused" refused a nol 'this node agent has none'
    check "a node agent with one policy that decides launches" agent d "$P/launch.policy" --node-launcher "$B/varek-init"
    bundle direct "$B/s/d.sock" "/probe launch" 1; run direct
    check "decided launches without the launcher: refused" refused d direct 'decided launches without the launcher'
    check "the launcher with no node agent serving its view refuses to run the command" sh -c \
        "'$B/varek-init' -- /bin/true 2>/dev/null; [ \$? = 126 ]"
fi

echo "== 7. the pod's network (step 4) =="
if ! command -v unshare > /dev/null || ! command -v nsenter > /dev/null || ! touch "$B/netns" ||
   ! unshare --net="$B/netns" true 2>/dev/null; then
    skip "the pod's network (needs unshare and nsenter)"
else
    # the pod's network: its loopback up, 10.77.0.1 on it (netlink: no ip here)
    nsenter --net="$B/netns" python3 - <<'PY'
import fcntl, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
fl = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH14s", b"lo", 0, bytes(14)))[:18])[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sH14s", b"lo", fl | 0x1 | 0x40, bytes(14)))          # IFF_UP, IFF_RUNNING
nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
for ip in ("10.77.0.1", "10.77.0.2"):       # the server's, and one no name resolves to
    a = socket.inet_aton(ip)
    body = struct.pack("BBBBI", socket.AF_INET, 32, 0, 0, socket.if_nametoindex("lo")) + \
        struct.pack("HH4s", 8, 2, a) + struct.pack("HH4s", 8, 1, a)                     # IFA_LOCAL, IFA_ADDRESS
    nl.send(struct.pack("IHHII", 16 + len(body), 20, 0x1 | 0x4 | 0x200 | 0x400, 1, 0) + body)   # RTM_NEWADDR
    assert struct.unpack("i", nl.recv(4096)[16:20])[0] == 0
PY
    mkdir -p "$B/www" "$B/rootfs/etc"; echo hello > "$B/www/index.html"
    echo "nameserver 127.0.0.1" > "$B/rootfs/etc/resolv.conf"; chmod 644 "$B/rootfs/etc/resolv.conf"
    printf '{"svc.test": {"ttl": 30, "a": ["10.77.0.1"]}, "a.wild.test": {"ttl": 30, "a": ["10.77.0.1"]}, "b.wild.test": {"ttl": 30, "a": ["10.77.0.1"]}}\n' > "$B/zone.json"
    nsenter --net="$B/netns" python3 "$HERE/tests/dns_test_server.py" --port 53 --zone "$B/zone.json" --log "$B/dns.log" \
        --ready "$B/dns.ready" > "$B/dns.out" 2>&1 &
    SERVERS="$SERVERS $!"
    nsenter --net="$B/netns" python3 -m http.server 80 --bind 0.0.0.0 --directory "$B/www" > "$B/http.out" 2>&1 &
    SERVERS="$SERVERS $!"
    for _ in $(seq 50); do [ -e "$B/dns.ready" ] && grep -q 'Serving HTTP' "$B/http.out" 2>/dev/null && break; sleep 0.1; done
    in_pod() {   # the bundle NAME joins the pod's network namespace
        python3 - "$B/bundles/v1340-$1/config.json" "$B/netns" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
c["linux"]["namespaces"] = [n for n in c["linux"]["namespaces"] if n["type"] != "network"] + [{"type": "network", "path": sys.argv[2]}]
json.dump(c, open(sys.argv[1], "w"))
PY
    }
    printf 'require warden 1.25\nallow host svc.test:80\nallow host *.wild.test:80 acknowledge=dns-channel\n' > "$B/p_net.txt"
    printf 'require warden 1.26\nproxy on\nproxy ports 80\nallow host svc.test:80\n' > "$B/p_px.txt"
    check "a node agent with a policy naming a host and a wildcard" agent net "$B/p_net.txt"
    bundle neta "$B/s/net.sock" "/probe net svc.test a.wild.test hold" 1; in_pod neta
    bundle netb "$B/s/net.sock" "/probe net svc.test b.wild.test" 1; in_pod netb
    ( run neta ) &
    RA=$!
    for _ in $(seq 100); do grep -q '^get_wild' "$B/neta.out" 2>/dev/null && break; sleep 0.1; done
    run netb
    wait "$RA"
    sed 's/^/     /' "$B/neta.out"
    check "the name the policy allows, in the hosts view, resolved through the pod's DNS server" sh -c \
        "grep -qx 'hosts: 10.77.0.1 svc.test' '$B/neta.out' && grep -q 'svc.test' '$B/dns.log'"
    check "... a GET to it, dialed from the pod's network" said neta "get_allowed: HTTP/1.0 200 OK"
    check "a connect to an address no rule or allowed name has: refused" said neta "numeric: EACCES"
    check "the stub, named by the resolv.conf view" said neta "stub: 127.53.53.53"
    check "a wildcard name asked of the stub, then reached" said neta "get_wild: HTTP/1.0 200 OK"
    check "run_start: the pod's DNS server, from its resolv.conf; the stub" rec net neta \
        'S[0]["node"]["pod_dns"] == "127.0.0.1:53" and S[0]["dns_stub"] == "127.53.53.53:53"'
    check "a second container in the pod: the stub at the next address, its names answered" sh -c \
        "grep -qx 'stub: 127.53.53.54' '$B/netb.out' && grep -qx 'get_wild: HTTP/1.0 200 OK' '$B/netb.out'"
    check "... in its run_start" rec net netb 'S[0]["dns_stub"] == "127.53.53.54:53"'
    if [ -n "$CERT" ]; then
        check "the audit accepts both streams (the stub at either address)" sh -c \
            "python3 '$HERE/tools/varek_audit.py' --policy '$B/p_net.txt' --checker '$CERT' '$(stream net neta)' &&
             python3 '$HERE/tools/varek_audit.py' --policy '$B/p_net.txt' --checker '$CERT' '$(stream net netb)'"
    fi
    if [ -x "$HERE/warden-proxy" ]; then
        check "a node agent with the proxy on" agent px "$B/p_px.txt"
        # (a connect by number on a proxied port goes to the proxy, which decides by the request's name: v1.26)
        bundle pxa "$B/s/px.sock" "/probe net svc.test a.wild.test" 1; in_pod pxa
        run pxa
        sed 's/^/     /' "$B/pxa.out"
        check "with the proxy: the name's synthetic address, reached through the proxy" sh -c \
            "grep -q '^hosts: ' '$B/pxa.out' && ! grep -qx 'hosts: 10.77.0.1 svc.test' '$B/pxa.out' && ! grep -qx 'hosts: none svc.test' '$B/pxa.out' &&
             grep -qx 'get_allowed: HTTP/1.0 200 OK' '$B/pxa.out'"
        check "... handed to the proxy, which dialed the server from the pod's network" rec px pxa \
            'any(r.get("rule") == "proxy_handoff" and r.get("target", "").startswith("198.18.") for r in R) and any(r.get("action") == "net.proxy" and r.get("rule") == "proxy_dialed" and r.get("dialed") == "10.77.0.1:80" for r in R)'
        check "... a name no rule allows: no address" said pxa "get_wild: no address"
    else
        skip "the proxy in the pod's network (needs warden-proxy: make warden-proxy)"
    fi
fi

echo "== 8. evidence (step 5, D8) =="
if [ ! -x "$HERE/tools/varek_keygen" ] || [ -z "$CERT" ]; then
    skip "evidence (needs tools/varek_keygen and the certificate checker)"
else
    "$HERE/tools/varek_keygen" "$B/nodekey" > /dev/null 2>&1
    : > "$B/anchor"; chmod 600 "$B/anchor"
    check "a node agent signing with the node's key, anchored" agent e "$B/p.txt" --sign-key "$B/nodekey" \
        --anchor "$B/anchor" --checkpoint-every 4
    bundle ev1 "$B/s/e.sock" /probe 1; run ev1
    bundle ev2 "$B/s/e.sock" /probe 1; run ev2
    E1="$(stream e ev1)" E2="$(stream e ev2)"
    check "each container's stream signed with the node's key and anchored: the audit verifies both" sh -c \
        "python3 '$HERE/tools/varek_audit.py' --policy '${E1%.jsonl}.policy' --checker '$CERT' --pubkey '$B/nodekey.pub' --anchor '$B/anchor' '$E1' &&
         python3 '$HERE/tools/varek_audit.py' --policy '${E2%.jsonl}.policy' --checker '$CERT' --pubkey '$B/nodekey.pub' --anchor '$B/anchor' '$E2'"
    R1="$(python3 -c 'import json,sys; print([json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")][0]["run"])' "$E1")"
    R2="$(python3 -c 'import json,sys; print([json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")][0]["run"])' "$E2")"
    check "the anchor holds both runs' checkpoints" sh -c "grep -q '$R1' '$B/anchor' && grep -q '$R2' '$B/anchor' && [ '$R1' != '$R2' ]"
    check "the streams root's and 0600, the policies beside them read-only" sh -c \
        "[ \"\$(stat -c '%u %a' '$E1')\" = '0 600' ] && [ \"\$(stat -c '%u %a' '${E1%.jsonl}.policy')\" = '0 400' ]"
    python3 "$HERE/tools/varek_node_export.py" --streams "$B/streams-e" --once --checker "$CERT" \
        --pubkey "$B/nodekey.pub" --anchor "$B/anchor" --device node-1 -o "$B/ocsf.jsonl" \
        --state "$B/export.state" --max-followers 1 > "$B/export.out" 2>&1; xrc=$?
    # step 8 review (S3): each run's last event the audit's, and it passed
    check "the node exporter gives both runs as OCSF, each event an object, each run's audit passed" python3 - "$B/ocsf.jsonl" "$xrc" "$R1" "$R2" <<'PY'
import json, sys
ev = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
audits = {}
for e in ev:
    v = e.get("unmapped", {}).get("varek", {}) if isinstance(e, dict) else {}
    if v.get("event") == "audit":
        audits[e.get("metadata", {}).get("correlation_uid") or json.dumps(e)] = v["audit"].get("passed")
txt = [json.dumps(e) for e in ev]
ok = sys.argv[2] == "0" and all(isinstance(e, dict) and "class_uid" in e for e in ev) and \
     all(any(r in t for t in txt) for r in sys.argv[3:]) and len(audits) == 2 and all(p is True for p in audits.values())
sys.exit(0 if ok else 1)
PY
    # T1: the streams done written down, and not exported again
    python3 "$HERE/tools/varek_node_export.py" --streams "$B/streams-e" --once --checker "$CERT" \
        --pubkey "$B/nodekey.pub" --anchor "$B/anchor" --device node-1 -o "$B/ocsf2.jsonl" \
        --state "$B/export.state" > "$B/export2.out" 2>&1
    check "... the streams done in its state, not exported again when it starts again" sh -c \
        "[ \"\$(wc -l < '$B/export.state')\" = 2 ] && [ ! -s '$B/ocsf2.jsonl' ]"
fi

echo "== 9. plans under the node agent (v1.35 step 4c, D11) =="
if [ -z "$WARDEN" ] || ! declare -f lbundle > /dev/null; then
    skip "plans under the node agent (need the launcher, as section 6)"
else
    check "--node-agent with --plan is refused (each pod names its own)" sh -c \
        "'$WARDEN' '$B/pol' --node-agent '$B/s/x.sock' --node-streams '$B/streams' --plan /dev/null; [ \$? = 2 ]"
    printf 'require warden 1.35\nrequire plan\nallow path /data/allowed readonly\nallow path /data/denied readonly\nallow path /ok readonly\nallow path /work/\nallow exec /ok\n' > "$P/held.policy"
    printf 'plan 1.35\naction a file_open /data/allowed open=read\n' > "$P/held.plan"
    printf 'plan 1.35\naction a file_open /data/rootonly open=read\n' > "$P/over.plan"
    printf 'plan 1.35\naction a file_open /data/allowed open=read\naction m mcp_call http://10.0.0.1:8080/mcp method=tools/call name=x\n' > "$P/mcp.plan"
    chmod 644 "$P/"*.policy "$P/"*.plan
    "$WARDEN" "$P/held.policy" --oci-filter --plan "$P/held.plan" > "$B/f/held.json" 2> "$B/f/held.err"; hrc=$?
    "$WARDEN" "$P/held.policy" --oci-filter > "$B/f/held0.json" 2>/dev/null
    check "--oci-filter --plan: the pod's plan read; the filter the policy's own" sh -c "[ $hrc = 0 ] && cmp -s '$B/f/held.json' '$B/f/held0.json'"
    "$WARDEN" "$P/held.policy" --oci-filter --no-plan > /dev/null 2> "$B/f/np.err"; nrc=$?
    check "--oci-filter --no-plan under \`require plan\`: refused, said why" sh -c \
        "[ $nrc = 1 ] && grep -q 'a pod under it names its plan (varek.dev/plan)' '$B/f/np.err'"
    check "... under a policy without it: written" sh -c "'$WARDEN' '$P/plain.policy' --oci-filter --no-plan > /dev/null 2>&1"
    "$WARDEN" "$P/held.policy" --oci-filter --plan "$P/mcp.plan" > /dev/null 2> "$B/f/mcp.err"; mrc=$?
    check "--oci-filter --plan with an mcp_call step: carried (v1.36 step 5), the plan read" sh -c "[ $mrc = 0 ]"
    check "--oci-filter with --plan and --no-plan: refused" sh -c \
        "'$WARDEN' '$P/held.policy' --oci-filter --plan '$P/held.plan' --no-plan > /dev/null 2>&1; [ \$? = 2 ]"
    lbundle held "$B/s/l.sock" "$B/f/held.json" held "/varek/init -- /probe" plan=held; run held
    sed 's/^/     /' "$B/held.out"
    check "a pod's plan: the command ran, a read a step covers answered" said held "read_allowed: ok allowed content"
    check "... a read the policy allows and no step covers: refused, outside_plan" sh -c \
        "grep -qx 'read_denied: EACCES' '$B/held.out' && grep -F '\"resolved\":\"/data/denied\"' '$(stream l held)' | grep -q '\"decision_raw\":\"ALLOW\",\"decision_final\":\"DENY\",\"rule\":\"outside_plan\"'"
    HC="$(stream l held | sed 's/\.jsonl$/.plan/')"
    check "the plan, from the pod's namespace, copied beside the stream (read-only); run_start names it and holds the run to the copy" sh -c \
        "cmp -s '$HC' '$P/held.plan' && [ \"\$(stat -c %a '$HC')\" = 400 ]" 
    check "... run_start: the plan by its name, the hold on its copy" rec l held \
        'S and S[0]["node"]["plan"] == "held" and S[0]["hold"]["plan"].endswith(".plan") and S[0]["hold"]["plan"] == "'"$HC"'"'
    if [ -n "$CERT" ]; then
        check "... and the audit accepts its stream (a held run under the node agent)" \
            python3 "$HERE/tools/varek_audit.py" --policy "$(stream l held | sed 's/\.jsonl$/.policy/')" --checker "$CERT" "$(stream l held)"
    fi
    lbundle noplan "$B/s/l.sock" "$B/f/held.json" held "/varek/init -- /probe"; run noplan
    check "\`require plan\`, a pod naming no plan: refused" refused l noplan 'its pod names no plan'
    lbundle over "$B/s/l.sock" "$B/f/held.json" held "/varek/init -- /probe" plan=over; run over
    check "a plan with a step the policy does not allow: refused, its records in the stream" sh -c \
        "! grep -q '^read_allowed' '$B/over.out' && grep -q 'its plan is refused' '$(stream l over)' && grep -q '\"event\":\"plan_gate\"' '$(stream l over)'"
    lbundle mcp "$B/s/l.sock" "$B/f/held.json" held "/varek/init -- /probe" plan=mcp; run mcp
    check "a plan with an mcp_call step: decided as on a host (UNKNOWN: the policy allows no MCP call), the plan refused" sh -c \
        "! grep -q '^read_allowed' '$B/mcp.out' && grep -q 'plan: mcp_call step \"http://10.0.0.1:8080/mcp\" is UNKNOWN' '$(stream l mcp)' && grep -q 'its plan is refused' '$(stream l mcp)'"
    lbundle pbad "$B/s/l.sock" "$B/f/held.json" held "/varek/init -- /probe" plan=held plan-bad-sha; run pbad
    check "a plan not the one the plugin checked (another SHA-256): refused" refused l pbad 'the plan .* is not the one the NRI plugin'
    lbundle pnosha "$B/s/l.sock" "$B/f/held.json" held "/varek/init -- /probe" plan=held plan-no-sha; run pnosha
    check "a plan without the plugin's SHA-256 of it: refused" refused l pnosha 'with it (no varek.dev/plan-sha256'
    lbundle pnone "$B/s/l.sock" "$B/f/held.json" held "/varek/init -- /probe" plan=nosuch; run pnone
    check "a plan name with no file: refused" refused l pnone 'no plan named nosuch'
    lbundle p1 "$B/s/a.sock" "$B/f/plain.json" plain "/varek/init -- /probe" plan=held; run p1
    check "a plan under a node agent with one policy file: refused" refused a p1 'this node agent has one policy'
fi

echo "== 10. credentials under the node agent (v1.36 step 4, D1 and D2) =="
if [ -z "$WARDEN" ] || ! declare -f lbundle > /dev/null || ! declare -f in_pod > /dev/null || [ ! -x "$HERE/warden-secrets" ] ||
   [ ! -x "$HERE/warden-proxy" ] || ! python3 -c 'import cryptography' 2>/dev/null; then
    skip "credentials under the node agent (need the launcher and the pod's network, as sections 6 and 7, warden-secrets, warden-proxy and python3-cryptography)"
else
    # the stores (tests/v1280_stores.py), on the node's own loopback: not in the pod's network
    SD="$B/stores"; mkdir -p "$SD"
    python3 "$HERE/tests/v1280_stores.py" "$SD" > "$SD/server.out" 2>&1 &
    SERVERS="$SERVERS $!"
    for _ in $(seq 100); do [ -f "$SD/ports" ] && break; sleep 0.1; done
    read -r HP _ < "$SD/ports"
    cp "$SD/ca.pem" "$B/ca.pem"; chmod 644 "$B/ca.pem"
    printf 's.test-token-v1280\n' > "$B/vt"; chmod 600 "$B/vt"
    printf 'vault_addr = https://127.0.0.1:%s\nvault_token_file = %s/vt\nvault_ca = %s/ca.pem\n' "$HP" "$B" "$B" > "$B/secrets.conf"
    chmod 600 "$B/secrets.conf"
    # the chart's credentials directory, a Secret's volume in it: KEY -> ..data/KEY, ..data -> ..<time>/
    C="$B/creds"; V="$C/gh/..2026_10_27_10_00_00.1"
    mkdir -p "$V"; chmod 755 "$C" "$V"; chmod 1777 "$C/gh"
    printf 'file-value-1234\n' > "$V/token"; chmod 400 "$V/token"
    ln -s ..2026_10_27_10_00_00.1 "$C/gh/..data"; ln -s ..data/token "$C/gh/token"
    printf 'v\n' > "$B/outside"; chmod 400 "$B/outside"
    # cpol NAME CREDENTIAL SOURCE: a policy of team-a naming one credential
    cpol() { printf 'require warden 1.28\nproxy inspect\ncredential %s from %s\nallow path /data/allowed readonly\nallow host svc.test:443\nallow request GET https://svc.test/x credential=%s header=X-K\n' \
                    "$2" "$3" "$2" > "$P/$1.policy"; chmod 644 "$P/$1.policy"; }
    cpol cfile gh "file:$C/gh/token"
    cpol cvault vgh "vault:secret/data/agents/gh#token"
    cpol cother og "file:$C/gh/token"
    cpol csrc os "file:$C/gh/token"
    cpol cout ou "file:$B/outside"
    # the cluster's VarekCredential resources, as the plugin's sync lists them
    printf '# VarekCredential resources\ngh\tteam-a,team-c\tfile:%s/gh/token\tgh-file\nvgh\tteam-a\tvault:secret/data/agents/gh#token\tgh-vault\nog\tteam-b\tfile:%s/gh/token\tother-team\nos\tteam-a\tvault:secret/data/os#x\tother-source\nou\tteam-a\tfile:%s/outside\toutside\n' \
        "$C" "$C" "$B" > "$B/pol/.credentials"
    chmod 644 "$B/pol/.credentials"
    L="$B/pol/.credentials"
    "$WARDEN" "$P/cfile.policy" --oci-filter --no-plan --credential-list "$L" --pod-namespace team-a > "$B/f/cfile.json" 2> "$B/f/cfile.err"; frc=$?
    check "--oci-filter: a credential the list gives the pod's namespace; its name in the output (varekCredentials)" sh -c \
        "[ $frc = 0 ] && python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(0 if d[\"varekCredentials\"] == [\"gh\"] and d[\"syscalls\"] else 1)' '$B/f/cfile.json'"
    check "... without the list: refused" sh -c "! '$WARDEN' '$P/cfile.policy' --oci-filter --no-plan > /dev/null 2>&1"
    # ocirefused POLICY NAMESPACE WHY: --oci-filter exits 1 and says why
    ocirefused() { "$WARDEN" "$P/$1.policy" --oci-filter --no-plan --credential-list "$L" --pod-namespace "$2" > /dev/null 2> "$B/f/$1.$2.err"
                   [ $? = 1 ] && grep -q "$3" "$B/f/$1.$2.err"; }
    check "... for another namespace: refused, said why" ocirefused cfile team-b 'not given to namespace team-b'
    check "... from another source than its VarekCredential's: refused" ocirefused csrc team-a 'names another source'
    printf 'plan 1.35\naction c credential gh\n' > "$P/cplan.plan"; chmod 644 "$P/cplan.plan"
    check "... a plan with a credential step: carried now" "$WARDEN" "$P/cfile.policy" --oci-filter --plan "$P/cplan.plan" --credential-list "$L" --pod-namespace team-a
    PH="varek_ph_gh_$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="))')"
    PHV="varek_ph_vgh_$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="))')"
    check "a node agent with the cluster's credentials directory (--node-credentials) and warden-secrets' configuration" \
        agent cr "$B/pol" --node-launcher "$B/varek-init" --node-credentials "$C" --secrets-conf "$B/secrets.conf"
    # cbundle NAME POLICY [OPTION...]: the container in the pod's network, printing its placeholder
    cbundle() { local n="$1" pol="$2" var="$3"; shift 3
                lbundle "$n" "$B/s/cr.sock" "$B/f/cfile.json" "$pol" "/varek/init -- /probe env $var" "$@"; in_pod "$n"; run "$n"; }
    crefused() { ! grep -q '^env:' "$B/$1.out" && grep -q "$2" "$(stream cr "$1")"; }
    cbundle cf cfile VAREK_CRED_GH "env=VAREK_CRED_GH=$PH"
    sed 's/^/     /' "$B/cf.out"
    check "a file store in a Secret's volume: the container ran, its placeholder the plugin's" said cf "env: $PH"
    check "... fetched by warden-secrets (the link followed), held by the proxy" sh -c \
        "grep -q 'credential gh from file:$C/gh/token: fetched, 15 bytes' '$(stream cr cf)' && grep -q 'credentials: 1 held by the proxy' '$(stream cr cf)'"
    check "... run_start: the credential, and its placeholder's SHA-256 the container's" rec cr cf \
        'S and S[0]["credentials"][0]["name"] == "gh" and S[0]["credentials"][0]["length"] == 15 and S[0]["credentials"][0]["placeholder_sha256"] == "'"$(printf %s "$PH" | sha256sum | cut -c1-64)"'"'
    check "... no value in the stream" sh -c "! grep -q 'file-value-1234' '$(stream cr cf)'"
    : > "$SD/requests.log"
    cbundle cv cvault VAREK_CRED_VGH "env=VAREK_CRED_VGH=$PHV"
    check "a Vault store on the node's loopback only: fetched from the node's network (not the pod's), the container ran" sh -c \
        "grep -qx 'env: $PHV' '$B/cv.out' && grep -q 'credential vgh from vault:secret/data/agents/gh#token: fetched, 20 bytes' '$(stream cr cv)' &&
         grep -q 'vault GET /v1/secret/data/agents/gh token=ok' '$SD/requests.log'"
    cbundle co cother VAREK_CRED_OG "env=VAREK_CRED_OG=varek_ph_og_${PH#varek_ph_gh_}"
    check "refused: a credential its VarekCredential gives another namespace (D2)" crefused co 'is not given to namespace team-a'
    cbundle cs csrc VAREK_CRED_OS "env=VAREK_CRED_OS=varek_ph_os_${PH#varek_ph_gh_}"
    check "refused: a source other than its VarekCredential's" crefused cs 'names another source'
    cbundle cu cout VAREK_CRED_OU "env=VAREK_CRED_OU=varek_ph_ou_${PH#varek_ph_gh_}"
    check "refused: a file store outside the node's credentials directory (D1)" crefused cu 'is not under the node.s credentials directory'
    cbundle cn cfile VAREK_CRED_GH
    check "refused: no placeholder in the container's environment" crefused cn 'has no placeholder for credential gh'
    cbundle c2 cfile VAREK_CRED_GH "env=VAREK_CRED_GH=$PH" "env=VAREK_CRED_GH=varek_ph_gh_${PHV#varek_ph_vgh_}"
    check "refused: two placeholders for it" crefused c2 'has more than one placeholder for credential gh'
    cbundle cb cfile VAREK_CRED_GH "env=VAREK_CRED_GH=varek_ph_gh_short"
    check "refused: a placeholder not of the plugin's form" crefused cb 'has no placeholder for credential gh'
    check "a node agent with one policy file, naming a credential" agent c1 "$P/cfile.policy" --node-launcher "$B/varek-init" --node-credentials "$C"
    lbundle c1a "$B/s/c1.sock" "$B/f/cfile.json" - "/varek/init -- /probe env VAREK_CRED_GH" "env=VAREK_CRED_GH=$PH"; in_pod c1a; run c1a
    check "refused: credentials under one policy file (no VarekCredential list beside it)" sh -c \
        "! grep -q '^env:' '$B/c1a.out' && grep -q 'this node agent has one policy' '$(stream c1 c1a)'"
    # (it failed in CI, December 11, 2026, with nothing kept to say why)
    { ! grep -q '^env:' "$B/c1a.out" && grep -q 'this node agent has one policy' "$(stream c1 c1a)"; } 2>/dev/null || diag c1a c1
fi

echo "== 11. sub-agents and confined MCP servers under the node agent (v1.36 step 5, D3 and D4) =="
if [ -z "$WARDEN" ] || ! declare -f lbundle > /dev/null ||
   ! printf '%s\n' '#include <errno.h>' '#include <fcntl.h>' '#include <stdio.h>' '#include <string.h>' '#include <unistd.h>' \
       'static void r(const char *n, const char *p) { int fd = open(p, O_RDONLY); printf("%s %s: %s\n", n, p, fd >= 0 ? "ok" : errno == EACCES ? "EACCES" : strerror(errno)); if (fd >= 0) close(fd); }' \
       'int main(int c, char **v) { setvbuf(stdout, NULL, _IONBF, 0); const char *n = strrchr(v[0], 0x2f); n = n ? n + 1 : v[0];' \
       '  r(n, "/data/allowed"); r(n, "/data/denied"); char b[4096]; int fd = open("/proc/self/cgroup", O_RDONLY); ssize_t k = fd >= 0 ? read(fd, b, sizeof b - 1) : -1;' \
       '  b[k > 0 ? k : 0] = 0; char *l = strstr(b, "0::"); if (l) { l[strcspn(l, "\n")] = 0; printf("%s cgroup: %s\n", n, l + 3); } else printf("%s cgroup: none\n", n); return 0; }' |
     gcc -static -O2 -x c -o "$B/rootfs/sub" - 2>/dev/null; then
    skip "sub-agents under the node agent (need the launcher, as section 6, and a static gcc)"
else
    cp "$B/rootfs/sub" "$B/rootfs/srv"; chmod 755 "$B/rootfs/sub" "$B/rootfs/srv"
    printf 'require warden 1.31\nmcp server files exec /srv\nallow path /data/allowed readonly\nallow path /proc/self/cgroup readonly\nallow path /data/denied readonly for=files\nallow path /proc/self/cgroup readonly for=files\nallow path /work/\nallow exec /sub subagent=reader\n' > "$P/sub.policy"
    { cat "$P/sub.policy"; printf 'allow path /sys/fs/cgroup/\n'; } > "$P/subw.policy"
    printf 'plan 1.35\naction s1 subagent reader\naction s2 subagent files\naction r1 file_open /data/allowed open=read\naction r2 file_open /proc/self/cgroup open=read\naction r3 file_open /data/denied open=read as=files\naction r4 file_open /proc/self/cgroup open=read as=files\n' > "$P/sub.plan"
    printf 'plan 1.35\naction s1 subagent reader\naction m mcp_call stdio:files\n' > "$P/stdio.plan"
    chmod 644 "$P/"*.policy "$P/"*.plan
    "$WARDEN" "$P/sub.policy" --oci-filter > "$B/f/sub.json" 2> "$B/f/sub.err"; src=$?
    check "--oci-filter: a policy naming a sub-agent and a confined MCP server, carried (v1.36 step 5)" sh -c "[ $src = 0 ] && [ -s '$B/f/sub.json' ]"
    check "... with a plan of subagent steps, and one with an mcp_call to a stdio server (read; decided in the container's view)" sh -c \
        "'$WARDEN' '$P/sub.policy' --oci-filter --plan '$P/sub.plan' > /dev/null 2>&1 && '$WARDEN' '$P/sub.policy' --oci-filter --plan '$P/stdio.plan' > /dev/null 2>&1"
    lbundle sub "$B/s/l.sock" "$B/f/sub.json" sub "/varek/init -- /probe sub"; run sub
    sed 's/^/     /' "$B/sub.out"
    SS="$(stream l sub)"
    CG="$(python3 -c 'import json, sys; print(next(json.loads(l) for l in open(sys.argv[1]) if "\"event\":\"run_start\"" in l)["on_behalf_of"]["agent"]["cgroup"])' "$SS" 2>/dev/null)"
    check "the sub-agent and the confined server ran, each launched by a child of the container's first process" sh -c \
        "grep -qx 'launch_sub: ran' '$B/sub.out' && grep -qx 'launch_srv: ran' '$B/sub.out'"
    check "run_start: the run's control group (on_behalf_of.agent.cgroup) is the container's own (the runtime's)" sh -c \
        "[ -n '$CG' ] && grep -q 'sub-agents: the run.s control group $CG, the container.s' '$SS'"
    check "each in a group made below the container's (its /proc/self/cgroup: reader-1, files-1)" sh -c \
        "grep -Eq '^sub cgroup: (.*/)?reader-1\$' '$B/sub.out' && grep -Eq '^srv cgroup: (.*/)?files-1\$' '$B/sub.out'"
    check "... the launch records name them, under the container's group" rec l sub \
        '[r for r in R if r.get("subagent") == "reader#1" and r.get("cgroup") == "'"$CG"'/reader-1"] and [r for r in R if r.get("subagent") == "files#1" and r.get("mcp_server") and r.get("confined") and r.get("cgroup") == "'"$CG"'/files-1"]'
    check "the sub-agent's calls attributed to it (obo), decided by the agent's rules" sh -c \
        "grep -qx 'sub /data/allowed: ok' '$B/sub.out' && grep -qx 'sub /data/denied: EACCES' '$B/sub.out'" 
    check "... in its records" rec l sub \
        '[r for r in R if r.get("resolved") == "/data/allowed" and r.get("decision_final") == "ALLOW" and r.get("obo") == ["agent", "subagent:reader#1"]]'
    check "the confined server held to its own rules (its records: obo files#1)" sh -c \
        "grep -qx 'srv /data/allowed: EACCES' '$B/sub.out' && grep -qx 'srv /data/denied: ok' '$B/sub.out'"
    check "... in its records" rec l sub \
        '[r for r in R if r.get("resolved") == "/data/denied" and r.get("decision_final") == "ALLOW" and r.get("obo") == ["agent", "subagent:files#1"]]'
    check "each launch settled (subagent_settled: launched)" rec l sub \
        'sorted(r["subagent"] for r in R if r.get("event") == "subagent_settled" and r.get("result") == "launched") == ["files#1", "reader#1"]'
    check "the supervisor removed the groups it made" sh -c "! grep -q 'could not remove the run.s control groups' '$SS'"
    if [ -n "$CERT" ]; then
        check "... and the audit accepts the stream" python3 "$HERE/tools/varek_audit.py" --policy "$(echo "$SS" | sed 's/\.jsonl$/.policy/')" --checker "$CERT" "$SS"
    fi
    lbundle self "$B/s/l.sock" "$B/f/sub.json" sub "/varek/init -- /probe subself"; run self
    check "refused: a sub-agent launched by the container's first process itself (subagent_first_process)" sh -c \
        "grep -qx 'subself: EACCES' '$B/self.out' && grep -F '\"target\":\"/sub\"' '$(stream l self)' | grep -q '\"rule\":\"subagent_first_process\"'"
    if [ -n "$CERT" ]; then
        check "... and the audit accepts the stream (a refusal the Warden writes)" \
            python3 "$HERE/tools/varek_audit.py" --policy "$(stream l self | sed 's/\.jsonl$/.policy/')" --checker "$CERT" "$(stream l self)"
    fi
    lbundle splan "$B/s/l.sock" "$B/f/sub.json" sub "/varek/init -- /probe sub" plan=sub; run splan
    check "a pod's plan of subagent steps: decided, the run held to it, the sub-agent and the server ran" sh -c \
        "grep -qx 'sub /data/allowed: ok' '$B/splan.out' && grep -qx 'srv /data/denied: ok' '$B/splan.out' && grep -q 'the run is held to its plan' '$(stream l splan)'"
    lbundle sstdio "$B/s/l.sock" "$B/f/sub.json" sub "/varek/init -- /probe sub" plan=stdio; run sstdio
    check "a plan with an mcp_call to a stdio server: UNKNOWN, as on a host (D4 (b)), the plan refused" sh -c \
        "! grep -q '^launch_sub' '$B/sstdio.out' && grep -q 'a stdio MCP server.s calls are not decided' '$(stream l sstdio)' && grep -q 'its plan is refused' '$(stream l sstdio)'"
    "$WARDEN" "$P/subw.policy" --oci-filter > "$B/f/subw.json" 2>/dev/null
    lbundle subw "$B/s/l.sock" "$B/f/subw.json" subw "/varek/init -- /probe sub" cg2; run subw
    check "refused: a policy that lets the agent write the container's control groups" refused l subw 'with sub-agents named, the control groups must be out of the agent.s reach'
fi

echo "== 12. the on-behalf-of chain under the node agent (v1.36 step 6, D5) =="
if [ -z "$WARDEN" ] || ! declare -f lbundle > /dev/null || [ ! -x "$HERE/warden-secrets" ] || ! python3 -c 'import cryptography' 2>/dev/null; then
    skip "the on-behalf-of chain under the node agent (needs the launcher, as section 6, warden-secrets and python3-cryptography)"
else
    I="$B/idp"; mkdir -p "$I"; chmod 755 "$I"
    python3 "$HERE/tests/v1281_idp.py" serve "$I" > "$I/serve.out" 2>&1 &
    SERVERS="$SERVERS $!"
    for _ in $(seq 100); do [ -f "$I/port" ] && break; sleep 0.1; done
    ISS="https://127.0.0.1:$(cat "$I/port")"
    python3 "$HERE/tests/v1281_idp.py" svid "$I"
    chmod 644 "$I/ca.pem" "$I"/bundle*.pem
    printf 'oidc_ca = %s/ca.pem\n' "$I" > "$B/obo.conf"; chmod 600 "$B/obo.conf"
    printf 'require warden 1.29\nrequire on-behalf-of\ntrust issuer %s audience varek-agent\ntrust spiffe example.test bundle %s/bundle.pem\nallow path /data/allowed readonly\n' \
        "$ISS" "$I" > "$P/obo.policy"
    printf 'require warden 1.29\ntrust issuer %s audience varek-agent\nallow path /data/allowed readonly\n' "$ISS" > "$P/oboopt.policy"
    chmod 644 "$P/obo.policy" "$P/oboopt.policy"
    # the kubelet's directory, as it keeps a pod's Secret volume: KEY -> ..data/KEY, ..data -> ..<time>/
    K="$B/kubelet"
    kvol() {   # UID [TOKEN-CASE]: the pod's varek-obo volume, its token minted by the stand-in issuer
        local v="$K/pods/$1/volumes/kubernetes.io~secret/varek-obo"
        mkdir -p "$v/..2026_10_28_10_00_00.1"; chmod 755 "$K" "$K/pods" "$K/pods/$1" "$K/pods/$1/volumes" "$(dirname "$v")" 2>/dev/null
        python3 "$HERE/tests/v1281_idp.py" mint "$I" "${2:-es256}" > "$v/..2026_10_28_10_00_00.1/token"
        chmod 644 "$v/..2026_10_28_10_00_00.1/token"
        ln -sfn ..2026_10_28_10_00_00.1 "$v/..data"; ln -sfn ..data/token "$v/token"
    }
    U1=0a1b2c3d-0000-4000-8000-000000000001
    kvol "$U1"
    # a stand-in varek-svid: says how it was asked, and gives the stand-in authority's SVID
    printf '#!/bin/sh\necho "$*" >> %s/svid.args\nwhile [ $# -gt 0 ]; do case "$1" in -out) out="$2" ;; esac; shift 2; done\n[ -n "${VAREK_TEST_SVID_FAIL:-}" ] && { echo "varek-svid: no SVID for the process" >&2; exit 1; }\numask 077; cp %s/svid-good.pem "$out"\n' "$B" "$I" > "$B/fake-svid"
    chmod 755 "$B/fake-svid"; : > "$B/svid.args"
    check "--oci-filter: a policy that says \`require on-behalf-of\`, carried (v1.36 step 6)" sh -c "'$WARDEN' '$P/obo.policy' --oci-filter > '$B/f/obo.json' 2> '$B/f/obo.err'"
    check "a node agent with the kubelet's directory (--node-kubelet) and SPIRE's (--node-spire-socket, --node-spire-self)" \
        agent ob "$B/pol" --node-launcher "$B/varek-init" --node-kubelet "$K" --node-spire-socket "$B/spire.sock" \
        --node-spire-self spiffe://example.test/varek-node --node-svid-helper "$B/fake-svid" --secrets-conf "$B/obo.conf"
    ob() { lbundle "$1" "$B/s/ob.sock" "$B/f/obo.json" "$2" "/varek/init -- /probe" "${@:3}"; run "$1"; }
    ob ob1 obo "uid=$U1" obo=alice-token
    sed 's/^/     /' "$B/ob1.out"
    OS="$(stream ob ob1)"
    check "a pod acting for its user: the command ran, a read the policy allows answered" said ob1 "read_allowed: ok allowed content"
    check "... the user's token from its Secret volume on the node, verified by warden-secrets" \
        grep -q 'on behalf of alice@example.test (issuer .*): token verified (ES256, key ec1)' "$OS"
    check "... the agent's SVID from SPIRE, verified against the trust bundle" grep -q 'agent spiffe://example.test/agents/coder: SVID verified' "$OS"
    check "... run_start names the user and the agent's SPIFFE ID" rec ob ob1 \
        'S and S[0]["on_behalf_of"]["user"]["subject"] == "alice@example.test" and S[0]["on_behalf_of"]["agent"]["spiffe_id"] == "spiffe://example.test/agents/coder"'
    OP="$(python3 -c 'import json,sys; print(next(json.loads(l) for l in open(sys.argv[1]) if "\"event\":\"run_start\"" in l)["node"]["pid"])' "$OS" 2>/dev/null)"
    check "... varek-svid asked by the container's process id, the node agent's own SPIFFE ID left out" sh -c \
        "[ -n '$OP' ] && grep -qx -- '-socket $B/spire.sock -pid $OP -out $(cd "$B/s" && pwd -P)/v1340-ob1.svid -not spiffe://example.test/varek-node' '$B/svid.args'"
    check "... the copies of the token and the SVID gone once read" sh -c "! ls '$B/s' | grep -q '\\.obo\$\\|\\.svid\$'"
    TOK="$(cat "$K/pods/$U1/volumes/kubernetes.io~secret/varek-obo/token")"
    check "... the token nowhere in the stream" sh -c "! grep -qF -- '${TOK##*.}' '$OS'"
    if [ -n "$CERT" ]; then
        check "... and the audit accepts the stream" python3 "$HERE/tools/varek_audit.py" --policy "${OS%.jsonl}.policy" --checker "$CERT" "$OS"
    fi
    orefused() { ! grep -q '^read_allowed' "$B/$1.out" && grep -q "$2" "$(stream ob "$1")"; }
    ob ob2 obo "uid=$U1"
    check "refused: \`require on-behalf-of\`, and its pod names no user's token" orefused ob2 'names no user.s token (varek.dev/on-behalf-of'
    ob ob3 obo uid=0a1b2c3d-0000-4000-8000-0000000000ff obo=alice-token
    check "refused: the pod's token volume not on the node" orefused ob3 'is not on the node'
    U4=0a1b2c3d-0000-4000-8000-000000000004; kvol "$U4"
    printf 'elsewhere\n' > "$B/outside-token"; chmod 600 "$B/outside-token"
    ln -sfn "$B/outside-token" "$K/pods/$U4/volumes/kubernetes.io~secret/varek-obo/token"
    ob ob4 obo "uid=$U4" obo=alice-token
    check "refused: a token key that leads out of its volume" orefused ob4 'holds no key token inside it'
    U5=0a1b2c3d-0000-4000-8000-000000000005; kvol "$U5"
    chown 65534 "$K/pods/$U5/volumes/kubernetes.io~secret/varek-obo/..data/token"
    ob ob5 obo "uid=$U5" obo=alice-token
    check "refused: a token that is not root's" orefused ob5 'is not a file of root.s'
    ob ob9 obo "uid=$U1" obo=alice-token "mount-obo=$U1"
    check "refused: a container mounting its pod's varek-obo volume (the user's token: the node agent's to read)" \
        orefused ob9 'mounts its pod.s varek-obo volume'
    U6=0a1b2c3d-0000-4000-8000-000000000006; kvol "$U6" expired
    ob ob6 obo "uid=$U6" obo=alice-token
    check "refused: an expired token (warden-secrets, as on a host)" orefused ob6 "the user's token: .*expired"
    VAREK_TEST_SVID_FAIL=1 agent obf "$B/pol" --node-launcher "$B/varek-init" --node-kubelet "$K" \
        --node-spire-socket "$B/spire.sock" --node-svid-helper "$B/fake-svid" --secrets-conf "$B/obo.conf"
    lbundle ob7 "$B/s/obf.sock" "$B/f/obo.json" obo "/varek/init -- /probe" "uid=$U1" obo=alice-token; run ob7
    check "refused: an SVID the node's SPIRE agent does not give" sh -c \
        "! grep -q '^read_allowed' '$B/ob7.out' && grep -q 'cannot get the pod.s SVID from the node.s SPIRE agent' '$(stream obf ob7)' && grep -q 'varek-svid: no SVID for the process' '$(stream obf ob7)'"
    "$WARDEN" "$P/oboopt.policy" --oci-filter > "$B/f/oboopt.json" 2>/dev/null
    lbundle ob8 "$B/s/ob.sock" "$B/f/oboopt.json" oboopt "/varek/init -- /probe" "uid=$U1"; run ob8
    check "a policy that trusts an issuer, its pod naming no token: runs, for no user (as on a host)" sh -c \
        "grep -qx 'read_allowed: ok allowed content' '$B/ob8.out' && ! grep -q 'on behalf of' '$(stream ob ob8)'"
    check "refused: --on-behalf-of or --agent-svid given to the node agent itself (each pod names its own)" sh -c \
        "'$WARDEN' '$B/pol' --node-agent '$B/s/x2.sock' --node-streams '$B/streams' --on-behalf-of '$B/obo.conf' > /dev/null 2>&1; [ \$? = 2 ] &&
         '$WARDEN' '$B/pol' --node-agent '$B/s/x2.sock' --node-streams '$B/streams' --agent-svid '$B/obo.conf' > /dev/null 2>&1; [ \$? = 2 ]"
fi

echo "== 13. the dry run, flow policies and trust bundles under the node agent (v1.36 step 7, D6, D7, D7b) =="
if [ -z "$WARDEN" ] || ! declare -f lbundle > /dev/null; then
    skip "the dry run, flow policies and trust bundles under the node agent (need the launcher, as section 6)"
else
    nx() { "$WARDEN" "$B/pol" --node-agent "$B/s/x3.sock" --node-streams "$B/streams" "$@" > /dev/null 2>&1; [ $? = 2 ]; }
    nxall() { nx --dry-run && nx --trust-bundle /dev/null && nx --session s && nx --breaker-state /tmp/b && nx --gate-status /tmp/g; }
    check "refused: --dry-run, --trust-bundle, --session, --breaker-state or --gate-status given to the node agent itself" nxall
    check "... and --node-trust-bundles or --node-flow-state without --node-agent" sh -c \
        "'$WARDEN' /dev/null --node-trust-bundles /tmp -- /bin/true > /dev/null 2>&1; [ \$? = 2 ] &&
         '$WARDEN' /dev/null --node-flow-state /tmp -- /bin/true > /dev/null 2>&1; [ \$? = 2 ]"
    # -- the dry run (D6): the pod's VarekPolicy's, a connect the policy refuses refused all the same (D6a)
    printf 'require warden 1.29\nallow path /data/allowed readonly\n' > "$P/dry.policy"
    printf 'require warden 1.28\ncredential k from file:/x\nallow path /data/allowed readonly\n' > "$P/drycred.policy"
    chmod 644 "$P/dry.policy" "$P/drycred.policy"
    "$WARDEN" "$P/dry.policy" --oci-filter --dry-run > "$B/f/dry.json" 2>/dev/null; drc=$?
    "$WARDEN" "$P/dry.policy" --oci-filter > "$B/f/dry0.json" 2>/dev/null
    check "--oci-filter --dry-run: written, every call outside the allowlist notified (more rules than enforcing's)" python3 - \
        "$B/f/dry.json" "$B/f/dry0.json" "$drc" <<'PY'
import json, sys
d, e = (json.load(open(x)) for x in sys.argv[1:3])
sys.exit(0 if sys.argv[3] == "0" and len(d["syscalls"]) > len(e["syscalls"]) and d["defaultAction"] == e["defaultAction"] else 1)
PY
    check "--oci-filter --dry-run with --plan, under a policy naming credentials, or with a flow policy: refused (as on a host)" sh -c \
        "! '$WARDEN' '$P/dry.policy' --oci-filter --dry-run --plan '$P/held.plan' > /dev/null 2>&1 &&
         '$WARDEN' '$P/drycred.policy' --oci-filter --dry-run 2>&1 | grep -q 'with a policy that names credentials is refused'"
    lbundle dry1 "$B/s/l.sock" "$B/f/dry.json" dry "/varek/init -- /probe" dry work-exec; run dry1
    sed 's/^/     /' "$B/dry1.out"
    DS="$(stream l dry1)"
    check "a pod's dry run: the command ran; run_start says a dry run" sh -c \
        "grep -qx 'read_allowed: ok allowed content' '$B/dry1.out' && grep -q '\"event\":\"run_start\".*\"mode\":\"dry_run\"' '$DS'"
    check "... a read the policy refuses: let through, recorded as not enforced" sh -c \
        "grep -qx 'read_denied: ok secret' '$B/dry1.out' && grep -F '\"resolved\":\"/data/denied\"' '$DS' | grep -q '\"enforced\":false'"
    check "... a launch the policy refuses: let through (no launch held: the launcher's set is / alone)" sh -c \
        "grep -qx 'exec_again: ran' '$B/dry1.out'"
    check "... run_start's launch set: / alone" rec l dry1 'S and S[0]["node"]["launch_paths"] == ["/"]'
    check "... a connect the policy refuses: refused all the same (the pod's network, D6a), a dry run's refusal" sh -c \
        "grep -qx 'connect: EACCES' '$B/dry1.out'"
    check "... its record: the policy's refusal (enforced), dry_run_refused" rec l dry1 \
        'any(r.get("action") == "net.connect" and r.get("decision_final") == "DENY" and r.get("dry_run_refused") is True and "enforced" not in r and r.get("target") == "127.0.0.1:9" for r in R)'
    # v1.36 step 11 (review): a listen, which the cluster's network would reach, refused all the same
    lbundle dryl "$B/s/l.sock" "$B/f/dry.json" dry "/varek/init -- /probe listen" dry work-exec; run dryl
    check "... a listen: refused all the same (the cluster could connect to it), a dry run's refusal" sh -c \
        "grep -qx 'listen: EACCES' '$B/dryl.out'"
    check "... its record: dry_run_refused, the call by its number" rec l dryl \
        'any(r.get("action") == "other" and r.get("decision_final") == "DENY" and r.get("dry_run_refused") is True and r.get("rule") == "syscall_not_admitted" for r in R)'
    if [ -n "$CERT" ]; then
        DL="$(stream l dryl)"
        python3 "$HERE/tools/varek_audit.py" --policy "${DL%.jsonl}.policy" --checker "$CERT" "$DL" > "$B/dryl.audit" 2>&1; arcl=$?
        check "... and the audit takes it as a dry run's refusal (exit 3)" sh -c \
            "[ $arcl = 3 ] && grep -q 'VERIFIED: DRY RUN, NOT ENFORCED' '$B/dryl.audit'"
    fi
    if [ -n "$CERT" ]; then
        python3 "$HERE/tools/varek_audit.py" --policy "${DS%.jsonl}.policy" --checker "$CERT" "$DS" > "$B/dry1.audit" 2>&1; arc=$?
        check "... and the audit verifies the stream: a dry run, not enforced (exit 3)" sh -c \
            "[ $arc = 3 ] && grep -q 'VERIFIED: DRY RUN, NOT ENFORCED' '$B/dry1.audit'"
        python3 - "$DS" "$B/dry-forged.jsonl" <<'PY'
import sys
out = open(sys.argv[2], "w")
for l in open(sys.argv[1]):
    if l.startswith("{") and '"/data/denied"' in l and '"enforced":false' in l:
        l = l.replace('"enforced":false,', '"enforced":false,"dry_run_refused":true,', 1)
    out.write(l)
PY
        check "... and refuses a dry run's refusal that is not a refused connect" sh -c \
            "python3 '$HERE/tests/log_rechain.py' '$B/dry-forged.jsonl' > '$B/dry-forged2.jsonl' &&
             python3 '$HERE/tools/varek_audit.py' --policy '${DS%.jsonl}.policy' --checker '$CERT' '$B/dry-forged2.jsonl' > '$B/dry-forged.out' 2>&1;
             [ \$? != 0 ] && grep -q 'not a refused connect, proxied name, listen or accept' '$B/dry-forged.out'"
    fi
    mkdir -p "$B/work/ra" "$B/work/rb"; chmod 777 "$B/work/ra" "$B/work/rb"; echo f > "$B/work/ra/f"; chmod 666 "$B/work/ra/f"
    lbundle dry3 "$B/s/l.sock" "$B/f/dry.json" dry "/varek/init -- /probe rename /work/ra/f /work/rb/g" dry work-exec; run dry3
    check "... a rename the policy refuses, from one directory to another: let through (the launcher's set grants it beneath /)" sh -c \
        "grep -qx 'rename: ok' '$B/dry3.out' && [ -e '$B/work/rb/g' ] && [ ! -e '$B/work/ra/f' ]"
    lbundle dry2 "$B/s/l.sock" "$B/f/dry.json" dry "/varek/init -- /probe" dry work-exec plan=held; run dry2
    check "refused: a pod's dry run with a plan (as on a host)" refused l dry2 'a dry run with --plan is refused'
    # -- the flow policy (D7b): its gate and breaker on the node, the session the pod's namespace and service account
    printf 'require warden 1.35\nallow path /data/allowed readonly\nallow path /data/denied readonly\n' > "$P/flow.policy"
    printf 'varek_policy 1\nlabel SECRET 0\nsticky SECRET\nrefusal_budget 2\nsession_refusal_budget 3\non_exhaustion deny\nunknown_disposition deny\nrule file_open\n  match target /data/denied\n  origin SECRET\nrule file_open\n  match target /data/allowed\n  deny_in SECRET\n' > "$P/flow.flow"
    sed '/^session_refusal_budget/d' "$P/flow.flow" > "$B/f/nosess.flow"
    printf 'plan 1.35\naction a file_open /data/allowed open=read\n' > "$P/fgood.plan"
    printf 'plan 1.35\naction r file_open /data/denied open=read\naction w file_open /data/allowed open=read\nedge r w\n' > "$P/fleak.plan"
    chmod 644 "$P/flow.policy" "$P/flow.flow" "$P/fgood.plan" "$P/fleak.plan"
    "$WARDEN" "$P/flow.policy" --oci-filter --flow-policy "$P/flow.flow" --plan "$P/fgood.plan" > "$B/f/flow.json" 2>/dev/null; frc=$?
    check "--oci-filter --flow-policy: the flow policy loads, is certified, has its budgets" sh -c "[ $frc = 0 ] &&
        '$WARDEN' '$P/flow.policy' --oci-filter --flow-policy '$P/flow.flow' > /dev/null 2>&1"
    check "... refused: one without a session_refusal_budget, or a pod naming no plan (--no-plan)" sh -c \
        "'$WARDEN' '$P/flow.policy' --oci-filter --flow-policy '$B/f/nosess.flow' 2>&1 | grep -q 'declares no session_refusal_budget' &&
         '$WARDEN' '$P/flow.policy' --oci-filter --flow-policy '$P/flow.flow' --no-plan 2>&1 | grep -q 'a pod under it names its plan'"
    mkdir -m 700 "$B/flowstate"
    check "a node agent keeping the breaker's table on the node (--node-flow-state)" \
        agent fl "$B/pol" --node-launcher "$B/varek-init" --node-flow-state "$B/flowstate"
    fl() { lbundle "$1" "$B/s/fl.sock" "$B/f/flow.json" flow "/varek/init -- /probe" flow "${@:2}"; run "$1"; }
    fl fl1 plan=fgood sa=agent-sa
    FS="$(stream fl fl1)"
    check "a pod's plan the flow policy passes: the command ran, the run held to the plan" sh -c \
        "grep -qx 'read_allowed: ok allowed content' '$B/fl1.out' && grep -qx 'read_denied: EACCES' '$B/fl1.out'"
    check "... the flow gate's record: PASS, the session the pod's namespace/service account" rec fl fl1 \
        'any(r.get("event") == "plan_gate" and r.get("gate") == "flow" and r.get("breaker") == "PASS" and r.get("session") == "team-a/agent-sa" for r in R)'
    check "... the flow policy copied beside the stream (read-only)" sh -c \
        "cmp -s '${FS%.jsonl}.flow' '$P/flow.flow' && [ \"\$(stat -c %a '${FS%.jsonl}.flow')\" = 400 ]"
    check "... the breaker's table on the node, root's alone" sh -c \
        "[ -f '$B/flowstate/breaker.state' ] && [ \"\$(stat -c %u:%a '$B/flowstate/breaker.state')\" = 0:600 ]"
    if [ -n "$CERT" ]; then
        check "... and the audit accepts the stream" python3 "$HERE/tools/varek_audit.py" --policy "${FS%.jsonl}.policy" --checker "$CERT" "$FS"
    fi
    fl fl2 plan=fleak sa=agent-sa
    check "a plan the flow policy refuses: refused, the container ended, the breaker counting (1 of 2)" sh -c \
        "! grep -q '^read_allowed' '$B/fl2.out' && grep -q 'refused by its flow policy' '$(stream fl fl2)'"
    check "... its record: REFUSED_RETRYABLE, refusal 1 of 2" rec fl fl2 \
        'any(r.get("event") == "plan_gate" and r.get("gate") == "flow" and r.get("breaker") == "REFUSED_RETRYABLE" and r.get("refusals") == 1 and r.get("budget") == 2 for r in R)'
    fl fl3 plan=fleak sa=agent-sa
    check "the same plan again, from another container on the node: the table is the node's (2 of 2: terminal)" rec fl fl3 \
        'any(r.get("event") == "plan_gate" and r.get("refusals") == 2 and r.get("breaker") == "TERMINAL_DENY" for r in R)'
    fl fl4 plan=fleak sa=other-sa
    check "... under another service account: another session, its own count (1)" rec fl fl4 \
        'any(r.get("event") == "plan_gate" and r.get("session") == "team-a/other-sa" and r.get("refusals") == 1 for r in R)'
    fl fl5 plan=fgood
    check "refused: a flow policy, and the container names no service account (the breaker's session)" refused fl fl5 'names no service account'
    fl fl6 sa=agent-sa
    check "refused: a flow policy, and its pod names no plan" refused fl fl6 'which checks a plan, and its pod names no plan'
    fl fl7 plan=fgood sa=agent-sa flow-bad-sha
    check "refused: a flow policy not the one the plugin checked (another SHA-256)" refused fl fl7 'the flow policy .* is not the one the NRI plugin'
    lbundle fl8 "$B/s/l.sock" "$B/f/flow.json" flow "/varek/init -- /probe" flow plan=fgood sa=agent-sa; run fl8
    check "refused: a flow policy under a node agent with no --node-flow-state" refused l fl8 'no directory for the breaker'
    # -- the trust bundle (D7): a key of the node's ConfigMap, as the kubelet lays a projected volume out
    TBS=""
    for f in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt; do [ -f "$f" ] && TBS="$f" && break; done
    if [ -z "$TBS" ] || ! declare -f in_pod > /dev/null || [ ! -x "$HERE/warden-proxy" ]; then
        skip "the trust bundle (needs a host bundle, the pod's network, as section 7, and warden-proxy)"
    else
        TB="$B/trust"; mkdir -p "$TB/..2026_10_28_10_00_00.1"
        cp "$TBS" "$TB/..2026_10_28_10_00_00.1/corp.pem"; chmod 644 "$TB/..2026_10_28_10_00_00.1/corp.pem"
        ln -sfn ..2026_10_28_10_00_00.1 "$TB/..data"; ln -sfn ..data/corp.pem "$TB/corp.pem"
        printf 'require warden 1.26\nproxy inspect\nallow path /data/allowed readonly\nallow host svc.test:443\n' > "$P/tb.policy"
        chmod 644 "$P/tb.policy"
        "$WARDEN" "$P/tb.policy" --oci-filter > "$B/f/tb.json" 2>/dev/null
        check "a node agent with the node's trust bundles (--node-trust-bundles)" agent tb "$B/pol" --node-launcher "$B/varek-init" \
            --node-trust-bundles "$TB"
        lbundle tb1 "$B/s/tb.sock" "$B/f/tb.json" tb "/varek/init -- /probe" trust=corp.pem; in_pod tb1; run tb1
        WANT="$(cd "$TB/..2026_10_28_10_00_00.1" && pwd -P)/corp.pem"
        check "a pod's trust bundle: the command ran, run_start's roots the bundle's (the node's ConfigMap, read in the node's view)" \
            sh -c "grep -qx 'read_allowed: ok allowed content' '$B/tb1.out'"
        # (it failed once in CI, November 23, 2026, with nothing kept to say why)
        grep -qx 'read_allowed: ok allowed content' "$B/tb1.out" || diag tb1 tb
        check "... run_start: that file, its SHA-256" rec tb tb1 \
            'S and S[0]["trust"]["host_bundle"] == "'"$WANT"'" and S[0]["trust"]["host_bundle_sha256"] == "'"$(sha256sum "$TBS" | cut -d' ' -f1)"'"'
        lbundle tb2 "$B/s/tb.sock" "$B/f/tb.json" tb "/varek/init -- /probe" trust=nosuch.pem; in_pod tb2; run tb2
        check "refused: a trust bundle not in the node's ConfigMap" refused tb tb2 'its trust bundle nosuch.pem is not in the node'
        lbundle tb3 "$B/s/l.sock" "$B/f/tb.json" tb "/varek/init -- /probe" trust=corp.pem; in_pod tb3; run tb3
        check "refused: a trust bundle under a node agent with no --node-trust-bundles" refused l tb3 'given no directory of them'
        lbundle tb4 "$B/s/tb.sock" "$B/f/tb.json" tb "/varek/init -- /probe" trust=../corp.pem; in_pod tb4; run tb4
        check "refused: a trust bundle's key that is not a ConfigMap's" sh -c \
            "! grep -q '^read_allowed' '$B/tb4.out' && grep -q 'is not a ConfigMap.s key' '$B/streams-tb'/unknown.*.jsonl"
    fi
fi

echo "== 14. the stream in segments (v1.36 step 8, D9) =="
check "--node-stream-rotate without --node-agent is refused" sh -c \
    "'$WARDEN' /dev/null --node-stream-rotate 65536 -- /bin/true; [ \$? = 2 ]"
check "... and a size under 64 KiB, or not a number" sh -c \
    "'$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-stream-rotate 4096; [ \$? = 2 ] &&
     '$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-stream-rotate 64k; [ \$? = 2 ]"
if [ ! -x "$HERE/tools/varek_keygen" ] || [ -z "$CERT" ]; then
    skip "the stream in segments (needs tools/varek_keygen and the certificate checker)"
else
    "$HERE/tools/varek_keygen" "$B/rotkey" > /dev/null 2>&1
    : > "$B/ranchor"; chmod 600 "$B/ranchor"
    check "a node agent rotating its streams at 64 KiB, signing and anchoring" agent r "$B/p.txt" --sign-key "$B/rotkey" \
        --anchor "$B/ranchor" --checkpoint-every 16 --node-stream-rotate 65536
    bundle rot "$B/s/r.sock" "/probe reads 600 /data/allowed" 1; run rot
    R0="$(stream r rot)"
    SEGS="$R0"; k=2; while [ -e "$R0.$k" ]; do SEGS="$SEGS $R0.$k"; k=$((k + 1)); done
    check "the reads ran, and the stream went on in segments beside it (.jsonl.2, .jsonl.3, ...)" sh -c \
        "grep -qx 'reads: 600' '$B/rot.out' && [ -s '$R0.2' ] && [ -s '$R0.3' ]"
    check "... each root's and 0600, none past the size by more than a record" sh -c \
        "for s in $SEGS; do [ \"\$(stat -c '%u %a' \"\$s\")\" = '0 600' ] && [ \"\$(stat -c %s \"\$s\")\" -lt 70000 ] || exit 1; done"
    check "each segment after the first begins with a checkpoint naming it and the chain value the one before ended on" \
        python3 - $SEGS <<'PY'
import json, sys
prev = None
for k, path in enumerate(sys.argv[1:], 1):
    recs = [json.loads(l) for l in open(path) if l.startswith("{")]
    if k > 1:
        f = recs[0]
        assert f.get("event") == "checkpoint" and f.get("segment") == k and f.get("prev_chain") == prev, (k, f)
        assert "sig" in f, "the segment's checkpoint is signed"
        assert not any("segment" in r for r in recs[1:]), k
        assert not any(r.get("event") == "run_start" for r in recs), k
    assert all(r.get("event") != "run_end" for r in recs) or k == len(sys.argv) - 1, k
    prev = recs[-1]["chain"]
PY
    check "the audit verifies the segments, in order, with the node's key and the anchor" \
        python3 "$HERE/tools/varek_audit.py" --policy "${R0%.jsonl}.policy" --checker "$CERT" \
        --pubkey "$B/rotkey.pub" --anchor "$B/ranchor" $SEGS
    cat $SEGS > "$B/rot-all.jsonl"
    check "... and the segments put together in one file" \
        python3 "$HERE/tools/varek_audit.py" --policy "${R0%.jsonl}.policy" --checker "$CERT" \
        --pubkey "$B/rotkey.pub" --anchor "$B/ranchor" "$B/rot-all.jsonl"
    python3 "$HERE/tools/varek_audit.py" --policy "${R0%.jsonl}.policy" --checker "$CERT" --pubkey "$B/rotkey.pub" \
        "$R0" > "$B/rot1.out" 2>&1; rrc=$?
    check "the first segment alone: refused (no run_end), and the audit says where the stream goes on" sh -c \
        "[ $rrc = 1 ] && grep -q 'the stream goes on in $R0.2 (the node agent rotated it)' '$B/rot1.out'"
    check "a segment left out: refused" sh -c "! python3 '$HERE/tools/varek_audit.py' --policy '${R0%.jsonl}.policy' \
        --checker '$CERT' --pubkey '$B/rotkey.pub' $(echo $SEGS | cut -d' ' -f1,3-) > '$B/rot2.out' 2>&1 &&
        grep -q 'segment 2 does not begin with a checkpoint' '$B/rot2.out'"
    check "segments out of order: refused" sh -c "! python3 '$HERE/tools/varek_audit.py' --policy '${R0%.jsonl}.policy' \
        --checker '$CERT' --pubkey '$B/rotkey.pub' $(echo $SEGS | awk '{t=$2; $2=$3; $3=t; print}') > /dev/null 2>&1"
    # an editor who re-makes the chain (it carries no secret) but names another
    # chain value in a segment's checkpoint
    check "a segment's checkpoint naming another chain value: refused, the chain re-made around it" sh -c \
        "sed '0,/\"prev_chain\":\"[0-9a-f]*\"/s//\"prev_chain\":\"$(printf '0%.0s' $(seq 64))\"/' '$B/rot-all.jsonl' > '$B/rot-forged.jsonl' &&
         python3 '$HERE/tests/log_rechain.py' '$B/rot-forged.jsonl' > '$B/rot-forged2.jsonl' &&
         ! python3 '$HERE/tools/varek_audit.py' --policy '${R0%.jsonl}.policy' --checker '$CERT' '$B/rot-forged2.jsonl' > '$B/rot3.out' 2>&1 &&
         grep -q 'segment 2 does not begin with a checkpoint of this run that names it and the chain value segment 1 ended on' '$B/rot3.out'"
    python3 "$HERE/tools/varek_node_export.py" --streams "$B/streams-r" --once --checker "$CERT" \
        --pubkey "$B/rotkey.pub" --anchor "$B/ranchor" --device node-1 -o "$B/rot-ocsf.jsonl" > "$B/rot-export.out" 2>&1; xrc=$?
    check "the node exporter follows the segments in turn: the run's every decision as OCSF, its audit passed" \
        python3 - "$B/rot-ocsf.jsonl" "$xrc" $SEGS <<'PY'
import json, sys
ev = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ndec = sum(1 for p in sys.argv[3:] for l in open(p) if l.startswith("{") and '"decision_final"' in l)
rids = {e.get("unmapped", {}).get("varek", {}).get("report_id") for e in ev}
last = ev[-1]["unmapped"]["varek"]
sys.exit(0 if sys.argv[2] == "0" and last.get("event") == "audit" and last["audit"].get("passed") is True
         and len(rids - {None}) == ndec and ndec >= 600 else 1)
PY
fi

echo "== 15. a key for each node (v1.36 step 9, D10) =="
mkdir -p "$B/nkey"; chmod 700 "$B/nkey"
check "--node-key or --node-name without --node-agent is refused" sh -c \
    "'$WARDEN' /dev/null --node-name n1 -- /bin/true; [ \$? = 2 ] &&
     '$WARDEN' /dev/null --node-key '$B/nkey/x' --node-name n1 -- /bin/true; [ \$? = 2 ]"
check "... --node-key without --node-name, or with --sign-key; a name Kubernetes would not give a node" sh -c \
    "'$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-key '$B/nkey/x'; [ \$? = 2 ] &&
     '$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-key '$B/nkey/x' --node-name n1 \
         --sign-key '$B/nkey/x'; [ \$? = 2 ] &&
     '$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-name Node_1; [ \$? = 2 ] &&
     '$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-name -n1; [ \$? = 2 ]"
mkdir -p "$B/nkey-open"; chmod 777 "$B/nkey-open"
check "a key's directory others may write: refused (no key made)" sh -c \
    "'$WARDEN' '$B/p.txt' --node-agent '$B/s/x.sock' --node-streams /tmp --node-key '$B/nkey-open/node.key' \
         --node-name n1 > '$B/nk0.log' 2>&1; [ \$? = 1 ] && grep -q 'must be root.s, written by no one else' '$B/nk0.log' &&
     [ ! -e '$B/nkey-open/node.key' ]"
if [ -z "$CERT" ]; then
    skip "a key for each node (needs the certificate checker)"
else
    : > "$B/nanchor"; chmod 600 "$B/nanchor"
    check "a node agent with no key yet: it makes one" agent nk "$B/p.txt" --node-key "$B/nkey/node.key" \
        --node-name node-1 --anchor "$B/nanchor" --checkpoint-every 16
    NKPUB="$(cat "$B/nkey/node.key.pub" 2>/dev/null)"
    check "... the key root's and 0400, a P-384 PEM key (v1.41); its public key beside it, 0444" sh -c \
        "[ \"\$(stat -c '%u %a' '$B/nkey/node.key')\" = '0 400' ] && [ \"\$(head -n 1 '$B/nkey/node.key')\" = '-----BEGIN PRIVATE KEY-----' ] &&
         [ \"\$(stat -c '%u %a' '$B/nkey/node.key.pub')\" = '0 444' ] &&
         grep -Eqx '04[0-9a-f]{192}' '$B/nkey/node.key.pub' && grep -q 'made the node.s key $B/nkey/node.key (node node-1' '$B/nk.log'"
    check "... announced to the anchor: the node's name and its key" \
        grep -qx "{\"event\":\"node_key\",\"node\":\"node-1\",\"key\":\"$NKPUB\",\"sigalg\":\"ecdsa-p384-sha384\",\"timestamp_ns\":[0-9]*}" "$B/nanchor"
    bundle nk1 "$B/s/nk.sock" "/probe reads 40 /data/allowed" 1; run nk1
    check "a container's stream: signed with the node's key, its run_start naming the node" \
        rec nk nk1 "S and S[0]['log_pubkey'] == '$NKPUB' and S[0]['node']['node_name'] == 'node-1' and E"
    NKS="$(stream nk nk1)"
    NOW=$(date +%s)
    keys() {   # the cluster's list, as kubectl writes it: NODE KEY ADMITTED-SECONDS ...
        python3 - "$@" <<'PY'
import datetime, json, sys
a, items = sys.argv[1:], []
for i in range(0, len(a), 3):
    t = datetime.datetime.fromtimestamp(int(a[i + 2]), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    items.append({"apiVersion": "varek.dev/v1alpha1", "kind": "VarekNodeKey",
                  "metadata": {"name": f"{a[i]}-{a[i + 1][:16]}", "creationTimestamp": t},
                  "spec": {"node": a[i], "publicKey": a[i + 1]}})
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
PY
    }
    OTHER="$(printf 'b%.0s' $(seq 64))"
    audit_nk() { python3 "$HERE/tools/varek_audit.py" --policy "${NKS%.jsonl}.policy" --checker "$CERT" "$@" "$NKS"; }
    keys node-1 "$NKPUB" $((NOW - 3600)) node-2 "$OTHER" $((NOW - 3600)) > "$B/nk-list.json"
    audit_nk --node-keys "$B/nk-list.json" > "$B/nk-a1.out" 2>&1; r1=$?
    check "the audit with the cluster's list: the node's key, signed" sh -c \
        "[ $r1 = 0 ] && grep -q '^varek_audit: integrity: signed$' '$B/nk-a1.out' &&
         grep -q \"signed with node node-1's key node-1-${NKPUB:0:16}, admitted \" '$B/nk-a1.out'"
    keys node-1 "$OTHER" $((NOW - 3600)) node-2 "$NKPUB" $((NOW - 3600)) > "$B/nk-list2.json"
    check "... a list holding the key for another node only: refused, and it says whose it is" sh -c \
        "! python3 '$HERE/tools/varek_audit.py' --policy '${NKS%.jsonl}.policy' --checker '$CERT' --node-keys '$B/nk-list2.json' \
             '$NKS' > '$B/nk-a2.out' 2>&1 && grep -q 'does not hold for node node-1 (it is node-2.s)' '$B/nk-a2.out'"
    # the node rebuilt: its next key admitted an hour ago, before this run
    keys node-1 "$NKPUB" $((NOW - 7200)) node-1 "$OTHER" $((NOW - 3600)) > "$B/nk-list3.json"
    check "a key retired (the node's next admitted) before the run began: refused" sh -c \
        "! python3 '$HERE/tools/varek_audit.py' --policy '${NKS%.jsonl}.policy' --checker '$CERT' --node-keys '$B/nk-list3.json' \
             '$NKS' > '$B/nk-a3.out' 2>&1 && grep -q 'retired at .* when the node.s next key (node-1-bbbbbbbbbbbbbbbb) was admitted' '$B/nk-a3.out' &&
         grep -q \"by the node's own clock\" '$B/nk-a3.out'"
    keys node-1 "$NKPUB" $((NOW - 7200)) node-1 "$OTHER" $((NOW + 3600)) > "$B/nk-list4.json"
    audit_nk --node-keys "$B/nk-list4.json" > "$B/nk-a4.out" 2>&1; r4=$?
    check "... retired after the run began: signed, the report says when, and by whose clock" sh -c \
        "[ $r4 = 0 ] && grep -q \"; retired at .*, after the run began at .* (by the node's own clock\" '$B/nk-a4.out'"
    # the anchor host's receive times (a receiver adds them), from long before:
    # the run began when the anchor host received its run_start
    sed "s/}\$/,\"received_ns\":$(( (NOW - 5400) * 1000000000 ))}/" "$B/nanchor" > "$B/nanchor-rx"
    audit_nk --node-keys "$B/nk-list3.json" --anchor "$B/nanchor-rx" --clock-slack 100000 > "$B/nk-a5.out" 2>&1; r5=$?
    check "... the anchor's receive time, not the node's claim: the run began before the next key, signed" sh -c \
        "[ $r5 = 0 ] && grep -q \"after the run began at .* (by the anchor host's clock)\" '$B/nk-a5.out'"
    check "--node-keys and --pubkey together: refused" sh -c "! python3 '$HERE/tools/varek_audit.py' \
        --policy '${NKS%.jsonl}.policy' --checker '$CERT' --node-keys '$B/nk-list.json' --pubkey '$B/nkey/node.key.pub' \
        '$NKS' > /dev/null 2>&1"
    check "--list-runs shows the node's key as the anchor holds it" sh -c \
        "python3 '$HERE/tools/varek_audit.py' --list-runs --anchor '$B/nanchor-rx' | grep -q '^  node node-1  key $NKPUB  announced '"
    # the node agent again, with its key there: the same key, announced again
    for a in $AGENTS; do kill "$a" 2>/dev/null; done; sleep 0.5; rm -f "$B/s/nk.sock"
    # v1.36 step 11 (review): the copies a supervisor killed left behind
    printf 'token\n' > "$B/s/c-left.obo"; printf 'svid\n' > "$B/s/c-left.svid"; printf 'x\n' > "$B/s/keep.txt"
    check "the node agent started again: it signs with the key it made (the same public key), announced again" sh -c \
        "'$WARDEN' '$B/p.txt' --node-agent '$B/s/nk.sock' --node-streams '$B/streams-nk' --node-key '$B/nkey/node.key' \
             --node-name node-1 --anchor '$B/nanchor' > '$B/nk2.log' 2>&1 & p=\$!; sleep 1; kill \$p;
         grep -q 'signing with the node.s key' '$B/nk2.log' && [ \"\$(cat '$B/nkey/node.key.pub')\" = '$NKPUB' ] &&
         [ \"\$(grep -c '\"event\":\"node_key\"' '$B/nanchor')\" = 2 ]"
    check "... and removed the copies of a pod's token and SVID a supervisor killed left behind (and nothing else)" sh -c \
        "[ ! -e '$B/s/c-left.obo' ] && [ ! -e '$B/s/c-left.svid' ] && [ -e '$B/s/keep.txt' ]"
    mkdir -p "$B/nkpub"; chmod 755 "$B/nkpub"
    check "--node-key-pub: the public key written apart (where the plugin reads it), not beside the key" sh -c \
        "'$WARDEN' '$B/p.txt' --node-agent '$B/s/nk.sock' --node-streams '$B/streams-nk' --node-key '$B/nkey/node.key' \
             --node-key-pub '$B/nkpub/node.key.pub' --node-name node-1 > '$B/nk5.log' 2>&1 & p=\$!; sleep 1; kill \$p;
         [ \"\$(cat '$B/nkpub/node.key.pub')\" = '$NKPUB' ] && [ \"\$(stat -c '%u %a' '$B/nkpub/node.key.pub')\" = '0 444' ] &&
         '$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-name n1 --node-key-pub '$B/nkpub/x'; [ \$? = 2 ] &&
         '$WARDEN' /dev/null --node-agent '$B/s/x.sock' --node-streams /tmp --node-name n1 --node-key '$B/nkey/node.key' \
             --node-key-pub '$B/nkey/node.key' 2>&1 | grep -q 'names the key.s own file'"
    chmod 0644 "$B/nkey/node.key"
    check "a key others may read: refused at the start" sh -c \
        "'$WARDEN' '$B/p.txt' --node-agent '$B/s/nk3.sock' --node-streams '$B/streams-nk' --node-key '$B/nkey/node.key' \
             --node-name node-1 > '$B/nk3.log' 2>&1; [ \$? = 1 ] && grep -q 'readable by no one else' '$B/nk3.log'"
    chmod 0400 "$B/nkey/node.key"
    printf 'not a key\n' > "$B/nkey/bad.key"; chmod 400 "$B/nkey/bad.key"
    check "... and one that is not a key: refused, saying to remove it" sh -c \
        "'$WARDEN' '$B/p.txt' --node-agent '$B/s/nk3.sock' --node-streams '$B/streams-nk' --node-key '$B/nkey/bad.key' \
             --node-name node-1 > '$B/nk4.log' 2>&1; [ \$? = 1 ] && grep -q 'remove it, and the node agent makes a new one' '$B/nk4.log'"
fi

echo "== 16. the container a connection names (v1.36.3: D1 to D4, D7) =="
# What a root process that reaches the node agent's socket could send
# through v1.36.2: a state naming another pod's container, its id and its
# bundle, for a process of its own (here in a cgroup of its own, as its
# container's process is), with that process's listener
check "a node agent for the impersonations" agent c "$B/p.txt"
mkdir -p "$B/bundles/v1340-victim"
printf '{"annotations":{"varek.dev/policy":"victim","varek.dev/pod-namespace":"team-b"}}' > "$B/bundles/v1340-victim/config.json"
logs() { grep -qF -- "$1" "$B/c.log"; }              # the node agent's log says TEXT
nostream() { ! ls "$B"/streams-c/"$1".* > /dev/null 2>&1; }
alive() { grep -qx "alive $2" "$B/$1.out"; }
for m in zombie reaped-call private-call; do
    rtrun "$B/s/c.sock" v1340-victim "$m" v1340-attacker > "$B/imp-$m.out" 2>&1
    P="$(head -1 "$B/imp-$m.out" 2>/dev/null)"
    W="a connection refused: the process the state names ($P) is not container v1340-victim's: its cgroup is /varek-v1340/v1340-attacker"
    for _ in $(seq 50); do logs "$W" && break; sleep 0.1; done
    check "another container named ($m): refused, its process's cgroup not that container's" logs "$W"
    check "... the process not ended" alive "imp-$m" yes
    check "... nothing done for it (no stream under that id)" nostream v1340-victim
done
# D2: the bundle is the confirmed id's, under the runtime's directory, named
# by no link
mkdir -p "$B/elsewhere/v1340-out"
rtrun "$B/s/c.sock" v1340-out reaped-call v1340-out "$B/elsewhere/v1340-out" > "$B/imp-out.out" 2>&1
check "a bundle outside the runtime's directory: refused" \
    logs "a connection refused: the container's bundle ($B/elsewhere/v1340-out) is not container v1340-out's under a runtime's directory"
check "... nothing done for it" nostream v1340-out
mkdir -p "$B/elsewhere/real"; echo '{"annotations":{}}' > "$B/elsewhere/real/config.json"
ln -s "$B/elsewhere/real" "$B/bundles/v1340-link"
rtrun "$B/s/c.sock" v1340-link reaped-call v1340-link "$B/bundles/v1340-link" > "$B/imp-link.out" 2>&1
check "a bundle named through a link: refused" \
    logs "a connection refused: the container's bundle ($B/bundles/v1340-link) is not a path to it without a link"
check "... nothing done for it" nostream v1340-link
# D3: the container confirmed (its cgroup, its bundle), the state's
# annotations not its config.json's: refused in its supervisor, its own
# container ended
mkdir -p "$B/bundles/v1340-annot"
printf '{"annotations":{"varek.dev/policy":"another"}}' > "$B/bundles/v1340-annot/config.json"
rtrun "$B/s/c.sock" v1340-annot reaped-call > "$B/imp-annot.out" 2>&1
annot_refused() { cat "$B"/streams-c/v1340-annot.*.jsonl 2>/dev/null | grep -qF 'differ on varek.dev/policy (in config.json only)'; }
for _ in $(seq 50); do annot_refused && break; sleep 0.1; done
check "the state's annotations not its bundle's: refused in its supervisor" annot_refused
check "... its own container ended (it is confirmed that container's)" alive imp-annot no
# every container the sections before started, its runtime's, confirmed
none_unconfirmed() { ! cat "$B"/[a-z]*.log 2>/dev/null | grep -F "a connection refused: the process the state names" |
                     grep -v "is not container v1340-victim's" | grep -q .; }
check "every other container was confirmed by its cgroup and its bundle (none refused for them)" none_unconfirmed

echo "== 17. labels per container run (v1.46 step 7, D1) =="
# a policy declaring labels is 1.46, so it decides launches: a node agent of its own with
# section 6's directory of policies and its launcher (section 6's own may be gone by now)
if ! type lbundle > /dev/null 2>&1; then
    skip "labels per container run (need the launcher, as section 6)"
else
    P="$B/pol/team-a"     # section 6's directory of policies (section 16 reuses P)
    LP='require warden 1.46\nlabel phi\nallow path /data/allowed readonly%s\nallow path /data/rootonly readonly\nallow path /proc/self/status readonly\nallow host 127.0.0.1:9\n'
    # shellcheck disable=SC2059
    printf "$(printf "$LP" ' label=phi')" > "$P/lbl.policy"
    # shellcheck disable=SC2059
    printf "$(printf "$LP" '')" > "$P/nolbl.policy"
    chmod 644 "$P/lbl.policy" "$P/nolbl.policy"
    check "a node agent with the directory of policies and the launcher" agent lb "$B/pol" --node-launcher "$B/varek-init"
    check "--oci-filter carries a policy declaring labels" sh -c "'$WARDEN' '$P/lbl.policy' --oci-filter > '$B/f/lbl.json'"
    "$WARDEN" "$P/nolbl.policy" --oci-filter > "$B/f/nolbl.json" 2>/dev/null
    lbundle lone "$B/s/lb.sock" "$B/f/lbl.json" lbl "/varek/init -- /probe"
    run lone
    check "the labelled read allowed" said lone "read_allowed: ok allowed content"
    grep -qx "read_allowed: ok allowed content" "$B/lone.out" || diag lone lb
    check "the connect after it refused: the rule naming no label takes no part while phi is held (D4)" said lone "connect: EACCES"
    check "its label record right after the read's decision: label_seq 1, phi, held phi; the read decided with none" rec lb lone \
        '[l for l in R if l.get("event") == "label" and l["labels"] == "phi" and l["held"] == "phi" and l["label_seq"] == 1 and l["action"] == "file.open" and l["object"] == "/data/allowed" and [d for d in R if d.get("seq") == l["decision_seq"] and d.get("resolved") == "/data/allowed" and d["decision_final"] == "ALLOW" and d["labels"] == "" and R.index(d) + 1 == R.index(l)]]'
    check "... one label record in its run" rec lb lone 'len([l for l in R if l.get("event") == "label"]) == 1'
    check "the connect decided with phi held, and refused" rec lb lone \
        'any(r.get("action") == "net.connect" and r.get("decision_final") == "DENY" and r.get("labels") == "phi" and r.get("label_seq") == 1 for r in R)'
    if [ -n "$CERT" ]; then
        LPC="$(stream lb lone | sed 's/\.jsonl$/.policy/')"
        check "the audit replays its labels and accepts the stream" sh -c \
            "python3 '$HERE/tools/varek_audit.py' --policy '$LPC' --checker '$CERT' '$(stream lb lone)' | grep -q '1 label record(s) replayed; the run held phi'"
    fi
    lbundle ltwo "$B/s/lb.sock" "$B/f/lbl.json" lbl "/varek/init -- /probe"
    run ltwo
    check "a second container under the same node agent: its run begins with none held" rec lb ltwo \
        '[l for l in R if l.get("event") == "label"][0]["label_seq"] == 1 and [d for d in R if d.get("resolved") == "/data/allowed"][0]["labels"] == ""'
    check "... its own connect refused the same" said ltwo "connect: EACCES"
    lbundle lctl "$B/s/lb.sock" "$B/f/nolbl.json" nolbl "/varek/init -- /probe"
    run lctl
    check "the same policy without label= on the read: the connect let through (refused by no one listening)" sh -c \
        "grep -qx 'read_allowed: ok allowed content' '$B/lctl.out' && grep -q '^connect: ' '$B/lctl.out' && ! grep -qx 'connect: EACCES' '$B/lctl.out'"
    check "... decided ALLOW with none held, no label record" rec lb lctl \
        'any(r.get("action") == "net.connect" and r.get("decision_final") == "ALLOW" and r.get("labels") == "" for r in R) and not [l for l in R if l.get("event") == "label"]'
fi

echo "== 18. approvals under the node agent: its endpoint, notify= and mode=hold (v1.47 step 5, D6) =="
if ! type lbundle > /dev/null 2>&1 || ! python3 -c 'import cryptography' 2> /dev/null || [ ! -x "$HERE/warden-secrets" ] || \
   [ ! -x "$HERE/warden-notify" ]; then
    skip "approvals under the node agent (need the launcher, as section 6, warden-secrets, warden-notify and Python's cryptography)"
else
    P="$B/pol/team-a"
    mkdir -p "$B/as" && chmod 700 "$B/as"
    python3 "$HERE/tests/v1310_as.py" serve "$B/as" > "$B/as.log" 2>&1 &
    SERVERS="$SERVERS $!"
    for _ in $(seq 100); do [ -s "$B/as/port" ] && break; sleep 0.1; done
    AISS="https://localhost:$(cat "$B/as/port")/oidc"
    printf 'oidc_ca = %s/ca.pem\n' "$B/as" > "$B/as/conf"; chmod 600 "$B/as/conf"
    # the webhook's stand-in: the kernel picks its port (a random one could
    # be held already), written to hook.port once it listens
    python3 - "$B/hook.port" "$B/hook.log" > "$B/hook.err" 2>&1 <<'PY' &
import http.server, os, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        open(sys.argv[2], "ab").write(b + b"\n")
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1] + ".tmp", "w").write("%d\n" % srv.server_address[1])
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
srv.serve_forever()
PY
    SERVERS="$SERVERS $!"
    for _ in $(seq 100); do [ -s "$B/hook.port" ] && break; sleep 0.1; done
    HKP="$(cat "$B/hook.port" 2> /dev/null)"
    [ -n "$HKP" ] || flunk "the webhook's stand-in did not start: $(tail -2 "$B/hook.err")"
    mkdir -p "$B/apv" && chmod 755 "$B/apv"
    NS="$B/apv/node.sock"
    AP='require warden 1.47\ntrust approver-issuer %s audience varek-approvals\nallow path /proc/self/status readonly\nstep_up path /data/allowed approvers=idp:leads%s timeout=60\n'
    # shellcheck disable=SC2059
    printf "$(printf "$AP" "$AISS" " notify=http://127.0.0.1:$HKP/hook")" > "$P/apg.policy"
    # shellcheck disable=SC2059
    printf "$(printf "$AP" "$AISS" " mode=hold")" > "$P/aph.policy"
    chmod 644 "$P/apg.policy" "$P/aph.policy"
    check "--oci-filter carries a policy with an approver from an identity provider (step 5)" \
      sh -c "'$WARDEN' '$P/apg.policy' --oci-filter > '$B/f/apg.json'"
    "$WARDEN" "$P/aph.policy" --oci-filter > "$B/f/aph.json" 2>/dev/null
    check "a node agent with its approvals' endpoint (--node-approvals) and warden-secrets' configuration" \
      agent ap "$B/pol" --node-launcher "$B/varek-init" --node-approvals "$NS" --secrets-conf "$B/as/conf"
    for _ in $(seq 50); do [ -S "$NS" ] && break; sleep 0.1; done
    check "... the endpoint open, 0666 (the relay's pod mounts it; its token is the approval)" \
      sh -c "[ -S '$NS' ] && [ \"\$(stat -c %a '$NS')\" = 666 ]"
    # nsay REQUEST: the endpoint's answer (the request on stdin)
    nsay() { timeout 30 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); s.shutdown(socket.SHUT_WR)
out = b""
while True:
    b = s.recv(4096)
    if not b:
        break
    out += b
print(out.decode().strip())' "$NS"; }
    ntok() { python3 "$HERE/tests/v1310_as.py" mint "$B/as" "$AISS" varek-approvals 300 \
               "{\"nonce\": \"$1\", \"sub\": \"00u1abc\", \"groups\": [\"leads\"]${2:+, $2}}"; }
    # prop NAME: the stream's first proposal: RUN ID, its text in $B/NAME.prop
    prop() { python3 -I - "$(stream ap "$1")" "$B/$1.prop" <<'PY'
import json, sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{") and '"event":"step_up"' in l:
        r = json.loads(l)
        open(sys.argv[2], "w").write(r["proposal"])
        print(r["run"], r["id"])
        break
PY
    }
    d1n() { python3 -I -c 'import hashlib, sys
print(hashlib.sha256(b"varek-approval\0" + sys.argv[1].encode() + b"\0" + sys.argv[2].encode() + b"\0" + open(sys.argv[3], "rb").read()).hexdigest())' "$1" "$2" "$3"; }
    # mode=grant: a read proposes, posted from the node; approved through node.sock, the container's retry goes on
    lbundle agr "$B/s/ap.sock" "$B/f/apg.json" apg "/varek/init -- /probe retry /data/allowed 40"
    run agr &
    ARP=$!
    RP="" ; for _ in $(seq 120); do [ -n "$(stream ap agr)" ] && RP="$(prop agr)" && [ -n "$RP" ] && break; sleep 0.25; done
    RRUN="${RP% *}"; RPID="${RP#* }"
    [ -n "$RP" ] && pass "a container's read under the step_up rule proposes a grant" || flunk "no proposal under the node agent: $(tail -3 "$B/ap.log")"
    for _ in $(seq 40); do grep -q "\"id\": *\"$RPID\"" "$B/hook.log" 2> /dev/null && break; sleep 0.25; done
    check "its notify= post reaches the webhook, made from the node (warden-notify in the node's network namespace)" \
      sh -c "grep -q '\"run\":\"$RRUN\",\"id\":\"$RPID\"' '$B/hook.log'"
    o="$(printf 'approve %s\n' "$RPID" | nsay)"
    grep -q "name the run first" <<<"$o" && pass "the endpoint refuses a request that names no run" || flunk "no run line: $o"
    o="$(printf 'run 0123456789abcdef0123456789abcdef\napprove %s\n' "$RPID" | nsay)"
    grep -q "no run of that id" <<<"$o" && pass "... and one naming a run not on this node" || flunk "unknown run: $o"
    o="$(printf 'run %s\napprove %s\n' "$RRUN" "$RPID" | nsay)"
    grep -q "only .approve|deny|revoke-grant ID idp-token -" <<<"$o" && pass "the run's supervisor refuses an approval with no token (D6: a pod's users name no one)" || flunk "no token: $o"
    o="$(printf 'run %s\napprove %s idp-token -\n%s\n' "$RRUN" "$RPID" "$(ntok 0000000000000000000000000000000000000000000000000000000000000000)" | nsay)"
    grep -q "nonce is not this proposal's" <<<"$o" && pass "... and a token bound to no proposal of it" || flunk "bad nonce: $o"
    # a peer that connects and names no run holds no one up: refused after its 2 s, the others served meanwhile
    timeout 10 python3 -I -c '
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); t = time.time()
out = s.recv(4096)
print("%.1f %s" % (time.time() - t, out.decode().strip()))' "$NS" > "$B/silent.out" 2>&1 &
    SILP=$!
    sleep 0.3
    o="$(printf 'run %s\napprove %s idp-token -\n%s\nreason through node.sock\n' "$RRUN" "$RPID" "$(ntok "$(d1n "$RRUN" "$RPID" "$B/agr.prop")")" | nsay)"
    AGID="$(sed -n 's/^approved \([0-9a-f]\{64\}\)$/\1/p' <<<"$o")"
    [ -n "$AGID" ] && pass "a token bound to the proposal approves it, through the node's endpoint" || flunk "approve via node.sock: $o"
    wait "$SILP"
    check "a connection naming no run is refused after its 2 s, the approval above served meanwhile" \
      sh -c "grep -q 'not named in time' '$B/silent.out' && [ -n '$AGID' ]"
    wait "$ARP"
    check "the container's next read is allowed under the grant" sh -c "grep -q '^retry: ok after' '$B/agr.out'"
    check "the grant names the IdP's subject; the proposal ends approved; the post recorded sent" rec ap agr \
      "[g for g in R if g.get('event') == 'grant' and g['id'] == '$AGID' and g['approver'] == 'idp:$AISS#00u1abc' and g['reason'] == 'through node.sock'] and [e for e in R if e.get('event') == 'step_up_end' and e['id'] == '$RPID' and e['ending'] == 'approved'] and [n for n in R if n.get('event') == 'notify' and n['id'] == '$RPID' and n['outcome'] == 'sent']"
    if [ -n "$CERT" ]; then
        APC="$(stream ap agr | sed 's/\.jsonl$/.policy/')"
        check "the audit passes the container's run" sh -c \
          "python3 '$HERE/tools/varek_audit.py' --policy '$APC' --checker '$CERT' '$(stream ap agr)' | grep -q 'varek_audit: PASS'"
    fi
    # mode=hold: the read waits in the kernel until approved through node.sock
    lbundle ahd "$B/s/ap.sock" "$B/f/aph.json" aph "/varek/init -- /probe open /data/allowed"
    run ahd &
    AHP=$!
    HP2="" ; for _ in $(seq 120); do [ -n "$(stream ap ahd)" ] && HP2="$(prop ahd)" && [ -n "$HP2" ] && break; sleep 0.25; done
    HRUN="${HP2% *}"; HPID="${HP2#* }"
    check "under mode=hold the container's read is held, its proposal held" rec ap ahd \
      "[s for s in R if s.get('event') == 'step_up' and s['id'] == '$HPID' and s['mode'] == 'hold' and s['state'] == 'held']"
    check "... the container waiting (nothing said yet)" sh -c "! grep -q '^open:' '$B/ahd.out'"
    o="$(printf 'run %s\napprove %s idp-token -\n%s\n' "$HRUN" "$HPID" "$(ntok "$(d1n "$HRUN" "$HPID" "$B/ahd.prop")")" | nsay)"
    grep -q "^approved [0-9a-f]\{64\}$" <<<"$o" && pass "approved through the node's endpoint" || flunk "hold approve: $o"
    wait "$AHP"
    check "... the held read goes on, allowed" said ahd "open: ok"
    check "... its proposal ends approved, the read decided again under the grant" rec ap ahd \
      "[e for e in R if e.get('event') == 'step_up_end' and e['id'] == '$HPID' and e['ending'] == 'approved'] and [d for d in R if d.get('resolved') == '/data/allowed' and d.get('decision_final') == 'ALLOW' and d.get('cert_grant')]"
fi

echo "== 19. standing grants and approved plans under the node agent (v1.47 step 5b, D6) =="
KG="$HERE/tools/varek_keygen"
if ! type lbundle > /dev/null 2>&1 || [ ! -x "$KG" ]; then
    skip "standing grants and approved plans under the node agent (need the launcher, as section 6, and tools/varek_keygen)"
else
    P="$B/pol/team-a"
    mkdir -p "$B/k" && chmod 700 "$B/k"
    "$KG" "$B/k/ops" > /dev/null 2>&1; "$KG" "$B/k/sec" > /dev/null 2>&1
    KO="$(cat "$B/k/ops.pub")"
    printf 'require warden 1.42\napprover key=%s group=vk1340 name=ops1\nallow path /proc/self/status readonly\nstep_up path /data/allowed approvers=vk1340 timeout=60\n' \
        "$KO" > "$P/sg.policy"
    # vgrant NAME POLICY KEY TEXT: the files the NRI plugin writes for a VarekGrant (NAME.grant, .grant.sig, .grant.for)
    vgrant() {
        printf '%b' "$4" > "$P/$1.grant"
        "$KG" --sign grant "$B/k/$3" "$P/$1.grant" > /dev/null 2>&1
        printf '%s\n' "$2" > "$P/$1.grant.for"
        chmod 644 "$P/$1.grant" "$P/$1.grant.sig" "$P/$1.grant.for"
    }
    GT='grant\nstep_up line 4\nallow path exact /data/allowed readonly\ncount 1\n'
    vgrant g1 sg ops "$GT"
    vgrant gother other sec "$GT"           # another policy's, signed by a key sg pins as no one's: not taken
    "$WARDEN" "$P/sg.policy" --oci-filter > "$B/f/sg.json" 2> /dev/null
    check "a node agent for standing grants (the directory of policies, the launcher)" agent sg "$B/pol" --node-launcher "$B/varek-init"
    lbundle sgo "$B/s/sg.sock" "$B/f/sg.json" sg "/varek/init -- /probe open /data/allowed"; run sgo
    check "a pod's VarekGrant for its policy, signed by an approver the policy pins, allows the read from the start" said sgo "open: ok"
    check "... recorded as a host's --grants: standing, signed by ops1; the read allowed under it" rec sg sgo \
      "[g for g in R if g.get('event') == 'grant' and g.get('standing') is True and g['signed_by']['name'] == 'ops1' and g['file'] == 'g1.grant'] and [d for d in R if d.get('resolved') == '/data/allowed' and d['decision_final'] == 'ALLOW' and d.get('cert_grant')]"
    check "... only the grants for its policy taken (another policy's left alone)" rec sg sgo \
      "len([g for g in R if g.get('event') == 'grant']) == 1"
    if [ -n "$CERT" ]; then
        check "... the audit passes its stream" sh -c \
          "python3 '$HERE/tools/varek_audit.py' --policy '$(stream sg sgo | sed 's/\.jsonl$/.policy/')' --checker '$CERT' '$(stream sg sgo)' | grep -q 'varek_audit: PASS'"
    fi
    vgrant g2 sg ops "$GT"; printf 'until 2099-01-01T00:00:00Z\n' >> "$P/g2.grant"
    lbundle sgb "$B/s/sg.sock" "$B/f/sg.json" sg "/varek/init -- /probe open /data/allowed"; run sgb
    check "a grant for the pod's policy that does not verify (changed after signing): the container refused, said why" sh -c \
      "! grep -q '^open:' '$B/sgb.out' && grep -q 'refused: a standing grant of the pod.s namespace (a VarekGrant)' '$(stream sg sgb)'"
    rm -f "$P/g2.grant" "$P/g2.grant.sig" "$P/g2.grant.for"
    # plans: --require-approved-plan, the node agent's for every pod; the approval its VarekPlan's (NAME.plan.sig)
    printf 'require warden 1.42\napprover key=%s group=vk1340 name=ops1\nallow path /data/allowed readonly\nallow path /proc/self/status readonly\n' \
        "$KO" > "$P/pp.policy"
    printf 'plan 1.35\naction a file_open /data/allowed open=read\n' > "$P/pa.plan"
    cp "$P/pa.plan" "$P/pb.plan"
    "$KG" --sign plan "$B/k/ops" "$P/pa.plan" > /dev/null 2>&1
    cp "$P/pa.plan" "$P/pc.plan"; cp "$P/pa.plan.sig" "$P/pc.plan.sig"; printf 'action b file_open /data/rootonly open=read\n' >> "$P/pc.plan"
    chmod 644 "$P/pp.policy" "$P"/p[abc].plan "$P"/p[ac].plan.sig
    "$WARDEN" "$P/pp.policy" --oci-filter --plan "$P/pa.plan" > "$B/f/pp.json" 2> /dev/null
    check "a node agent with --require-approved-plan" agent ra "$B/pol" --node-launcher "$B/varek-init" --require-approved-plan
    lbundle rpa "$B/s/ra.sock" "$B/f/pp.json" pp "/varek/init -- /probe open /data/allowed" plan=pa; run rpa
    grep -qx "open: ok" "$B/rpa.out" || diag rpa ra
    check "a pod whose VarekPlan carries its approval (spec.approval: pa.plan.sig) runs" said rpa "open: ok"
    check "... run_start names who approved it (plan_approved_by: ops1)" rec ra rpa \
      "S and S[0]['plan_approved_by']['name'] == 'ops1'"
    lbundle rpb "$B/s/ra.sock" "$B/f/pp.json" pp "/varek/init -- /probe open /data/allowed" plan=pb; run rpb
    check "... a pod whose plan has none: refused, said why" sh -c \
      "! grep -q '^open:' '$B/rpb.out' && grep -q 'has no approval' '$(stream ra rpb)' && grep -q 'refused: the pod.s plan.s approval' '$(stream ra rpb)'"
    lbundle rpc "$B/s/ra.sock" "$B/f/pp.json" pp "/varek/init -- /probe open /data/allowed" plan=pc; run rpc
    check "... and one whose plan changed after its approval (the approval fails over the plan it is held to)" sh -c \
      "! grep -q '^open:' '$B/rpc.out' && grep -q 'pc.plan.sig fails' '$(stream ra rpc)' && grep -q 'refused: the pod.s plan.s approval' '$(stream ra rpc)'"
fi

echo "== 20. the approval relay and a node's bridge (v1.47 step 5c, D6) =="
if ! type lbundle > /dev/null 2>&1 || ! python3 -c 'import cryptography' 2> /dev/null || [ ! -x "$HERE/warden-secrets" ] || \
   [ ! -x "$HERE/warden-notify" ] || ! command -v setpriv > /dev/null || ! command -v curl > /dev/null; then
    skip "the relay and its bridge (need the launcher, as section 6, warden-secrets, warden-notify, Python's cryptography, setpriv and curl)"
else
    P="$B/pol/team-a"
    S="$B/rs"; mkdir -p "$S" && chmod 700 "$S"                      # the stand-ins' keys and logs: root's
    Q="$(mktemp -d /tmp/varek_v1340q.XXXXXX)"; chmod 755 "$Q"       # the relay's and the bridge's files
    RU=65532                                                        # their own user (and group)
    python3 "$HERE/tests/v1470_standins.py" serve "$S" > "$S/serve.log" 2>&1 &
    SERVERS="$SERVERS $!"
    for _ in $(seq 100); do [ -s "$S/port" ] && break; sleep 0.1; done
    SP="$(cat "$S/port")"; RISS="https://localhost:$SP/idp"
    # the relay's, the bridge's and its answers' ports: three the kernel gives
    # as free (random numbers in the ephemeral range could be taken already,
    # as the shared soak's relay found on a CI runner)
    read -r RP BP AP < <(python3 -c '
import socket
ss = [socket.socket() for _ in range(3)]
for s in ss:
    s.bind(("127.0.0.1", 0))
print(*[s.getsockname()[1] for s in ss])')
    RB="http://127.0.0.1:$RP"
    rnd() { printf '%s%s\n' "$1" "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"; }
    NTOK="$(rnd nt)"; SSEC="$(rnd ss)"; CSEC="$(rnd cs)"; BOT="$(rnd xoxb-)"; BKEY="$(rnd bk)"
    printf '%s\n' "$BOT" > "$S/slack_bot_token"
    printf '{"client_id": "varek-relay", "secret": "%s", "redirect_uri": "%s/callback"}\n' "$CSEC" "$RB" > "$S/client.json"
    printf '{"sub": "00u1lee", "email": "lee@example.test", "groups": ["leads"]}\n' > "$S/user.json"
    for f in notify:"$NTOK" signing:"$SSEC" bot:"$BOT" client:"$CSEC" bridge:"$BKEY"; do
        printf '%s\n' "${f#*:}" > "$Q/${f%%:*}"; chown "0:$RU" "$Q/${f%%:*}"; chmod 640 "$Q/${f%%:*}"
    done
    cp "$S/ca.pem" "$Q/ca.pem"
    # from copies their user can read (CI's checkout is in the runner's home)
    cp "$HERE/tools/varek_approval_relay.py" "$HERE/tools/varek_relay_bridge.py" "$Q/"
    chmod 644 "$Q/ca.pem" "$Q"/*.py
    mkdir -p "$Q/apv" && chmod 755 "$Q/apv"                         # the node agent's endpoint's directory: root's
    { printf 'listen 127.0.0.1:%s\npublic_url %s\nnotify_token_file %s/notify\nca_file %s/ca.pem\n' "$RP" "$RB" "$Q" "$Q"
      printf 'slack_signing_secret_file %s/signing\nslack_bot_token_file %s/bot\nslack_channel C0APPROVE\n' "$Q" "$Q"
      printf 'slack_api https://localhost:%s/slack/api\nslack_response_host localhost\n' "$SP"
      printf 'oidc_issuer %s\noidc_client_id varek-relay\noidc_client_secret_file %s/client\n' "$RISS" "$Q"
      printf 'bridge_key_file %s/bridge\n' "$Q"; } > "$Q/relay.conf"
    printf 'listen 127.0.0.1:%s\nrelay_url %s\nbridge_key_file %s/bridge\nnode_approvals %s/apv/node.sock\n' \
        "$BP" "$RB" "$Q" "$Q" > "$Q/bridge.conf"
    chmod 644 "$Q/relay.conf" "$Q/bridge.conf"
    asru() { setpriv --reuid=$RU --regid=$RU --clear-groups "$@"; }
    # not for the two in the background: $! would be the shell that runs it,
    # and killing that leaves the server running after the test
    o="$(python3 -I "$Q/varek_relay_bridge.py" --config "$Q/bridge.conf" --node v1340-node --ip 127.0.0.1 --port "$AP" 2>&1)"
    grep -q "refusing to run as root" <<<"$o" && pass "the bridge refuses to run as root" || flunk "bridge as root: $o"
    o="$(asru python3 -I "$Q/varek_relay_bridge.py" --config "$Q/bridge.conf" --node v1340-node --ip localhost --port "$AP" 2>&1)"
    grep -q "refusing to start: --ip and --port" <<<"$o" && pass "... and an answers' address that is not an IP address" || flunk "bridge address: $o"
    setpriv --reuid=$RU --regid=$RU --clear-groups python3 -I "$Q/varek_approval_relay.py" --config "$Q/relay.conf" > "$Q/relay.log" 2>&1 &
    SERVERS="$SERVERS $!"
    setpriv --reuid=$RU --regid=$RU --clear-groups python3 -I "$Q/varek_relay_bridge.py" --config "$Q/bridge.conf" --node v1340-node --ip 127.0.0.1 --port "$AP" \
        > "$Q/bridge.log" 2>&1 &
    SERVERS="$SERVERS $!"
    for _ in $(seq 100); do curl -s "$RB/health" > /dev/null 2>&1 && curl -s "http://127.0.0.1:$AP/health" > /dev/null 2>&1 && break; sleep 0.1; done
    if curl -sf "$RB/health" > /dev/null 2>&1 && curl -sf "http://127.0.0.1:$BP/health" > /dev/null 2>&1 \
            && curl -sf "http://127.0.0.1:$AP/health" > /dev/null 2>&1; then
        pass "the relay and the bridge start, each as its own user"
    else
        flunk "the relay and the bridge start, each as its own user (ports $RP, $BP, $AP)"
        for l in relay bridge; do echo "    $l.log:"; tail -5 "$Q/$l.log" 2>/dev/null | sed 's/^/      /'; done
    fi
    printf 'oidc_ca = %s/ca.pem\n' "$S" > "$S/conf"; chmod 600 "$S/conf"
    printf 'require warden 1.47\ntrust approver-issuer %s audience varek-relay\nallow path /proc/self/status readonly\nstep_up path /data/allowed approvers=idp:leads notify=http://127.0.0.1:%s/notify/%s timeout=90\n' \
        "$RISS" "$BP" "$NTOK" > "$P/rly.policy"
    chmod 644 "$P/rly.policy"
    "$WARDEN" "$P/rly.policy" --oci-filter > "$B/f/rly.json" 2> /dev/null
    check "a node agent, its endpoint where the bridge writes" \
      agent rl "$B/pol" --node-launcher "$B/varek-init" --node-approvals "$Q/apv/node.sock" --secrets-conf "$S/conf"
    lbundle rly "$B/s/rl.sock" "$B/f/rly.json" rly "/varek/init -- /probe retry /data/allowed 50"
    run rly &
    RLP=$!
    for _ in $(seq 120); do [ -s "$S/slack.log" ] && break; sleep 0.25; done
    RR="$(python3 -I - "$(stream rl rly)" <<'PY'
import json, sys
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("{") and '"event":"step_up"' in l:
        r = json.loads(l)
        print(r["run"], r["id"])
        break
PY
)"
    RRUN="${RR% *}"; RPID="${RR#* }"
    check "the container's proposal, posted from the node to the bridge and forwarded, reaches the relay: its Slack card" sh -c \
      "[ -n '$RR' ] && grep -q '$RRUN:$RPID' '$S/slack.log'"
    check "... the relay records it as come through node v1340-node's bridge" sh -c \
      "grep -q 'proposal $RPID of run $RRUN: card posted .*node v1340-node' '$Q/relay.log'"
    # bsend KIND PATH HOSTPORT KEY NODE ADDR BODY [--twice]: a bridge's message, signed with KEY as NODE at ADDR
    bsend() { python3 -I - "$Q" "$@" <<'PY'
import sys, urllib.error, urllib.request
sys.path.insert(0, sys.argv[1])
from varek_approval_relay import bridge_headers
kind, path, hp, key, node, addr, body = sys.argv[2:9]
body = body.replace("\\n", "\n").encode()
h = bridge_headers(key, kind, node, addr, body)
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def go():
    try:
        r = op.open(urllib.request.Request("http://%s%s" % (hp, path), data=body, headers=h), timeout=20)
        return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
print(*go())
if "--twice" in sys.argv[9:]:
    print(*go())
PY
    }
    o="$(bsend answer /answer "127.0.0.1:$AP" "x$BKEY" v1340-node "127.0.0.1:$AP" "run $RRUN\napprove $RPID\n")"
    grep -q "^403 refused: not signed with the bridges' key" <<<"$o" && pass "the bridge refuses an answer not signed with the key" || flunk "bridge, bad key: $o"
    o="$(bsend answer /answer "127.0.0.1:$AP" "$BKEY" other-node "127.0.0.1:$AP" "run $RRUN\napprove $RPID\n")"
    grep -q "^403 refused: signed for node other-node" <<<"$o" && pass "... and one signed for another node" || flunk "bridge, other node: $o"
    o="$(bsend answer /answer "127.0.0.1:$AP" "$BKEY" v1340-node "127.0.0.1:$AP" "run $RRUN\napprove $RPID\n" --twice)"
    { grep -q "^200 refused: under the node agent, only .approve|deny|revoke-grant ID idp-token -" <<<"$o" && grep -q "^403 refused: an answer taken already" <<<"$o"; } &&
      pass "... and one taken already (a signed answer is written to the node agent's endpoint once; there, the supervisor's refusal of no token)" ||
      flunk "bridge, replay: $o"
    o="$(bsend notify "/bridge/notify/$NTOK" "127.0.0.1:$RP" "x$BKEY" v1340-node "127.0.0.1:$AP" '{}')"
    grep -q "^403 refused: not signed with the bridges' key" <<<"$o" && pass "the relay refuses a forwarded post not signed with the key" || flunk "relay, bad key: $o"
    CH="$HERE/tests/v1470_chat.py"
    o="$(python3 -I "$CH" press "$RB" "$RRUN:$RPID" approve "$SSEC" "https://localhost:$SP/slack/respond/1")"
    L="$(python3 -I "$CH" link "$S/respond.log")"
    [ "$o" = 200 ] && [ -n "$L" ] && pass "an Approve press answers with a sign-in link" || flunk "press: $o $L"
    o="$(python3 -I "$CH" browse "$L" "$S/ca.pem")"
    RGID="$(grep -o 'approved [0-9a-f]\{64\}' <<<"$o" | head -1 | cut -d' ' -f2)"
    [ -n "$RGID" ] && pass "the approver's sign-in approves it: the relay's answer through the bridge to the node agent's endpoint" ||
      flunk "browse: $o"
    wait "$RLP"
    check "the container's next read is allowed under the grant" sh -c "grep -q '^retry: ok after' '$B/rly.out'"
    check "the grant names the IdP's subject, and the chat user who routed the press" rec rl rly \
      "[g for g in R if g.get('event') == 'grant' and g['id'] == '$RGID' and g['approver'] == 'idp:$RISS#00u1lee' and g['reason'] == 'via the approval relay (Slack user U0LEE)']"
    if [ -n "$CERT" ]; then
        check "the audit passes the container's run" sh -c \
          "python3 '$HERE/tools/varek_audit.py' --policy '$(stream rl rly | sed 's/\.jsonl$/.policy/')' --checker '$CERT' '$(stream rl rly)' | grep -q 'varek_audit: PASS'"
    fi
    # the outcome's Revoke button: its sign-in written through the bridge to the node agent's endpoint
    # too (the container done, its run over: the endpoint's own answer)
    o="$(python3 -I "$CH" press "$RB" "$RRUN:$RPID" revoke "$SSEC" "https://localhost:$SP/slack/respond/2")"
    L="$(python3 -I "$CH" link "$S/respond.log")"
    o="$o $(python3 -I "$CH" browse "$L" "$S/ca.pem")"
    grep -q "could not revoke grant $(cut -c1-16 <<<"$RGID").*no run of that id takes approvals on this node" <<<"$o" &&
      pass "a Revoke press's sign-in is written through the bridge to the node agent's endpoint (the run over: its answer)" ||
      flunk "revoke through the bridge: $o"
    [ -n "${KEEP:-}" ] && echo "kept $Q" || rm -rf "$Q"
fi

echo
[ "$fail" = 0 ] && echo "test_v1340: PASS ($skips skipped)" || echo "test_v1340: FAIL"
[ "$fail" = 0 ]
