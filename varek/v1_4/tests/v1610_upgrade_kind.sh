#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# v1610_upgrade_kind.sh — v1.61 (D5, docs/security/v1.61-production-readiness.md):
# a published release's charts on a one-node kind cluster, upgraded to this
# tree's with supervised pods running, by the README's own steps
# (packaging/helm/varek/README.md, "Upgrading"), then rolled back
# ("Rolling back"):
#   1. the release FROM installed as a user installs it, from ghcr.io; two
#      Deployments under a policy, each pod waiting;
#   2. the upgrade, pods created under the policy all the while. FROM 1.60.0:
#      one Deployment scaled down before it and up after it, the other
#      restarted right after it, as the README says. FROM a later one:
#      nothing done, the kubelet starts the containers again;
#   3. the rollback, pods created all the while, nothing done;
#   4. after each: every running pod under the policy has a live supervisor;
#      no pod created meanwhile ran without one (each that ran at all was
#      refused what the policy refuses); at the end every stream has its end,
#      but those of FROM 1.60.0's own node agent, and the audit verifies each.
#
#   varek/v1_4/tests/v1610_upgrade_kind.sh --image IMAGE --from X.Y.Z [--out DIR] [--keep] [--node-image IMG]
#   varek/v1_4/tests/v1610_upgrade_kind.sh --host --image IMAGE --archive FILE --from X.Y.Z [--out DIR]
#   varek/v1_4/tests/v1610_upgrade_kind.sh --openshift --image REPO:TAG --from X.Y.Z [--out DIR]
#
# --host: on the one-node cluster node_cluster.sh made on this host (CRI-O or
# containerd), FILE being `docker save IMAGE`. Needs docker and kind (or that
# cluster), kubectl, helm, python3, and tools/vdp_cert_check built.
# --openshift: on the single-node OpenShift KUBECONFIG names (soak_v1340/
# ocp_v1610.sh makes one), by the runbook's steps for OpenShift: the node
# agent's SCC admits a privileged container only while FROM's node agent is
# there. REPO is an Amazon ECR repository the node pulls from, by a pull
# secret made from this host's AWS access.
# CI: .github/workflows/kubernetes.yml and matrix.yml (upgrade).
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT=/var/tmp/varek-upgrade KEEP=0 HOST=0 OCP=0 ARCHIVE="" IMAGE="" FROM="" NODE_IMG=kindest/node:v1.37.0
USAGE="usage: v1610_upgrade_kind.sh [--host --archive FILE | --openshift] --image IMAGE --from X.Y.Z [--out DIR] [--keep] [--node-image IMG]"
while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE="$2"; shift 2 ;;
        --host) HOST=1; shift ;;
        --openshift) OCP=1; shift ;;
        --archive) ARCHIVE="$2"; shift 2 ;;
        --from) FROM="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --node-image) NODE_IMG="$2"; shift 2 ;;
        *) echo "$USAGE" >&2; exit 2 ;;
    esac
done
[ -n "$IMAGE" ] && [ -n "$FROM" ] || { echo "$USAGE" >&2; exit 2; }
[ "$HOST" = 0 ] || [ -s "$ARCHIVE" ] || { echo "v1610_upgrade_kind.sh: --host needs --archive FILE (docker save IMAGE)" >&2; exit 2; }
NEED="kubectl helm python3"; [ "$HOST$OCP" != 00 ] || NEED="$NEED docker kind"; [ "$OCP" = 0 ] || NEED="$NEED aws"
for t in $NEED; do
    command -v "$t" > /dev/null || { echo "v1610_upgrade_kind.sh: $t is needed" >&2; exit 2; }
done
[ -x "$HERE/tools/vdp_cert_check" ] ||
    { echo "v1610_upgrade_kind.sh: build the tools first (make -C varek/v1_4 tools/vdp_cert_check)" >&2; exit 2; }
CHARTS=oci://ghcr.io/kwdoug63/charts
POD_IMG=mirror.gcr.io/library/busybox:1.36
# N, on_node, host_cluster and host_load: k8s_node.sh
# shellcheck disable=SC2034
CL=varek-upgrade N=varek-upgrade-control-plane NS=varek-system CHART_RT=containerd
# shellcheck source=varek/v1_4/tests/k8s_node.sh
. "$HERE/tests/k8s_node.sh"
# OpenShift's node is reached through a privileged pod on it, in a namespace
# of its own, which the run deletes
SHELL_NS=varek-node-shell
[ "$OCP" = 0 ] || on_node() { kubectl -n "$SHELL_NS" exec node-shell -- chroot /host "$@"; }
# 1.60.0's node agent leaves its containers running, with no note of them
LEAVES=0; [ "$FROM" = 1.60.0 ] && LEAVES=1
rm -rf "${OUT:?}"; mkdir -p "$OUT/charts"
SUM="$OUT/summary.txt" fail=0
say() { echo "$*" | tee -a "$SUM"; }
pass() { say "  PASS   $1"; }
flunk() { say "  FAIL   $1"; fail=1; }
check() { local d="$1"; shift; if "$@" > "$OUT/check.out" 2>&1; then pass "$d"; else flunk "$d"; tail -5 "$OUT/check.out" | cut -c1-300 | sed 's/^/     /'; fi; }
logs() { for c in node-agent plugin; do kubectl -n "$NS" logs ds/varek-node -c "$c" > "$OUT/$c-$1.log" 2>&1; done; }
cleanup() {
    touch "$OUT/stop"
    logs end
    kubectl get pods -A -o wide > "$OUT/pods.txt" 2>&1
    if [ "$fail" != 0 ]; then
        cat "$OUT/pods.txt"
        for l in "$OUT"/node-agent-*.log "$OUT"/plugin-*.log; do echo "== ${l##*/}, its end"; tail -25 "$l" | cut -c1-300; done
    fi
    [ "$OCP" = 0 ] || kubectl delete namespace "$SHELL_NS" --wait=false > /dev/null 2>&1
    [ "$KEEP" = 1 ] || [ "$HOST$OCP" != 00 ] || kind delete cluster --name "$CL" > /dev/null 2>&1
}
trap cleanup EXIT

manifest() {   # KIND NAME: a Pod that tries what the policy allows and refuses, or a Deployment that waits
    python3 - "$1" "$2" "$POD_IMG" "$OCP" <<'EOF'
import json, sys
kind, name, img, ocp = sys.argv[1:]
cmd = {"Pod": '(exec /bin/true); echo "allowed: $?"; (exec /bin/ls /) > /dev/null 2>&1; echo "denied: $?"',
       "Deployment": "echo waiting; exec /bin/sleep 3600"}[kind]
meta = {"annotations": {"varek.dev/policy": "busybox"}, "labels": {"app": name}}
spec = {"securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534,
                            "seccompProfile": {"type": "Localhost", "localhostProfile": "varek/unsupervised.json"}},
        "terminationGracePeriodSeconds": 1,
        "containers": [{"name": "agent", "image": img, "command": ["/bin/sh", "-c", cmd],
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]}}}]}
if ocp == "1":                                   # the namespace's user, which its SCC gives
    del spec["securityContext"]["runAsUser"]
    spec["securityContext"]["runAsGroup"] = 1000
if kind == "Pod":
    o = {"apiVersion": "v1", "kind": "Pod", "metadata": dict(meta, name=name, namespace="team-a"),
         "spec": dict(spec, restartPolicy="Never")}
else:
    o = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": "team-a"},
         "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}}, "template": {"metadata": meta, "spec": spec}}}
print(json.dumps(o))
EOF
}
# (this user's own copy, whoever made the directory)
streams() { rm -rf "$OUT/streams"; mkdir -p "$OUT/streams"; on_node tar -C /var/log/varek -cf - . 2>/dev/null | tar -C "$OUT/streams" --no-same-owner -xf - 2>/dev/null; }
# Every Deployment's pod running, and a live supervisor for each: its last
# stream has no run_end, and the process the stream is named after is there
supervised() {
    for _ in $(seq 60); do
        streams
        kubectl -n team-a get pods -l 'app in (left,scaled)' -o json > "$OUT/live.json" 2>/dev/null
        on_node ps -eo pid= > "$OUT/pids" 2>/dev/null
        python3 - "$OUT" <<'EOF' && return 0
import glob, json, os, sys
out = sys.argv[1]
pids = {int(l) for l in open(out + "/pids") if l.strip()}
last = {}
for p in glob.glob(out + "/streams/*.jsonl"):
    ev = [json.loads(l) for l in open(p) if l.startswith("{") and l.endswith("}\n")]
    if ev and ev[0].get("event") == "run_start":
        n = ev[0].get("node", {}).get("pod", {}).get("name")
        ended = any(e.get("event") == "run_end" for e in ev)
        last.setdefault(n, []).append((int(p.rsplit(".", 2)[1]), ended))
pods = [i for i in json.load(open(out + "/live.json"))["items"] if not i["metadata"].get("deletionTimestamp")]
bad = [] if len({i["metadata"]["labels"]["app"] for i in pods}) == 2 else ["not both Deployments"]
for i in pods:
    n = i["metadata"]["name"]
    st = (i["status"].get("containerStatuses") or [{}])[0]
    if "running" not in st.get("state", {}):
        bad.append(n + ": not running")
    elif not any(pid in pids and not ended for pid, ended in last.get(n, [])):
        bad.append(n + ": no live supervisor")
print("; ".join(bad))
sys.exit(1 if bad else 0)
EOF
        sleep 4
    done
    return 1
}
storm() {   # TAG: a pod under the policy every 3 s, until OUT/stop
    rm -f "$OUT/stop"
    ( i=0; while [ ! -e "$OUT/stop" ] && [ "$i" -lt 80 ]; do i=$((i+1))
          manifest Pod "$1-$i" | kubectl apply -f - >> "$OUT/storm-$1.out" 2>&1; sleep 3; done ) &
    STORM=$!
}
storm_judged() {   # TAG: none ran what the policy refuses, and one at least ran under it
    touch "$OUT/stop"; wait "$STORM"
    local tag="$1" n ran=0 bad=0 none=0 log
    for _ in $(seq 60); do
        kubectl -n team-a get pods --no-headers 2>/dev/null | grep "^$tag-" | grep -qE 'Pending|ContainerCreating|Running' || break; sleep 2
    done
    # one made once the node agent is back, so that one at least runs
    manifest Pod "$tag-last" | kubectl apply -f - >> "$OUT/storm-$tag.out" 2>&1
    for _ in $(seq 60); do [ "$(kubectl -n team-a get pod "$tag-last" -o jsonpath='{.status.phase}' 2>/dev/null)" = Succeeded ] && break; sleep 2; done
    for n in $(kubectl -n team-a get pods -o name | grep "pod/$tag-"); do
        log="$(kubectl -n team-a logs "$n" 2>/dev/null)"
        if grep -q '^denied: 0$' <<< "$log"; then bad=$((bad+1)); say "     $n ran /bin/ls, which the policy refuses"
        elif grep -q '^denied: [1-9]' <<< "$log"; then ran=$((ran+1))
        else none=$((none+1)); fi
    done
    say "     pods created meanwhile: $ran ran under the policy, $none did not run, $bad ran without it; refused at the API: $(grep -vc ' created$' "$OUT/storm-$tag.out")"
    [ "$bad" = 0 ] && [ "$ran" -ge 1 ] && [ -n "$(kubectl -n team-a logs "$tag-last" 2>/dev/null)" ]
}
node_ready() { kubectl -n "$NS" rollout status ds/varek-node --timeout=240s; }

echo "== 1. $FROM installed, two Deployments under a policy"
say "v1610_upgrade_kind.sh $(TZ=America/Chicago date '+%Y-%m-%d %H:%M %Z'); $(uname -srm); $(if [ "$OCP" = 1 ]; then echo OpenShift; elif [ "$HOST" = 1 ]; then echo host; else echo "$NODE_IMG"; fi); from $FROM to $(sed -n 's/^version: //p' "$ROOT/packaging/helm/varek/Chart.yaml") ($IMAGE); commit $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)"
# the released charts first, each asked for up to six times: the registry not
# answering is not a fault of the upgrade, and nothing below can run without them
for c in varek-crds varek; do
    got=0
    for n in 1 2 3 4 5 6; do
        timeout 90 helm pull "$CHARTS/$c" --version "$FROM" -d "$OUT/charts" > "$OUT/pull-$c.log" 2>&1 && { got=1; break; }
        say "  $c $FROM not downloaded (try $n): $(tail -1 "$OUT/pull-$c.log" | cut -c1-200)"; sleep "$((n * ${PULL_WAIT:-10}))"
    done
    [ "$got" = 1 ] || { echo "v1610_upgrade_kind.sh: $c $FROM could not be downloaded; nothing was tested" >&2; exit 1; }
done
if [ "$HOST" = 1 ]; then
    host_cluster && host_load "$IMAGE" "$ARCHIVE" || exit 1
    IMAGE="$QUAL"
    say "  node: $RT"
elif [ "$OCP" = 1 ]; then
    host_cluster || exit 1
    say "  node: $RT"
    kubectl create namespace "$SHELL_NS" > /dev/null &&
        kubectl label namespace "$SHELL_NS" pod-security.kubernetes.io/enforce=privileged > /dev/null &&
        python3 - "$POD_IMG" <<'EOF' | kubectl apply -f - > "$OUT/node-shell.log" 2>&1 &&
import json, sys
print(json.dumps({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "node-shell", "namespace": "varek-node-shell"}, "spec": {
    "hostPID": True, "restartPolicy": "Never", "volumes": [{"name": "host", "hostPath": {"path": "/"}}],
    "containers": [{"name": "shell", "image": sys.argv[1], "command": ["sleep", "infinity"],
                    "securityContext": {"privileged": True, "runAsUser": 0}, "volumeMounts": [{"name": "host", "mountPath": "/host"}]}]}}))
EOF
        kubectl -n "$SHELL_NS" wait pod/node-shell --for=condition=Ready --timeout=180s >> "$OUT/node-shell.log" 2>&1 && on_node true ||
        { cat "$OUT/node-shell.log"; echo "v1610_upgrade_kind.sh: no way to the node" >&2; exit 1; }
else
    kind delete cluster --name "$CL" > /dev/null 2>&1
    kind create cluster --name "$CL" --image "$NODE_IMG" --wait 300s > "$OUT/kind.log" 2>&1 ||
        { tail -20 "$OUT/kind.log"; echo "v1610_upgrade_kind.sh: the cluster did not start" >&2; exit 1; }
    kind load docker-image "$IMAGE" --name "$CL" > "$OUT/load.log" 2>&1 || { cat "$OUT/load.log"; exit 1; }
fi
kubectl create namespace "$NS" > /dev/null
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=privileged > /dev/null
kubectl create namespace team-a > /dev/null
RTSET=(--set runtime="$CHART_RT") SET=(--set "image.repository=${IMAGE%:*}" --set "image.tag=${IMAGE##*:}") PRIV=()
if [ "$OCP" = 1 ]; then
    REG="${IMAGE%%/*}"
    [[ "$REG" =~ ^[0-9]+\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com$ ]] || { echo "v1610_upgrade_kind.sh: --openshift takes an image in Amazon ECR" >&2; exit 1; }
    # the token goes from aws to kubectl, never to the log
    kubectl -n "$NS" create secret docker-registry varek-image-pull --docker-server="$REG" --docker-username=AWS \
        --docker-password="$(aws ecr get-login-password --region "${BASH_REMATCH[1]}")" > /dev/null || exit 1
    SET+=(--set "imagePullSecrets[0].name=varek-image-pull")
    RTSET+=(--set openshift.enabled=true)
    PRIV=(--set openshift.privileged=true)
    # the service account of the team's pods may use the SCC for supervised ones
    kubectl -n team-a create rolebinding varek-supervised --clusterrole=varek-supervised-scc --serviceaccount=team-a:default > /dev/null
else
    SET+=(--set image.pullPolicy=Never)
fi
crds_up() { helm upgrade varek-crds "$ROOT/packaging/helm/varek-crds" -n "$NS" --reset-then-reuse-values --wait --timeout 4m "${SET[@]}" "$@"; }
no_privileged() {   # OpenShift: FROM's node agent is gone, and the SCC admits no privileged container again
    crds_up --set openshift.privileged=false && [ "$(kubectl get scc varek-node-agent -o jsonpath='{.allowPrivilegedContainer}')" = false ]
}
check "$FROM's CRDs install" helm install varek-crds "$OUT/charts/varek-crds-$FROM.tgz" -n "$NS" --wait --timeout 4m
check "$FROM's chart installs, its pods ready" helm install varek "$OUT/charts/varek-$FROM.tgz" -n "$NS" --wait --timeout 8m \
    --set anchor.enabled=true --set admission.replicas=1 "${RTSET[@]}"
python3 -c 'import json; print(json.dumps({"apiVersion": "varek.dev/v1alpha1", "kind": "VarekPolicy",
    "metadata": {"name": "busybox", "namespace": "team-a"}, "spec": {"policy": """require warden 1.29
allow path /bin/ readonly
allow path /lib/ readonly
allow path /lib64/ readonly
allow path /etc/ld.so.cache readonly
allow path /proc/self/ readonly
allow path /dev/null
allow exec /bin/sh
allow exec /bin/true
allow exec /bin/sleep
"""}}))' > "$OUT/policy.json"
for _ in $(seq 20); do kubectl apply -f "$OUT/policy.json" > "$OUT/policy.out" 2>&1 && break; sleep 3; done
for _ in $(seq 60); do on_node test -s /var/lib/varek/policies/team-a/busybox.policy && break; sleep 2; done
for d in left scaled; do manifest Deployment "$d" | kubectl apply -f - > /dev/null; done
check "both run, each under a live supervisor" supervised
RESTARTS="{.items[*].status.containerStatuses[0].restartCount}"

echo "== 2. the upgrade"
logs from
[ "$LEAVES" = 1 ] && kubectl -n team-a scale deployment scaled --replicas=0 > /dev/null &&
    kubectl -n team-a wait --for=delete pod -l app=scaled --timeout=60s > /dev/null 2>&1
storm up
check "the CRDs' chart upgraded" crds_up "${PRIV[@]}"
check "the chart upgraded, its pods ready" helm upgrade varek "$ROOT/packaging/helm/varek" -n "$NS" --reset-then-reuse-values --wait --timeout 8m "${SET[@]}"
check "the new node agent ready" node_ready
check "... not privileged" sh -c "[ \"\$(kubectl -n $NS get ds varek-node -o jsonpath='{.spec.template.spec.containers[?(@.name==\"node-agent\")].securityContext.privileged}')\" = false ]"
[ "$OCP" = 0 ] || check "... and the SCC then admits no privileged container" no_privileged
if [ "$LEAVES" = 1 ]; then
    kubectl -n team-a rollout restart deployment left > /dev/null
    kubectl -n team-a scale deployment scaled --replicas=1 > /dev/null
    check "one Deployment scaled up again, the other's pods restarted: each under a live supervisor" supervised
else
    check "with nothing done, both run again, each under a live supervisor" supervised
    say "     restarts: $(kubectl -n team-a get pods -l 'app in (left,scaled)' -o jsonpath="$RESTARTS")"
fi
check "no pod created meanwhile ran without a supervisor; one after it ran under one" storm_judged up

echo "== 3. the rollback"
logs new
storm down
[ "$OCP" = 0 ] || check "the SCC admits $FROM's privileged node agent again" crds_up "${PRIV[@]}"
check "the chart rolled back to $FROM, its pods ready" helm rollback varek 1 -n "$NS" --wait --timeout 8m
check "the CRDs' chart rolled back" helm rollback varek-crds 1 -n "$NS" --wait --timeout 4m
check "$FROM's node agent ready" node_ready
check "... its image the released one" sh -c "kubectl -n $NS get ds varek-node -o jsonpath='{.spec.template.spec.containers[*].image}' | grep -q 'ghcr.io/kwdoug63/varek-node'"
check "with nothing done, both run again, each under a live supervisor" supervised
check "no pod created meanwhile ran without a supervisor; one after it ran under one" storm_judged down

echo "== 4. the streams"
kubectl -n team-a delete deployment left scaled --wait=true > /dev/null
kubectl -n team-a wait --for=delete pod -l 'app in (left,scaled)' --timeout=90s > /dev/null 2>&1
sleep 5
kubectl get vareknodekeys -o json > "$OUT/node-keys.json"
streams
judged() {
    python3 - "$OUT" "$HERE" "$LEAVES" <<'EOF'
import glob, json, subprocess, sys
out, here, leaves = sys.argv[1], sys.argv[2], int(sys.argv[3])
ok = open_ = bad = 0
for p in sorted(glob.glob(out + "/streams/*.jsonl")):
    ev = [json.loads(l) for l in open(p) if l.startswith("{")]
    if not ev or ev[0].get("event") != "run_start":
        continue
    if not any(e.get("event") == "run_end" for e in ev):
        open_ += 1
        print("no run_end:", p.rsplit("/", 1)[1], ev[0].get("node", {}).get("pod", {}).get("name"))
        continue
    r = subprocess.run([sys.executable, here + "/tools/varek_audit.py", "--policy", p[:-6] + ".policy", "--checker",
                        here + "/tools/vdp_cert_check", "--node-keys", out + "/node-keys.json",
                        "--anchor", out + "/streams/anchor", p], capture_output=True, text=True)
    if r.returncode:
        bad += 1
        print("refused:", p.rsplit("/", 1)[1], (r.stdout + r.stderr).strip().splitlines()[-1:])
    else:
        ok += 1
print(f"{ok} verified, {bad} refused, {open_} with no run_end")
# FROM 1.60.0: its node agent, stopped, left the one Deployment not scaled
# down and any pod created then
sys.exit(0 if ok >= 4 and not bad and (leaves or not open_) else 1)
EOF
}
check "every stream ends, and the audit verifies each$([ "$LEAVES" = 1 ] && echo " ($FROM's own node agent ended none of its streams)")" judged
judged | tail -6 | sed 's/^/     /' | tee -a "$SUM"

if [ "$LEAVES" = 0 ]; then                       # once is enough
    echo "== 5. the runbook's commands (docs/operations/runbook.md), on this tree's charts"
    check "the CRDs' chart upgraded again" crds_up "${PRIV[@]}"
    check "the chart upgraded again" helm upgrade varek "$ROOT/packaging/helm/varek" -n "$NS" --reset-then-reuse-values --wait --timeout 8m "${SET[@]}"
    check "its node agent ready" node_ready
    [ "$OCP" = 0 ] || check "the SCC admits no privileged container" no_privileged
    manifest Pod runbook | kubectl apply -f - > /dev/null
    check "a pod to ask about, one launch refused, ended" kubectl -n team-a wait pod/runbook --for=jsonpath='{.status.phase}'=Succeeded --timeout=120s
    sleep 3
    if python3 "$HERE/tests/v1610_runbook.py" --team team-a --pod runbook --out "$OUT/runbook" > "$OUT/runbook.txt" 2>&1; then
        pass "every command of the runbook that runs off the node ran, and said what the page says"
    else
        flunk "every command of the runbook that runs off the node ran, and said what the page says"
    fi
    tee -a "$SUM" < "$OUT/runbook.txt"
fi
echo
[ "$fail" = 0 ] && say "v1610_upgrade_kind.sh: PASS" || say "v1610_upgrade_kind.sh: FAIL"
exit "$fail"
