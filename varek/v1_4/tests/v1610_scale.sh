#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# v1610_scale.sh — v1.61 (D6, docs/security/v1.61-production-readiness.md):
# VAREK's chart on a one-node cluster, then 100 supervised pods created at
# once, and the node filled to its 110 (the kubelet's default), judged and
# measured by v1610_scale.py.
#
#   varek/v1_4/tests/v1610_scale.sh --image IMAGE [--burst 100] [--out DIR] [--keep] [--node-image IMG]
#   varek/v1_4/tests/v1610_scale.sh --host --image IMAGE --archive FILE [--burst 100] [--out DIR]
#
# The first makes a kind cluster; --host is for node_cluster.sh's on this
# host (CRI-O or containerd), FILE being `docker save IMAGE`. On a cluster
# that has the chart already (Amazon EKS), run v1610_scale.py itself.
#
# Needs docker and kind (or --host's cluster), kubectl, helm, python3, and
# tools/vdp_cert_check built. CI: .github/workflows/scale.yml.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT=/var/tmp/varek-scale KEEP=0 IMAGE="" ARCHIVE="" HOST=0 BURST=100 NODE_IMG=kindest/node:v1.37.0
USAGE="usage: v1610_scale.sh [--host --archive FILE] --image IMAGE [--burst N] [--out DIR] [--keep] [--node-image IMG]"
while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE="$2"; shift 2 ;;
        --archive) ARCHIVE="$2"; shift 2 ;;
        --host) HOST=1; shift ;;
        --burst) BURST="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --node-image) NODE_IMG="$2"; shift 2 ;;
        *) echo "$USAGE" >&2; exit 2 ;;
    esac
done
[ -n "$IMAGE" ] || { echo "$USAGE" >&2; exit 2; }
[ "$HOST" = 0 ] || [ -s "$ARCHIVE" ] || { echo "v1610_scale.sh: --host needs --archive FILE (docker save IMAGE)" >&2; exit 2; }
NEED="kubectl helm python3"; [ "$HOST" = 1 ] || NEED="$NEED docker kind"
for t in $NEED; do command -v "$t" > /dev/null || { echo "v1610_scale.sh: $t is needed" >&2; exit 2; }; done
[ -x "$HERE/tools/vdp_cert_check" ] ||
    { echo "v1610_scale.sh: build the tools first (make -C varek/v1_4 tools/vdp_cert_check)" >&2; exit 2; }
# N, on_node, host_cluster and host_load: k8s_node.sh
# shellcheck disable=SC2034
CL=varek-scale N=varek-scale-control-plane NS=varek-system CHART_RT=containerd QUAL="$IMAGE"
# shellcheck source=varek/v1_4/tests/k8s_node.sh
. "$HERE/tests/k8s_node.sh"
rm -rf "${OUT:?}"; mkdir -p "$OUT"
cleanup() {
    for c in node-agent plugin exporter; do kubectl -n "$NS" logs ds/varek-node -c "$c" > "$OUT/$c.log" 2>&1; done
    kubectl get pods -A -o wide > "$OUT/pods.txt" 2>&1
    if [ "${rc:-1}" != 0 ]; then
        grep -v ' Running \| Succeeded \| Completed ' "$OUT/pods.txt" | head -40
        kubectl -n "$NS" describe pods > "$OUT/varek-pods.txt" 2>&1
        for c in node-agent plugin; do echo "== $c, its end"; tail -40 "$OUT/$c.log" | cut -c1-300; done
        echo "== the node's kernel"; on_node dmesg 2>/dev/null | grep -iE 'oom|killed process|segfault' | tail -10
        [ "$HOST" = 0 ] || sudo journalctl -u crio -u containerd -u kubelet --since "-30 min" --no-pager 2>/dev/null |
            grep -iE 'level=(error|warn)|seccomp|notif|nri' | tail -40 | cut -c1-400
    fi
    [ "$KEEP" = 1 ] || [ "$HOST" = 1 ] || kind delete cluster --name "$CL" > /dev/null 2>&1
}
trap cleanup EXIT

if [ "$HOST" = 1 ]; then
    host_cluster && host_load "$IMAGE" "$ARCHIVE" || exit 1
else
    kind delete cluster --name "$CL" > /dev/null 2>&1
    kind create cluster --name "$CL" --image "$NODE_IMG" --wait 300s > "$OUT/kind.log" 2>&1 ||
        { tail -20 "$OUT/kind.log"; echo "v1610_scale.sh: the cluster did not start" >&2; exit 1; }
    kind load docker-image "$IMAGE" --name "$CL" > "$OUT/load.log" 2>&1 || { cat "$OUT/load.log"; exit 1; }
fi
kubectl create namespace "$NS" > /dev/null
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=privileged > /dev/null
SET=(--set "image.repository=${QUAL%:*}" --set "image.tag=${QUAL##*:}" --set image.pullPolicy=Never)
helm install varek-crds "$ROOT/packaging/helm/varek-crds" -n "$NS" --wait --timeout 4m "${SET[@]}" > "$OUT/helm-crds.log" 2>&1 ||
    { cat "$OUT/helm-crds.log"; exit 1; }
helm install varek "$ROOT/packaging/helm/varek" -n "$NS" --wait --timeout 8m "${SET[@]}" --set admission.replicas=1 \
    --set runtime="$CHART_RT" > "$OUT/helm.log" 2>&1 || { cat "$OUT/helm.log"; exit 1; }
# helm's --wait is content with one node's pod missing (the chart's
# maxUnavailable), which on a cluster of one node is all of them
kubectl -n "$NS" rollout status ds/varek-node --timeout=5m > "$OUT/rollout.log" 2>&1 || { cat "$OUT/rollout.log"; exit 1; }
python3 "$HERE/tests/v1610_scale.py" --burst "$BURST" --out "$OUT"; rc=$?
exit "$rc"
