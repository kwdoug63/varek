#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# eks_v1610.sh — v1.61 (D6, D11): the Amazon EKS run from its host, which
# eks-v1610.yaml's stack makes and starts this on, as root. In turn: the
# tools; this checkout built; the node image for both architectures, pushed;
# the cluster's two nodes waited for; a six-minute trial (soak.sh), which
# installs the chart; 100 pods at once and a full node (../v1610_scale.py), on
# each node; the 24 hours (soak.sh).
#
#   eks_v1610.sh --cluster NAME --region REGION --repository URI [--hours 24]
#
# /var/tmp/v1610/STATUS has one line: what it is doing, `DONE: ...`, or
# `FAILED: ...`. /var/tmp/v1610/RESULT.txt has what to report, the account's
# number taken out. A load test that fails is reported, and the 24 hours run
# all the same; a failure before it ends the run. Nothing is removed: deleting
# the stack does that.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V="$(cd "$HERE/../.." && pwd)"
ROOT="$(cd "$V/../.." && pwd)"
W=/var/tmp/v1610
CLUSTER="" REGION="" REPOSITORY="" HOURS=24
while [ $# -gt 0 ]; do
    case "$1" in
        --cluster) CLUSTER="$2"; shift 2 ;;
        --region) REGION="$2"; shift 2 ;;
        --repository) REPOSITORY="$2"; shift 2 ;;
        --hours) HOURS="$2"; shift 2 ;;
        *) echo "eks_v1610.sh: unknown option $1" >&2; exit 2 ;;
    esac
done
if [ -z "$CLUSTER" ] || [ -z "$REGION" ] || [ -z "$REPOSITORY" ]; then
    echo "usage: eks_v1610.sh --cluster NAME --region REGION --repository URI [--hours 24]" >&2; exit 2
fi
mkdir -p "$W"
export HOME="${HOME:-/root}" AWS_PAGER="" AWS_DEFAULT_REGION="$REGION" KUBECONFIG="$W/kubeconfig" PATH="/snap/bin:/usr/local/bin:$PATH"
REGISTRY="${REPOSITORY%%/*}" ACCOUNT="${REPOSITORY%%.*}"
KUBECTL=v1.35.0 HELM=v3.19.0
status() { echo "$(date -u '+%Y-%m-%d %H:%M UTC') $*" > "$W/STATUS"; echo "=== $(date -u '+%H:%M:%S') $*"; }
result() {
    {
        echo "VAREK v1.61 on Amazon EKS, commit $(git -C "$ROOT" rev-parse HEAD)"
        cat "$W/STATUS"
        for f in "$W"/scale-*/summary.txt; do [ -f "$f" ] && { echo; cat "$f"; }; done
        for d in trial soak; do [ -f "$W/$d/report.txt" ] && { echo; echo "--- $d"; cat "$W/$d/report.txt"; }; done
        [ "${1:-0}" = 0 ] || { echo; echo "--- the end of the run's log"; tail -60 "$W/run.log"; }
    } 2>/dev/null | sed "s/$ACCOUNT/ACCOUNT/g" > "$W/RESULT.txt"
}
die() { status "FAILED: $*"; result 1; exit 1; }
again() {                                                # again N SECONDS COMMAND...: up to N times
    local n="$1" s="$2"; shift 2
    for _ in $(seq "$n"); do "$@" && return 0; sleep "$s"; done
    return 1
}
fetch() { again 5 10 curl -fsSL --retry 3 -o "$2" "$1"; }

status "1 of 7: the tools"
export DEBIAN_FRONTEND=noninteractive
again 10 30 apt-get -o DPkg::Lock::Timeout=300 update -q || die "apt-get update"
again 5 30 apt-get -o DPkg::Lock::Timeout=300 install -y -q build-essential libseccomp-dev libssl-dev openssl python3 git curl \
    docker.io docker-buildx || die "the host's packages"
again 5 30 snap install aws-cli --classic || die "the AWS command line"
T="$W/tools"; mkdir -p "$T"
fetch "https://dl.k8s.io/release/$KUBECTL/bin/linux/amd64/kubectl" "$T/kubectl" &&
    fetch "https://dl.k8s.io/release/$KUBECTL/bin/linux/amd64/kubectl.sha256" "$T/kubectl.sha256" &&
    echo "$(cat "$T/kubectl.sha256")  $T/kubectl" | sha256sum -c && install -m 0755 "$T/kubectl" /usr/local/bin/kubectl || die "kubectl"
( cd "$T" && fetch "https://get.helm.sh/helm-$HELM-linux-amd64.tar.gz" "helm-$HELM-linux-amd64.tar.gz" &&
    fetch "https://get.helm.sh/helm-$HELM-linux-amd64.tar.gz.sha256sum" helm.sum && sha256sum -c helm.sum &&
    tar xzf "helm-$HELM-linux-amd64.tar.gz" && install -m 0755 linux-amd64/helm /usr/local/bin/helm ) || die "helm"

status "2 of 7: the tools the run checks with, built"
make -C "$V" all > "$W/make.log" 2>&1 || { tail -20 "$W/make.log"; die "make all"; }

status "3 of 7: the node image, amd64 and arm64, built and pushed (the arm64 half is emulated: up to an hour or so)"
again 5 20 docker run --privileged --rm tonistiigi/binfmt --install arm64 || die "the arm64 emulator"
docker buildx inspect varek > /dev/null 2>&1 || docker buildx create --name varek > /dev/null || die "the builder"
aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY" > /dev/null 2>&1 || die "the image repository's sign-in"
IMAGE="$REPOSITORY:v1610"
# twice: a download that failed costs the build it was in, and what was built is kept
again 2 30 docker buildx build --builder varek --platform linux/amd64,linux/arm64 -f "$ROOT/packaging/container/Containerfile" \
    --target node -t "$IMAGE" --metadata-file "$W/image.json" --push "$ROOT" > "$W/image.log" 2>&1 ||
    { tail -40 "$W/image.log"; die "the node image"; }
DIGEST="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$W/image.json")" || die "the image's digest"

status "4 of 7: the cluster's two nodes"
limit=$((SECONDS + 1800))
ready() {
    aws eks update-kubeconfig --name "$CLUSTER" --kubeconfig "$KUBECONFIG" > /dev/null 2>&1 &&
        [ "$(kubectl --request-timeout=10s get nodes --no-headers 2>"$W/kubectl.err" | grep -cw Ready)" = 2 ] &&
        kubectl --request-timeout=15s -n kube-system rollout status deployment/coredns --timeout=10s > /dev/null 2>&1
}
# by the clock: a cluster that cannot be reached costs each try its time limit
until ready; do
    [ "$SECONDS" -lt "$limit" ] || { tail -3 "$W/kubectl.err"; die "the cluster and its two nodes were not ready in half an hour"; }
    sleep 15
done
kubectl get nodes -L kubernetes.io/arch -o wide
kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" holds "}{.status.allocatable.pods}{" pods\n"}{end}'

SOAK=("$HERE/soak.sh" --image "$IMAGE" --digest "$DIGEST")
status "5 of 7: the six-minute trial"
rm -rf "${W:?}/trial" "${W:?}/soak"
"${SOAK[@]}" --hours 0.1 --interval 3 --short-every 2 --sample 30 --volume-rate 200 --rotate-bytes 4194304 --out "$W/trial" ||
    die "the six-minute trial"
kubectl delete namespace varek-soak varek-soak-svc --wait --timeout=10m || die "the trial's namespaces, to be gone"

scale=""
for node in $(kubectl get nodes -o name | cut -d/ -f2); do
    arch="$(kubectl get node "$node" -o jsonpath='{.status.nodeInfo.architecture}')"
    status "6 of 7: 100 pods at once, and a full node ($arch)"
    if python3 "$V/tests/v1610_scale.py" --node "$node" --out "$W/scale-$arch"; then scale="$scale $arch passed;"
    else scale="$scale $arch FAILED;"; kubectl delete namespace varek-scale --ignore-not-found --wait --timeout=10m; fi
done

status "7 of 7: the 24-hour run ($HOURS h); the load test:$scale"
result
"${SOAK[@]}" --hours "$HOURS" --out "$W/soak"; rc=$?
if [ "$rc" = 0 ] && [[ "$scale" != *FAILED* ]]; then status "DONE: PASS; the load test:$scale the $HOURS-hour run passed"
else status "DONE: FAIL; the load test:$scale the $HOURS-hour run's result $rc"; fi
result "$rc"
