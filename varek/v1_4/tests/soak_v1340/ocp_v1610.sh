#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# ocp_v1610.sh — v1.61's check on OpenShift (the gate of docs/security/
# v1.61-production-readiness.md: the node agent, no longer privileged, under
# its new security context constraint), from its host, which ocp-v1610.yaml's
# stack makes and starts this on, as root. In turn: what the account needs,
# looked at before anything is made; the tools; the node image built and
# pushed; a single-node OpenShift (README.md, section 3); the charts installed
# and a six-minute trial (soak.sh); what the node agent may do, as the kernel
# and OpenShift say it; the last release upgraded to this one and rolled back
# (../v1610_upgrade_kind.sh --openshift); the cluster removed.
#
#   ocp_v1610.sh --region us-east-1 --repository URI --secret NAME [--from 1.60.1]
#   ocp_v1610.sh --remove
#
# NAME is the AWS Secrets Manager secret that holds the Red Hat pull secret,
# which is read into a file of root's, never printed, and deleted with the
# cluster. /var/tmp/v1610-ocp/STATUS has one line: what it is doing,
# `DONE: ...` or `FAILED: ...`; CLUSTER says whether the cluster is there;
# RESULT.txt has what to report, the account's number taken out.
#
# The cluster is removed when every check has passed. When one has not, it
# stays, so that the script, run again, goes on from it; whatever happens, it
# is removed 7 hours after the first start. Deleting the stack before CLUSTER
# says "removed" would leave it behind: the host is what removes it.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V="$(cd "$HERE/../.." && pwd)"
ROOT="$(cd "$V/../.." && pwd)"
W=/var/tmp/v1610-ocp D=/var/tmp/v1610-ocp/cluster
REGION=us-east-1 REPOSITORY="" SECRET="" FROM=1.60.1 REMOVE=0
NAME=varek-sno DOMAIN=soberagents-lab.com            # openshift-sno-install-config.yaml's
while [ $# -gt 0 ]; do
    case "$1" in
        --region) REGION="$2"; shift 2 ;;
        --repository) REPOSITORY="$2"; shift 2 ;;
        --secret) SECRET="$2"; shift 2 ;;
        --from) FROM="$2"; shift 2 ;;
        --remove) REMOVE=1; shift ;;
        *) echo "ocp_v1610.sh: unknown option $1" >&2; exit 2 ;;
    esac
done
if [ "$REMOVE" = 0 ] && { [ -z "$REPOSITORY" ] || [ -z "$SECRET" ]; }; then
    echo "usage: ocp_v1610.sh --region REGION --repository URI --secret NAME [--from X.Y.Z] | --remove" >&2; exit 2
fi
[ "$REGION" = us-east-1 ] || { echo "ocp_v1610.sh: the install config is us-east-1's" >&2; exit 2; }
mkdir -p "$W"; chmod 700 "$W"
export HOME="${HOME:-/root}" AWS_PAGER="" AWS_DEFAULT_REGION="$REGION" KUBECONFIG="$D/auth/kubeconfig" PATH="$W/bin:/snap/bin:/usr/local/bin:$PATH"
REGISTRY="${REPOSITORY%%/*}" ACCOUNT="${REPOSITORY%%.*}"
HELM=v3.19.0 MIRROR=https://mirror.openshift.com/pub/openshift-v4/x86_64/clients/ocp/stable-4.22
status() { echo "$(date -u '+%Y-%m-%d %H:%M UTC') $*" > "$W/STATUS"; echo "=== $(date -u '+%H:%M:%S') $*"; }
cluster() { echo "$(date -u '+%Y-%m-%d %H:%M UTC') $*" > "$W/CLUSTER"; echo "--- the cluster: $*"; }
result() {
    {
        echo "VAREK v1.61 on OpenShift, commit $(git -C "$ROOT" rev-parse HEAD)"
        cat "$W/STATUS"; echo "the cluster: $(cat "$W/CLUSTER")"
        for f in "$W/versions.txt" "$W/checks.txt"; do [ -f "$f" ] && { echo; cat "$f"; }; done
        [ -f "$W/trial/report.txt" ] && { echo; echo "--- the six-minute trial"; cat "$W/trial/report.txt"; }
        [ -f "$W/upgrade/summary.txt" ] && { echo; echo "--- the upgrade and the rollback"; cat "$W/upgrade/summary.txt"; }
        [ "${1:-0}" = 0 ] || { echo; echo "--- the end of the run's log"; tail -80 "$W/run.log"; }
    } 2>/dev/null | sed "s/${ACCOUNT:-no-account}/ACCOUNT/g" > "$W/RESULT.txt"
}
die() {
    status "FAILED: $*"
    result 1; exit 1
}
again() {                                                # again N SECONDS COMMAND...: up to N times
    local n="$1" s="$2"; shift 2
    for _ in $(seq "$n"); do "$@" && return 0; sleep "$s"; done
    return 1
}
fetch() { again 5 10 curl -fsSL --retry 3 -o "$2" "$1"; }
# openshift-install says the cluster's password at its end
said() { grep -vi password "$D/.openshift_install.log" 2>/dev/null | tail -"${1:-25}" | cut -c1-400; }

# What is left of the cluster in the account, a line each. Not what AWS still
# lists for a while after it is gone (a terminated instance, a deleted NAT gateway)
left_behind() {
    local tag="Name=tag-key,Values=kubernetes.io/cluster/$1"
    # shellcheck disable=SC2016
    aws ec2 describe-instances --filters "$tag" Name=instance-state-name,Values=pending,running,stopping,stopped \
        --query "Reservations[].Instances[].['instance',InstanceId]" --output text
    aws ec2 describe-nat-gateways --filter "$tag" Name=state,Values=pending,available --query "NatGateways[].['NAT gateway',NatGatewayId]" --output text
    aws ec2 describe-addresses --filters "$tag" --query "Addresses[].['address',AllocationId]" --output text
    aws ec2 describe-volumes --filters "$tag" --query "Volumes[].['volume',VolumeId]" --output text
    aws ec2 describe-vpcs --filters "$tag" --query "Vpcs[].['VPC',VpcId]" --output text
    aws route53 list-hosted-zones --query "HostedZones[?Name=='$NAME.$DOMAIN.'].['hosted zone',Id]" --output text
    aws s3api list-buckets --query "Buckets[?starts_with(Name,'$NAME')].['bucket',Name]" --output text
    aws iam list-roles --query "Roles[?starts_with(RoleName,'$NAME')].['role',RoleName]" --output text
    aws cloudfront list-distributions --query "DistributionList.Items[?contains(Comment,'$NAME') || Origins.Items[?contains(DomainName,'$NAME')]].['CloudFront',Id]" --output text | grep -v '^None$'
}
remove() {
    local infra rc=0 left
    infra="$(cat "$W/infra" 2>/dev/null)"
    cluster "being removed"
    if [ -f "$D/metadata.json" ]; then
        again 2 30 timeout 60m openshift-install destroy cluster --dir "$D" --log-level info > "$W/destroy.log" 2>&1 || rc=1
    fi
    if [ -x "$W/ocp/ccoctl" ]; then
        again 4 120 timeout 30m "$W/ocp/ccoctl" aws delete --name "$NAME" --region "$REGION" > "$W/ccoctl-delete.log" 2>&1 || rc=1
    fi
    left="$(left_behind "${infra:-$NAME-none}" 2> "$W/left.err")"
    [ -s "$W/left.err" ] && { cat "$W/left.err"; rc=1; }
    if [ "$rc" = 0 ] && [ -z "$left" ]; then
        rm -rf "${D:?}" "${W:?}/ocp" "$W/pull-secret.json" "$D-install-config.yaml.keep"
        cluster "removed, nothing of it left in the account"
        systemctl stop varek-ocp-remove.timer 2>/dev/null
    else
        cluster "NOT WHOLLY REMOVED: $(tr '\t\n' ' ;' <<< "$left" | cut -c1-500) (--remove tries again)"
        rc=1
    fi
    return "$rc"
}
if [ "$REMOVE" = 1 ]; then                               # the timer's, or by hand
    ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
    systemctl stop varek-ocp 2>/dev/null
    grep -q 'DONE\|FAILED' "$W/STATUS" 2>/dev/null || status "FAILED: not finished when the cluster was removed"
    remove; rc=$?
    result 1; exit "$rc"
fi

status "1 of 7: the tools"
export DEBIAN_FRONTEND=noninteractive
[ -s "$W/CLUSTER" ] || cluster "none yet"
again 10 30 apt-get -o DPkg::Lock::Timeout=300 update -q || die "apt-get update"
again 5 30 apt-get -o DPkg::Lock::Timeout=300 install -y -q build-essential libseccomp-dev libssl-dev openssl openssh-client python3 git curl \
    docker.io docker-buildx || die "the host's packages"
again 5 30 snap install aws-cli --classic || die "the AWS command line"
T="$W/tools"; mkdir -p "$T" "$W/bin"
( cd "$T" && fetch "$MIRROR/sha256sum.txt" ocp.sum && fetch "$MIRROR/openshift-install-linux.tar.gz" openshift-install-linux.tar.gz &&
    fetch "$MIRROR/openshift-client-linux.tar.gz" openshift-client-linux.tar.gz &&
    grep -E ' (openshift-install-linux|openshift-client-linux)\.tar\.gz$' ocp.sum > ocp.two && [ "$(wc -l < ocp.two)" = 2 ] && sha256sum -c ocp.two &&
    tar xzf openshift-install-linux.tar.gz -C "$W/bin" openshift-install && tar xzf openshift-client-linux.tar.gz -C "$W/bin" oc kubectl ) ||
    die "openshift-install, oc and kubectl"
( cd "$T" && fetch "https://get.helm.sh/helm-$HELM-linux-amd64.tar.gz" "helm-$HELM-linux-amd64.tar.gz" &&
    fetch "https://get.helm.sh/helm-$HELM-linux-amd64.tar.gz.sha256sum" helm.sum && sha256sum -c helm.sum &&
    tar xzf "helm-$HELM-linux-amd64.tar.gz" && install -m 0755 linux-amd64/helm "$W/bin/helm" ) || die "helm"

UP=0; [ -f "$KUBECONFIG" ] && kubectl --request-timeout=20s get nodes > /dev/null 2>&1 && UP=1
if [ "$UP" = 0 ]; then
    status "2 of 7: what the account needs"
    bad=""
    [ -e "$D" ] && bad="$bad a cluster made before is there and does not answer (--remove first);"
    ( umask 077; aws secretsmanager get-secret-value --secret-id "$SECRET" --query SecretString --output text > "$W/pull-secret.json" ) 2> "$W/secret.err" ||
        bad="$bad the secret $SECRET could not be read;"
    python3 -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1]))["auths"] else 1)' "$W/pull-secret.json" 2>/dev/null ||
        bad="$bad the secret $SECRET is not a Red Hat pull secret (JSON with \"auths\");"
    zones="$(aws route53 list-hosted-zones --query "length(HostedZones[?Name=='$DOMAIN.' && Config.PrivateZone==\`false\`])" --output text)"
    [ "$zones" = 1 ] || bad="$bad the account has ${zones:-no} public hosted zones for $DOMAIN, not one;"
    for l in "VPCs|ec2 describe-vpcs|Vpcs" "Elastic IPs|ec2 describe-addresses|Addresses"; do      # quotas: 5 of each
        IFS='|' read -r what call field <<< "$l"
        # shellcheck disable=SC2086
        n="$(aws $call --query "length($field)" --output text)"
        [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -le 4 ] || bad="$bad ${n:-an unknown number of} $what in the region, and the quota is 5;"
    done
    old="$(left_behind "$NAME-none" 2>/dev/null)"
    [ -z "$old" ] || bad="$bad left from a cluster of the same name: $(tr '\t\n' ' ;' <<< "$old" | cut -c1-300)"
    [ -z "$bad" ] || die "nothing was made:$bad"
fi
make -C "$V" all > "$W/make.log" 2>&1 || { tail -20 "$W/make.log"; die "make all"; }

status "3 of 7: the node image, built and pushed"
docker buildx inspect varek > /dev/null 2>&1 || docker buildx create --name varek > /dev/null || die "the builder"
aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY" > /dev/null 2>&1 || die "the image repository's sign-in"
# (the commit's own tag: a node that has an image does not look for another of its name)
IMAGE="$REPOSITORY:$(git -C "$ROOT" rev-parse --short=12 HEAD)"
again 2 30 docker buildx build --builder varek --platform linux/amd64 --provenance=false -f "$ROOT/packaging/container/Containerfile" \
    --target node -t "$IMAGE" --metadata-file "$W/image.json" --push "$ROOT" > "$W/image.log" 2>&1 ||
    { tail -40 "$W/image.log"; die "the node image"; }
DIGEST="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$W/image.json")" || die "the image's digest"

if [ "$UP" = 0 ]; then
    status "4 of 7: single-node OpenShift, made (about an hour)"
    # removed by itself, whatever becomes of this run
    systemctl is-active --quiet varek-ocp-remove.timer ||
        systemd-run --collect --unit=varek-ocp-remove --on-active=7h --setenv=HOME=/root --property=StandardOutput=append:"$W/run.log" \
            --property=StandardError=append:"$W/run.log" "$HERE/ocp_v1610.sh" --remove || die "the timer that removes the cluster"
    O="$W/ocp"; rm -rf "${O:?}" "$W/infra"; mkdir -p "$O"
    RELEASE="$(openshift-install version | awk '/^release image/ {print $3}')"
    [ -f "$W/ssh" ] || ssh-keygen -q -t ed25519 -N '' -f "$W/ssh"
    oc adm release extract --command=ccoctl --registry-config "$W/pull-secret.json" --to "$O" "$RELEASE" > "$W/ccoctl.log" 2>&1 && chmod +x "$O/ccoctl" &&
        python3 "$HERE/openshift_sno_config.py" --manual --pull-secret "$W/pull-secret.json" --ssh-key "$W/ssh.pub" --dir "$D" &&
        rm -f "$D-install-config.yaml.keep" &&
        oc adm release extract --credentials-requests --included --install-config "$D/install-config.yaml" --registry-config "$W/pull-secret.json" \
            --to "$O/credreqs" "$RELEASE" >> "$W/ccoctl.log" 2>&1 || { tail -5 "$W/ccoctl.log"; rm -rf "${D:?}"; die "the release's ccoctl and credentials requests"; }
    cluster "being made; removed by itself before $(date -u -d '+8 hours' '+%H:%M UTC')"
    "$O/ccoctl" aws create-all --name "$NAME" --region "$REGION" --credentials-requests-dir "$O/credreqs" --output-dir "$O/out" \
        --create-private-s3-bucket > "$W/ccoctl-create.log" 2>&1 || { tail -5 "$W/ccoctl-create.log"; remove; die "the cluster's roles (ccoctl)"; }
    openshift-install create manifests --dir "$D" > "$W/manifests.log" 2>&1 && cp "$O"/out/manifests/* "$D/manifests/" && cp -a "$O/out/tls" "$D/" &&
        cp "$HERE/openshift-nri-master.yaml" "$D/openshift/99-master-varek-nri.yaml" || { tail -5 "$W/manifests.log"; remove; die "the cluster's manifests"; }
    # (its output ends with the cluster's password: a file of root's)
    ( umask 077; timeout 100m openshift-install create cluster --dir "$D" --log-level info > "$W/create.out" 2>&1 ) ||
        timeout 60m openshift-install wait-for install-complete --dir "$D" >> "$W/create.out" 2>&1; rc=$?
    python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["infraID"])' "$D/metadata.json" > "$W/infra"
    [ "$rc" = 0 ] || { said 40; remove; die "the cluster was not made"; }
fi
cluster "up; removed when every check has passed, or by itself 7 hours after it was begun"
oc adm wait-for-stable-cluster --minimum-stable-period=1m --timeout=20m > "$W/stable.log" 2>&1 || tail -3 "$W/stable.log"
NODE="$(kubectl get nodes -o name | head -1 | cut -d/ -f2)"
{
    echo "OpenShift $(oc get clusterversion version -o jsonpath='{.status.desired.version}'), $(kubectl get node "$NODE" -o jsonpath='{.status.nodeInfo.containerRuntimeVersion}, {.status.nodeInfo.kubeletVersion}, {.status.nodeInfo.osImage}, {.status.nodeInfo.kernelVersion} {.status.nodeInfo.architecture}')"
} | tee "$W/versions.txt"

status "5 of 7: the charts installed, and the six-minute trial"
: > "$W/checks.txt"; fail=""
check() {                                                # check WORDS WANTED GOT
    if [ "$2" = "$3" ]; then echo "  PASS   $1: $3"; else echo "  FAIL   $1: ${3:-nothing}, not $2"; fi | tee -a "$W/checks.txt"
    [ "$2" = "$3" ] || fail="$fail $1;"
}
clean() {                                                # the charts and what they leave, as the runbook removes them
    local ns
    for ns in varek-soak varek-soak-svc team-a; do kubectl delete namespace "$ns" --ignore-not-found --wait --timeout=10m || return 1; done
    helm status varek -n varek-system > /dev/null 2>&1 && { helm uninstall varek -n varek-system --wait --timeout 5m || return 1; }
    helm status varek-crds -n varek-system > /dev/null 2>&1 && { helm uninstall varek-crds -n varek-system --wait --timeout 5m || return 1; }
    kubectl delete crd varekpolicies.varek.dev varekplans.varek.dev varekgrants.varek.dev varekcredentials.varek.dev vareknodekeys.varek.dev --ignore-not-found --timeout=2m || return 1
    kubectl delete namespace varek-system --ignore-not-found --wait --timeout=5m || return 1
    oc debug "node/$NODE" --quiet -- chroot /host rm -rf /var/log/varek /var/lib/varek /opt/varek /run/varek /run/varek-node /run/varek-approve \
        /var/lib/kubelet/seccomp/varek > "$W/debug.log" 2>&1 || { tail -5 "$W/debug.log"; return 1; }
}
clean || die "the node was not clean to begin with"
rm -rf "${W:?}/trial" "${W:?}/upgrade"
if "$HERE/soak.sh" --openshift --ecr-pull-secret --image "$IMAGE" --digest "$DIGEST" --hours 0.1 --interval 3 --short-every 2 --sample 30 \
    --volume-rate 200 --rotate-bytes 4194304 --out "$W/trial"; then echo "  PASS   the six-minute trial" | tee -a "$W/checks.txt"
else echo "  FAIL   the six-minute trial" | tee -a "$W/checks.txt"; fail="$fail the six-minute trial;"; fi
NS=varek-system
check "the constraint OpenShift ran the node agent under" varek-node-agent \
    "$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=node -o jsonpath='{.items[0].metadata.annotations.openshift\.io/scc}')"
check "a privileged container admitted by it" false "$(kubectl get scc varek-node-agent -o jsonpath='{.allowPrivilegedContainer}')"
check "the node agent privileged" false \
    "$(kubectl -n "$NS" get ds varek-node -o jsonpath='{.spec.template.spec.containers[?(@.name=="node-agent")].securityContext.privileged}')"
check "its capabilities and seccomp mode, by the kernel" "CapPrm: 00000000002c05e4 CapEff: 00000000002c05e4 CapBnd: 00000000002c05e4 Seccomp: 2" \
    "$(kubectl -n "$NS" exec ds/varek-node -c node-agent -- sh -c 'grep -E "^(CapPrm|CapEff|CapBnd|Seccomp):" /proc/self/status' | tr -s '\t\n' '  ' | sed 's/ $//')"
check "the constraint a supervised pod ran under" varek-supervised \
    "$(kubectl -n varek-soak get pod -l soak=short -o jsonpath='{.items[0].metadata.annotations.openshift\.io/scc}')"
helm test varek -n "$NS" --timeout 3m > "$W/helm-test.log" 2>&1; check "helm test varek, its exit status" 0 "$?"
kubectl get pods -A -o wide > "$W/pods.txt" 2>&1

status "6 of 7: v$FROM upgraded to this tree, and rolled back"
if clean; then
    if "$V/tests/v1610_upgrade_kind.sh" --openshift --image "$IMAGE" --from "$FROM" --out "$W/upgrade"; then echo "  PASS   the upgrade and the rollback" | tee -a "$W/checks.txt"
    else echo "  FAIL   the upgrade and the rollback" | tee -a "$W/checks.txt"; fail="$fail the upgrade and the rollback;"; fi
else echo "  FAIL   VAREK removed from the cluster" | tee -a "$W/checks.txt"; fail="$fail VAREK removed from the cluster;"; fi

if [ -n "$fail" ]; then status "FAILED:$fail"; result 1; exit 1; fi
status "7 of 7: every check passed; the cluster is being removed"
if remove; then status "DONE: PASS; the cluster is removed"; result
else status "DONE: PASS, but the cluster is NOT WHOLLY REMOVED"; result 1; fi
