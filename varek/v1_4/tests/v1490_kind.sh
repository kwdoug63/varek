#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# v1490_kind.sh — v1.49 step 4c (docs/security/v1.49-hardware-roots.md): the
# Helm chart's node agent signing with a key held in a token on the node, on
# a one-node kind cluster:
#   1. a SoftHSM2 token on the node: its module and softhsm2-util AlmaLinux
#      9's (the node image's build base: UBI 9, the image's base, carries
#      neither), the token made and a P-384 key made in it by the node
#      image's own varek_keygen --pkcs11, through the image's pkcs11
#      provider; the token's module, its configuration and its store put on
#      the node, apart, as an operator's would be;
#   2. the chart installed with signing.nodeKey.device (the key's pkcs11:
#      URI, the PIN a Secret's, the module's and the configuration's
#      directories mounted read-only, the store's writable, SOFTHSM2_CONF)
#      and signing.requireHardwareKey: the node agent signs with the token's
#      key, writes its public key, the plugin publishes it as the node's
#      VarekNodeKey, and no key file is made;
#   3. a supervised pod: its stream's run_start names the token (store
#      pkcs11, the provider's and the token's modules, hardware_required),
#      every checkpoint signed off the decision path (checkpoint_sig), and
#      the audit, with --require-hardware-key and the cluster's VarekNodeKey
#      list, PASS;
#   4. the PIN's Secret changed to a wrong PIN, the node agent restarted: it
#      refuses to start, says why, logs no PIN, and makes no key file.
#
#   varek/v1_4/tests/v1490_kind.sh --image IMAGE [--out DIR] [--keep] [--node-image kindest/node:TAG]
#
# IMAGE is the node image (packaging/container/Containerfile --target node),
# built where this runs. Needs docker, kind, kubectl, helm, python3 and this
# checkout's tools/vdp_cert_check (make all). The summary is DIR/summary.txt
# (default /var/tmp/varek-kind-hw); the logs are beside it. CI:
# .github/workflows/kubernetes.yml (hardware-key).
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT=/var/tmp/varek-kind-hw KEEP=0 IMAGE="" NODE_IMG=kindest/node:v1.37.0
while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --node-image) NODE_IMG="$2"; shift 2 ;;
        *) echo "v1490_kind.sh: unknown option $1" >&2; exit 2 ;;
    esac
done
[ -n "$IMAGE" ] || { echo "usage: v1490_kind.sh --image IMAGE [--out DIR] [--keep] [--node-image IMG]" >&2; exit 2; }
for t in docker kind kubectl helm python3; do
    command -v "$t" > /dev/null || { echo "v1490_kind.sh: $t is needed" >&2; exit 2; }
done
[ -x "$HERE/tools/vdp_cert_check" ] ||
    { echo "v1490_kind.sh: build the tools first (make -C varek/v1_4 all)" >&2; exit 2; }
CL=varek-hw N=varek-hw-control-plane NS=varek-system
POD_IMG=mirror.gcr.io/library/busybox:1.36
# the build stage's base, as the Containerfile pins it
ALMA="$(sed -n 's/^ARG BUILD_BASE=//p' "$ROOT/packaging/container/Containerfile")"
TK=/opt/varek-token     # the token on the node: lib/ (its module), etc/ (its configuration), tokens/ (its store)
URI="pkcs11:token=varek-node;object=node-key;type=private?module-path=$TK/lib/libsofthsm2.so"
# varek_keygen's: the key made under the token's label and the object's, its PIN a file
KURI="pkcs11:token=varek-node;object=node-key?module-path=$TK/lib/libsofthsm2.so&pin-source=file:/run/pin"
rm -rf "$OUT"; mkdir -p "$OUT"
SUM="$OUT/summary.txt" fail=0
say() { echo "$*" | tee -a "$SUM"; }
pass() { say "  PASS   $1"; }
flunk() { say "  FAIL   $1"; fail=1; }
check() { local d="$1"; shift; if "$@" > /dev/null 2>&1; then pass "$d"; else flunk "$d"; fi; }
on_node() { docker exec "$N" "$@"; }
agent_log() { kubectl -n "$NS" logs ds/varek-node -c node-agent "$@" > "$OUT/node-agent.log" 2>&1; }
cleanup() {
    agent_log
    kubectl -n "$NS" logs ds/varek-node -c plugin > "$OUT/plugin.log" 2>&1
    if [ "$fail" != 0 ]; then
        for l in "$OUT/softhsm-install.log" "$OUT/keygen.log" "$OUT/node-agent.log" "$OUT/plugin.log" "$OUT/agent.log"; do
            [ -s "$l" ] && { echo "== ${l##*/}, its end"; tail -30 "$l"; }
        done
        kubectl get pods -A -o wide 2>&1 | tail -20
    fi
    [ "$KEEP" = 1 ] || kind delete cluster --name "$CL" > /dev/null 2>&1
    # the token's copy (root's) and the test's PINs: not left in the logs' directory
    docker run --rm --network none -v "$OUT:/o" --entrypoint /bin/rm "$IMAGE" -rf /o/token > /dev/null 2>&1
    rm -f "$OUT/pin" "$OUT/so-pin"
}
trap cleanup EXIT

echo "== 1. a SoftHSM2 token, its key made in it by the node image's varek_keygen"
say "v1490_kind.sh $(TZ=America/Chicago date '+%Y-%m-%d %H:%M %Z'); $(uname -sr); kind $(kind version | cut -d' ' -f2); $NODE_IMG; image $IMAGE; commit $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)"
T="$OUT/token"
mkdir -p "$T/lib" "$T/bin" "$T/etc" "$T/tokens"
ok=0
for i in 1 2 3; do
    docker run --rm -v "$T:/o" "$ALMA" sh -c \
        'dnf -y -q install softhsm > /dev/null && cp -L /usr/lib64/pkcs11/libsofthsm2.so /o/lib/ && cp /usr/bin/softhsm2-util /o/bin/' \
        > "$OUT/softhsm-install.log" 2>&1 && { ok=1; break; }
    sleep $((i * 15))
done
check "SoftHSM2's module and softhsm2-util, AlmaLinux 9's ($ALMA)" test "$ok" = 1 -a -s "$T/lib/libsofthsm2.so"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$TK" > "$T/etc/softhsm2.conf"
PIN="$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
SOPIN="$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
printf '%s' "$PIN" > "$OUT/pin"; printf '%s' "$SOPIN" > "$OUT/so-pin"; chmod 600 "$OUT/pin" "$OUT/so-pin"
# in the node image: the token made, then the key made in it through the
# image's pkcs11 provider (its PIN a file, outside the token's directories)
# (each PIN copied to a file of root's, 0600, as varek_keygen requires of it)
docker run --rm --network none -v "$T:$TK" -v "$OUT/pin:/in/pin:ro" -v "$OUT/so-pin:/in/so-pin:ro" \
    -e SOFTHSM2_CONF="$TK/etc/softhsm2.conf" --entrypoint /bin/sh "$IMAGE" -c \
    "install -m 0600 /in/pin /run/pin && install -m 0600 /in/so-pin /run/so-pin &&
     $TK/bin/softhsm2-util --module $TK/lib/libsofthsm2.so --init-token --free --label varek-node --pin \"\$(cat /run/pin)\" --so-pin \"\$(cat /run/so-pin)\" > /dev/null &&
     /opt/varek/tools/varek_keygen --pkcs11 '$KURI' $TK/node-key.pub" \
    > "$OUT/keygen.log" 2>&1
KPUB="$(cat "$T/node-key.pub" 2>/dev/null)"
say "     token's key: $KPUB"
check "a P-384 key made in the token by the node image's varek_keygen --pkcs11 (its public key written; nothing else)" \
    python3 -c 'import re, sys; sys.exit(0 if re.fullmatch("04[0-9a-f]{192}", sys.argv[1]) else 1)' "$KPUB"
if [ -z "$KPUB" ]; then
    say "     keygen: $(tail -5 "$OUT/keygen.log" | tr '\n' ' ' | cut -c1-600)"
    docker run --rm --network none -v "$T:$TK" --entrypoint /bin/sh "$IMAGE" -c \
        "ldd $TK/lib/libsofthsm2.so $TK/bin/softhsm2-util | grep -E 'not found|:\$'; ls -lR $TK/tokens | head -20" 2>&1 | sed 's/^/     /' | tee -a "$SUM"
fi
rm -f "$T/node-key.pub"
rm -rf "$T/bin"    # the node holds the token's module, configuration and store, nothing else of it

echo "== 2. the chart, its node agent's key the token's"
kind delete cluster --name "$CL" > /dev/null 2>&1
kind create cluster --name "$CL" --image "$NODE_IMG" --wait 300s > "$OUT/kind.log" 2>&1 ||
    { tail -20 "$OUT/kind.log"; echo "v1490_kind.sh: the cluster did not start" >&2; exit 1; }
kind load docker-image "$IMAGE" --name "$CL" > "$OUT/load.log" 2>&1 || { cat "$OUT/load.log"; exit 1; }
# (through a container: the token's store is root's, 0700, which docker cp, as
# this user, cannot read)
on_node mkdir -p "$TK"
docker run --rm --network none -v "$T:/t:ro" --entrypoint python3 "$IMAGE" -c \
    'import sys, tarfile; t = tarfile.open(fileobj=sys.stdout.buffer, mode="w|"); t.add("/t", arcname="."); t.close()' |
    docker exec -i "$N" tar -C "$TK" -xf -
on_node sh -c "chown -R 0:0 $TK && chmod -R go-rwx $TK/tokens"
check "the token on the node: its module ($TK/lib), configuration ($TK/etc) and store ($TK/tokens, the key's objects in it), root's" \
    sh -c "docker exec $N test -s $TK/lib/libsofthsm2.so -a -s $TK/etc/softhsm2.conf && [ -n \"\$(docker exec $N find $TK/tokens -name '*.object')\" ]"
REPO="${IMAGE%:*}" TAG="${IMAGE##*:}"
[ "$REPO" = "$IMAGE" ] && TAG=latest
kubectl create namespace "$NS" > /dev/null
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=privileged > /dev/null
kubectl -n "$NS" create secret generic node-key-pin --from-file=pin="$OUT/pin" > /dev/null
check "the CRDs install (the varek-crds chart)" \
    helm install varek-crds "$ROOT/packaging/helm/varek-crds" -n "$NS" --wait --timeout 2m \
    --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy=Never
check "the chart installs, its node agent's key the token's (signing.nodeKey.device, signing.requireHardwareKey)" \
    helm install varek "$ROOT/packaging/helm/varek" -n "$NS" --wait --timeout 6m \
    --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy=Never \
    --set admission.replicas=1 --set signing.checkpointEvery=8 \
    --set-string "signing.nodeKey.device.pkcs11=$URI" --set signing.nodeKey.device.pinSecret=node-key-pin \
    --set "signing.nodeKey.device.hostPaths[0].path=$TK/lib" \
    --set "signing.nodeKey.device.hostPaths[1].path=$TK/etc" \
    --set "signing.nodeKey.device.hostPaths[2].path=$TK/tokens" \
    --set "signing.nodeKey.device.hostPaths[2].readOnly=false" \
    --set "signing.nodeKey.device.env[0].name=SOFTHSM2_CONF" \
    --set "signing.nodeKey.device.env[0].value=$TK/etc/softhsm2.conf" \
    --set signing.requireHardwareKey=true
NODE="$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')"
keys_of() {   # FILE: the cluster's VarekNodeKey list into FILE; how many it holds for the node
    kubectl get vareknodekeys -o json > "$1" 2>/dev/null
    python3 -c 'import json,sys; print(sum(1 for i in json.load(open(sys.argv[1]))["items"] if i["spec"]["node"] == sys.argv[2]))' "$1" "$NODE" 2>/dev/null
}
for _ in $(seq 60); do [ "$(keys_of "$OUT/node-keys.json")" = 1 ] && break; sleep 2; done
NKPUB="$(on_node cat /var/lib/varek/key-pub/node.key.pub 2>/dev/null)"
agent_log
say "     node agent: $(grep -m1 "the node's key" "$OUT/node-agent.log")"
check "the node agent signs with the token's key: its public key written, the token's" test -n "$NKPUB" -a "$NKPUB" = "$KPUB"
check "... and it says so (held in a PKCS#11 token; the URI not logged)" \
    grep -qF "signing with the node's key pkcs11:... (node $NODE, public key $KPUB, held in a PKCS#11 token)" "$OUT/node-agent.log"
check "the plugin publishes it: the node's VarekNodeKey, its key the token's" \
    python3 -c 'import json, sys
items = [i for i in json.load(open(sys.argv[1]))["items"] if i["spec"]["node"] == sys.argv[2]]
sys.exit(0 if len(items) == 1 and items[0]["spec"]["publicKey"] == sys.argv[3] else 1)' "$OUT/node-keys.json" "$NODE" "$KPUB"
check "no key file made in the node's key directory" sh -c "[ -z \"\$(docker exec $N ls -A /var/lib/varek/key)\" ]"
check "the PIN is in no log" sh -c "! grep -qF '$PIN' '$OUT/node-agent.log' '$OUT/plugin.log' 2> /dev/null"

echo "== 3. a supervised pod, its stream signed by the token"
kubectl create namespace team-a > /dev/null
kubectl label namespace team-a pod-security.kubernetes.io/enforce=restricted > /dev/null
POLICY='require warden 1.29
allow path /bin/ readonly
allow path /lib/ readonly
allow path /lib64/ readonly
allow path /etc/ld.so.cache readonly
allow path /etc/hostname readonly
allow path /proc/self/ readonly
allow path /dev/null
allow exec /bin/sh
allow exec /bin/cat'
# enough reads for several checkpoints (signing.checkpointEvery=8)
AGENT='i=0; n=0
while [ $i -lt 40 ]; do (exec /bin/cat /etc/hostname) > /dev/null 2>&1 && n=$((n + 1)); i=$((i + 1)); done
echo "reads: $n"'
python3 - "$POLICY" "$AGENT" "$POD_IMG" > "$OUT/agent.json" <<'EOF'
import json, sys
pol, agent, img = sys.argv[1:]
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "varek.dev/v1alpha1", "kind": "VarekPolicy", "metadata": {"name": "hw", "namespace": "team-a"},
     "spec": {"policy": pol + "\n"}},
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "agent", "namespace": "team-a", "annotations": {"varek.dev/policy": "hw"}},
     "spec": {"restartPolicy": "Never",
              "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534,
                                  "seccompProfile": {"type": "Localhost", "localhostProfile": "varek/unsupervised.json"}},
              "containers": [{"name": "agent", "image": img, "command": ["/bin/sh", "-c", agent],
                              "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                  "capabilities": {"drop": ["ALL"]}}}]}}]}))
EOF
python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); d["items"] = d["items"][:1]; print(json.dumps(d))' "$OUT/agent.json" > "$OUT/policy.json"
check "the VarekPolicy: admitted" kubectl apply -f "$OUT/policy.json"
for _ in $(seq 30); do on_node test -s /var/lib/varek/policies/team-a/hw.policy && break; sleep 1; done
check "the pod: admitted" kubectl apply -f "$OUT/agent.json"
for _ in $(seq 90); do
    ph="$(kubectl -n team-a get pod agent -o jsonpath='{.status.phase}' 2>/dev/null)"
    [ "$ph" = Succeeded ] || [ "$ph" = Failed ] && break; sleep 2
done
kubectl -n team-a logs agent > "$OUT/agent.log" 2>&1
check "the pod ran under the node agent, each read allowed" grep -qx "reads: 40" "$OUT/agent.log"
sleep 3
rm -rf "$OUT/streams"
docker cp "$N:/var/log/varek" "$OUT/streams" > /dev/null 2>&1
SA="$(python3 - "$OUT/streams" <<'EOF'
import glob, json, sys
for p in sorted(glob.glob(sys.argv[1] + "/*.jsonl")):
    for l in open(p):
        if l.startswith("{"):
            r = json.loads(l)
            if r.get("event") == "run_start" and r.get("node", {}).get("pod", {}).get("name") == "agent":
                print(p)
            break
EOF
)"
check "the pod's stream on the node" sh -c "[ -n '$SA' ] && [ -s '$SA' ]"
check "its run_start names the token: store pkcs11, its label, the provider's and the token's modules (each with its SHA-256), hardware_required" \
    python3 - "$SA" "$KPUB" "$TK/lib/libsofthsm2.so" <<'EOF'
import json, re, sys
R = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
rs = R[0]
k = rs.get("sign_key", {})
ok = (rs["event"] == "run_start" and rs.get("log_pubkey") == sys.argv[2] and k.get("store") == "pkcs11"
      and k.get("provider_module", "").endswith("/pkcs11.so") and re.fullmatch("[0-9a-f]{64}", k.get("provider_module_sha256", ""))
      and k.get("token_module") == sys.argv[3] and re.fullmatch("[0-9a-f]{64}", k.get("token_module_sha256", ""))
      and k.get("token", {}).get("label") == "varek-node" and k.get("hardware_required") is True)
sys.exit(0 if ok else 1)
EOF
check "... and the PIN is nowhere in the stream" sh -c "! grep -qF '$PIN' '$SA'"
check "every checkpoint signed off the decision path (a checkpoint_sig each, none inline), three or more" \
    python3 - "$SA" <<'EOF'
import json, sys
R = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
cps = [r for r in R if r.get("event") == "checkpoint"]
sigs = [r for r in R if r.get("event") == "checkpoint_sig"]
sys.exit(0 if len(cps) >= 3 and len(sigs) == len(cps) and not any("sig" in c for c in cps) else 1)
EOF
python3 "$HERE/tools/varek_audit.py" --policy "${SA%.jsonl}.policy" --checker "$HERE/tools/vdp_cert_check" \
    --node-keys "$OUT/node-keys.json" --require-hardware-key "$SA" > "$OUT/audit.txt" 2>&1
check "the audit, with the cluster's VarekNodeKey list and --require-hardware-key: PASS" grep -q "varek_audit: PASS" "$OUT/audit.txt"
check "... and it names where the key was held (a PKCS#11 token)" grep -qi "signing key: held in a PKCS#11 token" "$OUT/audit.txt"

echo "== 4. a wrong PIN: the node agent refuses to start, and makes no key file"
BAD="$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
kubectl -n "$NS" create secret generic node-key-pin --from-literal=pin="$BAD" --dry-run=client -o yaml |
    kubectl apply -f - > /dev/null
kubectl -n "$NS" delete pod -l app.kubernetes.io/component=node --wait=false > /dev/null
REF=""
for _ in $(seq 90); do
    P="$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=node -o name 2>/dev/null | head -1)"
    [ -n "$P" ] && kubectl -n "$NS" logs "$P" -c node-agent > "$OUT/node-agent-badpin.log" 2>&1
    [ -n "$P" ] && kubectl -n "$NS" logs "$P" -c node-agent --previous >> "$OUT/node-agent-badpin.log" 2>&1
    grep -qF -- "--node-key pkcs11:...: " "$OUT/node-agent-badpin.log" && { REF=1; break; }
    sleep 2
done
say "     refused: $(grep -m1 -F -- "--node-key pkcs11:...: " "$OUT/node-agent-badpin.log" | cut -c1-300)"
check "the node agent, its PIN wrong, refuses to start, and says why" test -n "$REF"
check "... no key file made in the token's place" sh -c "[ -z \"\$(docker exec $N ls -A /var/lib/varek/key)\" ]"
check "... the public key the token's still" sh -c "[ \"\$(docker exec $N cat /var/lib/varek/key-pub/node.key.pub)\" = '$KPUB' ]"
check "... neither PIN in its log" sh -c "! grep -qF -e '$PIN' -e '$BAD' '$OUT/node-agent-badpin.log'"

echo
[ "$fail" = 0 ] && say "v1490_kind: PASS" || say "v1490_kind: FAIL"
[ "$fail" = 0 ]
