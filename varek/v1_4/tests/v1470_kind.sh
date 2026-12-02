#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# v1470_kind.sh — v1.47 step 5c (docs/security/v1.47-approver-identity.md,
# D4, D6): the Helm chart's approval relay on a two-node kind cluster, an
# approval from chat crossing from one node to the other:
#   1. stand-ins for Slack and an IdP (tests/v1470_standins.py) in a pod of
#      their own, as the Service standins.stand-ins.svc; the chart installed
#      with the relay (relay.enabled), the relay pinned to the control
#      plane, and a bridge in each node agent's pod; the node agents'
#      endpoints;
#   2. a supervised pod on the worker, its policy trusting the IdP to approve
#      (approvers=idp:leads, notify= to the bridge beside its node agent,
#      warden-notify posting from the node agent's network namespace): its read
#      proposes a grant, which the worker's bridge forwards to the relay on
#      the other node, which posts its Slack card;
#   3. the Approve press and the approver's sign-in (tests/v1470_chat.py,
#      through port-forwards to the relay and the IdP): the relay's answer
#      goes to the worker's bridge, which writes it to the node agent's
#      endpoint; the pod's next read is allowed, the grant in the worker's
#      stream naming the IdP's subject; the outcome's Revoke press reaches
#      the run's supervisor the same way.
#
#   varek/v1_4/tests/v1470_kind.sh --image IMAGE [--out DIR] [--keep] [--node-image kindest/node:TAG]
#
# IMAGE is the node image (packaging/container/Containerfile --target node),
# built where this runs. Needs docker, kind, kubectl, helm and python3. The
# summary is DIR/summary.txt (default /var/tmp/varek-kind-relay); the logs are
# beside it. CI: .github/workflows/kubernetes.yml (relay).
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT=/var/tmp/varek-kind-relay KEEP=0 IMAGE="" NODE_IMG=kindest/node:v1.37.0
while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --node-image) NODE_IMG="$2"; shift 2 ;;
        *) echo "v1470_kind.sh: unknown option $1" >&2; exit 2 ;;
    esac
done
[ -n "$IMAGE" ] || { echo "usage: v1470_kind.sh --image IMAGE [--out DIR] [--keep] [--node-image IMG]" >&2; exit 2; }
for t in docker kind kubectl helm python3; do
    command -v "$t" > /dev/null || { echo "v1470_kind.sh: $t is needed" >&2; exit 2; }
done
CL=varek-relay CP=varek-relay-control-plane W=varek-relay-worker NS=varek-system SNS=stand-ins
POD_IMG=mirror.gcr.io/library/busybox:1.36
IDP_HOST=standins.$SNS.svc ISS="https://standins.$SNS.svc:8443/idp"
RLP=18471 IDP_LP=18443                 # the port-forwards' local ports: the relay's public URL is the first's
RB="http://127.0.0.1:$RLP"
rm -rf "$OUT"; mkdir -p "$OUT"
SUM="$OUT/summary.txt" fail=0 PFS=""
say() { echo "$*" | tee -a "$SUM"; }
pass() { say "  PASS   $1"; }
flunk() { say "  FAIL   $1"; fail=1; }
check() { local d="$1"; shift; if "$@" > /dev/null 2>&1; then pass "$d"; else flunk "$d"; fi; }
cleanup() {
    for p in $PFS; do kill "$p" 2> /dev/null; done
    kubectl -n "$NS" logs deploy/varek-relay > "$OUT/relay.log" 2>&1
    for n in "$CP" "$W"; do
        a="$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=node --field-selector spec.nodeName="$n" -o name 2>/dev/null | head -1)"
        [ -n "$a" ] && kubectl -n "$NS" logs "$a" -c bridge > "$OUT/bridge-$n.log" 2>&1
        [ -n "$a" ] && kubectl -n "$NS" logs "$a" -c node-agent > "$OUT/node-agent-$n.log" 2>&1
    done
    # the worker's streams: the run's notify= record says whether its post reached the bridge
    docker exec "$W" sh -c 'cat /var/log/varek/*.jsonl' > "$OUT/streams-worker.jsonl" 2> /dev/null
    kubectl -n "$SNS" logs standins > "$OUT/standins.log" 2>&1
    for f in slack.log respond.log authorize.log token.log; do
        kubectl -n "$SNS" exec standins -- cat "/d/$f" > "$OUT/standins-$f" 2> /dev/null
    done
    if [ "$fail" != 0 ]; then
        for l in "$OUT/relay.log" "$OUT"/bridge-*.log "$OUT"/node-agent-*.log "$OUT/agent.log"; do
            [ -s "$l" ] && { echo "== ${l##*/}, its end"; tail -30 "$l"; }
        done
        echo "== the worker's notify= and step_up records"
        grep -hE '"event":"(notify|step_up|step_up_end|grant)"' "$OUT/streams-worker.jsonl" 2> /dev/null | tail -8 | cut -c1-400
        kubectl get pods -A -o wide 2>&1 | tail -30
    fi
    [ "$KEEP" = 1 ] || kind delete cluster --name "$CL" > /dev/null 2>&1
}
trap cleanup EXIT

echo "== 1. the cluster, the stand-ins, and the chart with its relay"
say "v1470_kind.sh $(TZ=America/Chicago date '+%Y-%m-%d %H:%M %Z'); $(uname -sr); kind $(kind version | cut -d' ' -f2); $NODE_IMG; image $IMAGE; commit $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)"
kind delete cluster --name "$CL" > /dev/null 2>&1
printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n  - role: control-plane\n  - role: worker\n' > "$OUT/kind.yaml"
kind create cluster --name "$CL" --image "$NODE_IMG" --config "$OUT/kind.yaml" --wait 300s > "$OUT/kind.log" 2>&1 ||
    { tail -20 "$OUT/kind.log"; echo "v1470_kind.sh: the cluster did not start" >&2; exit 1; }
kind load docker-image "$IMAGE" --name "$CL" > "$OUT/load.log" 2>&1 || { cat "$OUT/load.log"; exit 1; }
REPO="${IMAGE%:*}" TAG="${IMAGE##*:}"
[ "$REPO" = "$IMAGE" ] && TAG=latest
rnd() { python3 -c 'import secrets, sys; print(sys.argv[1] + secrets.token_hex(24))' "$1"; }
NTOK="$(rnd nt)" SSEC="$(rnd ss)" CSEC="$(rnd cs)" BOT="$(rnd xoxb-)" BKEY="$(rnd bk)"
# the stand-ins: the node image's Python and cryptography, the scripts from a ConfigMap
kubectl create namespace "$SNS" > /dev/null
printf '{"client_id": "varek-relay", "secret": "%s", "redirect_uri": "%s/callback"}\n' "$CSEC" "$RB" > "$OUT/client.json"
printf '{"sub": "00u1lee", "email": "lee@example.test", "groups": ["leads"]}\n' > "$OUT/user.json"
printf '%s\n' "$BOT" > "$OUT/slack_bot_token"
kubectl -n "$SNS" create configmap standins --from-file="$HERE/tests/v1470_standins.py" --from-file="$HERE/tests/v1310_as.py" \
    --from-file="$OUT/client.json" --from-file="$OUT/user.json" --from-file="$OUT/slack_bot_token" > /dev/null
python3 - "$IMAGE" "$IDP_HOST" "$CP" > "$OUT/standins.json" <<'EOF'
import json, sys
img, name, cp = sys.argv[1:]
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "standins", "namespace": "stand-ins", "labels": {"app": "standins"}},
     "spec": {"nodeSelector": {"kubernetes.io/hostname": cp}, "tolerations": [{"operator": "Exists"}],
              "containers": [{"name": "standins", "image": img, "imagePullPolicy": "Never",
                              "command": ["sh", "-c", "cp /in/* /d/ && exec python3 /d/v1470_standins.py serve /d %s 0.0.0.0 8443" % name],
                              "volumeMounts": [{"name": "in", "mountPath": "/in"}, {"name": "d", "mountPath": "/d"}]}],
              "volumes": [{"name": "in", "configMap": {"name": "standins"}}, {"name": "d", "emptyDir": {}}]}},
    {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "standins", "namespace": "stand-ins"},
     "spec": {"selector": {"app": "standins"}, "ports": [{"port": 8443, "targetPort": 8443}]}}]}))
EOF
kubectl apply -f "$OUT/standins.json" > /dev/null
for _ in $(seq 90); do kubectl -n "$SNS" exec standins -- test -s /d/port > /dev/null 2>&1 && break; sleep 2; done
kubectl -n "$SNS" exec standins -- cat /d/ca.pem > "$OUT/ca.pem" 2> /dev/null
check "the stand-ins serve (Slack and an IdP, as $IDP_HOST), their CA taken" grep -q "BEGIN CERTIFICATE" "$OUT/ca.pem"
kubectl create namespace "$NS" > /dev/null
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=privileged > /dev/null
# the IdP's CA, for the relay (relay.caConfigMap) and for warden-secrets on the nodes (onBehalfOf.issuerCaConfigMap)
kubectl -n "$NS" create configmap idp-ca --from-file=ca.crt="$OUT/ca.pem" > /dev/null
kubectl -n "$NS" create secret generic relay-secrets --from-literal=notify-token="$NTOK" \
    --from-literal=bridge-key="$BKEY" --from-literal=oidc-client-secret="$CSEC" \
    --from-literal=slack-signing-secret="$SSEC" --from-literal=slack-bot-token="$BOT" > /dev/null
check "the CRDs install (the varek-crds chart)" \
    helm install varek-crds "$ROOT/packaging/helm/varek-crds" -n "$NS" --wait --timeout 2m \
    --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy=Never
check "the chart installs with its relay, its pods ready (node agents and their bridges, the relay)" \
    helm install varek "$ROOT/packaging/helm/varek" -n "$NS" --wait --timeout 6m \
    --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy=Never \
    --set admission.replicas=1 --set onBehalfOf.issuerCaConfigMap=idp-ca \
    --set relay.enabled=true --set relay.publicUrl="$RB" --set relay.secretName=relay-secrets \
    --set relay.oidc.issuer="$ISS" --set relay.oidc.clientId=varek-relay --set relay.caConfigMap=idp-ca \
    --set relay.slack.channel=C0APPROVE --set relay.slack.api="https://$IDP_HOST:8443/slack/api" \
    --set relay.slack.responseHost="$IDP_HOST" \
    --set "relay.nodeSelector.kubernetes\.io/hostname=$CP" --set 'relay.tolerations[0].operator=Exists'
RN="$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=relay -o jsonpath='{.items[0].spec.nodeName}' 2>/dev/null)"
check "the relay on the control plane ($CP)" test "$RN" = "$CP"
# helm's --wait takes a DaemonSet as ready with up to maxUnavailable (1) of
# its pods not ready, so on two nodes one node agent's pod may still be
# starting: wait for each, all its containers (the bridge's) ready
kubectl -n "$NS" wait --for=condition=Ready pod -l app.kubernetes.io/component=node --timeout=180s > /dev/null 2>&1 || true
BR="$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=node \
    -o jsonpath='{range .items[*]}{.spec.nodeName} {.status.containerStatuses[?(@.name=="bridge")].ready};{end}' 2>/dev/null |
    tr ';' '\n' | sort | tr '\n' ';')"
say "     bridges: $BR"
check "a bridge in each node agent's pod, ready" test "$BR" = "$CP true;$W true;"
check "the worker's node agent opened its approvals' endpoint (0666, in a directory root's)" sh -c \
    "[ \"\$(docker exec '$W' stat -c '%a %U' /run/varek-approve/node.sock /run/varek-approve | tr '\\n' ' ')\" = '666 root 755 root ' ]"
for _ in $(seq 60); do grep -q '^varek-nri: runtime' <(kubectl -n "$NS" logs "$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=node --field-selector spec.nodeName="$W" -o name)" -c plugin 2>/dev/null) && break; sleep 2; done

echo "== 2. a supervised pod on the worker proposes; its card posted by the relay on the other node"
kubectl create namespace team-a > /dev/null
kubectl label namespace team-a pod-security.kubernetes.io/enforce=restricted > /dev/null
POLICY="require warden 1.47
trust approver-issuer $ISS audience varek-relay
allow path /bin/ readonly
allow path /lib/ readonly
allow path /lib64/ readonly
allow path /etc/ld.so.cache readonly
allow path /etc/hostname readonly
allow path /proc/self/ readonly
allow path /dev/null
allow exec /bin/sh
allow exec /bin/cat
allow exec /bin/sleep
step_up path /etc/passwd approvers=idp:leads notify=http://127.0.0.1:8471/notify/$NTOK timeout=600"
# the pod: a read the rule holds for approval, tried each second; once allowed, it waits (its run live)
AGENT='i=0
while [ $i -lt 300 ]; do
  if (exec /bin/cat /etc/passwd) > /dev/null 2>&1; then echo "read: ok after $i"; exec /bin/sleep 3600; fi
  [ $i = 0 ] && echo "read: refused first"
  i=$((i + 1)); (exec /bin/sleep 1)
done
echo "read: gave up"'
python3 - "$POLICY" "$AGENT" "$POD_IMG" "$W" > "$OUT/agent.json" <<'EOF'
import json, sys
pol, agent, img, node = sys.argv[1:]
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "varek.dev/v1alpha1", "kind": "VarekPolicy", "metadata": {"name": "relay", "namespace": "team-a"},
     "spec": {"policy": pol + "\n"}},
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "agent", "namespace": "team-a", "annotations": {"varek.dev/policy": "relay"}},
     "spec": {"restartPolicy": "Never", "nodeSelector": {"kubernetes.io/hostname": node},
              "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534,
                                  "seccompProfile": {"type": "Localhost", "localhostProfile": "varek/unsupervised.json"}},
              "containers": [{"name": "agent", "image": img, "command": ["/bin/sh", "-c", agent],
                              "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                  "capabilities": {"drop": ["ALL"]}}}]}}]}))
EOF
python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); d["items"] = d["items"][:1]; print(json.dumps(d))' "$OUT/agent.json" > "$OUT/policy.json"
check "the VarekPolicy trusting the IdP to approve: admitted" kubectl apply -f "$OUT/policy.json"
for _ in $(seq 30); do docker exec "$W" test -s /var/lib/varek/policies/team-a/relay.policy && break; sleep 1; done
check "the pod on the worker: admitted" kubectl apply -f "$OUT/agent.json"
CARD=""
for _ in $(seq 120); do
    CARD="$(kubectl -n "$SNS" exec standins -- cat /d/slack.log 2>/dev/null | python3 -c 'import json, sys
for l in sys.stdin:
    m = json.loads(l)
    if "blocks" in m:
        print(m["blocks"][-1]["elements"][0]["value"]); break' 2>/dev/null)"
    [ -n "$CARD" ] && break; sleep 2
done
kubectl -n team-a logs agent > "$OUT/agent.log" 2>&1
check "the pod's read refused at first, proposed" grep -q "^read: refused first" "$OUT/agent.log"
check "its proposal reaches the relay through the worker's bridge: a Slack card (Approve, Deny)" test -n "$CARD"
kubectl -n "$NS" logs deploy/varek-relay > "$OUT/relay.log" 2>&1
check "... posted by the relay on $CP, the proposal come through node $W's bridge" \
    grep -q "proposal ${CARD#*:} of run ${CARD%%:*}: card posted to Slack (through node $W's bridge)" "$OUT/relay.log"

echo "== 3. approved from chat, through the bridge, on the worker"
kubectl -n "$NS" port-forward svc/varek-relay "$RLP:8471" > "$OUT/pf-relay.log" 2>&1 &
PFS="$PFS $!"
kubectl -n "$SNS" port-forward svc/standins "$IDP_LP:8443" > "$OUT/pf-idp.log" 2>&1 &
PFS="$PFS $!"
for _ in $(seq 30); do python3 -c 'import urllib.request, sys; urllib.request.urlopen(sys.argv[1] + "/health", timeout=2)' "$RB" 2>/dev/null && break; sleep 1; done
CH="$HERE/tests/v1470_chat.py"
respond() { kubectl -n "$SNS" exec standins -- cat /d/respond.log > "$OUT/respond.log" 2> /dev/null; python3 "$CH" link "$OUT/respond.log"; }
o="$(python3 "$CH" press "$RB" "$CARD" approve "$SSEC" "https://$IDP_HOST:8443/slack/respond/1")"
sleep 1; L="$(respond)"
[ "$o" = 200 ] && [ -n "$L" ] && pass "an Approve press answers with a sign-in link" || flunk "the Approve press: $o ${L:-no link}"
o="$(python3 "$CH" browse "$L" "$OUT/ca.pem" "$IDP_HOST:8443=127.0.0.1:$IDP_LP")"
say "     sign-in: $(cut -c1-300 <<<"$o")"
GID="$(grep -o 'approved [0-9a-f]\{64\}' <<<"$o" | head -1 | cut -d' ' -f2)"
[ -n "$GID" ] && pass "the approver's sign-in approves it: the relay's answer through $W's bridge to its node agent" ||
    flunk "the sign-in: $o"
for _ in $(seq 30); do kubectl -n team-a logs agent 2>/dev/null | grep -q "^read: ok" && break; sleep 1; done
kubectl -n team-a logs agent > "$OUT/agent.log" 2>&1
check "the pod's next read is allowed" grep -q "^read: ok after" "$OUT/agent.log"
docker exec "$W" sh -c "grep -l '\"run\":\"${CARD%%:*}\"' /var/log/varek/*.jsonl | head -1 | xargs cat" > "$OUT/stream.jsonl" 2> /dev/null
check "the grant, in the worker's stream, names the IdP's subject and the chat user who routed the press" \
    python3 -c 'import json, sys
R = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
sys.exit(0 if [g for g in R if g.get("event") == "grant" and g["id"] == sys.argv[2] and g["approver"] == "idp:" + sys.argv[3] + "#00u1lee"
               and g["reason"] == "via the approval relay (Slack user U0LEE)"] else 1)' "$OUT/stream.jsonl" "$GID" "$ISS"
# the outcome's Revoke: its sign-in reaches the run's supervisor on the worker the same way (the
# grant revoked, or, used up by the read, no longer live: either the supervisor's own answer)
o="$(python3 "$CH" press "$RB" "${CARD%%:*}:${CARD#*:}" revoke "$SSEC" "https://$IDP_HOST:8443/slack/respond/2")"
sleep 1; L="$(respond)"
o="$o $(python3 "$CH" browse "$L" "$OUT/ca.pem" "$IDP_HOST:8443=127.0.0.1:$IDP_LP")"
say "     revoke: $(cut -c1-300 <<<"$o")"
grep -qE "revoked grant $(cut -c1-16 <<<"$GID")|could not revoke grant $(cut -c1-16 <<<"$GID").*no live grant of that id" <<<"$o" &&
    pass "the outcome's Revoke press: its sign-in answered by the run's supervisor on $W, through its bridge" ||
    flunk "the Revoke press: $o"

echo
[ "$fail" = 0 ] && say "v1470_kind: PASS" || say "v1470_kind: FAIL"
[ "$fail" = 0 ]
