# Running VAREK on Kubernetes

What to do when something looks wrong, and how to do the routine jobs. It is for the person who runs the cluster. To install, see the [chart's README](../../packaging/helm/varek/README.md). For what VAREK does not do, see [the limits](./limits.md).

CI runs this page's commands on a cluster for each change (`varek/v1_4/tests/v1610_runbook.py`), apart from those marked "on the node" and those the upgrade test runs itself.

It assumes the release name `varek` and the namespace `varek-system`. Start each session with the pod you are asking about:

<!-- ci: names -->
```sh
NS=varek-system            # where the chart is installed
TEAM=team-a                # the pod's namespace
POD=agent                  # the pod
NODE=$(kubectl -n $TEAM get pod $POD -o jsonpath='{.spec.nodeName}')
```

and the node agent's pod on that node:

<!-- ci: run -->
```sh
AGENT=$(kubectl -n $NS get pods -l app.kubernetes.io/component=node \
  --field-selector spec.nodeName=$NODE -o jsonpath='{.items[0].metadata.name}')
echo $AGENT
```

That pod has three containers: `node-agent` decides the calls, `plugin` prepares each container as the runtime creates it, and `exporter` gives the records as OCSF in its log.

## Is it healthy?

<!-- ci: run expect="varek-node" -->
```sh
kubectl -n $NS get daemonset,deployment,pods -o wide
```

- **`varek-node`** has as many pods ready as there are Linux nodes, each `3/3`.
- **`varek-admission`** has its replicas ready.

To list the supervised pods of the cluster:

<!-- ci: run expect="$POD" -->
```sh
kubectl get pods -A -o jsonpath='{range .items[?(@.metadata.annotations.varek\.dev/policy)]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.nodeName}{" "}{.status.phase}{"\n"}{end}'
```

A supervised container says so in the first line of its log: `varek-init: Landlock ABI ..., a launch set of N file(s) applied`.

## A pod is refused, or does not start

There are three places a pod can be refused. Look in this order.

**1. At deploy.** `kubectl apply` fails, and the message says which setting is missing or which policy does not load. Where a Deployment makes the pod, the message is in the events instead:

<!-- ci: run -->
```sh
kubectl -n $TEAM get events --sort-by=.lastTimestamp | grep -i 'varek' || echo "no event of VAREK's"
```

The settings a supervised pod needs are [in the chart's README](../../packaging/helm/varek/README.md#a-supervised-pod).

**2. As the runtime creates the container.** The pod stays at `CreateContainerError`, `RunContainerError` or `StartError`. The pod's events and the plugin's log say why:

<!-- ci: run expect="Node:" -->
```sh
kubectl -n $TEAM describe pod $POD
```

<!-- ci: run expect="varek-nri: runtime" -->
```sh
kubectl -n $NS logs $AGENT -c plugin --tail=50
```

**3. As the node agent takes the container.** The container starts, then ends at once, before its command runs. The node agent says why:

<!-- ci: run expect="node agent: listening" -->
```sh
kubectl -n $NS logs $AGENT -c node-agent | grep -E 'refused|listening|ended' | tail -20
```

| What you see | What it means | What to do |
|---|---|---|
| `there is no VarekPolicy NAME in namespace ...` | The pod names a policy its namespace does not have | Create the `VarekPolicy` in the pod's own namespace |
| `refuses this policy` | The Warden does not load the policy | The line and the reason follow. Fix the policy |
| Every command fails with `operation not permitted`, or the container cannot start at all | The plugin did not adjust the container, so it still has the profile that refuses every call | Is the plugin running on that node? Is the runtime containerd 2.2 or later, or CRI-O 1.35 or later? |
| `varek-init: ...: refusing to run the container's command` | The launcher could not apply the launch rules, or the node agent did not answer | See "The node agent is down" |
| `node agent: container ID refused: REASON` | The node agent could not supervise it, and ended it | The reason names the setting, such as a volume with another mounted beneath it |
| `node agent: a connection refused: ...` | The node agent could not tie a start to its container | The kubelet tries again if `restartPolicy` allows. If it goes on, please report it |
| `256 containers supervised already` | The node is at the node agent's limit | Move pods to another node |

**A hang.** Before v1.61.0, a start could rarely wait without end, under a policy written before grammar 1.29. Delete the pod, and upgrade. From v1.61.0, if a pod stays at `ContainerCreating` or runs without printing anything, and none of the above explains it, save the two logs above and the pod's description, delete the pod, and please report it.

## A call is refused

The pod runs, but the agent gets `Operation not permitted` or `Permission denied`. First find the pod's stream on its node. Each container start has one of its own, so take the last:

<!-- ci: run expect="/var/log/varek/" -->
```sh
STREAM=$(kubectl -n $NS exec $AGENT -c exporter -- sh -c \
  "ls -tr \$(grep -l '\"name\":\"$POD\"' /var/log/varek/*.jsonl) | tail -1")
echo $STREAM
```

Then list what was refused in it, with the rule that refused it:

<!-- ci: run expect="refused" -->
```sh
kubectl -n $NS exec $AGENT -c exporter -- python3 /opt/varek/tools/varek refusals $STREAM
```

If the agent should be allowed to do it, change the `VarekPolicy` and start the pod again. A running container keeps the policy it started with. A kernel refusal that VAREK did not decide, such as a file's own permissions, is not in the list.

## The node agent is down

While it is down on a node:

- **No supervised pod starts there.** Pods without a policy are not affected.
- **Running ones are ended.** When the node agent is stopped (an upgrade, a deleted pod), it ends the containers it supervises and closes their streams. If it crashed, the next one ends them as it starts. Until then, the calls VAREK decides fail.
- **The kubelet starts them again** once the node agent is back. A Job's pod with `restartPolicy: Never` fails.

To see why it ended:

<!-- ci: run expect="node-agent" -->
```sh
kubectl -n $NS get pod $AGENT -o jsonpath='{range .status.containerStatuses[*]}{.name}{" ready="}{.ready}{" restarts="}{.restartCount}{" last="}{.lastState}{"\n"}{end}'
```

- **`OOMKilled`:** `kubectl -n $NS describe pod $AGENT` says which of the three. For `node-agent`, raise `nodeAgent.resources.limits.memory`; for `exporter`, raise `exporter.resources.limits.memory` or lower `exporter.maxFollowers`. An exporter that is killed stops no agent, and begins again with the streams it had not finished. What a supervised container needs is in the release notes' overhead table.
- **Anything else:** `kubectl -n $NS logs $AGENT -c node-agent --previous` has its last words.

To restart it on one node. This ends the supervised containers on that node, and the kubelet starts them again:

<!-- ci: run expect="deleted" -->
```sh
kubectl -n $NS delete pod $AGENT
kubectl -n $NS rollout status daemonset/varek-node --timeout=180s
```

Its pod now has another name, so set `AGENT` again.

## The webhook is down

The webhook, `varek-admission`, checks every pod as it is created, and lets pods that name no policy through unchanged. With `admission.failurePolicy: Fail`, the default, **no new pod can be created while it is down**, VAREK's or not, except in `kube-system` and VAREK's own namespace. Running pods are not affected. It has two replicas by default, so that one node's failure doesn't stop it.

<!-- ci: run expect="varek-admission" -->
```sh
kubectl -n $NS get deployment varek-admission
kubectl -n $NS logs deployment/varek-admission --tail=20
```

**If you can't bring it back quickly** and the cluster needs new pods, take its registration away. Until you put it back, policies and pods aren't checked as they are created. A pod that names a policy is still supervised, or doesn't run. But in a namespace with `varek.dev/policy-required=true`, pods that name no policy are let in.

<!-- ci: run expect="deleted" -->
```sh
kubectl delete validatingwebhookconfiguration,mutatingwebhookconfiguration varek-admission
```

To put it back, apply the installed revision again:

<!-- ci: run expect="configured|created|unchanged" -->
```sh
helm -n $NS get manifest varek | kubectl apply -n $NS -f - | grep webhookconfiguration
```

## Read and audit a pod's records

Each container's stream is signed with its node's key. An auditor needs four things: the stream, its policy, the cluster's list of node keys, and VAREK's tools. Copy them off the node, and keep them together:

<!-- ci: run -->
```sh
mkdir -p evidence
kubectl get vareknodekeys -o json > evidence/node-keys.json
for f in $STREAM ${STREAM%.jsonl}.policy; do
  kubectl -n $NS exec $AGENT -c exporter -- cat $f > evidence/$(basename $f)
done
ls -l evidence
```

A stream past 256 MiB goes on in `NAME.jsonl.2`, `NAME.jsonl.3` and so on. Copy every one, and give them to the audit in order.

Then, on any machine with VAREK's tools:

<!-- ci: run expect="varek_audit: PASS" -->
```sh
S=evidence/$(basename $STREAM)
python3 varek/v1_4/tools/varek_audit.py --policy ${S%.jsonl}.policy \
  --checker varek/v1_4/tools/vdp_cert_check --node-keys evidence/node-keys.json $S
```

- **`PASS`:** every record is there, in order, signed by that node's key, and every decision is the one the policy gives.
- **No `run_end`:** the container is still running, or the node agent crashed. Nothing the container did after the last record is known. For a container that still runs, add `--allow-incomplete`.
- **Any other failure** names the record. Treat the stream as changed until you know why.

VAREK never deletes a stream. Copy `/var/log/varek` somewhere safe on a schedule of your own, and watch its disk.

## Upgrade and roll back

**Supervised pods restart in both.** From a version before v1.59.1, or from v1.60.0, scale the supervised workloads down first: [the chart's README](../../packaging/helm/varek/README.md#upgrading) says why.

Look at what is installed, then upgrade the CRDs' chart first:

<!-- ci: run expect="varek" -->
```sh
helm -n $NS list
helm -n $NS history varek
```

<!-- ci: upgrade-test -->
```sh
VERSION=1.61.0
helm upgrade varek-crds oci://ghcr.io/kwdoug63/charts/varek-crds --version $VERSION -n $NS --reset-then-reuse-values --wait
helm upgrade varek oci://ghcr.io/kwdoug63/charts/varek --version $VERSION -n $NS --reset-then-reuse-values --wait
```

To go back, give the revision `helm history` shows for the version you want. Each chart has its own number:

<!-- ci: upgrade-test -->
```sh
helm rollback varek REVISION -n $NS --wait
helm rollback varek-crds REVISION -n $NS --wait
```

Streams, node keys and policies stay as they are.

**On OpenShift, between v1.61.0 and an older version.** An older node agent is privileged, and v1.61.0's security context constraint does not admit it. Three differences:

- **Upgrading:** add `--set openshift.privileged=true` to the `varek-crds` command, so that the older node agent can still start until the `varek` chart is upgraded.
- **After the upgrade:** take it away again, unless your node key is in the node's TPM.
- **Rolling back:** give it back before you roll back the `varek` chart.

<!-- ci: upgrade-test -->
```sh
# after the upgrade: false. Before a rollback: true
helm upgrade varek-crds oci://ghcr.io/kwdoug63/charts/varek-crds --version $VERSION -n $NS --reset-then-reuse-values --set openshift.privileged=false --wait
```

## Change a node's key

Do this if the key may have been read by someone else, or as often as your rules say. It restarts the supervised pods on that node. Here `AGENT` is the node agent's pod, set as above.

<!-- ci: agent-again -->
```sh
kubectl -n $NS exec $AGENT -c node-agent -- rm -f /var/lib/varek/key/node.key
kubectl -n $NS delete pod $AGENT
kubectl -n $NS rollout status daemonset/varek-node --timeout=180s
```

The node agent makes a new key as it starts, and the plugin publishes it beside the old one:

<!-- ci: run retry expect="$NODE(.|\n)*$NODE" -->
```sh
kubectl get vareknodekeys --sort-by=.metadata.creationTimestamp
```

Keep the old `VarekNodeKey`: the streams it signed need it. The audit takes the old key only for runs that began before the new one was published. It does **not** treat the old key as stolen. If it was, keep a note of when, and doubt what that node signed after that time.

With a key in a device (`signing.nodeKey.device`), make the new key in the device and give the chart its address.

## Remove VAREK

1. **Save the evidence:** each node's `/var/log/varek`, and `kubectl get vareknodekeys -o json`.
2. **Take the policy off your workloads,** or scale them to zero. A pod that still names a policy and VAREK's seccomp profile will not run without VAREK.
3. **Remove the charts:**

   <!-- ci: last expect="uninstalled" -->
   ```sh
   helm uninstall varek -n $NS --wait
   helm uninstall varek-crds -n $NS --wait
   ```

4. **Remove the resources.** Helm keeps the kinds, and every policy of theirs. This deletes them all, the node keys too:

   <!-- ci: last expect="deleted" -->
   ```sh
   kubectl delete crd varekpolicies.varek.dev varekplans.varek.dev varekgrants.varek.dev varekcredentials.varek.dev vareknodekeys.varek.dev
   kubectl delete namespace $NS
   ```

5. **On each node,** these directories are left. The first holds the evidence, so delete it only once you have a copy:

   ```sh
   # on the node, as root
   rm -rf /var/log/varek
   rm -rf /var/lib/varek /opt/varek /run/varek /run/varek-node /run/varek-approve /var/lib/kubelet/seccomp/varek
   ```
