# VAREK v1.59.1 — No Container Outlives Its Supervisor

A security patch release of v1.59.0, for VAREK on Kubernetes. If you run the VAREK Helm chart, upgrade, and **restart your supervised pods** (see Upgrading). A Warden on a host, `varek run` and the platform integrations are not affected.

MIT · github.com/kwdoug63/varek

---

## Security

**What was wrong.** On Kubernetes, one supervisor process decides each container's calls. If a supervisor ends, the node agent ends its container. But when the node agent and its supervisors ended together (its pod deleted, upgraded or evicted, or out of memory), nothing ended the containers, and they kept running.

**What such a container could do.** No call VAREK decides was allowed: opening a file, connecting and launching a program all failed. But it could still compute, and still use files and connections it already had open. Nothing recorded that use, and no approval's expiry or revocation reached it.

**Affected:** v1.34.0 to v1.59.0, on Kubernetes with the Helm chart. **Fixed in:** v1.59.1 and v1.60.1. **Severity:** High. **Advisory:** [GHSA-fc63-f724-8gch](https://github.com/kwdoug63/varek/security/advisories/GHSA-fc63-f724-8gch).

**Found by** VAREK's own testing. No report of its use is known.

**Your records.** Look for streams that end with no `run_end`. What they hold is still valid, but what the container did after the last record was not recorded.

## What's new

- **Stopping the node agent ends its containers first.** Each supervisor ends its container and closes its signed stream with a `run_end`. After 10 seconds, whatever is left is killed.
- **A node agent that starts ends what the one before left.** Each container is noted on the node, by its process, its start time and the machine's boot. Only a process that matches all three is ended.
- **After a crash there is a gap,** until the kubelet starts the node agent again, usually seconds. In it, calls VAREK decides fail, as before.
- **The licensing text says MIT, and nothing else.** The CycloneDX export's Warden component no longer has the property `varek:status` or three reference properties. Its license is still there. If a tool of yours reads those four fields, it will find them missing.

## Upgrading

`helm upgrade` replaces the node agent on one node after another. The version you have ends without ending its containers, and leaves no note of them, so the new one can't find them. Do one of these:

- **Scale the supervised workloads down** before the upgrade, and up again after it.
- **Or restart their pods** right after it. Between the two, they run without a supervisor.

This lists the supervised pods:

```sh
kubectl get pods -A -o jsonpath='{range .items[?(@.metadata.annotations.varek\.dev/policy)]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}'
```

The upgrade itself, the CRDs' chart first, is in the [chart's README](./packaging/helm/varek/README.md#upgrading).

**From now on,** upgrading, restarting or deleting the node agent ends the supervised containers on that node. The kubelet starts them again under the new one. A Job with `restartPolicy: Never` fails instead.

**Until you upgrade:** drain a node before its node agent is restarted. If the node agent ended unexpectedly, restart the supervised pods on that node.

## Tested

- **`test_v1340.sh`,** the node agent's suite: 331 checks, ten of them new. They stop the node agent, kill it with its supervisor, and check that a process that took an old number is left alone.
- **On clusters,** 102 checks each, all passing, with this fix on v1.59.0: CRI-O 1.35 (crun) and 1.37 (runc), and containerd 2.2 and 2.3, each on amd64 and arm64. New there: the node agent's pods taken off the node, and every process of the node agent killed. Each time the waiting pod's container ended. v1.60.1, whose fix is the same code, passed on all sixteen of VAREK's combinations and on kind.
- **Not run:** a new 24-hour soak. The code that decides, records and checks is v1.59.0's.

## Known limits

- The gap after a crash, above. If the node agent never starts again on that node, nothing ends the containers it left.
- The limits in [v1.59.0's notes](./RELEASE-v1.59.0.md) stand.
