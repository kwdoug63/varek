# VAREK v1.61.0 — VAREK on Kubernetes, Ready for Production

This release is about running VAREK on a production cluster. The node agent gives up the rights it doesn't use. Each release is now tested with 100 pods at once, a full node, and an upgrade with its rollback. Operators get a runbook, a page of limits and a table of what VAREK costs. What VAREK decides is unchanged, and no policy needs to change. The design and what was built are in [`docs/security/v1.61-production-readiness.md`](./docs/security/v1.61-production-readiness.md).

**The 24-hour soak:** *Not finished. This release waits for it.*

MIT · github.com/kwdoug63/varek

---

## What's new

- **The node agent is no longer privileged** (D1, D2). It used to run as `privileged: true`: every capability, every device, no seccomp profile. It now names the nine capabilities it uses, and has the container runtime's default seccomp profile. [What each is for](./docs/security/node-agent-privilege.md). It is still as trusted as the node's root, because it works in the node's process namespace.
- **A slow start no longer holds up the node** (D3). The node agent read one connection from the container runtime at a time, for up to 5 seconds each. It now reads up to 64 side by side.
- **Tested at the size of a real node** (D6). Before a release is published, 100 supervised pods are created at once, and a node is filled to 110 pods.
- **Upgrade and rollback tested** (D5). The last release's charts are upgraded with supervised pods running, then rolled back, on every cluster type VAREK supports. No pod may run without its supervisor at any point.
- **[A runbook](./docs/operations/runbook.md)** (D8): a refused pod, a refused call, the node agent or the webhook down, reading and auditing a pod's records, upgrading, changing a node's key, and removing VAREK. CI runs its commands.
- **[One page of limits](./docs/operations/limits.md)** (D8): what VAREK doesn't do, gathered from every release's notes.

## Fixed

- **The exporter ran out of memory with about 100 supervised pods on a node** (D6). The exporter is the container that gives each pod's records as OCSF events in its log. It took a Python interpreter for each of up to 64 pods, passed its 2 GiB limit, was killed, and began again. The new load test found it. With the node filled to 110 pods it now takes 572 MiB at its most, and it follows all of them as they run, not 64. Decisions and the signed records on the node were not affected. On an older version, set `exporter.maxFollowers` to 24.
- **A start that never finished** (D7). Rarely, a supervised container did not finish starting, and its pod stayed at `ContainerCreating`. It happened only under a policy written before grammar 1.29 (`require warden` with a lower number, or none), on a node whose `runc` was built with Go 1.25 or later. While starting a container, `runc` could make a call that waited for the node agent's answer before it had told the node agent where to listen. The kernel now answers that call itself. Nothing ran unsupervised. On an older version, delete the pod so that it starts again.

## What it costs

Measured on GitHub's runners (4 processors, 16 GiB): kind with containerd on amd64 and arm64, and CRI-O with crun. The ranges are across those three.

| | Without VAREK | With VAREK |
|---|---|---|
| One pod, from asking for it to its first line (the middle of 10) | 0.14 to 0.33 s | 0.16 to 0.34 s |
| 100 pods created at once: until all have ended | 13 to 33 s | 18 to 50 s |
| ... from created to started, the middle pod | 5 to 18 s | 8 to 28 s |
| The node filled to 110 pods: until all are running | 7 to 22 s | 11 to 26 s |

| Memory and processor time on the node | |
|---|---|
| The node agent, no supervised pod | 5 MiB |
| ... for each supervised pod | 5.4 MiB; 6.5 MiB with a rule on host names |
| ... with the node filled to 110 pods | about 600 MiB; 726 MiB at its most |
| ... the same, making 40 launches a second | 7 to 16% of one processor |
| The exporter, with the node filled | about 385 MiB; 572 MiB at its most, as 110 pods end |

And one call, by `varek bench` on a host with 4 processors at 2.1 GHz (the middle value of 10,000):

| | Without VAREK | With VAREK |
|---|---|---|
| Open a file the policy allows | 0.6 µs | 39 µs |
| Connect to an address it allows, on the same host | 14 µs | 81 µs |
| A small request on the same host | 35 µs | 119 µs |
| Launch a program it allows | 628 µs | 798 µs |

`varek bench` measures it on yours.

## What changes for a user

- **Nothing in what is decided.** CI holds 114 source files to v1.60.0's, comments aside: everything that decides, checks a decision or audits a record.
- **The node agent's memory limit is 2 GiB,** from 1 GiB. A full node took 726 MiB at its most.
- **On OpenShift,** upgrade the `varek-crds` chart first, as always. If your node key is in the node's TPM, or while an older `varek` chart is still installed, add `--set openshift.privileged=true` to it. The runbook has [the steps, with the rollback](./docs/operations/runbook.md#upgrade-and-roll-back).
- **A node key in the node's TPM** still needs a privileged node agent, and the chart gives it one.

## Upgrading

**Supervised pods restart.** From v1.60.1 or v1.59.1, there is nothing more to do: the steps are in the [runbook](./docs/operations/runbook.md#upgrade-and-roll-back). From v1.60.0, or anything before v1.59.1, scale the supervised workloads down first. [Why](./packaging/helm/varek/README.md#upgrading).

## Tested

- **100 pods at once, and a node filled to 110:** on kind (amd64 and arm64) and CRI-O 1.35 with crun, for each release.
- **The upgrade from v1.60.1 and its rollback:** on containerd and CRI-O, for each release on every cell of the cluster matrix.
- **OpenShift:** single-node OpenShift 4.22.27 (CRI-O 1.35.12, amd64) on Amazon EC2, January 1, 2027. The node agent ran under its new security context constraint, which admits no privileged container, with its nine capabilities and no other. A six-minute trial passed: 5 streams, 124,208 records, each stream audited. v1.60.1 was upgraded to this version and rolled back with supervised pods running, and no pod ran without its supervisor.
- **The start that never finished:** the two test suites in which it happened, repeated on eight machines, amd64 and arm64. Before the fix, two of the eight caught it within 67 minutes. With it, none did in 5 hours and 20 minutes each: 892 repeats, 201,592 launches.
- **The 24-hour soak:** *to come.*

## Known limits

- **While the webhook is down, no new pod starts** outside `kube-system` and VAREK's namespace, unless you set `admission.failurePolicy` to `Ignore`. The runbook has an emergency step.
- **Not reviewed by an outside security firm,** and no production pilot has finished.
- Everything else is on [the limits page](./docs/operations/limits.md).
