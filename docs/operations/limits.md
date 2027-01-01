# What VAREK does not do

The limits that matter when you decide whether, where and how to use VAREK, in one place, as of v1.61.0. They come from each release's "Known limits", less what later releases closed. A release's own notes have the detail and the smaller ones.

## What it decides, and what it can't see

- **Where, not what.** VAREK decides which files, hosts, programs and tool calls an agent may use. It does not read what the agent sends to a place the policy allows, or what comes back. An allowed host is a way out for any data the agent may read, unless a label rule holds it. ([v1.21](../../RELEASE-v1.21.0.md), [v1.46](../../RELEASE-v1.46.0.md))
- **Responses are not decided.** A tool's answer can carry an injected instruction. What the agent then tries to do is decided as always. ([v1.31](../../RELEASE-v1.31.0.md))
- **A policy is only as tight as it is written.** `allow exec /usr/bin/python3` lets the agent run any Python it can read. A program's arguments are not decided. ([v1.27](../../RELEASE-v1.27.0.md))
- **Code made in memory is not covered.** An agent may write machine code into its own memory and run it there, as a just-in-time compiler does. The same rules still hold it. ([v1.27.1](../../RELEASE-v1.27.1.md))
- **Labels say where data came from,** not what it contains. They last for one run, and do not follow data into a file that another run reads. ([v1.46](../../RELEASE-v1.46.0.md))
- **Standard output and error** go to whatever started the agent. VAREK does not hold them. ([v1.46](../../RELEASE-v1.46.0.md))
- **A comparison is only as true as the call's own values.** `arg /amount le /limit` checks the two numbers the agent sent. ([v1.54](../../RELEASE-v1.54.0.md))
- **Slow leaks stay possible.** The names an agent looks up, and when, can carry a little data out. VAREK limits it per rule and does not close it. ([v1.25](../../RELEASE-v1.25.0.md))

## Network

- **Without the egress proxy, a rule holds addresses.** Sites that share an address on a content network are then reached together. `proxy on` decides by name, on the ports it covers. ([v1.24](../../RELEASE-v1.24.0.md), [v1.26](../../RELEASE-v1.26.0.md))
- **The proxy refuses** QUIC, Encrypted Client Hello and, when it inspects, anything but HTTP/1.1, WebSocket included. Clients that pin certificates need a passthrough host. ([v1.26.1](../../RELEASE-v1.26.1.md))
- **With another proxy behind it,** checks on addresses are that proxy's to make. ([v1.26](../../RELEASE-v1.26.0.md))

## MCP servers

- **A server started over stdio** is confined to its own rules, but each call to it is not decided. Calls over HTTP are. ([v1.31](../../RELEASE-v1.31.0.md))
- **Arguments are matched one by one,** not against a JSON Schema. ([v1.48](../../RELEASE-v1.48.0.md))

## Approvals

- **A person can be misled.** An approver sees what the agent asks for, and the agent's reasons may be false. A `step_up` rule bounds what any approval can allow. ([v1.42](../../RELEASE-v1.42.0.md))
- **A stolen sign-in at the identity provider** can approve what its owner may. ([v1.47](../../RELEASE-v1.47.0.md))
- **Use counts are kept within a run.** Across runs, only `single_use` bounds a grant, by refusing standing ones. ([v1.51](../../RELEASE-v1.51.0.md))

## Kubernetes

- **The node agent is as trusted as the node's root.** It runs with nine capabilities rather than all of them, in the node's process namespace. Someone who controls it controls the node. ([why each](../security/node-agent-privilege.md))
- **It is in the path.** While it is down on a node, no supervised container starts there, and the ones it left running can use only what they already had open, until it is back and ends them. ([v1.60.1](../../RELEASE-v1.60.1.md))
- **An upgrade restarts supervised pods.**
- **While the webhook is down, no new pod starts** outside `kube-system` and VAREK's namespace, unless you set `admission.failurePolicy` to `Ignore`. ([the runbook](./runbook.md#the-webhook-is-down))
- **At most 256 supervised containers on a node.**
- **Runtimes:** containerd 2.2 or later, or CRI-O 1.35 or later. Sandboxed runtimes (gVisor, Kata) are not supported.
- **CRI-O 1.37 does not tell VAREK which seccomp profile a container has,** so only the webhook checks it there.
- **Google Kubernetes Engine:** Standard clusters with Ubuntu nodes only. Container-Optimized OS has no Landlock, and Autopilot admits no such DaemonSet.
- **Kubernetes versions:** CI tests 1.35, 1.36 and 1.37. The chart also installs on 1.30 to 1.34, untested.
- **A flow policy counts per node,** not across the cluster. ([v1.36](../../RELEASE-v1.36.0.md))
- **A pod's other containers share its network,** and can reach the agent's name server and the addresses it connects to. ([v1.34](../../RELEASE-v1.34.0.md))
- **VAREK never deletes its records.** Copying them off the node, and the disk they take, are yours.
- **An unexplained hang.** Twice in CI, a container's start under the node agent never finished. About 18,700 starts made to reproduce it all did, and we have not found the cause. ([what to do](./runbook.md#a-pod-is-refused-or-does-not-start))

## Assistants that run somewhere else

For Claude Enterprise, Copilot Studio, ChatGPT, Gemini Enterprise and Google's Agent Gateway, the agent runs in its maker's cloud. VAREK decides the calls that service sends it.

- **Previews,** built against stand-ins, until a live run with each passes: Claude Enterprise, Copilot Studio, ChatGPT and Gemini Enterprise. Agent Gateway passed its live run on December 27, 2026, except for the classic Gemini Enterprise app, which is a preview there too.
- **Only what is routed through VAREK is decided.** Nothing VAREK can check shows that everything is.
- **For Claude Enterprise and Copilot Studio,** the service's own setting decides what happens while VAREK is down. Set it to refuse.
- **No rules by user.** The user is in every record.
- **No holds.** A call that needs an approval is refused, and asked again once it is approved.

## Records

- **The records show what VAREK decided,** in order, signed. They do not show what an allowed program did with what it was allowed.
- **The signer and the auditor use the same library,** OpenSSL. ([v1.41](../../RELEASE-v1.41.0.md))
- **A stolen signing key can't be revoked,** only replaced. The audit does not doubt what the old key signed before that. ([v1.49](../../RELEASE-v1.49.0.md))
- **Times are the host's clock,** unless an anchor on another host stamps them.
- **Root on the host** can use an attached signing device while it is attached. It can't copy the key. ([v1.49](../../RELEASE-v1.49.0.md))

## The Defense build

- **No inspecting proxy,** and with it no request rules, no credential release and no rules on MCP calls through it. MCP calls go through the gateway mode. ([v1.41](../../RELEASE-v1.41.0.md))
- **No signing key in a device.** ([v1.49](../../RELEASE-v1.49.0.md))
- **The Kubernetes components written in Go** are outside its FIPS statement. ([v1.41](../../RELEASE-v1.41.0.md))

## Platforms

- **Linux only,** with Landlock (kernel 5.13 or later), on x86-64 and arm64. On a Mac, VAREK runs the agent in a Linux virtual machine. Windows is not supported.
- **In a container without the node agent,** the Warden needs `CAP_SYS_ADMIN`. The agent never holds it. ([v1.32](../../RELEASE-v1.32.0.md))

## Not done yet

- **No review by an outside security firm.** The checks so far are VAREK's own.
- **No production pilot has finished.**
