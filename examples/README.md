# VAREK examples

VAREK decides whether each action an AI agent takes is authorized, against an
explicit, human-written policy, and enforces that decision at the Linux kernel
boundary (seccomp-BPF and seccomp user-notify). Every verdict is one of three:
SATISFIED, UNSATISFIED or UNKNOWN. Only SATISFIED runs. UNKNOWN is refused,
never guessed. Every decision is recorded as signed evidence that can be
audited later.

The examples below let you see this on your own machine.

## Start here

### [`varek demo`](../docs/aws-deployment-guide.md#74-first-see-varek-work-about-a-minute): three industries, one command

```bash
sudo varek demo all          # or: secops, healthcare, defense
```

Illustrative scenarios for Security Operations, Healthcare and Defense. In
each, a scripted agent (no AI model, no API keys, no outside network) takes
six actions under the Warden with that industry's Core policy pack. Some
run (SATISFIED); others are refused because a rule forbids them
(UNSATISFIED) or because no rule allows them (UNKNOWN). In Security
Operations, isolating a production server waits for a person's approval.
Each run is then audited from its saved evidence, and three kinds of
tampering are shown being caught. Plain-language output by default;
`--technical` for every record. Needs root on Linux (the AWS Marketplace
image included); changes nothing on the host. Built into the `varek`
command from v1.49.0.

### [Audit reconstructibility demo](./audit-demo/)

One script that builds VAREK from a release tag and runs an agent under the
Warden: file opens, a direct network connection, MCP tool calls and HTTPS
requests through VAREK's egress proxy, each allowed or refused by policy. It
then audits the run from four saved files (the verdict log, the policy, the
Warden's public key and the anchor) and tampers with that evidence in 18 ways,
showing which check catches each one, including forged authorizations refused
by the independent certificate checker with the signatures and anchor
bypassed.

Runs as root on a disposable Linux x86_64 VM or cloud instance (Ubuntu 24.04
or Fedora tested). Takes a few minutes. See its
[README](./audit-demo/README.md) for the commands.

### [Sandboxing an agent that downloads media](./agent_media_sandbox/)

An agent that fetches images, audio, video or documents runs unmodified under
the Warden, which decides each network connection and file open against a
policy that limits where the agent may download from and where it may write,
and refuses any other program launch. The agent imports nothing from VAREK;
the same policy works with any agent framework or model.

## Deploying VAREK

| Where | Guide |
|---|---|
| AWS (EC2 and AWS Marketplace) | [docs/aws-deployment-guide.md](../docs/aws-deployment-guide.md) |
| Red Hat Enterprise Linux 9 | [docs/install/rhel9.md](../docs/install/rhel9.md) |
| Containers | [packaging/container](../packaging/container/README.md) |
| Kubernetes (Helm) | [packaging/helm/varek](../packaging/helm/varek/README.md) |
| Amazon Bedrock AgentCore (measurements) | [packaging/agentcore](../packaging/agentcore/README.md) |

## Earlier material (not maintained)

These folders are kept for the project's history. They do not describe VAREK
as it is today and should not be used to evaluate it.

- [`v1.2-demo/`](./v1.2-demo/): the v1.2 evaluator demo (April 2026). It uses
  the v1.2 policy format, which later releases replaced.
- [`integrations/`](./integrations/): examples from the project's earlier phase
  as a typed language for ML pipelines (SYNAPSE), before VAREK became an
  authorization runtime for AI agents. See
  [integrations/README.md](./integrations/README.md).
