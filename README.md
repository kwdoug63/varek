# VAREK™

### Kernel-enforced, proof-checked authorization for what an AI agent's process actually does.

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Language](https://img.shields.io/badge/language-v1.0%20stable-blue.svg)](https://github.com/kwdoug63/varek/releases)
[![Runtime](https://img.shields.io/badge/runtime-v1.61.0-green.svg)](https://github.com/kwdoug63/varek/releases)
[![Verdict](https://img.shields.io/badge/verdict-SATISFIED%20%7C%20UNSATISFIED%20%7C%20UNKNOWN-7a5cff.svg)](#the-verdict-model)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16965/badge)](https://www.bestpractices.dev/projects/16965)

> **Reporting vulnerabilities:** [private vulnerability reporting](https://github.com/kwdoug63/varek/security/advisories/new) or [SECURITY.md](./SECURITY.md). Do not open public issues.

## What VAREK is

VAREK decides whether an AI agent's planned actions are allowed **before** they
execute, and enforces that decision at the kernel boundary.

An agent's intended actions are represented as an **action-graph** — a directed
acyclic graph of planned actions. Before the agent starts, the Warden's optional
`--plan` gate checks a declared action-graph: every step against the policy and,
with `--flow-policy`, the data flowing along its edges. While the agent runs, the
**Warden** pauses each file open, file lookup (`stat`, `access`, `readlink`),
connect, program launch and datagram send at the kernel (via seccomp-BPF and
seccomp user-notify) and decides it before the kernel carries it out. File opens, lookups and
connects are decided by an **SMT decision procedure**: in the Warden, a
purpose-built procedure for a decidable fragment — bounded strings for the object
(prefix, exact, suffix, contains and glob matching), bitvectors for the open
flags — that decides in microseconds with bounded worst case, is cross-checked
against an off-the-shelf SMT solver, and returns UNKNOWN for anything outside its
fragment rather than guessing. Every file open and connect it authorizes, and
every lookup it decides, carries a certificate that a small, independently
written checker must accept before the call takes effect. Lookups of the
directories leading to an allowed path, and of descriptors the agent already
holds, are answered without a decision. Since v1.21.0 a connect is decided on the
destination the Warden copied once, and an allowed one is dialed by the Warden
and handed to the agent as a connected socket; the agent's own network namespace
stays empty. A datagram send that names a destination is refused whatever the
policy says; a send with no destination goes to the peer of a connect the Warden
decided. Every launch after the agent's own is refused too, unless the policy
opts in with `require warden 1.27` (v1.27.0): then each is decided, and the
kernel's Landlock holds the agent to the programs the policy allows; from
v1.27.1 the directories it may write are also mounted `noexec`, so nothing
written during the run is launched or mapped executable. From v1.28.0 the agent
can hold only placeholders for the credentials it uses: the egress proxy puts
the value into a request only in the header an allowing rule names, on a
request the Warden decided SATISFIED, and `varek revoke` refuses every later
call of a run. From v1.28.1 every decision record says whom it was for: the
user an identity provider vouched for, the agent, and the sub-agent that made
the call, each sub-agent held in a control group of its own from its launch.
From v1.29.0, `sudo varek run -- claude` (or another agent) runs with nothing
set up first: VAREK writes a policy for the run, opens files as the agent's own
user so the kernel's permissions hold as well as the policy, and a dry run
records what a narrower policy would refuse, for `varek policy suggest` to draft
from. From v1.31.0 a local MCP server is held to the rules written for it and
none of the agent's, a call to a remote MCP server is decided by its method and
tool, an MCP token reaches only the server it was issued for, and the verdict
stream exports as OCSF events a SIEM can read. Every verdict is one of three — **SATISFIED**,
**UNSATISFIED**, or **UNKNOWN** — and it fails closed: a paused call that cannot
be proven allowed never runs. System calls the kernel filter admits without
asking (memory, time, threads, and reads and writes on descriptors the agent
already holds, whether the Warden opened them or the agent made them, such as
sockets and pipes) run undecided, and the rest are refused outright.

The design premise is a clinical one: you do not deploy a system that is
*usually* right when the cost of being wrong is unbounded. UNKNOWN is therefore a
first-class verdict, not an error path — VAREK never coerces "cannot prove safe"
into a pass.

VAREK has two layers, developed in sequence:

1. **The Warden runtime** — the verification and enforcement layer. It is where
   active development lives and where the verification thesis above is realized.
   **Current release: v1.61.0.**
2. **VAREK the language** — a statically-typed, LLVM-compiled language for AI/ML
   pipelines, where unsafe operations are not expressible in the first place.
   **Stable at v1.0.**

The runtime can protect any agent stack (LangChain, AutoGen, CrewAI, custom
orchestrators), and it does not depend on the model provider or agent platform:
the decision is made and enforced outside the agent, at the kernel boundary, and
its evidence — the verdict stream and the CycloneDX 1.6 export — can be inspected
without relying on the agent's vendor. The language is for pipelines you write fresh. They are useful
independently and complementary together.

## The verdict model

Every decision is total and three-state. There is no fourth outcome and no
silent default.

| Verdict | Meaning | Disposition |
|---------|---------|-------------|
| **SATISFIED** | Provably allowed under the policy, within the decidable fragment. | Proceed. |
| **UNSATISFIED** | A concrete policy violation, identified. | Refuse. |
| **UNKNOWN** | Cannot be decided either way within bounds. | **Fail closed** — never coerced to a pass. |

A two-state allow/deny system must convert every UNKNOWN into a false allow or a
false block. VAREK refuses that conversion. In the running agent an UNKNOWN is
refused, like an UNSATISFIED (symmetric suppression). At the `--plan` gate with a
`--flow-policy`, it goes to the deterministic disposition that policy declares,
and the Warden refuses to start unless a check at load time certifies that every
refusal ends in an automated outcome, so none needs a human to break a loop (see
progress-safety, below). That refusal is what separates a verifier from a
heuristic — nothing is SATISFIED unless it is provably safe.

## Layer 1 — the Warden runtime

### What it does

Warden sits between an agent framework and the operating system. Before contained
code opens or looks up a file, connects, sends a datagram or launches a program,
the Warden decides that call and enforces the verdict at the kernel; with
`--plan`, the whole declared action-graph is also checked before the agent
starts. Since v1.21 an allowed connect is dialed by the Warden itself and the
connected socket handed to the agent, the way allowed files have been handed
over since v1.12. This is structural containment — not a string-match denylist that
falls to absolute paths, base64 encoding, or renamed binaries.

The runtime line has progressed well beyond simple syscall containment:

- **v1.7 — cross-action data-flow verification.** Reasoning across edges of the
  action-graph, not just per-action checks. Run by the Warden's `--plan` gate
  with `--flow-policy` since v1.18.0; through v1.17.0 it was a library with tests
  that the Warden did not call. Since v1.20.0 a plan step can declare fields
  besides its target, which the flow rules can match.
- **v1.8.2 — bounded-refusal breaker.** A loop bound in the trusted boundary,
  keyed by `(session, action-graph signature)`, so a stuck planner cannot
  resubmit the same refused action-graph forever: after the policy's refusal
  budget, the outcome is a declared terminal (deny, or a pre-authorized action).
  Each verdict stays a pure function of `(plan, policy)`; the breaker only
  interprets the *sequence* of verdicts. In the Warden since v1.18.0, with its
  counts kept across runs in a state file the agent cannot reach. Since v1.19.0
  it also bounds each session (`session_refusal_budget`), so a planner that
  submits a different graph each time is stopped too.
- **v1.9.0 — progress-safety / HOOTL.** A load-time liveness proof that certifies
  human-out-of-the-loop operation per policy: for every non-authorizing verdict,
  a deterministic, automated terminal outcome is reachable in finitely many steps.
  "Never requires a human" becomes certified rather than hoped. Since v1.18.0 the
  Warden runs it on the `--flow-policy` at startup and refuses to start if it
  fails.
- **v1.61.0 — VAREK on Kubernetes, ready for production.** The node agent no longer runs as `privileged: true`. It names the nine capabilities it uses, each with why, and takes the runtime's default seccomp profile. It reads the runtime's connections side by side, so a slow one no longer holds up the node. Each release now creates 100 supervised pods at once, fills a node to its 110, and upgrades the last release's charts and rolls them back, before anything is published. Operators get a [runbook](./docs/operations/runbook.md) whose commands CI runs, one [page of limits](./docs/operations/limits.md), and a table of what VAREK costs. What VAREK decides, its certificates and the grammar are 1.60.0's ([release notes](./RELEASE-v1.61.0.md), [design](./docs/security/v1.61-production-readiness.md)).
- **v1.60.1 — No container outlives its supervisor (a security patch release of v1.60.0).** On Kubernetes, a container kept running when the node agent and its supervisors ended together. The calls VAREK decides failed, but files and connections already open stayed usable, unrecorded. Stopping the node agent now ends its containers first, each stream closed and signed, and a node agent that starts ends any container left behind. Supervised pods restart in an upgrade ([release notes](./RELEASE-v1.60.1.md)).
- **v1.60.0 — The calls Google's Agent Gateway asks about.** Agent Gateway is the point in Google Cloud that an agent's outbound calls pass through. With `hook agent-gateway gateway=NAME`, it asks VAREK about each call an Agent Runtime agent makes to the policy's MCP servers. `varek-extproc`, a small Go service, holds each request until all of it has come, and `warden POLICY --decide-hooks SOCKET` decides it as a local agent's gateway call, arguments included. The gateway sends on exactly the bytes VAREK decided, and a refused call never reaches the server. Until the Warden has said yes, every way out is an error, so nothing goes through when VAREK is down. Nothing changes in the agent or the server, and VAREK holds no credential of theirs. Each record names the agent, from a header Google signs. `varek hooks check --platform agent-gateway` writes the two files Google Cloud imports. Google's Identity-Aware Proxy has to cover every other destination. See [`RELEASE-v1.60.0.md`](./RELEASE-v1.60.0.md) and [`docs/install/agent-gateway.md`](./docs/install/agent-gateway.md).
- **v1.59.0 — A data feed and a parser for Google Security Operations.** Many security teams take logs in only through a feed. `varek export --format secops-feed` sends a run's OCSF events to a webhook feed in the organization's own Google SecOps instance, and `--format secops --secops-content raw` sends the same lines through `logs:import` with a Google Cloud identity and no key to keep. Google then holds each event as VAREK wrote it, and a parser in this repository (`integrations/secops/parser`) turns it into the UDM event that `varek export --format secops` already sends, so the five detection rules and the dashboard read both. `varek secops setup` asks for the feed's address and keys without showing the keys, and offers a test event. Google's own engine ran the parser on 184 sample events, and its answers are kept with it for the tests. An export with `--follow` no longer holds events back behind the agent's launch. What the Warden decides, its certificates and the grammar are 1.58.0's. See [`RELEASE-v1.59.0.md`](./RELEASE-v1.59.0.md) and [`docs/install/google-secops.md`](./docs/install/google-secops.md).
- **v1.58.0 — Gemini Enterprise's custom MCP servers, decided by VAREK (preview).** Gemini Enterprise, the classic app and the new Gemini on business plans, calls custom MCP servers by URL from Google's network, with the user's token from the organization's own identity provider. As for ChatGPT, VAREK becomes that server: `varek hooks serve --platform gemini`, under `hook gemini issuer=URL base=URL [audience=VALUE] clients=ID,...`, and `warden POLICY --decide-hooks SOCKET` check each token (the client is required, and `audience=` makes Okta's and Entra's tokens usable), decide each call by the policy's `mcp` rules exactly as a local agent's gateway call, and forward only what is allowed, with VAREK's credential, never the user's token. In front, a door on Google Cloud Run (`tools/gemini-door`) admits only the organization's own Gemini service agent. Each call is certified, recorded with the user, audited and exported to OCSF. The release also bounds two tables that grew until a Warden restarted, returns a grant's working memory to the kernel, and fixes faults in approvals and in the audit. A preview until a live run passes. See [`RELEASE-v1.58.0.md`](./RELEASE-v1.58.0.md) and [`docs/install/gemini-enterprise.md`](./docs/install/gemini-enterprise.md).
- **v1.57.0 — ChatGPT's custom MCP servers, decided by VAREK (preview).** ChatGPT has no hook: its tools are custom MCP servers an administrator connects by URL, called from OpenAI's cloud. So VAREK becomes that server. `varek hooks serve --platform chatgpt` serves one route per `mcp gateway` under `hook chatgpt issuer=URL base=URL`, with the protected-resource metadata and the 401 challenge that have ChatGPT sign the user in at the organization's identity provider. For each request `warden POLICY --decide-hooks SOCKET` checks the user's token in C (the provider's keys, the issuer, the route as its audience, the client, the times), then hands the front a connection to `warden-proxy`, which decides the JSON-RPC call by the policy's `mcp` rules exactly as a local agent's gateway call, with every argument matcher from v1.48 on, and forwards only what is allowed, with VAREK's credential and the verified user's header, never the user's token. A refused call comes back as the tool's error naming its record. VAREK is in the path, so it fails closed: while it is down, the tools can't be reached. Each request and call is certified, recorded in a signed stream with the user, audited and exported to OCSF; VAREK's dry run comes first. A preview until a live run in a ChatGPT workspace passes. See [`RELEASE-v1.57.0.md`](./RELEASE-v1.57.0.md) and [`docs/install/chatgpt-enterprise.md`](./docs/install/chatgpt-enterprise.md).
- **v1.56.1 — VAREK Enterprise on Microsoft Marketplace (a patch release of v1.56.0).** The license check knew only AWS, so on an Azure VM it would have refused the HIPAA and SOC 2 packs. It now also accepts the Microsoft Marketplace plan the VM was deployed from, read from Azure's instance metadata service with no managed identity, role or credentials; nothing leaves the host. `packaging/azure-marketplace/` builds the image on Ubuntu Server 24.04 LTS, Gen2: install, hardening to Microsoft's Linux certification, a PASS/FAIL checklist, deprovisioning, and a runbook through the Azure Compute Gallery to Partner Center. AWS is unchanged; the Warden decides nothing differently. See [`RELEASE-v1.56.1.md`](./RELEASE-v1.56.1.md).
- **v1.56.0 — Copilot Studio's tool calls, decided by VAREK (preview).** A Copilot Studio agent runs in Microsoft's cloud, and its connectors, flows and MCP tools are called from Microsoft's network, on no host VAREK could see. Copilot Studio's external threat detection posts each tool call a generative agent is about to make to an outside service, with an Entra access token, and waits for `blockAction`. `varek hooks serve --platform copilot` answers its two endpoints, and `warden POLICY --decide-hooks SOCKET`, under `hook copilot tenant=UUID app=UUID audience=URL`, checks the token first, in C (Entra's signature, the tenant, the application, the audience, the times), then decides the call by the policy's `mcp` rules: `tools/call` of the tool's `id` on an address for its type (`https://connector.copilot.invalid/`), its `inputValues` as arguments, with every argument matcher from v1.48 on. The planner's context (the user's message, the chat, earlier tools' outputs) is never read: the record keeps its size and SHA-256. Each call is certified, recorded in a signed stream with the agent, the environment and the Entra user, audited and exported to OCSF; VAREK's dry run comes first. A preview until a live run in a Power Platform environment passes. See [`RELEASE-v1.56.0.md`](./RELEASE-v1.56.0.md) and [`docs/install/copilot-studio-hooks.md`](./docs/install/copilot-studio-hooks.md).
- **v1.55.0 — Claude Enterprise's tool calls, decided by VAREK (preview).** In Claude Enterprise the agent, its tools and its connectors run at Anthropic, on no host VAREK could see. Claude Enterprise's inference hook posts each request Claude is about to act on, signed, to a URL the organization's Owner sets, and waits for allow or deny. `varek hooks serve` checks the signature and time, and `warden POLICY --decide-hooks SOCKET`, with no agent, decides each call by the policy's `mcp` rules on an address its `tool_info` gives (`https://platform.hooks.invalid/` for Anthropic's tools, a verified connector's own origin), with every argument matcher from v1.48 on. A request is allowed only when every call is; a deny names the first refused call and its record. Each call is certified, recorded in a signed stream with the person and application, audited and exported to OCSF; a dry run and Anthropic's shadow mode come first. A preview until a live run in an Enterprise organization passes. See [`RELEASE-v1.55.0.md`](./RELEASE-v1.55.0.md) and [`docs/install/claude-enterprise-hooks.md`](./docs/install/claude-enterprise-hooks.md).
- **v1.54.0 — A rule compares two arguments, or an argument with the time.** An `arg` matcher could compare an argument only with a constant, so a policy couldn't say that a booking's end is after its start, that a transfer's source isn't its destination, or that a job runs within the next week: it listed constants, or allowed them all. `arg /end gt /start` compares two of a call's arguments (integers as numbers, RFC 3339 times as instants, other values by their bytes for `eq` and `ne`), and `arg /run_at within now..now+7d` compares one with the Warden's clock. For a tool whose rules read the time, the Warden writes the reading into the call's object as `@now`, so the decision, its certificate and the audit read the same time, and a held call is decided again at its release. A grant keeps its rule's time bound, so a standing grant can't outlive it. A comparison is only as true as the values the call carries, and the time is the host's clock. The grammar is 1.54 ([release notes](./RELEASE-v1.54.0.md), [design](./docs/security/v1.54-arg-compare.md)).
- **v1.53.0 — An approval binds an argument its rule doesn't decide on.** A `step_up` rule's proposal named only the arguments the rule decided on, so the grant allowed the call with any value elsewhere: approve a payment of 200 and it went to any recipient. `arg /recipient bind`, on a `step_up` or `defer` rule, holds on every value and on absence, so no decision changes, and the proposal names the call's recipient: the grant allows that payment to that recipient and no other. And an approval's allow line must now be its proposal's, byte for byte, so an approver can't leave out or widen a value the proposal names; the audit checks the same. A bound value is recorded and shown as a named one is, and counts toward the object's 4,095 bytes: bind a digest of a long argument. Lint now names the earlier lines that cover a rule that can never fire. The grammar is 1.53 ([release notes](./RELEASE-v1.53.0.md), [design](./docs/security/v1.53-bind.md)).
- **v1.52.0 — Lint decides whether a rule with arguments can fire.** Until now lint left every rule with `arg` matchers undecided, the rules on writes, deletes and payments among them, so a rule that could never fire went unreported: a `step_up` on `/etc/hosts` after a deny on `/etc`, a deny on `range 10..20` after an allow on `1..50`, a matcher under an argument required absent. Lint and the Warden's load-time analysis now decide each one, with the SMT decision procedure, on calls: REACHABLE with a call that reaches it, which the rules' own evaluation checks first; DEAD, which fails lint like any dead rule; or not decided with a reason, past a budget. Rules without arguments get the same answers as before. The answers are cross-checked against the reference solver, which decides each rule on calls from its own reading of the policy. Nothing the Warden decides at a call changes, and the grammar stays 1.51 ([release notes](./RELEASE-v1.52.0.md), [design](./docs/security/v1.52-arg-reachability.md)).
- **v1.51.1 — lint says what it could not decide, and which arguments an approval can't bind (a patch release of v1.51.0).** Lint's summary counted every rule it could not decide as one that can fire, so a policy of `tools/call` rules that name arguments read `0 can never fire` although lint had decided almost none of them. Lint's last line and the Warden's load summary now add the rules not decided (`N rules, D can never fire, U not decided`), and stay as they were when every rule is decided. On a `step_up` rule for a tool, lint and the Warden note each argument another rule for that tool decides on and the `step_up` rule doesn't name: an approval under it can't bind that argument, so it allows the tool with any value there. The note names the rule and a matcher that would bind it. The release notes add three notes for policy writers: name on a `step_up` rule every argument an approval must bind; a grant's `until` is absolute; argument matchers compare an argument with a constant. The Warden decides nothing differently, and the grammar stays 1.51. See [`RELEASE-v1.51.1.md`](./RELEASE-v1.51.1.md) and [`docs/security/v1.51.1-lint.md`](./docs/security/v1.51.1-lint.md).
- **v1.51.0 — A cap on how often an approval may be used.** A grant's count was the approver's to write, and a grant with only an `until` allowed any number of calls until it expired. Now the policy can bound it. `max_count=N` on a `step_up` rule (or a `defer` rule with `escalate`, or `on unknown defer escalate`) means every grant under it says `count M` with M no more than N. `single_use` means one approval, one call: count 1, no standing grant, and one grant text approved once a run. Both grant parsers enforce the cap, so a grant past it is refused at the start, on the approvers' socket and from an identity provider alike; `varek pending` shows the cap and `varek approve` refuses a narrowed grant past it before sending. Each use under a capped line is certified with its number and its grant's count, which the independent checker verifies and the audit recounts from the stream; OCSF, Sentinel, SecOps and Splunk carry them. A standing grant whose `until` has passed is now skipped and recorded (`grant_skipped`) instead of refusing the run's start (`--grants-strict` keeps the refusal). The grammar moves to `require warden 1.51`; a policy without a cap runs exactly as in v1.50.0. The 24-hour soak passed on the final commit, its run D under caps: 1,440 single-use approvals, a standing grant's 1,440 uses numbered under its cap, and 1,440 grants joined from two approvals each, every use numbered as the audit recounts it. See [`RELEASE-v1.51.0.md`](./RELEASE-v1.51.0.md) and [`docs/security/v1.51-grant-count.md`](./docs/security/v1.51-grant-count.md).
- **v1.50.0 — A tool-call gate for LangChain and LangGraph, and a local model demo.** An agent built with LangChain or LangGraph sends each tool call to VAREK's gate, and the tool starts only when the verdict is SATISFIED: `create_agent(model, tools, middleware=[VarekToolGate()])`, or `tool_node_wrappers()` for LangGraph's `ToolNode`. UNSATISFIED and UNKNOWN are returned to the model as the tool's result, with the policy's reason. A manifest says what each tool does, and the Warden decides those actions as a plan under the run's policy, each SATISFIED step's certificate checked by the independent checker. The agent still runs under `varek run --hold-to-plan`, so what a tool really does is decided again at the kernel. `examples/local-llama/` shows it on Mistral 7B through Ollama, offline, with a prompt-injected alert, run with the gate and without it. The Warden's decisions are those of v1.49.0. See [`RELEASE-v1.50.0.md`](./RELEASE-v1.50.0.md).
- **v1.49.0 — Signing keys held in a device, and confidential VMs.** The key that signs the verdict stream can be held in a PKCS#11 token (an HSM, a smart card) or a TPM, where root on the host can use it but not copy it: `--sign-key` takes a `pkcs11:` URI or a TSS2 key file, loaded through OpenSSL's providers, and VAREK still implements no cryptography of its own. `run_start` records where the key is held, with each module's SHA-256, and `--require-hardware-key` refuses a key file. A device key's checkpoints are signed by a signing thread, off the decision path, so a call's p99 falls below a key file's. `varek init --make-key` makes the key in the device, and `varek key rotate` hands over to a new one with a record both keys sign, which the audit follows. Approvers', grants', plans', the evidence's and the node agent's keys can be held in a device too, and the chart takes a token's key. A confidential-VM profile runs the Warden unmodified on Google Cloud (AMD SEV-SNP, Intel TDX) and Amazon EC2 (AMD SEV-SNP). v1.49.0 also releases `varek demo`. See [`RELEASE-v1.49.0.md`](./RELEASE-v1.49.0.md).
- **v1.48.0 — Deciding and narrowing an MCP call's arguments.** An mcp `tools/call` rule can match the call's arguments by JSON pointer (`arg /project_id in ["p1","p2"]`, `range`, `prefix`, `glob`, `=`, `absent`, and `only` for no others). warden-proxy reads them from the body the server will act on, and the Warden decides one canonical object, certified and checked as every decision is. An allow rule's `drop` and `set` narrow the arguments the server gets (a MODIFY the checker confirms, its body's SHA-256 recorded), and a `step_up` rule's proposal names the call's values, so the approver approves this call on this record. The record holds the arguments the policy names, or only their digest (`record-args=hash`); the exports carry the same. v1.48.0 also releases v1.47's work, approvers from your identity provider (below).
- **v1.47 — Approvers from your identity provider** (released in v1.48.0; v1.47.0 was not released as a number). A `step_up` rule can name an IdP group (`approvers=idp:GROUP`), and a person the company's IdP signs in approves from a Slack or Teams card. The approval is an ID token whose nonce binds it to the run, the proposal and the grant's exact text, verified against the issuer's keys and checked by the Warden (the group, the age, a `jti` used once); the grant names `idp:ISSUER#SUBJECT`. The approval relay posts the cards and runs the sign-in, deciding nothing. A grant can be revoked. On Kubernetes the node agent takes these approvals, with `notify=`, `mode=hold`, standing grants and approved plans, and the chart runs the relay. Every export names the person. See [`RELEASE-v1.47.0.md`](./RELEASE-v1.47.0.md).
- **v1.46.0 — Data flow across calls.** A run carries labels, the classes of data it has read, and every later decision is made with them. A rule with `label=phi` confers `phi` when it allows a call that reads (an open, a proxied request, an MCP call), and the run holds it to its end, shared by its sub-agents and confined servers. While a sticky label is held, a send (a connect, a request, an MCP call) is decided only by rules whose `holding=` names it, so the send allowed before a read of sensitive data is refused after it, unless the policy names that destination or a person approves that one send (a grant's `holding phi` line); `deny path / write holding=phi` keeps writes in too. The decision procedure decides with the set, the certificate carries it, the independent checker checks it, and the audit replays it from the signed stream; each export carries the labels, with a rule for a send refused while holding labelled data. AARM's tests for R2 and R3 run in `mode=hold` and pass. v1.43 and v1.44's work, the Palantir Ontology MCP gateway and the export to Google Security Operations, ships here as previews, built against stand-ins. The 24-hour soak passed, with the packs on the core build and on the Defense build in FIPS mode ([release notes](./RELEASE-v1.46.0.md)).
- **v1.42.0 — STEP UP and DEFER: approvals as grants.** A call a policy cannot settle on its own can now wait, for a person or for the context it needs. A `step_up` rule refuses the call and proposes its narrowest grant (`mode=grant`), or holds it at the kernel or the egress proxy until it is answered (`mode=hold`); `varek pending`, `varek approve` and `varek deny` answer it on the run's approvers' socket, the approver named by the kernel's peer credentials (an `approvers=` group, or root; never the agent's own user). An approval is a grant, limited in count, time and scope, that the decision procedure and the independent checker check like any authorization: the call is allowed only under the policy's `step_up` rule and one of the grant's rules both. A `defer` rule holds a call until a root-owned marker naming the run releases it or its timeout refuses it (or, with `escalate`, asks a person), and `on unknown defer escalate` asks a person for a call no rule names. `scope=run` freezes the whole run while a call is held. Approvals may be signed by keys the policy pins, with standing grants and plans approved ahead of time; `--intent` records the user's request for approvers to see, and `notify=URL` posts each proposal to a webhook. Every proposal, grant, use and ending is in the signed stream, replayed by the audit and exported as OCSF events, with a Sentinel rule for approvals nobody gave in time. AARM's conformance tests for R1 to R6 run in `mode=hold` and pass but for its two data-flow tests: four of AARM's five decisions, a claim of partial conformance in VAREK's own reading ([`docs/security/aarm-mapping.md`](./docs/security/aarm-mapping.md)). The grammar moves to `require warden 1.42`. Soaked for 24 hours: 1,440 held calls approved, 1,440 under a signed standing grant and 144 deferrals timing out, with the Defense build's packs in FIPS mode on RHEL 9 among it. See [`RELEASE-v1.42.0.md`](./RELEASE-v1.42.0.md) and [`docs/security/v1.42-step-up-defer.md`](./docs/security/v1.42-step-up-defer.md).
- **v1.41.0 — VAREK implements no cryptography of its own.** Every hash, signature, key and random byte of the Warden and its tools is now the host's OpenSSL 3, through one backend (`varek_fips.c`); libsodium and VAREK's own SHA-256 and Ed25519 code are gone. The verdict stream moves to format chain-2: a SHA-384 chain, signed with ECDSA P-384 (CNSA-aligned), and CycloneDX evidence signs with ES384. Logs and evidence written by v1.40 and earlier still verify; `sudo varek init` replaces a v1.40 host's Ed25519 key and keeps its public half for the old runs. The Defense build (`make DEFENSE=1`) runs only on a host in FIPS mode with its FIPS 140-3 validated module servicing every hash and signature (fail closed, otherwise), records `crypto_provider: fips` in each run's signed start, and leaves TLS-inspecting mode out, so its egress proxy links no crypto library; `varek_audit.py --require-fips` checks it. Accepted on RHEL 9.8 in FIPS mode. The user's token may also be signed RS384, PS384 or ES384, and the run id comes from the provider's random generator. The sector packs move to `require warden 1.29` (files opened as the agent's own user), and `varek export --format falcon` sends a run's events to CrowdStrike Falcon Next-Gen SIEM (tested against a stand-in). Soaked for 24 hours, the Defense build's packs in FIPS mode on RHEL 9.8 among it. Falcon Foundry and Wiz move to v1.44.0, after STEP UP and DEFER (v1.42.0) and Google Security Operations (v1.43.0). See [`RELEASE-v1.41.0.md`](./RELEASE-v1.41.0.md) and [`docs/security/v1.41-cryptography.md`](./docs/security/v1.41-cryptography.md).
- **v1.40.0 — security operations: Microsoft Sentinel.** `varek export --format sentinel` sends a run's OCSF events, audited first, to Microsoft Sentinel's workspace as rows of `VarekOCSF_CL`, through the Azure Monitor Logs Ingestion API (a client secret from the environment, or an Azure VM's managed identity); `--follow` sends a live run's. `integrations/sentinel` deploys the table and data collection rule, three analytics rules and a workbook: a refusal raises an incident naming its policy line, a tampered verdict stream a High one, each judged when its row arrives, up to a day after the run. An export that fails partway names where its unsent events begin, and `--from-position N` sends the rest. The sector packs now say `require warden 1.27`: their `allow exec` lines decide which programs an agent may launch (any other refused), their writable directories are mounted `noexec`, and an agent starts under them with no refusals. Tested live in a Sentinel workspace, and with a 24-hour soak on GKE. CrowdStrike Falcon and Wiz move to v1.41.0. Includes v1.39.1's license check for AWS Marketplace's hourly listing. The Warden's code is unchanged. See [`RELEASE-v1.40.0.md`](./RELEASE-v1.40.0.md).
- **v1.39.0 — security operations: OpenTelemetry and Splunk.** A run's OCSF events, audited first as `varek export --format ocsf` writes them, go where security teams look. `varek export --format otlp` sends them to an OpenTelemetry collector (and through it to Grafana, Datadog, Honeycomb, Elastic) as OTLP log records, a refusal a WARN naming its policy line; `--format splunk` sends them to a Splunk HTTP Event Collector, and a Splunk app names their fields and gives a dashboard of refusals by policy line, agent and run, dry runs and failed audits. With `--follow` a live run's events go as they are decided. Keys come from the environment, never the command line; a refusal or lost batch ends the export with exit 1. Tested against Grafana Cloud and Splunk Enterprise 10.4.5: a live run's refusals there within about two seconds. Microsoft Sentinel, CrowdStrike Falcon and Wiz are v1.40.0. The Warden decides nothing differently. See [`RELEASE-v1.39.0.md`](./RELEASE-v1.39.0.md).
- **v1.38.0 — hardening: git's settings, the VM's agent user and network.** Three of v1.37.0's known limits closed. The baseline policy never writes the working directory's git settings and hooks (`.git/config`, `.git/hooks/`, a worktree's and a submodule's), which git runs, on a Mac outside the Warden too; reads and git's other files are as before. On a Mac, the agent runs in the VM as a user of its own without sudo, and a packet filter on the Mac (pf, its own anchor) keeps the VM from the Mac, link-local addresses (the instance metadata service) and the private networks while it runs. `mac_check.sh --sweep` passed on an EC2 Mac on this code, November 12, 2026. The baseline's change costs the agent `git init` at the root of the working directory, `git config` and `git push -u` there (a run that needs them takes `--policy`). See [`RELEASE-v1.38.0.md`](./RELEASE-v1.38.0.md).
- **v1.37.0 — macOS, through a Linux VM.** An agent on a Mac with Apple silicon runs inside a RHEL 9 aarch64 VM (`varek vm`, on Apple's Virtualization framework through vfkit), under the arm64 Warden, with the same policies, decisions, records and audit as on Linux; the Mac shares one directory with the VM, the project, and its other files are not in the VM at all. The Mac's checks, the full sweep inside the VM and a 24-hour soak passed on an EC2 Mac on this code, November 10 and 11, 2026. No policy line, rule or record changes meaning. See [`RELEASE-v1.37.0.md`](./RELEASE-v1.37.0.md).
- **v1.36.3 — the container a connection names, confirmed (a security patch release of v1.36.2).** The node agent took the container id, bundle and annotations a runtime's connection named as sent; since v1.36.0, a pod allowed a hostPath of the node agent's socket's directory, running as root, could have a process of its own supervised as another pod's container. From v1.36.3 the node agent confirms the container by its process's cgroup, its bundle by the runtime's directory, and its annotations by the bundle's `config.json`, and the admission webhook refuses a pod that mounts the socket's directory. The Warden decides nothing differently. See [`RELEASE-v1.36.3.md`](./RELEASE-v1.36.3.md).
- **v1.36.2 — the node key published again, and a test for `varek-crds` (a patch release of v1.36.1).** The NRI plugin now publishes a node's new key whenever the node agent makes one; through 1.36.1 it published once, so a key made after the plugin started (a node rebuilt with its key lost) went unpublished and that node's streams could not be checked against the cluster's list. The `varek-crds` chart has a `helm test`, a values schema and OpenShift's annotations; as a chart of CRDs it cannot be a Red Hat certified chart (chart-verifier's `not-contains-crds` flags CRDs in `templates/` too), while the `varek` chart is certified. `varek doctor` on a host with no settings warns instead of failing. A guide installs VAREK on RHEL 9, run end to end on RHEL 9.8 with SELinux enforcing. The Warden decides nothing differently. See [`RELEASE-v1.36.2.md`](./RELEASE-v1.36.2.md).
- **v1.36.1 — packaged for Red Hat's certification (a patch release of v1.36.0).** The images carry the labels and licenses Red Hat's container certification asks for, and CI runs its checks (preflight) on both on every change; each base image is pinned by digest. The custom resources are now a chart of their own, `varek-crds`, installed before the `varek` chart and upgraded by `helm upgrade`; the chart has a values schema, a `helm test` and OpenShift's annotations, and passes chart-verifier's partner profile where it runs without OpenShift. The Warden decides nothing differently. Upgrading from 1.36.0 takes one step for the CRDs. See [`RELEASE-v1.36.1.md`](./RELEASE-v1.36.1.md).
- **v1.36.0 — Kubernetes at parity, and the supported platforms.** Through v1.35 the node agent refused a pod whose policy needed credentials, sub-agents, confined MCP servers, the on-behalf-of chain or the dry run. From v1.36.0 each runs in a pod as on a host: credentials fetched on the node and given by a cluster-scoped `VarekCredential`, the pod holding a placeholder; sub-agents in groups below the container's own; the user's token from a Secret and the agent's SVID from the node's SPIRE agent; flow policies and trust bundles as `VarekPolicy` fields. The node image runs on amd64 and arm64; the audit reads a stream once in bounded memory, and streams rotate in signed segments; each node signs with its own key. Every supported platform runs in CI (CRI-O 1.35 to 1.37 under runc and crun, containerd 2.2 and 2.3, amd64 and arm64, SELinux enforcing, RHEL 9 (tested on Rocky Linux 9) and Amazon Linux 2023 hosts). 24 hours each on Amazon EKS (amd64 and Graviton) and single-node OpenShift 4.22: every turn done, each long agent's sub-agents launched 2,620 times and released as they ended, every probe held, every stream audited. Reviewed by AI review agents. See [`RELEASE-v1.36.0.md`](./RELEASE-v1.36.0.md).
- **v1.35.0 — Agent frameworks: plans from the framework.** Through v1.34 a plan was a file nothing outside the tests wrote, checked once and never held to. From v1.35.0 `varek plan generate` writes an agent's plan from its framework (Amazon Bedrock AgentCore, IBM watsonx Orchestrate, LangGraph, the OpenAI Agents SDK, the Claude Agent SDK and Claude Code), the adapter itself confined by the Warden, and `varek run --plan PLAN --hold-to-plan` holds the run to it: a call the policy allows and the plan does not name is refused as the agent makes it. Plans name MCP calls, sub-agents and credentials; `require plan` refuses a run not held to one; pods name theirs under the node agent. The plan's records name it by its SHA-256 in the audit, OCSF and CycloneDX. 24 hours on a host (a DigitalOcean droplet, Ubuntu) with an OpenAI Agents SDK agent held to its generated plan under `require plan`: 1,439 turns, every one done; each of the 429 probes refused outside the plan, and nothing else refused but what every run refuses; the stream audited and its 31,711 OCSF events valid; memory flat. Reviewed by AI review agents. See [`RELEASE-v1.35.0.md`](./RELEASE-v1.35.0.md).
- **v1.34.0 — Kubernetes: a node agent and a Helm chart.** Through v1.32 the Warden ran inside the agent's container, with capabilities and a cgroup namespace a cluster's admission policy refuses. From v1.34.0 one Warden on each node (a DaemonSet) supervises each annotated pod's containers from outside them, so the agent's pod passes Pod Security's "restricted" level: the runtime hands the node agent each container's seccomp notifications (`listenerPath`), and its calls are decided as on a host, with one signed, anchored stream per container. An NRI plugin (containerd 2.2+, CRI-O 1.35+) sets the Warden's own filter and puts a small launcher first to apply the launch set; a container it cannot carry, or does not adjust, does not run. The pod's network, stub resolver and egress proxy work in the pod; `VarekPolicy` resources, an admission webhook, an OCSF exporter and a signed Helm chart, with OpenShift's constraints. Credentials, sub-agents, confined MCP servers, plans and the dry run are not carried in pods yet (planned for v1.36.0). 24 hours each on Amazon EKS and on single-node OpenShift with SELinux enforcing, every probe held and every stream audited. Reviewed by AI review agents. See [`RELEASE-v1.34.0.md`](./RELEASE-v1.34.0.md).
- **v1.32.1 — rootless Podman without `--systemd=always` (a patch release of v1.32.0).** Podman mounts a rootless container's cgroup filesystem read-only; through v1.32.0 the Warden then refused sub-agents and confined MCP servers there unless the container ran with `--systemd=always`. Measured on rootless Podman, the bind remount it makes elsewhere works in a user namespace too, so from v1.32.1 it makes it there, and refuses, naming that flag or the missing cgroup delegation, only where the kernel or the delegation does not allow it. Every suite passes rootless without `--systemd=always`. See [`RELEASE-v1.32.1.md`](./RELEASE-v1.32.1.md).
- **v1.32.0 — containers: an official image, Docker and Podman.** Through v1.31.1 the Warden ran as root on a host, and under Docker's or Podman's defaults it refused to start. `ghcr.io/kwdoug63/varek` carries the Warden, its helpers and `varek` on UBI 9 minimal, its entrypoint `varek run --`, so the agent is the Warden's child in namespaces it makes inside the container. The documented settings, never `--privileged`: `--cap-drop ALL` and ten capabilities, each shown needed, `--cgroupns=private`, the runtime's default seccomp profile, VAREK's AppArmor profile or SELinux module (`container_init_t`), and rootless Podman with `--systemd=always`. Sub-agents and confined MCP servers run in a container: the Warden bind-remounts the container's own cgroup view read-write in its own mount namespace, and, with no process events there, tells a sub-agent of its launcher's image by its memory layout. `varek doctor` checks each setting and names the flag for a missing one; `varek run` refuses a container that cannot carry the run. Each tag's image is signed with cosign and carries a CycloneDX SBOM as a signed attestation. Every suite passes inside the container on Docker with AppArmor and on rootful and rootless Podman with SELinux; a 24-hour soak in a container. Reviewed by AI review agents. See [`RELEASE-v1.32.0.md`](./RELEASE-v1.32.0.md).
- **v1.31.1 — calls glibc and bash make (a patch release of v1.31.0).** The Warden refused `epoll_wait(2)` and `epoll_create(2)` on x86_64, so asyncio's default event loop failed under every policy; `pipe(2)`, so a shell's command substitution failed on RHEL 9; and, under a policy before 1.29, `getpgrp(2)`, so bash did not start. All four are admitted. See [`RELEASE-v1.31.1.md`](./RELEASE-v1.31.1.md).
- **v1.31.0 — MCP servers confined, MCP calls decided, MCP tokens bound, and an OCSF export.** Through v1.29.0 an MCP server the agent launched was decided by the agent's rules, a call to a remote MCP server was one `POST` to one URL, and no SIEM read VAREK's evidence. Under `require warden 1.31`, `mcp server NAME exec PATH [sha256=HEX]` declares a server: launched by the agent, it runs in a control group of its own and every call it and its children make is decided against the rules written `for=NAME` and no others, with the subject named in each certificate. The start is refused for a server file any subject may write, one whose SHA-256 is not its pin, or one that is or reaches an interpreter or a launcher; a confined launch whose environment names code (`PYTHONPATH`, `NODE_OPTIONS --require`, `LD_PRELOAD`, ...) is refused. Under `proxy inspect`, `allow|deny mcp URL METHOD [NAME]` decides each JSON-RPC call to a remote server on its method and the tool, resource or prompt it names, read by a strict parser from the body the server will act on, before any of it is sent. A credential with `audience=URL` is an MCP token, checked at fetch and released only into calls to that server; a token the agent sends that is the user's, for another audience, expired, or not a strict compact JWT is refused; `trust mcp-resource` finds the user's issuer through a server's protected resource metadata. `varek export --format ocsf` writes OCSF 1.9.0 events (`--follow` on a live run, `--verify` against the stream); the audit checks each decision against its subject's rules; `docs/standards/agent-baseline.md` maps the Agent Baseline's 35 controls. The rule cap is 512. Reviewed by AI review agents. See [`RELEASE-v1.31.0.md`](./RELEASE-v1.31.0.md).
- **v1.29.0 — `varek run` with nothing set up first, a dry run, and `varek policy suggest`.** Through v1.28.1 an agent ran under VAREK only after someone wrote a policy for it. With no settings, `varek run` now writes one for the run (root's, stored by its SHA-256, shown by `--show-policy`): the credential stores and keys refused first, the system read-only, the working directory and a private temporary directory writable, the home closed but for the agent's profile, launches of root's programs by name, no network but the profile's hosts. Profiles for Claude Code, the Codex CLI, the Gemini CLI, Aider, Python and Node.js were built from dry runs of the real agents and checked by running each enforcing against the same command without VAREK. Under `require warden 1.29` files are opened, and changed by name (unlink, mkdir, rename, chmod and the rest, each decided as a write), as the agent's own user, so a call needs the policy and the kernel's permissions both. `--dry-run` decides and records every call and lets through what the policy refuses (`"enforced":false`), except the hard-denied calls, the protected objects, Unix-socket connects and revocation; the audit verifies such a stream with exit 3, never 0, and every tool and the export say it was not enforced. `varek policy suggest` drafts exact rules from a run's refusals, each re-decided, and never makes active one for a credential store, another user's home, a deny rule's object or a program the agent wrote. See [`RELEASE-v1.29.0.md`](./RELEASE-v1.29.0.md).
- **v1.28.1 — who each decision was for: the on-behalf-of chain.** Through v1.28.0 a verdict said what the agent did and which rule decided it, but not on whose behalf. After `require warden 1.28`, `trust issuer URL audience AUD` names an identity provider and `--on-behalf-of FILE` gives the run the user's token (a JWT, possibly from an OAuth 2.0 token exchange): `warden-secrets` verifies its signature against the issuer's keys fetched over verified HTTPS (RS256, PS256, ES256 or EdDSA; `none` and HMAC refused), its issuer, audience and times, and its `act` chain, and only the verified claims reach the Warden. `trust spiffe DOMAIN bundle PATH` and `--agent-svid FILE` verify the agent's X.509-SVID. `subagent=NAME` on an `allow exec` rule makes the program it launches a sub-agent: the Warden gives it a control group (cgroup v2) of its own at its launch and attributes every call by its process's group, so a sub-agent's calls, and those of everything it starts, count as its own whatever it says about itself. Every decision record carries `obo` (`["user", "agent", "subagent:coder#1"]`) and `run_start` the verified chain; when the user's token expires the run is revoked (or, with `--on-behalf-of-expiry record`, recorded). The audit checks every record's chain against the launches and the policy; `varek runs`, `varek refusals --subagent/--user`, `varek policy show`, `varek doctor` and the CycloneDX export show it. The chain is recorded, not enforced: no rule depends on it yet. A 24-hour soak passed, every sub-agent's calls attributed to it and the run revoked when the user's token expired. Reviewed by AI review agents. See [`RELEASE-v1.28.1.md`](./RELEASE-v1.28.1.md).
- **v1.28.0 — credential release: the agent holds only placeholders.** An agent that calls an API needed the API's key in its own memory, where anything it ran could read it and send it anywhere a rule allowed. With `credential NAME from STORE:REF` (after `require warden 1.28`), a separate helper, `warden-secrets` (its own binary, recorded by hash, running as its own user), fetches each credential at startup from a file, HashiCorp Vault (KV, or a leased secret it renews) or AWS Secrets Manager, and hands the values to the egress proxy, never to the Warden. The agent gets a placeholder in `VAREK_CRED_<NAME>`. In inspecting mode, on a request an `allow request ... credential=NAME header=HEADER[:SCHEME]` rule decides SATISFIED (an `https://` rule only), the proxy puts the value in place of the placeholder in that header, and refuses the request if the header does not hold exactly the placeholder; a placeholder anywhere else is sent as it is. `varek revoke <run>` refuses every later call of the run, has the proxy clear every value and close every connection, and revokes the run's Vault leases. `run_start` records each credential's source, version and placeholder's SHA-256 (never a value), and the audit checks every request that carried one against its rule. A server the policy allows that echoes request headers back would hand the value to the agent: the policy must not allow such an endpoint. A 24-hour soak passed, every value only where its rule names it and the revocation honored. Reviewed by AI review agents. See [`RELEASE-v1.28.0.md`](./RELEASE-v1.28.0.md).
- **v1.27.2 — checkpoints within their bound (a patch release of v1.27.1).** A signed stream with the inspecting proxy could hold more than `checkpoint_every` records between two signatures when the agent made requests in bursts, and fail its own audit; a checkpoint is now written before any record that would pass the bound. Decisions were never affected; the fix was already in v1.28.0 and later. See [`RELEASE-v1.27.2.md`](./RELEASE-v1.27.2.md).
- **v1.27.1 — nothing written during the run is mapped executable.** v1.27.0 kept the agent from launching a file it wrote, but Landlock does not govern the executable mappings of shared libraries, so a library the agent wrote could still be loaded into an allowed program. Under the same `require warden 1.27`, the Warden now mounts every directory the policy lets the agent write `noexec` in its own private mount namespace, where it opens every file it hands the agent: a file there can be neither launched nor mapped executable (`EPERM`, `EACCES`), and a file that does not reach the agent through such a mount is refused. Anonymous executable memory (a JIT's) is unchanged, and this release does not claim to cover code written into memory. The operator can turn it off for a run with `--writable-exec`, which is recorded. `run_start` records each directory and the audit checks it against the policy. A 24-hour soak passed, every library the agent wrote refused. Reviewed by AI review agents. See [`RELEASE-v1.27.1.md`](./RELEASE-v1.27.1.md).
- **v1.27.0 — decided program launches.** Through v1.26.1 every launch after the agent's own was refused, so an agent could not run `git`, `python3` or a compiler even where the policy named them. With `require warden 1.27`, `allow exec` rules take effect: at startup the Warden expands them to the files they admit (with each dynamic program's loader) and the agent runs in a Landlock domain that lets it launch those files and no others; each launch is decided on its name by the SMT decision procedure, with a certificate, and recorded with the file's startup hash; before the Warden answers any call of a launched process it checks the process runs a program it decided to run, and kills it otherwise. Without Landlock, launches stay refused. gcc compiles and links under the Warden; a 24-hour soak passed. Libraries are not decided (planned for v1.27.1). See [`RELEASE-v1.27.0.md`](./RELEASE-v1.27.0.md).
- **v1.26.1 — the egress proxy's inspecting mode.** In SNI mode the Warden decides which site the agent connects to, but not what it asks there: inside TLS a request for any path, or with a `Host` for another site on the same CDN, went through. With `proxy inspect`, the proxy (now its own binary, `warden-proxy`, loaded into a sealed memfd and recorded by hash) verifies each server, terminates the agent's TLS with a CA made for the run and name-constrained to the policy's names, and reports every request; the Warden decides its method, path and query against `allow|deny request METHOD URL [max_body=N]` rules with the SMT decision procedure and certifies it before a byte of it is sent. Requests a server could read as another path are refused, bodies are bounded by `max_body` and recorded by length and SHA-256 (never stored), and hosts whose clients pin certificates can stay in SNI mode (`proxy passthrough host`). The agent's usual clients (Python, curl, Node.js, Java) trust the run's CA without changes. Every request is a chained record the audit asks of the policy again; `varek refusals`, the CycloneDX export and `varek bench --proxy` cover it. Reviewed by AI review agents. See [`RELEASE-v1.26.1.md`](./RELEASE-v1.26.1.md).
- **v1.26.0 — the egress proxy, SNI mode.** v1.24 and v1.25 decide a connect on its address, so an allowed name on a shared CDN address also reached every other site there. With `proxy on` (after `require warden 1.26`), connects on ports 80 and 443 (or `proxy ports`) are decided on the name the client asks for: a separate, unprivileged proxy reads the TLS SNI, the HTTP `Host` or a `CONNECT`, and the Warden decides that name with the SMT decision procedure, certifies it, dials only an address the name resolves to, and passes the socket to the proxy to relay. Names allowed only on proxied ports get synthetic addresses, so the agent sends no DNS for them. Plain HTTP is checked request by request; Encrypted Client Hello and QUIC on proxied ports are refused. `proxy upstream http://HOST:PORT` chains to a customer's egress proxy after the Warden decides. Every hand-off, decision and close is a chained record the audit checks. Reviewed by AI review agents. See [`RELEASE-v1.26.0.md`](./RELEASE-v1.26.0.md).
- **v1.25.0 — wildcard host names, opt-in.** v1.24 needed every name listed in advance, so an agent that reaches per-tenant names (`acme.api.example.com`) could not be supported. A policy can now allow every name under a domain: `allow host *.example.com:443 acknowledge=dns-channel`, after `require warden 1.25`. Under a wildcard the agent's lookups have to leave the host, so the rule is opt-in and says so: without `acknowledge=dns-channel` the policy is refused. A wildcard over a domain where anyone can create a name (a public suffix, the Public Suffix List's private section, or a VAREK list of 56 multi-tenant domains such as `my.salesforce.com` and `slack.com`, or a domain above one of these) is refused at load. The agent's lookups go to a stub resolver the Warden runs in the agent's own network namespace: a name no rule allows gets NXDOMAIN and nothing leaves the host, and a name a wildcard allows is looked up by the Warden and recorded. Each wildcard rule has budgets (256 new names a run and 30 lookups upstream a minute by default), every question is a chained record, and the audit checks every charge. A connect is decided over every name its address belongs to, with no limit. See [`RELEASE-v1.25.0.md`](./RELEASE-v1.25.0.md).
- **v1.24.0 — host names without agent DNS.** Through v1.23 a host rule matched only a numeric address, so a policy either hard-coded addresses that a cloud provider or content network moves, or let the agent reach a DNS server, through which it can send data out in its questions. A policy can now name hosts (`allow host api.salesforce.com:443`, after `require warden 1.24`). The Warden resolves every named host itself, through a resolver helper process, refreshes each at its TTL and records every lookup in the verdict stream; the agent reads `/etc/hosts`, `resolv.conf`, `nsswitch.conf` and `host.conf` views the Warden writes, and every connect to port 53 is refused. A connect is decided on its address and on each allowed name that address belongs to, the certificate covers the deciding name, and `varek_audit.py` checks every name binding against the lookup records. It ran 24 hours against Fastly, Cloudflare and CloudFront with 4,320 of 4,320 fetches succeeding while CloudFront changed its answer 2,034 times. An AI review found and fixed names that could lead to the host's own loopback services, forged streams the audit accepted, and writable opens of the resolver files. See [`RELEASE-v1.24.0.md`](./RELEASE-v1.24.0.md).
- **v1.22.0 — the `varek` command and `varek bench`.** One command runs and checks the Warden with shared settings in `/etc/varek/varek.conf`: `doctor`, `init`, `policy`, `preflight`, `run`, `refusals`, `audit`, `export` (signed CycloneDX 1.6) and `bench`; `sudo make install` puts it in `/usr/local/bin`. `varek bench` measures what mediation costs per call on the host it runs on, natively and under the Warden, and checks every verdict: on a 2-vCPU host an authorized open takes 70–80 µs under the Warden (2.4 natively), a refused open 53–57 µs, an allowed connect 143–148 µs (23–24 natively); the Warden's own time is 13–17, 56–66 and 114–118 µs ([results](./varek/v1_4/bench_results_v1_22_0.txt)). The "8 µs" median published with v1.14–v1.16 was the Warden's own time over a mix with no dialed connects, not what the agent waits. Also: the Core packs allow `/usr/lib64/` read-only (RHEL, Fedora, Amazon Linux), and the Warden builds on glibc 2.34. The Warden's decisions are unchanged. See [`RELEASE-v1.22.0.md`](./RELEASE-v1.22.0.md).
- **v1.21.1 — plan steps say how they open.** A plan step had no open flags, so the `--plan` gate decided a `file_open` step with the flags unknown, and a path the policy allows only read-only (every shipped sector policy's libraries, and data in four of them) was UNKNOWN at the gate although the runtime allowed the read. A `file_open` step may now declare `open=read`, or an access mode and flags (`open=O_WRONLY|O_CREAT|O_TRUNC`), and the gate decides it with those flags; anything it does not understand is UNKNOWN. Also corrects the sample plan and the data-flow threat model, which still said every connect step is refused. See [`RELEASE-v1.21.1.md`](./RELEASE-v1.21.1.md).
- **v1.21.0 — decided connections.** Through v1.20.0 a supervised agent had no network: every connect was refused, whatever the policy said, because letting an allowed connect continue in the kernel would let a second thread change the destination after the check. The Warden now decides each connect on the destination it copied once (the independent checker confirms any ALLOW), dials it itself from outside the agent's empty network namespace, and hands over the connected socket with `SECCOMP_IOCTL_NOTIF_ADDFD`, carrying over the socket options the agent set (the 58 the Warden knows; others set before the connect are not carried). TCP and connected UDP over IPv4 and IPv6, and Unix sockets decided on their canonical path (IPv6 decisions are tested; IPv6 dialing was not exercised on the release host, whose kernel has no IPv6, and the test reports it as SKIPPED there). The plan gate decides `net_connect` steps instead of refusing them. Tested with curl, Python `requests` and Node.js, and with a 2,000-attempt destination-swap race that reached the denied side 0 times. On a 2-vCPU test host a connect took about 75 to 125 µs longer than a native one at the median, and more at p99; a `requests.get` to a local server about 0.17 ms longer (1.21 → 1.38 ms). Figures in the release notes. Also: the sector policies' key and credential rules match in any case (`server.PEM`, `x.pem.bak`, `id_rsa` outside `.ssh` were allowed), Node.js runs under the Warden at all (`io_uring_setup` answers `ENOSYS`), and the preflight checks the plan gate's flow policy and count file. See [`RELEASE-v1.21.0.md`](./RELEASE-v1.21.0.md).
- **v1.20.0 — fields on plan steps.** A plan step had one field, its target, so flow rules could see nothing else it declared. A step can now carry up to 16 `key=value` fields after its target (quoted values may hold spaces: `contains="a customer record"`), and the Warden's `--flow-policy` rules match them like any named argument. The node check and the runtime still see only the target. Fields are the agent's declarations, so the Warden refuses a flow policy whose rules match them unless it declares `trust_declared_fields`. The plan file's lines may be 16383 bytes (were 1022); targets stay under 4096 bytes. See [`RELEASE-v1.20.0.md`](./RELEASE-v1.20.0.md).
- **v1.19.0 — a refusal limit per session.** The plan gate's breaker counted refusals per (session, plan), so a planner that changed one step each time got a fresh count every time and was never stopped. A flow policy now declares `session_refusal_budget N`, which the Warden requires: the Nth refused plan in a session, and every refused plan after it, is terminal, whatever the plans were. Authorized plans still run and do not reset the count. `--gate-status` and the `plan_gate` record report the session's count; the state file moves to format 2 and v1.18.0 tables still load. See [`RELEASE-v1.19.0.md`](./RELEASE-v1.19.0.md).
- **v1.18.0 — the claims and the code agree.** A review listed ten places where the published claims and the code disagreed; each is fixed in the code or in the claim. The `--plan` gate now runs the v1.7 data-flow check, the v1.8.2 refusal breaker and the v1.9 progress-safety check (`--flow-policy`; the breaker's counts persist across runs in a state file the agent cannot reach), which through v1.17.0 were a library the Warden did not call, and it refuses connect and launch steps the runtime would refuse. Flow rules can match a URL's host (`match url.host`) instead of a whole-URL glob that matched outside hosts. The CycloneDX export's attestation is derived from the stream, checks the policy file, can be signed (JSF, Ed25519) and is tested against the CycloneDX 1.6 schema. Refusal records name `EACCES`, the errno sent. Release notes, CHANGELOG and the spec paper are corrected where they described code that was never committed, and figures without a record are re-measured or restated. See [`RELEASE-v1.18.0.md`](./RELEASE-v1.18.0.md).
- **v1.17.0 — closing three live gaps.** The signing key, the anchor and the verdict stream are refused by identity (device and inode) on every open and lookup, so a bind mount or hard link into an allowed tree no longer reaches them; raw storage and memory devices are refused the same way whatever the policy says. `stat`, `statx`, `access` and `readlink` are mediated like opens: decided, certified, recorded and answered by the Warden, where they were admitted and unlogged. The agent runs as an unprivileged user with no capabilities (`--run-as`, default `nobody`), where it ran as root with every capability. Adds `make test-v1170` (48 checks). See [`RELEASE-v1.17.0.md`](./RELEASE-v1.17.0.md).
- **v1.16.3 — the Verdict Service's plan checker, in the repository.** `v1_6/plan_verify_cli.c` (`make -C v1_6 plan_verify`) is the file-in / JSON-out front end the VAREK Verdict Service runs; its source had existed only on the service host. Its JSON output is now escaped: before, a crafted target could make the output read as SATISFIED when the evaluator had decided UNSATISFIED. See [`RELEASE-v1.16.3.md`](./RELEASE-v1.16.3.md).
- **v1.16.2 — off-host anchor.** An anchor on the Warden's own host does not protect against that host's root, who also holds the signing key. `tools/varek_anchor_forward.py` sends each checkpoint off the host within about a second (spooling through outages) to an append-only receiver set up by `tools/varek_anchor_receiver.sh` — an SSH account that can only append well-formed anchor lines to a `chattr +a` file — or to any command. The preflight now checks the forwarder is running and warns when the anchor or the key leave that gap open. See [`RELEASE-v1.16.2.md`](./RELEASE-v1.16.2.md).
- **v1.16.1 — deployment preflight.** `tools/varek_preflight.sh` checks a deployment ahead of its first run: the build dependencies (libsodium is new in v1.16; `make deps` installs them), the build, the policy, and every location the Warden refuses at startup — the verdict stream file, the signing key, the anchor — checked with the Warden's own rules, plus an optional audited trial run. All seven shipped policies pass with the stream in `/var/log/varek/`. A CI job builds the Warden with libseccomp and libsodium. See [`RELEASE-v1.16.1.md`](./RELEASE-v1.16.1.md).
- **v1.16.0 — a verdict stream its holder cannot rewrite, and a bound on every decision.** Addresses the two limits v1.15.0 disclosed. Every record is hash-chained; with `--sign-key`, run_start, a checkpoint every 64 records and run_end are signed with Ed25519; with `--anchor`, each checkpoint is also appended to storage the log's holder cannot rewrite. `tools/varek_audit.py --pubkey --anchor` then catches any edit, insertion, removal or reordering before the last signature, and a stream cut short, by someone without the key, and any rewrite of anchored history even by someone with it; it verifies signatures with its own pure-Python RFC 8032 verifier. The Warden refuses to start if the policy would let the agent open the key, the anchor, the verdict stream itself or a raw disk. Globs are capped at 4,096 tokens per policy, which bounds the work of one decision; the worst case measured is about 26 ms median in the live Warden (v1.15's checker alone: 415 ms), and real policies are unchanged. See [`RELEASE-v1.16.0.md`](./RELEASE-v1.16.0.md).
- **v1.15.0 — certificates: every authorization independently checked.** Third release of the v1.10 verification program. Every SATISFIED verdict now carries a certificate — the deciding rule and a witness that its constant matches — and the Warden authorizes the action only if a separately written checker accepts it (`checker/vdp_checker.c`: about 540 lines, its own policy parser and matchers, no code shared with the decision procedure). A bug confined to the decision procedure can no longer authorize an action: a test build with a planted bug shows the checker refusing its wrong verdicts. Certificates and the policy's SHA-256 go into the verdict stream, and `tools/varek_audit.py` re-checks a saved run without trusting the Warden that made it. See [`RELEASE-v1.15.0.md`](./RELEASE-v1.15.0.md).
- **v1.14.0 — the bounded string fragment.** Second release of the v1.10 verification program. Path and exec rules take a matcher before the constant — `exact`, `prefix` (the default), `suffix`, `contains` or `glob` (`?`, `[...]`, `*`, `**`, and `/**/` for any number of segments) — so a policy can deny a kind of file wherever it appears under an allowed tree: private keys (`suffix .pem`), dotenv files at any depth (`glob /**/.env`), a patient's psychotherapy notes. Matching is on the resolved canonical path, so a symlink with an innocent name is decided as its target. Globs compile to a small automaton stepped word-parallel (well under a microsecond added per decision; bounded worst case). At load the Warden decides exactly, by an automaton search bounded at the 4095-byte length limit, whether each rule can ever fire, and `vdp_check analyze` prints a shortest witness for each rule that can. The cross-check adds an independent derivative-based procedure for reachability alongside the solver. Every v1.13 policy keeps its meaning (checked against the v1.13.0 build). The example sector policies now deny key material, dotenv files and `.ssh` under every allowed tree, plus sector-specific paths. See [`RELEASE-v1.14.0.md`](./RELEASE-v1.14.0.md).
- **v1.13.0 — the SMT decision procedure in the enforcement path.** First release of the v1.10 verification program. Every file-open decision (correction, v1.18.0: through v1.13.0 this said every Warden decision; datagram sends and the agent's own launch are not decided by it, and connects and later launches are refused whatever it says) is now made by an SMT decision procedure over a quantifier-free fragment of bounded strings (the object) and 32-bit bitvectors (the open flags), with a fragment boundary that returns UNKNOWN rather than guessing. Policies can now say read-only (`readonly`, `access=`, `+O_…`/`-O_…`); through v1.12 a path rule admitted every open flag, so the example sector policies' "(read)" rules and loader rules admitted writes by a root agent — they now enforce read-only. At load the Warden reports every rule that can never fire (it found one in four example policies). The procedure is cross-checked against an off-the-shelf SMT solver (zero disagreements over 26,624 checks, `make crosscheck`), and a verdict-distribution harness gates on `unsafe_satisfied == 0`: on its synthetic seed corpus v1.13 clears 85.4% of safe file opens with none unsafe authorized, where the policies as v1.12.4 shipped them cleared 75.6% and authorized 24 unsafe opens. Flag clauses constrain the flags passed to `openat()` (`readonly` is sound; `fcntl` can change `O_APPEND` and a few others later). Median latency unchanged. See [`RELEASE-v1.13.0.md`](./RELEASE-v1.13.0.md).
- **v1.12.4 — the `--plan` gate authorizes file opens again.** Optional plan-time verification had rejected every plan that declared a `file_open` action since v1.12.0: the per-open decision moved to the resolved canonical path, but the plan decider (which runs before the agent is forked) never filled it, so every file-open node was UNKNOWN. The decider now decides on the lexically canonical form of the declared absolute path, so a plan opening a policy-allowed file verifies again; a `..` that lexically escapes, or a relative path, stays UNKNOWN. The gate does not follow symlinks (there is no agent yet) and remains an advisory pre-check — every open is still mediated per-syscall at runtime. Adds `make test-v1124`. See [`RELEASE-v1.12.4.md`](./RELEASE-v1.12.4.md).
- **v1.12.3 — dynamically linked agents.** Follows ordinary symlinks and decides policy on the object's canonical path, so a dynamically linked agent (CPython, a JVM, Node) can load its libraries — since v1.12.0 the resolver refused any path with a symlink, and on merged-`/usr` systems `/lib` and library SONAMEs are symlinks. The security property is unchanged: a symlink to a denied object is decided as that object and refused. `/proc/self` and `/proc/thread-self` are mapped to the agent's own process (never the Warden's), and any other process's `/proc`, or a procfs reached through a planted symlink, fails closed. Because the decision is on the canonical path, `allow path` prefixes name canonical locations (`/usr/lib/`, not `/lib/`). Adds `make test-v1123`. See [`RELEASE-v1.12.3.md`](./RELEASE-v1.12.3.md).
- **v1.12.2 — threads and child processes.** Agent code can now start threads, wait for its children and call `isatty()`. `clone3` answers `ENOSYS` instead of killing the process (glibc >= 2.34 creates every thread with it), so libc falls back to `clone()`, whose flags the filter checks; `clone3` still never runs and the namespace denials are unchanged. `wait4`/`waitid` are admitted, and `ioctl` is admitted for six read-or-own-descriptor requests (`TIOCSTI` and the rest stay refused). A filter-killed agent is now reported. Also closes an exec-allowlist bypass: the launch exec, answered with `CONTINUE`, was granted once per pid, so a thread could race its path; it is now granted once per run. Adds `make test-v1122`. Known issue: dynamically linked agents cannot yet load their libraries (symlinked paths are refused since v1.12.0); planned for v1.12.3. See [`RELEASE-v1.12.2.md`](./RELEASE-v1.12.2.md).
- **v1.12.1 — mediation-correctness follow-up.** Fixes three defects found in v1.12.0. A denied file open no longer has side effects: the Warden pins the object with `O_PATH`, decides, and only after ALLOW opens it with the agent's flags (v1.12.0 opened first, so a DENY could still truncate or create a file, and a FIFO could wedge the supervisor). The verdict stream is authenticated: the agent's stderr is relayed with an `[agent] ` prefix, every record carries a per-run id and a contiguous `seq`, and `varek_cyclonedx.py` refuses a stream holding a forged, missing or foreign record. Inbound networking is refused: `bind`/`listen`/`accept` are denied and the agent runs in its own network namespace. Adds `make test-v1121`. No verdict-semantics change. See [`RELEASE-v1.12.1.md`](./RELEASE-v1.12.1.md).
- **v1.12.0 — mediation correctness.** Closes five ways a supervised process could reach a denied object or corrupt the authorization record: `..` traversal and symlink/`/proc/self` escapes (the Warden now resolves the object once, decides policy on its canonical path, and injects that same fd — resolve-then-decide); audit-log forgery via a crafted pathname (all agent-controlled strings are JSON-escaped, records gain a `resolved` field); and datagram egress via `sendto`/`sendmsg` that bypassed the deny-only `connect` posture (both are now mediated as `net.send`). Adds a tool that exports authorization evidence in the CycloneDX 1.6 format (`tools/varek_cyclonedx.py`) and a `make test-v112` regression suite. No verdict-semantics change; v1.10/v1.11 remain reserved for the verification program below. See [`RELEASE-v1.12.0.md`](./RELEASE-v1.12.0.md).
- **v1.9.3 — lifecycle coupling in the live Warden.** If the supervisor stops, the agent stops, and so does everything it started: the agent runs in its own PID namespace and is killed on supervisor death, with a fork-race guard and a pidfd watch. The Warden now requires `CAP_SYS_ADMIN` and checks for it at startup. A crash test kills a live Warden and asserts no agent process survives. Also corrects the v1.9.2 record (bypass class 7 was partial at v1.9.2) and fixes conformance-target setup. See [`RELEASE-v1.9.3.md`](./RELEASE-v1.9.3.md).
- **v1.9.2 — mediation completeness.** Default-deny allowlist replacing allow-by-default; native-ABI lockdown (x32 bypass closed); hard-deny set; scalar-flag `CLONE_NEWUSER` denial; lifecycle-coupling module (integrated into the live Warden in v1.9.3). Default-deny baseline wired into the live Warden and validated by a conformance target; deny-only bootstrap-exec regression found and fixed. See [`RELEASE-v1.9.2.md`](./RELEASE-v1.9.2.md).
- **v1.9.1 — enforcement hardening, measured.** Closes an io_uring bypass (it
  dispatches I/O off the syscall path where seccomp can't see it), and removes the
  time-of-check-to-time-of-use (TOCTOU) race from file mediation: the supervisor
  resolves the approved path and injects the descriptor rather than letting the
  syscall re-read attacker-mutable memory. Measured against a race harness, the
  prior approve-then-continue strategy leaked the protected target 510 times in
  20,000 attempts (one run, GitHub Codespaces, v1.9.1:
  [`tests/toctou_results_v1.9.1.txt`](./tests/toctou_results_v1.9.1.txt)) and
  1,848 to 1,889 times on a 2-vCPU host when re-measured for v1.18.0; the
  resolve-and-inject strategy leaked 0 in every run. `connect`/`execve`
  are deny-only (fail closed) pending the v1.10 dial-and-inject path
  (connects: shipped in v1.21.0; launches, opt-in, in v1.27.0). See
  [`RELEASE-v1.9.1.md`](./RELEASE-v1.9.1.md).

See [`CHANGELOG.md`](./CHANGELOG.md) for the full v1.0–v1.61.0 history.

### Network

A supervised agent's network is decided connection by connection (v1.21).
When it calls `connect`, the Warden copies the destination once, decides it
against the policy's `host` rules with the SMT decision procedure (the
independent checker must accept any ALLOW), dials it itself from outside the
agent's network namespace, which has no working interface, and hands the agent
the connected socket in place of its own, the way it hands over files. The
kernel never reads the agent's copy of the destination, so a second thread
cannot change it after the check. Every connection is logged, chained and
signed like a file open.

```
allow host 10.20.0.15:443              # an address and port
allow host [2001:db8::15]:443          # IPv6
allow host 127.0.0.1                   # any port on this address
allow host unix:/run/fhir/gw.sock      # a Unix socket, by its canonical path
allow host api.salesforce.com:443      # a host name (v1.24, after `require warden 1.24`)
```

Covered: TCP and connected UDP over IPv4 and IPv6, Unix stream, datagram and
seqpacket sockets named by a path. IPv6 destinations are decided and certified
like IPv4 ones; dialing them was not exercised on the v1.21.0 release host (its
kernel has no IPv6), where `make test-v1210` reports that case as SKIPPED. Refused whatever the policy says: sends that
name their own destination (an unconnected datagram), inbound connections,
abstract Unix addresses, raw and other socket kinds.

Host rules may name hosts (v1.24). The Warden resolves every name a host
rule names itself, refreshes each at its TTL, and records every lookup in the
verdict stream. The agent reads an `/etc/hosts` view that lists only the
allowed names, and every connect to port 53 is refused, so the agent sends no
DNS of its own. A connect is decided on its address and on each allowed name
that address belongs to; a loopback, link-local, unspecified, multicast
or cloud metadata address is decided on the address alone, so only a numeric rule can allow it.
A name decides where the agent connects, not which site it asks for there:
an address on a shared content network also serves other sites, which the
v1.26 egress proxy closes on the ports it proxies. See
[`RELEASE-v1.24.0.md`](./RELEASE-v1.24.0.md).

A rule may also allow every name under a domain (v1.25):
`allow host *.example.com:443 acknowledge=dns-channel`. Those names are known
only when the agent asks for one, so its lookups go to a stub resolver the
Warden runs, and from there out of the host: the acknowledgment is required
so the policy says so. Wildcards over domains where anyone can create a name
are refused at load, each rule's names and lookups are budgeted (256 new
names a run and 30 lookups upstream a minute by default, `names=` and `rate=`
to change them), and every question is recorded. See [`RELEASE-v1.25.0.md`](./RELEASE-v1.25.0.md).

With `proxy on` (v1.26), connects on the proxied ports (80 and 443 by
default) go to an unprivileged egress proxy, and the Warden decides each on
the name the client sends (TLS SNI, HTTP `Host`), not on the address. Names
allowed only on those ports get synthetic addresses from 198.18.0.0/15, so
the agent looks nothing up for them. A numeric rule still dials its address
directly. `proxy upstream http://HOST:PORT` chains to your own egress proxy
after the Warden has decided. In this mode only the ClientHello is read
inside TLS. See [`RELEASE-v1.26.0.md`](./RELEASE-v1.26.0.md).

With `proxy inspect` (v1.26.1), every request is decided too:

```
require warden 1.26
proxy inspect
allow host api.example.com:443
deny  request * https://api.example.com/v1/admin/**
allow request GET https://api.example.com/v1/models
allow request GET https://api.example.com/v1/files?limit=*
allow request POST https://api.example.com/v1/chat/completions max_body=256k
```

The proxy verifies the server, answers the agent with a certificate from a
CA made for the run (added to the host's roots at the system bundle's paths,
and named in `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and `JAVA_TOOL_OPTIONS`), and
holds each request until the Warden has decided `METHOD
scheme://host:port/path?query`. A request no rule allows is refused with a
403, an allow rule without a `?` allows no query, and a deny rule without one
holds whatever the query. See [`RELEASE-v1.26.1.md`](./RELEASE-v1.26.1.md).

VAREK decides *where* an agent may connect and, in inspecting mode, *which
requests* it makes there. *What* it sends in them (headers, bodies beyond
their length) is for your DLP tooling, which VAREK works alongside: an
allowed request is a channel.

### Installation

```bash
# Linux host (kernel-enforced containment requires Linux; see requirements below)
git clone https://github.com/kwdoug63/varek.git
cd varek
pip install -e ".[dev]"
```

**Production requirements (for kernel-enforced containment):**

- Linux with cgroups v2 mounted
- `libseccomp` Python binding (`pyseccomp` or `python3-libseccomp`)
- Unprivileged user namespaces enabled
- `/sys/fs/cgroup/varek.slice` writable by the test user

The C Warden (`varek/v1_4`) additionally requires `CAP_SYS_ADMIN` (run it as
root or via `sudo`); it checks at startup and refuses to run without it. See
[`varek/v1_4/README.md`](./varek/v1_4/README.md). On Red Hat Enterprise Linux 9,
the steps from a release's tag to a first run, EPEL included (run end to
end on RHEL 9.8): [`docs/install/rhel9.md`](./docs/install/rhel9.md). In a
confidential VM (Google Cloud with AMD SEV-SNP or Intel TDX, Amazon EC2 with AMD
SEV-SNP; v1.49.0): [`docs/install/confidential-vm.md`](./docs/install/confidential-vm.md).

**A signing key held in a device (v1.49.0).** The Warden signs the verdict
stream with a key file by default. To hold the key in a PKCS#11 token (an HSM,
a smart card, SoftHSM2) or a TPM instead, install OpenSSL's provider for it:
`pkcs11-provider` or `tpm2-openssl` on Ubuntu 24.04; `pkcs11-provider` on RHEL
9, which packages no `tpm2-openssl`. Then make the key in the device:

```bash
# a token: the URI names the token's module and a PIN file (root's, mode 0600)
sudo varek init --sign-key 'pkcs11:token=TOKEN;object=varek-log?module-path=/path/to/module.so&pin-source=file:/etc/varek/token.pin' \
  --make-key --require-hardware-key
# a key made in the TPM (its auth value, if any, in a file named by --sign-key-pin)
sudo varek init --sign-key tpm2 --require-hardware-key
```

The private key never leaves the device. `run_start` records where it is held,
and with `--require-hardware-key` the Warden refuses to start with a key file.
On a host already running, `sudo varek key rotate --to KEY --make-key` hands
over to the new key instead, so `varek audit` still verifies the runs signed
before it. The plan, with what a device key does and doesn't stop:
[`docs/security/v1.49-hardware-roots.md`](./docs/security/v1.49-hardware-roots.md).

The runtime **fails closed** if these are unmet. The package installs and imports
cleanly everywhere, but `SeccompBpfBackend.is_available()` returns an explanatory
string on non-Linux hosts or environments without kernel support. No silent
degradation.

### Supported platforms

Each platform below is checked in CI; the job named is the one to read.
"Each PR" means each pull request that touches the code the workflow
watches. A release runs both matrices on its tag's commit and publishes
nothing unless every cell passes (v1.36,
[D11](./docs/security/v1.36-kubernetes-parity.md)).

| Platform | What runs | CI job | When |
|---|---|---|---|
| Ubuntu 24.04, x86_64 and arm64 (host) | the Warden's build and its suites | [`warden-build.yml`](https://github.com/kwdoug63/varek/actions/workflows/warden-build.yml): *Build the Warden with libseccomp + libsodium* | each PR |
| RHEL 9 (host), tested on Rocky Linux 9 | every host suite, in a VM | [`matrix-vm.yml`](https://github.com/kwdoug63/varek/actions/workflows/matrix-vm.yml): *Rocky Linux 9 host: every suite* | each PR and release |
| Amazon Linux 2023 (host, Linux 6.1) | every host suite, in a VM | [`matrix-vm.yml`](https://github.com/kwdoug63/varek/actions/workflows/matrix-vm.yml): *Amazon Linux 2023 host: every suite* | each PR and release |
| Kubernetes, CRI-O 1.35, 1.36 and 1.37, under runc and crun, amd64 and arm64 | the Helm chart, on a kubeadm node | [`matrix.yml`](https://github.com/kwdoug63/varek/actions/workflows/matrix.yml): *CRI-O 1.35, runc*, *CRI-O 1.35, runc, arm64* (and the other five, each on both) | each PR and release |
| Kubernetes, containerd 2.2 and 2.3, amd64 and arm64 | the Helm chart, on a kubeadm node | [`matrix.yml`](https://github.com/kwdoug63/varek/actions/workflows/matrix.yml): *containerd 2.2, runc*, *containerd 2.3, runc*, each also *…, arm64* | each PR and release |
| Kubernetes, SELinux enforcing (CRI-O 1.35 on Rocky Linux 9) | the Helm chart, SELinux's denials counted | [`matrix-vm.yml`](https://github.com/kwdoug63/varek/actions/workflows/matrix-vm.yml): *SELinux enforcing: CRI-O 1.35 on Rocky Linux 9* | each PR and release |
| Kubernetes on kind, amd64 and arm64 | the Helm chart; the suites under the node agent | [`kubernetes.yml`](https://github.com/kwdoug63/varek/actions/workflows/kubernetes.yml): *The chart on kind*, *The suites under the node agent*, each also *…, arm64* | each PR |
| Containers (the UBI 9 image) | the suites in the image | [`container.yml`](https://github.com/kwdoug63/varek/actions/workflows/container.yml): *Build the image and run the suites in it* | each PR |
| macOS, Windows | refused (the runtime fails closed) | [`platform-fail-closed.yml`](https://github.com/kwdoug63/varek/actions/workflows/platform-fail-closed.yml) | Windows: each PR; macOS: each merge to main, and each PR that changes what it checks |

Beyond CI, the 24-hour Kubernetes soak (`varek/v1_4/tests/soak_v1340`)
has passed on Amazon EKS (amd64 and Graviton) and single-node OpenShift
4.22 (v1.36.0), and on GKE Standard with Ubuntu nodes (amd64 and Axion,
November 2026; not Container-Optimized OS: the chart's README).

On CRI-O, install the chart with `--set runtime=cri-o`. The node image is
published for amd64 and arm64 as one image (v1.36), each architecture
built and checked on its own runner, and the chart's DaemonSet runs on
every Linux node of either.

### Verify your installation

```bash
# Linux host or Codespaces
python verify_guardrails.py
```

This exercises every public entry point through an eight-step verification. In
most environments (including GitHub Codespaces) steps 1, 2, 3, 5, 6 **PASS** and
steps 4, 7, 8 **SKIP** with `SeccompBpfBackend unavailable — cannot exercise
kernel boundary`. The SKIP pattern is itself a correctness property: the backend
refuses to initialize rather than run without containment. To convert the three
SKIPs to PASSes, run on a Linux host meeting the production requirements.

### Quick start

> **Legacy (v1.1).** `varek_guardrails` and the integration demos below run
> in the agent's own process and use none of the Warden. They are kept so
> existing copies keep working (v1.35, D10). For an agent built on a
> framework, `varek plan generate` writes its plan from the framework
> ([`varek/v1_4/adapters/README.md`](./varek/v1_4/adapters/README.md)) and
> `varek run --plan PLAN --hold-to-plan` runs it under the Warden held to it.

```python
import sys
from varek_guardrails import (
    SeccompBpfBackend,
    ExecutionPayload,
    IsolationError,
    default_python_policy,
    configure_backend,
    execute_untrusted,
    subscribe_telemetry,
)

# Arm the containment layer. Fails closed if kernel support is missing.
configure_backend(SeccompBpfBackend())

# Optional: stream PEP 578 audit events to your observability stack.
subscribe_telemetry(lambda event, args: print(f"[audit] {event}"))

# Run untrusted code under the default policy:
# 512 MB / 50% CPU / 64 pids / 30 s wall-clock / network denied / execve denied
payload = ExecutionPayload(
    interpreter_path=sys.executable,
    code="print(2 + 2)\n",
)

try:
    outcome = execute_untrusted(payload, default_python_policy())
    contained = (
        outcome.exit_code != 0
        or outcome.killed_by_signal is not None
        or outcome.violation is not None
    )
    print(
        f"contained={contained} "
        f"exit_code={outcome.exit_code} "
        f"wall_clock_s={outcome.wall_clock_s:.3f}s "
        f"stdout={outcome.stdout!r}"
    )
except IsolationError as e:
    # Raised only at the orchestration boundary (backend not configured,
    # policy malformed). Ordinary containment events surface on the outcome.
    print(f"orchestration error: {e}")
```

### Integration demos

Numbered demos (legacy, v1.1: in-process, without the Warden; see the note
above) apply the v1.1 containment layer to popular agent frameworks. Each
follows the same `Target / Vector / Defense` pattern and runs end-to-end.

| File | Surface |
|------|---------|
| `04-huggingface-smolagents-sandbox.ipynb` | Hugging Face smolagents |
| `05-openai-gpt4o-varek-hardened.ipynb` | OpenAI GPT-4o tool-calling |
| `06-crewai-gemini-ast-intercept.ipynb` | CrewAI + Gemini |
| `07-bare-metal-mobile-intercept.py` | Edge inference |
| `08-autogen-local-executor-intercept.py` | Microsoft AutoGen |
| `09-prefect-task-intercept.py` | Prefect task orchestration |
| `16-wandb-pipeline-verification.py` | Weights & Biases / Weave evals |

These are engineering demonstrations of containment patterns, not statements of
customer relationships.

## Layer 2 — VAREK the language

### Why a new language

Modern AI pipelines stitch together four tools — Python for logic, YAML for
configuration, JSON Schema for validation, shell for orchestration. Each format
boundary erases type information; schema drift and silent coercion errors follow.
VAREK replaces all four with one statically-typed language. Unsafe operations
are not expressible, so a VAREK pipeline needs no runtime containment.

### Syntax at a glance

```varek
-- Complete pipeline: schema, logic, and config in one file

schema ImageInput {
    path: str,
    label: str?,
    width: int,
    height: int
}

pipeline classify_images {
    source: ImageInput[]
    steps:  [preprocess -> embed -> infer -> postprocess]
    output: ClassificationResult[]
    config { batch_size: 32, parallelism: 8 }
}

fn preprocess(img: ImageInput) -> Tensor {
    load_image(img.path)
        |> resize(224, 224)
        |> normalize(mean=[0.485, 0.456, 0.406])
}

async fn infer(tensor: Tensor) -> RawOutput {
    let model = load_model("resnet50.varekmodel")
    model.forward(tensor)
}
```

The equivalent Python requires four files in two languages. The full language
description is in the [spec paper](./varek-spec-paper-v1.12.md).

### Core language features

| Feature | Description |
|---------|-------------|
| **LLVM backend** | Native code generation via `ctypes` bindings to `libLLVM-20`. SSA form, phi nodes, full optimization passes. |
| **Hindley-Milner inference** | Algorithm W, Robinson unification with occurs check, let-polymorphism. Types inferred across module boundaries. |
| **Tensor types** | First-class `Tensor<T, D>` with symbolic dimension tracking and compile-time shape checking. |
| **Pipeline operator** | `\|>` for linear composition. `x \|> f \|> g` desugars to `g(f(x))`. |
| **Schema types** | Structural typing, optional fields, runtime `SchemaValidator`. Replaces JSON Schema and Pydantic. |
| **Result types** | `Result<T>` for errors-as-values. `?` propagates errors without hiding them. |
| **Native async** | First-class `async fn` with channels, futures, parallel_map, mutex, atomic. |
| **Python/C/Rust interop** | `import python::numpy as np` — typed FFI for the existing ML ecosystem. |

The `varek` CLI provides 20 commands (`new`, `build`, `run`, `check`, `test`,
`bench`, `repl`, `fmt`, `doc`, `install`, `publish`, `search`, `add`, `remove`,
`update`, `clean`, `init`, `info`, `registry update`, `version`). The standard
library is 261 functions across 7 modules: `var::io`, `var::tensor`, `var::http`,
`var::async`, `var::pipeline`, `var::model`, `var::data`.

## How the layers compose
Your AI workload
VAREK (.varek)                 Python agent code

typed, LLVM-compiled           (LangChain, AutoGen,

unsafe ops inexpressible        CrewAI, custom ...)

|                                |
```
|                          action-graph

|                                |

|                                v

|                    +-----------------------------------+

|                    | two-tier decision procedure       |

|                    |   decidable matcher (fast)        |

|                    |   + SMT for richer policy         | 

|                    |   -> SATISFIED /                  | 

|                    |      UNSATISFIED /                | 

|                    |      UNKNOWN                      |

|                    +-----------------------------------+

|                                |

|                                v

|                    +-----------------------------------+

|                    | Warden runtime                    |

|                    | kernel enforcement                |

|                    | seccomp user-notify (seccomp-BPF) |

|                    | fail closed                       |

|                    +-----------------------------------+

v
```
native binary (runs directly)

A VAREK pipeline is verified at compile time. Python agent code is verified
per-action at run time and bounded at the kernel. The two layers address
different risks at different points in the stack.

## Roadmap

### Runtime (verification + enforcement)

- [x] **v1.0–v1.5** — Warden supervisor, fail-closed semantics, linear rule evaluation, kernel-enforced containment
- [x] **v1.6** — C Warden adapter; public-repo cleanup; data room
- [x] **v1.7** — Cross-action data-flow verification
- [x] **v1.8.2** — Bounded-refusal breaker
- [x] **v1.9.0** — Progress-safety / HOOTL liveness proof
- [x] **v1.9.1** — Enforcement hardening: io_uring closed; TOCTOU-safe file mediation (race-harness leaks → 0); `connect`/`execve` deny-only
- [x] **v1.9.2** — Mediation completeness: default-deny allowlist; native-ABI/x32 lockdown; hard-deny set; `CLONE_NEWUSER` denial; live-Warden integration + conformance validation
- [x] **v1.9.3** — Lifecycle coupling in the live Warden: PID-namespace isolation, death-signal coupling, fork-race guard, pidfd watch; crash test
- [x] **v1.12** — Mediation correctness: resolve-then-decide (traversal / symlink / `/proc/self`), audit-log integrity, datagram-egress mediation; authorization-evidence export in the CycloneDX 1.6 format
- [x] **v1.12.1** — Side-effect-free denials (resolve, decide, then open), authenticated verdict stream, inbound networking refused
- [x] **v1.12.2** — Threads and child processes: `clone3` answers `ENOSYS` (libc falls back to the filtered `clone`), `wait4`/`waitid`, narrow `ioctl` allowlist, kill report; bootstrap exec granted once per run
- [x] **v1.12.3** — Dynamically linked agents: follow symlinks and decide on the canonical path; `/proc/self` mapped to the agent
- [x] **v1.12.4** — The `--plan` gate authorizes file opens again (decide on the lexically canonical declared path)
- [x] **v1.13.0** — First release of the v1.10 verification program: SMT decision procedure in the enforcement path; open-flag (bitvector) fragment; load-time dead-rule analysis; solver cross-check; verdict-distribution harness
- [x] **v1.14.0** — Bounded string fragment: `exact` / `suffix` / `contains` / `glob` matchers; exact automaton-based rule reachability with witnesses; derivative-based reachability oracle in the cross-check
- [x] **v1.15.0** — Certificates: every authorization carries a certificate checked in-line by an independent checker; policy SHA-256 in the record; audit tool
- [x] **v1.16.0** — Verdict stream protected against its holder: hash chain, Ed25519-signed checkpoints, external anchor, audit with pinned key; glob size capped so one decision is bounded
- [x] **v1.16.1** — Deployment preflight (dependencies, build, stream/key/anchor locations, trial run); libsodium build check and CI job
- [x] **v1.16.2** — Off-host anchor: forwarder (FIFO → spool → SSH or any command), append-only receiver, systemd unit; preflight checks
- [x] **v1.16.3** — Verdict Service plan checker (`plan_verify`) in the repository; JSON output escaped
- [x] **v1.17.0** — Protected files refused by identity; stat/access/readlink mediated; agent unprivileged
- [x] **v1.18.0** — Claims and code agree: data-flow, breaker and progress checks in the Warden's plan gate; URL host matching; derived, signed, schema-tested CycloneDX export; corrected records and figures
- [x] **v1.19.0** — A refusal limit per session for the plan gate's breaker (`session_refusal_budget`)
- [x] **v1.20.0** — Fields on plan steps (`key=value` after the target) for the flow policy; `trust_declared_fields`
- [x] **v1.21.0** — Decided connections: the Warden decides each connect, dials it outside the agent's network namespace and hands over the socket (TCP, connected UDP, IPv4/IPv6 (IPv6 dialing untested on the release host), Unix); the plan gate decides connect steps
- [x] **v1.21.1** — Plan steps declare how they open a file (`open=read`, `open=O_WRONLY|O_CREAT|…`), so the gate authorizes declared reads of read-only paths
- [x] **v1.22.0** — The `varek` command (run, refusals, audit, signed export, policy packs) and `varek bench` (per-call cost of mediation on the host, every verdict checked)
- [x] **v1.23.0** — VAREK Enterprise on AWS Marketplace (AMI with Enterprise policy packs and a License Manager check)
- [x] **v1.23.1** — The Enterprise license check works with Marketplace contract entitlements; deployment guide for AWS
- [x] **v1.24.0** (v1.21 stage 2) — Host names without agent DNS: the Warden resolves allowed names and serves a hosts view ([design](./docs/security/v1.21-stage2-host-names.md))
- [x] **v1.25.0** — Wildcard host names, opt-in (`allow host *.example.com:443 acknowledge=dns-channel`): shared domains where anyone can register names refused at load, lookups answered by the Warden and bounded per rule ([design](./docs/security/v1.25-wildcard-host-names.md))
- [x] **v1.26.0** (v1.21 stage 3) — The egress proxy, SNI mode (`proxy on`): decisions on the name the agent asks for (TLS SNI, HTTP Host), closing the shared-CDN gap on proxied ports with no agent DNS; chaining to a customer proxy (`proxy upstream`) ([design](./docs/security/v1.26-egress-proxy.md))
- [x] **v1.26.1** — The egress proxy's opt-in inspecting mode (`proxy inspect`): TLS terminated with a name-constrained CA made for the run, servers verified, every request's method, path and query decided by request rules before it is sent, `max_body`, passthrough hosts for pinned clients ([design](./docs/security/v1.26.1-inspecting-mode.md))
- [x] **v1.27.0** — Decided program launches, opt-in with `require warden 1.27`: `allow exec` rules take effect, enforced by a Landlock execute ruleset built from the policy, each launch decided and recorded by the Warden and checked against the file decided ([design](./docs/security/v1.27-program-launches.md))
- [x] **v1.27.1** — Nothing written during the run is mapped executable: under `require warden 1.27` the policy's writable directories are mounted `noexec` where the Warden opens files, so a library the agent writes can be neither loaded nor launched ([design](./docs/security/v1.27.1-writable-noexec.md))
- [x] **v1.27.2** — A patch release of v1.27.1: in a signed stream, a checkpoint before any record that would pass `checkpoint_every`, so requests in bursts under the inspecting proxy no longer fail the stream's own audit ([release notes](./RELEASE-v1.27.2.md)).
- [x] **v1.28.0** — Credential release: the agent holds only placeholders, and the egress proxy puts the real credential (from a file, HashiCorp Vault or AWS Secrets Manager) into a request only where a rule names it and only on a request the Warden decided SATISFIED; `varek revoke` ([design](./docs/security/v1.28-credential-release.md))
- [x] **v1.28.1** — The on-behalf-of chain (user → agent → sub-agent) in every verdict: the user's token and the agent's SPIFFE ID verified at the start, each sub-agent attributed by a control group of its own ([design](./docs/security/v1.28.1-delegation-chain.md))
- [x] **v1.29.0** — `varek run -- <agent>` with nothing set up first (a baseline policy and agent profiles), files opened and changed as the agent's own user, a dry run that records what a policy would refuse without enforcing it, and `varek policy suggest` ([design](./docs/security/v1.29-varek-run.md))
- [x] **v1.31.0** — Standards: authorization events in OCSF beside CycloneDX; MCP servers confined to their own rules, MCP calls decided by method and tool, MCP tokens bound to their server; a mapping to Agent Baseline ([design](./docs/security/v1.31-standards.md))
- [x] **v1.31.1** — A patch release of v1.31.0: `epoll_wait`, `epoll_create`, `pipe` and `getpgrp` admitted under every policy, so asyncio, a shell's command substitution and bash work under the Warden ([release notes](./RELEASE-v1.31.1.md)).
- [x] **v1.32.0** — Containers: an official image (`ghcr.io/kwdoug63/varek`, signed, with an SBOM), Docker and Podman, rootless included, under a published minimal set of settings, never `--privileged` ([design](./docs/security/v1.32-containers.md))
- [x] **v1.32.1** — A patch release of v1.32.0: rootless Podman without `--systemd=always`
- [x] **v1.34.0** — Kubernetes: a node agent, a Helm chart, OpenShift and Amazon EKS ([design](./docs/security/v1.34-kubernetes.md))
- [x] **v1.35.0** — Agent frameworks: plans generated from the framework, Amazon Bedrock AgentCore first; plans held under the node agent too ([design](./docs/security/v1.35-frameworks.md))
- [x] **v1.36.0** — Kubernetes at parity with a host (credentials, sub-agents, confined MCP servers, plans and the dry run in pods; arm64; an audit in bounded memory; a key for each node), and the supported platforms tested in CI ([plan](./docs/roadmap/v1.36-v1.37.md))
- [x] **v1.36.1** — A patch release of v1.36.0: the images and the chart packaged for Red Hat's certification, the CRDs a chart of their own ([release notes](./RELEASE-v1.36.1.md))
- [x] **v1.36.2** — A patch release of v1.36.1: the node key published again when it changes, a test for `varek-crds`, `varek doctor`'s warning, the RHEL 9 install guide ([release notes](./RELEASE-v1.36.2.md))
- [x] **v1.36.3** — A security patch release of v1.36.2: the node agent confirms the container a runtime connection names (its cgroup, its bundle under the runtime's directory, its annotations) before supervising it, and the admission webhook refuses a pod that mounts the node agent's socket directory ([advisory GHSA-pcxh-jj4w-2jcc](https://github.com/kwdoug63/varek/security/advisories/GHSA-pcxh-jj4w-2jcc), [release notes](./RELEASE-v1.36.3.md))
- [x] **v1.37.0** — macOS through a Linux VM (planned as v1.30.0, then v1.33.0): the agent and the Warden in a RHEL 9 VM on a Mac with Apple silicon, with the same policies, decisions, records and audit as on Linux; the arm64 Warden ([release notes](./RELEASE-v1.37.0.md))
- [x] **v1.38.0** — Hardening: the baseline never writes the working directory's git settings and hooks; on a Mac, the agent's own user in the VM without sudo, and a packet filter keeping the VM from the Mac and its networks ([release notes](./RELEASE-v1.38.0.md))
- [x] **v1.39.0** — Security operations, first part: the OCSF events sent to OpenTelemetry and to Splunk (with a Splunk app), live with `--follow` ([release notes](./RELEASE-v1.39.0.md))
- [x] **v1.40.0** — Security operations, second part: Microsoft Sentinel (analytics rules and a workbook), a failed export resumed, the sector packs deciding launches ([release notes](./RELEASE-v1.40.0.md))
- [x] **v1.41.0** — VAREK implements no cryptography of its own: every hash and signature through the host's OpenSSL 3 (SHA-384, ECDSA P-384), and a Defense build (`make DEFENSE=1`) that runs only with RHEL 9's FIPS 140-3 validated module, in FIPS mode ([release notes](./RELEASE-v1.41.0.md), [report](./docs/security/v1.41-cryptography.md))
- [x] **v1.42.0** — Human approval and deferral: a call held until an approver answers (STEP UP) or until the context it needs arrives (DEFER), each with a timeout that refuses; approvals as grants the machine checks, signed where the policy pins keys, and recorded in the signed stream; AARM's conformance tests for R1 to R6 run in `mode=hold` ([release notes](./RELEASE-v1.42.0.md), [design](./docs/security/v1.42-step-up-defer.md), [AARM mapping](./docs/security/aarm-mapping.md))
- [ ] **v1.43.0** (not released: its work ships in v1.46.0 as a preview, built against a stand-in; supported once the live run in a Palantir enrollment passes; planned November 27, 2026) — Palantir Ontology MCP, decided call by call: a policy written from the server's own tool list, a gateway mode that brings MCP decisions to the Defense build without TLS interception, the service user's token held by the run, and action tools held for an approver; tested against a stand-in and a live Palantir enrollment ([plan](./docs/security/v1.43-palantir-ontology-mcp.md))
- [ ] **v1.44.0** (not released: its work ships in v1.46.0 as a preview; was v1.43.0; steps 1 and 2, the export and its YARA-L rules and dashboard, built against a stand-in, then checked in Google's development instance December 3 to 5 with synthetic events: the export, all five rules raising their detections live, and the dashboard exported and imported again; the size and rate limits checked December 11, a refusal's wording now split on) — Security operations, third part: Google Security Operations, with UDM events sent through the Chronicle API, YARA-L detection rules and a dashboard ([plan](./docs/security/v1.39-security-operations.md#6-google-security-operations-planned-v1440))
- [ ] **v1.45.0** (planned, not released as a number: its work will ship in the release current when its partners' tenants come; was v1.40.0, then v1.41.0, then v1.42.0, then v1.43.0, then v1.44.0) — Security operations, fourth part: CrowdStrike Falcon Foundry and Wiz, each waiting on its partner program's tenant ([plan](./docs/security/v1.39-security-operations.md))
- [x] **v1.46.0** — Data flow across calls: a read, request or MCP call a rule labels (`label=phi`) gives the run that label, and rules that apply while it's held (`holding=phi`) refuse, step up or allow a later send; labels are sticky for egress by default, part of every decision and its certificate, and replayed by the audit; released only by an approver's grant. AARM's R2 and R3 at runtime, their tests run in `mode=hold` ([release notes](./RELEASE-v1.46.0.md), [design](./docs/security/v1.46-data-flow.md), [AARM mapping](./docs/security/aarm-mapping.md))
- [x] **v1.47.0** (not released as a number: its work ships in v1.48.0) — Approvers from an identity provider, from Slack and Teams, and on Kubernetes: an approval is an OIDC ID token bound to its proposal by the nonce, verified as v1.28.1 verifies a user's token ([plan](./docs/security/v1.47-approver-identity.md))
- [x] **v1.48.0** — An MCP call's arguments decided and narrowed: `tools/call` arguments matched by JSON pointer, approvals that carry them, and a MODIFY limited to drops and constants the checker verifies; builds on v1.43.0's gateway mode ([plan](./docs/security/v1.48-mcp-arguments.md))
- [x] **v1.49.0** — Hardware-backed signing keys: the run's signing key in an HSM or smart card (PKCS#11) or a TPM 2.0, through OpenSSL's providers, never on disk; key rotation the audit follows; and a confidential-VM deployment profile ([release notes](./RELEASE-v1.49.0.md), [plan](./docs/security/v1.49-hardware-roots.md)). It also ships `varek demo secops|healthcare|defense|all` (proposed as v1.46.1, folded in): illustrative scenarios for three industries, each a scripted agent under its Core pack with SATISFIED, UNSATISFIED and UNKNOWN actions (and, in Security Operations, a call held for a person's approval), then the run audited from its saved evidence and three kinds of tampering caught
- [x] **v1.50.0** — A tool-call gate for LangChain and LangGraph: the tool starts only on SATISFIED, UNSATISFIED and UNKNOWN returned to the model with the reason, the Warden still deciding at the kernel; and a local model demo on Mistral 7B ([release notes](./RELEASE-v1.50.0.md), [the gate](./varek/v1_4/integrations/langchain/README.md), [the demo](./examples/local-llama/README.md))
- [x] **v1.51.0** — A cap on how often an approval may be used: `max_count=N` and `single_use` on a grantable rule, enforced by both grant parsers, each use certified and checked by the independent checker, recounted by the audit and exported; an expired standing grant skipped rather than refusing the start ([release notes](./RELEASE-v1.51.0.md), [plan](./docs/security/v1.51-grant-count.md))
- [x] **v1.51.1** — A patch release of v1.51.0: lint and the Warden's load summary count the rules not decided, and note an argument an approval under a `step_up` rule can't bind; notes for policy writers on binding arguments, `until` and argument matchers ([release notes](./RELEASE-v1.51.1.md), [plan](./docs/security/v1.51.1-lint.md))
- [x] **v1.61.0** — VAREK on Kubernetes, ready for production: the node agent with nine named capabilities in place of `privileged`, 100 pods at once and a full node tested for each release, the upgrade and its rollback tested, a runbook, a page of limits and an overhead table; no change to what is decided ([release notes](./RELEASE-v1.61.0.md), [design](./docs/security/v1.61-production-readiness.md))
- [x] **v1.60.1** — A security patch release of v1.60.0: no container outlives its supervisor when the node agent stops, restarts or is killed on Kubernetes ([release notes](./RELEASE-v1.60.1.md))
- [x] **v1.60.0** — The calls Google's Agent Gateway asks about: `hook agent-gateway gateway=NAME`, `varek-extproc` behind the gateway's authorization extension, each call an Agent Runtime agent makes to the policy's MCP servers decided whole and sent on as decided, certified, and recorded with the agent Google's signed header names ([release notes](./RELEASE-v1.60.0.md), [design](./docs/security/v1.60-agent-gateway.md), [setup](./docs/install/agent-gateway.md))
- [x] **v1.59.1** — The same security fix for the 1.59 line, a patch release of v1.59.0 ([release notes](./RELEASE-v1.59.1.md))
- [x] **v1.59.0** — A data feed and a parser for Google Security Operations: `varek export --format secops-feed` (a webhook feed) and `--secops-content raw` (`logs:import`) send VAREK's OCSF events as raw logs, `varek secops setup` keeps the feed's keys, and the parser turns each line into the UDM event v1.44's export writes; no Warden or grammar change ([release notes](./RELEASE-v1.59.0.md), [design](./docs/security/v1.59-secops-feed.md), [setup](./docs/install/google-secops.md))
- [x] **v1.58.0** — Gemini Enterprise's custom MCP servers decided by VAREK: `hook gemini issuer=URL base=URL [audience=VALUE] clients=ID,...`, `varek hooks serve --platform gemini`, each user's token checked for its audience and client, each call decided as a gateway call and forwarded with VAREK's credential; a door on Google Cloud Run that admits only the organization's Gemini; certified, recorded, audited and exported; the soak's memory check pass or fail; a preview until a live run passes ([release notes](./RELEASE-v1.58.0.md), [design](./docs/security/v1.58-gemini-enterprise.md), [setup](./docs/install/gemini-enterprise.md))
- [x] **v1.57.0** — ChatGPT's custom MCP servers decided by VAREK: `hook chatgpt issuer=URL base=URL`, `varek hooks serve --platform chatgpt` serving a route per gateway, each user's token checked by the Warden, each call decided as a gateway call and forwarded with VAREK's credential, never the user's token; certified, recorded, audited and exported; a preview until a live run passes ([release notes](./RELEASE-v1.57.0.md), [design](./docs/security/v1.57-chatgpt-enterprise.md), [setup](./docs/install/chatgpt-enterprise.md))
- [x] **v1.56.1** — A patch release of v1.56.0: VAREK Enterprise on Microsoft Marketplace, the license check accepting the VM's Marketplace plan with no Azure identity, and the Azure image's build kit ([release notes](./RELEASE-v1.56.1.md))
- [x] **v1.56.0** — Microsoft Copilot Studio's tool calls decided by VAREK: `hook copilot tenant=UUID app=UUID audience=URL`, `varek hooks serve --platform copilot` and `--decide-hooks`, each request's Entra token checked by the Warden before its body is read, each tool on an address for its type, the planner's context never read; certified, recorded, audited and exported; a preview until a live run in a Power Platform environment passes ([release notes](./RELEASE-v1.56.0.md), [design](./docs/security/v1.56-copilot-studio.md))
- [x] **v1.55.0** — Claude Enterprise's tool calls decided by VAREK: `hook claude tenant=UUID`, `warden --decide-hooks` with no agent, the front `varek hooks serve` checking signatures and time, a request allowed only when every call is; certified, recorded, audited and exported; a preview until a live run in an Enterprise organization passes ([release notes](./RELEASE-v1.55.0.md), [design](./docs/security/v1.55-claude-enterprise.md))
- [x] **v1.54.0** — A rule compares two arguments (`arg /end gt /start`), or an argument with the Warden's clock (`arg /run_at within now..now+7d`), the time in the call's object as `@now` for the certificate and the audit; grants keep their rule's time bound ([release notes](./RELEASE-v1.54.0.md), [plan](./docs/security/v1.54-arg-compare.md))
- [x] **v1.53.0** — An approval binds an argument its rule doesn't decide on (`arg P bind`), the proposal naming its value, with no decision changed; an approval's allow line must be its proposal's; lint names the lines that cover a dead rule ([release notes](./RELEASE-v1.53.0.md), [plan](./docs/security/v1.53-bind.md))
- [x] **v1.52.0** — Lint decides whether a rule with arguments can fire: REACHABLE with a call the rules' own evaluation checks, DEAD (a lint failure, like any dead rule), or not decided past a budget; rules without arguments decided as before; cross-checked against the reference solver on calls ([release notes](./RELEASE-v1.52.0.md), [plan](./docs/security/v1.52-arg-reachability.md))
- [~] **v1.10 program** — The UNKNOWN-shrinking program (below); shipped as v1.13.0, v1.14.0 and v1.15.0. Remaining: customer-derived corpus and measured baseline, a formally verified checker

#### Research candidates

- [ ] **Sequence fragment (research candidate)** — Bounded sequence fragment for cross-action data-flow; revisited after v1.35, once generated plans show how many steps it would clear ([plan](./docs/roadmap/v1.36-v1.37.md))

### Language

- [x] **v0.1–v0.4** — Grammar + parser, HM type system, LLVM backend, standard library
- [x] **v1.0** — Stable release, package manager, RFC process

## The verification program (v1.10 / v1.11)

> **Partly shipped.** No v1.10 or v1.11 tag exists: the program's releases ship
> as v1.13.0, v1.14.0 and v1.15.0 so version numbers keep increasing (marked below); the
> rest is planned work and one research candidate, the sequence fragment (once
> numbered v1.11). v1.12 (mediation correctness) shipped ahead
> of the program and does not touch it. Shipped behavior is in
> [`CHANGELOG.md`](./CHANGELOG.md).

The post-v1.9 program has a single goal: migrate cases out of the UNKNOWN verdict
into a provable verdict, raising the clear rate on safe agent actions — under a
hard invariant that **no extension may ever move a genuinely unsafe action into
SATISFIED.** "Cannot prove safe" stays UNSATISFIED/UNKNOWN.

The program proceeds by adding small, individually-auditable decidable fragments,
each with one named soundness obligation and the trusted code it introduces:

- **v1.10 step 1 — verdict-distribution harness + corpus.** The measurement
  baseline. Hard gate: zero unsafe authorizations across the corpus.
  *Shipped in v1.13.0 with a synthetic seed corpus; a customer-derived corpus
  is outstanding.*
- **v1.10 step 2 — bitvector fragment.** Decidable reasoning over fixed-width
  syscall flag/argument bits. Lowest audit cost. *Shipped in v1.13.0.*
- **v1.10 step 3 — bounded string fragment (headline).** Length-bounded
  path-prefix and host-allowlist predicates made provable instead of refused.
  *Shipped: prefix/equality in v1.13.0; suffix, contains and globs in v1.14.0.*
- **The sequence fragment (research candidate).** Bounded, element-level reasoning for the
  cross-action data-flow subsystem, composed on the fragments above.

Race-free network mediation (a supervisor-dials-and-injects path replacing the
v1.9.1 deny-only posture for `connect`) shipped in v1.21.0 and host names (stage 2)
in v1.24.0, wildcard names in v1.25.0, and the egress proxy in SNI mode
(stage 3) in v1.26.0, and its inspecting mode, with rules on each request's
method, path and query, in v1.26.1. Decided program launches, held by a
Landlock execute ruleset built from the policy, follow in v1.27.0, and the
policy's writable directories mounted `noexec` in v1.27.1. Credential release,
with the agent holding only placeholders, and revocation follow in v1.28.0, and
the on-behalf-of chain in every decision record in v1.28.1. The default-deny
syscall allowlist closing the alternate-ABI and variant-syscall bypass classes
shipped in v1.9.2, and supervisor/target lifecycle coupling shipped in the live
Warden in v1.9.3.

Design and auditor notes live in
[`docs/verification/`](./docs/verification/README.md): the harness spec, corpus
schema, and one note per fragment.

## Testing

Language test suites, as each archived release runs them (counted for v1.18.0,
Python 3.11; through v1.17.0 this table said 109 tests for v0.1 and 659 passing
in all). The v0.1–v0.4 releases are zip files in [`archive/`](./archive/README.md);
v1.0 is in [`varek-v1.0/`](./varek-v1.0/):

| Component | Tests | Passing |
|-----------|------:|--------:|
| v0.1 — Lexer + Parser + AST | 91 | 88 (2 fail; 1 hangs) |
| v0.2 — Type System + HM Inference | 163 | 163 |
| v0.3 — LLVM Codegen | 97 | 97 |
| v0.4 — Standard Library | 182 | 173 (9 fail: unfinished `syn::` to `var::` rename) |
| v1.0 — Package Manager + REPL | 108 | 108 |
| **Total** | **641** | **629** |

Runtime test suites are version-scoped and run clean under
`-fsanitize=address,undefined` — e.g. the v1.8.2 breaker (19/19) and the v1.9
progress-safety verifier (10/10), both in `make -C v1_7 check` since v1.18.0.
v1.9.1 enforcement is measured directly by a TOCTOU race harness
(`tests/seccomp_toctou_harness.c`): in three runs of 20,000 attempts on a 2-vCPU
host, approve-then-continue leaked the protected file 1,848 to 1,889 times and
resolve-and-inject leaked it 0 times (`tests/toctou_results_v1.18.0.txt`; the
count depends on the host). The first measurement, for v1.9.1 in GitHub
Codespaces, was 510 against 0 (`tests/toctou_results_v1.9.1.txt`). io_uring is denied by the live Warden filter
(`varek/v1_4/tests/test_v14_filter`, v1.18.0; from v1.21 its creation
answers `ENOSYS` rather than killing, so Node.js runs). Decided connections
(v1.21) are tested with real clients (curl, Python `requests`, Node.js) and a
destination-swap race: 2,000 attempts, 0 reached the denied side (`make
test-v1210`). Inspecting mode (v1.26.1) is tested with Python, curl, Node.js
and Java against servers that log what reaches them, and with forged
streams the audit must refuse (`make test-v1261`, 193 checks). Decided launches
(v1.27.0) are tested with real launches, a compile, a measured table of what the
kernel's Landlock refuses, two threads launching at once, and forged streams
(`make test-v1270`, 164 checks). The `noexec` mounts (v1.27.1) are tested with
copies of host libraries the agent must fail to load, the agent's own view of
its mounts, the host changing a writable path during the run, and forged
streams (`make test-v1271`, 73 checks). Credential release (v1.28.0) is tested
against stand-ins for Vault and AWS Secrets Manager (which check each request's
signature), a TLS server that logs what reaches it, a run revoked mid-run, a
hard link and a bind mount of a credential file, and forged streams (`make
test-v1280`, 168 checks). The on-behalf-of chain (v1.28.1) is tested against a
stand-in identity provider and SPIFFE authority (each check of a token or SVID
failing on its own), sub-agents that fork, double-fork, use threads, nest and
fail to launch, a token expiring mid-run, and forged streams (`make
test-v1281`, 208 checks). `varek run` (v1.29.0) is tested with agents opening
and changing files as their own user, the baseline and each profile, dry runs
of every kind of call and of what stays refused, drafts `varek policy suggest`
writes and runs under them, and forged streams (`make test-v1290`, 316
checks); `make crosscheck-profiles` cross-checks the baseline with each profile,
and `tests/profiles_v1290.sh` runs the real agents' CLIs against their
profiles. MCP servers, calls and tokens and the OCSF export (v1.31.0) are
tested with confined servers and their children, a stand-in MCP server and
authorization server, every call and token form the review found, the events
validated against the vendored OCSF schema, and forged streams (`make
test-v1310`, 317 checks). Build and run with `make check`
in the relevant version directory. Containment verification: `python
verify_guardrails.py` (see above).

## Security

**Reporting vulnerabilities.** Do not open public issues. Use
[GitHub private vulnerability reporting](https://github.com/kwdoug63/varek/security/advisories/new)
or [SECURITY.md](./SECURITY.md). Reports are acknowledged within 48 hours.

**Threat model and trusted computing base.** Adversary models, in-scope
guarantees, and out-of-scope conditions are documented in
[`docs/security/threat-model.md`](./docs/security/threat-model.md); the
per-component trusted-vs-verified status of the verification chain is in
[`docs/security/TRUSTED-COMPUTING-BASE.md`](./docs/security/TRUSTED-COMPUTING-BASE.md).
The cross-action data-flow threat model is in
[`docs/security/threat-model-dataflow.md`](./docs/security/threat-model-dataflow.md).
The runtime fails closed on unsupported platforms and denies boundary syscalls at
the kernel, not via string matching or audit hooks. As of v1.12 the Warden
filter is default-deny (an explicit allowlist, native ABI only, with a hard-deny
set that includes `io_uring_enter` and `io_uring_register`, while `io_uring_setup`
answers `ENOSYS` from v1.21 so that Node.js falls back to epoll); since v1.21 each outbound connect is decided and
dialed by the Warden, which hands the agent the connected socket (an agent's own
network namespace stays empty); and the agent runs in its own PID namespace, so it
and everything it spawned die with the supervisor. The per-class status is in
[`docs/security/bypass-classes.md`](./docs/security/bypass-classes.md).

**v1.1.0 fix.** Resolved a subprocess-escape weakness in v1.0's audit-hook-based
containment (issue #223, reported by @dengluozhang). See
[`VAREK_v1.1_SECURITY_UPDATE.md`](./VAREK_v1.1_SECURITY_UPDATE.md).

**Architecture review.** External review by QEEK-AI addressed AST-gate framing
(documented as UX-only, not a security boundary), a libc-binding fallback bug, and
platform-gating CI coverage (now macOS, Windows, Linux).

## Documentation

- **Spec paper:** [`varek-spec-paper-v1.59.0.md`](./varek-spec-paper-v1.59.0.md) — language and runtime specification, design rationale, the verdict model
- **VAREK Enterprise on AWS:** [`docs/aws-deployment-guide.md`](./docs/aws-deployment-guide.md) — deploying and operating the [AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-6fdmjpuimvx64) image
- **Security:** [`docs/security/threat-model.md`](./docs/security/threat-model.md), [`docs/security/TRUSTED-COMPUTING-BASE.md`](./docs/security/TRUSTED-COMPUTING-BASE.md), [`docs/security/bypass-classes.md`](./docs/security/bypass-classes.md), [`RELEASE-v1.31.0.md`](./RELEASE-v1.31.0.md), [`RELEASE-v1.29.0.md`](./RELEASE-v1.29.0.md), [`RELEASE-v1.28.1.md`](./RELEASE-v1.28.1.md), [`RELEASE-v1.28.0.md`](./RELEASE-v1.28.0.md), [`RELEASE-v1.27.1.md`](./RELEASE-v1.27.1.md), [`RELEASE-v1.27.0.md`](./RELEASE-v1.27.0.md), [`RELEASE-v1.26.1.md`](./RELEASE-v1.26.1.md), [`RELEASE-v1.26.0.md`](./RELEASE-v1.26.0.md), [`RELEASE-v1.25.0.md`](./RELEASE-v1.25.0.md), [`RELEASE-v1.24.0.md`](./RELEASE-v1.24.0.md), [`RELEASE-v1.17.0.md`](./RELEASE-v1.17.0.md), [`RELEASE-v1.12.1.md`](./RELEASE-v1.12.1.md), [`RELEASE-v1.12.0.md`](./RELEASE-v1.12.0.md), [`RELEASE-v1.9.3.md`](./RELEASE-v1.9.3.md), [`RELEASE-v1.9.2.md`](./RELEASE-v1.9.2.md), [`RELEASE-v1.9.1.md`](./RELEASE-v1.9.1.md)
- **Standards:** [`docs/standards/agent-baseline.md`](./docs/standards/agent-baseline.md) — the Agent Baseline's controls, what in VAREK addresses each and how far
- **Verification notes:** [`docs/verification/`](./docs/verification/README.md) — the v1.10/v1.11 program
- **Changelog:** [`CHANGELOG.md`](./CHANGELOG.md)
- **Website:** [varek.org](https://varek.org)

## Community

- **Discussions:** [github.com/kwdoug63/varek/discussions](https://github.com/kwdoug63/varek/discussions)
- **Issues:** [github.com/kwdoug63/varek/issues](https://github.com/kwdoug63/varek/issues)
- **Releases:** [github.com/kwdoug63/varek/releases](https://github.com/kwdoug63/varek/releases)

## License

VAREK is open-source software licensed under the [MIT License](LICENSE).
Copyright (c) 2026 Sober Agentic Infrastructure, Inc. See [NOTICE](./NOTICE).

### Trademarks

VAREK, the VAREK logo, and Don't Trust. Verify. are trademarks of Sober Agentic
Infrastructure, Inc. The MIT License covers the code and grants no right to use
these marks, except as needed to describe the origin of the software.

CycloneDX is a trademark of the OWASP Foundation. VAREK and Sober Agentic
Infrastructure, Inc. are not affiliated with, endorsed by, or certified by the
OWASP Foundation or the CycloneDX project. The CycloneDX name is used only to
describe interoperability with the openly published CycloneDX format
(standardized as ECMA-424, with Apache-2.0-licensed schemas). All other product
names and marks are the property of their respective owners.

## Examples

- [Sandboxing an agent that downloads media](examples/agent_media_sandbox/README.md) — Warden-supervised media fetch with a policy auto-generated by `setup.sh`. Framework-agnostic (Hermes Agent, LangChain, etc.) and LLM-agnostic.
