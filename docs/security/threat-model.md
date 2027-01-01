# VAREK — Threat Model

Version: current as of v1.61.0 (released January 2027) · MIT · github.com/kwdoug63/varek

This document states what VAREK defends, against whom, and what it explicitly
does not defend. It is deliberately conservative: where a guarantee is
conditional, the condition is named. VAREK relocates trust rather than
eliminating it — from "trust the model's judgment" to "trust the policy, the
decision procedure, and the enforcement boundary" — and the boundaries below are
where that relocated trust lives.

## 1. What VAREK is

VAREK decides, before an action takes effect, whether that action complies with
an explicit, human-authored policy, and enforces the decision at the system
boundary. Every action resolves to SATISFIED (provably compliant, may proceed),
UNSATISFIED (provably non-compliant, denied), or UNKNOWN (not decidable within
bounds, fails closed). The runtime proceeds only on a provable SATISFIED.

## 2. Assets and trust boundaries

- **Asset:** the integrity of the authorization decision — that no action takes
  effect unless it is SATISFIED under the active policy.
- **Asset:** the integrity of the authorization record — that the verdict stream
  (and any evidence exported from it) reflects the decisions actually made and
  cannot be forged by the supervised process (v1.12), nor rewritten afterwards
  by whoever holds the log, within what the signing key and the external
  anchor cover (v1.16).
- **Trust boundary 1:** the policy author (trusted to express intent correctly —
  see §5, non-goal 1).
- **Trust boundary 2:** the verification chain — surface-language compiler,
  obligation encoder, and the SMT decision procedure (see the Trusted Computing
  Base document for per-component status).
- **Trust boundary 3:** the enforcement layer — the Warden supervisor and the
  kernel mechanisms it relies on (seccomp user-notification and seccomp-BPF,
  PID namespaces, and capability restrictions; from v1.27, under `require
  warden 1.27`, Landlock, which holds the set of files the agent may
  launch; from v1.27.1, under the same opt-in, the Warden's own mount
  namespace, whose `noexec` mounts hold the files the agent may write).
- **Trust boundary 4 (v1.24):** the host's DNS resolver, or the server named by
  `--dns-server`. The Warden trusts its answers for the names a policy names
  and does not validate DNSSEC itself. Whoever controls an allowed name's DNS
  chooses which addresses the name allows (see §4, *Host names*, and §6).
  From v1.25, under a wildcard rule, the agent's lookups reach that resolver
  and the domain's DNS servers, which may be run by a DNS provider rather
  than the party behind the API (see §4, *Wildcard host names*).
- **Trust boundary 5 (v1.25):** the shared-domain lists shipped with the
  release (the Public Suffix List and the VAREK list), which decide which
  wildcard rules are refused at load.
- **Trust boundary 6 (v1.26):** the egress proxy process. It parses what the
  agent sends, so the Warden trusts it less than itself: it runs as its own
  unprivileged user with no capabilities, and tells the Warden only a
  connection id, a kind, a name and a port. The Warden validates each report
  (one per hand-off, on the hand-off's port) and stops the run on anything
  else. The proxy can refuse or drop a connection the Warden would allow; it
  cannot make the Warden dial a name the policy refuses. Its byte counts in
  close records are its own claims. From v1.26.1 it is its own binary,
  `warden-proxy`, which the Warden copies into a sealed memfd, hashes into
  `run_start` and starts with `fexecve`, so what runs is what was hashed.
  In inspecting mode it holds the run's CA key, sees the plaintext of every
  inspected connection, and reports each request's object; the Warden checks
  the object's form again itself, decides it, and requires a report for every
  allowed body. The proxy cannot make the Warden allow a request the policy
  refuses; the lengths and SHA-256s of bodies are its claims.
- **Trust boundary 7 (v1.26):** the customer's upstream proxy, when the
  policy names one (`proxy upstream`). It dials the names the Warden allowed,
  so the address checks for those names are its own (see §6).
- **Trust boundary 8 (v1.26.1):** in inspecting mode, the trust the agent and
  the proxy are given. The agent trusts a CA made for the run (its trust
  views and environment); the proxy verifies servers against the host's
  bundle, or a bundle the operator names (`--trust-bundle`, for example with
  a corporate CA), and a server any root in that bundle vouches for is
  believed. The CA's name constraints permit only the names the policy lets
  the agent reach on proxied ports, and exclude the passthrough hosts and
  every IP address.
- **Trust boundary 9 (v1.27):** under `require warden 1.27`, the files the
  launch set holds, as they are at startup. The Warden decides which files
  the policy allows and records each one's device, inode and SHA-256; the
  kernel's Landlock then lets the agent launch those files and no others.
  A file in the set that is changed in place keeps its inode, and the
  record's hash is the one taken at startup. The dynamic loader is in the
  set whenever a dynamic program is, though the policy need not allow it.
- **Trust boundary 10 (v1.28):** the credential stores and `warden-secrets`.
  The stores the operator names (a root-owned file, HashiCorp Vault, AWS
  Secrets Manager, and for AWS the instance's role through the metadata
  service) are trusted to return the right value; each is reached over
  verified HTTPS (plain HTTP only to a loopback address or the metadata
  service's own). `warden-secrets` is its own binary, loaded into a sealed
  memfd and hashed into `run_start` like `warden-proxy`; it reads its
  configuration and local stores as root, then runs as its own user, with
  no capability, no new privileges and not dumpable. It holds the values
  only until it hands them to the proxy, and the Vault token only while the
  run holds a lease. The Warden learns each value's version and length,
  never the value. `warden-proxy` then holds the values in locked memory
  for the run. In a confidential VM (v1.49.0, `docs/install/confidential-vm.md`)
  that memory is encrypted from the host, its hypervisor and the cloud
  operator; root inside the VM can still read it, as on any host.
- **Trust boundary 11 (v1.28):** a server the policy lets a credential
  reach. The proxy writes the value only into a request to it; what that
  server does with the value, including sending it back in a response the
  agent reads, is outside the Warden's reach (§6).
- **Trust boundary 12 (v1.28.1):** the identity providers and SPIFFE trust
  domains the policy names. An issuer the policy trusts (`trust issuer`) is
  trusted to sign tokens only for users it has authenticated; its keys are
  fetched by `warden-secrets` at each start over HTTPS verified against the
  host's store or the root-owned `oidc_ca`, from its discovery document
  (whose `issuer` must match) or the policy's `jwks` URL. A trust domain's
  bundle (`trust spiffe`) is a root-owned file the agent cannot write,
  trusted to hold only that domain's authorities. Whoever holds an issuer's
  signing key, or a bundle's CA key, can name any user or any agent: the
  chain is as good as the identity providers behind it. The operator's
  login is recorded as the host reports it, not verified.
- **Trust boundary 13 (v1.28.1):** the kernel's control groups and process
  events, for attributing calls to sub-agents. Each sub-agent runs in a
  cgroup v2 group the Warden made at its launch, under the Warden's own
  group; the Warden attributes each call by the group the kernel reports for
  the calling process (through a pidfd, or `/proc`), and counts a launch
  only once the kernel's process events (the proc connector) say it
  happened. The agent runs unprivileged and cannot write a control-group
  file: the Warden opens none for writing on its behalf and refuses a
  policy that would.
- **Trust boundary 14 (v1.29.0):** the agent's own user, and the kernel's
  permission checks for it. Under `require warden 1.29` the Warden walks and
  opens every path, and carries out every change by name, as the agent's
  user (its uid, gid and groups), so the policy and the kernel's permissions
  must both allow a call: a file the agent's user cannot read stays
  unreadable whatever the policy says. The baseline `varek run` writes is
  made from the host as it is at the start (the user who ran sudo, their
  home, the working directory, PATH, the programs root owns, the shipped
  profiles); a profile is trusted to name only what its agent needs.

- **Trust boundary 15 (v1.31.0):** an MCP server the policy declares, and
  the rules written for it. A confined server (`mcp server NAME exec PATH`,
  `subagent=NAME confined`) is decided by its own rules (`for=NAME`) and
  none of the agent's, and the agent by none of its: each subject is
  trusted with what its rules allow, no more. The server's file is pinned
  (`sha256=`) or trusted as a file no subject may write; a server that
  reads code or settings from a file the agent may write runs what the
  agent wrote there, under the server's rules. A remote MCP server is
  trusted to act on the body the Warden decided (the proxy sends that body
  and no other) and with the token released to it; what it does with a
  call, and what it returns, is outside VAREK.
- **Trust boundary 16 (v1.32.0):** the container the Warden runs in, and
  the host's container runtime. In a container the Warden holds the ten
  capabilities the documented settings add (the agent none: its bounding
  set is emptied and it runs as its own user, unless run `--run-as root`),
  under the runtime's default seccomp profile and VAREK's AppArmor profile
  or SELinux type, with a cgroup namespace of its own. The runtime, its
  kernel and its host are trusted as a host's kernel is: whoever controls
  the runtime controls the container, the Warden in it included. A root
  process started in the container with the same capabilities (a `docker
  exec` shell) has the Warden's power there. The published image is
  trusted as far as its signature: cosign keyless, the release workflow's
  GitHub identity for that version's tag, and its SBOM attestation; the
  base images are taken by tag at each build, and the SBOM records what
  went in.
- **Trust boundary 17 (v1.34.0; v1.36.3):** a Kubernetes node and the
  cluster's control plane. The node agent (one Warden per node, a
  DaemonSet) is trusted as the node's root is, as Falco or Tetragon are
  (from v1.61.0 with nine named capabilities, not all of them: what each
  is for is in `docs/security/node-agent-privilege.md`); the node's root, its kernel, its container runtime (containerd or CRI-O,
  with runc or crun) and the kubelet are trusted as a host's kernel is.
  The filter a supervised container runs under is the one the runtime's
  spec names, set by VAREK's NRI plugin; the node agent cannot read it
  back. Whoever may create or change a namespace's `VarekPolicy` and
  `VarekPlan` resources decides what its agents may do, as whoever may
  edit the policy file does on a host, and whoever may change the chart's
  namespace is root on every node. The admission webhook
  (`failurePolicy: Fail`) is part of the guarantee in the namespaces it
  serves. From v1.36.3 the node agent confirms the container each
  connection names (its cgroup, its bundle, the bundle's annotations)
  rather than taking the runtime's state on its word; what is left to a
  process that reaches the node agent's socket (root on the node) is
  naming its own container.
- **Trust boundary 18 (v1.35.0):** the agent's framework and the adapter
  that reads it. A plan written by `varek plan generate` is the
  framework's description of the agent, taken from the agent's own code
  and configuration; it is trusted only to narrow what the policy allows,
  never to widen it. The adapter runs confined like an agent (the system
  and the project read-only, the credential stores refused, no network);
  a code adapter imports the agent's code, which can make it write a plan
  broader than the framework's objects would give, and the policy bounds
  that plan.
- **Trust boundary 19 (v1.36.0):** what a node supplies for a pod. Under
  the node agent, a credential is fetched in the node's network under the
  DaemonSet's identity (the chart's Secrets, Vault's Kubernetes auth,
  IRSA, EKS Pod Identity or the node's role); the user's token is the
  kubelet's copy of a Secret the pod names; the agent's SVID comes from
  the node's SPIRE agent; and each node signs its streams with a key of
  its own, published as its `VarekNodeKey`, which the webhook admits only
  from that node. Those sources, and the cluster's list of node keys kept
  by whoever audits, are trusted as the host's credential sources, issuer
  and key are on a host. The agent's pod never holds them.
- **Trust boundary 20 (v1.37.0; v1.38.0):** a Mac, its hypervisor and the
  VM. On a Mac with Apple silicon the agent and the Warden run in a RHEL 9
  aarch64 VM, on Apple's Virtualization framework through vfkit; inside it
  the Warden decides and enforces as on Linux. macOS, the Virtualization
  framework, vfkit and the Mac's user are trusted as a host's kernel is.
  The Mac shares one directory with the VM, the project, at the same path;
  its other files are not in the VM. What the agent may write there is
  input to the Mac's own tools: from v1.38.0 the baseline refuses every
  write to the project's git settings and hooks, which git on the Mac
  would run, and anything else the Mac's tools read from the project (an
  IDE's task files, `.envrc`) is the policy's to keep from the agent. Root
  in the VM is not under the Warden. From v1.38.0 the agent runs in the
  VM as a user of its own, with no sudo, and a packet filter on the Mac
  (its own pf anchor) keeps the VM from the Mac's addresses, its networks
  and the instance metadata service, the Internet, DNS and DHCP passing.
- **Trust boundary 21 (v1.39.0; v1.40.0):** the security tools a run's
  evidence is sent to: an OpenTelemetry collector, a Splunk HTTP Event
  Collector, and Microsoft Sentinel's Log Analytics workspace through the
  Azure Monitor Logs Ingestion API, with a Microsoft Entra ID token. The
  export audits the verdict stream first and sends the audit's verdict
  with the events; the stream, not a collector's copy, remains the
  evidence. What a collector or SIEM does with a row (keeps it, drops it,
  alerts on it) is trusted as that tool's. Keys and secrets come from the
  environment, never the command line; the Splunk collector's
  certificate and name are always checked.
- **Trust boundary 22 (v1.42.0):** the approvers. A `step_up` rule lets a
  person approve a call the policy does not allow by itself; a `defer` rule
  lets a marker file, or a plan extension, release one.
  (`docs/security/v1.42-step-up-defer.md`.)
  - *The approver is a principal who can be deceived or coerced.* VAREK
    does not judge whether an approval is wise. It bounds what one can
    authorise: a grant names one object, a count and a time, within the
    `step_up` rule's envelope (its matchers), and the Warden allows a call
    under it only when the decision procedure and the certificate checker
    both hold, the policy plus the grant. An approver cannot widen a rule,
    approve another run's call, or approve past the rule's `approvers=`
    group. From v1.51.0 the rule may also bound the count an approver
    writes (`max_count=N`, or `single_use`: one approval, one call, no
    standing grant): both grant parsers refuse a grant past it, whatever
    its signature or its identity provider's token, each use under it is
    certified with its number and checked, and the audit recounts them
    (`docs/security/v1.51-grant-count.md`). Without a cap, the count is
    the approver's, as before.
  - *Who approves* is the Unix user on the approvers' socket, from its
    peer credentials (the kernel's word), never what the client says. A
    rule without `approvers=` is approved by root alone; the agent's own
    user is never an approver, even in the group. With `approver key=`
    lines, a signature over the grant's text by a pinned key adds to that
    (it never replaces it), and a standing grant or an approved plan is
    taken only with a valid signature by a pinned key of the rule's group.
    The private keys are the approvers'; their custody is trusted.
  - *What the approver reads is the agent's.* A proposal names the object
    the agent asked for, and `varek pending` shows the user's request
    (`--intent`), which comes from the agent's framework. Both are
    context, never part of the decision: no rule matches on the request,
    and a grant is checked against the rule, not the request. From v1.42
    step 8, `varek pending` writes control, format and bidirectional
    characters as escapes, so neither can redraw the approver's terminal.
  - *Markers* (`defer ... until=FILE`) are trusted as their owner's word:
    a regular file reached without a symbolic link, owned by root or the
    rule's `approvers=` group and never by the agent's user, writable by
    its owner alone, at most 4 KiB, naming this run (or `*`). A policy
    that lets the agent write a marker is refused at start. The record
    holds the SHA-256 of the exact bytes checked.
  - *The freeze* (`scope=run`) is the kernel's cgroup v2 freezer: the
    run's control group stops while a call is held, the Warden and its
    helpers outside it. It needs Linux 5.19's killable notification waits;
    where the run cannot be frozen, a call that needs it is refused at
    once, never held unfrozen.
- **Trust boundary 23 (v1.42.0):** the approvers' webhook (`notify=URL`)
  and what receives it (a chat, a ticketing system). It only tells: no
  answer to it approves anything, and a failed post changes nothing but
  its own record. The post goes from `warden-notify`, a helper of its own
  (its own user, no capabilities, not the Warden's child), over TLS
  verified against the host's trust store, or plain HTTP to a loopback
  address only. It holds the grant's text and the run, rule, user and
  expiry, never the call's data beyond the grant's object nor the user's
  request. The URL can be its secret (Slack's is): the records and the
  exports hold its host and SHA-256 only, and a policy whose webhook URL
  is a secret must not be readable by the agent. From v1.42 step 8 the
  chat's one line writes the object's `&`, `<` and `>` as Slack's mrkdwn
  asks, so an object named like a link or a mention is neither. After
  v1.42.0 the line is written as its receiver renders it: to Slack the post
  also says `"mrkdwn": false`; to Teams each other ASCII punctuation mark
  of the object has a backslash (CommonMark's escape), so no emphasis,
  link, heading, table, code span or autolink can form. Any other
  receiver gets the v1.42 line.
- **Trust boundary 24 (v1.46.0):** the run's labels
  (`docs/security/v1.46-data-flow.md`). The set is the Warden's, one per run,
  shared by the agent, its sub-agents and its confined subjects (D1). Under
  the node agent, each container's supervisor is a run of its own, begun
  with none held.
  - **What confers a label:** only a rule the policy names (`label=`), on an
    object the kernel resolved: an open that can read, a proxy request, an
    MCP call over HTTP. Nothing the agent says confers or clears a label,
    and a held label is never dropped.
  - **What releases one:** only a person, one call at a time. A grant under
    a `step_up ... holding=` rule names the labels it releases (its
    `holding` line), and applies only while the run holds exactly those.
    The approver is shown how each label was acquired.
  - **What the policy author is trusted with:** labelling the right sources,
    and naming each label's legitimate destinations. A sticky label left
    unnamed refuses every send, which lint reports.
- **Trust boundary 25 (v1.47, released in v1.48.0):** approvers from an identity provider, the
  approval relay, and on Kubernetes its bridge
  (`docs/security/v1.47-approver-identity.md`).
  - **The IdP is trusted for who a person is and which groups they are in**,
    as v1.28.1 trusts it for users. Its approval is an ID token whose
    `nonce` is D1's digest of the run, the proposal and the grant's exact
    text; `warden-secrets` verifies it against the issuer's keys (a policy's
    `trust approver-issuer`, apart from user-token issuers), and the Warden
    checks the nonce, the rule's IdP group, the token's age (300 s) and its
    `jti` (once in the run, approvals and revocations alike). A revocation's
    token is bound to the grant instead (D7).
  - **The relay is not trusted for identity or for a decision.** It holds its
    chat platform's secrets and its OIDC client's, and runs the sign-in. It
    can show an approver a false card, withhold or delay an approval, or
    post a false outcome to chat; it cannot make an approval the IdP did not
    sign, nor turn one into another proposal's or a wider grant (the nonce
    binds the text). A timeout refuses, as always, and the stream is the
    record, not the chat.
  - **The bridge (Kubernetes) is not trusted either.** It sits in each node
    agent's pod, takes that node's `notify=` posts and the relay's answers,
    and writes them to the node agent's endpoint. Messages between relay and
    bridge are signed with a shared key (HMAC-SHA256, 300 s, for one node,
    each answer once). A bridge or key taken can do what the relay can, for
    that node: withhold, delay, or deliver a genuine token. The answers cross
    the cluster's network unencrypted: a token seen there approves only the
    proposal it names, once, for 300 s.
  - **The node agent's endpoint** (`/run/varek-approve/node.sock`, 0666) takes
    requests carrying an IdP's token only; peer credentials name no one there.
  - **A stolen IdP session** approves what that person may approve. Bounding
    it (MFA, short sessions, `prompt=login`, which the relay asks for) is the
    IdP's; the record names the subject.
- **Trust boundary 26 (v1.48.0):** an MCP call's arguments, between the
  agent's body, warden-proxy's reading of it, the Warden's object and the
  MCP server (`docs/security/v1.48-mcp-arguments.md`).
  - **The proxy's reading is trusted.** It is the strict JSON parser
    (v1.31; it refuses duplicate names), the RFC 6901 pointer reader
    (`mcp_args.c`) and NFC (`mcp_nfc.c`, tables from Unicode 15.1). They
    turn the body the server will act on into the values the Warden
    decides. Each has a fuzz target under ASan and UBSan, and is checked
    against Python's `json` and `unicodedata`. The Warden never parses
    JSON: it writes the canonical object from the proxy's report, with one
    C function per canonical form, which the oracle checks.
  - **The server is not trusted to read the body as the proxy does.** A
    server that takes a duplicate name's other value, or a number another
    way, is what the strict parser refuses. A server that ignores its own
    schema (acting on a member under another name, or one no rule names
    when the rule has no `only`) acts on what the policy left undecided.
    Confinement (v1.31) still bounds it.
  - **A narrowing (MODIFY) is trusted to the proxy's rewrite** (`ma_rewrite`):
    the rule's drops and sets, applied to the body. The Warden narrows the
    object, and the checker confirms the narrowing before the verdict leaves.
    The proxy reads its rewritten body again with the strict parser, sends
    exactly that, and reports its SHA-256 (`mcp_body`). One it cannot apply
    it refuses, and nothing of the call is sent.
  - **The record holds what the policy decided, and the exports carry it**
    (D7). That is the arguments its rules name for the call, in canonical
    form, and nothing else of the body. With `record-args=hash`, only their
    SHA-256 (and no proposal, which would name them). Arguments a policy
    names are in the stream and in every SIEM it is exported to; a policy
    whose arguments are sensitive says `record-args=hash`.
  - **An approval names the arguments** (D6): a step_up rule's proposal names
    the call's values at the rule's pointers, and the audit re-derives it.
    The approver may narrow the grant within the step_up rule; a grant
    neither drops nor sets.
- **Trust boundary 27 (v1.49.0):** a signing key held in a device, between
  the Warden, OpenSSL's `pkcs11` and `tpm2` providers, the token's PKCS#11
  module or the TPM's TSS libraries, and the device itself
  (`docs/security/v1.49-hardware-roots.md`).
  - **The providers and the token's module are trusted.** They run inside
    the Warden, as root, and could sign with another key or log the PIN.
    The Warden loads them only for a device key, refuses a token module
    that isn't root's in root-only directories, and records each one's
    path and SHA-256 in the signed `run_start` (`sign_key`). A module
    that signs with another key fails the audit, which verifies under the
    public key it trusts.
  - **The device is trusted to keep the key.** A key made with
    `varek_keygen --pkcs11` is marked sensitive and never extractable on the
    token; one made with `--tpm2` exists outside the TPM only wrapped by
    it. VAREK reads neither key, and implements no cryptography of its own.
  - **The PIN is a credential file:** root's (or, for an approver signing
    from the command line, the caller's own), readable by no one else, in
    directories no one else may write, and never on a command line or in a
    URI (`pin-value=` is refused). On Kubernetes it is a Secret's key,
    mounted as a file into the node agent only.

## 3. Adversary models

VAREK is specified against two adversaries. The default deployment posture is
Model A; Model B is the hardened posture and is named wherever a guarantee
depends on it.

**Model A — capable but non-adversarial agent (default).** An autonomous agent
that may be mistaken, misaligned, or manipulated into *attempting* actions
outside policy, but is not assumed to be actively exploiting the sandbox
implementation. VAREK's purpose under Model A is to ensure that attempted
out-of-policy actions are denied before they take effect.

**Model B — adversarial co-resident process (hardened).** A process that
actively tries to defeat enforcement: racing argument memory, routing operations
off the mediated path, or probing for an action that is SATISFIED-but-harmful
near a policy boundary. VAREK's enforcement layer is hardened against the known
Model-B techniques below, with the residual limits stated honestly.

## 4. In-scope guarantees

- **Authorization before execution.** No mediated action takes effect without a
  SATISFIED verdict under the active policy. UNKNOWN and UNSATISFIED both fail
  closed.
- **Compositional plan safety (action-graph).** A planned directed acyclic graph
  of actions is verified before the agent starts, once per launch. By default
  the agent is not held to it once it starts: each call is decided by the
  policy, as without a plan. From v1.35, a run may be held to its plan
  (`--hold-to-plan`): a call the policy allows but no step of the plan covers
  is refused as the agent makes it (`outside_plan`). The hold only narrows
  the policy, never widens it, and the plan is still verified once, not
  re-verified as the agent revises it. Not held: the agent's own launch,
  binds, the stub resolver's answers, and a stdio MCP server's calls
  (which are not decided; its launch is). A launch is held by the file
  launched by that name, not by what it does (a multi-call binary picks
  its applet from `argv[0]`). Under the node agent a pod naming a plan is
  always held to it, the plan bound by its name (each container start
  takes the `VarekPlan` of that name as it then is). *(Correction, v1.32.0: through v1.31
  this said the plan is re-verified as the agent revises it; nothing does
  that.)*
- **Cross-action data-flow bounds.** A source labeled secret cannot reach a sink
  forbidden by policy, across actions, with declassification only where audited.
- **Progress-safety / liveness (v1.9).** At policy load the verifier certifies
  that every refusal resolves to an automated terminal in finitely many steps —
  human-out-of-the-loop is a certified property, not a setting.
- **Enforcement-layer hardening (v1.9.1).**
  - *io_uring is denied in the baseline policy.* io_uring dispatches operations
    off the syscall entry path, where seccomp cannot observe them; instance
    creation is refused so the mediated path cannot be bypassed.
  - *Scalar vs. pointer arguments.* Decisions on scalar register arguments
    (flags, fd numbers, integer modes) are TOCTOU-safe because the kernel
    snapshots them. Decisions on pointer-dereferenced data are not made by
    letting the syscall continue; the supervisor performs the action on copied,
    validated arguments and injects the result, or denies.
  - *Stale-notification safety.* Every notification is revalidated immediately
    before the supervisor acts.
- **Mediation completeness (v1.9.2).** The baseline filter is a default-deny
  allowlist: unknown and variant syscalls are denied by construction. No
  secondary ABI is admitted (32-bit compat and x32 paths are denied). Unprivileged
  user namespaces are denied on the scalar flags argument. A hard-deny set covers
  `ptrace`, `bpf`, `userfaultfd`, `process_vm_readv/writev`, `pidfd_getfd`, the
  mount/FUSE family, the module/`kexec`/`perf_event_open`/`keyctl` family,
  `memfd_create`, and io_uring (v1.21: `io_uring_setup` answers `ENOSYS`, so
  libuv falls back to epoll; no ring can be created, and `io_uring_enter` and
  `io_uring_register` still kill).
- **Supervisor/target lifecycle coupling (v1.9.3).** The agent runs as init of its
  own PID namespace and is killed if the supervisor stops, so neither the agent
  nor anything it spawned keeps running without oversight. The Warden requires
  `CAP_SYS_ADMIN` and refuses to start without it. With `VAREK_WARDEN_NO_PIDNS=1`
  the namespace is disabled and descendants are not guaranteed to die on a
  supervisor crash.
- **Mediation correctness (v1.12).**
  - *Resolve-then-decide.* File opens are resolved once with
    `RESOLVE_NO_MAGICLINKS`; policy is decided on the canonical path of the
    resolved descriptor, and that same descriptor is injected. Decision and
    delivered capability refer to the same object, closing `..` traversal,
    symlink escapes, and `/proc/self` context confusion. Ordinary symlinks are
    **followed** (v1.12.3) and decided on their canonical target — a symlink to a
    denied object is refused, and dynamically linked agents' loaders work;
    v1.12.0–v1.12.2 instead refused any symlinked path (`RESOLVE_NO_SYMLINKS`). A
    leading `/proc/self`/`thread-self` is mapped to the agent's own process
    before resolution; a numeric `/proc/<pid>` object that is not the agent's
    own fails a post-resolution check, and that check is also what refuses a
    planted symlink to `/proc/self/mem` (it resolves to the Warden's own
    `/proc/<pid>/mem`). `/proc/self` is an ordinary symlink, which
    `RESOLVE_NO_MAGICLINKS` follows; that flag refuses the kernel's magic links
    (`/proc/<pid>/fd/N`, `cwd`, `exe`, `root`, `ns/`). *(Correction, v1.21.0:
    through v1.20.0 this credited `RESOLVE_NO_MAGICLINKS` with refusing
    `/proc/self/mem`.)* Non-process `/proc` entries remain governed by policy.
  - *Authorization-record integrity.* Every agent-controlled string is escaped, so
    no input can begin, end, or forge a record in the verdict stream. Records
    carry the resolved object the decision was made on. From v1.16 records are
    hash-chained, checkpoints are signed (`--sign-key`; Ed25519 through v1.40,
    ECDSA P-384 over a SHA-384 chain from v1.41) and optionally
    appended to an external anchor (`--anchor`), so the log's holder cannot
    alter, insert, remove, reorder or truncate records undetected before the
    last signature (without the key) or before the last anchored checkpoint
    (with it). The Warden refuses a policy that would let the agent open the
    key, the anchor, its own verdict stream file or a raw disk or memory
    device.
  - *Datagram egress.* `sendto`/`sendmsg` are mediated as network sends and
    were refused for an inet destination under the deny-only network posture
    through v1.20.0. From v1.21 a send that names a destination is still
    refused whatever the policy says; a send with none goes to the peer of a
    connect the Warden decided (see below).
- **Decided connections (v1.21).** Each outbound `connect` is decided on the
  destination the Warden will dial, copied once from the agent's memory and
  spelt canonically (`a.b.c.d:port`, `[IPv6]:port` with an IPv4-mapped address
  as its IPv4 form, or `unix:<canonical path>` for a path socket resolved like
  a file open); the independent checker must accept the certificate of any
  ALLOW. (IPv6 decisions are tested; IPv6 dialing was not exercised on the
  v1.21.0 release host, whose kernel has no IPv6.) The Warden then dials the destination itself, from outside the
  agent's empty network namespace, and puts the connected socket in place of
  the agent's descriptor (`SECCOMP_IOCTL_NOTIF_ADDFD`); the kernel never reads
  the agent's sockaddr, so a second thread cannot change the destination after
  the check (a 2,000-attempt swap race in `make test-v1210` reaches the
  denied side 0 times). Options the agent set on its socket before the
  connect are carried over if they are among the 58 the Warden knows (buffer
  sizes, timeouts, keepalive, `TCP_NODELAY`, congestion control, TOS and TTL,
  and the like), or the connect fails; options outside that list set before
  the connect (for example `SO_TIMESTAMPING`, `TCP_QUICKACK`, a socket filter,
  `TCP_ULP`) are silently not carried. Options set after the connect apply to
  the connected socket as usual. A Unix connect is made with the agent's uid and gid.
  Every connect the Warden decides is recorded, chained and signed, like a
  file open; every ALLOW carries a certificate that the checker accepted
  before the dial and that `varek_audit.py` re-checks. A blocking connect that
  reaches the agent's `SO_SNDTIMEO` returns `EINPROGRESS` and, as in the
  kernel, keeps connecting: the socket the agent holds may connect later, to
  the destination that was decided. Refused whatever the policy says: sends
  that name a destination, abstract and unnamed Unix addresses, IPv6 scope
  ids, raw and other socket kinds, `MSG_FASTOPEN`, source routing
  (`IP_OPTIONS`, IPv6 routing headers), and inbound calls (`listen`, `accept`;
  `bind` is allowed only for a TCP or UDP socket to the wildcard address and
  port 0, which the Warden performs and does not record).
- **Where, not what (v1.21).** VAREK decides *where* an agent may connect.
  Once a destination is allowed, the agent may send it anything: an allowed
  host is a channel, and data the agent may read may leave through it. What an
  agent sends is for the service, or an egress proxy or DLP tool in front of
  it, which VAREK works alongside. Allowing a Unix socket also grants whatever
  its server does for the agent's uid, including descriptors it passes back.
- **Host names without agent DNS (v1.24).** A host rule may name a host
  (`allow host api.example.com:443`, after `require warden 1.24`).
  - *The agent sends no DNS.* The Warden resolves every name a host rule names,
    allow or deny, itself, A and AAAA, through a resolver helper process, so
    the process holding the signing key never parses network data. It
    refreshes each name at its TTL, clamped to [30 s, 1 h]; an address that
    leaves an answer stays valid for its last TTL, at most 5 minutes. Every
    lookup is a chained `resolution` record. The agent reads `/etc/hosts`,
    `/etc/resolv.conf`, `/etc/nsswitch.conf` and `/etc/host.conf` from sealed
    views the Warden writes; its hosts view lists only localhost and the
    allowed names. Every connect to port 53 is refused (`dns_refused`), and a
    writable open of any of the four paths is refused
    (`view_write_refused`), whatever the policy says.
  - *Decided on every name of the address.* A connect is decided on its
    address and on `name:port` for every name, allowed or denied, that the
    address belongs to, current or in grace; the first rule in policy order
    that holds on any of them decides, so a deny on a name holds on its
    addresses. The certificate covers the deciding name, and the checker
    confirms that no earlier rule holds on another candidate. A loopback,
    link-local, unspecified, multicast or cloud metadata address (including
    IPv4-compatible and NAT64 forms) is decided on the address alone
    (`special_address`), so DNS cannot lead an allowed name to the host's
    own services.
  - *Audited.* `varek_audit.py` checks that each candidate was bound to the
    address dialed by the resolution records, that no name of that address was
    left out (grace included), that each connect names the latest table
    generation, and that the dialed address and candidates are spelt as the
    Warden spells them. A stream edited to drop a name fails, even with its
    hash chain recomputed.
  - *What a name does not decide.* A name decides which addresses the agent
    may reach, not which site it asks for there (see §6).
- **Wildcard host names, opt-in (v1.25).** A host rule may allow every name
  under a domain (`allow host *.example.com:443 acknowledge=dns-channel`,
  after `require warden 1.25`).
  - *Opt-in, in the policy text.* Every wildcard allow rule must carry
    `acknowledge=dns-channel`, or the policy is refused, so a reviewer
    reading the policy sees that the agent's lookups under it leave the host.
  - *Shared domains refused.* A wildcard allow over a public suffix, an entry
    of the Public Suffix List's private section or under one, or an entry of
    the VAREK list, or a domain above any of these, is refused at load,
    naming the entry. Both lists are pinned, and their SHA-256 is in
    `run_start`.
  - *One way to DNS.* The agent's lookups go to a stub resolver the Warden
    runs at `127.53.53.53:53` in the agent's own network namespace. A name no
    allow rule can reach gets NXDOMAIN, and no question leaves the host. A
    name a wildcard allows is looked up by the Warden's resolver helper
    when the agent asks, never on its own. Every other connect to port 53 is
    refused, as in v1.24.
  - *Bounded.* Each wildcard allow rule has budgets of new names a run
    (default 256), of lookups sent upstream a minute (default 30, a name
    re-asked after its TTL included) and 63 bytes before the suffix. A
    question past a budget gets NXDOMAIN and is not looked up.
  - *Recorded and audited.* Every question to the stub is a chained
    `dns_question` record. `varek_audit.py` checks the budgets against the
    policy file, every charge against them, and that every name looked up
    was asked for.
  - *Decided as in v1.24.* A connect is decided on its address and every
    name it belongs to, with no limit on their number; past 15 the record
    carries their count and SHA-256, and the audit rebuilds them from the
    resolution records.

- **Egress proxy, SNI mode (v1.26).** With `proxy on` (after `require
  warden 1.26`), connects on the proxied ports (default 80 and 443) are
  decided on the name the client sends, not on the address.
  - *Decided on the name asked for.* The proxy reads the TLS ClientHello's
    SNI, the HTTP `Host`, or a `CONNECT host:port` (whose ClientHello must
    carry the same name). The Warden decides `name:port` with the SMT
    decision procedure, the certificate checker must accept the
    certificate, and the Warden dials only an address that name resolves
    to. Another site on a shared content network is not reached by naming
    it, which closes v1.24's shared-address gap on the proxied ports.
  - *No agent DNS for proxied names.* A name allowed only on proxied ports
    is given a synthetic address from 198.18.0.0/15, recorded once; nothing
    is looked up when the agent asks, and no wildcard budget is charged.
  - *Only through the proxy.* A TCP connect on a proxied port is handed to
    the proxy unless a numeric rule allows the address (dialed directly) or
    a rule denies it (refused). The proxy closes any connection the Warden
    did not announce, and the agent cannot reach its listener. A UDP connect
    on a proxied port that only a name allows is refused (QUIC).
  - *Bounded parsers.* The parsers allocate nothing and read at most 16 KB
    of ClientHello in 64 records, or 8 KB of request headers. They refuse
    what they cannot read exactly: no SNI, two names, an IP literal,
    Encrypted Client Hello and ESNI, a repeated extension, a `Host` port
    other than the one connected to. Fuzzed under ASan and UBSan in CI.
  - *Addresses the Warden refuses.* Special addresses (loopback,
    link-local, unspecified, multicast, cloud metadata, IPv4-mapped and
    IPv4-translated IPv6), synthetic addresses and addresses a rule denies
    are never dialed for a name.
  - *Plain HTTP request by request.* Every request on a connection must name
    the host and port decided, and each body is passed as its framing says;
    ambiguous framing and protocol upgrades are refused. At a request for
    another host the proxy stops.
  - *A less trusted proxy.* See trust boundary 6. The proxy is started
    before the agent, proves its user with `SCM_CREDENTIALS`, and exits with
    the Warden; if it dies mid-run, the run stops. The Warden never blocks
    sending to it.
  - *Recorded and audited.* Each hand-off, decision (`net.proxy`) and close
    (`proxy_close`) is a chained record, and (v1.36) so is each connection
    the proxy could not read and refused (`proxy_unreadable`), which until
    then only the log said. `varek_audit.py` asks each hand-off
    and each dialed address of the policy again, checks one certified
    decision (or one `proxy_unreadable`) per hand-off and a close for each connection passed on, and
    that no connect on a proxied port was dialed directly except by a
    numeric rule.
  - *Chained to a customer's proxy.* With `proxy upstream`, the Warden
    decides first, so a refused name never reaches the upstream; the
    upstream's own refusal is recorded (`upstream_refused`).

- **Egress proxy, inspecting mode (v1.26.1).** With `proxy inspect`, a
  connection is decided on its name as in SNI mode, then every request on it
  is decided before any of it is sent.
  - *Each request decided.* The object `METHOD scheme://name:port/path?query`
    (the name and port the connection's, never the request's `Host`, which
    must equal them) is decided against `allow|deny request METHOD URL`
    rules with the SMT decision procedure, first match, and the certificate
    checker must accept the certificate. A request no request rule allows is
    refused. An allow rule without a `?` allows no query; a deny rule without
    one denies its path with any query; a request has at most one `?`, so a
    rule's wildcards never stretch from the path into the query.
  - *Read one way.* The proxy refuses a target a server could read as
    another path (`.` and `..` segments, `//`, `\`, `;`, control and
    non-ASCII bytes, percent-encoded `/`, `\` or unreserved bytes, bad
    escapes, a second `?`), anything but origin-form or absolute-form for
    the connection's own authority, and ambiguous framing; the Warden checks
    the object's form again before deciding.
  - *Nothing before the verdict.* The proxy's gate lets no byte of a request
    through until the Warden allows it; after a refusal nothing more of the
    connection is sent, and the agent gets a 403.
  - *Servers verified first.* TLS 1.2 or later to the server, its name
    checked against the subject alternative name (no partial wildcards, no
    CN), before the agent's handshake is answered; a server that fails is
    refused and recorded (`server_tls`). A server's TLS that ends without
    close_notify ends the agent's without one too.
  - *The run's CA.* ECDSA P-256, made in the proxy for this run, its key in
    OpenSSL's secure heap where the memory-lock limit allows, the proxy not
    dumpable, nothing written to disk; valid seven days; name-constrained as
    in trust boundary 8. Leaf certificates are made per name, no session
    tickets, ALPN `http/1.1` only.
  - *Bodies bounded and hashed, not stored.* `max_body` bounds what is sent
    (a declared length over it is refused before a byte is sent; a chunked
    body is cut at it); each body's length and SHA-256 are recorded.
  - *Passthrough hosts* (`proxy passthrough host NAME`, for clients that pin
    certificates) stay in SNI mode and are recorded as not inspected.
  - *Recorded and audited.* Each request is a chained `net.request` record,
    each body a `request_body`, each close counts its requests; `run_start`
    records the CA's, trust store's and `warden-proxy`'s SHA-256.
    `varek_audit.py` checks each request belongs to an inspected connection,
    in order, in a form the proxy must accept, certified again when
    allowed and asked of the policy again when refused, each body within its
    rule, and each close's count.

- **Decided program launches (v1.27).** With `require warden 1.27`, each
  launch after the agent's own is decided before it happens; without it,
  every later launch is refused as before.
  - *Decided on its name.* An `execve` or `execveat` is decided on the path
    as written, made absolute, with `.` and `..` resolved and a final
    symlink keeping its name (`execveat(fd, "", AT_EMPTY_PATH)` on the
    descriptor's file), by the SMT decision procedure, with a certificate
    the checker must accept; the checker's own reading of the opt-in must
    also turn launches on.
  - *Only the set can launch.* An allowed launch must name a file of the
    launch set built at startup (same device and inode); the kernel's
    Landlock domain, applied to the agent before its own launch and
    inherited by every process it starts, refuses any other file: one not
    in the set, one written during the run, an `O_TMPFILE` or unlinked file
    through `/proc/self/fd` or `execveat`, a file in `/dev/shm`. The agent
    cannot make a memfd (`memfd_create` is in the hard-deny set; a build
    check keeps it there), which Landlock would not govern.
  - *What runs is what was decided.* A swap of the path after the decision
    can reach only a file in the set; before the Warden answers any call
    of a process that has launched, `/proc/<pid>/exe` must be a program it
    decided to run (a file in the set only as a loader never is), and a
    process that is not is killed before its call is answered, recorded,
    and fails the run.
  - *Fail closed.* Without Landlock, every launch after the agent's own is
    refused (`exec_no_landlock`), as before. A policy the Warden cannot turn
    into a set of files (a rule it cannot expand, a malformed program, more
    than 256 files a rule) refuses the start.
  - *Recorded and audited.* `run_start` records Landlock's ABI and each
    file of the set; each allowed launch records the file and its startup
    hash, and has one `exec_result`. `varek_audit.py` asks the policy again
    about the set and each launch and refusal, and fails a run in which a
    process was killed.
- **Nothing written during the run is mapped executable (v1.27.1).** Under
  `require warden 1.27`, unless the operator runs the Warden with
  `--writable-exec`:
  - *Every writable directory is `noexec` where the Warden opens.* At
    startup, before it starts any helper or the agent, the Warden makes a
    private mount namespace and re-mounts each directory a path rule lets
    the agent write (its prefix, the directory before a glob's first
    wildcard, an exact rule's file or its directory) on itself `noexec`,
    with every mount beneath it, and confirms each. The Warden opens every
    file it allows for the agent, so a file under one can be neither
    launched nor mapped executable (`mmap` with `PROT_EXEC`: `EPERM`;
    `mprotect` adding it: `EACCES`). The host's mounts are untouched.
  - *Fail closed.* A descriptor for a path under a listed directory that
    does not come through a `noexec` mount is refused (a directory the
    host makes during the run, a file the host replaces, a lookup from an
    old working directory). A writable rule no directory bounds, a writable
    `/`, the agent's own program, its interpreter or a loader under a
    writable directory, an inherited descriptor open for reading on a file
    there, and a mount that fails each refuse the start.
  - *Recorded and audited.* `run_start` records each directory, its policy
    line and its rule's directory, or `null` with `--writable-exec`;
    `varek_audit.py` checks each entry against its rule, every writable
    rule against the list, and every recorded write against the list.

- **The agent holds only placeholders (v1.28.0).** For each `credential NAME
  from STORE:REF` (after `require warden 1.28`):
  - *Not in the agent, the Warden or the stream.* The agent gets a
    placeholder made for the run (`varek_ph_<name>_` and 32 random bytes) in
    `VAREK_CRED_<NAME>`. The value goes from `warden-secrets` to
    `warden-proxy` over a socket the Warden passes on without reading;
    `run_start` records each credential's store, reference, version, length
    and the placeholder's SHA-256.
  - *Only where a rule names it.* In inspecting mode, on a request an allow
    rule with `credential=NAME header=HEADER[:SCHEME]` decides SATISFIED (an
    `https://` rule only; framing headers refused), the proxy replaces the
    placeholder in that header, which must occur once and hold exactly the
    placeholder, after the scheme if one is named. Anything else is refused
    with a 403 before a byte is sent (`credential_refused`). A placeholder
    elsewhere (a query, a body, another header, a request no such rule
    allows) is sent as it is.
  - *The files behind it.* The Warden refuses to start when the policy would
    let the agent open any file `warden-secrets` read, by its own path or by
    another name (a hard link, a bind mount), or when a directory above it
    is writable by another user.
  - *Revocation.* `varek revoke <run>` (root, through a control socket only
    root can reach) makes every later mediated call of the run UNSATISFIED,
    connects in progress and the stub resolver's answers included; the
    proxy clears every value and closes every connection; `warden-secrets`
    revokes the run's Vault leases. Each step is recorded; the audit holds
    every decision after `revoked` to UNSATISFIED.
  - *Audited.* `varek_audit.py` checks the credentials `run_start` lists
    against the policy, every request that carried one against its rule
    and header, each refused swap against its request, and the order of
    the revocation's records.

- **Who each decision was for (v1.28.1).** After `require warden 1.28`,
  with `trust issuer`, `trust spiffe`, `require on-behalf-of` or
  `subagent=` in the policy:
  - *The user is verified, not asserted.* The token given with
    `--on-behalf-of` (a root-owned file) is checked by `warden-secrets`:
    a signature by the trusted issuer's key (RS256, PS256, ES256, RS384,
    PS384, ES384 or EdDSA; `none`, every HMAC algorithm, `crit`, and keys
    the token carries or points to refused), the issuer, the audience, at
    least 60 s before its expiry, `nbf` and `iat`, a canonical encoding,
    an `act` chain at most 8 deep. Only the verified claims reach the Warden; the token
    itself reaches no output, stream, export or agent environment. With
    `require on-behalf-of`, a run without a verified user does not start.
  - *The agent is verified.* An X.509-SVID given with `--agent-svid` must
    chain to its trust domain's bundle, name exactly one SPIFFE ID in that
    domain, not be a CA, and match its key. Every bundle, the token, the
    SVID and the issuers' CA must be out of the agent's reach for writing,
    by any name.
  - *A sub-agent's calls are its own.* A program launched by an `allow
    exec ... subagent=NAME` rule runs in a group of its own from the
    moment its launch is answered, and everything it starts stays in that
    group or one nested below it. A call is attributed by the group the
    kernel reports, never by anything the process says. A launch the
    kernel did not carry out is moved back to its launcher. A call whose
    group cannot be read or is outside the run, a launch from a threaded
    process, and (where the kernel's process events cannot be used) a
    launch of the image its launcher already runs are refused.
  - *Expiry.* When the user's token expires during the run, the run is
    revoked as by `varek revoke` (unless `--on-behalf-of-expiry record`),
    and every later decision is UNSATISFIED.
  - *Recorded and audited.* `run_start` records the verified chain and
    every decision record its `obo`; `varek_audit.py` checks the chain
    against the policy's issuers and trust domains, every record's `obo`
    against the launch that started its sub-agent, the records' time
    order, and the expiry and its revocation.
  - *Recorded, not enforced.* No rule depends on the chain (D6): it says
    whom a decision was for, and no extension may move a genuinely unsafe
    action to SATISFIED on its account.

- **`varek run` with nothing set up, a dry run, and `varek policy suggest`
  (v1.29.0).** After `require warden 1.29`:
  - *Files are opened as the agent.* Each open's walk and the open itself
    are made by a Warden thread holding the agent's uid, gid and groups
    (setfsuid, setfsgid, setgroups on that thread only), so a file is
    reachable only if the policy allows it and the agent's user could open
    it; a file the agent creates is its own, with its mode and umask.
  - *Changes by name are decided.* unlink, rmdir, mkdir, rename (both
    names), chmod, utimes, truncate and chdir are decided as writes on each
    name and carried out as the agent; link and symlink stay refused, and
    a directory rename is answered EXDEV. A mkdir of a name that is there
    is answered EEXIST only where the agent may look the name up.
  - *Lookups under a missing directory* are decided on the whole name
    asked for: ENOENT only where the policy allows that name.
  - *The baseline.* With no settings, `varek run` writes a policy for the
    run (root's, by its SHA-256, under `/var/lib/varek/policies`): the
    credential stores and keys refused first (after the certificate
    authorities' public bundles), the system read-only, the working
    directory and a private temporary directory writable, the agent's home
    closed but for its profile's directories, launches of root's programs by
    name, no network but the profile's hosts. The agent runs as the user who
    ran sudo (never root), with a clean environment and only the variables
    named with `--env`. `run_start` records the baseline's header, and the
    audit checks it against the policy file.
  - *A dry run enforces nothing.* Every call is decided and recorded; one
    the policy refuses is let through (the kernel carries it out as the
    agent, or the Warden dials it) and recorded `"enforced":false`. The
    hard-denied system calls, the protected objects, Unix-socket connects
    and revocation still refuse; a dry run is refused with a plan,
    credentials or sub-agents. `run_start` and `run_end` say `dry_run`;
    the audit verifies such a stream but exits 3, never 0, and the export
    and every tool say it was not enforced.
  - *`varek policy suggest` writes a draft.* It proposes exact rules for
    what a run refused, each re-decided by the decision procedure, and
    comments out (never makes active) anything a deny rule refuses, a
    credential store or key, another user's home, a write under a system
    directory, a launch of sudo, su, doas or pkexec, and any program the
    agent wrote. A person reviews the draft before it is used.
  - *Programs the agent can write cannot run.* A place inside a directory
    mounted noexec keeps exec only where no rule that lets the agent write
    reaches it (`noexec_exec` in `run_start`, checked by the audit).
  - No extension may move a genuinely unsafe action to SATISFIED: the
    baseline, the profiles and the drafts are ordinary policies, decided by
    the same SMT decision procedure and checked by the same certificate
    checker.

- **MCP servers confined, MCP calls decided, MCP tokens bound, and an OCSF
  export (v1.31.0).** After `require warden 1.31`:
  - *A confined server's calls are its rules'.* Every call of a declared
    MCP server, and of every process it starts, is decided against the
    rules written `for=NAME` only; the agent's rules do not apply to it,
    nor its to the agent. The hard-denied calls, the Warden's own files,
    revocation and the token's expiry hold for it as for the agent; each
    allowed decision's certificate names its subject, and the checker
    replays it as that subject only.
  - *The start is refused* for a server file any subject may write (or a
    directory above it), one whose SHA-256 is not its pin, one that is or
    reaches an interpreter or a launcher, and a confined launch whose
    environment names code (`subagent_env`).
  - *A remote MCP call is decided before any of it is sent,* on its method
    and the tool, resource or prompt it names, read by a strict parser
    from the whole body the server will act on; a call that cannot be
    read, a batch, a duplicate key or a header that disagrees with the
    body is refused.
  - *An MCP token reaches only its server.* A credential with
    `audience=URL` is checked at fetch and released only into calls to
    that server; a token the agent sends itself that is the user's, for
    another audience, expired or unreadable is refused.
  - *The OCSF export is the stream's.* Every event carries its record's
    report id, sequence number and chain hash; `--verify` finds an event
    edited, dropped, reordered or cut; a stream the audit refuses is not
    exported.
- **Containers: an official image, Docker and Podman (v1.32.0).** The
  Warden in a container is the Warden on a host: the same filter,
  decisions, records and refusals, the agent its child in namespaces the
  Warden makes inside the container.
  - *Settings, never `--privileged`.* The documented run drops every
    capability and adds ten, each shown needed by a suite that fails
    without it; the runtime's default seccomp profile stays on; VAREK's
    AppArmor profile is Docker's `docker-default` with the Warden's three
    kinds of mount allowed and no filesystem mounted or reconfigured, its
    SELinux module four rules for `container_init_t`.
  - *Sub-agents and confined MCP servers in a container.* The container's
    read-only cgroup filesystem is bind-remounted read-write in the
    Warden's own mount namespace only, for its own groups only
    (`--cgroupns=private`, else refused); the container's mount and the
    filesystem's options are untouched, and the agent writes none of it.
    Without the kernel's process events (a container's), a sub-agent of
    the image its launcher runs is told launched by its memory layout,
    which the process cannot change but by a launch (its filter refuses
    `prctl(PR_SET_MM)`); the same layout is a
    failed launch, and where layouts are not randomized such a launch is
    refused.
  - *Refused, not run with less.* `varek run` in a container refuses a
    run the container cannot carry (a missing capability; for a run that
    mounts or makes control groups, the profile, the mount test, the
    cgroup namespace), naming the flag. Rootless Podman without
    `--systemd=always` was refused for sub-agents at the start through
    v1.32.0; from v1.32.1 the Warden bind-remounts the cgroup filesystem
    in the user namespace too, and refuses, naming that flag, only where
    the kernel refuses the remount.
  - *The image's provenance.* Each tag's image is built from main, checked
    (`varek doctor`, an agent's run, Docker's defaults refused), signed
    with cosign keyless and given a signed CycloneDX SBOM attestation,
    both verified before `:1.32` and `:latest` move to it; every action
    the release runs is pinned by commit.
- **Kubernetes: a node agent and a Helm chart (v1.34.0).** A decision made
  by the node agent is the decision the Warden makes on a host: the same
  filter, decision procedure, certificates, records and refusals, one
  supervisor, policy and stream for each container.
  - *The agent's pod passes Pod Security "restricted".* The agent holds no
    capability (the node agent refuses a container whose effective,
    permitted or ambient set is not empty), runs as a user other than
    root with no new privileges, and is PID 1 of a PID namespace of its
    own, so ending it ends everything it started.
  - *A container that is not adjusted does not run.* Each container of a
    supervised pod names VAREK's unsupervised seccomp profile, which
    refuses every call and which only the NRI plugin replaces with the
    Warden's filter; with no plugin on the node, an old runtime, or a
    plugin that does not answer in time, the container does not start.
  - *The launch set in a pod.* A small static launcher (`varek-init`,
    bound read-only, checked by the node agent to be that file) applies
    Landlock to the programs the policy allows to launch before any of the
    container's own code runs; every writable mount is made noexec.
  - *Refused, not run with less.* What cannot be carried into a pod from
    outside is refused, with the reason in the pod's events, never run
    with less.
  - *Evidence on the node.* One stream per container, outside every pod,
    signed and anchored, the policy copied beside it, and exported as OCSF
    for the cluster's collector.
- **Plans from the agent framework (v1.35.0).** `varek plan generate`
  writes an agent's plan from what its framework already says of it
  (Amazon Bedrock AgentCore, IBM watsonx Orchestrate, LangGraph, the
  OpenAI Agents SDK, the Claude Agent SDK and Claude Code), with no change
  to the agent's code.
  - *A run held to its plan* (`--hold-to-plan`, or the policy's `require
    plan`): a call the policy allows that no step covers is refused
    (`outside_plan`), for files, connections, launches, MCP calls and
    credentials alike. The hold is applied after the decision procedure,
    never instead of it, so it can only refuse.
  - *Plan 1.35* may name MCP calls, sub-agents and credentials, each step
    decided under the subject whose rules it falls under (`as=`).
  - *A refused plan is explained.* The plan gate's refusals are chained
    records naming the plan by its SHA-256; `varek refusals` explains a
    refused plan step by step, and the audit checks the gate's records
    against the run and its hold.
- **Kubernetes at parity (v1.36.0 to v1.36.3).** Every policy and every
  plan that runs on a host runs under the node agent, decided the same
  way; a 1.35 node agent refuses a pod needing a feature it does not
  carry, so an upgrade in progress refuses rather than runs with less.
  - *Credentials in pods.* The value is fetched by warden-secrets in the
    node's network and swapped into the agent's request by the proxy in
    the pod's network; the pod holds only a placeholder.
  - *Sub-agents, confined MCP servers and the on-behalf-of chain in pods,*
    each call attributed by the sub-agent's control group, made below the
    container's own, as on a host.
  - *The dry run, flow policies and trust bundles in pods;* a dry run's
    refused connects are refused in a pod all the same, since they would
    reach the cluster's network.
  - *An audit in bounded memory, and a key for each node.* The audit reads
    a stream of any length in memory bounded by the policy and the plan;
    the node agent rotates each stream, each segment opening with a signed
    checkpoint; one node's key cannot sign as another's
    (`varek audit --node-keys`).
  - *The container a connection names, confirmed (v1.36.3).* Before it
    does anything for a container, on every path, the node agent checks
    that the process the runtime's state names is in that container's
    cgroup (and its pod's), that the bundle is that id's under the
    runtime's own directory, named through no link, and that the
    annotations VAREK reads are the bundle's `config.json`'s; otherwise
    the connection is refused. The admission webhook refuses a pod that
    mounts the node agent's socket's directory, or one above it.
  - *amd64 and arm64 (Graviton),* each built and checked on its own
    runner; each runtime and host the README calls supported is run in
    CI, and what the matrix does not cover is not called supported.
- **macOS, through a Linux VM (v1.37.0), hardened (v1.38.0).** On a Mac
  with Apple silicon the agent runs under the Warden in a RHEL 9 VM, with
  the same policies, decisions, certificates, records and audit as on
  Linux.
  - *One Warden for both architectures.* x86-64 and arm64 build from one
    source; open flags are recorded in one encoding, the Warden
    translating arm64's where flags are decided, certified and recorded,
    and `run_start` names the architecture, which the audit checks.
  - *Only the project is shared* with the VM, mounted at the same path;
    the Mac's other files are not in it.
  - *The project's git settings and hooks are never written* under the
    baseline (v1.38.0): every write to `.git/config`, `.git/hooks` and a
    linked worktree's or submodule's settings is refused, so the agent
    cannot plant code that git on the Mac would run.
  - *The agent has no sudo in the VM* (v1.38.0): `varek vm run` runs it as
    a user of its own, with a locked password and no ssh key, and refuses
    the run if sudo would let that user run anything.
  - *The VM cannot reach the Mac* (v1.38.0): a packet filter drops what
    the VM sends to the Mac's addresses, link-local addresses (the
    metadata service), the private ranges and shared address space. A
    start whose rules do not load is refused.
- **Security operations: the evidence sent where security teams look
  (v1.39.0, v1.40.0).** `varek export` sends a run's OCSF events to an
  OpenTelemetry collector (`otlp`), to Splunk (`splunk`) and to Microsoft
  Sentinel (`sentinel`), finished runs or, with `--follow`, live ones.
  - *Audited first.* The stream is audited before anything is sent, and
    the audit's verdict is always sent: a stream the audit refuses raises
    a failed-audit event (in Sentinel, a High incident).
  - *Each refusal names its policy line.* Every event carries the
    decision, the three-state verdict, the rule, the policy line and its
    text, the run and the agent, and the whole OCSF event; in Sentinel a
    refusal raises an incident naming the line that decided it.
  - *Failures are loud.* A refusal a retry can mend is retried; any other
    ends the export with exit 1, naming what was not taken. From v1.40.0
    an export that fails partway names the position its unsent events
    begin at, and `--from-position` sends the rest.
- **The sector packs decide program launches (v1.40.0).** The healthcare,
  finance, utility, national-defense and cybersecurity packs need
  `require warden 1.27`: each names the programs an agent may launch, any
  other is refused and held by Landlock, and every directory a pack lets
  the agent write is mounted `noexec` for the run.
- **Approvals and deferrals: STEP_UP and DEFER (v1.42.0).** A call a
  `step_up` rule decides waits for a person, and one a `defer` rule (or
  `on unknown defer escalate`, `on outside_plan defer`) decides waits for
  its context (trust boundaries 22 and 23).
  - *Nothing is allowed that the policy plus a checked grant does not
    allow.* An approved call is decided again, with a certificate the
    checker verifies against the policy and the grant; a call allowed
    under a marker carries the `defer` rule's certificate and the
    marker's SHA-256.
  - *It fails closed.* A hold or proposal nobody answers is refused at its
    timeout; at the run's end, and when its caller is gone, it ends
    `abandoned`. A held call blocks only its own thread unless the rule
    says `scope=run`, which freezes the whole run, or refuses where the run
    cannot be frozen. `max_held` bounds the calls held at once.
  - *Every step is a record,* chained and signed like the rest: the hold
    or proposal, the grant (with its approver, its signature and its
    text), the ending, each use, the freeze and the thaw, each webhook
    post's outcome, and the user's request in `run_start`. The audit
    replays them: each hold ends once, within its timeout; each grant is
    within its rule and approved by one who may; each call under a grant
    matches it within its count and time; a forged, widened, overused or
    missing grant, signature, marker or ending fails the run's audit.
  - *They reach the security tools* (v1.42 step 8): each of those records
    is an OCSF event of its own, sent on by every export, and Sentinel
    raises an incident for an approval nobody gave in time.
- **Data flow across calls (v1.46.0, trust boundary 24).** Once a call
  allowed by a rule with `label=` has read labelled data, the run holds
  the label until it ends.
  - *A send can't carry it out unnamed.* While a sticky label is held, a
    send (a connect, a request, an MCP call) is decided only by rules whose
    `holding=` names every sticky label held. A deny rule always takes part
    (D4). Writes are refused alike where the policy says
    `deny path ... write holding=` (D5).
  - *The decision proves it.* The procedure decides with the run's set, the
    certificate carries it, and the checker refuses a certificate whose set
    isn't the run's, or whose rule takes no part with it.
  - *The record proves it.* Each decision names the set it was decided
    with, and each label its conferring call. The audit replays them, and
    re-checks every certificate with the replayed set. It refuses a label
    dropped, moved or edited, a decision made with fewer labels than the
    replay gives, and a send allowed by a rule that takes no part.
  - *A release is a person's, per call* (D6), and named: the grant's
    `holding` line, checked by both parsers and the checker.
  - *The security tools see it* (v1.46 step 6): labels on every exported
    decision, `label` records as events, and a rule in each SIEM for a send
    refused while holding labelled data.
- **Approvals from an identity provider (v1.47, released in v1.48.0; trust boundary 25).** A
  `step_up` rule's `approvers=idp:GROUP` is answered by a person the
  company's IdP signs in, from chat or on Kubernetes.
  - *The approval is the IdP's signature over this proposal.* The ID token's
    nonce is D1's digest of the run, the proposal and the grant's exact text,
    so a token approves only the grant the approver was shown, once (its
    `jti`), within 300 s of its issue. A narrowed grant needs a fresh
    sign-in. No relay, bridge or chat platform can make or widen one.
  - *The person is named, the carrier apart.* The grant records
    `idp:ISSUER#SUBJECT`, the group, the nonce, the `jti` and the token's
    SHA-256, never the token; the peer that carried it (the relay, a node's
    bridge) is recorded as such.
  - *A grant can be withdrawn* (D7): by root on the run's control socket, or
    by an approver of its rule, with a token bound to the grant. From then
    on it allows nothing, and `grant_end` records who.
  - *The audit checks each*: the issuer one the policy trusts to approve,
    the rule's group, D1's (or D7's) nonce, the token's age, no `jti` twice,
    and no use of a grant after its revocation.
  - *The security tools see the person* (v1.47 step 6): an approval's,
    denial's or revocation's actor in every export is the IdP's subject (its
    issuer, name and email), and each revocation is an event of its own.
- **MCP calls decided and narrowed on their arguments (v1.48.0, trust
  boundary 26).** An mcp `tools/call` rule may decide on the arguments the
  server will act on (`arg POINTER MATCHER`, `only`), and narrow them
  (`drop`, `set`).
  - *The call decided is the call sent.* The object is written from the body
    the proxy forwards, read once with the strict parser. A narrowed body is
    the one the checker confirmed, read again before it is sent, and its
    SHA-256 recorded. A call whose arguments cannot be written (not an
    object, a value past 4,095 bytes, a number of 2^53 or beyond) is refused
    (`mcp_arguments`).
  - *Each decision is certified and checked again.* Each decision is
    certified and checked by the independent checker on the canonical
    object, and each narrowing too. The audit decides each call again on its
    recorded object, checks that it carries exactly the pointers the
    policy's rules name, re-checks each narrowing, and requires each
    narrowed body's report.
  - *A person approves the arguments* (D6): the proposal names the values
    the step_up rule held the call on, `varek pending` and `notify=` show
    them, and the audit re-derives each proposal from the call.
  - *The security tools see them* (v1.48 step 6): OCSF's `api.request.data`
    (the arguments as decided, as narrowed, and the body sent), SecOps'
    `varek_mcp_*` fields and Sentinel's `McpArguments`, or the digest alone
    with `record-args=hash`.

- **Signing keys held in a device (v1.49.0, trust boundary 27).** The
  Warden's `--sign-key`, the node agent's `--node-key`, approvers' keys and
  the evidence's signature may each be a PKCS#11 token's key (an HSM or a
  smart card, by a `pkcs11:` URI) or a TPM 2.0's (a TSS2 key file).
  - *The gap this closes:* a key file can be copied by anyone who reads it
    (root on the host, a backup, a disk image), and the copy signs streams
    the audit accepts, wherever and whenever it is used. A device key can't
    be copied: the private key never leaves the device (`make test-v1490`,
    section 1, checks that the private scalar can't be read through the
    provider).
  - *A host can require it:* `--require-hardware-key` refuses a key file in
    the Warden and the node agent, and the audit's `--require-hardware-key`
    fails a stream whose signed `run_start` names one (`make test-v1490`,
    sections 1 and 5; `tests/v1490_kind.sh` on Kubernetes).
  - *The decision path doesn't wait on the device:* a device key's
    checkpoints are signed by a thread of their own, each signature in a
    `checkpoint_sig` record the audit verifies; a device that fails mid-run
    stops the Warden after an unsigned `sign_error` record, which the audit
    names (`make test-v1490`, section 2).
  - *A new key without a gap:* a key hand-over signed by the old key and
    the new lets the audit and the exporters follow a host's keys from the
    first one they trust. A hand-over not signed by both keys, one made
    after the run, and a stream signed by a key no chain reaches each fail
    the audit (`make test-v1490`, section 3).
  - *The security tools see it* (v1.49 step 5): the OCSF `run_start` event
    carries `sign_key` (where the key is held, each module's path and
    SHA-256, a token's label, manufacturer, model and serial), SecOps'
    `varek_sign_key_store`, Sentinel's `SignKeyStore` and Splunk's
    `varek_sign_key_store` name the store (`make test-v1490`, section 2;
    `tests/test_varek_sentinel.py`, `tests/test_varek_secops.py`).

The per-class status of every known bypass class is maintained in
`docs/security/bypass-classes.md`.

## 5. Out of scope / non-goals

These are real limits, not omissions. Several are addressed on the roadmap; none
are claimed as solved.

1. **Policy validity.** VAREK proves compliance with the policy as written. It
   does not prove the policy is correct or complete. A catastrophic action can be
   SATISFIED if the policy failed to forbid it. Validation of policy intent is
   the operator's responsibility.
2. **Application-level semantics beyond the mediated boundary.** Where harm is
   indistinct at the syscall layer (e.g. "send funds" is a socket write), policy
   must be expressed at the tool-call / function-call interceptor layer; syscall
   mediation alone under-constrains such actions.
3. **Kernel and hardware integrity.** A kernel zero-day, a hypervisor escape, a
   hardware/microarchitectural side channel, or a fault-injection attack is below
   VAREK's enforcement layer and out of scope. Defense in depth (Landlock,
   capability drops, namespaces, seccomp) reduces but does not eliminate exposure.
   From v1.49.0 the Warden runs unmodified in a confidential VM (AMD SEV-SNP or
   Intel TDX; `docs/install/confidential-vm.md`), whose memory is encrypted from
   the host, the hypervisor and the cloud operator; they stay trusted for the
   VM's availability, devices, network and disks, and side channels, firmware
   bugs and the hardware vendor's own trust are outside what it changes.
4. **Covert/side channels.** VAREK bounds explicit data flow across mediated
   actions; it does not claim to close timing or other covert channels. From
   v1.46.0 it bounds explicit flow across runtime calls too (labels), within
   these limits:
   - **Unmediated channels:** the agent's standard output and error go to
     whatever started it, outside the Warden. A framework that reads them
     and sends them on sends outside VAREK. A model provider's API called
     through the Warden is a send like any other, and needs a `holding=`
     rule to receive labelled data.
   - **Coarse, by design:** labels are the run's (D1). One read labels
     everything after it, and over-tainting is the cost; implicit flows
     don't arise.
   - **Within a run only:** a file written while a label is held doesn't
     carry the label to a later run (D5 (b), not built).
   - **Static:** a label comes from where data was read (a path, a URL, a
     tool), not from what it contains. VAREK reads no content.
5. **Availability under forced UNKNOWN.** An adversary who can force decision
   timeouts forces UNKNOWN — which is safe (fail closed) but is an availability
   concern, not an authorization breach. Bounded deterministically in v1.9.1.
6. **Soundness of the trusted chain.** Until proof objects are independently
   checked, the SMT decision procedure and the compilation to obligations are
   trusted, not verified. See the Trusted Computing Base document.

## 6. Residual risks (acknowledged)

- Signing keys held in a device (v1.49.0, `v1.49-hardware-roots.md`):
  - *Root on the host can still use the device.* While the device is
    attached and logged in (or its PIN file is readable to root), root can
    ask it to sign: a stream it writes that way passes the audit. What a
    device key removes is a copy of the key used later, from somewhere
    else; it bounds a forgery to the time root holds the host.
  - *A smart card's login may outlast the Warden.* A card reached through
    `pcscd` may keep its login across processes on the host. The policy
    must not let the agent reach the card's reader or `pcscd`'s socket.
  - *Not recorded: a TPM's manufacturer and firmware version.* The tpm2
    provider doesn't report them; `run_start` names the TCTI only.
  - *Not in FIPS mode.* Neither provider is a FIPS provider, so a device
    key is refused in FIPS mode and always in the Defense build.

- Pointer-argument operations rely on the supervisor-performs-and-inject pattern.
  Path resolution is performed once by the supervisor (v1.12), but in-kernel,
  race-free filesystem restriction via Landlock remains roadmap (v1.10).
- Network access (v1.21): outbound connects are decided and dialed by the
  Warden; unconnected datagram sends stay refused. *(Through v1.20.0 this
  read: network access is deny-only; a mediated allow path is roadmap.)*
- Host names (v1.24, `v1.21-stage2-host-names.md`):
  - *Shared addresses.* A name is decided by the addresses it resolves to. An
    allowed name on a shared content network also reaches every other site
    served from those addresses, by another name in TLS SNI or the HTTP `Host`
    header. From v1.26.0, `proxy on` closes this on the proxied ports (§4,
    *Egress proxy*); on other ports, and without the proxy, it holds. From
    v1.26.1, `proxy inspect` also decides each request's method, path and
    query (§4, *Egress proxy, inspecting mode*).
  - *DNS is trusted.* Whoever controls an allowed name's DNS, or the host's
    resolver, chooses its addresses within what §4 allows: a private address
    (10/8, 172.16/12, 192.168/16, fc00::/7) the Warden's host can reach is
    reachable by name. Point `--dns-server` at a validating resolver where
    that matters.
  - *Unix-socket resolvers.* A policy that allows nscd's, systemd-resolved's
    or D-Bus's socket gives the agent a resolver that sends DNS itself.
  - *Metadata.* `stat` and `access` on the four view paths report the host's
    files, not the views. (The v1.26.1 trust views answer read-type lookups
    from the view: a read-only file of the view's size.)
  - *Signatures.* A refresh that changes a name's addresses is signed at the
    next scheduled checkpoint, not at once.
- Wildcard host names (v1.25, `v1.25-wildcard-host-names.md`):
  - *The name channel is bounded, not closed.* Within a rule's budgets, the
    labels an agent chooses reach the host's resolver and the domain's DNS
    servers. At the defaults that is at most about 41 bytes a new name: about
    10.5 KB a rule a run, at most 1.2 KB a minute. A name asked again after
    its TTL goes upstream again and counts against `rate=`, so the choice of
    names re-asked carries at most about 30 bytes a minute after that (about
    43 KB a day a rule), and the timing of each lookup a few bits more. The
    With the v1.26 egress proxy on, a name the proxy decides is looked up by
    the Warden only when it dials a request the policy allowed, charged to
    the same budgets; names the agent asks the stub for get synthetic
    addresses and are not looked up.
  - *A deny wildcard holds on names only.* Its hosts cannot be resolved in
    advance, so an allowed name that is a CNAME to one, or shares its
    address, still connects. An exact deny holds on addresses.
  - *The lists are snapshots.* A domain where anyone can create a name, and
    that neither list holds, is not refused; such a wildcard allows the
    names an attacker registers there. The VAREK list is reviewed each
    release. The lists are pinned: lists in the Warden's `data/` that are
    not the release's stop it, and lists an operator names are recorded as
    such and checked again by the audit against the release's.
  - *No stub without a network namespace.* Without one of its own for the
    agent, names that only a wildcard allows do not resolve.
- Egress proxy, SNI mode (v1.26, `v1.26-egress-proxy.md`):
  - *Inside TLS only the ClientHello is read.* A request inside TLS can carry
    a `Host` for another site on the same content network (domain fronting),
    and later requests on a kept-open TLS connection can name another host.
    Both reach only the server the allowed name resolved to; most CDNs refuse
    a `Host` that does not match the SNI. Inspecting mode (v1.26.1) decides
    every request, except on passthrough hosts.
  - *Proxied ports only.* On other ports connects are decided on addresses,
    as in v1.24.
  - *With an upstream, address checks are the upstream's.* The Warden never
    sees the address the upstream dials, so its refusal of special addresses
    and its deny rules on addresses do not apply to names sent there; the
    decision on the name and every deny on a name do. The hop to the
    upstream is `http://` and unencrypted. Configure the upstream to refuse
    those addresses.
  - *Byte counts are claims.* The close records' counts are the proxy's
    report, not measured by the Warden, and say how much was relayed, not
    what.
  - *Refused, not decided.* Encrypted Client Hello, a ClientHello without
    SNI and QUIC on proxied ports are refused; clients that cannot fall back
    fail.
  - *Hashed candidates.* A hand-off whose address has more than 16 names is
    recorded with their hash, and the audit does not ask it of the policy
    again; it reaches only the proxy's listener, and the decision on the name
    it asks for is certified on its own.
  - *Review.* v1.26 was reviewed by AI review agents, not by a human or
    third party.
- Egress proxy, inspecting mode (v1.26.1, `v1.26.1-inspecting-mode.md`):
  - *What is decided is the request line.* Method, path and query are
    decided; headers are not (beyond `Host` and framing), and bodies only
    by length. Data the agent puts in an allowed request's headers, query
    or body reaches the server the policy allows; a DLP tool behind
    `proxy upstream` sees only TLS, so inspecting mode does not replace one
    that terminates TLS itself.
  - *The proxy sees plaintext.* It holds the run's CA key and every
    inspected request and response in memory. It runs as its own user, not
    dumpable, and exits with the run; the CA is name-constrained and lives
    seven days, so a key taken from it signs only for the policy's names.
  - *Secrets in URLs are recorded.* The path and query are recorded as
    sent, as file paths are; an API key in a query is in the stream. Bodies
    are never recorded.
  - *Clients that do not trust the run's CA fail.* A client with its own
    trust store (a pinned certificate, a `CApath` directory instead of a
    bundle file, an application-bundled store) fails its handshake
    (`client_tls`), unless its host is a passthrough host.
  - *HTTP/1.1 only.* A client that offers only h2 is refused; one that
    offers both is answered in HTTP/1.1. WebSocket and other upgrades are
    refused.
  - *Passthrough hosts are not inspected.* Their requests, including a
    fronted `Host` for an inspected name on the same content network, are
    relayed as in SNI mode.
  - *The trust bundle is believed.* A server that any root in the host's
    bundle, or in `--trust-bundle`, vouches for is believed to be the name
    decided.
  - *Framing counts.* `max_body` bounds a body as sent, so a chunked body's
    framing counts against it.
  - *Runs longer than seven days* get their new leaf certificates refused
    once the CA expires.
  - *Review.* v1.26.1 was reviewed by AI review agents, not by a human or
    third party; its findings are listed in the design note.
- Decided program launches (v1.27):
  - *Libraries* written during the run cannot be mapped executable from
    v1.27.1 (below). Through v1.27.0, and from v1.27.1 with
    `--writable-exec` or without `require warden 1.27`, a shared library
    the agent writes to a directory it may also read may run inside an
    allowed program (`LD_PRELOAD`, `dlopen`, an interpreter's native
    extension), held still by the file and network rules.
  - *Arguments are not decided* or recorded: `allow exec /usr/bin/git`
    allows `git` with any arguments.
  - *Interpreters and shells are broad.* Allowing one lets the agent run any
    code it can read with it; lint and the Warden say so.
  - *A swap between allowed programs is killed, not prevented.* The program
    swapped in may run until its first mediated call. The planned
    20,000-swap race test was not built.
  - *A file changed in place* after startup is launched as it now is; the
    record's hash is the one from startup.
  - *Review.* v1.27 was reviewed by AI review agents, not by a human or
    third party; three of the five were stopped partway by a safety
    classifier. Its findings are listed in the design note.
- Writable directories mounted `noexec` (v1.27.1,
  `v1.27.1-writable-noexec.md`):
  - *Code written into memory is not covered.* The agent may still make
    anonymous memory executable (as a JIT needs) and run code it writes
    there, under the same filter, Landlock domain and rules.
  - *Another mount of a writable directory made by the host before the
    run* is not under a listed directory, so a read through it is not
    checked; the policy must also allow that path.
  - *A rule naming its directory through a link* matches no path the
    Warden resolves; the Warden mounts the real directory and says so, and
    the audit, which cannot repeat the Warden's `realpath`, refuses the
    record.
  - *`--writable-exec`* turns the mounts off for a run (recorded, noted by
    the audit); compiled packages installed during a run need it.
  - *Review.* v1.27.1 was reviewed by AI review agents, not by a human or
    third party. Its findings are listed in the design note.
- File opens run as root (pre-dates v1.24, found in the v1.24 review). The
  Warden opens a file for the agent with its own credentials, so a path the
  policy lets the agent write is writable even when the file is root-owned
  and mode 0644. Opening with the agent's uid and gid is planned as its own
  release; until then, allow writes only where the agent may write any file.
- Credential release (v1.28.0, `v1.28-credential-release.md`):
  - *A server that echoes the value back.* A server the policy lets a
    credential reach can return the request's headers in a response the
    agent reads (reproduced in review). The policy must not allow such an
    endpoint with a credential; the proxy does not scan responses, which
    could not see through compression or an encoding.
  - *What was sent stays sent.* Revocation stops what follows it. A
    connection the agent opened outside the proxy before the revocation
    stays open (later connects are refused).
  - *Leases.* A renewal Vault refuses is recorded and not retried, so the
    value lapses when Vault says. The helper does not renew its own Vault
    token; a token shorter-lived than a lease ends renewals early (Vault
    then revokes the lease).
  - *The proxy holds the values.* A flaw in `warden-proxy` that lets a
    server or the agent read its memory would reach them; it runs as its
    own user, with locked, non-dumped memory, and clears each value's bytes
    once sent.
  - *A second name made outside the run's mounts* (a host mount namespace
    other than the Warden's) is not seen by the check at start.
  - *Review.* v1.28.0 was reviewed by AI review agents, not by a human or
    third party. Its findings are listed in the design note.
- The on-behalf-of chain (v1.28.1, `v1.28.1-delegation-chain.md`):
  - *Checked at the start.* A token its issuer revokes during the run is
    not noticed; its expiry is. Issuer keys are fetched at each start and
    not cached (D9), so a run cannot start while its issuer is unreachable.
  - *Any token for the audience.* The token's `typ` is not checked: an ID
    token the issuer signs for the agent's audience is accepted as the
    user's.
  - *The identity providers.* A compromised issuer or trust-domain CA can
    name any user or agent (trust boundary 12).
  - *Not every record.* Records that are not a process's call
    (resolutions, the stub resolver's questions, `proxy_close`,
    `proxy_unreadable`) carry no
    `obo`.
  - *Sub-agents.* A threaded process cannot launch one. Where the kernel's
    process events cannot be used (some containers), a launch of the image
    the launcher already runs was refused through v1.31, since its outcome
    could not be told; from v1.32.0 it is told by the process's memory
    layout, and refused only where layouts are not randomized.
  - *The operator* is recorded as the host reports it, not verified.
  - *SPIFFE.* An X.509-SVID from a file only; JWT-SVIDs and the Workload
    API are not supported.
  - *Review.* v1.28.1 was reviewed by AI review agents, not by a human or
    third party. Its findings are listed in the design note.
- `varek run`, the dry run and `suggest` (v1.29.0, `v1.29-varek-run.md`):
  - *A dry run is not a sandbox.* It lets through what the policy refuses:
    in a dry run the agent can do anything its own user can, outside the
    D2 refusals. Run one only where that is acceptable, never with
    credentials (refused) or on a host where the agent's user can reach
    what it must not.
  - *The baseline reads the certificate authorities' bundles ahead of the
    key patterns*: a private key placed under `/etc/ssl/certs/`,
    `/etc/pki/tls/certs/` or as a file named `certifi/cacert.pem` is
    readable by the agent (if its user can read it).
  - *Programs root does not own* (Node.js under nvm, a tree another user
    owns) are not named by a profile's programs, so launching them is
    refused; such a host needs its own policy (a dry run and `suggest`).
  - *Calls still refused* under the baseline: inotify, statfs(2) on a path,
    link and symlink, listening sockets; agents fall back or report it.
  - *A lookup through a file* (`dir/file/x`) is EACCES, not ENOTDIR; the
    working directory's ancestors and the shell's start-up files are not
    readable.
  - *libcrypto in the Warden.* From v1.29.0 the Warden linked OpenSSL's
    libcrypto for the launch set's SHA-256 only. From v1.41 every hash,
    signature and random byte of the Warden and its tools is OpenSSL's,
    through one backend (`varek_fips.c`), initialised without reading a
    configuration file; on a host in FIPS mode it loads the FIPS provider.
    VAREK implements no cryptographic algorithm of its own, so the log's
    integrity rests on the host's OpenSSL (`docs/security/v1.41-cryptography.md`).
  - *The audit verifies with the signer's library (v1.41).* Through v1.40
    the audit checked libsodium's Ed25519 signatures with its own Python
    code; from v1.41 the Warden signs and the audit verifies with OpenSSL,
    as FIPS requires of both. A flaw in OpenSSL's ECDSA would not be caught
    by the audit's signature check; the hash chain and the external anchor
    still are.
  - *Review.* v1.29.0 had a correctness review (the code read, GCC's
    static analyzer, the suite under ASan and UBSan) and dry runs of four
    real agents. The adversarial review by AI review agents the ship gates
    call for (a dry run used to reach what the agent's user could not; a
    dry run's stream passed off as enforcing; `suggest` led to an active
    rule for a credential store) has not been done yet.
- MCP servers and tokens, and the OCSF export (v1.31.0,
  `v1.31-standards.md`):
  - *The agent's calls to a stdio MCP server are not decided* (D4): they
    are bytes on a pipe between two supervised processes. A confined
    server bounds what any call to it can do; its tools remain the
    agent's to call.
  - *A call's arguments and a server's responses are not decided* (a tool
    list that changes, a result carrying an injected instruction).
  - *Tokens come from stores.* VAREK runs no OAuth flow and refreshes no
    token; token introspection (RFC 7662) is not used.
  - *A confined server shares what both subjects' rules reach:* one that
    reads code or settings from a file the agent may write runs what the
    agent wrote. Its launch environment is checked against variables that
    name code; a program taking code from another variable is the
    operator's to know.
  - *A large MCP call is held whole,* up to `max_body=`, before it is sent.
  - *The OCSF export is 1.9.0 only,* with no `record_integrity`
    attestation; the stream is the evidence.
  - *Review.* v1.31.0 was reviewed by AI review agents, not by a human or
    third party. Its findings are listed in its release notes.
- Containers (v1.32.0, `v1.32-containers.md`):
  - *The Warden needs CAP_SYS_ADMIN in the agent's container* (D3): the
    container holds it, the agent never does. Running the Warden outside
    the agent's container is v1.34's node agent.
  - *The AppArmor profile bounds what is mounted, not where.* AppArmor
    cannot tie a bind's target to its source nor require a remount to
    keep a flag: a process with CAP_SYS_ADMIN in the container (the
    Warden, or a root shell started there with the same capabilities) may
    bind any path and make a bind mount read-write, a read-only volume's
    included. The SELinux type `container_init_t` has more than
    `container_t` beyond the control groups (mounts on `/proc`, sysfs and
    the cgroup filesystem, an unconfined network): the distribution's
    type for systemd in a container, used as is.
  - *Process events* do not reach the Warden in a container's network
    namespace (RHEL 9, Ubuntu 24.04). A process may turn off its next
    program's randomization (`personality(ADDR_NO_RANDOMIZE)`): its launch
    then most likely settles failed, its process the launcher's subject,
    never the other way.
  - *A tmpfs the container mounts itself* cannot be remounted noexec under
    SELinux; the Warden refuses to start, naming it.
  - *Container detection* knows Docker and Podman (`/.dockerenv`,
    `/run/.containerenv`); under another runtime `varek doctor` and `varek
    run`'s container checks do not run, and the Warden refuses by itself
    what it cannot do.
  - *The base images are taken by tag,* so a build takes their current
    fixes and is not reproducible bit for bit; the SBOM records what went
    in.
  - *Review.* v1.32.0 was reviewed by AI review agents, not by a human or
    third party. Its findings are listed in its release notes.
- Kubernetes (v1.34.0 to v1.36.3, `v1.34-kubernetes.md`,
  `v1.36-kubernetes-parity.md`, `v1.36.3-bundle-confirmation.md`):
  - *The pod's network, not an empty one* (D5). On a host the agent's
    network namespace is empty and the Warden dials every connect from its
    own. In a pod the agent has the pod's interfaces and the cluster's
    network, and the node agent dials from the pod's namespace. Every
    connect and send is still decided, as on a host. What changes is what
    an allowed connect reaches: the cluster's services as the pod sees
    them, and the pod's loopback, which its other containers share. A
    name is still never allowed to lead to a loopback or link-local
    address. Names are resolved through the cluster's DNS server (the
    chart gives the node agent its service's address; without it, the
    pod's, which the webhook keeps to the cluster's: no `dnsPolicy: None`,
    no `dnsConfig.nameservers`), so whoever answers for the cluster's DNS
    answers for the policy's names, as the host's resolver does on a host.
  - *The pod's other containers share its network namespace.* A sidecar
    can listen where the agent's allowed connects go, or hold the stub
    resolver's usual address; the stub then takes the next free one
    (127.53.53.54 and on), which `run_start` names. The egress proxy
    listens on the pod's loopback, but takes only the connections the
    Warden announces. The stub resolver answers any of the pod's
    containers: one can spend the agent's name budget and put questions in
    its stream.
  - *A pod is supervised only through VAREK's NRI plugin, or does not run*
    (step 8). Each container of an annotated pod names VAREK's
    unsupervised seccomp profile, which refuses every call, and the
    webhook refuses one that does not; the plugin replaces it with the
    Warden's filter. A container the plugin does not adjust (no plugin on
    its node, a plugin that does not answer the runtime in time) does not
    start. This rests on the webhook (with `failurePolicy: Fail`) for pods
    in the namespaces it checks: an annotated pod in an excluded namespace
    (`kube-system` by default, the chart's own always) is not checked, and
    could name another profile. The plugin checks the profile again where
    the runtime tells it (CRI-O 1.37 does not). A sandboxed runtime (Kata,
    gVisor), which would ignore the listener, is refused by both. The node
    agent cannot read which filter the runtime installed, so it cannot
    check that the filter is the Warden's for that policy: a filter naming
    its socket comes from the runtime's spec, which only the node's root
    writes.
  - *Who may connect to the node agent* (step 7, decided October 21,
    2026). The node agent takes a connection from root in its own user and
    PID namespaces and the node's or its own mount namespace. When the
    runtime has ended before it can be read (containerd's runc does not
    wait), its namespaces are not known: the connection is then tied to
    the process the state names by the runtime's parent, read before it
    ended, which must be root and run where the runtime does. A runtime
    already reaped before it is read (crun under CRI-O, when two containers
    start together), or read while it runs in a mount namespace of its own
    (runc 1.2 and later, as it creates a container; root, in the node
    agent's user and PID namespaces, its parent the shim), is not taken on
    its word: v1.36 step 12, the kernel ties them instead, the first call on the listener sent coming from the
    process the state names, before anything is done for it; a listener
    sent with a state naming another process never shows that process's
    calls, and is refused at the first, nothing of the named process
    touched (step 8 refused every such connection, and such a pod never
    ran). The socket's
    directory being root's alone on the node is what keeps other processes
    out; a root container given that directory by a hostPath could
    connect. Through v1.36.2 such a container could also name another
    pod's container (its id, bundle and annotations) for a process of its
    own, and have it held to that pod's policy, its stream signed as that
    pod's, with that pod's credentials and user token: the node agent took
    them from the state as sent. From v1.36.3
    (`docs/security/v1.36.3-bundle-confirmation.md`) it confirms them on
    every path: the process is in that container's cgroup (and its pod's),
    the bundle is that id's under the runtime's own directory, named
    through no link, and the annotations VAREK reads are the bundle's
    `config.json`'s; and the admission webhook refuses a pod it serves that
    mounts the socket's directory, or one above it. What is left to a
    process that reaches the socket (root on the node, or a pod in a
    namespace the webhook does not serve) is naming its own container.
  - *Policies come from the cluster* (D7). Whoever may create or change a
    namespace's `VarekPolicy` resources decides what its agents may do, as
    whoever may edit the policy file does on a host: that right is to be
    granted as the cluster's RBAC grants any other. The admission webhook
    refuses a policy the Warden does not load; it does not judge one that
    loads.
  - *The chart's namespace is the node's* (step 6). The node agent is
    in the node's PID namespace, with host paths and nine capabilities
    (v1.61.0; privileged before), so whoever
    may create pods in the chart's namespace, change its DaemonSet, or use
    its OpenShift security context constraint is root on every node.
    Whoever may write the node's policy directory, or the Secret holding
    the node's signing key, decides policies or signs streams. The webhook
    never checks the chart's own namespace (its pods must start while it
    is down). With `failurePolicy: Fail`, while the webhook is down the
    pods and policies it checks are refused, not let in. The chart pins
    its image by the digest the release signed.
  - *What a pod's agent holds* (step 7). As on a host, the agent holds no
    capability: the node agent refuses a container whose effective,
    permitted or ambient set is not empty, and the webhook a pod that does
    not drop them all. It runs as a user other than root, with no new
    privileges, in no group 0, and its files are opened as that user and
    its groups whatever the policy's version. It is PID 1 of a PID
    namespace of its own (a namespace the pod's containers share is
    refused), so its `kill` reaches its own processes only, and ending it
    ends them all.
  - *The suites against a pod* (step 7). Every suite ran with each agent as
    a pod's container under the node agent (`tests/v1340_sweep.sh`); each
    check that differs from the host run has its reason listed
    (`tests/v1340_sweep_known.txt`). The sweep's container is runc's with
    the plugin's adjustments, not a kubelet's: the chart on a cluster is
    `kind`'s, in CI.
  - *The node's signing key.* Through v1.35 a node signed only with the
    one Secret `signing.secretName` named, given to every node, so any
    node's key signed as any other's. From v1.36.0 each node
    makes its own key, tied to its node by the node's name in the NRI
    plugin's service account token; a cluster whose tokens do not name
    their node admits no `VarekNodeKey`, and uses `signing.secretName`
    there. The anchor's `node_key` line is the node's own
    announcement: the audit relies on the cluster's list (`--node-keys`),
    kept with the evidence by whoever audits. A retired key's time is the
    run's start as the anchor host received it when the anchor holds it,
    else the node's own clock, which a node taken over can set.
  - *One connection at a time* (v1.36.0). The node agent reads one
    runtime's connection at a time, for up to 5 s each: a runtime slow to
    send its state, or a root process on the node that reaches the socket
    and sends slowly, delays the start of the node's other supervised
    containers by as long.
  - *What a node fetches for a pod* (v1.36.0). A policy's `trust issuer`
    discovery document and keys are fetched by the node agent from its
    pod's network, so a policy's author chooses where it connects, as on a
    host. With EKS Pod Identity, EKS's own webhook puts the token in every
    container of the DaemonSet; with neither IRSA nor Pod Identity,
    warden-secrets uses the node's instance role through IMDSv2. The pod's
    SVID is verified against the policy's trust domain and bundle, not
    against an expected ID.
  - *Counts and dry runs per node* (v1.36.0). A flow policy's breaker
    counts per node, not across the cluster. A dry run in a pod refuses
    the connects its policy refuses, unlike a host's. A sub-agent launched
    by the container's first process is refused
    (`subagent_first_process`).
  - *The cluster's own grants* (v1.36.0). The NRI plugin gets pods in
    every namespace (RBAC cannot narrow a grant to one node's pods). The
    admission webhook answers whoever reaches its service; keep its
    namespace's ingress to the API server with a NetworkPolicy where that
    matters. The CRDs' schemas check less than the webhook, whose checks
    are the binding ones. A container starting while its `VarekPolicy`
    changes may be refused, never run under a policy other than the one
    its SHA-256 names.
  - *Where the profile check is the webhook's alone.* CRI-O 1.37 does not
    tell the NRI plugin a container's seccomp profile, so there the
    webhook's check that each supervised container names VAREK's
    unsupervised profile is the only one.
  - *Platforms.* RHEL 9 is tested on Rocky Linux 9. Kubernetes 1.30 to 1.34
    are accepted by the chart but not tested; CI runs 1.35, 1.36 and 1.37.
  - *Review.* v1.34.0 and v1.36.0 were each reviewed by AI review agents;
    their findings and fixes are listed in `v1.34-kubernetes.md`,
    `v1.36-kubernetes-parity.md` and the release notes. The v1.36.3 fix
    was measured before it was built (`v1.36.3-bundle-confirmation.md`)
    and published with advisory GHSA-pcxh-jj4w-2jcc. No human or third-party review has been made.
- Plans from the agent framework (v1.35.0, `v1.35-frameworks.md`):
  - *A plan names only what the framework says.* A tool that runs in the
    agent's process (a function tool) is not in the plan unless named with
    `--host` or `--file`; held, its other calls are refused. A model built
    inside a node at run time has no host in the plan.
  - *A server whose tools are listed when the agent connects* gets one
    step naming no tool, which covers every tool of that server; a policy
    that names its tools refuses it.
  - *MCP limits carried from v1.31.* An `mcp` rule cannot name a server at
    an address; the MCP client's own GET and DELETE are refused in every
    held run; a stdio MCP server's calls are not decided, only its launch.
  - *The code adapters import the agent's code:* confined, it can still
    make the adapter write a plan broader than the framework's objects
    would give; the plan is checked against the policy, which bounds it.
  - *A launch is held by the file launched by that name,* not by what it
    does: a multi-call binary picks its applet from `argv[0]`, which the
    agent chooses.
  - *A plan bound by its name* under the node agent: each container start
    takes the `VarekPlan` of that name as it then is (`run_start` names it
    by its SHA-256).
  - *A host-name step is matched as written:* a name spelt otherwise is
    refused its connection, never allowed one.
  - *The plan's records are chained, not sealed:* without a signing key,
    anyone who can rewrite and re-chain the stream can make a refused plan
    read as authorized. Sign the stream for evidence that holds.
  - *Review.* v1.35.0 was reviewed by six AI review agents, each on one
    part; its findings are listed in its release notes. No human or
    third-party review has been made.
- macOS, through a Linux VM (v1.37.0 and v1.38.0, `v1.30-macos.md`,
  `RELEASE-v1.37.0.md`, `RELEASE-v1.38.0.md`):
  - *Root in the VM is not under the Warden.* The agent's connections are
    the Warden's to decide; from v1.38.0 the agent has no sudo and the
    packet filter keeps the VM from the Mac, but a process that gains root
    in the VM is outside both.
  - *The packet filter's rules name the Mac's addresses when they load;*
    an address the Mac gets later, from another network, is not among
    them until the next start (the private ranges still are). Its IPv6
    rule is the bridge's, so other vmnet VMs lose IPv6 while this VM
    runs. On a VM's first boot there are a few seconds before the rules
    load, with no project mounted.
  - *The baseline's git rules* do not cover a nested submodule's settings
    (`.git/modules/a/modules/b/...`); an IDE's task files and `.envrc` in
    the project are the policy's to keep from the agent; `mv .git` by the
    agent falls back to copying and leaves `config` and `hooks`.
  - *The VM persists between runs,* and stays up after `varek vm run`
    with the project shared, until `varek vm stop`. The guest can fill the
    Mac's disk through its serial log.
  - *Review.* v1.37.0 was reviewed by three AI review agents; v1.38.0 was
    tested as its release notes state, without a separate review pass. No
    human or third-party review has been made.
- Security operations (v1.39.0 and v1.40.0, `v1.39-security-operations.md`):
  - *An exported copy is a copy.* A collector or SIEM holds what it was
    sent; whether it keeps every row, and what its rules raise, is that
    tool's. The verdict stream, audited with `varek audit`, is the
    evidence.
  - *Sentinel's analytics rules judge rows that arrive within a day of
    their decisions;* a run exported later reaches the table and the
    workbook but raises no incident, and a row two rule runs see raises a
    second alert in the same incident. At release it was tested in one
    workspace with a client secret, a managed identity only against a
    stand-in.
  - *Events may be sent twice.* An export run again, or resumed with
    `--from-position` after a batch split or near the run's end, can send
    events the tool already holds; each event's `metadata.uid` tells them
    apart. Nothing is buffered on disk between attempts.
  - *OpenTelemetry* is OTLP/HTTP with JSON only, logs only. *Splunk* was
    tested on Splunk Enterprise with a private CA's certificate, not on
    Splunk Cloud; its default HEC certificate names no host, so the HEC
    needs one of its own.
  - *The sector packs' `python3`* (healthcare, finance, utility,
    national-defense) is a general-purpose interpreter: any code it can
    read runs, under the pack's file and network rules. The start-up
    reads were checked with Python 3.9, 3.12 and 3.13.
  - *The Enterprise license check (v1.39.1)* is a compliance check, not
    copy protection: the packs are readable text on the buyer's instance.
  - *Review.* v1.39.0 and v1.40.0 were tested as their release notes
    state, against real instances (an OpenTelemetry collector, Splunk
    Enterprise, a Sentinel workspace), without a separate review pass. No
    human or third-party review has been made.
- Approvals and deferrals (v1.42.0):
  - *An approver can be deceived.* A proposal is exactly what it
    authorises, but whether the object should be read or sent is the
    approver's call, made on the agent's own naming of it and on a request
    the agent's framework supplied. Approval fatigue is the usual failure:
    plan approval and standing grants, ahead of time, are the main tools,
    and `step_up` belongs on destructive writes, payments and data
    leaving.
  - *Use counts live in a run* (v1.51.0). `max_count=N` bounds the uses
    of a grant within one run; across runs only `single_use` bounds them,
    by refusing standing grants. No ledger of spent grants is kept across
    runs, and two approvals of the same action are two grants, each
    recorded with its approver.
  - *A held call is held, not paused.* Under `scope=thread` the run's
    other threads go on; a dependency across threads is invisible to
    VAREK, which `scope=run` covers by freezing the whole run. A kernel
    before 5.19 cannot keep a held call waiting through a signal, so there
    `scope=run` refuses instead of holding.
  - *Markers are as good as their owners.* Whoever can write a marker as
    root or as the approvers' group releases the deferred call; the
    Warden checks who owns it, not who wrote it.
  - *The webhook is best effort.* A post is tried twice; one that fails,
    or that a short run ends first, is recorded and lost. Approvers who
    rely on it should also watch `varek pending` or Sentinel's
    expired-approval rule. The chat's line is escaped for Slack's mrkdwn
    and, after v1.42.0, Teams' Markdown; a receiver of another kind that
    renders its text (one VAREK doesn't recognize by its host) may still
    format an object's name. The receiver is recognized by its URL's host,
    or by its path on a loopback relay.
  - *The exports name the call from its decisions.* The Warden's v1.42
    records name the call they are about but not its `obo`; the OCSF
    export takes it from the call's own decision record (by its sequence
    number, its process or its proxy connection). A held call whose
    process has made no decision before is exported as the agent's.
  - *Review.* Built and tested as the plan document's steps state, on
    GitHub's runners and in local containers, not yet against a real
    Slack, Teams or Sentinel workspace for these records. No human or
    third-party review has been made.
- Some bypass classes remain partial; see `docs/security/bypass-classes.md`.
- The verification chain's soundness rests on components currently trusted (§5.6).
- An agent may probe for SATISFIED-but-harmful actions near a policy boundary;
  this is a policy-tightness question (§5.1), not an enforcement bypass.

## 7. Versioning

This threat model tracks the released runtime. Guarantees attributed to a version
hold only at or after that tag. Statements of roadmap intent are marked as such
and are not guarantees.
