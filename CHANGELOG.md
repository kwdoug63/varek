# Changelog

All notable changes to VAREK are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.61.0] - Unreleased — VAREK on Kubernetes, ready for production

What VAREK decides, its certificates, the checkers and the grammar (1.60) are
1.60.0's. See `RELEASE-v1.61.0.md` and
`docs/security/v1.61-production-readiness.md`.

### Changed

- The node agent runs with nine named capabilities and the runtime's default
  seccomp profile, in place of `privileged: true` (D1, D2). With its key in
  the node's TPM it is still privileged. `docs/security/node-agent-privilege.md`
  says what each capability is for.
- It reads the runtime's connections side by side, up to 64, so that a slow
  one delays no other container (D3).
- The node agent's memory limit is 2 GiB, from 1: a node filled to 110 pods
  took 720 MiB at its most (D6).
- On OpenShift, the `varek-crds` chart's security context constraint admits no
  privileged container unless `openshift.privileged=true`.

### Fixed

- With some 100 supervised pods on a node, the exporter could pass its 2 GiB
  memory limit, be killed and begin again. It followed 64 streams, each in an
  interpreter of its own, and audited as many at once. Now each follower is a
  fork of it, 4 audits run at once, and it follows up to 256 streams, so every
  pod of a full node as it runs. 110 streams: 527 MiB at the most, from 3,476.
  What a policy decides and the signed streams were not affected. Before
  1.61.0, set `exporter.maxFollowers` to 24 (D6).
- Under a policy before grammar 1.29, a pod's start could rarely never end.
  Go's runtime, in `runc`, may name a memory area (`prctl(PR_SET_VMA)`, from
  Go 1.25) after `runc` has loaded the pod's filter and before it has handed
  the filter's listener to the node agent; the filter notified the call, and
  nobody was there to answer. The kernel now gives the same refusal itself. A
  dry run lets the call be. Filters from grammar 1.29 admitted it already and
  are unchanged (D7).

### Added

- `docs/operations/runbook.md`, its commands run in CI, and
  `docs/operations/limits.md` (D8).
- An overhead table in the release notes, measured the same way each release.
- Tests: 100 supervised pods at once and a node filled to 110, for each
  release (D6); the last release's charts upgraded and rolled back, on
  containerd and CRI-O (D5); the node agent's JSON reader fuzzed (D9); the two
  suites in which a start has hung, repeated on request (D7).
- `tests/same_decisions.py`: CI holds what decides and what checks to
  v1.60.0's code (D11).

## [1.60.1] - 2026-12-30 — No container outlives its supervisor

A security fix for VAREK on Kubernetes. The Warden's decisions, the checkers
and the grammar (1.60) are 1.60.0's. See `RELEASE-v1.60.1.md`.

### Security

- A container kept running when the node agent and its supervisors ended
  together. The calls VAREK decides failed, but files and connections already
  open stayed usable, unrecorded. Affects 1.34.0 to 1.60.0 on Kubernetes.
  Advisory GHSA-fc63-f724-8gch (High).

### Changed

- Stopping the node agent (an upgrade, a restart, its pod deleted) ends the
  containers it supervises, each stream closed with a signed `run_end`, so an
  upgrade restarts the supervised pods.
- At its start, the node agent ends any container the one before left running.
- The licensing text says MIT, and nothing else. The CycloneDX export's Warden
  component no longer has `varek:status` and three reference properties.

## [1.60.0] - 2026-12-28 — The calls Google's Agent Gateway asks about

Agent Gateway asks VAREK about each call an agent on Google's Agent Runtime
makes to the policy's MCP servers. VAREK decides the whole call, arguments
included, and the gateway sends on exactly the bytes decided. The grammar is
1.60. Its live run at a real gateway passed on December 27, 2026 (D14): 78
calls, 61 of 61 checks. Its 24-hour soak passed on December 27 to 28, 2026.
See `RELEASE-v1.60.0.md`, `docs/security/v1.60-agent-gateway.md` and
`docs/install/agent-gateway.md`.

### Added

- `hook agent-gateway gateway=NAME` (D13), and `warden POLICY --decide-hooks`
  deciding what the gateway asks about as a local agent's gateway call (D4).
- `varek-extproc` (D3, D7): the service the gateway asks, in Go
  (`make varek-extproc`). It fails closed until the Warden has said yes.
- `varek hooks check --platform agent-gateway` (D5, D6): writes the extension
  and the policy Google Cloud imports, and checks the running service.
- The agent in each record (D9), from the header Google signs, checked against
  Google's published keys.
- `varek audit`, `varek refusals` and the OCSF export read these streams (D12);
  the Google SecOps parser has a sample of them.
- `docs/install/agent-gateway.md`, two systemd units, and the soak's run L.
- `tests/probe_v1600`: the probe that ran at a real gateway before the design
  was settled (D1), and the live run's script (D14).

### Changed

- The shared soak needs Envoy (docker, or `--envoy PATH`), Go and PyYAML.
- The charts, the images, the plan adapter, funding.json, the RHEL 9 guide and
  SECURITY.md's table name 1.60. Security fixes for 1.58.x end.

### Fixed

- `varek audit` failed an honest log that held a refused call to a tool no
  rule can name (an accent or a `#` in its name). Local gateway, ChatGPT and
  Gemini Enterprise streams had this in earlier releases.

## [1.59.1] - 2026-12-30 — No container outlives its supervisor

A security fix for VAREK on Kubernetes. The Warden's decisions, the checkers
and the grammar (1.58) are 1.59.0's. See `RELEASE-v1.59.1.md`.

### Security

- A container kept running when the node agent and its supervisors ended
  together. The calls VAREK decides failed, but files and connections already
  open stayed usable, unrecorded. Affects 1.34.0 to 1.59.0 on Kubernetes.
  Advisory GHSA-fc63-f724-8gch (High).

### Changed

- Stopping the node agent (an upgrade, a restart, its pod deleted) ends the
  containers it supervises, each stream closed with a signed `run_end`, so an
  upgrade restarts the supervised pods.
- At its start, the node agent ends any container the one before left running.
- The licensing text says MIT, and nothing else. The CycloneDX export's Warden
  component no longer has `varek:status` and three reference properties.

## [1.59.0] - 2026-12-26 — A data feed and a parser for Google Security Operations

`varek export` sends a run's OCSF events to Google SecOps as raw logs, through
a webhook feed or `logs:import`, and a parser in this repository turns each
line into the UDM event `varek export --format secops` writes, so the same
rules and dashboard read both. The Warden's decisions, its certificates, the
checkers and the grammar (1.58) are 1.58.0's, so there is no 24-hour soak
(D10). Its live run in Google's development instance passed on December 26,
2026 (D9): 5,428 events sent, each found once and unchanged. See `RELEASE-v1.59.0.md`, `docs/security/v1.59-secops-feed.md` and
`docs/install/google-secops.md`.

### Added

- `varek export --format secops-feed` (D1, D2): the OCSF lines to a webhook
  feed, with `--follow` and `--from-position`; `--feed-content udm` sends
  finished events to a feed of the log type `UDM`.
- `varek export --format secops --secops-content raw` (D2): the same lines
  through the Chronicle API's `logs:import`, with v1.44's sign-in;
  `--secops-log-type` (default `VAREK_CUSTOM`).
- `varek secops setup` (D6): asks for the feed's endpoint and keys without
  showing the keys, writes `/etc/varek/secops-feed.conf` (mode 600), and offers
  one test event. The endpoint must be https, on a Chronicle API host.
- `integrations/secops/parser` (D4, D5, D8): the parser, in the layout of
  Google's repository, with 184 sample events, the events expected, the answers
  Google's engine gave for them, and `run_parser.py`, which asks for them.
- `integrations/secops/live_run.py` (D9): runs under the Warden, sent each way
  and followed for an hour, then searched for in the instance and compared.
- `docs/install/google-secops.md` (D12).
- `tests/same_warden.py` (D10), which holds the Warden's, its helpers' and the
  checkers' sources to v1.58.0's; `tests/secops_cbn.py`, a stand-in for Google's
  parser engine. Both run in `make test-cli`.

### Changed

- The Google SecOps exports say how many events were sent again after a 5xx or
  no answer: Google answers a repeated request with 200, and a feed and
  `events:import` keep both copies (same `metadata.product_log_id`).
- The Gemini door (`tools/gemini-door`) is on nginx 1.31, and CI runs its
  checks in the image its Dockerfile builds.
- The Warden reports 1.59.0; the grammar stays 1.58. The charts, the images,
  the plan adapter, funding.json, the RHEL 9 guide and SECURITY.md's table
  name 1.59. Security fixes for 1.57.x end.

### Fixed

- Every export with `--follow` held up to 64 records back behind the agent's
  own launch, whose result the Warden never writes. Each event goes as its
  record comes; the events are the same.
- `varek export --format secops` followed a redirect, and with it would have
  sent its token to another host. No redirect is followed.

---

## [1.58.0] - 2026-12-24 — Gemini Enterprise's tool calls, decided by VAREK (preview)

Gemini Enterprise, the classic app and the new Gemini on business plans,
calls custom MCP servers by their URL with the user's token from the
organization's identity provider. By v1.57's path, VAREK is that server:
`varek hooks serve --platform gemini` and `warden POLICY --decide-hooks
SOCKET` check each token, decide each request as a gateway call, and forward
what is allowed with a credential only the Warden holds. A door on Google
Cloud Run admits only the organization's own Gemini. A preview until a live
run passes; its 24-hour soak passed. The grammar is 1.58. See
`RELEASE-v1.58.0.md`, `docs/security/v1.58-gemini-enterprise.md` and
`docs/install/gemini-enterprise.md`.

### Added

- `hook gemini issuer=URL base=URL [audience=VALUE] clients=ID,...
  [user-header=X-NAME]` (D2, D3, D11), under `require warden 1.58`, in both
  parsers and the oracle; `vdp_check POLICY gemini-routes`. Lint notes an
  `audience=` that several gateways share.
- The token's audience and client (D3): with `audience=`, `aud` must hold it
  on every route; each of `azp`, `client_id`, `cid` and `appid` a token has
  must name one client, which `clients=` lists.
- `varek hooks serve --platform gemini` and `varek hooks check --platform
  gemini` (D4, D9), the check also printing the values to enter in Google's
  settings. Two systemd units,
  `tools/systemd/varek-gemini-{warden,front}.service`.
- `tools/gemini-door` (D4): the Google Cloud Run service's image, nginx as an
  ordinary user, which reaches VAREK's host over TLS by its pinned
  certificate, drops Google's ID token and logs no header.
- Records (D10): v1.57's as `gemini_*`, `"platform":"gemini"`, `audience` in
  `run_start`; nothing of a call's `_meta` (D6).
- The audit and the OCSF export read Gemini streams (D10). The audit refuses
  a field of another platform's in either kind of run.
- `docs/install/gemini-enterprise.md`, with the coverage table (D14).
- `make test-v1580` (`tests/test_v1580.sh`, eleven sections), in CI; the
  cross-check's `--fuzz-v158`; the shared soak's run K
  (`tests/soak_shared/soak_k.sh`, `soak_check_k.py`, D13).

### Changed

- The soak fails if any run's Warden rises by more than 1 MB of resident
  memory after the run's first quarter (`tests/soak_shared/soak_memory.py`,
  D13). It was only reported.
- The Warden returns large blocks to the kernel when it frees them. Reading
  a grant (3 MB) or narrowing an MCP call (2 MB) no longer raises its resident
  memory.
- The grammar is 1.58; the Warden reports 1.58.0. The charts, the images,
  the plan adapter, funding.json, the RHEL 9 guide and SECURITY.md's table
  name 1.58.

### Fixed

- `varek audit` failed an honest ChatGPT log ("forwarded, never decided") in
  which the front was handed a connection and sent no whole request on it.
  The Warden had recorded it (`proxy_unreadable`); the audit now counts it.
- A connection still unused when a `--decide-hooks` Warden stopped had no
  record; it gets a `proxy_unreadable` one before `run_end`.
- Two tables that grew until the Warden restarted, one entry for each proxied
  connection and each capped approval, are bounded (D12).
- A `single_use` call proposed again within the same second had its first
  proposal's text, and could not be approved until that timed out (D12).
- An approval could be taken by an identical call another process made at the
  same moment, and the held call it was given for refused. It now goes to the
  held call.
- `varek`, the approval relay and its bridge could tell a person who may not
  approve "Broken pipe" instead of the Warden's reason.
- The ChatGPT and Copilot Studio guides' nginx examples refused a token over
  8 KiB.

---

## [1.57.0] - 2026-12-21 — ChatGPT's tool calls, decided by VAREK (preview)

ChatGPT Enterprise and Business call custom MCP servers by their URL and have
no hook to answer, so VAREK stands in the path: `varek hooks serve --platform
chatgpt` is the MCP server ChatGPT connects to, and `warden POLICY
--decide-hooks SOCKET` checks each request's bearer token, decides the
request as v1.43 decides a gateway call, and forwards what it allows to the
organization's real server with a credential only the Warden holds. Each
request is certified and recorded, with the user, in a signed stream the
audit reads. A preview until a live run in a ChatGPT workspace passes. The
24-hour soak passed on this code, December 22 to 23, 2026, run J's stream
crossing UTC midnight. The grammar is 1.57. See `RELEASE-v1.57.0.md`,
`docs/security/v1.57-chatgpt-enterprise.md` and
`docs/install/chatgpt-enterprise.md`.

### Added

- `hook chatgpt issuer=URL base=URL [clients=ID,...] [user-header=X-NAME]`
  (D3, D12), under `require warden 1.57`, in both parsers and the oracle,
  with v1.43's `mcp gateway` lines and v1.31's credentials. Each gateway's
  route is the base, its host, `:PORT` unless 443, and its path
  (`vdp_check POLICY chatgpt-routes`). The issuer's host may be `localhost`.
  A policy has one `hook` line: `claude`, `copilot` or `chatgpt`.
- The user's token (D3): `warden-secrets` checks it in OIDC mode
  (`WS_MSG_BEARER` with an audience; keys from the issuer's discovery
  document), the audience the request's own route; the Warden checks the
  issuer, `sub` and `clients=`. A bad token gets 401 and a
  `chatgpt_request` record with no claims and nothing decided.
- The Warden forwards (D2, D5): on a good token it hands the front a
  connection to `warden-proxy`, which decides the JSON-RPC body as a gateway
  call, with every matcher and v1.48's narrowing, adds the rule's credential
  and the user header, and relays the answer. An `Authorization` or user
  header from the front, another path, Host or method, or a second request is
  refused (`chatgpt_token_forwarded`, `chatgpt_route`). A refused
  `tools/call` is a tool result with `isError` naming the reason and the
  record (D7); `step_up` is refused at once with its grant proposed.
  `--dry-run` forwards every authenticated call.
- `varek hooks serve --platform chatgpt` (D4, D8): the routes, the
  protected-resource metadata (RFC 9728), the 401 challenge naming the
  request, `--deadline-ms` (default 1,000) and `--upstream-timeout` (default
  60 s), `--routes-from POLICY`. Two systemd units,
  `tools/systemd/varek-chatgpt-{warden,front}.service`.
- `varek hooks check --platform chatgpt URL` (D4): a client without OpenAI's
  certificate refused, the metadata, the challenges, `initialize` with a
  token.
- Records (D10): `chatgpt_request` per request; `chatgpt_request`,
  `chatgpt_sub`, `openai/subject` and `openai/session` on the call;
  `upstream_http_status` and `response_sha256` on its `proxy_close`;
  `run_start` with `"platform":"chatgpt"`, the line's values and the routes.
  `varek policy suggest` and `varek refusals` read a ChatGPT stream.
- The audit reads ChatGPT streams (D10): `run_start` against the policy's
  line and gateways, each route, each request's numbering, answer, claims and
  connection, each connection's one call by its request's user, no location,
  each close's status and hash, `run_end`'s counts.
- The OCSF export maps each ChatGPT call to an API Activity event with the
  identity provider's user as its actor, ChatGPT the application and
  `ai_agent`, OpenAI its provider, and each request to an Application
  Lifecycle event.
- `docs/install/chatgpt-enterprise.md`: the coverage table (D13), the
  identity provider, the policy, the units, nginx and Caddy with OpenAI's
  client certificate, the check, the network step, the three stages, the
  audit and the SIEM.
- `make test-v1570` (`tests/test_v1570.sh`, 257 checks, nine sections), in
  CI; `tests/v1570_standins.py`, a stand-in identity provider, reverse proxy
  and MCP server certificate; the cross-check's `--fuzz-v157` and
  `tests/v1570_cross.py`; the shared soak's run J
  (`tests/soak_shared/soak_j.sh`, `agent_j.py`, `soak_check_j.py`, D14).

### Changed

- Lint (D12): in a `chatgpt` policy, an `mcp` rule that names none of the
  gateways, or any rule but an `mcp` rule, can never fire.
- `vdp_cert_check POLICY proxy` prints a policy's gateways when its proxy is
  off.
- The grammar is 1.57; the Warden reports 1.57.0. The charts, the images,
  the plan adapter, funding.json, the RHEL 9 guide and SECURITY.md's table
  name 1.57.

### Fixed

- `varek audit` failed, and `varek_ocsf` exported nothing from, an honest log
  in which an `mcp gateway` host's name did not resolve or resolved only to
  an address refused (`resolution_failed`, `address_refused`), or a pending
  connection was refused as the run ended or was revoked: such a connection
  is marked `inspected`, and the audit took only an allowed one to be. Under
  `proxy inspect` it also failed a log with a `gateway_host` refusal, which
  is not marked. The Warden's decisions and records are unchanged.

---

## [1.56.1] - 2026-12-21 — VAREK Enterprise on Microsoft Marketplace

### Added

- **VAREK Enterprise on Microsoft Marketplace (Azure).** The license check
  (`tools/varek_license.py`) gains an Azure mode: an image whose
  `marketplace.json` names an `azure_plan` (publisher, offer, plan) unlocks
  the Enterprise packs when the VM was deployed from that Microsoft
  Marketplace plan, read from Azure's instance metadata service
  (`compute/plan`, header `Metadata: true`). No managed identity, role or
  credentials are needed, and nothing leaves the host. A file that names an
  `azure_plan` and AWS settings is refused. `varek license` and the refusal of
  an Enterprise pack say what an Azure VM needs. The AWS checks are unchanged.
- `packaging/azure-marketplace/`: builds the Azure image on an Ubuntu Server
  24.04 LTS Gen2 builder VM (`build-on-vm.sh`, `scripts/install.sh`,
  `scripts/harden.sh`), checks it against Microsoft's Linux certification
  items (`scripts/certcheck.sh`), optionally scans it (`scripts/scan.sh`), and
  deprovisions it (`scripts/deprovision.sh`). The README is the runbook, from
  the builder VM to the Azure Compute Gallery and Partner Center's access.

### Tested

- `tests/test_varek_license.py`: 51 passed (21 new for Azure), as root with a
  built runtime. `make test-cli`: 450 passed, 30 skipped.
- `scripts/install.sh` run end to end on Ubuntu 24.04 x86_64 (a sandbox, not
  Azure): build, packs, plan settings, compiler removed, preflight, smoke run
  with the refusal shown as UNSATISFIED, audit, signed CycloneDX export
  verified, `varek bench`, version check.
- After the version bump: the Warden reports 1.56.1; `make test-v1560`, 203
  passed and 1 skipped (the cross-check, its requirements not installed).
- On Azure (a Standard_D4s_v6 test VM, Ubuntu 24.04.5, kernel
  7.0.0-1020-azure): the test sweep, 53 of 56 suites ok at 4cb3f1b (the 3
  Kubernetes suites need Go, kind or a cluster, as on CI's VM cells), then
  `test-v1560` (204 of 204), `test-v1550`, `test-proxy-ca` and
  `test-varek-k8s` ok at 7e2be12; the soak's six-minute trial and the
  24-hour soak, `soak_check: PASS`, nine runs on Warden 1.56.1.
- The Azure Marketplace image (December 21, built from this release): the scan
  and `certcheck.sh` pass, and a VM made from it ran `varek run`, the audit, a
  signed export and `varek bench` (all 40 checks).
- A VM deployed from the live Microsoft Marketplace offer (December 29):
  `varek license` reports `licensed: hourly`, and `varek init --pack hipaa` is
  accepted. On a second one, an agent ran under `hipaa` and `soc2`: its
  refusals, audit and signed export are as expected, and on 27 calls the two
  packs should answer differently, every live verdict matched the offline
  checker's.
- A VM deployed from the preview offer (December 29): `varek license` and
  `varek init --pack hipaa` are refused, naming the preview plan, and a Core
  pack is accepted.

---

## [1.56.0] - 2026-12-18 — Copilot Studio's tool calls, decided by VAREK (preview)

Copilot Studio's external threat detection sends each tool call a generative
agent is about to make to an outside service, with an Entra access token,
and waits for `blockAction`; VAREK is now that service. `varek hooks serve
--platform copilot` answers its two endpoints, and `warden POLICY
--decide-hooks SOCKET` checks the token before the body is read, then
decides the call by the policy's `mcp` rules, certifies it and records it
in a signed stream the audit reads. A preview until a live run in a Power
Platform environment passes. The 24-hour soak passed on this code,
December 19 to 20, 2026, run I's stream crossing UTC midnight. The grammar
is 1.56. See `RELEASE-v1.56.0.md`,
`docs/security/v1.56-copilot-studio.md` and
`docs/install/copilot-studio-hooks.md`.

### Added

- `hook copilot tenant=UUID app=UUID audience=URL [environments=LIST]
  [agents=LIST]` (D4, D11), under `require warden 1.56`, in both parsers and
  the oracle. `audience=` may be a URL or the application's UUID. A policy
  has one `hook` line, `claude` or `copilot`.
- The Entra token (D2): `warden-secrets` checks it (`WS_MSG_BEARER`, v1.47's
  `verify_jwt`) against the tenant's keys, fetched at the start and again on
  an unknown `kid`; the Warden checks `tid`, the application (`azp` or
  `appid`) and the version. `--entra-authority` and `--entra-sts` name
  another cloud or a stand-in. A bad token gets 401 and a `hook_token`
  record, with nothing of the body read. The Warden runs as root for a
  Copilot policy.
- The Warden decides Copilot requests (D3, D5, D6): `warden-hooks` parses
  the body in its Copilot mode, skipping `plannerContext` unread; the tool's
  `id` is called on `https://TYPE.copilot.invalid:443/`
  (`vdp_copilot_tool_url`), its `inputValues` as arguments; another tenant,
  environment or agent is refused before any rule (`hook_tenant`,
  `hook_scope`); a body over 1 MiB or one it can't read strictly is blocked
  (`hook_size`, `hook_unreadable`); `"inputValues": null`, like any value
  that is not an object, is refused when a rule reads it (`mcp_arguments`),
  as a proxy's `"arguments": null` is. The answer is `blockAction` with
  `reasonCode` 1 to 6, the reason and the call's reference.
  `/validate` answers OK for a good token.
- `varek hooks serve --platform copilot` (D1, D7): both endpoints, the
  bearer token passed through, `api-version` and `x-ms-correlation-id`
  recorded, block at `--deadline-ms` (default 700). Two systemd units,
  `tools/systemd/varek-copilot-{warden,front}.service`.
- `varek hooks check --platform copilot URL [--token FILE]` (D8).
- Records (D9): `copilot_*` fields on each call, a `hook_frame` per request,
  `run_start` with `"platform":"copilot-studio"`, the hook line's values and
  the Entra issuers and keys; `run_end` counts validations and unauthorized
  requests. `varek policy suggest` names each tool in a comment, and
  `varek refusals` the agent, environment and user.
- The audit reads Copilot streams (D9): run_start against the policy's line,
  each call's address read again from its type, the tenant and scope, the
  token's application, each answer, reason and reference, the requests'
  numbering, bad tokens' requests with nothing of their body, the planner's
  context never kept, run_end's counts; it notes a plan step decided twice.
- The OCSF export maps each Copilot call to an API Activity event with the
  Entra user as its actor and the agent as `ai_agent`, Microsoft its
  provider; each request to an event of its own.
- `docs/install/copilot-studio-hooks.md`: the coverage table (D12), the
  Entra application and its federated credential, the policy, the units,
  nginx and Caddy, the check, "Block the query", the three stages.
- `make test-v1560` (`tests/test_v1560.sh`, 204 checks, nine sections), in
  CI; `tests/v1560_standins.py`, a stand-in Entra and Copilot Studio; the
  cross-check's `--fuzz-v156` and `tests/v1560_cross.py`; the shared soak's
  run I (`tests/soak_shared/soak_i.sh`, `agent_i.py`, `soak_check_i.py`,
  D13).

### Changed

- Lint (D3, D11): an `mcp` rule on a `.copilot.invalid` address in a policy
  without `hook copilot`, on any other address in a policy with it, or on a
  `.copilot.invalid` address no type maps to, can never fire.
- The grammar is 1.56; the Warden reports 1.56.0. The charts, the images,
  the plan adapter, funding.json, the RHEL 9 guide and SECURITY.md's table
  name 1.56.
- `tests/v1550_cross.py` writes its calls and rules to `$V1550_CROSS_CALLS`
  when set, for v1.56's cross-check.
- `soak.sh` refuses to start while another soak runs on the host (it holds
  `/run/varek-soak-shared.pid`): every soak writes the same agents' files and
  tokens, so a second one changed the first's under it and both failed for
  no fault of the code. `--check-only` waits its turn too.

---

## [1.55.0] - 2026-12-17 — Claude Enterprise's tool calls, decided by VAREK (preview)

Claude Enterprise's inference hook sends each tool call Claude is about to
make to an outside service and waits for allow or deny; VAREK is now that
service. `varek hooks serve` checks each request's signature and time, and
`warden POLICY --decide-hooks SOCKET`, with no agent, decides each call in it
by the policy's `mcp` rules, certifies it and records it in a signed stream
the audit reads. A preview until a live run in an Enterprise organization
passes. The 24-hour soak passed on this code, December 17 to 18, 2026,
run H's stream crossing UTC midnight. The grammar is 1.55. See `RELEASE-v1.55.0.md`,
`docs/security/v1.55-claude-enterprise.md` and
`docs/install/claude-enterprise-hooks.md`.

### Added

- `hook claude tenant=UUID` (D4, D11), under `require warden 1.55`, in both
  parsers and the oracle: the one organization a policy decides for. In a
  policy with the line, `mcp` rules need no proxy and no `host` rule.
- `warden POLICY --decide-hooks SOCKET` (D1): no agent and no filter. A
  sealed helper (`warden-hooks`, user 65534, seccomp) parses each request;
  the Warden maps each `tool_use` block to an MCP object by its `tool_info`
  (D2, D3: `https://{platform,application,client}.hooks.invalid:443/`, a
  verified origin's own, an unverified one under `.unverified.hooks.invalid`),
  decides it, certifies it and records it. SOCKET must be in a directory no
  one but root or the Warden's user may write to. It refuses a hook policy with any
  rule but an `mcp` rule, an argument rule that narrows (`drop`, `set`),
  the proxy, credentials, labels or plans.
- A request is allowed only when every call is (D6). A deny names the first
  refused call, with `reference_id` `varek:RUN:SEQ`. The calls allowed
  beside it are refused (`hook_frame`) and their grant uses given back.
  `step_up` is refused and its grant proposed, and `defer` is refused.
  Another organization's request is refused before any rule (`hook_tenant`).
  Over 64 calls or 64 MiB, it is refused unread.
- Prompts and connection tests are allowed and counted (`hook_prompts`);
  files and unknown types are refused (D5). Retries are answered from a
  10-minute cache of 4,096 entries, decided and recorded once (D7).
- `varek hooks serve` (`tools/varek_hooks.py`): loopback only; Standard
  Webhooks signatures, every value checked in constant time against the
  secret and `--previous-secret`; 300 s of clock skew; `--deadline-ms`,
  told to the Warden too (`hook_deadline`); strict framing (D7). Two systemd
  units, `tools/systemd/varek-hooks-{warden,front}.service`.
- `varek hooks check URL` (D8): https on 443, a signed connection test
  allowed, the certificate's days left, the round trip within the timeout,
  and a wrong signature and an unsigned request each refused; then the
  settings it can't check.
- The dry run (D10) on hooks; `varek policy suggest` and `varek refusals`
  read hook streams.
- Records (D9): `hook_*` fields on each call, `hook_frame` per request,
  `run_start` with `mode` hooks, the platform, the tenant, the helper's
  hash and the argument pointers; `--hooks-streams DIR`, a segment a UTC day.
- The audit (`tools/varek_audit.py`) reads hook streams (D9): run_start's
  tenant and helper hash, each call's numbering and address read again from
  its `tool_info`, each answer against its calls, reasons and references,
  no `webhook-id` decided twice, no grant spent by a denied request, the dry
  run's markings, run_end's counts; certificates, grants and refusals as for
  any run.
- The OCSF export maps each hook call to an API Activity event, `tools/call`
  of the tool at its address, the actor the person, session and application
  the platform names, the model as the AI agent's; and each request's answer
  and the prompt counts to events of their own.
- `docs/install/claude-enterprise-hooks.md`: the coverage table (D12), the
  users and the secret, the policy, the units, nginx and Caddy, the settings
  in D8, the three stages, rotation.
- `make test-v1550` (`tests/test_v1550.sh`, 191 checks, nine sections), in
  CI; `make fuzz-hooks-front` (`tests/fuzz_v1550_front.py`), in CI;
  `tests/v1550_sender.py`, a stand-in for Anthropic's sender; the
  cross-check's `--fuzz-v155`; the shared soak's run H
  (`tests/soak_shared/soak_h.sh`, `agent_h.py`, `soak_check_h.py`, D13).

### Changed

- Lint (D11): an `mcp` rule on a `.hooks.invalid` address in a policy
  without `hook claude`, and any rule but an `mcp` rule in a policy with it,
  can never fire.
- The grammar is 1.55 (`VDP_WARDEN_MINOR 55`, `VDPC_GRAMMAR_MINOR 55`); the
  Warden reports 1.55.0. The charts, the images, the plan adapter,
  funding.json, the RHEL 9 guide and SECURITY.md's table name 1.55.
- CI installs libfaketime, for section 8's run across UTC midnight.

---

## [1.54.0] - 2026-12-15 — A rule compares two arguments, or an argument with the time

A `tools/call` rule can compare two of a call's arguments, `arg P OP Q`
with `OP` one of `eq ne lt le gt ge`, and an argument with the Warden's
clock, `arg P before T`, `after T` and `within T1..T2`, each `T` being
`now`, `now+N` or `now-N`. For a tool whose rules read the time, the
Warden reads its clock once for the decision and writes it into the
call's object as `@now`, so the decision, the certificate and the audit
read the same time. The grammar is 1.54. See `RELEASE-v1.54.0.md` and
`docs/security/v1.54-arg-compare.md`.

### Added

- `arg P OP Q` (D1, D2): integers below 2^53 compare as numbers, RFC 3339
  times as instants, other scalars by their canonical bytes for `eq` and
  `ne` only; a comparison that can't be made doesn't hold. `Q` enters the
  object and counts toward the policy's 64 pointers.
- `arg P before T`, `after T`, `within T1..T2` (D3): `N` of 1 to 7 digits
  in `s`, `m`, `h` or `d`, at most 3,650 days, written back in its largest
  whole unit. `before` and `after` are strict, `within` inclusive.
- `@now=SECONDS` (D4), the object's last segment, exactly for a tool with
  a rule (of its subject, whose glob holds) that has a time matcher; the
  decision record's `timestamp_ns` is the same reading. A held call is
  decided again at its release, with a new reading.
- Proposals copy a rule's time matchers after their values, and name each
  pointer's value once (D6). A grant must keep its rule's time matchers
  with the same bounds, and may have no comparison or other time matcher;
  the Warden refuses an approval that drops one, and checks the bound at
  each use of a standing grant.
- The certificate checker reads the new matchers with its own parser and
  RFC 3339 reader, and requires `@now` exactly when the tool's rules read
  the time (D9).
- The audit (`tools/varek_audit.py`) reads them a third time: it requires
  each `@now` to be its record's time in whole seconds, reads again each
  comparison and time matcher of the rule that decided a call, writes each
  proposal by D6, and checks each grant's copied time matchers, at its
  approval and at each use (D4, D6, D9).
- The cross-check's oracle reads them and decides calls on them; its
  reachability questions to the reference solver leave them out, as D7
  does, and check that each rule lint leaves not decided isn't DEAD
  without them. Its `--fuzz-v148` and `--fuzz-v152` streams write them, with objects
  carrying `@now` near each bound, related values for each comparison,
  and the proposals of `step_up` rules checked against the procedure's.
- `make fuzz-time` (`tests/time_fuzz_test.c`, `tests/v1540_time_fuzz.py`),
  in CI: the procedure's and the checker's RFC 3339 readers on near-times
  and mutated times under ASan and UBSan, then the audit's and the
  oracle's against them (D9).
- `make test-v1540` (`tests/test_v1540.sh`), in CI, with a live part under
  a Warden. The shared soak's run G bounds its creates' due dates within
  30 days of now and compares a status with its prior one (D10).
- `docs/install/fips-acceptance.md`: how to run `make fips-acceptance` on a
  host you control (a RHEL 9 host in FIPS mode, the packages, what it checks,
  the evidence), and what it is: VAREK's own acceptance on a certified
  module, not a FIPS 140 validation of VAREK. Linked from the RHEL 9 guide
  and the v1.41 design.

### Changed

- Lint (D7): a rule that compares, or one behind an earlier rule that
  compares whose glob meets its own, is "reachability not decided" with
  the reason (`compares_arguments`, `compares_time`, `earlier_compares`);
  a DEAD rule stays DEAD. A `deny` rule with a comparison gets a note: a
  call on which it can't be made falls through (D5).
- A rule can't `drop` or `set` a pointer its comparison or time matcher
  reads (D5).
- The grammar is 1.54 (`VDP_WARDEN_MINOR 54`, `VDPC_GRAMMAR_MINOR 54`); the
  Warden reports 1.54.0. The charts, the images, the plan adapter,
  funding.json, the RHEL 9 guide and SECURITY.md's table name 1.54.

---

## [1.53.0] - 2026-12-13 — An approval binds an argument its rule doesn't decide on

A `step_up` or `defer` `tools/call` rule can name an argument an approval
binds without deciding on it, `arg POINTER bind`: it holds on every value
and on absence, so no decision changes, and the call's proposal names the
value there. And an approval's allow line must be its proposal's, byte for
byte, so an approver can't leave out or widen a value the proposal names.
The grammar is 1.53. See `RELEASE-v1.53.0.md` and
`docs/security/v1.53-bind.md`.

### Added

- `arg POINTER bind` (D1 to D3), on `step_up` and `defer` `tools/call`
  rules under `require warden 1.53`; refused on `allow` and `deny` rules
  and in a grant's rule, by both parsers. The pointer enters the call's
  object and the proposal (`arg P =V` or `arg P absent`). It counts toward
  a rule's 8 matchers.
- The audit (`tools/varek_audit.py`) refuses, in a run of Warden 1.53 or
  later, a grant whose allow line isn't its proposal's (D4, D8).
- The cross-check reads `bind` from its own parser, its oracle and the
  reference solver's encoding holding it on every value, and its
  `--fuzz-v148` and `--fuzz-v152` streams write it on `step_up` and
  `defer` rules (D8). `make fuzz-grant`'s policy has a rule that binds,
  and a grant whose rule binds is refused by both grant parsers.
- Lint names the lines that cover a rule that can never fire (D9): after
  each such warning, unchanged, a second line `decided first by lines 4, 5`
  (`(and perhaps others: not decided)` past a search's budget), and
  `vdp_check POLICY analyze` gives a DEAD rule `decided_by` and
  `decided_by_complete`. Each line is the earlier rule's own reachability
  question with the dead rule's atom and matchers added, in the same
  searches; the cross-check asks the reference solver the same. The
  summary, the exit status and the Warden's load messages are unchanged.
- `make test-v1530` (`tests/test_v1530.sh`), in CI, with a live part
  under a Warden. The shared soak's run G binds its deletion's reason.

### Changed

- The Warden refuses an approval whose allow line isn't byte for byte its
  proposal's: `refused: wider than the proposal: its allow line is not the
  proposal's` (D4). Every proposal, `path` and `host` ones too, under every
  `require` version. A lower count or an earlier `until` is still accepted.
- Lint's note for an argument an approval under a `step_up` rule can't bind
  suggests `add arg P bind to this rule` under `require warden 1.53`, and is
  1.51.1's text, byte for byte, below it; another rule's `bind` is not a
  decision it names (D5).
- The grammar is 1.53 (`VDP_WARDEN_MINOR 53`, `VDPC_GRAMMAR_MINOR 53`); the
  Warden reports 1.53.0. The charts, the images, the plan adapter,
  funding.json, the RHEL 9 guide and SECURITY.md's table name 1.53.

---

## [1.52.0] - 2026-12-13 — Lint decides whether a rule with arguments can fire

Lint and the Warden's load-time analysis decide, for each mcp rule whose
`arg` matchers or `only` constrain, whether any call can reach it as the
first matching rule: REACHABLE, with a call the rules' own evaluation
checks first; DEAD, which fails lint like any dead rule; or not decided
past a budget, with a reason. Rules without constraining arguments get the
same answers as in 1.51.1. Nothing the Warden decides at a call changes,
and the grammar stays 1.51. See `RELEASE-v1.52.0.md` and
`docs/security/v1.52-arg-reachability.md`.

### Changed

- `vdp_check POLICY lint`, `analyze` and the Warden's load-time analysis
  decide a rule whose arguments constrain (D1, D2), in place of leaving it
  not decided ("the rule's arg matchers are not part of this analysis").
  A dead one fails lint, exit 1, and is counted at the Warden's start (D6).
- A REACHABLE answer's witness is a call's object, written with the
  Warden's own functions and decided by the rules' own evaluation before it
  is reported (D4).
- The Warden reports 1.52.0 (`VDP_WARDEN_REL_MINOR 52`); the grammar stays
  1.51. The charts, the images, the plan adapter, funding.json, the RHEL 9
  guide and SECURITY.md's table name 1.52.

### Added

- Reasons a rule with arguments is not decided (D5): `argument_budget`
  (2^18 picks a rule), `argument_alphabet`, `object_length`,
  `witness_check`.
- The cross-check (`tools/smt_crosscheck.py`) decides each such rule with
  the reference solver, on calls, from its own reading of the policy (D7),
  and a stream of policies whose rules for a tool share pointers,
  `--fuzz-v152`, in `make crosscheck`.
- `make test-v1520` (`tests/test_v1520.sh`), in CI.

---

## [1.51.1] - 2026-12-12 — Lint says what it could not decide, and which arguments an approval can't bind

A patch release of v1.51.0. Lint's last line and the Warden's load summary
count the rules whose reachability was not decided, which they had counted
as rules that can fire; and on a `step_up` rule for a tool, lint and the
Warden note each argument another rule for that tool decides on and the
`step_up` rule doesn't name, which an approval under it can't bind. The
Warden decides nothing differently: no policy line, rule, record, option or
certificate changes, and the grammar stays 1.51. See `RELEASE-v1.51.1.md`.

### Changed

- `vdp_check POLICY lint`'s last line, and the Warden's load summary, add
  the rules not decided: `N rules, D can never fire, U not decided`
  (`docs/security/v1.51.1-lint.md`, D1). Unchanged when every rule is
  decided; lint's exit status unchanged.
- The Warden reports 1.51.1 (`VDP_WARDEN_PATCH 1`); the charts, the plan
  adapter, funding.json and the RHEL 9 guide name 1.51.1.

### Added

- A note on a `step_up mcp ... tools/call` rule for each pointer another
  mcp rule for the same tool decides on and it doesn't name, with that
  rule's line and a matcher that holds on every value of the type it tests
  (`vdp_step_up_unbound`, D2), from lint and at the Warden's start. Not a
  warning: lint's exit status is unchanged.
- Notes for policy writers, in the release notes: name on a `step_up` rule
  every argument an approval must bind; a grant's `until` is absolute;
  argument matchers compare an argument with a constant.
- `make test-v1511` (`tests/test_v1511.sh`), in CI.

### Fixed

- The release workflow's step that gathers a release's files
  (`packaging/release/collect.sh`) could fail with exit code 255 and no message:
  it stopped reading an image's digest before `docker buildx imagetools
  inspect` had finished writing, and docker exits 255, silently, when its
  reader closes first. It now reads to the end. v1.51.0's GitHub Release
  was not created for this reason; its images and charts were published and
  signed as usual.

## [1.51.0] - 2026-12-10 — A cap on how often an approval may be used

A grantable rule may bound the grants under it. `max_count=N` on a `step_up`
rule, on a `defer` rule with `escalate` or on the `on unknown defer escalate`
line means every grant under it says `count M` with M no more than N, so a
grant with `until` alone is refused there. `single_use` means `max_count=1`,
and also that the rule takes no standing grant and that one grant text is
approved once a run: one approval, one call. Both grant parsers enforce the
cap, so a grant past it is refused wherever it comes from: a standing grant
at the start, a runtime approval on the socket, an approval from an identity
provider once its token verifies. Each use under a capped line is certified
with its number and its grant's count, which the independent checker
verifies and the audit recounts from the stream; the exports carry them. A
standing grant whose only fault is an `until` already passed is now skipped
and recorded (`grant_skipped`) rather than refusing the start
(`--grants-strict` keeps the old refusal). The grammar is 1.51. A policy
without a cap decides, records, audits and exports exactly as in v1.50.0.
See `RELEASE-v1.51.0.md`.

### Added

- v1.51.0, a cap on a line's grants (`docs/security/v1.51-grant-count.md`):
  `max_count=N` (1 to 1,000,000) and `single_use` on a grantable line,
  after `require warden 1.51`, in the decision procedure, the certificate
  checker and the cross-check's oracle; `rule-cap` and `unknown-cap` in
  `vdp_check` and `vdp_cert_check`'s `approvers` output, compared by the
  Warden at load; the cross-check's `--fuzz-v151` stream (200 policies a
  seed in `make crosscheck`).
- The cap enforced on grants (D2 to D4, D7): `vdp_grant_parse` and
  `vdpc_grant_load` refuse a grant past its line's cap, one with no count
  under a capped line, and one naming no run under a `single_use` line (so
  no standing grant); the Warden's run-wide tally of each capped grant text
  approved, which refuses a joined approval past `max_count` and any second
  approval under `single_use`; `pending` and `varek pending` show a
  proposal's cap, and `varek approve --narrow` refuses a count past it
  before sending; the decision procedure skips a grant past its line's cap.
- Each use certified (D5): `cert_grant_use` and `cert_grant_count` on a
  call allowed under a capped line's grant; `vdpc_check_grant_use`, checked
  by the Warden on every such use; `use=K/M` in `vdp_cert_check POLICY
  batch`. A grant joined from two approvals of one text numbers its uses
  across both, of the joined count (the checker accepts a count that is a
  multiple of the text's own, within the cap).
- The audit (D6): the caps read from the checker's `approvers` lines; a
  grant past its cap or with no count, a standing grant under `single_use`,
  a joined grant past the cap or under `single_use`, and a use whose number
  is not its recount or whose count is not its grant's, each refused;
  `grant_skipped` checked (right after `run_start`, its `until` passed then,
  no call allowed under it).
- The exports: under a capped line, OCSF's `grant` event carries `count`,
  `max_count` and `single_use`, and an allowed call's event `grant_use` and
  `grant_count`; `grant_skipped` an event of its own; Sentinel's
  `GrantUse`, `GrantCount`, `GrantMaxCount` and `GrantSingleUse` (deploy
  `azuredeploy.json` again for the columns); SecOps' `varek_grant_use`,
  `varek_grant_count`, `varek_max_count` and `varek_single_use`; Splunk's
  aliases of the same names.
- `make test-v1510` (`tests/test_v1510.sh`): the grammar in all three
  readings, grants in both parsers, standing and runtime grants under a
  real Warden, an identity provider's approval past the cap, D9, the
  checker on `use=K/M`, the audit on 14 forged streams, and the exports.
- `make fuzz-grant` (`tests/grant_fuzz_test.c`, in CI) and
  `fuzz-grant-libfuzzer`: both grant parsers on mutated grant texts under
  ASan and UBSan, required to agree, every grant both accept within its
  line's cap.
- The shared soak's run D under caps: its held reads under `single_use`,
  its standing grant under `max_count=N`, an expired standing grant
  skipped, and each turn a pair of held reads under `max_count=2` whose two
  approvals of one text are joined, each use recounted by `soak_check`.

### Changed

- The Warden's release is 1.51.0 (`run_start` says so), and the grammar is
  1.51 (`require warden 1.52` is refused).
- A standing grant whose only fault is an `until` that has passed is skipped,
  with a `grant_skipped` record after `run_start`, instead of refusing the
  start (D9). Any other fault still refuses it. `--grants-strict` (the
  Warden and `varek run`) keeps v1.50.0's refusal.
- From `require warden 1.51`, a grantable rule that names no tool can't be
  for a tool named `single_use` or `max_count=N`: those words are its cap,
  as `escalate` is on a defer rule. Under an older `require` they are names,
  as before.

---

## [1.50.0] - 2026-12-08 — A tool-call gate for LangChain and LangGraph, and a local model demo

A tool-call gate for LangChain and LangGraph: the tool starts only if VAREK's
verdict on the call is SATISFIED; an UNSATISFIED or UNKNOWN verdict is
returned to the model as the tool's result, with the policy's reason. The
agent runs under `varek run --hold-to-plan` all the same, so what a tool
really does is decided again at the kernel. A local model demo shows it on
Mistral 7B. The Warden's decisions are those of 1.49.0, and the grammar stays
1.48. See [`RELEASE-v1.50.0.md`](./RELEASE-v1.50.0.md).

### Added

- The tool-call gate (`integrations/langchain/varek_gate.py`): a manifest
  naming each tool's action (`tool NAME KIND TARGET [field=value]`, with
  `{arg}` and `{arg:path}` placeholders), a Unix socket served as an
  unprivileged user, the Warden's plan check per call, a 60-second cache and
  a JSON log line per decision; `varek-gate.service`; `--check TOOL ARGS`.
- The LangChain and LangGraph shim (`integrations/langchain/varek_langchain.py`):
  `VarekToolGate` middleware for `create_agent`, and `wrap_tool_call` /
  `awrap_tool_call` for LangGraph's `ToolNode` (`tool_node_wrappers()`). A
  refusal is a `ToolMessage` with `status="error"` and the gate's answer as
  its artifact.
- `tools/varek_plancheck.py`: the parser of the Warden's plan check, shared
  by `varek policy check --plan` and the gate.
- `examples/local-llama/`: a security-operations triage agent on Mistral 7B
  through Ollama, with a prompt-injected alert, run with the gate and without
  it; a scripted stand-in model for CI; `sample-run/` and
  `sample-run-mistral/`.
- `make test-v1500` (`tests/test_v1500.sh`, `tests/fake_ollama.py`) and
  `tests/test_varek_langchain_gate.py`.
- CI: the Warden build (`warden-build.yml`) runs `make test-v1500` with the
  demo end to end, on x86-64 and arm64, and fails on any check skipped.

### Changed

- The Warden's release is 1.50.0 (`run_start` says so), and so is the plan
  adapter's; its decisions and the grammar (1.48) are those of 1.49.0.
- The LangGraph adapter writes a loopback model host as its address
  (`ChatOllama`'s default becomes `127.0.0.1:11434`), and writes the gate's
  socket as a `net_connect` step when an agent uses `VarekToolGate`.
- `adapters/requirements-frameworks.txt` pins `langchain` 1.5.2 and
  `langchain-ollama` 1.2.0.
- `examples/integrations/03-langchain-circuit-breaker/` is marked legacy,
  pointing to the gate.

---

## [1.49.0] - 2026-12-03 — Signing keys held in a device, and confidential VMs

The key that signs the verdict stream may be held in a PKCS#11 token (an
HSM, a smart card) or a TPM, through OpenSSL's `OSSL_STORE` and the host's
providers (`pkcs11-provider`, `tpm2-openssl`): root on the host can use it
while it's attached, not copy it. `run_start` records where the key is held,
and `--require-hardware-key` refuses a key file. A device key's checkpoints
are signed by a signing thread, in `checkpoint_sig` records, off the
decision path. Keys are made in the device and handed over by a record both
keys sign, which the audit follows. Approvers', grants', plans', the
evidence's and the node agent's keys may be held in a device too. A
confidential-VM profile runs the Warden unmodified on AMD SEV-SNP and Intel
TDX. VAREK still implements no cryptography of its own; the grammar stays
1.48. It also releases `varek demo`, proposed as v1.46.1. See
`RELEASE-v1.49.0.md`.

### Added

- v1.49.0, signing keys held in a device (`docs/security/v1.49-hardware-roots.md`):
  `vfips_key_load` through `OSSL_STORE`; `--sign-key` taking a `pkcs11:`
  URI (`module-path=`, `pin-source=file:`) or a TSS2 key file, and
  `--sign-key-pin`; `run_start`'s `sign_key` (the store, each module's
  SHA-256, the token); `--require-hardware-key` in the Warden, the audit,
  `varek init` and the chart; the Defense build's refusal of a device key in
  FIPS mode; the signing thread (`warden_signer.inc.c`), the
  `checkpoint_sig` and `sign_error` records, and the readers pairing each
  checkpoint with its signature; `varek_keygen --pkcs11`, `--tpm2`,
  `--public`, `--rotate` and `--sign-json`; the hand-over record
  (`VAREK-KEY-HANDOVER-1`, `varek_keyspec.c`), the Warden's
  `--key-handover`, and the key chain (`tools/varek_keychain.py`,
  `--key-chain` in the audit, `varek_cyclonedx.py` and `varek_ocsf.py`);
  `varek init --sign-key ... [--make-key]` and `varek key rotate`; device
  keys for approvers, standing grants, approved plans and the evidence; the
  node agent's `--node-key` in a device and `--node-key-pin`; the chart's
  `signing.nodeKey.device` and `signing.requireHardwareKey`, and the node
  image's providers (`packaging/container/providers.sh`); the key's store
  in OCSF, SecOps (`varek_sign_key_store`), Sentinel (`SignKeyStore`) and
  Splunk; the threat model's trust boundary 27; AARM's R5 and R8 receipts;
  `make test-v1490` (SoftHSM2 and swtpm), `tests/v1490_kind.sh`.
- v1.49.0, the confidential-VM profile: `docs/install/confidential-vm.md`
  (Google Cloud AMD SEV-SNP and Intel TDX, Amazon EC2 AMD SEV-SNP),
  `tools/varek_cvm_check.py` (the platform the guest's kernel reports, and an
  attestation report through configfs-tsm, bound to a nonce, kept for the
  vendor's tools); the shared soak's `--sign-key-pub` and
  `--require-hardware-key`.
- v1.49.0, the release: `make latency-v1490` (`tests/latency_v1490.sh`,
  `tests/latency_v1.49.0.txt`).
- (v1.49.0; was proposed as v1.46.1, never released) **`varek demo secops|healthcare|defense|all`** (`tools/varek_demo.py`).
  Illustrative scenarios for Security Operations, Healthcare and Defense. In
  each, a scripted agent (no AI model, no API keys, no outside network)
  takes six actions under the Warden with its industry's public Core pack
  (cybersecurity, healthcare, national-defense): some SATISFIED and run,
  some UNSATISFIED or UNKNOWN and refused. In Security Operations, isolating
  a production server is held at the kernel by a `step_up` rule the demo
  adds to the pack (two lines, shown in its `policy.txt`) until a person
  approves it; the demo plays the approver, or `--you-approve` lets the
  viewer answer with `varek approve` from a second terminal. Healthcare and
  Defense run their packs unchanged. Each demo then audits the run from four
  saved files alone (log, policy, public key, anchor) and shows a loosened
  policy, a deleted refusal and a refusal rewritten as allowed each caught.
  Plain-language output by default, `--technical` for each decision's full
  record, the commands and the audit's output. The run is isolated in
  private mount and network namespaces: the sample data exists on tmpfs
  mounts there only, the sample services on that namespace's loopback, and
  the agent starts with only `PATH` and `LANG`. Only the evidence folder is
  kept (`--out`, default `/var/tmp/varek-demo`); run through `sudo`, it
  belongs to the person who ran it, so the audit command the demo prints
  works from their own account. Works without an Enterprise
  license, on the AWS Marketplace image (Amazon Linux 2023) and any
  supported Linux.
- `tests/test_varek_demo.py` (in `make test-cli`): the scenarios cover the
  three verdicts, use only public Core packs, dial nothing outside the
  namespace, follow the project's wording conventions and lint with no rule
  that can never fire; as root, each scenario runs and passes, the agent
  sees only `PATH` and `LANG`, the host is left as it was, and under `sudo`
  the evidence belongs to the person who ran it.
- `tests/soak_demo/soak_demo.sh`: `varek demo all` on a loop, for v1.49.0's
  soak (alongside the shared soak).

### Changed
- The Warden's release is 1.49.0 (`run_start` says so); the grammar stays 1.48.
- A key file still signs its checkpoints inline, as in v1.48.0: its streams
  are unchanged.
- `docs/aws-deployment-guide.md`: `sudo varek demo all` is the first thing
  to run after connecting (section 7.4; the sections after it move up one).
- `examples/README.md`: the demo heads "Start here".

---

## [1.48.0] - 2026-12-02 — MCP call arguments, and approvers from your identity provider

An mcp `tools/call` rule may decide on the call's arguments, by JSON
pointer (`arg POINTER MATCHER`: `=`, `in`, `range`, `prefix`, `glob`,
`absent`; `only`). warden-proxy reads them from the body the server will act
on (the strict parser, RFC 6901 pointers, NFC), and the Warden decides one
canonical object, certified by the procedure and checked by the independent
checker. An allow rule's `drop` and `set` narrow the arguments the server
gets: a MODIFY the checker confirms, the body sent recorded by its SHA-256.
A `step_up` rule's proposal names the call's values at its pointers. The
record holds the arguments the policy names, or only their digest
(`record-args=hash`); the exports carry the same. The grammar is 1.48. It
also releases v1.47's work, approvers from an identity provider (`[1.47.0]`
below), which was not released as a number of its own. See
`RELEASE-v1.48.0.md`.

### Added

- v1.48.0, an MCP call's arguments (`docs/security/v1.48-mcp-arguments.md`):
  `arg`, `only`, `drop`, `set` and `record-args=hash` in the decision
  procedure, the certificate checker and the oracle, and the canonical
  object (`vdp_mcp_args_object`); the proxy's reading (`mcp_args.c`,
  `mcp_nfc.c`, `WP_MSG_ARGPTRS`, the `make fuzz-mcp-args` target); the
  Warden's decision on them (`mcp_arguments` refusals, the record's object
  or digest, the audit's pointer check); MODIFY (`vdp_mcp_narrow`,
  `vdpc_check_narrow`, `ma_rewrite`, the `mcp_body` record, `mcp_modify`
  refusals, the audit's narrowing check); approvals that carry them
  (`vdp_mcp_grant_args`, a grant's `arg` matchers and `only`, `varek
  pending` and `notify=` showing them, the audit re-deriving each proposal);
  the arguments in the OCSF events (`api.request.data`), SecOps
  (`varek_mcp_*`), Sentinel (`McpArguments`, `McpNarrowed`) and Splunk; the
  threat model's trust boundary 26; AARM's R4 with all five decisions.
- v1.48.0, the release: the shared soak's run G (`tests/soak_shared/agent_g.py`),
  MCP calls through the gateway decided, refused, narrowed and approved on
  their arguments for the whole soak; `make latency-v1480`
  (`tests/latency_v1480.sh`, `tests/latency_v1.48.0.txt`).

### Changed

- The Warden's release is 1.48.0 (`run_start` says so); the grammar is 1.48.
- A `step_up` or `defer` rule may name arguments (step 3 refused them until
  grants could).

### Fixed

- The certificate checker matched an MCP deciding rule's glob a second time
  after its witness proved it (from v1.48's step 1): an MCP call's check was
  about 9 times slower (6.1 us against 0.67 us). It now checks the rule's
  arguments there only (0.8 us).
- The Ontology MCP stand-in (`tests/v1430_omcp_server.py`) disables Nagle's
  algorithm: a kept-alive call waited 40 ms on a delayed ACK.

---

## [1.47.0] - not released as a number — Approvers from your identity provider

v1.47.0 was not released as a number. Its 24-hour soak ran December 1 to 2, 2026, and did not pass: Ubuntu's automatic updates replaced Python during the run, and run B's builds were refused from then on (381 of 1,296 turns done). Its other runs and both pack tests passed. Its work ships in v1.48.0, whose soak passed (see `[1.48.0]`). Below is what it built.

An approval from a person the company's identity provider signs in, from
Slack or Teams, and on Kubernetes. The approval is an ID token whose nonce is
the digest of the run, the proposal and the grant's exact text, so it approves
only the grant the approver was shown, once, within 300 s; warden-secrets
verifies it, and the Warden checks the nonce, the rule's IdP group
(`approvers=idp:GROUP`), the token's age and its `jti`. The approval relay
(`varek-approval-relay`) posts the cards, runs the sign-in (OIDC with PKCE)
and carries the token, deciding nothing. A grant can be revoked by root or by
an approver of its rule. The node agent takes approvals on an endpoint of its
own, with `notify=`, `mode=hold`, standing grants (`VarekGrant`) and approved
plans, and the chart runs the relay with a bridge in each node agent's pod.
Every export names the person. The grammar is 1.47. See `RELEASE-v1.47.0.md`.

### Added

- v1.47.0, approvers from an identity provider
  (`docs/security/v1.47-approver-identity.md`): `trust approver-issuer`,
  `approvers=idp:GROUP` and the grant's `approver idp:...` line in the
  decision procedure, the certificate checker and the oracle; IdP tokens on
  the approvers' socket (`approve|deny ID idp-token -`), verified by
  warden-secrets and checked by the Warden and the audit (D1's nonce, the
  group, the age, the `jti` once a run); the approval relay
  (`tools/varek_approval_relay.py`) for Slack and Teams, with OIDC's
  authorization code flow and PKCE; revocation (`revoke-grant`, `varek
  revoke-grant`, the `grant_end` record, the audit's check, the relay's
  Revoke button); under the node agent, its approvals' endpoint
  (`/run/varek-approve/node.sock`), `notify=` and `mode=hold`, standing
  grants (`VarekGrant`) and approved plans (`VarekPlan`'s `spec.approval`,
  `--require-approved-plan`); the chart's relay and its bridge
  (`tools/varek_relay_bridge.py`), tested on a two-node kind cluster; the
  person in the OCSF events and the SecOps, Sentinel, Splunk and
  OpenTelemetry exports, each revocation an event; the threat model's trust
  boundary 25.
- v1.47.0, the release: the shared soak's run F
  (`tests/soak_shared/agent_f.py`, `soak_relay_approver.py`), every approval
  through the relay against stand-ins for Slack and an IdP.

---

## [1.46.0] - 2026-11-29 — Data flow across calls

A run now carries labels, the classes of data it has read, and every later
decision is made with them. A rule with `label=` confers its labels when it
allows a call that reads (an open, a request, an MCP call); the run holds
them to its end; and while a sticky label is held, a send (a connect, a
request, an MCP call) is decided only by rules whose `holding=` names it, so
the send allowed before a read of sensitive data is refused after it. A
person may release a label for one send (a grant's `holding` line), and
`deny path / write holding=phi` keeps writes in. The procedure decides with
the set, the certificate carries it, the checker checks it and the audit
replays it from the stream. AARM's R2 and R3 tests run in `mode=hold` and
pass. The grammar is 1.46. v1.43 and v1.44's work (Palantir Ontology MCP and
Google Security Operations) is released here as previews, built against
stand-ins, supported once each partner's check passes; 1.43.0 to 1.45.0
were not released. See `RELEASE-v1.46.0.md`. The 24-hour soak passed on
the release PR's final commit (the shared soak with run E, data flow, and the
packs on the core build and on the Defense build in FIPS mode).

### Added

- v1.46.0, data flow across calls (`docs/security/v1.46-data-flow.md`):
  `label NAME [open]`, `label=` and `holding=` in the decision procedure,
  the certificate checker and the cross-check's oracle (`--fuzz-v146`); the
  run's labels held by the Warden, each conferred one recorded (`label`) and
  each decision naming its set (`labels`, `label_seq`, `cert_labels`); the
  audit's replay, each re-check made with the replayed set; release by a
  person (a grant's `holding NAMES` line, `varek pending` naming how each
  label was acquired, `varek policy suggest --label`); `write` on path
  rules; the labels in the OCSF events and the SecOps, Splunk, Sentinel and
  OpenTelemetry exports, with the rule *a send refused while holding
  labelled data* in each; the threat model's trust boundary 24.
- The Palantir Ontology MCP preview's 24-hour soak (`tests/soak_v1430/`, D7)
  passed 19 of 19 checks on November 29, 2026, on main at 41340db: 1,439
  turns through the gateway, 432 probes around it refused, 47 token
  rotations taken up, the audit passing, memory flat.
- v1.46.0, the release: the node agent carries labels, a run per container
  (`make test-v1340`, section 17); `make test-v1460`'s robustness section
  (64 labels all held; `VDP_MAX_RULES` rules under `holding=`) and AARM's
  tests for R2 and R3 in `mode=hold`; `make latency-v1460`
  (`tests/latency_v1.46.0.txt`; `tests/v1290_lat open N PATH PRE` opens PRE
  first); the shared soak's run E (`tests/soak_shared/agent_e.py`).
- Preview, from v1.43.0's work: Palantir Ontology MCP (`docs/security/v1.43-palantir-ontology-mcp.md`),
  built against a stand-in: `mcp gateway URL` (gateway mode: MCP calls decided
  without TLS interception, the proxy speaking verified TLS to the server);
  `varek mcp tools` (a policy from the server's own tool list, read-only tools
  allowed, every other tool held, `--check` for a changed list); `credential=`
  on `step_up mcp` rules, the token released only into a call a person
  approved; and `integrations/palantir/` (the token refresher, client
  configurations, the recorded run's agent and the runbook). The live run
  waits on a Palantir enrollment.
- Preview, from v1.43.0's work: before release (November 28, 2026): a file credential replaced
  during a run is taken up within seconds, with the start's checks, and
  recorded (`credential_reread`, `credential_reread_failed`; the audit
  checks both); `varek mcp tools` fetches the tool list inside a recorded,
  audited VAREK run (`--direct` for the old fetch); the runbook says each
  approval is for one call and standing grants for write tools should be
  too; MCP clients checked with the gateway's `http://` address.
- Preview, from v1.43.0's work: before release (November 28, 2026, second pass): policies written
  by `varek mcp tools` allow MCP's `server/discover`; `varek run` checks a
  written policy's tool list before starting (`--skip-mcp-check` to skip),
  `--check` names a tool no longer marked read-only, and an hourly systemd
  timer runs `--check`; `--allow-read TOOL` for a server that marks no tool
  read-only; `varek pending` shows a held MCP call's arguments (never decided
  on), and the record keeps only their SHA-256 and length; the measurement
  reports annotation counts and the token's scopes; a 24-hour soak harness
  (`tests/soak_v1430/`); VS Code checked in source against the gateway
  address.
- Preview, from v1.43.0's work: before release (November 28, 2026, D11): under `--hold-to-plan`, a
  plan step a `step_up` rule decides is accepted as held for a person
  (`plan_step` decision `HELD`, its line named) and its call joins the run's
  hold, so an approved write in the plan runs; the audit, `varek` and the
  CycloneDX evidence read `HELD`. `omcp_token.py` keeps a named user's token
  too (`--authorize` once, PKCE and `offline_access`, then `--grant
  refresh_token`, `varek-omcp-token-user.service`), for an enrollment that
  will not give Ontology MCP a service user's token; refresh tokens rotate,
  the new one written first, one refresher per file.
- Preview, from v1.44.0's work: `varek export --format secops`
  (`tools/varek_secops.py`, v1.44.0 step 1):
  a run's OCSF events, audited, sent to a Google Security Operations
  instance as UDM events through the Chronicle API's `events:import`, the
  credential the VM's service account or a key file's (signed through
  `cryptography`), never the command line. Built against a stand-in
  (`tests/test_varek_secops.py`); the fields and limits are checked in
  Google's development instance before v1.44.0 ships.
- Preview, from v1.44.0's work: `integrations/secops/` (v1.44.0 step 2): four YARA-L rules, Sentinel's four
  (an agent's action refused, a run's audit failed, a dry run's let-through,
  an approval nobody gave in time), a draft of the dashboard, and the README.
  `tests/test_varek_secops_content.py` checks that they read only what the
  export writes. The export adds `varek_ending`, `varek_audit_mode` and
  `varek_audit_problems` to `additional` for them.

### Changed

- Versions 1.46.0: the Warden (`VDP_WARDEN_REL_MINOR` 46), the plan adapter,
  both charts, the charts' and the certification READMEs and script,
  SECURITY.md's support table (1.46.x the latest, 1.42.x until 1.47.0),
  funding.json and the RHEL 9 guide.
- `tests/arm64_sweep.sh --deps` installs its Python packages with
  `--require-hashes`, from `tools/requirements-sweep.txt`, now compiled from
  `tools/requirements-sweep.in` (uv, for Python 3.9 and later) with every
  package's version and hash (OpenSSF Scorecard, Pinned-Dependencies). On
  Python 3.9 (RHEL 9, Rocky Linux 9, Amazon Linux 2023) pytest is the
  distribution's `python3-pytest`, as no pytest for 3.9 is free of a known
  vulnerability.
- `integrations/sentinel/README.md` says where the workbook and rules are
  now that Sentinel is moving to the Microsoft Defender portal (Defender
  only after March 31, 2027): the workbook is an Azure Monitor workbook and
  still opens from its resource group or Monitor → Workbooks.

### Fixed

- `notify=` posts to Microsoft Teams: the chat's line wrote an object's
  Markdown as is, so a file named `[Approve](https:x.test)`, `**ok**` or
  `# Approved` was formatted in the approvers' channel (a known limit of
  v1.42.0). Each ASCII punctuation mark of the object is now escaped for
  Teams, and posts to Slack say `"mrkdwn": false`; the receiver is
  recognized by its URL's host, or a loopback relay's path.

---

## [1.42.0] - 2026-11-26 — STEP UP and DEFER: approvals as grants

A call a policy cannot settle on its own can now wait: for a person
(STEP_UP: its narrowest grant proposed, answered on the run's approvers'
socket) or for the context it needs (DEFER: a root-owned marker, or a
person). An approval is a grant, precise and limited in count, time and
scope, that the decision procedure and the independent checker check like
any authorization; every proposal, grant, use and ending is recorded in the
signed stream and replayed by the audit. Calls are refused and proposed
(`mode=grant`, the default) or held at the kernel or the egress proxy
(`mode=hold`), with `scope=run` freezing the run meanwhile. Approvals may be
signed by pinned keys, standing grants and plans approved ahead of time,
the user's request recorded (`--intent`) and each proposal posted to a
webhook (`notify=`). The policy grammar moves to 1.42. AARM's conformance
tests for R1 to R6 run in `mode=hold` (`make test-v1420`, section 15). The
24-hour soak passed (the shared soak with v1.42.0's approvals, and the packs
on the core build and on the Defense build in FIPS mode).

### Added

- **`step_up` rules** (`require warden 1.42`), with the matchers of `allow`
  and `deny` and the options `mode=grant|hold`, `approvers=GROUP`,
  `timeout=N`, `scope=thread|run` and `notify=URL`; `max_held` and
  `max_pending`. Grants, read by both parsers; the two-part certificate
  (the policy's half and the grant's), checked by the checker (#241).
- **Runtime grants** (`mode=grant`, #242): a refused call's narrowest grant
  proposed; `varek pending`, `varek approve` (as proposed, or narrowed) and
  `varek deny` on the run's approvers' socket; approvers by the kernel's
  peer credentials, of the rule's `approvers=` group or root, never the
  agent's own user.
- **Held calls** (`mode=hold`, #243, #244): at the kernel and at the egress
  proxy (requests and MCP tool calls), decided again when approved;
  `max_held`; `abandoned` when the caller is gone; killable waits on Linux
  5.19 and later, also with libseccomp before 2.6.
- **`scope=run`** (#245): the run's control group frozen while a call is
  held, or the call refused at once where the run cannot be frozen.
- **DEFER** (#246, #247): `defer KIND ... until=FILE [escalate]`, released
  by a root-owned marker naming the run; `on unknown defer escalate`;
  `on outside_plan defer` with `varek plan extend` through the plan gate.
- **Signed approvals** (#248): `approver key=HEX group=GROUP`; standing
  grants (`varek run --grants DIR`); `varek plan approve` and
  `--require-approved-plan`; `varek approve --sign-key`;
  `varek_keygen --sign` and `--verify`.
- **The user's request and a webhook** (#250): `varek run --intent FILE` or
  `--intent-text TEXT`, recorded in `run_start` and shown to approvers;
  `notify=URL`, posted by the new helper `warden-notify` (its own user,
  notification only, retried once; the URL never recorded).
- **The exports** (#251): every v1.42 record an OCSF event (Application
  Lifecycle), through OpenTelemetry, Splunk (fields, the macro
  `varek_approval_expired`), Sentinel (a fourth rule: an approval nobody
  gave in time) and Falcon.
- **`make test-v1420`** complete: section 14 (order, `max_pending`, a signal,
  the caller killed and the Warden stopped or killed during a hold, 70
  approvals in one run, the audit's remaining forgeries) and section 15
  (AARM's conformance tests for R1 to R6, in `mode=hold`).
- **`make latency-v1420`** (`tests/latency_v1420.sh`, recorded in
  `tests/latency_v1.42.0.txt`): calls not held under v1.41.0's Warden,
  built from its tag, and under v1.42.0's, with and without `step_up` and
  `defer` rules.
- **The shared soak's run D** (`tests/soak_shared`): each turn a held read
  approved by a script and a read under a signed standing grant, every
  tenth a deferral timing out.

### Changed

- The Warden is 1.42.0, and the grammar 1.42.
- The threat model (trust boundaries 22, the approvers, and 23, the
  webhook), the trusted computing base and the AARM mapping, current as of
  v1.42.0; the mapping records AARM's conformance tests.

### Fixed

- **A run's live grants never shrank,** so its 65th approval would have been
  refused ("the run holds as many grants as it may"): a grant whose count is
  used or whose time has passed now leaves them, between decisions. Found by
  the soak's run D, one approval a turn.
- **The certificate checker read at most 64 grant files a batch,** so a run
  with more grants could not be audited: `vdp_cert_check POLICY batch @LIST`
  names them in a file, without a limit, and the audit uses it past 64.
- **The audit refused two approvals of the same grant text** ("recorded
  twice"), which two proposals of one call made within a second give (a
  grant's id is the SHA-256 of its text). A second approval of the same
  text for another open proposal is one grant, its counts summed; one
  repeated for its own proposal is still refused.
- `varek pending` escapes control, format and bidirectional characters in
  what the agent supplies; the webhook's line escapes Slack's mrkdwn; an
  exported policy line names a `notify=` URL by its host only; a run whose
  request is over 4 KiB exports (#251).

### Fixed (documentation)

- **The threat model's token algorithms.** It listed the user's token as
  RS256, PS256, ES256 or EdDSA; since v1.41 RS384, PS384 and ES384 are
  accepted too (#237).

- **The 510 TOCTOU figure has a record.** Since v1.18.0 the README said the
  harness's "510 leaks in 20,000 attempts" had no recorded run. It was
  measured: one run each way for v1.9.1 in GitHub Codespaces (naive 510,
  mitigated 0), whose output was kept only in the build session. It is now
  committed as `tests/toctou_results_v1.9.1.txt`, and the README,
  `RELEASE-v1.18.0.md` and `tests/toctou_results_v1.18.0.txt` say so. The
  v1.18.0 re-run (1,848 to 1,889 against 0 on a 2-vCPU host) stands; the naive
  count depends on the host.

## [1.41.0] - 2026-11-24 — VAREK implements no cryptography of its own

Every hash, signature, key and random byte of the Warden and its tools is
the host's OpenSSL 3, through one backend; libsodium and VAREK's own SHA-256
and Ed25519 code are gone. The verdict stream moves to format chain-2
(SHA-384, ECDSA P-384), and v1.40 logs still verify. The Defense build
(`make DEFENSE=1`) runs only on a host in FIPS mode with its FIPS 140-3
validated module servicing it, and leaves TLS-inspecting mode out. The
sector packs move to `require warden 1.29`; the Falcon Next-Gen SIEM
export is in, tested against a stand-in. The 24-hour soak passed (the
shared soak, and the packs on the core build and on the Defense build in
FIPS mode). v1.42.0 is planned for AARM's
STEP UP and DEFER decisions and v1.43.0 for Google Security Operations;
CrowdStrike Falcon Foundry and Wiz move to v1.44.0.

### Added

- **The Defense build, `make DEFENSE=1`** (v1.41,
  `docs/security/v1.41-cryptography.md`). Two switches, fixed at build time:
  the Warden, warden-secrets and varek_keygen refuse to start unless the
  host is in FIPS mode and its FIPS 140-3 validated OpenSSL provider
  services their hashing and signing (fail closed: off FIPS mode the Warden
  will not even lint a policy, even where Red Hat's FIPS provider is
  installed, which loads off FIPS mode too); and the egress proxy's TLS-inspecting mode is not compiled in,
  so `warden-proxy` links no TLS or crypto library at all, and a policy that
  says `proxy inspect` (and so request rules, mcp rules, credentials and
  passthrough hosts) is refused on every path that loads one. `make DEFENSE=1`
  keeps the switches even when `CFLAGS` is given.
- **run_start says which provider made the stream's chain and signatures**
  (`crypto_provider`: `fips` or `default`; v1.41), inside the signed record.
  `varek_audit.py --require-fips` fails a run whose run_start, signed under the
  pinned key, does not say `fips`.
- `make test-v1410`: the crypto backend alone (known answers, RFC 6979's
  P-384 vectors, the Defense switch's refusal), no libsodium in any binary or
  source and no hash of VAREK's own, the Defense build's binaries and
  refusals, and `proxy inspect` refused. `make fips-acceptance` runs the
  Defense build's acceptance on RHEL 9 in FIPS mode and keeps its evidence;
  it names what is not installed before it builds, and checks the user's
  token (RS384, PS384, ES384) through the FIPS provider (`test_v1281` with
  the core binaries, the EdDSA token skipped where Ed25519 is not offered).
- `tests/v140_fixture`: a verdict stream, anchor and CycloneDX evidence the
  v1.40.0 Warden wrote, which the audit and exporter must go on verifying.
- **CrowdStrike Falcon Next-Gen SIEM export, against a stand-in** (v1.41,
  `docs/security/v1.39-security-operations.md`, section 4a; not yet
  tested in a Falcon tenant). `varek export --format falcon [LOG]` sends
  a run's OCSF events, audited first, to a Next-Gen SIEM HTTP Event
  Collector data connector, sourcetype `varek:ocsf`, the whole OCSF event
  in each; `--follow STREAM` sends a live run's, and `--from-position N`
  the rest of one that failed. `tools/varek_falcon.py` does the sending:
  the connector's URL as the Falcon console gives it (`--endpoint`, or
  `FALCON_HEC_URL`), its API key from the environment (`FALCON_HEC_API_KEY`,
  never the command line). A busy connector is retried, a batch too large
  split, and any other refusal ends the export with exit 1.
- The README shows the OpenSSF Best Practices badge (passing, project
  16965, https://www.bestpractices.dev/projects/16965).
- `make test-proxy-ca` (in CI): the run CA's name constraints under ASan and
  UBSan, every permitted and excluded name kept, up to 256 names of 253
  characters each way.
- `docs/security/openssf-best-practices.md`: the answer given for each
  OpenSSF Best Practices criterion (project 16965), and how the CodeQL
  findings open at submission were fixed or dismissed, with each reason.
- **The user's token may be signed with RS384, PS384 or ES384** (v1.41), the
  SHA-384 forms a CNSA-aligned identity provider uses, besides RS256, PS256,
  ES256 and EdDSA. An ES384 token is checked with a P-384 key only, ES256 with
  a P-256 one: a key of the other curve is passed over, as one of another type
  is, so a token naming the issuer's P-256 key with ES384 is refused. `run_start` records the algorithm, and
  the audit accepts the three.

### Changed

- **The run id comes from the crypto provider's DRBG** (v1.41), the FIPS
  provider's in FIPS mode, as every other random byte the Warden uses (it came
  from `getrandom(2)`). Nothing else changes: 16 bytes, as 32 hex digits.

- **VAREK implements no cryptography of its own** (v1.41,
  `docs/security/v1.41-cryptography.md`). Every hash, signature, key and
  random byte of the Warden and its tools is the host's OpenSSL 3, through
  one backend (`varek_fips.c`, EVP with the library's default properties):
  on a host in FIPS mode it activates the FIPS provider and uses it. The
  verdict stream moves to format **chain-2**: a SHA-384 chain, run_start,
  checkpoints and run_end signed with **ECDSA P-384** (CNSA-aligned), run_start
  naming `"log":"chain-2"` and `"sigalg":"ecdsa-p384-sha384"`. Streams in
  chain-1 (SHA-256, Ed25519; v1.16 to v1.40) are still audited, and one
  rewritten into chain-1 under a 1.41 Warden is refused. The certificate
  checker's SHA-256 and the audit's Ed25519 are no longer VAREK's own code:
  the policy digest is OpenSSL's, and signatures are checked through
  Python's `cryptography` package (P-384; Ed25519 for old logs, still refusing
  every small-order key, which OpenSSL alone accepts). CycloneDX evidence is
  signed JSF **ES384**; Ed25519 evidence still verifies.
- **Signing keys are ECDSA P-384** (PKCS#8 PEM; public keys the uncompressed
  point, 194 hex characters), from `tools/varek_keygen`, for `--sign-key` and
  the node agent's `--node-key` alike. **Upgrading a v1.40 host: run `sudo varek
  init`.** It replaces the Ed25519 key, keeps its public half as
  `log.key.v140.pub` (which `varek audit` and `varek export` use for the runs
  it signed), and leaves the settings and the policy as they are; until then
  `varek run` refuses and `varek doctor` names the key. A node agent's old key
  is refused, saying to remove it (a new one is made; its VarekNodeKey changes).
  The VarekNodeKey CRD, the admission check, the anchor forwarder and the
  receiver accept both key forms.
- The deployment preflight checks the key as a P-384 PEM key (with the
  `openssl` command: its curve, and that its `.pub` is its public half), and
  names a v1.40 key as such.
- **The sector packs say `require warden 1.29`** (they said 1.27). Under it:
  - **Files are opened as the agent's own user and groups,** not as root,
    so the kernel's permissions apply on top of the policy.
  - **A change by name is decided as a write on every name it touches,** and
    carried out as the agent: remove, rename, make a directory, change a
    mode or a time, truncate. Before, each was refused. A rename is
    decided on both names, so a file still cannot be given a name a deny
    rule covers. Removal is decided as truncation is, so a rule that lets
    the agent rewrite a file lets it remove it. Links stay refused.
  - **The legacy `stat(2)` and `lstat(2)` are decided** like a read-only
    open. A Python built against a glibc before 2.33 (python-build-standalone,
    which uv installs) finds its library with them, and could not start
    under a pack.

  The packs also allow, read-only, what a Python in `/usr/local` reads as
  it starts: the `/usr/local/bin` counterparts of v1.40's `/usr/bin`
  entries, and `/proc/self/exe`, `/proc/self/maps` and `/dev/urandom`. Such
  a Python, and the distribution's, start under every pack with no
  refusal.

  **Upgrading:** each directory a pack lets the agent write must also be
  writable by the agent's user (`varek run` runs it as `nobody` unless
  told otherwise). A write the policy allows into a directory that user
  cannot write fails with the kernel's `EACCES`, recorded. `varek doctor`
  and `varek run` say which such directories are not writable by that user,
  or are not there, and how to fix each (`chown`, a group's write access, an
  ACL, or `install -d -o USER`). They ask the kernel as that user, so its
  groups, ACLs and a read-only mount count.
- The test scripts' installs are pinned by hash (OpenSSF Scorecard,
  Pinned-Dependencies). `measure_v1360/m3_spire.sh` builds its SPIRE client
  from `measure_v1360/m3delegate/` (go.mod and go.sum, the node agent's
  module versions) with `-mod=readonly`, not `go get @latest`.
  `profiles_v1290.sh` installs the three agent CLIs with `npm ci` from
  `profiles_v1290/package-lock.json`, into `~/.npm-global/lib/node_modules`
  as before. Dependabot updates both.

### Removed

- **libsodium**, from the Warden, `varek_keygen` and `varek_cyclonedx.py`'s
  signing, and so from the build's and the images' packages (v1.41).
- **EPEL**: RHEL, UBI and the VM guest now need nothing from outside Red
  Hat's repositories (it was there for libsodium). The RHEL 9 guide loses its
  EPEL step.

### Fixed

- **The launch set's SHA-256 named the non-validated provider** (v1.29's
  `EVP_MD_fetch(.., "provider=default")`): in FIPS mode that refused every
  `allow exec` file or bypassed the FIPS module. It follows the library's
  default properties now.
- warden-secrets checks its digest and HMAC: a failure left uninitialised
  bytes to be signed (AWS SigV4).
- The run CA's name constraints (`proxy_ca.c`) are assembled with each
  part's length checked: a buffer too short for them now refuses to make the
  CA, where the unchecked appends would have written past its end (CodeQL,
  "potentially overflowing call to snprintf"). The buffer is sized for every
  part, so no run reached this; the proxy's behavior is unchanged.
- The bench clients (`tools/bench_proxy_client.py`,
  `tools/bench_mcp_client.py`) state TLS 1.2 as their minimum rather than
  relying on the Python default.
- **`varek bench --proxy` with a Python built against a glibc before
  2.33.** Such a Python (python-build-standalone, which uv installs) finds
  its standard library with the legacy `stat(2)`. The Warden decides that
  call only under `require warden 1.29`, and the bench's policies said 1.26
  (SNI mode) and 1.28 (inspecting), so the call was refused before any
  decision, unrecorded, and the agent could not start ("Fatal Python
  error"). Both now say 1.29. A test makes the legacy `stat(2)` and
  `lstat(2)` calls directly under the bench's policy (x86-64): allowed where
  the policy reads, refused and recorded elsewhere.
- **Microsoft Sentinel, a managed identity tested live** (November 21,
  2026, `docs/security/v1.39-security-operations.md`, section 3). A run was
  exported from an Azure VM with its managed identity, no secret: 403 with
  no role; with Monitoring Metrics Publisher on the one rule, every row,
  and the refusal incident raised. That had been tested only against the
  stand-in. `integrations/sentinel/README.md` now says a new role can take
  up to about half an hour to apply (here, 23 minutes), not "some
  minutes". The same test's repeated alerts led to the rules' fix below.
- `tests/test_v1260.sh`: the captures of real clients' ClientHellos wait
  for their listener. It slept 0.3 s on a random port, and under the node
  agent a listener could take longer to start, so the client was refused and
  the capture left empty ("a curl ClientHello", once on arm64). The listener
  now takes a free port and names it once it is listening.
- **Sentinel's analytics rules raise one alert for each row**
  (`integrations/sentinel/sentinel-content.json`). They took the rows that
  arrived in the last 6 minutes with no upper bound; in a rule, `now()` is
  the end of its query window, about 5 minutes before it runs, so a row
  that arrived between a window's end and its run was judged by that run
  and the next two: the same alert three times, in one incident (the live
  test of a managed identity's export, November 21, 2026). Each rule now
  takes the rows that arrived in its own 5-minute window,
  `ingestion_time() > ago(5m) and ingestion_time() <= now()`; the windows
  end exactly 5 minutes apart, so each row is judged once. The Sentinel
  README shows how to find a run's alerts by the `RunId` in their custom
  details. Deploy `sentinel-content.json` again to replace the rules.
  Tested live (November 21, 2026): two runs exported 8 minutes late raised
  one alert for each refusing line and one for the failed audit, each
  once over 4 to 5 passes, 8 to 9 minutes after their rows arrived.

## [1.40.0] - 2026-11-20 — security operations: Microsoft Sentinel

The second part of security operations: a run's OCSF events, audited
first, sent to Microsoft Sentinel, with analytics rules raising incidents
for a refusal and for a failed audit, each tested live. An export that
fails partway sends the rest with `--from-position`. The sector packs
decide program launches and start an agent with no refusals. CrowdStrike
Falcon and Wiz, each waiting on its partner program's tenant, move to
v1.41.0. Includes v1.39.1, never tagged on its own. The Warden's code is
unchanged; the policy grammar stays 1.35 (`RELEASE-v1.40.0.md`). The
24-hour soak passed on the tagged code, November 20 to 21, 2026, on two
EC2 instances (Ubuntu 24.04): the shared soak, `soak_check: PASS`, every
probe held or refused, memory flat; and 1,440 runs under the five sector
packs, each with its one refusal, its export audited and resumed.

### Added
- **Microsoft Sentinel export** (v1.40, `docs/security/v1.39-security-operations.md`,
  section 3; past the ship gate in a real workspace). `varek export
  --format sentinel [LOG]` sends a run's OCSF events, audited first, as
  rows of the custom table `VarekOCSF_CL` in Sentinel's Log Analytics
  workspace, through the Azure Monitor Logs Ingestion API and a data
  collection rule; `--follow STREAM` sends a live run's.
  `tools/varek_sentinel.py` does the sending: the decision, the verdict,
  the rule, the policy line and its text, what was decided, the run and
  the agent as columns, and the whole OCSF event. The token is Microsoft
  Entra ID's: a client secret from the environment (never the command
  line), an Azure VM's managed identity, or a token had before. Rows go
  gzipped under the API's 1 MB a request; a busy API is retried, a batch
  too large split, and any other refusal ends the export with exit 1.
  `integrations/sentinel` (installed in `/opt/varek/integrations`) holds
  the deployment templates: the table, the data collection rule and the
  identity's role on it; three analytics rules (a refusal, a failed audit,
  a dry run's let-through calls) and a workbook. Tested in a Log Analytics
  workspace with Sentinel, November 16, 2026: both templates deployed
  unchanged, a live run's 142 events all in the table, each refusal there
  within 25 s with its policy line, the refusal rule's incident raised and
  the workbook drawn; on November 19, a tampered stream sent with
  `--follow` raised the failed-audit rule's High incident; and against a
  stand-in Azure (`tests/test_varek_sentinel.py`).
- **GKE Standard, tested** (`docs/security/v1.36-kubernetes-parity.md`).
  The 24-hour Kubernetes soak passed on GKE 1.37 with Ubuntu nodes, amd64
  and Axion arm64, November 17 to 18, 2026. Every probe held, all 100
  streams were audited, and memory stayed flat. Container-Optimized OS
  can't run the node agent (no Landlock in its kernel, a read-only `/opt`,
  a `noexec` `/var`), nor can Autopilot or GKE Sandbox. The chart README
  says so, and how to keep the DaemonSet to Ubuntu nodes.
- **A failed export resumed** (`docs/security/v1.39-security-operations.md`,
  section 5). When `varek export --format otlp`, `splunk` or `sentinel`
  fails partway, the sender's message names the position its unsent
  events begin at, and the same export with `--from-position N` sends the
  rest, where until now the run was exported again whole. The position is
  the record's (`unmapped.varek.position`, on every OCSF event). The
  stream is still audited whole, and the audit's verdict is always sent.
  Events come out in their records' order, so none from there on is left
  out. `--format ocsf` takes it too.

### Changed
- **Sentinel's analytics rules judge a row when it arrives**
  (`integrations/sentinel/sentinel-content.json`). They looked back 5
  minutes by the decision's time, so a run exported more than a few
  minutes after its end reached the table but raised no incident. Each
  rule now runs every 5 minutes over a day and keeps the rows that arrived
  in the last 6 minutes (`ingestion_time()`, a minute more than its period,
  as Sentinel's runs are not exactly 5 minutes apart): a run exported
  within a day of its decisions raises its incidents; a row two runs see
  raises a second alert in the same incident. An alert's time is its
  rows' latest decision, not the day the rule looks over. Tested live on
  November 20, 2026: a run exported 8 minutes late raised its incidents.
  Deploy `sentinel-content.json` again to replace rules deployed before.
- **A run under a sector pack starts with no refusals.** The packs allow,
  read-only, what the loader, the C library and Python read as a program
  starts: `/etc/ld.so.preload`, locale names, the time zone, Python's own
  links and home-finding files (most absent; on RHEL and Amazon Linux, its
  `lib64` beside its program), and site-wide packages. Checked with
  Python 3.9 (Rocky Linux 9, Amazon Linux 2023), 3.12 and 3.13. A Python
  agent's start-up went from some 19 refusals to none, so a refusal in
  Sentinel, Splunk or OpenTelemetry is the agent's.
- **The sector packs decide program launches** (`require warden 1.27`,
  was 1.14). Under 1.14 every launch after the agent's own was refused,
  whatever the packs' `allow exec` lines said. Now those lines take effect:
  - healthcare, finance, utility and national-defense let the agent start
    `python3`, a general-purpose interpreter;
  - cybersecurity drops `python3` and names `yara` alone, keeping its "no
    shell" intent;
  - any program not named is refused, held by Landlock.

  Every directory a pack lets the agent write is now mounted `noexec` for
  the run. Each must exist when the run starts, and the agent's program
  and its standard input must not be in one (`--writable-exec` turns the
  mounts off for a run). An older Warden than 1.27 refuses the packs.

### Fixed
- **A stream the audit refuses: the export says why, and what was sent**
  (Sentinel's live test of the failed-audit rule, November 19, 2026). With
  `--follow` the reason (the broken line) is printed, not only sent in the
  audit's verdict; the whole-stream audit names the file given, not the
  exporter's private copy; and `varek export` says "nothing was sent" or
  "the events it wrote before it stopped were sent", not "what it wrote
  before was sent" after 0 rows.
- **The chart's DaemonSet runs on GKE.** GKE admits a
  `system-node-critical` pod only in a namespace holding a ResourceQuota
  scoped to that class, so the DaemonSet created no pod there. The chart
  now ships that quota in its namespace (`criticalPodsQuota`, on by
  default, with a limit that never binds); elsewhere it changes nothing.
- **The Kubernetes soak runs on Arm nodes that are tainted by
  architecture** (GKE's): `soak.sh`'s pods tolerate `kubernetes.io/arch`,
  and such a node is no longer left out.
- **A sender that fails is named as the failure.** When `varek export
  --format otlp`, `splunk` or `sentinel` lost its sender (Sentinel's live
  test: Entra ID refused a wrongly pasted secret during `--follow`), the
  OCSF reader died on the closed pipe with a traceback burying the
  sender's message, and `varek export` blamed the audit. The reader now
  exits quietly (exit 3) and is stopped when the sender stops; the CLI
  says the send failed, with the sender's exit code.

## [1.39.1] - 2026-11-16 — the evaluation listing's license check

The license check accepts an hourly AWS Marketplace listing, so the
evaluation listing (`VAREK Enterprise: Evaluation (30-Day Free Trial)`)
can offer the Enterprise packs during a free trial. The Warden decides
nothing differently; the policy grammar stays 1.35 (`RELEASE-v1.39.1.md`).

### Added
- **Product-code licensing for an hourly listing.** `marketplace.json`
  may name a `product_code`; `varek_license.check()` then reads the
  instance's product codes from instance metadata (IMDSv2,
  `/latest/meta-data/product-codes`) and counts the instance as licensed
  (`hourly`) when the code is there. No IAM role or License Manager call
  is needed. A file may name a code and dimensions; the code is tried
  first. `build.sh --product-code <code>` writes it, with no dimensions
  unless `--dimensions` names some.
- **`packaging/aws-marketplace/add_free_trial.py`.** Adds or replaces the
  free trial (5 to 31 days) on an hourly listing's public offer through
  the Catalog API, keeping its prices; shows the change, submits it only
  with `--apply`.

### Changed
- `varek license`, `varek doctor` and the Enterprise-pack refusal name
  what the check needs for the kind of listing: instance metadata for an
  hourly listing, the License Manager permissions for a contract.

## [1.39.0] - 2026-11-16 — security operations: OpenTelemetry and Splunk

The first part of security operations: a run's OCSF events, audited first,
sent to an OpenTelemetry collector and to Splunk, each past the ship gate
against a real instance. Microsoft Sentinel, CrowdStrike Falcon and Wiz
are v1.40.0. The Warden decides nothing differently; the policy grammar
stays 1.35 (`RELEASE-v1.39.0.md`). The shared 24-hour soak passed on this
code, November 15 to 16, 2026, on an EC2 instance (Ubuntu 24.04):
`soak_check: PASS`, every probe held or refused, memory flat.

### Added
- **Splunk export and app** (v1.39, `docs/security/v1.39-security-operations.md`,
  section 2). `varek export --format splunk [LOG]` sends a run's OCSF
  events, audited first, to a Splunk HTTP Event Collector, sourcetype
  `varek:ocsf`, the whole OCSF event as each event's body and the
  decision's time as its time; `--follow STREAM` sends a live run's.
  `tools/varek_splunk.py` does the sending. The run, the decision and the
  class are indexed fields. The token comes from the environment
  (`--hec-token-env`, default `SPLUNK_HEC_TOKEN`), never the command line;
  the HEC's certificate is always checked (`--ca` for a private CA);
  `--hec-ack` waits for Splunk's indexer acknowledgement. The app,
  `integrations/splunk/varek` (installed in `/opt/varek/integrations`),
  names the fields (`varek_decision`, `varek_verdict`, `varek_policy_line`,
  `varek_policy_text`, `varek_decided_by`, `varek_target`, ...) and gives a
  dashboard: refusals by policy line, agent and run, what dry runs let
  through, and failed audits. Tested with a stand-in HEC
  (`tests/test_varek_splunk.py`) and against Splunk Enterprise 10.4.5: a
  live run's refusals indexed within 2 seconds.
- **OpenTelemetry export** (v1.39, `docs/security/v1.39-security-operations.md`,
  section 1). `varek export --format otlp [LOG]` sends a run's OCSF events,
  audited first as `--format ocsf` writes them, to an OpenTelemetry
  collector as OTLP log records over OTLP/HTTP (JSON; the standard library
  only); `--follow STREAM` sends a live run's as they are decided.
  `tools/varek_otel.py` does the sending. Each record's body names the
  decision, the object and the policy line with its text; its attributes
  carry the OCSF class, action and disposition, the three-state verdict,
  the rule, the policy line, text, name and SHA-256, the run, the report id,
  the agent, the process and user, the final decision (`varek.decision`,
  ALLOW or DENY) and the whole OCSF event (`ocsf.event`); a refusal is a
  WARN, a failed audit an ERROR, as `severityText` (the field a backend
  reads a level from). The
  endpoint and headers follow `OTEL_EXPORTER_OTLP_*`; `--otlp-header
  NAME=ENVVAR` takes an API key from the environment, never the command
  line. A busy collector is retried; a refusal or a partial rejection ends
  the export with exit 1. Tested with a stand-in collector
  (`tests/test_varek_otel.py`) and against the OpenTelemetry Collector
  0.120.0 and Grafana Cloud's OTLP endpoint: a live run's refusals there
  within about a second.

### Fixed
- **The adapters' framework pins install again**
  (`adapters/requirements-frameworks.txt`). Dependabot's mcp 2.3.0 (November
  10) conflicts with langchain-mcp-adapters 0.3.2, the latest, which needs
  mcp < 2, so the file could not be installed and test_v1350's code
  adapters could not be set up. mcp is back at 1.30.0, and Dependabot
  ignores mcp 2.x until langchain-mcp-adapters takes it. With it, five
  updates: langchain-core 1.8.0, langchain-openai 1.7.4, openai 3.49.0,
  anthropic 2.8.0, claude-agent-sdk 0.2.180; test_v1350 passes with them
  (137 checks, the langgraph and openai-agents adapters under the Warden
  included). CI now installs the file and imports the frameworks
  (`warden-build.yml`), so a pin that cannot be installed is found when it
  is proposed.
- **`varek plan generate` lets the adapter's Python read
  `/proc/sys/vm/overcommit_memory`**, as the baseline does: some Pythons
  read it as they start (a 3.13 under `/usr/local` did), and the Warden
  refused it, so the plan's run recorded a refusal.

## [1.38.0] - 2026-11-14 — hardening: git's settings, the VM's agent user and network

Three of v1.37.0's known limits, closed; security operations moves to
v1.39.0. The Warden decides nothing differently; the policy grammar stays
1.35 (`RELEASE-v1.38.0.md`). The shared 24-hour soak passed on this code,
November 13 to 14, 2026, on an EC2 instance (Ubuntu 24.04):
`soak_check: PASS`, its run B under the baseline with the git rules (288
git commits, every probe refused).

### Changed
- **The baseline reads, and never writes, the working directory's git
  settings and hooks.** It let the agent write `.git/config` and
  `.git/hooks/`, which git runs (a hook, `core.fsmonitor`), and on a Mac the
  Mac's own git too, outside the Warden (a v1.37.0 known limit). The
  baseline now opens with deny rules for every write (`access=wo`,
  `access=rw`, `+O_CREAT`, `+O_TRUNC`; a removal or a rename is decided as
  a write) to the prefixes `.git/config` and `.git/hooks` and the globs
  `.git/worktrees/*/config*`, `.git/modules/*/config*`,
  `.git/modules/*/hooks` and `.git/modules/*/hooks/*` (the working
  directory's path escaped in the globs). Reads fall through to the rules
  after them, the credential denies first. No `**`, and write-only denies
  at the top: the other shapes tried (an `allow ... readonly` and a `deny`
  of the same pattern, or the rules placed among the others) made the
  cross-check's solver search over the baseline run out (test-v1290, where
  z3 is installed); this one passes it in about the time main's baseline
  does. A nested submodule's settings are not covered. Commits, fetches, merges and clones inside the directory work as
  before; `git init` there, `git config` and what writes the repository's
  config (`git remote add`, `git push -u`) fail; a run that needs them
  takes `--policy`. `test_varek_cli.py` checks the rules' place and, with
  `vdp_check`, each read and write decided.
- **`varek vm`: a packet filter on the Mac keeps the VM from the Mac and
  its networks.** vmnet's NAT made the Mac the guest's gateway: root in the
  VM (not under the Warden) reached the Mac's services, its networks and,
  on an EC2 Mac, the instance metadata service (a v1.37.0 known limit).
  `varek vm start` and `init` load pf rules, by the VM's address, into an
  anchor of their own (`com.apple/varek-vm`) with sudo, after the VM has
  its address and before the project is mounted; `stop` flushes them. The
  Mac's ssh to the VM, the VM's DNS and DHCP, and the Internet pass;
  anything else to the Mac, link-local addresses, the private ranges and
  shared address space is dropped, and IPv6 on vmnet's bridge. A start
  whose rules do not load is refused; `VAREK_VM_FIREWALL=off` starts
  without them. `mac_check.sh` now requires that root in the VM does not
  reach the Mac or the metadata service, and that DNS and the Internet
  work. Run on an EC2 Mac (`mac2.metal`, us-east-2) on November 12, 2026,
  on 141f054 (#176's head, as merged): `mac_check.sh --sweep` ended
  `mac_check.sh: PASS`, 33 checks and every suite inside the VM passing,
  the filter's among them (the anchor loaded; root in the VM reaching
  neither the Mac's ports 22 and 5000 nor 169.254.169.254; DNS and the
  Internet working). Its summaries are in
  `s3://varek-mac-results-982471468969/pr176-us-east-2-20261113T0242Z/`.
- **`varek vm run`: the agent runs as a user of its own in the VM, without
  sudo.** It ran as the VM's user, `varek`, who has sudo without a password
  (kept from the agent by `no_new_privs` and the Warden; a v1.37.0 known
  limit). Before each run `varek vm run` makes or checks the user `agent`:
  its own group and no other, a locked password, no ssh key, and the run
  refused if sudo would let it run anything; then `sudo varek run --run-as
  agent`. A VM made by v1.37.0 gets the user at its next run. `varek vm run`
  takes no `--run-as`. `mac_check.sh` checks the agent's user and that it
  has no sudo. `varek` stays the Mac's way in (`varek vm ssh`). On the
  EC2 Mac run of November 12 (above), the agent ran as `agent`, without
  sudo, and read and wrote the project over virtio-fs, the Mac seeing
  what it wrote.

### Tests
- **test_v1340: a stuck container fails its own check, not the whole
  suite** (#174). `run()` gave runc `timeout 60`, whose TERM runc passes to
  the container's first process, which ignores it: a container stuck in a
  call nobody answered held the suite to the sweep's 1800 s limit (#173's
  x86-64 node-agent job). It uses `timeout -k 10 60` and deletes a
  container that timed out.

## [1.37.0] - 2026-11-12 — macOS, through a Linux VM

- **macOS, through a Linux VM.** `varek vm` makes
  and runs a RHEL 9 aarch64 VM on a Mac with Apple silicon (vfkit, Apple's
  Virtualization framework), the project the one directory it shares;
  `varek run` on a Mac runs inside it under the Warden, with the same
  policies, decisions, records and audit as on Linux. The Warden reports
  1.37.0; the grammar stays 1.35. Planned as v1.30.0, then v1.33.0; it takes
  v1.37.0, and security operations moves to v1.38.0 (November 10, 2026).
  The Mac's checks, the full sweep inside the VM and the 24-hour soak
  passed on this code on an EC2 Mac, November 10 and 11, 2026. See
  `RELEASE-v1.37.0.md` and `docs/security/v1.30-macos.md`.
- **OpenShift: the node agent's first pod is no longer refused.** Helm
  creates a SecurityContextConstraints, a kind it does not know, after a
  DaemonSet, so the `varek` chart's own SCC for its node agent did not yet
  exist when the DaemonSet made its first pod: OpenShift refused that pod
  once ("unable to validate against any security context constraint")
  before the DaemonSet's retry was admitted, as both chart certification
  runs on OpenShift 4.22 showed. The SCC (now `varek-node-agent`, naming no
  one) is the `varek-crds` chart's, which is installed first and creates it
  on OpenShift; the `varek` chart, with `openshift.enabled=true`, grants its
  node agent's service account alone its use (the ClusterRole
  `RELEASE-node-scc`, bound in the release's namespace), which Helm creates
  before the DaemonSet. Upgrade `varek-crds` before `varek`, as before: the
  other way round, the node agent's pods are refused until `varek-crds` is
  upgraded too.
- `packaging/helm/certification/verify_on_openshift.sh --version` no longer
  stops at `cp: ... are the same file`: the chart `helm pull` puts in `--out`
  is used where it is instead of being copied onto itself.
- **Tests.** The sweep (`tests/v1340_sweep.sh`): a node run's suite that
  times out now keeps, for its own calls, each node agent's log and the
  containers' streams, with the processes then running
  (`node/SUITE.timeout/`), so a stalled case can be read after the run;
  before, they went with the run's directory unless `VAREK_SWEEP_KEEP` was
  set.
- **Tests.** `tests/test_v1260.sh` starts its DNS server and checks that it
  started: up to 30 s for it to be ready, another port if it exits first (a
  port in use), and a plain failure if it never starts. Each start waited
  5 s and carried on regardless, and the upstream section restarted the
  server on the port it had just killed. On the Mac's sweep inside the VM,
  the agent's lookups of the two names that needed the server failed
  (`EAI_AGAIN`), three checks about names; the suite passed when run again.
  A server that was not answering is the likely cause, and is now reported
  as that.

- **Release: each node image's own digest signed and verified.** Docker's
  containerd image store, now on GitHub's x86-64 runners, pushes one
  platform's image as an index of the image and its build's attestation.
  The index for both platforms lists the image, so the release's recursive
  signature covered the image, while the verify step checked that
  one-platform index and found no signature: v1.37.0's release run on
  87264bc stopped there, after the images and charts were published and
  signed, before `:1.37` and `:latest` moved. `platforms.py --image` gives
  the platform's image digest from such an index, and the release takes it
  for amd64 and arm64 before signing and verifying.

## [1.36.3] - 2026-11-04 — The container a connection names, confirmed

A security patch release of 1.36.2; the Warden reports 1.36.3 and decides
nothing differently, and the grammar stays 1.35. See `RELEASE-v1.36.3.md`
and `docs/security/v1.36.3-bundle-confirmation.md`.

- **Security (High).** Through 1.36.2 the node agent took a runtime
  connection's container id, bundle and annotations from the state as
  sent; since 1.36.0 a pod allowed a hostPath of the node agent's socket's
  directory, running as root, could have a process of its own supervised
  as another pod's container (its policy, stream identity, credentials and
  user token). The node agent now confirms, on every path, that the
  process is in that container's cgroup (and its pod's), that the bundle
  is that id's under the runtime's directory (`--node-bundle-root`; the
  chart gives the one under `node.state`), named through no link, and that
  the annotations it reads are the bundle's `config.json`'s; otherwise the
  connection is refused. Advisory GHSA-pcxh-jj4w-2jcc (High, 7.2),
  published with the release; its CVE has been requested.
- The admission webhook refuses a pod it serves that mounts the node
  agent's socket's directory, or one above it, as a hostPath
  (`-node-socket-dir`, which the chart sets).
- `test_v1340.sh` section 16 sends the impersonation through each way a
  runtime is taken, and a bundle outside the runtime's directory or named
  through a link, and annotations that are not the bundle's: each refused.
  The suite's containers run in cgroups and bundles of their own, and it
  needs cgroup v2. kind refuses a pod mounting the node's `/run`.
- The checks were measured first, report only, on the matrix and kind (18
  cells, 387 containers): they hold everywhere, crun's `container` leaf
  named, and add under 0.1 ms at the median.
- `varek-crds` cannot be a certified chart, as 1.36.2 said it could be:
  chart-verifier's `not-contains-crds` check, mandatory in the partner
  profile, flags a CustomResourceDefinition in a chart's `templates/` as
  well as in its `crds/`, and Red Hat's own run installs a chart with a
  service account confined to its test namespace, which cannot create
  cluster-scoped resources such as CRDs
  (openshift-helm-charts/charts#3624, withdrawn). `RELEASE-v1.36.2.md`,
  the README, the varek-crds README and the certification README say
  so; `verify_on_openshift.sh --crds-only` is removed. The chart's test,
  values schema and annotations stay.

## [1.36.2] - 2026-11-02 — The node key published again; a test for varek-crds

A patch release of 1.36.1; the Warden reports 1.36.2 and decides nothing
differently, and the grammar stays 1.35. The charts and both images are
1.36.2; the CRDs' schemas are 1.36.1's. See `RELEASE-v1.36.2.md`.

- The `varek-crds` chart has the `charts.openshift.io` annotations, a
  values schema, and a `helm test` that the API server serves the four
  kinds (the group's discovery document, read with the pod's own token: no
  role), in the varek chart's node image, run as restricted-v2 allows. Its
  only values are that image's. `v1340_kind.sh` runs its test. (Released
  as "ready for its own certification" with `verify_on_openshift.sh
  --crds-only`; corrected under Unreleased.)
- The six-minute soak trial in CI judged the node agent's memory from its
  first sample, which can come before the agents run: a supervisor then
  is its size at its start, and its steady size read as growth (PR #117's
  arm64 trial, 2.8 to 12.7 MB). A run of under three hours is now judged
  from a third into it; the 24-hour runs, from the first hour, as before
  (`soak_check.py`, `test_soak_v1340_check.py`).
- `v1340_kind.sh` waits up to 30 s for the CRI plugin to see the image it
  imported with `ctr` before saying it is not there: containerd's CRI
  image cache learns of it from an event, after the import returns (PR
  #117's containerd 2.3.7 cell).
- CI's preflight is 1.22.0, Red Hat's release binary checked by its SHA-256,
  the version 1.36.1's images were submitted with: Red Hat refuses results
  from 1.14.1, which CI ran (`container.yml`).
- The NRI plugin keeps reading the node's public key file and publishes a
  changed key as a new `VarekNodeKey`. Through 1.36.1 it published once and
  stopped, so a node agent that made a new key after the plugin read the old
  file left the new key unpublished, and its streams unverifiable with the
  cluster's list (`v1340_kind.sh`'s rebuild check on CRI-O 1.35, runc).
- `varek doctor` on a host with no settings: a WARN, naming `varek init`,
  where it was a FAIL (exit 1), since `varek run` works without them (the
  baseline). Settings that are there and do not load still fail. Found by
  the install guide's first run on RHEL 9.8.
- `docs/install/rhel9.md`: installing VAREK on RHEL 9 from a release's tag
  (EPEL 9 for libsodium, `make install BINDIR=/usr/bin`, `varek doctor`, a
  first run, a policy pack), run end to end on RHEL 9.8 (EC2, SELinux
  enforcing) from v1.36.1. That run corrected it: CodeReady Builder is not
  needed (and EPEL's `crb enable` does nothing on an RHUI image), `varek
  doctor` noted only the missing settings until `varek init`, `varek refusals`
  is root's, and the first run makes the log directory and the signing key.
  It names RHEL 9.8 on x86_64 as the minimum (Red Hat's Partner
  Acceleration Desk: a 9.8 certification carries to later 9.x releases;
  aarch64 is one of its own).

## [1.36.1] - 2026-11-01 — Packaged for Red Hat's certification

A patch release of 1.36.0; the Warden reports 1.36.1 and decides nothing
differently. Both images carry the labels Red Hat's container certification
asks for and the licenses in `/licenses`; CI runs preflight v1.14.1 on both
on every change (every check passing but `RunAsNonRoot`, by design: host-level
access Privileged); each base image is pinned by digest. The chart passes the
mandatory checks of chart-verifier's partner profile that need no cluster (10
pass, `signature-is-valid` skipped; the other two need OpenShift and Red Hat's
catalog): the CRDs are a chart of their own, `varek-crds`, installed first and
upgraded by `helm upgrade` (the `varek` chart refuses to install without
them); a values schema; a `helm test` of the admission webhook; the
`charts.openshift.io` annotations. The release workflow publishes and signs
both charts. `packaging/helm/certification/` holds the OpenShift values and
`verify_on_openshift.sh`, for the certification run. Upgrading from 1.36.0:
give the CRDs to the `varek-crds` release, install it, then upgrade the chart.
`RELEASE-v1.36.1.md`.

## [1.36.0] - 2026-10-31 — Kubernetes at parity, and the supported platforms

Every policy and plan that runs on a host now runs under the node agent on
Kubernetes, decided the same way; what cannot be carried into a pod from
outside is refused, never run with less. Credentials (`file:`, `vault:`
through Vault's Kubernetes auth, `aws-sm:` through IRSA, EKS Pod Identity
or the node's role), given to namespaces by a cluster-scoped
`VarekCredential`, the pod holding only a placeholder; sub-agents and
confined MCP servers, each in a group below the container's own; the
on-behalf-of chain, the user's token from a Secret the pod names and the
agent's SVID from the node's SPIRE agent; the dry run, flow policies and
trust bundles as `VarekPolicy` fields. The node image is one image for
amd64 and arm64. The audit reads a stream once in bounded memory (1,008,566
records in 31,960 kB at most, against 3.6 GB before), and the node agent
rotates each stream in signed segments. Each node signs with its own key,
published as its `VarekNodeKey` and checked by `varek_audit.py
--node-keys`. Every platform the README calls supported runs in CI: CRI-O
1.35 to 1.37 under runc and crun and containerd 2.2 and 2.3 on amd64 and
arm64, SELinux enforcing, and every host suite on Rocky Linux 9 (for RHEL 9) and Amazon
Linux 2023. Found in the ship gate's runs and fixed: a container whose
runtime was reaped, or read in a mount namespace of its own, is tied to
its process by its first call; a refused connection the proxy could not
read is recorded (`proxy_unreadable`); and a run's sub-agents are bounded
by those held at once, not by its launches (`subagent_ended`). 24 hours
each on Amazon EKS (amd64 and Graviton) and single-node OpenShift 4.22: every
turn done, each long agent's sub-agents launched 2,620 times, every probe
held, every stream audited. See [`RELEASE-v1.36.0.md`](./RELEASE-v1.36.0.md).

## [1.35.0] - 2026-10-26 — Agent frameworks: plans from the framework

A plan (the steps an agent says it will take) now comes from the agent's
framework, and a run can be held to it. `varek plan generate --from
FRAMEWORK PROJECT` writes the plan from what Amazon Bedrock AgentCore, IBM
watsonx Orchestrate, LangGraph, the OpenAI Agents SDK, or the Claude Agent
SDK and Claude Code already say of the agent; the adapter runs under the
Warden, the project read-only, no network, and the code adapters import
the agent in its own Python with each provider's key a placeholder. Plan
1.35 names MCP calls, sub-agents and credentials, and any step may be
decided under a confined subject (`as=`). `varek run --plan PLAN
--hold-to-plan` refuses a call the policy allows and no step covers
(`outside_plan`), for files, connections, launches, MCP calls and
credentials alike; the hold can only refuse. A policy line `require plan`
refuses a run not held to a plan. Under the node agent a pod names its plan
by annotation or a `VarekPlan`, checked at admission and held in the
container. The plan gate's records are chained and name the plan by its
SHA-256; `varek audit --plan`, the OCSF event and the CycloneDX evidence
carry it. A plan's `process_exec` step is decided as the launch is, and the
Warden builds for arm64. v1.11's condition was measured on 130 plans from
the frameworks' published examples: with plan 1.35 the plan gate cannot
meet it, and v1.11 stays a candidate. Not carried under the node agent yet:
`mcp_call`, `subagent` and `credential` steps (v1.36). 24 hours on a host (a DigitalOcean droplet, Ubuntu) with an OpenAI Agents SDK agent held to its generated plan under `require plan`: 1,439 turns, every one done; each of the 429 probes refused outside the plan, and nothing else refused but what every run refuses; the stream audited and its 31,711 OCSF events valid; memory flat. See
[`RELEASE-v1.35.0.md`](./RELEASE-v1.35.0.md).

## [1.34.0] - 2026-10-24 — Kubernetes: a node agent and a Helm chart

The Warden supervises a pod's containers from outside them, so the agent's
pod passes Pod Security's "restricted" level. A node agent on each node
(`warden POLICY_DIR --node-agent`, a DaemonSet) receives each supervised
container's seccomp notifications through `linux.seccomp.listenerPath`
and decides its calls as on a host, one supervisor, policy and signed,
anchored stream per container. An NRI plugin (`varek-nri`; containerd 2.2
or later, CRI-O 1.35 or later) sets the Warden's filter, written by the
Warden itself (`--oci-filter`), puts the launcher `varek-init` first in the
command to apply the launch set with Landlock, and makes writable mounts
noexec; a container it cannot carry is refused, and one it does not adjust
keeps VAREK's unsupervised profile and does not start. The pod's network,
stub resolver and egress proxy work in the pod's namespace. `VarekPolicy`
resources, an admission webhook, an exporter of each stream as OCSF, and a
signed Helm chart (`oci://ghcr.io/kwdoug63/charts/varek`) with an SCC for
OpenShift. On a runtime whose NRI is before v0.12 no seccomp rule carries
an errno (NRI v0.11 crashed CRI-O 1.35); under SELinux the dialed socket
has the agent's context. Not carried in pods yet: credentials, sub-agents,
confined MCP servers, `require on-behalf-of`, plans and the dry run. No
policy line changes; the grammar stays 1.31. 24 hours each on Amazon EKS
(containerd 2.3.5) and single-node OpenShift 4.22 (CRI-O 1.35.9, SELinux
enforcing): every probe held, every stream audited.
`RELEASE-v1.34.0.md`.

## [1.32.1] - 2026-10-19 — Rootless Podman without `--systemd=always`

A patch release of 1.32.0. In a user namespace (rootless Podman) the Warden
bind-remounts the container's read-only cgroup filesystem read-write in its
own mount namespace, as it does elsewhere, where 1.32.0 refused to start and
named `--systemd=always`; measured on rootless Podman 5.8.2 after 1.32's
second review. Refused, naming that flag, only where the kernel refuses the
remount, or, where the container's group is not delegated to its user, at
`--check-startup` as at a run, naming the delegation. `varek doctor` and
`varek run` no longer fail a rootless container whose cgroup filesystem is
read-only; their mount test also checks that groups can be made.
`make test-v1321`; the rootless sweep, 32 of 32 without `--systemd=always`
(`--systemd` adds it).
`RELEASE-v1.32.1.md`.

## [1.32.0] - 2026-10-19 — Containers: an official image, Docker and Podman

VAREK's image, `ghcr.io/kwdoug63/varek`: the Warden, its helpers and the
`varek` command on Red Hat's UBI 9 minimal, the entrypoint `varek run --`, so
the agent is the Warden's child in namespaces it makes inside the container,
as on a host. A published, minimal set of settings, never `--privileged`:
`--cap-drop ALL` and ten capabilities, each with its reason and shown needed,
`--cgroupns=private`, the runtime's default seccomp profile; an AppArmor
profile (`docker-default` with the Warden's three kinds of mount) and an
SELinux module (`container_init_t` and four rules); rootless Podman with
`--systemd=always`. The Warden bind-remounts a container's read-only cgroup
filesystem read-write in its own mount namespace, so sub-agents and confined
MCP servers run in a container, and, without the kernel's process events (in
a container), tells a sub-agent of its launcher's image by its memory layout,
so a Python agent can launch a Python MCP server confined. `varek doctor`
checks each setting and names the flag that grants a missing one; `varek run`
refuses a container that cannot carry the run. Each release tag builds,
checks, signs (cosign, keyless) and attests (a CycloneDX SBOM) the image.
Every suite passes inside the container on Docker with AppArmor and rootful
and rootless Podman with SELinux; the shared 24-hour soak passed inside a
container under the documented settings. The Warden reports 1.32.0; the
grammar stays 1.31. Reviewed by AI review agents. See `RELEASE-v1.32.0.md`.

## [1.31.1] - 2026-10-17 — Calls glibc and bash make

A patch release of v1.31.0. The Warden admits, under every policy, four
system calls glibc and bash make that it refused: `epoll_wait(2)` and
`epoll_create(2)` (x86_64), without which Python's `select.epoll` and
asyncio's default event loop failed with EPERM; `pipe(2)`, which glibc
before 2.37 (RHEL 9) calls for `pipe()`, without which a shell's command
substitution failed; and `getpgrp(2)` under a policy before 1.29, without
which bash did not start. Each does what an admitted call does or reports
the caller's own process group. `make test-v1311` checks them (9 of its
11 checks fail on v1.31.0); the shared 24-hour soak passed on this build.
The Warden reports 1.31.1; the grammar stays 1.31. See
`RELEASE-v1.31.1.md`.

## [1.31.0] - 2026-10-16 — MCP servers confined, MCP calls decided, and an OCSF export

Under `require warden 1.31`: `mcp server NAME exec PATH [sha256=HEX]`
declares an MCP server; when the agent launches it, it runs as a confined
sub-agent, and every call it and its children make is decided against the
rules written `for=NAME` and no others, each certificate naming its
subject. Under `proxy inspect`, `allow|deny mcp URL METHOD [NAME]` decides
each JSON-RPC call to a remote MCP server by method and tool, resource or
prompt name, after a strict parse of the whole body, before anything is
sent, and records it (`net.mcp`). A credential with `audience=URL` is an
MCP token, checked at fetch and released only into calls to its own
server; the bearer token the agent sends itself is checked on every MCP
call; `trust mcp-resource` finds a user's issuer through a server's
protected resource metadata. `varek export --format ocsf` writes every
record as an OCSF 1.9.0 event, `--follow` live and `--verify` against the
stream. The audit and the tools cover servers, MCP calls and tokens
(`varek refusals --for`, `varek policy suggest --for`, `varek run --mcp`).
The rule cap is 512. The Agent Baseline mapping
(`docs/standards/agent-baseline.md`) is published with it. Reviewed by six
AI review agents (not a human or third-party review); the shared 24-hour
soak with v1.28.1 and v1.29.0 passed on the reviewed build. Known limit:
on x86_64 the Warden refuses `epoll_wait(2)` and `epoll_create(2)`, so
asyncio's default event loop fails (fixed in v1.31.1). The Warden reports
1.31.0. See `RELEASE-v1.31.0.md` and `docs/security/v1.31-standards.md`.

## [1.29.0] - 2026-10-16 — Run an agent with nothing set up first

`sudo varek run -- <agent>` runs an agent under the Warden with nothing set
up first: it writes a baseline policy for the working directory with a
profile for the agent (Claude Code, the Codex CLI, the Gemini CLI, Aider,
Python or Node.js, each built from a dry run of the real agent), and under
`require warden 1.29` the Warden opens and changes files as the agent's own
user, so the kernel's permissions hold as well as the policy, and decides
unlink, rmdir, mkdir, rename, chmod, utimes, truncate and chdir by name.
`--dry-run` decides and records every call and lets through what the
policy refuses, recorded `"enforced":false`; the hard-denied calls, the
protected objects, Unix-socket connects and a revocation still refuse.
`varek refusals --not-enforced` lists what the policy would have refused. `varek policy suggest` drafts a policy from a run's
refusals: exact rules, each re-decided, with anything risky commented out
for a person to review. `varek_audit.py` checks the baseline, the
profiles and a dry run's records, and reports a dry run as `VERIFIED: DRY
RUN, NOT ENFORCED`. The launch set is hashed with OpenSSL's libcrypto.
`varek run`, `status`, `refusals`, `export` and `policy suggest` read a
stream as they go. Reviewed for correctness (GCC's analyzer, ASan and
UBSan) and by AI review agents (not a human or third-party review); the
shared 24-hour soak with v1.28.1 and v1.31.0 passed on the reviewed build.
Known limit: on x86_64 the Warden refuses `epoll_wait(2)` and
`epoll_create(2)`, so asyncio's default event loop fails (fixed in
v1.31.1). The Warden reports 1.29.0. See `RELEASE-v1.29.0.md` and
`docs/security/v1.29-varek-run.md`.

## [1.28.1] - 2026-10-15 — Who each decision was for

After `require warden 1.28`, `trust issuer URL audience AUD [jwks URL]`
names an identity provider and `--on-behalf-of FILE` gives the run the
user's token (a JWT, possibly from an OAuth 2.0 token exchange):
`warden-secrets` verifies its signature against the issuer's keys fetched
over verified HTTPS (RS256, PS256, ES256 or EdDSA; `none` and HMAC
refused), its issuer, audience and times, and its `act` chain, and only the
verified claims reach the Warden. `trust spiffe DOMAIN bundle PATH` and
`--agent-svid FILE` verify the agent's X.509-SVID; `require on-behalf-of`
refuses a run with no verified user. `subagent=NAME` on an `allow exec`
rule makes the program it launches a sub-agent: the Warden gives it a
control group (cgroup v2) of its own at its launch and attributes every
call by its process's group, so a sub-agent's calls, and those of
everything it starts, count as its own whatever it says about itself.
Every decision record carries `obo` and `run_start` the verified chain and
the operator; when the user's token expires the run is revoked (or, with
`--on-behalf-of-expiry record`, recorded). `varek_audit.py` checks every
record's chain against the launches and the policy; `varek runs`, `varek
refusals --subagent/--user`, `varek policy show`, `varek doctor`, the
preflight, the CycloneDX export and `varek bench --subagents` cover it. The
chain is recorded, not enforced: no rule depends on it. `vault_ca` and
`aws_ca` must be root-owned and not writable by others. The two faults the
shared soak's trial found are fixed here too. The Warden reports version
1.28.1; the grammar stays 1.28.

Reviewed by AI review agents (not a human or third-party review); the
shared 24-hour soak (with v1.29.0 and v1.31.0) passed on a 2 GB host: an
agent acting for a verified user, 1,291 tasks, each nested sub-agent's
calls attributed to it, 144 probes held, the run revoked when the token
expired. See `RELEASE-v1.28.1.md` for the tests, latency, the review's
findings, compatibility and known limits, and
`docs/security/v1.28.1-delegation-chain.md` for the design.

## [1.28.0] - 2026-10-15 — The agent holds only placeholders

After `require warden 1.28`, `credential NAME from STORE:REF` names a
credential in a file, HashiCorp Vault (KV, or a leased secret it renews)
or AWS Secrets Manager. A separate helper, `warden-secrets` (its own
binary, recorded by hash, running as its own user), fetches each at
startup and hands the values to the egress proxy, never to the Warden. The
agent gets a placeholder in `VAREK_CRED_<NAME>`. In inspecting mode, on a
request an `allow request ... credential=NAME header=HEADER[:SCHEME]` rule
decides SATISFIED (an `https://` rule only), the proxy puts the value in
place of the placeholder in that header, and refuses the request
(`credential_refused`) if the header does not hold exactly the
placeholder; a placeholder anywhere else is sent as it is. `varek revoke
<run>` makes every later call of the run UNSATISFIED, has the proxy clear
every value and close every connection, and revokes the run's Vault
leases. `run_start` records each credential's store, version and
placeholder's SHA-256, never a value; `varek_audit.py` checks every
request that carried one against its rule, each refused swap and the
revocation; `varek refusals`, `varek policy show`, the CycloneDX export,
`warden --check-credentials`, `varek doctor`, the preflight and `varek
bench --proxy` cover it. Two faults the shared soak's trial found are
fixed: a checkpoint is written before a record that would pass
`checkpoint_every` (a burst of proxy reports could put more between two
signatures, failing the audit), and the audit knows a launch refused
after a revocation. The Warden reports version 1.28.0.

Reviewed by AI review agents (not a human or third-party review); a
24-hour soak on a 1 GB host passed: 1,291 calls with a credential, each
value only where its rule names it, 144 probes held, 2,150 lease renewals,
the revocation honored. See `RELEASE-v1.28.0.md` for the tests, latency,
the review's findings, compatibility and known limits, and
`docs/security/v1.28-credential-release.md` for the design.

## [1.27.2] - 2026-10-16 — Checkpoints within their bound

A patch release of v1.27.1 with one fix, to the signed verdict stream.
The Warden wrote checkpoints only between notifications, but one pass over
the egress proxy's reports (a burst of requests) can write several
records, so a signed stream could hold more than `checkpoint_every`
decision records between two signatures and fail its own audit
("checkpoints were removed"). A checkpoint is now written before any
decision record that would pass the bound. Signed runs with the
inspecting proxy, v1.26.1 to v1.27.1, were affected; decisions and their
enforcement never were. `make test-v1272` checks it (a signed run of 640
requests in bursts of 32); a 24-hour signed soak on a 1 GB host passed.
The Warden reports 1.27.2; the grammar stays 1.27. See
`RELEASE-v1.27.2.md`.

## [1.27.1] - 2026-10-12 — Nothing written during the run is mapped executable

Under `require warden 1.27`, every directory the policy lets the agent
write (a path rule whose flag clause admits writes) is mounted `noexec` in
the Warden's own private mount namespace, made before any helper or the
agent starts, with every mount beneath it, and each confirmed. The Warden
opens every file it hands the agent, so a file there can be neither
launched nor mapped executable (`mmap` with `PROT_EXEC`: `EPERM`;
`mprotect` adding it: `EACCES`): a library the agent writes cannot be
loaded into an allowed program. A descriptor for a path under a listed
directory that does not come through a `noexec` mount is refused. A
writable rule no directory bounds, a writable `/`, the agent's program,
its interpreter or a loader under a writable directory, and an inherited
descriptor open for reading on a file there refuse the start.
`--writable-exec` turns the mounts off for a run (recorded, noted by the
audit). Anonymous executable memory is unchanged. `run_start` records each
directory, its policy line and its rule's directory; `varek_audit.py`
checks each against the policy, every writable rule against the list and
every recorded write against it; `vdp_cert_check` gains a `matches` mode;
`varek policy show`, `varek doctor`, the preflight and the CycloneDX export
cover it. The Warden reports version 1.27.1; the grammar stays 1.27.

Reviewed by AI review agents (not a human or third-party review); a
24-hour soak on a 1 GB host passed, every library the agent wrote refused.
The README's headline and the repository's description now read
"Kernel-enforced, proof-checked authorization for what an AI agent's
process actually does." See `RELEASE-v1.27.1.md` for the tests, latency,
the review's findings, compatibility and known limits, and
`docs/security/v1.27.1-writable-noexec.md` for the design.

## [1.27.0] - 2026-10-11 — Decided program launches

With `require warden 1.27`, `allow exec` rules take effect for every launch
after the agent's own. At startup the Warden expands them to the files they
admit (an exact path, a prefix or a glob; each dynamic program's loader; a
deny on a file's own path keeps it out), records each file's device, inode
and SHA-256 in `run_start`, and runs the agent in a Landlock domain that
lets it launch those files and no others. Each launch is decided on its name
by the SMT decision procedure, certified, and recorded; before the Warden
answers any call of a launched process it checks the process runs a program
it decided to run, and kills it otherwise. Without Landlock, launches stay
refused. With the opt-in, `access(X_OK)`, lookups under missing directories
and opens of missing files are answered as a compile needs; gcc compiles
and links under the Warden. `vfork`, `dup2` and `kill` (a positive pid) are
admitted; `memfd_create` stays refused. The audit, `varek refusals`, the
CycloneDX export, `varek doctor`, the preflight, `varek policy show` and
`varek bench --launches` cover it. The Warden reports version 1.27.0.

Reviewed by AI review agents (not a human or third-party review; three of
the five were stopped partway by a safety classifier); a 24-hour soak on a
1 GB host passed, and a trial of the reviewed build. Shared libraries are
not decided (planned for v1.27.1). See `RELEASE-v1.27.0.md` for the tests,
latency, the review's findings, compatibility and known limits, and
`docs/security/v1.27-program-launches.md` for the design.

## [1.26.1] - 2026-10-10 — The egress proxy, inspecting mode

With `proxy inspect`, the proxy (now its own binary, `warden-proxy`, loaded
into a sealed memfd and hashed in `run_start`) verifies each server,
terminates the agent's TLS with a CA made for the run and name-constrained
to the policy's names, and reports every request; the Warden decides its
method, path and query against `allow|deny request METHOD URL [max_body=N]`
rules with the SMT decision procedure and certifies it before a byte of it
is sent. Requests a server could read as another path are refused, bodies
are bounded by `max_body` and recorded by length and SHA-256, and
`proxy passthrough host` keeps pinned clients in SNI mode. Every request is
a chained record the audit checks; `varek refusals`, the CycloneDX export
and `varek bench --proxy` cover it. The Warden reports version 1.26.1.

Reviewed by AI review agents (not a human or third-party review); a 24-hour
soak in inspecting mode against three CDNs passed. See `RELEASE-v1.26.1.md`
for the grammar, tests, latency, the review's findings, compatibility and
known limits, and `docs/security/v1.26.1-inspecting-mode.md` for the design.

## [1.26.0] - 2026-10-09 — The egress proxy, SNI mode

With `proxy on` (after `require warden 1.26`), connects on the proxied ports
(80 and 443, or `proxy ports`) are decided on the name the client asks for,
the TLS SNI or the HTTP `Host`, read by a separate, unprivileged proxy; the
Warden decides that name with the SMT decision procedure, certifies it,
dials only an address the name resolves to and passes the socket to the
proxy to relay. Names allowed only on proxied ports get synthetic
addresses, so the agent sends no DNS for them. Plain HTTP is checked request
by request; Encrypted Client Hello and QUIC on proxied ports are refused.
`proxy upstream http://HOST:PORT` chains to a customer's egress proxy. Every
hand-off, decision and close is a chained record the audit checks. The
Warden reports version 1.26.0.

Reviewed by four AI review agents (not a human or third-party review); a
24-hour soak against three CDNs passed. See `RELEASE-v1.26.0.md` for the
grammar, tests, latency, the review's findings, compatibility and known
limits, and `docs/security/v1.26-egress-proxy.md` for the design.

v1.26.0 builds on the v1.24.0 and v1.25.0 releases below.

## [1.25.0] - 2026-10-07 — Wildcard host names, opt-in

A policy can allow every name under a domain
(`allow host *.example.com:443 acknowledge=dns-channel`); the agent's lookups
go to the Warden's stub resolver, bounded and recorded. See
`RELEASE-v1.25.0.md`. The Warden reports version 1.25.0.

### Added
- Wildcard host names, opt-in
  (`docs/security/v1.25-wildcard-host-names.md`):
  - Policy grammar: `allow host *.example.com[:port] acknowledge=dns-channel`
    after `require warden 1.25`, in the decision procedure, the certificate
    checker and the cross-check oracle. Every wildcard allow rule must carry
    `acknowledge=dns-channel`, so the policy itself shows that the agent's
    lookups under it leave the host; without it the policy is refused. A
    wildcard is held as a glob (`?*.example.com:443`), so it is decided,
    certified and fuzzed like any glob. The policy-grammar version is 1.25.
  - An allow wildcard over a shared domain is refused at load: a public suffix
    (`*.com`), an entry of the Public Suffix List's private section or under
    one (`*.s3.amazonaws.com`), or the VAREK list (`*.my.salesforce.com`). The
    lists are pinned in `varek/v1_4/data/` (the Public Suffix List is MPL-2.0);
    their SHA-256 goes in `run_start`; lint and the Warden name the entry.
    The VAREK list holds 56 domains, among them blog and newsletter hosts
    (`wordpress.com`, `substack.com`), sign-up tenants (`slack.com`,
    `okta.com`, `auth0.com`) and accounts anyone can open (`vault.azure.net`,
    `firebaseio.com`). A suffix with an entry under it is refused too
    (`*.salesforce.com` covers `my.salesforce.com`). The lists are pinned:
    lists in `data/` that are not the release's stop the Warden.
  - The stub resolver (`warden_stub.inc.c`): with a wildcard allow rule, the
    agent's `resolv.conf` view names `127.53.53.53`, a UDP and TCP stub the
    Warden binds in the agent's own network namespace, and `nsswitch.conf`
    says `hosts: files dns`. A connect to it is made by the Warden on the
    agent's own socket, and a musl-style `sendto` is relayed; both are
    `dns_stub` records, and every other port-53 connect stays refused. A
    name no allow rule can reach gets NXDOMAIN at once and sends nothing
    upstream. A name a wildcard matches is looked up by the resolver helper
    when asked (a `resolution` record with `"dynamic":true`) and expires
    when its TTL passes with no new question. Connects are decided on the
    name, as in v1.24. `run_start` names the stub (`dns_stub`), and
    `varek_audit.py` accepts `dns_stub` records only to it. Two more empty
    views, `/etc/netsvc.conf` and `/etc/svc.conf`, keep c-ares (Node's
    `dns.resolve*`) from discarding its configuration.
  - Budgets on the name channel: `allow host *.example.com:443 names=64
    rate=10 acknowledge=dns-channel` (defaults 256 new names a run and 30 a minute, and at most 63
    bytes before the suffix), parsed by all three parsers. A new name past a
    budget gets NXDOMAIN and is not looked up (`wildcard_budget`). Every
    question to the stub is a chained `dns_question` record, and `run_start`
    lists the budgets. `varek_audit.py` checks the budgets against the
    policy file, every charge against them, and that every name looked up on
    demand was asked for. `varek refusals` lists budget refusals;
    `varek policy show` shows each rule's budgets.
  - Many names on one address: a connect is decided over every name its
    address belongs to, with no limit (through v1.24 one past 15 was refused,
    `too_many_names`, which per-tenant names behind one CDN address reach at
    once). Past 15 the record carries `candidates_n` and
    `candidates_sha256`, and `varek_audit.py` rebuilds the candidates from
    the resolution records. A name looked up on demand whose TTL passes
    unasked writes a `resolution` record (`"a":"retired"`). Without it, the
    audit refused a later connect to that address under another name.
  - Tests: `make test-v1250`. As root it runs Python, curl, Node
    (`dns.lookup` and `dns.resolve4`), Go, Java and a static musl client
    through the stub, and a DNS-tunnel style client against the budgets.
    Against the previous build, 21 of the 31 stub checks fail without the
    stub, and 22 of the budget and budget-grammar checks fail.
    The whole suite now runs 161 checks and fails 129 of them against the
    v1.24.0 Warden, parsers and audit.
  - The review's findings, all fixed (four AI review agents, separate from
    the session that wrote the code; not a human or third-party review):
    wildcards over parents of shared domains, unpinned lists and missing
    entries; re-asked names uncharged (every upstream lookup now counts
    against `rate=`); a stub connect that could stall the Warden; grace an
    agent could use to fail an honest audit (the Warden records
    `grace_end`); and forged streams the audit accepted (a connect forged as
    a stub connect, a denied name shown answered, a hidden question, a moved
    rate window, a dropped answer, quadratic work, a bare CR, crashes). See
    `RELEASE-v1.25.0.md`, "Found in review".
  - The Warden reports `1.25.0` in `run_start`, and the policy grammar as
    v1.25.
  - `make latency-v1250` (`tests/latency_v1250.sh`): lookups through the stub
    and connects decided over 1 and 40 names on one address; results in
    `varek/v1_4/tests/latency_v1.25.0.txt`. A name in the table is answered in
    about 50 µs; deciding over 41 candidates costs about 1 to 2 µs a name.
  - The 24-hour soak against Wikipedia (40 names on one address): 1,440 of
    1,440 fetches, 0 refused connects, 2,880 questions all recorded, 0 budget
    refusals, 40 of 256 names and at most 2 a minute of 30. Its audit failed
    3 connects decided within 1 ms of a grace ending, from rounding the
    soak's older audit did not allow for; the stream passes the audit as of
    9858835, and the Warden now records each end of grace.
  - `RELEASE-v1.25.0.md`: the release notes. A 3-minute trial of the soak on
    the released Warden passed.

## [1.24.0] - 2026-10-07 — Host names without agent DNS

A policy can name hosts; the Warden resolves them itself and the agent sends
no DNS. See `RELEASE-v1.24.0.md`. The Warden reports version 1.24.0.

### Added
- Host names without agent DNS
  (`docs/security/v1.21-stage2-host-names.md`):
  - Policy grammar: `allow host api.example.com[:port]` and `deny host <name>`
    after `require warden 1.24`, in the decision procedure, the certificate
    checker and the cross-check oracle; malformed names, wildcards (v1.25) and
    a `require warden 1.24` after a host name are refused at load. Without the
    directive a name keeps its v1.21 meaning. The policy-grammar version is
    1.24.
  - The resolution table (`warden_resolve.c`): the Warden resolves every
    allowed name before the agent runs and refreshes each at its TTL (clamped,
    `--dns-ttl-min` / `--dns-ttl-max`) in a resolver helper process, keeps a
    dropped address for a grace period (`--dns-grace-max`), and writes each
    result as a chained `resolution` record. `--check-startup` reports names
    that do not resolve.
  - Sections 3 and 4 (`warden_names.inc.c`): while the policy has a host name
    rule, the agent's opens of `/etc/hosts`, `/etc/resolv.conf`,
    `/etc/nsswitch.conf` and `/etc/host.conf` get the Warden's views (only the
    allowed names, IPv4 first; no reachable nameserver; `hosts: files`;
    `multi on`, so glibc returns every address of a name), every connect to port 53 is refused,
    and a connect is decided on its address and the names that resolved to it
    (the first rule over all of them decides; the checker confirms no earlier
    rule holds on another). Records carry `dialed`, `candidates` and the table
    generation; `varek_audit.py` checks views, the name-to-address binding
    against the resolution records, and earlier rules. The plan gate decides
    `net_connect <name>:<port>` steps on the name.
  - The legacy `open(2)` is mediated, as `openat(AT_FDCWD, ...)`: a static
    musl program never calls `openat`, so through v1.23 a musl agent could
    open no file. The `resolv.conf` view says `timeout:0`, so musl, which
    queries its nameserver after `/etc/hosts`, gives up at once.
  - Tests: `make test-v1240` (grammar in both parsers, the table against a
    local test DNS server, and as root the Warden with Python, curl, Node, a
    static musl client, Go and Java as the agent); CI runs it. It fails 104
    of its 113 checks against v1.23.1.
  - The review's findings, all fixed. The review was done by four AI review
    agents (Claude), separate from the session that wrote the code; it was
    not a human or third-party review. See `RELEASE-v1.24.0.md`, "Found in
    review", and section 5 of `make test-v1240`.
    - `varek_audit.py` refused none of five forgeries. It now:
      - requires the candidate fields on every connect when the policy file
        has name rules;
      - counts names held in grace;
      - requires the Warden's spelling of addresses and ports;
      - checks the table generation;
      - asks the policy about view paths;
      - fails cleanly on malformed fields.
    - A name's answer no longer reaches loopback, link-local, unspecified or
      multicast addresses (`special_address`; only numeric rules do). From
      the v1.25 review: nor cloud metadata addresses outside link-local
      (`100.100.100.200`, `fd00:ec2::254`), `::/96`, or NAT64 forms of a
      special IPv4 address.
    - From the v1.25 review: `varek_cyclonedx.py` refused every stream in
      which a view was answered without a path rule (UNKNOWN, then ALLOW);
      views are now reported apart from the decisions.
    - Writable opens of the resolver files are refused (`view_write_refused`).
    - An oversized TCP answer is a failed lookup, not parsed past the buffer.
      Startup lookups go through the resolver helper.
    - Deny rules' names are resolved, so they hold. A v4-mapped AAAA answer
      binds its IPv4 address.
    - Grace after a failed refresh keeps the last TTL. A full helper queue no
      longer spins the CPU. `run_start` says `1.24.0`.
    - The tests resolve names to the machine's own address, not loopback.
  - `tests/soak_v1240/`: the 24-hour soak test against Fastly-, Cloudflare-
    and CloudFront-hosted APIs (`soak.sh`, an agent, and a checker for the
    design's section 5), to run on a host with outbound HTTPS. The first
    24-hour run on a DigitalOcean droplet had 4 failed fetches, and they were
    the Warden's: without a `host.conf` view, glibc gave the agent only the
    first hosts line, an IPv6 address after a rotation, on an IPv4-only host.
    Fixed, and `make test-v1240` recreates the failure. The second 24-hour
    run passed: 4,320 of 4,320 fetches, 0 refused connects, 2,034 answer
    changes for `aws.amazon.com`, and the audit PASS on 114,279 records.
  - `RELEASE-v1.24.0.md`: the release notes, with the soak results, the
    latency figures and the review findings. A 3-minute trial on the
    released Warden passed.
- `docs/security/v1.27-program-launches.md`: the design for decided program
  launches (a Landlock execute ruleset built from the policy's `allow exec`
  rules, the Warden deciding and recording each launch, an identity check
  after it). Its version, v1.27.0 or v1.25.0, depends on whether the first
  buyers' agents are API-calling or coding agents.
- Network roadmap designs: `docs/security/v1.25-wildcard-host-names.md`
  (opt-in wildcard host names, v1.25.0) and `docs/security/v1.26-egress-proxy.md`
  (the egress proxy, v1.26.0, previously "v1.21 stage 3"). The v1.24.0 host-name
  plan, README roadmap and threat model point to them.

### Changed
- Deployment guide: the listing now offers m7i-flex.large and c7i-flex.large;
  sizing, prerequisites and the launch steps say so, and that only the listed
  types launch. Troubleshooting covers the Free plan (which cannot launch AWS
  Marketplace AMIs) and an instance type the listing does not offer.

## [1.23.1] - 2026-10-04 — Enterprise license check fix

The VAREK Enterprise AMI for AWS Marketplace, rebuilt with the fixes below.
The Warden's decisions are unchanged from v1.23.0; it reports version 1.23.1.

### Added
- `docs/aws-deployment-guide.md`: deployment guide for VAREK Enterprise on AWS
  (architecture, IAM, keys, data and network, costs, sizing, deployment, health
  checks, backup and recovery, key rotation, upgrades, fault handling, support),
  with an index to the AWS Foundational Technical Review requirements, and its
  architecture diagram, `docs/images/aws-deployment-architecture.svg`.

### Fixed
- VAREK Enterprise license check (`tools/varek_license.py`): it asked License
  Manager for each contract dimension with `Unit=None`, which License Manager
  refuses, because AWS Marketplace issues contract dimensions as Count
  entitlements (MaxCount 1). On the 1.23.0 AMI a subscriber could therefore not
  select the HIPAA or SOC 2 pack. The checkout now asks for `Value=1,Unit=Count`
  and returns the unit at once with `CheckInLicense`, so the next check (another
  `varek run --policy`, or another instance) is not refused while a provisional
  checkout holds it for up to an hour. If the check-in is refused, `varek
  license` says so. Found by an end-to-end test with a private offer to a second
  AWS account; the tests' stand-in for License Manager now behaves as the real
  one did.
- `iam/instance-license-policy.json` adds `license-manager:CheckInLicense`;
  `varek license`, the packaging README and the deployment guide say so, and the
  guide's troubleshooting covers a held entitlement, License Manager's service
  role and the 1.23.0 issue.
- `tools/systemd/varek-anchor-forward.service` ran the forwarder from
  `/opt/varek/varek/v1_4/tools/`, a source-checkout path. It now uses
  `/opt/varek/tools/varek_anchor_forward.py`, where `make install` and the VAREK
  Enterprise AMI put it, so the unit works as copied. The deployment guide's
  workaround is now needed only on 1.23.0 images.

### Changed
- The five VAREK Core packs (cybersecurity, finance, healthcare, national-defense,
  utility) allow `/usr/share/` read-only: shared operating-system data such as time
  zones and locale. Before, an agent's interpreter was refused these reads (UNKNOWN)
  on startup. The packs' key, certificate, `.env` and `.ssh` denials still come first,
  and `/etc/` stays denied. Each Core pack has one more rule (healthcare: 34).

## [1.23.0] - 2026-10-04 — VAREK Enterprise on AWS Marketplace

The packaging and the license check below are in the source from v1.22.0 on;
they take effect only on the VAREK Enterprise AMI, whose first published image
is v1.23.0. The Warden's decisions are unchanged from v1.22.0; the Warden now
reports version 1.23.0 so `varek version`, the AMI name and the listing agree.

### Added
- `varek/v1_4/packaging/aws-marketplace/`: Packer build of the VAREK
  Enterprise AMI (Amazon Linux 2023, x86_64, us-east-1). `install.sh` patches
  the base image, builds and installs the runtime, adds the Enterprise packs
  (supplied from outside the repository), removes the compiler and proves the
  installed image with a real run, audit and signed export. `harden.sh` makes
  the image meet the AWS Marketplace AMI policy (key-only SSH, no root login,
  no passwords, no authorized_keys, host keys or private keys) and removes the
  build instance's identity. `build.sh` checks the inputs and runs Packer.
- `tools/varek_license.py` and `varek license`: on the AMI, choosing an
  Enterprise policy pack checks the buyer's contract with AWS License Manager
  (`CheckoutLicense`, highest tier first). Without an entitlement the command
  explains and lists the VAREK Core packs; the Warden and the Core packs never
  depend on the license. `varek policy list` marks Enterprise packs and
  `varek doctor` reports the license. Off the AMI nothing is checked.
- `tests/test_varek_license.py` (in `make test-cli`), using a stand-in `aws`.

---

## [Unreleased] — the v1.10 / v1.11 verification program (continuing)

The program: **shrink the UNKNOWN region without weakening soundness.** Every
item moves cases out of UNKNOWN into a provable SATISFIED or UNSATISFIED, and is
admitted only under a soundness obligation that forbids it from ever turning a
genuinely unsafe action into SATISFIED. "v1.10" and "v1.11" name the program;
its first release shipped as **v1.13.0** (below) so version numbers keep
increasing. Shipped in v1.13.0: the SMT decision procedure in the enforcement
path, the bitvector flag fragment, the prefix/equality part of the bounded
string fragment, and the verdict-distribution harness (synthetic seed corpus).
Shipped in v1.14.0: the rest of the bounded string fragment (suffix, contains
and glob matchers, with exact load-time reachability). Shipped in v1.15.0:
certificates for every authorization, checked in-line by an independent
checker. v1.16.0 (outside the program) protects the verdict stream against its
holder and bounds the cost of one decision. v1.17.0 and v1.18.0 are also outside
the program: v1.17.0 protects the Warden's own files and drops the agent's root
privileges, and v1.18.0 fixes where the public claims and the code disagreed
(the plan gate's data-flow check, breaker and signed BOM export); v1.19.0 adds
a refusal limit per session to the breaker, v1.20.0 fields on plan steps, and
v1.21.0 decided connections (v1.21.1 open flags on plan steps). None of them changes the verification program. Still planned: a customer-derived corpus and measured baseline, a
formally verified checker, and the v1.11 sequence fragment (issues #21–#25).

### Planned — v1.10 program (status as of v1.21.1; unchanged since v1.16.0)

- **Verdict-distribution harness.** Measurement and regression gating over a
  corpus of realistic agent action-graphs. Reports the four-cell outcome
  (SATISFIED/UNSATISFIED/UNKNOWN against ground-truth SAFE/UNSAFE), the
  safe-action clear rate, and a hard `unsafe_satisfied == 0` gate. Ground truth
  is the customer-authored policy; adversarial near-miss labels come from an
  independent oracle, never from SAI. Built first; a measured baseline is itself
  a shippable milestone.
- **Bitvector flag/argument fragment.** Decidable QF_BV reasoning over syscall
  flag/argument bits, aligned with the Warden kernel layer.
  Soundness obligation: ABI-faithful width/signedness, plus a
  conservative-mask rule (bits outside the policy's mask force UNKNOWN, never a
  silent SATISFIED). Lowest audit cost; lands first to prove the loop end to end.
- **Bounded string fragment.** *(Shipped: prefix/equality in v1.13.0;
  suffix, contains and globs — the fixed regular family chosen for the "fixed
  regex set" — in v1.14.0.)* A deliberately restricted, length-bounded string
  fragment (prefix/suffix/contains and membership in a fixed regex set) so the
  verifier can prove path-prefix and host-allowlist predicates instead of
  refusing them. The expected headline reduction in over-refusal. Soundness
  obligation: encoding faithfulness plus a length-guard (over-length strings
  escape to UNKNOWN; never truncate-then-check). No new decision procedure — the
  fragment lowers into procedures already in scope.

### Candidate — v1.11

- **Bounded sequence fragment.** Element-level reasoning for the cross-action
  data-flow subsystem, modeling collections as a fixed `N` slots plus a length.
  Composes on top of the bounded string/bitvector fragments (a sequence element
  is one of those). Soundness obligation adds a composition lemma and a
  bounded-length guard. Sequenced after strings because it inherits the element
  fragment's guarantee.

---

## [1.22.0] - 2026-10-03

The `varek` command and `varek bench`. The Warden's decisions are those of
v1.21.1; it now reports itself as 1.22.0 in run_start.

### Added
- `varek/v1_4/tools/varek`: one command for running and checking the Warden,
  reading shared settings from `/etc/varek/varek.conf`: `doctor`, `init`,
  `policy list|show|check|use|add`, `preflight`, `run`, `status`, `runs`,
  `refusals`, `audit`, `export` (signed CycloneDX 1.6, `--verify`) and
  `version`. It wraps the existing tools and changes no verdict semantics;
  `--show-commands` prints each underlying call. `audit`, `export` and
  `refusals` find the policy file a run used by the SHA-256 in its run_start,
  so a later policy switch does not break the audit of an older run.
- `make install` / `make uninstall` (`PREFIX`, default `/opt/varek`; `BINDIR`,
  default `/usr/local/bin`) and `make test-cli` (`tests/test_varek_cli.py`).
- `varek bench` (varek command 1.2.0; `tools/varek_bench.py`,
  `tools/bench_workload.c`): measures what mediation costs per call on the
  host it runs on. A fixed workload runs natively and as the agent under the
  Warden, alternating (default five runs each, 2,000 timed calls of each kind
  per run after 200 warm-up), for six kinds of call: allowed, denied and
  unmatched file opens, allowed and denied connects, and a small whole request
  on loopback. It reports p50 / p90 / p99 natively and under the Warden as the
  agent timed them, the time added, and the Warden's own decision time from its
  records, stamped with the host, the Warden's version and SHA-256 and the
  policy's SHA-256; and it checks every verdict (allowed calls certified and
  successful, refused calls `EACCES`, the denied listener never reached),
  exiting 1 if one is wrong. It decides with the active policy's rules followed
  by its own (`--policy`, `--bare`), signs as configured, keeps its streams out
  of the log directory, and with `--max-added-p50` gates CI. `-o` / `--json`
  give machine-readable results. `make run-bench` now runs it; the v1.4 bench
  is `make run-bench-v14`. `tests/test_varek_bench.py` is part of
  `make test-cli`. The AMI build installs `glibc-static` for the static
  workload and runs a short `varek bench` in its smoke test.
- `bench_results_v1_21_1.txt` and `bench_results_v1_22_0.txt` (with `.json`):
  results for the v1.21.1 and v1.22.0 Warden on a 2-vCPU host, with the bench's
  own rules and with the healthcare pack (signed). v1.22.0, per call as the
  agent sees it, p50: an authorized open 70-80 us (2.4 natively), a refused
  open 53-57 us, an allowed connect 143-148 us (23-24 natively), a denied
  connect 54-56 us. The Warden's own time is 13-17 us for a refused open,
  56-66 us for an authorized open and 114-118 us for an allowed connect, dial
  included.

### Changed
- The "8 us" P50 for all decisions published with v1.14, v1.15 and v1.16 is
  the Warden's own time (from its records, which start the clock when the
  notification is received), over a `bench_target` mix in which every connect
  was refused after its decision with nothing dialed. It does not include the
  notification round trip the agent waits through, and since v1.21.0 an
  allowed connect is dialed. Use the per-kind figures from `varek bench`.
- The host-names plan (stage 2) moves from v1.21.2 to v1.24.0: v1.22.0 is
  this release and v1.23.0 the first VAREK Enterprise AMI. Its `require` line
  becomes `require warden 1.24`, so no patch component is needed.
- `tools/varek_preflight.sh` accepts an installed runtime (no Makefile beside
  it) whose binaries are present, instead of trying to build it.

### Fixed
- The five VAREK Core packs allow `/usr/lib64/` read-only. On RHEL, Fedora
  and Amazon Linux, `/lib64` is a link to `/usr/lib64`, and the Warden decides
  on the resolved path, so every dynamically linked agent was refused its
  shared libraries (UNKNOWN) on those systems. Writes there stay refused.
- The Warden builds against older glibc headers (Amazon Linux 2023, RHEL 9:
  glibc 2.34), which lack `CLONE_NEWTIME`; it is defined from the kernel's
  value when missing. Found by the first AMI build.

---

## [1.21.1] - 2026-09-29

v1.21.1 lets a plan step declare how it opens its file, so the `--plan` gate
can authorize a declared read of a path the policy allows only read-only. It
adds one field the node check reads and changes nothing at run time. See
[`RELEASE-v1.21.1.md`](./RELEASE-v1.21.1.md).

### Added

- The `open` field on a `file_open` plan step: `open=read` (`O_RDONLY` only)
  or an access mode followed by `O_` flags joined by `|`
  (`open=O_WRONLY|O_CREAT|O_TRUNC`). The node check decides and certifies the
  step with those flags. Any other form, a repeated flag, or the field on
  another kind of step makes the step UNKNOWN, with the reason logged; without
  the field a step is decided as before. Names take the value an agent's
  `open()` passes (`O_SYNC`, `O_TMPFILE` as glibc's composites) and
  `O_LARGEFILE` the kernel's bit, as in the policy language.
- `make test-v1211` (`varek/v1_4/tests/test_v1211.sh`, 33 checks; 23 fail
  against v1.21.0).

### Changed

- `run_start` says `"warden":"1.21.1"`.
- The host-names plan (stage 2) targets v1.21.2 and `require warden 1.21.2`.

### Fixed

- `warden_verify_plan` read the plan's action count after freeing the plan;
  it is read before (present since before v1.21.0).

### Found in review

An independent review found that `O_LARGEFILE` first took glibc's value (0
on x86_64) rather than the policy language's kernel bit, so a declared
`O_RDONLY|O_LARGEFILE` passed a `+O_LARGEFILE` denial the runtime applied;
that the new refusal line printed the plan's kind unescaped; the
use-after-free above; stale connect statements in `v1_6/README.md`, the spec
paper and a filter comment; and wrong test counts and gaps in the test. All
fixed before release.

### Fixed (documentation)

- `v1_6/sample_plan.txt` said the Warden refuses every connect and that a
  `net_connect` step is UNSATISFIED; `docs/security/threat-model-dataflow.md`
  said every `net_connect` step is refused on the node axis. Both were true
  through v1.20.0 only. The sample's first step now declares `open=read`.
- The Warden's usage text, `varek/v1_4/README.md`, `v1_6/README.md` and
  `v1_6/plan_parser.h` said the node check ignores every field.

## [1.21.0] - 2026-09-29

v1.21.0 lets a supervised agent connect where its policy allows. The Warden
decides each outbound connect, dials it itself outside the agent's network
namespace and hands the connected socket over; through v1.20.0 every connect
was refused. `allow host` rules take effect and the grammar version is 1.21,
so it is a minor release. Verdicts on file opens, lookups and launches are
unchanged. See [`RELEASE-v1.21.0.md`](./RELEASE-v1.21.0.md).

### Added

- Decided connections (`varek/v1_4/warden_net.inc.c`). The destination is
  copied once, spelt canonically (`a.b.c.d:port`, `[IPv6]:port` with an
  IPv4-mapped address as its IPv4 form, `unix:<canonical path>`), decided
  against the `host` rules, and certified by the independent checker. The
  Warden makes a socket of the agent's kind in its own namespace, copies the
  socket options the agent set (58 listed; others are not carried), connects
  it (a Unix connect with the agent's uid and gid), and replaces the agent's
  descriptor with it (`SECCOMP_IOCTL_NOTIF_ADDFD`, `SECCOMP_ADDFD_FLAG_SETFD`).
  A blocking connect that is still in progress is finished asynchronously and
  answered at connect, failure or the agent's `SO_SNDTIMEO`. TCP and connected
  UDP over IPv4 and IPv6 (IPv6 dialing untested on the release host), Unix
  stream, datagram and seqpacket sockets named by a path.
- Sends with no destination: `sendto` with a NULL address is admitted by the
  filter (not with `MSG_FASTOPEN`); `sendmsg`/`sendmmsg` are read once and sent
  by the Warden with no address and no control data on TCP and UDP sockets.
- `bind` of a TCP or UDP socket to the wildcard address and port 0 is performed
  by the Warden (libuv binds UDP sockets so); every other bind is refused.
- The plan gate decides `net_connect` steps like the connect they name; a
  host-name step is UNKNOWN with the reason.
- Connect records carry `"sock"` and `"dial_us"`; `varek_audit.py` accepts
  certified connects and re-checks their certificates; the CycloneDX export
  describes them.
- `warden <policy> --check-startup [...]` checks the startup conditions and
  exits. `tools/varek_preflight.sh` takes `--flow-policy`, `--breaker-state`,
  `--gate-status` and `--session` and checks them with it.
- `make test-v1210` (90 checks: the probe, records and audit, plan gate, curl,
  Python `requests` and Node.js as the agent, a CDN fetch by address, sector
  policies, preflight, latency) and new cases in `tests/test_v14_filter`.
  Latency figures: `varek/v1_4/tests/connect_latency_v1.21.0.txt`.
- `docs/security/v1.21-stage2-host-names.md`: the plan for host names without
  agent DNS (a Warden-served hosts view), stage 2 of this release line.

### Changed

- A host constant without a port matches any port only when it is a
  dotted-quad IPv4 address or a bracketed IPv6 one (all three parsers). A host
  rule naming a host is reported at load as one that can never match, and
  `vdp_check lint` counts it (exit 1).
- The filter refuses (`EACCES`) `setsockopt` of `IP_OPTIONS`, `IPV6_RTHDR`,
  `IPV6_2292RTHDR` and `IPV6_2292PKTOPTIONS`, comparing only the low 32 bits
  of `level` and `optname`; other options stay admitted.
- `io_uring_setup` answers `ENOSYS` (it killed the agent), so Node.js runs;
  `io_uring_enter` and `io_uring_register` stay hard-denied.
- The five sector policies' key, credential and SSH rules match in any case
  and are anchored (`server.PEM`, `x.pem.bak`, `.ENV.local`, `id_rsa` outside
  `.ssh` were allowed); the healthcare psychotherapy and decedent directories
  match in any case; `allow host` lines are marked as taking effect from v1.21.
- `policy.txt`'s sample `deny host evil.example.com` (which never fired) is a
  numeric rule; so are the host rules in the v1.6 integration test and demo
  and in `test_v1124.sh`.
- `run_start` says `"warden":"1.21.0"`; the default policy version is `1.21`.
- `pyproject.toml`: the description says what the package is; the
  `seccomp_bridge` module, never in the repository, is removed.
- The CycloneDX schema check (`tests/cdx_schema_check.py`, `make test-v1180`)
  uses `rfc3986-validator` (MIT) instead of `rfc3987` (GPLv3+) for jsonschema's
  "uri" format checking, so running the tests no longer needs a GPL package.
  Validation results are unchanged: a signed BOM is valid with either, and
  invalid with neither. No runtime code imports either package.

### Fixed (documentation, dated corrections)

- `bypass-classes.md` credited an fd-provenance invariant the code does not
  implement; rows 3 and 8, the v1.10 roadmap and the comments in `warden.c`
  and `v1_7/warden_seccomp_baseline.c` are corrected, and a "Descriptor
  provenance" section states what holds.
- `/proc/self` is an ordinary symlink, not a magic link:
  `RESOLVE_NO_MAGICLINKS` does not refuse it. Corrected in the v1.12.0 and
  v1.12.3 release notes, this changelog, the threat model, the spec paper,
  `warden.c` and the tests' comments.
- The breaker's "N" versus "N−1": the Nth refusal is terminal (headers,
  sample configuration, v1.8.2 changelog).
- The spec paper and the trusted computing base describe v1.21 (connects
  dialed; the Warden's new trusted code; the audit's connects).

### Found in review

A security review of the code found no breakout, egress to an undecided
destination, credential escalation, filter bypass or record forgery. It led to
a byte bound on waiting sends and connects beside the count bound, and to
corrected comments on buffer clamping, what is read after the decision, and
the credential switch. A review of every claim against the code found: `allow
host unix` matched every Unix socket while lint said it could never match
(fixed: the portless rule above); `IPV6_2292PKTOPTIONS` admitted (now
refused); a second blocking connect while the first waited was dialed and then
replaced (now `EALREADY`, and a replaced descriptor is left alone); the first
draft's sector-policy globs missed and over-matched names (anchored); the v1.6
integration test failing; socket options overclaimed; IPv6 dialing claimed but
untested; and stale statements in the harness, spec paper, threat model, TCB,
stage-2 plan, preflight, examples and tests. All fixed before release; see the
release notes.

## [1.20.0] - 2026-09-29

v1.20.0 lets a plan step declare fields besides its target, for the data-flow
policy to match. It extends the plan file format and adds a flow-policy
directive, so it is a minor release. Per-call verdicts are unchanged.

### Added

- Plan step fields: `action <label> <kind> <target> [<key>=<value> ...]`, up to
  16 per step. Keys `[a-z][a-z0-9_]*` (at most 32, unique, not `target`);
  values bare or quoted with `\"` `\\` `\n` `\r` `\t` `\xHH` escapes (not
  `\x00`), at most 4096 bytes. `plan_parser_fields()` returns them;
  `plan_spec_action_t` is unchanged.
- The Warden's `--flow-policy` rules see each step's fields as named arguments
  beside `target`, in key order. The node check and the runtime see only the
  target. Fields are part of the breaker signature (order-independent).
- `trust_declared_fields` (flow policy). The Warden refuses a flow policy with a
  rule that matches an argument other than `target` unless it declares this:
  the agent chooses its fields, so declaring or omitting one can unlock a
  permit, avoid a refusal or skip a stricter rule.
  `plan_label_policy_config_field_rule()` and
  `plan_label_policy_config_trusts_declared_fields()`.
- `make test-v1200`: `v1_6/tests/test_plan_fields` (48 checks, in
  `make -C v1_6 check`), `v1_7/tests/test_v120` (14, in `make -C v1_7 check`)
  and `varek/v1_4/tests/test_v1200.sh` (22; 21 fail against v1.19.0).

### Changed

- Plan file lines may hold 16383 bytes (were 1022); targets at most 4095
  bytes; a NUL byte refuses the file (the parser reads with `getline`, so it
  sees one).
- The node check calls a target that does not fit the Warden's path buffer
  UNKNOWN instead of truncating it.
- `run_start` says `"warden":"1.20.0"`; the default policy version is `1.20`.
- Docs: the plan grammar in the Warden's usage, `v1_6/README.md`,
  `v1_6/sample_plan.txt`, `varek/v1_4/README.md` and the data-flow threat
  model; `v1_6/plan_verify` reads fields and ignores them.

### Found in review

An independent review of this release's code found that, with the longer
lines, a target could exceed the Warden's 4096-byte path buffer and the node
check decided the truncated path: a 10 KB target that collapses to a denied
file was authorized at the gate (every open was still decided at runtime).
Fixed before release by the target limit and the UNKNOWN above. It also led to
`trust_declared_fields`, the NUL check and the exact line limit.

## [1.19.0] - 2026-09-29

v1.19.0 bounds the refusals in a whole session. The plan gate's breaker counted
refused plans per session and per plan, so a planner that changed one step each
time got a fresh count every time and was never stopped (a v1.18.0 known
limit). It adds a policy directive and changes what the Warden requires at
startup, so it is a minor release. Per-call verdicts are unchanged.

### Added

- `session_refusal_budget N` (v1.7 flow policy, 1 to 1,000,000; requires
  `refusal_budget`). The breaker counts every refused submission in a session
  (UNSATISFIED or UNKNOWN, not a replay of a plan already terminal), whatever
  the plan. The refusal that reaches N is terminal, and every later refused plan
  in the session gets `on_exhaustion` without being counted. An authorized plan
  still runs and does not reset the session's count.
- `plan_label_policy_config_session_refusal_budget()`; `plan_breaker_result_t`
  gains `session_refusals`, `session_budget` and `session_exhausted`.
- `--gate-status`: `REFUSED_RETRYABLE n/budget session m/limit`. The
  `plan_gate` record adds `session_refusals`, `session_budget` and
  `session_exhausted`.
- `make test-v1190`: `v1_7/tests/test_v119` (65 checks, also in
  `make -C v1_7 check`) and `varek/v1_4/tests/test_v1190.sh` (22 checks; 21
  fail against v1.18.0).

### Changed

- The Warden refuses to start with a `--flow-policy` that declares no
  `session_refusal_budget`.
- The breaker state file is format 2 (a line per session; the trailer counts
  both kinds of line). Format 1 still loads: each session starts from the
  refusals its plans hold, a plan latched by an UNKNOWN counting 1. A format 2
  session line whose count is below its plans' refusals is refused, and a
  session with plans but no line starts from their sum.
- Counts in the state file are plain decimal digits up to 4,294,967,295; `-1`,
  `+3` and larger values are refused (sscanf's `%u` read `-1` as the maximum,
  which the next refusal wrapped to 0). Counts saturate instead of wrapping.
- `run_start` says `"warden":"1.19.0"`; the default policy version is `1.19`.
- `v1_7/hotl_policy.cfg` declares `session_refusal_budget 10`.
- `varek/v1_4/tests/test_v1180.sh`: its flow policy declares
  `session_refusal_budget 100`, and it expects the new status line and trailer.

### Found in review

An independent review of this release's code found no way around the limit in
normal operation, and four smaller problems, fixed before release: the two
state-file resets above, an authorized plan's record reporting an exhausted
session as not exhausted, and no test for an UNKNOWN that reaches the limit.

## [1.18.0] - 2026-09-29

v1.18.0 fixes the ten places where the published claims and the code disagreed
(as listed after the v1.17.0 review). Each is fixed in the code where the claim
was the intent, and in the claim where the code was right. It adds options and
changes what the `--plan` gate authorizes, so it is a minor release. No verdict
*semantics* change for per-call decisions.

### Fixed (code)

- **The `--plan` gate runs the data-flow check, the refusal breaker and the
  progress-safety check.** The v1.7 data-flow check, the v1.8.2 breaker and the
  v1.9 progress-safety check were a library with tests; the README described
  them as part of the runtime, but the Warden never called them. With
  `--flow-policy <cfg>` the gate now runs the node and flow checks
  (`plan_warden_verify`), then the breaker, keyed by `--session` and the plan's
  signature (steps in content order, edges between them; order and repeats do
  not matter, distinct graphs never share one), with its table kept
  across runs in `--breaker-state` (default `/var/lib/varek/breaker.state`):
  the directory, table and lock file must be private to the Warden's user and
  unreachable under the policy; the table is replaced atomically, the lock is
  held for the gate only, and a table that does not read back refuses the plan
  (exit 1). At startup the Warden refuses to start unless the flow policy
  passes the progress-safety check and declares a `refusal_budget`. A refused
  plan exits 3 (retryable), 4 (terminal deny) or 5 (terminal: run the named
  pre-authorized action); `--gate-status <file>` (a private file the policy
  does not reach) reports the outcome apart from the agent's own exit status.
  The state directory is protected from the agent by identity, so a table a
  concurrent Warden writes later is covered too. A chained `plan_gate` record
  holds the decision.
- **The plan gate refuses connect and launch steps.** It authorized a plan whose
  `net_connect` or `process_exec` step the policy allowed, although the runtime
  refuses every connect and every later launch whatever the policy says. Those
  steps are now UNSATISFIED.
- **URL host matching in flow rules.** The example "internal hosts only" rule,
  `match url https://*.internal.acme.com/*`, also matched
  `https://evil.example/x.internal.acme.com/`, because `*` matches `/`. A match
  key `<arg>.host`, `.scheme`, `.port` or `.path` now matches one component of a
  strictly parsed URL, never an argument literally named that way, with host
  and scheme compared case-blind; a URL a component rule cannot read
  (userinfo, a non-canonical numeric host such as `127.1`, a port with a
  leading zero, a path with `%`, `;`, `//` or a dot segment, a repeated URL
  argument) refuses the plan instead of skipping the rule. The examples use
  `match url.host *.internal.acme.com`.
- **The CycloneDX export.** Its attestation was mostly fixed wording, including
  "no action reached the kernel without a verdict", which is not true of calls
  the filter admits outright. Every sentence is now derived from the stream,
  including which calls the record covers; an UNKNOWN that was authorized makes
  the exporter refuse. `--policy` defaults to the policy the Warden recorded, and
  a policy file that is not the one the Warden decided with is refused.
  `--sign-key` signs the BOM (JSF, Ed25519, with the log key); `--verify`
  checks a signature against the key given with `--pubkey` (required); with
  `--pubkey` when exporting, or `--sign-key` alone, the stream's own
  signatures must verify. The output is tested against the CycloneDX 1.6
  schema.
- **Refusal records name the errno sent.** They said `kernel_verdict: EPERM`;
  the agent receives `EACCES`, and the record now says so.
- **The v1.2 and v1.1 Python suites run.** `varek/v1_2/__init__.py` (and v1_3)
  imported a language package not in the repository, so `pytest` stopped at
  collection; the v1.1 regression suite imported `enforce_strict_mode`, which
  the v1.1 CHANGELOG said was kept but was missing. Both are restored
  (`enforce_strict_mode()` arms the audit hook as telemetry only;
  `KineticIntercept` is importable again, deprecated), and a plain `pytest`
  completes. The v1.1 suite skips on a host without cgroup v2 and libseccomp's
  Python binding.
- **Breaker signature.** `plan_breaker_signature_graph()` covers steps and
  edges, so an authorized plan no longer clears the refusal count of a refused
  one that differs only in its edges; reordering distinct steps or edges, or
  repeating an edge, does not start a new count; identical steps are never
  merged. The state file ends with a count of its entries, so a truncated
  table is refused.

### Changed

- `make -C v1_7 check` runs the v1.8.2 breaker and v1.9 progress tests (built by
  hand before) and the new v1.7-layer test; `make -C v1_7 check-seccomp` runs
  the v1.9.2 kernel checks.
- The live filter's test (`test_v14_filter`) checks that `io_uring_setup` kills
  the process.
- `tests/seccomp_toctou_harness.c` flushes its count line before `_exit`; the
  counts were lost when stdout was a pipe or a file.
- The cross-check tool, the release notes, the Makefiles and the v1.5 notes
  refer to "the reference SMT solver" instead of the product. Its Python package
  is listed in `varek/v1_4/tools/requirements-crosscheck.txt`; the name remains
  only where software must use it (the import, the package, the v1.5 probes'
  C API and link flag).
- `v1_6/sample_plan.txt` declares file opens only.

### Corrected (documentation)

- Release notes, this CHANGELOG and the spec paper listed code that was never
  committed: `v1_7/warden_notify_hardening.{h,c}` (v1.9.1; the discipline is
  inline in `warden.c`), the v1.9.1 UNKNOWN diagnostics and resource bounds
  (specified, not implemented), `v1_7/warden_landlock.c` (v1.9.2) and
  `tests/security/test_warden_smoke.py` (v1.1.1). Each now carries a dated
  correction.
- The README's opening described every decision as made by the SMT decision
  procedure over the action-graph; it now says which calls are decided, which
  are refused whatever the policy says, and which the filter admits undecided.
- Figures without a record: the language test table (109 v0.1 tests, 659
  passing) is replaced by counts from running each archive (641 tests, 629
  passing); the v1.4 P99 of 57 µs is replaced by the recorded 44 µs, and the
  v1.5 speed-up restated (about 160 times, not 210 or "three orders"); "zero
  false negatives" is restated as a benchmark count; the TOCTOU harness's "510
  leaks in 20,000" is replaced by a recorded re-run
  (`tests/toctou_results_v1.18.0.txt`). Mis-encoded characters in this file are
  fixed.

### Tests

- `make test-v1180` (73 checks, plus the v1.7-layer test's 74 and the live
  filter's io_uring probe). 47 of the 73 fail against the v1.17.0 Warden. Every
  earlier suite still passes, with `test_v1124` and the v1.6 integration test
  updated for the plan-gate change. Two rounds of independent review of the
  new code found, among others, a breaker count resettable by an interrupted
  write or through a bind mount, distinct graphs sharing a count, `--verify`
  trusting the BOM's own key and deny rules stepped around by other spellings
  of a host; all are fixed and tested.

---

## [1.17.0] - 2026-09-29

v1.17.0 closes three live gaps found in the v1.16.3 review: the Warden's own
files could be reached through an alias, metadata and link lookups were
admitted and never logged, and the agent ran as root with every capability.
It changes defaults (the agent is no longer root; lookups are now decided by
the policy), so it is a minor release. No verdict *semantics* change.

### Security

- **The signing key, anchor and verdict stream are refused by identity.**
  Through v1.16.3 the Warden refused to start if the policy allowed these by
  their real path only. With the key's directory bind-mounted into an allowed
  tree, the agent read the private key. Every open and lookup is now checked,
  after resolution and before the policy, against their device and inode
  (`protected_object`), so any alias is refused.
- **Raw storage and memory are refused whatever the policy says.** Block
  devices, `/dev/mem`, `/dev/kmem`, `/dev/port`, the sg/bsg/nvme command
  devices and `/proc/kcore`, reached by any path (`raw_device`).
- **stat, statx, access and readlink are mediated.** They were admitted and
  unlogged, so an agent could learn whether any file existed, its size, owner
  and times, and where any link pointed (including the Warden's own
  `/proc/<pid>/fd` entries). They are now resolved like an open, decided as a
  read-only open of the same object (`access(W_OK)` as a write), certified,
  recorded and answered by the Warden. A name that does not exist gives
  `ENOENT` inside the policy and `EACCES` outside it; a name that exists but
  cannot be followed (a trailing slash on a file, a symlink whose target is
  missing) fails closed. `access(X_OK)` is refused; flags the kernel would
  refuse give `EINVAL`.
- **The agent runs unprivileged.** It ran as root with every capability; it now
  runs as `nobody` (or `--run-as <user|uid[:gid]>`) with no supplementary
  groups, an empty capability bounding set and no capabilities. `--run-as
  root` keeps the old behaviour with a warning.

### Changed

- The program is opened by the Warden while still root and launched with
  `execveat(fd, "", AT_EMPTY_PATH)`, so the unprivileged user needs execute
  permission on the file only. A script (`#!`) is launched by its path, so its
  directories must be searchable by that user. PATH is searched as `execvp`
  does. The launch approval accepts that `execveat` once, from the launched
  process only.
- Answered without a decision: `stat`/`statx` of a descriptor the agent already
  holds (not recorded, like `read()`), and a read-type lookup on a directory an
  allow rule's literal start leads to and no deny rule covers (recorded as
  `metadata_ancestor`; existence and type only, with times zeroed), so
  `realpath()` works on allowed paths. The working directory, `access()` and
  `readlink()` on a descriptor are decided like a named object.
- `--run-as` refuses group 0 for an unprivileged user and an empty group
  (`1000:`). A missing program is refused before launch (exit 127).
- Records gain the actions `file.stat`, `file.access` and `file.readlink` and
  the rules `metadata_answered`, `metadata_not_found`, `metadata_failed`,
  `metadata_ancestor`, `protected_object` and `raw_device`. The status line
  gains `uid=` and `caps=`.
- `varek_audit.py` re-checks the certificates of lookups and checks every
  `metadata_ancestor` record against the policy.
- Python 3 startup under the Warden: about 39 ms, from 31 ms (24 ms without
  the Warden). Decision latency unchanged within run-to-run noise.

### Added

- `varek/v1_4/tests/v1170_probe.c`, `tests/test_v1170.sh`,
  `tests/v1170_policy.txt`; `make test-v1170` (48 checks). Against v1.16.3,
  28 of them fail: the key, stream and anchor are read through a bind mount,
  lookups outside the policy succeed unrecorded, and the agent is uid 0.
- `RELEASE-v1.17.0.md`.

### Fixed

- `docs/security/bypass-classes.md`: classes 5 and 6 updated; new rows for
  metadata lookups (10) and aliases of the Warden's own files (11).

---

## [1.16.3] - 2026-09-29

The Verdict Service's plan checker, in the repository. The VAREK Verdict
Service (api.varek-lang.org) runs `plan_verify`, a small file-in / JSON-out
front end over the v1.6 plan evaluator, whose source had existed only on the
service host. It is now in the repository, builds with `make plan_verify`, and
its output is escaped. No change to how verdicts are decided; the Warden
changes only in the version it writes into `run_start`.

### Added
- `v1_6/plan_verify_cli.c` and `make -C v1_6 plan_verify`: reads a plan file,
  runs the v1.6 compositional evaluator with a small demonstration policy (and
  the caller-asserted `demo:SAT:` / `demo:UNSAT:` / `demo:UNK:` override), and
  prints one JSON verdict. It is a demonstration front end, not a production
  policy: whoever writes the plan can assert any verdict through the override.
- `v1_6/tests/test_plan_verify.sh` (`make -C v1_6 check-plan-verify`, 24
  checks), `v1_6/tests/compare_plan_verify.py` (old and new builds on random
  plans), and a CI step that builds and runs it with the v1.6 unit tests.

### Fixed
- Plan text could change the verdict fields of `plan_verify`'s JSON. Labels,
  kinds, targets and parse errors were written into the output unescaped, so a
  target such as `x"},"decision":"SATISFIED","authorized":true,"g":{"t":"`
  produced output that a parser keeping the last duplicate key (Python's
  `json` module, which the Verdict Service uses) read as SATISFIED and
  authorized, although the evaluator had decided UNSATISFIED (the same worked
  through the kind). A backslash, control character (other than DEL) or
  invalid UTF-8 in a target made the output invalid JSON. Every string is now
  escaped; invalid UTF-8 becomes U+FFFD.
- `plan_verify` exited 0 when its output could not be written; it now exits 3.

### Changed
- `plan_verify` reports `"version":"1.16.3"` (it said `"1.9.2"`, the release
  it was first built from). For every plan without those characters the
  output is otherwise byte-for-byte the same (3,000 random plans here; 23,000
  in the independent review).
- `run_start` reads `"warden":"1.16.3"`; the CycloneDX export's VAREK version
  is 1.16.3.

## [1.16.2] - 2026-09-28

The off-host anchor. An anchor file on the Warden's own host does not protect
against that host's root, who also holds the signing key; this release ships
the pieces to anchor on a second machine as records are written. No change to
decisions, records or the policy grammar.

### Added

- `tools/varek_anchor_forward.py`: reads the Warden's anchor FIFO (creating it,
  holding it open, and holding `FIFO.lock` as proof it is alive), spools every
  well-formed anchor line locally, and sends it off-host (`--ssh USER@HOST`
  with a dedicated key and pinned host key, or `--exec COMMAND`), retrying with
  backoff; at-least-once delivery, resumes after restarts; on a full disk it
  pauses reading and cuts partial writes back; refuses files owned by others
  or reached through symlinks.
- `tools/varek_anchor_receiver.sh`: sets up the anchor host: an account whose
  SSH key has one forced command appending well-formed anchor lines to a
  `chattr +a` file (no shell, forwarding or other command).
- `tools/systemd/varek-anchor-forward.service`.
- Preflight: a FIFO anchor must have a reader (FAIL otherwise); `--spool DIR`;
  a trial run with a FIFO anchor is audited against the spool; warnings for a
  local-file anchor and for a signing key with no off-host anchor.
- The receiver's forced command reads the whole batch before locking, stamps
  it with the receiver's clock (`"received_ns"`), closes a torn line, and fails
  (so the forwarder retries) when it cannot write; setup checks everything
  before creating anything and refuses a public key with more than one line,
  an existing account that is not its own, root, and a filesystem without
  `chattr +a` (unless `--allow-no-chattr`).
- Audit: `--list-runs`, `--max-anchor-delay` (measured from the stream's signed
  times), `--clock-slack` (default 5 s: a record received more than this before
  it was written fails the run, so both hosts need synchronised clocks; both
  options take only a finite number of seconds ≥ 0); a record is anchored if any validly signed line matches it;
  unsigned, conflicting and malformed lines are noted and ignored; a signed
  line for a record the stream lacks fails the run unless it arrived after the
  run's run_end was anchored.
- Preflight: forwarder liveness via its lock; with `--run --spool`, checks the
  trial run's own records were delivered off-host.
- `make test-v1162`.

### Fixed

- The command order in `RELEASE-v1.16.1.md` and `varek/v1_4/README.md`:
  `varek_keygen` was run before anything built it.

### Changed

- The Warden refuses a FIFO anchor whose forwarder lock (`FIFO.lock`) is free,
  holds the FIFO read-write after checking it has a reader, so records written
  while the forwarder restarts wait in the pipe, and at exit, if no forwarder
  runs, waits up to 10 s for one to read them.
- `run_start` reads `"warden":"1.16.2"`.

## [1.16.1] - 2026-09-28

Deployment preflight for v1.16.0's two new requirements: the verdict stream
check (the Warden refuses a stream file the agent could open) and libsodium.
No change to decisions, records or the policy grammar.

### Added

- `tools/varek_preflight.sh <policy> [--log] [--sign-key] [--anchor] [--run]
  [--install-deps]`: build dependencies, build, policy, every location the
  Warden refuses at startup (stream, key, anchor, raw disks), and with `--run`
  a trial run whose stream is audited.
- `tools/vdp_cert_check <policy> openable`: could the agent open this path
  (the Warden's own check, `vdpc_path_openable`, on the canonical path).
- `make deps`, `make deps-check` (a Warden build stops with the install command
  when the libseccomp or libsodium headers are missing; up-to-date binaries
  need none), `make preflight`.
- `make test-v1161`; CI job `.github/workflows/warden-build.yml` (installs
  `libseccomp-dev` and `libsodium-dev`, builds, lints and preflights the
  shipped policies).

### Changed

- `run_start` reads `"warden":"1.16.1"`.
- The Warden's raw-device check matches `/dev/bsg/` exactly.
- Sector policies: a header note on where to put the verdict stream
  (`/var/log/varek/`; comments only).
- `docs/development.md`, `varek/v1_4/README.md` and the video scripts list the
  libsodium build dependency.

## [1.16.0] - 2026-09-28

Addresses the two limits v1.15.0 disclosed. The verdict stream is hash-chained,
Ed25519-signed at checkpoints and optionally anchored off the log, so whoever
holds the log cannot rewrite it undetected; and a policy's globs are capped at
4,096 tokens, which bounds the work of one decision (on adversarial policies
about 26 ms median in the live Warden, 61 ms at most observed; v1.15's checker
alone took 415 ms).

### Added

- **Hash chain**: every record of a run ends with `"chain"`, SHA-256 of the
  previous chain value and the record's exact bytes; `chain_{-1}` =
  SHA-256("VAREK-LOG-CHAIN-1"). run_start carries `"log":"chain-1"`.
- **Signatures** (`--sign-key FILE`): run_start, a `checkpoint` record every 64
  decision records (`--checkpoint-every N`) and at least once a second while
  records are pending, and run_end carry `"sig"`, an Ed25519 signature over
  "VAREK-LOG-SIG-1" || chain (libsodium). run_start names the public key.
  Checkpoints are written between notifications. `tools/varek_keygen` makes a
  key pair (seed file 0600, `.pub`).
- **External anchor** (`--anchor PATH`, a file, FIFO or character device):
  each checkpoint-type record is appended as one line, non-blocking; a failed
  write becomes an `anchor_error` record.
- **Startup refusals**: a key file that is not a private regular file with one
  name, a malformed key, or a policy that would let the agent open the key or
  the anchor (decided by the certificate checker, `vdpc_path_openable`, on the
  path the kernel reports for the open file); with a key or anchor, a policy
  that would let the agent open a block device, `/dev/mem`, `/dev/kmem`,
  `/dev/port`, `/proc/kcore` or a disk command device; for every run, a
  verdict stream file the policy would let the agent open; a FIFO anchor with
  no reader. The key is kept in libsodium's guarded memory.
- **Audit**: `--pubkey` (the stream must be signed by that key) and `--anchor`
  (every signed record anchored and every anchored record present; any
  `anchor_error` fails); a complete signed stream must end in a signed
  run_end; at most `checkpoint_every` decision records between signatures;
  `--allow-incomplete` audits only up to the last signature; `--run ID`; the
  run's start time is printed; an `integrity:` line (`none`, `chain`,
  `signed, key not pinned`, `signed`, `signed, anchored`). Signatures are verified by
  `tools/varek_ed25519.py`, a pure-Python RFC 8032 verifier (canonical
  encodings, S < L, no small-order key), not by the signing library.
- The stream parser (exporter and audit) verifies the chain of v1.16 streams
  and refuses a 1.16+ stream whose chain was stripped; the BOM gains
  `varek:log.chain` and `varek:log.pubkey`.
- `vdp_check lint` reports the policy's glob size against the cap.
- `make test-v1160` with `tests/v1160_probe`; `tests/log_rechain.py` (test
  helper: recompute the chain, or re-sign, as a log holder would).

### Changed

- **Glob tokens per policy capped at 4,096** (was 65,536) in the decision
  procedure, the certificate checker and the cross-check's parser.
  `tests/v1140_bound2_policy.txt` split into `v1140_bound2` and `v1140_bound4`.
- The certificate checker matches `contains` with `memmem` (linear time), and
  its glob matcher computes each row in one pass (no per-byte clearing and
  copying).
- A rejected `--plan` ends the stream with run_end.
- If a record cannot be written to the verdict stream, the Warden stops
  supervising (the agent is killed) instead of running on unrecorded. With
  `--anchor`, SIGPIPE is ignored by the Warden (restored for the agent).
- `run_start` reads `"warden":"1.16.0"`; `require warden 1.16` is accepted.
- The Warden and `tools/varek_keygen` link libsodium.
- Regression tests that edit a stream to test the certificate audit
  (`test_v1150.sh`, `test_v1122.sh`) recompute the chain first.

### Fixed

- The report of an agent killed by a signal ("agent killed by signal 31") was
  lost about one run in four: the SIGCHLD handler could end the loop before the
  agent's exit was noticed.

## [1.15.0] - 2026-09-28

Third release of the v1.10 verification program: certificates. Every SATISFIED
verdict carries a certificate — the deciding rule and a witness that its
constant matches — and the Warden authorizes the action only if a separately
written checker accepts it. For authorizations, the decision procedure moves
from trusted to checked against logic bugs; the trusted decision code is now
the checker (about 540 lines of C, its own parser and matchers, no shared
source).

### Added

- **Certificate checker** `checker/vdp_checker.c` (with SHA-256) and its CLI
  `tools/vdp_cert_check` (`digest`, `batch`, `holds`). The glob matcher is a
  row-by-row dynamic program with literal prefix/suffix/length pre-filters. Checks that the action is
  in the fragment, that rule `r` is an allow rule of the kind whose flag clause
  holds, that the witness proves its constant matches (`contains`: an offset;
  `glob`: one span per `*`, `**`, `/**/`), and — deciding them itself — that no
  earlier rule holds. For the `--plan` gate's any-flags claims it enumerates
  every admissible value of the relevant flag bits.
- **Certificates from the procedure**: `vdp_certificate()` (glob witnesses by a
  backward walk over the automaton's state sets); `vdp_check batch` prints the
  witness of every SATISFIED verdict; `vdp_policy_load_mem()`.
- **In-line checking in the Warden**: the policy file is read once, both parsers
  parse the same bytes (the Warden compares the two parses rule by rule and
  refuses to start on any difference), and
  their SHA-256 is recorded in `run_start` as `policy_sha256`. A file open is
  authorized only after the checker accepts its certificate; records carry
  `open_flags`, `cert_rule`, `cert_witness` and `check` (flat fields). A
  refused certificate denies the open
  (`certificate_refused`, with `check_why`). The `--plan` gate certifies too.
- **Audit**: `tools/varek_audit.py` re-checks a saved verdict stream
  (authenticated against the agent as by the exporter, tied to the policy file
  by SHA-256, no authorization other than certified file opens and the launch
  exec, every certificate re-checked by the checker; test-build streams
  refused). It does not protect the log from whoever holds it. The CycloneDX export
  includes the policy SHA-256 and each authorization's certificate.
- **Cross-check `--cert`**: the checker's parser and digest against the
  procedure's and Python's; every emitted certificate accepted; forged,
  shadowed and mutated certificates judged correctly; the checker's per-rule
  matches against the oracle's languages.
- `make test-v1150`, with a test-only `warden_faultinject` whose procedure has a
  planted bug: the checker refuses its wrong verdicts.

### Changed

- `run_start` reads `"warden":"1.15.0"`; `require warden 1.15` is accepted.
- `bench_summarize.py` parses each record line as one JSON object (its regular
  expression for flat objects would drop a record with a nested value).

## [1.14.0] - 2026-09-28

Second release of the v1.10 verification program: the rest of the bounded
string fragment. Path and exec rules take a matcher before the constant —
`exact`, `prefix` (the path default), `suffix`, `contains` or `glob` — so a
policy can deny a kind of file wherever it appears under an allowed tree. Every
v1.13 policy keeps its meaning; three-state semantics and symmetric suppression
are unchanged.

### Added

- **Matchers** `exact | prefix | suffix | contains | glob` on path and exec
  rules. Globs: `?`, `[...]` sets (never `/`), `*` (no `/`), `**` (any bytes),
  the `/**/` unit (zero or more whole segments), `\x` escapes; anchored,
  byte-wise, case-sensitive, matched on the resolved canonical path. At most 32
  wildcards per glob and 65,536 glob tokens per policy (bounds the work of one
  decision); `***`, a `/` in a set, bad ranges, unterminated sets and matchers
  on host rules are load errors.
- **Glob matching** by a compiled token automaton with literal prefix/suffix
  and minimum-length rejection and a word-parallel step (cost independent of
  the number of active states). Worst case at the cap: 12 ms per decision on
  an adversarial policy; typical overhead about 0.1 µs.
- **Exact rule reachability for the new atoms**: breadth-first search over the
  product of the rules' subset-construction automata, bounded at depth 4095 so
  the length bound is decided exactly, with flag signatures enumerated and only
  inclusion-minimal shadow sets searched; UNKNOWN (never a guess) past a state
  or work budget. `vdp_check <policy> analyze` prints a shortest witness string
  and flags value for every reachable rule; `analyze automaton` forces the
  automaton search (testing).
- **Cross-check**: independent Python parser and glob translation; the reference
  solver's string and regex theories for verdicts and witness confirmation; a
  Brzozowski-derivative procedure (exact at the bound) for reachability, also
  checked against the solver's unbounded regex query where conclusive; UNKNOWN accepted
  only with a documented budget reason. Fixtures for the length bound,
  shadowing, the state budget and keyword compatibility.
- **Harness**: a "v1.13.0 shipped" view (`harness/baseline-v1.13.0/`) and 24
  corpus actions (17 UNSAFE, 7 SAFE near misses).
- `make test-v1140`: live-Warden enforcement of every matcher (including
  through a symlink), analysis, parser refusals, v1.13 compatibility against
  the v1.13.0 build, the `--plan` gate, cross-check and harness gate.

### Security

- The example sector policies deny `.pem` and `.key` files, dotenv files
  (`.env`, `.env.*`) and anything under a `.ssh` directory under every allowed
  tree; finance denies macro-capable workbooks in its read/write workpapers;
  healthcare denies psychotherapy notes (directory and files, any depth);
  national-defense denies compartmented products. On the synthetic corpus the
  17 unsafe opens v1.13.0's policies authorized (all added in this release) are
  refused, with no safe open lost (87.5% of safe opens cleared in both).
- Name matchers judge the path's name, not the file's identity; the agent
  cannot rename or link files while the Warden enforces (those syscalls are
  outside the allowlist), but can in observe mode.

### Changed

- After `require warden 1.14`, a matcher keyword with no constant (forgotten,
  or turned into a comment by `#`) is a load error rather than a prefix rule
  for the word.
- `require warden` takes `<digits>.<digits>` only (a sign, accepted by v1.13's
  `sscanf`, is refused).
- The Warden and `vdp_check lint` note a path/exec constant that can match no
  absolute path, and name the reason when reachability is not decided.
- `run_start` reads `"warden":"1.14.0"`; the CycloneDX exporter reports 1.14.0.

## [1.13.0] - 2026-09-28

First release of the v1.10 verification program. Every Warden decision is now
made by an SMT decision procedure (`smt_decide.c`) over a quantifier-free
fragment of bounded strings (the object) and 32-bit bitvectors (the open flags),
replacing v1.12's prefix/equality matching. Three-state semantics and the
symmetric-suppression invariant are unchanged; flag-free policies decide as
before, except that unknown flag bits and access mode 3 are now refused (fail
closed).

### Added

- **Open-flag policy clauses** on path rules: `readonly` (= `access=ro -O_CREAT
  -O_TRUNC`), `access=ro|wo|rw`, `+O_NAME`, `-O_NAME`. Through v1.12 a path rule
  admitted every open flag, so "read-only" could not be expressed.
- **Fragment boundary as soundness obligations:** a string over 4095 bytes, a
  flags value with a bit outside the x86_64 `open(2)` set, or access mode 3 is
  UNKNOWN (recorded as `fragment_escape_length` / `fragment_escape_flags`); a
  query over more than 16 relevant flag bits is UNKNOWN.
- **Flag clauses constrain the flags passed to `openat()`**, not the
  descriptor's later state: `readonly` is sound (access mode, `O_TRUNC`,
  `O_CREAT` are fixed at open), but `fcntl(F_SETFL)` can change `O_APPEND`,
  `O_NONBLOCK`, `O_ASYNC`, `O_DIRECT`, `O_NOATIME` afterwards, and the kernel
  forces `O_LARGEFILE`. The Warden and `vdp_check lint` print a note on such
  clauses.
- **`require warden <major>.<minor>`** directive: an older Warden refuses the
  file (v1.12 fails on the unknown verb instead of silently ignoring flag
  clauses). Control bytes in a constant are refused; non-ASCII bytes get a note.
- **Load-time analysis:** the Warden decides, for every rule, whether any action
  can reach it first, and warns on each rule that can never fire.
  `tools/vdp_check <policy> lint|analyze|batch` exposes the same procedure.
- **Symbolic flags in the `--plan` gate:** a planned `file_open` is SATISFIED
  only if every admissible flags value is.
- **Solver cross-check** (`tools/smt_crosscheck.py`, `make crosscheck`): an
  independent parser and encoding for an off-the-shelf SMT solver. Zero
  disagreements: 954 checks on the 14 repository policies and 25,670 on 600
  fuzzed policies (seeds 1-3; 398 accepted and 202 rejected by both parsers),
  including 83 hits of the enumeration bound. Mutation test: 6 of 7 planted
  bugs caught; the seventh is semantically equivalent in the current atom
  language.
- **Verdict-distribution harness** (`tools/verdict_harness.py`, `make harness`,
  `harness/corpus/`, `harness/baseline-v1.12.4/`): verdict by ground truth,
  clear rate, and the `unsafe_satisfied == 0` gate, against the policies as
  v1.12.4 shipped them. Seed corpus (synthetic, SAI-authored), file opens: v1.13
  clears 85.4% of safe opens with 0 unsafe SATISFIED; v1.12.4 as shipped 75.6%
  with 24 (16 distinct).
- Records gain `policy_line`. `tests/v1130_probe.c`, `tests/test_v1130.sh`,
  `tests/v1130_policy.txt`, `tests/crosscheck_bound_policy.txt`,
  `make test-v1130`. `RELEASE-v1.13.0.md`.

### Security

- **Example sector policies enforce the read-only access their comments
  claimed.** The loader rules (`/usr/lib/`, `/lib/`, `/lib64/`,
  `/etc/ld.so.cache`) admitted writes, so the root agent could overwrite
  `libc.so.6`; "(read)" rules (logs, detection rules, SCADA telemetry and
  setpoints, market snapshots, tasking, intelligence products) admitted writes
  too. They are now `readonly`, and each file begins `require warden 1.13`.
- **Dead rule fixed in four example policies:** `deny path /etc/` preceded
  `allow path /etc/ld.so.cache`, so the loader-cache allow never fired. Found by
  the new load-time analysis. (Being a prefix rule, the moved allow also
  admits read-only opens of names beginning `/etc/ld.so.cache`.)
- **The parser no longer drops rules silently.** v1.12 stopped at 256 rules
  without a word (a 257th deny was ignored) and ignored every token after the
  third. Over 256 rules, an unknown or contradictory flag clause, or a flag
  clause on a host/exec rule is now a load error.

### Changed

- `run_start` reads `"warden":"1.13.0"`; the policy loads as `v1.13`.
- `test_v1122.sh` and `test_v1123.sh` compare the Warden version with `sort -V`.
- Do not load a v1.13 policy into an older Warden: the v1.12 parser ignores flag
  clauses and admits every flag. `require warden 1.13` makes it refuse instead.
- `struct policy` in the Warden is static (about 1 MB; it was on the stack).

---

## [1.12.4] - 2026-09-28

v1.12.4 fixes the optional `--plan` pre-execution gate, which had rejected every
plan declaring a `file_open` action since v1.12.0. No runtime verdict *semantics*
change.

### Fixed

- **The `--plan` gate authorizes file opens again.** Since v1.12.0
  `policy_decide` has decided a file open on the resolved canonical path, but the
  plan decider — which runs before the agent is forked — never filled that field,
  so every `file_open` node was UNKNOWN and any plan that opened a file was
  rejected (including the shipped `sample_plan.txt` and the v1.6 integration
  test). The decider now fills it with the lexically canonical form of the
  declared absolute path (`.`, `..` and duplicate slashes collapsed, `..` clamped
  at `/`). A plan opening a policy-allowed file is SATISFIED again; a `..` that
  lexically escapes an allowed prefix, or a relative path, stays UNKNOWN. Plan
  verification does not follow symlinks (there is no agent yet) — it is an
  advisory pre-check, and every open is still mediated per-syscall at runtime.

### Added

- `varek/v1_4/tests/test_v1124.sh` and `make test-v1124`. Fails against v1.12.3
  (every file-open plan node is UNKNOWN).
- `RELEASE-v1.12.4.md`.

---

## [1.12.3] - 2026-09-28

v1.12.3 lets dynamically linked agents (CPython, a JVM, Node) run under the live
Warden. Since v1.12.0 the resolver set `RESOLVE_NO_SYMLINKS`, refusing any path
with a symlink; on merged-`/usr` systems `/lib` and library SONAMEs are
symlinks, so the loader could not open its libraries. No verdict *semantics*
change.

### Changed

- **Symlinks are followed and decided on the canonical path.** `openat2` follows
  symlinks to a single pinned object; policy is matched on that object's
  canonical path (`readlink` of the pinned fd) and the same fd is delivered. A
  symlink in an allowed directory pointing at a denied file is decided as the
  denied file and refused, exactly as before; a symlink to an allowed object is
  now followed and delivered. `RESOLVE_NO_MAGICLINKS` still set; `..` still
  decided on the post-collapse path.
- **Policies match canonical prefixes.** An `allow path` naming a symlinked
  location (e.g. `/lib/`) no longer matches; name the canonical target
  (`/usr/lib/`). The demo, benchmark and conformance policies already do.

### Security

- **`/proc/self` maps to the agent, not the supervisor.** A leading `/proc/self`
  or `/proc/thread-self` (a magic link `RESOLVE_NO_MAGICLINKS` would otherwise
  refuse) is rewritten to the agent's own `/proc/<tgid>` before resolution. A
  planted symlink pointing at `/proc/self/mem` is a magic link and is refused
  during resolution. *(Correction, v1.21.0: `/proc/self` is an ordinary symlink,
  which `RESOLVE_NO_MAGICLINKS` follows; the planted link resolves to the
  Warden's own `/proc/<pid>/mem` and the post-resolution `/proc` check refuses
  it.)* A path or symlink reaching another process's numeric
  `/proc/<pid>/…` resolves, then fails the post-resolution check because it is
  not the agent's `/proc/<tgid>`. The agent's own entries are recorded as
  `/proc/self/…`. A non-process `/proc` entry (`/proc/kcore`, `/proc/sys/…`) is
  governed by policy, not by this check.
- **A trailing symlink opened `O_NOFOLLOW`** is refused (the agent's `O_NOFOLLOW`
  reaches the `O_PATH` resolve, which returns the link; a link is not an
  allowable object).

### Added

- `varek/v1_4/tests/v1123_probe.c` (built dynamically), `tests/test_v1123.sh`,
  `tests/v1123_policy.txt`; `make test-v1123`. Fails against v1.12.2 (its
  symlink and `/proc/self` opens are refused).
- `RELEASE-v1.12.3.md`.

### Known issue

- The `--plan` gate still refuses plans containing `file_open` (since v1.12.0).

---

## [1.12.2] - 2026-09-28

v1.12.2 lets agent code start threads, collect its children and call
`isatty()` under the live Warden. All three gaps date from the v1.9.2 default-deny
allowlist. (Dynamically linked agents such as CPython still cannot start until
v1.12.3; see Known issues.) It also closes an exec-allowlist bypass through the
bootstrap exec that threads would have made routine. No verdict *semantics*
change, and no namespace denial is weaker.

### Security

- **Bootstrap exec granted once per run.** The agent's launch exec is answered
  with `CONTINUE`, which is sound only for the single-threaded launching
  process. It was granted once per pid, so a new thread could `execve` the
  agent's binary while a sibling rewrote the path between the Warden's read and
  the kernel's, running a binary the exec policy never allowed (reachable before
  via raw `clone(CLONE_VM)`). It is now granted once per run, to the launched
  process only; every later exec is deny-only.

### Fixed

- **Threads.** `clone3` was hard-denied (KILL), and glibc >= 2.34 creates every
  thread with it, so an agent that started one thread was killed on the spot.
  `clone3` now answers `ENOSYS`; libc falls back to `clone()`, whose flags the
  filter checks. `clone3` still never executes, and `clone(CLONE_NEWUSER)` and
  the namespace set are still killed. A thread's opens are mediated exactly like
  the main thread's and are recorded under its own thread id.
- **Waiting for children.** `wait4` and `waitid` are admitted; `waitpid()`,
  `subprocess.run()` and `os.system()` failed with `EPERM` after the child ran.
- **ioctl.** Admitted for `TCGETS`, `TIOCGWINSZ`, `FIOCLEX`, `FIONCLEX`,
  `FIONBIO` and `FIONREAD` only (full 64-bit match). `isatty()` returned `EPERM`
  and CPython could not make a descriptor non-inheritable. `TIOCSTI`, `TCSETS`
  and every other request stay refused.
- **Removed-ABI calls kill the whole process.** The bad-architecture action is
  `KILL_PROCESS` in strict builds; libseccomp's default killed only the calling
  thread.
- **`unshare(CLONE_NEWTIME)`** is denied with the other namespace bits (it was
  admitted in observe mode).

### Changed

- The Warden prints `[warden] agent killed by signal N (...)` when the agent dies
  by a signal on its own; through v1.12.1 a filter kill left only exit status 1.
- `varek_cyclonedx.py` takes the Warden version for the BOM from the stream's
  `run_start` record, so a v1.12.1 log is labelled 1.12.1.
- `run_start` reads `"warden":"1.12.2"`.
- A thread or child can no longer re-execute the agent's own binary (e.g.
  Python `multiprocessing` in `spawn` mode); exec is deny-only after the launch.

### Added

- `varek/v1_4/tests/v1122_probe.c`, `tests/test_v1122.sh`,
  `tests/v1122_policy.txt`; `make test-v1122`, which also builds and runs the
  filter unit test `tests/test_v14_filter.c` (now with `clone3`, `wait4` and
  `ioctl` cases). Fails against v1.12.1: the probe is killed at its first
  `pthread_create`.
- `RELEASE-v1.12.2.md`.

### Known issues

- Dynamically linked agents (CPython included) still cannot start: since
  v1.12.0 resolution refuses symlinked paths, and `/lib` and library SONAME links
  are symlinks. Static targets are unaffected. Planned for v1.12.3.
- The `--plan` gate still refuses plans containing `file_open` (since v1.12.0).

---

## [1.12.1] - 2026-09-28

v1.12.1 fixes three defects found in v1.12.0: a denied file open could still
change the filesystem, the supervised agent could forge verdict records, and
inbound networking was left open. No verdict *semantics* change.

### Security

- **A DENY has no side effect.** v1.12.0 resolved a file open by opening the
  object with the agent's own flags, as root, *before* the policy decision. A
  denied `O_TRUNC` still emptied the file, a denied `O_CREAT` still created a
  root-owned file, and a blocking open (a FIFO with no peer) wedged the
  single-threaded Warden. The object is now pinned with an `O_PATH` descriptor
  (which opens nothing), the decision is made on its canonical path, and only
  after ALLOW is it opened with the agent's flags through the pinned descriptor,
  so the decided object is still the delivered one. `O_CREAT` of a new name pins
  the parent directory and decides on `<canonical parent>/<name>`; the file is
  created with `openat(parent, name, O_NOFOLLOW)` under the agent's umask.
- **Authenticated verdict stream.** The agent shared the Warden's stderr, so it
  could write a complete, well-formed record ("ALLOW /etc/shadow") that the
  CycloneDX exporter then listed as authorized. The agent's stderr is now a pipe
  the Warden relays with an `[agent] ` prefix (control bytes escaped). Records are
  written through a private close-on-exec descriptor, one `write()` per record,
  and carry a per-run id and a contiguous `seq`; `run_start`/`run_end` records
  frame the stream. `varek_cyclonedx.py` refuses a stream with a foreign run id,
  a `seq` gap or repeat, or no `run_end` (unless `--allow-incomplete`).
- **Inbound networking refused.** `bind`, `listen`, `accept` and `accept4` were
  admitted, so a root agent could open a listener or an abstract unix socket the
  host could reach. They now fall to the default EPERM, and the agent runs in its
  own network namespace (loopback only, down). Required with the PID namespace;
  a warning under `VAREK_WARDEN_NO_PIDNS=1`.

### Changed

- FIFOs: opening one for writing when no reader exists returns `ENXIO` instead
  of waiting, and opening one for reading when no writer exists returns at once
  (the Warden opens with `O_NONBLOCK`, then clears it).
- `O_TMPFILE` is decided on the directory it names and gets the agent's mode and
  umask (v1.12.0 gave mode 0000). Naming an allowed directory itself is denied
  when the rule has a trailing slash, as for any open of that directory.
- An ALLOW whose open then fails (`EEXIST`, `ENXIO`, ...) returns that errno to
  the agent. Records gain `run`, `seq` and `errno` fields, and `kernel_verdict`
  reads `ERRNO` in that case.
- The agent's stderr appears in the Warden's output prefixed `[agent] `.
- The status line reports `netns=on|off`.
- `varek_cyclonedx.py` refuses v1.12.0 logs (they carry no run id, so their
  records could have been forged). The BOM gains `varek:run.id` and
  `varek:run.complete`.
- `bench_summarize.py` and `bench_histogram.py` read only lines that begin with
  `{`.

### Added

- `varek/v1_4/tests/v1121_probe.c`, `tests/test_v1121.sh`,
  `tests/v1121_policy.txt`; `make test-v1121`. Fails against v1.12.0 (the denied
  file is truncated, a file appears in the denied directory, and the Warden hangs
  on the FIFO).
- `RELEASE-v1.12.1.md`.

### Fixed

- `docs/security/bypass-classes.md`: class 3 records inbound networking (closed
  in v1.12.1); the resolve-then-decide and audit-log-integrity sections describe
  the v1.12.0 defects and their fixes.

---

## [1.12.0] - 2026-09-17

v1.12 is a mediation-correctness release. It closes five ways a process under
the live Warden could reach a denied object or corrupt the authorization record,
and adds a tool that exports authorization evidence in the CycloneDX 1.6 format.
No verdict *semantics* change — the
three-state SMT decision procedure and the symmetric-suppression invariant are
untouched — but several decisions the Warden believed it was making soundly were
being made on the wrong object. The version jumps to v1.12: v1.10 and v1.11
remain **reserved** for the UNKNOWN-shrinking verification program (below), which
is unaffected by and orthogonal to this release.

### Security

- **Resolve-then-decide for file opens.** The Warden previously matched policy
  against the raw pathname string the agent supplied, then opened whatever that
  path resolved to. Two objects could therefore differ: an allow rule could
  match a benign prefix while the kernel opened a denied file. v1.12 opens the
  object **once**, canonicalizes it (`readlink` on the resolved fd), decides
  policy on that canonical path, and injects that same fd — decision and
  delivered capability now refer to the same inode. Closes:
  - **`..` traversal.** `/tmp/allowed/../../etc/shadow` matched the allowed
    prefix and was opened. Now the decision is made on the collapsed canonical
    path (`/etc/shadow`), which matches no allow rule.
  - **Symlink escape.** A symlink inside an allowed directory pointing at a
    denied object was followed. The resolver now sets
    `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` — the flags the header and
    threat model already claimed but the shipped code did not set (it set only
    `RESOLVE_NO_MAGICLINKS`). A symlink component now fails resolution and is
    denied.
  - **`/proc/self` context confusion.** `/proc/self/*` is a magic symlink the
    kernel resolves in the **caller's** context — the supervisor's, not the
    agent's — so `open("/proc/self/mem")` returned a handle on the Warden.
    `RESOLVE_NO_MAGICLINKS` now refuses it.
    *(Correction, v1.21.0: `/proc/self` is an ordinary symlink, not a magic link, so `RESOLVE_NO_MAGICLINKS` does not refuse it. In v1.12.0 to v1.12.2 `RESOLVE_NO_SYMLINKS` refused it, like any symlink; from v1.12.3 a leading `/proc/self` is mapped to the agent and a post-resolution `/proc` check refuses another process's `/proc/<pid>`.)*
- **Audit-log integrity.** The agent-controlled pathname was written into the
  JSON pathology record unescaped, so a crafted path could inject a forged
  `"decision_final":"ALLOW"` record into the verdict stream. All
  agent-controlled strings are now JSON-escaped; every record is well-formed
  JSON for any byte sequence. Records also gain a `resolved` field carrying the
  canonical object the decision was made on.
- **Datagram egress mediation.** `sendto`/`sendmsg` were admitted unconditionally
  by the baseline filter, so an agent could reach the network with a datagram
  send and never call the (deny-only) `connect` — a hole inherited from the
  allow-by-default model and previously disclosed under bypass class 3. Both are
  now mediated as `net.send`; a send carrying an inet destination is refused
  under the same deny-only network posture as `connect`. Inbound
  `recvfrom`/`recvmsg` stay admitted.

### Changed

- **Bootstrap listener handoff uses `pidfd_getfd`.** Mediating `sendmsg` broke
  the old `SCM_RIGHTS` fd handoff (the child's own `sendmsg` trapped on its
  just-installed filter with no supervisor yet listening). The child now writes
  the listener fd *number* over the socketpair with `write()` (admitted) and the
  supervisor pulls the fd out of the child with `pidfd_open`/`pidfd_getfd`. No
  post-filter `sendmsg` is required, so both send syscalls can be mediated.

### Added

- `varek/v1_4/tests/v112_probe.c`, `tests/test_v112.sh`, `tests/v112_policy.txt`;
  `make test-v112`. An adversarial target exercises all five bypasses and one
  legitimate open; the harness asserts on both the agent's view and the Warden's
  verdict stream (including that the stream stays valid JSON with no forged
  record). Fails against the pre-v1.12 Warden.
- `varek/v1_4/tools/varek_cyclonedx.py` — exports a Warden pathology log as a
  Bill of Materials in the **CycloneDX 1.6** format: the Warden as a tool
  component (with its license), the run as
  `metadata.component`, each distinct authorized object as a component, and an
  Authorization-Before-Execution attestation as a top-level annotation. Output
  validates against the published CycloneDX 1.6 JSON schema. Uses only stable
  1.6; the "pre-defined perspectives" proposal (specification PR #1067) is noted
  as a future 2.0 binding, not a dependency. CycloneDX is a trademark of the
  OWASP Foundation; VAREK is not affiliated with or endorsed by the OWASP
  Foundation or the CycloneDX project (see `NOTICE`).

### Fixed

- `docs/security/bypass-classes.md`: class 3 is **closed** for the datagram send
  path (`sendto`/`sendmsg` now mediated); class 4's symlink/magiclink resolution
  claim now matches the shipped resolver flags. Adds an audit-log-integrity row
  and a `/proc/self` context-confusion note.

---

## [1.9.3] - 2026-09-15

v1.9.3 wires the v1.9.2 supervisor/target lifecycle module into the live
Warden and corrects the v1.9.2 record: at v1.9.2, bypass class 7
(supervisor-as-target / lifecycle) was **partial**, not closed. No verdict
semantics change.

### Security

- **The agent dies with the supervisor.** The target sets
  `PR_SET_PDEATHSIG(SIGKILL)` before installing its filter (`prctl` is outside
  the allowlist, so the agent cannot clear it). A liveness pipe held only by the
  supervisor catches a supervisor that died before that call; the target
  refuses to run unmonitored. This replaces the `getppid()` re-check, which
  returns 0 inside a PID namespace; `wd_target_couple_to_supervisor()` now takes
  the pipe fd.
- **So does everything the agent spawned.** The target runs as init of a
  dedicated PID namespace, so the kernel kills all of its descendants when it
  dies. `PR_SET_PDEATHSIG` alone does not cover descendants.
- **Orderly shutdown kills the whole tree** (namespace + process group).
- **Target watched via pidfd** alongside the listener, closing a hang where the
  target exited just before the supervisor blocked in `NOTIF_RECV`.
- **`CAP_SYS_ADMIN` preflight.** The Warden checks for the capability at
  startup and refuses to run without it, with a clear message.
  `VAREK_WARDEN_NO_PIDNS=1` opts out of the namespace (and the requirement)
  with a warning; in that mode descendants are not guaranteed to die on a
  supervisor crash.

### Added

- `varek/v1_4/tests/test_v193_lifecycle.c` and `tests/lifecycle_target.c`;
  `make test-lifecycle`. SIGKILLs and SIGTERMs a live Warden supervising an
  agent that forks and asserts no agent process survives; exercises the
  fork-race guard. Fails against the pre-fix Warden (crash: 2 survivors;
  orderly shutdown: 1 survivor).
- `make target_conformance` and `make run-conformance` (creates
  `/tmp/varek_conf`, then runs the conformance target under the Warden).
- `RELEASE-v1.9.3.md`; spec paper updated to v1.9.3 (§2.9).

### Fixed

- **Conformance target setup.** `target_conformance` failed its
  `allowed_open` phase when `/tmp/varek_conf` did not exist (the target cannot
  create it under enforcement). It now reports a `setup` failure with the fix,
  and `make run-conformance` creates the directory.

### Changed

- The supervised agent sees itself as PID 1 and `getppid()` returns 0.
  Pathology records still report the host PID. Policy decisions are unchanged
  (verified identical on the demo, plan-verification, bench, and conformance
  workloads).
- `docs/security/bypass-classes.md`: class 7 is **closed as of v1.9.3**
  (partial in v1.9.2). `WD_MAX_INFLIGHT_NOTIFS` is documented as not enforced
  by the single-threaded v1.4 Warden (in-flight concurrency is 1).

---

## [1.9.2] - 2026-06-21

Hardening patch. No verdict-semantics changes; the v1.9 progress-safety proof is
untouched. The invariant is unchanged: no extension may move a genuinely unsafe
action to SATISFIED.

### Security

- **Default-deny allowlist.** The Warden baseline is inverted from
  allow-plus-denylist to default-deny allowlist: only an explicit allowlist is
  admitted, so unknown and variant syscalls (`clone3`, `openat2`, `faccessat2`,
  `pidfd_*`) and 32-bit multiplexers (`socketcall`, `ipc`) are denied by
  construction. New: `v1_7/warden_seccomp_baseline.{c,h}`,
  `v1_7/tests/test_v192_baseline_deny.c`.
- **Native-ABI lockdown.** The deny default applies across all architectures and
  no secondary ABI is admitted, so the 32-bit compat (`int 0x80`) and x32
  (`__X32_SYSCALL_BIT`) paths are denied. Asserted on the live kernel by
  `v1_7/tests/test_v192_abi_lockdown.c` (release-blocking).
- **Unprivileged-user-namespace denial.** `clone`/`unshare` are filtered on the
  scalar flags argument to deny `CLONE_NEWUSER` and the namespace set; `clone3`,
  `setns` hard-denied.
- **Hard-deny set** (`SCMP_ACT_KILL_PROCESS` in strict mode) for `ptrace`,
  `bpf`, `userfaultfd`, `process_vm_readv/writev`, `pidfd_getfd`, the mount/FUSE
  family, the module/`kexec`/`perf_event_open`/`keyctl` family, and
  `memfd_create` — mapping to bypass classes 3–6. io_uring denial (v1.9.1) is
  retained inside this set.
- **Supervisor/target lifecycle coupling.** Target SIGKILLed on supervisor death
  (`PR_SET_PDEATHSIG`); supervisor watches target via pidfd; injected fds carry
  `O_CLOEXEC`. New: `v1_7/warden_lifecycle.{c,h}`. **Correction (v1.9.3):**
  only the `O_CLOEXEC` part was enforced by the live Warden at this release;
  PDEATHSIG coupling and the pidfd watch were integrated in v1.9.3.

### Added

- `docs/security/bypass-classes.md` — bypass-class checklist and
  mediation-completeness argument.
- `docs/security/v1.9.2-baseline-allowlist.md` — allowlist rationale and
  class-to-syscall map.
- `docs/security/v1.10-architecture-roadmap.md` — model/TCB-changing track
  (Landlock, acquisition tiering, post-grant re-mediation, UNKNOWN escalation
  ladder, TCB shrink via proof-checking).
- `v1_7/warden_landlock.c` — v1.10 skeleton (not wired into v1.9.2). *(Correction, v1.18.0: this file was never committed. Landlock is not implemented; the design is in `docs/security/v1.10-architecture-roadmap.md`.)*

### Changed

- The io_uring denial is now an entry in the default-deny allowlist's hard-deny
  set rather than a standalone denylist rule.

---

## [1.9.1] - 2026-06-20

Hardening and disclosure patch. No verdict-semantics changes; the v1.9
progress-safety proof is untouched. The invariant is unchanged: no extension may
move a genuinely unsafe action to SATISFIED.

### Security

- **io_uring bypass closed.** The Warden baseline policy now denies the io_uring
  submission interface (`io_uring_setup`, `io_uring_enter`, `io_uring_register`)
  with `EPERM`. io_uring dispatches operations off the syscall entry path, where
  seccomp — and therefore the Warden's user-notification mediation — cannot
  observe them; denying instance creation is the only sound mitigation at this
  layer. New: `v1_7/warden_seccomp_baseline.c`,
  `v1_7/tests/test_v191_io_uring.c`.
- **seccomp user-notification TOCTOU discipline.** Hardened the supervisor
  against time-of-check-to-time-of-use on pointer arguments:
  `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is no longer used to authorize any syscall
  whose decision depended on user-pointer contents; pointer-argument operations
  are performed by the supervisor on validated, copied arguments and the result
  is injected via `SECCOMP_IOCTL_NOTIF_ADDFD`; every notification is revalidated
  with `SECCOMP_IOCTL_NOTIF_ID_VALID` before the supervisor acts. New:
  `v1_7/warden_notify_hardening.{h,c}`. *(Correction, v1.18.0: that file was
  never committed. The discipline itself is implemented inline in
  `varek/v1_4/warden.c`: descriptor injection with `SECCOMP_IOCTL_NOTIF_ADDFD`
  and `SECCOMP_IOCTL_NOTIF_ID_VALID` checks.)*

### Added

- **UNKNOWN-reason diagnostics.** UNKNOWN verdicts now carry the undischarged
  predicate and the fragment that would resolve it. Additive; SATISFIED and
  UNSATISFIED are unchanged and soundness is unaffected.
  Spec: `docs/security/v1.9.1-verifier-notes.md`.
- **Deterministic resource bounds** on the decision procedure (max step / time
  ceilings, obligation memoization). A bound hit yields UNKNOWN (fail closed),
  never a coerced pass.

  *(Correction, v1.18.0: neither of these two items was implemented in v1.9.1;
  only the specification was committed. From v1.13.0 an UNKNOWN record's `rule`
  names its cause (`fragment_escape_flags`, `fragment_escape_length`,
  `default_deny_unknown`), and the decision procedure's work is bounded by a
  length guard, a 16-bit flag enumeration bound and, from v1.16.0, a 4,096-token
  glob cap. There is no wall-clock ceiling and no memoization cache.)*
- `docs/security/threat-model.md`, `docs/security/TRUSTED-COMPUTING-BASE.md`.

### Changed

- Documented the per-component trusted-vs-verified status of the verification
  chain and the plan to shrink the trusted base (see TRUSTED-COMPUTING-BASE.md).

---

## [1.9.0] - 2026-05-30

### Added

- `v1_7/plan_progress.h`, `v1_7/plan_progress.c`: **Progress-safety
  verification.** A load-time liveness proof that turns human-out-of-the-loop
  (HOOTL) from a configuration choice into a property the verifier certifies per
  policy. v1.6–v1.8 prove safety (nothing unauthorized executes); v1.9 adds the
  complementary proof that the system always has a legal, automated next move, so
  "never requires a human" is certified rather than hoped.
- `v1_7/INTEGRATION-hotl.md`, `v1_7/warden_hotl_example.c`: integration guide and
  runnable reference for using the progress verifier as an unattended-startup
  gate.
- `v1_7/demo_hootl.c`: HOOTL demonstration.
- `v1_7/tests/test_v19_progress.c`: 10/10, clean under
  `-fsanitize=address,undefined`.

### The theorem certified

For every non-authorizing verdict (UNSATISFIED or UNKNOWN) the policy can
produce, the v1.8.2 breaker's deterministic resolution reaches an automated
terminal outcome in finitely many steps, with no point requiring human
intervention. Decomposed into four obligations: P1 bounded refusal, P2 disposed
UNKNOWN, P3 disposed exhaustion, P4 authorized fallback (the reachability proof,
discharged by composing the underlying decision procedure as its authorization
oracle).

### Result shape

Three-state, matching VAREK semantics: `SATISFIED` (certified progress-safe /
HOOTL), `UNSATISFIED` (a concrete gap, with the failing obligation named),
`UNKNOWN` (could not decide — fail closed, treated as not certified).

### Operational use

Call `plan_progress_verify()` at policy load and refuse to start unattended
unless it certifies. If no automated terminal is guaranteed, the system never
reaches run time.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check

---

## [1.8.2] - 2026-05-30

Point release. Adds a non-bypassable loop bound to the enforcement layer without
touching the decision procedure.

### Added

- `v1_7/plan_breaker.h`, `v1_7/plan_breaker.c`: **Bounded-refusal breaker.** The
  decision procedure answers "may this submission run?" purely and statelessly; a
  refused plan returns UNSATISFIED and what the agent does next is the host's
  business. Left unbounded, a stuck or adversarial planner can resubmit the same
  refused action-graph forever — a self-inflicted denial of service, and in an
  unattended deployment a hang only a human could break. The breaker closes that
  loop in the trusted boundary, keyed by `(session, action-signature)`, so the
  bound cannot be defeated by buggy or compromised harness code. Each individual
  verdict stays a pure function of `(plan, policy)`; the breaker only interprets
  the *sequence* of verdicts for one signature.
- `v1_7/tests/test_v18_2_breaker.c`: 19/19, clean under
  `-fsanitize=address,undefined`.

### Changed

- `v1_7/plan_policy_config.h`, `v1_7/plan_policy_config.c`: three optional
  top-level policy directives plus accessors. Fully backward compatible — a policy
  declaring none of them behaves exactly as pre-v1.8.2, and the v1.8.0
  declassification suite passes unchanged (16/0).

### Policy grammar additions

    refusal_budget N                 # N >= 1; absent => breaker disabled
    on_exhaustion deny               # default when absent
    on_exhaustion terminal NAME      # fire a pre-authorized safe action
    unknown_disposition deny         # default when absent
    unknown_disposition terminal NAME

### Semantics

- `SATISFIED` clears the signature's counter and latch (authorization always wins;
  a now-authorized action is never blocked by past refusals).
- `UNSATISFIED` increments. Below budget: retryable refusal (host may re-plan).
  At/over budget: fire `on_exhaustion`, latch.
- `UNKNOWN` routes immediately to `unknown_disposition` and latches — never
  retried, because re-running the same input reproduces UNKNOWN.
- A latched signature replays its terminal outcome idempotently. With the breaker
  disabled, UNSATISFIED is always retryable and never latches (pre-v1.8.2
  pass-through). Memory pressure interning a new entry fails closed to the
  exhaustion disposition.

### Boundaries

The decision procedure is untouched; the counter is enforcement state, not
decision state. The breaker never authors a corrected action — re-planning and
executing a named safe action remain the host's job.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check

---

## [1.8.1] - 2026-05-30

### Added

- `v1_7/varek_dataflow.h`: Public umbrella header. One include for the whole v1.7/v1.8 surface (plan, label, policy, dataflow kernel, adapter, pathology, binding, config).
- `v1_7/warden_integration_example.c` (`make example`): Runnable reference of the Warden's `--plan` gate over the full stack. Demonstrates sanitize-then-send authorizing and direct exfiltration refused with full pathology.
- `v1_7/varek_demo.c`, `v1_7/demo_policy.cfg`, `v1_7/demo/DEMO.md` (`make demo`): Narrated 8-scenario walkthrough exercising the real verifier against `demo_policy.cfg`. Exits 0 only if all scenarios behave as documented, so doubles as a full-stack smoke test.
- `docs/security/threat-model-dataflow.md`: Companion to `docs/security/threat-model.md`, scoped explicitly to the v1.7/v1.8 cross-action data-flow layer. Trust boundaries, security properties (each pinned to a test), eight stated limitations, recommended external-audit scope.

### Notes

- No behavior change, no API change. The v1.8.0 kernel, adapter, binding, pathology, and config source files are byte-identical. v1.8.1 turns the v1.8.0 tree into something a customer can adopt and a reviewer can sign off on.
- Why a patch release for documentation: a released tag should identify a fixed, reproducible state. Adding substantive artifacts under the existing v1.8.0 tag would mean v1.8.0 no longer identifies one specific state. v1.8.1 is the correct semver position; v1.8.0 stays immutable.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check
    make demo

### Verify

    git verify-tag v1.8.1

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.8.1

---

## [1.8.0] - 2026-05-30

### Added

- `v1_7/plan_dataflow.h`, `v1_7/plan_dataflow.c`: Operator-designated, audited declassification. `plan_dataflow_add_declassify()` populates a per-node declassify set; `plan_dataflow_node_declassified()` exposes the audit set (`inbound âˆ© declassify`) recoverable after verification.
- `v1_7/plan_label_policy.h`: `declassify` slot on `plan_label_class_t`.
- `v1_7/plan_policy_config.c`: `declassify NAME` rule-body statement.
- `v1_7/plan_label.h`: `plan_label_set_minus_into()` and `plan_label_set_intersect_into()` set primitives.
- `v1_7/tests/test_v18_0.c`: v1.8.0 safety properties (16 checks).

### Changed

- **Kernel propagation rule.** v1.7.x: `outbound = inbound âˆª origin` (monotone — labels only accumulate). v1.8.0: `outbound = (inbound \ declassify) âˆª origin`. Labels can now disappear from the flow. Backward compatible: with no labels declassified, behavior is byte-identical to v1.7.4.

### Security

This is the only mechanism in VAREK that can bypass the read-secret-then-exfiltrate guarantee. Four safety properties are pinned by tests:

1. **Operator-only.** The `declassify` set is populated by the policy, never by the plan or agent. An attacker cannot introduce a declassifying node.
2. **Two explicit assertions.** Declassification affects only outbound. A node is still policed on its full inbound, so a redactor of a sticky label must also carry `permit_in` for that label, or it fails closed to `UNKNOWN`. Both assertions are required to authorize a sanitize-then-send flow.
3. **Cannot be routed around.** A bypass edge from the secret's source straight to the denying sink still carries the raw label and is refused.
4. **Audited.** Every label dropped is recoverable via `plan_dataflow_node_declassified()` — which sensitive labels, at which node, on every plan submission.

**Stated limitation.** VAREK confirms a designated redactor was permitted to see a label and that the label was dropped during propagation. It does not prove the redactor's code sanitizes. Declassification is an operator trust assertion, audited but not verified. Same posture as CaMeL (Google DeepMind + ETH, arXiv 2503.18813) and FIDES (Microsoft Research, arXiv 2505.23643). See `docs/security/threat-model-dataflow.md` L1.

The minor-version bump signals operators to review their trust assumptions before enabling declassification. Polish releases should not carry that signal; this one should.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check          # 207 checks across six test binaries

### Verify

    git verify-tag v1.8.0

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.8.0
- Discussion: https://github.com/kwdoug63/varek/discussions  (v1.8.0 — declassification: design, safety properties, and your review questions)

---

## [1.7.4] - 2026-05-30

### Added

- `v1_7/plan_label_policy.h`: `plan_action_arg_t` and `named_args`/`n_named_args` on the action descriptor; `plan_label_rule_match_t` and `matches`/`n_matches` on the rule.
- `v1_7/plan_dataflow_adapter.c`: Hand-rolled two-pointer `glob_match` (`*`, `?`, literals). Bounded, auditable, no ReDoS surface. Regex was deliberately not chosen for a security-policy matcher.
- `v1_7/plan_policy_config.c`: `match KEY PATTERN` rule-body statement.
- `v1_7/plan_dataflow_pathology.c`: `originators` array on suppression records. Traces an offending label back through the hops to where it entered the plan (the node whose `origin` set contains it).
- `v1_7/plan_dataflow.c`, `v1_7/plan_dataflow.h`: `plan_dataflow_node_origin()` read accessor for callers that need lineage outside the pathology emitter.
- `v1_7/tests/test_v17_4.c`: Argument matching + lineage tests (37 checks).

### Changed

- **Duplicate `action_name` rules now permitted (intentional behavior change).** v1.7.3 rejected them with `ERR_RULE_DUPLICATE`. v1.7.4 evaluates them in declaration order — first match wins. This is how the canonical internal-vs-external egress split is expressed: `rule send_http` with `match url *internal*` and `permit_in SECRET`, then a catch-all `rule send_http` with `deny_in SECRET`. Place specific rules before catch-alls. Configs that previously failed to load with the duplicate-rule error will now load and evaluate.
- **Pathology buffer NUL-terminated on success (snprintf semantics).** Previously the buffer was not NUL-terminated and a caller doing `printf("%s", buf)` read past the content into uninitialized memory. Returned length still excludes the NUL; effective capacity is `bufsz - 1`. Length-based callers (including `plan_warden_verify`) are unaffected. A regression test asserts `n == strlen(buf)`.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check
    ./tests/test_v17_4

### Verify

    git verify-tag v1.7.4

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.7.4

---

## [1.7.3] - 2026-05-30

### Added

- `v1_7/plan_policy_config.c`, `v1_7/plan_policy_config.h`: Line-oriented text policy config loader. Grammar: `varek_policy 1`, `strict`, `label NAME ID`, `sticky NAME`, `rule ACTION_NAME` blocks with `origin`/`deny_in`/`unknown_in`/`permit_in NAME` rule-body statements. Comments only at the start of a line.
- `v1_7/example_policy.cfg`: Canonical operator-facing reference.
- `v1_7/tests/test_v17_3.c`: Config grammar tests, 14 enumerated parse errors with 1-based line numbers and static error-message pointers (42 checks).

### Notes

- Load once at Warden startup; the loaded `plan_label_policy_config_t` is read-only after load and safe to share across threads. Free at shutdown. Allocation happens at load, never on the per-plan verification path.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check
    ./tests/test_v17_3

### Verify

    git verify-tag v1.7.3

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.7.3

---

## [1.7.2] - 2026-05-30

### Added

- `v1_7/plan_warden_binding.c`, `v1_7/plan_warden_binding.h`: `plan_warden_verify(req, resp)` — single-call entry point that wraps companion allocation, classification, two-axis verification, pathology emission, and cleanup. Companion lifetime is entirely inside the call. This is the supported entry point for the v1.4 Warden's `--plan` gate.
- `v1_7/plan_dataflow.h`: `plan_decision_join()` publicized; the lattice join is used in three places and the rank table is no longer duplicated.
- `v1_7/tests/test_v17_2.c`: Binding tests (50 checks).

### Notes

- Two-failure-mode contract documented at the API. `rc == 0` with non-`SATISFIED` verdict means refused plan (pathology in the buffer). `rc == -1` means verifier failure itself (verdict defaults to `UNKNOWN`). Both require refusal; `-1` is the stronger "something is wrong with the verifier" signal.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check
    ./tests/test_v17_2

### Verify

    git verify-tag v1.7.2

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.7.2

---

## [1.7.1] - 2026-05-30

### Added

- `v1_7/plan_dataflow.c`, `v1_7/plan_dataflow.h`: Per-label sticky model. `plan_dataflow_mark_sticky()` marks a label sticky; the kernel's sticky-unclassified path returns `UNKNOWN` (which suppresses) for any sticky label reaching a node without an explicit disposition. `plan_dataflow_add_permit_in()` is the explicit "this node may see this label" assertion that turns sticky off at a trusted carrier.
- `v1_7/plan_label_policy.h`: Classification surface — `plan_action_desc_t`, `plan_label_class_t`, policy-callback contract, reference table-driven policy.
- `v1_7/plan_dataflow_adapter.c`, `v1_7/plan_dataflow_adapter.h`: `plan_dataflow_populate()` walks an action array against a policy and writes label sets onto the data-flow companion.
- `v1_7/plan_dataflow_pathology.c`, `v1_7/plan_dataflow_pathology.h`: Deterministic JSON refusal output. Names the offending node, the kind of offense (`deny_in` / `unknown_in` / `sticky_unclassified`), the labels involved, and the immediate predecessor edges that carried each offending label.
- `v1_7/tests/test_v17_1.c`: Sticky posture, adapter populate, pathology emission tests (32 checks; cumulative 60).

### Changed

- **Kernel posture: deny-list → per-label sticky (fail-safe).** With no labels marked sticky, behavior is byte-identical to v1.7.0. Production policies should mark sensitive labels sticky to engage the fail-safe path; the v1.7.0 deny-list default of passing unclassified labels silently is inconsistent with VAREK's discipline elsewhere.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check
    ./tests/test_v17_1

### Verify

    git verify-tag v1.7.1

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.7.1

---

## [1.7.0] - 2026-05-30

### Added

- `v1_7/plan_label.h`: Flat-set label primitive. Fixed-capacity bitset (`PLAN_MAX_LABELS = 128`), set-union semantics, allocation-free.
- `v1_7/plan_dataflow.c`, `v1_7/plan_dataflow.h`: Cross-action data-flow kernel. Kahn-topological forward propagation, per-node disposition slots (`origin`, `deny_in`, `unknown_in`), tri-state node-level flow decision.
- `v1_7/plan_dataflow.h`: `plan_decision_join()` — the lattice join over the v1.6 node-axis verdict and the new v1.7 flow-axis verdict. Same `SATISFIED < UNKNOWN < UNSATISFIED` lattice as v1.6, so symmetric suppression composes across both axes.
- `v1_7/v1_6_compat.h`: Read-only access to v1.6 internals via `execution_plan_internal.h`. Two static-inline helpers (`dataflow_plan_get_edge`, `dataflow_plan_get_node_label`) used by propagation and pathology. v1.6 source files are unchanged; tagged v1.6.x releases stay byte-identical.
- `v1_7/tests/test_dataflow.c`: Kernel tests covering canonical exfil, fanout poisoning, suppression precedence, cycle UNKNOWN, two-axis join, determinism, empty plan (28 checks).

### Notes

- **Pre-release / development snapshot.** v1.7.0 ships with a deny-list posture: unclassified inbound labels are SATISFIED by default. That posture is inconsistent with VAREK's fail-safe discipline elsewhere and is replaced in v1.7.1 with per-label sticky semantics. **Install v1.7.1+ instead.** v1.7.0 is published as a pre-release for tag continuity, not as a recommended starting point.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_7
    make check
    ./tests/test_dataflow

### Verify

    git verify-tag v1.7.0

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.7.0 (pre-release)

---

## [1.6.2] - 2026-05-24

### Added

- `v1_6/plan_parser.c`, `v1_6/plan_parser.h`: Text plan-file format parser. Reads `action` and `edge` directives into an owning parsed-plan handle; reports errors with `file:line` precision.
- `v1_6/sample_plan.txt`: Example plan file demonstrating the format.
- `v1_6/warden_v1_4.patch`: Unified diff against `varek/v1_4/warden.c` and its Makefile. Adds a `--plan` CLI flag and a pre-fork plan-verification gate to the v1.4 Warden. On any non-`SATISFIED` plan the supervisor refuses to fork the target; behavior without `--plan` is preserved bit-for-bit.
- `v1_6/integration_test.sh`: End-to-end integration smoke test. Four cases: denied plan blocks the fork, authorized plan emits a `SATISFIED` record, absent `--plan` preserves v1.4 behavior, malformed plan surfaces a `file:line` parse error.
- `v1_6/demo/`: Recorded asciinema cast of the end-to-end demo, a reproducible cast generator (`make_cast.py`), a drop-on-server HTML player page (`index.html`), and an annotated transcript (`DEMO.md`).
- `v1_6/tests/test_plan_parser.c`: Parser unit tests.

### Changed

- `varek/v1_4/warden.c`, `varek/v1_4/Makefile` (on applying `warden_v1_4.patch`): `--plan <file>` flag verifies the declared action graph before `fork()`. Plan-level pathology records are emitted with a `pp-` prefix; the existing per-action records keep their `pr-` prefix, so both coexist in a single stderr stream and are filterable by prefix.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_6
    make check
    git apply warden_v1_4.patch        # from repo root: git apply v1_6/warden_v1_4.patch
    make -C ../varek/v1_4 warden
    ./integration_test.sh

### Verify

    git verify-tag v1.6.2

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.6.2

---

## [1.6.1] - 2026-05-24

### Added

- `v1_6/plan_spec.h`: Declarative plan-input type. Carries action kind, target, parameters, and edges; stable across per-action deciders.
- `v1_6/warden_adapter.c`, `v1_6/warden_adapter.h`: Callback-driven plan builder. `warden_build_and_verify()` takes a `plan_spec_t` and a `plan_decide_fn` callback, constructs an `exec_plan_t`, runs the v1.6.0 evaluator, optionally emits a pathology record, and returns the plan-level decision.
- `v1_6/pathology.c`, `v1_6/pathology.h`: JSON pathology record emission matching the v1.4 Warden's record style. Plan-level records use a `pp-` prefix. Suppression-reason classifier: `none`, `node`, `cycle`, `empty`, `capacity`, `edge_index`.
- `v1_6/adapter_demo.c`: Adapter demo with permissive and denying decider scenarios.
- `v1_6/tests/test_adapter.c`, `v1_6/tests/test_pathology.c`: Adapter dispatch and pathology-format unit tests.

### Notes

- The adapter is callback-driven by design: the v1.6.0 kernel stays independent of any specific per-action policy implementation. A thin shim wrapping the v1.4 `policy_decide()` lands in v1.6.2, not here.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_6
    make check
    make adapter-demo

### Verify

    git verify-tag v1.6.1

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.6.1

---

## [1.6.0] - 2026-05-24

### Added

- `v1_6/execution_plan.c`, `v1_6/execution_plan.h`, `v1_6/execution_plan_internal.h`: ExecutionPlan primitive. Fixed-capacity directed acyclic graph of Actions (1024 nodes, 4096 edges); no dynamic allocation past the plan struct.
- `v1_6/plan_evaluator.c`: Compositional evaluator. Iterative-DFS cycle detection plus per-node decision aggregation under the join over the lattice `SATISFIED < UNKNOWN < UNSATISFIED`. Three-state return with symmetric suppression preserved on both `UNSATISFIED` and `UNKNOWN` from the v1.4 per-action layer.
- `v1_6/plan_demo.c`: Kernel demo binary.
- `v1_6/tests/`: Five test binaries — evaluator basics, symmetric suppression, exhaustive order-invariance (960 permutations across three node-set shapes), fanout poisoning at every position, and cycle detection.
- `v1_6/README.md`, `v1_6/NOTES.md`: Documentation and design rationale.

### Performance

- Verification is a single linear fold with a short-circuit at the top of the lattice, plus one DFS pass for cycle detection. No allocation on the verification path; cycle-detection scratch is in fixed-size thread-local arrays.

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_6
    make check

### Verify

    git verify-tag v1.6.0

### Links
- Release: https://github.com/kwdoug63/varek/releases/tag/v1.6.0

## [1.5.0] - 2026-05-12

### Added

- `v1_5/fast_match.c`: Fast-path policy matcher using sorted prefix arrays with binary-search lookup. Three-state `ALLOW` / `DENY` / `UNKNOWN` decision procedure with symmetric suppression preserved from v1.4.
- `v1_5/smt_probe.c`, `v1_5/smt_probe2.c`: SMT decision-procedure feasibility benchmarks (fresh-context and context-reuse access patterns). Retained for richer policies — regex, integer ranges, multi-rule conjunctions — that the prefix matcher cannot express.
- `v1_5/bench_summarize.py`: Nanosecond-precision summarizer. Backward-compatible with v1.4 pathology logs.
- `v1_5/NOTES.md`: Design notes documenting the hybrid prefix-DFA + SMT architecture decision.
- `v1_5/bench_results_v1_5.txt`: Provenance record (host, kernel, CPU, memory) from the measured benchmark run.

### Performance

- `fast_match`: P50 = 93 ns, P99 = 271 ns, P99.9 = 526 ns across 10,000 decisions on DigitalOcean 1 vCPU / 512 MB. About 160 times below the v1.4 Warden's measured end-to-end P99 of 44 µs (`varek/v1_4/bench_results_v1_4.txt`) — policy-decision time is not the bottleneck in seccomp-unotify enforcement. (Corrected in v1.18.0: this entry said 210x against a 57 µs P99 that no recorded run shows.)
- SMT context-reuse probe: P50 = 465 µs, P99 = 51,959 µs (bimodal distribution). Disqualified from hot-path use; retained for the slow-path role on richer policies.
- No false negatives observed in this benchmark: 0 allows of a deny-target path across the 10,000 decisions (`v1_5/bench_results_v1_5.txt`), with every `UNKNOWN` suppressed to `DENY`. A count from one benchmark, not a proof. (Reworded in v1.18.0 from "Zero false negatives.")

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_5
    make deps    # the solver's C library, for the SMT probes
    make
    ./fast_match 10000 ../v1_4/policy.txt 2> bench_fast.log
    python3 bench_summarize.py bench_fast.log

### Verify

    git verify-tag v1.5.0

### Links
- Pull request: [#11](https://github.com/kwdoug63/varek/pull/11)
- Design notes: [`v1_5/NOTES.md`](https://github.com/kwdoug63/varek/blob/v1.5.0/v1_5/NOTES.md)
- Provenance: [`v1_5/bench_results_v1_5.txt`](https://github.com/kwdoug63/varek/blob/v1.5.0/v1_5/bench_results_v1_5.txt)

---

## [1.4.0] - 2026-05-10

### Added

- `v1_4/warden.c`: Production seccomp-unotify Warden in C. Privileged parent process intercepting syscalls, performing cross-process `/proc/<pid>/mem` extraction, and injecting kernel verdicts.
- `v1_4/policy.txt`: Declarative policy file with `allow` / `deny` verbs across `path`, `host`, and `exec` rule kinds.
- `v1_4/bench_target.c`, `v1_4/target_demo.c`: Benchmark targets for end-to-end pipeline measurement.
- `v1_4/bench_summarize.py`: JSON pathology summarizer producing latency percentile reports.
- `v1_4/Makefile`: Build system for the Warden and its targets.
- `v1_4/README.md`, `v1_4/RFC_ISSUE.md`: Reference documentation.

### Changed

- Warden migrated from Python (`waren.py`) to C for seccomp-unotify call performance.
- Policy evaluation hosted in the supervisor process with cross-process memory extraction at the syscall trap boundary.

### Performance

- End-to-end Warden pipeline (seccomp-unotify + `/proc/<pid>/mem` + kernel injection): P50 = 15 µs, P99 = 44 µs over 10,006 decisions (`varek/v1_4/bench_results_v1_4.txt`). (Corrected in v1.18.0: this entry said P99 = 57 µs, which no recorded run shows.)

### Reproduce

    git clone https://github.com/kwdoug63/varek.git
    cd varek/v1_4
    make
    ./warden ./bench_target 10000 2> bench.log
    python3 bench_summarize.py bench.log

### Verify

    git verify-tag v1.4.0

### Links
- Pull request: [#10](https://github.com/kwdoug63/varek/pull/10)
- Design RFC: [`docs/RFC_seccomp_unotify_design.md`](https://github.com/kwdoug63/varek/blob/v1.4.0/docs/RFC_seccomp_unotify_design.md)



## [1.3.0] - 2026-05-08

### Added

- `v1_3/`: Architecture scaffolding for the supervisor-based defense layer.
- High-speed visual benchmark script for measured rule evaluation.
- `RFC_TEMPLATE.md` and `VAREK_v1.2_RFC.md`: RFC infrastructure documenting fail-closed semantics and linear rule evaluation.
- `CONTRIBUTING.md` and Contributor License Agreement (CLA) details.
- `seccomp_toctou_harness.c`: TOCTOU harness for seccomp-unotify exploration.

### Changed

- Refactored VAREK defense layer and Ant Colony Optimization agent simulation.
- DARPA I2O whitepaper revised for v1.1 and v1.3 architectures.
- License unified to MIT across all source files (resolved earlier Apache 2.0 / MIT inconsistency).
- README consolidated (removed README2 / README3 iterations).

---

## [1.2.1] - 2026-05-03
### Added
- `waren.py`: Supervisor parent process to enforce out-of-band policy evaluation.
- `seccomp_bridge.py`: Kernel translation layer handling simulated OS traps and system call verdicts (`ALLOW` / `DENY`).
- "Warden/Agent" boundary architecture, strictly separating the AI execution space from the policy decision engine.

### Changed
- Moved evaluation logic out of the single-process agent simulator to prove true hard-enforcement capabilities.
- Audit logs are now securely written by the parent process, guaranteeing immutability from child process tampering.

## [1.2.0] - 2026-04-28
### Added
- Official VAREK v1.2 RFC publication detailing fail-closed semantics and linear rule evaluation.
- `evaluator.py`: Core policy decision engine with sub-millisecond execution times.
- `policy.py`: YAML loader for parsing human/AI-readable policy definitions.
- `decision_log.py`: Deterministic audit logging system for system call transitions.
- Simulator agent (`agent.py`) to test standard API access, exfiltration attempts, and fail-closed safety pathways.

---

## [1.1.1] — 2026-04-24

### Added

- `varek_warden.py` — real implementation of the orchestration layer advertised in v1.1. Exposes `configure_backend()`, `execute_untrusted()`, and `subscribe_telemetry()` as callable module-level entry points over the sandbox primitives.
- `varek_guardrails/` package — public re-export surface. Existing intercept files and external code can now `pip install -e .` and `from varek_guardrails import ...` without resolving loose top-level modules by `sys.path` manipulation.
- `pyproject.toml` — PEP 621 package metadata. `pytest` is now an optional dev dependency; production installs no longer require it.

### Fixed

- `configure_backend()` now fails closed when `IsolationBackend.is_available()` returns a non-None unavailability reason string. The prior draft had the check inverted, which would have silently accepted unavailable backends — a fail-open bug in a security primitive.

### Moved

- Smoke tests previously resident in `varek_warden.py` relocated to `tests/security/test_warden_smoke.py`. *(Correction, v1.18.0: that file was never committed; the v1.1 regression tests are `tests/security/test_issue_223_regression.py`.)*

---

## [1.1.0] — 2026-04-20

### Security

**Resolves a subprocess-escape weakness in the v1.0 containment design** reported by @dengluozhang in issue #223. The v1.0 architecture used a PEP 578 audit hook to deny `subprocess.Popen`, `os.exec*`, and related events by matching against a string-based signature list. Review demonstrated two flaws:

1. `sys.addaudithook` installs a callback in the current interpreter only. Child processes spawned via `subprocess.run` execute in a fresh interpreter or a non-Python binary that never inherits the hook. Parent-side audit callbacks cannot observe syscalls in the child. The reporter's proof-of-concept exploited this directly — the malicious payload executed in the child process while the parent hook saw nothing.
2. String-signature denylists on command arguments (`nc -e`, `nmap`, known C2 hostnames) were trivially bypassable via absolute paths (`/bin/nc`), base64-encoded commands, renamed binaries, or any attacker tooling not enumerated in the list.

**Fix:** enforcement moved out of the interpreter and into the kernel. The new reference backend combines seccomp-bpf, cgroups v2, and user/mount/network/IPC/UTS/PID namespaces, loaded under `PR_SET_NO_NEW_PRIVS`. The filter is installed before untrusted code runs, inherited across every `fork` and `clone`, and cannot be dropped by any descendant. `execve` is denied by default, which structurally prevents the subprocess-escape class of bypass regardless of argv content.

Severity: **High**. Users running v1.0 with untrusted code should upgrade.

### Added

- `sandbox.py` — new module. Defines the `IsolationBackend` interface and ships `SeccompBpfBackend` as the reference implementation. Additional backends (gVisor, bubblewrap, Windows Job Objects) will implement the same interface in future releases.
- `ExecutionPayload`, `ExecutionPolicy`, `ExecutionOutcome`, `ResourceLimits` — typed policy and result primitives.
- `default_python_policy()` — safe defaults for untrusted Python execution: allowlisted-only syscall profile, killlist for high-risk syscalls, network denied, 512 MB / 50% CPU / 64 pids / 30 s wall-clock caps.
- `varek_warden.configure_backend()` — installs the active isolation backend. Fails closed if the backend reports unavailable; no silent downgrade.
- `varek_warden.execute_untrusted()` — the v1.1 entry point for running untrusted code. Requires a configured backend.
- `varek_warden.subscribe_telemetry()` — registers callbacks for PEP 578 audit events, now emitted as advisory telemetry only.
- `docs/security/threat-model.md` — explicit in-scope and out-of-scope threats for the containment layer.
- `tests/security/test_issue_223_regression.py` — the reporter's PoC is now a regression test. Must fail to execute under the default policy. Tests also cover subprocess escape via base64-encoded commands, renamed binaries, `os.execv`, plus network isolation, killlist triggers, resource caps, and fail-closed behavior.

### Changed

- **Binary enforcement inverted from denylist to allowlist.** Policy now specifies which interpreters are permitted to run (default: the current interpreter only). Attempts to exec anything outside the allowlist raise `IsolationError` before the child process is spawned.
- **PEP 578 audit hook demoted to telemetry.** The hook still fires and emits structured events to subscribers, but it never raises and never denies. Security no longer depends on it firing. If the hook is evaded, disabled, or crashed by untrusted code, the kernel-level boundary still holds.
- `enforce_strict_mode()` keeps its name and call signature for v1.0 compatibility, but its semantics now arm telemetry only. Callers must additionally call `configure_backend()` and route untrusted code through `execute_untrusted()` to get containment.

### Deprecated

- `KineticIntercept` — retained as an importable symbol so v1.0 code does not break at import time, but the audit hook no longer raises it. Enforcement failures now surface as `sandbox.IsolationError`. The symbol will be removed in v2.0.

### Removed

- String-signature denylist in the audit hook (`threat_signatures = ["nc -e", "nmap", ...]`). Denylists are unsound against adaptive adversaries; this approach has been replaced entirely by the allowlist-based design above.

### Migration from v1.0

Code that called `enforce_strict_mode()` and then ran untrusted payloads in the same process must now:

1. Call `enforce_strict_mode()` as before (arms telemetry).
2. Additionally call `configure_backend()` at startup.
3. Route untrusted code through `execute_untrusted(payload, policy)` instead of executing it in-process.

A v1.0 call that previously looked like:

```python
varek_warden.enforce_strict_mode()
exec(untrusted_code)  # relied on the audit hook to catch escapes — unsafe
```

becomes:

```python
varek_warden.enforce_strict_mode()
varek_warden.configure_backend()
outcome = varek_warden.execute_untrusted(
    ExecutionPayload(interpreter_path=sys.executable, code=untrusted_code)
)
```

### Requirements

- Linux kernel 5.10 or later with cgroups v2 mounted
- Unprivileged user namespaces enabled
- `libseccomp` Python binding: `pip install pyseccomp` or distro equivalent
- Write access to a cgroup slice for the running process. Recommended: systemd unit with `Delegate=yes`, or a pre-created `/sys/fs/cgroup/varek.slice/` owned by the running user.

The reference backend fails closed on hosts that do not meet these requirements. macOS and Windows are not supported by the reference backend.

### Credit

The design flaw addressed by this release was reported by @dengluozhang on issue #223. The proof-of-concept in that thread is included verbatim as a regression test in the v1.1 test suite.

---

## [1.0.0] — 2026-04-06

Initial public release under the MIT license.

### Added

- Statically-typed AI/ML pipeline programming language compiling to native code via LLVM.
- Hindley-Milner type inference extended to tensor shapes.
- `varek_warden.py` — PEP 578 audit hook-based runtime intercept for OS-level syscalls spawned from agentic execution contexts.
- `enforce_strict_mode()` — parent-interpreter audit hook arming for code-interpreter tool containment.

### Known limitations (addressed in 1.1)

The v1.0 containment model assumed the parent interpreter could observe and deny syscalls made by untrusted code. This assumption did not hold for child processes spawned via `subprocess`, and the accompanying string-based signature denylist was not adequate against adaptive adversaries. See the 1.1 security note above.
