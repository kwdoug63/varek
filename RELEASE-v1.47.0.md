# VAREK v1.47.0 — Approvers From Your Identity Provider

> **Not released as a number.** v1.47.0 was not tagged. Its 24-hour soak ran December 1 to 2, 2026, and did not pass: Ubuntu's automatic updates replaced Python during the run, and run B's builds were refused from then on (381 of 1,296 turns done). Its other runs and both pack tests passed. Its work ships in v1.48.0 (`RELEASE-v1.48.0.md`), whose soak passed and covers it (the shared soak's run F). These notes record what v1.47 built. The upgrading steps below apply when upgrading to v1.48.0 from v1.46.0.

Since v1.42, a `step_up` rule could put a call to a person, but the approver was a Unix user on the run's socket, or the holder of a pinned key. v1.47 lets the company's **identity provider** say who approved, from chat and on Kubernetes:
- **An approval is an ID token bound to one proposal.** The approver presses Approve on a Slack or Teams card and signs in at the IdP. The token's `nonce` is the digest of the run, the proposal and the grant's exact text, so it approves only the grant they were shown, once, within 300 seconds.
- **The Warden verifies it.** `warden-secrets` checks the token against the issuer's keys. The Warden checks the nonce, the rule's IdP group (`approvers=idp:GROUP`), the token's age and its `jti`. The grant's record names `idp:ISSUER#SUBJECT`, never the token.
- **The relay carries it and decides nothing.** `varek-approval-relay` posts the cards, runs the sign-in and hands the token to the run. It can't make an approval the IdP didn't sign, nor turn one into another.
- **A grant can be withdrawn.** Root, or an approver of the grant's rule with a token bound to that grant, can revoke it. From then on it allows nothing, and the record says who revoked it.
- **On Kubernetes too.** The node agent takes approvals on an endpoint of its own. `notify=` and `mode=hold` work under it, and so do standing grants (a new `VarekGrant` kind) and approved plans. The Helm chart runs the relay, with a bridge in each node agent's pod.

The policy grammar moves to 1.47: the new lines need `require warden 1.47`, and an older Warden refuses them (it fails closed). A policy without them decides as before.

> Not reviewed by a human or a third party, or by a separate review pass: the changes were tested as below.

MIT · github.com/kwdoug63/varek

## Summary

- **The grammar, in the procedure, the checker and the oracle** (#289).
  - **`trust approver-issuer URL audience AUD [jwks URL] [groups=CLAIM]`** names an IdP whose ID tokens may approve, apart from the issuers of users' tokens (v1.28.1). The same issuer and audience under both is refused, so a user's token can never approve.
  - **`approvers=idp:GROUP`** on a `step_up` or `defer` rule, alone or beside a Unix group.
  - **A grant from an IdP** ends with `approver idp:ISSUER#SUB group=GROUP`.
- **The token, verified** (#291).
  - **The approvers' socket** takes `approve ID idp-token -` or `deny ID idp-token -`, with the token on the next line.
  - **`warden-secrets`** verifies it with v1.28.1's JWT code: the issuer, the audience, the signature, `iat`, no `act` claim.
  - **The Warden** checks D1's nonce, the group, the age (300 s), and the `jti`, which may be used once in a run.
  - **The record:** the grant names the subject, email, group, nonce, `jti`, the token's SHA-256 and the algorithm. The audit checks each again.
- **The approval relay** (#292, #293; `tools/varek_approval_relay.py`).
  - **Slack:** cards made of `plain_text`. A press is verified by Slack's `v0` signature, and the sign-in link is ephemeral, shown only to the person who pressed.
  - **Teams:** Adaptive Cards made of `TextRun`s. A press is verified by the Bot Framework's JWT, and the link goes to the presser in a one-to-one chat. Teams needs a single-tenant bot.
  - **The sign-in** is OIDC's authorization code flow with PKCE (S256) and `prompt=login`. The relay's own page shows the grant's exact text, and a cookie binds the browser that started the sign-in.
  - **How it runs:** as its own user, with secrets read from files, never from the command line or the environment, and under a hardened systemd unit.
- **Revocation** (#294).
  - **Who may revoke:** root, with `varek revoke-grant RUN GRANT` on the run's control socket, or an approver of the rule. An IdP approver's token is bound to the grant (D7's nonce).
  - **The record:** `grant_end`, ending `revoked`, with the grant's uses and who revoked it.
  - **The audit** checks each revocation, and that no use of the grant comes after it.
  - **The relay** puts a Revoke button on each approval's outcome.
- **Kubernetes** (#295, #296, #297).
  - **The node agent's endpoint:** `/run/varek-approve/node.sock`. A request names its run first. The listener hands the connection to that run's supervisor, which takes requests carrying an IdP's token only.
  - **`notify=` and `mode=hold`** work under the node agent.
  - **Standing grants and approved plans:** a `VarekGrant` names its policy and carries the grant's text and its signature. A `VarekPlan`'s `spec.approval` holds the plan's approval. `nodeAgent.requireApprovedPlan` runs no pod whose plan isn't approved by a key its policy pins.
  - **The chart's relay** (`relay.enabled`): one relay behind a Service, and a bridge container in each node agent's pod. It sits there because the node agent posts `notify=` from its own network namespace. Messages between the relay and the bridges are signed (HMAC-SHA256, for one node, each answer taken once). Tested on a two-node kind cluster: a pod's approval crosses from the relay on one node to the node agent on the other.
- **The exports and the documents** (#298).
  - **Every export names the person** who approved, denied or revoked. In OCSF the actor's user is the IdP's subject, with the issuer, name, email, group and the token's `jti`; the relay that carried the token is kept apart. Each revocation is an event of its own. SecOps, Sentinel (`Approver` and `IdpIssuer`), Splunk and OpenTelemetry carry the same.
  - **The threat model** gains trust boundary 25: the IdP, the relay, the bridge and the node agent's endpoint.
  - **The trusted computing base** gains the token's checks and the endpoint as trusted parts, and the relay and the bridge as untrusted ones.
- **The release** (this PR): the shared soak's run F, whose approvals all come through the relay against stand-ins for Slack and an IdP; the notes; the versions.

### What changes for a user

| | Before | v1.47.0 |
|---|---|---|
| The policy grammar | 1.46 | 1.47: `require warden 1.47` for the new lines |
| New policy lines | — | `trust approver-issuer ...`; `approvers=idp:GROUP`; a grant's `approver idp:...` line |
| The approvers' socket | `approve ID`, `deny ID` (a Unix approver) | also `approve`/`deny`/`revoke-grant ID idp-token -`, and `revoke-grant ID` |
| Records | … | a grant's `approver_idp`; `grant_end` (revoked) with `revoker_idp` |
| `varek` | … | `revoke-grant RUN GRANT [--reason TEXT]` |
| New tools | — | `varek-approval-relay` (Slack, Teams, an IdP's sign-in); on Kubernetes, its bridge |
| The node agent | refused `notify=`, `mode=hold`, IdP approvers, grants and approved plans | takes each; `--node-approvals`, `--require-approved-plan` |
| The chart | — | `relay.*`, `node.approvals`, `nodeAgent.requireApprovedPlan`; the `VarekGrant` CRD and `VarekPlan`'s `spec.approval` |
| Exports | the approver's Unix user | the person: an IdP's subject, issuer and email; revocations as events; Sentinel's `Approver` and `IdpIssuer` columns |

**Upgrading:**
- **Nothing changes for a policy without the new lines.** A policy that uses them says `require warden 1.47`, and a Warden before 1.47 refuses it.
- **The IdP:** register the relay as an OIDC client. Its client ID is the policy's `trust approver-issuer` audience, and its redirect URI is the relay's `PUBLIC_URL/callback`. Make the group named in `approvers=idp:` one the token's groups claim carries. Ask the IdP for short sessions and MFA: a stolen session can approve what its person may.
- **The relay:** follow `tools/varek_approval_relay.py`'s header, or `relay.*` in the chart. Expose it to Slack or Teams and the approvers' browsers through TLS.
- **The CRDs chart:** upgrade it first, for `VarekGrant` and `VarekPlan`'s `spec.approval`.
- **Sentinel:** deploy `azuredeploy.json` again for the `Approver` and `IdpIssuer` columns.
- **Splunk:** update the app for the new field aliases.

## Tested

- **CI** on every PR (#289 to #298, and this release's PR), on x86-64 and arm64, running every job its files trigger. That includes:
  - the Warden build's suites, with `test-v1470`;
  - the Rocky Linux 9 and Amazon Linux 2023 host suites;
  - the container image's sweep;
  - the node agent's suites;
  - the CRI-O and containerd cells;
  - the chart on kind, and the relay on a two-node kind cluster;
  - CodeQL.
- **`make test-v1470`: PASS, 184 checks,** on Linux 6.18, as root:
  1. the grammar in all three readings;
  2. the token's verification and its forgeries;
  3. the relay with Slack;
  4. the relay with Teams;
  5. revocation;
  6. the exports.
- **`make test-v1340`: PASS, nothing skipped,** in this container (cgroup v2 mounted for the suite in a mount namespace of its own). Its new sections:
  - 18: approvals under the node agent;
  - 19: standing grants and approved plans;
  - 20: the relay and a node's bridge, each as its own user, under a node agent and runc.
- **`make test-v1460`: PASS, 197 checks;** `make test-cli`: 333 passed, 1 skipped.
- **The shared soak's six-minute trial,** in the release's container: `soak_check: PASS` (0.1 h, a turn every 10 s), every run's Warden 1.47.0.
  - **Run F:** 36 turns, 36 held reads approved through Slack, the relay and the stand-in IdP (p50 231 ms, p99 491 ms from the read to its approval), and 3 reads denied, refused. The records agree exactly: 39 proposals, 39 posted to the relay, 36 ending `approved` and 3 `denied`, 36 grants, each naming the IdP's subject. The approver made 36 approvals and 3 denials. Its audit passed. The relay used 28 to 29 MB, flat over the run.
  - **Runs A to E as before,** on the 1.47.0 Warden.
- **The 24-hour soak did not pass,** December 1 to 2, 2026 (CST), on three AWS instances:
  - **The shared soak** (17:15:22 to 17:17:17 the next day): `soak_check: FAIL`. Ubuntu's `unattended-upgrades` took Python 3.12 from 3.12.3-1ubuntu0.17 to 0.18 at 00:18:46, and run B's builds were refused from 00:19:27 (`PermissionError` on `python3`): 381 of its 1,296 turns of work were done. Its probes held, 48 of 48 each, and its audit passed. Runs A, C, D, E and F passed.
  - **The sector packs on the core build:** `packloop: PASS`, 1,440 of 1,440 runs, crypto provider `default`.
  - **The same packs on the Defense build in FIPS mode:** `packloop: PASS`, 1,440 of 1,440 runs, crypto provider `fips`.
  - These lines come from a report read on the hosts on December 2. The raw output was not kept. Until January 1, 2027, these notes said the soak was not run.

## Known limits

- **The relay keeps its proposals in memory.** After a restart, it answers a press on an earlier card with "not open"; later proposals get new cards.
- **The approver can still be deceived** about what a call is for, as in v1.42. The nonce makes sure they approve exactly the grant they were shown.
- **A stolen IdP session** approves what its person may. Bounding that (MFA, short sessions) is the IdP's job; the record names the subject.
- **On Kubernetes, answers cross the cluster's network unencrypted,** from the relay to a node's bridge. Each carries a token good for one approval of one proposal, once, for 300 seconds. A CNI that encrypts the pod network keeps even that from being seen.
- **The chart's relay isn't offered on OpenShift yet:** its fixed user isn't one `restricted-v2` gives.
- **Not tested live:** a real Slack workspace, Teams tenant or IdP. The relay was tested against stand-ins; the live check is a ship gate of its own.
- **Unchanged from v1.46.0:** the limits in `RELEASE-v1.46.0.md`.
