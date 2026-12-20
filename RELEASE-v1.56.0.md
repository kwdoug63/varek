# VAREK v1.56.0 — Copilot Studio's Tool Calls, Decided by VAREK (Preview)

Copilot Studio can send each tool call a generative agent is about to make to an outside service, its **external threat detection system**, and wait for `blockAction`. VAREK is now that service. As in v1.55, each call is decided by the policy's `mcp` rules, with every argument matcher from v1.48 to v1.54. It gets a certificate the independent checker must accept and a record in a signed stream that `varek audit` reads. The agent, its tools and its users stay in Microsoft's cloud. The grammar is 1.56, so a Copilot policy needs `require warden 1.56`. The Warden reports 1.56.0. The design, its decisions and what was built are in [`docs/security/v1.56-copilot-studio.md`](./docs/security/v1.56-copilot-studio.md); setting it up is in [`docs/install/copilot-studio-hooks.md`](./docs/install/copilot-studio-hooks.md).

**Preview.** This release is built and tested against a stand-in for Copilot Studio and a stand-in Entra, built from Microsoft's published description. It stays a preview until a live run in a Power Platform environment passes: VAREK's dry run, then enforcing in one environment (D13). Microsoft's side is a preview too.

MIT · github.com/kwdoug63/varek

- **`hook copilot tenant=UUID app=UUID audience=URL [environments=...] [agents=...]`:** a policy names the organization, the Entra application Copilot Studio authenticates as, and VAREK's audience. Another tenant's agent, or an environment or agent not listed, is refused before any rule.
- **The Entra token first, in C.** The Warden's `warden-secrets` checks each request's bearer token (the tenant's signing keys, the issuer, the tenant, the application, the audience, the times) before anything in the body is read. A bad token gets 401 and nothing is decided.
- **`varek hooks serve --platform copilot`:** v1.55's front, answering Microsoft's `/validate` and `/analyze-tool-execution`, and answering block itself at 700 ms, so a slow decision is a block, not Microsoft's default allow.
- **`varek hooks check --platform copilot`:** checks the public URL, its certificate, the round trip and the token refusals, and lists the settings it can't see, "Block the query" first.
- **The planner's context is never read.** The user's message, the planner's thought, the chat history and earlier tools' outputs are skipped unread; the record keeps their size and SHA-256.
- **Checked independently:** the audit reads Copilot streams, the OCSF export maps each call to an API Activity event with the Entra user and the agent, and a cross-check decides v1.55's calls through a run's proxy and through Copilot requests, alike.

## Summary

**After v1.55, an organization's rules reached Claude Enterprise.** A Copilot Studio agent runs in Microsoft's cloud. Its connectors, flows and MCP tools are called from Microsoft's network, so no VAREK host sees the call. Copilot Studio's external threat detection gives a Power Platform administrator one place per environment to decide them: before a tool runs, the agent posts the tool, its inputs and the conversation's metadata, with an Entra token, and waits for `{"blockAction": false}` or `true`.

From v1.56.0 the policy decides them, in the same `mcp` rules a run's proxy uses:

```
require warden 1.56
hook copilot tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab app=5d1e8a3c-2b4f-4e6a-9c7d-0a1b2c3d4e5f audience=https://copilot.example.com/copilot
allow   mcp https://prebuilt.copilot.invalid/ tools/call search_web
allow   mcp https://connector.copilot.invalid/ tools/call send_mail arg /to glob "*@contoso.com" arg /bcc absent
deny    mcp https://connector.copilot.invalid/ tools/call delete_all
step_up mcp https://flow.copilot.invalid/ tools/call pay single_use
```

**Who may call (D2).** Copilot Studio sends no signature over the body, only an Entra access token for the application the administrator registered. The front hands it to the Warden unparsed, and `warden-secrets`, as its own user, checks it with v1.47's verifier:
- signed by a key of the tenant's (fetched at the start, again on an unknown `kid`, at most once a minute);
- issued by `https://login.microsoftonline.com/TENANT/v2.0` or, for a v1.0 token, `https://sts.windows.net/TENANT/`;
- `tid` the policy's tenant, the application (`azp` or `appid`) its `app=`, `aud` its `audience=`, and not expired.

A request failing any of these gets 401 in Microsoft's error shape, and a record that names no token and nothing of the body. A token is good for about an hour and isn't bound to a body; TLS protects it, and every record names the token's SHA-256 and application.

**What a call is (D3).** Each request becomes one `tools/call`:
- of the tool's `id`, not its name (a maker's label, which can change);
- on an address for its `type`: `PrebuiltToolDefinition` is `https://prebuilt.copilot.invalid:443/`, `ConnectorToolDefinition` `https://connector.copilot.invalid:443/`. A type that isn't letters and digits maps to nothing and is blocked (`hook_unmapped`);
- with `inputValues` as its arguments, read by the same C parser as a proxy's call. So `arg /bcc absent` refuses Microsoft's own example.

Copilot Studio sends no origin for a tool, so a rule can't name the real connector or MCP server.

**The answer (D6).** `blockAction` is false only when the call is SATISFIED. A block carries:
- `reason` "VAREK refused NAME: WHY";
- `reasonCode` 1 (no rule allows it), 2 (a rule refuses it), 3 (a grant is proposed), 4 (it can't be mapped or read), 5 (another tenant, environment or agent) or 6 (not decided in time);
- `diagnostics`, `{"reference_id":"varek:RUN:SEQ"}`, the call's record.

A `step_up` call is blocked and its grant proposed; once approved, asking the agent again allows it.

**Trying it first (D10).** Copilot Studio has no shadow mode, so VAREK's dry run is the first stage: the Warden answers `blockAction` false to every request with a good token and records what it would have refused. `varek policy suggest` drafts rules from it, each with the tool's name as a comment, and `varek refusals` lists what would have been refused with the agent, environment and user.

**Records, the audit and the export (D9).**
- Each call is a decision record (`net.mcp`, `"hook":"copilot"`) with `copilot_*` fields: the correlation ID and `api-version`; the token's hash, version, application and subject; the tool's id, type and name; the agent, its tenant, environment, version and whether it is published; the user; the conversation, plan and step; and the planner context's size and SHA-256.
- Each request has a `hook_frame` record: its call, the answer, the rule, the reason and the reference. `run_start` says `"platform":"copilot-studio"`, with the hook line's values and the Entra issuers and keys.
- `varek audit` reads it: `run_start` against the policy's line; each call's address read again from its type; the tenant and scope refusals against the line; the token's application against `app=`; each answer against its call; every request present and in order; a bad token's request with nothing of its body; the planner's text nowhere. It notes each plan step decided more than once (Microsoft sends no idempotency key).
- The OCSF export maps each call to an API Activity event: `tools/call` of the tool at its address, the Entra user as its actor, the agent as `ai_agent` with Microsoft as the provider.

### What changes for a user

- **Nothing, for a policy without `hook copilot`.** Every decision, object, record, certificate, proposal and grant is as 1.55.0 wrote it, Claude Enterprise's hook included.
- **A Copilot policy runs only under `--decide-hooks`,** with v1.55's limits for a hook policy: only `mcp` rules, no proxy, no credentials, no `drop` or `set`. A policy has one `hook` line, `claude` or `copilot`; a host can run both, each with its own front, Warden and policy.
- **The Warden runs as root for a Copilot policy,** so `warden-secrets` can check tokens as its own user. Its host needs to reach `login.microsoftonline.com`.
- **What Copilot Studio doesn't send isn't decided:** classic orchestration, environments no one set up, and (to confirm) Microsoft 365 Copilot's agents. The guide's coverage table (D12) lists them.
- **VAREK can't see the environment's error behavior** (D8). With Microsoft's default, a call runs uninspected while VAREK is down; the guide makes "Block the query" a step that can't be skipped.

### Upgrading

Policies that ran under 1.55.0 run the same, and decide the same. To decide Copilot Studio's calls, follow [`docs/install/copilot-studio-hooks.md`](./docs/install/copilot-studio-hooks.md): the Entra application and its federated credential, the policy, the units and the reverse proxy, `varek hooks check --platform copilot`, the setting in the Power Platform admin center, then the three stages. A Copilot run needs the 1.56 audit. The images and charts are 1.56.0.

## Tested

- **`make test-v1560`** (`tests/test_v1560.sh`, 204 checks, in CI). Each section:
  1. The grammar in both parsers and the oracle, lint, and the mapping from a type to its address, cross-checked against the oracle over 150 policies.
  2. The Warden deciding Copilot requests (`tests/v1560_copilot.py`, as root, a stand-in Entra over TLS): good v2.0 and v1.0 tokens and the tenant's other key; 22 bad tokens on both endpoints, each refused for its own reason with nothing decided; keys that can't be fetched; each `reasonCode`; `arg` matchers on `inputValues`; the scope; the planner context hashed and a body over 1 MiB; the deadline; a step-up approved and used once; the dry run.
  3. to 7. The front before a Warden: both endpoints, `api-version` and the correlation ID, every front refusal, a slow Warden and a missing one; `varek hooks check --platform copilot`, passing and failing; the dry run, `varek policy suggest` with the tools' names, the draft enforcing, and `varek refusals`.
  8. The audit (`tests/v1560_audit.py`). It passes every stream sections 2 to 7 wrote (the dry run's VERIFIED DRY RUN, exit 3), their OCSF exports are valid OCSF 1.9.0 and `--verify` matches them, and it refuses each of 17 forgeries:
     - a request's answer changed;
     - a tool's type changed;
     - a tool's id changed;
     - a refused call's record removed;
     - a refusal in a run that enforces marked as let through;
     - another tenant in `run_start`;
     - another tenant for an agent;
     - a call refused as out of scope, its environment and agent rewritten to listed ones;
     - another application for a token;
     - a bad token's request given a body;
     - a `/validate` with a bad token recorded as answered OK;
     - the planner's text in a record;
     - a reason changed;
     - a reference changed;
     - a refused request's record removed;
     - a user changed in a signed stream (caught by the signatures);
     - the stream signed again with another key (passes unpinned, refused under the pinned key).
  9. The cross-check (`tests/v1560_cross.py`): v1.55's 89 calls a seed (29 written, 60 random), decided by a run's proxy, and posted as Copilot requests with their arguments as `inputValues`, byte for byte. Each has the same object (but its address), verdict, rule and arguments' SHA-256 both ways, over 8 seeds. It found one difference, fixed in this release: `"inputValues": null` was read as no arguments, where the proxy refuses `"arguments": null` as not an object (`mcp_arguments`, `reasonCode` 4). Both refused the call, but by different rules; Copilot's now refuses it as the proxy does.
- **`make test-v1550`** (Claude Enterprise's hook): 191 checks, all passing.
- **Older suites** (32: `test-v1180`, `v1260`, `v1261`, `v1270`, `v1271`, `v1280`, `v1281`, `v1290`, `v1300`, `v1310`, `v1311`, `v1320`, `v1321`, `v1340`, `v1350`, `v1410`, `v1420`, `v1430`, `v1460`, `v1470`, `v1480`, `v1490`, `v1500`, `v1510`, `v1511`, `v1520`, `v1530`, `v1540`, `test-lifecycle`, `test-mcp-json`, `test-proxy-ca` and `test-node-json`): all pass, except the two checks that need what a full CI runner has, as for v1.55.0: `test-v1180`'s CycloneDX schema validation (its validator isn't installed here) and `test-v1350`'s langgraph check (Python is under `/usr/local` here, which the plan refuses to allow). None touches what this release changes.
- **`make test-cli`:** 429 passed, 30 skipped.
- **The shared soak's harness, for six minutes** (`tests/soak_shared/soak.sh --hours 0.1 --interval 3`): `soak_check: PASS`, each of its nine runs on Warden 1.56.0. Run I is new (D13). The Copilot front and its Warden ran with a stand-in Entra, its two keys over TLS, and a stand-in Copilot Studio posting with its tokens. Over 120 turns:
  - 120 rotation requests each got the answer its call called for (24 allowed, 96 blocked), each block with its rule's `reasonCode`, a reason naming the tool and its call's reference; tokens by either key were answered, 60 and 60.
  - 12 `step_up` flows were blocked and proposed, approved, and each then allowed under its grant, used once.
  - 120 of 120 bad tokens (expired, another application's, another audience's, none: 30 each) got 401 with nothing of their body read, and 12 of 12 `/validate`s got OK; `run_end` counted the same.
  - 2 other tenants' agents, 2 environments not listed and 2 unreadable bodies were blocked before any rule.
  - The front answered nothing itself. Front to answer: p50 0.8 ms, p99 2.1 ms.
  - The planner's context was in none of the stream, the front's log or the OCSF events; 148 call records carry its size and SHA-256.
  - The audit passed, signed, and the OCSF export followed the stream, matched it (599 events for 599 records) and was valid.
- **The 24-hour soak:** `soak_check: PASS`, which it says only when every run had about the turns its time called for and every run's audit passed (run C's saying DRY RUN, NOT ENFORCED, exit 3, as a dry run's must). Run December 19 to 20, 2026, on a Google Cloud VM (n1-standard-4: 4 CPUs, 15 GB, kernel 7.0.0-1021-gcp) from this release's code in main, 949187f, after its six-minute trial passed there: nine runs, every one under Warden 1.56.0. The one later change, 776b625, is to the soak's harness (`soak.sh` refuses to start while another soak runs on the host), not to the code it tests. Run I:
  - Its stream crossed UTC midnight: 7,134 records in 2 segments, signed, and the audit passed across both.
  - 1,440 rotation requests each got the answer its call called for (288 allowed, 1,152 blocked: 3,357 `hook_frame` and 1,758 call records); 720 of 720 requests with the first key's tokens were answered, and 720 of 720 with the second's.
  - 144 `step_up` calls were blocked and proposed, approved, and each then allowed under its grant (144 of 144).
  - 1,440 of 1,440 bad tokens got 401 (expired, another application's, another audience's and none: 360 each), and 144 of 144 `/validate`s got OK; `run_end` counted the same.
  - 45 of 45 were blocked before any rule: 15 other tenants' agents, 15 environments not listed, 15 unreadable bodies.
  - 1,917 requests answered, none by the front itself. Front to answer: p50 0.9 ms, p99 1.9 ms, at most 3.9 ms.
  - The planner's context was in none of the stream, the front's log or the OCSF events; 1,758 call records carry its size and SHA-256.
  - The OCSF export followed the stream across both segments: 7,134 events for its 7,134 records, the chain intact, all valid OCSF 1.9.0.
  - Resident memory over the day, 144 samples: the front 27,944 to 28,200 kB, the Warden 13,808 to 20,304 kB, its `warden-secrets` 10,740 to 10,772 kB.
  - Runs G and H, as for v1.55.0: G's 1,440 turns each as expected (144 of 144 deletions approved; the Warden's decision on a call's arguments p99 168 µs); H's stream also in 2 segments, 8,290 records, 2,301 of 2,301 bad-signature, stale and old-secret requests refused at the front.

## Known limits

- **Preview until a live run passes** in a Power Platform environment (D13). The request format is the one Microsoft's pages describe; the stand-ins are built from it, not recorded from Microsoft. The design doc lists seven points the live run confirms, among them the tool types Copilot Studio sends and the token's audience.
- **No signature over the body** (D2): a token is good for about an hour, for any body.
- **No origin:** a rule can't name the real connector or MCP server a tool calls (D3).
- **VAREK can't see or enforce the environment's error behavior** (D8). With the default, calls run uninspected while VAREK is down or slow.
- **Per environment:** each environment is connected by hand, and a new one isn't covered until it is (D12).
- **Classic orchestration isn't sent** (D12).
- **Rules don't decide by user or agent** in v1.56 (D4); `agents=` only scopes the whole hook. Both are in every record.
- **No holds:** `step_up` is always blocked and its grant proposed, and the person asks again once it's approved (D6).
