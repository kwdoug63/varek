# VAREK v1.57.0 — ChatGPT's Tool Calls, Decided by VAREK (Preview)

ChatGPT Enterprise and Business connect custom MCP servers by their HTTPS URL, and call their tools from chats, workspace agents and deep research. VAREK is now that server. ChatGPT connects to VAREK, and VAREK decides each request by the policy's `mcp` rules, with every argument matcher from v1.48 to v1.54, then forwards what it allows to the organization's real MCP server with a credential only the Warden holds. Each request gets a certificate the independent checker must accept and a record, naming the user, in a signed stream that `varek audit` reads. The grammar is 1.57, so a ChatGPT policy needs `require warden 1.57`. The Warden reports 1.57.0. The design, its decisions and what was built are in [`docs/security/v1.57-chatgpt-enterprise.md`](./docs/security/v1.57-chatgpt-enterprise.md); setting it up is in [`docs/install/chatgpt-enterprise.md`](./docs/install/chatgpt-enterprise.md).

**Preview.** This release is built and tested against a stand-in for ChatGPT, a stand-in identity provider and a stand-in reverse proxy, built from OpenAI's and MCP's published descriptions. It stays a preview until a live run in a ChatGPT Business or Enterprise workspace passes: VAREK's dry run first, then enforcing on one server (D14).

MIT · github.com/kwdoug63/varek

- **`hook chatgpt issuer=URL base=URL [clients=ID,...] [user-header=X-NAME]`:** a policy names the organization's identity provider and VAREK's public base URL, beside v1.43's `mcp gateway` lines. Each gateway is served at its own route, `base` plus the server's host and path, and is its own custom MCP server in ChatGPT.
- **In the path, failing closed.** ChatGPT has no hook to answer, so VAREK stands in the path instead (D1). If VAREK is down, the tools can't be reached.
- **The user's token first, in C.** `warden-secrets` checks each request's bearer token (the issuer's keys from its discovery document, the issuer, the audience as the request's own route, the times, and `clients=`) before anything in the body is read. A bad token gets 401 with the MCP challenge, so ChatGPT signs the user in again.
- **The user's token never reaches the server.** The server gets the run's own credential, held in `warden-secrets`, and, if the policy asks, the verified user in a header.
- **Exactly a gateway call.** Every JSON-RPC request is decided by `mcp:SERVER#METHOD/NAME`, as v1.43's gateway decides a local agent's, so one policy serves both, and a rule names the real server.
- **`varek hooks serve --platform chatgpt` and `varek hooks check --platform chatgpt`:** the routes, the protected-resource metadata, the challenge, and a check from outside that a client without OpenAI's certificate is refused.
- **Checked independently:** the audit reads ChatGPT streams, the OCSF export maps each call to an API Activity event with the identity provider's user and ChatGPT as the client, and a cross-check decides v1.55's calls through a local agent's gateway run and as ChatGPT requests, alike.

## Summary

**After v1.56, an organization's rules reached Claude Enterprise and Copilot Studio.** Both send each tool call to an outside service and wait for allow or block. ChatGPT doesn't: OpenAI's pages describe no such hook. What ChatGPT Enterprise and Business do have is custom MCP servers: an administrator enters a remote MCP server's URL, and ChatGPT calls its tools from OpenAI's network. No VAREK host sees those calls.

From v1.57.0 VAREK is the server ChatGPT connects to, and the policy decides every request in the same `mcp` rules a gateway run uses:

```
require warden 1.57
hook chatgpt issuer=https://idp.example.com/ base=https://varek.example.com clients=chatgpt-connector user-header=X-Varek-User
mcp gateway https://jira-mcp.internal/mcp
credential jira from file:/etc/varek/jira.token audience=https://jira-mcp.internal/mcp opaque
allow   mcp https://jira-mcp.internal/mcp initialize credential=jira
allow   mcp https://jira-mcp.internal/mcp tools/list credential=jira
allow   mcp https://jira-mcp.internal/mcp tools/call create_issue arg /project in ["ENG","OPS"] credential=jira
deny    mcp https://jira-mcp.internal/mcp tools/call delete_issue
step_up mcp https://jira-mcp.internal/mcp tools/call close_sprint credential=jira single_use
```

In ChatGPT, the server's URL is the route `https://varek.example.com/jira-mcp.internal/mcp`.

**Where VAREK sits (D1, D2).** The front, `varek hooks serve --platform chatgpt`, is the MCP server ChatGPT reaches, behind the organization's reverse proxy, which requires OpenAI's client certificate (D4). The front sends the Warden the bearer token and the route, never the body. The Warden checks the token, then hands the front a connection to `warden-proxy`, announced as this request's. On it, the proxy runs v1.43's gateway path unchanged: it reads and decides the JSON-RPC body, adds the credential, speaks TLS to the server, and relays the answer. So the front never holds a credential, and every byte it sends on is read and decided first.

**Who may call (D3).** The token must be signed by a key of the issuer's `jwks_uri`, found by its `kid`; its `iss` the policy's issuer; its `aud` (or `resource`) the request's own route, so a token for one server can't be used at another; within its times, with 300 s of skew; and, with `clients=`, its `azp` or `client_id` one of ChatGPT's registered clients. A failed check gets 401 with `WWW-Authenticate: Bearer resource_metadata="…"` naming the request's `chatgpt_request` number, and a record with no claims, no token and nothing decided. Each record names who called, by the identity provider's `sub` and `email`, and the token and its `jti` only as SHA-256s.

**What a request is (D5, D6).** One request on a route, `POST` to exactly that route's server, decided as a gateway call: `initialize`, `notifications/*`, `tools/list`, `tools/call` and the rest each need a rule. A `tools/call`'s arguments are read by the same C parser as a proxy's and decided with every matcher, and v1.48's narrowing (`drop` and `set`) reaches the server, because VAREK forwards the call itself. `_meta`'s `openai/subject` and `openai/session` are recorded, its location never; the answer passes back unchanged, and its status and SHA-256 are recorded.

**The answer (D7).** A refused `tools/call` gets HTTP 200 with a tool result marked `isError: true`, "VAREK refused TOOL: WHY (varek:RUN:SEQ)", so ChatGPT's model sees the reason and can tell the user. Any other refused method gets v1.31's JSON-RPC error in a 403. ChatGPT can't wait, so a `step_up` call is refused at once with its grant proposed; once a person approves it, asking again allows it, once.

**Trying it first (D11).** ChatGPT has no shadow mode, so VAREK's dry run is the first stage: it forwards every call with a good token and records what it would have refused. `varek policy suggest` drafts rules from it, and `varek refusals` lists what would have been refused, with the user.

**Records, the audit and the export (D10).**
- Each request is a `chatgpt_request` record: its answer and rule; the route, server and connection; the issuer, `sub`, `email`, client, the token's and `jti`'s SHA-256s and `exp`; the `Mcp-Session-Id`; the latency. Its connection's `net.mcp` record carries the request's number, `sub`, and `openai/subject` and `openai/session`; the connection's `proxy_close` the server's HTTP status and the answer's SHA-256. `run_start` says `"platform":"chatgpt"` with the line's values and each route.
- `varek audit` reads it: `run_start` against the policy's line, each route from its gateway, every request present and in order, each answer by its rule, a refused token with no claims and no connection, a forwarded one with the policy's issuer and a client of `clients=` and not expired, each connection dialed once to its route's server with at most one call by its request's user, no user's location, each close with the server's status and the answer's hash, and `run_end`'s counts. Each call's certificate is checked again and each refusal asked of the policy again, as for any gateway call.
- The OCSF export maps each call to an API Activity event: the identity provider's user as its actor, ChatGPT the application with its client ID, the server its destination, ChatGPT as `ai_agent` with OpenAI as the provider. Each request is an Application Lifecycle event of its own.

### Fixed

- **`varek audit` failed honest logs of a gateway that couldn't be reached.** With an `mcp gateway` line, when the server's name didn't resolve (a DNS outage, say) or resolved only to an address VAREK refuses, the Warden refused each call and recorded it correctly. The audit then failed the whole log, and `varek_ocsf` exported none of it. It did the same to a log from `proxy inspect` with a gateway, when an agent was refused going straight to the gateway's host. Both now pass. Earlier releases' audits have the fault too: run this one on such a log. Decisions and records are unchanged, and an edited mark is still refused.

### What changes for a user

- **Nothing, for a policy without `hook chatgpt`.** Every decision, object, record, certificate, proposal and grant is as 1.56.1 wrote it, Claude Enterprise's and Copilot Studio's hooks and local agents' gateways included.
- **A ChatGPT policy runs only under `--decide-hooks`.** Unlike the other hooks, it has gateways and credentials, and no agent, no `proxy on` and no rule but `mcp` rules. A policy has one `hook` line: `claude`, `copilot` or `chatgpt`.
- **The server must be reachable only from VAREK's host, and its credential held only by VAREK** (D8). That is the one way past the rules, and VAREK can't see it from outside; the guide makes it a step that can't be skipped.
- **What isn't routed through VAREK isn't decided:** OpenAI's built-in apps and connectors, web search, code execution, file uploads, GPT Actions, and any MCP server connected directly. The guide's coverage table (D13) lists them.

### Upgrading

Policies that ran under 1.56.1 run the same, and decide the same. To decide ChatGPT's calls, follow [`docs/install/chatgpt-enterprise.md`](./docs/install/chatgpt-enterprise.md): the identity provider, the policy, the units, the reverse proxy with OpenAI's client certificate, `varek hooks check --platform chatgpt`, the network step, the app in ChatGPT's settings, then the three stages. A ChatGPT run needs the 1.57 audit. The images and charts are 1.57.0.

## Tested

- **`make test-v1570`** (`tests/test_v1570.sh`, 257 checks, in CI). Each section:
  1. The grammar in both parsers and the oracle, lint, the routes, cross-checked against the oracle (`--fuzz-v157`, 0 disagreements over seeds 1 to 3 at 800 policies each).
  2. to 4. The Warden deciding ChatGPT requests (`tests/v1570_chatgpt.py`, as root, a stand-in identity provider over TLS and v1.43's MCP stand-in over TLS): 16 bad tokens and routes refused, unforwarded and recorded; 5 good ones taken; the calls and refusals with the credential, the user header, the session and `_meta`; narrowing; `step_up` and `defer`; the dry run. The server's log shows no user's token, byte for byte.
  5. to 7. The front: its refusals to start, the routes, the metadata, the challenges, 404, 405, 400 and 413; calls through it with the answer's hash; five front-only failures against a fake Warden; suggest and refusals; `varek hooks check --platform chatgpt` through a stand-in reverse proxy asking for a stand-in OpenAI CA's client certificate, passing and failing.
  8. The audit (`tests/v1570_audit.py`). It passes every stream sections 2 to 7 wrote (the dry run's VERIFIED DRY RUN, exit 3; the signed one under its pinned key), their OCSF exports are valid OCSF 1.9.0 and `--verify` matches them, and it refuses each of 23 forgeries:
     - a route no gateway has;
     - a connection dialed elsewhere;
     - another issuer;
     - another client;
     - an expired token;
     - a token in a record;
     - a refused token given a user;
     - a refused token given a connection;
     - a call's user changed;
     - a call moved to another request;
     - a denied call marked allowed;
     - a refusal marked let through;
     - a forwarded request's record removed and the rest renumbered;
     - a refused request's record removed;
     - an answer's hash changed;
     - a close without the server's status;
     - the user's location in a record;
     - `run_start`'s base changed;
     - `run_start`'s routes changed;
     - `run_end`'s count changed;
     - a connection refused in a DNS outage, its `inspected` mark taken off;
     - a user changed in a signed stream (caught by the signatures);
     - the stream signed again with another key (refused under the pinned key).
  9. The cross-check (`tests/v1570_cross.py`): v1.55's 89 calls a seed (29 written, 60 random), decided by a local agent's gateway run, then sent as ChatGPT requests to the same server at the same address, each body byte for byte the agent's. A ChatGPT request is a gateway call, so nothing is set aside: each call has the same object (the server's address included), verdict, rule, rule text and arguments' SHA-256 both ways, the duplicate-key call is refused unread both ways, and the server was sent the same calls, byte for byte. No difference over seeds 1 to 8 and each suite run's random seed.
- **`make test-v1560`** (Copilot Studio) 204 checks and **`make test-v1550`** (Claude Enterprise) 191 checks, all passing.
- **Older suites** (32: `test-v1180`, `v1260`, `v1261`, `v1270`, `v1271`, `v1280`, `v1281`, `v1290`, `v1300`, `v1310`, `v1311`, `v1320`, `v1321`, `v1340`, `v1350`, `v1410`, `v1420`, `v1430`, `v1460`, `v1470`, `v1480`, `v1490`, `v1500`, `v1510`, `v1511`, `v1520`, `v1530`, `v1540`, `test-lifecycle`, `test-mcp-json`, `test-proxy-ca` and `test-node-json`): all pass, except the two checks that need what a full CI runner has, as for v1.56.0: `test-v1180`'s CycloneDX schema validation (its validator isn't installed here) and `test-v1350`'s langgraph check (Python is under `/usr/local` here, which the plan refuses to allow). None touches what this release changes.
- **`make test-cli`:** 450 passed, 30 skipped.
- **The shared soak's harness, for six minutes** (`tests/soak_shared/soak.sh --hours 0.1 --interval 3`): `soak_check: PASS`, each of its ten runs on Warden 1.57.0. Run J is new (D14). The ChatGPT front and its Warden ran behind a stand-in reverse proxy asking for a stand-in OpenAI CA's client certificate, with a stand-in identity provider (two keys over TLS), v1.43's MCP stand-in over TLS as the server, and a stand-in ChatGPT posting for two users. Over 120 turns:
  - 150 forwarded requests were each matched to their records by the answer's SHA-256 in the front's log: 64 allowed, 84 refused, each refusal naming its tool and its record, and 2 unreadable bodies refused unread. Tokens by either key were answered, 60 and 60.
  - 120 of 120 bad tokens (expired, another route's, another client's, an unserved key, none: 24 each) got 401, none forwarded; `run_end` counted the same 270 requests.
  - The server got 64 calls for the 64 allowed, in order, each with the run's credential and the user's header, and the dropped argument gone. No user's token was in anything the server got, the stream, the front's log or the OCSF events.
  - 12 `step_up` calls were refused and proposed, approved, and each then allowed under its grant, used once.
  - 4 handshakes without OpenAI's certificate (another CA's, none) were refused at the reverse proxy; 272 with it were accepted, and the front logged 272; 2 of 2 paths that are no route got 404.
  - The Warden's decision: p50 320 µs, p99 4.7 ms. Front to answer: p50 2.9 ms, p99 5.8 ms. None answered by the front itself.
  - The audit passed, signed, and the OCSF export followed the stream: 847 events, exactly those its records give, all valid OCSF 1.9.0.
  - A first trial of run J alone found a fault in its judge, not in the code: the two unreadable bodies' answers are the same bytes (their JSON-RPC `id` is null), so matching by SHA-256 alone was ambiguous. The judge now takes, among answers alike, the request the front answered within two seconds of the post and not taken already.
- **The 24-hour soak:** `soak_check: PASS`, which it says only when every run had about the turns its time called for and every run's audit passed (run C's saying DRY RUN, NOT ENFORCED, exit 3, as a dry run's must). Run December 22 to 23, 2026 (UTC), on a Google Cloud VM from this release's code in main, 7d5b444, after its six-minute trial passed there: ten runs, 1,440 turns each, every one under Warden 1.57.0. Run J:
  - Its stream crossed UTC midnight: 15,111 records in 2 segments, signed, and the audit passed across both.
  - 1,773 forwarded requests were each matched to their records by the answer's SHA-256: 750 allowed, 1,008 refused by name, 15 unreadable bodies refused unread. The rotation's five calls ran 288 times each; tokens by either key were answered, 720 and 720.
  - 1,440 of 1,440 bad tokens got 401 (expired, another route's, another client's, an unserved key, none: 288 each), none forwarded; `run_end` counted the same 3,213 requests.
  - The server got 750 calls for the 750 allowed, each with the run's credential and the user's header. No user's token was in anything the server got, the stream, the front's log or the OCSF events.
  - 144 `step_up` calls were refused and proposed, approved, and each then allowed under its grant, used once.
  - 30 handshakes without OpenAI's certificate were refused at the reverse proxy; 3,228 with it were accepted, and the front logged 3,228; 15 of 15 paths that are no route got 404.
  - The Warden's decision: p50 506 µs, p99 9.4 ms, at most 12.1 ms. Front to answer: p50 4.8 ms, p99 10.0 ms. None answered by the front itself.
  - The OCSF export followed the stream across both segments: 10,074 events, exactly those its 15,111 records give, all valid OCSF 1.9.0.
  - Resident memory over the day, 144 samples: the front 25,884 to 26,012 kB, the Warden 12,740 to 20,408 kB, its `warden-secrets` 9,136 to 9,248 kB, its `warden-proxy` 7,768 to 8,468 kB.
  - A Warden's memory rises as it first checks grants, by 6 to 8 MB in runs E, G, H, I and J, in one to three steps within the first six hours, and then levels off: it keeps that working space for reuse. H's store of answers for retries was still filling at the end; it stops at 4,096 answers, about 0.3 MB more. In separate runs at ten turns a second, H, I and J held at about 18 MB through 27,000 turns, 19 times the soak's. D's Warden rose 1.6 MB as its table of approvals grew (Known limits).
  - Runs H and I, as for v1.55.0 and v1.56.0: H's stream in 2 segments, 8,263 records, 2,301 of 2,301 bad-signature, stale and old-secret requests refused at the front; I's in 2 segments, 7,134 records, 1,440 of 1,440 bad tokens refused and 144 of 144 step-ups allowed under their grant.

## Known limits

- **Preview until a live run passes** in a ChatGPT Business or Enterprise workspace (D14). The stand-ins are built from OpenAI's and MCP's pages, not recorded from ChatGPT. The design doc lists seven points the live run confirms, among them how ChatGPT shows a refused tool result, which client ID it presents, and whether Secure MCP Tunnel passes `Authorization`.
- **Only the servers routed through VAREK are decided** (D13).
- **The server must be reachable only from VAREK** for the rules to bind (D8). VAREK can't check that from outside.
- **Rules don't decide by user** in v1.57 (D3). The user is in every record.
- **Responses are not decided** (D6). Their status and SHA-256 are recorded.
- **No holds:** `step_up` is refused at once and its grant proposed, and the person asks again once it's approved (D7).
- **The dry run can't hold credentials,** as in any run, so its first stage needs a server that takes VAREK's calls without one (a staging copy).
- **The routes are read when the front starts.** A change to the gateways needs a restart of both.
- **Two small tables grow until the Warden restarts:** 15 to 30 bytes for each proxied connection, ChatGPT requests included (up to about 30 MB per million), and 76 to 152 bytes for each grant approved under a `single_use` or `max_count=` rule.
