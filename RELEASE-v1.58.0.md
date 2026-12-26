# VAREK v1.58.0 — Gemini Enterprise's Tool Calls, Decided by VAREK (Preview)

Gemini Enterprise connects custom MCP servers by their HTTPS URL and calls their tools from Google's network, with the user's token from the organization's own identity provider. VAREK is now that server. Gemini connects to VAREK, and VAREK decides each request by the policy's `mcp` rules, with every argument matcher from v1.48 to v1.54, then forwards what it allows to the organization's real MCP server with a credential only the Warden holds. Each request gets a certificate the independent checker must accept and a record, naming the user, in a signed stream that `varek audit` reads. It works for both of Google's products: the classic Gemini Enterprise app, and the new Gemini on business plans. The grammar is 1.58, so a Gemini policy needs `require warden 1.58`. The Warden reports 1.58.0. The design, its decisions and what was built are in [`docs/security/v1.58-gemini-enterprise.md`](./docs/security/v1.58-gemini-enterprise.md); setting it up is in [`docs/install/gemini-enterprise.md`](./docs/install/gemini-enterprise.md).

**Preview.** This release is built and tested against a stand-in for Gemini, a stand-in identity provider and a stand-in for Google Cloud Run, built from Google's and MCP's published pages. It stays a preview until a live run in a Gemini Enterprise app passes: VAREK's dry run first, then enforcing on one server (D13).

**Before anything else:** your identity provider must give access tokens that are signed JWTs. Okta, Auth0, Microsoft Entra ID and Keycloak can. Google's own sign-in can't be used, because its access tokens are opaque.

MIT · github.com/kwdoug63/varek

- **`hook gemini issuer=URL base=URL [audience=VALUE] clients=ID,... [user-header=X-NAME]`:** v1.57's line for ChatGPT, with two differences. `clients=` is required, since it ties a token to the organization's own Gemini registration. `audience=` names one audience for every route, which is how Okta and Entra ID issue tokens.
- **The same path as ChatGPT, failing closed.** The user's token is checked first, in C; the call is decided exactly as a local agent's gateway call; what is allowed is forwarded with VAREK's credential. The user's token never reaches the server. If VAREK is down, the tools can't be reached.
- **A door that admits only your Gemini.** `tools/gemini-door` is a Google Cloud Run service that requires Google's own authentication, so only the organization's Gemini service agent gets through to VAREK. It holds no secret and decides nothing. A reverse proxy with a public certificate works on any other cloud or on premises.
- **`varek hooks serve --platform gemini` and `varek hooks check --platform gemini`:** the check calls from outside with no Google ID token, and with a false one, and fails if either reaches VAREK. It prints the values to enter in Google's settings.
- **Checked independently:** the audit reads Gemini streams, the OCSF export maps each call to an API Activity event with the identity provider's user and Gemini as the client, and a cross-check decides the same calls through a local agent's gateway run and as Gemini requests, alike.
- **Fixes for every VAREK user:** steadier memory in the Warden, and faults in approvals and in the audit (Fixed, below).

## What is decided, and what isn't (D14)

| What | Through VAREK | What VAREK does |
|---|---|---|
| A call to a custom MCP server connected with VAREK's route URL, from the classic app or the new Gemini | yes | Decides it on the server's own URL, with its arguments. Allowed: forwarded. Refused: never forwarded. |
| `initialize`, `tools/list`, `ping`, notifications and every other method | yes | Decided like a call. A method no rule allows is refused. |
| A request with no token, or one the Warden doesn't accept | yes | 401. Nothing is decided or forwarded. |
| The same server, also connected directly | **no** | Nothing. Make it unreachable except from VAREK. |
| Google's own connectors (Gmail, Drive, BigQuery and others), and third-party connectors | **no** | Nothing |
| Data store retrieval, web search, browser actions, code run in a task, A2A agents | **no** | Nothing |
| What the tool returns | passed back | Not decided. Its status and SHA-256 are recorded. |

Turn off what you can't decide here, for the groups this covers.

## Summary

```
require warden 1.58
hook gemini issuer=https://idp.example.com/ base=https://varek-gemini-door-123456789012.us-central1.run.app audience=api://varek clients=gemini-connector user-header=X-Varek-User
mcp gateway https://jira-mcp.internal/mcp
credential jira from file:/etc/varek/jira.token audience=https://jira-mcp.internal/mcp opaque
allow   mcp https://jira-mcp.internal/mcp initialize credential=jira
allow   mcp https://jira-mcp.internal/mcp tools/list credential=jira
allow   mcp https://jira-mcp.internal/mcp tools/call create_issue arg /project in ["ENG","OPS"] credential=jira
deny    mcp https://jira-mcp.internal/mcp tools/call delete_issue
step_up mcp https://jira-mcp.internal/mcp tools/call close_sprint credential=jira single_use
```

In Google's settings, the server's URL is the route `https://varek-gemini-door-123456789012.us-central1.run.app/jira-mcp.internal/mcp`.

**Who may call (D3).** The signature, `iss` and the times are checked as in v1.57. Without `audience=`, the token's `aud` or `resource` must hold the request's own route. With it, `aud` must hold that value, byte for byte, on every route, and a token is then good at each server of that policy; lint says so when there is more than one. The client is read from `azp`, `client_id`, `cid` and `appid`. Every one the token has must name the same client, and `clients=` must list it.

**The door (D4).** On Google Cloud, VAREK's host stays private. Google Cloud Run checks that each call carries a Google-signed ID token of an account allowed to call it, before any of the request reaches the door. The door passes the call on through the VPC, over TLS, to a host whose certificate it was built with. It removes Google's ID token and logs no header.

**Records (D6, D10).** v1.57's, with `"platform":"gemini"` and `gemini_*` names, and the policy's `audience` in `run_start`. What Gemini puts in a call's `_meta` is passed on unchanged and never recorded, until the live run shows what it is.

**The audit and the export (D10).** `varek audit` checks a Gemini stream as it does a ChatGPT one, checks the audience and the clients against the policy's line as well, and refuses a field of any other platform's. In the OCSF export the identity provider's user is the actor, Gemini by Google is the application, and the MCP server is the destination.

### Fixed

- **An honest log could fail the audit when the front sent nothing on a connection.** This concerns ChatGPT's hooks in v1.57.0 too. If the front was given a connection for a good token and then sent no whole request on it, for example because it was restarted, the Warden refused the connection and recorded that. The audit still said "forwarded, never decided" and failed the log. Such a connection now counts as refused, and the audit says how many there were. For a v1.57.0 log that failed this way, run this release's audit on it.
- **A connection still unused when the Warden stopped left no record.** It now gets one before `run_end`. In a v1.57.0 log that lacks one, this release's audit still reports the gap, because the log can't show what happened.
- **The Warden's memory no longer rises in 3 MB steps.** Reading a grant borrows 3 MB and narrowing an MCP call 2 MB. The C library kept such blocks and reused them wherever there was room, so resident memory rose at times that chance decided, by 6 to 8 MB in all. They now go back to the kernel at once.
- **Two tables no longer grow until the Warden restarts** (v1.57.0's Known limits): proxied connections, and grants approved under a `single_use` or `max_count=` rule. Both are bounded.
- **A `single_use` call can be approved again within the same second.** Until now the second proposal had the first one's exact text and was refused until it timed out.
- **An approval goes to the held call it was given for.** If another process made the identical call at the same moment, that one could take the approval, and the held call was refused. One approval still allowed only one call.
- **Someone who may not approve reads why.** `varek`, the approval relay and its bridge could say "Broken pipe" instead of the Warden's reason. The person was refused either way.
- **Tokens over 8 KiB** got nginx's own 400 with the ChatGPT and Copilot Studio guides' nginx examples. The examples now take a token as large as VAREK does (16 KiB). If you use them, add the `large_client_header_buffers` line.

### What changes for a user

- **Nothing in what is decided, for a policy without `hook gemini`.** Its rules, objects and certificates are as 1.57.0 wrote them. The records differ only where Fixed says so.
- **A Gemini policy runs only under `--decide-hooks`,** as a ChatGPT one does. A policy has one `hook` line: `claude`, `copilot`, `chatgpt` or `gemini`.
- **The server must be reachable only from VAREK's host, and its credential held only by VAREK.** That is the one way past the rules, and VAREK can't see it from outside.

### Upgrading

Policies that ran under 1.57.0 run the same, and decide the same. To decide Gemini's calls, follow [`docs/install/gemini-enterprise.md`](./docs/install/gemini-enterprise.md): the identity provider, the policy, the units, the door, `varek hooks check --platform gemini`, the network step, the connection in Google's settings, then the three stages. A Gemini run needs the 1.58 audit. The images and charts are 1.58.0.

## Tested

- **`make test-v1580`** (`tests/test_v1580.sh`, 355 checks, in CI). Each section:
  1. The grammar in both parsers and the oracle, lint and the routes, cross-checked against the oracle (`--fuzz-v158`).
  2. The fixes: the bounded tables answer as unbounded models do; `single_use` calls proposed within the same second; an approval and an identical call; the reason a refused person reads; the Warden's heap.
  3. to 5. The Warden deciding Gemini requests (as root, a stand-in identity provider over TLS and v1.43's MCP stand-in over TLS): tokens for another audience, the client in each of its four claims, two claims that disagree, none; the calls and refusals; the records.
  6. and 7. The front: its refusals to start, the routes, metadata and challenges, and calls through it.
  8. The door and the check: the Google Cloud Run service's own nginx configuration, behind a stand-in that asks for a Google-signed ID token, and both of the guide's reverse proxy configurations. Each way the check can fail, fails it.
  9. The audit. It passes every honest stream sections 3 to 8 wrote, their OCSF exports are valid OCSF 1.9.0, and it refuses each of 29 forgeries: the 27 of `make test-v1570`, `run_start` naming another audience, and naming none.
  10. The cross-check: v1.55's 89 calls a seed, decided by a local agent's gateway run, then sent as Gemini requests to the same server. Each has the same object, verdict, rule, rule text and arguments' SHA-256, and the server was sent the same bytes. No difference over seeds 1 to 8 and each suite run's random seed.
  11. The soak's memory check, on made-up samples and on v1.57.0's real 24 hours.
- **`make test-v1570`** (ChatGPT) 267 checks, 27 forgeries among them; **`make test-v1560`** (Copilot Studio) 204; **`make test-v1550`** (Claude Enterprise) 191. All passing.
- **Older suites** (32: `test-v1180`, `v1260`, `v1261`, `v1270`, `v1271`, `v1280`, `v1281`, `v1290`, `v1300`, `v1310`, `v1311`, `v1320`, `v1321`, `v1340`, `v1350`, `v1410`, `v1420`, `v1430`, `v1460`, `v1470`, `v1480`, `v1490`, `v1500`, `v1510`, `v1511`, `v1520`, `v1530`, `v1540`, `test-lifecycle`, `test-mcp-json`, `test-proxy-ca` and `test-node-json`): all pass, except one check that this machine can't run: `test-v1350`'s langgraph check (Python is under `/usr/local` here, which the plan refuses to allow). `test-v1420` failed one check when it ran beside `test-v1470`, whose `warden-notify` it took for its own, and passed alone.
- **`make test-cli`:** 455 passed, 25 skipped.
- **The shared soak's harness, for six minutes** (`tests/soak_shared/soak.sh --hours 0.1 --interval 3`): `soak_check: PASS`, each of its eleven runs on Warden 1.58.0. Run K is new (D13): the Gemini front and its Warden behind a stand-in for Google Cloud Run. Over 120 turns:
  - 150 forwarded requests were each matched to their records by the answer's SHA-256: 64 allowed, 84 refused by name, 2 unreadable bodies refused unread.
  - 120 of 120 bad tokens, of seven kinds, got 401, none forwarded. `run_end` counted the same 270 requests.
  - The server got 64 calls for the 64 allowed, each with the run's credential and the user's header. Each call's `_meta` reached it unchanged, and was in none of the stream, the front's log and the OCSF events. Nor was any user's token.
  - 12 `step_up` calls were refused and proposed, approved, and each then allowed under its grant, used once.
  - 4 requests without the organization's Google ID token were refused at the door's stand-in; 272 with it were accepted, and the front logged 272.
  - The Warden's decision: p50 496 µs, p99 8.2 ms. Front to answer: p50 4.5 ms, p99 10.2 ms.
  - The audit passed, signed, and the OCSF export's 847 events are exactly those its records give, all valid OCSF 1.9.0.
- **The memory check, judged:** runs H to K alone at a turn every 0.25 s, 1,440 turns each, all pass. After the first quarter their Wardens rose by 440, 20, 260 and 0 kB (1,024 allowed), to 12.0 to 12.5 MB. The same runs before the change to the Warden's memory ended at 18.2 to 18.5 MB. The median decision took no longer (J: 493 to 428 µs; K: 478 to 484 µs).
- **The 24-hour soak:** `soak_check: PASS`, which it says only when every run had about the turns its time called for, every run's audit passed (run C's saying DRY RUN, NOT ENFORCED, exit 3, as a dry run's must), and no Warden's memory rose past the limit. Run December 25 to 26, 2026 (UTC), on a Google Cloud VM from this release's code in main, 6ff68b24, after its six-minute trial passed there: eleven runs, 1,440 turns each, every one under Warden 1.58.0. Run K:
  - Its stream crossed UTC midnight: 15,111 records in 2 segments, signed, and the audit passed across both.
  - 1,773 forwarded requests were each matched to their records by the answer's SHA-256: 750 allowed, 1,008 refused by name, 15 unreadable bodies refused unread. Tokens by either key were answered, 720 and 720.
  - 1,440 of 1,440 bad tokens got 401 (expired, for another audience, for the route itself, for another client, and naming two clients: 206 each; signed by an unserved key, and none: 205 each), none forwarded. `run_end` counted the same 3,213 requests.
  - The server got 750 requests for the 750 allowed, each with the run's credential and the user's header. All 735 `_meta` sent on an allowed call reached it unchanged. Neither `_meta` nor any user's token was in the stream, the front's log or the OCSF events, and no user's token reached the server.
  - 144 `step_up` calls were refused and proposed, approved, and each then allowed under its grant, used once.
  - 30 requests without the organization's Google ID token were refused at the stand-in for Google Cloud Run; 3,228 with it were accepted, and the front logged 3,228. 15 of 15 paths that are no route got 404.
  - The Warden's decision: p50 391 µs, p99 7.0 ms, at most 8.8 ms. Front to answer: p50 3.9 ms, p99 7.3 ms. None answered by the front itself.
  - The OCSF export followed the stream across both segments: 10,074 events, exactly those its records give, all valid OCSF 1.9.0.
- **Memory over the 24 hours,** 144 samples a run: after the first quarter no Warden rose by more than 452 kB (1,024 allowed). That was H's, whose store of answers for retries fills until it holds 4,096; F's rose by 72 kB and the other nine's by none. The Wardens ended at 12.4 to 14.6 MB. In v1.57.0's soak those that approve grants during the run (E, G, H, I and J) ended at 18.4 to 20.4 MB, and here at 12.4 to 13.9 MB. D's, which rose by 1.6 MB then as its table of approvals grew, rose by 0.2 MB.

## Known limits

- **Preview until a live run passes** (D13). The stand-ins are built from Google's and MCP's pages, not recorded from Gemini. The design doc lists what the live run confirms, among it that a call through Google Cloud Run arrives with the user's token intact, which claim names the client, what `_meta` holds, how a refused tool result looks to the user, and how long Gemini waits.
- **Only the servers routed through VAREK are decided** (the table above).
- **No identity provider with opaque access tokens,** Google's own sign-in included.
- **With a reverse proxy as the door, the user's token is the only check** on who is calling.
- **One `audience=` covers every route of the policy** (D3). Leave it out, or give each server its own policy, front and Warden, to keep a token to one server.
- **Rules don't decide by user.** The user is in every record.
- **Responses are not decided.** Their status and SHA-256 are recorded.
- **No holds:** `step_up` is refused at once and its grant proposed, and the person asks again once it's approved.
- **The dry run can't hold credentials,** so its first stage needs a server that takes VAREK's calls without one (a staging copy).
- **The routes are read when the front starts.** A change to the gateways needs a restart of both.
- **Agent Gateway's custom authorization extension isn't supported** (D1). It would decide calls that don't pass through VAREK, and is planned for its own release after v1.59.
