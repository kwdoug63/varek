# VAREK v1.60.0 — The Calls Google's Agent Gateway Asks About

Agent Gateway is the point in Google Cloud that an agent's outbound calls pass through. It can ask a service of yours about each call before the call leaves. VAREK is now that service. For each call an agent on Google's Agent Runtime makes to your MCP servers, the gateway asks, VAREK decides the whole call by the policy's `mcp` rules, arguments included, and the gateway sends on exactly the bytes VAREK decided. A refused call never reaches the server. Each call gets a certificate the independent checker must accept, and a record naming the agent, in a signed stream that `varek audit` reads. Nothing changes in the agent or the MCP server, and VAREK holds no credential of theirs. The grammar is 1.60, so such a policy needs `require warden 1.60`. The design, its decisions and what was built are in [`docs/security/v1.60-agent-gateway.md`](./docs/security/v1.60-agent-gateway.md); setting it up is in [`docs/install/agent-gateway.md`](./docs/install/agent-gateway.md).

**The live run at a real Agent Gateway (D14): passed,** December 27, 2026, on Google Cloud. An agent on Agent Runtime made 78 calls, and all 61 checks went as designed: no call VAREK refused reached the server, and with VAREK stopped, hung or killed, nothing did either.

**The 24-hour soak: passed,** December 27 to 28, 2026 (UTC): twelve runs of 1,440 turns, each audit passed, and no Warden's memory rose past its limit.

**Before anything else:** the gateway needs Google's Identity-Aware Proxy too, enforcing. VAREK is asked only about the servers in its policy. In VAREK's tests at a real gateway, a call to any other address went through when IAP wasn't there or was in its dry run.

MIT · github.com/kwdoug63/varek

---

## What's new

- **`hook agent-gateway gateway=NAME`** (D13): a policy whose MCP servers are called through one Agent Gateway.
- **`varek-extproc`** (D3, D7): a small service, in Go, that the gateway asks. It holds each request until all of it has come, hands it to the Warden, and answers with the same bytes or with the refusal. It decides nothing. **Until the Warden has let a request go on, every way out is an error,** so when VAREK is down, slow or killed, the call fails and nothing reaches the server.
- **One reading of a call** (D4): the Warden decides it with the code that decides a local agent's gateway call. A cross-check decided the same 89 calls both ways, alike.
- **The agent is in every record** (D9): Google signs a header that names the agent. VAREK checks it against Google's published keys. An agent that can't be checked is never recorded as if it had been, and the record says why.
- **`varek hooks check --platform agent-gateway`** (D5, D6): writes the two files Google Cloud imports from VAREK's own policy, and asks the running service three questions as the gateway would.
- **Checked independently** (D12): `varek audit` reads these streams, the OCSF export makes each call an API Activity event naming its agent, and v1.59's parser for Google Security Operations reads those events.

## What is decided, and what isn't (D15)

| | Decided by VAREK |
|---|---|
| An Agent Runtime agent's calls to the policy's MCP servers, through its gateway | Yes |
| The classic Gemini Enterprise app's calls to MCP servers imported from Agent Registry | Yes, preview |
| Its custom MCP servers set to use the gateway | Yes, preview *(to confirm)* |
| Its custom MCP servers connected by URL alone | No. Use v1.58 |
| The new Gemini plans | No. Use v1.58 |
| A2A agents, REST and gRPC calls, calls to models | No |
| Tools that run inside the agent's own process | No. They never reach the gateway |
| Agents on GKE, Google Cloud Run or outside Google Cloud | Not supported yet (D2) |

What a tool returns isn't decided either. It passes through, and VAREK keeps none of it (D10).

## Summary

```
require warden 1.60
hook agent-gateway gateway=projects/my-project/locations/us-central1/agentGateways/egress
mcp gateway https://crm-mcp.example.com/mcp
allow mcp https://crm-mcp.example.com/mcp initialize
allow mcp https://crm-mcp.example.com/mcp tools/list
allow mcp https://crm-mcp.example.com/mcp tools/call get_*
allow mcp https://crm-mcp.example.com/mcp tools/call update_contact arg /region in ["EU","US"]
step_up mcp https://crm-mcp.example.com/mcp tools/call merge_contacts approvers=crm-leads
deny mcp https://crm-mcp.example.com/mcp tools/call delete_*
```

**Who may ask (D6).** A secret in the extension's metadata, which the service compares before it reads anything else, and a firewall rule that admits only the gateway. Neither is optional. Whoever may view the extension in Google Cloud can read the secret. With it they can ask for verdicts and put false entries in the record. They can't make a tool call.

**What the agent sees (D11).** A refused `tools/call` comes back as the tool's error with VAREK's reason. A `step_up` call is refused at once and its grant proposed. Once it is approved, the agent asks again and the call is allowed.

**What `varek hooks check` closes.** Three gaps found at a real gateway: with `failOpen: true` a call goes through whenever VAREK can't be asked; with the server's exact name in the rule, a call that says `:443` after it goes through unasked; with a path in the rule, other paths do. The files it writes have none of the three.

### Fixed

- **An honest log could fail the audit after one refused call.** If an agent called a tool whose name no rule can name, for example one with an accent or a `#`, the Warden refused the call, rightly, but `varek audit` then failed the whole log. So an agent could spoil a log's audit. This was so for the local gateway, ChatGPT and Gemini Enterprise in earlier releases. No refused call ever went through. For a log that failed this way, run this release's audit on it.

### What changes for a user

- **Nothing in what is decided, for a policy without `hook agent-gateway`.** Its rules, objects, certificates and records are as 1.59.0 wrote them.
- **An Agent Gateway policy runs only under `--decide-hooks`.** A policy has one `hook` line: `claude`, `copilot`, `chatgpt`, `gemini` or `agent-gateway`. `credential`, `drop` and `set` are refused with the last one, because a call goes on unchanged or not at all (D8).
- **`varek-extproc` is built apart,** with Go: `make varek-extproc`, before `make install`. The container images don't hold it.

### Upgrading

Policies that ran under 1.59.0 run the same, and decide the same. To have Agent Gateway ask VAREK, follow [`docs/install/agent-gateway.md`](./docs/install/agent-gateway.md): the host, the policy, the network, the two files, IAP, then the dry run before enforcing. The images and charts are 1.60.0.

## Tested

- **At a real Agent Gateway, before any of VAREK's code (D1):** three runs with a small logging service, an Agent Runtime agent and two MCP servers, December 27, 2026. What they found shaped the release, and is in the design doc.
- **The live run (D14)** (December 27, 2026, from this release's code, 56ef043e, on a host in Google Cloud set up by the guide, with Google's own gateway, Agent Runtime and IAP): 61 of 61 checks as expected.
  - Allowed calls reached the server, refused ones didn't, and each call that reached the policy's server has VAREK's record of allowing it. That includes a call to be approved, a batch, a tool's name given twice, a compressed body, another path, the server's name in capitals or with `:443`, and a call without TLS.
  - 54 of the agent's 56 requests were recorded under its name, checked with Google's keys. The two sent without TLS weren't, and one of them was refused (the other was in the dry run).
  - With the Warden stopped, the Warden hung and the service stopped, the agent got a 500 and nothing reached the server. Calls to a server VAREK doesn't decide went on.
  - The secret was changed with no call lost. With IAP enforcing and one server granted, IAP refused the other before VAREK was asked.
  - The Warden's decision: p50 1.1 ms, at most 7.8 ms, for a 300 KB call. A call took 112 ms with VAREK asked and 125 ms without (medians of 12 pairs), so its cost is below what the network varies by.
  - Every stream passed the audit, a killed Warden's too with `--allow-incomplete`.
- **`make test-v1600`** (`tests/test_v1600.sh`, 336 checks, in CI):
  1. to 5. The grammar in both parsers and the oracle, cross-checked on random policies (`--fuzz-v160`); the Warden deciding requests as the service hands them over; the signed header, with a stand-in for the host of Google's keys.
  6. to 9. `varek-extproc` between a real Envoy, set up from the files `varek hooks check` writes, and a real Warden: calls, refusals, streams, and every way to fail closed.
  10. The audit: honest streams pass, and each of 34 kinds of altered logs is refused, its hash chain made to agree again.
  11. The cross-check: v1.55's 89 calls, decided by a local agent's gateway run and as Agent Gateway requests. Each has the same object, verdict, rule and arguments' SHA-256, and the bodies let go on were those the local run sent the server.
- **`make test-varek-extproc`:** the service's own tests.
- **The other four platforms' suites:** `make test-v1580` (Gemini Enterprise) 359 checks, `make test-v1570` (ChatGPT) 271, `make test-v1560` (Copilot Studio) 204, `make test-v1550` (Claude Enterprise) 191. All passing.
- **Older suites** (the 32 named in v1.58.0's notes): all pass, except one check that this machine can't run: `test-v1350`'s langgraph check (Python is under `/usr/local` here, which the plan refuses to allow). `test-v1420` failed one check beside other suites, because its run ended 2 seconds after the second try it waits for. The run is now 8 seconds longer, and it passed under the same load.
- **`make test-cli`:** 500 passed, 25 skipped.
- **Google's own engine** ran the Google SecOps parser on all 222 sample events on December 27, 2026, 38 of them from Agent Gateway, each with the event expected.
- **The shared soak's harness, for six minutes:** `soak_check: PASS`, all twelve runs. Run L is new, below.
- **Run L alone, for 24 minutes** (D14; Envoy, `varek-extproc`, the Warden, and an agent's turn a second): `soak_check_l: PASS`. Over 1,440 turns:
  - 5,706 requests were each matched to their records by the signed header's SHA-256: 3,327 allowed, 2,379 refused. The server got the 3,327 and no other call to those servers.
  - 4,236 requests named the agent of their signed header. 1,440 with a header that was expired, false, for another server or missing didn't, each for its own reason.
  - 144 `step_up` calls were refused, proposed, approved and allowed once each.
  - The secret and Google's keys changed half-way, and no good call failed. 68 of 68 calls through a gateway with the old secret failed after that.
  - The Warden's decision: p50 672 µs, p99 4.3 ms, at most 18.7 ms.
  - The Warden's memory rose by 56 kB after the first quarter (1,024 allowed), to 12.1 MB. The audit passed, signed, and the export's events were valid OCSF 1.9.0.
- **The 24-hour soak:** `soak_check: PASS`, which it says only when every run had about the turns its time called for, every run's audit passed (run C's saying DRY RUN, NOT ENFORCED, exit 3, as a dry run's must), and no Warden's memory rose past the limit. Run December 27 to 28, 2026 (UTC), on a Google Cloud VM from commit db935098, after its six-minute trial passed there: twelve runs, 1,440 turns each, every one under Warden 1.60.0. No code of the Warden or `varek-extproc` changed after that commit. Run L:
  - Its stream crossed UTC midnight: 14,591 records in 2 segments, signed, and the audit passed across both.
  - 5,706 requests were each matched to their records by the signed header's SHA-256: 3,327 allowed, 2,379 refused. The server got the 3,327, and 15 to a host the policy doesn't name, which the gateway passes on unasked. Each had the agent's own sign-in, and no token was in the stream, the log or the OCSF events.
  - 4,265 requests named the agent of their signed header. 1,440 with a bad header or none didn't, 240 for each of six reasons. One more, signed by Google's new key, came before the Warden had fetched that key, and its record says so.
  - 144 `step_up` calls were refused, proposed, approved and allowed once each.
  - The secret and Google's keys changed half-way, and no good call failed. 71 of 71 calls through a gateway with the old secret failed after that. None of those, and none of the 144 calls whose agent hung up, reached the server or the stream.
  - The Warden's decision: p50 756 µs, p99 5.4 ms, at most 36.7 ms. `varek-extproc` waited p50 1 ms, p99 11 ms, at most 37 ms for it.
  - The OCSF export followed the stream across both segments: 14,591 events, exactly those its records give, all valid OCSF 1.9.0.
- **Memory over the 24 hours,** 144 samples a run: after the first quarter no Warden rose by more than 436 kB (1,024 allowed). That was H's, whose store of answers for retries fills until it holds 4,096. F's rose by 72 kB and the other ten's by none. The Wardens ended at 12.5 to 14.9 MB. `varek-extproc` started at 17.1 MB, was at most 31.2 MB and ended at 21.0 MB. The test's own Envoy rose from 67.7 to 86.4 MB; it stands in for Google's gateway and isn't part of VAREK.

## Known limits

- **Only the policy's servers are decided** (the table above). IAP has to cover everything else.
- **Google's own gateway log says `ALLOWED` for a tool call VAREK refused,** because the agent gets the refusal in an HTTP 200. The call didn't reach the server. VAREK's stream holds the refusals, with the same trace ID.
- **VAREK can't see `failOpen`, IAP's dry run or another extension on the same gateway.** `varek hooks check` lists them. VAREK has to be the only extension that changes requests, because Google doesn't say in which order several run.
- **VAREK's host is in the path of every call to those servers.** If it stops, their tools stop.
- **1 MiB a request.** Google's gateway refuses large ones itself, somewhere between 300 KB and 900 KB.
- **Compressed requests, JSON-RPC batches, requests with trailers and calls without TLS are refused.**
- **Responses aren't decided.**
- **No rules by agent.** Each record names the agent, from a header that Google's pages don't describe and could change.
- **No narrowing** (`drop`, `set`), and **no holds:** `step_up` is refused at once, and the agent asks again once it is approved.
- **The classic Gemini Enterprise app is a preview** until a live run there passes.
- **Gateways on GKE and Google Cloud Run are untested** and not supported yet (D2).
