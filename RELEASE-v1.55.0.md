# VAREK v1.55.0 — Claude Enterprise's Tool Calls, Decided by VAREK (Preview)

Claude Enterprise can send each tool call Claude is about to make to an outside service, its **inference hook**, and wait for allow or deny. VAREK is now that service. Each call in a hook's request is decided by the policy's `mcp` rules, with every argument matcher from v1.48 to v1.54. It gets a certificate the independent checker must accept and a record in a signed stream that `varek audit` reads. The model, the tools and the user all stay at Anthropic. The grammar is 1.55, so a hook policy needs `require warden 1.55`. The Warden reports 1.55.0. The design, its decisions and what was built are in [`docs/security/v1.55-claude-enterprise.md`](./docs/security/v1.55-claude-enterprise.md); setting it up is in [`docs/install/claude-enterprise-hooks.md`](./docs/install/claude-enterprise-hooks.md).

**Preview.** This release is built and tested against a stand-in for Anthropic's sender, built from Anthropic's published description. It stays a preview until a live run in a real Enterprise organization passes: dry run, shadow mode, then enforcing (D13).

MIT · github.com/kwdoug63/varek

- **`hook claude tenant=UUID`:** a policy names the one organization whose requests it decides. Another organization's request is refused before any rule.
- **`warden POLICY --decide-hooks SOCKET`:** a Warden mode with no agent. A sandboxed helper parses each request, and the Warden maps each call to an MCP object, decides it, certifies it and records it.
- **`varek hooks serve`:** the front behind your reverse proxy. It checks each request's signature and time (Standard Webhooks), keeps retries from being decided twice, and answers deny itself if VAREK can't decide in time.
- **`varek hooks check`:** checks the public URL, its certificate, the round trip and both refusals, and lists the settings it can't check.
- **A request is allowed only when every call in it is.** A deny names the first refused call and why, and its `reference_id` is that call's record.
- **Checked independently:** the audit reads hook streams, the OCSF export maps each call to an API Activity event with the person who asked, and a cross-check decides the same calls through a run's proxy and through the hook, byte for byte.

## Summary

**Until now, VAREK decided what an agent did on a host it ran on.** In Claude Enterprise the agent, its tools and its connectors run at Anthropic. Nothing ran on a host VAREK could see, so VAREK couldn't decide those calls. Claude Enterprise's inference hook gives an organization's Owner one place to decide them: each request Claude is about to act on is posted, signed, to a URL the Owner sets, and Claude waits for the answer.

From v1.55.0 the policy decides them, in the same `mcp` rules a run's proxy uses:

```
require warden 1.55
hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab
allow   mcp https://platform.hooks.invalid/ tools/call web_search
allow   mcp https://platform.hooks.invalid/ tools/call web_fetch arg /url prefix "https://"
allow   mcp https://mcp.example.com/ tools/call get_issue
deny    mcp https://mcp.example.com/ tools/call delete_repo
step_up mcp https://platform.hooks.invalid/ tools/call code_execution single_use
```

**Where a call is (D2, D3).** Each `tool_use` block becomes a `tools/call` on an address its `tool_info` gives:
- Anthropic's own tools are `https://platform.hooks.invalid:443/`, an application's `https://application.hooks.invalid:443/`, and the client's `https://client.hooks.invalid:443/`.
- A connector with a verified origin is at that origin, lowercased: `https://mcp.example.com:443/`.
- A connector whose origin isn't verified is at `https://HOST.unverified.hooks.invalid:443/`, so no rule written for the real server matches it.
- A call with no origin, an origin with a path, or an unknown type maps to nothing and is refused (`hook_unmapped`).

The `.invalid` names can never resolve, so these rules can't fire anywhere else.

**A request (D6).** It is allowed only when every call in it is SATISFIED. Otherwise:
- The answer is deny: "VAREK refused TOOL: WHY" for the first refused call, with `reference_id` `varek:RUN:SEQ`, that call's record.
- The calls allowed beside it are refused too (`hook_frame`), and any grant use they took is given back, so a `single_use` grant isn't spent by a denied request.
- A `step_up` call is refused and its grant proposed. Once it's approved, the person asks Claude again. A hook can't wait, so a `defer` call is refused at once.

**Prompts, files and other requests (D5).** Prompts and connection tests are allowed unread and counted once a minute (`hook_prompts`). File requests are refused (`hook_file`), and so is any type VAREK doesn't know.

**The front (D7).** `varek hooks serve` listens on loopback, behind nginx or Caddy holding the public certificate:
- Every signature value is compared with the secret, and the previous one during a rotation, in constant time. A request is refused with 401 when its signature fails, when its timestamp is more than 5 minutes off, or when it has no signature; none of these reaches the Warden.
- The Warden keeps each answer for 10 minutes under its `webhook-id`, so a retry gets the same answer and nothing is decided or recorded twice.
- A request the Warden can't answer by `--deadline-ms` (default 4,000 ms) is denied with a reference that names the front.
- Two systemd units run the Warden as root and the front as its own user. Only the front can reach the Warden's socket.

**Trying it first (D10).** `--dry-run` answers allow to everything and records what the policy would have decided. `varek policy suggest` drafts rules from that, and `varek refusals` lists what would have been refused, with the reference and the person. The setup guide's three stages are: a week of dry run, then Anthropic's shadow mode with the suggested policy, then enforcing.

**Records and the audit (D9).**
- Each call is a decision record (`net.mcp`) with the request, session, model, person and application, and the tool's name and `tool_info`, as `hook_*` fields. None of them is in the object.
- Each request has a `hook_frame` record with its calls' records, the answer, the rule, the reason and the reference.
- The stream is signed and goes on in a new segment each UTC day.
- `varek audit` reads it: run_start's tenant; each call's address, read again from its `tool_info`; each answer against its calls; no `webhook-id` decided twice; no grant spent by a denied request; certificates, grants and refusals checked again as for any run.
- The OCSF export maps each call to an API Activity event: `tools/call` of the tool, at its address, with the person the platform names as its actor.

### What changes for a user

- **Nothing, for a policy without `hook claude`.** Every decision, object, record, certificate, proposal and grant is as 1.54.0 wrote it.
- **A hook policy runs only under `--decide-hooks`,** and that mode refuses anything a hook can't do: any rule but an `mcp` rule, `drop` and `set` (a hook can only allow or deny), the proxy, credentials, labels, plans.
- **What Claude Enterprise doesn't send isn't decided:** API-key traffic, Claude in Slack, roles the Owner didn't select, the share the Owner's percentage leaves out. The guide's coverage table (D12) lists them.
- **VAREK can't see the organization's settings** (D8): whether a failure allows or denies, the mode, the percentage, the roles. `varek hooks check` lists them as steps for the Owner.

### Upgrading

Policies that ran under 1.54.0 run the same, and decide the same. To decide Claude Enterprise's calls, follow [`docs/install/claude-enterprise-hooks.md`](./docs/install/claude-enterprise-hooks.md): the users and the secret, the policy, the units and the reverse proxy, `varek hooks check`, then the three stages. A hook run needs the 1.55 audit. The images and charts are 1.55.0.

## Tested

- **`make test-v1550`** (`tests/test_v1550.sh`, 191 checks, in CI). Each section:
  1. The grammar in both parsers and the oracle; the Warden refusing a hook policy outside `--decide-hooks`.
  2. The start, with the socket only in a directory no one else may write to, and the mapping, from each `tool_info` type to its address.
  3. Requests of one to four calls: the deny, its reason and reference; grants, `step_up` and `defer`.
  4. The tenant and the records.
  5. The front: signatures, rotation, time, retries, the deadline, sizes and framing.
  6. `varek hooks check`.
  7. The dry run with `varek policy suggest`.
  8. The audit. It passes every stream sections 2 to 7 wrote, the export is valid OCSF 1.9.0 and `--verify` matches it, and a run whose clock crosses UTC midnight (libfaketime, now in CI) is audited across its two segments. It refuses each of nine forgeries:
     - a request's answer changed;
     - a call's record removed;
     - a `webhook-id` decided twice;
     - a grant spent by a denied request;
     - a connector's origin changed;
     - a refusal marked as let through;
     - another organization in `run_start`;
     - a person changed (caught by the signatures);
     - the stream signed again with another key (passes unpinned, refused under the pinned key).
  9. The cross-check: 29 written calls and 60 random ones, decided by a run's proxy (gateway mode, TLS to a stand-in MCP server) and by `--decide-hooks` from that server's origin. Each has the same object byte for byte, verdict, rule and arguments' SHA-256 both ways, over 9 seeds. It found one difference, fixed in this release: under `record-args=hash` a hook's records held the arguments rather than their hash.
- **`make fuzz-hooks-front`** (in CI): 100,000 signature cases and 3,000 raw HTTP requests against the front. No disagreements: it accepted exactly the unchanged signatures, and the Warden was handed exactly the well-formed signed bodies, each once.
- **`make crosscheck`:** `--fuzz-v155` writes policies with good and bad `hook` lines and `mcp` rules on the hook addresses. Over 300 policies the three parsers agreed on each, and on each accepted policy's calls.
- **Older suites** (32: `test-v1180`, `v1260`, `v1261`, `v1270`, `v1271`, `v1280`, `v1281`, `v1290`, `v1300`, `v1310`, `v1311`, `v1320`, `v1321`, `v1340`, `v1350`, `v1410`, `v1420`, `v1430`, `v1460`, `v1470`, `v1480`, `v1490`, `v1500`, `v1510`, `v1511`, `v1520`, `v1530`, `v1540`, `test-lifecycle`, `test-mcp-json`, `test-proxy-ca` and `test-node-json`): all pass, except two checks that need what a full CI runner has: `test-v1180`'s CycloneDX schema validation and `test-v1350`'s langgraph check (here, Python is under `/usr/local`, which the plan refuses to allow; it fails the same way without this release). None touches what this release changes.
- **`make test-cli`:** 429 passed, 30 skipped. Its bench test copies the tools `varek` loads, and now `varek_hooks.py` among them.
- **The shared soak's harness, for six minutes** (`tests/soak_shared/soak.sh --hours 0.1 --interval 3`): `soak_check: PASS`, each of its eight runs on Warden 1.55.0. Run H is new (D13). The front and `--decide-hooks` ran with a stand-in sender posting signed requests. Over 120 turns:
  - 120 rotation requests each got the answer its calls called for (36 allowed, 84 denied), and each of 120 retries got the same answer with one set of records.
  - 12 `step_up` calls were proposed, approved and each used once. The 12 requests with a refused call beside the granted one spent no grant.
  - 179 of 179 bad-signature, stale and old-secret requests got 401, and none reached the Warden. The rotation's old secret was answered in its window and refused after it.
  - The Warden counted 373 prompts and 12 connection tests, as many as the sender had answered.
  - The front answered nothing itself. Front to answer: p50 0.6 ms, p99 3.1 ms.
  - The audit passed, and the OCSF export followed the stream, matched it and was valid.
- **The 24-hour soak:** `soak_check: PASS`, every run's audit passing (run C's says DRY RUN, NOT ENFORCED, exit 3, as a dry run's must). Run December 17 to 18, 2026, on a Google Cloud VM (n1-standard-4: 4 CPUs, 15 GB, kernel 7.0.0-1021-gcp) from this release's code, 6869156, after its six-minute trial passed there: 24 hours 3 minutes, 1440 turns in each of the eight runs, every one under Warden 1.55.0. The one later change to the code, ea3a0f5, is in how the Warden makes its socket at startup; `make test-v1550` and run H's six-minute trial pass with it. Run H:
  - Its stream crossed UTC midnight: 8,278 records in 2 segments, the second beginning with its checkpoint, signed, and the audit passed across both.
  - 1,440 rotation requests each got the answer its calls called for (432 allowed, 1,008 denied: 1,902 `hook_frame` and 3,039 call records), and 1,440 of 1,440 retries got the same answer with one set of records.
  - 144 `step_up` calls were proposed, approved and each used once (144 of 144 allowed under their grant).
  - 2,301 of 2,301 bad-signature, stale and old-secret requests got 401 (1,440, 144 and 717), and none reached the Warden. The rotation's old secret was answered 3 of 3 times in its window, and the new one 2,880 of 2,880; the front read its secrets again twice.
  - 4,323 prompts and 144 connection tests, counted alike by the sender and the Warden; 15 of 15 files and 15 of 15 other organizations' requests denied.
  - 7,809 requests answered, none by the front itself. Front to answer: p50 0.5 ms, p99 1.5 ms, at most 8.8 ms.
  - The OCSF export followed the stream across both segments: 8,278 events for its 8,278 records, the chain intact, all valid OCSF 1.9.0.
  - Resident memory over the day, 144 samples: the front 26,624 to 26,996 kB, the Warden 13,048 to 17,028 kB.

## Known limits

- **Preview until a live run passes** in an Enterprise organization (D13). The request format is the one Anthropic's documentation describes. The stand-in sender is built from it, not recorded from Anthropic.
- **VAREK can't see or enforce the organization's failure setting, mode, percentage or roles** (D8). With "allow on failure", calls run uninspected while VAREK is down.
- **What Claude Enterprise doesn't send isn't decided** (D12).
- **One verdict per request:** a refused call stops every call in it, including those VAREK would allow.
- **No holds:** `step_up` is always refused and its grant proposed, and the person asks again once it's approved (D6).
- **Rules don't decide by user or application** in v1.55 (D4). Both are in every record.
- **Prompts are allowed unread, and files are refused** (D5).
- **The secret is read from a file.** A credential store is left for later.
