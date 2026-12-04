# VAREK v1.48.0 — MCP Call Arguments and Approvers From Your Identity Provider

Since v1.31, VAREK decided an MCP call over HTTP on its method and tool name, never on its arguments. For a tool that changes things, the arguments say what it changes. v1.48 decides them:
- **A rule can match a `tools/call`'s arguments,** by JSON pointer: `arg /project_id in ["p1","p2"]`, `arg /priority range 1..5`, `arg /title prefix "ok-"`, `glob`, `=`, `absent`. With `only`, it refuses any argument it doesn't name.
- **The call decided is the call sent.** warden-proxy reads the arguments from the body the server will act on, with the strict parser. The Warden writes them into one canonical object, which the decision procedure decides and the independent checker certifies, as every other decision. The audit decides each call again from its record.
- **MODIFY:** an allow rule's `drop` and `set` narrow the arguments the server gets. The checker confirms each narrowing, and the proxy sends exactly the body it checked and records its SHA-256. AARM's R4 now has all five decisions.
- **Approvals name the arguments.** A `step_up` rule's proposal names the call's values at the rule's pointers, so the approver approves "this tool on this record", not the tool.
- **The record holds what the policy decided** (the arguments its rules name, in canonical form), or only their SHA-256 with `record-args=hash`. The exports carry the same.

**v1.48.0 also releases v1.47's work,** approvers from your identity provider (`RELEASE-v1.47.0.md`): a `step_up` rule's approver may be a person the company's identity provider signs in, from a Slack or Teams card, through the approval relay, and on Kubernetes. v1.47.0 was not released as a number; its work was soaked as part of v1.48.0's.

The policy grammar moves to 1.48: the new forms need `require warden 1.48`, and an older Warden refuses them (it fails closed). A rule without `arg` decides exactly as before.

> Not reviewed by a human or a third party, or by a separate review pass: the changes were tested as below.

MIT · github.com/kwdoug63/varek

## Summary

- **The grammar and the decision** (#300).
  - **Matchers:** `arg POINTER MATCHER` on an mcp `tools/call` rule, at most 8 a rule: `=LITERAL`, `in [...]`, `range LO..HI`, `prefix "s"`, `glob "p"`, `absent`. Then `only`, `drop`, `set LITERAL` and `record-args=hash`.
  - **Read the same three ways:** by the decision procedure, by the certificate checker and by the cross-check's oracle.
  - **The object:** v1.31's object, then `#` and one segment per pointer the call's rules name (`P=V`, `P` absent, `P?` present), and `+N`, the count of members no rule names.
- **The proxy reads the arguments** (#301).
  - **Where it reads:** at every pointer a rule of the policy names. The Warden sends it those pointers at the start.
  - **What it reads:** strings in NFC, with tables from Unicode 15.1; numbers as written.
  - **Tested:** fuzzed under ASan and UBSan, and checked against Python's `json` and `unicodedata`.
- **The Warden decides on them** (#302).
  - **The object:** written from the proxy's report, decided and certified.
  - **Refused, failing closed (`mcp_arguments`):** a call whose object can't be written, such as arguments that aren't an object, or a number of 2^53 or beyond.
  - **The record:** holds the object, or only the digest.
  - **The audit:** decides each call again, and checks that each object carries exactly the pointers the policy's rules name.
- **MODIFY** (#303).
  - **The Warden** narrows the object by the allowing rule's drops and sets.
  - **The checker** confirms the narrowing in process.
  - **The proxy** rewrites the body, reads it again, and sends it with a new length. It reports the body's SHA-256 (`mcp_body`).
  - **Refused:** a set the body can't take, either by the Warden (`mcp_modify`) or by the proxy.
  - **The audit** checks each narrowing and its report.
- **Approvals carry arguments** (#304).
  - **The proposal** names each pointer the step_up rule names, with the call's value, or `absent`.
  - **The approver** may narrow it within the rule. A grant neither drops nor sets.
  - **Shown:** `varek pending` shows the arguments decoded, and `notify=` posts them.
  - **No proposal** for a value a literal can't be, or for arguments recorded by their digest.
  - **The audit** re-derives each proposal from the call.
- **The exports and the documents** (#305).
  - **OCSF:** the arguments in `api.request.data`, as decided and as narrowed, with the body sent. With `record-args=hash`, the digest alone.
  - **SecOps:** `varek_mcp_*` fields. **Sentinel:** `McpArguments` and `McpNarrowed`. **Splunk:** field aliases.
  - **AARM:** R4 now has all five decisions.
  - **The threat model** gains trust boundary 26.
- **The release** (this PR):
  - the shared soak's run G, an MCP call's arguments decided, narrowed and approved for 24 hours;
  - `make latency-v1480`;
  - the notes and the versions.

### What changes for a user

| | Before | v1.48.0 |
|---|---|---|
| The policy grammar | 1.47 | 1.48: `require warden 1.48` for the new forms |
| An mcp `tools/call` rule | decides the method and the tool | also `arg POINTER MATCHER`, `only`, `drop`, `set`, `record-args=hash` |
| A call's record | the object `URL#tools/call#NAME` | with arguments named: the object with them (`resolved`), the narrowed one (`narrowed`), or their digest (`args_sha256`); `mcp_body` after a narrowed call |
| A refusal | … | `mcp_arguments` (the object can't be written), `mcp_modify` (a set the body can't take) |
| A proposal and a grant | the tool | the call's arguments at the step_up rule's pointers; a grant's `arg` matchers and `only` |
| Exports | the method and the tool | the arguments (OCSF `api.request.data`, SecOps' `varek_mcp_*`, Sentinel's `McpArguments` and `McpNarrowed`) |
| `vdp_check` / `vdp_cert_check` | … | `args`, `pointers`, `object`, `canon`, `policy-pointers`, `narrow`, `propose` |

**Upgrading:**
- **From v1.46.0:** first see `RELEASE-v1.47.0.md`'s upgrading steps (the IdP, the relay, the CRDs chart, Sentinel's `Approver` and `IdpIssuer` columns, Splunk).
- **Nothing changes for a policy without the new forms.** A policy that uses them says `require warden 1.48`, and a Warden before 1.48 refuses it.
- **Arguments a policy names are recorded and exported.** For sensitive ones, say `record-args=hash` on a rule for the call.
- **Sentinel:** deploy `azuredeploy.json` again for the `McpArguments` and `McpNarrowed` columns.
- **Splunk:** update the app for the new field aliases.

## Tested

- **CI** on every PR (#300 to #305, and this release's PR), on x86-64 and arm64, running every job its files trigger. That includes:
  - the Warden build's suites, with `test-v1480`, and the fuzz target `fuzz-mcp-args`;
  - the Rocky Linux 9 and Amazon Linux 2023 host suites;
  - the container image's sweep;
  - the node agent's suites;
  - the CRI-O and containerd cells;
  - the chart on kind;
  - CodeQL.
- **`make test-v1480`: PASS, 194 checks,** on Linux 6.18, as root:
  1. the grammar and the decision, in all three readings, and a grant's arguments;
  2. the proxy's reading and narrowing against Python's, and the mutated bodies;
  3. calls decided, narrowed and approved under a real Warden in gateway mode, and the audit with its forgeries;
  4. the exports.
- **The cross-check's v1.48 stream** (`make crosscheck`, `--fuzz-v148`): every reading, decision, certificate, pointer set, object and narrowing against the oracle, with 0 disagreements.
- **`make test-v1420`, `test-v1430`, `test-v1460`, `test-v1470`, `test-v1310`: PASS;** `make test-cli`: 334 passed, 1 skipped.
- **`make latency-v1480`** (`tests/latency_v1.48.0.txt`): MCP calls through the gateway, 9 rounds of 500 calls each. The Warden's own time per decision, at p50:

  | The call | Decision time |
  |---|---|
  | v1.47's Warden (its release commit f784ab1), no rule naming arguments | 12 us |
  | v1.48.0's Warden, the same policy | 13 us |
  | three arguments decided | 23 us |
  | decided and narrowed | 51 us |

  As the agent saw each call, the medians of the rounds' p50 were 660 us for v1.47.0 and 618, 677 and 743 us for v1.48.0's three. Run to run, a column moves by about 40 us, so the cases without and with arguments aren't told apart on this host. Narrowing adds about 0.1 ms: the proxy's rewrite and its second read.
- **A slowdown found and fixed in this release.** From v1.48's step 1, the certificate checker matched an MCP rule's glob a second time after the certificate's witness had proved it. That made an MCP call's check about 9 times slower: 6.1 us against v1.47.0's 0.67 us, in `vdp_cert_check`'s batch mode. Now it checks only the rule's arguments there, which takes 0.8 us.
- **The shared soak's six-minute trial,** in the release's container: `soak_check: PASS` (0.1 h, a turn every 10 s), every run's Warden 1.48.0.
  - **Run G:** 36 turns as expected:
    - 36 creates allowed and 36 refused on their arguments;
    - 36 status changes narrowed, which the server got as narrowed (`status` "closed", no note), each with the SHA-256 its `mcp_body` record names;
    - 3 deletions held and approved, the 3 proposals each naming its task, then allowed under their grants.

    The server got exactly the 75 allowed calls. The Warden decided a call's arguments in p50 43 us, p99 256 us. As the agent saw them, a create took p50 6.4 ms, a narrowed call 4.7 ms, and an approved deletion 129.7 ms (held until the script approved). Its audit passed.
  - **Runs A to F as before,** on the 1.48.0 Warden.
- **The 24-hour soak passed,** December 2 to 3, 2026 (CST), on ceb218f, the release commit. Three parts ran at once on three AWS instances, as for v1.46.0:
  - **The FIPS acceptance first,** on `varek-rhel9-fips` (RHEL 9, FIPS mode): PASS. `test_v1281` 232 checks in FIPS mode (1 skipped). Evidence SHA-256 `dcf6e8665001846105f40f4f2baca8283d0d09451764030d7ec37201963aa99d`.
  - **Part A, the shared soak** (a turn a minute, from 13:57:54 CST): `soak_check: PASS`, every run's Warden 1.48.0.
    - **Run G, v1.48's MCP arguments:** 1,440 creates allowed and 1,440 refused on their arguments; 1,440 status changes narrowed; 144 of 144 deletions held and approved. The server got 3,024 `tools/call` requests, the allowed calls exactly. Its audit passed.
    - **Runs A to F,** run F with v1.47's approvals from the identity provider: each passed its checks, as `soak_check: PASS` requires. Run B did all 1,296 of its turns of work.
  - **Part B, the five sector packs on the core build** (from 13:50:57 CST): `packloop: PASS`, 1,440 runs, all as expected, crypto provider `default`.
  - **Part C, the same packs on the Defense build in FIPS mode** (from 17:46:31 CST): `packloop: PASS`, 1,440 runs (288 for each pack), all as expected, crypto provider `fips`, FIPS mode still on at the end.
  - **What backs these results.** Each part's report was read on its host when the soak ended, December 3, and summarized then.
    - Parts A and B: their raw output wasn't kept, and both instances are gone, so their lines above come from that summary.
    - Part C: its report was read again on December 4, from the host's own files: `packloop: 1440 runs (healthcare 288, finance 288, cybersecurity 288, utility 288, national-defense 288); 1440 as expected, 0 not; crypto provider fips`, then `packloop: PASS`.
    - The FIPS acceptance: its evidence archive is named by the SHA-256 above.
  - **Ubuntu's automatic updates stayed on** on Parts A and B. `unattended-upgrade` ran at 00:43 CST on December 3 and upgraded libraries outside the soak's path (libgpgme11t64, util-linux, libsmartcols1, libmount1, fdisk, libnghttp2-14). Python was untouched, and nothing failed. From v1.49 on, the soak's runbook turns the timers off first.

## Known limits

- **Only `tools/call`'s arguments** (D1). Resources and prompts are decided on their method and name, as before. A stdio MCP server's calls are still not decided, only its launch.
- **Matchers, not schemas:** there is no JSON Schema validation, and arrays aren't matched element by element.
- **MODIFY drops or sets only:** no computed or clamped values, and no rewrite of a system call's arguments.
- **A server that ignores its schema,** acting on a member under another name, acts on what the policy left undecided. Use `only` for writes.
- **A proposal names values a policy's literal can be:** printable ASCII, at most 128 bytes. A call whose value is outside that is refused with no proposal.
- **NFC uses Unicode 15.1's tables.** A character assigned later is left as it is.
- **Also:** v1.47's limits, in `RELEASE-v1.47.0.md`, and v1.46.0's, in `RELEASE-v1.46.0.md`.
