# VAREK v1.46.0 — Data Flow Across Calls

Until v1.46, each call was decided on its own: a policy could refuse a send to a host, but not *a send after the agent read patient records*. A run now carries **labels**, the classes of data it has read, and every later decision is made with them:
- **A rule confers a label** when it allows a call that reads: `allow path /data/phi/ readonly label=phi`. An open that can read, a proxied request and an MCP call can each confer one.
- **The run holds it to the end.** One set per run (the agent, its sub-agents and its confined servers share it), kept in the Warden. Nothing the agent says confers or clears a label.
- **A sticky label keeps data in.** While one is held, a send (a connect, a request, an MCP call) is decided only by rules whose `holding=` names it. So the send that was allowed before the read is refused after it, unless the policy names its destination as an exception, or a person approves that one send.

The decision procedure decides with the set, the certificate carries it, the independent checker checks it, and the audit replays it from the signed stream. With it, VAREK claims AARM's R2 and R3 in full in its own reading: the policy engine receives the data classifications accessed, and an allowed action is denied after sensitive data was read. AARM's tests for both run in `mode=hold` in `make test-v1460` (`docs/security/aarm-mapping.md`). Like v1.42.0's, it's a claim of partial conformance overall, made by VAREK, not a third party's.

The policy grammar moves to 1.46: the new lines need `require warden 1.46`, and an older Warden refuses them (it fails closed). A policy without them decides as before.

**v1.43 and v1.44's work ships here as previews.** Releases 1.43.0, 1.44.0 and 1.45.0 wait on partners (Palantir, Google, CrowdStrike and Wiz), so their numbers are skipped. The Palantir Ontology MCP gateway and the export to Google Security Operations are in this release, built and tested against stand-ins, and supported once each partner's check passes (below).

> Not reviewed by a human or a third party, or by a separate review pass: the changes were tested as below.

MIT · github.com/kwdoug63/varek

## Summary

- **The grammar and the decision, in the procedure, the checker and the oracle** (#264).
  - **`label NAME [open]`** declares a label, at most 64. A label is sticky unless it's `open`: an open label is recorded and can be required, but restricts nothing.
  - **`label=NAME[,...]`** on an `allow path`, `request` or `mcp` rule confers its labels; **`holding=NAME[,...]`** on any rule makes it take part only while one of them is held. Each names one to four labels.
  - **The rule for sends (D4):** while a sticky label is held, an allow, `step_up` or `defer` rule of an egress kind (host, request, mcp) takes part only if its `holding=` names every sticky label held. A deny rule always takes part. Paths and launches aren't egress.
  - **Certificates carry the held set**, and the checker refuses one whose set isn't the run's, whose deciding rule doesn't take part, or that an earlier rule taking part shadows.
  - **The cross-check** (`--fuzz-v146`) writes random policies with labels and compares the three readings, every decision under random held sets, the certificates and forged ones.
- **The Warden holds the run's labels** (#266). A call a `label=` rule allows confers its labels as its record is written, and a `label` record follows it. Every decision record names the set it was decided with (`labels`, `label_seq`, `cert_labels`). The supervision loop, the proxy's connects and requests, and MCP calls all decide with the set.
- **The audit replays them** (#280). Each `label` record must follow the allowed call that conferred it, and each decision's set must be the replay's. Every re-check (the certificates, refused requests, a connect's candidates, the addresses dialed, refused launches) uses the replayed set. A forged run is refused for its own reason.
- **Release by a person** (#281). A grant's `holding NAMES` line releases those labels for the calls it allows, and applies only while the run holds exactly that set. So `step_up host api.partner.example holding=phi` puts a send after a read of `phi` to a person, who approves that one send. The label stays held. `varek pending` shows how each label was acquired: its rule, its object, its label record. `varek policy suggest` writes a send refused while a label was held with `holding=`, commented out, a `step_up` rule beside it, and `--label NAME=DIR` labels reads under a directory.
- **Writes** (#282). `write` on a path rule matches exactly the opens `readonly` refuses: `access=wo`, `access=rw`, or a read with `O_CREAT` or `O_TRUNC`. So `deny path / write holding=phi` refuses every write while `phi` is held, with the exceptions written before it, and no read.
- **The exports and the documents** (#283).
  - **OCSF:** each decision carries `labels` and `label_seq`, each send `egress`, and a `label` record is an Application Lifecycle event.
  - **The SIEMs:** SecOps, Splunk, Sentinel (two new columns) and OpenTelemetry carry them, each with a new rule, *a send refused while holding labelled data* (High).
  - **Documents:** the threat model's trust boundary 24 (the run's labels) and the limits below; the trusted computing base's two new parts.
- **The release** (this PR).
  - **The node agent carries labels.** Each container's supervisor is its own process and its own run, begun with none held. `make test-v1340`'s section 17 runs it in containers: the read confers `phi`, the connect after it is refused, a second container begins with none held, and the audit replays it.
  - **`make test-v1460` is complete.** Section 10 is robustness: 64 labels all held, after which no send goes, and a policy of `VDP_MAX_RULES` rules under `holding=`. Section 11 runs AARM's tests for R2 and R3 in `mode=hold`.
  - **`make latency-v1460`** times decisions with no label held and with two held, against the v1.42.0 Warden.
  - **The shared soak's run E** covers data flow: a labelled read every turn, a send refused every turn, and a granted send every tenth turn.
- **Previews, from v1.43 and v1.44's work:**
  - **Palantir Ontology MCP** (#255, #259, #261, #265; `docs/security/v1.43-palantir-ontology-mcp.md`).
    - **`mcp gateway URL`** (grammar 1.43): MCP calls decided with no TLS interception, the proxy speaking verified TLS to the server.
    - **`varek mcp tools`** writes a policy from the server's own tool list: read-only tools allowed, every other tool held. `--check` names a changed list, and an hourly timer runs it.
    - **`credential=` on `step_up mcp` rules:** the token is released only into a call a person approved.
    - **`integrations/palantir/`:** the token refresher, client configurations and the runbook.

    Built against a stand-in. The live run waits on a Palantir enrollment. Its own 24-hour soak passed 19 of 19 checks, November 28 to 29, on main at 41340db (#265's merge, before v1.46's steps 2 to 7): 1,439 turns through the gateway, 432 probes around it refused, 47 token rotations taken up, the audit passing, memory flat (`tests/soak_v1430/README.md`).
  - **Google Security Operations** (#257, #258; `docs/security/v1.39-security-operations.md`). `varek export --format secops` sends a run's audited OCSF events as UDM events, and `integrations/secops/` holds five YARA-L rules, the dashboard's draft and the README. Built against a stand-in. The fields and limits are checked in Google's development instance before it's supported.
- **Also in this release:** `notify=` posts to Microsoft Teams escape the object's Markdown, and posts to Slack say `"mrkdwn": false` (#263). That was a known limit of v1.42.0.

### What changes for a user

| | Before | v1.46.0 |
|---|---|---|
| The policy grammar | 1.42 | 1.46: `require warden 1.46` for the new lines (1.43 for `mcp gateway`) |
| New policy lines and options | — | `label NAME [open]`; `label=`, `holding=`; `write` on path rules; a grant's `holding` line; `mcp gateway URL` (preview) |
| Records | … | `label`; each decision's `labels`, `label_seq` and `cert_labels`; each proposal's `labels` and `label_seqs` |
| `varek` | … | `pending` shows the labels a grant releases; `policy suggest --label NAME=DIR`; `mcp tools` and `export --format secops` (previews) |
| Exports | … | the labels and `egress` in OCSF, SecOps, Splunk, Sentinel and OpenTelemetry; the rule *a send refused while holding labelled data* in each |
| The node agent | refused a policy with labels | carries them, a run per container |

**Upgrading:**
- **Nothing changes for a policy without the new lines.** A policy that uses them says `require warden 1.46`, and a Warden before 1.46 refuses it.
- **Labelling over-taints, by design.** A run that reads one labelled file holds the label until it ends. Label precisely, and name each label's legitimate destinations with `holding=` before turning it on. `varek policy suggest` drafts them from a run.
- **Sentinel:** deploy `azuredeploy.json` again for the `Labels` and `Egress` columns, and `sentinel-content.json` for the fifth rule.
- **Splunk:** update the app for the fields and the macro `varek_label_egress_refused`.
- **SecOps (preview):** add `varek_label_egress_refused.yaral`.

## Tested

- **CI** on every PR (#264 to #283, and this release's PR), x86-64 and arm64, each running every job its files trigger. That includes:
  - the Warden build's suites, with `test-v1460`;
  - the Rocky Linux 9 and Amazon Linux 2023 host suites;
  - the container image's sweep;
  - the node agent's suites;
  - the CRI-O and containerd cells;
  - CodeQL.
- **`make test-v1460`: PASS, 197 checks**, on Linux 6.18, as root. In order:
  - the grammar in all three readings;
  - the decision with labels held;
  - certificates and forgeries;
  - the oracle;
  - grants under labels;
  - the write flag;
  - the Warden holding the run's labels;
  - the audit's replay and its forgeries;
  - release by a person, in `mode=grant` and `mode=hold`;
  - writes while a label is held;
  - the exports;
  - robustness;
  - AARM's tests for R2 and R3.
- **`make test-v1340`: PASS, 314 checks,** nothing skipped, in this container (cgroup v2 mounted for the suite in a mount namespace of its own), with section 17's containers.
- **The cross-check** (`make crosscheck`, with `--fuzz-v146`): PASS, 0 disagreements.
- **`make test-cli`:** 333 passed, 1 skipped.
- **Other suites,** in this container, as root (those that run agents as `nobody` from a world-readable copy of the tree): `test-v1420` (415 checks), `test-v1430`, `test-v1310` (1 skipped), `test-v1281`, `test-v1290`, `test-v1260`, `test-v1261`, `test-v1270`, `test-v1271`, `test-v1240` (2 skipped) and `test-v1160`: each PASS. `test-v1350` fails here on one check only, "a code adapter (langgraph) is not run unconfined": this container's Python lives in `/usr/local`, which `varek plan generate` refuses with a different message. It passes in CI, as for every step of this release.
- **Latency** (`make latency-v1460`, recorded in `tests/latency_v1.46.0.txt`): opens allowed, denied by a rule and named by no rule, timed under the v1.42.0 Warden (built from its tag), this one with the same policy, and this one with a policy of labels and `label=` and `holding=` rules naming none of the bench's files, with none held and with two held. Across three runs in a row, the median of each column's per-decision time was no higher than v1.42.0's (an allowed open 50, 44, 50 and 50 µs; a denied one 16, 16, 15 and 12 µs). Within one run, any column moved by up to 4 µs either way, v1.42.0's own included. On this host, the budget (within 1 µs of v1.42.0 with no label held, 3 µs with labels held) is within that spread, not resolved more finely than it.
- **The shared soak's six-minute trial,** in the release's container: `soak_check: PASS` (0.1 h, a turn every 3 s). Run E: 120 turns; 120 labelled reads, 120 sends refused while `phi` was held, 12 granted sends gone (p50 122 ms from proposal to the send). The records agree exactly: one label record, 12 proposals each ending `approved`, 12 grants, 12 approvals and 12 sends allowed under a grant with `phi` certified. Its audit passed, and its Warden's memory was flat after start-up. Runs A to D as before, on the 1.46.0 Warden.
- **The 24-hour soak passed,** November 29 to 30, 2026 (CST), on 5ed9d22, the release PR's final commit (merged as 9bbdf3b). Three parts ran at once on three AWS instances, as for v1.42.0:
  - **The FIPS acceptance first,** on `varek-rhel9-fips` (RHEL 9, FIPS mode): PASS. `test_v1281` 232 checks in FIPS mode (1 skipped); RS384, PS384 and ES384 tokens verified. Evidence SHA-256 `5f6d4fca8b3f525fe5dc95999ff49f5c8ea8e0a9ad6944d48fba4bd1529f7c10`.
  - **Part A, the shared soak** (24.0 h, a turn a minute): `soak_check: PASS`, every run's Warden 1.46.0.
    - **Run E, v1.46.0's data flow:** 1,440 turns; 1,440 labelled reads, 1,440 sends refused while `phi` was held, 144 granted sends gone (p50 108.6 ms, p99 199.5 ms from proposal to the send). The records agree exactly: one label record for the run; 144 proposals, each ending `approved`, 144 grants, 144 approvals and 144 sends allowed under a grant. The Warden's decision with `phi` held: p50 175 µs, p99 532 µs. Its audit passed.
    - **Run D, v1.42.0's approvals, as before:** 1,440 held reads approved (p50 104.1 ms, p99 200.2 ms), 1,440 under the standing grant, 144 deferrals refused at their timeout. Its audit passed.
    - **Runs A, B and C as before:** A's run revoked 0.00 s after its user's token expired, with none of the 5 turns after it working; 11,719 OCSF events, none invalid; B's 1,296 turns of work done, every probe refused, its audit passing; C's dry run let through the 4,324 calls its policy refuses, as designed, and a dry run under the policy it suggested let nothing through.
    - **Memory:** over 144 samples, every Warden and server within 1 MB but run E's Warden, which went from 12.5 MB to 18.7 MB. In the six-minute trial the same step came in its first 30 s, and it was flat after.
  - **Part B, the five sector packs on the core build:** 1,440 runs, all as expected, crypto provider `default`.
  - **Part C, the same packs on the Defense build in FIPS mode:** 1,440 runs, all as expected, crypto provider `fips`.

## Known limits

- **Labels are coarse (D1).** They're the run's, so one read labels everything after it, and a run holds a label until it ends. A label can't be dropped mid-run.
- **Within a run only.** Labels don't follow data through files into another run.
- **Release is per call.** A grant releases one send, never the label.
- **Static labelling.** A label comes from where data came from (a path, a URL, a tool), never from what it contains: VAREK reads no content.
- **Channels the Warden doesn't mediate.** The agent's standard output and error go to whatever started it. A framework that reads them and sends them on sends outside VAREK. A model provider's API called through the Warden is an egress like any other, and needs `allow host ... holding=` to receive labelled data.
- **Covert and timing channels.** The name channel stays bounded as v1.25 states, not closed, and timing isn't modelled.
- **The previews** aren't supported until their partners' checks pass: the Palantir gateway awaits a live run in an enrolled stack, and the SecOps export Google's development instance.
- **Not tested:** the new rules in a real Sentinel workspace, a real Splunk or a real SecOps instance.
- **Unchanged from v1.42.0:** the limits in `RELEASE-v1.42.0.md` but the one this release closes (context across runtime calls).
