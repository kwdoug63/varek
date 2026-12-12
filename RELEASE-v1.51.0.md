# VAREK v1.51.0 — A Cap on How Often an Approval May Be Used

Until v1.51, a grant's count was the approver's to write (v1.42). Nothing in the policy bounded it. A standing grant with `count 3` under a `step_up` rule for payments allowed three payments, each SATISFIED under the grant with a valid certificate, and a grant with only an `until` allowed any number of calls until it expired. A policy couldn't say "one approval, one action" except by trusting every approver to write `count 1`. How many times an approval may be used is a property of the action, so v1.51 puts it in the policy:
- **`max_count=N` on a grantable rule.** A `step_up` rule, a `defer` rule with `escalate` or the `on unknown defer escalate` line may say `max_count=N` (1 to 1,000,000). Every grant under it must say `count M` with M no more than N, so a grant with `until` alone is refused there.
- **`single_use`: one approval, one call.** It means `max_count=1`, and also that the rule takes no standing grant (a grant under it names its run) and that one grant text is approved once a run, never joined to a second approval.
- **Enforced wherever a grant comes from.** Both grant parsers, the decision procedure's and the independent checker's, refuse a grant past its line's cap. So the Warden refuses to start with a standing one, refuses a runtime approval on the approvers' socket, and refuses an identity provider's approval once its token verifies; a valid signature doesn't make a grant past the cap acceptable. `varek pending` shows a proposal's cap, and `varek approve --narrow` refuses a count past it before sending anything.
- **Each use certified.** A call allowed under a capped line's grant records which use it is (`cert_grant_use`) and the grant's count (`cert_grant_count`). The checker accepts the certificate only when the use is 1 to the count and the count is within the cap; the audit recounts every use from the stream.
- **The exports carry it:** OCSF, Sentinel, SecOps and Splunk.
- **An expired standing grant no longer stops the run.** A standing grant whose only fault is an `until` that has passed allowed nothing, yet refused the start, so one stale file stopped every action of the run. It's now skipped, with a `grant_skipped` record after `run_start` that the audit checks. Any other fault still refuses the start, and `--grants-strict` keeps v1.49.0's refusal.

The grammar moves to `require warden 1.51`. A policy without `max_count=` or `single_use` decides, records, audits and exports exactly as in v1.50.0.

> Not reviewed by a human or a third party, or by a separate review pass: the changes were tested as below.

MIT · github.com/kwdoug63/varek

## Summary

- **The plan and the grammar** (#347). The plan is `docs/security/v1.51-grant-count.md`, decisions D1 to D9.
  - **`max_count=N` and `single_use`** on a `step_up` rule, a `defer` rule with `escalate` and the `on unknown defer escalate` line, after `require warden 1.51`, in the decision procedure, the certificate checker and the cross-check's oracle. Refused: 0, past 1,000,000, a leading zero, both on one line, either twice, on a `defer` rule without `escalate`, on `on outside_plan`, on an allow or deny rule.
  - **`vdp_check` and `vdp_cert_check`'s `approvers`** print each line's cap (`rule-cap`, `unknown-cap`), and the Warden compares the two readings at load. The cross-check gains a v1.51 fuzz stream (`--fuzz-v151`).
  - **Before `require warden 1.51`** neither word is an option, so a tool named `single_use` is still the name it was in v1.50.
- **The cap enforced on grants, and expired standing grants skipped** (#348).
  - **Both grant parsers** refuse a grant past its line's cap, one with no count under a capped line, and one naming no run under `single_use`.
  - **The Warden** keeps a run-wide tally of each capped grant text approved. It refuses a second approval of one text under `single_use`, and a joined approval whose summed count would pass `max_count`. Its `pending` listing carries each proposal's cap; `varek pending` shows it and `varek approve` checks it.
  - **D9:** an expired standing grant is skipped and recorded as `grant_skipped`; `--grants-strict` in the Warden and `varek run`.
- **Each use certified** (#349): `cert_grant_use` and `cert_grant_count`, the checker's `vdpc_check_grant_use` (run by the Warden on each such use), `use=K/M` in `vdp_cert_check POLICY batch`, and the decision procedure's skip of a grant past its line's cap. A grant joined from two approvals of one text numbers its uses across both, of the joined count, as the audit recounts them.
- **The audit and the exports** (#350).
  - **The audit** refuses a grant past its cap or with no count under one, a standing grant under `single_use`, a joined grant under `single_use` or past `max_count`, and a use whose number isn't its recount or whose count isn't its grant's. It checks each `grant_skipped`: right after `run_start`, its `until` passed then, no call allowed under it.
  - **The exports:** under a capped line, OCSF's `grant` event carries `count`, `max_count` and `single_use`, and an allowed call's event `grant_use` and `grant_count`; `grant_skipped` is an event of its own. Sentinel adds `GrantUse`, `GrantCount`, `GrantMaxCount` and `GrantSingleUse`, SecOps `varek_grant_use`, `varek_grant_count`, `varek_max_count` and `varek_single_use`, and Splunk aliases the same names.
- **The release** (this PR).
  - **A fuzz target for the grant parsers** (`make fuzz-grant`, `fuzz-grant-libfuzzer`), in CI: both parsers on mutated grant texts under ASan and UBSan, required to agree, and every grant both accept within its line's cap.
  - **The shared soak's run D under caps:** its held reads under `single_use`, its standing grant under `max_count=N` with every use numbered, and an expired standing grant skipped.
  - The notes and the versions.

### What changes for a user

| | Before | v1.51.0 |
|---|---|---|
| A grantable rule | `mode=`, `approvers=`, `timeout=`, `scope=`, `notify=` | also `max_count=N` or `single_use` |
| A grant under a capped rule | any count, or `until` alone | `count M`, M within the cap; under `single_use`, for its run |
| One grant text approved twice | joined, the counts summed | under `single_use`, refused; under `max_count=N`, joined within N, its uses numbered across both approvals |
| A use's record | `cert_grant` | under a capped line, also `cert_grant_use` and `cert_grant_count` |
| `varek pending` | the proposal | also its cap |
| An expired standing grant | refuses the start | skipped, recorded (`grant_skipped`); `--grants-strict` refuses |
| Exports | — | `count`, `max_count`, `single_use`, `grant_use`, `grant_count`, `grant_skipped` in OCSF; Sentinel's `Grant*` columns; SecOps' and Splunk's fields |
| The grammar | 1.48 | 1.51 |

**Upgrading:**
- **From v1.50.0, nothing changes for a policy without a cap,** but one thing: an expired standing grant in the `--grants` directory is skipped instead of refusing the start. Pass `--grants-strict` to keep the refusal.
- **To cap a rule's grants:** start the policy with `require warden 1.51` and add `max_count=N` or `single_use` at the end of the rule. Re-sign any standing grant under it that has no count or a count past the cap, and remove any standing grant under a `single_use` rule: the Warden refuses to start with one.
- **A rule that names no tool and is for a tool named `single_use` or `max_count=N`** must keep an older `require` line: from 1.51 those words are the rule's cap.
- **Sentinel:** deploy `azuredeploy.json` again for the `Grant*` columns.
- **Splunk:** update the app for the new field aliases.

## Tested

- **`make test-v1510`: PASS, 125 checks,** here on Linux 6.18 as root, in five sections:
  1. the grammar in all three readings, each form accepted or refused by all three, and the cross-check's v1.51 stream;
  2. grants under a cap in both parsers;
  3. under a real Warden: standing grants past the cap, with `until` alone or under `single_use` refused at start; a count 1 grant allowing its call once; D9's skip, `--grants-strict` and the faults that still refuse; runtime approvals past the cap refused by the Warden and by `varek approve`; a joined approval within the cap and one past it; a joined grant used to its joined count, its uses numbered 1 and 2 of 2 and the audit passing the run, and the same stream with the uses numbered apart refused; `single_use`'s second approval refused; an identity provider's approval past the cap refused once its token verifies. Then the audit on each run, and on 14 forged streams, each refused for its own reason: a count raised past the cap and re-signed with a pinned approver key, alone and with its use's count changed to match; a grant with `until` alone inserted; the policy swapped for one with a higher cap; two uses both numbered 1; a use numbered past its count, with another count, or with neither; a joined grant forged past `max_count=2`; a merge forged into a `single_use` run; a `grant_skipped` whose `until` had not passed, or after a decision; a call allowed under a skipped grant;
  4. the checker on `use=K/M`, a joined grant's count among them;
  5. the exports, and a run under a 1.49 policy exporting with none of the new fields.
- **`make fuzz-grant`:** 200,000 mutated grant texts, 12,308 accepted by both parsers, 0 disagreements and 0 grants past their cap, under ASan and UBSan. The coverage-guided target needs clang's libFuzzer runtime, which this host lacks.
- **v1.50 unchanged:** `make test-v1500` (v1.50.0's tool-call gate) passes here with its framework and demo parts skipped (they install packages from PyPI; CI runs them). `make test-v1420` (415 checks; its expired-grant check with `--grants-strict`, D9), `test-v1460` (197), `test-v1470` (184) and `test-v1480` (194) pass here, `test-v1310` and `test-v1320` pass with one skip each for a tool not installed, and `test-v1490` passes with its PKCS#11 and TPM parts skipped here; `make crosscheck` passes with 0 disagreements for seeds 1, 2 and 3.
- **The Python suites:** `make test-cli` passes (429 passed, 30 skipped), the OCSF, Sentinel, SecOps, Splunk, export-resume and audit-stream tests among them, with new Sentinel and SecOps cases.
- **The shared soak's six-minute trial** (here, before the 24-hour run, a turn every 3 s): `soak_check: PASS`, every run's audit passing, every run under Warden 1.51.0. Run D, under caps: 120 of 120 held reads approved, each under its own `single_use` grant (120 texts, each used once); the standing grant under `max_count=130` used 120 times, its uses numbered 1 to 120; the expired standing grant skipped once (`grant_skipped`); 12 of 12 deferred reads refused at the timeout; and 240 of 240 paired reads (two at once under `max_count=2`) approved, 120 texts each approved twice and joined, their 240 uses numbered as recounted.
- **The 24-hour soak:** `soak_check: PASS`, every run's audit passing (run C's says DRY RUN, NOT ENFORCED, exit 3, as a dry run's must). Run December 11 to 12, 2026, on a Google Cloud VM (4 CPUs, 15 GB, kernel 7.0.0-1021-gcp) from this release's final commit, c680f1d, after its six-minute trial passed: 24 hours 2 minutes, 1440 turns in each of the seven runs, every one under Warden 1.51.0.
  - **Run D, under caps, with the fix:** 1440 of 1440 held reads approved, each under its own `single_use` grant (1440 texts, each used once). The standing grant under `max_count=1450` was used 1440 times, its uses numbered 1 to 1440. 2880 of 2880 paired reads approved: 1440 texts each approved twice and joined, their 2880 uses all numbered as `soak_check` recounted them (0 numbered otherwise). The expired standing grant was skipped once (`grant_skipped`). 144 of 144 deferred reads were refused at the timeout.
  - **Run A:** the user's token expired and the run was revoked 0.00 s after; none of the 5 turns after the revocation worked. The OCSF export followed 11,725 events, all valid OCSF 1.9.0.
  - **Runs B and C:** B did 1296 of 1296 work turns and held every probe. C, the dry run, did 1440 of 1440 and let 4,324 calls through; the draft from `varek policy suggest` let none through.
  - **Runs E, F and G:** E refused 1440 of 1440 sends while phi was held and let 144 of 144 granted sends go. F took 1440 approvals and 144 denials through Slack and the IdP. G allowed, refused on their arguments and narrowed 1440 calls each, and allowed 144 of 144 approved deletions.
  - **Memory:** run E's and run G's Wardens grew about 6 MB each (E 12.7 to 19.0 MB, G 13.7 to 19.8 MB), the same figures as the earlier soak below; every other process grew 1.7 MB or less.
- **The earlier 24-hour soak,** of this code numbered v1.50 then (before v1.50.0 went to the tool-call gate), before the fix to a joined grant's numbering and before run D's paired reads, which no run of it joined: `soak_check: PASS`, every run's audit passing (run C's says DRY RUN, NOT ENFORCED, exit 3, as a dry run's must). Run December 9 to 10, 2026, on a Google Cloud VM (e2-standard-4, Ubuntu 24.04, kernel 7.0.0-1021-gcp) from commit f148770: 24 hours 3 minutes, 1440 turns in each of the seven runs, every one under that commit's Warden 1.50.0.
  - **Run D, under caps:** 1440 of 1440 held reads approved, each under its own `single_use` grant (1440 texts, each used once). The standing grant under `max_count=1450` was used 1440 times, its uses numbered 1 to 1440. The expired standing grant was skipped once (`grant_skipped`). 144 of 144 deferred reads were refused at the timeout.
  - **Run A:** the user's token expired and the run was revoked 0.00 s after; none of the 5 turns after the revocation worked. The OCSF export followed 11,725 events, all valid OCSF 1.9.0.
  - **Runs B and C:** B did 1296 of 1296 work turns and held every probe. C, the dry run, did 1440 of 1440 and let 4,324 calls through; the draft from `varek policy suggest` let none through.
  - **Runs E, F and G:** E refused 1440 of 1440 sends while phi was held and let 144 of 144 granted sends go. F took 1440 approvals and 144 denials through Slack and the IdP. G allowed, refused on their arguments and narrowed 1440 calls each, and allowed 144 of 144 approved deletions.
  - **Memory:** every process stayed flat but run E's and run G's Wardens, which grew about 6 MB each early in the run and then held (E 12.7 to 19.0 MB, G 13.7 to 19.8 MB; the first attempt's VM showed the same figures after 15 hours).
  - **The first attempt** ended after 15 hours, on an identical VM from December 8. At 06:05 UTC Ubuntu's daily unattended upgrade installed a new libc6, and `needrestart` restarted the services using it, the soak's among them; the restarted soak then refused to start over its own files. Its 15 hours had run clean (923 turns in each run, every one ok). For the second run, automatic upgrades were turned off, `needrestart` was set to list services only, and a second start of the soak's unit was refused.
- **CI:** on each PR as it is retargeted to `main` (#348 to #350 were stacked, so their CI runs then).

## Known limits

- **Use counts live in a run.** `max_count=N` bounds a grant's uses within one run; across runs only `single_use` bounds them, by refusing standing grants. No ledger of spent grants is kept across runs: it would be host-local state the audit can't verify.
- **The cap bounds a grant, not the approvals of an action.** Two approvals of the same action are two grants, each recorded with its approver.
- **No grace window on a grant's expiry.** A grant's `until` stays absolute; a policy can't extend it.
- **From 1.51, a grantable rule that names no tool can't be for a tool named `single_use` or `max_count=N`:** a rule's options are read from its end, as `escalate` has been on a defer rule since v1.42.
- **The Warden's tally of capped grant texts** grows by one entry for each text approved under a capped line in a run, and is kept until the run ends.
- **Also:** v1.50.0's limits, in `RELEASE-v1.50.0.md`.
