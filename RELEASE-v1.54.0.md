# VAREK v1.54.0 — A Rule Compares Two Arguments, or an Argument With the Time

An `arg` matcher could compare an argument only with a constant. Now a rule can compare two of a call's arguments, `arg /end gt /start`, and an argument with the Warden's clock, `arg /run_at within now..now+7d`. The time a call is decided at becomes part of the call's object, so the decision, its certificate and the audit all read the same time. The grammar is 1.54, so the new matchers need `require warden 1.54`. The Warden reports 1.54.0. The design, its decisions and what was built are in [`docs/security/v1.54-arg-compare.md`](./docs/security/v1.54-arg-compare.md).

MIT · github.com/kwdoug63/varek

- **`arg P OP Q`**, with `OP` one of `eq ne lt le gt ge`: integers compare as numbers, RFC 3339 times as instants, and any other scalars by their bytes, for `eq` and `ne` only.
- **`arg P before T`, `after T` and `within T1..T2`**, with each `T` being `now`, `now+N` or `now-N` and `N` in seconds, minutes, hours or days, up to 3,650 days.
- **`@now`:** when a rule for the tool reads the time, the Warden reads its clock once for the decision and writes it as the object's last segment. The decision record's time is that reading, and a held call is decided again, with a new reading, when it's released.
- **A grant keeps its rule's time matchers,** so a standing grant can't outlive the bound.
- **Checked independently:** the certificate checker, the audit, the cross-check against the reference solver and a new fuzz target over the four time parsers each read the new matchers from their own code.

## Summary

**A rule couldn't say that one argument agrees with another, or bound a time against now.** A booking tool takes a start and an end, a transfer a source and a destination, a scheduler a time to run. Until now a policy could list the allowed values as constants, or allow them all. A constant time in a policy goes stale. The workaround was a service between the agent and the tool that checked the pair or the time, outside the policy, the certificate and the audit.

From v1.54.0 the rule says it:

```
require warden 1.54
allow   mcp https://mcp.example/mcp tools/call book_room    arg /end gt /start arg /room prefix "r"
step_up mcp https://mcp.example/mcp tools/call schedule_job arg /run_at within now..now+168h arg /job prefix "nightly-" mode=hold
deny    mcp https://mcp.example/mcp tools/call transfer     arg /from eq /to
```

A booking whose end is after its start is allowed; one whose end is before it falls through to the default deny. A transfer from an account to itself is refused. A job to run between now and a week from now is held, with the proposal

```
grant
step_up line 3
allow mcp https://mcp.example:443/mcp tools/call schedule_job arg /run_at ="2026-12-19T02:00:00+01:00" arg /run_at within now..now+7d arg /job ="nightly-db"
...
```

The grant names the time the call carried, as it names any value, and keeps the rule's bound, written back in its largest whole unit (168h as 7d). Used a week later, it doesn't allow the call.

**What a comparison means.** Both values must be present and scalars. Two integers below 2^53 compare as numbers, with every operator. Two RFC 3339 times compare as instants, with every operator, so `"2026-01-01T01:00:00+01:00" eq "2026-01-01T00:00:00Z"` holds. Anything else compares by its canonical bytes, with `eq` and `ne` only: there is no string order. A comparison that can't be made doesn't hold, whatever the operator, `ne` included, as `range` on a string doesn't today.

**What a time is.** `YYYY-MM-DDTHH:MM:SS`, an optional fraction of 1 to 9 digits, then `Z` or an offset `+HH:MM` or `-HH:MM`. Uppercase `T` and `Z`, years 1970 to 9999, real days, no second 60. `before` and `after` are strict; `within` includes its bounds.

**The time is in the object.** For a tool with a rule that reads the time, the object ends with `@now=SECONDS`, and the record's `timestamp_ns` is the same reading. The SMT decision procedure decides on it, the certificate covers it, the checker requires it exactly when the tool's rules read the time, and the audit requires it to be the record's time in whole seconds. A tool whose rules don't read the time gets the object 1.53 wrote, byte for byte.

**Where the new matchers can go.** On `allow`, `deny`, `step_up` and `defer` `tools/call` rules, under `require warden 1.54`. Each counts toward a rule's 8 matchers, and `Q` toward the policy's 64 pointers. A rule can't `drop` or `set` a pointer its comparison or time matcher reads. A grant must keep its rule's time matchers, with the same bounds, and may have no comparison and no other time matcher.

**Lint.** The reachability analysis doesn't decide a rule that compares, or one behind an earlier rule that compares for the same tool. Each gets "reachability not decided" with its reason, and the summary counts them. A DEAD rule stays DEAD. A `deny` rule with a comparison gets a note: a call on which the comparison can't be made falls through to the rules after it.

### What changes for a user

- **Nothing, for a policy without the new matchers.** Every decision, object, record, certificate, proposal and grant is as 1.53.0 wrote it, and lint's output too.
- **A tool whose rules read the time** has `@now` in its objects, records and certificates. The audit checks it.
- **A held call is decided at its release with the clock then.** One approved after its bound passed is refused.
- **An approval must keep the proposal's time matcher.** One that drops it, changes its bound or adds one is refused.
- **The time is the host's clock.** Whoever can set it can move `now`, as with a grant's `until` today.

### Upgrading

Policies that ran under 1.53.0 run the same, and decide the same. To compare arguments or bound a time, add the matchers and raise the policy's `require warden` to 1.54. A run that uses them needs the 1.54 audit, which reads `@now` and the copied time matchers. The images and charts are 1.54.0.

### Also in this release

- **How to run the FIPS-mode acceptance yourself:** [`docs/install/fips-acceptance.md`](./docs/install/fips-acceptance.md) covers getting a RHEL 9 host in FIPS mode, the packages, `make fips-acceptance`, what it checks and the evidence it keeps. It is VAREK's own acceptance of the Defense build on a host in FIPS mode, using RHEL's certified OpenSSL FIPS provider, for a lab, an assessor or a customer to review; it is not a FIPS 140 validation of VAREK.

## Tested

- **`make test-v1540`** (`tests/test_v1540.sh`, 113 checks, in CI):
  - the grammar: each word parsed and printed back by both parsers; refused with `P` equal to `Q`, `P` named twice, a ninth matcher, a `within` the wrong way round, more than 3,650 days, under `require warden 1.53`, with `drop` or `set` on a pointer a comparison reads, and on the `on unknown` line;
  - each operator on integers, on two spellings of one instant and on bytes, and each case that doesn't hold; each time bound on, and a second either side of, its edge, with fractions; strings that aren't times; the procedure and the checker agreeing on 12,000 random objects;
  - under a Warden: `@now` in the objects of exactly the tools whose rules read the time, equal to each record's time; a held call approved while its time holds, and one approved after it passed refused at its release; objects without the matchers byte-identical to 1.53's;
  - proposals and grants: the time matcher copied after its value; a grant dropping it, changing its bound or adding a comparison refused by both parsers; a standing grant used past its bound not allowing the call;
  - the audit passing that run, and refusing it with `@now` changed, `@now` removed, a record's time moved past a bound, a comparison's value changed, a proposal's time matcher dropped, a grant's dropped, and a grant used past its bound;
  - the four time parsers agreeing on 200,000 strings;
  - lint's reasons, its summary and the `deny` note.
- **Every older suite** (54 with `test-v1540`): all pass, except three checks that need what a full CI runner or a FIPS host has: `fips-acceptance` (a host in FIPS mode), `test-v1180`'s CycloneDX schema validation and `test-v1350`'s langgraph check. None touches what this release changes.
- **`make crosscheck`:** PASS, 0 disagreements in each of its four passes. Its `--fuzz-v148` and `--fuzz-v152` streams write comparisons and time matchers, and objects with `@now` near each bound. Over the three fuzz seeds: 7,282 calls to tools with such rules decided alike by the SMT decision procedure and the oracle, 2,337 of them carrying `@now` and 921 decided by a rule that compares; 761 proposals of `step_up` rules alike, 174 of rules that compare; 311 certificates on objects with `@now` misplaced refused by the checker; and 1,350 rules lint left not decided (370 comparing arguments, 385 the time, 595 behind an earlier rule that compares), each with the reason the oracle expects and none DEAD without the new matchers by the reference solver. The full run first found one disagreement, in the oracle's own proposal for a call with no arguments, fixed before release.
- **`make fuzz-time`** (new, in CI): the SMT decision procedure's and the checker's RFC 3339 parsers on 1,000,000 near-times and mutated times under ASan and UBSan, then the audit's and the cross-check's on 200,000 more: 0 disagreements.
- **`make fuzz-grant`:** 200,000 texts, 0 disagreements or cap faults.
- **`make test-cli`:** 429 passed, 30 skipped.
- **The 24-hour runs' harness, for six minutes** (`tests/soak_shared/soak.sh --hours 0.1 --interval 3`): `soak_check: PASS`, each of its seven runs on Warden 1.54.0. In run G's 120 turns, 120 creates allowed and 120 refused on the argument each was meant to be (40 for the project, 40 with a due date past the bound, 40 before it), 120 status changes narrowed and 120 to the same status refused, 12 deletions held and approved; the audit read again the matchers of the 240 calls a comparing rule allowed, and each `@now` against its record's time.
- **The 24-hour soak:** `soak_check: PASS`, every run's audit passing (run C's says DRY RUN, NOT ENFORCED, exit 3, as a dry run's must). Run December 15 to 16, 2026, on a Google Cloud VM (4 CPUs, 15 GB, kernel 7.0.0-1021-gcp) from this release's code, 90d76b7, after its six-minute trial passed: 24 hours 3 minutes, 1440 turns in each of the seven runs, every one under Warden 1.54.0.
  - **Run G, with comparisons and the time:** 1440 creates allowed, each due date within its rule's 30 days of the Warden's clock, and 1440 refused on the argument each was meant to be: 480 for the project, 480 with a due date past the bound and 480 with one already passed. 1440 status changes narrowed under the rule that compares the new status with the prior one, and 1440 to the same status refused. `@now` was in every create's object and in no other's. The audit read again the time matcher of every allowed create and the comparison of every narrowed change, and each `@now` against its record's time. 144 of 144 deletions held, approved and allowed under their grants; the server got 3,024 calls (1440 creates, 1440 status changes, 144 deletions). The Warden's decision on a call's arguments: p50 67 µs, p99 278 µs.
  - **Run D, under caps:** 1440 of 1440 held reads approved, each under its own `single_use` grant (1440 texts, each used once). The standing grant under `max_count=1450` was used 1440 times, its uses numbered 1 to 1440. 2880 of 2880 paired reads approved: 1440 texts each approved twice and joined, their 2880 uses all numbered as `soak_check` recounted them (0 numbered otherwise). The expired standing grant was skipped once (`grant_skipped`). 144 of 144 deferred reads were refused at the timeout.
  - **Run A:** the user's token expired and the run was revoked 0.00 s after; none of the 5 turns after the revocation worked. The OCSF export followed 11,725 events, all valid OCSF 1.9.0.
  - **Runs B and C:** B did 1296 of 1296 work turns and held every probe. C, the dry run, did 1440 of 1440 and let 4,324 calls through; the draft from `varek policy suggest` let none through.
  - **Runs E and F:** E refused 1440 of 1440 sends while phi was held and let 144 of 144 granted sends go. F took 1440 approvals and 144 denials through Slack and the IdP.
  - **Memory:** run E's and run G's Wardens grew about 6 MB each (E 12.8 to 19.1 MB, G 13.9 to 20.0 MB), as in v1.53.0's and v1.51.0's soaks; run D's Warden grew 1.6 MB (17.7 to 19.3 MB) and every other process 1.0 MB or less.

## Known limits

- **A comparison is only as true as the values the call carries.** `arg /amount le /limit` holds if the agent sends both, whatever the true limit is. It says the call is consistent, not that it's true.
- **The time is the host's clock.** The audit ties `@now` to the record's time but can't tell whether that time was true.
- **No integer epoch times, no constant times in a time matcher, no months or years.**
- **No arithmetic,** such as `arg /end le /start + 1d`.
- **8 matchers a rule** and **64 pointers a policy**, the new ones included.
- **Lint decides little about rules with the new matchers.** It answers "not decided" with a reason.
- **A rule behind an earlier rule that compares, for the same tool, is not decided either,** though it has no new matcher itself. The design's step 3, a witness that passes the earlier rule with a value it reads left absent, is left to a later release.
- **Lint doesn't see grants.**
