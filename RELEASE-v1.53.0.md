# VAREK v1.53.0 — An Approval Binds an Argument Its Rule Doesn't Decide On

A `step_up` rule can now name an argument so that an approval under it binds that argument's value, without the rule deciding anything on it: `arg /recipient bind`. The proposal names the value the call holds there, and the grant allows that call, with that value, and no other. And an approval must now keep its proposal's allow line, byte for byte. The grammar is 1.53, so `bind` needs `require warden 1.53`. The Warden reports 1.53.0. The design, its decisions and what was built are in [`docs/security/v1.53-bind.md`](./docs/security/v1.53-bind.md).

MIT · github.com/kwdoug63/varek

- **`arg POINTER bind`** on `step_up` and `defer` `tools/call` rules. It holds on every value and on absence, so no decision changes, and the proposal names the value.
- **An approval's allow line is its proposal's.** The Warden refuses one that leaves out or widens a value the proposal names. The audit checks the same.
- **Lint's note on an argument an approval can't bind** now says to bind it.
- **Lint names the lines that cover a rule that can never fire,** on a second line after its warning, and `analyze` gives them as `decided_by`.
- **Checked independently:** the certificate checker, the audit, the cross-check and the grant fuzzer read `bind`, each from its own code.

## Summary

**An approval could only bind what its rule decided on.** Since v1.48 a `step_up` rule's proposal names the call's values at the pointers the rule's matchers name, and the approver approves that call on those values. A pointer the rule didn't name wasn't in the proposal, so the grant allowed the call with any value there. v1.51.1 made lint note it:

```
policy.txt:4: note: an approval under this step_up rule can't bind /recipient, which line 5 decides on; to let it, name /recipient on this rule (as line 5 matches it: arg /recipient prefix "" holds on any string)
```

The way around it was a matcher that holds on any string, which also changes which calls the rule holds: a call whose `/recipient` was a number, or absent, no longer reached the `step_up` rule.

From v1.53.0 the rule binds it instead:

```
require warden 1.53
step_up mcp https://mcp.example/mcp tools/call send_payment arg /amount range 1..500 arg /recipient bind mode=hold
deny    mcp https://mcp.example/mcp tools/call send_payment arg /recipient prefix "evil"
```

The rule holds on the same calls as without `bind`. A call to `send_payment` with `{"amount": 200, "recipient": "acme"}` is held with the proposal

```
grant
step_up line 2
allow mcp https://mcp.example:443/mcp tools/call send_payment arg /amount =200 arg /recipient ="acme"
for run=...
count 1
until ...
```

and the approved grant allows that payment to `acme`, and not one to anyone else. Under 1.53, lint's note says `to let it, add arg /recipient bind to this rule (it binds the value without deciding on it)`. Under 1.52 and earlier, where `bind` can't be written, the note is 1.51.1's, byte for byte.

**Where `bind` can go.** On `step_up` and `defer` rules, with `tools/call`, under `require warden 1.53`. It is refused on `allow` and `deny` rules, where nothing is proposed, and in a grant's rule: a grant names the values it allows. It counts toward a rule's 8 matchers, and a pointer is named once a rule.

**An approval's allow line is its proposal's.** Until now the Warden checked that an approval was no wider than its proposal in its rule, count, time, run, user and sub-agent, but not its allow line. An approver could leave a named value out, or widen it to a list, and the grant was taken. Now the approved text must have the proposal's allow line, byte for byte, or the answer is `refused: wider than the proposal: its allow line is not the proposal's`. A lower count or an earlier `until` is still accepted. This applies to every proposal, `path` and `host` ones too, and under every `require` version. The audit checks the same for a run of Warden 1.53 or later.

**Lint names the lines that cover a dead rule.** Since v1.52 lint decides whether a rule with arguments can fire, but a rule that can't only got "every action it matches is decided by an earlier rule": which one was left to the reader. Now a second line names them:

```
policy.txt:6: step_up mcp glob https://t.example:443/mcp#tools/call#s can never fire (every action it matches is decided by an earlier rule, or it matches no string within the length bound)
policy.txt:6: decided first by lines 4, 5
```

The lines named are the earlier rules of its kind that are the first to hold on at least one action the dead rule holds on. A line that overlaps the dead rule only where a still-earlier line decides isn't named. Each line is decided by the same searches, with the same budgets, as lint's answer for the rule. If a search passes its budget, the line ends `(and perhaps others: not decided)`. A rule that holds on no action at all, such as one whose own matchers can't hold together, gets `decided first by no line: it matches no action within the length bound`. The first line, the summary, the exit status and the Warden's load messages are unchanged. `vdp_check POLICY analyze` gives a DEAD rule `decided_by` (the line numbers) and `decided_by_complete`.

### What changes for a user

- **An approval can't change the allow line.** An approver who edited it to widen a grant, a list in place of a value or a directory in place of a file, now gets a refusal. Approve as proposed, or narrow the count or the time.
- **One approval text for several proposals is joined only when the proposals are the same call:** proposals of different files or values each need their own text.
- **A bound value is recorded and shown, as a named one is.** It is in the call's object, the decision record and the certificate, shown by `varek pending` and posted by `notify=`. Binding `/body` puts the body's value in all of those. An object over 4,095 bytes makes the call UNKNOWN, decided by the `on unknown` line. Bind a digest of a long argument, one the client computes and passes, rather than the argument itself.
- A value a grant can't name, an object, an array, over 128 bytes or not printable ASCII, refuses the call with no proposal, as a named one does.
- **Lint prints a second line after each `can never fire` warning** that comes from its reachability analysis. A script that reads lint's output line by line should expect it. `analyze` has two new keys on a DEAD rule.
- Nothing else a run decides changes.

### Upgrading

Policies that ran under 1.52.0 run the same, and decide the same. An approver's script that edited a proposal's allow line before approving will be refused; it can approve the proposal as written. To bind an argument, add `arg P bind` to the `step_up` rule and raise the policy's `require warden` to 1.53. The images and charts are 1.53.0.

## Tested

- **`make test-v1530`** (`tests/test_v1530.sh`, 77 checks, in CI):
  - the version and the grammar (`require warden 1.53` loads, 1.54 is refused); `bind` read alike by both parsers, and refused by both before 1.53, on `allow` and `deny` rules, on a pointer named twice, as a ninth matcher and in a grant's rule;
  - decisions and reachability answers the same with and without `bind`, on calls with the bound value absent, a string, an integer, `true`, `null`, an object and an array; proposals naming each bound value, and refusing one a grant can't name;
  - under a Warden: an approval leaving the bound value out, naming another value, or naming another tool the rule also holds on, each refused; one with an earlier `until` accepted; the call allowed once under its grant, another value held with its own proposal, and the server getting exactly the approved calls;
  - the audit passing that run, and refusing it with a proposal's bound value removed and with a grant that leaves it out;
  - lint's note, under 1.53 and below it;
  - the covering lines: v1.52's examples, two lines covering one rule (by arguments and by flags), a line overlapping only where an earlier one decides left out, the trie and automaton searches, the budget's ending, and `analyze`'s keys.
- **Every older suite** (48 with `test-v1530`): all pass, except two checks that need tools a full CI runner has: `test-v1180`'s CycloneDX schema validation and `test-v1350`'s langgraph check. Neither touches what this release changes, and CI runs both. `test-v1420`, `test-v1480` and `test-v1510` approve as proposed where they had widened an approval, and check that the widened one is refused.
- **`make crosscheck`:** PASS, 0 disagreements in each of its four passes. Its `--fuzz-v148` and `--fuzz-v152` streams write `bind`. Over the three fuzz seeds, the reference solver decided the rules with arguments in the v1.52 stream as lint did: 2,650 REACHABLE and 1,208 DEAD, every witness falling to its rule; 11 the reference solver left inconclusive, and none lint left undecided. And on every DEAD rule of every stream it asked each covering line's question itself: 2,375 rules' `decided_by` alike, 1 of them marked not complete and a subset of the solver's, 1 the solver left inconclusive. The full run first found one disagreement, a host wildcard's covering line, fixed before release (the design's "As built").
- **`make fuzz-grant`:** 200,000 texts, 0 disagreements or cap faults, its policy with a rule that binds; texts whose rule binds refused by both parsers.
- **`make test-cli`:** 429 passed, 30 skipped.
- **The 24-hour runs' harness, for six minutes** (`tests/soak_shared/soak.sh --hours 0.1 --interval 3`): `soak_check: PASS`, each of its seven runs on Warden 1.53.0. In run G, 12 deletions held and approved, each proposal naming the task and the reason its rule binds, the server getting that reason, and the audit passing.
- **The 24-hour soak:** `soak_check: PASS`, every run's audit passing (run C's says DRY RUN, NOT ENFORCED, exit 3, as a dry run's must). Run December 14 to 15, 2026, on a Google Cloud VM (4 CPUs, 15 GB, kernel 7.0.0-1021-gcp) from this release's final commit, 4c3784a, after its six-minute trial passed: 24 hours 3 minutes, 1440 turns in each of the seven runs, every one under Warden 1.53.0.
  - **Run G, with the reason bound:** 1440 creates allowed, 1440 refused on their arguments and 1440 status changes narrowed. 144 of 144 deletions held, each proposal naming the task and the reason its rule binds, approved and allowed under its grant; the server got 3,024 calls (1440 creates, 1440 status changes, 144 deletions), each deletion with its approved reason. The Warden's decision on a call's arguments: p50 53 µs, p99 200 µs.
  - **Run D, under caps:** 1440 of 1440 held reads approved, each under its own `single_use` grant (1440 texts, each used once). The standing grant under `max_count=1450` was used 1440 times, its uses numbered 1 to 1440. 2880 of 2880 paired reads approved, as 1441 grants, 1439 of them joined from two approvals of one text; their 2880 uses all numbered as `soak_check` recounted them (0 numbered otherwise). The expired standing grant was skipped once (`grant_skipped`). 144 of 144 deferred reads were refused at the timeout.
  - **Run A:** the user's token expired and the run was revoked 0.00 s after; none of the 5 turns after the revocation worked. The OCSF export followed 11,725 events, all valid OCSF 1.9.0.
  - **Runs B and C:** B did 1296 of 1296 work turns and held every probe. C, the dry run, did 1440 of 1440 and let 4,324 calls through; the draft from `varek policy suggest` let none through.
  - **Runs E and F:** E refused 1440 of 1440 sends while phi was held and let 144 of 144 granted sends go. F took 1440 approvals and 144 denials through Slack and the IdP.
  - **Memory:** run E's and run G's Wardens grew about 6 MB each (E 12.8 to 19.1 MB, G 13.8 to 19.9 MB), as in v1.51.0's soak; every other process grew 1.0 MB or less.

## Known limits

- **A value a grant can't name can't be bound:** an object, an array, a value over 128 bytes, or one with bytes outside printable ASCII. Binding by digest would lift this, in a later release.
- **8 matchers a rule, bindings included.**
- **The covering lines are decided on the strings reachability reads,** as lint's answers always were. A line can be named for a string no agent sends, such as a host name followed by a non-numeric port that a wildcard's suffix also matches.
- **The covering lines under labels** take every earlier rule the dead rule's own answer takes, under every held set at once, as v1.46's reachability does. A line may be named for an action it decides first only under a held set in which the dead rule doesn't take part.
- **Lint doesn't see grants.** It doesn't check a standing grant against the rule it's under.
