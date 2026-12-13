# VAREK v1.52.0 — Lint Decides Whether a Rule with Arguments Can Fire

Lint and the Warden's load-time analysis now decide, for each rule with `arg` matchers, whether any call can reach it. Nothing the Warden decides at a call changes: no policy line, rule, record, option or certificate. The Warden reports 1.52.0, and the grammar stays 1.51. The design, its decisions and what was built are in [`docs/security/v1.52-arg-reachability.md`](./docs/security/v1.52-arg-reachability.md).

MIT · github.com/kwdoug63/varek

- **A dead rule with arguments is reported.** For each `mcp ... tools/call` rule whose arguments constrain, lint finds a call on which it is the first rule to hold, or shows there is none. A rule that can never fire fails lint, as any dead rule does.
- **Every REACHABLE answer comes with its call,** written and decided by the Warden's own functions before it is reported.
- **Rules without arguments get the same answers as in v1.51.1.**
- **Checked against the reference solver,** which decides each such rule on calls from its own reading of the policy.

## Summary

**Lint left every rule with arguments undecided.** Since v1.48, a rule that names a call's arguments could match calls that rules before it had already decided, and lint couldn't tell. v1.51.1 made lint count those rules as not decided. On a policy of `tools/call` rules, those are the rules that matter most: writes, deletes, payments. Some mistakes that went unreported:

```
deny    mcp https://mcp.example/mcp tools/call fs_write arg /path prefix "/etc"
step_up mcp https://mcp.example/mcp tools/call fs_write arg /path prefix "/etc/hosts"
```

The `step_up` rule can never fire: every path it matches starts with `/etc`, and the deny rule decides those first. The writer meant an approval to apply, and it never will. Likewise an `allow ... arg /limit range 1..50` before a `deny ... arg /limit range 10..20`, which a reader top to bottom thinks refuses 10 to 20; or `arg /opts absent arg /opts/force =true`, which holds on no call.

From v1.52.0 lint reports each of these, with the warning it gives any dead rule, and exits 1:

```
policy.txt:5: step_up mcp glob https://mcp.example:443/mcp#tools/call#fs_write can never fire (every action it matches is decided by an earlier rule, or it matches no string within the length bound)
policy.txt:7: deny mcp glob https://mcp.example:443/mcp#tools/call#search can never fire (...)
policy.txt:8: allow mcp glob https://mcp.example:443/mcp#tools/call#opt can never fire (...)
policy.txt: 6 rules, 3 can never fire
```

**How it decides.** For a rule with arguments, the SMT decision procedure searches the calls, a base and an arguments object, for one on which the rule is the first to hold. Each earlier rule with arguments must fail on it: one of its matchers, its `only`, or its glob. The procedure picks one for each and checks every pick argument by argument: strings by the automata VAREK already uses for globs, integers by intervals, the other types as a finite set, with JSON's nesting. It backtracks when a pick can't hold. A REACHABLE answer's call is written as the Warden writes a call's object, then decided by the rules' own evaluation. Only if the rule is the first to hold is the answer REACHABLE. `vdp_check POLICY analyze` gives that call's object, in hex, as the rule's `witness`. For the `range 1..50` rule above it is:

```
https://mcp.example:443/mcp#tools/call#search#/limit=1&+0
```

**When it isn't decided.** A rule is not decided, with its reason on its line and counted in the summary as v1.51.1 counts them, when:
- the search passes its budget (2^18 picks for each rule): "the search over the arguments hit its budget";
- the call found has an object over 4,095 bytes;
- the call found wasn't decided by the rule when checked, which would be a fault in the analysis.

A policy built to exhaust the budget on 30 rules lints, and the Warden loads it, in about 2 seconds.

### What changes for a user

- **Lint can fail on a policy that passed under v1.51.1,** if one of its rules with arguments can in fact never fire. Lint names the rule and its line; remove it, or move it before the rule that decides its calls.
- The Warden's load summary counts those rules among the ones that can never fire, and warns of each at the start, as for any dead rule. It doesn't refuse the policy.
- Fewer rules are counted as not decided: `N rules, D can never fire, U not decided`, U usually 0 now.
- `vdp_check POLICY analyze` gives a rule with arguments `REACHABLE` with its witness, or `DEAD`, in place of `UNKNOWN` (`arguments`). Its keys are unchanged.
- Nothing a run decides, records or certifies changes.

### Upgrading

Run `vdp_check POLICY lint` on each policy with `arg` matchers. A new `can never fire` warning marks a rule that had never applied. The images and charts are 1.52.0, and a policy that ran under 1.51.1 runs the same.

## Tested

- **`make test-v1520`** (`tests/test_v1520.sh`, 46 checks, in CI): the version, and the grammar still 1.51 (`require warden 1.52` refused); `why` on each kind of rule with arguments (an exact value, a range, an absent member, a set, a glob, nested members, `only`, `drop`, a NUL and a control byte in the witness), with the lint summary and the Warden's load summary; every witness run through `vdp_check batch`, falling to its rule; a policy that runs out the budget, with the reason on each rule and lint and load each within 30 seconds; and, on those policies and 60 random ones, every rule without constraining arguments given the same answer and witness as with the rules whose arguments constrain taken out, and the JSON analysis's keys 1.51.1's.
- **Every older suite** (47 with `test-v1520`): all pass, except two checks that need tools a full CI runner has: `test-v1180`'s CycloneDX schema validation (its validator, from `tools/requirements-test.txt`) and `test-v1350`'s langgraph check (an agent Python in a virtual environment of its own). Neither touches what this release changes, and CI runs both. `test-v1511` and `test-v1480` now use policies whose rules run out the budget for the "not decided" lines they check.
- **`make crosscheck`:** PASS, 0 disagreements in each of its four passes. In its three fuzz seeds, the reference solver decided 4,017 rules with arguments: 2,870 REACHABLE and 1,144 DEAD, read alike by lint, with every witness falling to its rule; 3 the reference solver left inconclusive, and none lint left undecided.
- **Against 1.51.1:** 2,822 rules without arguments in 851 random policies, read the same way by both.
- **`make fuzz-grant`:** 200,000 texts, 0 disagreements or cap faults.
- **`make test-cli`:** 429 passed, 30 skipped.
- **The 24-hour runs' harness, for six minutes** (`tests/soak_shared/soak.sh --hours 0.1 --interval 3`): `soak_check: PASS`, each of its seven runs on Warden 1.52.0, and the audit checker passing.

## Known limits

- **Grants aren't analysed.** Lint sees the policy, not the grants an approver may add at run time.
- **The warning doesn't name the rules that cover a dead rule.** The search knows them, so a later release could print them; the message stays today's, which tests and scripts match.
- **Labels** are decided over the held sets as in v1.46, an over-approximation for REACHABLE.
- **A rule the budget stops is not decided,** as before. None of the cross-check's policies or the test suites' reach it but the one built to.
