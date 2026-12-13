# VAREK v1.51.1 — Lint Says What It Could Not Decide, and Which Arguments an Approval Can't Bind

A patch release of v1.51.0. Lint and the Warden's load-time notes change; nothing the Warden decides does: no policy line, rule, record, option or certificate. The Warden reports 1.51.1, and the grammar stays 1.51. The design, its decisions and what was built are in [`docs/security/v1.51.1-lint.md`](./docs/security/v1.51.1-lint.md).

MIT · github.com/kwdoug63/varek

- **Lint counts the rules it could not decide.** Its last line adds them, `N rules, D can never fire, U not decided`, and the Warden's load summary does the same. Until now an undecided rule was counted as one that can fire.
- **Lint notes an argument an approval can't bind.** On a `step_up` rule for a tool, each argument another rule for that tool decides on and the `step_up` rule doesn't name gets a note, with that rule's line and a matcher that would bind it.
- **Three notes for policy writers,** below: on binding arguments, on a grant's `until`, and on what argument matchers compare.

## Summary

**Lint's summary hid what it did not decide.** `vdp_check POLICY lint` decides, for each rule, whether any action can reach it as the first matching rule (v1.13). For a rule with `arg` matchers (v1.48) it can't, and says so on that rule's line: `reachability not decided (the rule's arg matchers are not part of this analysis)`. Its last line still read `N rules, 0 can never fire`, which counted each such rule as one that can fire. A policy of `tools/call` rules that name arguments could have every rule but its catch-all undecided, and its summary read as a clean bill.

From v1.51.1 the last line adds the rules not decided, for any reason (arguments, the automaton's state budget, the enumeration bound):

```
policy.txt: 7 rules, 0 can never fire, 4 not decided
```

and the Warden's load summary the same, `loaded policy ... with 7 rules (0 can never fire, 4 not decided)`. When every rule is decided, both lines are exactly as in v1.51.0, so a check for ` 0 can never fire` still holds. An undecided rule is not a fault: lint's exit status is as in v1.51.0.

**An approval binds only the arguments its `step_up` rule names.** A proposal under a `step_up mcp ... tools/call` rule carries the call's value at each pointer that rule names, and an approval may name only those (v1.48 D6). A pointer the rule leaves out is not in the proposal, so the approver can't bind it, and the grant allows the tool with any value there. From v1.51.1, lint and the Warden note it:

```
policy.txt:6: note: an approval under this step_up rule can't bind /recipient, which line 4 decides on; to let it, name /recipient on this rule (as line 4 matches it: arg /recipient prefix "" holds on any string)
```

- One note for each pointer that another mcp rule for the same tool decides on (any verdict; `absent`, `drop` and `set` count) and the `step_up` rule doesn't name, naming the first rule that names it.
- "The same tool": when the `step_up` rule's tool name is exact, every rule whose glob holds on it; when it is a glob, every rule written the same.
- The matcher it suggests holds on every value of the type that rule tests: `prefix ""` for a string, `range -9007199254740991..9007199254740991` for an integer. For `=true`, `=false` or `=null` it suggests none: VAREK has no matcher that holds on every value of any type.
- A note, not a warning: a policy that linted clean still does. Some policies leave an argument out on purpose, for an approval meant to cover any value of it.

### Notes for policy writers

- **To approve an exact action, name every argument the approval must bind on its `step_up` rule.** An approval binds only the pointers its `step_up` rule names. Name the target, the recipient, the body's hash, whatever identifies the action, even those the rule decides nothing on, with a matcher that holds on every value it should hold on: `arg /recipient prefix ""` for any string. Naming a pointer narrows the rule to the calls where its matcher holds: `prefix ""` doesn't hold when the argument is absent or not a string, and such a call falls through to the rules after it. Decide whether the rule should still hold on those calls.
- **A grant's `until` is absolute.** No policy line extends an approval past it. A grace period is the approver's to include, by writing the later `until` they mean.
- **Argument matchers compare an argument with a constant.** They don't compare two arguments, or an argument with the time. A fact such as "this approval is for this call" or "this token has not expired" must be computed by a component you trust and passed in as an argument; the policy decides on what it is given, and the trust in that fact is the trust in its source.

### What changes for a user

- Lint's last line and the Warden's load summary gain `, U not decided` when U rules are not decided. A script that reads the line by its words before that is unaffected; one that matches the whole line exactly sees the addition only for a policy with undecided rules.
- New notes on `step_up` rules for tools, from lint and at the Warden's start. They change nothing a run does.
- `vdp_check POLICY analyze` (one JSON line a rule) is unchanged.
- The release workflow's file-gathering step no longer fails, silently, when docker exits early on a closed pipe. This is why v1.51.0 has no GitHub Release page; its images and charts are on ghcr.io, signed, as usual.

### Upgrading

Nothing to do. The images and charts are 1.51.1; a policy that ran under 1.51.0 runs the same.

## Tested

- **`make test-v1511`** (`tests/test_v1511.sh`, 25 checks, in CI): the version; the summary with every rule decided (1.51.0's line, byte for byte), with two undecided, and with a dead rule and an undecided one (exit 1, as before), in lint and in the Warden's load summary; the note for a string, an integer, `=true` and a `drop`, once a pointer, none for a pointer the rule names, for another tool or another method, a glob tool name against the rule written the same, an exact one against a glob that holds on it; the notes printed at load; the JSON analysis unchanged.
- **Every older suite** (44 with `test-v1511`): all pass, except two checks that need tools a full CI runner has: `test-v1180`'s CycloneDX schema validation (its validator, from `tools/requirements-test.txt`) and `test-v1350`'s langgraph check (an agent Python in a virtual environment of its own). Neither touches what this release changes, and CI runs both.
- **`make crosscheck`:** PASS, 0 disagreements in each of its four passes (three fuzz seeds of over 500 policies each).
- **`make fuzz-grant`:** 200,000 texts, 0 disagreements or cap faults.
- **`make test-cli`:** 429 passed, 30 skipped.

## Known limits

- **Lint still doesn't decide whether a rule with `arg` matchers can fire;** it now says how many it didn't. Deciding it, with the SMT decision procedure over the canonical object (v1.48 D4), is planned for v1.52.0, with its own design document first.
- **No matcher holds on every value of any type,** so a `step_up` rule can't name a pointer without constraining it. A `bind=` option or an `arg P present` matcher would; each is new grammar, for a later version.
- **The note compares a glob tool name only with rules written the same.** A rule whose glob overlaps it without being written the same gets no note; a missed note is a missed hint, never a different decision.
