# VAREK for Google Security Operations

v1.44 (`docs/security/v1.39-security-operations.md`, section 6). The
Warden's decisions in Google Security Operations (SecOps):
`varek export --format secops` sends a run's OCSF 1.9.0 events, audited
first, as UDM events to the instance's Chronicle API (`events:import`).
Four YARA-L rules raise a detection for a refusal, a failed audit, a dry
run's let-through and an approval nobody gave in time, and a dashboard
gives an overview.

**Past the ship gate in Google's development instance, December 3 to 5,
2026.** The checks used synthetic events: two runs of `varek demo secops`
(December 3 and 4), then `gate_runs.sh`'s two runs (December 4), each
exported with `--secops-auth token`.
- **The export:** each `varek demo secops` run went in as 203 UDM events,
  in 3 requests. The fields were as the export writes them, `additional`
  included, and search found each run's 3 refusals with the policy line
  that decided them.
- **A refusal searchable: 1 min 58 s after the export,** not within a
  minute. The labelled run, exported at 18:12:57 CST on December 4: a search
  for its BLOCK events found nothing at 1 min 27 s, and its first two
  (`resolution_failed`) at 1 min 58 s. Its other two refusals (`policy line
  14` and `default_deny_unknown`) weren't in search results by 2 min 56 s,
  though the dashboard already counted them, and their live detections,
  each with its policy line, were created 4 min 23 s after the export. The
  same search on December 5 found all 4. The delay is Google's: the time
  SecOps takes to make an event it has accepted searchable.
- **The rules:** all five loaded, and each raised its detections live, not
  only in a Retrohunt:
  - `varek_action_refused`: each refusal, with its run and policy line;
  - `varek_approval_timeout`: the approval nobody gave;
  - `varek_label_egress_refused`: the send refused while `phi` was held;
  - `varek_dry_run_let_through`: the dry run's let-through, `policy line 14`;
  - `varek_audit_failed`: the failed audit, its problems naming the
    policy's SHA-256.
  Those for `gate_runs.sh`'s runs were created 4 to 8 minutes after the
  export.
- **No live detections for the first run.** Its events were imported about
  3 minutes after the rules went live. For events imported before a rule is
  live, run a Retrohunt: one over that run raised the same detections.
- **The dashboard:** made in the instance, with its charts linked to its
  time range, it showed the runs, and only the last 24 hours' when set to
  them (December 5). `varek-dashboard.json` is its export, and that file
  imported as a new dashboard (December 5, 13:30 CST): all eight panels
  drew, each linked to the time range, with the original's figures over
  7 days and over 24 hours.
- **Still to check:** the size and rate limits.

`gate_runs.sh OUT_DIR` (as root, from a source checkout with the Warden
built) makes the events for the three rules `varek demo` doesn't. It runs
two synthetic runs, with bash's builtins as the agent:
- **a labelled run:** a file labelled `phi` is read, then a send to
  203.0.113.50 (a documentation address) is refused while `phi` is held;
- **a dry run:** a file the policy denies is let through.

It also writes `policy_changed.txt`. Export the labelled run with that
policy and `--follow`, and the one event sent is the audit's verdict,
failed. Make `OUT_DIR` where the agent, which runs as `nobody`, can enter
every directory above it, such as under `/var/tmp`.

Before that, the export was built against a stand-in Google
(`tests/test_varek_secops.py`), and the rules and the dashboard were checked
against what the export writes (`tests/test_varek_secops_content.py`).

What's here:

| File | What it is |
|---|---|
| `rules/varek_action_refused.yaral` | An agent's action refused (Medium), naming its policy line |
| `rules/varek_audit_failed.yaral` | A run's audit failed (High): its verdict stream doesn't verify |
| `rules/varek_dry_run_let_through.yaral` | A dry run let through what its policy refuses (Informational) |
| `rules/varek_approval_timeout.yaral` | v1.42: a `step_up` approval or a deferral nobody gave in time (Medium) |
| `rules/varek_label_egress_refused.yaral` | v1.46: a send refused while the run held labelled data (High) |
| `varek-dashboard.json` | The dashboard, to import: refusals by policy line, agent and run, over time and the latest; dry runs; failed audits; approvals timed out |

These are Sentinel's five analytics rules and its workbook's panels, in
YARA-L (`integrations/sentinel/`).

## 1. An identity to send as

The export signs in as one of these, never with a secret on the command
line (G3):

- **The VM's own service account** (`--secops-auth metadata`, or `auto`
  with no key file). It uses the Compute Engine metadata server, so there's
  no secret on the host. Use this one on a VM in the instance's project.
  The soberagents.ai organization forbids creating service-account keys,
  so on our own hosts it's the only one.
- **A service account's key file**, the one `GOOGLE_APPLICATION_CREDENTIALS`
  names (`--secops-auth key-file`, or `auto`).
- **A token from the environment**, `GOOGLE_OAUTH_ACCESS_TOKEN`
  (`--secops-auth token`). In Google Cloud Shell, a person's own credentials
  give one with `gcloud auth print-access-token`, or a service account's
  through impersonation (`--impersonate-service-account=...`), with no key
  file. The export can't renew it, so a run must finish within the
  token's hour.

Every request to a Google API names VAREK: the header `x-app-name: VAREK`
and a `User-Agent` that starts with `VAREK`, as the SecOps partner
agreement asks.

The identity needs one permission on the instance: `chronicle.events.import`.
The least is a custom role with only that permission, granted to the
service account on the instance's project.

## 2. Send a run

```
SECOPS_PROJECT=PROJECT SECOPS_CUSTOMER_ID=CUSTOMER_ID varek export --format secops /var/log/varek/RUN.jsonl # end
```

- `--secops-project`, `--secops-customer-id` and `--secops-region` take
  the place of `SECOPS_PROJECT`, `SECOPS_CUSTOMER_ID` and `SECOPS_REGION`.
  The region defaults to `us`.
- `--follow` sends a live run's events as they're decided.
- `--from-position N` sends the rest of a run whose export stopped at
  position N.
- A refusal or a lost batch ends the export with exit 1, naming the
  position the events not sent begin at.

## 3. The rules

Each rule reads only what the export writes (G6): UDM fields, and the
`varek_*` keys in `additional.fields`. They are:

| Rule | Matches | Groups by | Outcome |
|---|---|---|---|
| `varek_action_refused` | `security_result.action` `BLOCK` | run, host, deciding line, over 1 h | refusals counted; agent, the line's text, policy, verdicts, files and hosts reached; first and last seen |
| `varek_audit_failed` | `varek_event` `audit`, `varek_audit_passed` `false` | each failed audit | run, host, the audit's mode and problems |
| `varek_dry_run_let_through` | `varek_mode` `dry_run`, `varek_decision` `DENY` | run, host, deciding line, over 1 h | calls let through; agent, the line's text, files and hosts reached |
| `varek_approval_timeout` | `varek_event` `step_up_end` or `defer_end`, `varek_ending` `timeout` | run, host, policy line, over 1 h | approvals timed out; which kind, agent, policy; first and last seen |
| `varek_label_egress_refused` | `security_result.action` `BLOCK`, `varek_egress` `true`, `varek_labels` not empty | run, host, labels, over 1 h | sends refused; agent, the deciding lines, hosts reached; first and last seen |

**To install a rule:**

1. In Google SecOps, open **Detection** → **Rules & Detections** →
   **Rules Editor**.
2. Choose **New**, and paste the rule file.
3. Save it, then turn on **Live Rule** (the rules' list then says
   **Detecting: Enabled**). For the refusal, audit and
   timeout rules, also turn on **Alerting**. Leave the dry run's off, as
   its Sentinel rule raises no incident.

The Chronicle API's rule methods (`projects.locations.instances.rules`)
take the same text, for installing them as code.

**Writing rules needs** the Chronicle API Editor role
(`roles/chronicle.editor`); reading detections, Chronicle API Viewer
(`roles/chronicle.viewer`).

## 4. The dashboard

`varek-dashboard.json` is the dashboard *VAREK: the Warden's decisions*.
Its eight panels are YARA-L 2.0 searches:
- refusals by policy line, by agent and by run;
- refusals over time, and the latest refusals;
- dry runs' let-throughs, counted apart from refusals;
- failed audits;
- approvals nobody gave in time.

**To add it:** **Dashboards** (the native dashboards) → **Import**, and
choose the file. It's a private dashboard, over the last 7 days.

The file is the development instance's own export of this dashboard,
unchanged (Dec 5, 2026): the dashboard and its layout, then its charts,
then their queries, each linked by name. `tests/test_varek_secops_content.py`
checks those links, that the time range reaches every chart, and that each
panel's search reads only what `varek export --format secops` writes. The
names in it are the export's own; it names no instance.

A file written by hand can't be imported, because the import checks etags
that only an instance issues. The first draft, in another form, was
refused on Dec 4, 2026 ("Invalid dashboard JSON. Some fields might be
missing."), and one in this form with VAREK's own etags was refused too
("dashboard etag mismatch"). So the dashboard was made in the development
instance through its API, its charts were linked to its time range, and it
was exported from there, as Google's partner guide asks. This exported
file imports (December 5, 2026, as a second dashboard beside the first):
its eight panels drew, linked to the time range, with the first's figures.

## 5. Raw OCSF logs: VAREK's own parser, not Google's OCSF one

VAREK's OCSF events (`varek export --format ocsf`) can also go in as raw
logs, one event a line. Google SecOps then needs a parser that turns each
line into a UDM event.

[`parser/cbn`](./parser/cbn/README.md) has one (v1.59). It writes the event
that section 2's export sends, so the rules and the dashboard read both. Its
layout is the one Google's repository of parsers uses.
[The guide](../../../../docs/install/google-secops.md) has the whole setup,
step by step.

v1.60 adds a sample of 38 events from Google's Agent Gateway. Google's engine
has not run the parser on it yet; the rest of this section is v1.59's.

Google's engine has run the parser on its 184 samples (`parser/run_parser.py`,
December 26, 2026), each with the event expected. `live_run.py` sends whole runs, searches the
instance for them, and compares each event found with the export's. Run in
Google's development instance on December 26, 2026, it passed: 5,428 events by
a feed, `logs:import`, `events:import` and a feed of the log type `UDM`, each
found once and with no field different. An hour's run whose feed was turned off
and on again lost nothing, and all five rules raised their detections.

Google SecOps' default parser for the log type `OCSF` isn't enough for the
rules. It fills the file, the decision and other common values. It has no
entry for the policy line, its text or the policy's SHA-256, and it puts
the rest of VAREK's values into one text that no rule here reads.

The log type is yours to make: in Google SecOps, Settings > SIEM Settings >
Available Log Types > Add New Log Type, named `VAREK`. Google adds
`_CUSTOM`. The parser goes on that log type. Then send the lines in one of
two ways (v1.59).

**With the sign-in of section 1,** through the Chronicle API's `logs:import`:

```
varek export --format secops --secops-content raw /var/log/varek/RUN.jsonl
```

`--secops-log-type` names another log type than `VAREK_CUSTOM`. The identity
needs the permission `chronicle.logs.import` for this.

**Through a webhook feed,** for a host with no sign-in to Google Cloud. In
Google SecOps, add a feed with the source type Webhook and the log type
above, and generate its secret key. In the Google Cloud console, make an API
key and restrict it to the Chronicle API. Then:

```
sudo varek secops setup
sudo varek export --format secops-feed /var/log/varek/RUN.jsonl
```

- `setup` asks for the feed's endpoint and both keys at the terminal, without
  showing the keys. It writes them to `/etc/varek/secops-feed.conf`, which
  only its owner can read, and offers to send one test event.
- The environment variables `SECOPS_FEED_URL`, `SECOPS_FEED_API_KEY` and
  `SECOPS_FEED_SECRET` take the place of the file's lines.
- `--follow` and `--from-position` work as in section 2.
- A feed of the log type `UDM` takes finished events and needs no parser:
  choose it with `--feed-content udm`, in `setup` or in the export.
- A disabled feed refuses what it is sent, and Google can't recover it. The
  export then stops with exit 1 and names the position to resume from.
- An accepted export means that Google has the lines, not that it parsed
  them. Search for `metadata.product_name = "VAREK"` to see that it did.

Send a run once, and one way only: the same run sent again, or two ways, is
counted twice. A batch sent again after Google's answer was lost can be there
twice too; the export says so. Two copies have the same
`metadata.product_log_id`, by which the rules count an event once. The
dashboard counts both.

## 6. Checked only at the ship gate

In Google's development instance, before v1.44.0 ships (done December 3
to 5, 2026, except as the top of this file says):
- **The export:**
  - `events:import`'s endpoint and body, and its permission (G2);
  - the UDM field names, and whether `additional` takes plain string
    values (G4);
  - the size and rate limits.
- **The rules:** each one's YARA-L syntax and field paths, in the Rules
  Editor, and each raising its detection live.
- **A refusal** searchable within a minute, with its policy line. Measured:
  1 min 58 s, the time Google took to make the events searchable.
- **The dashboard,** imported and showing a live run. Made in the instance
  through its API (it refused hand-written imports), its export is
  `varek-dashboard.json`, and that file imports and draws.
