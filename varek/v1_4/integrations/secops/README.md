# VAREK for Google Security Operations

v1.44 (`docs/security/v1.39-security-operations.md`, section 6). The
Warden's decisions in Google Security Operations (SecOps):
`varek export --format secops` sends a run's OCSF 1.9.0 events, audited
first, as UDM events to the instance's Chronicle API (`events:import`).
Four YARA-L rules raise a detection for a refusal, a failed audit, a dry
run's let-through and an approval nobody gave in time, and a dashboard
gives an overview.

**Checked in Google's development instance, December 3 and 4, 2026, not
yet past the ship gate.** The checks used synthetic events: two runs of
`varek demo secops`, exported with `--secops-auth token`.
- **The export:** each run went in as 203 UDM events, in 3 requests. The
  fields were as the export writes them, `additional` included, and search
  found each run's 3 refusals with the policy line that decided them.
- **The rules:** all five loaded. `varek_action_refused` and
  `varek_approval_timeout` raised their detections live for the second run
  (3 and 1), about 5 minutes after its import. A Retrohunt over the first
  run raised the same 3 and 1.
- **No live detections for the first run.** Its events were imported about
  3 minutes after the rules went live. For events imported before a rule is
  live, run a Retrohunt.
- **Still to check:**
  - a refusal searchable within a minute of its import (the time wasn't
    measured);
  - the other three rules live (the demo makes none of their events);
  - the dashboard, imported and drawn.

  `gate_runs.sh OUT_DIR` (as root, from a source checkout with the Warden
  built) makes the events for those three rules. It runs two synthetic
  runs, with bash's builtins as the agent:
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
  (`--secops-auth token`). In Cloud Shell, a person's own credentials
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
3. Save it, then turn on **Live Rule**. For the refusal, audit and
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
was exported from there, as Google's partner guide asks. Importing this
exported file is still to be tried.

## 5. Not through Google's OCSF parser

Google SecOps has a default parser for raw logs of the type `OCSF`, so
VAREK's OCSF events could go in as they are. But Google says a default
parser "might map a subset of core values from the raw log". A value it
doesn't map stays in the raw log, where no rule or dashboard can read it
(G1). The values most likely to be left out are:
- the policy line and its text;
- the three-state verdict;
- the policy's SHA-256.

So the export writes the UDM itself, and these rules need it. The exact
list of what the default parser fills gets measured in the development
instance, by sending the same run both ways.

## 6. Checked only at the ship gate

In Google's development instance, before v1.44.0 ships:
- **The export:**
  - `events:import`'s endpoint and body, and its permission (G2);
  - the UDM field names, and whether `additional` takes plain string
    values (G4);
  - the size and rate limits.
- **The rules:** each one's YARA-L syntax and field paths, in the Rules
  Editor, and each raising its detection live.
- **A refusal** searchable within a minute, with its policy line.
- **The dashboard,** imported and showing a live run.
