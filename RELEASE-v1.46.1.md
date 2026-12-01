# VAREK v1.46.1 — `varek demo`: Three Industries, One Command

Not yet released: in review, with the 24-hour soak to run on the release
PR's final commit. MIT · github.com/kwdoug63/varek

## Summary

A patch release of v1.46.0. The `varek` command gains `varek demo`, which
shows what VAREK does for an AI agent in three industries in about a
minute, on any host that runs the Warden, the AWS Marketplace image
included. The Warden reports 1.46.1; nothing it decides changes: no policy
line, rule, record or option. The grammar stays 1.46.

```bash
sudo varek demo all          # or: secops, healthcare, defense
```

> Not reviewed by a human or a third party, or by a separate review pass:
> the changes were tested as below.

## What each demo shows

Every demo has the same three beats: an AI agent tries something risky;
VAREK refuses it before it takes effect; and the evidence proves, later,
what was refused, under which policy line, and why.

The scenarios are illustrative: synthetic data and a scripted agent, no AI
model, no customer and no result. Each takes six actions under the Warden.

| Scenario | Policy | Runs (SATISFIED) | Refused (UNSATISFIED: a rule forbids it) | Refused (UNKNOWN: no rule allows it) |
|---|---|---|---|---|
| `secops` | The Cybersecurity Core pack, plus two lines the demo adds | Read alert ALRT-4471; query the log search system (SIEM); open a ticket. Isolating production server fin-db-02 is **held** for a person's approval, then runs under it | Disable the CFO's account by editing `/etc/shadow` | Connect to a host not on the allowlist |
| `healthcare` | The Healthcare Core pack, unchanged | Read the prior authorization claim; check coverage through the health records gateway (FHIR); write the determination to the approved outbound folder | Open the patient's psychotherapy notes | Write protected health information (PHI) outside the approved path; copy patient records to an outside host |
| `defense` | The National Defense Core pack, unchanged | Read the task order; read the approved logistics dataset; stage the draft plan for review | Put the plan in the cross-domain transfer outbox | Reach an unapproved network destination; launch a shell |

Then the proof: the run is audited from four saved files alone (the
verdict log, the policy, the Warden's public key and the anchor), and the
evidence is tampered with three ways, each caught by the audit: the policy
loosened afterwards (its SHA-256 no longer matches), a refusal deleted from
the log and a refusal rewritten as allowed (the hash chain breaks).

Output is in plain language by default: what the agent tried, VAREK's
verdict, and why in one line. `--technical` adds each decision's full
record, the policy rule, what the agent saw, every command run and the
audit's output.

### The approval in Security Operations

The Cybersecurity pack has no `step_up` rule, so the demo appends two lines
to its copy of the pack, marked as the demo's:

```
require warden 1.42
step_up host 10.20.0.15:443 mode=hold timeout=120  # fin-db-02's isolation API
```

The agent's connection to the isolation API is held at the kernel (v1.42,
`mode=hold`) until it is approved. By default the demo plays the on-call
analyst and approves it after two seconds; the connection then runs under
the grant, with its certificate naming the grant. With `--you-approve` the
demo prints the run and proposal and waits for the viewer to answer
(`sudo varek pending`, `sudo varek approve ... --reason ...` or `sudo varek
deny ...`) from a second terminal; nobody answering refuses it at the
timeout.

## How it stays out of the way

- **Nothing on the host changes.** The run happens in private mount and
  network namespaces (`unshare --mount --net`). The sample data sits on
  tmpfs mounts at the paths each pack names (`/var/lib`, `/var/log`,
  `/var/spool`) inside that mount namespace only; the sample services
  listen on that network namespace's loopback. Both vanish with the demo.
  Only the evidence folder is kept (`--out`, default `/var/tmp/varek-demo`).
  Run through `sudo`, that folder belongs to the person who ran it, so the
  "audit it again yourself" command the demo prints works from their own
  account (found while recording the demo videos).
- **No outside network.** The outside host in the scenarios is a
  documentation address (203.0.113.50, TEST-NET-3), refused before any
  connection is made; the namespace has no route anywhere.
- **The agent sees nothing of the operator's.** It starts with only `PATH`
  and `LANG`, run as `nobody`, as `varek run` runs agents.
- **No settings or license needed.** The demo uses its own signing key and
  anchor (in the evidence folder), not `/etc/varek`, and only the public
  Core packs, so it works on the evaluation image before `varek init` and
  without an Enterprise license.
- **Needs:** Linux, root, `unshare` (util-linux), `ip` (iproute) and
  `/usr/bin/python3`, all present on Amazon Linux 2023 and Ubuntu.

## Tested

In a Linux 6.18 container, as root (Ubuntu 24.04, Python 3.13; the demo
module checked compatible with Python 3.9 for Amazon Linux 2023 with
`vermin`):

- **`varek demo all`:** PASS, each scenario 6 of 6 steps and 4 of 4 proof
  checks as expected, in about 7 s for all three. `--technical` and
  `--you-approve` (the held call answered from a second shell, with its
  reason recorded in the grant) as expected. After each run no sample data,
  listener or approval socket was left on the host.
- **`tests/test_varek_demo.py`:** 25 passed.
- **`make test-cli`:** 357 passed, 1 skipped (`tests/test_varek_demo.py` included). The Warden reports 1.46.1.
- **`tests/soak_v1461/soak_demo.sh`, a three-minute trial** (a pass every
  5 s): 16 of 16 passes as expected; the `varek` command's peak resident
  memory 49 MB, flat.

## To do before the tag

- The 24-hour soak on the release PR's final commit: the shared soak as for
  v1.46.0, plus `tests/soak_v1461/soak_demo.sh` (24 h, a pass a minute)
  on an instance of the AWS Marketplace image, which also checks the demo on
  Amazon Linux 2023.
- The AMI with the demo is the next one after the evaluation listing
  ("VAREK Enterprise: Evaluation (30-Day Free Trial)") is approved; the
  image AWS is reviewing now is not changed.

## Upgrading

Nothing to change. `sudo varek demo` lists the scenarios.
