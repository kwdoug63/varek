# A replay of a real `varek demo secops` run

`index.html` is a self-contained page, with no external scripts, fonts or build step. It replays one real run of `varek demo secops`, made on 3 December 2026 with VAREK 1.49.0 (commit `c8576ea`).

**It's an illustrative scenario: synthetic data, a scripted agent, no AI model.** What is real:
- the Warden ran on a Linux kernel and refused calls with seccomp-BPF and seccomp user-notify;
- it held one call for a person's approval;
- it signed a log of every decision;
- the run was audited from that log alone.

The page shows the run's own output, step by step. The 120-second wait for an approval plays 12 times faster. Without JavaScript, or with reduced motion turned on, the whole run shows at once.

## The evidence

`evidence/` holds the run's evidence **without its private signing key**:

| File | What it is |
|---|---|
| `verdicts.log` | the signed, hash-chained log of every decision |
| `policy.txt` | the policy the Warden ran with; its SHA-256 is in the log's signed `run_start` |
| `warden.pub` | the Warden's public key for this run |
| `anchor` | the anchor the audit checks the log against |
| `policy_loosened.txt` | tampering: line 79 changed to allow what it forbade |
| `refusal_deleted.log` | tampering: a refusal removed from the log |
| `refusal_rewritten.log` | tampering: a refusal rewritten as allowed |
| `SHA256SUMS` | checksums of the files above |

`varek-secops-demo-20261203.tar.gz` is the same set as one archive, with SHA-256
`afdc0340bb02470ad11ab53ca5a0ccaa4aa9a0a32e8095f6532aa0b0a0f180aa`. `verdicts.log` has SHA-256 `f3ccb34e2dc9a4d3bc10233390bfe37d88151917da711dddd3c575d4bf4cb665`, and `policy.txt` has `95a66f92f4ac13fb23f8b540b1b58076bc378fd4e71c39ae124a23b425e0dd5a`. That's the policy hash in the log's signed `run_start`.

The log is published exactly as the Warden wrote it. Its paths are the demo's own folder under `/var/tmp`, and its operator is `root`. Editing it in any way would break the audit.

To audit it, from the repository root after `make -C varek/v1_4 all`:

```
cd examples/demo-replay/evidence
python3 ../../../varek/v1_4/tools/varek_audit.py --checker ../../../varek/v1_4/tools/vdp_cert_check \
    --policy policy.txt --pubkey warden.pub --anchor anchor verdicts.log
```

**Expect** `varek_audit: PASS`.

- With `--policy policy_loosened.txt`, the audit fails: the policy's SHA-256 differs from the one the Warden ran with.
- With `refusal_deleted.log` or `refusal_rewritten.log` in place of `verdicts.log`, it fails at the record where the log's hash chain breaks.

## Hosting the page

Upload `index.html` to any web server, for example `varek-lang.org/demo/secops/`.

The page links to the evidence in this repository, so the evidence doesn't have to be uploaded with it.
