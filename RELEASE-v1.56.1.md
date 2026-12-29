# VAREK v1.56.1 — VAREK Enterprise on Microsoft Marketplace

A patch release for Microsoft Marketplace. VAREK Enterprise gets an Azure VM
offer, `varek-enterprise`, with one plan, `varek-enterprise-hourly`: $0.49 an
hour with a one-month free trial, as on AWS. Until now the license check knew
only AWS (the product code, or License Manager), so on an Azure VM it would
have refused the HIPAA §164.312 and SOC 2 packs. v1.56.1 lets it accept the
Microsoft Marketplace plan the VM was deployed from, and adds the kit that
builds the Azure image. The AWS AMI is rebuilt at this release too, so both
clouds carry one version. The Warden decides nothing differently, and the
policy grammar stays 1.56. The Warden reports 1.56.1.

> Not reviewed by a human or a third party, or by a separate review pass:
> the changes were tested as below.

MIT · github.com/kwdoug63/varek

## Summary

- **Plan-based licensing on Azure.** An image built for Azure carries the
  plan in `/opt/varek/marketplace.json`:

  ```json
  {"product_id": "varek-enterprise",
   "azure_plan": {"publisher": "soberagents", "offer": "varek-enterprise",
                  "plan": "varek-enterprise-hourly"}}
  ```

  Choosing an Enterprise pack then reads the VM's plan from Azure's instance
  metadata service (`/metadata/instance/compute/plan`, header
  `Metadata: true`). Azure records the plan on every VM deployed from it,
  through the free trial and after it, so a match means licensed
  (`varek license` shows `licensed: hourly`). Publisher, offer and plan are
  compared without regard to case, as Azure compares them.
- **No Azure identity needed.** No managed identity, role assignment, Azure
  CLI or credentials. The request goes to the VM's own metadata service and
  never leaves the host; nothing about the workload is sent.
- **One marketplace per image.** A `marketplace.json` that names an
  `azure_plan` and AWS settings (a product code or dimensions) is refused, as
  is a malformed plan.
- **AWS is unchanged.** Contract and hourly AMIs check exactly as in
  v1.39.1.
- **Messages fit the cloud.** `varek license`, `varek doctor` and the refusal
  of an Enterprise pack say what an Azure VM needs: to be deployed from the
  plan, with the metadata service answering. They no longer speak of an AWS
  account or an instance role there.
- **The Azure image's build kit,** `varek/v1_4/packaging/azure-marketplace/`,
  on Ubuntu Server 24.04 LTS, x64, Generation 2:
  - `build-on-vm.sh` and `scripts/install.sh`: the AMI's build in apt, with
    its smoke test. A real Warden run, a refusal shown as UNSATISFIED, the
    audit, a signed CycloneDX 1.6 export verified, and `varek bench`. It
    refuses an image whose Warden is not the release asked for.
  - `scripts/harden.sh`: Microsoft's Linux certification and VAREK's image
    rules. SSH keys only, no root login, `ClientAliveInterval 180`. The Azure
    Linux agent enabled and updating itself. `console=ttyS0
    earlyprintk=ttyS0`, no swap, no passwords, root locked. No logs, history
    or private keys from the build, and no shared snakeoil TLS key.
  - `scripts/certcheck.sh`: one PASS or FAIL line per certification item,
    and a seccomp user-notify probe of the kernel that loads no filter.
  - `scripts/scan.sh` (optional): a critical and high vulnerability scan
    with Trivy, checksum-verified, removed afterwards.
  - `scripts/deprovision.sh`: the last step. It removes the VM's identity,
    runs `waagent -deprovision+user`, and checks that no key, authorized key
    or history is left.
  - `README.md`: the runbook, each command marked Azure Cloud Shell, builder
    VM or laptop. It goes from the builder VM to the Azure Compute Gallery
    (a TrustedLaunchSupported definition, so a buyer can deploy it as a
    standard or a Trusted Launch VM), Partner Center's access to the gallery,
    a verify VM, the test sweep and the 24-hour soak, and what each part
    costs.

## What changes for a user

On Azure: deploy from the VAREK Enterprise plan, `sudo varek run -- <your
agent>` with no setup step, and `sudo varek policy use hipaa` (or `soc2`)
accepts the pack, with no identity to configure. A VM not deployed from the
plan keeps the Warden and the VAREK Core packs, and is told why an
Enterprise pack was refused.

On AWS: nothing changes.

This remains a compliance check, not copy protection: the packs are
readable text on the buyer's own VM.

## Tests

- `tests/test_varek_license.py` adds 21 cases, from 30 to 51:
  - the plan on the VM licenses it, with neither AWS's metadata nor any CLI
    asked;
  - the plan's IDs match without regard to case;
  - no plan, another plan or another publisher is NOT_LICENSED, each saying
    which plan the VM has;
  - unreachable metadata is UNAVAILABLE;
  - six malformed or mixed files are refused;
  - AWS's contract and hourly files still load as AWS;
  - the metadata exchange (a GET with `Metadata: true`, its JSON, junk, no
    answer) against a stand-in;
  - `varek license` off Azure names the plan and never the AWS permissions;
  - as root with a built runtime, `varek init` refuses an Enterprise pack
    with the Azure fix and accepts a Core pack.

  All 51 pass.
- `make test-cli`: 450 passed, 30 skipped (v1.56.0: 429 passed).
- `scripts/install.sh` run end to end on Ubuntu 24.04.5, x86_64, as root, with
  dummy Enterprise-marked packs and the Azure plan. It patched, built,
  installed the packs and the plan, and removed the compiler with the
  runtime libraries intact. Preflight passed, the smoke agent's read of
  `/etc/hostname` showed in `varek refusals` as UNSATISFIED, the audit passed,
  the CycloneDX export's signature verified, `varek bench` passed, and the
  Warden reported the version asked for. The run was in a sandbox, not on an
  Azure VM.
- `shellcheck -S warning`: clean on every new script.
- After the version bump: the Warden reports 1.56.1, and `make test-v1560`
  passes 203 of its 204 checks. The one it skips is the cross-check, whose
  Python requirements are not installed in the sandbox. `require warden
  1.57` is still refused: the grammar stays 1.56.
- **On Azure's kernel: the test sweep and the 24-hour soak** (the runbook's
  step 9), on a test VM: Standard_D4s_v6 (4 vCPUs, 16 GB), Ubuntu 24.04.5 LTS,
  kernel 7.0.0-1020-azure, x86_64, GCC 13.3, libseccomp 2.5.5. Results
  collected December 21, 2026.
  - **The sweep** (`tests/arm64_sweep.sh --deps`) at 4cb3f1b, this release's
    version bump: 56 suites, 53 ok. The other 3 are the Kubernetes suites
    (`test-varek-k8s`, `test-v1340-kind`, `test-v1340-apiserver`), which
    couldn't start without Go, kind or a cluster. The CI VM cells leave them
    out for the same reason, and CI runs them in their own jobs. The 12 skips
    are each for a tool the VM didn't have: Node.js, Go, the LangChain
    Python, a container runtime for the node agent, the opt-in demo and the
    Defense Warden's host.
  - **A second sweep** at 7e2be12. 4cb3f1b's Makefile left `test-v1550`,
    `test-v1560` and `test-proxy-ca` out of `.PHONY`, where the sweep finds
    its suites, so the first sweep didn't run them. 7e2be12 adds them, and
    changes nothing else. With Go installed:
    - `test-v1560`: 204 of 204 checks pass, the cross-check included.
    - `test-v1550`: 190 pass, 0 fail, 1 skipped.
    - `test-proxy-ca`: ok.
    - `test-varek-k8s`: ok.
  - **The soak's six-minute trial:** `soak_check: PASS`, each of its nine runs
    on Warden 1.56.1.
  - **The 24-hour soak** (`tests/soak_shared/soak.sh --hours 24`):
    `soak_check: PASS`, with no problems and no memory-growth notes (the check
    notes a process that grows by more than 16 MB). Nine runs, every one under
    Warden 1.56.1, each with 1,440 turns of about 1,440 expected:
    - A: 14,406 records; none of the 5 turns after the user's token was
      revoked worked.
    - B (enforce): 436,186 records, work done 1,296 of 1,296. C (dry run):
      463,655 records, work done 1,440 of 1,440.
    - D: 19,443 records, held reads approved 1,440 of 1,440, each under the
      standing grant.
    - E: 3,772 records, labelled reads 1,440 of 1,440, sends refused while PHI
      was held 1,440 of 1,440, granted sends gone 144 of 144.
    - F: 8,065 records, held reads approved through the relay 1,440 of 1,440,
      denied 144 of 144.
    - G: 61,598 records, creates allowed 1,440, refused on their arguments
      1,440 (480 each of three kinds).
    - H (Claude Enterprise's hooks): 8,383 records in 2 segments, signed;
      4,323 prompts, 144 connection tests, 0 prompts refused. Front to answer:
      p50 0.3 ms, p99 1.0 ms, at most 4.8 ms. The audit passed, and the OCSF
      export matched the stream (8,383 events), all valid OCSF 1.9.0.
    - I (Copilot Studio): 7,134 records in 2 segments, signed.
      - 1,440 rotation requests (288 allowed, 1,152 blocked).
      - 144 `step_up` calls, each allowed under its grant.
      - 1,440 of 1,440 bad tokens refused (401, 360 of each kind), and 144 of
        144 `/validate`s OK.
      - 720 of 720 requests answered for each key.
      - 45 of 45 blocked before any rule.
      - Front to answer: p50 0.6 ms, p99 1.2 ms, at most 2.2 ms.
      - The planner's context was in none of the stream, the front's log or
        the OCSF events.
      - The audit passed, and the OCSF export matched the stream (7,134
        events), all valid OCSF 1.9.0.
      - The same counts as v1.56.0's soak on Google Cloud.
    - Resident memory, 144 samples over the day: run I's front 24,176 to
      24,296 kB, its Warden 12,440 to 18,932 kB, its `warden-secrets` 9,436 to
      9,468 kB.

  The code these ran is this release's: between 4cb3f1b and this release's
  commit, only tests, docs, CI and dependency pins changed. The Warden's
  sources are unchanged.
- **On Azure: the Marketplace image** (the runbook's steps 1 to 8), built
  December 21, 2026 from this release's tag (f978591) with the image kit
  from main at 54f0803.
  - **Builder:** Standard_D2s_v6 (NVMe), Ubuntu 24.04.5 LTS, kernel
    7.0.0-1020-azure. The build ran in 5 minutes and reported `Built VAREK
    Enterprise 1.56.1 (commit f978591)`.
  - **The scan** (`scan.sh`, Trivy): no critical or high vulnerability with a
    fix in the image. Its first run found 32 high ones, all in the Go binaries
    of Azure's run-command tool, which Azure had put in `/var/lib/waagent`
    when the build was driven through `az vm run-command`. They are Azure's,
    not the image's: removed before the second run, and the kit now skips and
    removes them itself (below).
  - **The certification checklist** (`certcheck.sh --version 1.56.1`): all
    items pass, no WARNs. Among them: Gen2 UEFI, x86_64, `console=ttyS0`, the
    nvme driver at boot, `nvme_core.io_timeout=240`, `azure-vm-utils` 0.6.0,
    no swap, one root partition beside `/boot` and `/boot/efi`, a 30 GiB OS
    disk, `ClientAliveInterval 180`, password and root login off, no
    passwords, root locked, no `authorized_keys` for root, no private keys,
    0 upgradable packages, only port 22 listening, OpenSSL 3.0.13, Python
    3.12.3, the Azure agent 2.15.0.1 enabled with auto-update, Warden 1.56.1,
    the hipaa and soc2 Enterprise packs, the Marketplace plan, no
    `/etc/varek`, seccomp user-notify, and the license check reading Azure
    IMDS. Its first run, through run-command, failed the three `sshd -T`
    rows: Ubuntu 24.04 starts `sshd` on the first SSH connection, and until
    then `/run/sshd` is missing and `sshd -T` stops. The configuration itself
    was right. Run again over SSH, it passed; the kit now makes `/run/sshd`
    first (below).
  - **Deprovision and capture:** `waagent -deprovision+user -force` passed;
    the VM was deallocated and generalized, and captured as a managed image.
  - **The gallery:** `gal_varek_marketplace`, image definition
    `varek-enterprise` (publisher soberagents, offer varek-enterprise, SKU
    varek-enterprise-hourly, Linux, generalized, Gen2, x64), features
    `SecurityType=TrustedLaunchSupported` and `DiskControllerTypes=SCSI,NVMe`.
    Image version **1.56.1**, provisioning state Succeeded, replicated to
    centralus (1 replica, Standard_LRS). Partner Center can read it: the
    `Microsoft.PartnerCenterIngestion` provider is registered, and both of
    its service principals hold Compute Gallery Image Reader on the gallery.
  - **A VM made from the gallery version:** Standard_D2s_v6, Trusted Launch,
    NVMe. Its disk came up as `nvme0n1` (30 GB) with the I/O timeout at 240.
    - `varek doctor`: Ready, with the two expected WARNs on a fresh, off-plan
      VM (no `/etc/varek/varek.conf` yet, no Enterprise entitlement).
    - `varek run` of Python 3.12.3 under the baseline policy: 12 allowed,
      0 refused, 0 UNKNOWN.
    - `varek audit`: PASS (Warden 1.56.1, complete, signed). `varek export`
      wrote and signed the CycloneDX 1.6 authorization evidence.
    - `varek license`: refused, not deployed from a Marketplace plan, as it
      should be off the plan.
    - **`varek bench`** on Azure's kernel (2 vCPUs, Intel Xeon Platinum
      8573C, 7.7 GiB): all 40 checks passed. Every allowed call was certified
      and succeeded; every denied or unmatched call was refused with EACCES;
      the denied listener was never reached. Microseconds per call, p50 / p90
      / p99, over 5 runs each way of 2,000 calls after 200 warm-up:

      | | native | under the Warden | added p50 | Warden decision p50 / p99 |
      |---|---|---|---|---|
      | open, allowed | 0.9 / 1.2 / 2.1 | 31 / 39 / 57 | +30 | 27 / 47 |
      | open, denied by a rule | 0.7 / 0.8 / 1.3 | 32 / 36 / 55 | +31 | 8.0 / 18 |
      | open, no rule (UNKNOWN) | 0.7 / 0.8 / 1.1 | 29 / 33 / 52 | +28 | 8.0 / 22 |
      | connect, allowed | 11 / 12 / 22 | 75 / 91 / 111 | +64 | 60 / 92 |
      | connect, denied by a rule | 13 / 14 / 29 | 27 / 32 / 46 | +14 | 6.0 / 19 |
      | request (connect + 1 KiB reply) | 48 / 55 / 80 | 99 / 117 / 139 | +51 | 53 / 83 |

      Of the allowed connect's decision, dialing the destination took p50
      16 µs.
  - **Cleaned up:** the builder VM, the verify VM and the managed image are
    deleted. The gallery version is what Partner Center publishes.
  - **What the image kit changes for next time:** `scan.sh` skips Azure's
    run-command files, `deprovision.sh` removes them, and `certcheck.sh`
    lists them as a WARN; `harden.sh` and `certcheck.sh` make `/run/sshd`
    before `sshd -T`. The image itself does not change: the version captured
    above stands.
- **On Azure: the license check on a VM from the live offer,** December 29,
  2026. The offer went live that day
  ([its listing](https://marketplace.microsoft.com/en-us/product/soberagents.varek-enterprise)).
  A Standard_D2s_v6 VM (NVMe, Standard security) was deployed from plan
  `varek-enterprise-hourly`, under its free trial, and got image version
  1.56.1.
  - Azure's instance metadata gave the VM its plan: publisher `soberagents`,
    product `varek-enterprise`, name `varek-enterprise-hourly`. The disk came
    up as `nvme0n1`, and the Warden reported 1.56.1.
  - `varek license`: `licensed: hourly`, exit 0, with no Azure identity set
    up.
  - `varek doctor`: Ready, its Enterprise license line OK. Its one WARN, no
    `/etc/varek/varek.conf` yet, is expected before `varek init`.
  - `varek init --pack hipaa`: accepted, exit 0. The verify VM above, off the
    plan, had its license refused.
  - The VM ran for about 5 minutes and is deleted.
- **On Azure: agent runs under the Enterprise packs,** December 29, 2026, on a
  second Standard_D2s_v6 VM from the live offer (`varek license`:
  `licensed: hourly`).
  - Under `hipaa` and again under `soc2`, a small Python agent tried to read
    `/etc/hostname`, connect to 192.0.2.10:443 (a reserved test address) and
    launch `/usr/bin/id`. All three were refused under both packs. Each run
    had 222 calls allowed and 22 refused, 18 of those UNKNOWN. For each pack,
    `varek preflight --run` and the audit passed, the stream was signed, and
    the CycloneDX export's signature verified.
  - That agent got the same verdicts under both packs, so a second one made
    27 calls chosen because the packs should answer them differently. All 27
    live verdicts matched `vdp_check`'s, VAREK's offline checker, under each
    pack, and all 27 differed between the packs. It made no call to an outside
    host a pack names.
- **On Azure: a VM from the preview offer,** December 29, 2026. Partner Center
  still serves the preview after Go live, with the same image version, 1.56.1.
  - Azure's instance metadata gave the VM the product
    `varek-enterprise-preview`: a preview offer's ID ends in `-preview`, and
    the check takes the live offer ID only.
  - `varek license`: refused, naming the preview plan, exit nonzero.
    `varek init --pack hipaa`: refused for the same reason. `varek init --pack
    healthcare`, a VAREK Core pack: accepted.
  - Buyers never see the preview. Both VMs are deleted.

## Not yet tested

- **A plan VM after its free trial.** The trial began December 29, 2026, so
  every licensed result above is from inside it. The license check reads only
  the VM's plan, which isn't expected to change when the trial ends, but
  Microsoft's documentation doesn't say so and it hasn't been seen.
