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

## Not yet tested

- **On Azure.** The build, `certcheck.sh`, the deprovision and capture, and
  a VM made from the gallery image have not run in Azure yet. Their results
  go here once they have: the certification checklist, the image version.
- **The plan on a real VM.** Azure records the plan only on a VM deployed
  from the offer, so the license check is proven against a stand-in until
  Partner Center publishes the preview. Check it on the first preview VM with
  `sudo varek license`.
- **The test sweep, the 24-hour soak and the full `varek bench`** on Azure's
  Ubuntu 24.04 kernel: planned on their own test VM (the runbook's step 9).
  Their results go here as v1.55.0's did.
