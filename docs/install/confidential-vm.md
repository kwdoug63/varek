# Running VAREK in a confidential VM

This runs the Warden in a confidential VM: on Google Cloud with AMD SEV-SNP or
Intel TDX, or on Amazon EC2 with AMD SEV-SNP. The guest's memory is encrypted
by the processor, with a key the host, the hypervisor and the cloud operator
don't hold. The Warden itself runs unmodified: it needs nothing a confidential
VM lacks, and there is no build of its own for one.

Plan: `docs/security/v1.49-hardware-roots.md`, decisions C1 to C3. The status
of each platform's test run is at the end of this guide.

## What it changes, and what it doesn't

- **What it changes:** the verdict stream, the policy, the signing key's PIN
  file, a key file, and the credentials `warden-proxy` and `warden-secrets`
  hold in locked memory are encrypted in the VM's memory, so the host, its
  hypervisor and the cloud operator can't read them from there.
- **What it doesn't change:**
  - **Root inside the VM** reads all of it, as on any host. VAREK's own
    boundaries (the agent holds none of the Warden's rights) are the same.
  - **The hypervisor and the operator stay trusted** for the VM's
    availability, its devices, its network and its disks. Encrypt the disks
    (both clouds do by default) and send the verdict stream's anchor off the
    VM, as on any host.
  - **Side channels, firmware bugs and the hardware vendor's own trust** are
    outside it: the processor's firmware, and the vendor's keys behind its
    attestation, are trusted.
  - **A key held in a device** (v1.49's other half) is a separate choice: a
    confidential VM encrypts a key file's bytes in memory, but root in the
    VM can still copy the file.
- **Attestation:** `tools/varek_cvm_check.py` records what the guest's kernel
  reports and asks the guest's driver for an attestation report, bound to a
  nonce. VAREK doesn't verify the report (it implements no cryptography of
  its own): verify it with the vendor's tools, AMD's `snpguest` or Intel's
  DCAP quote verification, against the vendor's root of trust. The kernel's
  word alone rests on the hypervisor; the verified report doesn't.

## 1. Launch the VM

Each platform takes Ubuntu 24.04 LTS, whose kernel has the guest drivers and
the kernel's report interface (configfs-tsm). Pick a zone or region the
platform is offered in; the lists change, so check them as shown.

### Google Cloud, AMD SEV-SNP

An N2D machine on AMD Milan or later. The Ubuntu image must list
`SEV_SNP_CAPABLE`:

```sh
gcloud compute images describe-from-family ubuntu-2404-lts-amd64 --project=ubuntu-os-cloud \
  --format="value(guestOsFeatures[].type)"
gcloud compute instances create varek-cvm-snp --zone=us-central1-a \
  --machine-type=n2d-standard-2 --min-cpu-platform="AMD Milan" \
  --confidential-compute-type=SEV_SNP --maintenance-policy=TERMINATE \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size=30GB
```

### Google Cloud, Intel TDX

A C3 machine. The Ubuntu image must list `TDX_CAPABLE`:

```sh
gcloud compute instances create varek-cvm-tdx --zone=us-central1-a \
  --machine-type=c3-standard-4 \
  --confidential-compute-type=TDX --maintenance-policy=TERMINATE \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size=30GB
```

If a zone refuses either one, `gcloud compute zones describe ZONE
--format="value(availableCpuPlatforms)"` lists its processors: SEV-SNP needs
AMD Milan or later, TDX Intel Sapphire Rapids.

### Amazon EC2, AMD SEV-SNP

An M6a, C6a or R6a instance in a region that offers SEV-SNP (US East (Ohio)
and Europe (Ireland) when this was written), from an AMI that boots with UEFI
(Canonical's Ubuntu 24.04 AMIs do). SEV-SNP is chosen at launch and can't be
turned on later. This lists the instance types that offer it:

```sh
aws ec2 describe-instance-types --region us-east-2 \
  --filters Name=processor-info.supported-features,Values=amd-sev-snp \
  --query 'InstanceTypes[].InstanceType' --output text
AMI=$(aws ssm get-parameter --region us-east-2 \
  --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
  --query Parameter.Value --output text)
aws ec2 run-instances --region us-east-2 --image-id "$AMI" --instance-type m6a.large \
  --cpu-options AmdSevSnp=enabled \
  --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1 \
  --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=30,VolumeType=gp3,Encrypted=true}' \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=varek-cvm-snp}]'
```

Add an instance profile and a subnet as your account needs them. AWS charges
SEV-SNP on shared tenancy at 10% above the instance's on-demand rate.

## 2. Build and install VAREK

As on any Ubuntu 24.04 host:

```sh
sudo apt-get update && sudo apt-get install -y git make gcc libseccomp-dev libssl-dev python3-cryptography openssl
git clone --branch v1.49.0 --depth 1 https://github.com/kwdoug63/varek.git && cd varek/varek/v1_4
make
sudo make install
```


## 3. Check the VM is what it says

In the VM, as root:

```sh
sudo python3 /opt/varek/tools/varek_cvm_check.py --expect sev-snp --out /var/lib/varek/cvm
```

(`--expect tdx` on a TDX VM.) It prints the platform the kernel reports and
the attestation report's SHA-256, and ends `PASS` when the platform is the
one expected. `/var/lib/varek/cvm/cvm.json` holds what it found, and
`report.bin` the report as the guest's driver gave it, for the vendor's
tools.

Then `sudo varek init` and the rest, as the repository's README says. Nothing
about VAREK's settings is different in a confidential VM.

## Tested

Each platform's run is the full host suite (`tests/arm64_sweep.sh --deps`,
every `make test-*` but the Kubernetes ones), then the shared 24-hour soak
(`tests/soak_shared/soak.sh`), with `varek_cvm_check.py` before and after.

| Platform | Machine | Kernel | Suites | 24-hour soak | Date |
|---|---|---|---|---|---|
| Google Cloud, AMD SEV-SNP | n2d-standard-2 | Ubuntu 24.04's GCP kernel | every suite PASS but `test-v1350`: 2 FAIL, a test fault [1]; re-run, PASS (129) | PASS [3] | Dec 3 to 5, 2026 |
| Google Cloud, Intel TDX | c3-standard-4 | Ubuntu 24.04's GCP kernel | the same as SEV-SNP's [1] | PASS [3] | Dec 3 to 5, 2026 |
| Amazon EC2, AMD SEV-SNP | m6a.large | 7.0.0-1018-aws | every suite PASS but `test-v1490`: 5 FAIL, a test fault [2]; re-run twice, PASS (134 each) | PASS [3][4] | Dec 3 to 5, 2026 |

Every run began at commit c8576ea, the v1.49.0 release PR's merge. After
the soaks, #325 fixed the signing thread: a checkpoint queued while the
queue was full could be signed over the wrong chain value, and the audit
then refused the stream. The re-runs below are at or after that fix.

1. **Google Cloud, `test-v1350`.** Google Cloud's Ubuntu 24.04 image has no
   `/etc/hostname`, and two checks read it; they now read a file the test
   makes (#325). `make test-v1350` again at e933343, with everything built
   first as the sweep does: PASS, 129 checks, on both VMs (December 5).
2. **Amazon EC2, `test-v1490`.** All five FAILs were check A6's (a device
   that fails mid-run). Ubuntu's AppArmor profile for `swtpm` is enforced on
   this image, and it refuses root's signals to the emulator, `SIGKILL`
   included. So the test's TPM emulator never stopped, and the Warden rightly
   went on signing. The test now stops the emulator on its control port
   (`swtpm_ioctl -s`) and checks it stopped (#336). Its check of A6 at
   `run_end` also now signs a checkpoint after every record, so a run with an
   odd number of records can't put a signed checkpoint before `run_end`.
   `make test-v1490` at 79c0bd9 (#336), twice: PASS, 134 checks each, every A6
   check passing (December 5). The one SKIP, as in CI's runs without runc:
   the containers under the node agent.
3. **Each soak:** a SoftHSM2 token's key, with `--require-hardware-key`, after
   a six-minute trial with the same key (`soak_check: PASS`). The soak ended
   `soak_check: PASS`, and `varek demo all`, every minute beside it, ended
   `soak_demo: PASS`. `varek_cvm_check.py` passed before the run and after
   it, finding the platform expected (on Amazon EC2, after a reboot: note 4).
4. **Amazon EC2, the check after the soak** said platform `none`. After 26
   hours the kernel's boot line had scrolled out of `dmesg`'s buffer, and the
   check didn't look in the journal; it does now (#333). The boot's journal
   held the line ("Memory Encryption Features active: AMD SEV SEV-ES
   SEV-SNP"), and the check, run again after a reboot, passed with an
   attestation report (1,184 bytes).
