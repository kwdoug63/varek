# VAREK Enterprise image for Microsoft Marketplace (Azure)

This directory builds the Azure VM image that Microsoft Marketplace sells as
VAREK Enterprise: offer `varek-enterprise`, plan `varek-enterprise-hourly`
(hourly, with a one-month free trial). It is the Azure counterpart of the AWS
Marketplace AMI in [`../aws-marketplace`](../aws-marketplace/README.md), and it
carries the same VAREK release.

The base is **Ubuntu Server 24.04 LTS (Canonical), x64, Generation 2**: an
Azure-endorsed image from Microsoft Marketplace, not an uploaded VHD. Buyers pay
for the Azure VM plus VAREK's hourly price, with no third OS license on top, as
on AWS. Ubuntu 24.04 has standard security support until 2029.

| File | Runs where | What it does |
|---|---|---|
| `build-on-vm.sh` | builder VM | Checks the inputs, archives the source from `HEAD`, runs `install.sh` and `harden.sh` |
| `scripts/install.sh` | builder VM | Patches, builds, installs, adds packs and plan, removes the compiler, smoke-tests |
| `scripts/harden.sh` | builder VM | SSH, Azure Linux agent, kernel command line, swap, accounts, logs, secrets |
| `scripts/scan.sh` | builder VM | Optional: critical and high vulnerability scan (Trivy), then removes Trivy |
| `scripts/certcheck.sh` | builder VM | Read-only: Microsoft's Linux certification items and VAREK's, PASS or FAIL each |
| `scripts/deprovision.sh` | builder VM | Last: removes the VM's identity and runs `waagent -deprovision+user` |

## What the image contains

- `/opt/varek`: the Warden, its tools, the VAREK Core packs and the Enterprise
  packs (HIPAA §164.312 and SOC 2), all built from the release tag.
- `/usr/bin/varek`: the command.
- `/opt/varek/marketplace.json`: the Microsoft Marketplace plan the license check
  accepts. Absent in a `--test` image.
- No `/etc/varek`, no signing key, no logs: each buyer's VM makes its own key
  at `sudo varek init` or at its first `sudo varek run`. First boot needs no
  setup step: `sudo varek run -- <agent>` works on a new VM as it is, with the
  baseline policy (`sudo varek doctor` says so).
- No default credentials, no SSH keys, no shell history. Azure creates the
  buyer's admin account and installs their SSH key at deployment (cloud-init);
  that account has `sudo`.

## The license check (no Azure identity needed)

On AWS the Enterprise packs are unlocked by the AWS product code in EC2
instance metadata. On Azure they are unlocked by the VM's **Marketplace plan**:
when a buyer deploys from the plan, Azure records it on the VM, and the VM can
read it from the Azure instance metadata service
(`169.254.169.254/metadata/instance/compute/plan`, header `Metadata: true`).
`varek_license.py` reads it there and unlocks the packs when publisher, offer
and plan are `soberagents` / `varek-enterprise` / `varek-enterprise-hourly`.

- No managed identity, no role, no Azure CLI, no credentials. The request
  never leaves the host, and nothing about the workload is sent anywhere.
- Free trial and paid hours carry the same plan, so both unlock the packs.
- A VM not deployed from the plan (for example the builder VM, or a VM made
  straight from the gallery image) is refused with a clear message, and the
  Warden and the VAREK Core packs keep working.
- `varek license` shows the status, and `varek doctor` includes it.

As on AWS, this is a compliance check, not copy protection: root on the VM can
read the packs.

## Before you start

- **Version.** Build the release the AWS listing carries. The Azure check
  first ships in v1.56.1, so the Azure image starts there, and the AWS AMI is
  rebuilt at v1.56.1 too, so both clouds match. For a later release, use its
  number and tag wherever `1.56.1` appears below.
- **The packs.** `hipaa.policy.txt` and `soc2.policy.txt`, the same two files
  the AWS build uses (from `soberagents/varek-enterprise`). They are never
  committed here: `build-on-vm.sh` refuses a pack tracked in git.
- **Defender for Cloud.** If Defender for Servers is on in the subscription,
  the image would carry its Defender for Endpoint enrollment into buyers' VMs.
  Step 1 checks it.
- **Cost.** The builder VM, its disk and its public IP cost money while they
  exist, deallocated or not (the disk and IP). See "What it costs" below.
- **VM sizes: v6, NVMe.** The VMs below are Dsv6 sizes (`Standard_D2s_v6`,
  `Standard_D4s_v6`), which have only NVMe disk controllers, so each
  `az vm create` passes `--disk-controller-type NVMe`. In this subscription
  the Dsv5 family has no quota in Central US and Dsv4 had no capacity there
  (v1.56.1's test VM, December 2026). The image is marked for both SCSI and
  NVMe controllers (step 6), so buyers can deploy it on either kind of size.
  To see the quota left: `az vm list-usage -l centralus --query "[?contains(name.value,'DSv6')]" -o table`.

Where each command runs is in its heading. **Cloud Shell** means Azure Cloud
Shell (Bash) in the portal, signed in as kenneth.douglas@soberagents.ai.
**Builder VM** means an SSH session to the builder VM. **Laptop** means the
VS Code terminal (PowerShell) on the laptop.

## 1. Builder VM: create it

### Laptop: make an SSH key for the builder VM and find your public IP

```powershell
ssh-keygen -t ed25519 -f "$HOME\.ssh\varek-builder" -C varek-builder
```

```powershell
Get-Content "$HOME\.ssh\varek-builder.pub"
```

```powershell
curl.exe -s https://api.ipify.org
```

Copy the public key line (it starts `ssh-ed25519`) and the IP. The private key
stays on the laptop.

### Cloud Shell: resource group, VM, firewall

```bash
export PS1='varek@cloudshell:\w$ '
az account set --subscription e9d40218-693e-4534-9088-b95d8bffba1d
RG=rg-varek-marketplace-image
LOC=centralus
VM=vm-varek-builder
MYIP=203.0.113.10                                   # your laptop's IP from above
PUBKEY='ssh-ed25519 AAAA... varek-builder'          # the line from above
```

Check Defender for Servers (`Free` means off, and so does an error saying the
subscription is not registered with `Microsoft.Security`; if it says
`Standard`, stop and decide before you build):

```bash
az security pricing show -n VirtualMachines --query pricingTier -o tsv
```

```bash
az group create -n "$RG" -l "$LOC"
```

```bash
az vm create -g "$RG" -n "$VM" -l "$LOC" \
  --image Canonical:ubuntu-24_04-lts:server:latest \
  --size Standard_D2s_v6 --disk-controller-type NVMe --security-type Standard \
  --os-disk-size-gb 30 --storage-sku StandardSSD_LRS \
  --admin-username varekbuild --authentication-type ssh --ssh-key-values "$PUBKEY" \
  --public-ip-sku Standard --nsg-rule NONE
```

`--security-type Standard` is deliberate: the image is captured through a
managed image into a **TrustedLaunchSupported** gallery definition (step 6),
which buyers can deploy either as a standard Gen2 VM or as a Trusted Launch VM.
Capturing a Trusted Launch VM would instead give a Trusted-Launch-only image.

Open port 22 to your IP only:

```bash
az network nsg rule create -g "$RG" --nsg-name "${VM}NSG" -n ssh-from-ken \
  --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes "$MYIP/32" --destination-port-ranges 22
az vm show -d -g "$RG" -n "$VM" --query publicIps -o tsv
```

## 2. Builder VM: get the source and the packs

### Laptop: connect and copy the packs

```powershell
$IP = "<the VM's public IP>"
ssh -i "$HOME\.ssh\varek-builder" varekbuild@$IP "mkdir -p ~/varek-packs && chmod 700 ~/varek-packs"
```

```powershell
scp -i "$HOME\.ssh\varek-builder" <path to>\hipaa.policy.txt <path to>\soc2.policy.txt "varekbuild@${IP}:~/varek-packs/"
```

```powershell
ssh -i "$HOME\.ssh\varek-builder" varekbuild@$IP
```

### Builder VM: clone the release

```bash
git clone https://github.com/kwdoug63/varek.git
cd varek && git checkout v1.56.1         # the release tag the AWS listing carries
git checkout origin/main -- varek/v1_4/packaging/azure-marketplace
```

The last line takes this build kit from `main`, where its NVMe steps came after
the v1.56.1 tag. The image's VAREK is still the tag's: `build-on-vm.sh` builds
from `git archive HEAD` (the tag) and only runs the kit's scripts from the
working tree, so its note "uncommitted changes are NOT in the image" is
expected here.

## 3. Builder VM: build

```bash
cd ~/varek/varek/v1_4/packaging/azure-marketplace
sudo ./build-on-vm.sh --version 1.56.1 --packs ~/varek-packs
```

About ten minutes. It stops on the first problem:

- `install.sh`: a pack without the Enterprise header or one that does not
  lint, a runtime library missing once the compiler is gone, a smoke run whose
  refusal (UNSATISFIED), audit, or signed CycloneDX 1.6 export does not check
  out, a failing `varek bench`, or a Warden of another version than `--version`.
- `harden.sh`: password or root login still possible, ClientAliveInterval not
  180, the Azure Linux agent not enabled, an account with a password, private
  key material in the image, or no nvme driver for the kernel the VM boots
  next. It also sets `nvme_core.io_timeout=240` if the kernel doesn't have it
  and installs `azure-vm-utils` (Azure's names for NVMe disks).

A first try without the plan, to test the build alone: add `--test`.

Then reboot, so the VM runs the kernel the updates installed:

```bash
sudo reboot
```

## 4. Builder VM: scan and check

Reconnect from the laptop (`ssh -i "$HOME\.ssh\varek-builder" varekbuild@$IP`), then:

```bash
cd ~/varek/varek/v1_4/packaging/azure-marketplace
sudo ./scripts/scan.sh --out ~/scan.txt
sudo ./scripts/certcheck.sh --version 1.56.1 | tee ~/certcheck.txt
```

`scan.sh` is optional; Microsoft scans the image again at submission. If it
reports a critical or high vulnerability with a fix, run
`sudo apt-get update && sudo apt-get -y full-upgrade`, reboot, and scan again.

`certcheck.sh` must end with `all items pass`. Its lines are the
certification checklist for the report.

If you ran commands on the builder with `az vm run-command` (from Cloud Shell
instead of SSH), Azure left its run-command tool on the VM, under
`/var/lib/waagent` and `/var/log/azure`. Its Go binaries carry their own high
CVEs, so `scan.sh` skips those directories, `certcheck.sh` lists them as a
WARN, and `deprovision.sh` removes them. They are Azure's, not the image's:
`az vm extension delete` cannot remove them, because run-command registers no
extension. Run `scan.sh` and `certcheck.sh` over SSH rather than through
run-command: Ubuntu 24.04 starts `sshd` only on the first SSH connection, and
both scripts make `/run/sshd` themselves so `sshd -T` works before that.

### Laptop: keep the results

```powershell
scp -i "$HOME\.ssh\varek-builder" "varekbuild@${IP}:~/certcheck.txt" "varekbuild@${IP}:~/scan.txt" "varekbuild@${IP}:~/varek-image-build.log" .
```

## 5. Builder VM: deprovision (the last thing on the VM)

After this you cannot log in to the VM again.

```bash
rm -rf ~/varek-packs
cp ~/varek/varek/v1_4/packaging/azure-marketplace/scripts/deprovision.sh /tmp/
sudo bash /tmp/deprovision.sh
```

```bash
unset HISTFILE; exit
```

`deprovision.sh` removes the SSH host keys, the machine ID and cloud-init's
state, removes Azure's run-command tool if it was used, clears every shell history (`cat /dev/null > ~/.bash_history &&
history -c`), runs `waagent -deprovision+user -force` (which deletes the
`varekbuild` account, its home with the checkout, and its key), and then
checks that no private key, `authorized_keys` or history is left.

## 6. Cloud Shell: generalize and capture

```bash
export PS1='varek@cloudshell:\w$ '
az account set --subscription e9d40218-693e-4534-9088-b95d8bffba1d
RG=rg-varek-marketplace-image; LOC=centralus; VM=vm-varek-builder
VER=1.56.1
GAL=gal_varek_marketplace; DEF=varek-enterprise
```

```bash
az vm deallocate -g "$RG" -n "$VM"
az vm generalize -g "$RG" -n "$VM"
```

A managed image of the generalized VM (the source a TrustedLaunchSupported
definition takes):

```bash
az image create -g "$RG" -n "img-varek-$VER" --source "$VM" --hyper-v-generation V2 -l "$LOC"
```

The gallery (once) and the image definition (once). The definition is marked
TrustedLaunchSupported and for both disk controllers, SCSI and NVMe, in one
quoted `--features` value (the CLI splits it on spaces):

```bash
az sig create -g "$RG" --gallery-name "$GAL" -l "$LOC"
az sig image-definition create -g "$RG" --gallery-name "$GAL" --gallery-image-definition "$DEF" \
  --publisher soberagents --offer varek-enterprise --sku varek-enterprise-hourly \
  --os-type Linux --os-state Generalized --hyper-v-generation V2 --architecture x64 \
  --features "SecurityType=TrustedLaunchSupported DiskControllerTypes=SCSI,NVMe" -l "$LOC"
az sig image-definition show -g "$RG" --gallery-name "$GAL" --gallery-image-definition "$DEF" \
  --query features -o table
```

The table must list `SecurityType TrustedLaunchSupported` and
`DiskControllerTypes SCSI,NVMe`. A definition's features can't be changed once
it exists: if one was made earlier without `DiskControllerTypes`, and no
version of it is published yet, ask before deleting it
(`az sig image-definition delete ...`) and create it again as above. Without
the NVMe mark, VMs made from the image run on SCSI only, and no Dsv6 size can
deploy it.

The image version, replicated in the region:

```bash
az sig image-version create -g "$RG" --gallery-name "$GAL" --gallery-image-definition "$DEF" \
  --gallery-image-version "$VER" \
  --managed-image "$(az image show -g "$RG" -n "img-varek-$VER" --query id -o tsv)" \
  --target-regions "$LOC=1=standard_lrs" -l "$LOC"
az sig image-version show -g "$RG" --gallery-name "$GAL" --gallery-image-definition "$DEF" \
  --gallery-image-version "$VER" --query '{id:id, state:provisioningState}' -o json
```

## 7. Cloud Shell: let Partner Center read the gallery

From Microsoft's "Provide Partner Center with permission to your Azure Compute
Gallery" (learn.microsoft.com, `azure-vm-use-approved-base`), once per gallery.
You must be an Owner of the subscription. (Microsoft's own copy of these
commands drops the namespace from `az provider register` and has an en dash in
`–scope`; both are corrected here.)

```bash
az provider register --namespace Microsoft.PartnerCenterIngestion
az provider show --namespace Microsoft.PartnerCenterIngestion --query registrationState -o tsv
```

Wait until that says `Registered`, then:

```bash
GALID=$(az sig show -g "$RG" --gallery-name "$GAL" --query id -o tsv)
SP1=$(az ad sp list --display-name "Microsoft Partner Center Resource Provider" --query '[0].id' -o tsv)
SP2=$(az ad sp list --display-name "Compute Image Registry" --query '[0].id' -o tsv)
echo "$SP1 $SP2"
```

Both IDs must be non-empty. Then grant each **Compute Gallery Image Reader**
(role ID `cf7c76d2-98a3-4358-a134-615aa78bf44d`) on this gallery only:

```bash
for sp in "$SP1" "$SP2"; do
  az role assignment create --assignee-object-id "$sp" --assignee-principal-type ServicePrincipal \
    --role cf7c76d2-98a3-4358-a134-615aa78bf44d --scope "$GALID"
done
```

## 8. Verify on a VM made from the image

The image as buyers get it: first boot with no setup step, `varek run` for the
new admin user, and the full `varek bench` on this kernel. Made straight from
the gallery, this VM has no Marketplace plan, so `varek license` refuses the
Enterprise packs there; that is the expected result. The plan itself is
checked on a VM deployed from the offer. On a preview VM the check
refuses too, naming the plan: a preview offer's ID ends in `-preview`
(Microsoft's VM offer FAQ), and `varek license` takes the live offer ID only.
The preview stays available after Go live. A preview VM
needs an ARM template with that ID in its image and plan (`az vm create`
returns NotFound for a preview image), and Microsoft bills its software price
unless a support ticket is opened first. The licensed result is checked on a
VM from the live offer, after Go live. 1.56.1 gave both results on
December 29, 2026 (`RELEASE-v1.56.1.md`).

### Cloud Shell: the verify VM

```bash
IMGID=$(az sig image-version show -g "$RG" --gallery-name "$GAL" --gallery-image-definition "$DEF" \
  --gallery-image-version "$VER" --query id -o tsv)
az vm create -g "$RG" -n vm-varek-verify -l "$LOC" --image "$IMGID" \
  --size Standard_D2s_v6 --disk-controller-type NVMe --security-type TrustedLaunch \
  --admin-username buyer --authentication-type ssh --ssh-key-values "$PUBKEY" \
  --public-ip-sku Standard --nsg-rule NONE
az network nsg rule create -g "$RG" --nsg-name vm-varek-verifyNSG -n ssh-from-ken \
  --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes "$MYIP/32" --destination-port-ranges 22
az vm show -d -g "$RG" -n vm-varek-verify --query publicIps -o tsv
```

(Trusted Launch here proves the TrustedLaunchSupported image boots that way
too, and the NVMe controller that the image's NVMe mark works: `lsblk` on the
VM shows `nvme0n1`. Where a SCSI size has quota, a second verify VM on it
checks the other controller; Partner Center's own certification also boots
the image.)

### Verify VM (SSH from the laptop as `buyer`)

```bash
sudo varek doctor
sudo varek run -- /usr/bin/python3 -c 'print("hello from a fresh VM")'
sudo varek refusals
sudo varek audit
sudo varek export && ls /var/log/varek/*.cdx.json
sudo varek license
sudo varek bench | tee ~/bench-azure.txt
```

Copy `bench-azure.txt` to the laptop (`scp`) and record it beside the AWS
numbers. Then, in Cloud Shell, ask before deleting:
`az vm delete -g "$RG" -n vm-varek-verify --yes` (and its disk, NIC, IP, NSG).

## 9. The test sweep and the 24-hour soak on this kernel

These need a compiler, test tools and many packages, which must not be in the
image, so they run on a **separate test VM** from the same Ubuntu 24.04 base.
Standard_D4s_v6 (4 vCPU, 16 GiB, NVMe) matches the host of v1.55.0's 24-hour
soak (4 CPUs, 15 GB); v1.56.1's sweep and soak ran on one. The sweep runs first, then the soak: never both at once
(`test_v1280.sh` revokes every run on the host, and one soak at a time).
Plan on about 27 hours of the VM: an hour or two of sweep, the 6-minute
trial, then 24 hours of soak.

### Cloud Shell: the test VM

```bash
export PS1='varek@cloudshell:\w$ '
az account set --subscription e9d40218-693e-4534-9088-b95d8bffba1d
RG=rg-varek-marketplace-image; LOC=centralus
MYIP=203.0.113.10                                   # your laptop's IP
PUBKEY='ssh-ed25519 AAAA... varek-builder'          # the same public key as step 1
```

```bash
az vm create -g "$RG" -n vm-varek-test -l "$LOC" \
  --image Canonical:ubuntu-24_04-lts:server:latest \
  --size Standard_D4s_v6 --disk-controller-type NVMe --security-type Standard \
  --os-disk-size-gb 64 --storage-sku StandardSSD_LRS \
  --admin-username varektest --authentication-type ssh --ssh-key-values "$PUBKEY" \
  --public-ip-sku Standard --nsg-rule NONE
az network nsg rule create -g "$RG" --nsg-name vm-varek-testNSG -n ssh-from-ken \
  --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes "$MYIP/32" --destination-port-ranges 22
az vm show -d -g "$RG" -n vm-varek-test --query publicIps -o tsv
```

(64 GiB: the sweep's packages and the soak's logs need more room than the
image's 30. This VM is never captured.)

### Laptop: connect

```powershell
$TIP = "<the test VM's public IP>"
ssh -i "$HOME\.ssh\varek-builder" varektest@$TIP
```

### Test VM: the sweep (as root, about an hour or two)

The checkout goes under `/opt`, because the suites run tools as `nobody`.

```bash
sudo -i
export PS1='varek@test:\w# '
git clone https://github.com/kwdoug63/varek.git /opt/varek-test
cd /opt/varek-test && git checkout v1.56.1
uname -r
setsid nohup varek/v1_4/tests/arm64_sweep.sh --deps --out /opt/varek-sweep > /var/tmp/sweep.out 2>&1 < /dev/null &
```

It keeps running if the SSH session drops. Its progress, and at the end its
table of each suite's result:

```bash
tail -40 /var/tmp/sweep.out
```

### Test VM: the soak's trial (6 minutes)

Only once the sweep's table has printed. From v1.60.0 the soak also needs Go,
`python3-yaml`, and docker or Envoy itself, and the build is
`make -C varek/v1_4 all varek-extproc tests/v1281_sub`
([what it needs](../../tests/soak_shared/README.md)). For the version above:

```bash
cd /opt/varek-test
make -C varek/v1_4 all tests/v1281_sub
varek/v1_4/tests/soak_shared/soak.sh --hours 0.1 --interval 3 --out /var/tmp/varek-soak-trial
```

It must end `soak_check: PASS`. If it doesn't, stop here and send me the output.

### Test VM: the 24-hour soak

```bash
cd /opt/varek-test && setsid nohup varek/v1_4/tests/soak_shared/soak.sh --hours 24 --out /var/tmp/varek-soak-24h > /var/tmp/soak-24h.out 2>&1 < /dev/null &
```

You can close the SSH session. To check on it later (as root):

```bash
ps -eo pid,etime,args | grep soak_shared | grep -v grep; wc -l /var/tmp/varek-soak-24h/*/agent.jsonl
tail -60 /var/tmp/soak-24h.out
```

It is done when `/var/tmp/varek-soak-24h/report.txt` exists and the output
ends with `soak_check: PASS` (or FAIL, with the reason).

### Test VM, then laptop: keep the results

```bash
tar -czf /home/varektest/varek-azure-results.tgz -C / opt/varek-sweep var/tmp/sweep.out var/tmp/varek-soak-24h/report.txt var/tmp/soak-24h.out
chown varektest /home/varektest/varek-azure-results.tgz
```

```powershell
scp -i "$HOME\.ssh\varek-builder" "varektest@${TIP}:~/varek-azure-results.tgz" .
```

Then, in Cloud Shell, ask before deleting the test VM:
`az vm delete -g "$RG" -n vm-varek-test --yes` (and its disk, NIC, IP, NSG).
The test VM can run alongside the builder and image steps, since they share
nothing but the resource group.

## 10. Partner Center (Ken)

Plan `varek-enterprise-hourly`, **Technical configuration**:

- Azure Compute Gallery image: subscription `SAI Pay-As-You-Go`, gallery
  `gal_varek_marketplace`, definition `varek-enterprise`, version `1.56.1`.
- Generation: Gen2. Security type: Standard to start (it can be raised to
  Trusted Launch later, never lowered).
- OS: Linux, Ubuntu, friendly name e.g. `Ubuntu Server 24.04 LTS`.
- Recommended VM sizes (up to six), e.g. `Standard_D2s_v6`, `Standard_D4s_v6`,
  `Standard_D8s_v6`, `Standard_E4s_v6`, `Standard_D2s_v5`, `Standard_D4s_v5`
  (the v6 sizes are NVMe, the v5 sizes SCSI).
- Open ports: TCP 22 (SSH) only. VAREK serves nothing on the network by default.
- Properties: Supports VM extensions (agent present, Python 3), Supports
  cloud-init configuration, and **Supports NVMe**. Tick Supports NVMe before
  the first version is published: Partner Center applies it only to image
  versions numbered above the highest version published when it was ticked
  (Microsoft's "Technical configuration" page), so ticked later, 1.56.1 would
  stay SCSI-only and only a later version would get it.

## What it costs

Approximate pay-as-you-go list prices in Central US; check the Azure pricing
calculator for current figures.

| Resource | While it exists |
|---|---|
| Builder or verify VM, Standard_D2s_v6, running | about $0.10/hour |
| Test VM, Standard_D4s_v6, running (sweep and 24 h soak, about 27 h: about $5.20) | about $0.19/hour |
| The test VM's 64 GiB Standard SSD disk (also when deallocated) | about $0.007/hour |
| A VM's 30 GiB Standard SSD disk (also when deallocated) | about $0.003/hour |
| A VM's Standard public IP (also when deallocated) | about $0.005/hour |
| Gallery image version, one Standard_LRS replica | well under $0.01/hour |
| Managed image `img-varek-<version>` (can go once the version exists) | well under $0.01/hour |

The gallery itself costs nothing. Kept for the listing: the gallery and the
image version only.

## Before each release

- Rebuild for every VAREK release, at the same version as the AWS AMI, and at
  least every few months so the image carries current Ubuntu updates.
  Microsoft asks for a new image version when a vulnerability is found in a
  published one.
- Partner Center versions must increase: publish each release as a new image
  version, never replace one.
