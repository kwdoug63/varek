# Running VAREK's FIPS-mode acceptance

VAREK's Defense build does all of its hashing and signing through the
operating system's OpenSSL FIPS provider, and refuses to start on a host
that is not in FIPS mode. `make fips-acceptance` checks that on a real host:
it confirms the host is in FIPS mode, builds the Defense build, runs the
crypto suites through the FIPS provider, checks the audit's own crypto, and
keeps the evidence. This guide is how to run it yourself, on a host you
control.

It passed on November 22, 2026, on RHEL 9.8 on Amazon EC2 (t3.medium), put
in FIPS mode after installation; the record is in
[`docs/security/v1.41-cryptography.md`](../security/v1.41-cryptography.md),
section 6. This guide lives on the repository's main branch.

## What it is, and what it isn't

- **It is VAREK's own acceptance run.** It shows that the Defense build
  builds without a warning, runs, signs and audits with the host's FIPS
  provider active, on a host in FIPS mode, and it keeps what it found as
  evidence.
- **It isn't a FIPS 140 validation of VAREK.** The validated part is the
  cryptographic module: RHEL's OpenSSL FIPS provider, under Red Hat's CMVP
  certificate. VAREK uses that module; it is not itself validated. A lab,
  an assessor or a customer's security team reviews this run's evidence;
  the run doesn't replace their review, and their review doesn't replace
  the run.

## 1. A host

The run needs **RHEL 9 in FIPS mode, on x86_64, where you are root and can
reboot.** FIPS mode is a setting of the kernel, made at boot, so the run
can't be done in a container (a container uses its host's kernel) or on a
CI runner you can't reboot. Any of these will do:

- **RHEL 9 in a virtual machine.** Red Hat offers a no-cost subscription
  for individual developers that covers RHEL 9; its terms are on Red Hat's
  developer site. This is the closest match to a production host: the
  evidence names Red Hat's FIPS provider, under its certificate.
- **A RHEL 9 instance in a cloud,** such as Amazon EC2, the host of the
  November 22 run. A small instance (2 vCPUs, 4 GB) is enough. You pay for
  the hours it runs, and you delete it after the evidence is copied off.
  [`docs/aws-deployment-guide.md`](../aws-deployment-guide.md) covers EC2.
- **Rocky Linux 9 or AlmaLinux 9, as a dry run.** FIPS mode is turned on
  the same way, and the script runs the same checks; its summary notes the
  host is not RHEL 9 itself. Their crypto module is not Red Hat's build, so
  the evidence can't name Red Hat's certificate; whether a distribution's
  own module is validated is that distribution's to say. Use it to learn
  the steps, then run on RHEL 9 for evidence.

Use a host made for this run, not one that runs anything else: turning on
FIPS mode changes the whole host's crypto policy.

## 2. FIPS mode

```sh
sudo fips-mode-setup --enable
sudo reboot
```

After the reboot:

```sh
fips-mode-setup --check
cat /proc/sys/crypto/fips_enabled
```

`fips-mode-setup --check` says `FIPS mode is enabled`, and the file holds
`1`. The acceptance checks both, and refuses to start if the file doesn't.
(The November 22 hosts were put in FIPS mode after installation, as here. A
host installed in FIPS mode, from the installer's own option, is the
stricter case, if your review needs it.)

## 3. The packages

```sh
sudo dnf install -y gcc make git tar python3 python3-cryptography libseccomp-devel openssl-devel
```

They come from RHEL's BaseOS and AppStream. The test probes are built
static, so the run also needs `glibc-static`, from CodeReady Builder:

- on a cloud image whose repositories come from Red Hat's update
  infrastructure (RHUI, as on EC2):
  `sudo dnf config-manager --set-enabled codeready-builder-for-rhel-9-rhui-rpms`;
- on a host registered with Red Hat:
  `sudo subscription-manager repos --enable codeready-builder-for-rhel-9-x86_64-rpms`;
- on Rocky Linux 9 or AlmaLinux 9: `sudo dnf config-manager --set-enabled crb`;

then:

```sh
sudo dnf install -y glibc-static
```

The script names anything missing at the start, with the command that
installs it, rather than failing halfway through. Two runs on November 22
failed first for want of one of these, `glibc-static` and
`python3-cryptography`, before the script asked for them at the start.

## 4. The run

From a checkout of the release you want evidence for (the list:
https://github.com/kwdoug63/varek/releases), here v1.53.0:

```sh
git clone --branch v1.53.0 --depth 1 https://github.com/kwdoug63/varek.git && cd varek/varek/v1_4
sudo make fips-acceptance OUT=/root/varek-fips-evidence
```

It builds in a copy of the tree (and `make all` in this one) and changes
nothing else on the host. Each check prints a line as it goes; the last is
`RESULT: PASS` or `RESULT: FAIL`, then where the evidence is.

## 5. What it checks

Each line of the summary is PASS, FAIL or INFO. A FAIL fails the run; INFO
lines are for the record.

1. **The host:** the kernel in FIPS mode; `fips-mode-setup --check` and the
   system crypto policy say FIPS; OpenSSL's FIPS provider active, with its
   version; the OpenSSL packages' versions, which name the module's CMVP
   certificate (INFO); whether the host is RHEL 9 itself (INFO when not).
2. **The Defense build** (`make DEFENSE=1`), in a copy of the tree: built
   without a warning; each binary's SHA-256 and what it links; no binary
   linking libsodium, and the egress proxy linking no TLS or crypto library.
3. **`tests/test_v1410.sh`:** the Defense build in FIPS mode, its Warden
   starting and its run's `run_start` saying `crypto_provider: fips`, and a
   Defense run audited with `--require-fips`.
4. **`tests/test_v1160.sh` with the Defense binaries:** the audit chain,
   signed and anchored, every forgery caught, its hashing and signing the
   FIPS provider's.
5. **`tests/test_v1161.sh` with the Defense binaries:** the preflight.
6. **`tests/test_v1281.sh`:** a user's token verified by `warden-secrets`
   through the FIPS provider (RS384, PS384 and ES384 among them).
7. **The audit's own crypto in FIPS mode (Python):** `hashlib` refusing MD5
   for security; ECDSA P-384 verifying RFC 6979's test vector; whether
   Ed25519 is offered, and if not, a v1.40 log reported as not checkable
   on this host rather than as forged.
8. **For the record:** whether the FIPS provider offers Ed25519, which
   decides whether `warden-secrets` can verify EdDSA-signed tokens here
   (INFO).

## 6. The evidence

Everything goes to `OUT/varek-fips-acceptance-HOST-DATE/` (with no `OUT`,
`./varek-fips-evidence/`), and to a `.tar.gz` of that directory beside it:

- `SUMMARY.txt`: the host, the time and the checkout's commit (and its tag), then one line for each check, then the result;
- `host.txt`, `fips-mode-setup.txt`, `openssl-version.txt`,
  `openssl-providers.txt`, `packages.txt`: the host and its module;
- `build-core.txt`, `build-defense.txt`, `defense-binaries.sha256`,
  `defense-linkage.txt`: the builds;
- `test_v1410.txt`, `test_v1160-defense.txt`, `test_v1161-defense.txt`,
  `test_v1281.txt`: each suite's full output;
- `python-fips.txt`, `fips-signature-algorithms.txt`: the audit's crypto,
  and the provider's algorithms.

Copy the tarball off the host and record its SHA-256
(`sha256sum varek-fips-acceptance-*.tar.gz`), as the November 22 runs did.
Give a reviewer the tarball, its SHA-256, and the release or commit it was
run at.

## If it fails

`SUMMARY.txt` names each failed check, and the file beside it has the full
output. A failure in section 1 is the host: FIPS mode not on, or the crypto
policy not FIPS. A failure in the build or a suite on a host whose section
1 passes is VAREK's: report it, with the tarball, as an issue at
https://github.com/kwdoug63/varek/issues, or as `SECURITY.md` says if it
touches signing or the audit.
