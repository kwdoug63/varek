# Installing VAREK on Red Hat Enterprise Linux 9

This installs the Warden, its helpers and the `varek` command on a RHEL 9
host, from the source of a release. The Warden runs as root and supervises
an AI agent's process from outside it: each call the agent makes that its
policy covers is decided against the policy, in the kernel (seccomp), and
recorded in a signed stream.

For Kubernetes and OpenShift, install the Helm charts instead
(`packaging/helm/varek/README.md`); for a container, the image
(`packaging/container/README.md`).

Run end to end on RHEL 9.8 (an Amazon EC2 image, kernel
5.14.0-687.45.1.el9_8, SELinux enforcing) on November 1, 2026, from the
v1.36.1 tag, with no SELinux denial; the guide was then corrected from
what that run showed (no CodeReady Builder, the first run, `varek doctor`'s
note on the settings, `sudo` for `varek refusals`). This guide lives on the
repository's main branch and applies to v1.41.0 and later, which need
nothing from outside RHEL (v1.36.1 to v1.40.0 also needed EPEL, for
libsodium: follow the copy at their tag); each release's own copy is at its tag
(`https://github.com/kwdoug63/varek/blob/<tag>/docs/install/rhel9.md`).

## What it needs

- **RHEL 9.8 or a later RHEL 9 minor release, on x86_64.** 9.8 is the
  version this guide was run on, and the one VAREK Enterprise's Red Hat
  software certification is made on; Red Hat's policy carries a RHEL 9
  certification to the later 9.x releases. aarch64 would be a
  certification of its own, not made yet. The Warden needs what every RHEL
  9 has by default: kernel 5.14 or later, cgroup v2. CI also runs every
  host suite on RHEL 9 in a VM, tested on Rocky Linux 9 (the repository
  README's platform table).
- Root, or `sudo`. The Warden needs CAP_SYS_ADMIN and refuses to start
  without it; the agent it runs holds none of its rights.
- Nothing from outside RHEL: every package comes from RHEL's own BaseOS and
  AppStream (and, for one optional static build, CodeReady Builder). From
  v1.41 the Warden's hashing and signing are RHEL's OpenSSL, so EPEL, which
  earlier releases needed for libsodium, is not used. On a host in FIPS mode
  the Warden activates RHEL's OpenSSL FIPS provider and uses it for all of
  its hashing and signing. To check the Defense build on such a host and
  keep the evidence, see [`fips-acceptance.md`](./fips-acceptance.md).
- SELinux stays enforcing: nothing here asks you to change it.

## 1. The build's packages

```sh
sudo dnf install -y gcc make git python3 python3-cryptography libseccomp-devel openssl-devel
```

All of them come from BaseOS and AppStream. dnf may also update `openssl`,
`openssl-libs` and `python3` to the latest RHEL 9 packages they need. At run
time the Warden needs `libseccomp`, `openssl-libs` and `python3`; the
`-devel` packages bring them. From v1.41 the audit (`varek audit`, and the
check `varek export` runs first) verifies signatures with
`python3-cryptography`, on the same OpenSSL.

No other repository is needed. CodeReady Builder only gives `glibc-static`,
for a static `tools/bench_workload` (the workload of `varek bench`); without
it `make` builds that one dynamically and says so, and the bench adds the
loader's files to its policy. To have it static, enable CodeReady Builder
and install `glibc-static` before step 2: on a cloud image whose
repositories come from Red Hat's update infrastructure (RHUI, as on Amazon
EC2), `sudo dnf config-manager --set-enabled codeready-builder-for-rhel-9-rhui-rpms`;
on a host registered with Red Hat, `sudo subscription-manager repos --enable codeready-builder-for-rhel-9-$(arch)-rpms`.


## 2. Build and install a release

The release's tag, here v1.54.0 (the list:
https://github.com/kwdoug63/varek/releases):

```sh
git clone --branch v1.54.0 --depth 1 https://github.com/kwdoug63/varek.git && cd varek/varek/v1_4
make
sudo make install BINDIR=/usr/bin
```

`make install` puts the Warden, its helpers, the policy packs and the tools
in `/opt/varek`, and the `varek` command in `BINDIR`. `/usr/bin` because
RHEL's `sudo` finds commands only in `/usr/sbin`, `/usr/bin` and the like
(its `secure_path`), not `/usr/local/bin`, the default.

## 3. Check the host

```sh
sudo varek version
sudo varek doctor
```

`varek version` names the `varek` command's version and the Warden's, the
second line `VAREK Warden  1.54.0  (/opt/varek)`. `varek doctor` checks the
kernel, the build and the host's settings, and names the fix for any it
finds missing. Until step 5 it notes there are no settings at
`/etc/varek/varek.conf`: a run needs none (step 4). From 1.36.2 that is a
WARN; 1.36.1 reports it as a FAIL and exits 1, so on a fresh 1.36.1 host
read the other checks.

## 4. A first run

With nothing set up, a command runs under VAREK's baseline policy and the
profile its name chooses:

```sh
sudo varek run -- /bin/echo hello-from-the-warden
sudo varek refusals
```

It prints `hello-from-the-warden`, and `varek refusals` (root's: the verdict
streams are root's alone) shows what the run refused, and why: here
nothing. The first run makes what a run needs: the log directory
`/var/log/varek` (mode 750), where each run's verdict stream is kept, and
the key that signs the streams, `/etc/varek/log.key` (mode 600), with its
public key beside it. Your agent runs the same way, for example
`sudo varek run -- python3 agent.py` from the agent's directory.

## 5. A policy pack, signing and the settings

For a policy pack of your sector, set it up once and try it:

```sh
sudo varek init --pack healthcare
sudo varek preflight --run
```

`varek init` writes the settings, `/etc/varek/varek.conf` (`varek doctor`
then reports them OK), with the pack, the signing key and the log
directory. The packs are `cybersecurity`, `finance`, `healthcare`,
`national-defense` and `utility`; `--pack /path/to/policy.txt` takes your
own. Then:

- `sudo varek audit`: re-checks the run's certificates, chain and signatures;
- `sudo varek export`: signed CycloneDX evidence of the run, which anyone can
  check with `varek export --verify <file>`.

The full command reference is `varek/v1_4/README.md`.

## Upgrading and removing

To upgrade, build and install the next release's tag the same way.

**Upgrading from v1.40 or earlier to v1.41.** v1.41 signs the verdict
stream with ECDSA P-384 (format chain-2: a SHA-384 chain), computed by RHEL's
OpenSSL, and no longer uses the Ed25519 key earlier releases made. After
installing it, run once:

```sh
sudo varek init
```

It replaces the signing key `/etc/varek/log.key` with a P-384 key, keeps the
old key's public half as `/etc/varek/log.key.v140.pub` (`varek audit` and
`varek export` use it for the runs the old key signed, which stay
verifiable), removes the old private half, and leaves the settings and the
policy as they are. Until then `varek run` refuses to start and `varek
doctor` names the key. Auditors who check streams with
`tools/varek_audit.py --pubkey` need the new `log.key.pub` for runs from the
upgrade on. EPEL and `libsodium` are no longer needed; you may remove them
(`sudo dnf remove libsodium-devel libsodium epel-release`) if nothing else
uses them.

To remove VAREK, from the same directory:

```sh
sudo make uninstall BINDIR=/usr/bin
```

That removes `/opt/varek` and the `varek` command, and keeps the settings
and the signing key in `/etc/varek` and the logs in `/var/log/varek`.

## Support

Security issues: `SECURITY.md`. Everything else: an issue at
https://github.com/kwdoug63/varek/issues.
