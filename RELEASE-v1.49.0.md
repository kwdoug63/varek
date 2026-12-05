# VAREK v1.49.0 — Signing Keys Held in a Device, and Confidential VMs

Until v1.49, the key that signs the verdict stream was a file on the host. Root on the host could copy it, and sign forged records with it from then on: the hash chain and the off-host anchor stop a rewrite of records already written, not a forgery going forward with a stolen key. v1.49 lets the key be held where it can't be copied:
- **A key in a token or a TPM.** `--sign-key` takes a `pkcs11:` URI (an HSM, a smart card, SoftHSM2) or a TSS2 key file (a TPM), as well as a key file. Every key loads through OpenSSL's `OSSL_STORE` and the host's providers (`pkcs11-provider`, `tpm2-openssl`): VAREK still implements no cryptography of its own. A PIN is never on a command line, in the policy or in the stream.
- **The stream says where its key is.** `run_start` names the store (`file`, `pkcs11` or `tpm2`), each module with its SHA-256, and the token. `--require-hardware-key`, in the Warden, the audit, `varek init` and the chart, refuses a key file.
- **Decisions don't wait on the device.** A device key's checkpoints are signed by a signing thread, in a `checkpoint_sig` record of their own. A call's p99 falls to about a third of v1.48.0's with a key file.
- **Keys made in the device, and handed over.** `varek_keygen --pkcs11` and `--tpm2` make the key where it stays. `varek key rotate` writes a hand-over both keys sign, and the audit follows a chain of them from the first key.
- **Every VAREK key:** an approver's, standing grants' and approved plans', the evidence's, and the node agent's on Kubernetes, where the chart takes a token's key and the node image carries both providers.
- **A confidential-VM profile:** `docs/install/confidential-vm.md` runs the Warden, unmodified, in a confidential VM on Google Cloud (AMD SEV-SNP, Intel TDX) or Amazon EC2 (AMD SEV-SNP). `tools/varek_cvm_check.py` records what the guest's kernel reports, and an attestation report bound to a nonce, for the vendor's tools to verify.

**v1.49.0 also releases `varek demo`** (`secops`, `healthcare`, `defense`): proposed as v1.46.1 and never released as a number (#290, #312).

The policy grammar stays 1.48. A host with a key file runs as before: its streams, and every earlier test, are unchanged.

> Not reviewed by a human or a third party, or by a separate review pass: the changes were tested as below.

MIT · github.com/kwdoug63/varek

## Summary

- **The plan** (#309): `docs/security/v1.49-hardware-roots.md`, decisions A1 to A11 and C1 to C3.
- **The loader** (#310).
  - **`--sign-key`:** a PEM key file, a TSS2 key file, or a `pkcs11:` URI naming the token's module (`module-path=`) and the PIN's file (`pin-source=file:`). Any other scheme is refused, and so is `pin-value=`.
  - **The checks:** a module, a PIN file and a key file are root's, in directories only root can write. Exactly one P-384 private key must match a URI. Each device key signs a test message at the start, verified under its public key.
  - **`run_start`'s `sign_key`:** the store, the provider's and the token's modules with their SHA-256s, the token's label, manufacturer, model and serial, a TPM's TCTI, and `hardware_required`.
  - **`--require-hardware-key`** refuses a key file. The Defense build refuses a device key in FIPS mode (A7), and the audit checks both.
- **Signing off the decision path** (#311).
  - **A signing thread** signs a device key's checkpoints; the signature follows in a chained `checkpoint_sig` record. `run_start` and `run_end` are signed inline. A key file still signs inline, as in v1.48.0.
  - **A device that fails mid-run** stops the Warden, after an unsigned, chained `sign_error` record saying why (A6).
  - **The readers** (the audit and every exporter) pair each checkpoint with its signature.
  - `make latency-v1490`.
- **Keys made in the device, and hand-overs** (#313).
  - **`varek_keygen --pkcs11 URI` and `--tpm2 KEYFILE`** make a P-384 key in the device, never extractable; `--public` reads one the token's own tool made.
  - **`varek_keygen --rotate`** writes a hand-over record (`VAREK-KEY-HANDOVER-1`) both keys sign. The Warden's `--key-handover` checks it and `run_start` names it.
  - **`varek_audit --pubkey FIRST --key-chain DIR`** follows valid hand-overs made before the run. Four forgeries fail it.
  - **The `varek` command:** `varek init --sign-key ... [--make-key] [--require-hardware-key]`, `varek key rotate`, and `varek run`, `audit`, `doctor` and `preflight` with a device key.
- **The other keys** (#315, #316, #317).
  - **Approvers' keys, standing grants and approved plans** (`varek_keygen --sign`, `varek approve --sign-key`, `varek plan approve --key`), and the evidence's signature (`varek_cyclonedx.py --sign-key`, through `varek_keygen --sign-json`).
  - **The exporters under a key chain** (`--pubkey FIRST --key-chain DIR`).
  - **The node agent's key** (`--node-key` a `pkcs11:` URI or a TSS2 key file, `--node-key-pin`). Each container's supervisor loads it on its own and signs its checkpoints off the decision path.
  - **The chart** (`signing.nodeKey.device`, `signing.requireHardwareKey`), and the node image's providers: AlmaLinux 9's `pkcs11-provider`, and `tpm2-openssl` 1.3.0 built from its release, pinned by SHA-256.
- **The documents and the exports** (#318): the key's store in OCSF, SecOps (`varek_sign_key_store`), Sentinel (`SignKeyStore`) and Splunk (`varek_sign_key_store`, `varek_sign_key_token`); the TCB, the threat model's trust boundary 27, and the AARM mapping's R5 and R8.
- **The confidential-VM profile** (#319): the guide, `tools/varek_cvm_check.py`, the threat model's sentences (C1, C3), and the shared soak with a key held in a device (`soak.sh --sign-key-pub`, `--require-hardware-key`).
- **`varek demo`** (#312).
- **The release** (this PR): `make latency-v1490` at the release, the notes and the versions. Fixed: `latency_v1490.sh` counted its own figures file, tracked since step 2, as a change not committed.
- **Fixed after the release PR, from the confidential VMs' runs:**
  - **The signing thread** (#325): a checkpoint queued while the signing queue was full, because the device signs more slowly than the run makes checkpoints, was signed over the wrong chain value, and the audit refused the stream. It's now signed over its own.
  - **The tests:** `test-v1350` no longer needs `/etc/hostname`, which Google Cloud's Ubuntu image lacks (#325), and its `make` target builds `warden-proxy`, which its policies need (#331). `test-v1490` stops its TPM emulator on the emulator's control port, because Ubuntu's AppArmor profile for `swtpm` refuses root's signals, and its check of A6 at `run_end` no longer depends on the number of records (#336). The node-agent sweep's comparison masks a figure's sign with its digits, so a time measured below zero doesn't make a check differ (#336).
  - **`varek_cvm_check.py`** reads the journal when `dmesg` no longer holds the boot's lines (#333).
- **Also in this tag:** a replay page of a real `varek demo secops` run (#321); the hosted demo server's deployment (#330); SecOps checked in Google's development instance, with its dashboard (#327, #328, #332, #334, #335); and v1.48.0's soak result in its notes (#326).

### What changes for a user

| | Before | v1.49.0 |
|---|---|---|
| `--sign-key` | a PEM key file | also a `pkcs11:` URI or a TSS2 key file; `--sign-key-pin FILE` |
| `run_start` | the public key | also `sign_key` (the store, the modules, the token) and `key_handover` |
| Checkpoints | signed inline | a device key's in a `checkpoint_sig` record; a key file's inline, as before |
| A device that fails | — | a `sign_error` record, then the Warden stops |
| `--require-hardware-key` | — | the Warden, the audit, `varek init`, the chart |
| Rotation | — | `varek_keygen --rotate`, `varek key rotate`, `--key-handover`, `--key-chain` |
| The node agent | a key file | also a token's or a TPM's key (`--node-key-pin`); the chart's `signing.nodeKey.device` |
| Exports | — | `sign_key` in OCSF; `varek_sign_key_store`, `SignKeyStore`, Splunk's aliases |
| New tools | — | `tools/varek_cvm_check.py`, `varek demo` |

**Upgrading:**
- **From v1.48.0, nothing changes for a host with a key file.**
- **To move a key into a device:** install `pkcs11-provider` or `tpm2-openssl` (the README's "A signing key held in a device" names the packages), then `sudo varek init --sign-key pkcs11:...` or `--sign-key tpm2`, with `--make-key` to make it there. To keep the runs before the move auditable, use `sudo varek key rotate --to KEY` instead: it writes the hand-over, and `varek audit` follows it.
- **Sentinel:** deploy `azuredeploy.json` again for the `SignKeyStore` column.
- **Splunk:** update the app for the new field aliases.
- **The chart:** see `packaging/helm/varek/README.md` for a node key in a token.

## Tested

- **CI** on every PR (#309 to #319, and this release's PR), on x86-64 and arm64, running every job its files trigger. That includes:
  - the Warden build's suites, with `test-v1490` against SoftHSM2 and swtpm;
  - the Rocky Linux 9 and Amazon Linux 2023 host suites, which install both providers where their repositories carry them;
  - the container image's sweep, and the image's providers (`node_check.sh`, with swtpm);
  - the node agent's suites, and its key in a token on kind (`v1490_kind.sh`);
  - the CRI-O and containerd cells;
  - the chart on kind;
  - CodeQL.
- **`make test-v1490`: PASS, 136 checks** in CI's Warden build (x86-64, Ubuntu 24.04, SoftHSM2 and swtpm), none skipped; 134 here, on Linux 6.18 as root, where the two containers under the node agent were skipped for want of runc:
  1. the loader: each kind of key signs, and the audit verifies the stream under the public key alone; the refusals (`pin-value=`, a PIN file with the wrong owner or mode, a file key under `--require-hardware-key`, a device key in the Defense build's FIPS mode);
  2. the signing thread, a device slower than the run (its queue full), a device stopped mid-run and before `run_end`, and the exports' `sign_key`;
  3. keys made in the device, the hand-over, the key chain and its four forgeries;
  4. approvers' keys, grants, plans and the evidence;
  5. the node agent's key in a token and in a TPM.
- **`make test-cli`: 366 passed, 1 skipped,** with `tests/test_varek_cvm_check.py` and `tests/test_varek_demo.py`.
- **`make latency-v1490`** (`tests/latency_v1.49.0.txt`, at this release): opens of an allowed file as `nobody`, a checkpoint after every 64 decision records, 5 rounds of 2,000 calls (medians of the rounds), measured at a622b3e against v1.48.0's Warden (its release commit ceb218f), with OpenSSL 3.0.13, SoftHSM2 and swtpm:

  | The key | p50 | p90 | p99 | The Warden's time per decision |
  |---|---|---|---|---|
  | v1.48.0, a key file | 66 us | 100 us | 838 us | 57 us |
  | v1.49.0, a key file | 67 us | 98 us | 847 us | 57 us |
  | v1.49.0, a SoftHSM2 token's key | 71 us | 107 us | 283 us | 60 us |
  | v1.49.0, a TPM's key (swtpm) | 71 us | 112 us | 295 us | 59 us |

  A key file signs each checkpoint inline, so one call in 64 waits for the signature, in the p99. A device key's checkpoints are signed by the signing thread, so the p99 falls to about a third. p50 and the Warden's own time differ by at most 5 us between columns, about a round's spread on this host. Each run's 32 checkpoints were signed as expected: a key file's all inline, a device key's all in `checkpoint_sig` records.
- **The confidential VMs** (C2): every host suite, then the shared 24-hour soak, in a Google Cloud SEV-SNP VM, a Google Cloud TDX VM and an Amazon EC2 SEV-SNP instance, with `varek_cvm_check.py` before and after. Each soak's key is a SoftHSM2 token's, with `--require-hardware-key`: this is also the release's soak with a key held in a device (step 7). Beside each, `varek demo all` runs every minute for the 24 hours (`tests/soak_demo/soak_demo.sh`). Run December 3 to 5, 2026, on Ken's accounts, from commit c8576ea; `docs/install/confidential-vm.md`'s table records them:
  - **The 24-hour soaks:** on all three, the shared soak with the token's key ended `soak_check: PASS`, and the demo's `soak_demo: PASS`.
  - **`varek_cvm_check.py`:** PASS before each run, finding the platform expected (`sev-snp`, `tdx`, `sev-snp`), and PASS after it on Google Cloud. On EC2 the check after 26 hours said platform `none`: the boot's line had left `dmesg`'s buffer (fixed, #333). Run again after a reboot it passed, with an attestation report.
  - **The host suites:** every suite passed but one on each VM, and each was a test fault, now fixed. On Google Cloud, `test-v1350` failed 2 checks for want of `/etc/hostname`; run again at e933343, with everything built, it passed (129 checks) on both. On EC2, `test-v1490` failed A6's 5 checks, because AppArmor kept the test's TPM emulator from stopping, and the Warden rightly went on signing; at #336's 79c0bd9 it passed twice (134 checks each).
- **The two soaks side by side, for six minutes** (here, before the runs): the shared soak's trial ended `soak_check: PASS`, every run's audit passing, and the demo's soak `soak_demo: PASS`, 11 of 11 passes as expected (peak `varek` RSS 52 MB).
- **The shared soak's six-minute trial with a token's key** (#319): `soak_check: PASS`. Runs A, D, E, F and G each named the token in `run_start` (store `pkcs11`), and signed every checkpoint in its own `checkpoint_sig` record (A 226 of 226, D 253, E 242, F 135, G 243).

## Known limits

- **No revocation of a stolen key:** a hand-over replaces a key; it doesn't declare the old one compromised.
- **Root on the host can use an attached device** to sign while it's attached, though not copy its key.
- **The Defense build takes no device key in v1.49.0** (A7): neither provider is a FIPS provider.
- **The TPM's manufacturer and firmware version aren't recorded:** the tpm2 provider doesn't report them.
- **A smart card reached through `pcscd`** may keep its login across processes: the policy must not let the agent reach the reader or `pcscd`'s socket.
- **A node's own TPM on Kubernetes** is documented, not tested: kind has none.
- **A confidential VM's protection is the hardware vendor's.** The hypervisor and the operator stay trusted for availability, devices, network and disks; root inside the VM reads its memory; side channels and firmware bugs are outside it. VAREK records the attestation report and doesn't verify it.
- **Also:** v1.48.0's limits, in `RELEASE-v1.48.0.md`.
