#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Runs on the Azure builder VM (Ubuntu Server 24.04 LTS, x64, Gen2), as root,
# from build-on-vm.sh. The Azure counterpart of ../aws-marketplace/scripts/install.sh:
# builds and installs VAREK in /opt/varek, adds the Enterprise packs and the
# Marketplace settings, removes the compiler, then proves the installed image
# works with a real Warden run and audit.
set -euo pipefail

PREFIX=/opt/varek
# /usr/bin, as on AWS: on the PATH of every user and of sudo's secure_path.
BINDIR=/usr/bin
SRC=/tmp/varek-src.tar.gz
PACKS=/tmp/varek-packs
MARKET=/tmp/varek-marketplace.json
MARK="Licensed to VAREK Enterprise subscribers"
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root"
. /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ] || die "expected Ubuntu 24.04 (found ${PRETTY_NAME:-unknown})"

say "Patching the base image"
# Every current Ubuntu security update, so the image ships with no known
# critical or high CVE that has a fix.
"${APT[@]}" update
"${APT[@]}" full-upgrade

say "Build and runtime packages"
# The runtime libraries are installed by name and marked manual, so purging
# the build packages later cannot take them along. python3-cryptography: the
# audit verifies Ed25519 signatures with it (v1.41).
RUNTIME=(libseccomp2 libssl3t64 openssl python3 python3-cryptography)
"${APT[@]}" install "${RUNTIME[@]}"
apt-mark manual "${RUNTIME[@]}" >/dev/null
# Only the build packages the base image did not already have are removed
# afterwards. libc6-dev carries the static glibc for `varek bench`'s
# workload (v1.22), which runs with no loader opens.
BUILDPKGS=(build-essential gcc make libc6-dev libseccomp-dev libssl-dev)
ADDED=()
for p in "${BUILDPKGS[@]}"; do
    grep -q 'install ok installed' <<<"$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null)" || ADDED+=("$p")
done
"${APT[@]}" install "${BUILDPKGS[@]}"

say "Building VAREK ${VAREK_VERSION:-}"
BUILD=$(mktemp -d /tmp/varek-build.XXXXXX)
tar -xzf "$SRC" -C "$BUILD"
make -C "$BUILD/varek/v1_4" -j"$(nproc)"
make -C "$BUILD/varek/v1_4" install PREFIX="$PREFIX" BINDIR="$BINDIR"
rm -f "$PREFIX"/policies/*.bak-* 2>/dev/null || true

say "Enterprise policy packs"
shopt -s nullglob
packs=("$PACKS"/*.policy.txt)
[ "${#packs[@]}" -gt 0 ] || die "no *.policy.txt packs were copied to $PACKS"
for p in "${packs[@]}"; do
    name=$(basename "$p")
    # Only files marked as Enterprise packs ship, so the license check gates
    # every paid pack and nothing unmarked slips into the image.
    grep -q "$MARK" <<<"$(head -n 20 "$p")" || die "$name lacks the '$MARK' header"
    "$BINDIR/varek" policy check "$p" >/dev/null || die "$name does not lint"
    install -m 0644 "$p" "$PREFIX/policies/$name"
    echo "  $name"
done

say "Marketplace settings"
plan=$(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])).get("azure_plan") or {}; print("/".join(p.get(k,"") for k in ("publisher","offer","plan")) if p else "")' "$MARKET")
if [ -n "$plan" ]; then
    install -m 0644 "$MARKET" "$PREFIX/marketplace.json"
    echo "  license check: Microsoft Marketplace plan $plan, read from Azure instance metadata"
else
    echo "  no azure_plan: test image, no license check (Enterprise packs cannot be selected)"
fi

say "Removing the compiler and headers"
if [ "${#ADDED[@]}" -gt 0 ]; then
    "${APT[@]}" purge "${ADDED[@]}"
fi
"${APT[@]}" autoremove --purge
if grep -q 'not found' <<<"$(ldd "$PREFIX/warden" "$PREFIX/warden-proxy" "$PREFIX/tools/vdp_check" \
        "$PREFIX/tools/vdp_cert_check" "$PREFIX/tools/varek_keygen")"; then
    die "a runtime library went missing with the build packages"
fi
python3 -c 'import cryptography.hazmat.primitives.asymmetric.ed25519' \
    || die "python3-cryptography went missing"

say "Smoke test: a real Warden run on the installed image"
SMOKE=$(mktemp -d /tmp/varek-smoke.XXXXXX)
chmod 0755 "$SMOKE"
export VAREK_CONFIG="$SMOKE/etc/varek.conf"
"$BINDIR/varek" init --pack healthcare --log-dir "$SMOKE/log"
"$BINDIR/varek" doctor || true   # no anchor, and the builder VM is not from the plan
"$BINDIR/varek" preflight --run
# A Python agent (what buyers run) whose read of /etc/hostname must be refused.
smoke=$("$BINDIR/varek" run -- /usr/bin/python3 -c \
    'exec("try: open(\"/etc/hostname\")\nexcept OSError: print(\"smoke-ok\")")')
grep -q smoke-ok <<<"$smoke" || die "the smoke agent did not run as expected: $smoke"
refused=$("$BINDIR/varek" refusals)
grep -q UNSATISFIED <<<"$refused" || die "the refused read did not show up"
"$BINDIR/varek" audit
"$BINDIR/varek" export >/dev/null
boms=("$SMOKE"/log/*.cdx.json)
[ "${#boms[@]}" -gt 0 ] || die "export wrote no evidence file"
for bom in "${boms[@]}"; do
    "$BINDIR/varek" export --verify "$bom"
done
# A short bench: proves the installed bench works and every verdict is right
# (exit 1 if one is wrong). The real measurement is made on a VM deployed
# from the captured image (README.md, "Verify").
"$BINDIR/varek" bench -n 200 --warmup 20 --rounds 1 > "$SMOKE/bench.txt" 2>&1 \
    || { cat "$SMOKE/bench.txt"; die "varek bench failed"; }
"$BINDIR/varek" policy list
"$BINDIR/varek" version
# The image must carry the release asked for, so Azure and AWS stay on one version.
have=$("$BINDIR/varek" version | awk '/Warden/ {print $3}')
if [ -n "${VAREK_VERSION:-}" ] && [ "$have" != "$VAREK_VERSION" ]; then
    if [ "${VAREK_TEST_IMAGE:-0}" = 1 ]; then
        echo "install.sh: note: built Warden $have, not $VAREK_VERSION (test image, going on)" >&2
    else
        die "built Warden $have, not $VAREK_VERSION: check out the v$VAREK_VERSION tag and build again"
    fi
fi
unset VAREK_CONFIG

say "Cleaning up the build"
rm -rf "$SMOKE" "$BUILD" "$SRC" "$PACKS" "$MARKET"
# Nothing under /etc/varek or /var/log/varek may ship: each buyer's signing
# key is made on their VM, by `sudo varek init` or by their first `sudo varek run`.
rm -rf /etc/varek /var/log/varek
echo "VAREK ${VAREK_VERSION:-} installed in $PREFIX"
