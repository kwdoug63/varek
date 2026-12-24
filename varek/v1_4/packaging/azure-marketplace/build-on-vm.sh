#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Build the VAREK Enterprise image on the Azure builder VM (Ubuntu Server
# 24.04 LTS, x64, Gen2), from this checkout's HEAD. Run it over SSH:
#
#   sudo ./build-on-vm.sh --version 1.56.1 --packs ~/varek-packs          # listing image
#   sudo ./build-on-vm.sh --version 1.56.1 --packs ~/varek-packs --test   # no license check
#
# --packs is a directory of Enterprise *.policy.txt files (hipaa, soc2). They
# are licensed content and are never committed to this repository.
# The listing image's license check accepts a VM deployed from Microsoft
# Marketplace plan soberagents / varek-enterprise / varek-enterprise-hourly;
# --publisher, --offer and --plan change that.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel 2>/dev/null) || {
    echo "build-on-vm.sh: run it from a git checkout of kwdoug63/varek" >&2; exit 1; }
MARK="Licensed to VAREK Enterprise subscribers"

version="" packs="" test=0 publisher=soberagents offer=varek-enterprise plan=varek-enterprise-hourly
usage() { sed -n '4,15p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
need() { [ -n "${2:-}" ] || { echo "build-on-vm.sh: $1 needs a value" >&2; usage 2; }; }
while [ $# -gt 0 ]; do
    case "$1" in
        --version) need "$@"; version=$2; shift 2 ;;
        --packs) need "$@"; packs=$2; shift 2 ;;
        --publisher) need "$@"; publisher=$2; shift 2 ;;
        --offer) need "$@"; offer=$2; shift 2 ;;
        --plan) need "$@"; plan=$2; shift 2 ;;
        --test) test=1; shift ;;
        -h|--help) usage 0 ;;
        *) echo "build-on-vm.sh: unknown option $1" >&2; usage 2 ;;
    esac
done

die() { echo "build-on-vm.sh: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run it with sudo"
[ -n "$version" ] || die "--version is required (the release the AWS listing carries)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version must look like 1.56.1"
[ -n "$packs" ] && [ -d "$packs" ] || die "--packs must be a directory of Enterprise *.policy.txt files"
packs=$(cd "$packs" && pwd)
. /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ] || die "expected Ubuntu 24.04 (found ${PRETTY_NAME:-unknown})"
[ "$(uname -m)" = x86_64 ] || die "expected an x64 VM"
[ -d /sys/firmware/efi ] || die "expected a Generation 2 (UEFI) VM"
for id in "$publisher" "$offer" "$plan"; do
    [[ "$id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "malformed Marketplace ID: $id"
done

shopt -s nullglob
files=("$packs"/*.policy.txt)
[ "${#files[@]}" -gt 0 ] || die "no *.policy.txt files in $packs"
for want in hipaa soc2; do
    grep -qi "^$want" <<<"$(printf '%s\n' "${files[@]##*/}")" || die "no $want pack in $packs"
done
for f in "${files[@]}"; do
    grep -q "$MARK" <<<"$(head -n 20 "$f")" || die "$(basename "$f") is not marked '$MARK'"
    if git -C "$REPO" ls-files --error-unmatch "$f" >/dev/null 2>&1; then
        die "$(basename "$f") is tracked in git; Enterprise packs must stay out of the repo"
    fi
done
if [ -n "$(git -C "$REPO" status --porcelain -- varek/v1_4 v1_6 v1_7)" ]; then
    echo "build-on-vm.sh: note: uncommitted changes are NOT in the image (it builds from HEAD)" >&2
fi

commit=$(git -C "$REPO" rev-parse --short HEAD)
git -C "$REPO" archive --format=tar.gz -o /tmp/varek-src.tar.gz HEAD varek/v1_4 v1_6 v1_7
rm -rf /tmp/varek-packs && install -d -m 0700 /tmp/varek-packs
install -m 0644 "${files[@]}" /tmp/varek-packs/
if [ "$test" -eq 1 ]; then
    echo '{}' > /tmp/varek-marketplace.json
else
    python3 - "$offer" "$publisher" "$plan" > /tmp/varek-marketplace.json <<'EOF'
import json, sys
offer, publisher, plan = sys.argv[1:4]
print(json.dumps({"product_id": offer,
                  "azure_plan": {"publisher": publisher, "offer": offer, "plan": plan}}, indent=2))
EOF
fi

echo "Building VAREK Enterprise $version (commit $commit) for Microsoft Marketplace"
echo "  packs: ${files[*]##*/}"
if [ "$test" -eq 1 ]; then echo "  plan: none (test image)"; else echo "  plan: $publisher/$offer/$plan"; fi
# In your home directory: harden.sh empties /tmp and /var/tmp, and
# deprovision deletes your home, so the log never ships.
LOG=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)/varek-image-build.log
{
    VAREK_VERSION=$version VAREK_TEST_IMAGE=$test bash "$HERE/scripts/install.sh"
    bash "$HERE/scripts/harden.sh"
} 2>&1 | tee "$LOG"
status=${PIPESTATUS[0]}
# Copy the log to the laptop (scp) if you want to keep it.
[ "$status" -eq 0 ] || die "the build failed (log: $LOG)"
echo
echo "Built VAREK Enterprise $version (commit $commit). Log: $LOG"
echo "Next: sudo reboot, then: sudo $HERE/scripts/certcheck.sh --version $version$( [ "$test" -eq 1 ] && echo ' --test')"
