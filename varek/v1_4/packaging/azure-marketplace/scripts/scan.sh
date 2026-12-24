#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Optional, before certcheck.sh: scan the builder VM's root filesystem for
# known critical and high vulnerabilities with Trivy, then remove Trivy and
# its database so nothing of the scan ships. Run as root:
#
#   sudo ./scripts/scan.sh [--out FILE]
#
# Trivy is downloaded from its GitHub release (TRIVY_VERSION, or the latest)
# and checked against the release's SHA-256 list. Exit 1 if a critical or high
# vulnerability with a fix is found: apply the update (apt-get full-upgrade),
# reboot and scan again. Ones with no fix yet are listed but do not fail.
set -euo pipefail

out=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out=${2:-}; shift 2 ;;
        *) echo "scan.sh: unknown option $1" >&2; exit 2 ;;
    esac
done
die() { echo "scan.sh: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root"

work=$(mktemp -d /tmp/varek-scan.XXXXXX)
cleanup() { rm -rf "$work" /root/.cache/trivy; }
trap cleanup EXIT

ver=${TRIVY_VERSION:-}
if [ -z "$ver" ]; then
    # The latest release's tag, from where github.com redirects /releases/latest.
    loc=$(curl -fsSI https://github.com/aquasecurity/trivy/releases/latest | tr -d '\r' \
          | sed -n 's/^[Ll]ocation: .*\/tag\/v\{0,1\}\([0-9.]*\)$/\1/p' | tail -n1)
    ver=$loc
fi
[[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "could not find Trivy's version (set TRIVY_VERSION)"
base="https://github.com/aquasecurity/trivy/releases/download/v$ver"
tgz="trivy_${ver}_Linux-64bit.tar.gz"
echo "Trivy $ver"
curl -fsSL -o "$work/$tgz" "$base/$tgz"
curl -fsSL -o "$work/sums.txt" "$base/trivy_${ver}_checksums.txt"
( cd "$work" && grep " $tgz\$" sums.txt | sha256sum -c - ) || die "Trivy's checksum does not match"
tar -xzf "$work/$tgz" -C "$work" trivy

skip=/proc,/sys,/dev,/run,/home,/tmp,/var/tmp
# Azure's run-command tool, if `az vm run-command` was used on the builder: its
# own binaries, which deprovision.sh removes, so they are not in the image.
skip="$skip,/var/lib/waagent/Microsoft.CPlat.Core.RunCommandLinux-*,/var/lib/waagent/run-command"   # globs for Trivy, not the shell
report="$work/report.txt"
"$work/trivy" rootfs --quiet --scanners vuln --severity CRITICAL,HIGH \
    --skip-dirs "$skip" --format table --output "$report" /
"$work/trivy" rootfs --quiet --scanners vuln --severity CRITICAL,HIGH --ignore-unfixed \
    --skip-dirs "$skip" --exit-code 1 --format table --output "$work/fixable.txt" / && fixable=0 || fixable=1
cat "$report"
[ -n "$out" ] && cp "$report" "$out"
if [ "$fixable" -eq 1 ]; then
    echo
    echo "scan.sh: critical or high vulnerabilities WITH a fix are present:"
    cat "$work/fixable.txt"
    exit 1
fi
echo "scan.sh: no critical or high vulnerability with a fix available"
