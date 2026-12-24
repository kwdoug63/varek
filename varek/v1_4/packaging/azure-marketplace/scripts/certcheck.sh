#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Read-only: checks the builder VM against Microsoft Marketplace's Linux
# certification items and VAREK's own image rules, and prints one line per
# item, PASS, FAIL or WARN. Exit 1 if any item FAILs. Run as root, after
# build-on-vm.sh and a reboot, and before deprovision.sh:
#
#   sudo ./scripts/certcheck.sh [--version 1.56.1] [--test]
#
# --test: a test image (no Marketplace plan in /opt/varek/marketplace.json).
set -u

version="" test=0
while [ $# -gt 0 ]; do
    case "$1" in
        --version) version=${2:-}; shift 2 ;;
        --test) test=1; shift ;;
        *) echo "certcheck.sh: unknown option $1" >&2; exit 2 ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "certcheck.sh: run as root" >&2; exit 2; }

fails=0
row() { printf '%-5s %-34s %s\n' "$1" "$2" "$3"; [ "$1" = FAIL ] && fails=$((fails + 1)); return 0; }
check() {   # check NAME DETAIL COMMAND...: PASS if the command succeeds, else FAIL
    local name=$1 detail=$2; shift 2
    if "$@" >/dev/null 2>&1; then row PASS "$name" "$detail"; else row FAIL "$name" "$detail"; fi
}

echo "Microsoft Marketplace Linux certification"
. /etc/os-release
check "64-bit OS (x86_64)"            "$(uname -m)"                    test "$(uname -m)" = x86_64
check "Generation 2 (UEFI boot)"      "/sys/firmware/efi"              test -d /sys/firmware/efi
check "Base image"                    "${PRETTY_NAME:-?}"              test "${ID:-}-${VERSION_ID:-}" = ubuntu-24.04
check "console=ttyS0 on cmdline"      "/proc/cmdline"                  grep -qw console=ttyS0 /proc/cmdline
check "earlyprintk=ttyS0 on cmdline"  "/proc/cmdline"                  grep -qw earlyprintk=ttyS0 /proc/cmdline
kver=$(uname -r)
# Files of Azure's run-command tool (`az vm run-command`), if it was used on the
# builder: Azure's, not the image's, and deprovision.sh removes them.
rcl=""
for p in /var/lib/waagent/Microsoft.CPlat.Core.RunCommandLinux-* /var/lib/waagent/run-command \
         /var/log/azure/Microsoft.CPlat.Core.RunCommandLinux /var/log/azure/run-command; do
    [ -e "$p" ] && rcl="$rcl$p "
done
if [ -z "$rcl" ]; then row PASS "No run-command files (Azure's)" "none"
else row WARN "No run-command files (Azure's)" "${rcl}(deprovision.sh removes them)"; fi
check "nvme driver at boot"           "kernel $kver"                   sh -c "grep -q '/nvme\.ko' /lib/modules/$kver/modules.builtin || lsinitramfs /boot/initrd.img-$kver | grep -q '/nvme\.ko'"
iot=$(cat /sys/module/nvme_core/parameters/io_timeout 2>/dev/null)
if [ "$iot" = 240 ] || grep -qw nvme_core.io_timeout=240 /proc/cmdline; then row PASS "NVMe I/O timeout 240 s" "nvme_core.io_timeout=${iot:-240}"
else row WARN "NVMe I/O timeout 240 s" "${iot:-not loaded} (Microsoft's NVMe guidance; reboot after harden.sh)"; fi
if dpkg-query -W -f='${Status}' azure-vm-utils 2>/dev/null | grep -q 'ok installed'; then row PASS "azure-vm-utils installed" "$(dpkg-query -W -f='${Version}' azure-vm-utils)"
else row WARN "azure-vm-utils installed" "missing: NVMe disks keep kernel names only"; fi
check "No active swap"                "swapon --show"                  test -z "$(swapon --noheadings 2>/dev/null)"
check "No swap in /etc/fstab"         "/etc/fstab"                     sh -c "! grep -qE '^[^#].*[[:space:]]swap[[:space:]]' /etc/fstab"
check "Agent creates no swap"         "ResourceDisk.EnableSwap"        sh -c "! grep -qE '^ResourceDisk.EnableSwap=y' /etc/waagent.conf"

# A single root partition: on the OS disk, one Linux filesystem (/) besides
# the partitions Canonical's image has for booting: EFI system, BIOS boot, and
# (Ubuntu 24.04's cloud images) a /boot partition. No /var, /home or swap.
rootdev=$(findmnt -no SOURCE /)
disk=$(lsblk -no PKNAME "$rootdev" 2>/dev/null | head -n1)
others=$(lsblk -lno NAME,PARTTYPENAME,MOUNTPOINTS "/dev/$disk" 2>/dev/null | awk 'NR>1 && $NF != "/boot"' \
         | grep -viE 'EFI System|BIOS boot' | grep -v "^$(basename "$rootdev") " || true)
check "Single root partition"         "/dev/$disk: / plus boot partitions only${others:+; also: $(tr '\n' ' ' <<<"$others")}" test -z "$others"
size_gib=$(( $(lsblk -bdno SIZE "/dev/$disk" 2>/dev/null || echo 0) / 1073741824 ))
if [ "$size_gib" -ge 30 ] && [ "$size_gib" -le 50 ]; then row PASS "OS disk 30 to 50 GiB" "${size_gib} GiB"
else row WARN "OS disk 30 to 50 GiB" "${size_gib} GiB (Microsoft's recommended range)"; fi

check "ClientAliveInterval 180 (file)" "/etc/ssh/sshd_config"          grep -qE '^ClientAliveInterval 180$' /etc/ssh/sshd_config
# Ubuntu 24.04 starts sshd on the first connection (ssh.socket): until then its
# runtime directory is missing and `sshd -T` stops. Make it as ssh.service would.
[ -d /run/sshd ] || install -d -m 755 /run/sshd
check "ClientAliveInterval 180 (sshd)" "sshd -T"                       sh -c "sshd -T | grep -qx 'clientaliveinterval 180'"
check "SSH password login off"        "sshd -T"                        sh -c "sshd -T | grep -qx 'passwordauthentication no'"
check "SSH root login off"            "sshd -T"                        sh -c "sshd -T | grep -qx 'permitrootlogin no'"
ossl=$(openssl version 2>/dev/null)
check "OpenSSL 0.9.8 or later"        "${ossl:-missing}"               sh -c "openssl version | grep -qE '^OpenSSL [1-9]'"
py=$(python3 --version 2>&1)
check "Python present"                "${py:-missing}"                 python3 -c 'import sys; assert sys.version_info >= (3, 8)'
check "walinuxagent installed"        "$(dpkg-query -W -f='${Version}' walinuxagent 2>/dev/null)" dpkg-query -W walinuxagent
check "walinuxagent enabled"          "systemctl is-enabled"           systemctl is-enabled walinuxagent
check "walinuxagent auto-update on"   "AutoUpdate.Enabled=y"           grep -qE '^AutoUpdate.Enabled=y' /etc/waagent.conf

pw=$(awk -F: '$2 != "" && $2 !~ /^[!*]/ {print $1}' /etc/shadow | tr '\n' ' ')
check "No account has a password"     "${pw:-none set}"                test -z "$pw"
empty=$(awk -F: '$2 == "" {print $1}' /etc/shadow | tr '\n' ' ')
check "No empty passwords"            "${empty:-none}"                 test -z "$empty"
check "root locked"                   "passwd -S root"                 sh -c "passwd -S root | awk '{exit !(\$2==\"L\")}'"
big=$(find /root /home -maxdepth 2 -name .bash_history -size +1k 2>/dev/null | tr '\n' ' ')
check "Bash history 1 KB or less"     "${big:-all small}"              test -z "$big"
check "No root authorized_keys"       "/root/.ssh"                     test ! -s /root/.ssh/authorized_keys
check "Defender for Endpoint absent"  "mdatp"                          sh -c "! dpkg-query -W mdatp"

apt-get -qq update >/dev/null 2>&1
upg=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
check "All updates applied"           "$upg upgradable"                test "$upg" -eq 0
if [ -e /var/run/reboot-required ]; then row FAIL "Running the updated kernel" "reboot required"
else row PASS "Running the updated kernel" "$(uname -r)"; fi
if command -v ss >/dev/null; then
    listen=$(ss -Hltn | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|\[?::ffff:127\.)' | grep -vE ':22$' | tr '\n' ' ')
    check "Only SSH (22) listening"   "${listen:-22 only}"             test -z "$listen"
else
    row FAIL "Only SSH (22) listening" "ss (iproute2) is missing: cannot check"
fi

echo
echo "VAREK"
check "Installed in /opt/varek"       "/usr/bin/varek"                 test -x /opt/varek/warden -a -x /usr/bin/varek
have=$(/usr/bin/varek version 2>/dev/null | awk '/Warden/ {print $3}')
if [ -n "$version" ]; then
    check "Warden version"            "${have:-?} (want $version)"     test "$have" = "$version"
else
    row WARN "Warden version" "${have:-?} (pass --version to check it)"
fi
for pack in hipaa soc2; do
    f=""
    for c in /opt/varek/policies/"$pack"*.policy.txt; do [ -f "$c" ] && f=$(basename "$c") && break; done
    check "Enterprise pack: $pack"    "${f:-missing}"                  sh -c "[ -n '$f' ] && head -n 20 '/opt/varek/policies/$f' | grep -q 'Licensed to VAREK Enterprise subscribers'"
done
if [ "$test" -eq 1 ]; then
    check "Test image: no plan"       "/opt/varek/marketplace.json"    test ! -e /opt/varek/marketplace.json
else
    check "Marketplace plan set"      "soberagents/varek-enterprise/varek-enterprise-hourly" \
        python3 -c 'import json; p=json.load(open("/opt/varek/marketplace.json"))["azure_plan"]; assert (p["publisher"],p["offer"],p["plan"])==("soberagents","varek-enterprise","varek-enterprise-hourly")'
fi
check "No /etc/varek (no keys)"       "each buyer makes their own"     test ! -e /etc/varek
check "No /var/log/varek"             "no build runs ship"             test ! -e /var/log/varek
keys=$(grep -rlsIE -e '^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[[:space:]]*$' /etc /root /opt /usr/local /srv 2>/dev/null \
       | grep -v '^/etc/ssh/ssh_host_' | tr '\n' ' ')
check "No private keys in the image"  "${keys:-none (SSH host keys go at deprovision)}" test -z "$keys"

# seccomp user-notify: SECCOMP_GET_ACTION_AVAIL for SECCOMP_RET_USER_NOTIF.
# The kernel only offers it with SECCOMP_FILTER_FLAG_NEW_LISTENER. No filter is loaded.
check "seccomp user-notify (kernel)"  "$(uname -r)" python3 - <<'EOF'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, SECCOMP_RET_USER_NOTIF = 317, 2, 0x7FC00000
act = ctypes.c_uint32(SECCOMP_RET_USER_NOTIF)
sys.exit(0 if libc.syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, ctypes.byref(act)) == 0 else 1)
EOF
kmaj=$(uname -r | cut -d. -f1) kmin=$(uname -r | cut -d. -f2)
if [ "$kmaj" -gt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -ge 19 ]; }; then
    row PASS "Killable wait (5.19 or later)" "$(uname -r)"
else
    row WARN "Killable wait (5.19 or later)" "$(uname -r): the Warden loads without it"
fi
lic=$(/usr/bin/varek license 2>&1 | tr '\n' ' ')
case "$lic" in
    *"not deployed from a Microsoft Marketplace plan"*|*"deployed from plan"*)
        row PASS "License check reads Azure IMDS" "the builder VM has no VAREK plan, as expected" ;;
    *"VAREK Core"*) row PASS "License check" "test image: VAREK Core only" ;;
    *) row WARN "License check reads Azure IMDS" "${lic:0:120}" ;;
esac

echo
if [ "$fails" -eq 0 ]; then echo "certcheck: all items pass"; else echo "certcheck: $fails item(s) FAIL"; fi
[ "$fails" -eq 0 ]
