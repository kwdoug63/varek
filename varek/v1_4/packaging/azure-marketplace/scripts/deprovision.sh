#!/bin/bash
# SPDX-License-Identifier: MIT
#
# The LAST command on the builder VM, as root, after certcheck.sh passes:
#
#   sudo bash /tmp/deprovision.sh      (copy it to /tmp first: see README.md)
#
# It removes this VM's identity (SSH host keys, machine ID, cloud-init state),
# clears every shell history, runs `waagent -deprovision+user -force` (which
# deletes your admin account, its home directory and its SSH key), and then
# checks that no private key or history is left. Afterwards you cannot log in
# again: exit, and deallocate and generalize the VM from Cloud Shell.
set -euo pipefail

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'deprovision.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
case "$(dirname "$(readlink -f "$0")")" in
    /home/*) die "copy this script out of your home directory first (deprovision deletes it): cp $0 /tmp/ && sudo bash /tmp/deprovision.sh" ;;
esac
command -v waagent >/dev/null || die "waagent is not installed (run harden.sh)"

say "Removing this VM's identity"
rm -f /etc/ssh/ssh_host_*          # cloud-init makes new ones at each new VM's first boot
cloud-init clean --logs --seed     # so each new VM is provisioned afresh (user, key, hostname)
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed

say "Removing Azure's run-command tool, if it was used on this VM"
# `az vm run-command` leaves its handler (a binary of its own), its scripts and
# its logs. They are Azure's, not the image's, and a new VM gets its own copy
# when run-command is first used on it.
rm -rf /var/lib/waagent/Microsoft.CPlat.Core.RunCommandLinux-* /var/lib/waagent/run-command /var/log/azure/Microsoft.CPlat.Core.RunCommandLinux /var/log/azure/run-command

say "Clearing shell history and logs"
for h in /root /home/*; do
    [ -d "$h" ] || continue
    for f in .bash_history .python_history .lesshst .viminfo; do
        [ -f "$h/$f" ] && cat /dev/null > "$h/$f"
    done
done
history -c 2>/dev/null || true
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true
find /var/log -type f \( -name '*.log' -o -name '*.gz' -o -name '*.[0-9]' \) -delete
rm -rf /tmp/* /var/tmp/* /root/.cache 2>/dev/null || true

say "waagent -deprovision+user -force"
waagent -deprovision+user -force

say "Checking what is left"
left=$(grep -rlsIE -e '^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[[:space:]]*$' \
       /etc /root /home /opt /usr/local /srv /var/lib/waagent 2>/dev/null || true)
[ -z "$left" ] || die "private key material is still present: $left"
ls /etc/ssh/ssh_host_* >/dev/null 2>&1 && die "SSH host keys are still present"
ak=$(find /root /home -name authorized_keys 2>/dev/null)
[ -z "$ak" ] || die "authorized_keys left: $ak"
big=$(find /root /home -maxdepth 2 -name .bash_history -size +1k 2>/dev/null)
[ -z "$big" ] || die "shell history left: $big"
ls /home
echo
echo "Deprovisioned. Type: unset HISTFILE; exit"
echo "Then, in Azure Cloud Shell: az vm deallocate, then az vm generalize (README.md, step 6)."
