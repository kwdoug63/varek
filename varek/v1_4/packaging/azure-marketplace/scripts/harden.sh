#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Runs on the Azure builder VM after install.sh, as root (build-on-vm.sh runs
# it). Makes the VM meet Microsoft Marketplace's Linux certification and
# VAREK's own image rules:
#   - SSH: key-only, no password or keyboard-interactive login, no root
#     login, ClientAliveInterval 180
#   - the Azure Linux agent installed, enabled and set to update itself
#   - kernel command line with console=ttyS0 earlyprintk=ttyS0
#   - NVMe: the nvme driver at boot, nvme_core.io_timeout=240, and
#     azure-vm-utils where Ubuntu has it (the image is marked for SCSI and
#     NVMe disk controllers, so it deploys on NVMe-only sizes such as Dsv6)
#   - no swap on the OS disk
#   - no passwords on any account; root locked
#   - no logs, caches, shell history or private keys from the build
#
# It does NOT remove your own login (your authorized_keys, the SSH host keys,
# the agent's provisioning state): the last step, deprovision.sh, does that
# with `waagent -deprovision+user`. Safe to run again.
set -euo pipefail

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'harden.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root"
export DEBIAN_FRONTEND=noninteractive

say "SSH: keys only, no root login, ClientAliveInterval 180"
# sshd uses the first value it reads, and Ubuntu's sshd_config includes
# sshd_config.d/*.conf at its top, so 00- makes these win.
install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/00-varek-hardening.conf <<'EOF'
# VAREK Enterprise image (Microsoft Marketplace policy): key-based login only.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitRootLogin no
ClientAliveInterval 180
EOF
chmod 0644 /etc/ssh/sshd_config.d/00-varek-hardening.conf
# Microsoft's certification reads sshd_config itself for ClientAliveInterval:
# set it there too, to the same value.
if grep -qiE '^[#[:space:]]*ClientAliveInterval\b' /etc/ssh/sshd_config; then
    sed -i -E 's/^[#[:space:]]*ClientAliveInterval\b.*/ClientAliveInterval 180/I' /etc/ssh/sshd_config
else
    printf '\nClientAliveInterval 180\n' >> /etc/ssh/sshd_config
fi
sshd -t || die "sshd rejects the hardened configuration"
# Ubuntu 24.04 starts sshd on the first connection (ssh.socket): until then its
# runtime directory is missing and `sshd -T` stops. Make it as ssh.service would.
[ -d /run/sshd ] || install -d -m 755 /run/sshd
eff=$(sshd -T 2>/dev/null)
grep -qx 'passwordauthentication no' <<<"$eff" || die "password login is still on"
grep -qx 'permitrootlogin no' <<<"$eff" || die "root login is still allowed"
grep -qx 'clientaliveinterval 180' <<<"$eff" || die "ClientAliveInterval is not 180"
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true

say "Azure Linux agent: installed, enabled, updating itself"
apt-get -y -q install walinuxagent >/dev/null
conf=/etc/waagent.conf
[ -f "$conf" ] || die "$conf is missing"
setconf() {   # setconf KEY VALUE: set KEY=VALUE, replacing a line that names KEY
    if grep -qE "^[#[:space:]]*$1=" "$conf"; then
        sed -i -E "s|^[#[:space:]]*$1=.*|$1=$2|" "$conf"
    else
        echo "$1=$2" >> "$conf"
    fi
}
setconf AutoUpdate.Enabled y
# Agents from 2.10 read this instead; set it too when the file names it.
grep -qE '^[#[:space:]]*AutoUpdate\.UpdateToLatestVersion=' "$conf" && setconf AutoUpdate.UpdateToLatestVersion y
# No swap from the agent on the resource disk (the OS disk never has any).
setconf ResourceDisk.EnableSwap n
systemctl enable walinuxagent >/dev/null 2>&1
systemctl is-enabled walinuxagent >/dev/null || die "walinuxagent is not enabled"

say "Kernel command line: console=ttyS0 earlyprintk=ttyS0"
# Canonical's Azure image sets both in /etc/default/grub.d/50-cloudimg-settings.cfg.
# If either is missing, add both in a drop-in; it applies after a reboot.
if ! grep -qw 'console=ttyS0' /proc/cmdline || ! grep -qw 'earlyprintk=ttyS0' /proc/cmdline; then
    cat > /etc/default/grub.d/99-varek-azure-console.cfg <<'EOF'
# Microsoft Marketplace Linux certification: serial console and early printk.
GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX console=ttyS0 earlyprintk=ttyS0"
EOF
    update-grub
    echo "  added to GRUB: reboot, then run certcheck.sh again"
fi

say "NVMe: the driver at boot, a 240-second I/O timeout, Azure's disk names"
# The kernel the VM boots next (the full upgrade may have installed a newer one).
kboot=$(readlink -f /boot/vmlinuz 2>/dev/null | sed 's|^/boot/vmlinuz-||')
[ -n "$kboot" ] && [ -d "/lib/modules/$kboot" ] || kboot=$(uname -r)
if ! grep -q '/nvme\.ko' "/lib/modules/$kboot/modules.builtin" 2>/dev/null &&
   ! grep -q '/nvme\.ko' < <(lsinitramfs "/boot/initrd.img-$kboot" 2>/dev/null); then
    die "the nvme driver is neither built into kernel $kboot nor in its initramfs"
fi
# Microsoft's NVMe guidance: nvme_core.io_timeout=240 on Linux.
if [ "$(cat /sys/module/nvme_core/parameters/io_timeout 2>/dev/null)" != 240 ] &&
   ! grep -rqsw 'nvme_core.io_timeout=240' /etc/default/grub /etc/default/grub.d; then
    cat > /etc/default/grub.d/99-varek-azure-nvme.cfg <<'EOF'
GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX nvme_core.io_timeout=240"
EOF
    update-grub
    echo "  added to GRUB: reboot, then run certcheck.sh again"
fi
# azure-vm-utils: udev rules that give NVMe disks Azure's stable names
# (/dev/disk/azure/...), as SCSI disks have.
if grep -q 'ok installed' < <(dpkg-query -W -f='${Status}' azure-vm-utils 2>/dev/null); then
    echo "  azure-vm-utils already installed"
elif grep -qE 'Candidate: [0-9]' < <(apt-cache policy azure-vm-utils 2>/dev/null); then
    apt-get -y -q install azure-vm-utils >/dev/null
    echo "  azure-vm-utils installed"
else
    echo "  azure-vm-utils is not in this host's repositories (certcheck.sh warns)"
fi

say "No swap"
swapoff -a 2>/dev/null || true
sed -i -E '/^[^#].*[[:space:]]swap[[:space:]]/s/^/# removed by harden.sh: /' /etc/fstab
rm -f /swap.img /swapfile

say "Accounts: no passwords, root locked"
passwd -l root >/dev/null
while IFS=: read -r user hash _; do
    case "$hash" in
        '!'*|'*'*) ;;
        '') die "account $user has an empty password (passwordless login)" ;;
        *) die "account $user has a password set; create the builder VM with SSH key authentication only" ;;
    esac
done < /etc/shadow
rm -f /root/.ssh/authorized_keys

say "Removing logs, caches and history"
apt-get -y -q clean
rm -rf /var/cache/apt/archives/*.deb /var/lib/apt/lists/* /tmp/* /var/tmp/*
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true
find /var/log -type f \( -name '*.log' -o -name '*.gz' -o -name '*.[0-9]' -o -name '*-[0-9]*' \) -delete
for f in /var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/syslog /var/log/auth.log /var/log/kern.log; do
    [ -f "$f" ] && : > "$f"
done
for h in /root /home/*; do
    [ -d "$h" ] || continue
    for f in .bash_history .python_history .lesshst .viminfo .wget-hsts; do
        [ -f "$h/$f" ] && : > "$h/$f"
    done
    rm -rf "$h/.cache" "$h/.azure" "$h/.aws"
done

say "No machine-made TLS key"
# Ubuntu's ssl-cert package makes a "snakeoil" key pair when it is installed;
# baked into the image, every VM would share it. Nothing VAREK runs uses it;
# `make-ssl-cert generate-default-snakeoil` makes a VM its own if it needs one.
rm -f /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem

say "Checking for secrets"
[ ! -e /etc/varek ] || die "/etc/varek must not ship (each buyer makes their own key)"
[ ! -e /var/log/varek ] || die "/var/log/varek must not ship"
# A key file's header is a line on its own (RSA, EC, PKCS#8, OpenSSH, TSS2).
# /home is left out: it holds only the builder's own account, which
# deprovision.sh deletes, and that script checks /home again afterwards.
found=$(grep -rlsIE -e '^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[[:space:]]*$' \
        /etc /root /opt /usr/local /srv 2>/dev/null | grep -v '^/etc/ssh/ssh_host_' || true)
[ -z "$found" ] || die "private key material found: $found"

history -c 2>/dev/null || true
echo "hardened (your login still works; deprovision.sh is the last step)"
