#!/bin/bash
# SPDX-License-Identifier: MIT
#
# setup.sh: make a fresh Ubuntu 24.04 machine the VAREK hosted demo
# (deploy/demo-server/README.md). Run as root, from the checkout it installs:
#
#   sudo deploy/demo-server/setup.sh --domain demo.example.org
#
# It installs the build's packages and Caddy, builds and installs VAREK from
# this checkout (sudo make install: /opt/varek, /usr/local/bin/varek), checks
# `varek demo all`, makes the varek-demo user, installs the runner, the web
# service and varek-demo-code, points Caddy at the domain, and turns on the
# firewall (SSH, HTTP, HTTPS). Run again, it updates what it installed and
# keeps the access codes and the configuration.
set -euo pipefail

DOMAIN=""
while [ $# -gt 0 ]; do
    case "$1" in
        --domain) DOMAIN="${2:-}"; shift 2 ;;
        *) echo "setup.sh: unknown argument $1 (usage: setup.sh --domain demo.example.org)"; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo "setup.sh: run as root"; exit 2; }
echo "$DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' \
    || { echo "setup.sh: --domain must be a lowercase host name, e.g. demo.example.org"; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
# shellcheck source=/dev/null
. /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ] || echo "setup.sh: note: made for Ubuntu 24.04; this is ${PRETTY_NAME:-unknown}"

step() { echo; echo "== $*"; }

step "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -y -q git make gcc libseccomp-dev libssl-dev iproute2 openssl python3-cryptography \
    caddy ufw unattended-upgrades curl >/dev/null
echo PACKAGES

step "VAREK, built and installed from $(git -C "$SRC" log --oneline -1 | cut -c1-80)"
make -C "$SRC/varek/v1_4" -s all >/var/tmp/varek-demo-build.log 2>&1 || { tail -30 /var/tmp/varek-demo-build.log; exit 1; }
make -C "$SRC/varek/v1_4" -s install >>/var/tmp/varek-demo-build.log 2>&1 || { tail -30 /var/tmp/varek-demo-build.log; exit 1; }
varek version | head -3
echo BUILT

step "varek demo all, once, as a check (about 30 seconds)"
CHECK="/var/tmp/varek-demo-setup-check.$$"
(cd / && NO_COLOR=1 varek demo all --out "$CHECK" >"$CHECK.out" 2>&1) || true
grep -E 'DEMO RESULT' "$CHECK.out" || true
[ "$(grep -c 'DEMO RESULT: PASS' "$CHECK.out")" = 3 ] || { echo "setup.sh: varek demo all did not pass 3 of 3"; tail -40 "$CHECK.out"; exit 1; }
rm -rf -- "$CHECK" "$CHECK.out"
echo DEMO-OK

step "the varek-demo user and its folders"
id varek-demo >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin varek-demo
install -d -m 0755 -o root -g root /opt/varek-demo /opt/varek-demo/lib /opt/varek-demo/static /etc/varek-demo
install -d -m 0755 -o root -g root /srv
install -d -m 0750 -o root -g varek-demo /srv/varek-demo
install -d -m 0700 -o varek-demo -g varek-demo /srv/varek-demo/codes
install -m 0644 -o root -g root "$HERE"/lib/*.py /opt/varek-demo/lib/
install -m 0644 -o root -g root "$HERE"/static/* /opt/varek-demo/static/
cat >/usr/local/bin/varek-demo-code <<'EOF'
#!/bin/sh
# the hosted demo's access codes (deploy/demo-server/README.md)
exec /usr/bin/python3 -E -s /opt/varek-demo/lib/codes.py "$@"
EOF
chmod 0755 /usr/local/bin/varek-demo-code
if [ ! -e /etc/varek-demo/config.json ]; then
    printf '{\n  "url": "https://%s"\n}\n' "$DOMAIN" >/etc/varek-demo/config.json
fi
chmod 0644 /etc/varek-demo/config.json
echo "config: $(tr -d '\n' </etc/varek-demo/config.json)"

step "the runner and the web service"
install -m 0644 "$HERE"/systemd/varek-demo-runner.service "$HERE"/systemd/varek-demo-web.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable -q varek-demo-runner.service varek-demo-web.service
systemctl restart varek-demo-runner.service
sleep 1
systemctl restart varek-demo-web.service
sleep 2
systemctl is-active varek-demo-runner.service varek-demo-web.service
curl -fsS http://127.0.0.1:8080/api/health; echo

step "Caddy, for https://$DOMAIN"
sed "s/@DOMAIN@/$DOMAIN/" "$HERE/Caddyfile.in" >/etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 || { echo "setup.sh: Caddyfile invalid"; exit 1; }
systemctl enable -q caddy
systemctl restart caddy
systemctl is-active caddy

step "the firewall: SSH, HTTP and HTTPS only"
ufw allow OpenSSH >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null
ufw status | head -12

step "automatic security updates"
systemctl enable -q --now unattended-upgrades.service || true
systemctl is-enabled unattended-upgrades.service || true

echo
echo "setup.sh: DONE. Make the first access code with:"
echo "    sudo varek-demo-code new --note \"who it's for\""
echo "Caddy gets the certificate for $DOMAIN once its DNS record points to this machine."
