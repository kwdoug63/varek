#!/bin/sh
# SPDX-License-Identifier: MIT
# providers.sh OUT — v1.49 step 4c (docs/security/v1.49-hardware-roots.md):
# OpenSSL's two providers for a key held in a device, for the runtime image,
# staged under OUT as the image has them. Run in the build stage (AlmaLinux 9,
# after `deps.sh build`).
#
#   pkcs11  pkcs11-provider, AlmaLinux 9's package (BaseOS). UBI 9 doesn't
#           carry it; its module links only libcrypto, libc and libz, which
#           UBI has.
#   tpm2    tpm2-openssl, built here from its release, pinned by its SHA-256:
#           no EL9 repository packages it. It links tpm2-tss, which UBI
#           carries (deps.sh runtime installs it).
#
# Each module goes in OpenSSL's modules directory, where the Warden loads it
# by name (varek_fips.c), and its license beside the package's others.
# VAREK implements no cryptography of its own: these are upstream's providers.
set -eu
out="$1"
T2O_VERSION=1.3.0
T2O_SHA256=9a9aca55d4265ec501bcf9c56d21d6ca18dba902553f21c888fe725b42ea9964
T2O_URL="https://github.com/tpm2-software/tpm2-openssl/releases/download/$T2O_VERSION/tpm2-openssl-$T2O_VERSION.tar.gz"

mods="$(pkg-config --variable=modulesdir libcrypto)"
[ -d "$mods" ] || { echo "providers.sh: OpenSSL's modules directory ($mods) is not there" >&2; exit 1; }
install -d -m 0755 "$out$mods" "$out/usr/share/licenses/pkcs11-provider" "$out/usr/share/licenses/tpm2-openssl"

# pkcs11: the package's module and its license
install -m 0755 "$mods/pkcs11.so" "$out$mods/pkcs11.so"
for f in $(rpm -q --qf '[%{FILENAMES} %{FILEFLAGS:fflags}\n]' pkcs11-provider | awk '$2 ~ /l/ {print $1}'); do
    install -m 0644 "$f" "$out/usr/share/licenses/pkcs11-provider/"
done
ls "$out/usr/share/licenses/pkcs11-provider/"* > /dev/null

# tpm2: the release, checked, built and installed
d="$(mktemp -d)"
curl -sSfL --retry 5 --retry-all-errors --max-time 300 -o "$d/t2o.tar.gz" "$T2O_URL"
echo "$T2O_SHA256  $d/t2o.tar.gz" | sha256sum -c - > /dev/null \
    || { echo "providers.sh: tpm2-openssl-$T2O_VERSION.tar.gz is not the release this pins" >&2; exit 1; }
tar -xzf "$d/t2o.tar.gz" -C "$d"
(cd "$d/tpm2-openssl-$T2O_VERSION" \
    && ./configure -q --prefix=/usr --with-modulesdir="$mods" \
    && make -s -j"$(nproc)" \
    && make -s install DESTDIR="$d/inst")
install -m 0755 "$d/inst$mods/tpm2.so" "$out$mods/tpm2.so"
install -m 0644 "$d/tpm2-openssl-$T2O_VERSION/LICENSE" "$out/usr/share/licenses/tpm2-openssl/LICENSE"
rm -rf "$d"

# each module's libraries are the runtime image's: nothing of the build stage's
for m in pkcs11 tpm2; do
    echo "providers.sh: $m.so"; ldd "$out$mods/$m.so" | sed 's/^/  /'
done
