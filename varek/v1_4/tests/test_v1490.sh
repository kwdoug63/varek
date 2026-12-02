#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# test_v1490.sh — VAREK v1.49: hardware-backed signing keys
# (docs/security/v1.49-hardware-roots.md).
#
#   1. The loader (step 1): the run's signing key in a PKCS#11 token
#      (SoftHSM2, through OpenSSL's pkcs11 provider) and in a TPM 2.0
#      (swtpm, through the tpm2 provider), loaded through varek_fips.c.
#      - varek_fips.c alone (tests/v1490_keyload.c): each kind of key
#        loads, signs and verifies under its public key alone; the private
#        scalar can't be read from a device key; the wrong PIN, no PIN, a
#        wrong auth value, two matching keys and a key not on P-384 are
#        refused; and the Defense build's loaders refuse a device key (A7).
#      - The Warden: a run signed by each, audited with the public key read
#        from the device (not from the stream); run_start's sign_key names
#        the store, the provider's module and the token's module with their
#        SHA-256, and the token; audit --require-hardware-key passes for
#        them and fails for a key file. Refused at the start: pin-value= in
#        the URI, a URI without module-path, a PIN named twice, a PIN file
#        the agent may open, one other users can read, a wrong PIN, a wrong
#        auth value, --sign-key-pin with a PEM key, --require-hardware-key
#        with a key file or none, a token module others can write.
#      - Forgeries: run_start's sign_key changed after signing (a key file
#        made to say pkcs11; a TPM's TCTI changed) fails the audit.
#
# Needs: softhsm2, opensc (pkcs11-tool), pkcs11-provider, swtpm, tpm2-tools,
# tpm2-openssl. A part whose tools are missing is skipped, and says so.
# Usage: ./test_v1490.sh   (as root, from varek/v1_4, after `make all`)
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
fail=0
pass() { printf '  %-6s %s\n' PASS "$1"; }
flunk() { printf '  %-6s %s\n' FAIL "$1"; fail=1; }
skip() { printf '  %-6s %s\n' SKIP "$1"; }
T="$(mktemp -d /tmp/varek_v1490.XXXXXX)"; chmod 700 "$T"
SWTPM_PID=""
cleanup() { [ -n "$SWTPM_PID" ] && kill "$SWTPM_PID" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
[ "$(id -u)" = 0 ] || { echo "test_v1490: run as root"; exit 2; }

MODDIR="$(openssl version -m 2>/dev/null | sed -n 's/^MODULESDIR: "\(.*\)"$/\1/p')"
SOFTHSM_SO=""
for c in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
         /usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so /usr/lib64/libsofthsm2.so; do
    [ -f "$c" ] && { SOFTHSM_SO="$(readlink -f "$c")"; break; }
done
HAVE_P11=0; [ -n "$SOFTHSM_SO" ] && [ -f "$MODDIR/pkcs11.so" ] && command -v softhsm2-util > /dev/null \
    && command -v pkcs11-tool > /dev/null && HAVE_P11=1
HAVE_TPM=0; [ -f "$MODDIR/tpm2.so" ] && command -v swtpm > /dev/null && command -v tpm2_flushcontext > /dev/null && HAVE_TPM=1
echo "host: $(uname -r), $(openssl version), pkcs11: $([ $HAVE_P11 = 1 ] && echo "SoftHSM2 ($SOFTHSM_SO)" || echo missing), tpm2: $([ $HAVE_TPM = 1 ] && echo swtpm || echo missing)"

# The public point (194 hex characters) from a key's SubjectPublicKeyInfo in DER.
pub_hex() { python3 -c 'import sys; d=sys.stdin.buffer.read(); assert d[-97]==4; print(d[-97:].hex())'; }

# Files the agent reads, and a policy that keeps $T/keys closed to it.
mkdir -p "$T/d" "$T/keys" "$T/open"; chmod 700 "$T/keys"
for i in 1 2 3 4 5; do echo "f$i" > "$T/d/f$i"; done
cat > "$T/p.txt" <<EOF
require warden 1.16
allow path /usr/lib/
allow path /lib/
allow path /lib64/
allow path /usr/lib64/
allow path /etc/ld.so.cache
allow path $T/d/ readonly
allow path $T/open/ readonly
EOF
run_signed() {   # OUT, then the Warden's key options
    local out="$1"; shift
    timeout 60 "$HERE/warden" "$T/p.txt" "$@" --checkpoint-every 2 \
        -- /bin/cat "$T/d/f1" "$T/d/f2" "$T/d/f3" "$T/d/f4" "$T/d/f5" > /dev/null 2> "$out"
}
audit() {        # STREAM PUBHEX [more audit options]
    local s="$1" k="$2"; shift 2
    python3 "$HERE/tools/varek_audit.py" --policy "$T/p.txt" --checker "$HERE/tools/vdp_cert_check" \
        --pubkey "$k" "$@" "$s" 2>&1
}
start_json() { grep -m1 '"event":"run_start"' "$1"; }
refused() {      # NAME EXPECTED-TEXT, then the Warden's key options
    local name="$1" want="$2"; shift 2
    local o; o="$(timeout 60 "$HERE/warden" "$T/p.txt" "$@" -- /bin/true 2>&1)"; local rc=$?
    if [ $rc -ne 0 ] && grep -qF -- "$want" <<<"$o" && ! grep -q '"event":"run_start"' <<<"$o"; then
        pass "refused: $name"
    else
        flunk "refused: $name (rc $rc): $(grep -m2 -E 'warden\]|run_start' <<<"$o")"
    fi
}

echo "== 1. the loader =="
cc -I"$HERE" -O2 -Wall -Wextra -Werror -o "$T/kl" "$HERE/tests/v1490_keyload.c" "$HERE/varek_fips.c" -lcrypto \
  && cc -I"$HERE" -O2 -Wall -Wextra -Werror -DVAREK_REQUIRE_FIPS -o "$T/kl-def" "$HERE/tests/v1490_keyload.c" \
        "$HERE/varek_fips.c" -lcrypto \
  && pass "tests/v1490_keyload.c builds, with and without the Defense switch" || flunk "v1490_keyload build"

# A key file: the baseline, and the stream every device-key forgery is compared with.
"$HERE/tools/varek_keygen" "$T/keys/file.key" > /dev/null
FILEPUB="$(cat "$T/keys/file.key.pub")"
run_signed "$T/v-file" --sign-key "$T/keys/file.key"
start_json "$T/v-file" | grep -q '"sign_key":{"store":"file","hardware_required":false}' \
  && pass "a key file: run_start says sign_key store file" || flunk "key file run_start: $(start_json "$T/v-file" | grep -o '"sign_key":{[^}]*}')"
o="$(audit "$T/v-file" "$FILEPUB")"
grep -q "varek_audit: PASS" <<<"$o" && grep -q "signing key: held in a key file" <<<"$o" \
  && pass "... audit PASS, \"held in a key file\"" || { flunk "audit, key file"; grep -E 'PROBLEM|FAIL' <<<"$o" | head -3; }
o="$(audit "$T/v-file" "$FILEPUB" --require-hardware-key)"
grep -q "varek_audit: FAIL" <<<"$o" && grep -q -- "--require-hardware-key: run_start says the stream was signed with a key file" <<<"$o" \
  && pass "... audit --require-hardware-key FAILs it" || flunk "audit --require-hardware-key on a key file: $(tail -2 <<<"$o")"
refused "--require-hardware-key with a key file" "the signing key is a key file" --sign-key "$T/keys/file.key" --require-hardware-key
refused "--require-hardware-key with no key" "no signing key is given" --require-hardware-key
echo 123456 > "$T/keys/pin"; chmod 600 "$T/keys/pin"
refused "--sign-key-pin with a PEM key" "is a PEM key file, which takes no PIN" --sign-key "$T/keys/file.key" --sign-key-pin "$T/keys/pin"
refused "--sign-key-pin without --sign-key" "--sign-key-pin needs --sign-key" --sign-key-pin "$T/keys/pin"

# Forgery: a key-file stream's run_start made to say pkcs11.
python3 - "$T/v-file" "$T/v-forged" <<'EOF'
import sys
src, dst = sys.argv[1:]
lines = open(src).read().split("\n")
for i, l in enumerate(lines):
    if '"event":"run_start"' in l:
        lines[i] = l.replace('"sign_key":{"store":"file","hardware_required":false}',
                             '"sign_key":{"store":"tpm2","provider_module":"/x/tpm2.so","provider_module_sha256":"'
                             + "0" * 64 + '","tcti":"device","hardware_required":true}')
        break
open(dst, "w").write("\n".join(lines))
EOF
# ... re-chained, as the log's holder can (the chain holds no secret): only
# run_start's signature stands in the way.
python3 "$HERE/tests/log_rechain.py" "$T/v-forged" > "$T/v-forged-rc" 2>/dev/null
o="$(audit "$T/v-forged-rc" "$FILEPUB" --require-hardware-key)"
grep -q "varek_audit: FAIL" <<<"$o" && grep -qi "signature" <<<"$o" && ! grep -qi "hash chain broken" <<<"$o" \
  && pass "forgery: a key file's run_start made to say a TPM held it, re-chained, fails on its signature" \
  || flunk "forgery (file -> tpm2): $(grep -m2 -iE 'FAIL|PROBLEM' <<<"$o")"

if [ $HAVE_P11 = 1 ]; then
    export SOFTHSM2_CONF="$T/softhsm2.conf"
    mkdir -p "$T/tokens"
    printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\n' "$T" > "$SOFTHSM2_CONF"
    softhsm2-util --init-token --free --label varek-v1490 --pin 123456 --so-pin 12345678 > /dev/null
    pkcs11-tool --module "$SOFTHSM_SO" --login --pin 123456 --keypairgen --key-type EC:secp384r1 \
        --label varek-sign --id 01 > /dev/null 2>&1
    URI="pkcs11:token=varek-v1490;object=varek-sign"
    P11PUB="$(PKCS11_PROVIDER_MODULE="$SOFTHSM_SO" openssl pkey -provider pkcs11 -provider default \
                -in "$URI;type=public" -pubin -pubout -outform DER 2>/dev/null | pub_hex)"
    [ ${#P11PUB} = 194 ] && pass "a P-384 key made in the SoftHSM2 token; its public key read from the token" \
      || flunk "SoftHSM2 key setup ($P11PUB)"

    o="$("$T/kl" pkcs11 "$URI" "$SOFTHSM_SO" "$T/keys/pin")"
    grep -q "sign=ok verify=ok" <<<"$o" && grep -q "pub=$P11PUB" <<<"$o" && grep -q "store=1" <<<"$o" \
      && pass "varek_fips.c: the token's key loads (store pkcs11), signs, verifies under its public key alone" \
      || flunk "keyload pkcs11: $o"
    grep -q "private=not readable" <<<"$o" && pass "... its private scalar can't be read" || flunk "pkcs11 private: $o"
    grep -q "token label=varek-v1490 manufacturer=SoftHSM project" <<<"$o" && pass "... the token told apart: $(grep -o 'label=.*' <<<"$o")" \
      || flunk "pkcs11 token info: $o"
    echo 999999 > "$T/keys/badpin"; chmod 600 "$T/keys/badpin"
    o="$("$T/kl" pkcs11 "$URI" "$SOFTHSM_SO" "$T/keys/badpin")"
    grep -q "refused: no private key on a token matches the URI, or the PIN is wrong" <<<"$o" \
      && pass "varek_fips.c: the wrong PIN is refused" || flunk "keyload wrong PIN: $o"
    o="$(timeout 20 "$T/kl" pkcs11 "$URI" "$SOFTHSM_SO" < /dev/null)"
    grep -q "refused: a PKCS#11 key needs its token's PIN" <<<"$o" && pass "varek_fips.c: no PIN is refused (never asked for on a terminal)" \
      || flunk "keyload no PIN: $o"
    pkcs11-tool --module "$SOFTHSM_SO" --login --pin 123456 --keypairgen --key-type EC:secp384r1 \
        --label varek-sign2 --id 02 > /dev/null 2>&1
    pkcs11-tool --module "$SOFTHSM_SO" --login --pin 123456 --keypairgen --key-type EC:prime256v1 \
        --label varek-p256 --id 03 > /dev/null 2>&1
    o="$("$T/kl" pkcs11 "pkcs11:token=varek-v1490;type=private" "$SOFTHSM_SO" "$T/keys/pin")"
    grep -q "refused: 3 private keys match the URI" <<<"$o" && pass "varek_fips.c: a URI that matches several keys is refused" \
      || flunk "keyload ambiguous: $o"
    o="$("$T/kl" pkcs11 "pkcs11:token=varek-v1490;object=varek-p256" "$SOFTHSM_SO" "$T/keys/pin")"
    grep -q "refused: the device's key is not on curve P-384" <<<"$o" && pass "varek_fips.c: a P-256 key on the token is refused" \
      || flunk "keyload P-256: $o"
    o="$("$T/kl-def" --no-init pkcs11 "$URI" "$SOFTHSM_SO" "$T/keys/pin")"
    grep -q "refused: this Defense build signs only with a key its FIPS 140-3 validated module holds; a PKCS#11 key" <<<"$o" \
      && pass "the Defense build's loader refuses a PKCS#11 key (A7)" || flunk "Defense pkcs11: $o"

    Q="?module-path=$SOFTHSM_SO&pin-source=file:$T/keys/pin"
    run_signed "$T/v-p11" --sign-key "$URI$Q" --require-hardware-key
    rs="$(start_json "$T/v-p11")"
    psha="$(sha256sum "$MODDIR/pkcs11.so" | cut -d' ' -f1)"; tsha="$(sha256sum "$SOFTHSM_SO" | cut -d' ' -f1)"
    grep -q "\"log_pubkey\":\"$P11PUB\"" <<<"$rs" && grep -q '"sign_key":{"store":"pkcs11"' <<<"$rs" \
      && pass "the Warden: a run signed by the token's key (run_start's log_pubkey is the token's)" \
      || flunk "Warden pkcs11 run: $(grep -m2 'warden\]' "$T/v-p11")"
    grep -q "\"provider_module_sha256\":\"$psha\"" <<<"$rs" && grep -q "\"token_module_sha256\":\"$tsha\"" <<<"$rs" \
      && pass "... run_start names pkcs11.so and the token's module, with their SHA-256" || flunk "pkcs11 module hashes: $rs"
    grep -q '"token":{"label":"varek-v1490","manufacturer":"SoftHSM project","model":"SoftHSM v2","serial":"' <<<"$rs" \
      && grep -q '"hardware_required":true' <<<"$rs" && pass "... and the token, and that a hardware key was required" \
      || flunk "pkcs11 token in run_start: $rs"
    o="$(audit "$T/v-p11" "$P11PUB" --require-hardware-key)"
    grep -q "varek_audit: PASS" <<<"$o" && grep -q "integrity: signed" <<<"$o" && grep -q "signing key: held in a PKCS#11 token (varek-v1490" <<<"$o" \
      && pass "... audit --require-hardware-key PASS, signed, checkpoints and all" \
      || { flunk "audit pkcs11"; grep -E 'PROBLEM|FAIL|integrity' <<<"$o" | head -3; }
    ! grep -q "123456" "$T/v-p11" && pass "... the PIN is nowhere in the stream" || flunk "the PIN is in the stream"

    refused "pin-value= in the URI" "a PIN in the URI (pin-value=)" --sign-key "$URI?module-path=$SOFTHSM_SO&pin-value=123456"
    refused "a URI without module-path" "must name the token's module (module-path=" --sign-key "$URI?pin-source=file:$T/keys/pin"
    refused "module-name in place of module-path" "name the token's module by its path" --sign-key "$URI?module-name=softhsm2&pin-source=file:$T/keys/pin"
    refused "the PIN named twice" "the PIN is named twice" --sign-key "$URI$Q" --sign-key-pin "$T/keys/pin"
    refused "the wrong PIN" "or the PIN is wrong" --sign-key "$URI?module-path=$SOFTHSM_SO&pin-source=file:$T/keys/badpin"
    cp "$T/keys/pin" "$T/open/pin"; chmod 600 "$T/open/pin"
    refused "a PIN file the agent may open" "the policy would let the agent open the signing key's PIN file" \
        --sign-key "$URI?module-path=$SOFTHSM_SO&pin-source=file:$T/open/pin"
    cp "$T/keys/pin" "$T/keys/pin644"; chmod 644 "$T/keys/pin644"
    refused "a PIN file others can read" "a group or other user can read or write it" \
        --sign-key "$URI?module-path=$SOFTHSM_SO&pin-source=file:$T/keys/pin644"
    mkdir -p "$T/mods"; chmod 777 "$T/mods"; cp "$SOFTHSM_SO" "$T/mods/libsofthsm2.so"
    refused "a token module in a directory others can write" "must be root's and writable by no group or other user" \
        --sign-key "$URI?module-path=$T/mods/libsofthsm2.so&pin-source=file:$T/keys/pin"
    refused "a URI with a space" "not printable ASCII" --sign-key "pkcs11:token=varek v1490?module-path=$SOFTHSM_SO"
else
    skip "the PKCS#11 parts (need softhsm2, opensc and pkcs11-provider)"
fi

if [ $HAVE_TPM = 1 ]; then
    PORT=$((23000 + RANDOM % 2000))
    mkdir -p "$T/tpm"
    swtpm socket --tpmstate dir="$T/tpm" --tpm2 --server type=tcp,port=$PORT,bindaddr=127.0.0.1 \
        --ctrl type=tcp,port=$((PORT + 1)),bindaddr=127.0.0.1 --flags not-need-init,startup-clear \
        --daemon --pid file="$T/swtpm.pid" > /dev/null 2>&1 && SWTPM_PID="$(cat "$T/swtpm.pid")"
    export TPM2OPENSSL_TCTI="swtpm:host=127.0.0.1,port=$PORT" TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$PORT"
    # swtpm has no resource manager: the objects each process loads stay in
    # the TPM after it exits, so they are flushed between steps (a host's
    # /dev/tpmrm0 does this itself).
    flush() { tpm2_flushcontext -t > /dev/null 2>&1; tpm2_flushcontext -l > /dev/null 2>&1; tpm2_flushcontext -s > /dev/null 2>&1; }
    gen() { openssl genpkey -provider tpm2 -provider default -algorithm EC -pkeyopt group:P-384 "$@" 2>/dev/null; flush; }
    gen -out "$T/keys/tpm.key"
    gen -pkeyopt user-auth:s3cret -out "$T/keys/tpm-auth.key"
    chmod 600 "$T/keys/tpm.key" "$T/keys/tpm-auth.key"
    printf s3cret > "$T/keys/auth"; chmod 600 "$T/keys/auth"
    TPMPUB="$(openssl pkey -provider tpm2 -provider default -in "$T/keys/tpm.key" -pubout -outform DER 2>/dev/null | pub_hex)"; flush
    [ ${#TPMPUB} = 194 ] && head -1 "$T/keys/tpm.key" | grep -q "BEGIN TSS2 PRIVATE KEY" \
      && pass "P-384 keys made in the TPM (swtpm); TSS2 key files; the public key read through the TPM" \
      || flunk "swtpm key setup ($TPMPUB)"

    o="$("$T/kl" tss2 "$T/keys/tpm.key")"; flush
    grep -q "sign=ok verify=ok" <<<"$o" && grep -q "pub=$TPMPUB" <<<"$o" && grep -q "store=2" <<<"$o" \
      && pass "varek_fips.c: the TPM key loads (store tpm2), signs, verifies under its public key alone" || flunk "keyload tss2: $o"
    grep -q "private=not readable" <<<"$o" && pass "... its private scalar can't be read (the file holds the key wrapped by the TPM)" \
      || flunk "tss2 private: $o"
    o="$("$T/kl" tss2 "$T/keys/tpm-auth.key" "$T/keys/auth")"; flush
    grep -q "sign=ok verify=ok" <<<"$o" && pass "varek_fips.c: a TPM key with an auth value, given it, signs" || flunk "keyload tss2 auth: $o"
    o="$("$T/kl" tss2 "$T/keys/tpm-auth.key" "$T/keys/badpin" 2>/dev/null)"; flush
    grep -q "refused: the device did not sign a test message" <<<"$o" && pass "varek_fips.c: the wrong auth value is refused at load (a test signature)" \
      || flunk "keyload wrong auth: $o"
    o="$("$T/kl" tss2 "$T/keys/tpm-auth.key" 2>/dev/null)"; flush
    grep -q "^refused:" <<<"$o" && pass "varek_fips.c: no auth value for a key that needs one is refused" || flunk "keyload no auth: $o"
    o="$("$T/kl-def" --no-init tss2 "$T/keys/tpm.key")"
    grep -q "refused: this Defense build signs only with a key its FIPS 140-3 validated module holds; a TPM key" <<<"$o" \
      && pass "the Defense build's loader refuses a TPM key (A7)" || flunk "Defense tss2: $o"

    run_signed "$T/v-tpm" --sign-key "$T/keys/tpm.key" --require-hardware-key; flush
    rs="$(start_json "$T/v-tpm")"
    tsha="$(sha256sum "$MODDIR/tpm2.so" | cut -d' ' -f1)"
    grep -q "\"log_pubkey\":\"$TPMPUB\"" <<<"$rs" && grep -q "\"sign_key\":{\"store\":\"tpm2\",\"provider_module\":\"[^\"]*tpm2.so\",\"provider_module_sha256\":\"$tsha\",\"tcti\":\"swtpm:host=127.0.0.1,port=$PORT\",\"hardware_required\":true}" <<<"$rs" \
      && pass "the Warden: a run signed by the TPM key; run_start names tpm2.so with its SHA-256, and the TCTI" \
      || flunk "Warden tpm2 run: $(grep -o '"sign_key":{[^}]*}' <<<"$rs") $(grep -m2 'warden\]' "$T/v-tpm")"
    o="$(audit "$T/v-tpm" "$TPMPUB" --require-hardware-key)"
    grep -q "varek_audit: PASS" <<<"$o" && grep -q "signing key: held in a TPM, TCTI swtpm" <<<"$o" \
      && pass "... audit --require-hardware-key PASS" || { flunk "audit tpm2"; grep -E 'PROBLEM|FAIL' <<<"$o" | head -3; }
    run_signed "$T/v-tpma" --sign-key "$T/keys/tpm-auth.key" --sign-key-pin "$T/keys/auth"; flush
    grep -q '"sign_key":{"store":"tpm2"' "$T/v-tpma" && ! grep -q s3cret "$T/v-tpma" \
      && pass "the Warden: a TPM key with its auth value from --sign-key-pin (not in the stream)" || flunk "Warden tpm2 auth"
    refused "the wrong auth value" "the device did not sign a test message" --sign-key "$T/keys/tpm-auth.key" --sign-key-pin "$T/keys/badpin"; flush
    cp "$T/keys/tpm.key" "$T/open/tpm.key"; chmod 600 "$T/open/tpm.key"
    refused "a TPM key file the agent may open" "the policy would let the agent open the signing key" --sign-key "$T/open/tpm.key"; flush

    python3 - "$T/v-tpm" "$T/v-tpm-forged" <<'EOF'
import sys
src, dst = sys.argv[1:]
t = open(src).read()
i = t.index('"tcti":"swtpm:')
open(dst, "w").write(t[:i] + '"tcti":"device:/dev/tpmrm0' + t[t.index('"', i + 8):])
EOF
    python3 "$HERE/tests/log_rechain.py" "$T/v-tpm-forged" > "$T/v-tpm-forged-rc" 2>/dev/null
    o="$(audit "$T/v-tpm-forged-rc" "$TPMPUB")"
    grep -q "varek_audit: FAIL" <<<"$o" && grep -qi "signature" <<<"$o" && ! grep -qi "hash chain broken" <<<"$o" \
      && pass "forgery: a TPM run's TCTI changed and the stream re-chained fails on run_start's signature" \
      || flunk "forgery (tcti): $(grep -m2 -iE 'FAIL|PROBLEM' <<<"$o")"
    # ... and re-signed with a key file of the forger's own: the pinned TPM key refuses it.
    if python3 -c "import cryptography" 2> /dev/null; then
        python3 "$HERE/tests/log_rechain.py" --resign "$T/keys/file.key" "$T/v-tpm" > "$T/v-tpm-resigned" 2>/dev/null
        o="$(audit "$T/v-tpm-resigned" "$TPMPUB" --require-hardware-key)"
        grep -q "varek_audit: FAIL" <<<"$o" && pass "forgery: a TPM run re-signed with another key fails under the TPM's pinned key" \
          || flunk "forgery (re-signed): $(grep -m2 -iE 'FAIL|PROBLEM' <<<"$o")"
    else
        skip "forgery by re-signing (needs the Python cryptography package)"
    fi
else
    skip "the TPM parts (need swtpm, tpm2-tools and tpm2-openssl)"
fi

echo
if [ "$fail" -eq 0 ]; then echo "test_v1490: PASS"; else echo "test_v1490: FAIL"; fi
exit "$fail"
