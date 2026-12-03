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
#   2. Signing off the decision path (step 2, A5 and A6): with a device key
#      the Warden's signing thread signs each checkpoint, and the signature
#      follows in a checkpoint_sig record of its own.
#      - A key file's checkpoints are signed inline, as in v1.48.0.
#      - A token's key and a TPM key: run_start says checkpoint_sig
#        separate; each checkpoint is followed, in order, by one
#        checkpoint_sig naming it; the audit verifies each under the
#        device's public key; the anchor holds each checkpoint once signed;
#        the OCSF and CycloneDX exporters read the pairs.
#      - Forgeries, each re-chained: a checkpoint_sig removed (the last, the
#        first), its signature taken from another, two swapped, one moved
#        after run_end, run_start no longer saying separate, the stream
#        re-signed with another key.
#      - A6: the TPM stopped mid-run: the Warden stops, its last record an
#        unsigned sign_error with the provider's reason; the agent does not
#        run on; the audit fails the run, naming the device's failure; the
#        TPM software stack's own lines stay out of the stream.
#      - A6 at run_end: the TPM stopped after the run's last checkpoint
#        was signed: run_end is left out, and the stream ends with its
#        sign_error, which the audit fails.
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

echo "== 2. signing off the decision path =="
# pairs STREAM: "ok" if run_start says checkpoint_sig separate and every
# checkpoint is unsigned and followed, in order, by one checkpoint_sig naming
# it; else what is wrong. Also prints the number of checkpoints.
pairs() { python3 - "$1" <<'EOF'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
rs = recs[0]
if rs.get("checkpoint_sig") != "separate":
    print("run_start does not say checkpoint_sig separate"); sys.exit()
waiting, n, bad = [], 0, []
for r in recs:
    if r.get("event") == "checkpoint":
        n += 1
        if "sig" in r: bad.append("a checkpoint signed inline")
        waiting.append((r["records"], r["chain"]))
    elif r.get("event") == "checkpoint_sig":
        if not waiting or (r["of_records"], r["of_chain"]) != waiting[0]: bad.append("a checkpoint_sig out of order")
        else: waiting.pop(0)
    elif r.get("event") == "run_end" and waiting:
        bad.append("run_end before every checkpoint_sig")
print(("ok" if not bad and not waiting and n >= 2 else "; ".join(bad) or "unpaired"), n)
EOF
}
# the anchor's lines of a run: "N S", how many, and how many carry a signature
anchored() { python3 -c '
import json, sys
ls = [json.loads(l) for l in open(sys.argv[1])]
ls = [l for l in ls if l.get("event") == "checkpoint"]
print(len(ls), sum(1 for l in ls if l.get("sig")))' "$1"; }
grep -q '"event":"checkpoint_sig"' "$T/v-file" || ! grep -q '"checkpoint_sig":"separate"' "$T/v-file" \
  && [ "$(grep -c '"event":"checkpoint",.*"sig":"' "$T/v-file")" -ge 2 ] \
  && pass "a key file: each checkpoint signed inline, as in v1.48.0 (no checkpoint_sig)" || flunk "key file checkpoints: $(grep -c checkpoint "$T/v-file")"

if [ $HAVE_P11 = 1 ]; then
    : > "$T/anchor-p11"
    timeout 60 "$HERE/warden" "$T/p.txt" --sign-key "$URI$Q" --checkpoint-every 2 --anchor "$T/anchor-p11" \
        -- /bin/cat "$T/d/f1" "$T/d/f2" "$T/d/f3" "$T/d/f4" "$T/d/f5" > /dev/null 2> "$T/s-p11"
    read -r pr pn <<<"$(pairs "$T/s-p11")"
    [ "$pr" = ok ] && pass "a token's key: run_start says checkpoint_sig separate; each of $pn checkpoints written unsigned, its signature in the checkpoint_sig after it, in order" \
      || flunk "pkcs11 pairing: $pr $pn"
    ! grep -q 'cannot start the signing thread' "$T/s-p11" && pass "... signed by the Warden's signing thread (it started)" \
      || flunk "the signing thread did not start: $(grep -m1 'signing thread' "$T/s-p11")"
    o="$(audit "$T/s-p11" "$P11PUB" --anchor "$T/anchor-p11")"
    grep -q "varek_audit: PASS" <<<"$o" && grep -q "integrity: signed, anchored" <<<"$o" \
      && pass "... audit PASS: every checkpoint_sig verifies under the token's public key, and the anchor holds each" \
      || { flunk "audit pkcs11 separate"; grep -E 'PROBLEM|FAIL|integrity' <<<"$o" | head -3; }
    read -r an as <<<"$(anchored "$T/anchor-p11")"
    [ "$an" = "$pn" ] && [ "$as" = "$pn" ] && pass "... the anchor's $an checkpoint lines each carry the signature (anchored once signed)" \
      || flunk "anchor lines: $an, signed $as, checkpoints $pn"

    # Forgeries, each re-chained as the log's holder can: only the signatures stand in the way.
    forge() {    # NAME EXPECTED-TEXT PYTHON-EDIT (on the list of lines L)
        local name="$1" want="$2" edit="$3"
        python3 - "$T/s-p11" "$T/f-$$" "$edit" <<'EOF'
import sys
src, dst, edit = sys.argv[1:]
L = open(src).read().split("\n")
idx = lambda ev: [i for i, l in enumerate(L) if '"event":"%s"' % ev in l]
exec(edit)
open(dst, "w").write("\n".join(L))
EOF
        python3 "$HERE/tests/log_rechain.py" "$T/f-$$" > "$T/f-$$-rc" 2>/dev/null
        local o; o="$(audit "$T/f-$$-rc" "$P11PUB")"
        grep -q "varek_audit: FAIL" <<<"$o" && grep -qF -- "$want" <<<"$o" && ! grep -qi "hash chain broken" <<<"$o" \
          && pass "forgery: $name, re-chained, fails ($want)" || flunk "forgery ($name): $(grep -m2 -E 'FAIL|PROBLEM|refus' <<<"$o")"
    }
    forge "the last checkpoint_sig removed" "record is not signed (no checkpoint_sig follows it)" 'del L[idx("checkpoint_sig")[-1]]'
    forge "the first checkpoint_sig removed" "checkpoint_sig names no checkpoint waiting for its signature" 'del L[idx("checkpoint_sig")[0]]'
    forge "a checkpoint_sig's signature taken from another" "signature does not verify" '
import re
a, b = idx("checkpoint_sig")[:2]
sb = re.search(r"\"signature\":\"[0-9a-f]+\"", L[b]).group(0)
L[a] = re.sub(r"\"signature\":\"[0-9a-f]+\"", sb, L[a])'
    forge "two checkpoint_sigs swapped" "checkpoint_sig names no checkpoint waiting for its signature" '
a, b = idx("checkpoint_sig")[:2]
L[a], L[b] = L[b], L[a]'
    forge "run_start no longer saying checkpoint_sig separate" "checkpoint_sig in a stream whose run_start does not say" '
i = idx("run_start")[0]
L[i] = L[i].replace("\"checkpoint_sig\":\"separate\",", "")'
    forge "the last checkpoint_sig moved after run_end" "record after run_end" '
moved = L.pop(idx("checkpoint_sig")[-1])
L.insert(idx("run_end")[0] + 1, moved)'
    if python3 -c "import cryptography" 2> /dev/null; then
        python3 "$HERE/tests/log_rechain.py" --resign "$T/keys/file.key" "$T/s-p11" > "$T/s-p11-resigned" 2>/dev/null
        o="$(audit "$T/s-p11-resigned" "$P11PUB")"
        grep -q "varek_audit: FAIL" <<<"$o" && grep -q "not by the pinned key" <<<"$o" \
          && pass "forgery: the stream re-signed with another key, each checkpoint_sig with it, fails under the token's pinned key" \
          || flunk "forgery (re-signed separate): $(grep -m2 -iE 'FAIL|PROBLEM' <<<"$o")"
        o="$(audit "$T/s-p11-resigned" "$(cat "$T/keys/file.key.pub")")"
        grep -q "varek_audit: PASS" <<<"$o" && pass "... (and passes under the forger's own key: the re-signing itself is sound)" \
          || flunk "re-signed separate stream under the forger's key: $(grep -m2 -iE 'FAIL|PROBLEM' <<<"$o")"
    else
        skip "forgery by re-signing (needs the Python cryptography package)"
    fi
    # The exporters read the pairs as the audit does.
    if python3 "$HERE/tools/varek_ocsf.py" --log "$T/s-p11" --policy "$T/p.txt" --checker "$HERE/tools/vdp_cert_check" \
           --pubkey "$P11PUB" --anchor "$T/anchor-p11" > "$T/s-p11.ocsf" 2> "$T/s-p11.ocsf.err"; then
        python3 -c '
import json, sys
ev = [json.loads(l)["unmapped"]["varek"] for l in open(sys.argv[1])]
cs = [e for e in ev if e.get("event") == "checkpoint_sig"]
ck = [e for e in ev if e.get("event") == "checkpoint"]
sys.exit(0 if cs and len(cs) == len(ck) and all(e["checkpoint"]["signed"] == "in its checkpoint_sig record" for e in ck) else 1)' "$T/s-p11.ocsf" \
          && pass "OCSF: the stream verified under --pubkey; each checkpoint_sig an event, each checkpoint saying its signature follows" \
          || flunk "OCSF checkpoint_sig events"
    else
        flunk "OCSF export of a stream signed separately: $(tail -2 "$T/s-p11.ocsf.err")"
    fi
    python3 "$HERE/tools/varek_cyclonedx.py" --log "$T/s-p11" --pubkey "$P11PUB" > /dev/null 2> "$T/s-p11.cdx.err" \
      && pass "CycloneDX: the BOM's stream check passes on it under --pubkey" || flunk "CycloneDX: $(tail -1 "$T/s-p11.cdx.err")"
else
    skip "section 2 with a PKCS#11 key (needs softhsm2, opensc and pkcs11-provider)"
fi

if [ $HAVE_TPM = 1 ]; then
    : > "$T/anchor-tpm"
    timeout 60 "$HERE/warden" "$T/p.txt" --sign-key "$T/keys/tpm.key" --checkpoint-every 2 --anchor "$T/anchor-tpm" \
        -- /bin/cat "$T/d/f1" "$T/d/f2" "$T/d/f3" "$T/d/f4" "$T/d/f5" > /dev/null 2> "$T/s-tpm"; flush
    read -r pr pn <<<"$(pairs "$T/s-tpm")"
    o="$(audit "$T/s-tpm" "$TPMPUB" --anchor "$T/anchor-tpm")"
    [ "$pr" = ok ] && grep -q "varek_audit: PASS" <<<"$o" && grep -q "integrity: signed, anchored" <<<"$o" \
      && pass "a TPM key: $pn checkpoints signed by the thread, each in its checkpoint_sig; audit PASS, signed and anchored" \
      || { flunk "tpm2 separate: $pr $pn"; grep -E 'PROBLEM|FAIL|integrity' <<<"$o" | head -3; }

    # A6: the TPM lost mid-run. The agent reads a file again and again until
    # the Warden stops; the emulator is stopped once the stream holds a
    # signed checkpoint.
    timeout 60 "$HERE/warden" "$T/p.txt" --sign-key "$T/keys/tpm.key" --checkpoint-every 2 \
        -- /bin/bash -c "while :; do read -r x < $T/d/f1; done" > /dev/null 2> "$T/s-lost" &
    WP=$!
    for i in $(seq 100); do grep -q '"event":"checkpoint_sig"' "$T/s-lost" 2>/dev/null && break; sleep 0.1; done
    kill "$SWTPM_PID" 2>/dev/null; SWTPM_PID=""
    wait "$WP"; rc=$?
    last="$(grep '^{' "$T/s-lost" | tail -1)"
    if [ $rc -ne 0 ] && [ $rc -ne 124 ] && grep -q '"event":"sign_error"' <<<"$last" && grep -q '"signing":"checkpoint"' <<<"$last" \
       && grep -q '"store":"tpm2"' <<<"$last" && grep -q '"error":"[^"]' <<<"$last" && ! grep -q '"event":"run_end"' "$T/s-lost"; then
        pass "A6: the TPM stopped mid-run; the Warden stopped (exit $rc), its last record an unsigned sign_error saying why: $(grep -o '"error":"[^"]*"' <<<"$last")"
    else
        flunk "A6 (rc $rc): $(cut -c1-200 <<<"$last")"
    fi
    grep -q 'could not sign the checkpoint after' "$T/s-lost" && pass "... and says so on its status line" || flunk "A6 status line"
    ! grep -q 'ERROR:esys\|WARNING:tcti' "$T/s-lost" \
      && pass "... the TPM software stack's own error lines kept out of the verdict stream (TSS2_LOG)" || flunk "TSS lines in the stream"
    ! pgrep -f "read -r x < $T/d/f1" > /dev/null && pass "... the agent did not run on" || { flunk "A6: the agent still runs"; pkill -f "read -r x < $T/d/f1"; }
    o="$(audit "$T/s-lost" "$TPMPUB" --allow-incomplete)"
    grep -q "varek_audit: FAIL" <<<"$o" && grep -q "the Warden stopped: the signing key (tpm2) could not sign the checkpoint after" <<<"$o" \
      && pass "... the audit FAILs it, naming the device's failure" || flunk "A6 audit: $(grep -m2 -E 'FAIL|PROBLEM' <<<"$o")"

    # A6 at run_end: the TPM stops once every checkpoint of the run is
    # signed, and the agent then exits, so the next signature is run_end's.
    # As nothing may follow run_end, it is left out: the stream ends with the
    # sign_error. (The agent waits on its stdin, which makes no decision.)
    swtpm socket --tpmstate dir="$T/tpm" --tpm2 --server type=tcp,port=$PORT,bindaddr=127.0.0.1 \
        --ctrl type=tcp,port=$((PORT + 1)),bindaddr=127.0.0.1 --flags not-need-init,startup-clear \
        --daemon --pid file="$T/swtpm.pid" > /dev/null 2>&1 && SWTPM_PID="$(cat "$T/swtpm.pid")"
    # Each stop without a TPM2_Shutdown, and each wrong auth value above,
    # counts as a dictionary-attack failure; the emulator's small allowance
    # is spent by now, so its lockout is reset (the lockout auth is empty).
    tpm2_dictionarylockout --clear-lockout > /dev/null 2>&1
    flush
    mkfifo "$T/in"; exec 7<>"$T/in"
    timeout 60 "$HERE/warden" "$T/p.txt" --sign-key "$T/keys/tpm.key" --checkpoint-every 2 \
        -- /bin/bash -c "read -r x < $T/d/f1; read -r x < $T/d/f2; read -r y" < "$T/in" > /dev/null 2> "$T/s-end" &
    WP=$!
    ready() { python3 - "$T/s-end" <<'EOF'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
f2 = any(str(r.get("target", "")).endswith("/d/f2") for r in recs)
ck = sum(r.get("event") == "checkpoint" for r in recs)
cs = sum(r.get("event") == "checkpoint_sig" for r in recs)
sys.exit(0 if f2 and ck and cs == ck else 1)
EOF
    }
    for i in $(seq 150); do ready && break; sleep 0.1; done
    if ready; then
        kill "$SWTPM_PID" 2>/dev/null; SWTPM_PID=""
        echo go >&7
        wait "$WP"; rc=$?
        last="$(grep '^{' "$T/s-end" | tail -1)"
        [ $rc -ne 0 ] && [ $rc -ne 124 ] && grep -q '"event":"sign_error"' <<<"$last" && grep -q '"signing":"run_end"' <<<"$last" \
           && ! grep -q '"event":"run_end"' "$T/s-end" \
          && pass "A6 at run_end: the TPM stopped before run_end was signed; run_end is left out, the stream ends with its sign_error (exit $rc)" \
          || flunk "A6 at run_end (rc $rc): $(cut -c1-200 <<<"$last")"
        o="$(audit "$T/s-end" "$TPMPUB" --allow-incomplete)"
        grep -q "varek_audit: FAIL" <<<"$o" && grep -q "could not sign the run_end after" <<<"$o" \
          && pass "... the audit FAILs it, naming the device's failure" || flunk "A6 at run_end, audit: $(grep -m2 -E 'FAIL|PROBLEM|refus' <<<"$o")"
    else
        flunk "A6 at run_end: the run's checkpoints were not all signed in time: $(grep -c '^{' "$T/s-end") records"
        echo go >&7; wait "$WP"
    fi
    exec 7>&-
else
    skip "section 2 with a TPM key (needs swtpm, tpm2-tools and tpm2-openssl)"
fi

echo
if [ "$fail" -eq 0 ]; then echo "test_v1490: PASS"; else echo "test_v1490: FAIL"; fi
exit "$fail"
