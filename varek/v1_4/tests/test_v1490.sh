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
#        the OCSF and CycloneDX exporters read the pairs. (Step 5:) the OCSF
#        run_start event names the token, and SecOps' varek_sign_key_store,
#        Sentinel's SignKeyStore and Splunk's event carry it.
#      - Forgeries, each re-chained: a checkpoint_sig removed (the last, the
#        first), its signature taken from another, two swapped, one moved
#        after run_end, run_start no longer saying separate, the stream
#        re-signed with another key.
#      - A device slower than the run (the TPM, with a checkpoint every 2
#        decisions): the queue of 256 fills, and each checkpoint is still
#        signed over its own chain value; the audit passes, anchored.
#      - A6: the TPM stopped mid-run: the Warden stops, its last record an
#        unsigned sign_error with the provider's reason; the agent does not
#        run on; the audit fails the run, naming the device's failure; the
#        TPM software stack's own lines stay out of the stream.
#      - A6 at run_end: the TPM stopped after the run's last checkpoint
#        was signed: run_end is left out, and the stream ends with its
#        sign_error, which the audit fails.
#   3. Keys made in the device, and key hand-overs (step 3, A8 and A9).
#      - varek_keygen --pkcs11 makes a key on the token (never extractable,
#        made there) and --tpm2 in the TPM (with or without an auth value);
#        the Warden signs with each, and the audit passes under its public
#        key. Refused: a second key of the same name, a URI naming no key,
#        pin-value=, a PIN file others can read, overwriting a key file.
#      - varek_keygen --rotate: key file -> token -> TPM; the Warden's
#        --key-handover puts the hand-over in run_start; the audit with the
#        first key and --key-chain passes, and without it fails. The Warden
#        refuses a hand-over to another key, one changed after signing, one
#        dated after now, and --key-handover without --sign-key.
#      - The plan's forgeries, each failing the audit: a hand-over not
#        signed by the old key; one not signed by the new key; one made
#        after the run; a stream signed by a key no chain reaches.
#      - The varek command: `varek init --sign-key` (a token's key, made with
#        --make-key, and --require-hardware-key, refused without a key in a
#        device), `varek run`, `varek key rotate --to tpm2` (without a TPM,
#        a second key on the token; with neither, a key file) and `varek audit`,
#        which pins the first key and follows the hand-over; the run before
#        the hand-over still audits.
#   4. The other keys (step 4a, A10).
#      - varek_keygen --sign grant with the token's key, the TPM's (with its
#        auth value) and a key file: each verifies under its public key;
#        --pin with a key file and the wrong PIN refused.
#      - `varek plan approve --key pkcs11:...`: the plan signed on the token
#        runs under --require-approved-plan, run_start names the key, and the
#        audit verifies it. An approver who is not root signs with a TPM key
#        and an auth value file of their own; one others can read refused.
#      - The evidence: varek_cyclonedx --sign-key signs with the token's and
#        the TPM's key, verified under each and not another; varek_keygen
#        --sign-json signs only a JSON object.
#      - The exporters under a key chain: varek_cyclonedx and varek_ocsf with
#        --pubkey FIRST --key-chain DIR export the stream signed after two
#        hand-overs; without the chain, or with its last hand-over missing,
#        refused. `varek export` signs with the key in use after the
#        hand-over, for that run and the one before it.
#   5. The node agent's key in a device (step 4b, A10).
#      - --node-key pkcs11:URI with --node-key-pub, and --node-key TPM-KEY
#        with --node-key-pin: the device's public key written and announced
#        to the anchor; the wrong PIN or auth value, and no PIN, refused at
#        the start. A key file is refused under --require-hardware-key and
#        with --node-key-pin, and none is made under --require-hardware-key.
#      - A container under the node agent (runc, as test_v1340's): its
#        stream signed by the token's key, and by the TPM's, each loaded by
#        its own supervisor; audit --require-hardware-key PASS.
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
# The TPM emulator left running is stopped on its control port first: where
# AppArmor confines swtpm, a signal from root is refused (see tpm_stop).
cleanup() {
    if [ -n "$SWTPM_PID" ]; then
        command -v swtpm_ioctl > /dev/null && swtpm_ioctl --tcp 127.0.0.1:$((PORT + 1)) -s > /dev/null 2>&1
        kill "$SWTPM_PID" 2>/dev/null
    fi
    rm -rf "$T"
}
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
    # The emulator, started and stopped. Its pid is read once its pid file
    # is written, and a stop waits until it has exited: A6 needs the TPM gone,
    # and a pid not known is said, not passed over (a TPM still answering
    # would let the Warden sign on).
    # What answers on the emulator's port: its process, as ss sees it.
    tpm_port() { ss -ltnpH "sport = :$PORT" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1; }
    tpm_start() {
        : > "$T/swtpm.pid"
        swtpm socket --tpmstate dir="$T/tpm" --tpm2 --server type=tcp,port=$PORT,bindaddr=127.0.0.1 \
            --ctrl type=tcp,port=$((PORT + 1)),bindaddr=127.0.0.1 --flags not-need-init,startup-clear \
            --daemon --pid file="$T/swtpm.pid" > /dev/null 2> "$T/swtpm.err" \
          || { flunk "the TPM emulator did not start: $(tail -1 "$T/swtpm.err"); port $PORT: $(tpm_port)"; return 1; }
        for i in $(seq 50); do [ -s "$T/swtpm.pid" ] && break; sleep 0.1; done
        SWTPM_PID="$(cat "$T/swtpm.pid")"
        [ -n "$SWTPM_PID" ] || { flunk "the TPM emulator wrote no pid file: $(tail -1 "$T/swtpm.err")"; return 1; }
    }
    # A stop is asked of the emulator itself, on its control port
    # (swtpm_ioctl -s): Ubuntu's AppArmor profile for swtpm, where it is
    # enforced, refuses root's signals, even SIGKILL, and the emulator then
    # answers on (the EC2 SEV-SNP instance, Dec 5, 2026). A signal is the
    # fallback, without swtpm_ioctl. The stop is checked: the process gone,
    # and nothing answering on the port. If either isn't so, it says what
    # (the stop's own errors, the process's AppArmor confinement, what holds
    # the port).
    tpm_stop() {
        [ -n "$SWTPM_PID" ] || { flunk "the TPM emulator's pid is not known: it cannot be stopped"; return 1; }
        local why="" conf
        conf="$(cat /proc/"$SWTPM_PID"/attr/current 2>/dev/null)"
        if command -v swtpm_ioctl > /dev/null; then
            why="$(swtpm_ioctl --tcp 127.0.0.1:$((PORT + 1)) -s 2>&1)" || why="swtpm_ioctl: ${why:-failed}"
            for i in $(seq 50); do kill -0 "$SWTPM_PID" 2>/dev/null || break; sleep 0.1; done
        fi
        if kill -0 "$SWTPM_PID" 2>/dev/null; then
            why="$why $(kill "$SWTPM_PID" 2>&1)"
            for i in $(seq 50); do kill -0 "$SWTPM_PID" 2>/dev/null || break; sleep 0.1; done
            kill -0 "$SWTPM_PID" 2>/dev/null && { why="$why $(kill -9 "$SWTPM_PID" 2>&1)"; sleep 0.2; }
        fi
        local held; held="$(tpm_port)"
        if kill -0 "$SWTPM_PID" 2>/dev/null || [ -n "$held" ]; then
            flunk "the TPM emulator still answers after its stop (pid $SWTPM_PID${conf:+, confined: $conf}; stop: ${why:-no error}; port $PORT: ${held:-free}; $(pgrep -a swtpm | wc -l) swtpm running)"
            [ -n "$held" ] && kill -9 "${held#pid=}" 2>/dev/null
        fi
        SWTPM_PID=""
    }
    tpm_start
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
        # step 5: run_start's event says where the key is held, and each export carries it
        python3 -c '
import json, sys
sys.path.insert(0, sys.argv[2])
import varek_secops, varek_sentinel, varek_splunk
evs = [json.loads(l) for l in open(sys.argv[1])]
rs = [e for e in evs if e["unmapped"]["varek"].get("event") == "run_start"][0]
sk = rs["unmapped"]["varek"]["sign_key"]
ok = (sk["store"] == "pkcs11" and sk["token"]["label"] == "varek-v1490" and len(sk["token_module_sha256"]) == 64
      and len(sk["provider_module_sha256"]) == 64 and sk["provider_module"].endswith("/pkcs11.so")
      and varek_secops.udm(rs)["additional"]["varek_sign_key_store"] == "pkcs11"
      and varek_sentinel.row(rs)["SignKeyStore"] == "pkcs11"
      and varek_splunk.hec_event(rs)["event"]["unmapped"]["varek"]["sign_key"] == sk
      and all("sign_key" not in e["unmapped"]["varek"] for e in evs if e is not rs))
sys.exit(0 if ok else 1)' "$T/s-p11.ocsf" "$HERE/tools" \
          && pass "OCSF: run_start's event names the token (store pkcs11, its label, each module's SHA-256); SecOps varek_sign_key_store, Sentinel SignKeyStore, Splunk's event carry it" \
          || flunk "OCSF run_start sign_key: $(grep -m1 '"run_start"' "$T/s-p11.ocsf" | head -c 600)"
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

    # A device slower than the run: with a checkpoint every 2 decisions the
    # agent's loop outruns the emulator, the queue of 256 fills, and each
    # checkpoint then waits for room (said once on the status line). Each is
    # still signed over its own chain value, and the run audits, anchored.
    # (Before v1.49.0's tag, a checkpoint queued while the queue was full was
    # signed over the chain value after the checkpoint_sig records written to
    # make room, and the audit refused the stream.)
    : > "$T/anchor-slow"
    timeout 60 "$HERE/warden" "$T/p.txt" --sign-key "$T/keys/tpm.key" --checkpoint-every 2 --anchor "$T/anchor-slow" \
        -- /bin/bash -c "while [ ! -e $T/d/stop ]; do read -r x < $T/d/f1; done" > /dev/null 2> "$T/s-slow" &
    WP=$!
    for i in $(seq 300); do grep -q 'slower than this run' "$T/s-slow" 2>/dev/null && break; sleep 0.1; done
    if grep -q 'slower than this run' "$T/s-slow"; then
        sleep 1                         # more checkpoints queued while it is full
        touch "$T/d/stop"
        wait "$WP"; rc=$?; flush
        read -r pr pn <<<"$(pairs "$T/s-slow")"
        o="$(audit "$T/s-slow" "$TPMPUB" --anchor "$T/anchor-slow")"
        [ $rc = 0 ] && [ "$pr" = ok ] && grep -q "varek_audit: PASS" <<<"$o" && grep -q "integrity: signed, anchored" <<<"$o" \
          && pass "a device slower than the run: the queue filled, $pn checkpoints each signed over its own chain value; audit PASS, signed and anchored" \
          || { flunk "a device slower than the run (rc $rc): $(cut -c1-120 <<<"$pr $pn"); $(grep -m2 -E 'FAIL|PROBLEM' <<<"$o" | cut -c1-200)"; }
    else
        touch "$T/d/stop"; wait "$WP"; flush
        skip "a device slower than the run (the emulator kept up with the agent's loop for 30 s)"
    fi

    # A6: the TPM lost mid-run. The agent reads a file again and again until
    # the Warden stops; the emulator is stopped once the stream holds a
    # signed checkpoint.
    timeout 60 "$HERE/warden" "$T/p.txt" --sign-key "$T/keys/tpm.key" --checkpoint-every 2 \
        -- /bin/bash -c "while :; do read -r x < $T/d/f1; done" > /dev/null 2> "$T/s-lost" &
    WP=$!
    for i in $(seq 100); do grep -q '"event":"checkpoint_sig"' "$T/s-lost" 2>/dev/null && break; sleep 0.1; done
    tpm_stop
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
    tpm_start
    # Each stop without a TPM2_Shutdown, and each wrong auth value above,
    # counts as a dictionary-attack failure; the emulator's small allowance
    # is spent by now, so its lockout is reset (the lockout auth is empty).
    tpm2_dictionarylockout --clear-lockout > /dev/null 2>&1
    flush
    mkfifo "$T/in"; exec 7<>"$T/in"
    # A checkpoint after every record, so none is left to sign at the end:
    # with every 2, an odd count (bash reads the locale's files when LANG is
    # set, as under sudo) leaves the last record for a checkpoint of its own,
    # and that, not run_end, is the signature that fails.
    timeout 60 "$HERE/warden" "$T/p.txt" --sign-key "$T/keys/tpm.key" --checkpoint-every 1 \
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
        tpm_stop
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

echo "== 3. keys made in the device, and key hand-overs =="
KG="$HERE/tools/varek_keygen"
FILEPUB="$(cat "$T/keys/file.key.pub")"
# run_by OUT, then the Warden's key options: a short signed run
run_by() { local out="$1"; shift; run_signed "$out" "$@"; [ -n "${SWTPM_PID:-}" ] && flush; true; }
mkdir -p "$T/chain" "$T/forged"
if [ $HAVE_P11 = 1 ]; then
    PURI="pkcs11:token=varek-v1490;object=varek-made?module-path=$SOFTHSM_SO&pin-source=file:$T/keys/pin"
    o="$("$KG" --pkcs11 "$PURI" "$T/keys/made.pub" 2>&1)"; rc=$?
    MADEPUB="$(cat "$T/keys/made.pub" 2>/dev/null)"
    attrs="$(pkcs11-tool --module "$SOFTHSM_SO" --login --pin 123456 --list-objects --type privkey 2>/dev/null | grep -A4 'label: *varek-made')"
    [ $rc = 0 ] && [ ${#MADEPUB} = 194 ] && grep -q "never extractable" <<<"$attrs" && grep -q "local" <<<"$attrs" \
      && pass "varek_keygen --pkcs11: a P-384 key made on the token (sensitive, never extractable, made there); only its public key written" \
      || flunk "keygen --pkcs11 (rc $rc): $o / $attrs"
    o="$("$KG" --pkcs11 "$PURI" "$T/keys/made2.pub" 2>&1)"
    grep -q "already matches the URI" <<<"$o" && pass "... a second key of the same name refused (the Warden takes a URI one key matches)" || flunk "keygen twice: $o"
    o="$("$KG" --pkcs11 "pkcs11:token=varek-v1490?module-path=$SOFTHSM_SO&pin-source=file:$T/keys/pin" "$T/keys/made3.pub" 2>&1)"
    grep -q "must name the new key (object=NAME)" <<<"$o" && pass "... a URI that names no key refused" || flunk "keygen no object: $o"
    o="$("$KG" --pkcs11 "pkcs11:token=varek-v1490;object=x?module-path=$SOFTHSM_SO&pin-value=123456" "$T/keys/made4.pub" 2>&1)"
    grep -q "pin-value" <<<"$o" && [ ! -e "$T/keys/made4.pub" ] && pass "... pin-value= refused, as by the Warden" || flunk "keygen pin-value: $o"
    chmod 644 "$T/keys/pin"
    o="$("$KG" --pkcs11 "pkcs11:token=varek-v1490;object=y?module-path=$SOFTHSM_SO&pin-source=file:$T/keys/pin" "$T/keys/made5.pub" 2>&1)"
    chmod 600 "$T/keys/pin"
    grep -q "a group or other user can read or write it" <<<"$o" && pass "... a PIN file others can read refused" || flunk "keygen pin mode: $o"
    run_by "$T/s-made" --sign-key "$PURI"
    o="$(audit "$T/s-made" "$MADEPUB" --require-hardware-key)"
    grep -q "varek_audit: PASS" <<<"$o" && pass "the Warden signs with the key varek_keygen made on the token; audit PASS under its public key" \
      || flunk "run with the made token key: $(grep -m2 -E 'FAIL|PROBLEM' <<<"$o") $(grep -m1 Refusing "$T/s-made")"
else
    skip "varek_keygen --pkcs11, a PKCS#11 key (needs softhsm2, opensc and pkcs11-provider)"
fi

if [ $HAVE_TPM = 1 ]; then
    # The TPM was stopped in section 2: started again, its lockout reset.
    tpm_start
    tpm2_dictionarylockout --clear-lockout > /dev/null 2>&1
    flush
    o="$("$KG" --tpm2 "$T/keys/tmade.key" 2>&1)"; rc=$?; flush
    TMADEPUB="$(cat "$T/keys/tmade.key.pub" 2>/dev/null)"
    [ $rc = 0 ] && [ ${#TMADEPUB} = 194 ] && head -1 "$T/keys/tmade.key" | grep -q "BEGIN TSS2 PRIVATE KEY" \
       && [ "$(stat -c %a "$T/keys/tmade.key")" = 600 ] \
      && pass "varek_keygen --tpm2: a P-384 key made in the TPM; its TSS2 key file (0600) and public key written" \
      || flunk "keygen --tpm2 (rc $rc): $o"
    o="$("$KG" --tpm2 "$T/keys/tmade-a.key" --auth "$T/keys/auth" 2>&1)"; rc=$?; flush
    TMADEAPUB="$(cat "$T/keys/tmade-a.key.pub" 2>/dev/null)"
    [ $rc = 0 ] && [ ${#TMADEAPUB} = 194 ] && pass "... one with an auth value (--auth FILE)" || flunk "keygen --tpm2 --auth (rc $rc): $o"
    o="$("$KG" --tpm2 "$T/keys/tmade.key" 2>&1)"
    grep -q "exists already" <<<"$o" && pass "... an existing key file is not overwritten" || flunk "keygen --tpm2 overwrite: $o"
    run_by "$T/s-tmade" --sign-key "$T/keys/tmade-a.key" --sign-key-pin "$T/keys/auth"
    o="$(audit "$T/s-tmade" "$TMADEAPUB" --require-hardware-key)"
    grep -q "varek_audit: PASS" <<<"$o" && pass "the Warden signs with the key varek_keygen made in the TPM; audit PASS under its public key" \
      || flunk "run with the made TPM key: $(grep -m2 -E 'FAIL|PROBLEM' <<<"$o") $(grep -m1 Refusing "$T/s-tmade")"
else
    skip "varek_keygen --tpm2, a TPM key (needs swtpm, tpm2-tools and tpm2-openssl)"
fi

# A9: hand-overs. With both devices: the key file hands over to the token's
# key, and the token's key to the TPM's; without them, file keys stand in.
"$KG" "$T/keys/k2.key" > /dev/null; "$KG" "$T/keys/k3.key" > /dev/null
K2="$T/keys/k2.key"; K2PUB="$(cat "$K2.pub")"; K2PIN=()
K3="$T/keys/k3.key"; K3PUB="$(cat "$K3.pub")"; K3PIN=()
[ $HAVE_P11 = 1 ] && [ -n "${MADEPUB:-}" ] && { K2="$PURI"; K2PUB="$MADEPUB"; }
[ $HAVE_TPM = 1 ] && [ -n "${TMADEAPUB:-}" ] && { K3="$T/keys/tmade-a.key"; K3PUB="$TMADEAPUB"; K3PIN=(--to-pin "$T/keys/auth"); }
o1="$("$KG" --rotate --from "$T/keys/file.key" --to "$K2" --out "$T/chain/h1" --reason "to the token" 2>&1)"; flush
K3FROM=(); [ "$K3" = "$T/keys/tmade-a.key" ] && K3FROM=("${K3PIN[@]}")
o2="$("$KG" --rotate --from "$K2" --to "$K3" "${K3FROM[@]}" --out "$T/chain/h2" --reason "to the TPM" 2>&1)"; flush
[ -s "$T/chain/h1" ] && [ -s "$T/chain/h2" ] && [ "$(wc -l < "$T/chain/h1")" = 7 ] && head -1 "$T/chain/h1" | grep -qx "VAREK-KEY-HANDOVER-1" \
  && pass "varek_keygen --rotate: key file -> $([ "$K2" = "${PURI:-}" ] && echo "the token's key" || echo "a key file") -> $([ "$K3" = "$T/keys/tmade-a.key" ] && echo "the TPM's key" || echo "a key file"), each hand-over signed by both keys" \
  || flunk "rotate: $o1 / $o2"
K3OPT=(--sign-key "$K3"); [ "$K3" = "$T/keys/tmade-a.key" ] && K3OPT+=(--sign-key-pin "$T/keys/auth")
run_by "$T/s-rot" "${K3OPT[@]}" --key-handover "$T/chain/h2"
H2SHA="$(sha256sum "$T/chain/h2" | cut -d' ' -f1)"
start_json "$T/s-rot" | grep -q "\"key_handover\":{\"sha256\":\"$H2SHA\",\"old_key\":\"$K2PUB\"" \
  && pass "the Warden runs with the new key and --key-handover: run_start names the hand-over (its SHA-256 and the old key)" \
  || flunk "key_handover in run_start: $(start_json "$T/s-rot" | grep -o '"key_handover":{[^}]*}') $(grep -m1 Refusing "$T/s-rot")"
o="$(audit "$T/s-rot" "$FILEPUB" --key-chain "$T/chain")"
grep -q "varek_audit: PASS" <<<"$o" && grep -q "through 2 key hand-over(s): h1, h2" <<<"$o" \
  && pass "audit --pubkey (the first key) --key-chain: PASS, the stream's key reached through 2 hand-overs" \
  || flunk "audit key chain: $(grep -m3 -E 'FAIL|PROBLEM|signed with' <<<"$o")"
o="$(audit "$T/s-rot" "$FILEPUB")"
grep -q "varek_audit: FAIL" <<<"$o" && grep -q "not by the pinned key" <<<"$o" \
  && pass "... without --key-chain the first key does not vouch for it: FAIL" || flunk "audit no chain: $(grep -m2 -E 'FAIL|PROBLEM' <<<"$o")"
refused "--key-handover to another key" "hands over to another key" "${K3OPT[@]}" --key-handover "$T/chain/h1"
sed 's/^reason .*/reason to someone else/' "$T/chain/h2" > "$T/forged/h2-reason"
refused "--key-handover changed after signing" "signature does not verify" "${K3OPT[@]}" --key-handover "$T/forged/h2-reason"
refused "--key-handover without --sign-key" "--key-handover needs --sign-key" --key-handover "$T/chain/h2"
flush

# The plan's forgeries (A9), each of which must fail the audit. A forger
# here holds key files: N, the key it would have trusted; X, another.
"$KG" "$T/keys/n.key" > /dev/null; "$KG" "$T/keys/x.key" > /dev/null
NPUB="$(cat "$T/keys/n.key.pub")"
if python3 -c 'import cryptography' 2> /dev/null; then
    forge() {   # OUT OLDHEX NEWHEX OLD_SIGNER NEW_SIGNER TIME_NS: a hand-over, signed by the PEM keys given
        python3 - "$@" <<'EOF'
import sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
out, old, new, osk, nsk, t = sys.argv[1:7]
body = f"VAREK-KEY-HANDOVER-1\nold_key {old}\nnew_key {new}\ntime_ns {t}\nreason forged\n".encode()
sig = lambda p: serialization.load_pem_private_key(open(p, "rb").read(), None).sign(body, ec.ECDSA(hashes.SHA384())).hex()
open(out, "w").write(body.decode() + f"old_sig {sig(osk)}\nnew_sig {sig(nsk)}\n")
EOF
    }
    NOW=$(date +%s%N); EARLY=$((NOW - 3600000000000))
    run_by "$T/s-n" --sign-key "$T/keys/n.key"
    for f in old new; do mkdir -p "$T/forged/$f"; done
    forge "$T/forged/old/h" "$FILEPUB" "$NPUB" "$T/keys/x.key" "$T/keys/n.key" "$EARLY"
    o="$(audit "$T/s-n" "$FILEPUB" --key-chain "$T/forged/old")"
    grep -q "varek_audit: FAIL" <<<"$o" && grep -q "old key's signature does not verify" <<<"$o" \
      && pass "forgery: a hand-over not signed by the old key (the forger's own key in its place) fails the audit" \
      || flunk "forgery old sig: $(grep -m3 -E 'FAIL|PROBLEM|hand-over' <<<"$o")"
    forge "$T/forged/new/h" "$FILEPUB" "$NPUB" "$T/keys/file.key" "$T/keys/x.key" "$EARLY"
    o="$(audit "$T/s-n" "$FILEPUB" --key-chain "$T/forged/new")"
    grep -q "varek_audit: FAIL" <<<"$o" && grep -q "new key's signature does not verify" <<<"$o" \
      && pass "forgery: a hand-over not signed by the new key (the old key alone) fails the audit" \
      || flunk "forgery new sig: $(grep -m3 -E 'FAIL|PROBLEM|hand-over' <<<"$o")"
    refused "--key-handover dated after now" "dated after now" --sign-key "$T/keys/n.key" --key-handover \
        "$(forge "$T/forged/future" "$FILEPUB" "$NPUB" "$T/keys/file.key" "$T/keys/n.key" "$((NOW + 86400000000000))"; echo "$T/forged/future")"
else
    skip "the hand-over signature forgeries (need the Python cryptography package)"
fi
mkdir -p "$T/forged/late"
"$KG" --rotate --from "$T/keys/file.key" --to "$T/keys/n.key" --out "$T/forged/late/h" > /dev/null 2>&1
o="$(audit "$T/s-n" "$FILEPUB" --key-chain "$T/forged/late")"
grep -q "varek_audit: FAIL" <<<"$o" && grep -q "made after the run began" <<<"$o" \
  && pass "forgery: a valid hand-over made after the run fails the audit (a key stolen later cannot vouch for an earlier run)" \
  || flunk "forgery late: $(grep -m3 -E 'FAIL|PROBLEM|hand-over' <<<"$o")"
mkdir -p "$T/forged/part"; cp "$T/chain/h1" "$T/forged/part/"
o="$(audit "$T/s-rot" "$FILEPUB" --key-chain "$T/forged/part")"
grep -q "varek_audit: FAIL" <<<"$o" && grep -q "which no chain of valid key hand-overs made before the run reaches" <<<"$o" \
  && pass "forgery: a stream signed by a key no chain reaches (the last hand-over missing) fails the audit" \
  || flunk "forgery unreachable: $(grep -m3 -E 'FAIL|PROBLEM' <<<"$o")"
o="$(python3 "$HERE/tools/varek_audit.py" --policy "$T/p.txt" --checker "$HERE/tools/vdp_cert_check" --key-chain "$T/chain" "$T/s-rot" 2>&1)"
grep -q "give --pubkey" <<<"$o" && pass "audit --key-chain without --pubkey refused" || flunk "key-chain without pubkey: $o"

# The varek command (A8, A9): `varek init --sign-key`, `varek run`, `varek key
# rotate`, `varek audit`. The token's key if there is a token, else a key file;
# handed over to a key made in the TPM if there is one, else a new key file.
V() { VAREK_CONFIG="$T/cli/etc/varek.conf" NO_COLOR=1 python3 "$HERE/tools/varek" "$@"; }
mkdir -p "$T/cli/etc"
INIT=(init --pack finance --log-dir "$T/cli/log")
o="$(V "${INIT[@]}" --require-hardware-key 2>&1)"
grep -q "needs a key in a device" <<<"$o" && [ ! -e "$T/cli/etc/varek.conf" ] && pass "varek init --require-hardware-key without a key in a device refused" \
  || flunk "init require without key: $o"
o="$(V "${INIT[@]}" --sign-key "$T/keys/file.key" --require-hardware-key 2>&1)"
grep -q "is a key file" <<<"$o" && [ ! -e "$T/cli/etc/varek.conf" ] && pass "... and with a key file" || flunk "init require with file key: $o"
if [ $HAVE_P11 = 1 ]; then
    CURI="pkcs11:token=varek-v1490;object=varek-cli?module-path=$SOFTHSM_SO&pin-source=file:$T/keys/pin"
    o="$(V "${INIT[@]}" --sign-key "$CURI" --make-key --require-hardware-key 2>&1)"; rc=$?; OLDDESC="the token's key"
else
    o="$(V "${INIT[@]}" 2>&1)"; rc=$?; OLDDESC="a key file"
fi
CONF="$(cat "$T/cli/etc/varek.conf" 2>/dev/null)"
if [ $HAVE_P11 = 1 ]; then
    [ $rc = 0 ] && grep -q "^require_hardware_key = yes" <<<"$CONF" && grep -q "^sign_key = pkcs11:" <<<"$CONF" \
       && [ -s "$(sed -n 's/^sign_key_pub = //p' <<<"$CONF")" ] \
      && pass "varek init --sign-key pkcs11:... --make-key --require-hardware-key: the key made on the token; the settings name it, its public key and the requirement" \
      || flunk "varek init with the token (rc $rc): $o"
else
    [ $rc = 0 ] && pass "varek init (a key file; no token here)" || flunk "varek init (rc $rc): $o"
fi
o="$(V run -- /bin/true 2>&1)"; rc=$?; flush
L1="$(ls -t "$T"/cli/log/*.log 2>/dev/null | head -1)"
o2="$(V audit 2>&1)"
[ $rc = 0 ] && grep -q "PASS" <<<"$o2" \
  && { [ $HAVE_P11 = 0 ] || { start_json "$L1" | grep -q '"store":"pkcs11"' && start_json "$L1" | grep -q '"hardware_required":true'; }; } \
  && pass "varek run signs with $OLDDESC$([ $HAVE_P11 = 1 ] && echo ', the hardware key required'); varek audit PASS" \
  || flunk "varek run/audit with the first key (rc $rc): $o / $(grep -m3 -E 'FAIL|PROBLEM' <<<"$o2")"
# The new key: in the TPM; else (the hardware key required) a second key made
# on the token; else a key file.
if [ $HAVE_TPM = 1 ]; then
    o="$(V key rotate --to tpm2 --to-pin "$T/keys/auth" --reason "to the TPM" 2>&1)"; rc=$?; flush
    NEWKIND=tpm2 NEWDESC="a key made in the TPM" want="signing key is in a TPM" WANTDESC="a TPM key, with its auth value file"
elif [ $HAVE_P11 = 1 ]; then
    o="$(V key rotate --to "${CURI/object=varek-cli/object=varek-cli2}" --make-key --reason "to a second token key" 2>&1)"; rc=$?
    NEWKIND=pkcs11 NEWDESC="a second key made on the token" want="signing key is in a PKCS#11 token" WANTDESC="the token's key"
else
    o="$(V key rotate --to "$T/cli/etc/log2.key" --make-key --reason "to a new key file" 2>&1)"; rc=$?
    NEWKIND=FILE NEWDESC="a new key file" want="signing key is a PKCS#8 PEM private key" WANTDESC="a key file"
fi
CONF="$(cat "$T/cli/etc/varek.conf")"
HO="$(sed -n 's/^key_handover = //p' <<<"$CONF")"
[ $rc = 0 ] && [ -s "$T/cli/log/keys/first.pub" ] && [ -s "$HO" ] && head -1 "$HO" | grep -qx VAREK-KEY-HANDOVER-1 \
  && grep -q "reason to " "$HO" \
  && pass "varek key rotate --to $NEWKIND: the hand-over in keys/, the first key kept as keys/first.pub, the settings name the new key and the hand-over" \
  || flunk "varek key rotate (rc $rc): $o"
o="$(V run -- /bin/true 2>&1)"; rc=$?; flush
L2="$(ls -t "$T"/cli/log/*.log 2>/dev/null | head -1)"
o2="$(V audit 2>&1)"
[ $rc = 0 ] && [ "$L2" != "$L1" ] && start_json "$L2" | grep -q "\"key_handover\":{\"sha256\":\"$(sha256sum "$HO" | cut -d' ' -f1)\"" \
   && grep -q "PASS" <<<"$o2" && grep -q "through 1 key hand-over" <<<"$o2" \
  && pass "varek run with $NEWDESC names the hand-over; varek audit pins the first key and follows it: PASS" \
  || flunk "varek run/audit after the hand-over (rc $rc): $o / $(grep -m3 -E 'FAIL|PROBLEM|hand-over' <<<"$o2")"
o2="$(V audit "$L1" 2>&1)"
grep -q "PASS" <<<"$o2" && pass "... and the run before it, signed by $OLDDESC, still audits: PASS" \
  || flunk "audit of the first run after the hand-over: $(grep -m3 -E 'FAIL|PROBLEM' <<<"$o2")"
o="$(V preflight --run 2>&1)"; rc=$?; flush
grep -q "$want" <<<"$o" && grep -q "the Warden started, supervised /bin/true" <<<"$o" && ! grep -q "FAIL.*signing key\|FAIL.*PIN\|FAIL.*auth value" <<<"$o" \
  && pass "varek preflight --run: the new key checked as $WANTDESC, and a trial run signed with it" \
  || flunk "preflight with the new key (rc $rc): $(grep -E 'FAIL|signing key|Warden started' <<<"$o" | head -5)"
o="$(V key rotate --to "$(sed -n 's/^sign_key = //p' <<<"$CONF")" 2>&1)"
grep -q "names the key in use now" <<<"$o" && pass "varek key rotate to the key in use refused" || flunk "rotate to same key: $o"

echo "== 4. the other keys: approvers' keys, standing grants and plans, the evidence (step 4a, A10) =="
# The keys section 3 made: the token's (PURI, MADEPUB), the TPM's with its
# auth value (tmade-a.key), and always a key file.
SK=(); [ $HAVE_P11 = 1 ] && [ -n "${MADEPUB:-}" ] && SK+=("token|$PURI||$MADEPUB")
[ $HAVE_TPM = 1 ] && [ -n "${TMADEAPUB:-}" ] && SK+=("TPM|$T/keys/tmade-a.key|$T/keys/auth|$TMADEAPUB")
SK+=("file|$T/keys/file.key||$FILEPUB")
printf 'grant\nallow path exact %s/d/f1 readonly\ncount 1\n' "$T" > "$T/g4.grant"
for e in "${SK[@]}"; do
    IFS='|' read -r what key pin pub <<<"$e"
    PO=(); [ -n "$pin" ] && PO=(--pin "$pin")
    rm -f "$T/g4.grant.sig"
    o="$("$KG" --sign grant "$key" "$T/g4.grant" "${PO[@]}" 2>&1)"; rc=$?; [ -n "${SWTPM_PID:-}" ] && flush
    [ $rc = 0 ] && grep -q "^key $pub$" "$T/g4.grant.sig" && "$KG" --verify grant "$pub" "$T/g4.grant" > /dev/null 2>&1 \
      && pass "varek_keygen --sign grant with the $what's key: the signature names its key and verifies under it" \
      || flunk "--sign grant, $what (rc $rc): $o"
done
o="$("$KG" --sign grant "$T/keys/file.key" "$T/g4.grant" --force --pin "$T/keys/pin" 2>&1)"
grep -q "not a PEM key file" <<<"$o" && pass "... --pin with a key file refused" || flunk "--sign --pin with a key file: $o"
if [ $HAVE_P11 = 1 ] && [ -n "${MADEPUB:-}" ]; then
    o="$("$KG" --sign grant "${PURI/pin-source=file:$T\/keys\/pin/pin-source=file:$T/keys/badpin}" "$T/g4.grant" --force 2>&1)"
    [ $? != 0 ] && grep -qi "PIN" <<<"$o" && pass "... the token's key with the wrong PIN refused" || flunk "--sign wrong PIN: $o"
    # An approved plan, signed on the token by `varek plan approve --key URI`,
    # and run under --require-approved-plan.
    printf 'require warden 1.42\napprover key=%s group=root name=hsm1\nallow path /usr/lib/ readonly\nallow path /usr/lib64/ readonly\nallow path /etc/ld.so.cache readonly\nallow path %s/d/ readonly\n' \
        "$MADEPUB" "$T" > "$T/p42.txt"
    printf 'plan 1.35\naction r1 file_open /usr/lib/ open=read\naction r2 file_open /usr/lib64/ open=read\naction r3 file_open /etc/ld.so.cache open=read\naction r4 file_open %s/d/ open=read\n' "$T" > "$T/a4.plan"
    o="$(python3 "$HERE/tools/varek" plan approve "$T/a4.plan" --key "$PURI" 2>&1)"; rc=$?
    grep -q "^kind plan$" "$T/a4.plan.sig" 2>/dev/null && grep -q "^key $MADEPUB$" "$T/a4.plan.sig" \
      && pass "varek plan approve --key pkcs11:...: the plan signed on the token" || flunk "plan approve on the token (rc $rc): $o"
    timeout 60 "$HERE/warden" "$T/p42.txt" --plan "$T/a4.plan" --require-approved-plan -- /bin/cat "$T/d/f1" > "$T/a4.out" 2> "$T/a4.log"
    # (the agent runs as nobody here, outside $T: the run itself is what counts)
    grep -q '"event":"run_end"' "$T/a4.log" && grep -q "the plan is approved by hsm1 (group root)" "$T/a4.log" \
       && start_json "$T/a4.log" | grep -q "\"plan_approved_by\":{\"key\":\"$MADEPUB\"" \
      && pass "--require-approved-plan: the plan the token's key approved runs; run_start names that key" \
      || flunk "approved plan (token): $(cat "$T/a4.out") / $(grep warden "$T/a4.log" | tail -2)"
    o="$(python3 "$HERE/tools/varek_audit.py" --policy "$T/p42.txt" --checker "$HERE/tools/vdp_cert_check" --plan "$T/a4.plan" "$T/a4.log" 2>&1)"
    grep -q "varek_audit: PASS" <<<"$o" && pass "... the audit verifies the token's signature over the plan's bytes" \
      || flunk "audit of the approved plan: $(grep -m2 -E 'FAIL|PROBLEM' <<<"$o")"
    o="$(python3 "$HERE/tools/varek" approve some-run 1 --sign-key-pin "$T/keys/pin" 2>&1)"
    grep -q -- "--sign-key-pin without --sign-key" <<<"$o" && pass "varek approve --sign-key-pin without --sign-key refused" || flunk "approve pin without key: $o"
else
    skip "an approved plan signed with a PKCS#11 key (needs softhsm2, opensc and pkcs11-provider)"
fi
if [ $HAVE_TPM = 1 ] && [ -n "${TMADEAPUB:-}" ] && id nobody > /dev/null 2>&1; then
    # An approver who is not root: their own TPM key file and auth value file.
    U="$(mktemp -d /tmp/varek_v1490u.XXXXXX)"; chmod 755 "$U"
    mkdir "$U/me"; cp "$KG" "$U/kg"; chmod 755 "$U/kg"
    cp "$T/keys/tmade-a.key" "$T/keys/auth" "$U/me/"; printf 'grant\ncount 1\n' > "$U/me/g"
    chown -R nobody "$U/me"; chmod 700 "$U/me"; chmod 600 "$U/me/auth" "$U/me/tmade-a.key"
    o="$(setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups env TPM2OPENSSL_TCTI="$TPM2OPENSSL_TCTI" \
        "$U/kg" --sign grant "$U/me/tmade-a.key" "$U/me/g" --pin "$U/me/auth" 2>&1)"; rc=$?; flush
    [ $rc = 0 ] && "$KG" --verify grant "$TMADEAPUB" "$U/me/g" > /dev/null 2>&1 \
      && pass "an approver who is not root signs with a TPM key and an auth value file of their own (0600, in their own directory)" \
      || flunk "non-root approver (rc $rc): $o"
    chmod 644 "$U/me/auth"
    o="$(setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups env TPM2OPENSSL_TCTI="$TPM2OPENSSL_TCTI" \
        "$U/kg" --sign grant "$U/me/tmade-a.key" "$U/me/g" --force --pin "$U/me/auth" 2>&1)"; flush
    grep -q "a group or other user can read or write it" <<<"$o" && pass "... their auth value file readable by others refused" || flunk "non-root pin mode: $o"
    chmod 600 "$U/me/auth"
    mkdir "$U/other"; cp -p "$U/me/auth" "$U/other/auth"; chown 4249 "$U/other"; chmod 755 "$U/other"
    o="$(setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups env TPM2OPENSSL_TCTI="$TPM2OPENSSL_TCTI" \
        "$U/kg" --sign grant "$U/me/tmade-a.key" "$U/me/g" --force --pin "$U/other/auth" 2>&1)"; flush
    grep -q "must be root's or yours" <<<"$o" && pass "... and one in another user's directory refused" || flunk "non-root dir: $o"
    rm -rf "$U"
else
    skip "an approver who is not root, with a TPM key (needs swtpm, tpm2-tools and tpm2-openssl)"
fi

# The evidence (CycloneDX), signed by a key in a device: varek_keygen
# --sign-json signs only a JSON object.
printf 'VAREK-LOG-SIG-2xxxxxxxx' > "$T/notjson"
o="$("$KG" --sign-json "$T/keys/file.key" "$T/notjson" 2>&1)"
[ $? != 0 ] && grep -q "signs one JSON object" <<<"$o" && pass "varek_keygen --sign-json refuses what is not a JSON object (a stream's signed message)" \
  || flunk "--sign-json non-JSON: $o"
CDX=(python3 "$HERE/tools/varek_cyclonedx.py" --keygen "$KG")
EV=(); [ $HAVE_P11 = 1 ] && [ -n "${MADEPUB:-}" ] && EV+=("token|$T/s-made|$PURI||$MADEPUB")
[ $HAVE_TPM = 1 ] && [ -n "${TMADEAPUB:-}" ] && EV+=("TPM|$T/s-tmade|$T/keys/tmade-a.key|$T/keys/auth|$TMADEAPUB")
for e in "${EV[@]}"; do
    IFS='|' read -r what stream key pin pub <<<"$e"
    PO=(); [ -n "$pin" ] && PO=(--sign-key-pin "$pin")
    o="$("${CDX[@]}" --log "$stream" --policy "$T/p.txt" --sign-key "$key" "${PO[@]}" --output "$T/bom-$what.json" 2>&1)"; rc=$?
    [ -n "${SWTPM_PID:-}" ] && flush
    v="$("${CDX[@]}" --verify "$T/bom-$what.json" --pubkey "$pub" 2>&1)"
    [ $rc = 0 ] && grep -q '"algorithm": "ES384"' "$T/bom-$what.json" && [ -z "$(grep -i fail <<<"$v")" ] \
       && ! "${CDX[@]}" --verify "$T/bom-$what.json" --pubkey "$FILEPUB" > /dev/null 2>&1 \
      && pass "the CycloneDX evidence signed by the $what's key: --verify holds under its public key, and not under another" \
      || flunk "evidence signed by the $what (rc $rc): $o / $v"
done
[ $HAVE_P11 = 1 ] || skip "the evidence signed with a PKCS#11 key (needs softhsm2, opensc and pkcs11-provider)"
[ $HAVE_TPM = 1 ] || skip "the evidence signed with a TPM key (needs swtpm, tpm2-tools and tpm2-openssl)"
o="$("${CDX[@]}" --log "$T/v-file" --policy "$T/p.txt" --sign-key "$T/keys/file.key" --sign-key-pin "$T/keys/pin" --output "$T/bom-x.json" 2>&1)"
grep -q -- "--sign-key-pin is for a key in a device" <<<"$o" && pass "... --sign-key-pin with a key file refused" || flunk "cdx pin with file key: $o"

# The exporters under a key chain: the stream signed after two hand-overs
# (section 3's s-rot), from the first key.
o="$("${CDX[@]}" --log "$T/s-rot" --policy "$T/p.txt" --pubkey "$FILEPUB" --key-chain "$T/chain" --output "$T/bom-rot.json" 2>&1)"; rc=$?
[ $rc = 0 ] && grep -q "\"value\": \"$K3PUB\"" "$T/bom-rot.json" \
  && pass "varek_cyclonedx --pubkey FIRST --key-chain DIR: the stream signed after two hand-overs exports" \
  || flunk "cdx key chain (rc $rc): $o"
o="$("${CDX[@]}" --log "$T/s-rot" --policy "$T/p.txt" --pubkey "$FILEPUB" --output "$T/bom-rot2.json" 2>&1)"
[ $? != 0 ] && grep -q "not the one given" <<<"$o" && pass "... without --key-chain it is refused (signed by another key)" || flunk "cdx no chain: $o"
o="$("${CDX[@]}" --log "$T/s-rot" --policy "$T/p.txt" --pubkey "$FILEPUB" --key-chain "$T/forged/part" --output "$T/bom-rot3.json" 2>&1)"
[ $? != 0 ] && grep -q "which no chain of valid hand-overs made before the run reaches" <<<"$o" \
  && pass "... and with the last hand-over missing" || flunk "cdx part chain: $o"
o="$("${CDX[@]}" --log "$T/s-rot" --policy "$T/p.txt" --key-chain "$T/chain" --output "$T/bom-rot4.json" 2>&1)"
grep -q "give --pubkey" <<<"$o" && pass "... --key-chain without --pubkey refused" || flunk "cdx chain without pubkey: $o"
OCSF=(python3 "$HERE/tools/varek_ocsf.py" --policy "$T/p.txt" --checker "$HERE/tools/vdp_cert_check" --log "$T/s-rot")
o="$("${OCSF[@]}" --pubkey "$FILEPUB" --key-chain "$T/chain" --output "$T/rot.ocsf" 2>&1)"; rc=$?
o2="$("${OCSF[@]}" --pubkey "$FILEPUB" --output "$T/rot2.ocsf" 2>&1)"; rc2=$?
[ $rc = 0 ] && [ -s "$T/rot.ocsf" ] && [ $rc2 != 0 ] \
  && pass "varek_ocsf --pubkey FIRST --key-chain DIR: the audit follows the chain and the events are written; without it, refused" \
  || flunk "ocsf key chain (rc $rc, $rc2): $(tail -2 <<<"$o") / $(tail -1 <<<"$o2")"

# `varek export`, with the settings section 3 left: the key in use after the
# hand-over (a TPM's, a second token key, or a key file).
o="$(V export "$L2" 2>&1)"; rc=$?; [ -n "${SWTPM_PID:-}" ] && flush
OUT2="${L2%.log}.cdx.json"
v="$(V export --verify "$OUT2" 2>&1)"; rcv=$?
[ $rc = 0 ] && [ $rcv = 0 ] && grep -q '"algorithm": "ES384"' "$OUT2" \
  && pass "varek export: the evidence signed with $NEWDESC; varek export --verify holds" \
  || flunk "varek export after the hand-over (rc $rc, verify $rcv): $o / $v"
o="$(V export "$L1" 2>&1)"; rc=$?; [ -n "${SWTPM_PID:-}" ] && flush
[ $rc = 0 ] && [ -s "${L1%.log}.cdx.json" ] \
  && pass "... and for the run before the hand-over (checked from keys/first.pub through the chain), signed with today's key" \
  || flunk "varek export of the first run: $o"
o="$(V export --format ocsf "$L1" 2>&1)"; rc=$?
[ $rc = 0 ] && [ -s "${L1%.log}.ocsf.jsonl" ] && pass "varek export --format ocsf of the run before the hand-over: audited through the chain" \
  || flunk "varek export ocsf of the first run (rc $rc): $o"

echo "== 5. the node agent's key in a device (step 4b, A10) =="
# --node-key takes a pkcs11: URI (with --node-key-pub) or a TPM key file,
# its PIN or auth value from --node-key-pin; each container's supervisor
# signs with it. Containers run with runc, as test_v1340's do.
W5="$HERE/warden"
nstart() {       # LOG, then the node agent's options: start it, let it set up its key, stop it
    local log="$1"; shift
    mkdir -p "$T/n5" && chmod 700 "$T/n5"
    rm -f "$T/n5/x.sock"
    timeout 10 "$W5" "$T/p.txt" --node-agent "$T/n5/x.sock" --node-streams "$T/n5" --node-name node-1 "$@" > "$log" 2>&1 &
    local p=$! i
    for i in $(seq 50); do [ -S "$T/n5/x.sock" ] && break; kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
    kill "$p" 2>/dev/null; wait "$p" 2>/dev/null
    [ -n "${SWTPM_PID:-}" ] && flush
    true
}
mkdir -p "$T/nkey" "$T/nkpub"; chmod 700 "$T/nkey"; chmod 755 "$T/nkpub"
o="$("$W5" /dev/null --node-agent "$T/x.sock" --node-streams /tmp --node-name n1 --node-key-pin "$T/keys/pin" 2>&1)"; rc1=$?
o2="$("$W5" /dev/null --node-agent "$T/x.sock" --node-streams /tmp --node-name n1 --node-key "$T/nkey/k" --sign-key-pin "$T/keys/pin" 2>&1)"; rc2=$?
o3="$("$W5" /dev/null --node-agent "$T/x.sock" --node-streams /tmp --node-name n1 \
      --node-key "pkcs11:token=t;object=o?module-path=/x.so&pin-source=file:/x" 2>&1)"; rc3=$?
[ $rc1 = 2 ] && [ $rc2 = 2 ] && [ $rc3 = 2 ] && grep -q "give --node-key-pub PATH" <<<"$o3" \
  && pass "refused: --node-key-pin without --node-key; --sign-key-pin with --node-key; a pkcs11: node key without --node-key-pub" \
  || flunk "node key options (rc $rc1 $rc2 $rc3): $o / $o2 / $o3"
nstart "$T/n5-req.log" --node-key "$T/nkey/none.key" --require-hardware-key
grep -q "no key there; --require-hardware-key is given" "$T/n5-req.log" && [ ! -e "$T/nkey/none.key" ] \
  && pass "--require-hardware-key: no key file made at the first start" || flunk "require-hw, no key: $(cat "$T/n5-req.log")"
nstart "$T/n5-pem.log" --node-key "$T/nkey/node.key"
nstart "$T/n5-pem2.log" --node-key "$T/nkey/node.key" --require-hardware-key
nstart "$T/n5-pem3.log" --node-key "$T/nkey/node.key" --node-key-pin "$T/keys/pin"
grep -q "made the node.s key $T/nkey/node.key (node node-1, public key 04[0-9a-f]*, held in a key file)" "$T/n5-pem.log" \
  && grep -q "is a key file: --require-hardware-key takes a key held in a device" "$T/n5-pem2.log" \
  && grep -q "is a key file: --node-key-pin is for a key held in a device" "$T/n5-pem3.log" \
  && pass "a key file the node agent made: refused under --require-hardware-key, and with --node-key-pin" \
  || flunk "PEM node key: $(tail -1 "$T/n5-pem.log") / $(tail -1 "$T/n5-pem2.log") / $(tail -1 "$T/n5-pem3.log")"

NK5=()     # NAME|SPEC|PIN-OPTION-FILE|PUBHEX|STORE: the keys the containers below are signed with
if [ $HAVE_P11 = 1 ] && [ -n "${MADEPUB:-}" ]; then
    : > "$T/n5-anchor"; chmod 600 "$T/n5-anchor"
    nstart "$T/n5-p11.log" --node-key "$PURI" --node-key-pub "$T/nkpub/p11.pub" --anchor "$T/n5-anchor"
    [ "$(cat "$T/nkpub/p11.pub" 2>/dev/null)" = "$MADEPUB" ] && [ "$(stat -c '%u %a' "$T/nkpub/p11.pub")" = "0 444" ] \
      && grep -q "signing with the node.s key pkcs11:\.\.\. (node node-1, public key $MADEPUB, held in a PKCS#11 token)" "$T/n5-p11.log" \
      && grep -qx "{\"event\":\"node_key\",\"node\":\"node-1\",\"key\":\"$MADEPUB\",\"sigalg\":\"ecdsa-p384-sha384\",\"timestamp_ns\":[0-9]*}" "$T/n5-anchor" \
      && ! grep -q "123456" "$T/n5-p11.log" \
      && pass "--node-key pkcs11:...: the token's public key written to --node-key-pub (0444) and announced to the anchor" \
      || flunk "PKCS#11 node key: $(tail -2 "$T/n5-p11.log")"
    printf '654321\n' > "$T/keys/badpin"; chmod 600 "$T/keys/badpin"
    nstart "$T/n5-p11b.log" --node-key "${PURI%%&pin-source=*}" --node-key-pin "$T/keys/badpin" --node-key-pub "$T/nkpub/p11b.pub"
    nstart "$T/n5-p11c.log" --node-key "${PURI%%&pin-source=*}" --node-key-pub "$T/nkpub/p11c.pub"
    [ ! -e "$T/nkpub/p11b.pub" ] && grep -q "\-\-node-key pkcs11:\.\.\.: " "$T/n5-p11b.log" \
      && grep -q "needs its PIN from a file" "$T/n5-p11c.log" \
      && pass "... the wrong PIN (--node-key-pin), and no PIN: refused at the start, no public key written" \
      || flunk "PKCS#11 node key, bad PIN: $(tail -1 "$T/n5-p11b.log") / $(tail -1 "$T/n5-p11c.log")"
    NK5+=("p11|$PURI||$MADEPUB|pkcs11")
else
    skip "the node agent's PKCS#11 key (needs softhsm2, opensc and pkcs11-provider)"
fi
if [ $HAVE_TPM = 1 ] && [ -n "${TMADEAPUB:-}" ]; then
    cp "$T/keys/tmade-a.key" "$T/nkey/tpm.key"; chmod 400 "$T/nkey/tpm.key"
    nstart "$T/n5-tpm.log" --node-key "$T/nkey/tpm.key" --node-key-pin "$T/keys/auth"
    [ "$(cat "$T/nkey/tpm.key.pub" 2>/dev/null)" = "$TMADEAPUB" ] \
      && grep -q "signing with the node.s key $T/nkey/tpm.key (node node-1, public key $TMADEAPUB, held in the node.s TPM)" "$T/n5-tpm.log" \
      && pass "--node-key TPM-KEY-FILE --node-key-pin AUTH: the TPM's public key written beside it" \
      || flunk "TPM node key: $(tail -2 "$T/n5-tpm.log")"
    nstart "$T/n5-tpmb.log" --node-key "$T/nkey/tpm.key" --node-key-pin "$T/keys/badpin"
    grep -q "(a TPM key): " "$T/n5-tpmb.log" && pass "... the wrong auth value: refused at the start" \
      || flunk "TPM node key, bad auth: $(tail -1 "$T/n5-tpmb.log")"
    NK5+=("tpm|$T/nkey/tpm.key|$T/keys/auth|$TMADEAPUB|tpm2")
else
    skip "the node agent's TPM key (needs swtpm, tpm2-tools and tpm2-openssl)"
fi

# Containers under the node agent, each stream signed by the device.
RUNC="${RUNC:-$(command -v runc || true)}"
case "$(uname -m)" in x86_64) ARCH=SCMP_ARCH_X86_64 ;; aarch64) ARCH=SCMP_ARCH_AARCH64 ;; *) ARCH="" ;; esac
C5="$T/c5" CG5=/sys/fs/cgroup/varek-v1490
if [ ${#NK5[@]} = 0 ]; then
    :   # no device here: the skips above say so
elif [ -z "$RUNC" ] || [ -z "$ARCH" ] || [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" != cgroup2fs ] ||
     ! mkdir -p "$C5/rootfs/data" "$C5/rootfs/proc" "$C5/rootfs/dev" "$C5/rootfs/tmp" "$C5/f" "$C5/bundles" "$C5/state" ||
     ! gcc -static -O2 -o "$C5/rootfs/probe" "$HERE/tests/v1340_probe.c" -lpthread 2>/dev/null ||
     ! gcc -O2 -I"$HERE" -o "$C5/ocif" "$HERE/tests/v1340_oci_filter.c" -lseccomp 2>/dev/null ||
     ! "$C5/ocif" 1 "$C5/f" > /dev/null; then
    skip "containers under the node agent with a device key (need runc, cgroup v2, a static gcc and libseccomp, as test_v1340)"
else
    mkdir -p "$CG5"; chmod 755 "$C5" "$C5/rootfs" "$C5/rootfs/probe"
    echo "allowed content" > "$C5/rootfs/data/allowed"; chmod 644 "$C5/rootfs/data/allowed"
    printf 'allow path /data/allowed readonly\n' > "$C5/p.txt"
    for e in "${NK5[@]}"; do
        IFS='|' read -r nm spec pin pub store <<<"$e"
        id="v1490-$nm"; sock="$T/n5/$nm.sock"; mkdir -p "$T/n5/s-$nm"; rm -f "$sock"
        popt=(); [ -n "$pin" ] && popt=(--node-key-pin "$pin")
        kpub=(); [ "$store" = pkcs11 ] && kpub=(--node-key-pub "$T/nkpub/$nm.pub")
        "$W5" "$C5/p.txt" --node-agent "$sock" --node-streams "$T/n5/s-$nm" --node-bundle-root "$C5/bundles" \
            --node-name node-1 --node-key "$spec" "${kpub[@]}" "${popt[@]}" --checkpoint-every 4 > "$T/n5-$nm-agent.log" 2>&1 &
        ap=$!
        for _ in $(seq 50); do [ -S "$sock" ] && break; sleep 0.1; done
        # swtpm has no resource manager: the key the node agent's child loaded
        # at the start stays in the TPM's few slots (a node's /dev/tpmrm0
        # flushes it when the child ends)
        [ "$store" = tpm2 ] && flush
        mkdir -p "$C5/bundles/$id" && (cd "$C5/bundles/$id" && "$RUNC" spec > /dev/null)
        python3 - "$C5/bundles/$id/config.json" "$C5/f/oci.json" "$sock" "$ARCH" "$C5/rootfs" "$id" <<'PY'
import json, sys
cfg, flt, sock, arch, root, cid = sys.argv[1:]
c = json.load(open(cfg)); f = json.load(open(flt))
f.pop("warden_badarch", None); f["architectures"] = [arch]
for s in f["syscalls"]: s.pop("nr", None)
f["listenerPath"] = sock; f["listenerMetadata"] = "varek-test/b-" + cid
c["linux"]["cgroupsPath"] = "/varek-v1490/" + cid
c["process"].update(terminal=False, args=["/probe", "reads", "12", "/data/allowed"], env=["PATH=/"],
                    user={"uid": 65534, "gid": 65534}, noNewPrivileges=True, cwd="/")
c["process"]["capabilities"] = {k: [] for k in ("bounding", "effective", "permitted", "inheritable", "ambient")}
c["root"] = {"path": root, "readonly": True}
c["linux"]["seccomp"] = f
json.dump(c, open(cfg, "w"))
PY
        (cd "$C5/bundles/$id" && timeout -k 10 60 "$RUNC" --root "$C5/state" run "$id" > "$T/n5-$nm.out" 2>&1); rc=$?
        "$RUNC" --root "$C5/state" delete -f "$id" > /dev/null 2>&1
        sleep 0.5; kill "$ap" 2>/dev/null; wait "$ap" 2>/dev/null
        [ -n "${SWTPM_PID:-}" ] && flush
        S="$(ls "$T/n5/s-$nm"/"$id".*.jsonl 2>/dev/null | head -1)"
        o="$([ -n "$S" ] && python3 "$HERE/tools/varek_audit.py" --policy "${S%.jsonl}.policy" \
                --checker "$HERE/tools/vdp_cert_check" --pubkey "$pub" --require-hardware-key "$S" 2>&1)"
        # A5: each checkpoint signed off the decision path (no inline sig),
        # its signature in a checkpoint_sig record of its own
        nck="$(grep -c '"event":"checkpoint",' "$S" 2>/dev/null)"; nsg="$(grep -c '"event":"checkpoint_sig",' "$S" 2>/dev/null)"
        ninl="$(grep '"event":"checkpoint",' "$S" 2>/dev/null | grep -c '"sig":')"
        if [ $rc = 0 ] && grep -qx "reads: 12" "$T/n5-$nm.out" && grep -q "varek_audit: PASS" <<<"$o" &&
           start_json "$S" | grep -q "\"store\":\"$store\"" && start_json "$S" | grep -q "\"node_name\":\"node-1\"" &&
           [ "${nck:-0}" -ge 3 ] && [ "$nsg" = "$nck" ] && [ "$ninl" = 0 ]; then
            pass "a container's stream signed by the node key in the $([ "$store" = pkcs11 ] && echo token || echo TPM), loaded by its supervisor: run_start's sign_key store $store; its $nck checkpoints signed off the decision path (checkpoint_sig); audit --require-hardware-key PASS"
        else
            flunk "a container under the node agent, $nm key (rc $rc; checkpoints $nck, checkpoint_sig $nsg, signed inline $ninl): $(tail -2 "$T/n5-$nm.out" | tr '\n' '|') supervisor: $(grep -v '^{' "$S" 2>/dev/null | tail -2 | tr '\n' '|') agent: $(grep -v '^{' "$T/n5-$nm-agent.log" | tail -2 | tr '\n' '|') audit: $(tail -2 <<<"$o" | tr '\n' '|')"
        fi
    done
    find "$CG5" -depth -type d -exec rmdir {} \; 2>/dev/null
fi

echo
if [ "$fail" -eq 0 ]; then echo "test_v1490: PASS"; else echo "test_v1490: FAIL"; fi
exit "$fail"
