#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# latency_v1490.sh — v1.49's latency figures (make latency-v1490), written to
# tests/latency_v1.49.0.txt (docs/security/v1.49-hardware-roots.md, A5 and
# step 2): decisions with a key held in a device are as fast as v1.48.0's
# with a key file, because a device key's checkpoints are signed by the
# Warden's signing thread, off the decision path.
#
# Four runs a round, alternated within each round so drift between them
# cancels, RL rounds:
#   v1.48, file   the v1.48.0 Warden (built from its tag, or from REF, into a
#                 scratch directory), a key file: each checkpoint signed
#                 inline, holding the call after it;
#   v1.49, file   this Warden, the same key file: inline, as in v1.48.0;
#   v1.49, token  this Warden, a P-384 key in a SoftHSM2 token, through
#                 OpenSSL's pkcs11 provider: signed by the thread;
#   v1.49, TPM    this Warden, a P-384 key in a TPM (swtpm), through the
#                 tpm2 provider: signed by the thread.
# Each run makes N opens of a file an allow rule allows (tests/v1290_lat, as
# nobody), with a checkpoint after every 64 decision records (the default).
# Reported: as the agent sees each call, the medians of the rounds' p50,
# p90, p99 and longest call (a checkpoint signed inline lands in the p99:
# one call in 64), and the Warden's own time per decision (the median of
# the rounds' p50 of the decision records' latency_us).
# Run as root. Without git or the v1.48.0 commit, the v1.48 column is left
# out; without SoftHSM2 and the pkcs11 provider, or swtpm and the tpm2
# provider, that column is.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$HERE/../.." && pwd)"
N="${N:-2000}" RL="${RL:-5}"
REF="${REF:-v1.48.0}"
OUT="${OUT:-$HERE/tests/latency_v1.49.0.txt}"
[ "$(id -u)" = 0 ] || { echo "latency_v1490: run as root"; exit 2; }
T="$(mktemp -d /tmp/varek_lat1490.XXXXXX)"; chmod 755 "$T"
SWTPM_PID=""
trap '[ -n "$SWTPM_PID" ] && kill "$SWTPM_PID" 2>/dev/null; rm -rf "$T"' EXIT
echo f > "$T/f"; chmod 644 "$T/f"
mkdir -p "$T/keys"; chmod 700 "$T/keys"
printf 'require warden 1.29\nallow path /usr/ readonly\nallow path /lib/ readonly\nallow path /lib64/ readonly\nallow path /etc/ld.so.cache readonly\nallow path %s/f readonly\n' "$T" > "$T/p.txt"
chmod 644 "$T/p.txt"

# the v1.48.0 Warden: its tag, or (before the tag) its release commit
W148=""
if command -v git > /dev/null; then
    ref="$REF"
    git -C "$TOP" rev-parse -q --verify "$ref^{commit}" > /dev/null 2>&1 ||
        { [ "$REF" = v1.48.0 ] && ref=ceb218f180a446581483d88fa903560ff450e952; }
    if git -C "$TOP" rev-parse -q --verify "$ref^{commit}" > /dev/null 2>&1; then
        mkdir -p "$T/v148"
        if git -C "$TOP" archive "$ref" varek/v1_4 v1_6 v1_7 | tar -x -C "$T/v148" \
           && make -C "$T/v148/varek/v1_4" warden > "$T/v148.build" 2>&1; then
            W148="$T/v148/varek/v1_4/warden"; REFUSED="$ref"
        else
            echo "latency_v1490: the v1.48.0 Warden did not build (see below); its column is left out" >&2
            tail -5 "$T/v148.build" >&2 || true
        fi
    else
        echo "latency_v1490: no $REF here (nor the v1.48.0 release commit); the v1.48 column is left out" >&2
    fi
fi

"$HERE/tools/varek_keygen" "$T/keys/file.key" > /dev/null
FILEKEY=(--sign-key "$T/keys/file.key")

MODDIR="$(openssl version -m 2>/dev/null | sed -n 's/^MODULESDIR: "\(.*\)"$/\1/p')"
P11KEY=()
SO=""
for c in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
         /usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so /usr/lib64/libsofthsm2.so; do
    [ -f "$c" ] && { SO="$(readlink -f "$c")"; break; }
done
if [ -n "$SO" ] && [ -f "$MODDIR/pkcs11.so" ] && command -v softhsm2-util > /dev/null && command -v pkcs11-tool > /dev/null; then
    export SOFTHSM2_CONF="$T/softhsm2.conf"
    mkdir -p "$T/tokens"; chmod 700 "$T/tokens"
    printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\n' "$T" > "$SOFTHSM2_CONF"
    softhsm2-util --init-token --free --label varek-lat --pin 123456 --so-pin 12345678 > /dev/null
    pkcs11-tool --module "$SO" --login --pin 123456 --keypairgen --key-type EC:secp384r1 --label lat --id 01 > /dev/null 2>&1
    printf 123456 > "$T/keys/pin"; chmod 600 "$T/keys/pin"
    P11KEY=(--sign-key "pkcs11:token=varek-lat;object=lat?module-path=$SO&pin-source=file:$T/keys/pin")
else
    echo "latency_v1490: no SoftHSM2 or pkcs11 provider here; the token column is left out" >&2
fi
TPMKEY=()
flush() { :; }
if [ -f "$MODDIR/tpm2.so" ] && command -v swtpm > /dev/null && command -v tpm2_flushcontext > /dev/null; then
    PORT=$((23000 + RANDOM % 2000))
    mkdir -p "$T/tpm"
    swtpm socket --tpmstate dir="$T/tpm" --tpm2 --server type=tcp,port=$PORT,bindaddr=127.0.0.1 \
        --ctrl type=tcp,port=$((PORT + 1)),bindaddr=127.0.0.1 --flags not-need-init,startup-clear \
        --daemon --pid file="$T/swtpm.pid" > /dev/null 2>&1 && SWTPM_PID="$(cat "$T/swtpm.pid")"
    export TPM2OPENSSL_TCTI="swtpm:host=127.0.0.1,port=$PORT" TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$PORT"
    # swtpm has no resource manager: each run's objects are flushed after it
    flush() { tpm2_flushcontext -t > /dev/null 2>&1; tpm2_flushcontext -l > /dev/null 2>&1; tpm2_flushcontext -s > /dev/null 2>&1; }
    openssl genpkey -provider tpm2 -provider default -algorithm EC -pkeyopt group:P-384 -out "$T/keys/tpm.key" 2>/dev/null
    chmod 600 "$T/keys/tpm.key"; flush
    TPMKEY=(--sign-key "$T/keys/tpm.key")
else
    echo "latency_v1490: no swtpm or tpm2 provider here; the TPM column is left out" >&2
fi

# one WARDEN TAG KEY...: N opens; append "p50 p90 ok p99 max decide_p50 ckpts sigs" to $T/lat-TAG
one() {
    local w="$1" tag="$2" o d; shift 2
    o="$("$w" "$T/p.txt" "$@" --run-as nobody -- "$HERE/tests/v1290_lat" open "$N" "$T/f" 2> "$T/rec")"
    flush
    d="$(python3 -c '
import json, statistics, sys
recs = [json.loads(l) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
v = sorted(r["latency_us"] for r in recs if r.get("resolved") == sys.argv[2] and isinstance(r.get("latency_us"), (int, float)))
ck = sum(1 for r in recs if r.get("event") == "checkpoint")
inline = sum(1 for r in recs if r.get("event") == "checkpoint" and "sig" in r)
sep = sum(1 for r in recs if r.get("event") == "checkpoint_sig")
print(statistics.median(v) if v else "nan", ck, inline, sep)' "$T/rec" "$T/f")"
    echo "$(awk '{print $2, $3, $4, $5, $6}' <<<"$o") $d" >> "$T/lat-$tag"
}
for i in $(seq "$RL"); do
    [ -n "$W148" ] && one "$W148" v148 "${FILEKEY[@]}"
    one "$HERE/warden" v149file "${FILEKEY[@]}"
    [ ${#P11KEY[@]} -gt 0 ] && one "$HERE/warden" v149p11 "${P11KEY[@]}"
    [ ${#TPMKEY[@]} -gt 0 ] && one "$HERE/warden" v149tpm "${TPMKEY[@]}"
done
# med TAG FIELD: the median over the rounds of field FIELD (1-based)
med() {
    [ -s "$T/lat-$1" ] || { printf '%12s' "-"; return; }
    python3 -c '
import statistics, sys
rows = [l.split() for l in open(sys.argv[1])]
print("%12.1f" % statistics.median(float(r[int(sys.argv[2]) - 1]) for r in rows), end="")' "$T/lat-$1" "$2"
}
signed() {       # how each run's checkpoints were signed
    [ -s "$T/lat-$1" ] || { echo "-"; return; }
    awk '{c=$7; i=$8; s=$9} END {printf "%d checkpoints a run; %d signed inline, %d in a checkpoint_sig (the last run)", c, i, s}' "$T/lat-$1"
}
okc() { awk '{print $3}' "$T/lat-$1" 2>/dev/null | sort -u | tr '\n' ' '; }
# every device run's checkpoints were signed by the thread, every file run's inline
for t in v149p11 v149tpm; do
    [ -s "$T/lat-$t" ] || continue
    awk '$7 < 2 || $8 != 0 || $9 != $7 {bad=1} END {exit bad}' "$T/lat-$t" ||
        { echo "latency_v1490: a $t run's checkpoints were not each signed in a checkpoint_sig: $(cat "$T/lat-$t")" >&2; exit 1; }
done
awk '$8 != $7 || $9 != 0 {bad=1} END {exit bad}' "$T/lat-v149file" ||
    { echo "latency_v1490: a key file's checkpoints were not each signed inline" >&2; exit 1; }
host() { printf '%s, %s CPU(s), kernel %s' "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')" "$(nproc)" "$(uname -r)"; }
{
    echo "# v1.49.0 latency (tests/latency_v1490.sh, N=$N, RL=$RL), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "host: $(host)"
    echo "Warden $(sed -n 's/.*"warden":"\([0-9.]*\)".*/\1/p' "$T/rec" | head -1) at $(git -C "$TOP" rev-parse --short HEAD 2>/dev/null || echo '?')$(git -C "$TOP" diff --quiet HEAD -- varek/v1_4 ":(exclude)$(realpath --relative-to="$TOP" "$OUT" 2>/dev/null || echo "$OUT")" 2>/dev/null || echo ' (with changes not committed)')$( [ -n "$W148" ] && echo ", against the v1.48.0 Warden built here from ${REFUSED:-$REF}" )"
    echo "$(openssl version); the token: SoftHSM2 $( [ ${#P11KEY[@]} -gt 0 ] && echo "($SO)" || echo "(not here)"); the TPM: $( [ ${#TPMKEY[@]} -gt 0 ] && swtpm --version 2>/dev/null | head -1 || echo "swtpm (not here)")"
    echo "${LAT_HOST_NOTE:-the host: where the script ran; the figures, of this host, compared with each other: not a benchmark of the Warden}"
    echo
    echo "## opens of an allowed file, a checkpoint after every 64 decision records"
    echo "as the agent sees each call: p50, p90, p99 and the longest; then the Warden's own time per decision (p50 of"
    echo "latency_us); microseconds, medians of $RL rounds of $N calls"
    echo
    printf '%-14s %12s %12s %12s %12s %12s\n' "" "p50" "p90" "p99" "longest" "decide"
    for t in v148 v149file v149p11 v149tpm; do
        case "$t" in v148) l="v1.48, file" ;; v149file) l="v1.49, file" ;; v149p11) l="v1.49, token" ;; v149tpm) l="v1.49, TPM" ;; esac
        printf '%-14s %s %s %s %s %s\n' "$l" "$(med $t 1)" "$(med $t 2)" "$(med $t 4)" "$(med $t 5)" "$(med $t 6)"
    done
    echo
    echo "calls that succeeded each run: $(okc v149file)(of $N), and in every column"
    echo "how the checkpoints were signed: v1.48, file: $(signed v148)"
    echo "  v1.49, file: $(signed v149file)"
    echo "  v1.49, token: $(signed v149p11)"
    echo "  v1.49, TPM: $(signed v149tpm)"
} > "$OUT"
echo "latency_v1490: written to $OUT"
