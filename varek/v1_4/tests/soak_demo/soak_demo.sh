#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# soak_demo.sh: v1.49.0's soak of `varek demo`, alongside the shared soak.
# Runs `varek demo all` every INTERVAL seconds for HOURS hours and checks,
# each time: DEMO RESULT: PASS for all three scenarios (18 steps, 12 proof
# checks), no sample data left on the host, no listener left on the demo's
# ports, no approval socket left behind (beyond any there before the soak). At the end it reports the counts
# and the varek command's peak resident memory per pass.
#
# Where to run it: a disposable Linux x86_64 instance where you are root,
# with VAREK installed (the AWS Marketplace image, or `make install`).
#   sudo bash soak_demo.sh [HOURS (default 24)] [INTERVAL seconds (default 60)]
# Exit status 0 only if every pass came out as expected.
set -u
HOURS="${1:-24}"; INTERVAL="${2:-60}"
VAREK="${VAREK:-varek}"
OUT="${OUT:-/var/tmp/varek-demo-soak}"
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
command -v "$VAREK" >/dev/null || [ -x "$VAREK" ] || { echo "no varek command ($VAREK)" >&2; exit 2; }
mkdir -p "$OUT"; REPORT="$OUT/report.txt"; : > "$REPORT"
END=$(( $(date +%s) + $(python3 -c "print(int(float('$HOURS') * 3600))") ))
N=0 GOOD=0 PEAK=0
# Approval sockets already there (another run's) are not the demo's.
BEFORE=$(ls /run/varek-approve 2>/dev/null | sort)
LEFT="/var/lib/ehr /var/log/soc /var/spool/hl7 /var/lib/c2 /var/lib/intel /var/tmp/claims-export.csv"
while [ "$(date +%s)" -lt "$END" ]; do
    N=$((N + 1)); t0=$(date +%s)
    out=$(/usr/bin/time -f 'maxrss_kb %M' env NO_COLOR=1 "$VAREK" demo all --out "$OUT/runs" 2>&1); rc=$?
    rss=$(sed -n 's/^maxrss_kb //p' <<<"$out" | tail -1); [ "${rss:-0}" -gt "$PEAK" ] && PEAK=$rss
    pass=$(grep -c "DEMO RESULT: PASS" <<<"$out")
    stray=""; for p in $LEFT; do [ -e "$p" ] && stray="$stray $p"; done
    ports=$(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E ':(9200|8686|8443)$' | tr '\n' ' ')
    socks=$(comm -13 <(printf '%s\n' "$BEFORE") <(ls /run/varek-approve 2>/dev/null | sort) | grep -c .)
    if [ "$rc" = 0 ] && [ "$pass" = 3 ] && [ -z "$stray" ] && [ -z "$ports" ] && [ "$socks" = 0 ]; then
        GOOD=$((GOOD + 1)); verdict=ok
    else
        verdict="UNEXPECTED rc=$rc pass=$pass stray=[$stray] ports=[$ports] sockets=$socks"
        printf '%s\n' "$out" > "$OUT/pass_$N.txt"
    fi
    printf '%s pass %d %s %ss maxrss %sKB\n' "$(date -u +%FT%TZ)" "$N" "$verdict" "$(( $(date +%s) - t0 ))" "${rss:-?}" | tee -a "$REPORT"
    # keep the last 20 passes' evidence
    ls -1dt "$OUT"/runs/*/ 2>/dev/null | tail -n +61 | xargs -r rm -rf
    sleep "$INTERVAL"
done
echo "soak_demo: $GOOD of $N passes as expected; peak varek RSS ${PEAK} KB; report $REPORT" | tee -a "$REPORT"
[ "$GOOD" = "$N" ] && [ "$N" -gt 0 ] && { echo "soak_demo: PASS" | tee -a "$REPORT"; exit 0; }
echo "soak_demo: FAIL" | tee -a "$REPORT"; exit 1
