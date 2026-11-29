#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# latency_v1460.sh — v1.46's latency check (make latency-v1460), written to
# tests/latency_v1.46.0.txt (docs/security/v1.46-data-flow.md, "Performance"):
# calls decided with no label held are no slower than in v1.42.0 (p50 within
# 1 us), and with labels held within 3 us.
#
# Four runs a round, alternated within each round so drift between them
# cancels, RL rounds:
#   v1.42         the v1.42.0 Warden (built from the tag into a scratch
#                 directory), a policy of allow and deny rules;
#   v1.46         this Warden, the same policy;
#   v1.46, none   this Warden, the same rules under require warden 1.46 with
#                 three labels (two sticky, one open), rules conferring them
#                 and rules under holding=, none of them naming the bench's
#                 files: no label is held;
#   v1.46, held   the same policy, the bench first opening a file whose rule
#                 confers phi and pci (v1290_lat's PRE), so every timed call
#                 is decided with both held.
# Each run makes N opens of one kind (tests/v1290_lat, as nobody): a file an
# allow rule allows, one a deny rule refuses, one no rule names (UNKNOWN,
# refused). Reported: as the agent sees each call (the medians of the rounds'
# p50 and p90), and the Warden's own time per decision (the median of the
# rounds' p50 of the decision records' latency_us).
# Run as root. Without git or the v1.42.0 tag, the v1.42 column is left out.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$HERE/../.." && pwd)"
N="${N:-2000}" RL="${RL:-5}"
OUT="${OUT:-$HERE/tests/latency_v1.46.0.txt}"
T="$(mktemp -d /tmp/varek_lat1460.XXXXXX)"; chmod 755 "$T"
trap 'rm -rf "$T"' EXIT
echo f > "$T/f"; echo d > "$T/d"; echo u > "$T/u"; echo l > "$T/l"; echo o > "$T/o"
chmod 644 "$T/f" "$T/d" "$T/u" "$T/l" "$T/o"
mkdir -p "$T/h" "$T/w"; chmod 755 "$T/h" "$T/w"
L='allow path /usr/ readonly\nallow path /lib/ readonly\nallow path /lib64/ readonly\nallow path /etc/ld.so.cache readonly\n'
R="allow path $T/f readonly\ndeny path $T/d\n"
printf "require warden 1.29\n${L}${R}" > "$T/p142.txt"
printf "require warden 1.46\nlabel phi\nlabel pci\nlabel tel open\n${L}${R}allow path $T/l readonly label=phi,pci\nallow path $T/o readonly label=tel\nallow path $T/h/ readonly holding=phi\ndeny path $T/w/ write holding=phi,pci\n" > "$T/p146.txt"
chmod 644 "$T"/*.txt

W142=""
if command -v git > /dev/null && git -C "$TOP" rev-parse -q --verify "refs/tags/v1.42.0" > /dev/null 2>&1; then
    mkdir -p "$T/v142"
    if git -C "$TOP" archive v1.42.0 varek/v1_4 v1_6 v1_7 | tar -x -C "$T/v142" \
       && make -C "$T/v142/varek/v1_4" warden > "$T/v142.build" 2>&1; then
        W142="$T/v142/varek/v1_4/warden"
    else
        echo "latency_v1460: the v1.42.0 Warden did not build (see below); its column is left out" >&2
        tail -5 "$T/v142.build" >&2 || true
    fi
else
    echo "latency_v1460: no v1.42.0 tag here; the v1.42 column is left out" >&2
fi

# one WARDEN POLICY KIND FILE TAG [PRE]: N opens; append "p50 p90 ok decide_p50 labels" to $T/lat-KIND-TAG
one() {
    local w="$1" pol="$2" kind="$3" f="$4" tag="$5" pre="${6:-}" o
    o="$("$w" "$pol" --run-as nobody -- "$HERE/tests/v1290_lat" open "$N" "$f" $pre 2> "$T/rec")"
    local d; d="$(python3 -c '
import json, statistics, sys
recs = [json.loads(l) for l in open(sys.argv[1], errors="replace") if l.startswith("{")]
v = sorted(r["latency_us"] for r in recs
           if r.get("resolved") == sys.argv[2] and isinstance(r.get("latency_us"), (int, float)))
held = sorted({r.get("labels", "-") or "none" for r in recs if r.get("resolved") == sys.argv[2] and "latency_us" in r})
print(statistics.median(v) if v else "nan", "/".join(held) or "-")' "$T/rec" "$f")"
    echo "$(awk '{print $2, $3, $4}' <<<"$o") $d" >> "$T/lat-$kind-$tag"
}
for i in $(seq "$RL"); do
    for kind in allowed denied unknown; do
        case "$kind" in allowed) f="$T/f" ;; denied) f="$T/d" ;; unknown) f="$T/u" ;; esac
        [ -n "$W142" ] && one "$W142" "$T/p142.txt" "$kind" "$f" v142
        one "$HERE/warden" "$T/p142.txt" "$kind" "$f" v146
        one "$HERE/warden" "$T/p146.txt" "$kind" "$f" v146none
        one "$HERE/warden" "$T/p146.txt" "$kind" "$f" v146held "$T/l"
    done
done
# col KIND TAG: "p50 / p90 / decide" medians over the rounds
col() {
    [ -s "$T/lat-$1-$2" ] || { printf '%26s' "-"; return; }
    python3 -c '
import statistics, sys
rows = [l.split() for l in open(sys.argv[1])]
m = lambda i: statistics.median(float(r[i]) for r in rows)
print("%7.1f %7.1f %8.1f" % (m(0), m(1), m(3)), end="")' "$T/lat-$1-$2"
    printf '   '
}
okc() { awk '{print $3}' "$T/lat-$1-$2" 2>/dev/null | sort -u | tr '\n' ' '; }
lab() { awk '{print $5}' "$T/lat-$1-$2" 2>/dev/null | sort -u | tr '\n' ' '; }
# the held runs' decisions must each carry phi,pci, and the none runs' none
for kind in allowed denied unknown; do
    [ "$(lab "$kind" v146held)" = "phi,pci " ] || { echo "latency_v1460: the held runs' $kind decisions carry labels '$(lab "$kind" v146held)', not phi,pci" >&2; exit 1; }
    [ "$(lab "$kind" v146none)" = "none " ] || { echo "latency_v1460: the unheld runs' $kind decisions carry labels '$(lab "$kind" v146none)', not none" >&2; exit 1; }
done
host() { printf '%s, %s CPU(s), kernel %s' "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')" "$(nproc)" "$(uname -r)"; }
{
    echo "# v1.46.0 latency (tests/latency_v1460.sh, N=$N, RL=$RL), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "host: $(host)"
    echo "Warden $(sed -n 's/.*"warden":"\([0-9.]*\)".*/\1/p' "$T/rec" | head -1) at $(git -C "$TOP" rev-parse --short HEAD 2>/dev/null || echo '?')$(git -C "$TOP" diff --quiet HEAD -- varek/v1_4 2>/dev/null || echo ' (with changes not committed)')$( [ -n "$W142" ] && echo ', against the v1.42.0 tag built here' )"
    echo "${LAT_HOST_NOTE:-the host: where the script ran; the figures, of this host, compared with each other: not a benchmark of the Warden}"
    echo
    echo "## opens: v1.42, v1.46, and v1.46 with labels, none held and two held"
    echo "each cell: p50 and p90 as the agent sees the call, then the Warden's own time per decision (p50 of latency_us); microseconds, medians of $RL rounds of $N calls"
    echo
    printf '%-20s %-26s %-26s %-26s %-26s\n' "open" "v1.42" "v1.46" "v1.46, labels, none held" "v1.46, phi and pci held"
    printf '%-20s %-26s %-26s %-26s %-26s\n' "" "  p50     p90   decide" "  p50     p90   decide" "  p50     p90   decide" "  p50     p90   decide"
    for kind in allowed denied unknown; do
        case "$kind" in allowed) l="allowed (read)" ;; denied) l="denied by a rule" ;; unknown) l="no rule (UNKNOWN)" ;; esac
        printf '%-20s %s%s%s%s\n' "$l" "$(col "$kind" v142)" "$(col "$kind" v146)" "$(col "$kind" v146none)" "$(col "$kind" v146held)"
    done
    echo
    echo "calls that succeeded each run: allowed $(okc allowed v146held)(of $N), denied $(okc denied v146held), unknown $(okc unknown v146held)"
    echo "the decisions' labels: none held, $(lab allowed v146none)in every run; held, $(lab allowed v146held)in every run"
    echo "v1.42 and v1.46: require warden 1.29, the same allow and deny rules. With labels: require warden 1.46, label phi, label pci,"
    echo "label tel open, the same rules, then allow path ... label=phi,pci (the file the held runs open first), allow path ... label=tel,"
    echo "allow path ... holding=phi and deny path ... write holding=phi,pci, none naming the bench's files."
} > "$OUT"
echo "latency_v1460: written to $OUT"
cat "$OUT"
