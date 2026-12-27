#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# crosscheck.sh — make crosscheck: the decision procedure against the SMT
# solver (tools/smt_crosscheck.py), in four parts that need nothing of each
# other, side by side: every policy in the repository, and the fuzzed policies
# of seeds 1, 2 and 3. One after another they took 35 to 59 minutes on a CI
# host, by the host's speed, and arm64_sweep.sh gives a suite 60.
#
# Each part's output is printed whole, in that order, also when this is
# stopped before the end. Exit status 1 if a part found a disagreement or did
# not finish.
set -u
cd "$(dirname "$0")/.." || exit 1
D="$(mktemp -d)" || exit 1
export TMPDIR="$D"    # the parts' own files go with it
CC=(python3 -u tools/smt_crosscheck.py --vdp tools/vdp_check --cert tools/vdp_cert_check --queries 60)
PARTS=(repository 1 2 3) PIDS=()
show() {
    for p in "${PARTS[@]}"; do
        echo "== crosscheck: $([ "$p" = repository ] && echo "the repository's policies" || echo "seed $p") ($(cat "$D/$p.end" 2> /dev/null || echo "not finished"))"
        cat "$D/$p.out"
    done
    rm -rf "$D"
}
trap 'kill "${PIDS[@]}" 2> /dev/null; wait; show; exit 1' INT TERM
for p in "${PARTS[@]}"; do
    if [ "$p" = repository ]; then
        A=(policy.txt conformance_policy.txt policies/*.txt tests/*policy*.txt)
    else
        A=(--fuzz 300 --fuzz-v146 200 --fuzz-v148 200 --fuzz-v151 200 --fuzz-v152 200 --fuzz-v155 100 --fuzz-v156 100
           --fuzz-v157 100 --fuzz-v158 100 --fuzz-v160 100 --seed "$p")
    fi
    (
        trap 'kill $! 2> /dev/null; exit 1' INT TERM
        SECONDS=0
        "${CC[@]}" "${A[@]}" > "$D/$p.out" 2>&1 &
        wait $!; rc=$?
        echo "$SECONDS s, exit $rc" > "$D/$p.end"
        exit $rc
    ) &
    PIDS+=($!)
done
rc=0
for i in "${PIDS[@]}"; do wait "$i" || rc=1; done
show
exit $rc
