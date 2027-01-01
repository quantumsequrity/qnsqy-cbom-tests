#!/bin/bash
# Runs on a GitHub machine with Docker. The two fuzzing smoke tests that coturn's AGENTS.md names (fuzzing/run-local.sh ASan 0 -runs=1 and ASan 1 -runs=1),
# on today's main with our change (coturn.patch), and for comparison on main without it.
set -u; cd "$(mktemp -d)"; git clone -q --depth 1 https://github.com/coturn/coturn before; echo "coturn main $(git -C before rev-parse HEAD)"
cp -a before after; git -C after apply --whitespace=error-all "$GITHUB_WORKSPACE/coturn.patch" && echo "the change fits" || { echo "THE CHANGE DOES NOT FIT"; exit 1; }
bad=0
for w in before after; do for n in 0 1; do (cd $w && COTURN_FUZZ_IMAGE=fuzz-$w bash fuzzing/run-local.sh ASan $n -runs=1) > $w$n.log 2>&1; r=$?
  echo "$w: ASan $n -runs=1: exit $r | $(grep -oE 'Done [0-9]+ runs' $w$n.log | tail -n 1) | errors reported: $(grep -cE 'ERROR: (Address|Leak|lib)' $w$n.log)"; [ $r = 0 ] || { bad=$((bad + 1)); tail -n 15 $w$n.log; }; done; done
echo "RESULT: $((4 - bad)) of 4 good"; [ $bad = 0 ]
