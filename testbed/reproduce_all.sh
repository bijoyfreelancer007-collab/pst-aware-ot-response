#!/usr/bin/env bash
# Regenerate every simulation result (CSV) and figure used in the paper.
# Usage:  bash reproduce_all.sh [PYTHON]
#   PYTHON defaults to python3 and needs numpy, scipy, scikit-learn, matplotlib
#   (e.g. a venv:  bash reproduce_all.sh ~/pst-venv/bin/python).
# Runtime: about 15 minutes on a laptop. All runs are seeded and deterministic.
# The live closed-loop table is produced separately by scripts_live_closedloop.sh
# (it needs Docker and runs in real time).
set -euo pipefail
cd "$(dirname "$0")/app"
PY=${1:-python3}
R=../../results
F=../../paper/figures
mkdir -p "$R" "$F"

$PY sweep.py      --proc tank     --out $R/tank     --seeds 40   # main, stealth, load (tank)
$PY sweep.py      --proc pressure --out $R/pressure --seeds 40   # same on the pressure vessel
$PY robustness.py --out $R/tank --seeds 40                       # c_hi, noise/spoof, k, integrity gate
$PY learned_exp.py --out $R/learned_tank --seeds 40              # learned (gradient-boosted) detector
$PY experiments.py --out $R/extra --seeds 40                     # drift, analysts, graded, maintenance, compromised station
$PY rl_baseline.py --out $R/rl.csv                               # learned RL response agent
$PY significance.py $R/tank/main.csv | tee $R/significance.txt   # paired tests (tank)
$PY significance.py $R/pressure/main.csv | tee $R/significance_pressure.txt  # (pressure)

$PY ../tools/analyze.py $R/tank $F                               # tank figures
TMP=$(mktemp -d)
$PY ../tools/analyze.py $R/pressure "$TMP"                        # pressure figures
cp "$TMP/sweeps.png" $F/pressure_sweeps.png
cp "$TMP/sweeps.pdf" $F/pressure_sweeps.pdf
rm -rf "$TMP" $F/summary_*.csv $F/tradeoff.png
$PY ../tools/paper_numbers.py $R > /dev/null                      # every number in the paper -> $R/paper_numbers.txt
echo "ALL RESULTS AND FIGURES REGENERATED"
