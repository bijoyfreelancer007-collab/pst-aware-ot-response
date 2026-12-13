#!/usr/bin/env bash
# EAAI project, step 3: live validation + full simulation sweep.
# Expects ~/eaai/testbed present and step 1 (Docker, venv) done.
#   bash ~/03_run_experiment.sh 2>&1 | tee ~/03_experiment.log
# Part A (live, ~4 min): for two attacks, run the real pipeline in Docker
#   (attacker -> captured traffic -> real detector) to confirm the detector
#   fires on attacks and stays quiet on benign traffic. This is the fidelity
#   check for the simulation's detector-confidence model.
# Part B (simulation, a few min): run all attacks x 5 policies x N seeds through
#   the closed-loop harness that reuses the tank model, then summarise + plot.
set -euo pipefail
cd ~/eaai/testbed
export HOST_UID=$(id -u) HOST_GID=$(id -g)
: "${BASE_IMAGE:=python:3.12-slim}"; export BASE_IMAGE
VENV="$HOME/eaai-venv/bin/python"
[ -x "$VENV" ] || VENV=python3
STAMP=$(date +%Y%m%d_%H%M%S)
OUT="runs/exp_$STAMP"; mkdir -p "$OUT" control
df -h / | tail -1

docker build -q --build-arg BASE_IMAGE="$BASE_IMAGE" -t eaai-testbed:0.1 . >/dev/null

echo "==== PART A: live validation ===="
for atk in setpoint pump_on; do
  RUN="$OUT/live_$atk"; mkdir -p "$RUN"
  RUN_DIR="./$RUN" docker compose up -d >/dev/null 2>&1
  sudo -v
  sudo timeout 95 tcpdump -i br-eaai-ot -n -s 128 -Z "$USER" -w "$RUN/cap.pcap" tcp port 502 >/dev/null 2>&1 &
  sleep 25
  docker compose exec -T attacker python attacker.py "$atk" 10.77.0.11 | tail -1
  sleep 55
  docker compose down >/dev/null 2>&1
  sleep 1
  python3 tools/pcap2modbus.py "$RUN/cap.pcap" "$RUN/modbus.csv"
  echo "  detector, all sources:"; python3 app/detector.py "$RUN/modbus.csv" "$RUN/alerts.csv" 0.5
  grep -v 10.77.0.66 "$RUN/modbus.csv" > "$RUN/benign.csv"
  echo "  detector, benign only (should be ~0):"; python3 app/detector.py "$RUN/benign.csv" "$RUN/benign_alerts.csv" 0.5
done

echo "==== PART B: simulation sweeps ===="
cd app
"$VENV" sweep.py --out "../$OUT/sweeps" --seeds "${SEEDS:-40}"
cd ..
"$VENV" tools/analyze.py "$OUT/sweeps" "$OUT/analysis"
echo "==== KEY RESULT: detector-quality crossover ===="
"$VENV" - "$OUT/analysis/summary_det.csv" <<'PY'
import csv, sys
rows=list(csv.DictReader(open(sys.argv[1])))
print(f"{'policy':20}{'shift':>6}{'hazard_s':>9}{'hmi_lost':>9}{'falseC':>8}")
for r in rows:
    if r['policy'] in ('always_auto','confidence','pst_aware','pst_aware_observed'):
        print(f"{r['policy']:20}{r['det_shift']:>6}{r['hazard_s_mean']:>9}{r['hmi_lost_s_mean']:>9}{r['false_contain_mean']:>8}")
PY
echo "EXPERIMENT DONE: $OUT"
ls "$OUT/analysis"
