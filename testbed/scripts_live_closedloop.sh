#!/usr/bin/env bash
# Live closed-loop validation: for each attack, run the testbed with the live
# response engine under two policies (always_human and pst_aware) and record the
# live tank's seconds-in-hazard, to compare against the simulation.
set -euo pipefail
cd "$(dirname "$0")"
export HOST_UID=$(id -u) HOST_GID=$(id -g)
: "${BASE_IMAGE:=python:3.12-slim}"; export BASE_IMAGE
docker build -q --build-arg BASE_IMAGE="$BASE_IMAGE" -t eaai-testbed:0.1 . >/dev/null
OUT="runs/live_cl_$(date +%H%M%S)"; mkdir -p "$OUT" control
: > control/blocklist_plc1.txt

run_one() {
  local attack=$1
  local policy=$2
  local rundir="$OUT/${attack}_${policy}"
  mkdir -p "$rundir"; : > control/blocklist_plc1.txt
  RUN_DIR="./$rundir" docker compose up -d plc1 plc2 hmi ews attacker >/dev/null 2>&1
  sleep 20                                  # settle
  # launch attack on plc1
  docker compose exec -d -T attacker python attacker.py "$attack" 10.77.0.11 >/dev/null 2>&1 || true
  # launch the live responder for this policy
  docker compose exec -e POLICY="$policy" -e ATTACK="$attack" -e TARGET=10.77.0.11 \
    -e PLC_NAME=plc1 -e HANDLE_S=120 -T ews python responder.py > "$rundir/responder.log" 2>&1 &
  local rpid=$!
  sleep 160                                 # let the scenario play out
  wait $rpid 2>/dev/null || true
  docker compose down >/dev/null 2>&1; sleep 1
  # live hazard seconds for plc1 (telemetry logged every 0.5 s)
  python3 - "$rundir/plc1_telemetry.csv" "$attack" "$policy" <<'PY'
import csv, sys
rows=list(csv.DictReader(open(sys.argv[1])))
hz=sum(1 for r in rows if int(r["hh"]) or int(r["ll"]))*0.5
mx=max(float(r["level"]) for r in rows); mn=min(float(r["level"]) for r in rows)
print(f"LIVE {sys.argv[2]:9} {sys.argv[3]:12} hazard_s={hz:6.1f}  level[min={mn:.0f},max={mx:.0f}]")
PY
}

for atk in setpoint pump_on pump_off; do
  for pol in always_human confidence pst_aware; do
    run_one "$atk" "$pol"
  done
done
echo "LIVE CLOSED-LOOP DONE: $OUT"
