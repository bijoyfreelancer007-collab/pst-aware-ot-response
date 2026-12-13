#!/usr/bin/env bash
# EAAI project, step 2: build the testbed and run a 2-minute smoke test.
# Expects the testbed folder at ~/eaai/testbed. Needs sudo for tcpdump.
#   bash ~/02_testbed_smoke.sh 2>&1 | tee ~/02_smoke.log
# What it does: starts 2 PLCs + HMI + EWS + attacker, captures Modbus traffic,
# at t=30 s the attacker raises plc1's high setpoint to 990 mm (setpoint
# manipulation), then checks that the tank level rises, that the capture and
# the PLC logs agree, and prints a short summary.
set -euo pipefail
cd ~/eaai/testbed
export HOST_UID=$(id -u) HOST_GID=$(id -g)
RUN=runs/smoke_$(date +%Y%m%d_%H%M%S)
mkdir -p "$RUN" control
export RUN_DIR="./$RUN" SEED=1

df -h / | tail -1
docker build -q --build-arg BASE_IMAGE="${BASE_IMAGE:-python:3.12-slim}" -t eaai-testbed:0.1 . >/dev/null
docker compose up -d
sudo -v
sudo timeout 100 tcpdump -i br-eaai-ot -n -s 128 -Z "$USER" -w "$RUN/capture.pcap" tcp port 502 >/dev/null 2>&1 &
sleep 30
docker compose exec -T attacker python -c "
import asyncio
from modbus import ModbusClient
async def m():
    c = ModbusClient('10.77.0.11')
    print('plc1 setpoints before:', await c.read_holding(0, 2))
    await c.write_register(1, 990)
    print('plc1 setpoints after :', await c.read_holding(0, 2))
asyncio.run(m())"
sleep 75
docker compose down
sleep 2
python3 tools/pcap2modbus.py "$RUN/capture.pcap" "$RUN/modbus.csv"
python3 - "$RUN" <<'PY'
import csv, sys, os
run = sys.argv[1]
tel = list(csv.DictReader(open(f"{run}/plc1_telemetry.csv")))
lv = [float(r["level"]) for r in tel]
hz = sum(int(r["hh"]) or int(r["ll"]) for r in tel) * 0.5
cap = [r for r in csv.DictReader(open(f"{run}/modbus.csv")) if r["dir"] == "req" and r["fc"]]
att = [r for r in cap if r["src"] == "10.77.0.66"]
t0, t1 = float(cap[0]["t"]), float(cap[-1]["t"])
logs = sum(1 for p in ("plc1", "plc2") for r in csv.DictReader(open(f"{run}/{p}_requests.csv"))
           if t0 <= float(r["t"]) <= t1 and r["status"] == "ok")
polls = list(csv.DictReader(open(f"{run}/hmi_poll.csv")))
ok = sum(int(r["ok"]) for r in polls)
print("---- SUMMARY ----")
print(f"plc1 level: start {lv[0]:.0f} mm, max {max(lv):.0f} mm, end {lv[-1]:.0f} mm; seconds in hazard: {hz:.1f}")
print(f"captured Modbus requests: {len(cap)} (attacker: {len(att)}); "
      f"PLC-logged requests in the same time window: {logs} (should be within a few of each other)")
print(f"HMI polls ok: {ok}/{len(polls)}")
print("files:", sorted(os.listdir(run)))
PY
echo "SMOKE TEST DONE: $RUN"
