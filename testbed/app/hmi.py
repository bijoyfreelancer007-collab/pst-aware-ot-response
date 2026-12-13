"""HMI / SCADA client for the EAAI testbed.

Polls every PLC every POLL_S seconds and performs legitimate operator actions:
  - setpoint adjustments at random times (mean SETPOINT_MEAN_S per PLC)
  - occasional maintenance in manual mode (MAINT_PER_HOUR per PLC), which is
    legitimate but rare, so it is a realistic source of false alarms.
Every action is logged to hmi_actions.csv so it can be labelled as benign.
"""
import asyncio
import csv
import os
import random
import time

from modbus import ModbusClient, ModbusError

PLCS = [p for p in os.environ.get("PLC_HOSTS", "plc1,plc2").split(",") if p]
SEED = int(os.environ.get("SEED", "1"))
RUN_DIR = os.environ.get("RUN_DIR", "/runs")
POLL_S = float(os.environ.get("POLL_S", "0.5"))
SETPOINT_MEAN_S = float(os.environ.get("SETPOINT_MEAN_S", "240"))
MAINT_PER_HOUR = float(os.environ.get("MAINT_PER_HOUR", "2"))

rng = random.Random(f"hmi-{SEED}")
os.makedirs(RUN_DIR, exist_ok=True)
poll_f = open(os.path.join(RUN_DIR, "hmi_poll.csv"), "w", newline="")
poll_w = csv.writer(poll_f)
poll_w.writerow(["t", "plc", "ok", "latency_ms", "level", "pump", "manual", "safe", "sp_low", "sp_high", "error"])
act_f = open(os.path.join(RUN_DIR, "hmi_actions.csv"), "w", newline="")
act_w = csv.writer(act_f)
act_w.writerow(["t", "plc", "action", "detail", "ok", "error"])


def log_action(plc, action, detail, ok, err=""):
    act_w.writerow([f"{time.time():.4f}", plc, action, detail, int(ok), err])
    act_f.flush()


async def poller(plc, client):
    while True:
        t = time.time()
        try:
            ir = await client.read_input(0, 5)
            co = await client.read_coils(0, 4)
            hr = await client.read_holding(0, 2)
            poll_w.writerow([f"{t:.4f}", plc, 1, f"{(time.time() - t) * 1000:.2f}",
                             ir[0], ir[1], co[2], co[3], hr[0], hr[1], ""])
        except (ModbusError, OSError, asyncio.TimeoutError) as exc:
            poll_w.writerow([f"{t:.4f}", plc, 0, "", "", "", "", "", "", "", repr(exc)[:80]])
            await client.close()
        poll_f.flush()
        await asyncio.sleep(max(0.0, POLL_S - (time.time() - t)))


async def operator(plc, client):
    """Legitimate operator actions on one PLC."""
    next_sp = time.time() + rng.expovariate(1 / SETPOINT_MEAN_S)
    maint_rate = MAINT_PER_HOUR / 3600.0
    next_maint = time.time() + (rng.expovariate(maint_rate) if maint_rate > 0 else 1e12)
    while True:
        now = time.time()
        try:
            if now >= next_sp:
                lo, hi = rng.randint(350, 450), rng.randint(650, 750)
                await client.write_registers(0, [lo, hi])
                log_action(plc, "setpoints", f"{lo}|{hi}", True)
                next_sp = now + rng.expovariate(1 / SETPOINT_MEAN_S)
            if now >= next_maint:
                log_action(plc, "maintenance_start", "manual pump test 15 s", True)
                await client.write_coil(2, 1)          # manual mode
                await client.write_coil(0, 1)          # pump on
                await asyncio.sleep(15)
                await client.write_coil(0, 0)
                await client.write_coil(2, 0)          # back to automatic
                log_action(plc, "maintenance_end", "", True)
                next_maint = time.time() + rng.expovariate(maint_rate)
        except (ModbusError, OSError, asyncio.TimeoutError) as exc:
            log_action(plc, "failed", "", False, repr(exc)[:80])
            await client.close()
            await asyncio.sleep(2)
        await asyncio.sleep(0.5)


async def main():
    tasks = []
    for plc in PLCS:
        tasks.append(poller(plc, ModbusClient(plc)))
        tasks.append(operator(plc, ModbusClient(plc)))
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
