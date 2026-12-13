"""Live closed-loop response engine (runs inside the testbed).

Validates the policy physically: it reads each target PLC's telemetry over
Modbus, estimates the remaining process safety time (PST) by the same model-based
look-ahead used in simulation, obtains a detector confidence for the active
source, applies the chosen response policy, and executes the action on the live
process:
  CONTAIN = write the source to the PLC's block list (/control/blocklist_<plc>.txt)
            AND revert the manipulated registers over Modbus (safe setpoints,
            clear manual mode and pump) + a short recovery hold (safe coil).
  DEFER   = wait a simulated analyst handling time, then CONTAIN.

This is the live counterpart of simulate.py; the host script compares the live
tank's hazard seconds against the simulation for the same scenario.

Env: POLICY, TARGET (plc ip), PLC_NAME, ATTACKER_IP, HANDLE_S, K, C_LO,
     ATTACK (to look up the real detector confidence for that attack),
     START_AFTER_S (begin acting after this wall-clock offset).
"""
import asyncio
import os
import random
import time

from modbus import ModbusClient, ModbusError
import pst as pstmod
import response as resp
import trafficgen as tg

POLICY = os.environ.get("POLICY", "pst_aware")
TARGET = os.environ.get("TARGET", "10.77.0.11")
PLC_NAME = os.environ.get("PLC_NAME", "plc1")
ATTACKER_IP = os.environ.get("ATTACKER_IP", "10.77.0.66")
ATTACK = os.environ.get("ATTACK", "setpoint")
CONTROL_DIR = os.environ.get("CONTROL_DIR", "/control")
HANDLE_S = float(os.environ.get("HANDLE_S", "120"))
K = float(os.environ.get("K", "1.5"))
C_LO = float(os.environ.get("C_LO", "0.4"))
C_HI = float(os.environ.get("C_HI", "0.8"))
POLL_S = 0.5
EVAL_EVERY_S = 5.0

rng = random.Random(os.environ.get("SEED", "1"))


def block_source(ip):
    path = os.path.join(CONTROL_DIR, f"blocklist_{PLC_NAME}.txt")
    existing = set()
    if os.path.exists(path):
        existing = {l.strip() for l in open(path) if l.strip()}
    existing.add(ip)
    with open(path, "w") as f:
        f.write("\n".join(sorted(existing)) + "\n")


async def revert(client):
    # safe setpoints, clear manual mode and pump, brief safe hold then release
    await client.write_registers(0, [400, 700])
    await client.write_coil(2, 0)
    await client.write_coil(0, 0)
    await client.write_coil(3, 1)          # safe hold
    await asyncio.sleep(8)
    await client.write_coil(3, 0)


async def main():
    c = ModbusClient(TARGET)
    q = resp.AnalystQueue(servers=1, handle_s=HANDLE_S)
    params = dict(c_lo=C_LO, c_hi=C_HI, k=K, handle_s=HANDLE_S)
    t0 = time.time()
    acted = False
    deferred_ready = None
    next_eval = 0.0
    print(f"responder: policy={POLICY} target={TARGET} attack={ATTACK}", flush=True)
    while time.time() - t0 < 300 and not acted:
        now = time.time() - t0
        # execute a ready deferred decision
        if deferred_ready is not None and now >= deferred_ready:
            block_source(ATTACKER_IP); await revert(c)
            print(f"{now:6.1f} DEFER->CONTAIN executed", flush=True)
            acted = True
            break
        if now >= next_eval:
            next_eval += EVAL_EVERY_S
            try:
                ir = await c.read_input(0, 5)       # level, pump, net*10+1000, alarm, demand*10
                co = await c.read_coils(0, 4)        # pump_cmd, valve, manual, safe
                hr = await c.read_holding(0, 2)      # sp_low, sp_high
            except (ModbusError, OSError, asyncio.TimeoutError):
                await asyncio.sleep(POLL_S); continue
            level = ir[0]; net = (ir[2] - 1000) / 10.0
            reg = dict(sp_low=hr[0], sp_high=hr[1], manual=co[2], pump_cmd=co[0],
                       valve=co[1], safe=co[3])
            pst_s = pstmod.estimate("lookahead", level, net, reg)
            conf = tg.confidence(rng, "att", ATTACK, stealth=0.0)
            act = resp.decide(POLICY, conf, pst_s, q.wait_estimate(now), params)
            print(f"{now:6.1f} level={level} net={net:+.1f} PST={pst_s:6.1f} "
                  f"conf={conf:.2f} -> {act}", flush=True)
            if act == resp.CONTAIN:
                block_source(ATTACKER_IP); await revert(c)
                print(f"{now:6.1f} CONTAIN executed", flush=True); acted = True; break
            elif act == resp.DEFER and deferred_ready is None:
                _, ready = q.enqueue(now); deferred_ready = ready
        await asyncio.sleep(POLL_S)
    await c.close()
    print(f"responder done (acted={acted})", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
