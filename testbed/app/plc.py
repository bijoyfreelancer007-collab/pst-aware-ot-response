"""Software PLC with an embedded water-tank model (EAAI testbed).

One process = one PLC controlling one tank. Modbus register map:
  Coils:            0 pump_cmd (used only in manual mode), 1 outflow_valve,
                    2 manual_mode, 3 safe_state (hold: pump off, outlet closed;
                    no hazard, but consumer demand goes unserved)
  Holding regs:     0 sp_low (mm), 1 sp_high (mm)
  Input regs:       0 level (mm), 1 pump_on, 2 net_rate*10+1000 (mm/s),
                    3 alarm bits (1=HH, 2=LL), 4 demand*10 (mm/s)
  Discrete inputs:  0 HH alarm, 1 LL alarm
Hazard: level >= HH_MM (overflow imminent) or level <= LL_MM (supply loss).
There is no separate safety instrumented system in this model (stated as an
assumption of the testbed).
"""
import asyncio
import csv
import math
import os
import random
import time

from modbus import DataModel, ModbusServer
import pst as pstmod

NAME = os.environ.get("PLC_NAME", "plc1")
SEED = int(os.environ.get("SEED", "1"))
RUN_DIR = os.environ.get("RUN_DIR", "/runs")
CONTROL_DIR = os.environ.get("CONTROL_DIR", "/control")
PORT = int(os.environ.get("MODBUS_PORT", "502"))
TICK = float(os.environ.get("TICK_S", "0.1"))
LOG_EVERY = float(os.environ.get("TELEMETRY_EVERY_S", "0.5"))

TANK_MAX_MM = 1100.0      # physical top of tank
OVERFLOW_MM = 1000.0      # spill point
HH_MM = 950.0             # high-high hazard threshold
LL_MM = 100.0             # low-low hazard threshold
PUMP_RATE = float(os.environ.get("PUMP_RATE", "9.0"))      # mm/s when pump on
DEMAND_BASE = float(os.environ.get("DEMAND_BASE", "4.0"))  # mm/s
DEMAND_AMP = float(os.environ.get("DEMAND_AMP", "1.5"))
DEMAND_PERIOD = float(os.environ.get("DEMAND_PERIOD", "300"))

rng = random.Random(f"{NAME}-{SEED}")


class Tank:
    def __init__(self, rng):
        self.rng = rng
        self.level = rng.uniform(450, 650)
        self.phase = rng.uniform(0, 2 * math.pi)
        self.noise = 0.0
        self.pump = 0
        self.spilled = 0.0
        self.unserved = 0.0     # consumer demand not delivered (mm of level equivalent)
        self.demand = DEMAND_BASE
        self.inflow = 0.0
        self.outflow = 0.0

    def step(self, t, dt, valve_open):
        # slowly varying consumer demand: sinusoid + Ornstein-Uhlenbeck noise
        self.noise += -0.05 * self.noise * dt + 0.15 * math.sqrt(dt) * self.rng.gauss(0, 1)
        self.demand = max(0.5, DEMAND_BASE + DEMAND_AMP * math.sin(
            2 * math.pi * t / DEMAND_PERIOD + self.phase) + self.noise)
        self.inflow = PUMP_RATE if self.pump else 0.0
        self.outflow = self.demand if (valve_open and self.level > 0) else 0.0
        self.unserved += (self.demand - self.outflow) * dt
        self.level += (self.inflow - self.outflow) * dt
        if self.level > OVERFLOW_MM:
            self.spilled += self.level - OVERFLOW_MM
            self.level = OVERFLOW_MM
        self.level = max(0.0, self.level)


class Plc:
    def __init__(self, log=True, seed=None):
        self.m = DataModel()
        self.m.coils[1] = 1          # outflow valve open
        self.m.holding[0] = 400      # sp_low
        self.m.holding[1] = 700      # sp_high
        self.rng = rng if seed is None else random.Random(f"{NAME}-{seed}")
        self.tank = Tank(self.rng)
        self.HH = HH_MM
        self.LL = LL_MM
        self.blocked = set()
        self._block_mtime = None
        self.log = log
        if not log:                  # headless mode for the simulation harness
            return
        os.makedirs(RUN_DIR, exist_ok=True)
        self.req_f = open(os.path.join(RUN_DIR, f"{NAME}_requests.csv"), "w", newline="")
        self.req_w = csv.writer(self.req_f)
        self.req_w.writerow(["t", "src_ip", "src_port", "unit", "fc", "addr", "count", "values", "status"])
        self.tel_f = open(os.path.join(RUN_DIR, f"{NAME}_telemetry.csv"), "w", newline="")
        self.tel_w = csv.writer(self.tel_f)
        self.tel_w.writerow(["t", "level", "pump", "valve", "manual", "safe", "sp_low", "sp_high",
                             "demand", "inflow", "outflow", "hh", "ll", "spilled", "unserved"])

    # ---- block list (written by the response engine) ----
    def refresh_blocklist(self):
        path = os.path.join(CONTROL_DIR, f"blocklist_{NAME}.txt")
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            if self.blocked:
                self.blocked = set()
            self._block_mtime = None
            return
        if mtime != self._block_mtime:
            self._block_mtime = mtime
            with open(path) as f:
                self.blocked = {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}

    def is_blocked(self, ip):
        return ip in self.blocked

    def pst(self, kind, level, net, reg):
        return pstmod.estimate(kind, level, net, reg)

    def on_request(self, i):
        self.req_w.writerow([f"{i['t']:.4f}", i["src_ip"], i["src_port"], i["unit"], i["fc"],
                             i["addr"], i["count"], i["values"], i["status"]])

    # ---- control logic, one scan per tick ----
    def scan(self, t, dt):
        c, h, tank = self.m.coils, self.m.holding, self.tank
        if c[3]:                       # safe state: hold the tank (pump off, outlet closed)
            tank.pump = 0
        elif c[2]:                     # manual mode: pump follows pump_cmd
            tank.pump = c[0]
        else:                          # automatic hysteresis control
            if tank.level <= h[0]:
                tank.pump = 1
            elif tank.level >= h[1]:
                tank.pump = 0
        valve_open = int(c[1] and not c[3])
        tank.step(t, dt, valve_open)
        hh = int(tank.level >= HH_MM)
        ll = int(tank.level <= LL_MM)
        net = tank.inflow - tank.outflow
        self.m.input[0] = int(round(tank.level))
        self.m.input[1] = tank.pump
        self.m.input[2] = max(0, min(65535, int(round(net * 10)) + 1000))
        self.m.input[3] = hh | (ll << 1)
        self.m.input[4] = int(round(tank.demand * 10))
        self.m.discrete[0], self.m.discrete[1] = hh, ll
        return hh, ll

    def log_telemetry(self, t, hh, ll):
        c, h, tank = self.m.coils, self.m.holding, self.tank
        self.tel_w.writerow([f"{t:.3f}", f"{tank.level:.2f}", tank.pump, c[1], c[2], c[3], h[0], h[1],
                             f"{tank.demand:.3f}", f"{tank.inflow:.2f}", f"{tank.outflow:.3f}",
                             hh, ll, f"{tank.spilled:.2f}", f"{tank.unserved:.2f}"])

    async def run(self):
        server = ModbusServer(self.m, port=PORT, on_request=self.on_request,
                              is_blocked=self.is_blocked)
        await server.start()
        print(f"{NAME}: listening on {PORT}, level={self.tank.level:.1f}", flush=True)
        t0 = time.time()
        last_log = last_flush = last_block = 0.0
        next_tick = time.monotonic()
        while True:
            now = time.time()
            hh, ll = self.scan(now - t0, TICK)
            if now - last_block >= 0.2:
                self.refresh_blocklist()
                last_block = now
            if now - last_log >= LOG_EVERY:
                self.log_telemetry(now, hh, ll)
                last_log = now
            if now - last_flush >= 1.0:
                self.req_f.flush()
                self.tel_f.flush()
                last_flush = now
            next_tick += TICK
            await asyncio.sleep(max(0.0, next_tick - time.monotonic()))


if __name__ == "__main__":
    asyncio.run(Plc().run())
