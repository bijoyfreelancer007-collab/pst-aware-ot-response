"""Second testbed process: a gas pressure vessel with NONLINEAR dynamics.

Same Modbus register map and control semantics as the water tank (plc.py), so
the attacker, HMI traffic, detector, and response policy are byte-for-byte
identical; only the physics differ. This tests whether PST-aware deferral
generalises to a process with different, faster, and nonlinear dynamics.

Pressure P (kPa) in [0, 1000]. A compressor adds gas at a constant rate when on;
a relief/consumer removes gas with an orifice-like NONLINEAR outflow
proportional to sqrt(P), plus a small time-varying consumer load. Automatic
hysteresis control toggles the compressor between sp_low and sp_high. Hazard:
overpressure P >= HH or underpressure P <= LL. Rate constants are ~4-5x faster
than the tank, so a manipulation reaches a hazard in roughly 10-30 s.

Register map (identical to plc.py):
  Coils:        0 compressor_cmd (manual only), 1 relief/consumer valve,
                2 manual_mode, 3 safe_state (compressor off + valve shut)
  Holding regs: 0 sp_low (kPa), 1 sp_high (kPa)
"""
import math
import random

from modbus import DataModel

HH_KPA = 950.0
LL_KPA = 100.0
MAXP = 1000.0
COMP_RATE = 60.0      # kPa/s added when compressor on
CV = 1.2             # orifice coefficient: outflow = CV*sqrt(P)  (nonlinear)
LOAD_BASE = 3.0
LOAD_AMP = 2.0
LOAD_PERIOD = 120.0


class PState:
    """State object; attribute names match Tank so the harness is unchanged.
    `level` holds the pressure; `spilled` is relief-vented over-pressure."""

    def __init__(self, rng):
        self.rng = rng
        self.level = rng.uniform(450, 650)
        self.phase = rng.uniform(0, 2 * math.pi)
        self.noise = 0.0
        self.pump = 0
        self.spilled = 0.0
        self.unserved = 0.0
        self.demand = LOAD_BASE
        self.inflow = 0.0
        self.outflow = 0.0

    def step(self, t, dt, valve_open):
        self.noise += -0.05 * self.noise * dt + 0.25 * math.sqrt(dt) * self.rng.gauss(0, 1)
        load = max(0.0, LOAD_BASE + LOAD_AMP * math.sin(
            2 * math.pi * t / LOAD_PERIOD + self.phase) + self.noise)
        self.demand = load
        self.inflow = COMP_RATE if self.pump else 0.0
        orifice = CV * math.sqrt(max(0.0, self.level)) if valve_open else 0.0
        self.outflow = orifice + (load if valve_open else 0.0)
        self.unserved += (load if not valve_open else 0.0) * dt
        self.level += (self.inflow - self.outflow) * dt
        if self.level > MAXP:
            self.spilled += self.level - MAXP
            self.level = MAXP
        self.level = max(0.0, self.level)


class Pressure:
    def __init__(self, log=False, seed=None):
        self.m = DataModel()
        self.m.coils[1] = 1          # relief/consumer valve open
        self.m.holding[0] = 400      # sp_low
        self.m.holding[1] = 700      # sp_high
        self.rng = random.Random(f"pressure-{seed}")
        self.tank = PState(self.rng)
        self.HH = HH_KPA
        self.LL = LL_KPA
        self.blocked = set()
        self.log = log

    def is_blocked(self, ip):
        return ip in self.blocked

    def scan(self, t, dt):
        c, h, st = self.m.coils, self.m.holding, self.tank
        if c[3]:
            st.pump = 0
        elif c[2]:
            st.pump = c[0]
        else:
            if st.level <= h[0]:
                st.pump = 1
            elif st.level >= h[1]:
                st.pump = 0
        valve_open = int(c[1] and not c[3])
        st.step(t, dt, valve_open)
        return int(st.level >= HH_KPA), int(st.level <= LL_KPA)

    def pst(self, kind, level, net, reg):
        if kind == "observed" or reg is None:
            return _observed(level, net)
        return lookahead_p(level, reg["sp_low"], reg["sp_high"], reg["manual"],
                           reg["pump_cmd"], reg["valve"], reg["safe"])


def _observed(level, net_rate):
    if net_rate > 1e-6:
        return min(1200.0, max(0.0, (HH_KPA - level) / net_rate))
    if net_rate < -1e-6:
        return min(1200.0, max(0.0, (level - LL_KPA) / (-net_rate)))
    return 1200.0


def lookahead_p(level, sp_low, sp_high, manual, pump_cmd, valve, safe,
                horizon=1200.0, dt=0.5):
    """Model-based look-ahead for the pressure vessel (mean load, no noise)."""
    t = 0.0
    lv = float(level)
    pump = pump_cmd if manual else (1 if lv <= sp_low else 0)
    while t < horizon:
        if safe:
            pump = 0
        elif manual:
            pump = pump_cmd
        else:
            if lv <= sp_low:
                pump = 1
            elif lv >= sp_high:
                pump = 0
        inflow = COMP_RATE if pump else 0.0
        outflow = (CV * math.sqrt(max(0.0, lv)) + LOAD_BASE) if (valve and not safe) else 0.0
        lv += (inflow - outflow) * dt
        lv = min(MAXP, max(0.0, lv))
        t += dt
        if lv >= HH_KPA or lv <= LL_KPA:
            return t
    return horizon
