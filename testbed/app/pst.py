"""Remaining process safety time (PST) estimation for the EAAI testbed.

PST = time until the tank reaches a hazard (HH overflow or LL supply loss) if
the CURRENT control configuration continues. The estimator is a lightweight
model-based lookahead (a fast digital-twin projection): it steps the same tank
dynamics forward under the current register state (setpoints, manual mode, pump,
valve) using mean demand and no noise, and returns the time to the first threshold
crossing, or a large value (HORIZON) if none occurs within the horizon.

This naturally distinguishes states:
  - normal automatic control in band  -> no crossing -> PST = HORIZON (plenty of time)
  - subverted setpoints / forced pump  -> level heads to a threshold -> short PST
So a benign alert during ordinary pump cycling is NOT seen as urgent, while a
real manipulation is. The projection is deterministic and cheap (a few thousand
0.1 s steps). It can still be wrong (demand is not exactly mean), and the policy
is evaluated on how well it does despite that error, not on a perfect PST.

estimate(kind, ...) keeps a simple interface; "lookahead" is the default used
by the policy. "observed" (instantaneous net rate) is kept for an ablation that
shows why the lookahead is needed.
"""
HH_MM = 950.0
LL_MM = 100.0
OVERFLOW_MM = 1000.0
PUMP_RATE = 9.0
DEMAND_MEAN = 4.0
HORIZON_S = 1200.0
DT = 0.5
INF = HORIZON_S


def lookahead(level, sp_low, sp_high, manual, pump_cmd, valve, safe,
              demand=DEMAND_MEAN, horizon=HORIZON_S):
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
        inflow = PUMP_RATE if pump else 0.0
        outflow = demand if (valve and not safe and lv > 0) else 0.0
        lv += (inflow - outflow) * DT
        if lv > OVERFLOW_MM:
            lv = OVERFLOW_MM
        lv = max(0.0, lv)
        t += DT
        if lv >= HH_MM or lv <= LL_MM:
            return t
    return INF


def observed(level, net_rate_mms):
    if net_rate_mms > 1e-6:
        return min(INF, max(0.0, (HH_MM - level) / net_rate_mms))
    if net_rate_mms < -1e-6:
        return min(INF, max(0.0, (level - LL_MM) / (-net_rate_mms)))
    return INF


def estimate(kind, level, net_rate_mms, reg=None):
    """reg = dict(sp_low, sp_high, manual, pump_cmd, valve, safe) for lookahead."""
    if kind == "observed" or reg is None:
        return observed(level, net_rate_mms)
    return lookahead(level, reg["sp_low"], reg["sp_high"], reg["manual"],
                     reg["pump_cmd"], reg["valve"], reg["safe"])
