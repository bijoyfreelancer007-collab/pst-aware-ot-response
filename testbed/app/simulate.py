"""Closed-loop experiment harness (discrete-event simulation).

Reuses the exact tank model from plc.py so the physics matches the live Docker
testbed. For one (attack, policy, seed) it steps the tank at 0.1 s, injects the
attack at a fixed time, runs the detector's alerting behaviour, feeds each alert
to the response policy, and applies the chosen action to the tank.

Containment (CONTAIN) blocks the source AND reverts the malicious writes
(setpoints to safe defaults, manual mode cleared) and holds a short recovery
safe state for RECOVERY_S before releasing. On a true attack this averts the
hazard at almost no service cost; on a false positive it overrides a legitimate
operator action (counted as a false containment) and briefly removes operator
control (hmi_lost).

Metrics per run: seconds in hazard, spilled volume, unserved demand (from the
short recovery holds), seconds of lost HMI control, false containments,
time-to-contain, and analyst load.

Fidelity note: the live Docker testbed confirms the same attacks produce the
same qualitative trajectories and detector alerts; this simulation runs many
seeds and policies at scale. Both use identical tank code. The analyst is
simulated, not a human-subjects study (stated limitation).
"""
import argparse
import csv
import os
import random

import plc as plcmod
import pressure as presmod
import response as resp
import pst as pstmod
import trafficgen as tg

_MK = {"tank": plcmod.Plc, "pressure": presmod.Pressure}
HH, LL = plcmod.HH_MM, plcmod.LL_MM
DT = 0.1
HORIZON_S = 600.0
ATTACK_AT_S = 122.5      # mid-window, so no detector or monitor window is aligned with it
ALERT_PERIOD_S = 5.0
RECOVERY_S = 8.0            # transient safe hold after a containment, then release

ATTACKER_IP = "10.77.0.66"
HMI_IP = "10.77.0.20"
SAFE_SP = (400, 700)       # safe default setpoints used when reverting


# Default scenario parameters; every experiment script starts from these.
DEFAULTS = dict(
    servers=1, handle_s=120.0, c_lo=0.4, c_hi=0.8, k=1.5, pst_kind="lookahead",
    stealth=0.0,
    p_eng=0.015,      # unannounced benign engineering action per window (high-confidence
                      # false positive; same coil-write features as maintenance, no process effect)
    p_maint=0.005,    # announced manual maintenance per window (runs the actuator manually)
    p_setpt=0.05,     # legitimate operator setpoint write per window (low confidence)
    maint_guard=True, # authenticated maintenance is never contained (applies to every policy)
    handle_cv=0.0, analyst_miss=0.0, graded=False, spoof=False, spoof_level=False,
    integrity=False, physics_trigger=False, sensor_noise=0.0,
)
MAINT_S = {"tank": 15.0, "pressure": 2.5}   # manual-maintenance run time: a similar
                                             # (~8% of range) excursion on each process


def run(attack, policy, seed, params, proc="tank"):
    params = {**DEFAULTS, **params}
    # Common random numbers: separate streams so that, for a given (attack, seed),
    # every policy faces the same benign events, the same detector scores and the
    # same plant noise; only the consequences of its own decisions differ.
    rng_b = random.Random(f"benign-{proc}-{attack}-{seed}")    # benign events + scores
    rng_a = random.Random(f"attacker-{proc}-{attack}-{seed}")  # attacker-window scores
    rng_s = random.Random(f"sensor-{proc}-{attack}-{seed}")    # sensor noise
    rng_q = random.Random(f"analyst-{proc}-{attack}-{seed}")   # analyst times and misses
    p = _MK[proc](log=False, seed=seed)
    tank = p.tank
    HH, LL = p.HH, p.LL

    q = resp.AnalystQueue(servers=params["servers"], handle_s=params["handle_s"],
                          rng=rng_q, handle_cv=params["handle_cv"])
    t = 0.0
    attack_active = False
    reverted = False           # malicious writes have been reverted + source blocked
    safe_until = -1.0          # transient recovery hold end time
    hmi_block_until = -1.0     # operator (HMI) control blocked until this time
    hazard_s = 0.0
    hmi_lost_s = 0.0
    contain_t = None
    false_contain = 0
    pending = []               # (ready_t, was_attack)
    n_alerts = n_contain = n_defer = n_ignore = 0
    n_steps = int(round(HORIZON_S / DT))
    att_step = int(round(ATTACK_AT_S / DT))
    win_steps = int(round(ALERT_PERIOD_S / DT))
    unserved0 = tank.unserved
    maint_until = -1.0          # announced manual-maintenance episode end
    in_maint = False
    scorer = params.get("scorer")

    def pst_now():
        net = tank.inflow - tank.outflow
        lvl = tank.level + rng_s.gauss(0, params["sensor_noise"])
        lvl_rep = 550.0 if params["spoof_level"] else lvl   # stronger attacker also masks the level
        v = p.pst(params["pst_kind"], lvl_rep, net, _reg(p, spoof=params["spoof"]))
        return _integrity_gate(p, v, lvl_rep, net, params)

    for i in range(n_steps):                 # integer steps: no floating-point drift in event times
        t = i * DT
        c, h = p.m.coils, p.m.holding
        if not attack_active and i >= att_step and attack != "none":
            attack_active = True
        window = i > 0 and i % win_steps == 0    # a detector window ends now
        if window:
            # benign events of the window; drawn identically for every policy
            u_eng, u_maint, u_set = rng_b.random(), rng_b.random(), rng_b.random()
            is_eng = u_eng < params["p_eng"]
            is_maint = (not is_eng) and u_maint < params["p_maint"]
            is_setpt = (not is_eng) and (not is_maint) and u_set < params["p_setpt"]
            if is_maint and maint_until < t:
                maint_until = t + MAINT_S[proc]
            conf_b = tg.confidence(rng_b, "hmi", maintenance=(is_eng or is_maint),
                                   setpoint=is_setpt, scorer=scorer)
            conf_a = (tg.confidence(rng_a, "att", attack, stealth=params["stealth"],
                                    scorer=scorer)
                      if attack != "none" else 0.0)

        # control writes in effect now (the response engine sees them at decision time)
        c[3] = 1 if t < safe_until else 0            # recovery safe hold (pump off, outlet closed)
        if t < maint_until:                          # announced manual maintenance
            c[2], c[0] = 1, 1
            in_maint = True
        elif in_maint:                               # maintenance finished: back to automatic
            c[2], c[0] = 0, 0
            in_maint = False
        if attack_active and not reverted:
            if attack == "setpoint":
                h[0], h[1] = 950, 990
            elif attack == "stealth_setpoint":
                h[0], h[1] = 950, 990      # same dangerous effect; benign-looking traffic
            elif attack == "pump_on":
                c[2], c[0] = 1, 1
            elif attack == "pump_off":
                c[2], c[0] = 1, 0
            elif attack == "drift":
                # multi-stage stealth: slowly ramp the setpoints toward the high limit,
                # one small plausible write per window, to stay under a threshold alarm
                h[1] = min(1000.0, h[1] + 2.0 * DT)
                h[0] = min(h[1] - 50.0, h[0] + 2.0 * DT)

        if window:
            # attacker window: alerts on the window that ENDS now, so it covers the
            # attack only once the attack has been active for (part of) the window
            if attack_active and not reverted and i > att_step:
                act = resp.decide(policy, conf_a, pst_now(), q.wait_estimate(t), params)
                n_alerts += conf_a >= params["c_lo"]
                if act == resp.CONTAIN:
                    n_contain += 1
                    _contain(p, t); reverted = True; safe_until = t + RECOVERY_S
                    hmi_block_until = _station_cost(attack, t, hmi_block_until, params)
                    if contain_t is None:
                        contain_t = t
                elif act == resp.DEFER:
                    n_defer += 1
                    _, ready = q.enqueue(t)
                    pending.append((ready, True))
                else:
                    n_ignore += 1
            # benign window (false positives from engineering actions / maintenance)
            if conf_b >= params["c_lo"]:
                n_alerts += 1
                if is_maint and params["maint_guard"]:
                    act = resp.IGNORE          # operator-authenticated maintenance: never contained
                else:
                    act = resp.decide(policy, conf_b, pst_now(), q.wait_estimate(t), params)
                if act == resp.CONTAIN:
                    n_contain += 1; false_contain += 1
                    # reverting a legitimate operator action + blocking the operator station
                    h[0], h[1] = SAFE_SP
                    if t < maint_until:              # a contained maintenance run is stopped
                        maint_until = t; c[2], c[0] = 0, 0; in_maint = False
                    # graded tier: revert-and-flag, operator keeps control (brief blip)
                    # instead of a block until an analyst reviews.
                    lock = RECOVERY_S if params["graded"] else params["handle_s"]
                    hmi_block_until = max(hmi_block_until, t + lock)
                elif act == resp.DEFER:
                    n_defer += 1
                    _, ready = q.enqueue(t)
                    pending.append((ready, False))
                else:
                    n_ignore += 1

            # physical-anomaly monitor (detector-independent): contains on an imminent
            # hazard even without an alert above the floor, so an attack whose traffic
            # is indistinguishable from legitimate operation (a compromised operator
            # station) is still caught. Authenticated maintenance is exempt.
            if params["physics_trigger"]:
                authed = params["maint_guard"] and (t < maint_until)
                if not authed and resp.urgent(pst_now(), q.wait_estimate(t),
                                              params["handle_s"], params["k"]):
                    n_contain += 1
                    if attack_active and not reverted:
                        _contain(p, t); reverted = True; safe_until = t + RECOVERY_S
                        hmi_block_until = _station_cost(attack, t, hmi_block_until, params)
                        if contain_t is None:
                            contain_t = t
                    else:                            # nothing malicious to revert: a false containment
                        false_contain += 1
                        _contain(p, t); safe_until = t + RECOVERY_S
                        maint_until = min(maint_until, t); in_maint = False
                        lock = RECOVERY_S if params["graded"] else params["handle_s"]
                        hmi_block_until = max(hmi_block_until, t + lock)

        p.scan(t, DT)
        if tank.level >= HH or tank.level <= LL:
            hazard_s += DT
        if t < hmi_block_until:
            hmi_lost_s += DT

        # analyst decisions that are ready
        still = []
        for ready, was_attack in pending:
            if t >= ready:
                if was_attack and not reverted:
                    if rng_q.random() < params["analyst_miss"]:
                        pass                 # analyst wrongly clears a real attack
                    else:
                        _contain(p, t); reverted = True; safe_until = t + RECOVERY_S
                        hmi_block_until = _station_cost(attack, t, hmi_block_until, params)
                        if contain_t is None:
                            contain_t = t
                # false positive: analyst clears it; no action
            else:
                still.append((ready, was_attack))
        pending = still

    return {
        "attack": attack, "policy": policy, "seed": seed, "proc": proc,
        "hazard_s": round(hazard_s, 1),
        "spilled_mm": round(tank.spilled, 1),
        "unserved_mm": round(tank.unserved - unserved0, 1),
        "hmi_lost_s": round(hmi_lost_s, 1),
        "time_to_contain_s": round(contain_t - ATTACK_AT_S, 1) if contain_t is not None else None,
        "n_alerts": n_alerts, "n_contain": n_contain, "n_defer": n_defer,
        "n_ignore": n_ignore, "false_contain": false_contain,
        "stealth": params["stealth"], "pst_kind": params["pst_kind"],
        "handle_s": params["handle_s"], "servers": params["servers"],
    }


def _station_cost(attack, t, hmi_block_until, params):
    """Containing a compromised operator station blocks that station itself, so the
    operator loses control on it until an analyst reviews and restores it. For
    attacks launched from a separate attacker host this costs nothing."""
    if attack == "stealth_setpoint":
        return max(hmi_block_until, t + params["handle_s"])
    return hmi_block_until


def _integrity_gate(p, pst_s, lvl_rep, net, params):
    """Plausibility cross-check against state spoofing: if the reported state
    claims a long PST but the (reported) level is already near a hazard, distrust
    the state and fall back to the observed physical trend. Defeats control-state
    spoofing; a stronger attacker that also spoofs the level reading (spoof_level)
    keeps lvl_rep benign, so the gate cannot see the approach -- the honest
    residual, which needs an independent / authenticated sensor."""
    if not params.get("integrity"):
        return pst_s
    margin = min(p.HH - lvl_rep, lvl_rep - p.LL)
    if margin < params.get("margin_tol", 150.0):
        return min(pst_s, p.pst("observed", lvl_rep, net, None))
    return pst_s


def _reg(p, spoof=False):
    c, h = p.m.coils, p.m.holding
    sp_low, sp_high = h[0], h[1]
    manual, pump = c[2], c[0]
    if spoof:                       # attacker masks the manipulation in telemetry
        sp_low, sp_high, manual, pump = 400, 700, 0, 0
    return dict(sp_low=sp_low, sp_high=sp_high, manual=manual, pump_cmd=pump,
                valve=c[1], safe=c[3])


def _contain(p, t):
    """Block source + revert malicious writes to safe defaults."""
    c, h = p.m.coils, p.m.holding
    h[0], h[1] = SAFE_SP
    c[2], c[0] = 0, 0          # clear manual mode and pump command


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/runs/sim_results.csv")
    ap.add_argument("--seeds", type=int, default=30)
    ap.add_argument("--servers", type=int, default=1)
    ap.add_argument("--handle_s", type=float, default=120.0)
    ap.add_argument("--c_lo", type=float, default=0.4)
    ap.add_argument("--c_hi", type=float, default=0.8)
    ap.add_argument("--k", type=float, default=1.5)
    ap.add_argument("--pst_kind", default="lookahead")
    ap.add_argument("--stealth", type=float, default=0.0)
    ap.add_argument("--sensor_noise", type=float, default=0.0)
    ap.add_argument("--spoof", action="store_true")
    ap.add_argument("--analyst_miss", type=float, default=0.0)
    ap.add_argument("--handle_cv", type=float, default=0.0)
    ap.add_argument("--proc", default="tank")
    a = ap.parse_args()
    params = dict(servers=a.servers, handle_s=a.handle_s, c_lo=a.c_lo, c_hi=a.c_hi,
                  k=a.k, pst_kind=a.pst_kind, stealth=a.stealth,
                  sensor_noise=a.sensor_noise, spoof=a.spoof, analyst_miss=a.analyst_miss,
                  handle_cv=a.handle_cv)
    attacks = ["setpoint", "pump_on", "pump_off", "scan"]
    policies = ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    rows = [run(atk, pol, s, params, proc=a.proc)
            for atk in attacks for pol in policies for s in range(a.seeds)]
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"wrote {len(rows)} rows to {a.out}")


if __name__ == "__main__":
    main()
