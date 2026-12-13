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
import response as resp
import pst as pstmod
import trafficgen as tg

HH, LL = plcmod.HH_MM, plcmod.LL_MM
DT = 0.1
HORIZON_S = 600.0
ATTACK_AT_S = 120.0
ALERT_PERIOD_S = 5.0
RECOVERY_S = 8.0            # transient safe hold after a containment, then release

ATTACKER_IP = "10.77.0.66"
HMI_IP = "10.77.0.20"
SAFE_SP = (400, 700)       # safe default setpoints used when reverting


def run(attack, policy, seed, params):
    rng = random.Random(f"{attack}-{policy}-{seed}")
    p = plcmod.Plc(log=False, seed=seed)
    tank = p.tank

    q = resp.AnalystQueue(servers=params["servers"], handle_s=params["handle_s"])
    t = 0.0
    attack_active = False
    reverted = False           # malicious writes have been reverted + source blocked
    safe_until = -1.0          # transient recovery hold end time
    hmi_block_until = -1.0     # transient HMI control loss (false containment)
    hazard_s = unserved0 = 0.0
    hmi_lost_s = 0.0
    contain_t = None
    false_contain = 0
    pending = []               # (ready_t, was_attack)
    n_alerts = n_contain = n_defer = n_ignore = 0
    next_alert = ATTACK_AT_S
    unserved0 = tank.unserved
    maint_until = -1.0          # legitimate manual maintenance episode end
    MAINT_DUR = 15.0

    while t < HORIZON_S:
        c, h = p.m.coils, p.m.holding
        c[3] = 1 if t < safe_until else 0            # recovery safe hold (pump off, outlet closed)
        if t < maint_until and not reverted:         # legitimate operator maintenance
            c[2], c[0] = 1, 1                        # manual mode, pump on (real test)
        elif (t >= maint_until) and p.m.coils[2] == 1 and not attack_active and not reverted:
            c[2], c[0] = 0, 0                        # end maintenance, back to automatic
        if attack_active and not reverted:
            if attack == "setpoint":
                h[0], h[1] = 950, 990
            elif attack == "pump_on":
                c[2], c[0] = 1, 1
            elif attack == "pump_off":
                c[2], c[0] = 1, 0
        p.scan(t, DT)
        if tank.level >= HH or tank.level <= LL:
            hazard_s += DT
        if t < hmi_block_until:
            hmi_lost_s += DT

        if not attack_active and t >= ATTACK_AT_S and attack != "none":
            attack_active = True

        if t >= next_alert:
            next_alert += ALERT_PERIOD_S
            # attacker window
            if attack_active and not reverted and attack != "none":
                conf = tg.confidence(rng, "att", attack, stealth=params.get("stealth", 0.0))
                net = tank.inflow - tank.outflow
                lvl = tank.level + rng.gauss(0, params.get("sensor_noise", 0.0))
                pst_s = pstmod.estimate(params["pst_kind"], lvl, net,
                                        _reg(p, spoof=params.get("spoof", False)))
                act = resp.decide(policy, conf, pst_s, q.wait_estimate(t), params)
                n_alerts += 1
                if act == resp.CONTAIN:
                    n_contain += 1
                    _contain(p, t); reverted = True; safe_until = t + RECOVERY_S
                    if contain_t is None:
                        contain_t = t
                elif act == resp.DEFER:
                    n_defer += 1
                    _, ready = q.enqueue(t)
                    pending.append((ready, True))
                else:
                    n_ignore += 1
            # benign window (false positives from background/maintenance)
            is_maint = rng.random() < params.get("p_maint", 0.015)
            if is_maint and maint_until < t:
                maint_until = t + MAINT_DUR
            is_setpt = (not is_maint) and rng.random() < params.get("p_setpt", 0.05)
            conf = tg.confidence(rng, "hmi", maintenance=is_maint, setpoint=is_setpt)
            if conf >= params["c_lo"]:
                n_alerts += 1
                net = tank.inflow - tank.outflow
                lvl = tank.level + rng.gauss(0, params.get("sensor_noise", 0.0))
                pst_s = pstmod.estimate(params["pst_kind"], lvl, net, _reg(p))
                act = resp.decide(policy, conf, pst_s, q.wait_estimate(t), params)
                if act == resp.CONTAIN:
                    n_contain += 1; false_contain += 1
                    # reverting a legitimate operator action + blocking the HMI
                    h[0], h[1] = SAFE_SP
                    hmi_block_until = max(hmi_block_until, t + params["handle_s"])
                elif act == resp.DEFER:
                    n_defer += 1
                    _, ready = q.enqueue(t)
                    pending.append((ready, False))
                else:
                    n_ignore += 1

        # analyst decisions that are ready
        still = []
        for ready, was_attack in pending:
            if t >= ready:
                if was_attack and not reverted:
                    if rng.random() < params.get("analyst_miss", 0.0):
                        pass                 # analyst wrongly clears a real attack
                    else:
                        _contain(p, t); reverted = True; safe_until = t + RECOVERY_S
                        if contain_t is None:
                            contain_t = t
                # false positive: analyst clears it; no action
            else:
                still.append((ready, was_attack))
        pending = still
        t += DT

    return {
        "attack": attack, "policy": policy, "seed": seed,
        "hazard_s": round(hazard_s, 1),
        "spilled_mm": round(tank.spilled, 1),
        "unserved_mm": round(tank.unserved - unserved0, 1),
        "hmi_lost_s": round(hmi_lost_s, 1),
        "time_to_contain_s": round(contain_t - ATTACK_AT_S, 1) if contain_t is not None else None,
        "n_alerts": n_alerts, "n_contain": n_contain, "n_defer": n_defer,
        "n_ignore": n_ignore, "false_contain": false_contain,
        "stealth": params.get("stealth", 0.0), "pst_kind": params["pst_kind"],
        "handle_s": params["handle_s"], "servers": params["servers"],
    }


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
    a = ap.parse_args()
    params = dict(servers=a.servers, handle_s=a.handle_s, c_lo=a.c_lo, c_hi=a.c_hi,
                  k=a.k, pst_kind=a.pst_kind, stealth=a.stealth, p_maint=0.015, p_setpt=0.05,
                  sensor_noise=a.sensor_noise, spoof=a.spoof, analyst_miss=a.analyst_miss)
    attacks = ["setpoint", "pump_on", "pump_off", "scan"]
    policies = ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    rows = [run(atk, pol, s, params)
            for atk in attacks for pol in policies for s in range(a.seeds)]
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"wrote {len(rows)} rows to {a.out}")


if __name__ == "__main__":
    main()
