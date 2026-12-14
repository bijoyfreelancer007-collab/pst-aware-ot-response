"""Reproduce the paper's additional experiments and save one CSV each:
  drift.csv        - multi-stage slow setpoint-drift attack, all policies, at
                     analyst handling times of 120, 240 and 360 s
  analyst_cv.csv   - variable analyst handling time (+ misses)
  graded.csv       - graded action tier vs full containment
  maint_guard.csv  - authenticated-maintenance guard under heavy maintenance
  detector_evading.csv - compromised operator station + physical-anomaly monitor
  monitor_stealth.csv  - the monitor under attacker stealth
Run: python3 experiments.py --out ../../results/extra --seeds 40
"""
import argparse
import collections
import csv
import os

import simulate as sim

ALL = ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]


def base(**kw):
    p = dict(servers=1, handle_s=120.0, c_lo=0.4, c_hi=0.8, k=1.5, pst_kind="lookahead",
             stealth=0.0, handle_cv=0.0, analyst_miss=0.0,
             graded=False, spoof=False, spoof_level=False, integrity=False)
    p.update(kw)
    return p


def write(rows, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    cols = [k for k in rows[0].keys() if k != "scorer" and k != "agent"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def mean(rows, pol, k, **sel):
    rs = [r for r in rows if r["policy"] == pol and all(abs(float(r[c]) - v) < 1e-9 for c, v in sel.items())]
    return sum(float(x[k]) for x in rs) / len(rs) if rs else 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/home/claude/eaai/results/extra")
    ap.add_argument("--seeds", type=int, default=40)
    ap.add_argument("--only", default="", help="run a single block, e.g. drift")
    a = ap.parse_args()
    S = range(a.seeds)

    # drift (multi-stage), at the default and at higher analyst load. Also include
    # the overt setpoint attack for contrast.
    rows = []
    for hs in (120.0, 240.0, 360.0):
        for atk in ("drift", "setpoint"):
            for pol in ALL:
                for s in S:
                    r = sim.run(atk, pol, s, base(handle_s=hs)); r["cond"] = atk; rows.append(r)
    write(rows, os.path.join(a.out, "drift.csv"))
    print("drift attack, hazard / hmi_lost, by analyst handling time:")
    for hs in (120.0, 240.0, 360.0):
        for pol in ALL:
            dr = [r for r in rows if r["policy"] == pol and r["cond"] == "drift"
                  and abs(float(r["handle_s"]) - hs) < 1e-9]
            hz = sum(float(r["hazard_s"]) for r in dr) / len(dr)
            hm = sum(float(r["hmi_lost_s"]) for r in dr) / len(dr)
            print(f"  handle={hs:5.0f} {pol:13s} hz={hz:.1f} hmi={hm:.1f}")
    if a.only == "drift":
        return

    # variable analyst handling time (+misses) at default
    rows = []
    for cv in (0.0, 0.5, 1.0):
        for ms in (0.0, 0.1, 0.2):
            for pol in ("always_human", "confidence", "capacity", "pst_aware"):
                for atk in ("setpoint", "pump_on", "pump_off", "scan"):
                    for s in S:
                        r = sim.run(atk, pol, s, base(handle_cv=cv, analyst_miss=ms))
                        r["cv"] = cv; r["miss"] = ms; rows.append(r)
    write(rows, os.path.join(a.out, "analyst_cv.csv"))

    # graded action tier
    rows = []
    for g in (False, True):
        for pol in ("always_auto", "capacity", "pst_aware"):
            for atk in ("setpoint", "pump_on", "pump_off", "scan"):
                for s in S:
                    r = sim.run(atk, pol, s, base(graded=g)); r["graded"] = int(g); rows.append(r)
    write(rows, os.path.join(a.out, "graded.csv"))

    # authenticated-maintenance guard under heavy maintenance
    rows = []
    for g in (False, True):
        for pol in ("always_auto", "pst_aware"):
            for atk in ("setpoint", "pump_on", "pump_off", "scan"):
                for s in S:
                    r = sim.run(atk, pol, s, base(p_maint=0.08, maint_guard=g))
                    r["guard"] = int(g); rows.append(r)
    write(rows, os.path.join(a.out, "maint_guard.csv"))

    # detector-evading compromised-HMI attack + physical-anomaly safety net.
    # The attack's traffic is identical to a legitimate setpoint write, so every
    # detector scores it below the alert floor and all confidence-gated policies
    # ignore it; only PST-aware with the physics trigger (+ maintenance guard)
    # catches it, on physical urgency alone.
    rows = []
    for pol in ("always_human", "confidence", "capacity", "pst_aware"):
        for s in S:
            r = sim.run("stealth_setpoint", pol, s, base()); r["variant"] = "base"; rows.append(r)
    for s in S:
        r = sim.run("stealth_setpoint", "pst_aware", s,
                    base(physics_trigger=True, maint_guard=True))
        r["variant"] = "pst_physics"; rows.append(r)
    # no regression: physics variant on the overt attacks
    for atk in ("setpoint", "pump_on", "pump_off", "scan"):
        for s in S:
            r = sim.run(atk, "pst_aware", s, base(physics_trigger=True, maint_guard=True))
            r["variant"] = "pst_physics"; r["cond"] = atk; rows.append(r)
    write(rows, os.path.join(a.out, "detector_evading.csv"))

    # physical-anomaly monitor under attacker stealth: thinned traffic can fall below
    # the alert floor; the monitor does not depend on the alert
    rows = []
    for st in (0.0, 0.4, 0.8):
        for var, extra in (("base", {}), ("pst_physics", {"physics_trigger": True})):
            for atk in ("setpoint", "pump_on", "pump_off", "scan"):
                for s in S:
                    r = sim.run(atk, "pst_aware", s, base(stealth=st, **extra))
                    r["variant"] = var; rows.append(r)
    write(rows, os.path.join(a.out, "monitor_stealth.csv"))
    print("wrote drift.csv, analyst_cv.csv, graded.csv, maint_guard.csv, detector_evading.csv, "
          "monitor_stealth.csv to", a.out)


if __name__ == "__main__":
    main()
