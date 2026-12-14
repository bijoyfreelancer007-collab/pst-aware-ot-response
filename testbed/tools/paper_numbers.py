#!/usr/bin/env python3
"""Print every number quoted in the paper, with 95% confidence intervals.

Usage: paper_numbers.py RESULTS_DIR  (writes the same text to RESULTS_DIR/paper_numbers.txt)

Confidence intervals: each seed is one independent run of the scenario set, so a
metric is first averaged over the attacks of a seed (one value per seed, n = 40)
and the 95% interval is a percentile bootstrap (10 000 resamples) of the mean of
those per-seed values. This is the same pairing unit as significance.py.
"""
import collections
import csv
import os
import sys

import numpy as np

ORDER = ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]
NICE = {"always_auto": "always-auto", "always_human": "always-human",
        "confidence": "confidence", "capacity": "capacity", "pst_aware": "PST-aware"}
OUT = []


def say(s=""):
    print(s)
    OUT.append(s)


def load(path):
    return list(csv.DictReader(open(path)))


def per_seed(rows, metric, **filt):
    by = collections.defaultdict(list)
    for r in rows:
        if all(str(r.get(k)) == str(v) for k, v in filt.items()):
            v = r[metric]
            if v not in ("", "None"):
                by[int(r["seed"])].append(float(v))
    return np.array([np.mean(by[s]) for s in sorted(by)])


def boot(x, n=10000, seed=0):
    if len(x) == 0:
        return float("nan"), float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    m = rng.choice(x, size=(n, len(x)), replace=True).mean(axis=1)
    return float(x.mean()), float(np.percentile(m, 2.5)), float(np.percentile(m, 97.5))


def fmt(x, d=1):
    m, lo, hi = boot(x)
    return f"{m:.{d}f} [{lo:.{d}f}, {hi:.{d}f}]"


def mean(rows, metric, **filt):
    x = per_seed(rows, metric, **filt)
    return float(x.mean()) if len(x) else float("nan")


def main_table(rows, title):
    say(f"== {title}: mean [95% CI] over 40 seeds (attack-averaged per seed)")
    say(f"{'policy':14s} {'hazard_s':22s} {'hmi_lost_s':22s} {'false_contain':22s} "
        f"{'time_to_contain_s':22s} {'unserved_mm':22s}")
    for p in ORDER:
        say(f"{NICE[p]:14s} {fmt(per_seed(rows,'hazard_s',policy=p)):22s} "
            f"{fmt(per_seed(rows,'hmi_lost_s',policy=p)):22s} "
            f"{fmt(per_seed(rows,'false_contain',policy=p),2):22s} "
            f"{fmt(per_seed(rows,'time_to_contain_s',policy=p)):22s} "
            f"{fmt(per_seed(rows,'unserved_mm',policy=p)):22s}")
    say("per-attack hazard_s (mean over seeds):")
    attacks = sorted({r["attack"] for r in rows})
    say(f"{'policy':14s} " + " ".join(f"{a:>10s}" for a in attacks))
    for p in ORDER:
        say(f"{NICE[p]:14s} " + " ".join(
            f"{mean(rows,'hazard_s',policy=p,attack=a):10.1f}" for a in attacks))
    say()


def sweep(rows, key, title, policies=ORDER, metrics=("hazard_s", "hmi_lost_s", "false_contain")):
    say(f"== {title} (rows: {key})")
    vals = sorted({r[key] for r in rows}, key=lambda v: float(v) if v.replace('.', '', 1).lstrip('-').isdigit() else v)
    for p in policies:
        if not any(r["policy"] == p for r in rows):
            continue
        for m in metrics:
            say(f"  {NICE.get(p,p):14s} {m:14s} " + "  ".join(
                f"{v}:{mean(rows,m,policy=p,**{key:v}):.2f}" for v in vals))
    say()


def main(R):
    main_table(load(os.path.join(R, "tank/main.csv")), "TANK default")
    main_table(load(os.path.join(R, "pressure/main.csv")), "PRESSURE default")
    main_table(load(os.path.join(R, "learned_tank/main.csv")), "TANK default, learned detector")
    sweep(load(os.path.join(R, "tank/det_sweep.csv")), "stealth", "TANK stealth sweep")
    sweep(load(os.path.join(R, "tank/load_sweep.csv")), "handle_s", "TANK load sweep")
    sweep(load(os.path.join(R, "pressure/det_sweep.csv")), "stealth", "PRESSURE stealth sweep")
    sweep(load(os.path.join(R, "pressure/load_sweep.csv")), "handle_s", "PRESSURE load sweep")
    sweep(load(os.path.join(R, "learned_tank/det_sweep.csv")), "stealth", "LEARNED stealth sweep")
    sweep(load(os.path.join(R, "learned_tank/load_sweep.csv")), "handle_s", "LEARNED load sweep")
    sweep(load(os.path.join(R, "tank/chi_sweep.csv")), "c_hi_val", "c_hi sweep (-1 = pst_aware)",
          policies=["confidence", "pst_aware"])
    sweep(load(os.path.join(R, "tank/k_sweep.csv")), "k_val", "k sweep", policies=["pst_aware"])
    sweep(load(os.path.join(R, "tank/pst_robust.csv")), "cond", "noise / spoof",
          policies=["always_human", "pst_aware"])
    sweep(load(os.path.join(R, "tank/spoof_defense.csv")), "cond", "integrity gate",
          policies=["pst_aware"])
    ev = load(os.path.join(R, "extra/detector_evading.csv"))
    say("== compromised station / physics trigger (per attack, mean over seeds)")
    for v in ("base", "pst_physics"):
        for p in ["always_human", "confidence", "capacity", "pst_aware"]:
            if not any(r["policy"] == p and r["variant"] == v for r in ev):
                continue
            say(f"  {v:12s} {NICE[p]:14s} " + "  ".join(
                f"{a}: hz {mean(ev,'hazard_s',policy=p,variant=v,attack=a):.1f} "
                f"hmi {mean(ev,'hmi_lost_s',policy=p,variant=v,attack=a):.1f} "
                f"fc {mean(ev,'false_contain',policy=p,variant=v,attack=a):.2f}"
                for a in sorted({r['attack'] for r in ev})))
    say()
    stp = os.path.join(R, "learned_tank/station.csv")
    if os.path.exists(stp):
        st = load(stp)
        say("== compromised station, learned detector")
        for v, p in [("base", q) for q in ("always_human", "confidence", "capacity", "pst_aware")] + [("pst_physics", "pst_aware")]:
            say(f"  {v:12s} {NICE[p]:14s} hz {mean(st,'hazard_s',policy=p,variant=v):.1f} "
                f"hmi {mean(st,'hmi_lost_s',policy=p,variant=v):.1f}")
        say()
    dr = load(os.path.join(R, "extra/drift.csv"))
    say("== drift (by analyst handling time)")
    for hs in sorted({r["handle_s"] for r in dr}, key=float):
        for p in ORDER:
            say(f"  tau_h={hs:6s} {NICE[p]:14s} drift: hazard "
                f"{fmt(per_seed(dr,'hazard_s',policy=p,attack='drift',handle_s=hs))} "
                f"hmi {fmt(per_seed(dr,'hmi_lost_s',policy=p,attack='drift',handle_s=hs))} "
                f"fc {mean(dr,'false_contain',policy=p,attack='drift',handle_s=hs):.2f}")
    say()
    cv = load(os.path.join(R, "extra/analyst_cv.csv"))
    say("== analyst variability (cv) x miss probability: hazard_s / hmi_lost_s")
    for p in ["always_human", "confidence", "capacity", "pst_aware"]:
        for c in ("0.0", "0.5", "1.0"):
            say(f"  {NICE[p]:14s} cv={c} " + "  ".join(
                f"miss={m}: {mean(cv,'hazard_s',policy=p,cv=c,miss=m):.1f}/"
                f"{mean(cv,'hmi_lost_s',policy=p,cv=c,miss=m):.1f}" for m in ("0.0", "0.1", "0.2")))
    say()
    sweep(load(os.path.join(R, "extra/graded.csv")), "graded", "graded tier (0 full, 1 graded)",
          policies=["always_auto", "capacity", "pst_aware"],
          metrics=("hazard_s", "hmi_lost_s", "false_contain", "n_contain"))
    sweep(load(os.path.join(R, "extra/maint_guard.csv")), "guard", "maintenance guard (heavy maintenance)",
          policies=["always_auto", "pst_aware"])
    ms = os.path.join(R, "extra/monitor_stealth.csv")
    if os.path.exists(ms):
        mrows = load(ms)
        say("== monitor under stealth (PST-aware base vs + physical-anomaly monitor)")
        for st in ("0.0", "0.4", "0.8"):
            for v in ("base", "pst_physics"):
                say(f"  stealth={st} {v:12s} hazard {mean(mrows,'hazard_s',variant=v,stealth=st):.2f} "
                    f"hmi {mean(mrows,'hmi_lost_s',variant=v,stealth=st):.2f} "
                    f"fc {mean(mrows,'false_contain',variant=v,stealth=st):.2f} "
                    f"ttc {mean(mrows,'time_to_contain_s',variant=v,stealth=st):.1f}")
        say()
    rl = os.path.join(R, "rl.csv")
    if os.path.exists(rl):
        say("== RL baseline")
        for r in load(rl):
            say("  " + ", ".join(f"{k}={v}" for k, v in r.items()))
        say()
    with open(os.path.join(R, "paper_numbers.txt"), "w") as f:
        f.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "../../results")
