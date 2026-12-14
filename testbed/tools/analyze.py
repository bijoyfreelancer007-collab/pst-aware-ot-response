#!/usr/bin/env python3
"""Summarise the EAAI sweeps into tables (with 95% CIs) and figures.

Usage: analyze.py SWEEPS_DIR OUTDIR
Expects main.csv, det_sweep.csv, load_sweep.csv from sweep.py.
Writes: summary_main.csv, summary_det.csv, summary_load.csv, and figures
tradeoff.png, det_crossover.png, load.png (if matplotlib is available).
"""
import csv
import math
import os
import statistics as st
import sys
from collections import defaultdict

METRICS = ["hazard_s", "unserved_mm", "hmi_lost_s", "false_contain", "time_to_contain_s"]
ORDER = ["always_auto", "always_human", "confidence", "capacity", "pst_aware", "pst_aware_observed"]
NICE = {"always_auto": "always-auto", "always_human": "always-human",
        "confidence": "confidence", "capacity": "capacity", "pst_aware": "pst-aware",
        "pst_aware_observed": "pst-aware (observed PST)"}
def nice(p):
    return NICE.get(p, p)


def ci95(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return (float("nan"), 0.0)
    m = st.mean(xs)
    if len(xs) < 2:
        return (m, 0.0)
    return (m, 1.96 * st.pstdev(xs) / math.sqrt(len(xs)))


def load(path):
    out = []
    for r in csv.DictReader(open(path)):
        for k in METRICS:
            r[k] = float(r[k]) if r[k] not in ("", "None") else None
        out.append(r)
    return out


def summarise(rows, group_key, outpath):
    groups = defaultdict(lambda: defaultdict(list))
    for r in rows:
        groups[(r["policy"], r.get(group_key, ""))]  # ensure key
        for m in METRICS:
            groups[(r["policy"], r.get(group_key, ""))][m].append(r[m])
    with open(outpath, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["policy", group_key] + [c for m in METRICS for c in (m + "_mean", m + "_ci95")])
        keys = sorted(groups, key=lambda k: (ORDER.index(k[0]) if k[0] in ORDER else 99, k[1]))
        for (pol, g) in keys:
            row = [pol, g]
            for m in METRICS:
                mean, h = ci95(groups[(pol, g)][m])
                row += [f"{mean:.2f}", f"{h:.2f}"]
            w.writerow(row)
    return groups


def main(sweeps, outdir):
    os.makedirs(outdir, exist_ok=True)
    main_rows = load(os.path.join(sweeps, "main.csv"))
    det_rows = load(os.path.join(sweeps, "det_sweep.csv"))
    load_rows = load(os.path.join(sweeps, "load_sweep.csv"))
    summarise(main_rows, "pst_kind", os.path.join(outdir, "summary_main.csv"))
    summarise(det_rows, "stealth", os.path.join(outdir, "summary_det.csv"))
    summarise(load_rows, "handle_s", os.path.join(outdir, "summary_load.csv"))
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        print("tables written; matplotlib unavailable, skipping figures")
        return

    # trade-off at the default config
    g = defaultdict(lambda: defaultdict(list))
    for r in main_rows:
        for m in METRICS:
            g[r["policy"]][m].append(r[m])
    fig, ax = plt.subplots(figsize=(5, 4))
    for p in ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]:
        hz = ci95(g[p]["hazard_s"])[0]; dis = ci95(g[p]["hmi_lost_s"])[0]
        ax.scatter(hz, dis, s=60)
        ax.annotate(nice(p), (hz, dis), fontsize=8, xytext=(4, 4), textcoords="offset points")
    ax.set_xlabel("mean seconds in hazard (lower better)")
    ax.set_ylabel("mean seconds of lost HMI control (lower better)")
    ax.set_title("Safety vs operator-disruption (default config)")
    fig.tight_layout(); fig.savefig(os.path.join(outdir, "tradeoff.png"), dpi=130); plt.close(fig)

    # detector-quality crossover: hazard and disruption vs det_shift
    shifts = sorted({r["stealth"] for r in det_rows}, key=float)
    def series(pol, metric):
        return [ci95([r[metric] for r in det_rows if r["policy"] == pol and r["stealth"] == s])[0]
                for s in shifts]
    xs = [float(s) for s in shifts]
    fig, axes = plt.subplots(1, 2, figsize=(10, 4))
    for pol in ["always_auto", "confidence", "pst_aware"]:
        axes[0].plot(xs, series(pol, "hazard_s"), marker="o", label=nice(pol))
        axes[1].plot(xs, series(pol, "hmi_lost_s"), marker="o", label=nice(pol))
    axes[0].set_title("Hazard vs detector weakening"); axes[0].set_xlabel("attacker stealth (higher = weaker detection)")
    axes[0].set_ylabel("mean seconds in hazard")
    axes[1].set_title("Operator disruption vs detector weakening"); axes[1].set_xlabel("attacker stealth")
    axes[1].set_ylabel("mean seconds of lost HMI control")
    for ax in axes:
        ax.legend(fontsize=8)
    fig.tight_layout(); fig.savefig(os.path.join(outdir, "det_crossover.png"), dpi=130); plt.close(fig)

    # ablation: pst_aware vs pst_aware_observed hazard across det_shift
    fig, ax = plt.subplots(figsize=(5, 4))
    for pol in ["pst_aware", "pst_aware_observed"]:
        if any(r["policy"] == pol for r in det_rows):
            ax.plot(xs, series(pol, "hmi_lost_s"), marker="o", label=nice(pol))
    ax.set_title("PST ablation: lookahead vs observed (disruption)")
    ax.set_xlabel("attacker stealth"); ax.set_ylabel("mean seconds of lost HMI control"); ax.legend(fontsize=8)
    fig.tight_layout(); fig.savefig(os.path.join(outdir, "pst_ablation.png"), dpi=130); plt.close(fig)
    print("wrote tables and figures to", outdir)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
