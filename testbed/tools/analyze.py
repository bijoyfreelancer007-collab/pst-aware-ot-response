#!/usr/bin/env python3
"""Summarise the EAAI sweeps into tables (with 95% CIs) and figures.

Usage: analyze.py SWEEPS_DIR OUTDIR
Expects main.csv, det_sweep.csv, load_sweep.csv from sweep.py.
Writes: summary_main.csv, summary_det.csv, summary_load.csv, and figures
sweeps.png/.pdf (stealth and analyst-load sweeps), pst_ablation.png/.pdf;
the vector PDFs are the figures used in the paper.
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
        "confidence": "confidence", "capacity": "capacity", "pst_aware": "PST-aware",
        "pst_aware_observed": "PST-aware, observed-rate PST"}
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

    # per-seed mean with a 95% bootstrap band (one value per seed, averaged over
    # attacks), the same unit as the paper's tables and paired tests
    import random

    def band(rows, pol, key, val, metric):
        by = defaultdict(list)
        for r in rows:
            if r["policy"] == pol and r[key] == val and r[metric] is not None:
                by[r["seed"]].append(r[metric])
        xs = [st.mean(v) for v in by.values()]
        if not xs:
            return float("nan"), float("nan"), float("nan")
        rng = random.Random(0)
        bs = sorted(st.mean(rng.choices(xs, k=len(xs))) for _ in range(2000))
        return st.mean(xs), bs[50], bs[1949]

    STYLE = {"always_auto": ("#d62728", "s"), "always_human": ("#7f7f7f", "v"),
             "confidence": ("#ff7f0e", "^"), "capacity": ("#2ca02c", "D"),
             "pst_aware": ("#1f77b4", "o"), "pst_aware_observed": ("#9467bd", "x")}

    def panel(ax, rows, key, vals, pols, metric):
        xs = [float(v) for v in vals]
        for pol in pols:
            if not any(r["policy"] == pol for r in rows):
                continue
            pts = [band(rows, pol, key, v, metric) for v in vals]
            c, mk = STYLE[pol]
            ax.plot(xs, [p[0] for p in pts], marker=mk, color=c, label=nice(pol), lw=1.5, ms=5)
            ax.fill_between(xs, [p[1] for p in pts], [p[2] for p in pts], color=c, alpha=0.15)
        ax.grid(alpha=0.3)

    # 2x2 sweep figure: stealth (top) and analyst handling time (bottom);
    # time in hazard (left) and lost operator control (right)
    shifts = sorted({r["stealth"] for r in det_rows}, key=float)
    loads = sorted({r["handle_s"] for r in load_rows}, key=float)
    pols = ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]
    fig, axes = plt.subplots(2, 2, figsize=(10, 7.2))
    panel(axes[0][0], det_rows, "stealth", shifts, pols, "hazard_s")
    panel(axes[0][1], det_rows, "stealth", shifts, pols, "hmi_lost_s")
    panel(axes[1][0], load_rows, "handle_s", loads, pols, "hazard_s")
    panel(axes[1][1], load_rows, "handle_s", loads, pols, "hmi_lost_s")
    axes[0][0].set_title("(a) Time in hazard vs attacker stealth", fontsize=10)
    axes[0][1].set_title("(b) Lost operator control vs attacker stealth", fontsize=10)
    axes[1][0].set_title("(c) Time in hazard vs analyst handling time", fontsize=10)
    axes[1][1].set_title("(d) Lost operator control vs analyst handling time", fontsize=10)
    for ax in axes[0]:
        ax.set_xlabel("attacker stealth (higher = lower detector score)")
    for ax in axes[1]:
        ax.set_xlabel("mean analyst handling time per alert (s)")
    for row in axes:
        row[0].set_ylabel("seconds in hazard per run")
        row[1].set_ylabel("seconds of lost operator control per run")
    axes[0][0].legend(fontsize=8, loc="upper left")
    fig.tight_layout(); fig.savefig(os.path.join(outdir, "sweeps.png"), dpi=150)
    fig.savefig(os.path.join(outdir, "sweeps.pdf"), metadata={"CreationDate": None}); plt.close(fig)

    # ablation: look-ahead vs observed-rate PST, operator disruption across stealth
    fig, ax = plt.subplots(figsize=(5, 3.6))
    panel(ax, det_rows, "stealth", shifts, ["pst_aware", "pst_aware_observed"], "hmi_lost_s")
    ax.set_xlabel("attacker stealth"); ax.set_ylabel("mean seconds of lost operator control")
    ax.legend(fontsize=8)
    fig.tight_layout(); fig.savefig(os.path.join(outdir, "pst_ablation.png"), dpi=150)
    fig.savefig(os.path.join(outdir, "pst_ablation.pdf"), metadata={"CreationDate": None}); plt.close(fig)
    print("wrote tables and figures to", outdir)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
