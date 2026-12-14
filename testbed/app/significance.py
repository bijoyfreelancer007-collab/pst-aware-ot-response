"""Paired significance tests for the key policy comparisons (weakness: reporting
was means +/- CI only). For each (policy A, policy B, metric) we pair by seed
(aggregating the per-seed value as the mean over attacks), and report:
  mean difference (A-B) with a paired bootstrap 95% CI,
  Wilcoxon signed-rank p-value (nonparametric),
  Cliff's delta (nonparametric effect size).
Usage: python3 significance.py results/tank/main.csv
"""
import collections
import csv
import sys

import numpy as np
from scipy import stats

SEEDS = 40
ATTACKS = ["setpoint", "pump_on", "pump_off", "scan"]


def per_seed(rows, policy, metric):
    """Mean over attacks for each seed -> vector of length n_seeds."""
    bya = collections.defaultdict(dict)   # seed -> {attack: val}
    for r in rows:
        if r["policy"] == policy:
            bya[int(r["seed"])][r["attack"]] = float(r[metric])
    seeds = sorted(bya)
    return np.array([np.mean([bya[s][a] for a in bya[s]]) for s in seeds]), seeds


def cliffs_delta(a, b):
    n = len(a) * len(b)
    gt = sum(1 for x in a for y in b if x > y)
    lt = sum(1 for x in a for y in b if x < y)
    return (gt - lt) / n


def bootstrap_ci(d, n=10000, seed=0):
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(d), size=(n, len(d)))
    means = d[idx].mean(axis=1)
    return np.percentile(means, 2.5), np.percentile(means, 97.5)


def compare(rows, A, B, metric):
    a, _ = per_seed(rows, A, metric)
    b, _ = per_seed(rows, B, metric)
    d = a - b
    mean_d = d.mean()
    lo, hi = bootstrap_ci(d)
    if np.allclose(d, 0):
        p = 1.0
    else:
        try:
            p = stats.wilcoxon(a, b, zero_method="wilcox").pvalue
        except ValueError:
            p = stats.wilcoxon(a, b, zero_method="zsplit").pvalue
    delta = cliffs_delta(a, b)
    print(f"  {A:12s} vs {B:12s} [{metric:13s}] "
          f"mean(A-B)={mean_d:+7.2f} 95%CI[{lo:+6.2f},{hi:+6.2f}] "
          f"p={p:.1e} cliff={delta:+.2f}")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "/home/claude/eaai/results/tank/main.csv"
    rows = list(csv.DictReader(open(path)))
    print(f"Paired significance tests ({path}), n={SEEDS} seeds:")
    compare(rows, "pst_aware", "confidence", "hazard_s")
    compare(rows, "pst_aware", "always_human", "hazard_s")
    compare(rows, "pst_aware", "always_auto", "hmi_lost_s")
    compare(rows, "pst_aware", "always_auto", "false_contain")
    compare(rows, "pst_aware", "capacity", "hmi_lost_s")


if __name__ == "__main__":
    main()
