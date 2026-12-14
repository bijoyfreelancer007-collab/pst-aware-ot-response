"""Sensitivity sweeps for the EAAI paper, on top of simulate.run().

Produces three CSVs under the output dir:
  main.csv        : all policies at the default configuration (strong detector).
  det_sweep.csv   : all policies across detector quality (det_shift), the
                    regime where PST-aware deferral earns its advantage.
  load_sweep.csv  : all policies across analyst handling time (handle_s).
Also an ablation is run inside det_sweep by comparing pst_kind lookahead vs
observed for the pst_aware policy.
"""
import argparse
import csv
import os

import simulate as sim

POLICIES = ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]
ATTACKS = ["setpoint", "pump_on", "pump_off", "scan"]


def base_params(**kw):
    p = dict(servers=1, handle_s=120.0, c_lo=0.4, c_hi=0.8, k=1.5,
             pst_kind="lookahead", stealth=0.0, p_maint=0.015, p_setpt=0.05)
    p.update(kw)
    return p


def sweep(seeds, policies, params_list, extra_cols, proc="tank"):
    rows = []
    for extra, params in params_list:
        for atk in ATTACKS:
            for pol in policies:
                for s in range(seeds):
                    r = sim.run(atk, pol, s, params, proc=proc)
                    r.update(extra)
                    rows.append(r)
    return rows


def write(rows, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    cols = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader(); w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="sweeps")
    ap.add_argument("--seeds", type=int, default=40)
    ap.add_argument("--proc", default="tank")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    pr = a.proc

    write(sweep(a.seeds, POLICIES, [({}, base_params())], [], proc=pr),
          os.path.join(a.out, "main.csv"))

    det = []
    for st in (0.0, 0.2, 0.4, 0.6, 0.8):
        det.append(({"stealth": st, "pst_kind": "lookahead"},
                    base_params(stealth=st)))
    # ablation: pst_aware with observed PST across the same stealth range
    det_abl = [({"stealth": st, "pst_kind": "observed"},
                base_params(stealth=st, pst_kind="observed")) for st in (0.0, 0.2, 0.4, 0.6, 0.8)]
    rows = sweep(a.seeds, POLICIES, det, [], proc=pr)
    rows += sweep(a.seeds, ["pst_aware"], det_abl, [], proc=pr)
    # tag ablation rows' policy name
    for r in rows:
        if r.get("pst_kind") == "observed" and r["policy"] == "pst_aware":
            r["policy"] = "pst_aware_observed"
    write(rows, os.path.join(a.out, "det_sweep.csv"))

    load = [({"handle_s": h}, base_params(handle_s=h)) for h in (60, 120, 240, 360)]
    write(sweep(a.seeds, POLICIES, load, [], proc=pr), os.path.join(a.out, "load_sweep.csv"))
    print(f"wrote main.csv, det_sweep.csv, load_sweep.csv to {a.out} (proc={pr})")


if __name__ == "__main__":
    main()
