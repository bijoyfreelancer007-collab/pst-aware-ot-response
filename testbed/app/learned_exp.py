"""Detector-agnosticism experiment: rerun the main config and the analyst-load
sweep with the LEARNED detector (learned_detector.score) in place of the
hand-weighted one, to show PST-aware keeps its safe corner under a different
detector family. Saves main.csv and load_sweep.csv under --out."""
import argparse
import csv
import collections
import os

import simulate as sim
import learned_detector as ld

POLS = ["always_auto", "always_human", "confidence", "capacity", "pst_aware"]
ATKS = ["setpoint", "pump_on", "pump_off", "scan"]


def base(**kw):
    p = dict(servers=1, handle_s=120.0, c_lo=0.4, c_hi=0.8, k=1.5,
             pst_kind="lookahead", stealth=0.0,)
    p.update(kw)
    return p


def runcfg(seeds, scorer, extra_params, extra_cols):
    rows = []
    for atk in ATKS:
        for pol in POLS:
            for s in range(seeds):
                r = sim.run(atk, pol, s, base(scorer=scorer, **extra_params))
                r.update(extra_cols)
                rows.append(r)
    return rows


def write(rows, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    cols = [k for k in rows[0].keys() if k != "scorer"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/home/claude/eaai/results/learned_tank")
    ap.add_argument("--seeds", type=int, default=40)
    ap.add_argument("--only", default="", help="'station' runs only the compromised-station block")
    a = ap.parse_args()
    ld.train(seed=0)
    if a.only != "station":
        run_main(a)
    # compromised operator station with the learned detector: its traffic equals a
    # legitimate setpoint write, so the learned detector also scores it below the floor
    st = []
    for pol in ("always_human", "confidence", "capacity", "pst_aware"):
        for s in range(a.seeds):
            r = sim.run("stealth_setpoint", pol, s, base(scorer=ld.score)); r["variant"] = "base"; st.append(r)
    for s in range(a.seeds):
        r = sim.run("stealth_setpoint", "pst_aware", s,
                    base(scorer=ld.score, physics_trigger=True, maint_guard=True))
        r["variant"] = "pst_physics"; st.append(r)
    write(st, os.path.join(a.out, "station.csv"))
    print("LEARNED detector, compromised station (hazard / hmi_lost):")
    for v, pol in [("base", p) for p in ("always_human", "confidence", "capacity", "pst_aware")] + [("pst_physics", "pst_aware")]:
        rs = [r for r in st if r["policy"] == pol and r["variant"] == v]
        print(f"  {v:11s} {pol:13s} hz={sum(r['hazard_s'] for r in rs)/len(rs):.1f} "
              f"hmi={sum(r['hmi_lost_s'] for r in rs)/len(rs):.1f}")


def run_main(a):

    write(runcfg(a.seeds, ld.score, {}, {}), os.path.join(a.out, "main.csv"))
    det = []
    for st in (0.0, 0.2, 0.4, 0.6, 0.8):
        det += runcfg(a.seeds, ld.score, {"stealth": st}, {"stealth": st})
    write(det, os.path.join(a.out, "det_sweep.csv"))
    load = []
    for h in (60, 120, 240, 360):
        load += runcfg(a.seeds, ld.score, {"handle_s": h}, {"hs": h})
    write(load, os.path.join(a.out, "load_sweep.csv"))
    print(f"wrote learned-detector main.csv, det_sweep.csv, load_sweep.csv to {a.out}")

    def mean(rs, k):
        return sum(float(x[k]) for x in rs) / len(rs) if rs else 0.0
    mrows = list(csv.DictReader(open(os.path.join(a.out, "main.csv"))))
    mby = collections.defaultdict(list)
    for r in mrows:
        mby[r["policy"]].append(r)
    print("LEARNED detector, MAIN config (hazard / hmi_lost / false):")
    for pol in POLS:
        rs = mby[pol]
        print(f'  {pol:13s} hz{mean(rs,"hazard_s"):.1f} hmi{mean(rs,"hmi_lost_s"):.1f} fc{mean(rs,"false_contain"):.2f}')
    srows = list(csv.DictReader(open(os.path.join(a.out, "det_sweep.csv"))))
    print("LEARNED detector, stealth sweep (confidence vs pst_aware, hazard):")
    for pol in ["confidence", "pst_aware"]:
        line = [f'{st:g}:{mean([r for r in srows if r["policy"]==pol and abs(float(r["stealth"])-st)<1e-6],"hazard_s"):.0f}'
                for st in (0.0, 0.2, 0.4, 0.6, 0.8)]
        print(f'  {pol:11s} ' + ' '.join(line))
    lrows = list(csv.DictReader(open(os.path.join(a.out, "load_sweep.csv"))))
    print("LEARNED detector, load sweep (confidence vs pst_aware, hazard):")
    for pol in ["confidence", "pst_aware"]:
        line = [f'{h:g}:{mean([r for r in lrows if r["policy"]==pol and abs(float(r["handle_s"])-h)<1e-6],"hazard_s"):.0f}'
                for h in (60.0, 120.0, 240.0, 360.0)]
        print(f'  {pol:11s} ' + ' '.join(line))


if __name__ == "__main__":
    main()
