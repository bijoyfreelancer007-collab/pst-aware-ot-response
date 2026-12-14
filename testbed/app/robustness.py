"""Extra robustness experiments for the EAAI paper.
  chi_sweep.csv : confidence baseline across c_hi (the "just lower the threshold"
                  rebuttal) vs pst_aware.
  pst_robust.csv: pst_aware under level-sensor noise and a state-spoofing
                  attacker that masks the manipulated setpoint in telemetry.
"""
import argparse, csv, os
import simulate as sim

ATTACKS = ["setpoint", "pump_on", "pump_off", "scan"]


def base(**kw):
    p = dict(servers=1, handle_s=120.0, c_lo=0.4, c_hi=0.8, k=1.5,
             pst_kind="lookahead", stealth=0.0, p_maint=0.015, p_setpt=0.05,
             sensor_noise=0.0, spoof=False)
    p.update(kw); return p


def run_grid(seeds, variants):
    rows = []
    for tag, pol, params in variants:
        for atk in ATTACKS:
            for s in range(seeds):
                r = sim.run(atk, pol, s, params); r.update(tag); rows.append(r)
    return rows


def write(rows, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", default="robust"); ap.add_argument("--seeds", type=int, default=40)
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    # c_hi sweep for confidence; pst_aware shown as a reference line (c_hi irrelevant to it)
    v = []
    for chi in (0.5, 0.6, 0.7, 0.8, 0.9):
        v.append(({"c_hi_val": chi}, "confidence", base(c_hi=chi)))
    v.append(({"c_hi_val": -1}, "pst_aware", base()))
    write(run_grid(a.seeds, v), os.path.join(a.out, "chi_sweep.csv"))
    # PST robustness: sensor noise, and spoofing
    v = []
    for sn in (0.0, 20.0, 50.0, 100.0):
        v.append(({"cond": f"noise{int(sn)}"}, "pst_aware", base(sensor_noise=sn)))
    v.append(({"cond": "spoof"}, "pst_aware", base(spoof=True)))
    v.append(({"cond": "spoof+human"}, "always_human", base(spoof=True)))
    write(run_grid(a.seeds, v), os.path.join(a.out, "pst_robust.csv"))
    # k-margin sensitivity for pst_aware: larger k defers more (more hazard risk),
    # smaller k contains more (more disruption). Shows the policy is not brittle to k.
    v = [({"k_val": k}, "pst_aware", base(k=k)) for k in (1.0, 1.25, 1.5, 2.0, 3.0, 5.0)]
    write(run_grid(a.seeds, v), os.path.join(a.out, "k_sweep.csv"))
    # spoofing defence: a plausibility gate vs control-state spoofing, and a
    # stronger attacker that also spoofs the level reading (defeats the gate).
    v = [({"cond": "clean"}, "pst_aware", base()),
         ({"cond": "spoof_state"}, "pst_aware", base(spoof=True)),
         ({"cond": "spoof_state+gate"}, "pst_aware", base(spoof=True, integrity=True)),
         ({"cond": "spoof_state_level+gate"}, "pst_aware", base(spoof=True, spoof_level=True, integrity=True))]
    write(run_grid(a.seeds, v), os.path.join(a.out, "spoof_defense.csv"))
    print("wrote chi_sweep.csv, pst_robust.csv, k_sweep.csv, spoof_defense.csv to", a.out)


if __name__ == "__main__":
    main()
