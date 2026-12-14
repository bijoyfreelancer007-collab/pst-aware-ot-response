"""A learned (tabular Monte-Carlo control) response agent, as an RL baseline.

Per alert the agent observes a discretised state (detector confidence, remaining
PST, analyst queue wait) and chooses CONTAIN or DEFER to minimise an episode cost
  cost = 10*hazard_s + 1*hmi_lost_s + 5*false_contain.
It is trained by epsilon-greedy episodes on the closed-loop sim and evaluated
greedily on the held-out standard seeds. We train two agents:
  - with the PST feature (same information as pst_aware),
  - without it (confidence + queue only),
to test whether a learned agent recovers PST-aware's safe corner and whether the
PST feature is what carries the performance.
"""
import argparse
import collections
import random

import simulate as sim
import response as resp

TRAIN_SEEDS = range(100, 180)
EVAL_SEEDS = range(0, 40)
ATTACKS = ["setpoint", "pump_on", "pump_off", "scan"]
PASSES = 6
W_H, W_D, W_F = 10.0, 1.0, 5.0


def base(agent, **kw):
    p = dict(servers=1, handle_s=120.0, c_lo=0.4, c_hi=0.8, k=1.5, pst_kind="lookahead",
             stealth=0.0, agent=agent)
    p.update(kw)
    return p


class QAgent:
    def __init__(self, use_pst=True, seed=0):
        self.Q = collections.defaultdict(lambda: [0.0, 0.0])   # [CONTAIN, DEFER] expected cost
        self.N = collections.defaultdict(lambda: [0, 0])
        self.use_pst = use_pst
        self.eps = 0.2
        self.rng = random.Random(seed)
        self.training = True
        self.visited = []

    def state(self, conf, pst, wait):
        cb = 0 if conf < 0.6 else (1 if conf < 0.8 else 2)
        pb = (0 if pst < 30 else 1 if pst < 90 else 2 if pst < 200 else 3 if pst < 600 else 4) \
            if self.use_pst else -1
        wb = 0 if wait <= 0 else (1 if wait < 120 else 2)
        return (cb, pb, wb)

    def act(self, conf, pst, wait):
        s = self.state(conf, pst, wait)
        if self.training and self.rng.random() < self.eps:
            a = self.rng.randint(0, 1)
        else:
            q = self.Q[s]
            a = 0 if q[0] <= q[1] else 1
        if self.training:
            self.visited.append((s, a))
        return resp.CONTAIN if a == 0 else resp.DEFER

    def end_episode(self, cost):
        for (s, a) in self.visited:
            self.N[s][a] += 1
            self.Q[s][a] += (cost - self.Q[s][a]) / self.N[s][a]
        self.visited = []


def cost_of(r):
    return W_H * r["hazard_s"] + W_D * r["hmi_lost_s"] + W_F * r["false_contain"]


def train(use_pst):
    ag = QAgent(use_pst=use_pst)
    for _ in range(PASSES):
        for s in TRAIN_SEEDS:
            for atk in ATTACKS:
                ag.visited = []
                r = sim.run(atk, "rl", s, base(ag))
                ag.end_episode(cost_of(r))
    ag.training = False
    ag.eps = 0.0
    return ag


def evaluate(policy, ag, **kw):
    rows = [sim.run(atk, policy, s, base(ag, **kw)) for atk in ATTACKS for s in EVAL_SEEDS]
    def m(k):
        return sum(x[k] for x in rows) / len(rows)
    return m("hazard_s"), m("hmi_lost_s"), m("false_contain")


# Evaluation conditions. The agents are trained only on the default traffic
# (stealth 0, handle_s 120); the other conditions test generalisation under a
# shift of the detector-score distribution (stealth) and of analyst load.
CONDS = [("default", {}),
         ("stealth=0.4", {"stealth": 0.4}), ("stealth=0.8", {"stealth": 0.8}),
         ("handle_s=240", {"handle_s": 240.0}), ("handle_s=360", {"handle_s": 360.0})]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proc", default="tank")
    ap.add_argument("--out", default="", help="optional CSV path for the summary")
    a = ap.parse_args()
    print(f"Training RL agents on sim ({len(list(TRAIN_SEEDS))} seeds x {len(ATTACKS)} attacks x {PASSES} passes)...")
    ag_pst = train(True)
    ag_nopst = train(False)
    summary = []
    for cname, kw in CONDS:
        for name, pol, ag in (("rl_with_pst", "rl", ag_pst), ("rl_no_pst", "rl", ag_nopst),
                              ("pst_aware", "pst_aware", None), ("confidence", "confidence", None)):
            hz, hmi, fc = evaluate(pol, ag, **kw)
            summary.append((name, cname, hz, hmi, fc))
            print(f"  {cname:13s} {name:12s}: hazard={hz:6.1f}  hmi_lost={hmi:6.1f}  false={fc:.2f}")
    if a.out:
        import csv as _csv, os as _os
        _os.makedirs(_os.path.dirname(a.out) or ".", exist_ok=True)
        with open(a.out, "w", newline="") as f:
            w = _csv.writer(f)
            w.writerow(["agent", "condition", "hazard_s", "hmi_lost_s", "false_contain"])
            for row in summary:
                w.writerow(list(row[:2]) + [round(v, 3) for v in row[2:]])
    # learned contain-vs-defer action per state (with-PST and no-PST agents)
    for name, ag in (("with-PST", ag_pst), ("no-PST", ag_nopst)):
        print(f"  learned actions ({name} agent, no queue wait):")
        for s in sorted(k for k in ag.Q if k[2] == 0):
            qv = ag.Q[s]
            print(f"      conf_bin={s[0]} pst_bin={s[1]:2d}: {'CONTAIN' if qv[0] <= qv[1] else 'DEFER'}")


if __name__ == "__main__":
    main()
