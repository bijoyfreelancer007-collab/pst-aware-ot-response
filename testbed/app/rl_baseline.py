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
             stealth=0.0, p_maint=0.015, p_setpt=0.05, agent=agent)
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


def evaluate(ag):
    rows = [sim.run(atk, "rl", s, base(ag)) for atk in ATTACKS for s in EVAL_SEEDS]
    def m(k):
        return sum(x[k] for x in rows) / len(rows)
    return m("hazard_s"), m("hmi_lost_s"), m("false_contain")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proc", default="tank")
    a = ap.parse_args()
    print(f"Training RL agents on sim ({len(list(TRAIN_SEEDS))} seeds x {len(ATTACKS)} attacks x {PASSES} passes)...")
    ag_pst = train(True)
    ag_nopst = train(False)
    hz, hmi, fc = evaluate(ag_pst)
    print(f"  RL (with PST feature)    : hazard={hz:.1f}  hmi_lost={hmi:.1f}  false={fc:.2f}")
    hz, hmi, fc = evaluate(ag_nopst)
    print(f"  RL (no PST, conf+queue)  : hazard={hz:.1f}  hmi_lost={hmi:.1f}  false={fc:.2f}")
    # reference: pst_aware on the same eval seeds
    rows = [sim.run(atk, "pst_aware", s, base(None)) for atk in ATTACKS for s in EVAL_SEEDS]
    def m(k):
        return sum(x[k] for x in rows) / len(rows)
    print(f"  pst_aware (reference)    : hazard={m('hazard_s'):.1f}  hmi_lost={m('hmi_lost_s'):.1f}  false={m('false_contain'):.2f}")
    # learned contain-vs-defer boundary over PST (with-PST agent), at mid confidence
    print("  learned action by PST bucket (with-PST agent, conf>=0.8, no queue wait):")
    labels = ["<30s", "30-90s", "90-200s", "200-600s", ">=600s"]
    for pb, lab in enumerate(labels):
        q = ag_pst.Q[(2, pb, 0)]
        act = "CONTAIN" if q[0] <= q[1] else "DEFER"
        print(f"      PST {lab:9s}: {act}  (Qcontain={q[0]:.1f} Qdefer={q[1]:.1f})")


if __name__ == "__main__":
    main()
