"""Response / deferral policies for the EAAI testbed (the paper's contribution).

Key OT fact modelled here: blocking the attacker's source IP does NOT undo a
malicious register write (a changed setpoint or forced manual mode persists), so
automatic containment must also issue a process-level corrective action:
  CONTAIN = block source + revert malicious writes (+ a short recovery hold).
Containment is cheap when the alert is a true attack. On a FALSE positive it
overrides a legitimate operator action and briefly removes operator control,
which is its cost.

Per alert a policy chooses:
  CONTAIN : block + revert now (automatic)
  DEFER   : send to a human analyst (finite-capacity queue)
  IGNORE  : below the confidence floor

The proposed policy (pst_aware) defers while there is time for a human to judge
(remaining process safety time pst_s >= k * human_eta) and contains
automatically only when there is not. human_eta = queue_wait + handle_s.

Baselines: always_auto, always_human, confidence (pst/queue-blind),
capacity (queue-only). The analyst is simulated, not a human-subjects study.
"""
CONTAIN, DEFER, IGNORE = "contain", "defer", "ignore"
PST_HORIZON_S = 1200.0   # look-ahead horizon; PST == horizon means "no hazard predicted"


def urgent(pst_s, queue_wait_s, handle_s, k):
    """True if a human cannot respond before the predicted hazard. No predicted
    crossing within the look-ahead horizon is never urgent, however long the queue."""
    return pst_s < PST_HORIZON_S - 1e-9 and pst_s < k * (queue_wait_s + handle_s)


class AnalystQueue:
    """FIFO queue with `servers` analysts, each taking handle_s per alert."""

    def __init__(self, servers=1, handle_s=120.0, rng=None, handle_cv=0.0):
        self.servers = servers
        self.handle_s = handle_s
        self.rng = rng
        self.cv = handle_cv          # coefficient of variation of handling time
        self.free_at = [0.0] * servers

    def wait_estimate(self, now):
        return max(0.0, min(self.free_at) - now)

    def _draw(self):
        # Actual handling time varies per alert (gamma, mean handle_s, CV=cv); the
        # policy still estimates with the mean, so cv>0 also stresses ETA error.
        if self.cv <= 0 or self.rng is None:
            return self.handle_s
        k = 1.0 / (self.cv * self.cv)
        return max(1.0, self.rng.gammavariate(k, self.handle_s / k))

    def enqueue(self, now):
        i = min(range(self.servers), key=lambda j: self.free_at[j])
        start = max(now, self.free_at[i])
        dur = self._draw()
        self.free_at[i] = start + dur
        return start, start + dur


def decide(policy, conf, pst_s, queue_wait_s, params):
    c_lo = params.get("c_lo", 0.5)
    c_hi = params.get("c_hi", 0.8)
    k = params.get("k", 1.5)
    handle_s = params.get("handle_s", 120.0)
    if conf < c_lo:
        return IGNORE
    if policy == "rl":
        return params["agent"].act(conf, pst_s, queue_wait_s)
    if policy == "always_auto":
        return CONTAIN
    if policy == "always_human":
        return DEFER
    if policy == "confidence":
        return CONTAIN if conf >= c_hi else DEFER
    if policy == "capacity":
        return CONTAIN if queue_wait_s > 0 else DEFER
    if policy == "pst_aware":
        return CONTAIN if urgent(pst_s, queue_wait_s, handle_s, k) else DEFER
    raise ValueError(f"unknown policy {policy}")
