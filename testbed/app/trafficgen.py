"""Per-window Modbus request generation for the closed-loop harness, so the
REAL detector (detector.py) scores real feature vectors instead of assumed
confidences. Each source's requests in a 5 s window are constructed to match
what that source actually issues on the live testbed (verified qualitatively):

  HMI (benign): reads only (fc 3,4,1) to one unit, a few addresses; occasional
                legitimate setpoint write; rare maintenance = coil writes to
                manual_mode/pump (a realistic high-feature false positive).
  attacker:     the writes/reads of the chosen attack. A stealth parameter in
                [0,1] thins the attacker's malicious writes per window (the
                attack is spread over more windows), which lowers the real
                detector score -- a principled stand-in for weaker detection.

This removes the earlier Gaussian confidence model; confidence now comes from
detector.featurize + detector.score on these requests.
"""
import random

import detector as det

POLL_READS = 10            # HMI reads per PLC per 5 s window (0.5 s poll)


def _req(fc, addr=0, exception=0, unit=1):
    return {"fc": fc, "addr": addr, "exception": exception, "unit": unit}


def hmi_window(rng, maintenance=False, setpoint=False):
    reqs = []
    for _ in range(POLL_READS):
        reqs.append(_req(rng.choice([3, 4, 1]), rng.choice([0, 1])))
    if setpoint:
        reqs.append(_req(16, 0))           # legitimate setpoint write
    if maintenance:
        reqs.append(_req(5, 2))            # manual_mode coil
        reqs.append(_req(5, 0))            # pump coil
    return reqs


def attacker_window(rng, attack, stealth):
    """stealth in [0,1]: fraction of malicious writes suppressed this window."""
    if attack == "stealth_setpoint":
        # compromised legitimate station: a malicious setpoint write issued from
        # within a normal polling session, network-identical to a legitimate
        # operator setpoint change -- no detector can separate it from a benign
        # setpoint by traffic features alone.
        return hmi_window(rng, setpoint=True)
    reqs = []
    def keep():
        return rng.random() >= stealth
    if attack == "setpoint":
        if keep():
            reqs.append(_req(16, 0))       # write both setpoints
    elif attack == "drift":
        if keep():
            reqs.append(_req(16, 1))       # one small setpoint tweak per window (looks legitimate)
    elif attack in ("pump_on", "pump_off"):
        # repeated control-coil writes to hold manual mode + pump
        for addr in (2, 0):
            if keep():
                reqs.append(_req(5, addr))
    elif attack == "scan":
        for unit in range(1, 6):
            for addr in (0, 8, 16, 24):
                for fc in (3, 4, 1):
                    reqs.append(_req(fc, addr, unit=unit))
    # a stealthy attacker may also blend in a few reads to look normal
    if attack != "scan":
        for _ in range(rng.randint(0, 2)):
            reqs.append(_req(3, rng.choice([0, 1])))
    return reqs


def confidence(rng, source, attack=None, stealth=0.0, maintenance=False, setpoint=False,
               scorer=None):
    if source == "hmi":
        reqs = hmi_window(rng, maintenance=maintenance, setpoint=setpoint)
    else:
        reqs = attacker_window(rng, attack, stealth)
    if not reqs:
        return 0.0
    sc = scorer or det.score
    return sc(det.featurize(reqs))
