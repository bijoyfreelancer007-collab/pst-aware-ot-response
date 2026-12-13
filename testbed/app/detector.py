"""Network-based detector for the EAAI testbed.

Reads the Modbus message CSV produced by tools/pcap2modbus.py and emits one
alert per source-IP window that looks anomalous. The detector is deliberately
simple and imperfect: it is NOT the contribution of the paper. Its job is to
produce a realistic stream of alerts, with both true and false positives, so
that the response/deferral policy (the contribution) can be evaluated.

Features per (src_ip, window) of length WINDOW_S:
  n_req, n_write, n_except, n_units, n_addrs, write_ratio, except_ratio,
  writes to control coils (manual_mode/safe_state/pump), setpoint writes.
Score: logistic-style weighted sum -> confidence in [0,1]. Alert if >= THRESH.

The weights are fixed (not trained) for the offline check here; on the server
the harness can instead fit a small LightGBM model on labelled windows. Either
way the detector outputs (t, src_ip, confidence, features), and the response
policy consumes only that.
"""
import csv
import math
import sys
from collections import defaultdict

WINDOW_S = 5.0
THRESH = 0.5
HMI_IP = "10.77.0.20"

WEIGHTS = {
    "bias": -3.2,
    "write_ratio": 2.0,
    "except_ratio": 2.5,
    "n_units_gt1": 2.2,         # scanning several unit ids
    "n_addrs_norm": 1.5,
    "ctrl_coil_write": 2.8,     # writing manual_mode / safe_state / pump
    "setpoint_write": 1.6,
    "rate_norm": 1.2,
}


def sigmoid(x):
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, x))))


def windows(rows):
    if not rows:
        return
    rows.sort(key=lambda r: r["t"])
    t0 = rows[0]["t"]
    cur = defaultdict(list)
    wstart = t0
    for r in rows:
        if r["t"] - wstart >= WINDOW_S:
            yield wstart, cur
            wstart += WINDOW_S * ((r["t"] - wstart) // WINDOW_S)
            cur = defaultdict(list)
        cur[r["src"]].append(r)
    if cur:
        yield wstart, cur


def featurize(reqs):
    n = len(reqs)
    n_write = sum(1 for r in reqs if r["fc"] in (5, 6, 15, 16))
    n_exc = sum(1 for r in reqs if r["exception"])
    units = {r["unit"] for r in reqs if r["unit"] != ""}
    addrs = {r["addr"] for r in reqs if r["addr"] != ""}
    ctrl = sum(1 for r in reqs if r["fc"] in (5, 15) and r["addr"] in (0, 2, 3))
    sp = sum(1 for r in reqs if r["fc"] in (6, 16) and r["addr"] in (0, 1))
    return {
        "n_req": n, "n_write": n_write, "n_except": n_exc,
        "n_units": len(units), "n_addrs": len(addrs),
        "write_ratio": n_write / n if n else 0.0,
        "except_ratio": n_exc / n if n else 0.0,
        "n_units_gt1": 1.0 if len(units) > 1 else 0.0,
        "n_addrs_norm": min(1.0, len(addrs) / 8.0),
        "ctrl_coil_write": min(1.0, ctrl / 1.0),
        "setpoint_write": min(1.0, sp / 1.0),
        "rate_norm": min(1.0, n / 40.0),
    }


def score(f):
    s = WEIGHTS["bias"]
    for k, w in WEIGHTS.items():
        if k != "bias":
            s += w * f[k]
    return sigmoid(s)


def detect(csv_path, out_path, thresh=THRESH):
    rows = []
    for r in csv.DictReader(open(csv_path)):
        if r["dir"] != "req" or r["fc"] == "":
            continue
        rows.append({
            "t": float(r["t"]), "src": r["src"],
            "fc": int(r["fc"]), "exception": int(r["exception"]) if r["exception"] else 0,
            "unit": r["unit"], "addr": int(r["addr"]) if r["addr"] != "" else "",
        })
    alerts = []
    with open(out_path, "w", newline="") as fo:
        cols = ["t", "src_ip", "confidence", "n_req", "n_write", "n_except",
                "n_units", "n_addrs", "write_ratio", "except_ratio"]
        w = csv.writer(fo)
        w.writerow(cols)
        for wstart, bysrc in windows(rows):
            for src, reqs in bysrc.items():
                f = featurize(reqs)
                conf = score(f)
                if conf >= thresh:
                    alerts.append((wstart, src, conf, f))
                    w.writerow([f"{wstart:.3f}", src, f"{conf:.4f}", f["n_req"], f["n_write"],
                                f["n_except"], f["n_units"], f["n_addrs"],
                                f"{f['write_ratio']:.3f}", f"{f['except_ratio']:.3f}"])
    return alerts


if __name__ == "__main__":
    a = detect(sys.argv[1], sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else THRESH)
    print(f"alerts={len(a)}")
    from collections import Counter
    print("by src:", dict(Counter(x[1] for x in a)))
