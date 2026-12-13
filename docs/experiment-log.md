# Experiment log
One entry per run, newest at the top.

    ## YYYY-MM-DD - title
    - Goal:
    - Script:
    - Server:
    - Result:
    - Notes:

---

## 2026-12-14 - project created
- Folder structure, plan and server check script created.

## 2026-12-14 - server choice
- Author is setting up a new Ubuntu Server VM in VMware Workstation for this project.
- Scripts ready: 00_sysinfo.sh (read-only check), 01_base.sh (Docker, Python venv, /data/eaai).

## 2026-12-14 - VM checked
- Server: VMware VM "eaai", 192.168.17.21, Ubuntu 26.04 LTS, 6 cores (i7-8700), 13 GiB RAM, root 24 GB (16 GB free), no GPU.

## 2026-12-14 - testbed v0.1 smoke test (cloud, before handing over)
- Script: scripts/server/02_testbed_smoke.sh
- Result: see docs/design.md, "Smoke test". To be repeated on the VM.

## 2026-12-14 - testbed v0.1 smoke test on the VM (192.168.17.21)
- Run: runs/smoke_20261213_191306 (VM clock is UTC)
- Result: plc1 level 469 -> 907 mm after setpoint attack; captured requests 1192 vs PLC-logged 1190 in the same window; HMI polls 474/474 ok; pcap parser 0 unparsed segments. Same start level as the cloud run with the same seed (469 mm).
- Issue: first attempt failed with "image eaai-testbed:0.1 already exists" (five services building the same tag at once). Fixed: compose no longer builds; scripts run "docker build" once.

## 2026-12-14 - part 2 built and tested (cloud)
- Added attacker, detector, pst, response (5 policies + analyst queue), simulate, analyze.
- Live pipeline validated: real detector fires on attacker (conf 0.65), 0 on benign.
- Simulation sweep (30 seeds) runs; five policies differentiate as expected.
- Open issue logged in design.md: pst_aware unserved-demand too high; tune on server.
- Scripts: 03_run_experiment.sh (live validation + sim sweep + analysis).

## 2026-12-14 - fix: simulation crashed on VM with PermissionError /runs
- Cause: simulate.py built plc.Plc(), whose __init__ made the container log dir /runs.
- Fix: Plc(log=False, seed=s) is headless (no file setup) and seeds its own rng
  for reproducibility; simulate.py uses it. Container PLC (log=True) unchanged.
- Live validation on VM was fine: detector fired on attacker (setpoint 1 alert,
  pump_on 13 alerts), 0 on benign. Re-run step 3 to get the simulation sweep.

## 2026-12-14 - part 2 redesigned; main findings (cloud, 40 seeds)
- CONTAIN = block + revert malicious writes + short recovery hold (RECOVERY_S=8s);
  replaced the perpetual safe-state that inflated unserved demand.
- PST now a model-based lookahead (pst.py), not instantaneous rate.
- sweep.py produces main.csv, det_sweep.csv (detector quality), load_sweep.csv;
  analyze.py makes summary tables + figures (tradeoff, det_crossover, pst_ablation).
- Headline: as detection weakens, confidence lets hazard rise to ~65s while
  pst_aware holds hazard ~0 with little disruption; always_auto holds hazard ~0
  but disrupts operations constantly. Ablation: observed-PST collapses pst_aware
  to always_auto-like disruption, so the lookahead is necessary.
- Sample results and figures copied to sample_results/. To reproduce on the VM,
  copy testbed/ + 03_run_experiment.sh and run step 3.

## 2026-12-14 - part 2 grounded in the REAL detector; robustness; manuscript
- Replaced assumed Gaussian confidences with real detector scoring on per-window
  traffic (trafficgen.py). "Weaker detection" is now attacker stealth (fewer
  malicious writes/window). Key finding strengthened: a confidence threshold is
  unsafe for dangerous-but-weakly-detected attacks and under analyst load;
  pst_aware holds hazard ~0 with little disruption because it acts on PST.
- Added robustness.py: c_hi sweep (rebuts "just lower the threshold"), and PST
  robustness to level-sensor noise (robust) and setpoint spoofing (graceful
  degradation).
- docs/weaknesses.md: reviewer-risk assessment (fixed vs open).
- Manuscript drafted in paper/ (LaTeX elsarticle, 9 pp, compiles); refs.bib.
- Open priority before camera-ready: live closed-loop response reproduction;
  GitHub repo + link; optional learned (LightGBM) detector.

## 2026-12-14 - open weaknesses addressed
- Live closed-loop response engine (responder.py) + scripts_live_closedloop.sh.
  Live pump-on: pst_aware peaks 699 mm (immediate contain), always-human 937 mm.
- Honest maintenance fix in simulation; analyst-miss sensitivity added.
- Manuscript updated to 10 pp with live-validation and imperfect-analyst sections.
