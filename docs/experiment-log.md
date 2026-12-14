
## 2026-12-14 - VM checked
- Server: VMware VM "eaai", 192.168.17.21, Ubuntu 26.04 LTS, 6 cores (i7-8700), 13 GiB RAM, root 24 GB (16 GB free), no GPU.

## 2026-12-14 - testbed v0.1 smoke test (cloud, before handing over)
- Script: scripts/server/02_testbed_smoke.sh
- Result: see docs/design.md, "Smoke test". To be repeated on the VM.

## 2026-12-14 - part 2 built and tested (cloud)
- Added attacker, detector, pst, response (5 policies + analyst queue), simulate, analyze.
- Live pipeline validated: real detector fires on attacker (conf 0.65), 0 on benign.
- Simulation sweep (30 seeds) runs; five policies differentiate as expected.
- Open issue logged in design.md: pst_aware unserved-demand too high; tune on server.
- Scripts: 03_run_experiment.sh (live validation + sim sweep + analysis).

## 2026-12-14 - open weaknesses addressed
- Live closed-loop response engine (responder.py) + scripts_live_closedloop.sh.
  Live pump-on: pst_aware peaks 699 mm (immediate contain), always-human 937 mm
  (defers to 120 s). Full detect-decide-block-revert loop runs live.
- Honest maintenance fix: benign maintenance now drives the tank into manual
  mode in simulation (found via the live work); pst_aware numbers barely moved.
- Analyst-miss sensitivity added to simulate.py; pst_aware robust, deferring
  policies degrade.
- Manuscript updated (10 pp) with live-validation and imperfect-analyst
  subsections and honest numbers; weaknesses.md refreshed.
