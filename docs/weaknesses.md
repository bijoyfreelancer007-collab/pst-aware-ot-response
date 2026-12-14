# Reviewer-risk assessment: weaknesses of the EAAI paper
(Updated 14 Dec 2026. "Fixed" = addressed in the current draft/code with
experiments; "Residual" = an honest limitation that remains and is disclosed.)

## Addressed in this revision
1. [FIXED] Main result was an artefact of assumed Gaussian confidences and an
   invented knob. The closed loop scores the REAL detector on per-window request
   vectors; "weaker detection" is attacker stealth (fewer malicious writes), a
   mechanistic cause.
2. [FIXED] Perpetual safe-state inflated a meaningless metric. Containment is
   block + revert + short recovery hold.
3. [FIXED] Instantaneous-rate PST flagged normal operation as urgent. PST is a
   model-based look-ahead; observed-rate kept as an ablation that fails.
4. [FIXED] "Just lower the confidence threshold": c_hi sweep shows no threshold
   reaches PST-aware's corner.
5. [FIXED] Single process -> added a SECOND process (gas pressure vessel, faster
   NONLINEAR sqrt-outflow dynamics). Same register map/detector/policy; only
   physics differ. Crossover reproduces, more sharply (confidence hazard 36.6 s,
   pst_aware 0.3 s at default; holds across stealth and load). (sec 6.2, pressure.py)
6. [FIXED] One detector family -> added a LEARNED gradient-boosted detector
   (different family, trained on labelled windows). PST-aware keeps its safe
   corner under it; honestly, a well-calibrated detector makes the confidence
   baseline safe too -> clarifies that the advantage is under imperfect/weakly
   calibrated detection + analyst load. (sec 6.7, learned_detector.py, learned_exp.py)
7. [FIXED] No RL baseline -> trained a tabular MC-control agent. WITH the PST
   feature it recovers the safe corner (0/0/0); WITHOUT PST it cannot (20.4 s
   lost control). Confirms PST-aware is near-optimal and isolates the PST signal.
   (sec 6.8, rl_baseline.py)
8. [FIXED] Analyst assumed correct + fixed handling time -> added analyst-miss AND
   gamma-distributed handling time (CV up to 1.0, so the eta estimate is noisy).
   pst_aware hazard stays 0 throughout. (sec 6.5, response.py handle_cv)
9. [FIXED] Coarse action set -> added a GRADED tier (revert-and-flag, operator
   keeps control). Cuts always-auto lost control 127->11 s, pst_aware 4.5->0 s,
   hazard unchanged. (sec 6.9, simulate.py graded)
10. [FIXED] Look-ahead contains long legitimate maintenance -> AUTHENTICATED-
    MAINTENANCE exception. Under heavy maintenance, always-auto 387->0 s lost
    control, pst_aware 65->0 s; attack hazard stays 0. (sec 6.10, simulate.py maint_guard)
11. [FIXED] k hand-set, no sensitivity -> k sweep (1.0-5.0): hazard 0 throughout,
    disruption 4.5-20.2 s. Not brittle. (sec 6.11, robustness.py k_sweep)
12. [FIXED] Means +/- CI only -> paired Wilcoxon + bootstrap CI + Cliff's delta
    for all key comparisons (p<=1e-6, delta near -1). (sec 6.13, significance.py)
13. [FIXED] Threat model only overt single-step -> added a MULTI-STAGE slow
    setpoint-drift attack (one plausible write/window). Confidence defers it into
    a hazard (12 s); pst_aware holds 0. (sec 6.6, attack "drift")
14. [IMPROVED] State spoofing -> added an INTEGRITY GATE (distrust a "safe"
    reported state near a hazard). Control-state spoof hazard 1.4->0. A stronger
    attacker that also spoofs the level sensor defeats it (2.0 s) -> needs an
    independent sensor (stated). (sec 6.12, simulate.py integrity/spoof_level)
15. [FIXED] Live validation was "representative" -> full live sweep over all three
    physical attacks x {always_human, pst_aware} (Table on sec 6.12/live).
16. [FIXED] Simple physics -> the second process adds nonlinearity (sqrt outflow)
    and faster time constants, partially addressing this.

## Residual (disclosed as limitations; genuine future work)
R1. Parameter sweeps are simulation (identical process code); live validation is
    per-attack, not a full live sweep. Top priority.
R2. Both processes are emulated digital twins, not hardware. A physical rig would
    strengthen external validity further.
R3. Analyst is simulated (now variable + error-prone) but not a human-subjects or
    trace-driven study.
R4. Learned detector and RL agent trained on the same generators as evaluation;
    real-traffic distribution shift untested.
R5. Integrity gate defends control-state spoofing but not combined control+sensor
    spoofing; that needs an independent/authenticated measurement.

## Priority before 31 Jan
A. (optional) Live parameter sweep for >=1 setting per sweep, to move R1.
B. Final proofread; ensure refs complete; confirm GitHub repo matches the paper.

## Round 2 - self-review (reviewer-role) fixes, 14 Dec 2026
Full line-by-line reviewer pass; every cited number cross-checked vs CSVs. Fixes:
1. [CRITICAL-FIXED] Advantage hinged on the weak hand detector (a learned GBM
   catches every overt attack, incl. drift @1.0). Added a COMPROMISED-OPERATOR-
   STATION attack whose traffic is identical to a legit setpoint write -> BOTH
   detectors score it below the floor (hand 0.33, learned 0.00) -> all confidence-
   gated policies (incl. base pst_aware) sit in hazard ~406 s. Added a detector-
   independent PHYSICAL-ANOMALY TRIGGER (contain on PST<k*eta regardless of
   confidence, guarded by maintenance exception) -> 0 hazard. New sec:evading +
   Table; reframed discussion/abstract/contributions. (simulate.py physics_trigger,
   trafficgen stealth_setpoint)
2. [FIXED] Overclaims: pressure pst_aware "near zero" -> states rises to ~10 s at
   stealth 0.8; drift "network signal cannot" -> corrected (learned detector catches
   overt drift; the undetectable case is sec:evading).
3. [FIXED] Added why public ICS datasets (SWaT/WADI/Morris/CICIDS) can't be used
   (open-loop detection, no closed-loop response) + 3 verified refs.
4. [FIXED] Per-attack hazard breakdown table added; scan-run hazard explained
   (benign maintenance excursion, removed by maintenance guard).
5-7,11,12 [FIXED] Table 1 ttc corrected (120.8/6.7/12.0); graded pst 0.3 not 0;
   drift "overpressure"->"overflow"; abstract trimmed; "byte-for-byte"->"same code
   paths"; p_miss=0.2 added to experiments.py (backs 61.5/28.8).
8. [FIXED] Related work expanded (SWaT, Morris, CICIDS).
9-10 [FIXED] Live table n=1 deterministic stated; figures regenerated with
   hyphenated policy names.
Result: 16 pages, 0 LaTeX errors, 0 undefined refs. All numbers match CSVs.
