# Reviewer-risk assessment: weaknesses of the EAAI paper
(14 Dec 2026, written as a hostile reviewer would. "Fixed" = addressed in the
current draft/code; "Open" = still a real risk to disclose or work on.)

## Addressed
1. [FIXED] Main result was an artefact of assumed Gaussian confidences and an
   invented det_shift knob. The closed loop now scores the REAL detector
   (detector.py featurize+score) on per-window request vectors (trafficgen.py);
   "weaker detection" is now attacker stealth (fewer malicious writes per
   window), a mechanistic cause, not a free parameter on the score.
2. [FIXED] Perpetual safe-state inflated a meaningless "unserved" metric.
   Containment is now block + revert + short recovery hold.
3. [FIXED] PST from instantaneous rate flagged normal operation as urgent.
   PST is now a model-based look-ahead; the observed-rate version is kept only
   as an ablation and shown to fail.
4. [FIXED] Reviewer: "just lower the confidence threshold." Added a c_hi sweep:
   lowering it cuts hazard but raises false containments toward always_auto;
   the confidence policy cannot get both low, pst_aware does.
5. [FIXED-partly] PST oracle: telemetry-robustness sweep (level-sensor noise:
   robust; setpoint spoofing: graceful degradation, hazard 0->1.4 s). Disclosed.
6b. [FIXED-partly] Closed-loop response demonstrated LIVE (responder.py) for
   representative scenarios: live pump-on, pst_aware peaks at 699 mm (contains at
   once) vs always-human 937 mm (defers to 120 s, 13 mm from hazard). Full live
   sweep over all configs left to camera-ready.
7b. [FIXED] Analyst assumed correct -> added analyst-miss sensitivity: always-human
   40.5->61.5 s and confidence 20.8->28.8 s hazard as miss rate 0->0.2, pst_aware
   stays 0 (contains dangerous attacks itself).
8b. [FIXED] Maintenance inconsistency found via the live work: benign maintenance
   now actually drives the tank into manual mode in simulation, so pst_aware's
   containment of legitimate maintenance is counted honestly (numbers barely moved).

## Open (disclose; future work)
6. [PARTLY FIXED] Live response demonstrated for representative scenarios
   (see 6b above); a full live sweep over all configurations and attacks, with
   live-vs-sim metric agreement, is the top camera-ready item.
7. [PARTLY FIXED] Analyst error now in a sensitivity sweep (7b); still no
   human-subjects or trace-driven study, and handling time is fixed.
8. [OPEN] One water-tank process, one detector family, four overt attacks + a
   scan. A second process and a learned (e.g. LightGBM) detector would help.
9. [OPEN] k, c_lo set, not learned; sensitivity shown for handle_s, stealth,
   c_hi, telemetry noise, but not k.
10. [OPEN] Coarse action set (contain vs defer); no graded/rate-limited response.
11. [OPEN] Look-ahead assumes the manipulation persists, so a long legitimate
    manual action heading to a threshold is contained (conservative false
    containment). Quantified via the maintenance false-positive rate; discuss an
    operator-authenticated-maintenance exception.
12. [OPEN] Reporting is means +/- 95% CI; add paired tests for key comparisons.

## Priority before 31 Jan
A. Live closed-loop reproduction of >=1 scenario per attack (weakness 6).
B. Complete references; GitHub repo + link.
C. (optional) second detector (LightGBM) to show detector-agnosticism.
