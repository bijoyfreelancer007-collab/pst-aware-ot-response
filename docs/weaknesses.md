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

## Round 3 - PDF line-by-line review fixes, 14 Dec 2026
21 findings from a full read of the compiled PDF, plus one new modelling issue found
while fixing them (#22). All numbers regenerated; tools/paper_numbers.py prints every
number quoted in the paper (results/paper_numbers.txt).
1. [FIXED] Harness bug: a finished maintenance episode could leave the pump stuck on
   during another attack (scan runs showed hazard). Paper's "benign maintenance
   excursion" explanation removed.
2. [FIXED] Containing a compromised operator station now costs that station's control
   until analyst review (~120 s), reported honestly.
3. [FIXED] Time-to-hazard figures corrected (tank ~80 s fill / ~112 s drain from 550 mm;
   50-150 s across the band; vessel 17-20 s).
4. [FIXED] References: [4] Asiri et al. 2025 C&S (survey numbers 95%/90% verified),
   Le & Stadler exact title, Mern et al. DSN-W 2022 authors, RAIL = Wasif et al.
   VehicleSec 2026, {IEC} capitalisation, SWaT/WADI mis-citation removed. Added and
   verified: Alahmadi 2022, Giraldo 2018, Urbina 2016, Cardenas 2011, Piedrahita 2018,
   Babar 2026. New related-work paragraph separates the monitor from physics-based
   detection (novelty = PST decides automate vs defer).
5. [FIXED] Title and abstract without undefined acronyms; abstract 244 words; AI
   contribution and engineering application stated explicitly (EAAI desk-reject rules).
6. [FIXED] Policy is now a numbered Algorithm 1 float (OnAlert + EveryWindow + Urgent).
7. [FIXED] 95% bootstrap CIs (per-seed, n=40) in the main table; tank and vessel in one
   table; per-attack table for both processes; unserved demand reported in text.
8. [FIXED] Results regrouped into themed subsections; new 2x2 sweep figures with CI
   bands (tank and vessel); figure order follows the text.
9. [FIXED] Presentation: no double periods, hidelinks, xurl (URL overflow), sorted
   compressed citations, no sentence starts with a lowercase policy name.
10. [FIXED] Elsevier declarations: GenAI declaration with the official title, tool,
    purpose and oversight; AI-assisted code described in Methods; CRediT; Funding;
    Data availability; separate highlights file (5 bullets, <=85 chars).
22. [FIXED, NEW] Modelling realism of the harness:
    a. Decisions now read the PLC state AFTER the window's writes (before: a benign
       maintenance alert was evaluated before its manual-mode write took effect,
       which flattered PST-aware's false-containment rate).
    b. Benign high-confidence alerts split into unannounced engineering actions (no
       process effect) and announced, authenticated maintenance (moves the process);
       the maintenance exception applies to EVERY policy. Without it, PST-aware
       contains almost every maintenance run (reported in sec:maint).
    c. "No hazard predicted within the horizon" is never urgent, however long the
       queue (before: a long queue alone could trigger containment).
    d. Common random numbers across policies; integer time steps; attack starts
       mid-window (122.5 s) so no detector/monitor window is aligned with it.
    e. RL baseline evaluated under score shift (stealth) and load shift: the no-PST
       agent fits the training score bands (non-monotone rule) and fails at stealth
       0.8 (11.9 s hazard vs 3.8 with PST, 3.1 rule). Claim reworded accordingly.
    f. Integrity gate: with control-state + level spoofing PST-aware degrades exactly
       to always-human (66.0 s), i.e. fails toward the human, stated honestly.
    g. k has no effect in [1,5] in this testbed; stated with the reason.
Result: 20 pages (review format), 0 LaTeX errors, 0 undefined references.

## Round 4 - final submission check, 14 Dec 2026
1. [FIXED, CRITICAL] EAAI uses DOUBLE-ANONYMIZED review (official guide for authors).
   Manuscript anonymized: author block, e-mail, affiliation, CRediT, competing-interest
   statement and the GitHub link removed; PDF metadata (author/creator) cleared. These
   now live on a separate title page (submission/Title_page.docx).
2. [FIXED] GenAI declaration and Methods now state the actual use accurately (Claude
   drafted/edited the text and wrote the code, incl. plotting scripts, under the
   author's direction; author ran the live runs and reproduced all numbers on a second
   machine).
3. [FIXED] Figures are vector PDFs (sharper in print; Elsevier prefers vector line art).
4. [ADDED] One Discussion sentence on trust calibration (special-issue topic), stated
   as design intent, not as a measured result.
5. Checked: abstract 244 words (limit 250), 6 keywords, highlights file named
   "Highlights", single column, AI and engineering contributions named in the
   abstract, no undefined acronyms in title/abstract, LaTeX source compiles standalone.
