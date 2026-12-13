# Literature notes (first pass, 14 Dec 2026)

Caveat: compiled from abstracts, search excerpts and machine summaries, not full
readings. Every paper must be read in full before it is cited, and every claim
below re-checked against the paper.

## 1. Deferral / human-AI teaming for SOC alerts (IT, benchmark datasets)
| Work | What it does | Gap for us |
|---|---|---|
| Jalalvand et al., "Adaptive alert prioritisation in SOCs via learning to defer with human feedback" (L2DHF), 2025, arXiv 2506.18462 | DRL agent decides to accept AI alert priority or defer to analyst; UNSW-NB15 / CIC-IDS2017; ground-truth labels as proxy for analyst feedback | IT alerts only; no physical process; no time-to-hazard; benchmark datasets |
| "Confusion-Aware Explainable Alert Triage for NIDS", Applied Sciences 16(21):10746, 2026 | Routes each alert to automatic handling, analyst assistance or escalation by attack-type reliability | IT/NIDS; no process safety; (MDPI, read before citing) |
| "Dual-Threshold Conformal Deferral" (preprints.org, not peer-reviewed) | Auto-close below one threshold, defer band to analyst with error budget | No physical consequences; not peer-reviewed |
| "To Defer or Not to Defer? Online Learning with LLMs and Congested Experts", arXiv 2610.15128 | Deferral with capacity-constrained experts; deferral cost is state dependent | General ML, not security/OT; useful for the capacity argument |
| Survey: "AI-Driven Security Alert Screening and Alert Fatigue Mitigation in SOCs", arXiv 2605.08316 | Taxonomy; notes most L2D work is benchmark-based with simulated analysts | Use for related work framing |

## 2. Automated intrusion response for OT/ICS (no human in the loop)
| Work | What it does | Gap for us |
|---|---|---|
| Le & Stadler (KTH), "Learning Intrusion Response Strategies for OT Systems", arXiv 2609.10298 | POMDP + PPO; Docker/ContainerLab emulation, OpenPLC v3, Modbus/TCP, two water tanks; actions = reset hosts/process/subnets | No analysts, deferral or capacity; physical damage from wrong resets not measured; safety constraints explicitly excluded (future work). CLOSEST PRIOR WORK: cite and differentiate |
| Mern et al. (Stanford), "Autonomous Attack Mitigation for Industrial Control Systems", arXiv 2111.02445 | Deep RL autonomous response in simulated ICS network | No human deferral; simulation only |
| "RISK: Auditing ICS for Too-Late-to-Recover Vulnerabilities", arXiv 2609.38528 | Quantifies remaining margin to safety boundary and how fast it is consumed | Auditing, not response decisions; states human-in-the-loop recovery is not modelled |

## 3. Time-to-hazard and human handover
| Work | What it does | Gap for us |
|---|---|---|
| RAIL, "Risk-Aware Human-in-the-Loop Framework with Adaptive Intrusion Response for Autonomous Vehicles", arXiv 2601.11781 | Time-to-collision is one cue in an intrusion risk score; human can override | Vehicles, not OT; human delay, workload and capacity not modelled |
| Process safety practice: process safety time (PST); rule of thumb in functional safety literature: PST < 10 s automation must act, PST >= 30 s manual operator action may be realistic (Hydrocarbon Processing, June 2026) | Grounds the "who must act" decision in established safety engineering | Never connected to security-alert deferral |
| NSF-PAR "Frontline responders: rethinking IoCs for ICS security" (survey of experts) | 95% of experts support human-in-the-loop for ICS IoC detection | Motivation only |

## Candidate gap (to confirm with full reading)
SOC deferral work ignores physical consequences and time-to-hazard; OT
automated-response work ignores the human analyst and does not measure the
physical cost of wrong automatic actions. No work found (first pass) that
decides "act automatically vs defer to an analyst" using the remaining
process safety time together with analyst queue delay, evaluated on an
emulated OT process.

Working research question: Can a deferral policy that accounts for remaining
process safety time and analyst queue delay reduce hazardous process states
and unnecessary process disruption, compared with always-automatic,
always-human, confidence-only and capacity-only deferral?
