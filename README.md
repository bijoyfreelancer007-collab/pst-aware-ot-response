# PST-aware intrusion-response deferral for OT (EAAI paper)

Reproducible testbed and experiments for the paper *"Process-Safety-Time-Aware
Deferral: Deciding When to Contain a Network Intrusion Automatically and When to
Ask a Human Analyst in Cyber-Physical Systems"* (prepared for Elsevier EAAI,
special issue on Human-Centered and Trustworthy AI for Cybersecurity in CPS).

## What this is
A containerised Modbus/TCP OT testbed (PLCs, an HMI, an engineering workstation,
an attacker) and a closed-loop harness that scores a real network detector on
real per-window traffic and evaluates five response policies, including the
proposed PST-aware deferral policy, on two processes (a water tank and a
nonlinear gas pressure vessel), with a hand-weighted and a learned
(gradient-boosted) detector, and a tabular reinforcement-learning baseline.

## Layout
- `testbed/app/` : modbus.py (own Modbus/TCP stack), plc.py (PLC + tank model),
  pressure.py (pressure-vessel model), hmi.py, attacker.py, detector.py,
  learned_detector.py, trafficgen.py, pst.py, response.py, responder.py (live
  response engine), simulate.py (closed-loop harness), sweep.py, robustness.py,
  learned_exp.py, experiments.py, rl_baseline.py, significance.py
- `testbed/tools/` : pcap2modbus.py, analyze.py (figures), paper_numbers.py
  (prints every number quoted in the paper, with 95% CIs)
- `testbed/reproduce_all.sh` : regenerates every result file and figure
- `testbed/scripts_live_closedloop.sh` : live closed-loop runs (Docker)
- `results/` : all result CSVs, significance tests, paper_numbers.txt
- `testbed/` : Dockerfile, docker-compose.yml
- `scripts/server/` : 00_sysinfo.sh, 01_base.sh, 02_testbed_smoke.sh,
  03_run_experiment.sh
- `docs/` : design.md, literature.md, experiment-log.md, weaknesses.md
- `paper/` : main.tex, refs.bib, figures/

## Reproduce
Requirements: Docker + docker compose, Python 3.12+ (standard library only for
the testbed; numpy/matplotlib for analysis). Then:

```bash
# live testbed smoke test (needs Docker, sudo for tcpdump)
bash scripts/server/02_testbed_smoke.sh

# full experiment: live validation + simulation sweeps + analysis
bash scripts/server/03_run_experiment.sh

# every simulated result, table number and figure (no Docker needed, ~15 min)
# needs numpy, scipy, scikit-learn, matplotlib (e.g. in a venv)
bash testbed/reproduce_all.sh python3
cat results/paper_numbers.txt
```

All simulation results are seeded and deterministic. The harness uses common
random numbers: for a given (process, attack, seed) every policy faces the same
benign events, detector scores and plant noise.

## Note on AI assistance
The code was written, and the manuscript drafted and edited, with the help of an
AI assistant (Claude, Anthropic). The author specified the design and the
experiments, reviewed and tested the code, and re-ran the experiments to verify
every reported number.
