# PST-aware intrusion-response deferral for OT (EAAI paper)

Reproducible testbed and experiments for the paper *"Process-Safety-Time-Aware
Deferral: Deciding When an AI Should Contain a Network Intrusion and When It
Should Ask a Human in Cyber-Physical Systems"* (submitted to Elsevier EAAI,
special issue on Human-Centered and Trustworthy AI for Cybersecurity in CPS).

## What this is
A containerised Modbus/TCP OT testbed (two PLCs controlling water tanks, an HMI,
an engineering workstation, an attacker) and a closed-loop harness that scores a
real network detector on real per-window traffic and evaluates five response
policies, including the proposed PST-aware deferral policy.

## Layout
- `testbed/app/` : modbus.py (own Modbus/TCP stack), plc.py (PLC + tank model),
  hmi.py, attacker.py, detector.py, trafficgen.py, pst.py, response.py,
  simulate.py (closed-loop harness), sweep.py, robustness.py
- `testbed/tools/` : pcap2modbus.py, analyze.py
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

# simulation only (no Docker needed)
cd testbed/app
python3 sweep.py --out ../../out/sweeps --seeds 40
python3 robustness.py --out ../../out/robust --seeds 40
python3 ../tools/analyze.py ../../out/sweeps ../../out/analysis
```

All results are deterministic per seed and reproduce bit-for-bit across machines.

## Note on AI assistance
The code and manuscript were produced with a generative AI assistant; all code,
results and text were reviewed and verified by the author.
