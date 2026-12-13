# Testbed design (v0.1, 14 Dec 2026)

## Network (Docker bridge "eaai-ot", internal: no route outside the VM)
| Host | IP | Role |
|---|---|---|
| plc1 | 10.77.0.11 | software PLC + tank 1 |
| plc2 | 10.77.0.12 | software PLC + tank 2 |
| hmi | 10.77.0.20 | SCADA/HMI: polls every 0.5 s, operator setpoint changes, rare maintenance in manual mode |
| ews | 10.77.0.30 | engineering workstation used by the response engine (e.g. safe-state command) |
| attacker | 10.77.0.66 | foothold on the control network (assumption) |

Network sensor: tcpdump on the VM's bridge interface br-eaai-ot (tcp/502),
parsed by tools/pcap2modbus.py. The PLCs also log every request with its
source address (used for cross-checking the sensor, not as detector input).

## Modbus/TCP
Own implementation (app/modbus.py), standard library only, FC 1,2,3,4,5,6,15,16.
Reason: per-request source logging, a block list, and no dependence on a
third-party API that changes between releases.

Register map per PLC:
- Coils: 0 pump_cmd (manual mode only), 1 outflow_valve, 2 manual_mode, 3 safe_state
- Holding: 0 sp_low (mm), 1 sp_high (mm)
- Input: 0 level (mm), 1 pump_on, 2 net_rate*10+1000, 3 alarm bits (1=HH, 2=LL), 4 demand*10
- Discrete inputs: 0 HH, 1 LL

## Process model (per tank, 0.1 s scan)
- Level 0-1000 mm (spill above 1000). Pump adds 9 mm/s.
- Consumer demand 4 +/- 1.5 mm/s (300 s sinusoid) + Ornstein-Uhlenbeck noise.
- Automatic control: hysteresis between sp_low (400) and sp_high (700).
- Hazard: level >= 950 (HH, overflow imminent) or <= 100 (LL, supply loss).
- Safe state (response action): pump off and outlet closed; no hazard, but
  consumer demand goes unserved (measured as "unserved", the cost of a wrong
  safe-state action).
- No separate safety instrumented system (stated assumption).

Measured offline (2 h normal run): level stays 400-701 mm, no hazard, about
50 pump switches per hour. Time to hazard after attack, from typical states:
manual pump-on from 600 mm: about 67 s to HH; setpoint 990: about 105 s;
manual pump-off from 600 mm: about 165 s to LL.

## Response actions (to be implemented in part 2)
- alert only
- block source IP at the PLC front end (blocklist file); a wrong block of the
  HMI costs operator visibility/control
- safe state via EWS; a wrong safe state costs unserved demand

## Smoke test (cloud check, 14 Dec 2026)
2 PLCs + HMI + EWS + attacker for about 110 s, setpoint attack at 30 s:
plc1 level 469 -> 890 mm in 75 s; captured requests 1186 vs PLC-logged
requests in the same window 1185; HMI polls 462/462 ok; pcap parser:
0 unparsed segments.

## Part 2 components (added 14 Dec 2026, tested in the cloud)
- app/attacker.py : controlled attacks (setpoint, pump_on, pump_off, scan, flood)
  from 10.77.0.66, one run per invocation, prints a JSON window for labelling.
- app/detector.py : network detector over the Modbus CSV; per (src,5 s window)
  features -> confidence in [0,1]; fixed weights for the offline check, or a
  small LightGBM fit on labelled windows on the server. NOT the contribution.
- app/pst.py : remaining process safety time (observed and worst-case).
- app/response.py : the five policies (always_auto, always_human, confidence,
  capacity, pst_aware) and the single/multi-server analyst queue. pst_aware
  defers while there is time for a human (pst >= k*(wait+handle)), acts
  automatically when there is not, and uses a temporary safe state when time is
  very short. THE CONTRIBUTION.
- app/simulate.py : closed-loop harness reusing the tank model; attacks x
  policies x seeds.
- tools/analyze.py : per-policy means with 95% CIs, trade-off and metric plots.

## Live validation (cloud, 14 Dec)
Real pipeline, setpoint attack: the real detector fired 1 alert on the attacker
(confidence 0.65) and 0 on benign HMI/background traffic. Confirms the detector
separates attack from benign; the simulation's confidence means will be
calibrated from real detector runs on the server (Part A of 03_run_experiment.sh).

## First simulation result (cloud, 30 seeds; NOT final)
mean seconds in hazard / unserved mm / HMI control lost s / false blocks of HMI:
- always_auto   0.0  / 0    / 289 / 2.09   (instant, but blocks the HMI on false positives)
- always_human  292  / 314  / 0   / 0      (safe for the HMI, but attacks reach hazard while queued)
- confidence    114  / 118  / 0   / 0
- capacity      293  / 322  / 216 / 0.85
- pst_aware     43   / 1186 / 0   / 0      (lowest hazard with no HMI harm; cost is unserved demand)

OPEN ISSUE to resolve with server experiments: pst_aware's unserved demand is
too high because precautionary safe states are held until an analyst clears
them. Options to evaluate: release safe state on a short timer, make safe state
a softer action (rate-limit instead of full hold), and tune k and c_hi. The
point the paper must land is a Pareto win: lowest hazard AND no HMI harm at an
acceptable unserved-demand cost. This needs real runs, not hand-tuning.

## Part 2 redesign and results (14 Dec 2026, cloud; to be reproduced on VM)

### Containment model
In OT, blocking the attacker's IP does not undo a malicious register write, so
CONTAIN = block source + revert malicious writes (setpoints to safe defaults,
manual mode cleared) + a short recovery hold (RECOVERY_S=8 s). On a true attack
this averts the hazard at almost no service cost; on a false positive it
overrides a legitimate operator action (false_contain) and briefly removes
operator control (hmi_lost). This replaced the earlier perpetual safe-state,
which was unrealistic and inflated unserved demand.

### PST by model-based lookahead
PST is estimated by a fast digital-twin lookahead (pst.py): step the tank
dynamics forward under the current register state and return time to the first
threshold crossing, else a horizon value. Normal in-band cycling -> no crossing
-> long PST (defer, let a human judge). Subverted setpoints / forced pump ->
short PST (act now). The instantaneous-rate estimator ("observed") is kept only
as an ablation.

### Findings (40 seeds/point)
Detector-quality sweep (det_shift raises attack stealth; higher = weaker detection):

policy        shift  hazard_s  hmi_lost_s  false_contain
confidence     0.0     0.0        0.0         0.00
confidence     0.2    16.2        0.0         0.00
confidence     0.4    64.6        0.0         0.00
always_auto   0.0-0.4  ~0        ~177         ~2.1
pst_aware      0.0     0.0        8.1         0.07
pst_aware      0.2     0.0       10.7         0.12
pst_aware      0.4     0.5        4.5         0.04
pst_aware_observed (ablation) 0.0-0.4  ~0   ~158        ~1.8

Reading:
- With a strong detector, a plain confidence threshold already suffices;
  pst_aware matches its safety at a small disruption cost. No method needs PST here.
- As detection weakens (realistic for stealthy OT attacks), confidence lets
  attacks reach the hazard (up to ~65 s), because low-confidence attacks are
  deferred and the process crosses a threshold before an analyst resolves them.
- pst_aware keeps hazard at ~0 across all detector qualities with little
  disruption, because it contains automatically exactly when the process is
  actually heading to a hazard (short PST), and defers otherwise.
- always_auto also keeps hazard ~0 but disrupts operations constantly (~177 s
  lost HMI, ~2 false containments per run).
- Ablation: pst_aware with observed (instantaneous-rate) PST collapses to
  always_auto-like disruption. The lookahead PST is what makes the policy work.

### Honest limitations (for the paper)
- Simulated analyst, assumed to decide correctly after handle_s; not a
  human-subjects study.
- The lookahead assumes the current manipulation continues; a legitimate but
  long manual action (e.g. extended maintenance) that heads toward a threshold
  would be contained (treated as unsafe). This is safety-conservative but can
  disrupt legitimate long manual operations; discuss and bound it.
- Single-tank water process; one detector family; attacks are overt register
  manipulations plus a scan. Generalisation to other processes/attacks is future work.
- pst_aware degrades (more disruption) when analysts are very slow (large
  handle_s), since it then contains more; see load_sweep.
