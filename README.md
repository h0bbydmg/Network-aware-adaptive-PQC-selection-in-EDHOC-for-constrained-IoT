# Network-Aware Adaptive Post-Quantum KEM Selection in EDHOC over CoAP/UDP for Constrained IoT

This project implements and evaluates a two-phase study of ML-KEM in EDHOC (RFC 9528) over CoAP/UDP:

- **Phase 1** - Static key establishment: ECDH-P256 and ML-KEM-512/768/1024 across a 20-condition loss/latency matrix (2,400 handshakes, 30 per cell). The cost of ML-KEM is set by the number of CoAP exchanges: ML-KEM-512 fits one 1,024-byte block each way and behaves like ECDH-P256, while ML-KEM-768/1024 need four exchanges and are retransmitted far more often.
- **Phase 2** - Network-aware selection: the initiator estimates loss and RTT from its own recent handshakes (passive) or from a short probe burst (probing), picks the stronger of its two configured candidates (ML-KEM-768, ML-KEM-512) that is expected to meet a 1-s selection target, and never falls below ML-KEM-512. Compared against static ML-KEM-512, ML-KEM-768 and ECDH-P256 in the same impairment windows (3,000 handshakes).

Final Phase 2 run (seed 20261122, 600 handshakes per arm):

| Arm | Within 1 s | Category-3 ML-KEM parameter set |
| --- | --- | --- |
| Adaptive (passive) | 74.5% | 54.2% |
| Adaptive (probing) | 70.8% | 47.2% |
| Static ML-KEM-512 | 77.7% | 0% |
| Static ML-KEM-768 | 63.0% | 100% |
| Static ECDH-P256 | 76.3% | 0% (classical) |

Independent repeats of the final policy (seeds 20261212 and 20261213: random condition order, seeded netem, 1,800 handshakes each), analysed as fixed in `ANALYSIS_PLAN.md`:

| | Seed 20261122 | Seed 20261212 | Seed 20261213 |
| --- | --- | --- | --- |
| Adaptive (passive), within 1 s | 74.5% | 74.0% | 73.2% |
| Static ML-KEM-512, within 1 s | 77.7% | 79.7% | 76.3% |
| Static ML-KEM-768, within 1 s | 63.0% | 60.7% | 65.2% |
| Passive using the category-3 set | 54.2% | 49.8% | 49.7% |

- Passive − static ML-KEM-512 (new runs): −4.4 points, 95% CI [−7.8, −0.9] (two-stage cluster bootstrap); noninferiority at the prespecified 7.5-point margin is not established. All three runs: −4.0 [−7.2, −0.8].
- Passive − static ML-KEM-768 (new runs): +10.7 points [+6.9, +14.4].
- Adaptation lag (step schedule and repeats): median 4 handshakes to step down to ML-KEM-512 after the link worsens, 8 to step back up after it improves.
- Adding ML-KEM-1024 as a candidate (Phase 1 replay): it replaces ML-KEM-768 in every decision, since both need four exchanges at 1,024-byte blocks (Phase 1 within 1 s: 62.0% vs 63.0%).

---
## Protocol

- RFC 9528 method 0 with the key exchange replaced by a KEM (Sec. 9.4): `MSG1 = (0, SUITES_I, G_X, C_I, ?EAD_1)`, `MSG2 = G_Y_CIPHERTEXT_2`, `MSG3 = CIPHERTEXT_3`.
- ES256 signatures from both parties, AES-CCM-16-64-128, credentials by reference (kid).
- ECDH-P256 uses the compact 32-byte x-coordinate. ML-KEM suites use private-use labels −24/−23/−22.
- CoAP transport per RFC 9528 Appendix A.2 on `/.well-known/edhoc`; RFC 7252 default timers; 1,024-byte blocks.
- A handshake succeeds only if the initiator verifies the responder's signature and the responder verifies `CIPHERTEXT_3` and the initiator's signature.
- Key establishment is post-quantum (ML-KEM); authentication is classical (ES256). The ML-KEM floor protects against harvest-now-decrypt-later, not against an active attacker with a quantum computer.
- The Phase 2 adaptive arms carry the network estimate in `EAD_1` (label 1000, value `[RTT x10, loss permille]`, 7–11 bytes), so their `message_1` is 816–818 B (ML-KEM-512) and 1,198–1,201 B (ML-KEM-768); static arms send no `EAD_1`. `tools/annotate_messages.py` prints every field.

### Conformance check (`phase2_sweep/results/conformance.txt`)

`tools/rfc9529_conformance.py` runs the testbed's own `InitiatorSession` and `Responder` with the inputs of the RFC 9529 trace for method 0 (Section 2: X25519 ephemeral keys, Ed25519 credentials by `x5t`) and requires `message_1`, `message_2`, `message_3` and `PRK_out` to match the trace byte for byte. Only the key-establishment primitive and signature algorithm are swapped; transcript hashes, key schedule, MAC contexts, COSE structures and AEAD are the testbed's code. The check found that earlier versions wrapped `ID_CRED_x` in a byte string inside `context_2`/`context_3`; this is fixed (it changed no message size and no timing-relevant operation), and `--legacy-context` shows that the old encoding fails the check.

---
## Repository Structure

```
├── edhoc/                    # shared package (both containers)
│   ├── kem.py                # KEMContext: ECDH-P256 (compact) and ML-KEM
│   ├── core.py               # RFC 9528 key schedule, messages, ES256, AES-CCM
│   ├── policy.py             # loss/RTT estimator and selection policy
│   ├── coap_io.py            # CoAP client, NON probes, retransmission count, netem
│   ├── responder_main.py     # CoAP responder (/.well-known/edhoc, /probe)
│   └── sweeplib.py           # sweep loop and CSV schema
├── phase1_sweep/             # static sweep + results (CSV, log)
├── phase2_sweep/             # adaptive vs static sweep, fitted policy + results
├── analysis/                 # policy fitting, summary tables
├── tools/                    # RFC 9529 conformance check, message encodings
├── run_replicates.sh         # independent repeats of the final Phase 2 policy
├── run_step.sh               # worsening/improving link experiment
├── analysis_out/             # replication, adaptation-lag and ML-KEM-1024 replay results
├── selftest.py               # offline checks: sizes, tampering, suite negotiation, policy
├── Dockerfile
└── requirements.txt
```

---
## Getting Started

**Requirements:** Docker, Docker Compose (Python 3.11+ on the host for the analysis scripts).

```bash
git clone https://github.com/h0bbydmg/Network-aware-adaptive-PQC-selection-in-EDHOC-for-constrained-IoT.git
cd Network-aware-adaptive-PQC-selection-in-EDHOC-for-constrained-IoT

# build and run the offline self-test
docker compose -f phase1_sweep/docker-compose.yml build
docker compose -f phase1_sweep/docker-compose.yml run --rm --no-deps initiator python selftest.py

# Phase 1 (2,400 handshakes, about 3 h)
docker compose -f phase1_sweep/docker-compose.yml up --abort-on-container-exit --exit-code-from initiator

# fit the Phase 2 policy on Phase 1
pip install -r analysis/requirements.txt
python analysis/fit_policy.py phase1_sweep/results/sweep_phase1_seed20261121.csv \
    --budget-ms 1000 --tau 0.8 --out phase2_sweep/policy_params.json

# Phase 2 (3,000 handshakes, about 3.5 h)
SEED=20261122 docker compose -f phase2_sweep/docker-compose.yml up --abort-on-container-exit --exit-code-from initiator
```

Repeats, step schedule and protocol checks:

```bash
./run_replicates.sh          # seeds 20261212 and 20261213, about 1.8 h each
./run_step.sh                # five step-schedule runs, about 6 min each
cd phase2_sweep
docker compose run --rm --no-deps initiator python tools/rfc9529_conformance.py
docker compose run --rm --no-deps initiator python tools/annotate_messages.py /app/results/message_encodings.md
```

Useful environment variables: `RUNS` (default 30), `SEED`, `LOSS_LEVELS`, `LATENCY_LEVELS`, `P2_ARMS`, `NETEM_LOSS_MODEL` (`gemodel` default, `random`, `legacy`), `AUTH_PAD_BYTES`, `NETEM_SEED` (`on`: one netem PRNG seed per condition block, `SEED`×1000 + block; needs Linux ≥ 6.6 and a `tc` with `seed`), `CONDITION_ORDER` (`fixed` or `random`), `RESET_STATE` (`run`: adaptive state starts empty once per run and carries over between conditions; `condition`: reset before every condition), `STEP_SCHEDULE` (e.g. `50:0,50:20,50:0` runs these latency:loss steps in order).

Policy state at the start of a run: empty loss window, no RTT sample, current level = most secure candidate. With no RTT sample the target is the floor, so the selector steps down after `k_down` decisions unless an RTT sample arrives first. A quick check: `SWEEP_ARGS=--smoke` runs one handshake per mechanism; `RUNS=2` gives a 15-minute pilot.

Each run writes `results/sweep_*.csv` and `results/environment_*.json` (package versions, CoAP parameters in use, probe settings).

---
## Network Impairment

`tc netem` on the initiator's egress, IP traffic only (ARP bypasses netem):

```
tc qdisc add dev eth0 root handle 1: prio bands 4
tc qdisc add dev eth0 parent 1:4 netem delay {latency}ms 5ms loss gemodel {p}% 75%
tc filter add dev eth0 parent 1: protocol ip u32 match u32 0 0 flowid 1:4
```

Loss follows the simple Gilbert model with mean loss `L` (`p = L·r/(1−L)`, `r = 75%`, mean burst 1.33 packets). Matrix: loss {0, 5, 10, 20, 30}% × latency {10, 50, 100, 150} ms.

Repeats, adaptation lag and the ML-KEM-1024 replay:

```bash
python analysis/replicates.py --confirmatory "phase2_sweep/results/sweep_phase2_seed2026121[23].csv" \
    --supplementary phase2_sweep/results/sweep_phase2_seed20261122.csv
python analysis/adaptation.py "phase2_sweep/results/sweep_phase2_seed20261122.csv,phase2_sweep/results/sweep_phase2_seed2026121[23].csv,phase2_sweep/results/sweep_step_seed*.csv"
python analysis/replay_k3.py phase1_sweep/results/sweep_phase1_seed20261121.csv
```

```bash
python analysis/analyze.py --p1 "phase1_sweep/results/sweep_phase1_seed*.csv" \
    --p2 "phase2_sweep/results/sweep_phase2_seed20261122.csv" \
    --params phase2_sweep/policy_params.json --out analysis/out
```

---
## Software

Python 3.11, aiocoap 0.4.7, cbor2 5.6.4, cryptography 42.0.8, kyber-py 1.2.0 (FIPS 203 ML-KEM, pure Python). Repeats and step runs: Docker Desktop on Apple Silicon (aarch64), Linux 7.0.14-linuxkit, iproute2 6.15.0. Absolute times come from a container testbed with pure-Python ML-KEM; relative comparisons between mechanisms and arms are the intended result.
