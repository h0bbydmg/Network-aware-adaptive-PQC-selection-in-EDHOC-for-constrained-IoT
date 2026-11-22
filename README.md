# Network-Aware Adaptive Post-Quantum KEM Selection in EDHOC over CoAP/UDP for Constrained IoT

This project implements and evaluates a two-phase study of ML-KEM in EDHOC (RFC 9528) over CoAP/UDP:

- **Phase 1** - Static key establishment: ECDH-P256 and ML-KEM-512/768/1024 across a 20-condition loss/latency matrix (2,400 handshakes, 30 per cell). The cost of ML-KEM is set by the number of CoAP exchanges: ML-KEM-512 fits one 1,024-byte block each way and behaves like ECDH-P256, while ML-KEM-768/1024 need four exchanges and are retransmitted far more often.
- **Phase 2** - Network-aware selection: the initiator estimates loss and RTT from its own recent handshakes (passive) or from a short probe burst (probing), picks the most secure ML-KEM set expected to finish within a 1-s budget, and never falls below ML-KEM-512. Compared against static ML-KEM-512, ML-KEM-768 and ECDH-P256 in the same impairment windows (3,000 handshakes).

| Arm | Within 1 s | NIST category 3 |
| --- | --- | --- |
| Adaptive (passive) | 74.5% | 54.2% |
| Adaptive (probing) | 70.8% | 47.2% |
| Static ML-KEM-512 | 77.7% | 0% |
| Static ML-KEM-768 | 63.0% | 100% |
| Static ECDH-P256 | 76.3% | 0% (classical) |

---
## Protocol

- RFC 9528 method 0 with the key exchange replaced by a KEM (Sec. 9.4): `MSG1 = (0, SUITES_I, G_X, C_I, ?EAD_1)`, `MSG2 = G_Y_CIPHERTEXT_2`, `MSG3 = CIPHERTEXT_3`.
- ES256 signatures from both parties, AES-CCM-16-64-128, credentials by reference (kid).
- ECDH-P256 uses the compact 32-byte x-coordinate. ML-KEM suites use private-use labels −24/−23/−22.
- CoAP transport per RFC 9528 Appendix A.2 on `/.well-known/edhoc`; RFC 7252 default timers; 1,024-byte blocks.
- A handshake succeeds only if the initiator verifies the responder's signature and the responder verifies `CIPHERTEXT_3` and the initiator's signature.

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
├── analysis/                 # policy fitting, summary tables, paper figures
├── selftest.py               # offline checks: sizes, tampering, suite negotiation, policy
├── Dockerfile
└── requirements.txt
```

---
## Getting Started

**Requirements:** Docker, Docker Compose (Python 3.11+ on the host for the analysis scripts).

```bash
git clone https://github.com/h0bbydmg/RTT-driven-adaptive-PQC-selection-in-EDHOC-for-constrained-IoT.git
cd RTT-driven-adaptive-PQC-selection-in-EDHOC-for-constrained-IoT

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

Useful environment variables: `RUNS` (default 30), `SEED`, `LOSS_LEVELS`, `LATENCY_LEVELS`, `P2_ARMS`, `NETEM_LOSS_MODEL` (`gemodel` default, `random`, `legacy`), `AUTH_PAD_BYTES`. A quick check: `SWEEP_ARGS=--smoke` runs one handshake per mechanism; `RUNS=2` gives a 15-minute pilot.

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

---
## Results and Figures

| File | Contents |
| --- | --- |
| `phase1_sweep/results/sweep_phase1_seed20261121.csv` | Phase 1, 2,400 handshakes |
| `phase2_sweep/results/sweep_phase2_seed20261122.csv` | Phase 2 final run: passive, probing, three static arms |
| `phase2_sweep/results/sweep_phase2_seed20261121.csv` | Phase 2 first run: 10-probe arm, multi-key arm, static replicate |
| `phase2_sweep/policy_params.json`, `fit_report.json` | fitted policy (ε = 0.69, B = 1 s) and held-out validation |

---
## Software

Python 3.11, aiocoap 0.4.7, cbor2 5.6.4, cryptography 42.0.8, kyber-py (FIPS 203 ML-KEM, pure Python). Absolute times come from a container testbed with pure-Python ML-KEM; relative comparisons between mechanisms and arms are the intended result.
