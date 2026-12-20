"""Phase 2: adaptive selection vs. static baselines."""
import asyncio
import logging
import os
import sys

sys.path.insert(0, "/app")

from edhoc.coap_io import probe_burst, probe_deadline, run_handshake
from edhoc.core import exchange_table
from edhoc.kem import BY_NAME, NAMES
from edhoc.policy import PathEstimator, Selector, load_params
from edhoc.sweeplib import AUTH_PAD, SEED, run_sweep, smoke

logging.basicConfig(level=logging.INFO, format="%(asctime)s [P2] %(message)s")
log = logging.getLogger("p2")

ARMS = os.environ.get(
    "P2_ARMS",
    "adaptive_passive,adaptive,static_ML-KEM-512,static_ML-KEM-768,static_ECDH-P256").split(",")
PASSIVE_WINDOW = int(os.environ.get("PASSIVE_WINDOW", "24"))

PARAMS = load_params(os.environ.get("POLICY_PARAMS", "/app/policy_params.json"))
CANDS = sorted((BY_NAME[n] for n in PARAMS["candidates"]),
               key=lambda s: {2: 0, -24: 1, -23: 3, -22: 5}[s], reverse=True)
K3_CANDS = ["ML-KEM-1024", "ML-KEM-768", "ML-KEM-512"]
E_SINGLE = exchange_table([BY_NAME[n] for n in K3_CANDS], pad2=AUTH_PAD, pad3=AUTH_PAD)
E_MULTI = exchange_table(CANDS, multikey=True, pad2=AUTH_PAD, pad3=AUTH_PAD)

C_MS = {BY_NAME[k]: v for k, v in PARAMS["c_ms"].items()}

STATE = {}


def reset_state():
    """Fresh estimators and selectors: empty window, no RTT sample, level = top candidate."""
    STATE.clear()
    STATE.update({
        "adaptive": (PathEstimator(PARAMS["window"], PARAMS["rtt_samples"]),
                     Selector(PARAMS, E_SINGLE)),
        "adaptive_passive": (PathEstimator(PASSIVE_WINDOW, PARAMS["rtt_samples"]),
                             Selector(PARAMS, E_SINGLE)),
        "adaptive_passive_k3": (PathEstimator(PASSIVE_WINDOW, PARAMS["rtt_samples"]),
                                Selector(dict(PARAMS, candidates=K3_CANDS), E_SINGLE)),
        "adaptive_multikey": (PathEstimator(PARAMS["window"], PARAMS["rtt_samples"]), None),
    })


reset_state()


def passive_rtt(hs, chosen):
    """Per-exchange RTT from a handshake without retransmissions."""
    if not hs["success"] or hs["retx"] > 0:
        return None
    return (hs["handshake_ms"] - C_MS.get(chosen, 0.0)) / E_SINGLE[chosen]


async def do_one(protocol, arm, lat, loss):
    if arm in ("adaptive_passive", "adaptive_passive_k3"):
        est, sel = STATE[arm]
        el, er = est.loss(), est.rtt()
        chosen, target = sel.step(el, er)
        hs = await run_handshake(protocol, [chosen], hint=(er, el))
        est.add_handshake(E_SINGLE[chosen], hs["retx"], passive_rtt(hs, chosen))
        return hs, None, False, target, el, er
    if arm == "adaptive":
        est, sel = STATE[arm]
        probe = await probe_burst(protocol, deadline=probe_deadline(est.rtt()))
        est.add_probes(probe["sent"], probe["lost"], probe["rtts"])
        el, er = est.loss(), est.rtt()
        chosen, target = sel.step(el, er)
        hs = await run_handshake(protocol, [chosen], hint=(er, el))
        est.add_handshake(E_SINGLE[chosen], hs["retx"])
        return hs, probe, True, target, el, er
    probe = await probe_burst(protocol)
    if arm == "adaptive_multikey":
        est, _ = STATE[arm]
        est.add_probes(probe["sent"], probe["lost"], probe["rtts"])
        el, er = est.loss(), est.rtt()
        hs = await run_handshake(protocol, CANDS, multikey=True, hint=(er, el))
        est.add_handshake(E_MULTI.get(hs["selected"], 3), hs["retx"])
        return hs, probe, True, None, el, er
    if arm.startswith("static_"):
        await asyncio.sleep(0.2)
        hs = await run_handshake(protocol, [BY_NAME[arm[len("static_"):]]])
        return hs, probe, False, None, None, None
    raise ValueError(arm)


async def main():
    log.info(f"policy params: {PARAMS}")
    log.info(f"E single-key: { {NAMES[s]: e for s, e in E_SINGLE.items()} }  "
             f"E multi-key: { {NAMES[s]: e for s, e in E_MULTI.items()} }")
    if not PARAMS.get("fitted"):
        log.warning("policy_params.json not found or not fitted: using DEFAULT_PARAMS. "
                    "Run analysis/fit_policy.py on the Phase 1 CSV first.")
    if "--smoke" in sys.argv:
        log.info(f"arms: {ARMS}")
        ok = await smoke([([CANDS[0]], False), ([CANDS[-1]], False), (CANDS, True)])
        sys.exit(0 if ok else 1)
    name = "step" if os.environ.get("STEP_SCHEDULE") else "phase2"
    await run_sweep(name, ARMS, f"sweep_{name}_seed{SEED}.csv", do_one, reset_state)


if __name__ == "__main__":
    asyncio.run(main())
