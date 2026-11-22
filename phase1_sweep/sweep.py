"""Phase 1: static key establishment across the impairment matrix."""
import asyncio
import logging
import os
import sys

sys.path.insert(0, "/app")

from edhoc.coap_io import probe_burst, run_handshake
from edhoc.kem import BY_NAME, NAMES
from edhoc.sweeplib import SEED, run_sweep, smoke

logging.basicConfig(level=logging.INFO, format="%(asctime)s [P1] %(message)s")

ARMS = os.environ.get("P1_ARMS", "ECDH-P256,ML-KEM-512,ML-KEM-768,ML-KEM-1024").split(",")


async def do_one(protocol, arm, lat, loss):
    probe = await probe_burst(protocol)
    await asyncio.sleep(0.2)
    hs = await run_handshake(protocol, [BY_NAME[arm]])
    return hs, probe, False, None, None, None


async def main():
    if "--smoke" in sys.argv:
        ok = await smoke([([s], False) for s in NAMES])
        sys.exit(0 if ok else 1)
    await run_sweep("phase1", ARMS, f"sweep_phase1_seed{SEED}.csv", do_one)


if __name__ == "__main__":
    asyncio.run(main())
