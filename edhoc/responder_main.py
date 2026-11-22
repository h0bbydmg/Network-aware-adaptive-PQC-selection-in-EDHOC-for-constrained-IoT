"""CoAP responder (RFC 9528 Appendix A.2 transport)."""
import asyncio
import logging
import os
import sys
import time

sys.path.insert(0, "/app")

import aiocoap
import aiocoap.resource as resource

from edhoc.core import CBOR_TRUE, EdhocError, Responder, exchange_table, split_first_item
from edhoc.kem import NAMES
from edhoc.policy import Selector, load_params

logging.basicConfig(level=logging.INFO, format="%(asctime)s [RESPONDER] %(message)s")
log = logging.getLogger("responder")

MIN_CATEGORY = int(os.environ.get("RESPONDER_MIN_CATEGORY", "0"))
PAD2 = int(os.environ.get("AUTH_PAD_BYTES", "0"))


class Probe(resource.Resource):
    async def render_get(self, request):
        return aiocoap.Message(code=aiocoap.CONTENT, payload=b"")


class Edhoc(resource.Resource):
    def __init__(self, responder):
        super().__init__()
        self.r = responder

    async def render_post(self, request):
        payload = request.payload
        peer = str(getattr(request.remote, "hostinfo", "peer"))
        try:
            if payload[:1] == CBOR_TRUE:
                t = time.perf_counter()
                m2, info = self.r.handle_msg1(payload[1:], peer=peer)
                log.info(f"MSG1 {len(payload)}B -> {NAMES[info['selected']]} "
                         f"(target {NAMES[info['target']]}, hint {info['hint']}) "
                         f"MSG2 {len(m2)}B in {(time.perf_counter() - t) * 1000:.1f} ms")
                return aiocoap.Message(code=aiocoap.CHANGED, payload=m2)
            c_r, m3 = split_first_item(payload)
            self.r.handle_msg3(c_r, m3)
            log.info(f"MSG3 {len(payload)}B verified (C_R={c_r})")
            return aiocoap.Message(code=aiocoap.CHANGED, payload=b"")
        except EdhocError as e:
            log.warning(f"EDHOC error: {e}")
            return aiocoap.Message(code=aiocoap.BAD_REQUEST, payload=e.to_message())
        except Exception as e:
            log.exception("unexpected error")
            return aiocoap.Message(code=aiocoap.BAD_REQUEST,
                                   payload=EdhocError(f"internal: {e}").to_message())


async def main():
    params = load_params(os.environ.get("POLICY_PARAMS", "/app/policy_params.json"))
    cands = [s for s in NAMES if NAMES[s] in params["candidates"]]
    e_mk = exchange_table(cands, multikey=True, pad2=PAD2, pad3=PAD2)
    log.info(f"multi-key exchanges per suite: { {NAMES[s]: e for s, e in e_mk.items()} }")
    responder = Responder(list(NAMES), min_category=MIN_CATEGORY, pad2=PAD2,
                          selector_factory=lambda peer: Selector(params, e_mk))
    root = resource.Site()
    root.add_resource(["probe"], Probe())
    root.add_resource([".well-known", "edhoc"], Edhoc(responder))
    await aiocoap.Context.create_server_context(root, bind=("0.0.0.0", 5683))
    log.info(f"listening on udp/5683, min NIST category {MIN_CATEGORY}, "
             f"policy {params['mode']} eps={params['eps']} B={params['budget_ms']} "
             f"k_down={params['k_down']} fitted={params['fitted']}")
    await asyncio.get_running_loop().create_future()


if __name__ == "__main__":
    asyncio.run(main())
