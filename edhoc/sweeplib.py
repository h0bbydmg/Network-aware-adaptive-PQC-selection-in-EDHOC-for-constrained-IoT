"""Common sweep machinery for Phase 1 and Phase 2."""
import asyncio
import csv
import json
import logging
import os
import random
import time

import aiocoap

from . import coap_io
from .coap_io import (apply_netem, clear_netem, install_retx_counter, probe_burst,
                      run_handshake, write_environment)
from .kem import NAMES

log = logging.getLogger("sweep")

LOSS_LEVELS = [int(x) for x in os.environ.get("LOSS_LEVELS", "0,5,10,20,30").split(",")]
LATENCY_LEVELS = [int(x) for x in os.environ.get("LATENCY_LEVELS", "10,50,100,150").split(",")]
RUNS = int(os.environ.get("RUNS", "30"))
SEED = int(os.environ.get("SEED", "20261121"))
INTER_HANDSHAKE_S = float(os.environ.get("INTER_HANDSHAKE_S", "1.0"))
SETTLE_S = float(os.environ.get("SETTLE_S", "3"))
OUT_DIR = os.environ.get("OUT_DIR", "/app/results")
AUTH_PAD = int(os.environ.get("AUTH_PAD_BYTES", "0"))
CONDITION_ORDER = os.environ.get("CONDITION_ORDER", "fixed")
STEP_SCHEDULE = os.environ.get("STEP_SCHEDULE", "").strip()
RESET_STATE = os.environ.get("RESET_STATE", "run")
NETEM_SEED = os.environ.get("NETEM_SEED", "off")


def conditions(rng):
    """[(latency_ms, loss_pct)] in the order they are run."""
    if STEP_SCHEDULE:
        out = []
        for step in STEP_SCHEDULE.split(","):
            lat, loss = step.split(":")
            out.append((int(lat), int(loss)))
        return out
    out = [(lat, loss) for lat in LATENCY_LEVELS for loss in LOSS_LEVELS]
    if CONDITION_ORDER == "random":
        rng.shuffle(out)
    elif CONDITION_ORDER != "fixed":
        raise SystemExit(f"CONDITION_ORDER must be fixed or random, not {CONDITION_ORDER}")
    return out


def netem_seed(block):
    """One netem PRNG seed per condition block, derived from SEED."""
    if NETEM_SEED == "off":
        return None
    return SEED * 1000 + block

FIELDS = [
    "phase", "seed", "seq", "unix_time", "latency_ms", "loss_pct", "arm", "run",
    "kem", "target_kem", "nist_category", "success", "error",
    "handshake_ms", "probe_ms", "e2e_ms", "msg1_rtt_ms",
    "msg1_bytes", "msg2_bytes", "msg3_bytes", "blocks1", "blocks2", "blocks3", "exchanges",
    "retx", "probe_sent", "probe_lost", "probe_rtt_med_ms",
    "est_loss", "est_rtt_ms", "sig2_ok", "msg3_accepted",
    "block", "netem_seed", "condition_order",
]


def blocks(n):
    return "" if n is None else max(1, -(-n // 1024))


def median(xs):
    xs = sorted(xs)
    if not xs:
        return None
    m = len(xs) // 2
    return xs[m] if len(xs) % 2 else 0.5 * (xs[m - 1] + xs[m])


def make_row(phase, seq, lat, loss, arm, run, hs, probe, timed_probe,
             target=None, est_loss=None, est_rtt=None, block="", seed_netem=None):
    sel = hs["selected"]
    b1, b2, b3 = blocks(hs["msg1_bytes"]), blocks(hs["msg2_bytes"]), blocks(hs["msg3_bytes"])
    exch = (b1 + b2 - 1 + b3) if "" not in (b1, b2, b3) else ""
    probe_ms = probe["probe_ms"] if probe else 0.0
    e2e = hs["handshake_ms"] + (probe_ms if timed_probe else 0.0)
    r = {
        "phase": phase, "seed": SEED, "seq": seq, "unix_time": round(time.time(), 3),
        "latency_ms": lat, "loss_pct": loss, "arm": arm, "run": run,
        "kem": NAMES[sel], "target_kem": NAMES[target] if target is not None else NAMES[sel],
        "nist_category": {2: 0, -24: 1, -23: 3, -22: 5}[sel],
        "success": hs["success"], "error": hs["error"],
        "handshake_ms": round(hs["handshake_ms"], 2),
        "probe_ms": round(probe_ms, 2) if timed_probe else 0.0,
        "e2e_ms": round(e2e, 2),
        "msg1_rtt_ms": "" if hs["msg1_rtt_ms"] is None else round(hs["msg1_rtt_ms"], 2),
        "msg1_bytes": hs["msg1_bytes"] or "", "msg2_bytes": hs["msg2_bytes"] or "",
        "msg3_bytes": hs["msg3_bytes"] or "", "blocks1": b1, "blocks2": b2, "blocks3": b3,
        "exchanges": exch, "retx": hs["retx"],
        "probe_sent": probe["sent"] if probe else "", "probe_lost": probe["lost"] if probe else "",
        "probe_rtt_med_ms": round(median(probe["rtts"]), 2) if probe and probe["rtts"] else "",
        "est_loss": "" if est_loss is None else round(est_loss, 4),
        "est_rtt_ms": "" if est_rtt is None else round(est_rtt, 2),
        "sig2_ok": hs["sig2_ok"], "msg3_accepted": hs["msg3_accepted"],
        "block": block, "netem_seed": "" if seed_netem is None else seed_netem,
        "condition_order": "step" if STEP_SCHEDULE else CONDITION_ORDER,
    }
    return r


def tag(row):
    if not row["success"]:
        return f"FAIL ({row['error'][:60]})"
    return (f"ok {row['kem']:<11} hs={row['handshake_ms']:>9.1f}ms e2e={row['e2e_ms']:>9.1f}ms "
            f"retx={row['retx']} probe_loss={row['probe_lost']}/{row['probe_sent']}")


async def run_sweep(phase, arms, out_name, do_one, reset_state=None):
    """arms: list of arm names. do_one(protocol, arm, lat, loss) -> (hs, probe, timed, target,"""
    os.makedirs(OUT_DIR, exist_ok=True)
    install_retx_counter()
    env = write_environment(os.path.join(OUT_DIR, f"environment_{phase}_seed{SEED}.json"))
    log.info(f"CoAP transport parameters in use: {env['coap_transport']}")
    rng = random.Random(SEED)
    conds = conditions(random.Random(SEED + 1))
    total = len(conds) * len(arms) * RUNS
    log.info(f"{phase}: arms={arms} runs={RUNS} seed={SEED} -> {total} handshakes")
    log.info(f"condition order ({'step schedule' if STEP_SCHEDULE else CONDITION_ORDER}): "
             f"{conds}")
    log.info(f"policy state reset: {RESET_STATE}; netem seed: {NETEM_SEED}")
    out = os.path.join(OUT_DIR, out_name)
    await asyncio.sleep(SETTLE_S)
    protocol = await aiocoap.Context.create_client_context()
    seq = 0
    try:
        with open(out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            for block, (lat, loss) in enumerate(conds, start=1):
                if reset_state is not None and (block == 1 or RESET_STATE == "condition"):
                    reset_state()
                    log.info("policy state reset")
                seed_netem = netem_seed(block)
                cmd = apply_netem(loss, lat, seed_netem)
                log.info("=" * 70)
                log.info(f"block {block}/{len(conds)} latency={lat}ms loss={loss}%  [{cmd}]")
                await asyncio.sleep(SETTLE_S)
                order = [(a, r) for a in arms for r in range(1, RUNS + 1)]
                rng.shuffle(order)
                for arm, run in order:
                    seq += 1
                    hs, probe, timed, target, el, er = await do_one(protocol, arm, lat, loss)
                    row = make_row(phase, seq, lat, loss, arm, run, hs, probe, timed,
                                   target, el, er, block, seed_netem)
                    w.writerow(row)
                    f.flush()
                    log.info(f"  [{arm:<20}] run {run:>2}: {tag(row)}")
                    if not row["success"] and row["error"].startswith(
                            ("TIMEOUT", "NetworkError", "OSError")):
                        log.warning("transport error -> recreating CoAP client context")
                        try:
                            await asyncio.wait_for(protocol.shutdown(), 10)
                        except Exception:
                            pass
                        await asyncio.sleep(2.0)
                        protocol = await aiocoap.Context.create_client_context()
                    await asyncio.sleep(INTER_HANDSHAKE_S)
                clear_netem()
                await asyncio.sleep(1.0)
    finally:
        clear_netem()
        await protocol.shutdown()
    log.info(f"results -> {out}")
    return out


async def smoke(suites_list):
    """One handshake per suite and one probe burst, no impairment."""
    install_retx_counter()
    clear_netem()
    log.info(f"CoAP transport parameters in use: {coap_io.transport_parameters()}")
    protocol = await aiocoap.Context.create_client_context()
    ok = True
    try:
        p = await probe_burst(protocol)
        log.info(f"probe burst: sent={p['sent']} lost={p['lost']} "
                 f"median_rtt={median(p['rtts'])} probe_ms={p['probe_ms']:.1f}")
        ok &= p["lost"] == 0
        cmd = apply_netem(5, 10, netem_seed(1))
        log.info(f"netem check: [{cmd}]")
        log.info("qdisc: " + coap_io._sh(f"tc qdisc show dev {coap_io.IFACE}").stdout.strip()
                 .replace("\n", " | "))
        p2 = await probe_burst(protocol)
        log.info(f"probe burst under netem: sent={p2['sent']} lost={p2['lost']} "
                 f"median_rtt={median(p2['rtts'])}")
        ok &= bool(p2["rtts"]) and median(p2["rtts"]) > 5
        clear_netem()
        for suites, mk in suites_list:
            hs = await run_handshake(protocol, suites, multikey=mk, hint=(1.0, 0.0))
            row = make_row("smoke", 0, 0, 0, "smoke", 1, hs, None, False)
            log.info(f"{[NAMES[s] for s in suites]} multikey={mk}: {tag(row)} "
                     f"sizes={row['msg1_bytes']}/{row['msg2_bytes']}/{row['msg3_bytes']} "
                     f"E={row['exchanges']}")
            ok &= hs["success"]
    finally:
        await protocol.shutdown()
    log.info("SMOKE TEST " + ("PASSED" if ok else "FAILED"))
    return ok
