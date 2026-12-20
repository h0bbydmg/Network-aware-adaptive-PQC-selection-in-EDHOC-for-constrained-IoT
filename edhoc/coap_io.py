"""CoAP transport for the initiator: probes, handshake, retransmission count."""
import asyncio
import json
import logging
import os
import platform
import subprocess
import time

import aiocoap

from .core import CBOR_TRUE, EdhocError, InitiatorSession, dec_seq, enc

log = logging.getLogger("edhoc")

RESPONDER_HOST = os.environ.get("RESPONDER_HOST", "localhost")
EDHOC_URI = f"coap://{RESPONDER_HOST}/.well-known/edhoc"
PROBE_URI = f"coap://{RESPONDER_HOST}/probe"
HANDSHAKE_TIMEOUT_S = float(os.environ.get("HANDSHAKE_TIMEOUT_S", "120"))

PROBE_COUNT = int(os.environ.get("PROBE_COUNT", "5"))
PROBE_SPACING_S = float(os.environ.get("PROBE_SPACING_S", "0.005"))
PROBE_DEADLINE_S = float(os.environ.get("PROBE_DEADLINE_S", "0.5"))
PROBE_DEADLINE_RTT_FACTOR = float(os.environ.get("PROBE_DEADLINE_RTT_FACTOR", "3"))
PROBE_DEADLINE_MIN_S = float(os.environ.get("PROBE_DEADLINE_MIN_S", "0.05"))


def probe_deadline(rtt_ms):
    """Wait 3x the last RTT estimate after the last probe (0.05-0.5 s);"""
    if rtt_ms is None:
        return PROBE_DEADLINE_S
    return min(PROBE_DEADLINE_S, max(PROBE_DEADLINE_MIN_S,
                                     PROBE_DEADLINE_RTT_FACTOR * rtt_ms / 1000.0))


def transport_parameters():
    tt = getattr(aiocoap, "TransportTuning", None)
    if tt is None:
        from aiocoap.numbers.constants import TransportTuning as tt
    t = tt()
    out = {}
    for name in ("ACK_TIMEOUT", "ACK_RANDOM_FACTOR", "MAX_RETRANSMIT",
                 "MAX_TRANSMIT_SPAN", "MAX_TRANSMIT_WAIT", "DEFAULT_BLOCK_SIZE_EXP",
                 "EMPTY_ACK_DELAY"):
        v = getattr(t, name, None)
        if v is None:
            from aiocoap.numbers import constants as c
            v = getattr(c, name, None)
        out[name] = v
    return out


def write_environment(path):
    def sh(cmd):
        try:
            return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()
        except Exception as e:
            return str(e)
    env = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "uname": sh("uname -a"),
        "tc_version": sh("tc -V"),
        "kernel_release": sh("uname -r"),
        "netem_help": sh(f"tc qdisc add dev {IFACE} root netem help 2>&1").splitlines()[-6:],
        "pip_freeze": sh("pip freeze").splitlines(),
        "coap_transport": transport_parameters(),
        "probe": {"count": PROBE_COUNT, "spacing_s": PROBE_SPACING_S,
                  "deadline_max_s": PROBE_DEADLINE_S, "deadline_rtt_factor": PROBE_DEADLINE_RTT_FACTOR,
                  "deadline_min_s": PROBE_DEADLINE_MIN_S, "type": "NON GET /probe"},
        "handshake_timeout_s": HANDSHAKE_TIMEOUT_S,
        "env": {k: v for k, v in os.environ.items()
                if k.isupper() and not k.startswith(("PATH", "HOME", "HOSTNAME", "GPG"))},
    }
    with open(path, "w") as f:
        json.dump(env, f, indent=2, default=str)
    return env


class RetransmissionCounter(logging.Handler):
    """Counts aiocoap's 'Retransmission, Message ID: N.' log records."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.count = 0

    def emit(self, record):
        try:
            if record.getMessage().startswith("Retransmission"):
                self.count += 1
        except Exception:
            pass


RETX = RetransmissionCounter()


def install_retx_counter():
    root = logging.getLogger()
    if RETX not in root.handlers:
        root.addHandler(RETX)
    for name in ("coap", "coap-server", "aiocoap"):
        logging.getLogger(name).setLevel(logging.INFO)


async def probe_burst(protocol, n=PROBE_COUNT, spacing=PROBE_SPACING_S,
                      deadline=PROBE_DEADLINE_S):
    """Sends n non-confirmable GETs. Lost probes are not retransmitted, so the"""
    t_start = time.perf_counter()
    reqs, sent_at, arrived = [], [], {}
    for i in range(n):
        msg = aiocoap.Message(mtype=aiocoap.NON, code=aiocoap.GET, uri=PROBE_URI)
        sent_at.append(time.perf_counter())
        fut = protocol.request(msg).response
        fut.add_done_callback(lambda f, i=i: arrived.setdefault(i, time.perf_counter()))
        reqs.append(fut)
        if i < n - 1:
            await asyncio.sleep(spacing)
    done, pending = await asyncio.wait(reqs, timeout=deadline)
    for f in pending:
        f.cancel()
    rtts = []
    for i, f in enumerate(reqs):
        if f in done and not f.cancelled() and f.exception() is None and i in arrived:
            rtts.append((arrived[i] - sent_at[i]) * 1000.0)
    await asyncio.sleep(0)
    return {"sent": n, "lost": n - len(rtts), "rtts": rtts,
            "probe_ms": (time.perf_counter() - t_start) * 1000.0}


async def _handshake(protocol, sess, m):
    t0 = time.perf_counter()
    m1 = sess.build_msg1()
    m["msg1_bytes"] = len(m1) + 1
    req = aiocoap.Message(code=aiocoap.POST, uri=EDHOC_URI, payload=CBOR_TRUE + m1)
    t_send = time.perf_counter()
    resp = await protocol.request(req).response
    m["msg1_rtt_ms"] = (time.perf_counter() - t_send) * 1000.0
    if resp.code != aiocoap.CHANGED:
        raise EdhocError(f"message_1 rejected: {resp.code} {dec_seq(resp.payload)!r:.80}")
    m["msg2_bytes"] = len(resp.payload)
    m3 = sess.process_msg2(resp.payload)
    m["sig2_ok"] = True
    payload3 = enc(sess.c_r) + m3
    m["msg3_bytes"] = len(payload3)
    resp3 = await protocol.request(
        aiocoap.Message(code=aiocoap.POST, uri=EDHOC_URI, payload=payload3)).response
    if resp3.code != aiocoap.CHANGED:
        raise EdhocError(f"message_3 rejected: {resp3.code} {resp3.payload!r:.80}")
    m["msg3_accepted"] = True
    return (time.perf_counter() - t0) * 1000.0


AUTH_PAD = int(os.environ.get("AUTH_PAD_BYTES", "0"))


async def run_handshake(protocol, suites, multikey=False, hint=None, pad3=AUTH_PAD):
    """Handshake time = initiator key generation .. 2.04 response to message_3."""
    sess = InitiatorSession(suites, multikey=multikey, hint=hint, pad3=pad3)
    m = {"success": False, "error": "", "handshake_ms": None, "msg1_rtt_ms": None,
         "msg1_bytes": None, "msg2_bytes": None, "msg3_bytes": None,
         "sig2_ok": False, "msg3_accepted": False, "selected": None, "retx": 0}
    RETX.count = 0
    t0 = time.perf_counter()
    try:
        m["handshake_ms"] = await asyncio.wait_for(_handshake(protocol, sess, m),
                                                   timeout=HANDSHAKE_TIMEOUT_S)
        m["success"] = True
    except asyncio.TimeoutError:
        m["error"] = "TIMEOUT"
        m["handshake_ms"] = (time.perf_counter() - t0) * 1000.0
    except Exception as e:
        m["error"] = f"{type(e).__name__}: {e}"[:200]
        m["handshake_ms"] = (time.perf_counter() - t0) * 1000.0
    m["retx"] = RETX.count
    m["selected"] = sess.selected if sess.selected is not None else suites[-1]
    return m


IFACE = os.environ.get("NETWORK_IFACE", "eth0")
NETEM_JITTER_MS = os.environ.get("NETEM_JITTER_MS", "5")
NETEM_LOSS_CORR = os.environ.get("NETEM_LOSS_CORR", "25")
NETEM_LOSS_MODEL = os.environ.get("NETEM_LOSS_MODEL", "gemodel")
NETEM_GE_R = float(os.environ.get("NETEM_GE_R", "75"))


def loss_args(loss_pct):
    if loss_pct <= 0:
        return ""
    if NETEM_LOSS_MODEL == "legacy":
        return f"loss {loss_pct}% {NETEM_LOSS_CORR}%"
    if NETEM_LOSS_MODEL == "random":
        return f"loss random {loss_pct}%"
    L, r = loss_pct / 100.0, NETEM_GE_R / 100.0
    p = L * r / (1.0 - L)
    return f"loss gemodel {p * 100:.4f}% {NETEM_GE_R:.4f}%"


def _sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        log.warning(f"cmd failed: {cmd} -> {r.stderr.strip()}")
    return r


def apply_netem(loss_pct, latency_ms, seed=None):
    """Impairment on the initiator's egress, IP packets only. seed fixes netem's PRNG for"""
    _sh(f"tc qdisc del dev {IFACE} root", check=False)
    netem = f"netem delay {latency_ms}ms {NETEM_JITTER_MS}ms {loss_args(loss_pct)}".strip()
    if seed is not None:
        netem += f" seed {seed}"
    cmds = [f"tc qdisc add dev {IFACE} root handle 1: prio bands 4",
            f"tc qdisc add dev {IFACE} parent 1:4 handle 40: {netem}",
            f"tc filter add dev {IFACE} parent 1: protocol ip prio 1 u32 match u32 0 0 flowid 1:4"]
    for c in cmds:
        r = _sh(c)
        if r.returncode != 0:
            raise RuntimeError(f"netem rejected: {c} -> {r.stderr.strip()}")
    return netem


def clear_netem():
    _sh(f"tc qdisc del dev {IFACE} root", check=False)
