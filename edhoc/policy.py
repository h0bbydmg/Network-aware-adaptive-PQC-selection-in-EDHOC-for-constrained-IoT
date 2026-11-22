"""Network-aware ML-KEM parameter selection (Reviewer 1, comments 4-6)."""
import json
import os
import statistics
from collections import deque

from .suites import BY_NAME, NIST_CATEGORY

DEFAULT_PARAMS = {
    "mode": "pq_floor",
    "candidates": ["ML-KEM-768", "ML-KEM-512"],
    "floor": "ML-KEM-512",
    "eps": 0.80,
    "budget_ms": 1000.0,
    "c_ms": {"ECDH-P256": 25.0, "ML-KEM-512": 60.0, "ML-KEM-768": 80.0, "ML-KEM-1024": 110.0},
    "k_down": 2,
    "window": 40,
    "rtt_samples": 16,
    "fitted": False,
}


def load_params(path="/app/policy_params.json"):
    p = dict(DEFAULT_PARAMS)
    if path and os.path.exists(path):
        with open(path) as f:
            p.update(json.load(f))
    if p["mode"] == "availability" and "ECDH-P256" not in p["candidates"]:
        p["candidates"] = p["candidates"] + ["ECDH-P256"]
        p["floor"] = "ECDH-P256"
    return p


class PathEstimator:
    def __init__(self, window=40, rtt_samples=16):
        self.outcomes = deque(maxlen=window)
        self.rtts = deque(maxlen=rtt_samples)

    def add_probes(self, sent, lost, rtts):
        self.outcomes.extend([1] * lost + [0] * (sent - lost))
        self.rtts.extend(rtts)

    def add_handshake(self, exchanges, retx, rtt_sample=None):
        self.outcomes.extend([1] * retx + [0] * exchanges)
        if rtt_sample is not None and rtt_sample > 0:
            self.rtts.append(rtt_sample)

    def loss(self):
        return sum(self.outcomes) / len(self.outcomes) if self.outcomes else 0.0

    def rtt(self):
        return statistics.median(self.rtts) if self.rtts else None


class Selector:
    def __init__(self, params, exchanges_by_suite):
        self.p = params
        self.cands = sorted((BY_NAME[n] for n in params["candidates"]),
                            key=lambda s: -NIST_CATEGORY[s])
        self.floor = BY_NAME[params["floor"]]
        self.E = exchanges_by_suite
        self.c = {BY_NAME[k]: v for k, v in params["c_ms"].items()}
        self.current = self.cands[0]
        self.down_count = 0

    def decide(self, loss, rtt, allowed=None):
        """Pure decision without hysteresis."""
        cands = [s for s in self.cands if allowed is None or s in allowed]
        cands = [s for s in cands if NIST_CATEGORY[s] >= NIST_CATEGORY[self.floor]]
        if rtt is None:
            return self.floor if self.floor in cands else cands[-1]
        for s in cands:
            p_ok = (1.0 - loss) ** self.E[s]
            t_pred = self.E[s] * rtt + self.c.get(s, 0.0)
            if p_ok >= self.p["eps"] and t_pred <= self.p["budget_ms"]:
                return s
        return self.floor if self.floor in cands else cands[-1]

    def step(self, loss, rtt, allowed=None):
        """Returns (chosen, target)."""
        target = self.decide(loss, rtt, allowed)
        if allowed is not None and self.current not in allowed:
            self.current = target
        if NIST_CATEGORY[target] > NIST_CATEGORY[self.current]:
            self.current, self.down_count = target, 0
        elif target == self.current:
            self.down_count = 0
        else:
            self.down_count += 1
            if self.down_count >= self.p["k_down"]:
                self.current, self.down_count = target, 0
        return self.current, target
