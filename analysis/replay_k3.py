"""Reviewer 1, comment 4: what changes if ML-KEM-1024 is an adaptive candidate."""
import argparse
import json
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analysis.common import load, wilson  # noqa: E402
from analysis.fit_policy import decisions, features  # noqa: E402
from edhoc.policy import load_params  # noqa: E402
from edhoc.suites import BY_NAME  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase1_csv")
    ap.add_argument("--params", default="phase2_sweep/policy_params.json")
    ap.add_argument("--out", default="analysis_out/replay_k3")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    p1 = load(a.phase1_csv)
    params = load_params(a.params)
    E = {BY_NAME[k]: int(p1[p1.kem == k].exchanges.dropna().mode().iloc[0])
         for k in ("ML-KEM-1024", "ML-KEM-768", "ML-KEM-512")}
    feat = features(p1, params["window"], params["rtt_samples"])
    d2 = decisions(feat, params, E)
    d3 = decisions(feat, dict(params, candidates=["ML-KEM-1024", "ML-KEM-768", "ML-KEM-512"]), E)
    t = pd.DataFrame({"two": d2, "three": d3})
    cross = pd.crosstab(t.two, t.three)
    same_slot = float(((t.two == "ML-KEM-768") == (t.three == "ML-KEM-1024")).mean())

    p1["within"] = p1.success & (p1.handshake_ms <= params["budget_ms"])
    rows = []
    for (lat, loss), g in p1.groupby(["latency_ms", "loss_pct"]):
        r = {"latency_ms": lat, "loss_pct": loss}
        for k in ("ML-KEM-768", "ML-KEM-1024"):
            gk = g[g.kem == k]
            r[k] = round(100 * gk.within.mean(), 1)
        r["1024 - 768"] = round(r["ML-KEM-1024"] - r["ML-KEM-768"], 1)
        rows.append(r)
    comp = pd.DataFrame(rows)
    tot = {}
    for k in ("ML-KEM-768", "ML-KEM-1024"):
        gk = p1[p1.kem == k]
        p, lo, hi = wilson(int(gk.within.sum()), len(gk))
        tot[k] = {"within_B": round(100 * float(p), 1),
                  "ci": [round(100 * float(lo), 1), round(100 * float(hi), 1)]}
    retx = {k: round(100 * float((p1[p1.kem == k].retx > 0).mean()), 1)
            for k in ("ML-KEM-768", "ML-KEM-1024")}
    c_ms = {k: params["c_ms"].get(k) for k in ("ML-KEM-768", "ML-KEM-1024")}

    text = ["# ML-KEM-1024 as an adaptive candidate (Phase 1 replay)", "",
            f"E_k = { {k: E[BY_NAME[k]] for k in ('ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024')} }, "
            f"c_k = {c_ms}", "",
            "Decisions, two-candidate set (rows) vs three-candidate set (columns):", "",
            cross.to_string(), "",
            f"Share of decisions where the three-candidate policy picks ML-KEM-1024 exactly when "
            f"the two-candidate policy picks ML-KEM-768: {100 * same_slot:.1f}%", "",
            "Phase 1 share of handshakes within the budget:", "",
            comp.to_string(index=False), "",
            f"Overall: {tot}", f"Share with >= 1 retransmission: {retx}", ""]
    print("\n".join(text))
    with open(a.out + ".md", "w") as f:
        f.write("\n".join(text) + "\n")
    with open(a.out + ".json", "w") as f:
        json.dump({"crosstab": cross.to_dict(), "same_slot": same_slot, "overall": tot,
                   "retx": retx, "per_condition": rows}, f, indent=2, default=float)


if __name__ == "__main__":
    main()
