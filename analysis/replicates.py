"""Phase 2 analysis across independent runs, following ANALYSIS_PLAN.md."""
import argparse
import glob
import json
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analysis.common import load, wilson  # noqa: E402

PASSIVE = "adaptive_passive"
STATIC = {"512": "static_ML-KEM-512", "768": "static_ML-KEM-768"}
B_DRAWS = 4000


def prep(df, budget):
    df = df[df.phase == "phase2"].copy()
    df["within"] = (df.success & (df.e2e_ms <= budget)).astype(float)
    df["cat3"] = (df.kem.isin(["ML-KEM-768", "ML-KEM-1024"])).astype(float)
    df["run_id"] = df.source_file
    df["cell"] = list(zip(df.latency_ms, df.loss_pct))
    return df


def block_arrays(df, a, b):
    """{cell: [(within of arm a, within of arm b) per run block]} for blocks with both arms."""
    out = {}
    for (run, cell), g in df.groupby(["run_id", "cell"]):
        xa, xb = g[g.arm == a].within.to_numpy(), g[g.arm == b].within.to_numpy()
        if len(xa) and len(xb):
            out.setdefault(cell, []).append((xa, xb))
    return out


def _resample(blocks, pick, u):
    """Mean within-B rate of each arm over the picked blocks, handshakes resampled."""
    ma = np.array([blocks[j][0][(u[k] * len(blocks[j][0])).astype(int)].mean()
                   for k, j in enumerate(pick)])
    mb = np.array([blocks[j][1][(u[k] * len(blocks[j][1])).astype(int)].mean()
                   for k, j in enumerate(pick)])
    return (ma - mb).sum()


def boot_diff(df, a, b, rng, draws=B_DRAWS):
    """Two-stage bootstrap of the mean block difference (a - b), stratified by cell."""
    cells = block_arrays(df, a, b)
    n_blocks = sum(len(v) for v in cells.values())
    est = np.mean([xa.mean() - xb.mean() for v in cells.values() for xa, xb in v])
    stats = np.zeros(draws)
    for blocks in cells.values():
        r = len(blocks)
        n = max(max(len(xa), len(xb)) for xa, xb in blocks)
        picks = rng.integers(0, r, (draws, r))
        us = rng.random((draws, r, n))
        stats += np.array([_resample(blocks, picks[d], us[d]) for d in range(draws)])
    stats /= n_blocks
    lo, hi = np.quantile(stats, [0.025, 0.975])
    runs_per_cell = min(len(v) for v in cells.values())
    return est, lo, hi, n_blocks, runs_per_cell


def per_run(df, arms):
    rows = []
    for run, g in df.groupby("run_id"):
        r = {"run": run, "seed": int(g.seed.iloc[0]),
             "condition_order": g.condition_order.iloc[0] if "condition_order" in g else "fixed"}
        for arm in arms:
            ga = g[g.arm == arm]
            if len(ga):
                r[f"{arm} within B"] = round(100 * ga.within.mean(), 1)
                r[f"{arm} n"] = len(ga)
        p = g[g.arm == PASSIVE]
        if len(p):
            r["passive cat-3 ML-KEM share"] = round(100 * p.cat3.mean(), 1)
            r["passive cat-3 and within B"] = round(100 * (p.cat3 * p.within).mean(), 1)
        rows.append(r)
    return pd.DataFrame(rows)


def run_level_t(df, a, b):
    """Mean and t-interval of per-run differences (each run = one independent replicate)."""
    from math import sqrt
    diffs = []
    for _, g in df.groupby("run_id"):
        if (g.arm == a).any() and (g.arm == b).any():
            diffs.append(g[g.arm == a].within.mean() - g[g.arm == b].within.mean())
    diffs = np.array(diffs)
    if len(diffs) < 2:
        return float(diffs.mean()) if len(diffs) else np.nan, np.nan, np.nan, len(diffs)
    tq = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365}.get(len(diffs), 2.3)
    h = tq * diffs.std(ddof=1) / sqrt(len(diffs))
    return diffs.mean(), diffs.mean() - h, diffs.mean() + h, len(diffs)


def analyse(df, label, margin, rng):
    out = {"set": label, "runs": sorted(df.run_id.unique().tolist())}
    arms = [PASSIVE] + list(STATIC.values())
    out["per_run"] = per_run(df, arms).to_dict("records")
    pooled = {}
    for arm in arms:
        ga = df[df.arm == arm]
        if len(ga):
            p, lo, hi = wilson(int(ga.within.sum()), len(ga))
            pooled[arm] = {"n": len(ga), "within_B": 100 * p,
                           "wilson_naive": [100 * lo, 100 * hi]}
    p = df[df.arm == PASSIVE]
    if len(p):
        pooled[PASSIVE]["cat3_share"] = 100 * p.cat3.mean()
        pooled[PASSIVE]["cat3_and_within"] = 100 * (p.cat3 * p.within).mean()
    out["pooled"] = pooled
    comps = {}
    for key, arm in STATIC.items():
        if not ((df.arm == PASSIVE).any() and (df.arm == arm).any()):
            continue
        est, lo, hi, n_blocks, rpc = boot_diff(df, PASSIVE, arm, rng)
        t_est, t_lo, t_hi, n_runs = run_level_t(df, PASSIVE, arm)
        c = {"diff_points": 100 * est, "cluster_bootstrap_95ci": [100 * lo, 100 * hi],
             "blocks": n_blocks, "runs_per_cell": rpc,
             "run_level_t_95ci": [100 * t_lo, 100 * t_hi], "runs": n_runs}
        if key == "512":
            c["noninferiority_margin_points"] = margin
            c["noninferior"] = bool(100 * lo > -margin) if rpc >= 2 else None
        comps[f"passive_minus_static_{key}"] = c
    out["comparisons"] = comps
    return out


def fmt(res):
    lines = [f"### {res['set']}", "", f"runs: {', '.join(res['runs'])}", ""]
    pr = pd.DataFrame(res["per_run"])
    lines += [pr.to_string(index=False), ""]
    for arm, v in res["pooled"].items():
        extra = ""
        if "cat3_share" in v:
            extra = (f"; cat-3 ML-KEM parameter set {v['cat3_share']:.1f}%, "
                     f"cat-3 set and within B {v['cat3_and_within']:.1f}%")
        lines.append(f"- {arm}: within B {v['within_B']:.1f}% (n = {v['n']}){extra}")
    lines.append("")
    for k, c in res["comparisons"].items():
        s = (f"- {k}: {c['diff_points']:+.1f} points, cluster-bootstrap 95% CI "
             f"[{c['cluster_bootstrap_95ci'][0]:+.1f}, {c['cluster_bootstrap_95ci'][1]:+.1f}] "
             f"({c['blocks']} blocks); run-level t 95% CI "
             f"[{c['run_level_t_95ci'][0]:+.1f}, {c['run_level_t_95ci'][1]:+.1f}] "
             f"({c['runs']} runs)")
        if c["runs_per_cell"] < 2:
            s += "; only one run per cell, so run-to-run variation is not in this interval"
        if c.get("noninferior") is not None:
            s += (f"; noninferiority at -{c['noninferiority_margin_points']:.1f} points: "
                  f"{'ESTABLISHED' if c['noninferior'] else 'NOT established'}")
        lines.append(s)
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirmatory", required=True, help="glob of the new replicate CSVs")
    ap.add_argument("--supplementary", default="", help="glob of earlier Phase 2 CSVs")
    ap.add_argument("--budget-ms", type=float, default=1000.0)
    ap.add_argument("--margin", type=float, default=7.5, help="noninferiority margin, points")
    ap.add_argument("--out", default="analysis_out/replicates")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    rng = np.random.default_rng(20261212)

    conf = prep(load(a.confirmatory), a.budget_ms)
    results = [analyse(conf, "Confirmatory (new independent runs)", a.margin, rng)]
    if a.supplementary and glob.glob(a.supplementary):
        sup = prep(load(a.supplementary), a.budget_ms)
        allr = pd.concat([conf, sup], ignore_index=True)
        results.append(analyse(allr, "All runs of the final policy (supplementary)",
                               a.margin, rng))
    text = "\n".join(fmt(r) for r in results)
    print(text)
    with open(a.out + ".md", "w") as f:
        f.write(text)
    with open(a.out + ".json", "w") as f:
        json.dump(results, f, indent=2, default=float)
    print(f"-> {a.out}.md / .json")


if __name__ == "__main__":
    main()
