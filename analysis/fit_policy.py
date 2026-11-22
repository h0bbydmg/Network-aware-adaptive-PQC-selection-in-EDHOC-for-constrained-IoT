"""Fit and validate the Phase 2 selection policy on Phase 1 data."""
import argparse
import json
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analysis.common import CATEGORY, fit_c_ms, load  # noqa: E402
from edhoc.policy import DEFAULT_PARAMS, PathEstimator, Selector  # noqa: E402
from edhoc.suites import BY_NAME, NAMES  # noqa: E402

WARMUP = 2
EPS_GRID = np.round(np.arange(0.30, 0.996, 0.01), 2)


def oracle(p1, cands, floor, budget, tau):
    lab = {}
    for (lat, loss), g in p1.groupby(["latency_ms", "loss_pct"]):
        choice = floor
        for k in cands:
            gk = g[g.kem == k]
            if len(gk) and (gk.success & (gk.handshake_ms <= budget)).mean() >= tau:
                choice = k
                break
        lab[(lat, loss)] = choice
    return lab


def features(p1, window, rtt_samples):
    """Per Phase 1 row: estimator state after its probes, before its handshake."""
    rows = []
    for (lat, loss), g in p1.sort_values("seq").groupby(["latency_ms", "loss_pct"]):
        est = PathEstimator(window, rtt_samples)
        for i, r in enumerate(g.itertuples()):
            sent, lost = int(r.probe_sent), int(r.probe_lost)
            rtt = [] if pd.isna(r.probe_rtt_med_ms) else [float(r.probe_rtt_med_ms)] * (sent - lost)
            est.add_probes(sent, lost, rtt)
            if i >= WARMUP:
                rows.append((lat, loss, est.loss(), est.rtt()))
            if r.success and not pd.isna(r.exchanges):
                est.add_handshake(int(r.exchanges), int(r.retx))
    return pd.DataFrame(rows, columns=["latency_ms", "loss_pct", "est_loss", "est_rtt"])


def decisions(feat, params, E):
    sel = Selector(params, E)
    return [NAMES[sel.decide(l, (None if pd.isna(t) else t))]
            for l, t in zip(feat.est_loss, feat.est_rtt)]


def score(feat, labels, params, E):
    d = decisions(feat, params, E)
    y = [labels[(a, b)] for a, b in zip(feat.latency_ms, feat.loss_pct)]
    d, y = np.array(d), np.array(y)
    over = np.mean([CATEGORY[a] > CATEGORY[b] for a, b in zip(d, y)])
    under = np.mean([CATEGORY[a] < CATEGORY[b] for a, b in zip(d, y)])
    return float(np.mean(d == y)), float(over), float(under)


def fit_eps(feat, labels, params, E):
    accs = np.array([score(feat, labels, dict(params, eps=e), E)[0] for e in EPS_GRID])
    best = EPS_GRID[accs >= accs.max() - 1e-12]
    return float(np.median(best)), float(accs.max())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase1_csv")
    ap.add_argument("--budget-ms", type=float, default=1000.0)
    ap.add_argument("--tau", type=float, default=0.8)
    ap.add_argument("--k-down", type=int, default=2)
    ap.add_argument("--mode", default="pq_floor", choices=["pq_floor", "availability"])
    ap.add_argument("--out", default="phase2_sweep/policy_params.json")
    a = ap.parse_args()

    p1 = load(a.phase1_csv)
    params = dict(DEFAULT_PARAMS, budget_ms=a.budget_ms, k_down=a.k_down, mode=a.mode)
    if a.mode == "availability":
        params["candidates"] = ["ML-KEM-768", "ML-KEM-512", "ECDH-P256"]
        params["floor"] = "ECDH-P256"
    cands = params["candidates"]
    c_ms = fit_c_ms(p1)
    params["c_ms"] = {**params["c_ms"], **{k: round(v, 1) for k, v in c_ms.items()}}
    E = {BY_NAME[k]: int(p1[p1.kem == k].exchanges.dropna().mode().iloc[0]) for k in cands}
    print(f"c_ms fitted: {params['c_ms']}\nE_k from data: { {NAMES[s]: e for s, e in E.items()} }")

    labels = oracle(p1, cands, params["floor"], a.budget_ms, a.tau)
    feat = features(p1, params["window"], params["rtt_samples"])
    eps, acc = fit_eps(feat, labels, params, E)
    params["eps"] = eps
    acc_all, over, under = score(feat, labels, params, E)
    print(f"oracle labels (B={a.budget_ms} ms, tau={a.tau}):")
    for k in sorted(labels):
        print(f"  latency {k[0]:>3} ms loss {k[1]:>2}% -> {labels[k]}")
    print(f"fitted eps = {eps}  in-sample agreement = {acc_all:.3f} "
          f"(over-selection {over:.3f}, under-selection {under:.3f})")

    report = {"in_sample": {"eps": eps, "agreement": acc_all, "over": over, "under": under}}
    for name, key in (("leave_one_condition_out", ["latency_ms", "loss_pct"]),
                      ("leave_one_latency_out", ["latency_ms"])):
        res = []
        for hold, _ in p1.groupby(key):
            hold = hold if isinstance(hold, tuple) else (hold,)
            mtr = np.ones(len(p1), bool)
            mft = np.ones(len(feat), bool)
            for col, v in zip(key, hold):
                mtr &= (p1[col] != v).to_numpy()
                mft &= (feat[col] != v).to_numpy()
            tr = p1[mtr]
            ptr = dict(params, c_ms={**params["c_ms"], **fit_c_ms(tr)})
            e_tr, _ = fit_eps(feat[mft], labels, ptr, E)
            acc_te, ov, un = score(feat[~mft], labels, dict(ptr, eps=e_tr), E)
            res.append({"held_out": [int(h) for h in hold], "eps_train": e_tr,
                        "agreement": acc_te, "over": ov, "under": un, "n": int((~mft).sum())})
        n = sum(r["n"] for r in res)
        agg = {m: sum(r[m] * r["n"] for r in res) / n for m in ("agreement", "over", "under")}
        report[name] = {"folds": res, **agg}
        print(f"{name}: held-out agreement {agg['agreement']:.3f} "
              f"(over {agg['over']:.3f}, under {agg['under']:.3f}); "
              f"eps range {min(r['eps_train'] for r in res)}-{max(r['eps_train'] for r in res)}")

    sens = {}
    for b in (500.0, 1000.0, 2000.0):
        lb = oracle(p1, cands, params["floor"], b, a.tau)
        pb = dict(params, budget_ms=b)
        e_b, acc_b = fit_eps(feat, lb, pb, E)
        sens[b] = {"eps": e_b, "agreement": acc_b,
                   "labels": {f"{k[0]}ms/{k[1]}%": v for k, v in sorted(lb.items())}}
        print(f"budget {b:.0f} ms: eps={e_b} agreement={acc_b:.3f}")
    report["budget_sensitivity"] = sens
    report["oracle_labels"] = {f"{k[0]}ms/{k[1]}%": v for k, v in sorted(labels.items())}
    report["tau"] = a.tau

    params["fitted"] = True
    params["fit_source"] = os.path.basename(a.phase1_csv)
    with open(a.out, "w") as f:
        json.dump(params, f, indent=2)
    rep_path = os.path.join(os.path.dirname(a.out) or ".", "fit_report.json")
    with open(rep_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"wrote {a.out} and {rep_path}")


if __name__ == "__main__":
    main()
