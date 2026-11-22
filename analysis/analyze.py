"""Tables and figures for the revised paper."""
import argparse
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analysis.common import (CATEGORY, KEM_ORDER, boot_ci_median, boot_ci_median_diff,  # noqa: E402
                             fit_c_ms, load, wilson)

K_VALUES = (5, 10, 20)


def mdt(df):
    try:
        return df.to_markdown()
    except ImportError:
        return "```\n" + df.to_string() + "\n```"
COLORS = {"ECDH-P256": "#4c78a8", "ML-KEM-512": "#59a14f", "ML-KEM-768": "#f28e2b",
          "ML-KEM-1024": "#e15759", "adaptive": "#000000", "adaptive_multikey": "#9d7660",
          "static_ML-KEM-512": "#59a14f", "static_ML-KEM-768": "#f28e2b",
          "static_ECDH-P256": "#4c78a8"}


def q(x, p):
    return float(np.quantile(x, p)) if len(x) else np.nan


def degraded(df, base, k):
    rtt = pd.to_numeric(df.probe_rtt_med_ms, errors="coerce")
    thr = df.kem.map(base).astype(float) + k * rtt
    return df.success & (df.handshake_ms > thr)


def summarise(g, time_col, base, budget=None):
    t = g.loc[g.success, time_col].to_numpy(float)
    lo, hi = boot_ci_median(t)
    rx = wilson(int((g.retx > 0).sum()), len(g))
    out = {"n": len(g), "success_rate": g.success.mean(),
           "median_ms": np.median(t) if len(t) else np.nan, "median_ci_lo": lo,
           "median_ci_hi": hi, "q25_ms": q(t, .25), "q75_ms": q(t, .75),
           "p90_ms": q(t, .9), "p95_ms": q(t, .95), "max_ms": t.max() if len(t) else np.nan,
           "retx_affected": rx[0], "retx_ci_lo": rx[1], "retx_ci_hi": rx[2],
           "mean_retx": g.retx.mean(),
           "realized_probe_loss": (g.probe_lost.sum() / g.probe_sent.sum())
           if g.probe_sent.sum() else np.nan}
    for k in K_VALUES:
        out[f"degraded_k{k}"] = degraded(g, base, k).mean()
    if budget is not None:
        w = wilson(int((g.success & (g[time_col] <= budget)).sum()), len(g))
        out.update({"p_within_B": w[0], "p_within_B_lo": w[1], "p_within_B_hi": w[2]})
    return out


def heat(ax, piv, title, fmt="{:.0%}", cmap="Reds", vmax=None):
    im = ax.imshow(piv.values, cmap=cmap, aspect="auto", vmin=0, vmax=vmax)
    ax.set_xticks(range(piv.shape[1]), [f"{c}%" for c in piv.columns])
    ax.set_yticks(range(piv.shape[0]), [f"{r} ms" for r in piv.index])
    for i in range(piv.shape[0]):
        for j in range(piv.shape[1]):
            v = piv.values[i, j]
            if not np.isnan(v):
                ax.text(j, i, fmt.format(v), ha="center", va="center", fontsize=7)
    ax.set_title(title, fontsize=9)
    ax.set_xlabel("loss")
    return im


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--p1", required=True)
    ap.add_argument("--p2")
    ap.add_argument("--params", default="phase2_sweep/policy_params.json")
    ap.add_argument("--out", default="analysis/out")
    ap.add_argument("--budget-ms", type=float)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    params = json.load(open(a.params)) if os.path.exists(a.params) else {}
    budget = a.budget_ms or params.get("budget_ms", 1000.0)
    md = [f"# Results summary\n\nbudget B = {budget:.0f} ms; policy params: "
          f"eps={params.get('eps')}, k_down={params.get('k_down')}, "
          f"fitted={params.get('fitted')}\n"]

    p1 = load(a.p1)
    base = fit_c_ms(p1)
    md.append(f"Phase 1: {len(p1)} handshakes from {p1.source_file.nunique()} file(s), "
              f"seeds {sorted(p1.seed.unique().tolist())}; failures: {int((~p1.success).sum())}; "
              f"base_ms (c_k) = { {k: round(v, 1) for k, v in base.items()} }\n")

    t1 = (p1[p1.success].groupby("kem")[["msg1_bytes", "msg2_bytes", "msg3_bytes", "blocks1",
                                          "blocks2", "blocks3", "exchanges"]]
          .agg(lambda s: int(s.mode().iloc[0])).reindex(KEM_ORDER))
    t1.to_csv(f"{a.out}/table1_sizes.csv")
    md.append("## Table 1 (measured)\n\n" + t1.pipe(mdt) + "\n")

    rows = []
    for (lat, loss, kem), g in p1.groupby(["latency_ms", "loss_pct", "kem"]):
        rows.append({"latency_ms": lat, "loss_pct": loss, "kem": kem,
                     **summarise(g, "handshake_ms", base)})
    s1 = pd.DataFrame(rows)
    ref = s1[s1.kem == "ECDH-P256"].set_index(["latency_ms", "loss_pct"]).median_ms
    s1["multiplier_vs_p256"] = [r.median_ms / ref.get((r.latency_ms, r.loss_pct), np.nan)
                                for r in s1.itertuples()]
    s1.to_csv(f"{a.out}/p1_summary.csv", index=False)
    rl = (p1.groupby(["latency_ms", "loss_pct"])[["probe_lost", "probe_sent"]].sum()
          .assign(realized_loss=lambda d: d.probe_lost / d.probe_sent).reset_index())
    rl.to_csv(f"{a.out}/p1_realized_loss.csv", index=False)
    md.append("## Realized (probe) loss vs configured\n\n"
              + rl.pivot(index="latency_ms", columns="loss_pct", values="realized_loss")
              .round(3).pipe(mdt) + "\n")

    lats = sorted(p1.latency_ms.unique())
    fig, axs = plt.subplots(1, len(lats), figsize=(4 * len(lats), 3.4), sharey=True)
    for ax, lat in zip(np.atleast_1d(axs), lats):
        for kem in KEM_ORDER:
            d = s1[(s1.latency_ms == lat) & (s1.kem == kem)].sort_values("loss_pct")
            if d.empty:
                continue
            ax.plot(d.loss_pct, d.median_ms, "o-", color=COLORS[kem], label=kem, ms=3)
            ax.fill_between(d.loss_pct, d.q25_ms, d.q75_ms, color=COLORS[kem], alpha=.15)
        ax.set_yscale("log")
        ax.set_title(f"{lat} ms", fontsize=9)
        ax.set_xlabel("packet loss (%)")
    np.atleast_1d(axs)[0].set_ylabel("handshake time (ms), median and IQR")
    np.atleast_1d(axs)[0].legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(f"{a.out}/fig_p1_time_vs_loss.png", dpi=200)
    plt.close(fig)

    for metric, title, fname in (("retx_affected", "runs with >=1 CoAP retransmission",
                                  "fig_p1_retx_heatmap.png"),
                                 ("degraded_k10", "degraded (k=10)", "fig_p1_degraded_heatmap.png"),
                                 ("multiplier_vs_p256", "median / ECDH-P256 median",
                                  "fig_p1_multiplier_heatmap.png")):
        kems = [k for k in KEM_ORDER if k in s1.kem.unique()]
        fig, axs = plt.subplots(1, len(kems), figsize=(3.3 * len(kems), 2.8))
        for ax, kem in zip(np.atleast_1d(axs), kems):
            piv = s1[s1.kem == kem].pivot(index="latency_ms", columns="loss_pct", values=metric)
            if metric.startswith("multiplier"):
                heat(ax, piv, kem, fmt="{:.1f}x", cmap="Purples")
            else:
                heat(ax, piv, kem, vmax=1)
        fig.suptitle(title, fontsize=10)
        fig.tight_layout()
        fig.savefig(f"{a.out}/{fname}", dpi=200)
        plt.close(fig)

    sens = s1.groupby("kem")[[f"degraded_k{k}" for k in K_VALUES] + ["retx_affected"]].mean()
    sens.to_csv(f"{a.out}/degraded_sensitivity_p1.csv")
    md.append("## Degraded-rate sensitivity to k (Phase 1, mean over conditions)\n\n"
              + sens.reindex(KEM_ORDER).round(3).pipe(mdt) + "\n")

    if not a.p2:
        open(f"{a.out}/summary.md", "w").write("\n".join(md))
        print("\n".join(md))
        return

    p2 = load(a.p2)
    md.append(f"Phase 2: {len(p2)} handshakes, arms {sorted(p2.arm.unique())}; "
              f"failures: {int((~p2.success).sum())}\n")
    rows = []
    for (lat, loss, arm), g in p2.groupby(["latency_ms", "loss_pct", "arm"]):
        r = {"latency_ms": lat, "loss_pct": loss, "arm": arm,
             **summarise(g, "e2e_ms", base, budget)}
        hs = g.loc[g.success, "handshake_ms"]
        r["median_handshake_ms"] = hs.median()
        r["median_probe_ms"] = g.probe_ms.median()
        for kem in KEM_ORDER:
            r[f"share_{kem}"] = (g.kem == kem).mean()
        r["mean_nist_category"] = g.nist_category.mean()
        rows.append(r)
    s2 = pd.DataFrame(rows)
    s2.to_csv(f"{a.out}/p2_summary.csv", index=False)

    comp = []
    for (lat, loss), g in p2.groupby(["latency_ms", "loss_pct"]):
        for arm in [x for x in g.arm.unique() if x.startswith("adaptive")]:
            ga = g[(g.arm == arm) & g.success]
            for base_arm in [x for x in g.arm.unique() if x.startswith("static")]:
                gb = g[(g.arm == base_arm) & g.success]
                d, lo, hi = boot_ci_median_diff(ga.e2e_ms, gb.e2e_ms)
                pa = (g[g.arm == arm].success & (g[g.arm == arm].e2e_ms <= budget)).mean()
                pb = (g[g.arm == base_arm].success & (g[g.arm == base_arm].e2e_ms <= budget)).mean()
                comp.append({"latency_ms": lat, "loss_pct": loss, "arm": arm,
                             "baseline": base_arm, "median_e2e_diff_ms": d, "ci_lo": lo,
                             "ci_hi": hi, "p_within_B_arm": pa, "p_within_B_base": pb,
                             "p_within_B_diff": pa - pb,
                             "category_diff": g[g.arm == arm].nist_category.mean()
                             - g[g.arm == base_arm].nist_category.mean()})
    cp = pd.DataFrame(comp)
    cp.to_csv(f"{a.out}/p2_compare.csv", index=False)

    ov = []
    for arm, g in p2.groupby("arm"):
        ok = g.success
        ov.append({"arm": arm, "n": len(g), "success": ok.mean(),
                   "pq_share": (g.nist_category >= 1).mean(),
                   "cat3_share": (g.nist_category >= 3).mean(),
                   "median_e2e_ms": g.loc[ok, "e2e_ms"].median(),
                   "p95_e2e_ms": q(g.loc[ok, "e2e_ms"].to_numpy(float), .95),
                   "p_within_B": (ok & (g.e2e_ms <= budget)).mean(),
                   "cat3_and_within_B": (ok & (g.e2e_ms <= budget) & (g.nist_category >= 3)).mean(),
                   "median_probe_ms": g.probe_ms.median()})
    ovd = pd.DataFrame(ov).set_index("arm")
    ovd.to_csv(f"{a.out}/p2_overall.csv")
    md.append("## Phase 2 overall per arm\n\n" + ovd.round(3).pipe(mdt) + "\n")
    if not cp.empty:
        wins = (cp.assign(faster=cp.ci_hi < 0, slower=cp.ci_lo > 0)
                .groupby(["arm", "baseline"])[["faster", "slower", "p_within_B_diff",
                                               "category_diff"]].mean())
        md.append("## Adaptive vs static (share of conditions where the 95% CI of the median "
                  "e2e difference excludes 0; mean differences)\n\n" + wins.round(3).pipe(mdt)
                  + "\n")

    arms = sorted(p2.arm.unique(), key=lambda x: (not x.startswith("adaptive"), x))
    lats2 = sorted(p2.latency_ms.unique())
    fig, axs = plt.subplots(1, len(lats2), figsize=(4 * len(lats2), 3.4), sharey=True)
    for ax, lat in zip(np.atleast_1d(axs), lats2):
        for arm in arms:
            d = s2[(s2.latency_ms == lat) & (s2.arm == arm)].sort_values("loss_pct")
            ax.plot(d.loss_pct, d.median_ms, "o-" if arm.startswith("adaptive") else "s--",
                    color=COLORS.get(arm, None), label=arm, ms=3)
            ax.fill_between(d.loss_pct, d.q25_ms, d.q75_ms, color=COLORS.get(arm, "grey"),
                            alpha=.10)
        ax.axhline(budget, color="grey", lw=.8, ls=":")
        ax.set_yscale("log")
        ax.set_title(f"{lat} ms", fontsize=9)
        ax.set_xlabel("packet loss (%)")
    np.atleast_1d(axs)[0].set_ylabel("end-to-end time (ms), median and IQR")
    np.atleast_1d(axs)[0].legend(fontsize=6)
    fig.tight_layout()
    fig.savefig(f"{a.out}/fig_p2_e2e_vs_loss.png", dpi=200)
    plt.close(fig)

    for arm in [x for x in arms if x.startswith("adaptive")]:
        fig, axs = plt.subplots(1, 3, figsize=(10, 2.8))
        sub = s2[s2.arm == arm]
        heat(axs[0], sub.pivot(index="latency_ms", columns="loss_pct", values="share_ML-KEM-768"),
             f"{arm}: share ML-KEM-768", cmap="Oranges", vmax=1)
        heat(axs[1], sub.pivot(index="latency_ms", columns="loss_pct", values="retx_affected"),
             f"{arm}: retransmission-affected", vmax=1)
        heat(axs[2], sub.pivot(index="latency_ms", columns="loss_pct", values="p_within_B"),
             f"{arm}: P(e2e <= {budget:.0f} ms)", cmap="Greens", vmax=1)
        fig.tight_layout()
        fig.savefig(f"{a.out}/fig_p2_{arm}_heatmaps.png", dpi=200)
        plt.close(fig)

    fig, ax = plt.subplots(figsize=(5, 3.6))
    for arm in arms:
        sub = s2[s2.arm == arm]
        ax.scatter(sub.p_within_B, sub.mean_nist_category, label=arm, s=14,
                   color=COLORS.get(arm, None),
                   marker="o" if arm.startswith("adaptive") else "s")
    ax.set_xlabel(f"P(end-to-end <= {budget:.0f} ms) per condition")
    ax.set_ylabel("mean NIST category")
    ax.legend(fontsize=6)
    fig.tight_layout()
    fig.savefig(f"{a.out}/fig_p2_security_vs_timeliness.png", dpi=200)
    plt.close(fig)

    open(f"{a.out}/summary.md", "w").write("\n".join(md))
    print("\n".join(md))


if __name__ == "__main__":
    main()
