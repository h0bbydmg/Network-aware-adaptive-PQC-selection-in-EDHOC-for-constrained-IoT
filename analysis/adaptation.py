"""How fast the passive selector follows a change of network condition, in both directions."""
import argparse
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analysis.common import CATEGORY, load  # noqa: E402


def transitions(df, arm):
    rows = []
    for run, g in df[df.arm == arm].groupby("source_file"):
        g = g.sort_values("seq")
        if "block" not in g or g.block.isna().all() or (g.block.astype(str) == "").all():
            g = g.assign(block=(g[["latency_ms", "loss_pct"]].ne(
                g[["latency_ms", "loss_pct"]].shift()).any(axis=1)).cumsum())
        prev_level, prev_cond = None, None
        for _, b in g.groupby("block", sort=False):
            levels = b.kem.tolist()
            half = levels[len(levels) // 2:]
            steady = max(set(half), key=half.count)
            cond = (int(b.latency_ms.iloc[0]), int(b.loss_pct.iloc[0]))
            if prev_level is not None and steady != prev_level:
                lag = next((k for k, lv in enumerate(levels) if lv == steady), len(levels))
                rows.append({"run": run, "from": prev_cond, "to": cond,
                             "direction": "up" if CATEGORY[steady] > CATEGORY[prev_level]
                             else "down",
                             "from_level": prev_level, "to_level": steady,
                             "lag_handshakes": lag, "block_size": len(levels),
                             "share_at_steady_level": round(levels.count(steady) / len(levels), 2)})
            prev_level, prev_cond = levels[-1], cond
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_glob")
    ap.add_argument("--arm", default="adaptive_passive")
    ap.add_argument("--out", default="analysis_out/adaptation")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    df = load(a.csv_glob)
    t = transitions(df, a.arm)
    if t.empty:
        print("no level changes found")
        return
    text = ["# Adaptation lag of the passive selector", "", t.to_string(index=False), "",
            "## Summary by direction", ""]
    summ = t.groupby("direction").lag_handshakes.describe()[["count", "mean", "50%", "max"]]
    text += [summ.to_string(), ""]
    print("\n".join(text))
    with open(a.out + ".md", "w") as f:
        f.write("\n".join(text) + "\n")
    t.to_csv(a.out + ".csv", index=False)
    print(f"-> {a.out}.md / .csv")


if __name__ == "__main__":
    main()
