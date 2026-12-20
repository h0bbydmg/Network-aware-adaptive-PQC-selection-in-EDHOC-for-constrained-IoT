"""Shared helpers for fitting and analysis (runs on the host, not in Docker)."""
import glob
import os

import numpy as np
import pandas as pd

KEM_ORDER = ["ECDH-P256", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
CATEGORY = {"ECDH-P256": 0, "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}
RNG = np.random.default_rng(12345)


def load(pattern):
    """Read every CSV matching one glob, or several globs separated by commas."""
    files = sorted({f for p in pattern.split(",") for f in glob.glob(p.strip())})
    if not files:
        raise SystemExit(f"no files match {pattern}")
    parts = []
    for f in files:
        d = pd.read_csv(f)
        d["source_file"] = os.path.basename(f)
        parts.append(d)
    df = pd.concat(parts, ignore_index=True)
    for c in ("success", "sig2_ok", "msg3_accepted"):
        if c in df:
            df[c] = df[c].astype(str).str.lower().eq("true")
    return df


def boot_ci_median(x, n=2000, alpha=0.05):
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    if len(x) == 0:
        return (np.nan, np.nan)
    idx = RNG.integers(0, len(x), (n, len(x)))
    meds = np.median(x[idx], axis=1)
    return tuple(np.quantile(meds, [alpha / 2, 1 - alpha / 2]))


def boot_ci_median_diff(a, b, n=2000, alpha=0.05):
    a, b = np.asarray(a, float), np.asarray(b, float)
    if len(a) == 0 or len(b) == 0:
        return (np.nan, np.nan, np.nan)
    ia = RNG.integers(0, len(a), (n, len(a)))
    ib = RNG.integers(0, len(b), (n, len(b)))
    d = np.median(a[ia], axis=1) - np.median(b[ib], axis=1)
    lo, hi = np.quantile(d, [alpha / 2, 1 - alpha / 2])
    return (np.median(a) - np.median(b), lo, hi)


def wilson(k, n, z=1.96):
    if n == 0:
        return (np.nan, np.nan, np.nan)
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (p, max(0.0, c - h), min(1.0, c + h))


def fit_c_ms(p1):
    """c_k = median(handshake_ms - E_k * probe RTT) on clean (0% loss, no retx) runs."""
    ok = p1[(p1.loss_pct == 0) & p1.success & (p1.retx == 0)].copy()
    ok = ok[pd.to_numeric(ok.probe_rtt_med_ms, errors="coerce").notna()]
    ok["c"] = ok.handshake_ms - ok.exchanges * ok.probe_rtt_med_ms.astype(float)
    return {k: float(np.median(g.c)) for k, g in ok.groupby("kem")}
