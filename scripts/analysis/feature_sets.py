"""Train the PCA baseline again with other feature sets, to remove the clock.

The baseline of notebook 02 uses all 115 features. Some of them contain a clock
(report section 4.3): the jitter features f65 to f79 keep a start value of about
1.5e9 seconds, and other features drift with time. A drifting feature does not
help the baseline, because the PCA learns the training packets, and the test
packets come later. It can give false alarms.

Feature sets (selected before the evaluation):
    all          all 115 features (the reference; it must agree with notebook 02)
    no_jitter    without f65 to f79 (100 features)
    no_drift     no_jitter, and also without each feature that drifts in the
                 training packets of the recording: the clock strength of the
                 single feature (first 85% against last 15% of the training
                 packets) is DRIFT_LIMIT or more. Only training packets are used.
    log_jitter   (post hoc: selected after the first three results) all 115
                 features, with the jitter features as sign(x) * log(1 + |x|).
                 The log keeps the large value of a new channel but makes the
                 slow fall of the start value much smaller.
    no_jitter_no_slow  (added after the tree runs 19 to 21) no_jitter, and also
                 without the 20 other statistics with decay rate 0.01 (80 features).

The training is the same as notebook 02, in NumPy: a scaler (mean and sample
standard deviation), a PCA with 20 components on the scaled training packets,
and the mean squared reconstruction error. For "all", the script checks that the
scores agree with the exported model of run 9.

Usage:
    python scripts/analysis/feature_sets.py <parquet_root> [out.csv] [--only=<recording>]

<parquet_root> is the output of notebook 01. The division of each recording comes
from the exported models in models/pca_baseline/ (run 9).
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from foxtrack import metrics
from foxtrack.serving.model import PcaModel
from foxtrack.split import OnsetSplit

REPO = Path(__file__).resolve().parents[2]
TARGET_FPRS = (1e-2, 1e-3, 1e-4)
ALERT_RULES = ((1, 1), (3, 5), (10, 20))
K = 20
JITTER = {f"f{i}" for i in range(65, 80)}
SLOW = {f"f{i}" for a, b in ((12, 15), (27, 30), (58, 65), (77, 80), (108, 115)) for i in range(a, b)}
DRIFT_LIMIT = 0.85
LATE_FRAC = 0.15


def fit(train: np.ndarray, k: int = K):
    mean = train.mean(axis=0)
    std = train.std(axis=0, ddof=1)
    z = np.divide(train - mean, std, out=np.zeros_like(train), where=std > 0)
    cov = np.cov(z, rowvar=False)
    values, vectors = np.linalg.eigh(cov)
    components = vectors[:, np.argsort(values)[::-1][:k]].T
    return mean, std, components


def score(x: np.ndarray, mean, std, components, chunk: int = 500_000) -> np.ndarray:
    out = []
    for i in range(0, len(x), chunk):
        z = np.divide(x[i:i + chunk] - mean, std, out=np.zeros_like(x[i:i + chunk]), where=std > 0)
        p = z @ components.T
        out.append(np.maximum(((z * z).sum(axis=1) - (p * p).sum(axis=1)) / x.shape[1], 0.0))
    return np.concatenate(out)


def drift_strength(train: pd.DataFrame, cols: list[str]) -> pd.Series:
    y = (np.arange(len(train)) >= int(len(train) * (1 - LATE_FRAC))).astype(int)
    out = {}
    for c in cols:
        v = train[c].to_numpy()
        auc = roc_auc_score(y, v) if np.ptp(v) > 0 else 0.5
        out[c] = max(auc, 1 - auc)
    return pd.Series(out)


def feature_sets(train: pd.DataFrame, cols: list[str]) -> tuple[dict[str, list[str]], pd.Series]:
    no_jitter = [c for c in cols if c not in JITTER]
    drift = drift_strength(train, no_jitter)
    return {
        "all": cols,
        "no_jitter": no_jitter,
        "no_drift": [c for c in no_jitter if drift[c] < DRIFT_LIMIT],
        "log_jitter": [f"log_{c}" if c in JITTER else c for c in cols],
        "no_jitter_no_slow": [c for c in no_jitter if c not in SLOW],
    }, drift


def main(argv: list[str]) -> None:
    args = [a for a in argv if not a.startswith("--")]
    root = Path(args[0])
    out = Path(args[1]) if len(args) > 1 else REPO / "results" / "feature_sets.csv"
    only = [a.split("=", 1)[1] for a in argv if a.startswith("--only=")]
    rows, kept = [], []
    for path in sorted((REPO / "models" / "pca_baseline").glob("*.json")):
        ref = PcaModel.load(path)
        name, t = ref.name, ref.trained_on
        if only and name not in only:
            continue
        start = time.time()
        split = OnsetSplit(name, t["train_end"], t["calib_end"], t["first_attack_idx"], 0)
        df = pd.read_parquet(root / "features" / f"attack={name}").sort_values("idx").reset_index(drop=True)
        cols = [f"f{i}" for i in range(115)]
        for c in sorted(JITTER):
            x = df[c].to_numpy(np.float64)
            df[f"log_{c}"] = np.sign(x) * np.log1p(np.abs(x))
        is_train = df["idx"].to_numpy() < split.train_end
        rest = df[~is_train]
        is_calib = rest["idx"].to_numpy() < split.calib_end
        labels = rest["label"].to_numpy()[~is_calib]
        sets, drift = feature_sets(df[is_train], cols)
        for set_name, use in sets.items():
            mean, std, comp = fit(df.loc[is_train, use].to_numpy(np.float64))
            s = score(rest[use].to_numpy(np.float64), mean, std, comp)
            if set_name == "all":
                ref_scores = ref.score(rest[cols].iloc[:200_000].to_numpy())
                diff = np.max(np.abs(s[:200_000] - ref_scores) / np.maximum(ref_scores, 1e-12))
                med = np.median(np.abs(s[:200_000] - ref_scores) / np.maximum(ref_scores, 1e-12))
                print(f"{name}: NumPy against run 9: median relative difference {med:.1e}, largest {diff:.1e}")
            grid = metrics.evaluate_grid(s[is_calib], s[~is_calib], labels, split.onset_in_test,
                                         TARGET_FPRS, ALERT_RULES, (1, 100))
            rows += [{"attack": name, "feature_set": set_name, "n_features": len(use), **r} for r in grid]
            kept.append({"attack": name, "feature_set": set_name, "n_features": len(use),
                         "removed": " ".join(sorted(set(cols) - set(use), key=lambda c: int(c[1:])))
                         if set_name != "log_jitter" else "none (jitter as log)"})
        print(f"{name}: {len(df):,} packets, features kept: "
              + ", ".join(f"{k} {len(v)}" for k, v in sets.items()) + f", {time.time() - start:.0f} s", flush=True)
        del df, rest
    pd.DataFrame(rows).to_csv(out, index=False)
    pd.DataFrame(kept).to_csv(out.with_name(out.stem + "_features.csv"), index=False)
    print("Wrote", out)


if __name__ == "__main__":
    main(sys.argv[1:])
