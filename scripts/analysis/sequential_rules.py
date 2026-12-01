"""Evaluate the sequential alert rules (CUSUM, adaptive, adaptive CUSUM) on the baseline scores.

The Kaggle run of notebook 02 saved only the test scores. This script scores
all packets again from the training end, with the exported models in
models/pca_baseline/ (NumPy, no Spark). It first checks that the scores of
the calibration packets give the same thresholds as the Kaggle run.

Usage:
    python scripts/analysis/sequential_rules.py <parquet_root> [out.csv] [--grid] [--only=<recording>]

<parquet_root> is the output of notebook 01 (the folder with features/ and
summary.json). With --grid, the script also runs the other settings of the
sequential rules (sensitivity test).
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from foxtrack import metrics
from foxtrack.serving.model import PcaModel

REPO = Path(__file__).resolve().parents[2]
TARGET_FPRS = (1e-2, 1e-3, 1e-4)
ALERT_RULES = ((1, 1), (3, 5), (10, 20))

# The main settings. They were selected before the evaluation and are not tuned.
MAIN_RULES = [
    metrics.cusum_rule(ref=2.0),
    metrics.adaptive_rule(window=20_000, gap=5_000),
    metrics.adaptive_cusum_rule(ref=2.0, window=20_000, gap=5_000),
]


def grid_rules():
    """Other settings, to show how much the result depends on them."""
    rules = []
    for ref in (1.5, 3.0):
        rules.append(metrics.cusum_rule(ref=ref))
    for window, gap in ((10_000, 2_000), (50_000, 10_000)):
        name, fn = metrics.adaptive_rule(window=window, gap=gap)
        rules.append((f"{name} {window // 1000}k/{gap // 1000}k", fn))
        name, fn = metrics.adaptive_cusum_rule(ref=2.0, window=window, gap=gap)
        rules.append((f"{name} {window // 1000}k/{gap // 1000}k", fn))
    return rules


def score_capture(parquet_root: Path, model: PcaModel, start: int, chunk: int = 500_000) -> pd.DataFrame:
    path = parquet_root / "features" / f"attack={model.name}"
    df = pd.read_parquet(path)
    df = df[df["idx"] >= start].sort_values("idx").reset_index(drop=True)
    cols = [f"f{i}" for i in range(model.n_features)]
    scores = np.concatenate([model.score(df[cols].iloc[i:i + chunk].to_numpy())
                             for i in range(0, len(df), chunk)])
    return pd.DataFrame({"idx": df["idx"].to_numpy(), "label": df["label"].to_numpy(), "score": scores})


def check_thresholds(model: PcaModel, calib_scores: np.ndarray) -> float:
    """Largest relative difference from the plain thresholds of the Kaggle run."""
    worst = 0.0
    for fpr in TARGET_FPRS:
        mine = float(np.quantile(calib_scores, 1 - fpr))
        theirs = model.threshold("threshold", fpr)
        worst = max(worst, abs(mine - theirs) / abs(theirs))
    return worst


def main(argv: list[str]) -> None:
    args = [a for a in argv if not a.startswith("--")]
    parquet_root = Path(args[0])
    out = Path(args[1]) if len(args) > 1 else REPO / "results" / "sequential_rules.csv"
    rules = MAIN_RULES + (grid_rules() if "--grid" in argv else [])
    only = [a.split("=", 1)[1] for a in argv if a.startswith("--only=")]

    rows = []
    for path in sorted((REPO / "models" / "pca_baseline").glob("*.json")):
        model = PcaModel.load(path)
        if only and model.name not in only:
            continue
        t = model.trained_on
        start = time.time()
        scored = score_capture(parquet_root, model, t["train_end"])
        is_calib = scored["idx"].to_numpy() < t["calib_end"]
        calib, test = scored[is_calib], scored[~is_calib]
        diff = check_thresholds(model, calib["score"].to_numpy())
        if diff > 1e-6:
            raise RuntimeError(f"{model.name}: thresholds differ from the Kaggle run ({diff:.2e})")
        onset = t["first_attack_idx"] - t["calib_end"]
        grid = metrics.evaluate_grid(
            calib["score"].to_numpy(), test["score"].to_numpy(), test["label"].to_numpy(), onset,
            TARGET_FPRS, ALERT_RULES, (1, 100), rules,
        )
        rows += [{"attack": model.name, **r} for r in grid]
        print(f"{model.name}: threshold check {diff:.1e}, {len(scored):,} packets, {time.time() - start:.0f} s",
              flush=True)
    pd.DataFrame(rows).to_csv(out, index=False)
    print("Wrote", out)


if __name__ == "__main__":
    main(sys.argv[1:])
