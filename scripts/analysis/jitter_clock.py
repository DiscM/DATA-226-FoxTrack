"""Why the relative features keep the clock: the start value of the jitter statistics.

The three most important clock features of notebook 06 are f79, f76, and f78. In the
Kitsune order (23 statistics x 5 decay rates), f65 to f79 are the channel jitter
statistics: weight, mean, and variance for the decay rates 5, 3, 1, 0.1, and 0.01. Thus
f76 is the variance at rate 0.1, and f77, f78, f79 are the weight, mean, and variance at
rate 0.01. The dataset gives no names, so this order is an inference. The data agrees
with it (see below).

The script prints, for each recording, how much f76 to f79 change from the start to the
end of the benign period, and the ratio variance / mean (f79 / f78) at the end. If one
very large first jitter value J0 is in the statistic, the mean is about J0 * a and the
variance is about J0^2 * a, where a is the decayed weight of that value. The ratio is then
J0. For ARP MitM, it also prints the clock strength of each jitter feature at rate 0.1
and 0.01 for the raw values and three relative transforms.

Usage:
    python scripts/analysis/jitter_clock.py <parquet_root>
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from foxtrack import relative

JITTER = ["f74", "f75", "f76", "f77", "f78", "f79"]
LATE_FRAC = 0.15  # the same label as the clock test (supervised.build_clock_sample)


def benign(parquet_root: Path, name: str, cols: list[str]) -> pd.DataFrame:
    df = pd.read_parquet(parquet_root / "features" / f"attack={name}", columns=["idx", "label"] + cols)
    df = df.sort_values("idx").reset_index(drop=True)
    return df.iloc[: int(df.index[df["label"] == 1][0])]


def start_and_end(parquet_root: Path) -> pd.DataFrame:
    rows = []
    for path in sorted((parquet_root / "features").glob("attack=*")):
        name = path.name.split("=", 1)[1]
        b = benign(parquet_root, name, ["f76", "f77", "f78", "f79"])
        n = len(b) // 10
        early, late = b.iloc[n:2 * n].median(), b.iloc[-n:].median()
        rows.append({
            "attack": name,
            **{f"{c}_early_over_late": early[c] / late[c] for c in ("f76", "f77", "f78", "f79")},
            "f79_over_f78_late": float((b["f79"].iloc[-n:] / b["f78"].iloc[-n:]).median()),
        })
    return pd.DataFrame(rows)


def clock_strength_arp(parquet_root: Path, window: int = relative.DEFAULT_WINDOW,
                       gap: int = relative.DEFAULT_GAP) -> pd.DataFrame:
    x = benign(parquet_root, "arp_mitm", JITTER)[JITTER]
    y = (np.arange(len(x)) >= int(len(x) * (1 - LATE_FRAC))).astype(int)
    variants = {
        "raw": x,
        "relative (notebook 06)": relative.relative_frame(x, window, gap),
        "relative, no floor": relative.relative_frame(x, window, gap, floor_frac=0.0),
        "log, then relative": relative.relative_frame(np.log(x.clip(lower=1e-30)), window, gap),
    }
    out = {}
    keep = window + gap
    for name, v in variants.items():
        auc = [roc_auc_score(y[keep:], v[c].to_numpy()[keep:]) for c in JITTER]
        out[name] = [max(a, 1 - a) for a in auc]
    return pd.DataFrame(out, index=JITTER)


def main(argv: list[str]) -> None:
    root = Path(argv[0])
    pd.set_option("display.width", 200)
    print("Change from the second tenth to the last tenth of the benign period (median, early / late):")
    print(start_and_end(root).to_string(index=False, float_format=lambda v: f"{v:.3g}"))
    print("\nClock strength of single features in ARP MitM (early 85% against late 15% of the benign period):")
    print(clock_strength_arp(root).round(3).to_string())


if __name__ == "__main__":
    main(sys.argv[1:])
