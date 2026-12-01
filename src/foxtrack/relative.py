"""Relative features: each feature compared with the recent traffic before it.

The 115 Kitsune features are running statistics. Some of them change slowly
during a recording, and in each recording the attack comes late. A model can
thus learn the position in the recording (a clock) and not the attack
(notebook 04).

This module removes the slow change. For each packet i and each feature x:

    baseline = packets [i - gap - window, i - gap)
    z = (x_i - mean(baseline)) / scale(baseline)

A slow change is in the baseline too, so z stays near 0. A sudden change, for
example an attack start, gives a large z. The gap keeps the newest packets out
of the baseline: during the first ``gap`` packets of an attack, no attack
packet is in the baseline. After that the baseline starts to contain the
attack, and a long attack becomes less visible. This method thus suits early
detection, not the detection of each packet of a long attack.

The first ``window + gap`` packets of each recording have no full baseline.
They are removed.

Output layout (the same as notebook 01, so all other code can read it):
    <out>/features/attack=<name>/part-00000.parquet   idx, label, f0 .. f114
    <out>/summary.json                                rows, attack start, settings
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

DEFAULT_WINDOW = 50_000
DEFAULT_GAP = 20_000


def _feature_names(columns) -> list[str]:
    return sorted((c for c in columns if c[0] == "f" and c[1:].isdigit()), key=lambda c: int(c[1:]))


def relative_frame(
    features: pd.DataFrame,
    window: int = DEFAULT_WINDOW,
    gap: int = DEFAULT_GAP,
    floor_frac: float = 0.01,
    clip: float = 50.0,
    chunk: int = 16,
) -> pd.DataFrame:
    """Relative value of each feature. The rows must be in packet order.

    The scale is the standard deviation of the baseline, but not less than
    ``floor_frac`` times the standard deviation of the first ``window`` rows
    (plus 1e-6). Without this floor, a feature that is constant in the baseline
    gives an infinite value. The result is clipped to [-clip, clip].

    The first ``window + gap`` rows are NaN. ``chunk`` columns are done at a
    time, to limit the memory.
    """
    if window < 2 or gap < 0:
        raise ValueError("window must be 2 or more, and gap must be 0 or more")
    if len(features) <= window + gap:
        raise ValueError(f"{len(features)} rows: not more than window + gap ({window + gap})")
    out = {}
    cols = list(features.columns)
    for start in range(0, len(cols), chunk):
        x = features[cols[start:start + chunk]].astype(np.float64)
        roll = x.rolling(window, min_periods=window)
        # The rolling value at row j uses rows (j - window, j]. A shift of
        # gap + 1 puts it on row j + gap + 1, so the baseline ends before the gap.
        mean = roll.mean().shift(gap + 1)
        std = roll.std(ddof=0).shift(gap + 1)
        floor = floor_frac * x.iloc[:window].std(ddof=0) + 1e-6
        scale = std.clip(lower=floor, axis=1)
        z = ((x - mean) / scale).clip(-clip, clip)
        for c in z.columns:
            out[c] = z[c].to_numpy(dtype=np.float32)
    return pd.DataFrame(out, index=features.index)


def relative_capture(df: pd.DataFrame, window: int = DEFAULT_WINDOW, gap: int = DEFAULT_GAP, **kwargs) -> pd.DataFrame:
    """One recording (idx, label, f0 ..) to relative features, without the warm-up rows."""
    df = df.sort_values("idx", kind="stable").reset_index(drop=True)
    idx = df["idx"].to_numpy()
    if len(idx) and not (np.diff(idx) == 1).all():
        raise ValueError("idx is not continuous. Relative features need all packets in order.")
    names = _feature_names(df.columns)
    rel = relative_frame(df[names], window, gap, **kwargs)
    keep = window + gap
    out = pd.concat([df[["idx", "label"]], rel], axis=1).iloc[keep:].reset_index(drop=True)
    out["idx"] = out["idx"].astype(np.int64)
    out["label"] = out["label"].astype(np.int8)
    return out


def write_relative_parquet(
    parquet_root: str | Path,
    out_root: str | Path,
    summary: list[dict],
    window: int = DEFAULT_WINDOW,
    gap: int = DEFAULT_GAP,
    **kwargs,
) -> list[dict]:
    """Write a relative copy of each recording. Returns the new summary.

    One recording is in memory at a time (pandas, not Spark): a rolling
    window needs all rows in order.
    """
    parquet_root, out_root = Path(parquet_root), Path(out_root)
    new_summary = []
    for row in summary:
        onset = row["first_attack_idx"]
        if onset is not None and window + gap >= onset:
            raise ValueError(f"{row['attack']}: window + gap ({window + gap}) is not before the attack start ({onset})")
        df = pd.read_parquet(parquet_root / "features" / f"attack={row['attack']}")
        rel = relative_capture(df, window, gap, **kwargs)
        del df
        target = out_root / "features" / f"attack={row['attack']}"
        target.mkdir(parents=True, exist_ok=True)
        for old in target.glob("*.parquet"):
            old.unlink()
        rel.to_parquet(target / "part-00000.parquet", index=False, row_group_size=500_000)
        new_summary.append({
            **row,
            "rows": int(len(rel)),
            "malicious": int(rel["label"].sum()),
            "first_idx": int(rel["idx"].iloc[0]),
            "relative": {"window": window, "gap": gap, "dropped_rows": window + gap, **kwargs},
        })
        del rel
    out_root.mkdir(parents=True, exist_ok=True)
    (out_root / "summary.json").write_text(json.dumps(new_summary, indent=2))
    return new_summary
