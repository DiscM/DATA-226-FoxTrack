"""Relative features remove slow change (a clock) and keep sudden change (an attack start)."""

import json

import numpy as np
import pandas as pd
import pytest

from foxtrack import relative

WINDOW, GAP = 200, 50


def drift_frame(n=3000, n_features=4, onset=None, seed=0):
    rng = np.random.default_rng(seed)
    t = np.arange(n)
    data = rng.normal(size=(n, n_features)) + 5.0 * t[:, None] / n  # slow drift in all features
    if onset is not None:
        data[onset:, 0] += 8.0  # sudden change
    return pd.DataFrame(data, columns=[f"f{i}" for i in range(n_features)])


def test_warm_up_rows_are_nan_and_the_rest_are_finite():
    rel = relative.relative_frame(drift_frame(), WINDOW, GAP)
    assert rel.iloc[: WINDOW + GAP].isna().all().all()
    assert np.isfinite(rel.iloc[WINDOW + GAP:].to_numpy()).all()


def test_slow_drift_is_removed():
    raw = drift_frame()
    rel = relative.relative_frame(raw, WINDOW, GAP).iloc[WINDOW + GAP:]
    t = np.arange(len(raw))[WINDOW + GAP:]
    raw_corr = np.corrcoef(t, raw["f1"].iloc[WINDOW + GAP:])[0, 1]
    rel_corr = np.corrcoef(t, rel["f1"])[0, 1]
    assert raw_corr > 0.6
    assert abs(rel_corr) < 0.1


def test_sudden_change_gives_large_values_during_the_gap():
    onset = 2000
    rel = relative.relative_frame(drift_frame(onset=onset), WINDOW, GAP)
    assert rel["f0"].iloc[onset:onset + GAP].mean() > 5
    assert abs(rel["f0"].iloc[onset - 300:onset].mean()) < 1
    assert abs(rel["f1"].iloc[onset:onset + GAP].mean()) < 1  # no change in f1


def test_baseline_does_not_use_the_gap():
    raw = drift_frame()
    before = relative.relative_frame(raw, WINDOW, GAP)
    i = 1500
    changed = raw.copy()
    changed.iloc[i - GAP:i, 0] += 100.0  # only the gap before packet i
    after = relative.relative_frame(changed, WINDOW, GAP)
    # The baseline of packet i is [i - GAP - WINDOW, i - GAP), so packet i and
    # all packets before the change have the same value.
    assert after["f0"].iloc[: i - GAP].equals(before["f0"].iloc[: i - GAP])
    assert after["f0"].iloc[i] == before["f0"].iloc[i]
    assert after["f0"].iloc[i + 1] != before["f0"].iloc[i + 1]


def test_constant_feature_is_finite():
    df = drift_frame()
    df["f2"] = 3.0
    df.loc[2000:, "f2"] = 4.0
    rel = relative.relative_frame(df, WINDOW, GAP).iloc[WINDOW + GAP:]
    assert np.isfinite(rel["f2"]).all()
    assert rel["f2"].abs().max() == 50.0  # the change is clipped
    assert (rel["f2"].iloc[: 2000 - WINDOW - GAP] == 0).all()


def test_chunks_give_the_same_result():
    df = drift_frame(n_features=7)
    a = relative.relative_frame(df, WINDOW, GAP, chunk=2)
    b = relative.relative_frame(df, WINDOW, GAP, chunk=100)
    pd.testing.assert_frame_equal(a, b)


def test_too_few_rows_is_an_error():
    with pytest.raises(ValueError):
        relative.relative_frame(drift_frame(n=200), WINDOW, GAP)


def test_capture_must_have_continuous_idx():
    df = drift_frame(n=1000)
    df.insert(0, "label", 0)
    df.insert(0, "idx", np.arange(1000))
    with pytest.raises(ValueError, match="continuous"):
        relative.relative_capture(df.drop(index=500), WINDOW, GAP)


def write_raw(root, names, n=3000, onset=2000):
    summary = []
    for i, name in enumerate(names):
        df = drift_frame(n=n, onset=onset, seed=i).astype("float32")
        df.insert(0, "label", (np.arange(n) >= onset).astype("int8"))
        df.insert(0, "idx", np.arange(n, dtype="int64"))
        target = root / "features" / f"attack={name}"
        target.mkdir(parents=True)
        # Two files in the wrong order, as Spark can write them.
        df.iloc[1500:].to_parquet(target / "part-00000.parquet", index=False)
        df.iloc[:1500].to_parquet(target / "part-00001.parquet", index=False)
        summary.append({"attack": name, "rows": n, "malicious": n - onset, "first_attack_idx": onset})
    (root / "summary.json").write_text(json.dumps(summary))
    return summary


def test_write_relative_parquet(tmp_path):
    summary = write_raw(tmp_path / "raw", ["alpha", "beta"])
    new = relative.write_relative_parquet(tmp_path / "raw", tmp_path / "rel", summary, WINDOW, GAP)
    assert json.loads((tmp_path / "rel" / "summary.json").read_text()) == new
    for row in new:
        df = pd.read_parquet(tmp_path / "rel" / "features" / f"attack={row['attack']}")
        assert len(df) == row["rows"] == 3000 - WINDOW - GAP
        assert df["idx"].iloc[0] == row["first_idx"] == WINDOW + GAP
        assert (np.diff(df["idx"]) == 1).all()
        assert row["malicious"] == 1000 and row["first_attack_idx"] == 2000
        assert df["label"].dtype == np.int8 and df["f0"].dtype == np.float32
        assert row["relative"]["window"] == WINDOW


def test_window_must_end_before_the_attack(tmp_path):
    summary = write_raw(tmp_path / "raw", ["alpha"], n=1000, onset=200)
    with pytest.raises(ValueError, match="attack start"):
        relative.write_relative_parquet(tmp_path / "raw", tmp_path / "rel", summary, WINDOW, GAP)
