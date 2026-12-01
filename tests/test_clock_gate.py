"""End to end: raw features with a slow drift contain a clock; relative features do not."""

import json

import numpy as np
import pandas as pd
import pytest

from foxtrack import etl, relative, supervised
from foxtrack.split import load_summary

N_ROWS, ONSET, N_FEATURES, WINDOW, GAP = 4000, 3000, 6, 300, 100
NAMES = ["alpha", "beta", "gamma"]


@pytest.fixture(scope="module")
def spark():
    session = etl.build_spark("foxtrack-test-clock", driver_memory="1g")
    yield session
    session.stop()


@pytest.fixture(scope="module")
def roots(tmp_path_factory):
    raw = tmp_path_factory.mktemp("raw")
    summary = []
    for i, name in enumerate(NAMES):
        rng = np.random.default_rng(i)
        t = np.arange(N_ROWS)[:, None] / N_ROWS
        data = rng.normal(size=(N_ROWS, N_FEATURES)) + 4.0 * t  # the clock: a slow drift
        data[ONSET:, 0] += 6.0  # the attack
        df = pd.DataFrame(data.astype("float32"), columns=[f"f{j}" for j in range(N_FEATURES)])
        df.insert(0, "label", (np.arange(N_ROWS) >= ONSET).astype("int8"))
        df.insert(0, "idx", np.arange(N_ROWS, dtype="int64"))
        target = raw / "features" / f"attack={name}"
        target.mkdir(parents=True)
        df.to_parquet(target / "part-00000.parquet", index=False)
        summary.append({"attack": name, "rows": N_ROWS, "malicious": N_ROWS - ONSET, "first_attack_idx": ONSET})
    (raw / "summary.json").write_text(json.dumps(summary))
    rel = tmp_path_factory.mktemp("rel")
    relative.write_relative_parquet(raw, rel, summary, WINDOW, GAP)
    return raw, rel


def clock_table(spark, root):
    summary = load_summary(root)
    clock = supervised.assemble(supervised.build_clock_sample(spark, root, summary, n_per_class=2000)).cache()
    rows = [{"attack": r["attack"], "clock_roc_auc": supervised.clock_fold_auc(clock, r["attack"], maxIter=10, maxDepth=3)}
            for r in summary]
    return supervised.clock_gate(pd.DataFrame(rows))


def test_raw_features_fail_and_relative_features_pass_the_clock_gate(spark, roots):
    raw, rel = roots
    raw_gate = clock_table(spark, raw)
    rel_gate = clock_table(spark, rel)
    assert (raw_gate["clock_strength"] > 0.85).all()
    assert rel_gate["clock_free"].all()


def test_relative_clock_sample_is_balanced(spark, roots):
    _, rel = roots
    sample = supervised.build_clock_sample(spark, rel, load_summary(rel), n_per_class=100_000)
    counts = sample.groupBy("label").count().toPandas().set_index("label")["count"]
    late = ONSET - int(ONSET * 0.85)
    assert counts[1] == late * len(NAMES)
    assert counts[0] == (int(ONSET * 0.85) - WINDOW - GAP) * len(NAMES)
