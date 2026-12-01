"""Sequential alert rules: CUSUM and the adaptive statistic."""

import numpy as np
import pytest

from foxtrack import metrics


def loop_cusum(x, ref, cap=None):
    c, out = 0.0, []
    for v in x:
        v = min(v, cap) if cap is not None else v
        c = max(0.0, c + v - ref)
        out.append(c)
    return np.array(out)


@pytest.mark.parametrize("cap", [None, 2.0])
def test_cusum_equals_the_recursion(cap):
    x = np.random.default_rng(0).normal(size=2000) * 2
    np.testing.assert_allclose(metrics.cusum(x, 0.5, cap), loop_cusum(x, 0.5, cap), atol=1e-9)


def test_cusum_uses_only_past_values():
    x = np.random.default_rng(1).normal(size=500)
    a = metrics.cusum(x)
    y = x.copy()
    y[300:] += 50
    np.testing.assert_array_equal(metrics.cusum(y)[:300], a[:300])


def test_cusum_finds_a_small_shift_that_a_threshold_misses():
    rng = np.random.default_rng(2)
    n, onset = 60_000, 50_000
    scores = np.expm1(np.abs(rng.normal(size=n)) * 0.3)
    scores[onset:] = np.expm1(np.log1p(scores[onset:]) + 0.25)  # a small, continuous rise
    calib, test = scores[:20_000], scores[20_000:]
    labels = (np.arange(test.size) >= onset - 20_000).astype(np.int8)
    rows = metrics.evaluate_grid(calib, test, labels, onset - 20_000, (1e-4,), ((1, 1),), (1,),
                                 [metrics.cusum_rule(2.0)])
    by_rule = {r["alert_rule"]: r for r in rows}
    plain, cusum = by_rule["threshold"], by_rule["cusum 2"]
    assert cusum["delay_credible"]
    assert cusum["delay_packets"] < 200
    assert not plain["delay_credible"] or plain["delay_packets"] > cusum["delay_packets"]


def test_adaptive_values_remove_slow_drift_and_keep_a_step():
    rng = np.random.default_rng(3)
    n = 40_000
    x = rng.normal(size=n) + np.linspace(0, 4, n)  # drift of 4 standard deviations
    x[30_000:] += 5
    z = metrics.adaptive_values(x, window=5_000, gap=1_000, min_periods=1_000)
    # The baseline is about gap + window / 2 = 3,500 packets old: 0.35 standard deviations of drift.
    assert abs(np.median(z[10_000:29_000])) < 0.5
    assert np.median(x[25_000:29_000]) - np.median(x[2_000:6_000]) > 2  # the raw values drift
    assert np.median(z[30_000:31_000]) > 3
    assert (z[:2_000] == 0).all()  # no full baseline yet


def test_adaptive_values_use_only_packets_before_the_gap():
    x = np.random.default_rng(4).normal(size=10_000)
    a = metrics.adaptive_values(x, window=2_000, gap=500, min_periods=500)
    y = x.copy()
    y[5_000 - 500:5_000] += 100  # the gap before packet 5000
    b = metrics.adaptive_values(y, window=2_000, gap=500, min_periods=500)
    assert a[5_000] == b[5_000]
    np.testing.assert_array_equal(a[:4_500], b[:4_500])


def test_adaptive_rule_gives_fewer_false_alarms_when_benign_traffic_drifts():
    rng = np.random.default_rng(5)
    n, onset = 200_000, 180_000
    log_scores = np.abs(rng.normal(size=n)) * 0.3 + np.linspace(0, 1.0, n)  # benign drift
    log_scores[onset:] += 2.0
    scores = np.expm1(log_scores)
    calib, test = scores[:40_000], scores[40_000:]
    labels = (np.arange(test.size) >= onset - 40_000).astype(np.int8)
    rows = metrics.evaluate_grid(calib, test, labels, onset - 40_000, (1e-3,), ((1, 1),), (1,),
                                 [metrics.adaptive_rule(10_000, 2_000, 1_000)])
    by_rule = {r["alert_rule"]: r for r in rows}
    assert by_rule["threshold"]["false_alarms_before_attack"] > 10_000
    assert by_rule["adaptive"]["false_alarms_before_attack"] < 1_000
    assert by_rule["adaptive"]["delay_credible"]


def test_sequential_rows_have_the_usual_columns():
    rng = np.random.default_rng(6)
    scores = np.abs(rng.normal(size=30_000))
    labels = np.zeros(20_000, dtype=np.int8)
    labels[15_000:] = 1
    rows = metrics.evaluate_grid(scores[:10_000], scores[10_000:], labels, 15_000, (1e-2, 1e-3), ((1, 1),), (1,),
                                 [metrics.cusum_rule(), metrics.adaptive_rule(5_000, 1_000, 1_000),
                                  metrics.adaptive_cusum_rule(window=5_000, gap=1_000, min_periods=1_000)])
    names = [r["alert_rule"] for r in rows]
    assert names.count("cusum 2") == names.count("adaptive") == names.count("adaptive cusum 2") == 2
    plain = rows[0].keys()
    assert all(r.keys() == plain for r in rows)
    assert all(r["smooth_window"] == 0 for r in rows if r["alert_rule"] != "threshold")


def test_surprise_has_mean_one_for_a_heavy_tail():
    rng = np.random.default_rng(7)
    calib = rng.pareto(1.5, size=50_000)
    new = rng.pareto(1.5, size=50_000)
    x = metrics.surprise(calib, new)
    assert abs(x.mean() - 1) < 0.05
    assert x.max() <= np.log(50_001) + 1e-12


def test_cusum_rule_does_not_grow_in_heavy_tailed_normal_traffic():
    rng = np.random.default_rng(8)
    scores = rng.pareto(1.5, size=120_000)
    calib, test = scores[:40_000], scores[40_000:]
    _, stat = metrics.cusum_rule(2.0)[1](calib, test)
    assert stat.max() < 30
    assert (stat == 0).mean() > 0.5
