"""Checks on the Flow GBT. Results go to results/flow_*.csv.

Input: one Parquet file of flow snapshots for each recording
(`python -m foxtrack.flow extract ... --output <flow_dir>/<recording>.parquet`).

    python scripts/flow_checks.py base  <flow_dir> <work_dir>   # no Spark
    python scripts/flow_checks.py clock <flow_dir> <work_dir>   # Spark
    python scripts/flow_checks.py loro  <flow_dir> <work_dir>   # Spark

base   Makes the same split as `foxtrack.flow.split_flows`, scores all snapshots with
       models/flow_gbt/flow_gbt.json, and counts the packets to the first alert for each
       attack flow in the test part. Writes <work_dir>/all_split.parquet (input of the
       other two parts) and flow_packets_to_alert.csv.
clock  Timing test. Normal snapshots before the attack; label 1 = the last 15% in time
       order. A GBT with the settings of the flow model trains on eight recordings and
       is tested on the ninth. Writes flow_clock_auc.csv.
loro   Leave one recording out. The flow GBT trains on the train part of eight recordings.
       The alert level comes from their validation part (false positive rate 0.001).
       The test is the full ninth recording. Writes flow_leave_one_out.csv.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from foxtrack import metrics  # noqa: E402
from foxtrack.flow_extract import feature_names  # noqa: E402
from foxtrack.flow_serving import FlowGbtModel  # noqa: E402

part, FLOW_DIR, OUT = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
OUT.mkdir(parents=True, exist_ok=True)
FEATURES = feature_names()


def load_all():
    frames = [pd.read_parquet(p) for p in sorted(FLOW_DIR.glob("*.parquet"))]
    return pd.concat(frames, ignore_index=True)


def add_split(data):
    flows = data.groupby(["capture", "flow_id"]).agg(label=("label_binary", "max"), first=("timestamp_ns", "min")).reset_index()
    flows = flows.sort_values(["capture", "label", "first", "flow_id"])
    flows["rank"] = flows.groupby(["capture", "label"]).cumcount() + 1
    flows["count"] = flows.groupby(["capture", "label"])["flow_id"].transform("size")
    c = flows["count"]
    train_end = np.where(c < 3, 1, np.minimum(np.maximum(np.floor(c * 0.70), 1), c - 2))
    val_end = np.where(c < 3, 1, np.minimum(np.maximum(np.floor(c * 0.85), train_end + 1), c - 1))
    flows["split"] = np.where(flows["rank"] <= train_end, "train", np.where(flows["rank"] <= val_end, "validation", "test"))
    return data.merge(flows[["capture", "flow_id", "split"]], on=["capture", "flow_id"])


if part == "base":
    data = add_split(load_all())
    model = FlowGbtModel.load(REPO / "models/flow_gbt/flow_gbt.json")
    data["score"] = model.score(data[FEATURES].to_numpy(dtype=np.float64))
    data["alert"] = data["score"] >= model.threshold
    print("rows", len(data), data["split"].value_counts().to_dict(), "threshold", model.threshold)
    data.to_parquet(OUT / "all_split.parquet", index=False)
    test = data[data["split"] == "test"]
    rows = []
    for cap, g in test.groupby("capture"):
        mal, ben = g[g.label_binary == 1], g[g.label_binary == 0]
        rows.append({"recording": cap, "test_snapshots": len(g), "malicious": len(mal),
                     "recall": mal.alert.mean() if len(mal) else np.nan, "fpr": ben.alert.mean() if len(ben) else np.nan})
    print(pd.DataFrame(rows).to_string())
    # Packets to the first alert, for each attack flow in the test part.
    rows = []
    for cap, g in test.groupby("capture"):
        flow_label = g.groupby("flow_id")["label_binary"].max()
        attack_flows = flow_label[flow_label == 1].index
        ga = g[g.flow_id.isin(attack_flows)].sort_values(["flow_id", "n_pkts"])
        first_alert = ga[ga.alert].groupby("flow_id")["n_pkts"].min()
        first_snap = ga.groupby("flow_id")["n_pkts"].min()
        benign_flows = flow_label[flow_label == 0].index
        gb = g[g.flow_id.isin(benign_flows)]
        rows.append({
            "recording": cap, "attack_flows": len(attack_flows), "attack_flows_alerted": int(len(first_alert)),
            "alert_at_first_snapshot": int((first_alert.reindex(first_snap.index) == first_snap).sum()),
            "alert_within_5_packets": int((first_alert <= 5).sum()),
            "median_packets_to_alert": float(first_alert.median()) if len(first_alert) else np.nan,
            "benign_flows": len(benign_flows), "benign_flows_alerted": int(gb.groupby("flow_id")["alert"].max().sum()) if len(gb) else 0,
        })
    out = pd.DataFrame(rows)
    out.to_csv(OUT / "flow_packets_to_alert.csv", index=False)
    print(out.to_string())
    tot = out[["attack_flows", "attack_flows_alerted", "alert_at_first_snapshot", "alert_within_5_packets", "benign_flows", "benign_flows_alerted"]].sum()
    print(tot.to_dict())

if part in ("clock", "loro"):
    from pyspark.ml import Pipeline
    from pyspark.ml.classification import GBTClassifier
    from pyspark.ml.feature import VectorAssembler
    from pyspark.ml.functions import vector_to_array
    from pyspark.sql import SparkSession
    from pyspark.sql import functions as F
    from sklearn.metrics import roc_auc_score

    spark = (SparkSession.builder.master("local[4]").appName("flow-checks")
             .config("spark.driver.memory", "9g").config("spark.sql.shuffle.partitions", "16")
             .config("spark.ui.enabled", "false").getOrCreate())
    spark.sparkContext.setLogLevel("ERROR")

    def pipeline(label):
        return Pipeline(stages=[
            VectorAssembler(inputCols=FEATURES, outputCol="features", handleInvalid="error"),
            GBTClassifier(featuresCol="features", labelCol=label, weightCol="class_weight", maxIter=30, maxDepth=5,
                          stepSize=0.1, subsamplingRate=0.8, maxBins=64, seed=7),
        ])

    def weighted(df, label):
        counts = {int(r[label]): int(r["count"]) for r in df.groupBy(label).count().collect()}
        total = sum(counts.values())
        return df.withColumn("class_weight", F.when(F.col(label) == 0, F.lit(total / (2 * counts[0]))).otherwise(F.lit(total / (2 * counts[1]))))

    data = pd.read_parquet(OUT / "all_split.parquet")
    captures = sorted(data.capture.unique())

if part == "clock":
    # Benign snapshots before the attack start. Label 1 = the last 15% of them in time order.
    rng = np.random.default_rng(7)
    parts = []
    for cap, g in data.groupby("capture"):
        onset = g.loc[g.label_binary == 1, "timestamp_ns"].min()
        b = g[(g.label_binary == 0) & (g.timestamp_ns < onset)].sort_values("timestamp_ns").reset_index(drop=True)
        cut = int(len(b) * 0.85)
        b["late"] = (np.arange(len(b)) >= cut).astype(int)
        for lab in (0, 1):
            p = b[b.late == lab]
            if len(p) > 50_000:
                p = p.iloc[rng.choice(len(p), 50_000, replace=False)]
            parts.append(p)
        print(cap, "benign before attack", len(b), "late", len(b) - cut, flush=True)
    sample = pd.concat(parts, ignore_index=True)[["capture", "late"] + FEATURES]
    sample.to_parquet(OUT / "clock_sample.parquet", index=False)
    sdf = spark.read.parquet(str(OUT / "clock_sample.parquet")).cache()
    rows = []
    for cap in captures:
        model = pipeline("late").fit(weighted(sdf.where(F.col("capture") != cap), "late"))
        held = model.transform(sdf.where(F.col("capture") == cap)).select("late", vector_to_array("probability")[1].alias("score")).toPandas()
        auc = float(roc_auc_score(held.late, held.score))
        gbt = model.stages[-1]
        top = sorted(zip(FEATURES, gbt.featureImportances.toArray()), key=lambda t: -t[1])[:5]
        rows.append({"recording": cap, "clock_roc_auc": auc, "clock_strength": max(auc, 1 - auc), "top_features": "; ".join(f"{n} {v:.2f}" for n, v in top)})
        print(rows[-1], flush=True)
    out = pd.DataFrame(rows)
    out["clock_free"] = out.clock_strength < 0.65
    out.to_csv(OUT / "flow_clock_auc.csv", index=False)
    print(out.to_string())

if part == "loro":
    sdf = spark.read.parquet(str(OUT / "all_split.parquet")).drop("score", "alert").cache()
    rows = []
    for cap in captures:
        others = sdf.where(F.col("capture") != cap)
        model = pipeline("label_binary").fit(weighted(others.where(F.col("split") == "train"), "label_binary"))
        cols = ["capture", "flow_id", "snapshot_id", "timestamp_ns", "n_pkts", "label_binary", vector_to_array("probability")[1].alias("score")]
        val = model.transform(others.where(F.col("split") == "validation")).select(*cols).toPandas()
        ben = np.sort(val.loc[val.label_binary == 0, "score"].to_numpy())[::-1]
        allowed = int(np.floor(len(ben) * 0.001))
        # Smallest score value with a false positive rate of at most 0.001 on the validation part.
        uniq = np.unique(ben)[::-1]
        threshold = np.nextafter(ben[0], np.inf)
        for u in uniq:
            if (ben >= u).sum() <= allowed:
                threshold = u
            else:
                break
        held = model.transform(sdf.where(F.col("capture") == cap)).select(*cols).toPandas().sort_values(["timestamp_ns", "snapshot_id"]).reset_index(drop=True)
        held.to_parquet(OUT / f"loro_{cap}.parquet", index=False)
        labels = held.label_binary.to_numpy()
        scores = held.score.to_numpy()
        onset = int(np.flatnonzero(labels == 1)[0])
        alerts = scores >= threshold
        mal, benm = labels == 1, labels == 0
        pre = np.arange(len(held)) < onset
        cut = int(onset * 0.85)
        row = {"recording": cap, "threshold": float(threshold), "snapshots": len(held), "malicious": int(mal.sum()),
               "roc_auc": float(roc_auc_score(labels, scores)), "recall": float(alerts[mal].mean()), "fpr": float(alerts[benm].mean()),
               "fpr_before_attack": float(alerts[pre].mean()), "alert_rate_first85_before": float(alerts[:cut].mean()),
               "alert_rate_last15_before": float(alerts[cut:onset].mean())}
        for k, n in ((1, 1), (3, 5)):
            ev = metrics.onset_evaluation(scores, labels, onset, float(threshold), k, n)
            tag = f"{k}of{n}"
            row[f"delay_snapshots_{tag}"] = ev["delay_packets"]
            if ev["delay_packets"] is not None:
                row[f"delay_seconds_{tag}"] = float((held.timestamp_ns[onset + ev["delay_packets"]] - held.timestamp_ns[onset]) / 1e9)
            row[f"false_alarm_events_{tag}"] = ev["false_alarm_events"]
            row[f"credible_{tag}"] = bool(ev["detection_credible"] and ev["delay_credible"])
            row[f"alert_lift_{tag}"] = ev.get("alert_lift")
            row[f"placebo_accepted_{tag}"] = metrics.placebo_credible_count(scores[:onset], float(threshold), k, n)
        rows.append(row)
        print(json.dumps(row), flush=True)
        pd.DataFrame(rows).to_csv(OUT / "flow_leave_one_out.csv", index=False)
    print(pd.DataFrame(rows).to_string())
