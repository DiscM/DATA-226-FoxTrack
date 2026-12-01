"""Offline flow-snapshot extraction, Spark GBT training, and PCAP scoring."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

from foxtrack.flow_extract import (
    extract_pcap,
    feature_names,
    load_feature_schema,
)

SCHEMA_PATH = Path(__file__).with_name("flow_feature_schema.json")
EXPERIMENT = "flow_gbt"


def split_flows(dataset):
    """Assign whole flows to time-ordered, class-stratified data partitions."""
    from pyspark.sql import Window
    from pyspark.sql import functions as F

    flow_rows = dataset.groupBy("capture", "flow_id").agg(
        F.max("label_binary").alias("_flow_label"),
        F.min("timestamp_ns").alias("_first_timestamp"),
    )
    partition = Window.partitionBy("capture", "_flow_label")
    ordered = partition.orderBy("_first_timestamp", "flow_id")
    ranked = (
        flow_rows
        .withColumn("_rank", F.row_number().over(ordered))
        .withColumn("_count", F.count("*").over(partition))
    )
    train_end = (
        F.when(F.col("_count") < 3, F.lit(1))
        .otherwise(F.least(
            F.greatest(F.floor(F.col("_count") * F.lit(0.70)), F.lit(1)),
            F.col("_count") - 2,
        ))
    )
    validation_end = (
        F.when(F.col("_count") < 3, F.lit(1))
        .otherwise(F.least(
            F.greatest(F.floor(F.col("_count") * F.lit(0.85)), train_end + 1),
            F.col("_count") - 1,
        ))
    )
    assignments = ranked.withColumn(
        "split",
        F.when(F.col("_rank") <= train_end, "train")
        .when(F.col("_rank") <= validation_end, "validation")
        .otherwise("test"),
    ).select("capture", "flow_id", "split")
    return dataset.join(assignments, ["capture", "flow_id"], "inner")


def _threshold_for_fpr(scored, target_fpr: float) -> float:
    from pyspark.sql import Window
    from pyspark.sql import functions as F

    benign_count = scored.where(F.col("label_binary") == 0).count()
    if benign_count == 0:
        raise ValueError("validation split has no benign flow snapshots")
    counts = scored.groupBy("score").agg(
        F.sum(F.when(F.col("label_binary") == 0, 1).otherwise(0)).alias("false_positives")
    )
    cumulative = Window.orderBy(F.col("score").desc()).rowsBetween(
        Window.unboundedPreceding, Window.currentRow
    )
    allowed = counts.withColumn(
        "_false_positive_rate",
        F.sum("false_positives").over(cumulative) / F.lit(benign_count),
    ).where(F.col("_false_positive_rate") <= target_fpr)
    threshold = allowed.agg(F.min("score").alias("threshold")).first()["threshold"]
    if threshold is not None:
        return float(threshold)
    maximum = scored.agg(F.max("score").alias("score")).first()["score"]
    return math.nextafter(float(maximum), math.inf)


def _binary_metrics(scored, threshold: float) -> dict[str, float]:
    from pyspark.sql import functions as F

    counts = scored.agg(
        F.sum(F.when(F.col("label_binary") == 0, 1).otherwise(0)).alias("benign"),
        F.sum(F.when(F.col("label_binary") == 1, 1).otherwise(0)).alias("malicious"),
        F.sum(F.when((F.col("label_binary") == 0) & (F.col("score") >= threshold), 1).otherwise(0)).alias("fp"),
        F.sum(F.when((F.col("label_binary") == 1) & (F.col("score") >= threshold), 1).otherwise(0)).alias("tp"),
    ).first()
    benign, malicious = int(counts["benign"] or 0), int(counts["malicious"] or 0)
    fp, tp = int(counts["fp"] or 0), int(counts["tp"] or 0)
    return {
        "fpr": fp / benign if benign else 0.0,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / malicious if malicious else 0.0,
    }


def train_flow_model(
    spark,
    dataset_dir: str | Path,
    output_dir: str | Path,
    tracking_uri: str,
    target_fpr: float = 0.001,
    seed: int = 7,
) -> dict:
    """Train and track a Spark GBT using flow-isolated snapshots."""
    from pyspark.ml import Pipeline
    from pyspark.ml.classification import GBTClassifier
    from pyspark.ml.evaluation import BinaryClassificationEvaluator
    from pyspark.ml.feature import VectorAssembler
    from pyspark.sql import functions as F

    if not 0 < target_fpr < 1:
        raise ValueError("target_fpr must be between 0 and 1")
    dataset_dir = Path(dataset_dir)
    parquet_files = sorted(dataset_dir.glob("*.parquet"))
    if not parquet_files:
        raise FileNotFoundError(f"No flow Parquet files in {dataset_dir}")

    schema = load_feature_schema()
    features = feature_names(schema)
    dataset = spark.read.parquet(*[str(path) for path in parquet_files])
    required = set(features) | {"capture", "flow_id", "timestamp_ns", "label_binary"}
    missing = sorted(required.difference(dataset.columns))
    if missing:
        raise ValueError(f"Flow dataset is missing columns: {missing}")
    data = split_flows(dataset).cache()
    split_counts = {row["split"]: row["count"] for row in data.groupBy("split").count().collect()}
    if any(split_counts.get(name, 0) == 0 for name in ("train", "validation", "test")):
        raise ValueError(f"Flow split is empty: {split_counts}")

    training = data.where(F.col("split") == "train")
    class_counts = {int(row["label_binary"]): int(row["count"]) for row in
                    training.groupBy("label_binary").count().collect()}
    if set(class_counts) != {0, 1}:
        raise ValueError(f"Training split must contain both classes; got {class_counts}")
    total = sum(class_counts.values())
    training = training.withColumn(
        "class_weight",
        F.when(F.col("label_binary") == 0, F.lit(total / (2 * class_counts[0])))
        .otherwise(F.lit(total / (2 * class_counts[1]))),
    )

    pipeline = Pipeline(stages=[
        VectorAssembler(inputCols=features, outputCol="features", handleInvalid="error"),
        GBTClassifier(
            featuresCol="features",
            labelCol="label_binary",
            weightCol="class_weight",
            maxIter=30,
            maxDepth=5,
            stepSize=0.1,
            subsamplingRate=0.8,
            maxBins=64,
            seed=seed,
        ),
    ])
    model = pipeline.fit(training)

    from pyspark.ml.functions import vector_to_array

    scored = model.transform(data).select(
        "split",
        "capture",
        "flow_id",
        "snapshot_id",
        "checkpoint",
        "n_pkts",
        "label_binary",
        "rawPrediction",
        vector_to_array("probability")[1].alias("score"),
    ).cache()
    validation = scored.where(F.col("split") == "validation")
    threshold = _threshold_for_fpr(validation, target_fpr)
    test = scored.where(F.col("split") == "test")
    metrics = _binary_metrics(test, threshold)
    metrics["roc_auc"] = float(BinaryClassificationEvaluator(
        labelCol="label_binary", rawPredictionCol="rawPrediction", metricName="areaUnderROC"
    ).evaluate(scored.where(F.col("split") == "test")))
    metrics["pr_auc"] = float(BinaryClassificationEvaluator(
        labelCol="label_binary", rawPredictionCol="rawPrediction", metricName="areaUnderPR"
    ).evaluate(scored.where(F.col("split") == "test")))
    validation_metrics = _binary_metrics(validation, threshold)

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "spark_model"
    model.write().overwrite().save(str(model_path))
    metadata = {
        "model_type": "SparkGBTClassifier",
        "schema_version": schema["version"],
        "feature_schema_hash": hashlib.sha256(SCHEMA_PATH.read_bytes()).hexdigest(),
        "feature_names": features,
        "threshold": threshold,
        "target_validation_fpr": target_fpr,
        "seed": seed,
        "split_rows": split_counts,
        "validation_metrics": validation_metrics,
        "test_metrics": metrics,
    }
    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (output_dir / "flow_feature_schema.json").write_bytes(SCHEMA_PATH.read_bytes())

    import mlflow

    mlflow.set_tracking_uri(tracking_uri)
    mlflow.set_experiment(EXPERIMENT)
    with mlflow.start_run(run_name="flow_gbt"):
        mlflow.log_params({
            "model": "spark_gbt",
            "schema_version": schema["version"],
            "seed": seed,
            "target_fpr": target_fpr,
            "maxIter": 30,
            "maxDepth": 5,
            "weighting": "inverse class frequency",
        })
        mlflow.log_metrics({
            "threshold": threshold,
            "test_fpr": metrics["fpr"],
            "test_precision": metrics["precision"],
            "test_recall": metrics["recall"],
            "test_roc_auc": metrics["roc_auc"],
            "test_pr_auc": metrics["pr_auc"],
        })
        mlflow.log_artifacts(str(output_dir), artifact_path="flow_model")
        metadata["mlflow_run_id"] = mlflow.active_run().info.run_id

    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    scored.unpersist()
    data.unpersist()
    return metadata


def score_pcap(
    spark,
    pcap_path: str | Path,
    model_dir: str | Path,
    output_path: str | Path,
    labels_path: str | Path | None = None,
) -> None:
    """Score an offline PCAP and write one prediction row per flow snapshot."""
    from pyspark.ml import PipelineModel
    from pyspark.ml.functions import vector_to_array
    from pyspark.sql import functions as F

    metadata = json.loads((Path(model_dir) / "metadata.json").read_text(encoding="utf-8"))
    schema = load_feature_schema()
    schema_hash = hashlib.sha256(SCHEMA_PATH.read_bytes()).hexdigest()
    if metadata.get("schema_version") != schema["version"] or metadata.get("feature_schema_hash") != schema_hash:
        raise ValueError("Model feature schema version or hash does not match FoxTrack")
    rows = extract_pcap(pcap_path, Path(pcap_path).stem, labels_path)
    input_frame = spark.createDataFrame(rows)
    model = PipelineModel.load(str(Path(model_dir) / "spark_model"))
    predictions = model.transform(input_frame).select(
        "flow_id", "snapshot_id", "timestamp_ns", "checkpoint", "n_pkts",
        vector_to_array("probability")[1].alias("score"),
    ).withColumn("prediction", (F.col("score") >= F.lit(metadata["threshold"])).cast("int"))
    predictions.write.mode("overwrite").parquet(str(output_path))


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline flow-based FoxTrack model")
    commands = parser.add_subparsers(dest="command", required=True)

    extract = commands.add_parser("extract", help="Extract flow snapshots from a PCAP")
    extract.add_argument("--pcap", type=Path, required=True)
    extract.add_argument("--labels", type=Path)
    extract.add_argument("--attack", required=True)
    extract.add_argument("--output", type=Path, required=True)
    extract.add_argument("--tau", type=float, default=0.5)

    train = commands.add_parser("train", help="Train a flow-based Spark GBT model")
    train.add_argument("--dataset-dir", type=Path, required=True)
    train.add_argument("--output-dir", type=Path, required=True)
    train.add_argument("--tracking-uri", default="sqlite:///results/mlflow/flow_gbt/mlflow.db")
    train.add_argument("--target-fpr", type=float, default=0.001)
    train.add_argument("--seed", type=int, default=7)

    score = commands.add_parser("score", help="Score an offline PCAP with a trained model")
    score.add_argument("--pcap", type=Path, required=True)
    score.add_argument("--labels", type=Path)
    score.add_argument("--model-dir", type=Path, required=True)
    score.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "extract":
        frame = extract_pcap(args.pcap, args.attack, args.labels, args.tau)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        frame.to_parquet(args.output, index=False)
        print(json.dumps({
            "pcap": str(args.pcap),
            "snapshots": len(frame),
            "flows": int(frame["flow_id"].nunique()),
            "malicious_snapshots": int(frame["label_binary"].sum()),
            "output": str(args.output),
        }))
        return

    from foxtrack.etl import build_spark

    spark = build_spark("foxtrack-flow")
    try:
        if args.command == "train":
            args.output_dir.mkdir(parents=True, exist_ok=True)
            if args.tracking_uri.startswith("sqlite:///"):
                database_path = Path(args.tracking_uri[len("sqlite:///"):])
                database_path.parent.mkdir(parents=True, exist_ok=True)
            result = train_flow_model(
                spark, args.dataset_dir, args.output_dir, args.tracking_uri,
                target_fpr=args.target_fpr, seed=args.seed,
            )
            print(json.dumps(result, indent=2))
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            score_pcap(spark, args.pcap, args.model_dir, args.output, args.labels)
            print(json.dumps({"pcap": str(args.pcap), "output": str(args.output)}))
    finally:
        spark.stop()


if __name__ == "__main__":
    main()
