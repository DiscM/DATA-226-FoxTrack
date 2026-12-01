"""The flow GBT in NumPy: export from the saved Spark model, and score with no Spark.

`foxtrack.flow train` saves a Spark pipeline (VectorAssembler and GBTClassifier).
The service must not need Java, so `export_spark_gbt` reads the saved trees
(Parquet node tables) with pandas and writes one JSON file. `FlowGbtModel`
scores flow snapshots with NumPy and gives the same probability as Spark.

Spark GBT with logistic loss:
    margin = sum over trees of (tree weight * leaf value)
    probability of class 1 = 1 / (1 + exp(-2 * margin))
A continuous split sends a row to the left child when feature <= threshold.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from foxtrack.flow_extract import feature_names, load_feature_schema

MODEL_FILE = "flow_gbt.json"


def _tree_arrays(nodes: list[dict]) -> dict:
    """Node table of one tree to flat arrays (index = node id)."""
    size = max(n["id"] for n in nodes) + 1
    feature = np.full(size, -1, dtype=np.int64)
    threshold = np.zeros(size)
    left = np.full(size, -1, dtype=np.int64)
    right = np.full(size, -1, dtype=np.int64)
    value = np.zeros(size)
    for n in nodes:
        i = n["id"]
        value[i] = n["prediction"]
        if n["leftChild"] >= 0:
            split = n["split"]
            if split["numCategories"] != -1:
                raise ValueError("Categorical splits are not supported")
            feature[i] = split["featureIndex"]
            threshold[i] = float(split["leftCategoriesOrThreshold"][0])
            left[i], right[i] = n["leftChild"], n["rightChild"]
    return {"feature": feature.tolist(), "threshold": threshold.tolist(), "left": left.tolist(),
            "right": right.tolist(), "value": value.tolist()}


def export_spark_gbt(model_dir: str | Path, out_path: str | Path | None = None) -> dict:
    """Read the Spark GBT in <model_dir>/spark_model and metadata.json. Write flow_gbt.json."""
    import pandas as pd

    model_dir = Path(model_dir)
    stages = sorted((model_dir / "spark_model" / "stages").glob("*GBTClassifier*"))
    if len(stages) != 1:
        raise FileNotFoundError(f"No GBTClassifier stage in {model_dir / 'spark_model'}")
    stage = stages[0]
    # Spark 3 writes metadata/part-00000; Spark 4 writes metadata/part-00000-<id>-c000.txt.
    parts = sorted(p for p in (stage / "metadata").glob("part-*") if not p.name.endswith(".crc"))
    if not parts:
        raise FileNotFoundError(f"No metadata file in {stage / 'metadata'}")
    params = json.loads(parts[0].read_text().splitlines()[0])
    loss = params.get("paramMap", {}).get("lossType", params.get("defaultParamMap", {}).get("lossType"))
    if loss != "logistic":
        raise ValueError(f"Only logistic loss is supported, not {loss}")
    nodes = pd.read_parquet(stage / "data")
    weights = pd.read_parquet(stage / "treesMetadata").sort_values("treeID")
    trees = []
    for tree_id in weights["treeID"]:
        rows = [dict(r) for r in nodes.loc[nodes["treeID"] == tree_id, "nodeData"]]
        trees.append(_tree_arrays(rows))
    metadata = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))
    names = feature_names()
    if metadata.get("feature_names") != names:
        raise ValueError("The model features do not match the flow feature schema")
    model = {
        "model_type": "flow_gbt_numpy",
        "schema_version": metadata["schema_version"],
        "feature_schema_hash": metadata["feature_schema_hash"],
        "feature_names": names,
        "threshold": metadata["threshold"],
        "target_validation_fpr": metadata["target_validation_fpr"],
        "tree_weights": weights["weights"].astype(float).tolist(),
        "trees": trees,
        "metrics": {k: metadata[k] for k in ("split_rows", "validation_metrics", "test_metrics") if k in metadata},
        "mlflow_run_id": metadata.get("mlflow_run_id"),
    }
    out_path = Path(out_path) if out_path else model_dir / MODEL_FILE
    out_path.write_text(json.dumps(model), encoding="utf-8")
    return model


class FlowGbtModel:
    def __init__(self, data: dict):
        if data.get("model_type") != "flow_gbt_numpy":
            raise ValueError("Not a flow GBT model file")
        if data["feature_names"] != feature_names() or data["schema_version"] != load_feature_schema()["version"]:
            raise ValueError("The model features do not match the flow feature schema of this code")
        self.data = data
        self.feature_names = data["feature_names"]
        self.threshold = float(data["threshold"])
        self.weights = np.asarray(data["tree_weights"], dtype=np.float64)
        self.trees = [{k: np.asarray(v) for k, v in t.items()} for t in data["trees"]]

    @classmethod
    def load(cls, path: str | Path) -> "FlowGbtModel":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def margin(self, x: np.ndarray) -> np.ndarray:
        x = np.asarray(x, dtype=np.float64)
        if x.ndim != 2 or x.shape[1] != len(self.feature_names):
            raise ValueError(f"Each row must have {len(self.feature_names)} features")
        total = np.zeros(len(x))
        rows = np.arange(len(x))
        for weight, t in zip(self.weights, self.trees):
            node = np.zeros(len(x), dtype=np.int64)
            while True:
                inner = t["feature"][node] >= 0
                if not inner.any():
                    break
                i = rows[inner]
                n = node[inner]
                go_left = x[i, t["feature"][n]] <= t["threshold"][n]
                node[inner] = np.where(go_left, t["left"][n], t["right"][n])
            total += weight * t["value"][node]
        return total

    def score(self, x: np.ndarray) -> np.ndarray:
        """Probability that each snapshot is malicious (the Spark 'probability' column)."""
        return 1.0 / (1.0 + np.exp(-2.0 * self.margin(x)))


SUSTAINED_WINDOW_S = 60.0   # seconds after an alert in which more alerts are counted
SUSTAINED_ALERTS = 10       # alerts in that window (the first one included) for "sustained"


def alert_onsets(alert_times: np.ndarray, window: float = SUSTAINED_WINDOW_S, count: int = SUSTAINED_ALERTS) -> dict:
    """First alert, the alerts soon after it, and the first sustained alert.

    The first alert alone can be an isolated false alarm. The first sustained alert is the
    first alert with at least ``count`` alerts (itself included) in the next ``window`` seconds.
    """
    t = np.sort(np.asarray(alert_times, dtype=np.float64))
    if t.size == 0:
        return {"first_alert_s": None, "alerts_after_first": 0, "first_sustained_alert_s": None}
    in_window = np.searchsorted(t, t + window, side="right") - np.arange(t.size)
    sustained = np.flatnonzero(in_window >= count)
    return {
        "first_alert_s": round(float(t[0]), 3),
        "alerts_after_first": int(in_window[0] - 1),
        "first_sustained_alert_s": round(float(t[sustained[0]]), 3) if sustained.size else None,
    }


def score_capture(pcap_path: str | Path, model: FlowGbtModel, labels_path: str | Path | None = None,
                  bins: int = 200, top: int = 15) -> dict:
    """Extract the flow snapshots of a capture, score them, and summarize for the dashboard.

    Times are seconds from the first snapshot of the capture. With a label file
    (one 0/1 label for each packet, as in the Kitsune dataset), the summary also
    has recall, false alarms, and the delay from the first malicious snapshot.
    """
    import pandas as pd

    from foxtrack.flow_extract import extract_pcap

    frame = extract_pcap(pcap_path, "upload", labels_path)
    scores = model.score(frame[model.feature_names].to_numpy())
    alert = scores >= model.threshold
    t0 = int(frame["timestamp_ns"].min())
    t = (frame["timestamp_ns"].to_numpy() - t0) / 1e9
    duration = float(t.max()) if len(t) else 0.0
    labelled = labels_path is not None
    malicious = frame["label_binary"].to_numpy() == 1 if labelled else None

    n_bins = max(1, min(bins, len(frame)))
    edges = np.linspace(0.0, max(duration, 1e-9), n_bins + 1)
    which = np.clip(np.searchsorted(edges, t, side="right") - 1, 0, n_bins - 1)
    counts = np.bincount(which, minlength=n_bins)
    alerts = np.bincount(which, weights=alert, minlength=n_bins)
    max_score = np.zeros(n_bins)
    np.maximum.at(max_score, which, scores)
    timeline = {"t": edges[:-1].round(6).tolist(), "width": float(edges[1] - edges[0]),
                "snapshots": counts.astype(int).tolist(), "alerts": alerts.astype(int).tolist(),
                "max_score": max_score.round(6).tolist()}
    if labelled:
        timeline["malicious"] = np.bincount(which, weights=malicious, minlength=n_bins).astype(int).tolist()

    df = pd.DataFrame({"flow_id": frame["flow_id"], "flow": frame.get("flow", frame["flow_id"]),
                       "score": scores, "alert": alert, "t": t, "packets": frame["n_pkts"]})
    df["alert_t"] = np.where(alert, t, np.inf)
    flows = df.groupby(["flow_id", "flow"], sort=False).agg(
        max_score=("score", "max"), snapshots=("score", "size"), alerts=("alert", "sum"),
        packets=("packets", "max"), first_seen=("t", "min"), first_alert=("alert_t", "min"),
    ).reset_index().sort_values(["max_score", "alerts"], ascending=False).head(top)
    top_flows = [{"flow": r.flow, "max_score": round(float(r.max_score), 6), "snapshots": int(r.snapshots),
                  "alerts": int(r.alerts), "packets": int(r.packets), "first_seen_s": round(float(r.first_seen), 3),
                  "first_alert_s": None if np.isinf(r.first_alert) else round(float(r.first_alert), 3)}
                 for r in flows.itertuples()]

    out = {
        "packets": int(frame.attrs.get("packets", 0)),
        "snapshots": int(len(frame)),
        "flows": int(frame["flow_id"].nunique()),
        "duration_s": round(duration, 3),
        "threshold": model.threshold,
        "alerts": int(alert.sum()),
        "flows_with_alert": int(df.loc[alert, "flow_id"].nunique()),
        **alert_onsets(t[alert]),
        "sustained_rule": {"window_s": SUSTAINED_WINDOW_S, "alerts": SUSTAINED_ALERTS},
        "labelled": labelled,
        "timeline": timeline,
        "top_flows": top_flows,
    }
    if labelled:
        benign = ~malicious
        first_mal = float(t[malicious].min()) if malicious.any() else None
        after = alert & (t >= first_mal) if first_mal is not None else np.zeros_like(alert)
        out["labels"] = {
            "malicious_snapshots": int(malicious.sum()),
            "recall": float(alert[malicious].mean()) if malicious.any() else None,
            "false_alarms": int((alert & benign).sum()),
            "false_positive_rate": float(alert[benign].mean()) if benign.any() else None,
            "first_malicious_s": round(first_mal, 3) if first_mal is not None else None,
            "false_alarms_before_attack": int((alert & benign & (t < first_mal)).sum()) if first_mal is not None
            else int((alert & benign).sum()),
            "delay_s": round(float(t[after].min()) - first_mal, 3) if after.any() else None,
        }
    return out
