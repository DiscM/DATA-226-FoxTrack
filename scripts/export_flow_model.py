"""Export a trained flow GBT for the service, with test results for each recording.

Usage:
    python scripts/export_flow_model.py <training_output_dir> <flow_parquet_dir> [models/flow_gbt]

<training_output_dir> is the output of `python -m foxtrack.flow train` (it has
spark_model/ and metadata.json). <flow_parquet_dir> has the extracted flow
snapshots that the model was trained on. The script:

1. writes the trees as NumPy JSON (`foxtrack.flow_serving.export_spark_gbt`);
2. divides the snapshots again with the same split as the training
   (`foxtrack.flow.split_flows`) and scores the test part with NumPy;
3. adds the test results of each recording to the JSON file and writes them to
   results/flow_gbt_test_by_recording.csv.

Step 2 needs Spark (only for the split). The service does not.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from foxtrack.etl import build_spark  # noqa: E402
from foxtrack.flow import split_flows  # noqa: E402
from foxtrack.flow_serving import MODEL_FILE, FlowGbtModel, export_spark_gbt  # noqa: E402


def test_by_recording(model: FlowGbtModel, parquet_dir: Path) -> pd.DataFrame:
    spark = build_spark("foxtrack-flow-export")
    try:
        files = sorted(str(p) for p in parquet_dir.glob("*.parquet"))
        cols = model.feature_names + ["capture", "label_binary", "split"]
        df = split_flows(spark.read.parquet(*files)).where("split = 'test'").select(*cols).toPandas()
    finally:
        spark.stop()
    df["score"] = model.score(df[model.feature_names].to_numpy())
    df["alert"] = df["score"] >= model.threshold
    rows = []
    for capture, g in df.groupby("capture"):
        benign, malicious = g[g["label_binary"] == 0], g[g["label_binary"] == 1]
        rows.append({
            "recording": capture,
            "test_snapshots": len(g),
            "malicious_snapshots": len(malicious),
            "recall": float(malicious["alert"].mean()) if len(malicious) else None,
            "false_positive_rate": float(benign["alert"].mean()) if len(benign) else None,
            "false_alarms": int(benign["alert"].sum()),
            "roc_auc": float(roc_auc_score(g["label_binary"], g["score"])) if 0 < len(malicious) < len(g) else None,
        })
    return pd.DataFrame(rows)


def main(argv: list[str]) -> None:
    train_dir, parquet_dir = Path(argv[0]), Path(argv[1])
    out_dir = Path(argv[2]) if len(argv) > 2 else REPO / "models" / "flow_gbt"
    data = export_spark_gbt(train_dir)
    model = FlowGbtModel(data)
    table = test_by_recording(model, parquet_dir)
    data["test_by_recording"] = json.loads(table.to_json(orient="records"))
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / MODEL_FILE).write_text(json.dumps(data), encoding="utf-8")
    shutil.copy(train_dir / "metadata.json", out_dir / "metadata.json")
    table.to_csv(REPO / "results" / "flow_gbt_test_by_recording.csv", index=False)
    print(table.round(4).to_string(index=False))
    print("Wrote", out_dir / MODEL_FILE)


if __name__ == "__main__":
    np.seterr(over="ignore")
    main(sys.argv[1:])
