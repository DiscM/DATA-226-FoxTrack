import json

import numpy as np
import pytest
from fastapi.testclient import TestClient

from foxtrack.api.app import create_app

N_FEATURES = 6


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """A service with no flow model and no training output."""
    root = tmp_path_factory.mktemp("service")
    app = create_app(flow_gbt_dir=root / "no-flow-model", flow_model_path=root / "no-flow-model.json")
    return TestClient(app)


def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok", "flow_model": False}


def test_dashboard_page(client):
    page = client.get("/")
    assert page.status_code == 200 and "FoxTrack" in page.text
    assert "Flow GBT" in page.text and "/api/flow-gbt/results" in page.text
    assert "No trained flow model is available yet." in page.text
    # A new upload must remove the error message of the upload before it.
    start = page.text.index("async function scoreUpload")
    assert '$("error").textContent = "";' in page.text[start:page.text.index("try {", start)]


def test_the_pca_baseline_is_not_in_the_service(client):
    page = client.get("/").text
    assert "PCA baseline" not in page and "/api/models" not in page and "/api/demo" not in page
    for path in ("/api/models", "/api/results", "/api/demo/mirai_botnet"):
        assert client.get(path).status_code == 404
    assert client.post("/api/predict", json={}).status_code == 404


def test_flow_gbt_default_folder_is_used_without_the_environment_variable(tmp_path, monkeypatch):
    import foxtrack.api.app as app_module

    monkeypatch.delenv("FOXTRACK_FLOW_GBT_DIR", raising=False)
    monkeypatch.setattr(app_module, "REPO", tmp_path)
    app = create_app()
    missing = TestClient(app).get("/api/flow-gbt/results")
    assert missing.status_code == 404 and "No trained flow GBT model" in missing.json()["detail"]

    flow_dir = tmp_path / "data" / "flow-model"
    flow_dir.mkdir(parents=True)
    (flow_dir / "metadata.json").write_text(json.dumps({
        "threshold": 0.5, "target_validation_fpr": 0.001, "split_rows": {"train": 1, "validation": 1, "test": 1},
        "validation_metrics": {}, "test_metrics": {"roc_auc": 0.9},
    }), encoding="utf-8")
    found = TestClient(app).get("/api/flow-gbt/results")
    assert found.status_code == 200 and found.json()["test_metrics"]["roc_auc"] == 0.9


def test_flow_gbt_results_are_optional_and_read_training_metadata(client, tmp_path, monkeypatch):
    assert client.get("/api/flow-gbt/results").status_code == 404

    flow_dir = tmp_path / "flow-model"
    flow_dir.mkdir()
    monkeypatch.setenv("FOXTRACK_FLOW_GBT_DIR", str(flow_dir))
    metadata = {
        "model_type": "SparkGBTClassifier",
        "schema_version": 2,
        "threshold": 0.75,
        "target_validation_fpr": 0.001,
        "split_rows": {"train": 120, "validation": 30, "test": 40},
        "validation_metrics": {"fpr": 0.001, "precision": 0.8, "recall": 0.7},
        "test_metrics": {"fpr": 0.002, "precision": 0.9, "recall": 0.8, "roc_auc": 0.95, "pr_auc": 0.93},
        "mlflow_run_id": "flow-run",
    }
    (flow_dir / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    app = create_app()
    response = TestClient(app).get("/api/flow-gbt/results")
    assert response.status_code == 200
    assert response.json()["test_metrics"] == metadata["test_metrics"]
    assert response.json()["split_rows"] == metadata["split_rows"]
    assert response.json()["mlflow_run_id"] == "flow-run"


# ---- PCA models from an MLflow record (library code, not used by the service) ----

@pytest.fixture(scope="module")
def mlflow_record(tmp_path_factory):
    """A small MLflow record with the layout of a Kaggle run: mlflow.db and mlruns/."""
    mlflow = pytest.importorskip("mlflow")
    root = tmp_path_factory.mktemp("mlflow_record")
    work = tmp_path_factory.mktemp("training_machine")   # the place of the files at training time
    rng = np.random.default_rng(3)

    def model_dict(name, threshold):
        q, _ = np.linalg.qr(rng.normal(size=(N_FEATURES, 2)))
        return {"name": name, "kind": "pca_reconstruction_error", "n_features": N_FEATURES, "k_components": 2,
                "mean": [0.0] * N_FEATURES, "std": [1.0] * N_FEATURES, "components": q.T.tolist(),
                "thresholds": [{"target_fpr": 1e-4, "alert_rule": "mean of 100", "smooth_window": 100, "k": 1, "n": 1,
                                "threshold": threshold}], "trained_on": {}}

    mlflow.set_tracking_uri(f"sqlite:///{work}/mlflow.db")
    mlflow.create_experiment("baseline_pca_onset", artifact_location=str(work / "mlruns" / "1"))
    mlflow.set_experiment("baseline_pca_onset")
    # Two runs for os_scan: the service must select the newer one (threshold 0.9).
    for name, threshold in (("os_scan", 0.1), ("mirai_botnet", 0.5), ("os_scan", 0.9)):
        path = work / f"{name}.json"
        path.write_text(json.dumps(model_dict(name, threshold)))
        with mlflow.start_run(run_name=name):
            mlflow.log_params({"attack": name, "k_components": 2})
            mlflow.log_artifact(str(path), artifact_path="model")
    with mlflow.start_run(run_name="no_model"):
        mlflow.log_param("note", "a run with no attack and no model")
    # Move the record to a different folder, as after a download from Kaggle.
    import shutil
    client = mlflow.tracking.MlflowClient(
        tracking_uri=mlflow.get_tracking_uri()
    )
    client._tracking_client.store.engine.dispose()
    shutil.copy(work / "mlflow.db", root / "mlflow.db")
    shutil.copytree(work / "mlruns", root / "mlruns")
    shutil.rmtree(work)
    return root


def test_models_from_mlflow_record(mlflow_record, tmp_path):
    from foxtrack.serving.mlflow_store import load_models
    before = (mlflow_record / "mlflow.db").read_bytes()
    models = load_models(mlflow_record)
    assert list(models) == ["mirai_botnet", "os_scan"]
    assert models["os_scan"].threshold("mean of 100", 1e-4) == 0.9   # the newer run
    assert models["os_scan"].source["type"] == "mlflow" and len(models["os_scan"].source["run_id"]) == 32
    assert models["os_scan"].source["params"]["attack"] == "os_scan"
    assert (mlflow_record / "mlflow.db").read_bytes() == before      # the record is not changed


def test_mlflow_record_errors(mlflow_record, tmp_path):
    from foxtrack.serving.mlflow_store import load_models
    with pytest.raises(FileNotFoundError, match="No MLflow database"):
        load_models(tmp_path)
    with pytest.raises(ValueError, match="no experiment"):
        load_models(mlflow_record, experiment="other")
    import shutil
    broken = tmp_path / "broken"; broken.mkdir()
    shutil.copy(mlflow_record / "mlflow.db", broken / "mlflow.db")
    with pytest.raises(FileNotFoundError, match="has no model file"):
        load_models(broken)
