"""The NumPy flow GBT, capture scoring, and the PCAP upload endpoint."""

import glob
import json
import struct
import tempfile
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

from foxtrack.api.app import create_app
from foxtrack.flow_extract import feature_names, load_feature_schema
from foxtrack.flow_serving import FlowGbtModel, score_capture

REPO = Path(__file__).resolve().parents[1]
PACKET_COUNT = feature_names().index("packet_count")


def leaf(value):
    return {"feature": [-1], "threshold": [0.0], "left": [-1], "right": [-1], "value": [value]}


def model_data(threshold=0.5):
    """Two trees. Tree 1: packet_count <= 2.5 gives -1, else +1. Tree 2: a constant 0.25."""
    split = {"feature": [PACKET_COUNT, -1, -1], "threshold": [2.5, 0.0, 0.0], "left": [1, -1, -1],
             "right": [2, -1, -1], "value": [0.0, -1.0, 1.0]}
    return {"model_type": "flow_gbt_numpy", "schema_version": load_feature_schema()["version"],
            "feature_schema_hash": "test", "feature_names": feature_names(), "threshold": threshold,
            "target_validation_fpr": 0.001, "tree_weights": [1.0, 0.1], "trees": [split, leaf(0.25)],
            "metrics": {"split_rows": {"train": 1, "validation": 1, "test": 1},
                        "validation_metrics": {}, "test_metrics": {"roc_auc": 0.9}}}


def test_margin_and_probability_follow_spark_gbt():
    model = FlowGbtModel(model_data())
    x = np.zeros((3, len(feature_names())))
    x[:, PACKET_COUNT] = [1, 2.5, 3]
    margin = model.margin(x)
    np.testing.assert_allclose(margin, [-1 + 0.025, -1 + 0.025, 1 + 0.025])  # equal to the threshold goes left
    np.testing.assert_allclose(model.score(x), 1 / (1 + np.exp(-2 * margin)))


def test_model_rejects_other_features():
    data = model_data()
    data["feature_names"] = data["feature_names"][:-1]
    with pytest.raises(ValueError, match="features"):
        FlowGbtModel(data)


def test_model_in_the_repository_loads():
    model = FlowGbtModel.load(REPO / "models" / "flow_gbt" / "flow_gbt.json")
    assert len(model.trees) == len(model.weights) == 30
    assert 0 < model.threshold < 1
    assert len(model.data["test_by_recording"]) == 9
    scores = model.score(np.zeros((2, len(feature_names()))))
    assert ((scores > 0) & (scores < 1)).all()


def udp(src, dst, sport, dport, payload=b"x"):
    body = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = b"\x45\x00" + struct.pack("!H", 20 + len(body)) + b"\x00\x00\x00\x00\x40\x11\x00\x00" + bytes(src) + bytes(dst)
    return bytes.fromhex("00112233445566778899aabb0800") + ip + body


def write_capture(path):
    """Flow A: 1 packet at t=1 s. Flow B: 3 packets at t=2, 3, 4 s (its third snapshot gives an alert)."""
    packets = [(1, udp((10, 0, 0, 1), (10, 0, 0, 9), 1000, 53)),
               (2, udp((10, 0, 0, 2), (10, 0, 0, 9), 2000, 80)),
               (3, udp((10, 0, 0, 9), (10, 0, 0, 2), 80, 2000)),
               (4, udp((10, 0, 0, 2), (10, 0, 0, 9), 2000, 80))]
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    path.write_bytes(header + b"".join(struct.pack("<IIII", t, 0, len(p), len(p)) + p for t, p in packets))
    return path


def test_score_capture_summary(tmp_path):
    pcap = write_capture(tmp_path / "c.pcap")
    labels = tmp_path / "labels.csv"
    labels.write_text("0\n0\n1\n1\n", encoding="utf-8")
    result = score_capture(pcap, FlowGbtModel(model_data()), labels)
    assert result["packets"] == 4 and result["flows"] == 2
    assert result["snapshots"] == 3  # A at packet 1; B at packets 1 and 3
    assert result["alerts"] == 1 and result["flows_with_alert"] == 1
    assert result["first_alert_s"] == 3.0  # B's third packet at 4 s; the first snapshot is at 1 s
    assert result["alerts_after_first"] == 0 and result["first_sustained_alert_s"] is None
    top = result["top_flows"][0]
    assert top["flow"] == "10.0.0.2:2000 -> 10.0.0.9:80 UDP" and top["alerts"] == 1 and top["packets"] == 3
    L = result["labels"]
    assert L["malicious_snapshots"] == 1 and L["recall"] == 1.0 and L["false_alarms"] == 0
    assert L["first_malicious_s"] == 3.0 and L["delay_s"] == 0.0
    tl = result["timeline"]
    assert sum(tl["snapshots"]) == 3 and sum(tl["alerts"]) == 1 and sum(tl["malicious"]) == 1


@pytest.fixture()
def upload_client(tmp_path, monkeypatch):
    monkeypatch.setenv("FOXTRACK_MAX_UPLOAD_MB", "0.01")
    path = tmp_path / "flow_gbt.json"
    path.write_text(json.dumps(model_data()))
    app = create_app(tmp_path / "models", tmp_path / "demo", tmp_path / "results.csv",
                     flow_gbt_dir=tmp_path / "no-training-output", flow_model_path=path)
    return TestClient(app)


def uploads_left():
    return glob.glob(str(Path(tempfile.gettempdir()) / "foxtrack-upload-*"))


def test_upload_scores_a_capture_and_deletes_it(upload_client, tmp_path):
    before = set(uploads_left())
    pcap = write_capture(tmp_path / "c.pcap").read_bytes()
    res = upload_client.post("/api/flow-gbt/score", files={"pcap": ("c.pcap", pcap)})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["file"] == "c.pcap" and body["alerts"] == 1 and body["labelled"] is False and "labels" not in body
    with_labels = upload_client.post("/api/flow-gbt/score",
                                     files={"pcap": ("c.pcap", pcap), "labels": ("l.csv", b"0\n0\n1\n1\n")})
    assert with_labels.json()["labels"]["recall"] == 1.0
    assert set(uploads_left()) == before


def test_upload_rejects_bad_and_large_files(upload_client):
    assert upload_client.post("/api/flow-gbt/score", files={"pcap": ("x.pcap", b"not a capture")}).status_code == 422
    assert upload_client.post("/api/flow-gbt/score", files={"pcap": ("x.pcap", b"")}).status_code == 422
    big = upload_client.post("/api/flow-gbt/score", files={"pcap": ("x.pcap", bytes(20_000))})
    assert big.status_code == 413


def test_results_come_from_the_model_file_and_offer_upload(upload_client):
    body = upload_client.get("/api/flow-gbt/results").json()
    assert body["upload_available"] is True and body["test_metrics"]["roc_auc"] == 0.9


def test_no_model_file_means_no_upload(tmp_path):
    app = create_app(tmp_path / "models", tmp_path / "demo", tmp_path / "results.csv",
                     flow_gbt_dir=tmp_path / "none", flow_model_path=tmp_path / "none.json")
    client = TestClient(app)
    assert client.get("/api/flow-gbt/results").status_code == 404
    assert client.post("/api/flow-gbt/score", files={"pcap": ("c.pcap", b"x")}).status_code == 404


@pytest.mark.parametrize("metadata_name", ["part-00000", "part-00000-1234-c000.txt"])  # Spark 3 and Spark 4
def test_export_reads_a_saved_spark_gbt(tmp_path, metadata_name):
    import pandas as pd

    from foxtrack.flow_serving import export_spark_gbt

    stage = tmp_path / "spark_model" / "stages" / "1_GBTClassifier_abc"
    for d in ("metadata", "data", "treesMetadata"):
        (stage / d).mkdir(parents=True)
    (stage / "metadata" / metadata_name).write_text(json.dumps({"paramMap": {}, "defaultParamMap": {"lossType": "logistic"}}))
    (stage / "metadata" / ".part-00000.crc").write_text("x")

    def node(i, prediction, left=-1, right=-1, feature=0, threshold=0.0):
        return {"treeID": 0, "nodeData": {"id": i, "prediction": prediction, "leftChild": left, "rightChild": right,
                                          "split": {"featureIndex": feature, "leftCategoriesOrThreshold": [threshold],
                                                    "numCategories": -1}}}
    nodes = [node(0, 0.0, 1, 2, PACKET_COUNT, 2.5), node(1, -1.0), node(2, 1.0)]
    pd.DataFrame(nodes).to_parquet(stage / "data" / "part-00000.parquet")
    pd.DataFrame({"treeID": [0], "metadata": ["{}"], "weights": [1.0]}).to_parquet(stage / "treesMetadata" / "p.parquet")
    (tmp_path / "metadata.json").write_text(json.dumps({
        "schema_version": load_feature_schema()["version"], "feature_schema_hash": "h", "feature_names": feature_names(),
        "threshold": 0.5, "target_validation_fpr": 0.001, "split_rows": {}, "validation_metrics": {}, "test_metrics": {}}))

    model = FlowGbtModel(export_spark_gbt(tmp_path))
    x = np.zeros((2, len(feature_names())))
    x[:, PACKET_COUNT] = [1, 3]
    np.testing.assert_allclose(model.margin(x), [-1.0, 1.0])
    assert (tmp_path / "flow_gbt.json").exists()


def test_an_isolated_first_alert_is_not_sustained():
    from foxtrack.flow_serving import alert_onsets

    # One false alarm at 0.04 s, then the attack from 2,629 s (as in the OS Scan capture).
    out = alert_onsets(np.r_[0.04, 2629 + np.arange(50) * 0.1])
    assert out == {"first_alert_s": 0.04, "alerts_after_first": 0, "first_sustained_alert_s": 2629.0}
    assert alert_onsets(np.array([3.0, 1.0, 2.0]))["first_sustained_alert_s"] is None  # too few alerts
    assert alert_onsets(np.array([]))["first_alert_s"] is None


def test_bad_file_message_says_what_is_wrong(upload_client):
    res = upload_client.post("/api/flow-gbt/score", files={"pcap": ("x.pcap", b"not a capture")})
    assert res.status_code == 422 and res.json()["detail"].startswith("Not a readable PCAP or PCAPNG file")


def test_label_mismatch_message_names_the_files_not_server_paths(upload_client, tmp_path):
    pcap = write_capture(tmp_path / "c.pcap").read_bytes()
    res = upload_client.post("/api/flow-gbt/score", files={"pcap": ("c.pcap", pcap), "labels": ("l.csv", b"0\n1\n")})
    detail = res.json()["detail"]
    assert res.status_code == 422 and detail.startswith("The label file 'l.csv' does not fit the capture")
    assert "foxtrack-upload" not in detail and "/tmp" not in detail and "capture.pcap" not in detail
    bad_labels = upload_client.post("/api/flow-gbt/score", files={"pcap": ("c.pcap", pcap), "labels": ("l.csv", b"0\n7\n0\n0\n")})
    assert bad_labels.json()["detail"].startswith("The label file 'l.csv' does not fit the capture")
    assert "foxtrack-upload" not in bad_labels.json()["detail"]
