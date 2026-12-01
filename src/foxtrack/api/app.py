"""FastAPI service for the FoxTrack detector.

Start it from the repository root:

    uvicorn foxtrack.api.app:app --app-dir src

Then open http://127.0.0.1:8000 for the dashboard, or /docs for the API.

The service scores uploaded PCAP files with the flow model (``foxtrack.flow``):
``POST /api/flow-gbt/score``. It loads ``models/flow_gbt/flow_gbt.json``, or the file in
``FOXTRACK_FLOW_MODEL``. The upload limit is ``FOXTRACK_MAX_UPLOAD_MB`` (default 1024).

Scoring uses NumPy only. Spark is necessary only for training.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse

REPO = Path(__file__).resolve().parents[3]
STATIC = Path(__file__).resolve().parent / "static"
UPLOAD_CHUNK = 1 << 20   # bytes read at a time from an uploaded file


def create_app(flow_gbt_dir: Path | str | None = None, flow_model_path: Path | str | None = None) -> FastAPI:
    # A training output folder is optional. Default: the output folder of the README command.
    flow_gbt_dir = flow_gbt_dir or os.environ.get("FOXTRACK_FLOW_GBT_DIR") or REPO / "data" / "flow-model"
    flow_gbt_dir = Path(flow_gbt_dir) if flow_gbt_dir is not None else None
    # The NumPy flow model for PCAP upload: a trained output folder first, then the copy in the repository.
    flow_model_path = Path(flow_model_path or os.environ.get("FOXTRACK_FLOW_MODEL") or (
        flow_gbt_dir / "flow_gbt.json" if (flow_gbt_dir / "flow_gbt.json").exists()
        else REPO / "models" / "flow_gbt" / "flow_gbt.json"))
    max_upload = int(float(os.environ.get("FOXTRACK_MAX_UPLOAD_MB", "1024")) * (1 << 20))
    flow_model = {}
    app = FastAPI(
        title="FoxTrack",
        version="1.0",
        description="Early attack detection on network traffic. The Flow GBT scores the flows of an uploaded capture.",
    )

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC / "index.html")

    @app.get("/api/health")
    def health():
        return {"status": "ok", "flow_model": flow_model_path.exists()}

    def get_flow_model():
        from foxtrack.flow_serving import FlowGbtModel

        if "model" not in flow_model:
            if not flow_model_path.exists():
                raise HTTPException(404, f"No flow model file: {flow_model_path} does not exist. "
                                         "Train one and export it, or set FOXTRACK_FLOW_MODEL.")
            try:
                flow_model["model"] = FlowGbtModel.load(flow_model_path)
            except (OSError, ValueError, KeyError) as error:
                raise HTTPException(500, f"Could not load the flow model at {flow_model_path}: {error}") from error
        return flow_model["model"]

    @app.get("/api/flow-gbt/results")
    def flow_gbt_results():
        """Held-out flow-model metrics: from a training output folder, or from the model file."""
        metadata_path = Path(flow_gbt_dir) / "metadata.json"
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except FileNotFoundError as error:
            if not flow_model_path.exists():
                raise HTTPException(404, f"No trained flow GBT model: {metadata_path} does not exist. "
                                         "Train one, or set FOXTRACK_FLOW_GBT_DIR to its output folder.") from error
            model = get_flow_model().data
            metadata = {**model.get("metrics", {}), "threshold": model["threshold"],
                        "target_validation_fpr": model["target_validation_fpr"], "model_type": model["model_type"],
                        "schema_version": model["schema_version"], "mlflow_run_id": model.get("mlflow_run_id"),
                        "test_by_recording": model.get("test_by_recording")}
        except (OSError, json.JSONDecodeError) as error:
            raise HTTPException(500, f"Could not read flow GBT metadata at {metadata_path}") from error

        required = ("threshold", "target_validation_fpr", "split_rows", "validation_metrics", "test_metrics")
        missing = [key for key in required if key not in metadata]
        if missing:
            raise HTTPException(500, f"Flow GBT metadata is missing fields: {missing}")
        out = {key: metadata[key] for key in (*required, "model_type", "schema_version", "mlflow_run_id",
                                              "test_by_recording") if metadata.get(key) is not None}
        out["upload_available"] = flow_model_path.exists()
        return out

    async def save_upload(upload: UploadFile, folder: Path, name: str) -> Path:
        """Copy an upload to a temporary file, in chunks, and stop at the size limit."""
        target, size = folder / name, 0
        with target.open("wb") as out:
            while chunk := await upload.read(UPLOAD_CHUNK):
                size += len(chunk)
                if size > max_upload:
                    raise HTTPException(413, f"The file is larger than {max_upload >> 20} MB")
                out.write(chunk)
        if size == 0:
            raise HTTPException(422, f"The file {upload.filename!r} is empty")
        return target

    def upload_error(error: Exception, folder: Path, pcap_name: str, labels_name: str | None) -> str:
        """A message for the user: the uploaded file names, not the temporary paths of the server."""
        text = str(error)
        for path, name in ((folder / "capture.pcap", pcap_name), (folder / "labels.csv", labels_name)):
            text = text.replace(f"{path}: ", "").replace(str(path), repr(name or path.name))
        text = text.replace(str(folder), "")
        if labels_name and "label" in text.lower():
            return f"The label file {labels_name!r} does not fit the capture: {text}"
        return f"Not a readable PCAP or PCAPNG file: {text}"

    @app.post("/api/flow-gbt/score")
    async def flow_gbt_score(pcap: UploadFile = File(..., description="PCAP or PCAPNG file (Ethernet)"),
                             labels: UploadFile | None = File(None, description="Optional CSV: one 0/1 label "
                                                              "for each packet, in the last column")):
        """Score a recorded capture with the flow GBT. The files are deleted after the request."""
        from foxtrack.flow_serving import score_capture

        model = get_flow_model()
        folder = Path(tempfile.mkdtemp(prefix="foxtrack-upload-"))
        try:
            pcap_path = await save_upload(pcap, folder, "capture.pcap")
            labels_path = await save_upload(labels, folder, "labels.csv") if labels and labels.filename else None
            try:
                result = await run_in_threadpool(score_capture, pcap_path, model, labels_path)
            except (ValueError, RuntimeError) as error:
                raise HTTPException(422, upload_error(error, folder, pcap.filename,
                                                      labels.filename if labels_path else None)) from error
            except Exception as error:  # a malformed file can fail inside the PCAP parser
                raise HTTPException(422, f"Not a readable PCAP or PCAPNG file: {type(error).__name__}") from error
            return {"file": pcap.filename, **result}
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    return app


app = create_app()
