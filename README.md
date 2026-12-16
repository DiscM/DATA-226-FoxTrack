# FoxTrack

**Early attack detection on large-scale network traffic.** DATA 226 group project.

FoxTrack detects attacks in network traffic. Its model is the **Flow GBT**: a
gradient-boosted tree model that scores each network flow early, after its first packets. A
flow is one interaction between two devices.
Upload a recorded capture (PCAP or PCAPNG) to the dashboard, and it shows the alerts and the
flows with the highest score.

It uses the [Kitsune Network Attack Dataset](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune):
21.0 million packets in nine recordings, one attack type in each recording. The Flow GBT uses
the PCAP files of the dataset.

![The dashboard: the Flow GBT after an upload of the Mirai capture](reports/figures/dashboard_flow_upload.png)

**Primary results**

The main result is the test on a recording that the model did not see. The results on known
recordings are higher, but they do not show that the model detects a new attack.

- **A recording that the model did not see (the main result).** With one recording left out
  of the training, the model finds 0% to 76% of the malicious snapshots of that recording:
  the mean of the nine recordings is 34.6%, the median is 45.0%, and all nine together give
  10.8%. The alert is credible for five of nine attacks. Each attack type is in one recording
  only, so this is also the result for an attack type that the model did not see
  ([section 4.1](#41-leave-one-recording-out)).
- **The results are very different between recordings.** Recall on a left-out recording is
  above 55% for three recordings and below 20% for four. The false positive rate is at most
  0.16% for six recordings and 7.6% to 12.0% for the other three. One number for all
  recordings hides this.
- **Known recordings.** The Flow GBT, trained on the flows of all nine recordings, finds
  97.5% of the malicious flow snapshots in the test part, with a false positive rate of 0.43%
  (ROC-AUC 0.990). This is a result for attacks that the model trained on, and it is mostly
  SSDP Flood and OS Scan. It misses Mirai (0% recall) and finds 44% of SSL Renegotiation
  ([section 4.2](#42-test-on-later-flows-of-the-same-recordings)).
- **Early.** When the model gives an alert for a malicious flow of a known recording, the
  alert comes at the first packet of the flow in 20,111 of 20,126 cases
  ([section 4.3](#43-packets-to-the-first-alert)). On the nine full captures in the
  dashboard, 7 of 9 recordings have an alert within 0.3 s of the attack start
  ([section 4.5](#45-full-captures-in-the-dashboard)).
- **Timing.** The flow features show the position in the recording for six of nine
  recordings. The alerts follow this signal in one recording only
  ([section 4.4](#44-timing-test)).
- The system is a proof of concept. It is not ready for a production network.

The project started with models on the 115 packet features of the dataset: a PCA baseline
and supervised models. The service and the dashboard do not use them. The code,
notebooks 01 to 06, and the result tables of that work are in the repository, and
`results/RUNS.md` lists its runs.

| Part | Technology |
|---|---|
| Data processing | Apache Spark (PySpark), Parquet |
| Models | Spark MLlib: gradient-boosted trees (Flow GBT); earlier work: PCA, logistic regression |
| Packet capture parsing | dpkt (PCAP and PCAPNG) |
| Experiment records and model source | MLflow |
| Service | FastAPI, NumPy (the Flow GBT needs no Spark) |
| Dashboard | One HTML page, served by the service |
| Compute | Kaggle Notebooks (training), a laptop (service) |

---

## Quick start

### 1. Start the dashboard and score a capture with the Flow GBT

You need Python 3. The service was tested with Python 3.13. Spark and Java are not necessary.

```bash
git clone https://github.com/DiscM/DATA-226-FoxTrack.git
```

```bash
cd DATA-226-FoxTrack
```

```bash
pip install -r requirements-serve.txt
```

```bash
uvicorn foxtrack.api.app:app --app-dir src
```

Open http://127.0.0.1:8000. The trained model is in `models/flow_gbt/`, so no training or
download of a model is necessary. The top of the page shows the test results of the model.

1. Get a capture. For a first look, download `Mirai Botnet/Mirai_pcap.pcap` (75 MB) and
   `Mirai Botnet/mirai_labels.csv` from the
   [dataset page](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune).
   A capture of your own network also works (Ethernet, PCAP or PCAPNG).
2. Under **Score a capture**, select the capture file. The label file is optional: with it,
   the dashboard also shows recall, false alarms, and the delay after the first malicious
   snapshot.
3. Select **Score capture**. The Mirai capture takes about 12 seconds.

The dashboard shows the snapshots with an alert, the first alert, the first sustained alert
(see [Use the API](#2-use-the-api)), a chart of the highest flow score over time, and the 15 flows with the highest score. The service deletes the
uploaded files after the request. The upload limit is 1,024 MB (`FOXTRACK_MAX_UPLOAD_MB`).

The model was trained on the nine Kitsune captures, so a Kitsune capture is not a fair test
of the model: most of it was training data. It is a good demo. This scores a recorded file;
it is not live capture.

### 2. Use the API

The API page is at http://127.0.0.1:8000/docs.

| Endpoint | Purpose |
|---|---|
| `POST /api/flow-gbt/score` | **Flow GBT:** score an uploaded capture (`pcap`), with optional per-packet labels (`labels`) |
| `GET /api/flow-gbt/results` | Flow GBT: test metrics, overall and for each recording |
| `GET /api/health` | Status of the service, and if the model file is there |

Example: score a capture with the Flow GBT.

```bash
curl -s -F "pcap=@Mirai_pcap.pcap" -F "labels=@mirai_labels.csv" http://127.0.0.1:8000/api/flow-gbt/score | python -c "import sys, json; r = json.load(sys.stdin); print(r['alerts'], r['first_alert_s'], r['labels'])"
```

The answer has the counts (`packets`, `snapshots`, `flows`, `alerts`), `first_alert_s`,
`first_sustained_alert_s`, a `timeline` for the chart, `top_flows`, and with labels also
`labels` (recall, false alarms, delay).

The first alert can be one isolated false alarm. For example, in the OS Scan capture the
first alert is at 0.04 s, but it is the only false alarm; the scan starts at 2,629 s. The
**first sustained alert** is the first alert with 10 or more alerts in the 60 seconds after
it. The dashboard shows both, and marks a first alert with fewer than 10 alerts in its
60 seconds as possibly a false alarm. False alarms can also come in bursts: in the Mirai
capture, the first sustained alert is at 200 s, but the attack starts at 4,459 s. With a
label file, the dashboard says when the first sustained alert comes before the first
malicious snapshot.

### 3. Run the tests

The tests need Java 17 or later, because some of them start Spark.

```bash
pip install -r requirements.txt
```

```bash
pytest
```

### 4. Train the model again

The Flow GBT: notebook 07 trains it on Kaggle from the PCAP files of the dataset, in about 11
minutes, and gives the same model as `models/flow_gbt/`. To train it on your own computer,
see [Offline flow-based model](#offline-flow-based-model).

The training runs on Kaggle, because the dataset is already there and a Kaggle Notebook has
30 GB of memory at no cost.

1. In Kaggle, select **Create > Notebook > File > Import Notebook**, and import a notebook
   from the `notebooks/` folder.
2. Set **Settings > Internet** to on.
3. Add the input, then run all cells.

| Notebook | Input | Purpose | Run time |
|---|---|---|---|
| `07_flow_gbt` | Dataset `ymirsky/network-attack-dataset-kitsune` (PCAP and label files) | Extract the flow snapshots, train the flow GBT, export it to NumPy | about 11 min |
| `01_kaggle_setup_etl` | The Kitsune dataset | Convert the feature CSV files to Parquet with Spark | 12 minutes |
| `02_baseline_anomaly` | Output of notebook 01 | Earlier work: train and evaluate the PCA baseline | 11 to 14 minutes |
| `03_supervised_leave_one_out` | Output of notebook 01 | Earlier work: train and evaluate the supervised models | 48 minutes |
| `04_time_confound_test` | Output of notebook 01 | Earlier work: test if the supervised models learned the time | 27 to 42 minutes |
| `05_settings_test` | Output of notebook 01 | Earlier work: train the baseline with other settings | 19 minutes |
| `06_relative_features` | Output of notebook 01 | Earlier work: remove the clock from the features, test it, and train the trees again | 3 runs, 49 to 70 min each |

Notebook 07 makes the model of the service. Notebook 01 is the Spark data conversion of the
feature files. Notebooks 02 to 06 are the earlier work on the 115 packet features; the
service does not use their models.

You do not need to run the notebooks to see their results. The folder `notebooks/executed/`
has notebooks 01 to 05 with the output of their Kaggle runs, and GitHub shows them in the
browser. For notebooks 06 and 07, `results/logs/` has the logs of the Kaggle runs.

### Offline flow-based model

FoxTrack also has an offline flow-based path. It extracts the version-2, 63-feature flow
snapshots from PCAP files, trains a Spark MLlib GBT classifier, records the run in MLflow,
and can score another PCAP in batches. It does not add live capture. Training and scoring need Java and the full
`requirements.txt`. PCAP parsing and flow feature extraction are implemented in Python
with `dpkt`; no Rust toolchain or separate extension build is needed.

Install the project's dependencies, then run from the repository root in PowerShell:

```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH = "src"
```

Extract each labeled capture to its own Parquet file, then train one model from that
directory:

```powershell
python -m foxtrack.flow extract --pcap data\raw\mirai.pcap --labels data\raw\mirai_labels.csv --attack mirai --output data\flow-parquet\mirai.parquet
python -m foxtrack.flow train --dataset-dir data\flow-parquet --output-dir data\flow-model
```

Score a classic PCAP without labels, or pass `--labels` for a pcapng file or labeled
evaluation:

```powershell
python -m foxtrack.flow score --pcap data\raw\unseen.pcap --model-dir data\flow-model --output data\predictions.parquet
```

The trained Spark pipeline, feature schema hash, threshold, metrics, and MLflow run ID are
written to the output directory. The split assigns all snapshots from a flow to one
partition, reducing leakage between train, validation, and test.

#### Training on Kaggle and the dashboard

The training method is in report section 3.3.

Notebook 07 (`notebooks/07_flow_gbt.ipynb`) runs all of the steps of that section on Kaggle. Its Kaggle run
(run 26 in `results/RUNS.md`, about 11 minutes) made the same model as the one in
`models/flow_gbt/`: the 30 trees, the tree weights, and the threshold are exactly equal, and the
test results of each recording differ by at most 1.1e-16. Kaggle used PySpark 4.0.4, and the
first training used PySpark 3.5.3.

The dashboard reads the run's validation and held-out test metrics from `data/flow-model`.
For another output folder, set `FOXTRACK_FLOW_GBT_DIR` and start the service:

```powershell
$env:FOXTRACK_FLOW_GBT_DIR = "data\flow-model"
uvicorn foxtrack.api.app:app --app-dir src
```

The dashboard reports test ROC-AUC, PR-AUC, precision, recall, false-positive rate,
threshold, snapshot counts by split, and the test results of each recording. With no trained
flow model, it shows the commands to train one.

#### The trained flow model and PCAP upload

`models/flow_gbt/` has a flow GBT trained on the PCAP files of all nine Kitsune recordings
(4.2 GB, in the Kaggle dataset with the feature files). The service loads it with NumPy
(`src/foxtrack/flow_serving.py`), so it needs no Spark and no Java. In the Flow GBT view,
**Score a capture** uploads a PCAP or PCAPNG file (Ethernet), and an optional label file
(one 0 or 1 for each packet, in the last column, as in the Kitsune dataset). The service
extracts the flow snapshots, scores them, and deletes the files. It shows the alerts, a chart
of the highest score over time, and the flows with the highest score. With labels, it also
shows recall, false alarms, and the delay after the first malicious snapshot. The API is
`POST /api/flow-gbt/score`. The upload limit is 1,024 MB (`FOXTRACK_MAX_UPLOAD_MB`).

This scores a recorded file. It is not live capture.

How the model was made (2026-12-01, in a cloud session, 4 cores):

| Step | Time | Result |
|---|---|---|
| Download and extract the nine PCAP files | about 4 min (extraction 10 to 82 s each) | 1,192,117 flow snapshots, 65% from SSDP Flood |
| `foxtrack.flow train` | 103 s | 30 trees, threshold 0.521 (false positive rate 0.001 on validation) |
| `scripts/export_flow_model.py` | about 2 min | `models/flow_gbt/flow_gbt.json`, `results/flow_gbt_test_by_recording.csv` |

The NumPy model gives the same probabilities as Spark on all 1,192,117 snapshots (largest
difference 1.7e-16). One snapshot has a different alert, because its score is equal to the
threshold to the last bit.

The test results are in report section 4.

`reports/figures/dashboard_flow_upload.png` shows the view after an upload of the Mirai
capture with its labels.

### Repository layout

```
notebooks/               the seven Kaggle notebooks
notebooks/executed/      the same notebooks with the output of their Kaggle runs
src/foxtrack/etl.py          CSV to Parquet with Spark
src/foxtrack/split.py        train, calibration, and test ranges
src/foxtrack/anomaly.py      earlier work: PCA baseline model (Spark MLlib)
src/foxtrack/supervised.py   earlier work: supervised models on the 115 features, clock test and clock gate
src/foxtrack/relative.py     earlier work: relative features
src/foxtrack/metrics.py      delay, alert rules, false alarm events, credibility, placebo
src/foxtrack/serving/        earlier work: the PCA detector in NumPy, and the loader for an MLflow record
src/foxtrack/flow.py         offline PCAP-to-flow extraction, Spark GBT training, and scoring
src/foxtrack/flow_feature_schema.json  portable version-2 flow feature schema
src/foxtrack/flow_extract.py Python PCAP parser and flow feature extractor
src/foxtrack/flow_serving.py the flow GBT in NumPy, its export from Spark, and capture scoring
src/foxtrack/demo.py         earlier work: builds replay packets for the PCA detector
src/foxtrack/api/            the FastAPI service and the dashboard page
models/pca_baseline/     earlier work: nine trained PCA models
models/flow_gbt/         the flow GBT for PCAP upload (NumPy JSON) and its training metadata
results/                 result tables, run logs, MLflow record, and RUNS.md
reports/figures/         figures and dashboard screenshots
scripts/                 figure script and analysis scripts
tests/                   unit and integration tests
```

---

## Report

### 1. The problem

An intrusion detector is useful only if it detects attacks and only if its alerts are
trustworthy. An operator who gets many false alarms stops reading them.

The project has two aims:

1. A reliable detection of each attack.
2. Few false alarms.

The two aims work against each other. A sensitive detector detects more, but it also
alerts on normal traffic. The project measures the two together.

The project also measures how early an alert comes: the number of packets of a flow before
its first alert, and the time from the first malicious flow snapshot to the first alert. This
is not a response time: the project did not measure how quickly a person can act on an alert.

### 2. The dataset

The Kitsune dataset has nine recordings of network traffic. Each recording has one attack
type. Each packet has a label: benign or malicious. The dataset has two forms: the PCAP files
(4.2 GB), and CSV files with 115 features for each packet (59.7 GB), which are statistics of
the recent traffic. The flow model uses the PCAP files.

| Recording | Packets | First malicious packet | Malicious packets |
|---|---|---|---|
| ARP MitM | 2,504,267 | 1,300,000 | 45.7% |
| Active Wiretap | 2,278,689 | 1,300,000 | 40.5% |
| Fuzzing | 2,244,139 | 1,300,005 | 19.3% |
| Mirai | 764,137 | 121,621 | 84.1% |
| OS Scan | 1,697,851 | 1,314,658 | 3.9% |
| SSDP Flood | 4,077,266 | 2,613,442 | 35.3% |
| SSL Renegotiation | 2,207,571 | 1,320,011 | 4.2% |
| SYN DoS | 2,771,276 | 2,682,349 | 0.25% |
| Video Injection | 2,472,401 | 2,131,050 | 4.1% |
| **Total** | **21,017,597** | | |

Three properties of the dataset control the design of the project:

- **Each recording starts with a long benign period, and the attack starts one time.**
  The dataset authors state this: clean traffic was captured for the first 1 million
  packets of each recording, and then the attack was performed. The Mirai recording is
  shorter.
- **The classes are far from balanced.** The malicious part is from 0.25% to 84%. Accuracy
  is thus not a useful measure.
- **Each attack type is in one recording only.** A test on a recording that the model did
  not see is thus also a test on an attack type that the model did not see.
- **The PCAP files have the time of each packet. The feature files have no time values.**

### 3. The method

#### 3.1 Data processing

Spark converts the CSV files to Parquet. The feature file and the label file of a recording
agree only by row position. The conversion thus gives each packet its position and joins
the label on that position. It stops with an error if the number of feature rows and the
number of labels are different.

For the flow model, a Python extractor (`dpkt`) reads the PCAP file and the label file of
each recording and writes the flow snapshots to Parquet: 1,192,117 snapshots from the nine
recordings.

#### 3.2 Database schema

The project has one database: the SQLite file of MLflow (`results/mlflow/flow_gbt.db`), which
records the training run. The other data is in files: two Parquet datasets and one model
file. The service has no database and keeps no data: it reads the model from the file, and
it deletes each uploaded capture after it scores it.

This section gives the schema of each store: the relations between them, then the fields,
types, and keys of each one.

```mermaid
erDiagram
    EXPERIMENTS ||--o{ RUNS : "experiment_id"
    RUNS ||--o{ PARAMS : "run_uuid"
    RUNS ||--o{ METRICS : "run_uuid"
    RUNS ||--o{ LATEST_METRICS : "run_uuid"
    RUNS ||--o{ TAGS : "run_uuid"
    RUNS ||--o| MODEL_FILE : "mlflow_run_id (not enforced)"
    FLOW_SNAPSHOTS }o--|| MODEL_FILE : "63 features, schema hash (not enforced)"
    PACKET_FEATURES

    EXPERIMENTS {
        INTEGER experiment_id PK
        VARCHAR name
        VARCHAR artifact_location
    }
    RUNS {
        VARCHAR run_uuid PK
        INTEGER experiment_id FK
        VARCHAR status
        BIGINT start_time
        BIGINT end_time
        VARCHAR artifact_uri
    }
    PARAMS {
        VARCHAR key PK
        VARCHAR run_uuid PK, FK
        VARCHAR value
    }
    METRICS {
        VARCHAR key PK
        VARCHAR run_uuid PK, FK
        BIGINT timestamp PK
        BIGINT step PK
        FLOAT value PK
    }
    LATEST_METRICS {
        VARCHAR key PK
        VARCHAR run_uuid PK, FK
        FLOAT value
    }
    TAGS {
        VARCHAR key PK
        VARCHAR run_uuid PK, FK
        VARCHAR value
    }
    MODEL_FILE {
        string mlflow_run_id
        string feature_schema_hash
        int schema_version
        array feature_names
        array trees
        float threshold
    }
    FLOW_SNAPSHOTS {
        string capture PK
        string flow_id PK
        int64 snapshot_id PK
        int64 timestamp_ns
        int64 label_binary
        mixed features_63
    }
    PACKET_FEATURES {
        string attack PK
        int64 idx PK
        int8 label
        float32 f0_to_f114
    }
```

The SQLite file enforces the relations between the MLflow tables with foreign keys. The two
relations to the model file are not enforced by a database: the model file has the
`run_uuid` of its training run, and the service compares the feature names and the schema
version of the model file with the feature code. The packet features have no relation to
the other stores, because the flow model does not use them.

The data moves between the stores as follows:

```
Kaggle dataset: PCAP files, feature CSV files, label files
   |                                   |
   | foxtrack.flow extract             | foxtrack.etl (Spark)
   v                                   v
flow snapshots (Parquet)           packet features (Parquet)
   |                                   |
   | foxtrack.flow train               +--> the first experiments (not in the service)
   +--> MLflow record (SQLite)
   v
model file (JSON) --> service (keeps nothing)
```

**Packet features** (`<out>/features/attack=<name>/*.parquet`, from `foxtrack.etl`). One row
for each packet: 21,017,597 rows, 6.4 GB. The first experiments used this dataset. The flow
model does not use it.

| Field | Type | Meaning |
|---|---|---|
| `attack` | string | Recording name. It is the partition folder, not a column in the files. |
| `idx` | int64 | Position of the packet in the recording, from 0. With `attack`, it is the key. |
| `label` | int8 | 0 benign, 1 malicious. Joined from the label file on `idx`. |
| `f0` to `f114` | float32 | The 115 packet features of the dataset. The dataset gives no names. |

`<out>/summary.json` has one entry for each recording: the row count, the malicious count,
and the attack periods.

**Flow snapshots** (`<flow_dir>/<recording>.parquet`, from `foxtrack.flow extract`). One row
for each snapshot of a flow: 1,192,117 rows in nine files, 75 columns. This is the input of
the flow model.

| Field | Type | Meaning |
|---|---|---|
| `capture` | string | Recording name |
| `flow_id` | string | Stable identifier of the flow, a hash of its endpoints and protocol |
| `snapshot_id` | int64 | Number of the snapshot. With `capture` and `flow_id`, it is the key. |
| `flow` | string | Readable description: first packet, source -> destination, protocol |
| `timestamp_ns` | int64 | Time of the last packet in the snapshot, in nanoseconds |
| `checkpoint` | int64 | The cause of the snapshot: a packet count (1, 3, 5, 10, 20, 50, each 100), 5 seconds of the flow, or the end of the flow |
| `n_pkts` | int64 | Packets of the flow up to this snapshot |
| `n_mal_pkts` | int64 | Of those, the packets with the label 1 |
| `mal_fraction` | double | `n_mal_pkts` / `n_pkts` |
| `label_binary` | int64 | 1 if `mal_fraction` is 0.5 or more |
| `label_class` | string | The recording name if `label_binary` is 1, or `benign` |
| `closed` | bool | The flow has ended (TCP RST, or FIN from both sides) |
| 63 feature fields | 32 int64, 30 double, 1 bool | The model input, in the table below |

The 63 features are defined in `src/foxtrack/flow_feature_schema.json` (version 2), with a
formula for each one. The model file has the hash of this file, and the service refuses a
model with different feature names or a different schema version. The statistics use the first 8 packets of the flow.

| Group | Count | Fields |
|---|---|---|
| Volume and rate | 5 | `packet_count`, `bytes_forward`, `bytes_backward`, `flow_duration_ns`, `packets_per_second` |
| Packet sizes | 8 | `wire_size_forward_` and `wire_size_backward_`: `min`, `max`, `mean`, `std` |
| Payload sizes | 7 | `payload_forward_` and `payload_backward_`: `min`, `max`, `mean`; `payload_length_total` |
| Times between packets | 8 | `iat_forward_` and `iat_backward_`: `min_ns`, `max_ns`, `mean_ns`, `std_ns` |
| TCP flags | 8 | `syn_count`, `ack_count`, `fin_count`, `rst_count`, `psh_count`, `urg_count`, `handshake_completed`, `partial_start` |
| Protocol and ports | 6 | `protocol`, `port_class_a`, `port_class_b`, `icmp_type`, `icmp_code`, `ethertype` |
| TTL | 3 | `ttl_min`, `ttl_max`, `ttl_mean` |
| First packets | 9 | `early_packet_size_` 1, 2, 3, 4, 5, 8; `early_packet_flags_` 1, 4, 8 |
| Payload content | 9 | `application_protocol`, `dpi_payload_bytes`, `payload_entropy_mean`, `payload_entropy_max`, `payload_printable_fraction`, `payload_byte_diversity`, `http_method`, `tls_version`, `dns_query_type` |

The features contain no IP or MAC address and no clock time.

**The split is not stored.** The training code calculates the part of each flow (train,
validation, or test) from `capture`, the class of the flow, and the time of its first packet
(section 3.3, step 5). All snapshots of a flow are in one part.

**MLflow record** (`results/mlflow/flow_gbt.db`, SQLite). These are the standard MLflow
tables. The file has one run of the experiment `flow_gbt`.

| Table | Rows | Columns in use | Content for the flow model |
|---|---|---|---|
| `experiments` | 2 | `experiment_id`, `name`, `artifact_location` | `Default` and `flow_gbt` |
| `runs` | 1 | `run_uuid`, `experiment_id`, `status`, `start_time`, `end_time`, `artifact_uri` | The training run |
| `params` | 7 | `run_uuid`, `key`, `value` | `model`, `schema_version`, `seed`, `target_fpr`, `maxIter`, `maxDepth`, `weighting` |
| `metrics` | 6 | `run_uuid`, `key`, `value`, `timestamp`, `step` | `threshold`, `test_fpr`, `test_precision`, `test_recall`, `test_roc_auc`, `test_pr_auc` |
| `latest_metrics` | 6 | `run_uuid`, `key`, `value` | The last value of each metric |
| `tags` | 4 | `run_uuid`, `key`, `value` | Run name and source |

`runs.experiment_id` refers to `experiments`. `params`, `metrics`, `latest_metrics`, and
`tags` refer to `runs` by `run_uuid`.

The table definitions, from `sqlite3 results/mlflow/flow_gbt.db .schema` (MLflow makes these
tables; the indexes, the check constraints, and the MLflow tables with no rows for this
project are not shown):

```sql
CREATE TABLE experiments (
    experiment_id     INTEGER      NOT NULL,
    name              VARCHAR(256) NOT NULL,
    artifact_location VARCHAR(256),
    lifecycle_stage   VARCHAR(32),
    creation_time     BIGINT,
    last_update_time  BIGINT,
    workspace         VARCHAR(63)  NOT NULL DEFAULT 'default',
    CONSTRAINT experiment_pk PRIMARY KEY (experiment_id),
    CONSTRAINT uq_experiments_workspace_name UNIQUE (workspace, name)
);

CREATE TABLE runs (
    run_uuid         VARCHAR(32) NOT NULL,
    name             VARCHAR(250),
    source_type      VARCHAR(20),
    source_name      VARCHAR(500),
    entry_point_name VARCHAR(50),
    user_id          VARCHAR(256),
    status           VARCHAR(9),
    start_time       BIGINT,
    end_time         BIGINT,
    source_version   VARCHAR(50),
    lifecycle_stage  VARCHAR(20),
    artifact_uri     VARCHAR(200),
    experiment_id    INTEGER,
    deleted_time     BIGINT,
    CONSTRAINT run_pk PRIMARY KEY (run_uuid),
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id)
);

CREATE TABLE params (
    key      VARCHAR(250)  NOT NULL,
    value    VARCHAR(8000) NOT NULL,
    run_uuid VARCHAR(32)   NOT NULL,
    CONSTRAINT param_pk PRIMARY KEY (key, run_uuid),
    FOREIGN KEY (run_uuid) REFERENCES runs (run_uuid)
);

CREATE TABLE metrics (
    key       VARCHAR(250) NOT NULL,
    value     FLOAT        NOT NULL,
    timestamp BIGINT       NOT NULL,
    run_uuid  VARCHAR(32)  NOT NULL,
    step      BIGINT       NOT NULL DEFAULT '0',
    is_nan    BOOLEAN      NOT NULL DEFAULT '0',
    CONSTRAINT metric_pk PRIMARY KEY (key, timestamp, step, run_uuid, value, is_nan),
    FOREIGN KEY (run_uuid) REFERENCES runs (run_uuid)
);

CREATE TABLE latest_metrics (
    key       VARCHAR(250) NOT NULL,
    value     FLOAT        NOT NULL,
    timestamp BIGINT,
    step      BIGINT       NOT NULL,
    is_nan    BOOLEAN      NOT NULL,
    run_uuid  VARCHAR(32)  NOT NULL,
    CONSTRAINT latest_metric_pk PRIMARY KEY (key, run_uuid),
    FOREIGN KEY (run_uuid) REFERENCES runs (run_uuid)
);

CREATE TABLE tags (
    key      VARCHAR(250) NOT NULL,
    value    VARCHAR(8000),
    run_uuid VARCHAR(32)  NOT NULL,
    CONSTRAINT tag_pk PRIMARY KEY (key, run_uuid),
    FOREIGN KEY (run_uuid) REFERENCES runs (run_uuid)
);
```

**Model file** (`models/flow_gbt/flow_gbt.json`). The service reads only this file.

| Field | Meaning |
|---|---|
| `model_type`, `schema_version`, `feature_schema_hash` | Checks that the model and the feature code agree |
| `feature_names` | The 63 features, in the order of the model input |
| `trees`, `tree_weights` | The 30 trees. Each tree has the arrays `feature`, `threshold`, `left`, `right`, `value`, with one entry for each node. |
| `threshold`, `target_validation_fpr` | The alert level, and the false positive rate that set it |
| `metrics`, `test_by_recording` | The test results that the dashboard shows |
| `mlflow_run_id` | The `run_uuid` of the training run in the MLflow record |

#### 3.3 The flow model

The flow model and its training method come from the `evil_gbt_flow_model` branch
(Naxodile), in `src/foxtrack/flow_extract.py` and `src/foxtrack/flow.py`.

1. **Flows.** A flow is one interaction between two devices. The extractor reads the packets
   in order and groups them into flows. A TCP or
   UDP flow is the pair of endpoints (address and port) and the protocol, in both directions.
   ICMP flows also use the type, code, and identifier. A packet that is not IP makes a
   layer-2 flow of the two MAC addresses and the EtherType. A flow ends at a TCP RST, or when
   both sides sent a FIN.
2. **Snapshots.** A flow gives a snapshot (one row) after 1, 3, 5, 10, 20, and 50 packets,
   then after each 100 packets, after each 5 seconds of the flow, and when the flow ends. A
   model can thus decide early in a flow, before the flow ends.
3. **Features.** Each snapshot has 63 features (`flow_feature_schema.json`, version 2):
   packet and byte counts in each direction, duration, packets per second, TCP flag counts
   and the handshake, protocol and port class, TTL, and statistics of the sizes, payloads,
   and times between packets. The statistics and the payload inspection (application
   protocol, HTTP method, TLS version, DNS query type, entropy, printable fraction) use the
   first 8 packets of the flow, and at most 512 payload bytes of each packet. The features
   contain no IP or MAC address and no clock time.
4. **Label.** A snapshot is malicious if at least half of the packets of the flow up to
   that snapshot have the label 1 in the Kitsune label file (`tau = 0.5`).
5. **Split.** For each recording and each class (a flow is malicious if any snapshot is
   malicious), the flows are put in order of their first packet. The first 70% of the flows
   are training, the next 15% validation, and the last 15% test. All snapshots of one flow
   are in one part, and the test flows come after the training flows in time.
6. **Model.** Spark MLlib `GBTClassifier`: 30 trees, depth 5, step size 0.1, subsampling
   rate 0.8, 64 bins, seed 7, logistic loss. Each class gets the weight
   total / (2 × class count), so benign and malicious snapshots have the same total weight.
7. **Threshold.** The lowest score at which at most 0.1% of the benign validation
   snapshots have an alert (`--target-fpr`, default 0.001).
8. **Evaluation.** Precision, recall, and false positive rate at this threshold, and ROC-AUC
   and PR-AUC, on the test part. `scripts/export_flow_model.py` adds the test results of
   each recording.
9. **Record.** The output folder has the Spark pipeline, `metadata.json` (threshold,
   metrics, feature schema hash, MLflow run ID), and a copy of the feature schema. MLflow
   records the parameters and the test metrics in the experiment `flow_gbt`.

#### 3.4 Measures and checks

- **Recall:** the part of the malicious flow snapshots that have an alert.
- **False positive rate:** the part of the benign flow snapshots that have an alert.
- **Packets to the first alert:** for a malicious flow, the number of packets of the flow at
  its first snapshot with an alert.
- **Delay:** the time from the first malicious snapshot of a recording to the first alert.
- **Credibility check:** an alert after the attack start counts only if the model alerts at
  least 5 times more frequently on malicious snapshots than on benign snapshots before the
  attack, and if false alarms would explain an alert that early in at most 5% of cases.
  A **placebo test** runs the same check at false "attack starts" in benign
  traffic.
- **Leave one recording out:** the same model trains on eight recordings, and the test is
  the ninth.
- **Timing test:** each attack comes late in its recording. A model can thus get a good
  result if its features show the position in the recording, with no knowledge of the
  attack. The test trains a model to tell early benign snapshots from late ones.

`scripts/flow_checks.py` runs the checks of sections 4.1, 4.3, and 4.4 (2026-12-01, in a cloud
session; method and run times in `results/RUNS.md`). The checks of sections 4.1 and 4.4
train a GBT with the settings of the flow model again. They do not use `models/flow_gbt/`.

### 4. Results

The sections are in order of importance for the question "does the model detect an attack?".
Section 4.1 is the only test on data that the model did not see in any form: a full recording,
and thus a full attack type. Sections 4.2, 4.3, and 4.5 use recordings that the model trained
on. They show that the system works, not that it generalizes.

| Test | Does the model know the recording? | Recall | False positive rate |
|---|---|---|---|
| Leave one recording out (4.1) | No | 0% to 76%, mean 34.6%, median 45.0%, all together 10.8% | 0.00% to 12.0% |
| Later flows of the same recordings (4.2) | Yes | 97.5% all together, 0% to 100% for each recording | 0.43% all together |
| Full captures in the dashboard (4.5) | Yes, most of each capture was training data | 97.9% all together | 141 false alarms |

#### 4.1 Leave one recording out

Table: `results/flow_leave_one_out.csv`. The model trains on the
train part of eight recordings, the threshold comes from their validation part, and the test
is the full ninth recording. Each attack type is in one recording only, so this is a test on an
attack type that the model did not see. "Credible" is the credibility check of section 3.4
with the alert rule 1 of 1, on the snapshots in time order.

| Recording left out | Recall, same-recording test | Recall, left out | False positive rate, left out | ROC-AUC | First alert after | Credible |
|---|---|---|---|---|---|---|
| ARP MitM | 87.5% | 64.2% | 0.00% | 0.991 | 0.05 s | yes |
| SSL Renegotiation | 44.1% | 56.5% | 0.16% | 0.968 | 0.0006 s | yes |
| OS Scan | 99.9% | 50.0% | 0.01% | 1.000 | 23.3 s | yes |
| SYN DoS | 100.0% | 45.0% | 0.01% | 1.000 | 0 s | yes |
| Fuzzing | 100.0% | 1.2% | 0.00% | 0.993 | 0 s | yes |
| Active Wiretap | 94.6% | 76.4% | 11.99% | 0.872 | 0.29 s | no |
| Mirai | 0.0% | 15.5% | 9.34% | 0.621 | 1.44 s | no |
| SSDP Flood | 100.0% | 2.6% | 0.00% | 0.697 | 14.2 s | no |
| Video Injection | 0.0% | 0.0% | 7.58% | 0.813 | 0.57 s | no |

- **The model recognises the attacks that it trained on. It does not detect most new attack
  types.** The recall of 97.5% is for later flows of known recordings. On the left-out
  recordings, the mean recall is 34.6% and the median is 45.0%. All nine left-out recordings
  together have 940,861 malicious snapshots, and the models find 10.8% of them. This number
  is low because SSDP Flood has 80% of the malicious snapshots and a recall of 2.6%.
- **The results are very different between recordings, and this is a limit of the project.**
  Recall is from 0% (Video Injection) to 76.4% (Active Wiretap). The false positive rate is
  at most 0.16% for six recordings, but 7.6%, 9.3%, and 12.0% for Video Injection, Mirai, and
  Active Wiretap. The recording with the highest recall thus also has the highest false
  positive rate, and its alert is not credible. No recording has a recall above 60% together
  with a credible alert, except ARP MitM (64.2%, 134 malicious snapshots).
- **Nine recordings are nine data points.** Each fold tests one attack type on one network
  one time. The results do not give a confidence interval for a new attack.
- The two recall columns do not have the same denominator: the first is the test part of the
  recording, the second is the full recording.
- Fuzzing passes the credibility check with a recall of 1.2%, so it is not a useful detection.
- For OS Scan, SYN DoS, ARP MitM, and Fuzzing the ROC-AUC is above 0.99 but the recall is
  much lower: the threshold from the other eight recordings is too high for the new one.
- The placebo test accepts 1 of 54 false attack starts (Video Injection).

#### 4.2 Test on later flows of the same recordings

Test results (the last 15% of the flows of each recording, by start time):

| Recording | Test snapshots | Malicious | Recall | False positive rate | ROC-AUC |
|---|---|---|---|---|---|
| SSDP Flood | 104,760 | 104,673 | 100.0% | 0.00% | 1.000 |
| OS Scan | 19,680 | 19,678 | 99.9% | 0.00% | 1.000 |
| Mirai | 7,560 | 2,706 | 0.0% | 0.35% | 0.601 |
| Active Wiretap | 999 | 926 | 94.6% | 8.22% | 0.967 |
| SSL Renegotiation | 980 | 929 | 44.1% | 0.00% | 0.976 |
| Fuzzing | 286 | 270 | 100.0% | 0.00% | 1.000 |
| SYN DoS | 264 | 175 | 100.0% | 0.00% | 1.000 |
| ARP MitM | 88 | 16 | 87.5% | 0.00% | 0.981 |
| Video Injection | 80 | 2 | 0.0% | 0.00% | 0.795 |

- **The overall results are mostly SSDP Flood and OS Scan.** All test snapshots together give
  ROC-AUC 0.990 and recall 97.5%, but Mirai has 0% recall, SSL Renegotiation 44%, and Video
  Injection 0% (2 malicious test snapshots).
- **The test is on the same nine networks and attacks as the training**, in later flows. It
  does not show how the model works on a new network. Section 4.1 is the test on a recording that
  the model did not see.
- **A Kitsune capture is not a fair demo input.** Most of it was training data. For example,
  the full Mirai capture gives 57.8% recall and 76 false alarms before the attack
  (78 in all; section 4.5).
- The time-ordered split puts few snapshots in some test parts (80 for Video Injection), so
  these results are uncertain.

#### 4.3 Packets to the first alert

Table: `results/flow_packets_to_alert.csv`. The test part has
22,080 malicious flows. The model in `models/flow_gbt/` gives an alert for 20,126 of them
(91%), and for 20,111 of these at the first snapshot (after one packet). Mirai has no alert
for its 1,942 malicious test flows. Active Wiretap has an alert for 6 of 9, with a median of
20 packets. 16 of 3,204 benign test flows have an alert, all in Mirai.

#### 4.4 Timing test

Table: `results/flow_clock_auc.csv`. The test uses
the 63 flow features: benign snapshots before the attack, label 1 for the last 15% in time
order, training on eight recordings, ROC-AUC on the ninth. The strength is the larger of the
ROC-AUC and 1 minus the ROC-AUC: 0.5 means no timing signal, and 1.0 means that the features
show the position fully. The limit for a pass is 0.65.

| Recording | Timing strength | Result (limit 0.65) |
|---|---|---|
| Active Wiretap | 0.984 | fail |
| SYN DoS | 0.893 | fail |
| ARP MitM | 0.892 | fail |
| SSL Renegotiation | 0.755 | fail |
| SSDP Flood | 0.745 | fail |
| OS Scan | 0.668 | fail |
| Fuzzing | 0.632 | pass |
| Mirai | 0.585 | pass |
| Video Injection | 0.544 | pass |

- **The flow features also show the position in the recording**, in 6 of 9 recordings. The
  most important feature is `flow_duration_ns` in each fold (importance 0.25 to 0.38), then
  `packet_count` and `bytes_forward`: a flow that continues for the full recording becomes
  longer.
- **The alerts of the leave-one-out models do not follow this signal in 8 of 9 recordings.**
  The alert rate on benign snapshots before the attack is almost the same in the first 85%
  and in the last 15% (for example Active Wiretap 13.6% and 14.8%, Mirai 11.5% and 11.6%).
  The exception is Video Injection: 0.4% and 29.1%.
- This is not a time-matched training. The effect of the timing signal on the model in
  `models/flow_gbt/`, which trains on all nine recordings, was not measured.

#### 4.5 Full captures in the dashboard

Each of the nine full captures (PCAP and label file) was scored with the model in
`models/flow_gbt/` through the dashboard (`score_capture` in `src/foxtrack/flow_serving.py`),
on 2026-12-04. These are the numbers in the presentation. "False alarms" counts every benign
snapshot with an alert, before and after the attack start. "First alert" is the time from
the first malicious snapshot to the first alert after it.

| Recording | Malicious snapshots | Recall | False alarms | First alert |
|---|---|---|---|---|
| OS Scan | 131,165 | 99.96% | 1 | 0.06 s |
| SSDP Flood | 750,321 | 100.0% | 11 | 0 s |
| Mirai | 42,166 | 57.8% | 78 | 1.4 s |
| Fuzzing | 1,795 | 100.0% | 5 | 0 s |
| SSL Renegotiation | 4,049 | 80.2% | 4 | 0 s |
| SYN DoS | 1,819 | 99.9% | 6 | 0 s |
| ARP MitM | 134 | 70.9% | 3 | 0.05 s |
| Active Wiretap | 9,406 | 93.7% | 27 | 0.29 s |
| Video Injection | 6 | 0.0% | 6 | no alert |
| **Total** | **940,861** | **97.9%** | **141** | |

- **The alert comes early.** 7 of 9 recordings have an alert within 0.3 s of the attack
  start. Mirai takes 1.4 s, and Video Injection has no alert.
- **This is not an independent test.** Most of each capture was training data (section 4.2),
  so the results show that the system works end to end, not how well it detects new traffic.
  921,572 of 940,861 malicious snapshots have an alert; 81% of them are in SSDP Flood.
- The results are not in a table file in `results/`. Run the Mirai capture again
  ([Quick start](#1-start-the-dashboard-and-score-a-capture-with-the-flow-gbt)): it gives
  recall 57.8%, 78 false alarms (76 before the attack), and an alert 1.445 s after the attack start.

### 5. Limits

- **The model does not detect most attack types that it did not train on** (section 4.1).
  Each attack type is in one recording, so the model has one example of each. A good result
  on later flows of a known recording does not show that the model detects a new attack.
- **The results are very different between recordings.** On a left-out recording, recall is
  from 0% to 76% and the false positive rate is from 0.00% to 12.0%. On known recordings,
  recall is from 0% to 100%. The project cannot say which result a new network would get.
- **Mirai is not detected in the test part** (0% recall), and the full Mirai capture gives
  76 false alarms before the attack (78 in all).
- **The flow features show the position in the recording** for six of nine recordings
  (section 4.4). The effect on the model in `models/flow_gbt/` was not measured, and no
  time-matched training was done for the flow model.
- **The checks of sections 4.1 and 4.4 train the model again.** They test the method, not
  the model file that the service uses.
- **Some test parts are small** (80 snapshots for Video Injection), so those results are
  uncertain.
- **The labels mark time periods more than single packets.** A measured delay is only as
  exact as the label of the attack start.
- **The data comes from two small lab networks.** No test was done on a different network.
- **Recorded files only.** The service scores an uploaded capture. It does not capture live
  traffic.

### 6. Is it ready for production?

No. The project is a proof of concept. It shows that a flow model can recognise known attack
types at the first packet of a flow, measures what it does on a recording that it did not
see, and identifies what blocks production use.

A production system would need:

1. More recordings of each attack type, so that the model does not learn one example.
2. Tests on other networks, and on attacks that come at any time in a recording.
3. A limit on the features that show the position in the recording, such as the flow
   duration.
4. A threshold for each network, and a lower false alarm rate.
5. Live capture.

### 7. Conclusions, lessons, and future work

#### 7.1 Conclusions

1. **The flow model is not yet a detector of new attacks, and this is the main result.** On a
   recording that it did not see, it finds 0% to 76% of the malicious snapshots (mean 34.6%,
   median 45.0%), and its alert is credible for five of nine attacks.
2. **The results are very different between recordings.** Three left-out recordings have a
   false positive rate of 7.6% to 12.0%, and four have a recall below 20%. No one number
   describes the model.
3. **The flow model is strong on attacks that it knows.** It finds 97.5% of the malicious
   snapshots in later flows of known recordings, and its alert comes at the first packet of a
   flow. This shows that the model can recognise an attack that it trained on. It does not
   show generalization.
4. **The pipeline works end to end.** Spark makes the features and trains the model, MLflow
   records the run, and a NumPy service with no Spark gives the same probabilities as Spark
   (largest difference 1.7e-16 on 1,192,117 snapshots).

#### 7.2 Lessons

1. **The split decides what a result means.** The same method gives a recall of 97.5% with a
   split by time in each recording, and a mean recall of 34.6% with a split by recording.
   Only the second split answers the question of the project, so a report must give it
   first.
2. **A result for all data together can hide a failure.** SSDP Flood and OS Scan have 92% of
   the test snapshots. The overall recall of 97.5% includes 0% for Mirai.
3. **A model can learn the recording and not the attack.** In the first experiments on the
   115 packet features, the supervised models used the position in the recording: with
   time-matched training, the ROC-AUC of ARP MitM went from 0.980 to 0.548. We found this
   only because we made a test for it. The flow features have the same signal in six of nine
   recordings (section 4.4).
4. **A good ROC-AUC is not a good detector.** Four left-out recordings have a ROC-AUC above
   0.99 and a recall of 1% to 64%, because the threshold from other recordings does not fit
   the new one. The threshold must be tested with the model.
5. **An alert needs a check, not only a time.** Fuzzing passes the credibility check with a
   recall of 1.2%, and the first alert of a capture can be one isolated false alarm. The
   credibility check, the placebo test, and the sustained alert came from such cases.
6. **Use one feature extractor for training and for the service.** The first experiments
   used the feature files of the dataset, which a service cannot calculate for a new
   capture. The flow model uses the PCAP files, and a hash of the feature schema in the model
   file stops a model with other features.
7. **A simple export makes the service small.** The trees of a Spark GBT are arrays. The
   export to JSON and NumPy removed Spark and Java from the service, and a comparison of all
   snapshots showed that the export is correct.
8. **Keep a record of each run and of each correction.** `results/RUNS.md` has the runs and
   the earlier conclusions that later results corrected. Without it, we could not have
   separated the correct results from the superseded ones.

#### 7.3 Future work

In order of importance:

1. **Use the left-out recording as the measure for each model change.** Select features and
   settings by the leave-one-out results, not by the test on known recordings.
2. **More data for each attack type.** Add recordings of the same attack types from other
   networks and other public datasets, so that a left-out recording is not also the only
   example of its attack. Then test on a network that is in no training recording.
3. **Set the threshold for each network.** Calibrate the threshold on benign traffic of the
   new network. This is the direct correction for the four recordings with a ROC-AUC above
   0.99 and a recall of 64% or less.
4. **Remove the timing signal from the flow features.** Do time-matched training for the flow
   model, limit or remove `flow_duration_ns`, `packet_count`, and `bytes_forward` for long
   flows, and measure the effect on the model that the service uses.
5. **Find the cause of the failures.** Mirai has 0% recall on known data and a false positive
   rate of 9.3% when left out. Active Wiretap and Video Injection have false positive rates
   of 12.0% and 7.6%.
6. **Give the uncertainty.** Repeat the folds with other seeds, and give an interval for each
   result. Some test parts have fewer than 100 snapshots.
7. **Combine the flow model with a model of normal traffic.** A model that learns only
   benign traffic needs no example of an attack. The PCA baseline of the earlier work was
   such a model, on the feature files of the dataset.
8. **Live capture**, and a table file in `results/` for the dashboard results of section 4.5.

### 8. Records

The flow model:

- `results/mlflow/flow_gbt.db` is the MLflow record of the training run of the model in
  `models/flow_gbt/` (section 3.2). To open it in the MLflow page:

```bash
mlflow ui --backend-store-uri sqlite:///results/mlflow/flow_gbt.db
```

- `results/flow_gbt_test_by_recording.csv` has the test results of section 4.2.
  `results/flow_packets_to_alert.csv`, `results/flow_leave_one_out.csv`, and
  `results/flow_clock_auc.csv` have the results of sections 4.3, 4.1, and 4.4. The results of
  section 4.5 come from the dashboard and have no table file.
- `results/RUNS.md` lists each run: the notebook version, the code version, the run time,
  the log, and the corrections that later results made.
- `results/logs/` has a copy of the Kaggle log of each run.
- `results/logs/07_flow_gbt_v2.log` is the log of the Kaggle run of notebook 07.

The earlier work on the 115 packet features:

- The other result tables in `results/`, and the other 14 files and the folder `baseline/`
  in `results/mlflow/`, are
  the records of the PCA baseline and of the supervised models. `results/RUNS.md` lists
  their runs.

The dataset:

- The flow snapshots and the Parquet data are not in this repository. They are calculated
  from the dataset (sections 3.1 and 3.2).
- The repository has no packets of the Kitsune dataset. The dataset has the licence GNU
  AGPL 3.0 on Kaggle. The repository has the trained models and the result tables, which
  are calculated from the dataset.

### Presentation

`doc/presentation_slides/FoxTrack_Presentation_Final.pdf` is the presentation as given
(9 slides). `FoxTrack_Presentation.pdf` and `FoxTrack_Presentation.pptx` are the earlier
13-slide draft.

### Team

| Team member | Contribution |
|---|---|
| Steven Anthony Salabao | Core implementation, experiments, models, dashboard |
| Xinghan Chen | Presentation, research figures, demo script; code review (Part 2) |
| Eliza Hall | Flow extraction, 63 features, training method and initial dashboard |

### References

- Mirsky, Y., Doitshman, T., Elovici, Y., and Shabtai, A. (2018). Kitsune: An Ensemble of
  Autoencoders for Online Network Intrusion Detection. Network and Distributed System
  Security Symposium (NDSS).
- Arp, D., Quiring, E., et al. (2022). Dos and Don'ts of Machine Learning in Computer
  Security. USENIX Security Symposium.
- Kitsune Network Attack Dataset, Kaggle:
  https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune
