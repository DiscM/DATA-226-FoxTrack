# FoxTrack

**Early attack detection on large-scale network traffic.** DATA 226 group project.

FoxTrack detects attacks in network traffic. Its model is the **Flow GBT**: a
gradient-boosted tree model that scores each network flow early, after its first packets.
Upload a recorded capture (PCAP or PCAPNG) to the dashboard, and it shows the alerts and the
flows with the highest score.

It uses the [Kitsune Network Attack Dataset](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune):
21.0 million packets in nine recordings, one attack type in each recording. The Flow GBT uses
the PCAP files of the dataset.

![The dashboard: the Flow GBT after an upload of the Mirai capture](reports/figures/dashboard_flow_upload.png)

**Primary results**

- **Known recordings.** The Flow GBT, trained on the flows of all nine recordings, finds
  97.5% of the malicious flow snapshots in the test part, with a false positive rate of 0.43%
  (ROC-AUC 0.990). These numbers are mostly SSDP Flood and OS Scan. It misses Mirai (0%
  recall) and finds 44% of SSL Renegotiation ([section 4.1](#41-test-on-later-flows-of-the-same-recordings)).
- **Early.** When the model gives an alert for a malicious flow, the alert comes at the
  first packet of the flow in 20,111 of 20,126 cases
  ([section 4.2](#42-packets-to-the-first-alert)).
- **A recording that the model did not see.** With one recording left out of the training,
  the model gives a credible alert for five of nine attacks, and it finds 0% to 76% of the
  malicious snapshots. The 97.5% is thus for attacks that the model trained on
  ([section 4.3](#43-leave-one-recording-out)).
- **Timing.** The flow features show the position in the recording for six of nine
  recordings. The alerts follow this signal in one recording only
  ([section 4.4](#44-timing-test)).
- The system is a proof of concept. It is not ready for a production network.

The project started with models on the 115 packet features of the dataset: a PCA baseline
and supervised models. The dashboard still has the PCA baseline as a second mode. The code,
notebooks 01 to 06, and the result tables of that work are in the repository, and
`results/RUNS.md` lists its runs.

| Part | Technology |
|---|---|
| Data processing | Apache Spark (PySpark), Parquet |
| Models | Spark MLlib: gradient-boosted trees (Flow GBT); earlier work: PCA, logistic regression |
| Packet capture parsing | dpkt (PCAP and PCAPNG) |
| Experiment records and model source | MLflow |
| Service | FastAPI, NumPy (the Flow GBT and the PCA baseline need no Spark) |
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

Open http://127.0.0.1:8000 and select **Flow GBT** in the **Dashboard mode** menu. (With no
demo packets for the PCA baseline, the dashboard opens in this mode.) The trained model is in
`models/flow_gbt/`, so no training or download of a model is necessary.

1. Get a capture. For a first look, download `Mirai Botnet/Mirai_pcap.pcap` (75 MB) and
   `Mirai Botnet/mirai_labels.csv` from the
   [dataset page](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune).
   A capture of your own network also works (Ethernet, PCAP or PCAPNG).
2. Under **Score a capture**, select the capture file. The label file is optional: with it,
   the dashboard also shows recall, false alarms, and the delay after the first malicious
   snapshot.
3. Select **Score capture**. The Mirai capture takes about 12 seconds.

The dashboard shows the snapshots with an alert, the first alert, the first sustained alert
(see [Use the API](#3-use-the-api)), a chart of the highest flow score over time, and the 15 flows with the highest score. The service deletes the
uploaded files after the request. The upload limit is 1,024 MB (`FOXTRACK_MAX_UPLOAD_MB`).

The model was trained on the nine Kitsune captures, so a Kitsune capture is not a fair test
of the model: most of it was training data. It is a good demo. This scores a recorded file;
it is not live capture.

### 2. Replay the PCA baseline (optional)

The **PCA baseline** mode replays recorded packets. These packets are a part of the Kitsune dataset, so
they are not in this repository. Put them in the folder `demo_data/` in one of two ways:

- **From the Kaggle run of notebook 02 (all nine recordings, 27 MB):** the files are in the
  output of the Kaggle notebook `foxtrack-02-baseline-anomaly`, in the folder
  `baseline/demo`. Open the notebook on Kaggle, select **Output**, download the nine `.npz`
  files of that folder, and copy them to `demo_data/`. The notebook is in the Kaggle
  account of the project owner, so you need access to it. If you run notebook 02 in your
  own account, the same folder is in your own output.
- **From the public dataset:** download the two files of a recording from the
  [dataset page](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune)
  into a folder with the same name as on Kaggle, then build the demo file. Mirai is the
  smallest recording (1.4 GB). The other feature files are 5 to 12 GB each.

```
kitsune/Mirai Botnet/Mirai_dataset.csv
kitsune/Mirai Botnet/mirai_labels.csv
```

```bash
pip install pandas
```

```bash
python scripts/make_demo_data.py kitsune
```

Then start the service again, and select **PCA baseline** in the **Dashboard mode** menu.
Select a recording, then select **Replay**. The dashboard sends 10,000 recorded packets
through the detector and shows the score, the alerts, the detection delay, and the false alarm
events.

Good recordings for a first look:

| Recording | What it shows |
|---|---|
| Mirai | A credible detection, 42 packets after the attack start |
| OS Scan | A credible detection with zero false alarm events |
| Active Wiretap | An alert that is not credible |
| ARP MitM | An attack that the model does not detect |

### 3. Use the API

The API page is at http://127.0.0.1:8000/docs.

| Endpoint | Purpose |
|---|---|
| `POST /api/flow-gbt/score` | **Flow GBT:** score an uploaded capture (`pcap`), with optional per-packet labels (`labels`) |
| `GET /api/flow-gbt/results` | Flow GBT: test metrics, overall and for each recording |
| `GET /api/models` | PCA baseline: the trained models and their settings |
| `POST /api/predict` | Scores and alerts for a sequence of packets (115 features each) |
| `POST /api/sessions` | Start a detector that keeps its history, for a stream of packets |
| `POST /api/sessions/{id}/packets` | Send the next packets of the stream |
| `GET /api/demo/{model}` | Replay the recorded packets near the attack start |
| `GET /api/results` | Results of the full recordings for one setting |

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

### 4. Use the PCA models of the MLflow record

MLflow is the link between training and deployment. Each training run on Kaggle records its
parameters, its metrics, and its trained model in MLflow. The service can take its models
from that record:

```bash
pip install mlflow
```

```bash
FOXTRACK_MLFLOW_DIR=results/mlflow/baseline uvicorn foxtrack.api.app:app --app-dir src
```

The service then selects the newest completed run of each attack. `GET /api/models` and the
dashboard show the MLflow run of each model. With no `FOXTRACK_MLFLOW_DIR`, the service
reads the model files in `models/pca_baseline/`, which are copies of the same models.

To use the models of a new training run, download `mlflow.db` and the folder `mlruns` from
the output of notebook 02, put them in one folder, and set `FOXTRACK_MLFLOW_DIR` to it.

### 5. Run the tests

The tests need Java 17 or later, because some of them start Spark.

```bash
pip install -r requirements.txt
```

```bash
pytest
```

Run the test suite with `pytest`.

### 6. Train the models again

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
| `01_kaggle_setup_etl` | The Kitsune dataset | Convert the CSV files to Parquet with Spark | 12 minutes |
| `02_baseline_anomaly` | Output of notebook 01 | Train and evaluate the baseline; export the models | 11 to 14 minutes |
| `03_supervised_leave_one_out` | Output of notebook 01 | Train and evaluate the supervised models | 48 minutes |
| `04_time_confound_test` | Output of notebook 01 | Test if the supervised models learned the time | 27 to 42 minutes |
| `05_settings_test` | Output of notebook 01 | Train the baseline with other settings | 19 minutes |
| `06_relative_features` | Output of notebook 01 | Remove the clock from the features, test it, and train the trees again | 3 runs, 49 to 70 min each |
| `07_flow_gbt` | Dataset `ymirsky/network-attack-dataset-kitsune` (PCAP and label files) | Extract the flow snapshots, train the flow GBT, export it to NumPy | about 11 min |

You do not need to run the notebooks to see their results. The folder `notebooks/executed/`
has each notebook with the output of its Kaggle run. GitHub shows them in the browser.

### Offline flow-based model

FoxTrack also has an offline flow-based path. It extracts the version-2, 63-feature flow
snapshots from PCAP files, trains a Spark MLlib GBT classifier, records the run in MLflow,
and can score another PCAP in batches. This is separate from the existing 115-feature PCA
API and does not add live capture. Training and scoring need Java and the full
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

The training method is in report section 3.2.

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

The dashboard always offers **PCA baseline** and **Flow GBT** modes. The PCA view remains the
default; the Flow GBT view reports test ROC-AUC, PR-AUC, precision, recall, false-positive
rate, threshold, snapshot counts by split, and the test results of each recording. Its
flow-snapshot metrics are not directly comparable to the PCA view's packet-level
early-detection results. With no trained flow model, the Flow GBT view shows the commands to
train one.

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
src/foxtrack/anomaly.py      baseline model: scaler and PCA (Spark MLlib)
src/foxtrack/supervised.py   logistic regression and gradient-boosted trees, clock test and clock gate
src/foxtrack/relative.py     relative features: each feature compared with the traffic before it
src/foxtrack/metrics.py      delay, alert rules, false alarm events, credibility, placebo
src/foxtrack/serving/        the trained detector in NumPy, and the loader for an MLflow record
src/foxtrack/flow.py         offline PCAP-to-flow extraction, Spark GBT training, and scoring
src/foxtrack/flow_feature_schema.json  portable version-2 flow feature schema
src/foxtrack/flow_extract.py Python PCAP parser and flow feature extractor
src/foxtrack/flow_serving.py the flow GBT in NumPy, its export from Spark, and capture scoring
src/foxtrack/demo.py         builds the demo packets from downloaded dataset files
src/foxtrack/api/            the FastAPI service and the dashboard page
models/pca_baseline/     nine trained models
models/flow_gbt/         the flow GBT for PCAP upload (NumPy JSON) and its training metadata
demo_data/               10,000 packets near each attack start (not in git, see Quick start)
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

#### 3.2 The flow model

The flow model and its training method come from the `evil_gbt_flow_model` branch
(Naxodile), in `src/foxtrack/flow_extract.py` and `src/foxtrack/flow.py`.

1. **Flows.** The extractor reads the packets in order and groups them into flows. A TCP or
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

#### 3.3 Measures and checks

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

`scripts/flow_checks.py` runs the checks of sections 4.2 to 4.4 (2026-12-01, in a cloud
session; method and run times in `results/RUNS.md`). The checks of sections 4.3 and 4.4
train a GBT with the settings of the flow model again. They do not use `models/flow_gbt/`.

### 4. Results

#### 4.1 Test on later flows of the same recordings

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

- **The overall numbers are mostly SSDP Flood and OS Scan.** All test snapshots together give
  ROC-AUC 0.990 and recall 97.5%, but Mirai has 0% recall, SSL Renegotiation 44%, and Video
  Injection 0% (2 malicious test snapshots).
- **The test is on the same nine networks and attacks as the training**, in later flows. It
  does not show how the model works on a new network. Section 4.3 tests a recording that the
  model did not see.
- **A Kitsune capture is not a fair demo input.** Most of it was training data. For example,
  the full Mirai capture gives 57.8% recall and 76 false alarms before the attack.
- The time-ordered split puts few snapshots in some test parts (80 for Video Injection), so
  these results are uncertain.

#### 4.2 Packets to the first alert

Table: `results/flow_packets_to_alert.csv`. The test part has
22,080 malicious flows. The model in `models/flow_gbt/` gives an alert for 20,126 of them
(91%), and for 20,111 of these at the first snapshot (after one packet). Mirai has no alert
for its 1,942 malicious test flows. Active Wiretap has an alert for 6 of 9, with a median of
20 packets. 16 of 3,204 benign test flows have an alert, all in Mirai.

#### 4.3 Leave one recording out

Table: `results/flow_leave_one_out.csv`. The model trains on the
train part of eight recordings, the threshold comes from their validation part, and the test
is the full ninth recording. Each attack type is in one recording only, so this is a test on an
attack type that the model did not see. "Credible" is the credibility check of section 3.3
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
  types.** The recall of 97.5% is for later flows of known recordings.
- The two recall columns do not have the same denominator: the first is the test part of the
  recording, the second is the full recording.
- Fuzzing passes the credibility check with a recall of 1.2%, so it is not a useful detection.
- For OS Scan, SYN DoS, ARP MitM, and Fuzzing the ROC-AUC is above 0.99 but the recall is
  much lower: the threshold from the other eight recordings is too high for the new one.
- The placebo test accepts 1 of 54 false attack starts (Video Injection).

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

### 5. Limits

- **The model does not detect most attack types that it did not train on** (section 4.3).
  Each attack type is in one recording, so the model has one example of each.
- **Mirai is not detected in the test part** (0% recall), and the full Mirai capture gives
  76 false alarms before the attack.
- **The flow features show the position in the recording** for six of nine recordings
  (section 4.4). The effect on the model in `models/flow_gbt/` was not measured, and no
  time-matched training was done for the flow model.
- **The checks of sections 4.3 and 4.4 train the model again.** They test the method, not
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

### 7. Conclusions

1. **The flow model is strong on attacks that it knows.** It finds 97.5% of the malicious
   snapshots of known recordings, and its alert comes at the first packet of a flow.
2. **It is not yet a detector of new attacks.** On a recording that it did not see, it gives
   a credible alert for five of nine attacks and finds 0% to 76% of the malicious snapshots.
3. **One good test result is not sufficient.** A model must be tested on traffic that it did
   not see, and the time and the cause of its alerts must be examined.

### 8. Records

- `results/RUNS.md` lists each Kaggle run: the notebook version, the code version, the run
  time, the log, and the corrections that later results made.
- `results/logs/` has a copy of the Kaggle log of each run.
- `results/mlflow/` also has the MLflow records of the confound test (three files) and of
  the settings test.
- `results/mlflow/baseline/` has the MLflow record of the final baseline run: the database,
  the model file of each run, and a CSV summary. The service can load its models from it
  (see Quick start, step 4). To open the record in the MLflow page:

```bash
mlflow ui --backend-store-uri sqlite:///results/mlflow/baseline/mlflow.db
```

- The score for each packet (335 MB) and the Parquet data stay in the output of the Kaggle
  notebooks. They are too large for this repository.
- The repository has no packets of the Kitsune dataset. The dataset has the licence GNU
  AGPL 3.0 on Kaggle. The repository has the trained models and the result tables, which
  are calculated from the dataset. To make the figure again, download the
  score files and run:

```bash
python scripts/plot_alert_rate_near_onset.py <scores_dir>
```

### References

- Mirsky, Y., Doitshman, T., Elovici, Y., and Shabtai, A. (2018). Kitsune: An Ensemble of
  Autoencoders for Online Network Intrusion Detection. Network and Distributed System
  Security Symposium (NDSS).
- Arp, D., Quiring, E., et al. (2022). Dos and Don'ts of Machine Learning in Computer
  Security. USENIX Security Symposium.
- Kitsune Network Attack Dataset, Kaggle:
  https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune
