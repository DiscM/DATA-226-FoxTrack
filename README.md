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
and supervised models. That work is in the [appendix](#appendix-earlier-work-on-the-115-packet-features).
The dashboard still has the PCA baseline as a second mode.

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
  attack, and if false alarms would explain an alert that early in at most 5% of cases
  (section A.5). A **placebo test** runs the same check at false "attack starts" in benign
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
attack type that the model did not see. "Credible" is the credibility check of section A.5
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

Table: `results/flow_clock_auc.csv`. This is the clock test of section A.8 on
the 63 flow features: benign snapshots before the attack, label 1 for the last 15% in time
order, training on eight recordings, ROC-AUC on the ninth.

| Recording | Clock strength | Gate (< 0.65) |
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

### Appendix: earlier work on the 115 packet features

The first version of the project used the 115 features for each packet that come with the
dataset. This appendix keeps its method and results. The PCA baseline is still in the
dashboard as a second mode. Two results of this work led to the flow model:

- A PCA baseline, trained on benign traffic only, gives a credible early detection for five
  of nine attacks (three to five with other settings). It detects Mirai, which the flow
  model misses.
- Supervised models on the 115 features looked better, but they had learned the position in
  the recording, not the attack (section A.8). The cause is most likely an error in the
  jitter statistics of the dataset, which the project cannot repair. The flow model thus
  calculates its own features from the PCAP files.

In this appendix, delays are in packets, because the feature files have no time values.

#### A.1 The baseline model

The baseline learns only from benign traffic. It needs no examples of attacks. This
approach follows the Kitsune paper, which also learns from the benign start of each
recording. The Kitsune paper uses an ensemble of autoencoders. This project uses a simpler
model, a PCA. The baseline is trained separately for each recording, on the benign period
before the attack:

| Part of the benign period | Use |
|---|---|
| First 70% | Fit a scaler and a PCA with 20 dimensions (Spark MLlib) |
| Next 15% | Set the alert threshold for a target false positive rate |
| Last 15%, and all packets after it | Test. This range has the attack start. |

The score of a packet is its PCA reconstruction error: the part of the packet that the
model of normal traffic cannot rebuild. Traffic that does not look like the training
traffic gets a high score.

#### A.2 The supervised models

Logistic regression and gradient-boosted trees (Spark MLlib) learn from labelled packets.
Each recording has only one attack start. A model that trains and tests on the same
recording thus cannot measure the delay at that start. The models train on eight
recordings and the test is the ninth. This shows if a model detects an attack type that it
did not see.

The training data is a random sample: at most 100,000 benign and 100,000 malicious packets
from each recording.

#### A.3 Alert rules

| Rule | An alert occurs when |
|---|---|
| Threshold | The score of one packet is more than the threshold |
| 3 of 5, 10 of 20 | k of the last n scores are more than the threshold |
| Mean of 100 | The mean of the last 100 scores is more than its threshold |

All rules use only past packets, so they can run on live traffic.

#### A.4 Measures

- **Detection delay:** the number of packets from the first malicious packet to the first
  alert.
- **Recall:** the part of the malicious packets that have an alert.
- **False alarm events:** an event is a sequence of alerts before the attack. Alerts with
  fewer than 100 packets between them are one event. An operator gets one alarm for one
  event.
- **Upper limit of the false alarm rate:** zero events in a limited number of packets does
  not prove a zero rate. The report gives the largest rate that agrees with the data, with
  95% confidence.

#### A.5 The credibility check

A detector that gives false alarms also gives an "alert" soon after each attack start, by
chance. A delay is thus counted only if two checks pass:

1. **The detector reacts to the attack.** The alert rate on malicious packets is at least
   5 times the alert rate on benign packets before the attack.
2. **False alarms cannot explain the delay.** A detector with no skill, and the same false
   alarms, would give an alert that quickly in at most 5% of cases.

A **placebo test** examines the check itself. The same evaluation runs at false "attack
starts" inside benign traffic, where no attack is. The check must accept almost none of
them.

#### A.6 Baseline: early detection

One setting for all attacks: a target false positive rate of 0.0001. The table shows two
alert rules.

| Attack | Delay, 3 of 5 | Delay, mean of 100 | Recall, 3 of 5 / mean of 100 | False alarm events, 3 of 5 / mean of 100 |
|---|---|---|---|---|
| OS Scan | **31** | **30** | 97.5% / 99.9% | 0 / 0 |
| Mirai | **613** | **42** | 87.8% / 100% | 0 / 4 |
| SSDP Flood | **4,057** | **4,077** | 99.9% / 100% | 0 / 0 |
| SSL Renegotiation | **4,229** | **4,035** | 65.7% / 87.7% | 0 / 2 |
| Active Wiretap | **3,907** | not credible | 0.1% / 5.4% | 0 / 53 |
| ARP MitM | not credible | not credible | 0.1% / 0.4% | 1 / 1 |
| SYN DoS | not credible | not credible | 16.4% / 14.5% | 5 / 9 |
| Fuzzing | not credible | not credible | 0.0% / 0.0% | 0 / 0 |
| Video Injection | not credible | not credible | 0.0% / 0.0% | 0 / 0 |

Delays are in packets. A delay in bold passed the credibility check.

- With the rule "3 of 5", five attacks have a credible detection, and seven of nine
  recordings have zero false alarm events.
- The 95% upper limit for zero events is approximately 1.5 events for each 100,000 packets
  for most recordings. For Mirai it is 16, because Mirai has only 18,244 benign test
  packets.
- The two rules have different strengths. The mean of 100 gives a higher recall and a much
  shorter delay for Mirai. The rule "3 of 5" gives fewer false alarm events.
- The detection of Active Wiretap is credible but not useful: the alert comes 3,907 packets
  after the start, and 0.1% of the malicious packets get an alert.
- The baseline detects the attacks that add much new traffic (scans, floods, the botnet).
  It does not detect the attacks that change the traffic only a little.

#### A.7 Ranking quality of all models

ROC-AUC on the test range of each recording. A value of 0.5 is chance. A value much less
than 0.5 shows that the model ranks benign packets above malicious packets.

| Attack | PCA baseline | Logistic regression | Trees, standard | Trees, time matched |
|---|---|---|---|---|
| SSDP Flood | **0.999** | 0.044 | 0.963 | 0.800 |
| SSL Renegotiation | **0.975** | 0.830 | 0.892 | 0.413 |
| Mirai | **0.946** | 0.065 | 0.067 | 0.392 |
| OS Scan | **0.936** | 0.240 | 0.801 | **0.936** |
| Video Injection | **0.934** | 0.435 | 0.441 | 0.523 |
| SYN DoS | 0.809 | 0.924 | 0.857 | **0.929** |
| Active Wiretap | 0.618 | 0.422 | 0.771 | 0.656 |
| Fuzzing | 0.405 | 0.400 | 0.197 | 0.537 |
| ARP MitM | 0.290 | 0.689 | 0.980 | 0.548 |
| **Median** | **0.934** | 0.422 | 0.801 | 0.548 |

- The baseline has the best median, although it is the only model that sees no labels.
- The supervised models fail on Mirai. Mirai was recorded on a different network, and what
  the models learned from the first network does not apply to the second.
- A good ROC-AUC does not prove good early detection. For Video Injection, the baseline has
  a ROC-AUC of 0.934, but at a strict threshold it detects no malicious packets. This is
  why the project reports the delay and the false alarm events, and not only the ROC-AUC.

#### A.8 The supervised models and the time in the recording

The standard trees have a ROC-AUC of 0.980 for ARP MitM. The figure below shows that this
number is not what it seems.

![Alert rate before and after the labelled attack start](reports/figures/alert_rate_near_attack_start.png)

For ARP MitM and Active Wiretap, the standard trees (orange) give alerts on benign packets
long before the attack. For Active Wiretap, the alerts also stop while the attack
continues. This led to a question:

> Did the model learn what an attack looks like, or did it only learn that attacks come
> near the end of each recording?

Two tests answer it.

**Test 1: the features contain a clock.** A model was trained on benign packets only, to
tell early packets from late packets. No attack packet is in this test. On a recording that
it did not see, this model has a ROC-AUC of more than 0.85 for six of nine recordings
(for example ARP MitM 0.996, SYN DoS 0.991, Active Wiretap 0.982). The attack model uses
the same features: the 10 most important features of the clock model have 59.7% of the
importance in the attack model.

**Test 2: time-matched training.** The trees were trained again with benign and malicious
packets from the same time in each recording. The time then gives no information. The
table uses a target false positive rate of 0.001 and the plain threshold.

| Recording | Measure | Standard training | Time-matched training |
|---|---|---|---|
| ARP MitM | ROC-AUC | 0.980 | 0.548 |
| ARP MitM | False alarm packets for each 100,000 | 21,854 | 423 |
| Active Wiretap | False alarm packets for each 100,000 | 47,588 | 69 |
| Active Wiretap | Recall | 73.1% | 0.1% |
| OS Scan | ROC-AUC | 0.801 | 0.936 |
| SYN DoS | ROC-AUC | 0.857 | 0.929 |

**The answer.** For ARP MitM and Active Wiretap, the model learned that attacks come near
the end. With time-matched training, the alerts before the attack stop, and the detection
stops too. For OS Scan and SYN DoS, the model learned what the attack looks like, and the
result became better.

A third test removed the 10 most important clock features. It did not correct the problem,
because the time information is in many features.

**Test of relative features (notebook 06).** Notebook 06 changes each
feature to its difference from the traffic before it:
`z = (x - mean of the baseline) / scale of the baseline`, where the baseline is the 50,000
packets that end 20,000 packets before the packet (`src/foxtrack/relative.py`). A slow change
(the clock) is in the baseline too, so it should go away. A sudden change (an attack start)
stays. The clock test then runs again on the relative features as a gate: a clock strength,
max(ROC-AUC, 1 - ROC-AUC), below 0.65 means that the clock is gone. Only then are the
supervised results on these features trustworthy. The trees are then trained again, with
standard and with time-matched training. On synthetic data with a slow clock, the clock
strength goes from more than 0.9 to near 0.5 (`tests/test_clock_gate.py`).

**Result: the gate passes for only 2 of 9 recordings.** Clock strength
(`results/clock_auc_relative.csv`):

| Attack | Raw features | Relative features |
|---|---|---|
| ARP MitM | 0.996 | 0.996 |
| Active Wiretap | 0.982 | 0.994 |
| SYN DoS | 0.991 | 0.925 |
| Fuzzing | 0.906 | 0.768 |
| OS Scan | 0.902 | 0.781 |
| Video Injection | 0.783 | 0.773 |
| SSDP Flood | 0.857 | 0.663 |
| SSL Renegotiation | 0.877 | **0.599** |
| Mirai | 0.599 | **0.516** |

- The relative features make the clock weaker in six recordings, but they remove it only in
  SSL Renegotiation (Mirai had no clock before). In ARP MitM and Active Wiretap it stays
  near 1.0. The time signal in these recordings is thus not a slow drift: the benign traffic
  changes in steps or changes its pattern, and a 50,000-packet baseline does not remove that.
  The most important clock features are f79, f76, and f78 (`clock_importance_relative.csv`).
- **The supervised results on relative features are trustworthy only for Mirai and SSL
  Renegotiation.** For the other seven recordings, a good result can still come from the
  clock.
- **The trees on relative features are weak.** With standard training, the ROC-AUC of the
  test recording is 0.43 to 0.63 in eight of nine recordings (SYN DoS: 0.86). The ROC-AUC of
  ARP MitM falls from 0.980 to 0.513, which agrees with the time-matched result (0.548): the
  trees no longer use the clock that the recordings share.
- **In the two clock-free recordings, one result is earlier than the baseline.** With
  standard training, rule 3 of 5, and target rate 0.0001, the trees detect SSL Renegotiation
  after 3,207 packets with zero false alarm events and a credible delay (the PCA baseline:
  4,229 packets with 3 of 5, 4,035 with the mean of 100). Mirai has no credible delay in any
  rule. With time-matched training, neither recording has a credible delay. One result in two
  recordings and eight rules can be chance, so it is not a result of the project.

**Cause of the clock that stays: the start value of the jitter statistics.** The three
most important clock features are f79, f76, and f78. The features f65 to f79 (52% of the
clock importance) are probably the channel jitter statistics: weight, mean, and variance of
the time between packets, for five decay rates. The dataset gives no names. This order
comes from the Kitsune feature order, and the data agrees with it:

- In ARP MitM, f76, f78, and f79 fall smoothly during the whole benign period. f76 falls by
  a factor of about 10^15, f78 and f79 by a factor of about 77. The fall of f76 is about 10
  times faster than the fall of f79, which agrees with the decay rates 0.1 and 0.01.
- The ratio variance / mean (f79 / f78) at the end of the benign period is 1.5e9 in ARP
  MitM, Active Wiretap, Fuzzing, SSL Renegotiation, and Video Injection. If one very large
  value J0 is in a statistic, this ratio is J0. 1.5e9 seconds is a Unix timestamp (July
  2017). The first jitter of each channel is thus probably the full timestamp (the time
  since 1970), not a time between two packets. This value then decays slowly, so the
  feature shows the time since the channel started: it is a clock in the feature
  extractor, not a property of the traffic. Mirai, the recording with no clock, does not
  have this value (ratio 3e3).
- The relative transform does not remove this clock for two reasons. First, the scale
  floor (1% of the spread of the first 50,000 packets) is very large, because the first
  packets have the largest values. Then the relative value is approximately the raw
  change divided by a constant. Without the floor, the clock strength of f78 and f79 falls
  from 0.93 to 0.58 and 0.63. Second, an exponential fall over 15 orders of magnitude is not
  a slow drift for a fixed baseline. A log before the relative transform gives 0.68 for
  f76, not 0.996.

The analysis is `scripts/analysis/jitter_clock.py` (single features in ARP MitM, not the
full clock test). A possible correction is to remove the 15 jitter features, or to use the
log of the jitter statistics, and then to run the clock gate again.

The results are in `results/supervised_relative_standard.csv` and
`results/supervised_relative_time_matched.csv` (runs 16 to 18 in `results/RUNS.md`).

The method has a cost: after the first 20,000 packets of an attack, the baseline starts to
contain the attack, and a long attack becomes less visible. The method thus suits early
detection, and packet recall of a long attack will be lower.

This result applies to any dataset where each recording has one attack at the end. A
supervised model can learn the position and not the attack, and a standard evaluation does
not show it. The risk is known in security research: Arp et al. (2022) list spurious
correlations, where a model learns a property of the dataset that is not related to the
security task, as a common fault of machine learning in security.

#### A.9 Checks of the evaluation

- **Placebo test.** The credibility check ran at 648 false attack starts in benign traffic.
  It accepted 5 of them (0.8%). The check permits a chance result in at most 5% of cases.
  The 5 cases are in Fuzzing and ARP MitM, where the benign traffic changes with time.
- **The placebo test also finds the time problem of the supervised models.** For the trees
  with standard training, it accepted 14 of 72 false attack starts in ARP MitM (19%), and 1
  of 576 in the other eight recordings. The check gives a credible delay of 0 packets for
  ARP MitM, and the placebo test shows that this result is not reliable: the model gives
  the same "detection" where no attack is. With time-matched training, the placebo test
  accepted 1 of 648 false starts.
- **The service agrees with the training run.** The service scores the demo packets with
  the exported models. The largest relative difference from the Spark scores is less than
  1e-10, and the delays in the replay are equal to the delays of the full run.

#### A.10 Test of other settings

The results above use two choices: the benign period is divided 70% / 15% / 15%, and the
moving mean uses the last 100 packets. Notebook 05 trained the baseline again with a
division of 60% / 20% / 20%, and with windows of 50, 100, and 200 packets. The table uses a
target false positive rate of 0.0001.

| Division | Alert rule | Credible detections (of 9) | Recordings with zero false alarm events (of 9) |
|---|---|---|---|
| 70/15/15 | 3 of 5 | 5 | 7 |
| 70/15/15 | Mean of 50 | 3 | 3 |
| 70/15/15 | Mean of 100 | 4 | 4 |
| 70/15/15 | Mean of 200 | 4 | 4 |
| 60/20/20 | 3 of 5 | 4 | 7 |
| 60/20/20 | Mean of 50 | 4 | 3 |
| 60/20/20 | Mean of 100 | 5 | 5 |
| 60/20/20 | Mean of 200 | 4 | 4 |

**The window size has a small effect.** With the division 70/15/15, the delay for Mirai is
42, 42, and 49 packets for windows of 50, 100, and 200. For OS Scan it is 29, 30, and 30.

**The division has a large effect on two attacks.** Credible delays in packets, with the
mean of 100:

| Attack | Division 70/15/15 | Division 60/20/20 |
|---|---|---|
| OS Scan | 30 | 30 |
| SSL Renegotiation | 4,035 | 4,035 |
| Mirai | 42 | 910 |
| SSDP Flood | 4,077 | not credible |
| Active Wiretap | not credible | 3,911 |
| SYN DoS | not credible | 27,332 |

- **Stable results:** the detection of OS Scan and SSL Renegotiation, with the same delays.
  ARP MitM, Fuzzing, and Video Injection are not detected in any setting.
- **Results that depend on the division:** the delay for Mirai, and the credibility of
  SSDP Flood and Active Wiretap. For Mirai, the recall stays at 99.6% or more, but the
  threshold changes from 0.13 to 0.87, because the second calibration range has a period of
  unusual benign traffic. The alert thus comes later.
- **The conclusion that stays:** three to five of nine attacks have a credible detection in
  each tested setting. With the two rules of the main results (3 of 5, and mean of 100), the
  count is four or five. The exact delay of an attack depends on the benign traffic that
  sets the threshold.

#### A.11 Test of sequential alert rules

Two alert rules were tested to make the alerts come earlier (`src/foxtrack/metrics.py`):

- **CUSUM.** Each score becomes its "surprise" against the calibration packets,
  -log(p), where p is the part of the calibration scores that are at least as high. In
  normal traffic the surprise has a mean of 1. The CUSUM adds the surprise minus a reference
  value (2) and goes back to 0 in normal traffic. A small rise that continues should thus
  give an early alert.
- **Adaptive.** Each score is compared with the scores of the 20,000 packets that end 5,000
  packets before it: (log score - median) / robust scale. A slow change of normal traffic
  should thus give no false alarm.
- **Adaptive CUSUM.** The CUSUM of the adaptive values.

The rules ran on the baseline scores of all packets. The exported models of run 9 scored
the packets again, with NumPy. The plain thresholds of this new scoring agree with the
Kaggle run (largest relative difference 4.5e-13), and all 108 rows of `baseline_pca.csv`
are the same. The settings were selected before the test and were not tuned. The results
are in `results/sequential_rules.csv`. Target false positive rate 0.0001:

| Rule | Credible detections (of 9) | Recordings with zero false alarm events (of 9) |
|---|---|---|
| 3 of 5 (main result) | 5 | 7 |
| Mean of 100 (main result) | 4 | 4 |
| CUSUM | 3 | 3 |
| Adaptive | 3 | 2 |
| Adaptive CUSUM | 2 | 5 |

Credible delays in packets:

| Attack | 3 of 5 | Mean of 100 | CUSUM | Adaptive | Adaptive CUSUM |
|---|---|---|---|---|---|
| OS Scan | 31 | 30 | not credible (11,908) | 0 (26 events) | not credible (11,927) |
| Mirai | 613 | 42 | 44 | 41 (18 events) | 17 (12 events) |
| SSDP Flood | 4,057 | 4,077 | 4,487 | 424 (3 events) | 4,391 |
| SSL Renegotiation | 4,229 | 4,035 | 4,314 | not credible | not credible |
| Active Wiretap | 3,907 | not credible | not credible | not credible | not credible |

**The answer: no new rule is better than the rules of the main results.**

- **CUSUM is late, because normal traffic comes in long bursts.** In a burst, many benign
  packets have a high score. The CUSUM adds them, so the highest value in the calibration
  packets is large: about 1,500 for OS Scan and 7,500 for Active Wiretap. The threshold is
  thus high, and the CUSUM needs thousands of packets to reach it, also for a strong
  attack. For OS Scan the alert comes after 11,908 packets, not 30.
- **The adaptive rule gives more false alarm events, not fewer.** The scores of the recent
  packets vary less than the scores of the calibration packets, so one benign peak gives a
  large value. For SYN DoS it gives 47 events, the mean of 100 gives 9.
- **The adaptive CUSUM removes false alarms but also detections.** Five recordings have zero
  events (Active Wiretap: 0, the mean of 100: 53). But it detects only Mirai and SSDP Flood.
- **One possible gain, with a setting that was not the main setting.** With a reference value
  of 1.5, the CUSUM detects SSL Renegotiation after 3,161 packets, with zero false alarm
  events and 99.3% recall (the mean of 100: 4,035 packets, 2 events, 87.7%). This setting
  was one of six in a sensitivity test. One good result in six can be chance, so it is not a
  result of the project. It must be tested on other data.

The short rules work better on this data because they forget a benign burst after 5 or 100
packets. The service and the notebooks do not use the new rules. The code stays in
`metrics.py`, with tests, for tests on other data.

#### A.12 Test of feature sets without the clock

The baseline was trained again without the clock features, with
`scripts/analysis/feature_sets.py` (NumPy, the same training as notebook 02). With all
115 features, the scores agree with run 9 (largest relative difference 4.6e-10), and all
108 rows are equal to `baseline_pca.csv`. Feature sets:

- **all:** the 115 features (the main result).
- **no jitter:** without the jitter features f65 to f79 (100 features).
- **no drift:** no jitter, and also without the features that drift in the training
  packets of the recording (0 to 6 more features, mostly f108).
- **log jitter (post hoc):** all 115 features, with the jitter features as
  sign(x) log(1 + |x|). This set was selected after the first three results.

Credible delays in packets (false alarm events), target false positive rate 0.0001:

| Attack | 3 of 5: all | 3 of 5: no jitter | 3 of 5: log jitter | Mean of 100: all | Mean of 100: no jitter | Mean of 100: log jitter |
|---|---|---|---|---|---|---|
| OS Scan | 31 (0) | 31 (0) | 31 (0) | 30 (0) | 1 (0) | 43 (1) |
| Mirai | 613 (0) | 611 (0) | 613 (0) | 42 (4) | 44 (3) | 41 (7) |
| SSDP Flood | 4,057 (0) | 4,058 (1) | 0 (0) | 4,077 (0) | 4,076 (0) | 4,077 (0) |
| SSL Renegotiation | 4,229 (0) | not credible (0) | 3,207 (0) | 4,035 (2) | not credible (1) | not credible (4) |
| Active Wiretap | 3,907 (0) | 3,925 (0) | not credible (0) | not credible (53) | not credible (29) | not credible (43) |
| ARP MitM | not credible (1) | not credible (1) | not credible (0) | not credible (1) | 8,613 (1) | 8,605 (1) |
| Credible (of 9) | 5 | 4 | 4 | 4 | 4 | 4 |

The set "no drift" gives the same delays as "no jitter" (`results/feature_sets.csv`).

**Removing the clock does not increase the number of detected attacks. It changes which
attacks are detected.**

- **The jitter features carry a real signal.** In the first 5,000 attack packets, 90% of
  the reconstruction error of SSL Renegotiation and 92% of OS Scan come from the jitter
  features (calibration packets: 4% and 11%). A new channel gets the large start value of
  about 1.5e9, so these features show new channels. Without them, SSL Renegotiation is not
  detected. OS Scan is still detected, because other features also change.
- **Without the jitter features, ARP MitM is detected for the first time** (mean of 100,
  8,613 packets, 1 false alarm event), and OS Scan is detected after 1 packet, not 30.
- **The log of the jitter features gives the fewest false alarms** (8 of 9 recordings with
  zero events with 3 of 5) and the earliest delay for SSL Renegotiation (3,207 packets).
  But it was selected after the results, so it is not a result of the project.
- Each set detects 5 different attacks with one of the two main rules. Four sets and many
  rules were compared, so a difference of one attack can be chance.

For the baseline, the clock is less of a problem than for the trees: the baseline sees no
labels, so it cannot learn "late = attack". The clock in the jitter features is a fault of
the feature extractor, but the same fault also marks new channels. A correct "new channel"
feature, calculated from the raw packets, could keep the signal without the clock. The
feature files have no packet times, but the Kitsune dataset on Kaggle also has the PCAP file
of each recording (4.2 GB in total). Such a feature can thus be calculated from the PCAP
files. This project did not do it.

#### A.13 Trees without the jitter features

Notebook 06 ran again with the raw features without f65 to f79 (100 features;
`FEATURE_MODE = "raw"`, `DROP_JITTER = True`; runs 19 to 21).

**The clock gate passes for 4 of 9 recordings** (raw features: 1 of 9; relative features:
2 of 9). Clock strength (`results/clock_auc_raw_no_jitter.csv`):

| Attack | All 115 features | Without jitter | Gate |
|---|---|---|---|
| ARP MitM | 0.996 | 0.999 | fail |
| Active Wiretap | 0.982 | 0.974 | fail |
| Fuzzing | 0.906 | 0.892 | fail |
| Video Injection | 0.783 | 0.744 | fail |
| SSDP Flood | 0.857 | 0.677 | fail |
| OS Scan | 0.902 | **0.626** | pass |
| SYN DoS | 0.991 | **0.594** | pass |
| SSL Renegotiation | 0.877 | **0.515** | pass |
| Mirai | 0.599 | **0.511** | pass |

**The remaining clock is in the slowest decay rate.** 14 of the 15 most important clock
features (`clock_importance_raw_no_jitter.csv`) are statistics with the decay rate 0.01
(the longest memory): f108 to f113, f58 to f64, and f12 to f14. Only f9 has a different
rate. These statistics also need a long time to settle after the recording starts.

**Results in the four recordings with no clock** (target false positive rate 0.0001):

| Attack | ROC-AUC, standard | ROC-AUC, time-matched | Best credible delay | PCA baseline (3 of 5) |
|---|---|---|---|---|
| OS Scan | 0.978 | 0.936 | 31 packets (time-matched, 3 of 5, 0 events) | 31 |
| SSL Renegotiation | 0.973 | 0.625 | none | 4,229 |
| SYN DoS | 0.921 | 0.893 | none | none |
| Mirai | 0.275 | 0.188 | none | 613 |

- **The trees find SSL Renegotiation and SYN DoS packets well, but late.** In two
  recordings with no clock, the ROC-AUC is more than 0.9 with standard training. This is now
  a trustworthy result. But the first alert comes late. For SYN DoS, the trees with 3 of 5
  give the first alert after 27,481 packets, with zero false alarm events and 13.6% packet
  recall. The PCA baseline does not detect SYN DoS. The delay is not credible, so this is
  detection of a running attack, not early detection.
- **For early detection, the trees are not better than the PCA baseline.** Only OS Scan has
  a credible delay (31 packets, the same as the baseline). The trees do not detect Mirai.
- In the five recordings that fail the gate, the tree results can still come from the clock.

#### A.14 Trees without the jitter and the slowest statistics

Notebook 06 ran again without the jitter features and without the 23 statistics with the
decay rate 0.01: f12 to f14, f27 to f29, f58 to f64, f77 to f79, and f108 to f114 (80
features; `DROP_SLOW = True`; runs 22 to 24).

**The clock gate passes for 6 of 9 recordings.** Clock strength
(`results/clock_auc_raw_no_jitter_no_slow.csv`):

| Attack | All 115 | Without jitter (100) | Without jitter and slow (80) | Gate |
|---|---|---|---|---|
| ARP MitM | 0.996 | 0.999 | 0.599 | pass |
| Mirai | 0.599 | 0.511 | 0.509 | pass |
| OS Scan | 0.902 | 0.626 | 0.536 | pass |
| SSDP Flood | 0.857 | 0.677 | 0.645 | pass |
| SYN DoS | 0.991 | 0.594 | 0.518 | pass |
| Video Injection | 0.783 | 0.744 | 0.532 | pass |
| Active Wiretap | 0.982 | 0.974 | 0.677 | fail |
| SSL Renegotiation | 0.877 | 0.515 | 0.664 | fail |
| Fuzzing | 0.906 | 0.892 | 0.660 | fail |

- **The clock moves to the next slowest decay rate.** The most important clock features are
  now f9 to f11, f51 to f57, and f101 to f106: the statistics with the decay rate 0.1. Each
  removal makes the clock weaker, but the next slowest statistics then carry it. SSL
  Renegotiation passed the gate with 100 features and fails with 80.
- **The trees find almost no early detection.** In the six recordings with no clock, the
  ROC-AUC is 0.936 (OS Scan), 0.918 (SYN DoS), 0.819 (SSDP Flood), 0.694 (ARP MitM), 0.577
  (Video Injection), and 0.145 (Mirai). At the target rate 0.0001, only OS Scan has a
  credible delay: 31 packets with 3 of 5, but with 14 or 15 false alarm events (the PCA
  baseline: 31 packets, 0 events). The other attacks are found late, or not at all.
- **The PCA baseline also loses with these features.** With the same 80 features, the
  baseline detects 3 of 9 attacks with each main rule (115 features: 5 and 4). It loses
  Active Wiretap and ARP MitM (`results/feature_sets.csv`, set `no_jitter_no_slow`).

**Conclusion of sections A.8 and A.12 to A.14.** The features that carry the clock also
carry a large part of the attack signal: they are the long-memory statistics. When the
clock is removed, the trees become trustworthy, but they lose their early detections. For
early detection on this dataset, the PCA baseline with all 115 features stays the best
method. It sees no labels, so the clock cannot give it a false detection.

#### A.15 Limits of the earlier work

- **The labels mark time periods more than single packets.** Three attack starts are round
  numbers (packet 1,300,000 or 1,300,005). In Mirai, each packet after the start has the
  label malicious. For SSDP Flood, the labelled start is one isolated packet, and the dense
  flood starts 8,307 packets later. A measured delay is only as exact as the label of the
  attack start.
- **Delays are in packets, not seconds.** The feature files have no time values. The
  project thus makes no statement about response time. The PCAP files of the dataset have
  the packet times, so a delay in seconds can be calculated from them.
- **The false alarm rate is still high for a real network.** A real network carries
  thousands of packets each second.
- **Four attacks are not detected:** ARP MitM, SYN DoS, Fuzzing, and Video Injection. A
  PCA is a simple model.
- **The benign traffic changes with time.** The measured false alarm rate is more than the
  target in most recordings. In Active Wiretap the change is large. The threshold thus
  depends on the benign packets that set it, and so does the delay (section A.10).
- **The data comes from two small lab networks.** A model that is trained on one network
  does not transfer to a different one.
- **The credibility check assumes that false alarm events occur at a constant rate.** It is
  an approximation.
- **Time-matched training can also remove a real signal.** Benign packets in the attack
  period are possibly affected by the attack.
- **The dataset gives no feature names.** The order of the features is an inference
  from the Kitsune feature order. With this order, the strongest clock features are jitter
  statistics that keep a start value of about 1.5e9 seconds (section A.8). The project did
  not determine what the other clock features measure.
- **The clock is not fully removed.** Relative features remove it in one more recording
  (section A.8). Without the jitter features, four of nine recordings pass the clock gate
  (section A.13); without the slowest statistics too, six of nine (section A.14). But then
  the trees lose their early detections.

#### A.16 Conclusions of the earlier work

1. **A model of normal traffic is the trustworthy method for early detection on this
   dataset.** It detects five of nine attacks with zero false alarm events in the main
   setting, and three to five with other settings. It cannot learn when attacks occur,
   because it sees no labels.
2. **The false alarm rate, not the model score, limits early detection.** A short delay is
   proof of early detection only if false alarms cannot explain it.
3. **Good supervised results on this type of dataset need a check for the time in the
   recording.** Without the check, two of the best supervised numbers in this project
   would be wrong.

### References

- Mirsky, Y., Doitshman, T., Elovici, Y., and Shabtai, A. (2018). Kitsune: An Ensemble of
  Autoencoders for Online Network Intrusion Detection. Network and Distributed System
  Security Symposium (NDSS).
- Arp, D., Quiring, E., et al. (2022). Dos and Don'ts of Machine Learning in Computer
  Security. USENIX Security Symposium.
- Kitsune Network Attack Dataset, Kaggle:
  https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune
