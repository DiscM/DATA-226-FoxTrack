# Record of runs

This file is the record of each run on Kaggle, the code version that it used, and what it
showed. All times are UTC. All runs used a Kaggle CPU notebook (4 cores, 30 GB RAM).

## Notebooks with their run output

The folder `notebooks/executed/` has the six Kaggle notebooks as Kaggle ran them, with the
output of each cell. The Kaggle username in file paths is replaced with `<kaggle-user>`.

| File | Run in the table below |
|---|---|
| `01_kaggle_setup_etl_run.ipynb` | 1 |
| `02_baseline_anomaly_run.ipynb` | 10 |
| `03_supervised_leave_one_out_run.ipynb` | 15 |
| `04_time_confound_test_clock_run.ipynb` | 11 |
| `04_time_confound_test_time_matched_run.ipynb` | 12 |
| `04_time_confound_test_drop_clock_run.ipynb` | 13 |
| `05_settings_test_run.ipynb` | 14 |


Notebook 01 read 59.7 GB of feature files and wrote 6.4 GB of Parquet data
(21,017,597 rows).

## How to verify a result

Each result has four records that agree with each other:

1. **The Kaggle notebook version.** Kaggle keeps each run with its code, its full log, and its
   output files. Open the notebook in your Kaggle account and select the version.
2. **The run log** in `results/logs/`. It is a copy of the Kaggle log. The Kaggle username in
   file paths is replaced with `<kaggle-user>`.
3. **The code version.** Each log has a line `Code version: <commit>`. That commit is in the
   git history of this repository, so the exact code of the run is available.
4. **The result table** in `results/`. Each table is the CSV text that the run printed in its
   log.

To make a result again: check out the commit, import the notebook into Kaggle, add the
dataset `ymirsky/network-attack-dataset-kitsune` (notebook 01) or the output of notebook 01
(other notebooks), and run all cells.

## Runs

| # | Kaggle notebook | Version | Code commit | Completed | Run time | Log | Result table |
|---|---|---|---|---|---|---|---|
| 1 | Notebook 01 (ETL), run by the project owner | 3 | 538bbc5 or later | 2026-11-21 23:02 | 11 min 39 s | see `notebooks/executed/` | `summary.json` in the Kaggle output |
| 2 | `foxtrack-02-baseline-anomaly` | 1 | e373171 | 2026-11-21 23:52 | 12 min 34 s | `02_baseline_v1.log` | replaced by run 9 (see git history of `baseline_pca.csv`) |
| 3 | `foxtrack-03-supervised-leave-one-out` | 1 | 91c856c | 2026-11-22 00:36 | 47 min 50 s | `03_supervised_v1.log` | `supervised_leave_one_out.csv` |
| 4 | `foxtrack-04-confound-clock` | 1 | e6f9ea8 | 2026-11-22, before 01:37 | 26 min 40 s | `04_confound_clock_v1.log` | `clock_auc.csv` |
| 5 | `foxtrack-04-confound-time-matched` | 1 | e6f9ea8 | 2026-11-22, before 01:37 | 26 min 56 s | `04_confound_time_matched_v1.log` | `supervised_time_matched.csv` |
| 6 | `foxtrack-04-confound-drop-clock` | 1 | e6f9ea8 | 2026-11-22 01:39 | 41 min 57 s | `04_confound_drop_clock_v1.log` | `supervised_drop_clock.csv` |
| 7 | `foxtrack-02-baseline-anomaly` | 2 | 27069f9 | 2026-11-22 01:48 | 10 min 39 s | `02_baseline_v2_moving_mean.log` | replaced by run 9 |
| 8 | `foxtrack-02-baseline-anomaly` | 3 | 6c4ff4c | 2026-11-22 02:12 | 10 min 35 s | `02_baseline_v3_events_placebo.log` | same numbers as run 9 |
| 9 | `foxtrack-02-baseline-anomaly` | 4 | fb9e2d9 | 2026-11-22 02:42 | 13 min 33 s | `02_baseline_v4_model_export.log` | `baseline_pca.csv`, `models/pca_baseline/`; demo packets in the Kaggle output |
| 10 | `foxtrack-02-baseline-anomaly` | 5 | c6ff91d | 2026-11-22 07:00 | 10 min 19 s | `02_baseline_v5_rerun_check.log` | same numbers as run 9 |
| 11 | `foxtrack-04-confound-clock` | 2 | 445264e | 2026-11-25 21:03 or before | 27 min 20 s | `04_confound_clock_v2_mlflow.log` | `clock_auc.csv` |
| 12 | `foxtrack-04-confound-time-matched` | 2 | 445264e | 2026-11-25 21:03 or before | 29 min 7 s | `04_confound_time_matched_v2_mlflow.log` | `supervised_time_matched.csv` |
| 13 | `foxtrack-04-confound-drop-clock` | 2 | 445264e | 2026-11-25 21:03 or before | 42 min 20 s | `04_confound_drop_clock_v2_mlflow.log` | `supervised_drop_clock.csv` |
| 14 | `foxtrack-05-settings-test` | 1 | 445264e | 2026-11-25 21:03 or before | 18 min 51 s | `05_settings_test_v1.log` | `settings_test.csv`, `settings_test_summary.csv` |
| 15 | `foxtrack-03-supervised-leave-one-out` | 2 | 410c951 | 2026-11-30 04:15 | 50 min 22 s | `03_supervised_v2.log` | `supervised_leave_one_out.csv` |
| 16 | `foxtrack-06-relative-clock` (`VARIANT = "clock"`) | 1 | 8124168 | 2026-12-01, between 04:38 and 04:40 | 65 min 48 s | `06_relative_clock_v1.log` | `clock_auc_relative.csv`, `clock_importance_relative.csv` |
| 17 | `foxtrack-06-relative-standard` (`VARIANT = "standard"`) | 1 | 8124168 | 2026-12-01, between 04:42 and 04:44 | 70 min 2 s | `06_relative_standard_v1.log` | `supervised_relative_standard.csv` |
| 18 | `foxtrack-06-relative-time-matched` (`VARIANT = "time_matched"`) | 1 | 8124168 | 2026-12-01, between 04:22 and 04:24 | 48 min 55 s | `06_relative_time_matched_v1.log` | `supervised_relative_time_matched.csv` |
| 19 | `foxtrack-06-no-jitter-clock` (`VARIANT = "clock"`, raw, no jitter) | 1 | d1185f8 | 2026-12-01, between 06:53 and 06:55 | 25 min 14 s | `06_no_jitter_clock_v1.log` | `clock_auc_raw_no_jitter.csv`, `clock_importance_raw_no_jitter.csv` |
| 20 | `foxtrack-06-no-jitter-standard` (`VARIANT = "standard"`, raw, no jitter) | 1 | d1185f8 | 2026-12-01, between 07:05 and 07:07 | 37 min 54 s | `06_no_jitter_standard_v1.log` | `supervised_raw_no_jitter_standard.csv` |
| 21 | `foxtrack-06-no-jitter-time-matched` (`VARIANT = "time_matched"`, raw, no jitter) | 1 | d1185f8 | 2026-12-01, between 06:49 and 06:51 | 21 min 0 s | `06_no_jitter_time_matched_v1.log` | `supervised_raw_no_jitter_time_matched.csv` |
| 22 | `foxtrack-06-no-slow-clock` (`VARIANT = "clock"`, raw, no jitter, no slow) | 1 | 978fea6 | 2026-12-01, between 18:08 and 18:10 | 20 min 54 s | `06_no_slow_clock_v1.log` | `clock_auc_raw_no_jitter_no_slow.csv`, `clock_importance_raw_no_jitter_no_slow.csv` |
| 23 | `foxtrack-06-no-slow-standard` (`VARIANT = "standard"`, raw, no jitter, no slow) | 1 | 978fea6 | 2026-12-01, between 18:22 and 18:24 | 33 min 33 s | `06_no_slow_standard_v1.log` | `supervised_raw_no_jitter_no_slow_standard.csv` |
| 24 | `foxtrack-06-no-slow-time-matched` (`VARIANT = "time_matched"`, raw, no jitter, no slow) | 1 | 978fea6 | 2026-12-01, between 18:12 and 18:14 | 24 min 35 s | `06_no_slow_time_matched_v1.log` | `supervised_raw_no_jitter_no_slow_time_matched.csv` |
| 25 | `foxtrack-07-flow-gbt` | 1 | 887b353 | 2026-12-01, about 19:41 | 12 min (extraction 7 min 51 s, training 2 min 54 s) | `07_flow_gbt_v1_export_failed.log` | none: the export step failed |
| 26 | `foxtrack-07-flow-gbt` | 2 | 964ec58 | 2026-12-01, about 19:55 | 11 min 12 s (extraction 7 min 4 s, training 2 min 48 s, export 30.6 s) | `07_flow_gbt_v2.log` | the same model as `models/flow_gbt/` |

Notes:

- Run times are the `Wall time` lines of the log (the sum, if the log has two).
- Runs 11 to 13 repeat runs 4 to 6 with a record in MLflow. The results are the same: the
  ROC-AUC of each test recording is equal for the trees, the clock ROC-AUC changes by less
  than 0.0004, and the same 10 clock features are found. The tables of runs 11 to 13
  replaced the tables of runs 4 to 6, and they have the event count and the placebo columns.
- Run 15 repeats run 3 with the current code. The numbers that the two runs share are equal
  (largest change of a ROC-AUC: less than 1e-11; delays, false alarm counts, and recall:
  no change). The table of run 15 replaced the table of run 3. It has the alert rule "mean
  of 100", the event count, and the placebo columns.
- Runs 16 to 18 started at 2026-12-01 03:31. A status check every 2 minutes gave the
  completion times. The first `Wall time` of each log (37 to 42 min) is the build of the
  relative data, before Spark starts. The relative data (about 7.8 GB) was written to `/tmp`
  and is not in the Kaggle output. The MLflow records are in `results/mlflow/relative_*.db`.
- Run 16 is the clock gate. Only Mirai and SSL Renegotiation pass it (clock strength below
  0.65), so the results of runs 17 and 18 are trustworthy only for these two recordings.
- Runs 19 to 21 use notebook 06 with `FEATURE_MODE = "raw"` and `DROP_JITTER = True`
  (100 features, f65 to f79 removed). They started at about 06:26. The gate (run 19) passes
  for Mirai, OS Scan, SSL Renegotiation, and SYN DoS. The MLflow records are in
  `results/mlflow/raw_no_jitter_*.db`.
- Runs 22 to 24 use `FEATURE_MODE = "raw"`, `DROP_JITTER = True`, and `DROP_SLOW = True`
  (80 features). They started at about 17:47. The gate (run 22) passes for 6 of 9
  recordings. The MLflow records are in `results/mlflow/raw_no_slow_*.db`.
- Runs 25 and 26 are notebook 07, with the PCAP and label files of the Kaggle dataset as input
  (not notebook 01). Run 25 trained the same model as `models/flow_gbt/`, but the export
  step failed: Kaggle has PySpark 4.0.4, which saves the metadata file as
  `part-00000-<id>-c000.txt`, and the export looked only for `part-00000`. Commit 964ec58
  corrected this. In run 26, the exported trees, tree weights, and threshold are exactly
  equal to `models/flow_gbt/flow_gbt.json`, and the test results of each recording differ by
  at most 1.1e-16. The MLflow record of run 26 is `results/mlflow/flow_gbt.db`. The
  completion times are approximate (from the log length), because the status checks were
  limited by Kaggle (HTTP 429).
- Run 14 is the test of other settings. Its rows for the division 70/15/15 agree with run 10.
- The four runs of 2026-11-25 ran at the same time. One status check at 21:03 found all of
  them complete, so the exact completion time of each one was not recorded.
- Run 10 is a check after the history of `main` was rewritten to remove the dataset packets.
  It used the rewritten code, and its results are equal to the results of run 9 (largest
  relative difference less than 1e-14).
- The exact completion time of runs 4 and 5 was not recorded. They were complete when the
  status was read, before 01:37.
- The credibility columns in `supervised_leave_one_out.csv` were calculated after run 3 with
  `add_credibility`, from the columns that the run printed.
- `auc_by_attack.csv` was calculated after the runs, from the score files of runs 2, 3, 5,
  and 6, with `scripts/analysis/auc_all.py`.

## Service check

The service scores the demo packets with the exported models of run 9. For each of the nine
recordings, the largest relative difference from the scores of the Kaggle run is less than
1e-10, and the detection delays of the replay are equal to the delays of the full run (for
example Mirai 42 packets and OS Scan 30 packets, rule "mean of 100", target rate 0.0001).
`reports/figures/dashboard_mirai.png` is a screenshot of the dashboard with these models.

## Data that is not in this repository

- **Demo packets for the dashboard** (nine files, 27 MB). They are a part of the Kitsune
  dataset, which has the licence GNU AGPL 3.0 on Kaggle. They were in this repository for a
  short time and were removed. They are in the output of run 9, folder `baseline/demo`.
  `scripts/make_demo_data.py` builds them again from downloaded dataset files.

- **Score for each packet** (45 Parquet files, approximately 335 MB). They are in the
  output of the Kaggle notebooks, folders `baseline/scores`, `supervised/scores`, and
  `confound/scores`. The figure and `auc_by_attack.csv` come from these files.
- **MLflow records.** Each Kaggle run has a file `mlflow.db` in its output. The records of
  runs 11 to 24 and 26 are in `results/mlflow/` (15 `.db` files, with no run files). The record of
  run 10 is in this repository, in `results/mlflow/baseline/`: the database, the model file
  of each run (`mlruns/`), and a CSV summary. The service can load its models from it. The
  files in `models/pca_baseline/` are copies of the model files of this record.
- **The Parquet data** (21.0 million packets). It is the output of notebook 01.

## Analyses outside the Kaggle runs

These ran on the downloaded score files. The scripts are in `scripts/analysis/`. Their output
was reported in the project conversation and is not saved as a file, except where stated.

| Script | Purpose | Saved output |
|---|---|---|
| `near_onset.py` | Alert rate in 10 parts of the benign period, and after the attack start | none |
| `smooth_test.py` | First test of the moving mean (see Corrections, item 2) | none |
| `confound_report.py` | Comparison of the standard trees with the two corrections | `supervised_drop_clock.csv`, `supervised_time_matched.csv`, `clock_auc.csv` |
| `auc_all.py` | ROC-AUC and PR-AUC for each attack and model | `auc_by_attack.csv` |
| `jitter_clock.py` | Cause of the clock that stays after notebook 06: the jitter features f76 to f79 (report section 4.3) | none |
| `feature_sets.py` | The baseline without the clock features: all, no jitter, no drift, log jitter (report section 4.7) | `feature_sets.csv`, `feature_sets_features.csv` |
| `sequential_rules.py` | CUSUM, adaptive, and adaptive CUSUM rules on the baseline scores (report section 4.6) | `sequential_rules.csv` |
| `../plot_alert_rate_near_onset.py` | The figure | `reports/figures/alert_rate_near_attack_start.png` |

## Test of sequential alert rules

`scripts/analysis/sequential_rules.py` ran on 2026-12-01 in a cloud session, not on Kaggle,
with the command `python scripts/analysis/sequential_rules.py <parquet_root> results/sequential_rules.csv --grid`.

- **Input:** the Parquet output of notebook 01 (run 1), downloaded from the Kaggle notebook
  output (nine feature files, 6.4 GB), and the models in `models/pca_baseline/` (run 9).
- **Check:** the script scores all packets from the training end again with NumPy. For each
  recording, the plain thresholds agree with the thresholds of run 9 (largest relative
  difference 4.5e-13). The 108 rows of the old rules in the output are equal to
  `baseline_pca.csv` (delays and false alarm events).
- **Run time:** 11 to 40 s for each recording, about 4 minutes in total.
- The main settings (CUSUM reference 2; adaptive window 20,000, gap 5,000) were selected
  before the run. `--grid` adds six other settings as a sensitivity test.
- A first version of the CUSUM standardized the log score with the median and the median
  absolute deviation. With the heavy tail of the scores, the CUSUM grew during normal traffic
  (98% of the benign test packets of Mirai had an alert). It was replaced by the surprise
  -log(p) before the run of all recordings. Only Mirai was used to find this fault.

## Flow GBT on the PCAP files

The flow model in `models/flow_gbt/` was trained on 2026-12-01 in a cloud session, not on
Kaggle, with the code of the merged `evil_gbt_flow_model` branch (commit 85efb7a on `main`).

- **Input:** the nine PCAP files and label files of the Kaggle dataset
  `ymirsky/network-attack-dataset-kitsune` (4.2 GB).
- **Commands:** `python -m foxtrack.flow extract` for each recording (10 to 82 s each,
  1,192,117 snapshots), `python -m foxtrack.flow train` (103 s, MLflow run
  8aad457574da4c7391b575c8c22be7f3, local record not kept), then
  `python scripts/export_flow_model.py <train_output> <flow_parquet>`.
- **Check:** the NumPy model and Spark give the same probability for all 1,192,117 snapshots
  (largest difference 1.7e-16).
- **Result:** `results/flow_gbt_test_by_recording.csv` and README section "The trained flow
  model and PCAP upload".

### Checks on the flow model

Run on 2026-12-01 in a cloud session (4 cores, PySpark local mode), not on Kaggle. Input: the
flow snapshots of the nine PCAP files (`foxtrack.flow extract`, 1,192,117 snapshots).

- **Commands:** `python scripts/flow_checks.py base <flow_dir> <work_dir>`, then `clock`, then
  `loro` with the same arguments.
- **Sanity check:** `base` gives the same split sizes (917,076 / 140,344 / 134,697) and the
  same test recall and false positive rate for each recording as
  `results/flow_gbt_test_by_recording.csv`.
- **Run times:** `base` about 1 min, `clock` about 4 min (9 folds), `loro` about 9 min (9 folds).
- **Results:** `results/flow_packets_to_alert.csv`, `results/flow_clock_auc.csv`,
  `results/flow_leave_one_out.csv`. README section "Checks on the flow model".
- **No MLflow record** was made for these runs.

## Corrections

Statements that were made during the project and then corrected by a later result.

1. **Cause of the early alerts of the trees.** First hypothesis: the attack in ARP MitM and
   Active Wiretap starts before the labelled start. Runs 4 to 6 showed a different cause: the
   model learned the time in the recording. Evidence: a model trained on benign packets only
   predicts early or late with a ROC-AUC of more than 0.85 in six of nine recordings, and
   with time-matched training the early alerts stop.
2. **Moving mean and Mirai.** The first test (`smooth_test.py`) showed zero false alarms for
   Mirai, OS Scan, and SSDP Flood. That test took its threshold from benign packets
   immediately before the evaluation packets. Run 7 used the correct calibration range and
   showed false alarms for Mirai (4 events in 18,244 benign packets). The result for OS Scan
   and SSDP Flood stayed.
3. **False alarm unit.** Results before run 8 count packets with a false alarm. For the moving
   mean this count is too large, because one event continues for approximately 100 packets.
   Run 8 counts events, and the credibility check uses events.
4. **ROC-AUC of the trees for ARP MitM (0.980) and Active Wiretap (0.771).** These values of
   run 3 are an effect of the time in the recording. With time-matched training (run 5) they
   are 0.548 and 0.656.

## Problems during setup

| Problem | Cause | Correction |
|---|---|---|
| ETL stopped: "more than one partition" | Spark divided each large plain CSV into one part for each core | Commit 538bbc5 sets two Spark file settings; a test with a large CSV reproduces the fault |
| MLflow rejected the file store | The newest MLflow needs a database store | Commit e373171 uses a SQLite store |
| A header line of column numbers looked like data | Header detection tested only for text | Corrected before the first commit; a test covers it |
