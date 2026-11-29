# AI-Based Intelligent Cybersecurity Analysis and Threat Detection System

A local, beginner-friendly BCA minor project. It reads CSV and JSON security events, normalizes common field names, extracts simple features, applies explainable detection rules and a Random Forest classifier, saves events and alerts to SQLite, and displays an interactive Streamlit dashboard.

The synopsis describes a React and FastAPI interface. This repository follows the requested implementation stack: Streamlit, Pandas, NumPy, Scikit-learn, Joblib, SQLite, and Pytest. It is an educational prototype and must not be treated as production intrusion detection software.

## Requirements

- Python 3.11 (specified for this project)
- Internet access for the first dependency installation, or preinstalled packages
- Windows, macOS, or Linux

## Run on Windows

Open PowerShell in the repository folder:

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m app.seed
python -m pytest -q
python -m streamlit run streamlit_app.py
```

Streamlit prints the local URL, normally `http://localhost:8501`. If PowerShell blocks activation, use `.venv\Scripts\python.exe -m pip install -r requirements.txt` and launch with `.venv\Scripts\python.exe -m streamlit run streamlit_app.py`.

For the environment used to build and verify this repository, the exact launch command from the project folder is:

```powershell
.venv\Scripts\python.exe -m streamlit run streamlit_app.py
```

## Run on macOS or Linux

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m app.seed
python -m pytest -q
python -m streamlit run streamlit_app.py
```

## Quick demonstration

1. Start the app and choose **Generate / use demo data** in the sidebar.
2. Choose **Train / evaluate model**. The app reports the actual held-out sample size and scores produced during that run.
3. Choose **Analyze logs** and review the generated alerts, reasons, severities, and charts.
4. Filter alerts, change an alert status, or download filtered alerts as JSON or CSV.
5. Try uploading a CSV or JSON file with a `source_ip` column. Common aliases such as `src_ip`, `ip`, `time`, `event`, `status`, `port`, and `url` are accepted.

## Expected input columns

`source_ip` is required. Other columns are optional and receive safe defaults.

| Field | Example | Purpose |
| --- | --- | --- |
| `timestamp` | `2026-01-01T10:00:00Z` | Event time |
| `source_ip` | `203.0.113.4` | Origin address |
| `event_type` | `login`, `network`, `web_request` | Event category |
| `login_status` | `failed`, `success` | Authentication result |
| `destination_port` | `22`, `443` | Network port |
| `request` | `/home`, `/../../etc/passwd` | Requested path or text |
| `label` | `normal`, `threat` | Optional known label for training |

JSON accepts a list of objects, an object with a `logs` or `events` list, one object, or newline-delimited JSON records.

## Detection and model notes

- The rules flag three or more failed logins from one IP within the uploaded batch, selected suspicious ports, and common suspicious web request strings.
- The Random Forest uses failed-login, port, request, and event-category features. Its training labels must include both normal and threat records.
- The model is trained on a 75/25 train/test split with a fixed seed. The displayed scores describe only that held-out portion of the data supplied at training time. Synthetic demonstration labels are deliberately patterned and are not evidence of real-world accuracy.
- Analysis stores only generated alerts plus event rows in the local database. Re-running analysis stores another copy; clear `data/cybersecurity.db` manually when you want a fresh dashboard.

## Project layout

```text
app/                  preprocessing, detection, model and database functions
data/                 local database, model and generated demo CSV
tests/                automated unit and integration checks
streamlit_app.py      dashboard and app workflow
requirements.txt      Python dependencies
```

## Viva guide

### Project summary

The program turns security log rows into consistent records, checks them with readable rules, uses a Random Forest trained from labeled examples, and stores suspicious results as SQLite alerts. Streamlit provides the upload, analysis, chart, filter, status, and export screens.

### Explain the workflow

1. `load_logs` reads CSV or JSON input and checks that a source IP is present.
2. `normalize_logs` standardizes column names, fills optional values, and converts timestamps and ports.
3. `extract_features` creates numeric values that Scikit-learn can use.
4. `detect_with_rules` explains repeated login failures, suspicious ports, and suspicious request strings.
5. `train_model` splits labeled records, fits a Random Forest, and reports metrics on only the held-out test rows.
6. `apply_model` combines its classification with rule findings and assigns a simple severity.
7. `save_analysis` saves events and alerts in SQLite; the dashboard queries those rows and allows status updates and exports.

### Common viva questions

**Why use both rules and machine learning?** Rules clearly explain known patterns. A model can learn combinations of features from labeled examples. Both can be reviewed in the alert reason.

**What does the Random Forest do?** It combines decisions from multiple decision trees and predicts whether a record resembles the labeled threat examples.

**What is a false positive?** A normal event incorrectly flagged as suspicious. Unusual legitimate activity can trigger rules or the model, so alerts need human review.

**Why is the reported accuracy limited?** It measures only the held-out rows from the supplied dataset. Synthetic data is for demonstrating the workflow and cannot establish performance on real networks.

**Why SQLite?** It is a local database that needs no separate server, so it suits a small demonstration application.

**What are the limitations?** Rules are simple patterns, the model depends on labeled examples, failed-login counts use each uploaded batch, and the prototype does not monitor live traffic or replace a security operations platform.

## Troubleshooting

- Confirm Python 3.11 is installed with `py -0p` on Windows.
- If port 8501 is already used, run `python -m streamlit run streamlit_app.py --server.port 8502`.
- If the model rejects training data, check that `label` includes both `normal` and `threat` values, with at least four labeled rows.
- If a file is rejected, confirm it is CSV or JSON and includes `source_ip`, `src_ip`, or `ip`.
