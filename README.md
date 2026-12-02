# AI-Augmented Cybersecurity and Threat Intelligence

A defensive college project for analyzing authorized network-flow datasets and
security logs. The application classifies traffic, assesses risk, and presents
findings in a web dashboard. It must only be used with data and systems you are
authorized to analyze.

## Project objectives

- Accept and validate authorized network-traffic CSV datasets.
- Train and evaluate a machine-learning traffic classifier without fitting
  preprocessing on the held-out evaluation data.
- Explain detections with risk scores, severity labels, and defensive
  recommendations.
- Optionally enrich public IP indicators with AbuseIPDB when an API key is
  configured.
- Keep analysis, alert, lookup, and report history locally in SQLite.
- Provide clearly separated simulated data for a repeatable college
  presentation.

## Technology stack

| Area | Technology |
| --- | --- |
| Web application | Python, Flask, Jinja templates |
| Machine learning | scikit-learn Random Forest, pandas, NumPy, joblib |
| Threat intelligence | AbuseIPDB v2 API via HTTPS (optional) |
| Storage | SQLite |
| Reports | ReportLab PDF |
| Front end | HTML, CSS, JavaScript, responsive dark dashboard |

## Development status

- [x] Flask foundation and dark dashboard
- [x] CSV validation, upload preview, preprocessing, Random Forest training,
  evaluation, predictions, and real-analysis dashboard integration
- [x] SQLite storage for the latest ten analysis summaries
- [x] AbuseIPDB threat-intelligence lookup with explicit demo mode and history
- [x] Explainable risk scores, persisted security alerts, review/resolution workflow
- [x] Filtered PDF security reports with local report history and download
- [x] Isolated simulated end-to-end demo and sample PDF report
- [ ] SQLite account login and password hashing
- [ ] Final project report, presentation slides, UML and DFD diagrams

## Requirements

- macOS
- Python 3.12 recommended for broad scientific-library support
- Visual Studio Code (recommended)

## Set up on macOS

Open Terminal and move into this project folder. Create and activate a virtual
environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the project's dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Copy the example environment file:

```bash
cp .env.example .env
```

Set a long, unique `SECRET_KEY` in `.env`. Generate one with:

```bash
python -c 'import secrets; print(secrets.token_hex(32))'
```

The app loads `.env` at startup; `.env` is ignored by Git. Do not commit
secrets or API keys.

## Download and prepare CICIDS2017

1. Open the official [CICIDS2017 dataset page](https://www.unb.ca/cic/datasets/ids-2017.html).
2. Download its **MachineLearningCSV** files and extract the archive.
3. Copy a labeled `.csv` file (for example, `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`)
   into this project's `data/raw/` directory. Do not edit the original CSV.
4. Confirm the file has a `Label` column. The trainer also auto-detects
   `Class`, `Attack`, or `Target`.

The raw dataset is deliberately excluded from version control. The trainer
reads the CSV in chunks and uses a deterministic, label-stratified sample of at
most 250,000 records by default. Change the limit with `--max-rows`. Each class
needs enough examples for the stratified train/test split.

## Train and evaluate the model

From the project directory, with `.venv` active:

```bash
python -m app.train_model \
  --dataset data/raw/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \
  --label-column Label
```

Replace the example filename with the CSV you downloaded. The command fits
preprocessing only on the training split, then prints accuracy, macro
precision, macro recall, and macro F1 from the held-out test split. It saves
the fitted preprocessing + Random Forest pipeline to
`models/traffic_model.joblib` and the measured metrics to
`models/metrics.json`. The model pipeline imputes missing values, one-hot
encodes categorical features, and ignores unseen categories. Flow identifiers,
IP addresses, timestamps, and the target column are excluded from model
features to reduce leakage.

## Run the application and analyze traffic

```bash
python run.py
```

Open <http://127.0.0.1:5000/>. Navigation:

- `/upload` — validate a CSV, see its filename, dimensions, and first 10 rows.
- `/detect` — see real training metrics, upload traffic, run predictions, and
  download the full predictions CSV.
- `/intelligence` — check a public IP with AbuseIPDB or use explicitly labeled
  demo mode when no API key is configured.
- `/alerts` — searchable, filterable history of stored traffic-model and
  successful live threat-intelligence alerts, with detail and review status.
- `/reports` — generate, view, and download stored-data PDF security reports.
- `/demo` — run an isolated simulated end-to-end walkthrough and download a
  sample PDF.
- `/health` — application health endpoint.

Uploads must be UTF-8 CSV files no larger than 25 MB, with at most 100,000 rows
and 200 columns. Upload previews are processed in memory; raw uploads are not
stored. Detection results and dashboard summaries are saved locally in SQLite
and `instance/results/` so the result download works after analysis. Only the
most recent 10 analyses are retained. The homepage continues to show its
clearly marked sample preview until a real analysis has been run.

Risk scores use model prediction, attack category, repeated suspicious events,
and successful live threat-intelligence data; model confidence is only a
supporting factor. Alerts are stored in SQLite and reviewed/resolved manually.
Reports use saved analysis/alert data and are written to `reports/`, with report
metadata stored in SQLite. If no real findings exist, the application can
generate a clearly labeled demo/sample PDF from the dashboard preview. Demo
figures are never presented as real analysis.

Predictions and model confidence are indicators for review, not proof of an
attack. Analyze only datasets and systems you are authorized to use.

## Run the presentation demo

The demo page uses two committed, small synthetic fixtures:

- `data/demo/demo_training.csv` — labeled synthetic training examples.
- `data/demo/demo_traffic.csv` — separate, unlabeled synthetic flows for
  prediction.

Start the app as usual, then open <http://127.0.0.1:5000/demo> and click
**Run simulated end-to-end demo**. For each run, the app trains a Random Forest
in a temporary directory, predicts the separate sample flows, calculates
explainable risk scores, creates in-memory example alerts, and generates a
downloadable PDF. The temporary model and metrics are removed afterward; this
does not train or replace the production model.

Demo runs do not call AbuseIPDB and do not write demo predictions, alerts, or
lookups into the real analysis, alert, or threat-lookup tables. The example
reputation displayed on the demo page is explicitly simulated and is excluded
from risk scoring. Only the generated PDF and its `is_demo` report-history
record are saved. The sample addresses use documentation-only IP ranges and do
not represent live attacks.

## Production model and live API status

No trained production model or production metrics file is committed. To enable
real CSV detection, follow the CICIDS2017 steps above and train the model. The
demo's temporary model is not a substitute for that step. Confirm the
`models/traffic_model.joblib` and `models/metrics.json` files exist after
training.

Live AbuseIPDB lookup is optional and requires a valid API key in `.env`.
Without it, the Threat Intelligence page uses its clearly labeled no-key demo
mode. Do not copy the simulated example reputation from `/demo` into a real
security assessment.

## Configure and test threat intelligence

1. Create an AbuseIPDB account and generate an API key from its
   [API dashboard](https://www.abuseipdb.com/account/api).
2. Put the key in `.env` as `ABUSEIPDB_API_KEY=your-key` (do not include quotes
   or commit `.env`).
3. Restart Flask so it loads the new environment variable.
4. Open <http://127.0.0.1:5000/intelligence> and submit a globally routable
   public IPv4 or IPv6 address you are authorized to investigate.

The app calls the AbuseIPDB v2 Check endpoint over HTTPS with a server-side
key, an 8-second read timeout, and a 90-day report window. Private, loopback,
reserved, and malformed IPs are rejected before any API request. Risk labels
are based on the returned confidence score: 0–24 **Low Risk**, 25–74
**Suspicious**, and 75–100 **High Risk**. Results are advisory; the app never
blocks an address automatically.

Without a key, the page clearly indicates **Demo mode**. It validates and
records the search locally but makes no external request and shows no invented
reputation score, country, ISP, or report count. API errors, invalid keys,
rate limits, and network failures are shown explicitly. The most recent 50
lookups are stored in SQLite; the latest 20 are shown on the page.

## Tests

Activate the virtual environment if it is not already active, then run:

```bash
python -m unittest discover -s tests -v
```

The tests use temporary databases, models, and report folders. They do not
train or modify the production model.

ReportLab is installed with the other packages from `requirements.txt`.
Generate a PDF from the dashboard's **Generate PDF report** button or visit
`/reports`, set any date/category/severity/status filters, and click
**Generate PDF report**. The report history provides detail and download links.
Use date filters in `YYYY-MM-DD` form; date ranges include both endpoints.

## Project layout

```text
.
├── app/
│   ├── __init__.py
│   ├── config.py
│   ├── database.py
│   ├── demo.py
│   ├── dataset_io.py
│   ├── ml_pipeline.py
│   ├── preprocessing.py
│   ├── risk_assessment.py
│   ├── reporting.py
│   ├── routes.py
│   ├── threat_intelligence.py
│   ├── train_model.py
│   ├── static/
│   │   ├── css/style.css
│   │   └── js/main.js
│   └── templates/
│       ├── alerts.html
│       ├── alert_detail.html
│       ├── base.html
│       ├── demo.html
│       ├── detect.html
│       ├── error.html
│       ├── index.html
│       ├── intelligence.html
│       ├── report_detail.html
│       ├── reports.html
│       └── upload.html
├── data/
│   ├── demo/
│   │   ├── demo_training.csv
│   │   └── demo_traffic.csv
│   ├── processed/
│   └── raw/
├── models/
├── reports/
├── tests/
│   └── test_app.py
├── .env.example
├── .gitignore
├── README.md
├── requirements.txt
└── run.py
```

Dataset files, trained models, generated reports, local database/results, local
secrets, and the virtual environment are excluded from version control.
