import os
import secrets
from pathlib import Path


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    PROJECT_ROOT = Path(__file__).resolve().parent.parent
    MAX_CONTENT_LENGTH = 26 * 1024 * 1024
    MAX_UPLOAD_SIZE = 25 * 1024 * 1024
    MAX_UPLOAD_ROWS = 100_000
    MAX_UPLOAD_COLUMNS = 200
    DATABASE = os.path.join(PROJECT_ROOT, "instance", "cybersecurity.sqlite3")
    MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "traffic_model.joblib")
    METRICS_PATH = os.path.join(PROJECT_ROOT, "models", "metrics.json")
    RESULTS_DIR = os.path.join(PROJECT_ROOT, "instance", "results")
    REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")
    DEMO_TRAINING_PATH = os.path.join(
        PROJECT_ROOT, "data", "demo", "demo_training.csv"
    )
    DEMO_TRAFFIC_PATH = os.path.join(
        PROJECT_ROOT, "data", "demo", "demo_traffic.csv"
    )
