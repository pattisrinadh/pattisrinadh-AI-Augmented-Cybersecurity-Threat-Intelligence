from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from app.ml_pipeline import predict_frame, train_model

DEMO_INTELLIGENCE_IP = "203.0.113.25"


def run_demo(
    training_path: str | Path,
    traffic_path: str | Path,
) -> tuple[pd.DataFrame, dict[str, Any], dict[str, Any]]:
    training_frame = pd.read_csv(training_path, low_memory=False)
    traffic_frame = pd.read_csv(traffic_path, low_memory=False)
    if training_frame.empty or traffic_frame.empty:
        raise ValueError("The bundled demo CSV files must contain example rows.")

    with tempfile.TemporaryDirectory(prefix="cybersecurity-demo-") as directory:
        model_path = Path(directory) / "demo-model.joblib"
        metrics_path = Path(directory) / "demo-metrics.json"
        metrics = train_model(
            training_frame,
            label_column="Label",
            model_path=model_path,
            metrics_path=metrics_path,
        )
        artifact = joblib.load(model_path)
        results, prediction_info = predict_frame(traffic_frame, artifact)

    return results, prediction_info, metrics


def simulated_intelligence_result() -> dict[str, Any]:
    return {
        "ip_address": DEMO_INTELLIGENCE_IP,
        "score": 82,
        "country": "Exampleland",
        "isp": "Example network",
        "total_reports": 7,
        "last_reported": "Example timestamp (simulated)",
        "categories": ["Port Scan", "Brute-Force"],
        "source": "Simulated demo fixture — not AbuseIPDB",
        "risk_label": "Suspicious (simulated)",
        "risk_key": "demo",
        "mode": "demo",
        "outcome": "demo",
        "recommended_action": (
            "This is simulated reputation context only. It was not queried from "
            "an external service and must not be used for a real security decision."
        ),
    }
