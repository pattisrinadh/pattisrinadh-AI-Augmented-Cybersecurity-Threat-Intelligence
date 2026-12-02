from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from app.preprocessing import (
    IDENTIFIER_COLUMNS,
    build_preprocessor,
    clean_frame,
    find_label_column,
    normalize_column_key,
)

NORMAL_LABELS = {
    "0",
    "0.0",
    "benign",
    "legitimate",
    "normal",
    "normaltraffic",
    "background",
}


def is_normal_label(label: object) -> bool:
    return normalize_column_key(str(label)) in NORMAL_LABELS


def risk_level(label: object, confidence: float) -> str:
    if is_normal_label(label):
        return "Low"
    if confidence >= 0.85:
        return "High"
    if confidence >= 0.60:
        return "Medium"
    return "Low"


def _write_json_atomically(path: Path, content: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as temporary:
        json.dump(content, temporary, indent=2)
        temporary_path = Path(temporary.name)
    os.replace(temporary_path, path)


def train_model(
    frame: pd.DataFrame,
    label_column: str | None,
    model_path: str | Path,
    metrics_path: str | Path,
) -> dict:
    cleaned = clean_frame(frame).drop_duplicates().reset_index(drop=True)
    target_column = find_label_column(cleaned.columns, label_column)
    labels = cleaned[target_column].astype("string").str.strip()
    valid = labels.notna() & labels.ne("")
    cleaned = cleaned.loc[valid].copy()
    labels = labels.loc[valid].astype(str)

    excluded = {
        column
        for column in cleaned.columns
        if normalize_column_key(column) in IDENTIFIER_COLUMNS
    }
    excluded.add(target_column)
    feature_columns = [column for column in cleaned.columns if column not in excluded]
    if not feature_columns:
        raise ValueError("No model features remain after removing labels and identifiers.")

    features = cleaned[feature_columns]
    counts = labels.value_counts()
    if len(counts) < 2:
        raise ValueError("Training requires at least two different traffic labels.")
    if (counts < 2).any():
        rare = ", ".join(counts[counts < 2].index.astype(str).tolist()[:10])
        raise ValueError(
            f"Each class needs at least two records for evaluation. Sparse labels: {rare}"
        )

    test_rows = max(int(len(cleaned) * 0.2), len(counts))
    if test_rows >= len(cleaned) or len(cleaned) - test_rows < len(counts):
        raise ValueError(
            "Not enough records to create stratified training and test sets."
        )
    test_fraction = test_rows / len(cleaned)
    x_train, x_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=test_fraction,
        random_state=42,
        stratify=labels,
    )

    pipeline = Pipeline(
        steps=[
            ("preprocessor", build_preprocessor(x_train)),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=160,
                    class_weight="balanced_subsample",
                    min_samples_leaf=2,
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(x_train, y_train)
    predictions = pipeline.predict(x_test)
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision_macro": float(
            precision_score(y_test, predictions, average="macro", zero_division=0)
        ),
        "recall_macro": float(
            recall_score(y_test, predictions, average="macro", zero_division=0)
        ),
        "f1_macro": float(
            f1_score(y_test, predictions, average="macro", zero_division=0)
        ),
    }
    artifact = {
        "pipeline": pipeline,
        "feature_columns": feature_columns,
        "label_column": target_column,
        "classes": [str(label) for label in pipeline.classes_],
        "metrics": metrics,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    model_file = Path(model_path)
    model_file.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="wb", dir=model_file.parent, delete=False
    ) as temporary:
        temporary_path = Path(temporary.name)
    try:
        joblib.dump(artifact, temporary_path)
        os.replace(temporary_path, model_file)
    finally:
        temporary_path.unlink(missing_ok=True)

    metrics_document = {
        **metrics,
        "dataset_rows": int(len(cleaned)),
        "train_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "class_count": int(len(counts)),
        "classes": artifact["classes"],
        "feature_count": int(len(feature_columns)),
        "label_column": target_column,
        "trained_at": artifact["trained_at"],
    }
    _write_json_atomically(Path(metrics_path), metrics_document)
    return metrics_document


def predict_frame(frame: pd.DataFrame, artifact: dict) -> tuple[pd.DataFrame, dict]:
    from app.preprocessing import prepare_prediction_features

    pipeline = artifact["pipeline"]
    features = prepare_prediction_features(frame, artifact["feature_columns"])
    predictions = pipeline.predict(features)
    probabilities = pipeline.predict_proba(features)
    class_names = [str(label) for label in pipeline.classes_]
    confidence = probabilities.max(axis=1)

    result = clean_frame(frame)
    result["Predicted Category"] = [str(label) for label in predictions]
    result["Confidence"] = confidence
    result["Risk Level"] = [
        risk_level(label, float(score)) for label, score in zip(predictions, confidence)
    ]
    result["Is Malicious"] = [not is_normal_label(label) for label in predictions]

    prediction_info = {
        "labels": [str(label) for label in predictions],
        "confidence": [float(score) for score in confidence],
        "classes": class_names,
    }
    return result, prediction_info
