from __future__ import annotations

from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

MAX_TRAINING_ROWS = 250_000
CSV_CHUNK_SIZE = 25_000
IDENTIFIER_COLUMNS = {
    "flowid",
    "sourceip",
    "srcip",
    "destinationip",
    "dstip",
    "timestamp",
    "datetime",
}


def normalize_columns(frame: pd.DataFrame) -> pd.DataFrame:
    cleaned = frame.copy()
    cleaned.columns = [str(column).lstrip("\ufeff").strip() for column in cleaned.columns]
    if cleaned.columns.duplicated().any():
        duplicates = cleaned.columns[cleaned.columns.duplicated()].tolist()
        raise ValueError(f"CSV has duplicate column names after trimming: {duplicates}")
    return cleaned


def normalize_column_key(column: str) -> str:
    return "".join(character for character in column.casefold() if character.isalnum())


def find_label_column(columns, requested: str | None = None) -> str:
    available = [str(column) for column in columns]
    if requested:
        requested_key = normalize_column_key(requested)
        for column in available:
            if normalize_column_key(column) == requested_key:
                return column
        raise ValueError(
            f"Label column '{requested}' was not found. Available columns: "
            + ", ".join(available[:25])
        )

    for candidate in ("label", "class", "attack", "target"):
        for column in available:
            if normalize_column_key(column) == candidate:
                return column
    raise ValueError(
        "Could not identify the target column. Pass its name with --label-column."
    )


def clean_frame(frame: pd.DataFrame) -> pd.DataFrame:
    cleaned = normalize_columns(frame)
    for column in cleaned.select_dtypes(include=["number"]).columns:
        cleaned[column] = cleaned[column].replace([np.inf, -np.inf], np.nan)
    return cleaned


def build_preprocessor(features: pd.DataFrame) -> ColumnTransformer:
    numeric_columns = features.select_dtypes(include=["number", "bool"]).columns.tolist()
    categorical_columns = [
        column for column in features.columns if column not in numeric_columns
    ]
    transformers = []

    if numeric_columns:
        numeric_pipeline = Pipeline(
            steps=[
                (
                    "imputer",
                    SimpleImputer(strategy="median", keep_empty_features=True),
                )
            ]
        )
        transformers.append(("numeric", numeric_pipeline, numeric_columns))

    if categorical_columns:
        categorical_pipeline = Pipeline(
            steps=[
                (
                    "imputer",
                    SimpleImputer(
                        strategy="constant",
                        fill_value="__missing__",
                        keep_empty_features=True,
                    ),
                ),
                (
                    "one_hot",
                    OneHotEncoder(
                        handle_unknown="ignore",
                        min_frequency=2,
                        max_categories=64,
                        sparse_output=True,
                    ),
                ),
            ]
        )
        transformers.append(("categorical", categorical_pipeline, categorical_columns))

    if not transformers:
        raise ValueError("The dataset has no usable feature columns.")
    return ColumnTransformer(transformers=transformers, remainder="drop")


def _allocate_class_quotas(counts: Counter, max_rows: int) -> dict[str, int]:
    total = sum(counts.values())
    if total <= max_rows:
        return dict(counts)

    if max_rows < 2 * len(counts):
        raise ValueError(
            f"--max-rows must be at least {2 * len(counts)} to retain two records "
            "per class for a stratified train/test split."
        )

    quotas = {}
    for label, count in counts.items():
        ideal = max_rows * count / total
        quotas[label] = min(count, max(2 if count >= 2 else 1, int(ideal)))

    if sum(quotas.values()) > max_rows:
        raise ValueError(
            "The requested row limit is too small to preserve all dataset classes."
        )

    while sum(quotas.values()) < max_rows:
        eligible = [label for label, count in counts.items() if quotas[label] < count]
        if not eligible:
            break
        label = max(
            eligible,
            key=lambda item: (max_rows * counts[item] / total) - quotas[item],
        )
        quotas[label] += 1
    return quotas


def load_training_csv(
    path: str | Path,
    label_column: str | None = None,
    max_rows: int = MAX_TRAINING_ROWS,
    chunk_size: int = CSV_CHUNK_SIZE,
) -> tuple[pd.DataFrame, str]:
    if max_rows < 4:
        raise ValueError("max_rows must be at least 4.")

    csv_path = Path(path)
    header = normalize_columns(pd.read_csv(csv_path, nrows=0))
    target_column = find_label_column(header.columns, label_column)

    class_counts: Counter = Counter()
    for chunk in pd.read_csv(csv_path, chunksize=chunk_size, low_memory=False):
        chunk = normalize_columns(chunk)
        labels = chunk[target_column].astype("string").str.strip()
        labels = labels[labels.notna() & labels.ne("")]
        class_counts.update(labels.value_counts().to_dict())

    if not class_counts:
        raise ValueError("The dataset has no non-empty target labels.")
    if any(count < 2 for count in class_counts.values()):
        rare_labels = [label for label, count in class_counts.items() if count < 2]
        raise ValueError(
            "Every class needs at least two records for a stratified split. "
            f"These labels have fewer than two: {', '.join(rare_labels[:10])}"
        )

    quotas = _allocate_class_quotas(class_counts, max_rows)
    rng = np.random.default_rng(42)
    reservoirs: dict[str, pd.DataFrame] = {}

    for chunk in pd.read_csv(csv_path, chunksize=chunk_size, low_memory=False):
        chunk = clean_frame(chunk)
        labels = chunk[target_column].astype("string").str.strip()
        valid = labels.notna() & labels.ne("")
        chunk = chunk.loc[valid].copy()
        chunk[target_column] = labels.loc[valid].astype(str)
        chunk["_sampling_key"] = rng.random(len(chunk))

        for label, group in chunk.groupby(target_column, sort=False):
            quota = quotas[label]
            candidates = pd.concat(
                [reservoirs.get(label, group.iloc[0:0]), group],
                ignore_index=True,
            )
            reservoirs[label] = candidates.nsmallest(quota, "_sampling_key")

    sampled = pd.concat(reservoirs.values(), ignore_index=True)
    sampled = sampled.drop(columns="_sampling_key")
    sampled = sampled.drop_duplicates().reset_index(drop=True)
    return clean_frame(sampled), target_column


def prepare_prediction_features(
    frame: pd.DataFrame, feature_columns: list[str]
) -> pd.DataFrame:
    cleaned = clean_frame(frame)
    aligned = cleaned.reindex(columns=feature_columns)
    return aligned
