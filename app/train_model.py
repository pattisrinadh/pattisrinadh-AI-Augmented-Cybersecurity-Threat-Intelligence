from __future__ import annotations

import argparse
from pathlib import Path

from app.config import Config
from app.ml_pipeline import train_model
from app.preprocessing import MAX_TRAINING_ROWS, load_training_csv


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Train and evaluate the traffic classifier on an authorized labeled CSV."
    )
    parser.add_argument(
        "--dataset",
        required=True,
        help="Path to a labeled cybersecurity CSV (for example, a CICIDS2017 CSV).",
    )
    parser.add_argument(
        "--label-column",
        default=None,
        help="Target column name. Auto-detects Label, Class, Attack, or Target by default.",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=MAX_TRAINING_ROWS,
        help=f"Maximum stratified sample size (default: {MAX_TRAINING_ROWS:,}).",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    dataset_path = Path(args.dataset)
    if not dataset_path.is_file():
        raise SystemExit(f"Dataset file not found: {dataset_path}")
    if dataset_path.suffix.casefold() != ".csv":
        raise SystemExit("Training accepts CSV files only.")

    try:
        training_frame, target_column = load_training_csv(
            dataset_path,
            label_column=args.label_column,
            max_rows=args.max_rows,
        )
        metrics = train_model(
            training_frame,
            label_column=target_column,
            model_path=Config.MODEL_PATH,
            metrics_path=Config.METRICS_PATH,
        )
    except (OSError, ValueError) as error:
        raise SystemExit(f"Training failed: {error}") from error

    print(f"Trained model saved to: {Config.MODEL_PATH}")
    print(f"Evaluation metrics saved to: {Config.METRICS_PATH}")
    print(f"Label column: {metrics['label_column']}")
    print(
        f"Rows: {metrics['dataset_rows']:,} "
        f"(train {metrics['train_rows']:,}, test {metrics['test_rows']:,})"
    )
    print(f"Classes: {', '.join(metrics['classes'])}")
    print("Held-out test metrics:")
    for metric in ("accuracy", "precision_macro", "recall_macro", "f1_macro"):
        print(f"  {metric}: {metrics[metric]:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
