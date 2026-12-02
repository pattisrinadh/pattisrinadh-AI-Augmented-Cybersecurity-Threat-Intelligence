from io import BytesIO

import pandas as pd
from werkzeug.datastructures import FileStorage

from app.preprocessing import clean_frame


class DatasetValidationError(ValueError):
    pass


def parse_uploaded_csv(
    uploaded_file: FileStorage,
    max_bytes: int,
    max_rows: int,
    max_columns: int,
) -> tuple[pd.DataFrame, int]:
    filename = (uploaded_file.filename or "").strip()
    if not filename:
        raise DatasetValidationError("Choose a CSV file to upload.")
    if not filename.casefold().endswith(".csv"):
        raise DatasetValidationError("Only files with a .csv extension are accepted.")

    content = uploaded_file.stream.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise DatasetValidationError(
            f"The CSV is too large. Maximum upload size is {max_bytes // (1024 * 1024)} MB."
        )
    if not content:
        raise DatasetValidationError("The uploaded CSV is empty.")

    try:
        frame = pd.read_csv(
            BytesIO(content),
            low_memory=False,
            nrows=max_rows + 1,
        )
    except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeDecodeError, ValueError) as error:
        raise DatasetValidationError(
            "This file could not be read as a valid UTF-8 CSV. Check its delimiter and encoding."
        ) from error
    frame = clean_frame(frame)
    if frame.shape[1] == 0:
        raise DatasetValidationError("The CSV must include a header row and at least one column.")
    if frame.shape[1] > max_columns:
        raise DatasetValidationError(
            f"The CSV has {frame.shape[1]} columns; the maximum supported is {max_columns}."
        )
    if frame.empty:
        raise DatasetValidationError("The CSV has headers but no data rows.")
    if len(frame) > max_rows:
        raise DatasetValidationError(
            f"The CSV has more than {max_rows:,} rows. Split it into smaller CSV files and retry."
        )
    return frame, len(content)
