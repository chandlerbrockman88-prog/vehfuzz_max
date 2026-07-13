from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable

from .schema import BenchRecord, CSV_COLUMNS, RECORD_TYPE_VALUES, REQUIRED_COLUMNS


class CsvImportError(ValueError):
    """Raised when a bench CSV cannot be imported into BenchRecord objects."""


def load_bench_csv(path: str | Path) -> list[BenchRecord]:
    csv_path = Path(path)
    if not csv_path.exists():
        raise CsvImportError(f"CSV file not found: {csv_path}")
    if not csv_path.is_file():
        raise CsvImportError(f"CSV path is not a file: {csv_path}")

    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            _validate_header(reader.fieldnames, csv_path)
            return _read_records(reader, csv_path)
    except UnicodeDecodeError as exc:
        raise CsvImportError(f"CSV file is not valid UTF-8: {csv_path}") from exc
    except csv.Error as exc:
        raise CsvImportError(f"CSV parse error in {csv_path}: {exc}") from exc


def _validate_header(fieldnames: list[str] | None, csv_path: Path) -> None:
    if fieldnames is None:
        raise CsvImportError(f"CSV missing header row: {csv_path}")

    normalized = [field.strip() for field in fieldnames]
    if not any(normalized):
        raise CsvImportError(f"CSV missing header row: {csv_path}")

    missing = [column for column in REQUIRED_COLUMNS if column not in normalized]
    if missing:
        raise CsvImportError(
            f"CSV missing required column(s) in {csv_path}: {', '.join(missing)}"
        )

    unexpected = [column for column in normalized if column not in CSV_COLUMNS]
    if unexpected:
        raise CsvImportError(
            f"CSV contains unexpected column(s) in {csv_path}: {', '.join(unexpected)}"
        )


def _read_records(reader: Iterable[dict[str, str | None]], csv_path: Path) -> list[BenchRecord]:
    records: list[BenchRecord] = []
    for line_number, raw_row in enumerate(reader, start=2):
        if None in raw_row:
            raise CsvImportError(
                f"CSV row {line_number} in {csv_path} has too many fields"
            )

        row = {column: (raw_row.get(column) or "").strip() for column in CSV_COLUMNS}
        record_type = row["record_type"].lower()
        if record_type not in RECORD_TYPE_VALUES:
            row_id = row.get("row_id") or f"line {line_number}"
            raise CsvImportError(
                f"CSV row {line_number} ({row_id}) has unsupported record_type: "
                f"{row['record_type']!r}"
            )

        if record_type == "note":
            continue

        row["record_type"] = record_type
        records.append(BenchRecord(**row))

    return records

