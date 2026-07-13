from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from carfuzz_client.importers.schema import (
    BenchRecord,
    CSV_COLUMNS,
    PARSE_LEVEL_VALUES,
    PROTOCOL_VALUES,
    RECORD_TYPE_VALUES,
    REQUIRED_COLUMNS,
)


_CAN_FRAME_ID_RE = re.compile(r"^0x[0-9a-fA-F]+$")


@dataclass(slots=True, frozen=True)
class ValidationIssue:
    row_id: str
    field: str
    message: str


@dataclass(slots=True)
class ValidationResult:
    total_rows: int = 0
    valid_rows: int = 0
    errors: list[ValidationIssue] = field(default_factory=list)
    warnings: list[ValidationIssue] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return len(self.errors)

    @property
    def warning_count(self) -> int:
        return len(self.warnings)


def validate_bench_csv(path: str | Path) -> ValidationResult:
    csv_path = Path(path)
    result = ValidationResult()

    if not csv_path.exists():
        result.errors.append(
            ValidationIssue("<file>", "path", f"CSV file not found: {csv_path}")
        )
        return result
    if not csv_path.is_file():
        result.errors.append(
            ValidationIssue("<file>", "path", f"CSV path is not a file: {csv_path}")
        )
        return result

    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not _validate_header(reader.fieldnames, result):
                return result
            records = _records_from_reader(reader, result)
    except UnicodeDecodeError as exc:
        result.errors.append(
            ValidationIssue("<file>", "encoding", f"CSV file is not valid UTF-8: {exc}")
        )
        return result
    except csv.Error as exc:
        result.errors.append(
            ValidationIssue("<file>", "csv", f"CSV parse error: {exc}")
        )
        return result

    record_result = validate_bench_records(records)
    result.total_rows += record_result.total_rows
    result.valid_rows += record_result.valid_rows
    result.errors.extend(record_result.errors)
    result.warnings.extend(record_result.warnings)
    return result


def validate_bench_records(records: Iterable[BenchRecord]) -> ValidationResult:
    result = ValidationResult()

    for record in records:
        result.total_rows += 1
        if record.record_type.lower() == "note":
            continue

        before_errors = len(result.errors)
        _validate_record(record, result)
        if len(result.errors) == before_errors:
            result.valid_rows += 1

    return result


def _validate_header(fieldnames: list[str] | None, result: ValidationResult) -> bool:
    if fieldnames is None:
        result.errors.append(
            ValidationIssue("<header>", "header", "CSV missing header row")
        )
        return False

    normalized = [field.strip() for field in fieldnames]
    if not any(normalized):
        result.errors.append(
            ValidationIssue("<header>", "header", "CSV missing header row")
        )
        return False

    missing = [column for column in REQUIRED_COLUMNS if column not in normalized]
    for column in missing:
        result.errors.append(
            ValidationIssue("<header>", column, "Missing required column")
        )

    unexpected = [column for column in normalized if column not in CSV_COLUMNS]
    for column in unexpected:
        result.errors.append(
            ValidationIssue("<header>", column, "Unexpected column")
        )

    return not missing and not unexpected


def _records_from_reader(
    reader: Iterable[dict[str, str | None]],
    result: ValidationResult,
) -> list[BenchRecord]:
    records: list[BenchRecord] = []
    for line_number, raw_row in enumerate(reader, start=2):
        if None in raw_row:
            result.total_rows += 1
            result.errors.append(
                ValidationIssue(
                    f"line {line_number}",
                    "row",
                    "CSV row has too many fields",
                )
            )
            continue

        row = {column: (raw_row.get(column) or "").strip() for column in CSV_COLUMNS}
        record_type = row["record_type"].lower()
        if record_type not in RECORD_TYPE_VALUES:
            result.total_rows += 1
            result.errors.append(
                ValidationIssue(
                    row.get("row_id") or f"line {line_number}",
                    "record_type",
                    f"Unsupported record_type: {row['record_type']!r}",
                )
            )
            continue

        row["record_type"] = record_type
        records.append(BenchRecord(**row))
    return records


def _validate_record(record: BenchRecord, result: ValidationResult) -> None:
    row_id = record.row_id or "<missing row_id>"

    _require_float(record.timestamp, row_id, "timestamp", result)

    protocol = record.protocol.upper()
    if protocol not in PROTOCOL_VALUES:
        result.errors.append(
            ValidationIssue(row_id, "protocol", f"Unsupported protocol: {record.protocol!r}")
        )

    if record.parse_level not in PARSE_LEVEL_VALUES:
        result.errors.append(
            ValidationIssue(
                row_id,
                "parse_level",
                f"Unsupported parse_level: {record.parse_level!r}",
            )
        )

    for field_name in ("payload_hex", "raw_bytes_hex", "data_hex"):
        value = getattr(record, field_name)
        if value and not _is_hex(value):
            result.errors.append(
                ValidationIssue(row_id, field_name, "Value must be valid hexadecimal")
            )

    if protocol == "CAN":
        _validate_can_record(record, result)

    if protocol == "UDS":
        _validate_uds_service_hint(record, result)


def _require_float(value: str, row_id: str, field_name: str, result: ValidationResult) -> None:
    try:
        float(value)
    except (TypeError, ValueError):
        result.errors.append(
            ValidationIssue(row_id, field_name, "Value must be convertible to float")
        )


def _validate_can_record(record: BenchRecord, result: ValidationResult) -> None:
    row_id = record.row_id or "<missing row_id>"
    if not _CAN_FRAME_ID_RE.match(record.frame_id):
        result.errors.append(
            ValidationIssue(row_id, "frame_id", "CAN frame_id must use 0x hexadecimal format")
        )

    if not record.dlc:
        result.errors.append(ValidationIssue(row_id, "dlc", "CAN dlc is required"))
        return
    try:
        dlc = int(record.dlc, 10)
    except ValueError:
        result.errors.append(ValidationIssue(row_id, "dlc", "CAN dlc must be an integer"))
        return

    if record.data_hex and _is_hex(record.data_hex):
        data_len = len(_clean_hex(record.data_hex)) // 2
        if data_len != dlc:
            result.errors.append(
                ValidationIssue(
                    row_id,
                    "dlc",
                    f"CAN dlc={dlc} does not match data_hex length={data_len}",
                )
            )


def _validate_uds_service_hint(record: BenchRecord, result: ValidationResult) -> None:
    if not record.uds_service_id or not record.payload_hex or not _is_hex(record.payload_hex):
        return

    payload = _clean_hex(record.payload_hex)
    if len(payload) < 2:
        return

    expected = _clean_hex(record.uds_service_id)
    if len(expected) % 2 != 0:
        expected = f"0{expected}"
    expected = expected[-2:].upper()

    first_byte = payload[:2].upper()
    if first_byte == "7F" and len(payload) >= 4:
        actual = payload[2:4].upper()
    else:
        actual = first_byte

    if actual != expected:
        result.warnings.append(
            ValidationIssue(
                record.row_id or "<missing row_id>",
                "uds_service_id",
                f"UDS service_id {record.uds_service_id!r} does not match payload service byte 0x{actual}",
            )
        )


def _is_hex(value: str) -> bool:
    cleaned = _clean_hex(value)
    if not cleaned or len(cleaned) % 2 != 0:
        return False
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return False
    return True


def _clean_hex(value: str) -> str:
    return (
        str(value)
        .strip()
        .replace("0x", "")
        .replace("0X", "")
        .replace(" ", "")
        .replace(":", "")
        .replace("-", "")
    )
