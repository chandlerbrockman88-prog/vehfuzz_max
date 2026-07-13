from __future__ import annotations

import csv
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.importers.csv_importer import load_bench_csv
from carfuzz_client.importers.schema import CSV_COLUMNS
from carfuzz_client.validators.bench_data_validator import (
    ValidationIssue,
    validate_bench_csv,
    validate_bench_records,
)


class ClientValidatorTests(unittest.TestCase):
    def test_sample_csv_has_no_fatal_errors(self) -> None:
        result = validate_bench_csv(ROOT / "sample_data" / "样例数据.csv")

        self.assertEqual(result.error_count, 0)
        self.assertEqual(result.valid_rows, 8)
        self.assertEqual(result.total_rows, 9)

    def test_invalid_hex_reports_error(self) -> None:
        record = _sample_record("CAN001")
        bad = replace(record, payload_hex="GG")

        result = validate_bench_records([bad])

        self.assertEqual(result.error_count, 1)
        self.assertEqual(result.errors[0].row_id, "CAN001")
        self.assertEqual(result.errors[0].field, "payload_hex")

    def test_invalid_protocol_reports_error(self) -> None:
        record = _sample_record("CAN001")
        bad = replace(record, protocol="LIN")

        result = validate_bench_records([bad])

        self.assertEqual(result.error_count, 1)
        self.assertEqual(result.errors[0].field, "protocol")

    def test_missing_required_column_reports_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing_required.csv"
            columns = [column for column in CSV_COLUMNS if column != "payload_hex"]
            with path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(columns)

            result = validate_bench_csv(path)

        self.assertGreater(result.error_count, 0)
        self.assertIn(
            ValidationIssue("<header>", "payload_hex", "Missing required column"),
            result.errors,
        )

    def test_warning_does_not_block_valid_rows(self) -> None:
        record = _sample_record("UDS002")
        mismatched = replace(record, uds_service_id="0x10")

        result = validate_bench_records([mismatched])

        self.assertEqual(result.error_count, 0)
        self.assertEqual(result.warning_count, 1)
        self.assertEqual(result.valid_rows, 1)
        self.assertEqual(result.warnings[0].field, "uds_service_id")


def _sample_record(row_id: str):
    records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
    return next(record for record in records if record.row_id == row_id)


if __name__ == "__main__":
    unittest.main()
