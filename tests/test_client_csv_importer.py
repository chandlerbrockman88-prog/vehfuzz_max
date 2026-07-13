from __future__ import annotations

import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.importers.csv_importer import CsvImportError, load_bench_csv
from carfuzz_client.importers.schema import CSV_COLUMNS


class ClientCsvImporterTests(unittest.TestCase):
    def test_sample_csv_imports_data_records(self) -> None:
        sample = ROOT / "sample_data" / "样例数据.csv"

        records = load_bench_csv(sample)

        self.assertEqual(len(records), 8)
        self.assertTrue(all(record.record_type == "data" for record in records))

    def test_note_rows_are_ignored(self) -> None:
        sample = ROOT / "sample_data" / "样例数据.csv"

        records = load_bench_csv(sample)

        row_ids = {record.row_id for record in records}
        self.assertNotIn("NOTE001", row_ids)

    def test_sample_contains_required_protocols_and_fields(self) -> None:
        sample = ROOT / "sample_data" / "样例数据.csv"

        records = load_bench_csv(sample)

        protocols = {record.protocol for record in records}
        self.assertGreaterEqual(
            protocols,
            {"CAN", "UDS", "DOIP", "SOMEIP", "UNKNOWN"},
        )

        by_id = {record.row_id: record for record in records}
        self.assertEqual(by_id["CAN001"].transport, "CAN")
        self.assertEqual(by_id["CAN001"].parse_level, "raw_frame")
        self.assertEqual(by_id["CAN001"].data_hex, "0210010000000000")
        self.assertEqual(by_id["UDS002"].payload_hex, "22F190")
        self.assertEqual(by_id["UDS003"].raw_bytes_hex, "037F2213")

    def test_missing_header_raises_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing_header.csv"
            path.write_text("", encoding="utf-8")

            with self.assertRaises(CsvImportError) as ctx:
                load_bench_csv(path)

        self.assertIn("missing header", str(ctx.exception))

    def test_missing_required_column_raises_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing_column.csv"
            columns = [column for column in CSV_COLUMNS if column != "payload_hex"]
            with path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(columns)

            with self.assertRaises(CsvImportError) as ctx:
                load_bench_csv(path)

        self.assertIn("payload_hex", str(ctx.exception))

    def test_extra_field_raises_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "extra_field.csv"
            with path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(CSV_COLUMNS)
                writer.writerow([""] * (len(CSV_COLUMNS) + 1))

            with self.assertRaises(CsvImportError) as ctx:
                load_bench_csv(path)

        self.assertIn("too many fields", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
