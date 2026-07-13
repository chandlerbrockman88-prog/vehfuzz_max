from __future__ import annotations

import json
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
from carfuzz_client.seed_pipeline.csv_to_trace import bench_records_to_trace_rows
from carfuzz_client.seed_pipeline.seed_generation_service import (
    generate_seed_package,
    read_seed_index,
)


class ClientSeedGenerationServiceTests(unittest.TestCase):
    def test_sample_csv_converts_to_trace_rows(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")

        conversion = bench_records_to_trace_rows(records)

        self.assertEqual(len(conversion.rows), 7)
        self.assertIn("UNK001", conversion.skipped_row_ids)
        protocols = {row["protocol"] for row in conversion.rows}
        self.assertGreaterEqual(protocols, {"CAN", "UDS", "DOIP", "SOMEIP"})

    def test_generates_protocol_knowledge_package(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")

        with tempfile.TemporaryDirectory() as tmp:
            result = generate_seed_package(records, out_dir=tmp, sample_id="client_sample")

            self.assertTrue(result.package_dir.is_dir())
            self.assertTrue((result.package_dir / "manifest.json").exists())
            self.assertTrue(result.message_catalog_path and result.message_catalog_path.exists())
            self.assertTrue(result.templates_dir and result.templates_dir.is_dir())
            self.assertTrue(result.interactions_path and result.interactions_path.exists())
            self.assertIn("UNK001", result.skipped_row_ids)

            manifest = json.loads((result.package_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertGreater(manifest["message_class_count"], 0)

    def test_generates_seeds(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")

        with tempfile.TemporaryDirectory() as tmp:
            result = generate_seed_package(records, out_dir=tmp, sample_id="client_sample")
            seed_index = read_seed_index(result.package_dir)

            self.assertGreater(len(seed_index), 0)
            self.assertTrue(result.seeds_dir and (result.seeds_dir / "seed_index.csv").exists())

    def test_insufficient_fields_are_skipped_without_crashing(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
        broken = replace(records[0], row_id="BROKEN001", payload_hex="", raw_bytes_hex="", data_hex="")

        with tempfile.TemporaryDirectory() as tmp:
            result = generate_seed_package(
                [broken, *records[1:]],
                out_dir=tmp,
                sample_id="client_sample",
            )

            self.assertTrue(result.package_dir.is_dir())
            self.assertIn("BROKEN001", result.skipped_row_ids)
            self.assertTrue(any("BROKEN001" in warning for warning in result.warnings))


if __name__ == "__main__":
    unittest.main()
