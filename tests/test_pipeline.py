from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from fuzz_seed_gen.cli import _run_pipeline
from fuzz_seed_gen.config import PipelineConfig


class DemoPipelineTests(unittest.TestCase):
    def test_demo_pipeline_writes_expected_artifacts(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        fixture = repo_root / "fixtures" / "demo_trace.jsonl"

        with tempfile.TemporaryDirectory() as temp_dir:
            package_dir = _run_pipeline(
                input_path=fixture,
                sample_id="demo_trace",
                out_dir=Path(temp_dir),
                config=PipelineConfig(),
            )

            manifest = json.loads((package_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["record_count"], 24)
            self.assertEqual(manifest["message_class_count"], 11)
            self.assertEqual(manifest["seed_count"], 23)
            self.assertEqual(manifest["run_config"]["seed_strategy"], "representative")

            self.assertTrue((package_dir / "ANALYSIS.md").exists())
            self.assertTrue((package_dir / "run_config.json").exists())
            self.assertTrue((package_dir / "seeds" / "seed_preview.md").exists())
            self.assertTrue((package_dir / "seeds" / "can_msg_001_seed_01.txt").exists())

            with (package_dir / "message_catalog.csv").open(
                "r",
                encoding="utf-8",
                newline="",
            ) as handle:
                catalog = list(csv.DictReader(handle))

            class_ids = {row["message_class_id"] for row in catalog}
            self.assertIn("can_msg_001", class_ids)
            self.assertNotIn("can_req_001", class_ids)

            interactions = json.loads(
                (package_dir / "interactions" / "interaction_map.json").read_text(
                    encoding="utf-8"
                )
            )
            request_class_ids = {item["request_class_id"] for item in interactions}
            self.assertNotIn("can_msg_001", request_class_ids)


if __name__ == "__main__":
    unittest.main()
