from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.adapters.mock_adapter import MockAdapter
from carfuzz_client.online_testing.replay.replay_report_service import generate_mock_replay_report
from carfuzz_client.online_testing.replay.replay_runner import ReplayRunner
from tests.test_replay_runner import _item, _plan


class ReplayReportExporterTests(unittest.TestCase):
    def test_report_and_result_zip_can_be_exported(self) -> None:
        plan = _plan(
            [
                _item("allowed", allowed=True),
                _item("blocked", allowed=False, reason="UDS service 0x11 is forbidden"),
            ]
        )
        results, summary = ReplayRunner(adapter=MockAdapter([{"payload_hex": "62F190"}])).run(plan)

        with tempfile.TemporaryDirectory() as tmp:
            paths = generate_mock_replay_report(plan, results, summary, tmp)
            md_path = paths["replay_report_md"]
            pdf_path = paths["replay_report_pdf"]
            zip_path = paths["replay_result_zip"]

            self.assertIsNotNone(md_path)
            self.assertTrue(Path(md_path).exists())
            self.assertIn("mode: replay", Path(md_path).read_text(encoding="utf-8"))
            if pdf_path is not None:
                self.assertTrue(Path(pdf_path).exists())
                self.assertGreater(Path(pdf_path).stat().st_size, 100)
                self.assertEqual(Path(pdf_path).read_bytes()[:4], b"%PDF")
            self.assertTrue(Path(zip_path).exists())
            with zipfile.ZipFile(zip_path) as archive:
                names = set(archive.namelist())
                manifest = json.loads(archive.read("manifest.json").decode("utf-8"))

        self.assertIn("replay_plan.json", names)
        self.assertIn("replay_results.json", names)
        self.assertIn("replay_summary.json", names)
        self.assertIn("replay_report.md", names)
        self.assertIn("manifest.json", names)
        self.assertNotIn("__pycache__", names)
        self.assertFalse(any(name.endswith(".pyc") for name in names))
        self.assertIn("replay_plan.json", manifest["files"])
        if pdf_path is not None:
            self.assertIn("replay_report.pdf", names)

    def test_summary_json_contains_replay_mock_counts(self) -> None:
        plan = _plan([_item("allowed", allowed=True)])
        results, summary = ReplayRunner(adapter=MockAdapter()).run(plan)

        with tempfile.TemporaryDirectory() as tmp:
            paths = generate_mock_replay_report(plan, results, summary, tmp)
            summary_data = json.loads(Path(paths["replay_summary_json"]).read_text(encoding="utf-8"))

        self.assertEqual(summary_data["mode"], "replay")
        self.assertEqual(summary_data["adapter_name"], "MockAdapter")
        self.assertEqual(summary_data["timeout_count"], 1)
        self.assertEqual(summary_data["blocked_count"], 0)
        self.assertIn("No real CAN", summary_data["notice"])


if __name__ == "__main__":
    unittest.main()
