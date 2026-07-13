from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.demo.demo_result_parser import parse_summary_file
from carfuzz_client.demo.simulator_demo_service import run_simulator_demo
from carfuzz_client.reports.sim_fuzz_report import SIMULATOR_BOUNDARY_TEXT


class ClientSimulatorDemoServiceTests(unittest.TestCase):
    def test_real_run_service_writes_client_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_run_dir = self._make_fake_run_dir(Path(tmp))
            with patch(
                "carfuzz_client.demo.simulator_demo_service._run_real_demo",
                return_value=fake_run_dir,
            ):
                result = run_simulator_demo(out_dir=tmp, repo_root=ROOT)

            payload = json.loads(result.summary_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["mode"], "real-run")
            self.assertEqual(payload["run_dir"], str(fake_run_dir))
            self.assertEqual(result.summary.cases, 40)
            self.assertEqual(result.summary.tx, 40)
            self.assertEqual(result.summary.rx, 40)
            self.assertEqual(result.summary.errors, 0)
            self.assertEqual(result.summary.anomalies, 0)
            self.assertEqual(result.summary.duration_s, 1.5)
            self.assertTrue(result.summary_path.exists())
            self.assertTrue(result.report_path.exists())

    def test_parser_reads_summary_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "run_id": "demo",
                        "stats": {
                            "cases": 12,
                            "tx": 11,
                            "rx": 10,
                            "errors": 1,
                            "anomalies": 2,
                            "duration_s": 3.25,
                        },
                    }
                ),
                encoding="utf-8",
            )

            summary = parse_summary_file(summary_path)

            self.assertEqual(summary.cases, 12)
            self.assertEqual(summary.tx, 11)
            self.assertEqual(summary.rx, 10)
            self.assertEqual(summary.errors, 1)
            self.assertEqual(summary.anomalies, 2)
            self.assertEqual(summary.duration_s, 3.25)

    def test_report_contains_simulator_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_run_dir = self._make_fake_run_dir(Path(tmp))
            with patch(
                "carfuzz_client.demo.simulator_demo_service._run_real_demo",
                return_value=fake_run_dir,
            ):
                result = run_simulator_demo(out_dir=tmp, repo_root=ROOT)

            html = result.report_path.read_text(encoding="utf-8")

            self.assertIn(SIMULATOR_BOUNDARY_TEXT, html)
            self.assertIn("内置 UDS UDP 模拟器", html)
            self.assertIn("mode: real-run", html)

    def test_demo_rejects_non_loopback_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "127.0.0.1"):
                run_simulator_demo(out_dir=tmp, repo_root=ROOT, host="192.168.1.10")

    @staticmethod
    def _make_fake_run_dir(base_dir: Path) -> Path:
        run_dir = base_dir / "runs" / "fake-run"
        artifacts_dir = run_dir / "artifacts"
        artifacts_dir.mkdir(parents=True)
        (artifacts_dir / "summary.json").write_text(
            json.dumps(
                {
                    "run_id": "fake-run",
                    "stats": {
                        "cases": 40,
                        "tx": 40,
                        "rx": 40,
                        "errors": 0,
                        "anomalies": 0,
                        "duration_s": 1.5,
                    },
                }
            ),
            encoding="utf-8",
        )
        return run_dir


if __name__ == "__main__":
    unittest.main()
