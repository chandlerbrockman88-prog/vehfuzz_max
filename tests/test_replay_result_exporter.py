from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.adapters.mock_adapter import MockAdapter
from carfuzz_client.online_testing.replay.replay_models import ReplayPlan, ReplayPlanItem, ReplayRequest
from carfuzz_client.online_testing.replay.replay_result_exporter import export_replay_results
from carfuzz_client.online_testing.replay.replay_runner import ReplayRunner


class ReplayResultExporterTests(unittest.TestCase):
    def test_replay_results_and_summary_can_be_exported(self) -> None:
        runner = ReplayRunner(adapter=MockAdapter([{"payload_hex": "62F190"}]))
        results, summary = runner.run(_plan(), run_id="run_export")

        with tempfile.TemporaryDirectory() as tmp:
            results_path, summary_path = export_replay_results(results, summary, tmp)
            results_data = json.loads(results_path.read_text(encoding="utf-8"))
            summary_data = json.loads(summary_path.read_text(encoding="utf-8"))

        self.assertEqual(results_path.name, "replay_results.json")
        self.assertEqual(summary_path.name, "replay_summary.json")
        self.assertEqual(results_data["mode"], "replay")
        self.assertEqual(results_data["adapter_name"], "MockAdapter")
        self.assertEqual(summary_data["mode"], "replay")
        self.assertEqual(summary_data["adapter_name"], "MockAdapter")
        self.assertEqual(summary_data["success_count"], 1)
        self.assertIn("No real CAN", summary_data["notice"])

    def test_exported_results_do_not_contain_real_execution_entrypoints(self) -> None:
        runner = ReplayRunner(adapter=MockAdapter([{"payload_hex": "62F190"}]))
        results, summary = runner.run(_plan())

        with tempfile.TemporaryDirectory() as tmp:
            results_path, summary_path = export_replay_results(results, summary, tmp)
            combined = (
                results_path.read_text(encoding="utf-8")
                + summary_path.read_text(encoding="utf-8")
            )

        self.assertNotIn("can_isotp_adapter", combined)
        self.assertNotIn("doip_adapter", combined)
        self.assertNotIn("someip_adapter", combined)
        self.assertNotIn("socket", combined.lower())
        self.assertNotIn("python-can", combined.lower())


def _plan() -> ReplayPlan:
    request = ReplayRequest(
        request_id="allowed",
        source="test",
        protocol="UDS",
        target_ecu="Gateway_Test",
        service_id="0x22",
        did="0xF190",
        frame_id="0x7E0",
        payload_hex="22F190",
    )
    item = ReplayPlanItem(
        request=request,
        allowed=True,
        blocked_reason="",
        risk_level="low",
        safety_notes=("allowed",),
    )
    return ReplayPlan(
        plan_id="plan_export_results",
        created_at="2026-07-08T00:00:00+00:00",
        total_requests=1,
        allowed_count=1,
        blocked_count=0,
        items=(item,),
    )


if __name__ == "__main__":
    unittest.main()
