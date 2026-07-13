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

from carfuzz_client.online_testing.replay.replay_exporter import export_replay_plan
from carfuzz_client.online_testing.replay.replay_models import ReplayRequest
from carfuzz_client.online_testing.replay.replay_plan import ReplayPlanBuilder
from carfuzz_client.online_testing.safety.authorization_profile import load_authorization_profile
from carfuzz_client.online_testing.safety.safety_guard import SafetyGuard


class ReplayPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        profile = load_authorization_profile(ROOT / "configs" / "authorization_profile.example.yaml")
        self.builder = ReplayPlanBuilder(SafetyGuard(profile))

    def test_allowed_and_blocked_requests_are_counted(self) -> None:
        plan = self.builder.build(
            [
                ReplayRequest(
                    request_id="allowed",
                    source="test",
                    protocol="UDS",
                    target_ecu="Gateway_Test",
                    service_id="0x22",
                    did="0xF190",
                    payload_hex="22F190",
                ),
                ReplayRequest(
                    request_id="forbidden",
                    source="test",
                    protocol="UDS",
                    target_ecu="Gateway_Test",
                    service_id="0x11",
                    payload_hex="1101",
                ),
                ReplayRequest(
                    request_id="bad_did",
                    source="test",
                    protocol="UDS",
                    target_ecu="Gateway_Test",
                    service_id="0x22",
                    did="0xFFFF",
                    payload_hex="22FFFF",
                ),
            ],
            plan_id="plan_test",
        )

        self.assertEqual(plan.mode, "replay")
        self.assertEqual(plan.total_requests, 3)
        self.assertEqual(plan.allowed_count, 1)
        self.assertEqual(plan.blocked_count, 2)
        self.assertTrue(plan.items[0].allowed)
        self.assertFalse(plan.items[1].allowed)
        self.assertIn("forbidden", plan.items[1].blocked_reason)
        self.assertFalse(plan.items[2].allowed)
        self.assertIn("DID", plan.items[2].blocked_reason)

    def test_replay_plan_json_can_be_exported(self) -> None:
        plan = self.builder.build(
            [
                ReplayRequest(
                    request_id="allowed",
                    source="test",
                    protocol="UDS",
                    target_ecu="Gateway_Test",
                    service_id="0x22",
                    did="0xF190",
                    payload_hex="22F190",
                )
            ],
            plan_id="plan_export",
        )

        with tempfile.TemporaryDirectory() as tmp:
            output = export_replay_plan(plan, Path(tmp))
            data = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(output.name, "replay_plan.json")
        self.assertEqual(data["mode"], "replay")
        self.assertEqual(data["allowed_count"], 1)
        self.assertEqual(data["blocked_count"], 0)
        self.assertIn("No real messages were sent", data["notice"])

    def test_builder_does_not_send_requests(self) -> None:
        self.assertFalse(hasattr(self.builder, "send"))


if __name__ == "__main__":
    unittest.main()
