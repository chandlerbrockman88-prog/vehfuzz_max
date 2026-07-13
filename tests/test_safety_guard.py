from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.safety.authorization_profile import load_authorization_profile
from carfuzz_client.online_testing.safety.safety_guard import SafetyGuard


class SafetyGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        profile = load_authorization_profile(ROOT / "configs" / "authorization_profile.example.yaml")
        self.guard = SafetyGuard(profile)

    def test_allows_authorized_replay_request(self) -> None:
        decision = self.guard.check_replay_request(
            {
                "mode": "replay",
                "uds_service_id": "0x22",
                "uds_did": "0xF190",
            }
        )

        self.assertTrue(decision.allowed, decision.reason)

    def test_forbidden_service_is_blocked(self) -> None:
        decision = self.guard.check_replay_request(
            {
                "mode": "replay",
                "uds_service_id": "0x11",
            }
        )

        self.assertFalse(decision.allowed)
        self.assertIn("forbidden", decision.reason)

    def test_unauthorized_service_is_blocked(self) -> None:
        decision = self.guard.check_replay_request(
            {
                "mode": "replay",
                "uds_service_id": "0x19",
            }
        )

        self.assertFalse(decision.allowed)
        self.assertIn("not authorized", decision.reason)

    def test_unauthorized_did_is_blocked(self) -> None:
        decision = self.guard.check_replay_request(
            {
                "mode": "replay",
                "uds_service_id": "0x22",
                "uds_did": "0xFFFF",
            }
        )

        self.assertFalse(decision.allowed)
        self.assertIn("DID", decision.reason)

    def test_controlled_fuzz_is_disabled_by_default(self) -> None:
        decision = self.guard.check_fuzz_case(
            {
                "uds_service_id": "0x22",
                "uds_did": "0xF190",
                "mutation_type": "boundary_value",
            }
        )

        self.assertFalse(decision.allowed)
        self.assertIn("controlled_fuzz is disabled", decision.reason)


if __name__ == "__main__":
    unittest.main()
