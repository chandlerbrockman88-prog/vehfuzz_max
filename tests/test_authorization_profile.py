from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.safety.authorization_profile import (
    AuthorizationProfileError,
    load_authorization_profile,
)


class AuthorizationProfileTests(unittest.TestCase):
    def test_example_profile_can_be_loaded(self) -> None:
        profile = load_authorization_profile(ROOT / "configs" / "authorization_profile.example.yaml")

        self.assertTrue(profile.mode_enabled("online_replay"))
        self.assertTrue(profile.mode_enabled("fuzz_plan"))
        self.assertFalse(profile.mode_enabled("controlled_fuzz"))
        self.assertIn("0x22", profile.protocol_gatekeeper.allowed_uds_services)
        self.assertIn("0x11", profile.protocol_gatekeeper.forbidden_uds_services)
        self.assertIn("0xF190", profile.allowed_dids)

    def test_missing_profile_raises_clear_error(self) -> None:
        with self.assertRaises(AuthorizationProfileError) as ctx:
            load_authorization_profile(ROOT / "configs" / "does-not-exist.yaml")

        self.assertIn("not found", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
