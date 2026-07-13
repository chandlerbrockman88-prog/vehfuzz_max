from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.safety.stop_conditions import StopCondition


class StopConditionTests(unittest.TestCase):
    def test_consecutive_timeouts_trigger_stop(self) -> None:
        condition = StopCondition(stop_after_consecutive_timeout=3)

        self.assertFalse(condition.record_timeout())
        self.assertFalse(condition.record_timeout())
        self.assertTrue(condition.record_timeout())

    def test_success_resets_timeout_counter(self) -> None:
        condition = StopCondition(stop_after_consecutive_timeout=2)

        self.assertFalse(condition.record_timeout())
        self.assertFalse(condition.record_success())
        self.assertFalse(condition.record_timeout())

    def test_zero_threshold_disables_stop(self) -> None:
        condition = StopCondition(stop_after_consecutive_timeout=0)

        self.assertFalse(condition.record_timeout())
        self.assertFalse(condition.record_timeout())


if __name__ == "__main__":
    unittest.main()
