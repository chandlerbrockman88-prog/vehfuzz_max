from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.replay.replay_report import ReplayReportBuilder
from tests.test_replay_runner import _item, _plan
from carfuzz_client.online_testing.adapters.mock_adapter import MockAdapter
from carfuzz_client.online_testing.replay.replay_runner import ReplayRunner


class ReplayReportTests(unittest.TestCase):
    def test_markdown_report_contains_replay_boundary_and_stats(self) -> None:
        plan = _plan(
            [
                _item("allowed", allowed=True),
                _item("forbidden", allowed=False, reason="UDS service 0x11 is forbidden"),
                _item("bad_did", allowed=False, reason="UDS DID 0xFFFF is not authorized"),
            ]
        )
        results, summary = ReplayRunner(adapter=MockAdapter([{"payload_hex": "62F190"}])).run(plan, run_id="run_report")

        markdown = ReplayReportBuilder().render_markdown(plan, results, summary)

        self.assertIn("mode: replay", markdown)
        self.assertIn("adapter_name: MockAdapter", markdown)
        self.assertIn("不连接真实 ECU", markdown)
        self.assertIn("不发送真实报文", markdown)
        self.assertIn("不做 fuzz", markdown)
        self.assertIn("allowed_count: 1", markdown)
        self.assertIn("blocked_count: 2", markdown)
        self.assertIn("success_count: 1", markdown)
        self.assertIn("timeout_count: 0", markdown)
        self.assertIn("UDS service 0x11 is forbidden", markdown)
        self.assertIn("UDS DID 0xFFFF is not authorized", markdown)


if __name__ == "__main__":
    unittest.main()
