from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.adapters.base_adapter import AdapterResponse
from carfuzz_client.online_testing.adapters.mock_adapter import MockAdapter


class MockAdapterTests(unittest.TestCase):
    def test_mock_adapter_records_requests_and_returns_responses(self) -> None:
        adapter = MockAdapter([{"payload_hex": "62F190", "status": "ok"}])
        adapter.open({"channel": "memory"})

        send_response = adapter.send({"uds_service_id": "0x22", "uds_did": "0xF190"})
        receive_response = adapter.receive(timeout_ms=100)

        self.assertEqual(send_response.status, "sent")
        self.assertEqual(len(adapter.sent_requests), 1)
        self.assertIsInstance(receive_response, AdapterResponse)
        self.assertEqual(receive_response.payload_hex, "62F190")
        self.assertTrue(adapter.health_check().ok)

    def test_mock_adapter_does_not_allow_send_when_closed(self) -> None:
        adapter = MockAdapter()

        with self.assertRaises(RuntimeError):
            adapter.send({"payload_hex": "22F190"})

    def test_health_check_reports_closed_after_close(self) -> None:
        adapter = MockAdapter()
        adapter.open()
        adapter.close()

        health = adapter.health_check()
        self.assertFalse(health.ok)
        self.assertEqual(health.status, "closed")


if __name__ == "__main__":
    unittest.main()
