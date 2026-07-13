from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.replay.replay_selector import ReplaySelector


class ReplaySelectorTests(unittest.TestCase):
    def test_parses_uds_read_did_from_compact_payload(self) -> None:
        request = ReplaySelector().from_row({"protocol": "UDS", "payload_hex": "22F190"})

        self.assertEqual(request.service_id, "0x22")
        self.assertEqual(request.did, "0xF190")
        self.assertEqual(request.payload_hex, "22F190")

    def test_parses_uds_read_did_from_spaced_payload(self) -> None:
        request = ReplaySelector().from_row({"protocol": "UDS", "payload_hex": "22 F1 90"})

        self.assertEqual(request.service_id, "0x22")
        self.assertEqual(request.did, "0xF190")
        self.assertEqual(request.payload_hex, "22F190")

    def test_constructs_replay_request_from_dict_row(self) -> None:
        request = ReplaySelector().from_row(
            {
                "row_id": "ROW001",
                "source": "sample_csv",
                "protocol": "UDS",
                "target_ecu": "Gateway_Test",
                "uds_service_id": "0x22",
                "uds_did": "0xF190",
                "frame_id": "0x7E0",
                "payload_hex": "22F190",
            },
            index=7,
        )

        self.assertEqual(request.request_id, "ROW001")
        self.assertEqual(request.source, "sample_csv")
        self.assertEqual(request.target_ecu, "Gateway_Test")
        self.assertEqual(request.frame_id, "0x7E0")
        self.assertEqual(request.original_index, 7)

    def test_non_uds_or_missing_fields_do_not_crash(self) -> None:
        requests = ReplaySelector().select(
            [
                {"protocol": "CAN", "payload_hex": "010203"},
                {"protocol": "UNKNOWN"},
                {"payload_hex": "not-hex"},
            ]
        )

        self.assertEqual(len(requests), 3)
        self.assertEqual(requests[0].service_id, "")
        self.assertEqual(requests[1].payload_hex, "")
        self.assertEqual(requests[2].service_id, "")

    def test_selector_does_not_send_requests(self) -> None:
        selector = ReplaySelector()
        self.assertFalse(hasattr(selector, "send"))


if __name__ == "__main__":
    unittest.main()
