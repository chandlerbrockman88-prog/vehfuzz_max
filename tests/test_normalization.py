from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from fuzz_seed_gen.normalization import normalize_records, validate_raw_rows


class NormalizationValidationTests(unittest.TestCase):
    def test_validate_raw_rows_accepts_demo_like_record(self) -> None:
        raw_rows = [
            {
                "timestamp": 1.25,
                "protocol": "uds",
                "direction": "tester_to_ecu",
                "frame_id": "0x7e0",
                "service_hint": "0x22",
                "payload_hex": "22 f1 90",
            }
        ]

        errors, warnings = validate_raw_rows(raw_rows)

        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])

    def test_validate_raw_rows_reports_contract_errors(self) -> None:
        raw_rows = [
            {
                "timestamp": "bad-ts",
                "protocol": "",
                "payload_hex": "123",
                "direction": "wildcard",
            }
        ]

        errors, warnings = validate_raw_rows(raw_rows)

        self.assertGreaterEqual(len(errors), 3)
        self.assertEqual(len(warnings), 1)
        self.assertIn("timestamp", errors[0])
        self.assertIn("protocol", " ".join(errors))
        self.assertIn("payload_hex", " ".join(errors))
        self.assertIn("not recognized", warnings[0])

    def test_normalize_records_uses_min_timestamp_and_unknown_direction(self) -> None:
        raw_rows = [
            {
                "timestamp": 10.4,
                "protocol": "CAN",
                "payload_hex": "AA55",
            },
            {
                "timestamp": 10.0,
                "protocol": "CAN",
                "payload_hex": "AA56",
            },
        ]

        records = normalize_records(raw_rows, sample_id="demo")

        self.assertEqual(records[0].direction, "unknown")
        self.assertEqual(records[0].ts_relative_ms, 400.0)
        self.assertEqual(records[1].ts_relative_ms, 0.0)


if __name__ == "__main__":
    unittest.main()
