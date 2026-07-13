from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.analyzers.protocol_stats import analyze_protocol_stats
from carfuzz_client.importers.csv_importer import load_bench_csv


class ClientProtocolStatsTests(unittest.TestCase):
    def setUp(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
        self.stats = analyze_protocol_stats(records)

    def test_can_stats_are_counted(self) -> None:
        self.assertEqual(self.stats.total_records, 8)
        self.assertEqual(self.stats.protocol_counts["CAN"], 1)
        self.assertEqual(self.stats.transport_counts["CAN"], 1)
        self.assertEqual(self.stats.can_id_counts["0x7E0"], 1)

    def test_uds_service_stats_are_counted(self) -> None:
        self.assertEqual(self.stats.protocol_counts["UDS"], 3)
        self.assertEqual(self.stats.uds_service_counts["0x10"], 1)
        self.assertEqual(self.stats.uds_service_counts["0x22"], 2)
        self.assertEqual(self.stats.uds_did_counts["0xF190"], 1)
        self.assertEqual(self.stats.uds_nrc_counts["0x13"], 1)

    def test_doip_address_stats_are_counted(self) -> None:
        self.assertEqual(self.stats.protocol_counts["DOIP"], 1)
        self.assertEqual(self.stats.doip_source_addr_counts["0x0E00"], 1)
        self.assertEqual(self.stats.doip_target_addr_counts["0x1001"], 1)

    def test_someip_service_and_method_stats_are_counted(self) -> None:
        self.assertEqual(self.stats.protocol_counts["SOMEIP"], 2)
        self.assertEqual(self.stats.someip_service_counts["0x1234"], 2)
        self.assertEqual(self.stats.someip_method_counts["0x0001"], 2)

    def test_unknown_raw_count_is_counted(self) -> None:
        self.assertEqual(self.stats.protocol_counts["UNKNOWN"], 1)
        self.assertEqual(self.stats.unknown_raw_count, 1)

    def test_high_value_entries_are_present(self) -> None:
        self.assertGreater(len(self.stats.high_value_entries), 0)
        reasons = {entry["reason"] for entry in self.stats.high_value_entries}
        self.assertIn("DiagnosticSessionControl", reasons)
        self.assertIn("ReadDataByIdentifier", reasons)
        self.assertIn("DoIP diagnostic payload", reasons)
        self.assertTrue(any(reason.startswith("SOME/IP") for reason in reasons))


if __name__ == "__main__":
    unittest.main()
