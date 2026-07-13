from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from fuzz_seed_gen.catalog import build_message_catalog
from fuzz_seed_gen.config import PipelineConfig
from fuzz_seed_gen.interactions import build_interaction_map
from fuzz_seed_gen.normalization import normalize_records
from fuzz_seed_gen.seeds import build_seed_plan


class PipelineConfigTests(unittest.TestCase):
    def test_rejects_invalid_values(self) -> None:
        with self.assertRaises(ValueError):
            PipelineConfig(interaction_window_ms=0)
        with self.assertRaises(ValueError):
            PipelineConfig(max_interaction_examples=0)
        with self.assertRaises(ValueError):
            PipelineConfig(max_seeds_per_class=0)
        with self.assertRaises(ValueError):
            PipelineConfig(seed_strategy="unsupported")  # type: ignore[arg-type]


class SeedPlanStrategyTests(unittest.TestCase):
    def setUp(self) -> None:
        raw_rows = [
            {
                "timestamp": 0.00,
                "protocol": "CAN",
                "direction": "tx",
                "frame_id": "0x180",
                "payload_hex": "1122334455667700",
            },
            {
                "timestamp": 0.02,
                "protocol": "CAN",
                "direction": "tx",
                "frame_id": "0x180",
                "payload_hex": "1122334455667701",
            },
            {
                "timestamp": 0.04,
                "protocol": "CAN",
                "direction": "tx",
                "frame_id": "0x180",
                "payload_hex": "1122334455667702",
            },
            {
                "timestamp": 0.06,
                "protocol": "CAN",
                "direction": "tx",
                "frame_id": "0x180",
                "payload_hex": "1122334455667703",
            },
        ]
        records = normalize_records(raw_rows, sample_id="seed_test")
        _, self.record_to_class = build_message_catalog(records)
        self.records = records

    def test_representative_strategy_respects_cap(self) -> None:
        plan = build_seed_plan(
            self.records,
            self.record_to_class,
            strategy="representative",
            max_seeds_per_class=2,
        )

        [seeds] = plan.values()
        self.assertEqual(len(seeds), 2)
        self.assertEqual(
            [seed["payload_hex"] for seed in seeds],
            ["1122334455667700", "1122334455667703"],
        )

    def test_first_n_unique_strategy_keeps_order(self) -> None:
        plan = build_seed_plan(
            self.records,
            self.record_to_class,
            strategy="first_n_unique",
            max_seeds_per_class=2,
        )

        [seeds] = plan.values()
        self.assertEqual(
            [seed["payload_hex"] for seed in seeds],
            ["1122334455667700", "1122334455667701"],
        )

    def test_all_unique_strategy_exports_full_unique_set(self) -> None:
        plan = build_seed_plan(
            self.records,
            self.record_to_class,
            strategy="all_unique",
            max_seeds_per_class=10,
        )

        [seeds] = plan.values()
        self.assertEqual(len(seeds), 4)


class InteractionConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        raw_rows = [
            {
                "timestamp": 0.00,
                "protocol": "UDS",
                "direction": "tester_to_ecu",
                "frame_id": "0x7E0",
                "service_hint": "0x22",
                "payload_hex": "22F190",
                "conversation_id": "conv_1",
            },
            {
                "timestamp": 0.05,
                "protocol": "UDS",
                "direction": "ecu_to_tester",
                "frame_id": "0x7E8",
                "service_hint": "0x22",
                "payload_hex": "62F19056494E31",
                "conversation_id": "conv_1",
            },
            {
                "timestamp": 1.00,
                "protocol": "UDS",
                "direction": "tester_to_ecu",
                "frame_id": "0x7E0",
                "service_hint": "0x22",
                "payload_hex": "22F187",
                "conversation_id": "conv_2",
            },
            {
                "timestamp": 1.60,
                "protocol": "UDS",
                "direction": "ecu_to_tester",
                "frame_id": "0x7E8",
                "service_hint": "0x22",
                "payload_hex": "62F187534F4654",
                "conversation_id": "conv_2",
            },
            {
                "timestamp": 2.00,
                "protocol": "UDS",
                "direction": "tester_to_ecu",
                "frame_id": "0x7E0",
                "service_hint": "0x22",
                "payload_hex": "22F191",
                "conversation_id": "conv_3",
            },
            {
                "timestamp": 2.04,
                "protocol": "UDS",
                "direction": "ecu_to_tester",
                "frame_id": "0x7E8",
                "service_hint": "0x22",
                "payload_hex": "62F19156494E32",
                "conversation_id": "conv_3",
            },
        ]
        records = normalize_records(raw_rows, sample_id="interaction_test")
        _, self.record_to_class = build_message_catalog(records)
        self.records = records

    def test_interaction_window_changes_pair_count(self) -> None:
        narrow = build_interaction_map(
            self.records,
            self.record_to_class,
            window_ms=100.0,
            max_examples=3,
        )
        wide = build_interaction_map(
            self.records,
            self.record_to_class,
            window_ms=700.0,
            max_examples=3,
        )

        self.assertEqual(narrow[0]["count"], 2)
        self.assertEqual(wide[0]["count"], 3)

    def test_max_examples_caps_stored_examples(self) -> None:
        interactions = build_interaction_map(
            self.records,
            self.record_to_class,
            window_ms=700.0,
            max_examples=1,
        )

        self.assertEqual(interactions[0]["count"], 3)
        self.assertEqual(len(interactions[0]["examples"]), 1)


if __name__ == "__main__":
    unittest.main()
