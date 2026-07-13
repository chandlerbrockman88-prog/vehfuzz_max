from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.importers.csv_importer import load_bench_csv
from carfuzz_client.testcase.mutation_catalog import (
    MUTATION_BOUNDARY,
    MUTATION_REPLAY_SEED,
)
from carfuzz_client.testcase.offline_testcase_generator import (
    CANDIDATE_TESTCASE_NOTICE,
    candidate_testcases_to_dicts,
    generate_candidate_testcases,
)


class ClientTestcaseGeneratorTests(unittest.TestCase):
    def test_generates_replay_seed_case(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")

        cases = generate_candidate_testcases(records, mutation_types=[MUTATION_REPLAY_SEED])

        self.assertGreater(len(cases), 0)
        first = cases[0]
        self.assertEqual(first.mutation_type, "replay_seed")
        self.assertEqual(first.original_payload_hex, first.mutated_payload_hex)
        self.assertEqual(first.execution_status, "not_executed")

    def test_generates_mutation_case(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")

        cases = generate_candidate_testcases(records, mutation_types=[MUTATION_BOUNDARY])

        self.assertGreater(len(cases), 0)
        self.assertEqual(cases[0].mutation_type, "boundary_mutation")
        self.assertNotEqual(cases[0].original_payload_hex, cases[0].mutated_payload_hex)

    def test_execution_status_is_always_not_executed(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")

        cases = generate_candidate_testcases(records)

        self.assertTrue(cases)
        self.assertTrue(all(case.execution_status == "not_executed" for case in cases))

    def test_output_uses_candidate_testcases_name_only(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
        cases = generate_candidate_testcases(records, mutation_types=[MUTATION_REPLAY_SEED])
        output = {
            "notice": CANDIDATE_TESTCASE_NOTICE,
            "candidate_testcases": candidate_testcases_to_dicts(cases),
        }

        serialized = json.dumps(output, ensure_ascii=False)

        self.assertIn("candidate_testcases", serialized)
        self.assertNotIn("executed_testcases", serialized)

    def test_generated_case_contains_required_fields(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
        cases = generate_candidate_testcases(records, mutation_types=[MUTATION_REPLAY_SEED])

        payload = cases[0].to_dict()

        self.assertEqual(
            set(payload),
            {
                "case_id",
                "protocol",
                "base_seed_id",
                "frame_id",
                "original_payload_hex",
                "mutated_payload_hex",
                "mutation_type",
                "risk_level",
                "reason",
                "execution_status",
            },
        )


if __name__ == "__main__":
    unittest.main()
