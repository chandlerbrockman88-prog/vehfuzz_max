from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.analyzers.protocol_stats import analyze_protocol_stats
from carfuzz_client.importers.csv_importer import load_bench_csv
from carfuzz_client.privacy.privacy_feedback import (
    FORBIDDEN_PRIVACY_TOKENS,
    build_privacy_feedback,
)
from carfuzz_client.testcase.offline_testcase_generator import generate_candidate_testcases
from carfuzz_client.validators.bench_data_validator import validate_bench_records


class ClientPrivacyFeedbackTests(unittest.TestCase):
    def test_privacy_feedback_contains_allowed_summary(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
        stats = analyze_protocol_stats(records)
        validation = validate_bench_records(records)
        cases = generate_candidate_testcases(records)

        feedback = build_privacy_feedback(
            task_id="task_demo",
            stats=stats,
            validation_result=validation,
            generated_seed_count=3,
            generated_candidate_testcase_count=len(cases),
        )

        self.assertEqual(feedback["task_id"], "task_demo")
        self.assertIn("protocol_counts", feedback)
        self.assertIn("uds_service_counts", feedback)
        self.assertEqual(feedback["validation_error_count"], 0)

    def test_privacy_feedback_does_not_contain_sensitive_tokens(self) -> None:
        records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
        stats = analyze_protocol_stats(records)
        validation = validate_bench_records(records)

        feedback = build_privacy_feedback(
            task_id="task_demo",
            stats=stats,
            validation_result=validation,
            generated_seed_count=3,
            generated_candidate_testcase_count=5,
        )
        serialized = json.dumps(feedback, ensure_ascii=False)

        for token in FORBIDDEN_PRIVACY_TOKENS:
            self.assertNotIn(token, serialized)


if __name__ == "__main__":
    unittest.main()

