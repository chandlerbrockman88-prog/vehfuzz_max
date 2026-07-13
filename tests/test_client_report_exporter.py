from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.analyzers.protocol_stats import analyze_protocol_stats
from carfuzz_client.demo.demo_result_parser import SimFuzzSummary
from carfuzz_client.importers.csv_importer import load_bench_csv
from carfuzz_client.privacy.privacy_feedback import build_privacy_feedback
from carfuzz_client.reports.offline_report import SAFETY_BOUNDARY_TEXT
from carfuzz_client.reports.result_exporter import export_result_package
from carfuzz_client.testcase.mutation_catalog import MUTATION_REPLAY_SEED
from carfuzz_client.testcase.offline_testcase_generator import generate_candidate_testcases
from carfuzz_client.validators.bench_data_validator import validate_bench_records


class ClientReportExporterTests(unittest.TestCase):
    def test_pdf_report_is_generated_and_not_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _export_demo(tmp)

            self.assertTrue(paths.final_report_pdf.exists())
            self.assertGreater(paths.final_report_pdf.stat().st_size, 100)
            self.assertEqual(paths.final_report_pdf.read_bytes()[:4], b"%PDF")

    def test_offline_report_html_is_generated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _export_demo(tmp)

            self.assertTrue(paths.offline_report_html.exists())
            html = paths.offline_report_html.read_text(encoding="utf-8")
            self.assertIn(SAFETY_BOUNDARY_TEXT, html)
            self.assertIn("candidate_testcases", html)

    def test_result_zip_is_generated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _export_demo(tmp)

            self.assertTrue(paths.result_zip.exists())
            with zipfile.ZipFile(paths.result_zip) as archive:
                names = set(archive.namelist())
            self.assertIn("carfuzz_v0.1_report.pdf", names)
            self.assertIn("seeds.csv", names)
            self.assertIn("candidate_testcases.csv", names)
            self.assertIn("candidate_testcases.jsonl", names)
            self.assertIn("privacy_feedback.json", names)
            self.assertIn("sim_fuzz_summary.json", names)
            self.assertNotIn("offline_report.md", names)
            self.assertNotIn("offline_report.html", names)

    def test_privacy_feedback_json_has_no_payload_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = _export_demo(tmp)

            payload = paths.privacy_feedback_json.read_text(encoding="utf-8")
            parsed = json.loads(payload)

            self.assertIn("protocol_counts", parsed)
            self.assertNotIn("payload_hex", payload)
            self.assertNotIn("raw_bytes_hex", payload)
            self.assertNotIn("data_hex", payload)


def _export_demo(tmp: str):
    records = load_bench_csv(ROOT / "sample_data" / "样例数据.csv")
    stats = analyze_protocol_stats(records)
    validation = validate_bench_records(records)
    cases = generate_candidate_testcases(records, mutation_types=[MUTATION_REPLAY_SEED])
    seed_rows = [
        {
            "seed_id": "seed_demo_001",
            "message_class_id": "uds_req_001",
            "protocol": "UDS",
            "direction": "tester_to_ecu",
            "grade": "high",
            "payload_hex": "1003",
            "reason": "DiagnosticSessionControl",
            "source_sample_id": "task_demo",
        },
        {
            "seed_id": "seed_demo_002",
            "message_class_id": "can_req_001",
            "protocol": "CAN",
            "direction": "tester_to_ecu",
            "grade": "medium",
            "payload_hex": "01020304",
        },
        {
            "seed_id": "seed_demo_003",
            "message_class_id": "unknown_req_001",
            "protocol": "UNKNOWN",
            "direction": "unknown",
            "grade": "low",
            "payload_hex": "AA55",
        }
    ]
    sim_summary = SimFuzzSummary(
        mode="real-run",
        run_dir="outputs/demo/sim_demo/runs/demo",
        cases=40,
        tx=113,
        rx=113,
        errors=0,
        anomalies=0,
        duration_s=1.23,
    )
    feedback = build_privacy_feedback(
        task_id="task_demo",
        stats=stats,
        validation_result=validation,
        generated_seed_count=len(seed_rows),
        generated_candidate_testcase_count=len(cases),
    )
    return export_result_package(
        tmp,
        stats=stats,
        validation_result=validation,
        seed_rows=seed_rows,
        candidate_testcases=cases,
        privacy_feedback=feedback,
        sim_summary=sim_summary,
        task_id="task_demo",
    )


if __name__ == "__main__":
    unittest.main()
