from __future__ import annotations

import csv
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from carfuzz_client.analyzers.protocol_stats import ProtocolStats
from carfuzz_client.demo.demo_result_parser import SimFuzzSummary
from carfuzz_client.privacy.privacy_feedback import write_privacy_feedback
from carfuzz_client.reports.offline_report import write_offline_report
from carfuzz_client.reports.pdf_report import write_final_pdf_report
from carfuzz_client.testcase.offline_testcase_generator import CandidateTestCase
from carfuzz_client.validators.bench_data_validator import ValidationResult


@dataclass(slots=True, frozen=True)
class ExportedResultPaths:
    final_report_pdf: Path
    offline_report_md: Path
    offline_report_html: Path
    seeds_csv: Path
    candidate_testcases_csv: Path
    candidate_testcases_jsonl: Path
    privacy_feedback_json: Path
    sim_fuzz_summary_json: Path
    result_zip: Path


def export_result_package(
    out_dir: str | Path,
    *,
    stats: ProtocolStats,
    validation_result: ValidationResult,
    seed_rows: Iterable[Mapping[str, Any]],
    candidate_testcases: Iterable[CandidateTestCase],
    privacy_feedback: dict[str, Any],
    sim_summary: SimFuzzSummary | Mapping[str, Any] | None = None,
    task_id: str = "offline_task",
) -> ExportedResultPaths:
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    seed_rows_list = [dict(row) for row in seed_rows]
    cases = list(candidate_testcases)

    report_md, report_html = write_offline_report(
        output_dir,
        stats=stats,
        validation_result=validation_result,
        candidate_testcases=cases,
        generated_seed_count=len(seed_rows_list),
        seed_rows=seed_rows_list,
        sim_summary=sim_summary,
        task_id=task_id,
    )
    report_pdf = write_final_pdf_report(
        output_dir,
        stats=stats,
        validation_result=validation_result,
        seed_rows=seed_rows_list,
        candidate_testcases=cases,
        generated_seed_count=len(seed_rows_list),
        sim_summary=sim_summary,
        task_id=task_id,
    )
    seeds_csv = _write_seeds_csv(output_dir / "seeds.csv", seed_rows_list)
    cases_csv = _write_candidate_testcases_csv(output_dir / "candidate_testcases.csv", cases)
    cases_jsonl = _write_candidate_testcases_jsonl(output_dir / "candidate_testcases.jsonl", cases)
    feedback_json = write_privacy_feedback(output_dir / "privacy_feedback.json", privacy_feedback)
    sim_summary_json = _write_sim_fuzz_summary(output_dir / "sim_fuzz_summary.json", sim_summary)
    result_zip = _write_result_zip(
        output_dir / "result.zip",
        [
            report_pdf,
            seeds_csv,
            cases_csv,
            cases_jsonl,
            feedback_json,
            sim_summary_json,
        ],
        base_dir=output_dir,
    )

    return ExportedResultPaths(
        final_report_pdf=report_pdf,
        offline_report_md=report_md,
        offline_report_html=report_html,
        seeds_csv=seeds_csv,
        candidate_testcases_csv=cases_csv,
        candidate_testcases_jsonl=cases_jsonl,
        privacy_feedback_json=feedback_json,
        sim_fuzz_summary_json=sim_summary_json,
        result_zip=result_zip,
    )


def _write_seeds_csv(path: Path, rows: list[dict[str, Any]]) -> Path:
    default_columns = ["seed_id", "message_class_id", "protocol", "direction", "grade"]
    columns = list(rows[0].keys()) if rows else default_columns
    return _write_csv(path, columns, rows)


def _write_candidate_testcases_csv(path: Path, cases: list[CandidateTestCase]) -> Path:
    rows = [case.to_dict() for case in cases]
    columns = list(rows[0].keys()) if rows else [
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
    ]
    return _write_csv(path, columns, rows)


def _write_candidate_testcases_jsonl(path: Path, cases: list[CandidateTestCase]) -> Path:
    with path.open("w", encoding="utf-8") as handle:
        for case in cases:
            handle.write(json.dumps(case.to_dict(), ensure_ascii=False) + "\n")
    return path


def _write_sim_fuzz_summary(
    path: Path,
    summary: SimFuzzSummary | Mapping[str, Any] | None,
) -> Path:
    if summary is None:
        payload: dict[str, Any] = {
            "mode": "not_run",
            "run_dir": "",
            "cases": 0,
            "tx": 0,
            "rx": 0,
            "errors": 0,
            "anomalies": 0,
            "duration_s": 0.0,
        }
    elif isinstance(summary, SimFuzzSummary):
        payload = summary.to_dict()
    else:
        payload = dict(summary)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def _write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> Path:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return path


def _write_result_zip(path: Path, files: list[Path], *, base_dir: Path) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for file_path in files:
            archive.write(file_path, arcname=file_path.relative_to(base_dir))
    return path
