from __future__ import annotations

from pathlib import Path

from carfuzz_client.online_testing.replay.replay_exporter import export_replay_plan
from carfuzz_client.online_testing.replay.replay_models import ReplayPlan
from carfuzz_client.online_testing.replay.replay_package_exporter import export_replay_result_package
from carfuzz_client.online_testing.replay.replay_report import ReplayReportBuilder
from carfuzz_client.online_testing.replay.replay_report_exporter import export_replay_report
from carfuzz_client.online_testing.replay.replay_result import (
    ReplayExecutionResult,
    ReplayExecutionSummary,
)
from carfuzz_client.online_testing.replay.replay_result_exporter import export_replay_results


def generate_mock_replay_report(
    plan: ReplayPlan,
    results: list[ReplayExecutionResult],
    summary: ReplayExecutionSummary,
    output_dir: str | Path,
) -> dict[str, Path | None]:
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    plan_path = export_replay_plan(plan, target_dir)
    results_path, summary_path = export_replay_results(results, summary, target_dir)
    report = ReplayReportBuilder().build(plan, results, summary)
    md_path, pdf_path = export_replay_report(report, target_dir)
    zip_path = export_replay_result_package(
        target_dir,
        replay_plan_json=plan_path,
        replay_results_json=results_path,
        replay_summary_json=summary_path,
        replay_report_md=md_path,
        replay_report_pdf=pdf_path,
    )
    return {
        "replay_plan_json": plan_path,
        "replay_results_json": results_path,
        "replay_summary_json": summary_path,
        "replay_report_md": md_path,
        "replay_report_pdf": pdf_path,
        "replay_result_zip": zip_path,
    }
