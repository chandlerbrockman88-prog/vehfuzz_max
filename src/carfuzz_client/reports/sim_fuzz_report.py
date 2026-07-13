from __future__ import annotations

from html import escape
from pathlib import Path

from carfuzz_client.demo.demo_result_parser import SimFuzzSummary


SIMULATOR_BOUNDARY_TEXT = (
    "本次 fuzz 目标为内置 UDS UDP 模拟器，不代表真实 ECU 或真实台架测试结果。"
)


def write_sim_fuzz_report(
    out_dir: str | Path,
    *,
    summary: SimFuzzSummary,
    run_dir: str | Path | None = None,
) -> Path:
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    html_path = output_dir / "sim_fuzz_report.html"
    report_run_dir = run_dir or summary.run_dir
    body = "\n".join(
        [
            "CarFuzz v0.1 内置模拟器 fuzz demo",
            "",
            SIMULATOR_BOUNDARY_TEXT,
            "",
            f"mode: {summary.mode}",
            f"run_dir: {report_run_dir or ''}",
            f"cases: {summary.cases}",
            f"tx: {summary.tx}",
            f"rx: {summary.rx}",
            f"errors: {summary.errors}",
            f"anomalies: {summary.anomalies}",
            f"duration_s: {summary.duration_s}",
        ]
    )
    html_path.write_text(
        "<!doctype html>\n"
        "<html lang=\"zh-CN\">\n"
        "<head><meta charset=\"utf-8\"><title>CarFuzz 模拟器 fuzz demo</title></head>\n"
        "<body><pre>"
        + escape(body)
        + "</pre></body>\n"
        "</html>\n",
        encoding="utf-8",
    )
    return html_path
