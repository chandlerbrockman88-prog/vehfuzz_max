from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any, Iterable, Mapping

from carfuzz_client.analyzers.protocol_stats import ProtocolStats
from carfuzz_client.demo.demo_result_parser import SimFuzzSummary
from carfuzz_client.testcase.offline_testcase_generator import CandidateTestCase
from carfuzz_client.validators.bench_data_validator import ValidationResult


SAFETY_BOUNDARY_TEXT = (
    "v0.1 的 fuzz 目标为内置 UDS UDP 模拟器。v0.1 不连接真实 ECU。"
    "v0.1 不发送真实 CAN / DoIP / SOME/IP 报文。"
    "v0.2 才进入真实台架在线回放和有限度 fuzz。"
)
REPORT_TITLE = "CarFuzz v0.1 本地功能验证报告"
REPORT_FILENAME = "carfuzz_v0.1_report.pdf"


@dataclass(slots=True, frozen=True)
class ReportSection:
    title: str
    lines: list[str]


def write_offline_report(
    out_dir: str | Path,
    *,
    stats: ProtocolStats,
    validation_result: ValidationResult,
    candidate_testcases: Iterable[CandidateTestCase],
    generated_seed_count: int,
    seed_rows: Iterable[Mapping[str, Any]] = (),
    sim_summary: SimFuzzSummary | Mapping[str, Any] | None = None,
    task_id: str = "offline_task",
) -> tuple[Path, Path]:
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    cases = list(candidate_testcases)
    seed_rows_list = [dict(row) for row in seed_rows]
    markdown = render_offline_report_md(
        stats=stats,
        validation_result=validation_result,
        candidate_testcases=cases,
        generated_seed_count=generated_seed_count,
        seed_rows=seed_rows_list,
        sim_summary=sim_summary,
        task_id=task_id,
    )
    html = render_offline_report_html(markdown)

    md_path = output_dir / "offline_report.md"
    html_path = output_dir / "offline_report.html"
    md_path.write_text(markdown, encoding="utf-8")
    html_path.write_text(html, encoding="utf-8")
    return md_path, html_path


def render_offline_report_md(
    *,
    stats: ProtocolStats,
    validation_result: ValidationResult,
    candidate_testcases: Iterable[CandidateTestCase],
    generated_seed_count: int,
    seed_rows: Iterable[Mapping[str, Any]] = (),
    sim_summary: SimFuzzSummary | Mapping[str, Any] | None = None,
    task_id: str,
) -> str:
    sections = build_report_sections(
        stats=stats,
        validation_result=validation_result,
        candidate_testcases=candidate_testcases,
        generated_seed_count=generated_seed_count,
        seed_rows=seed_rows,
        sim_summary=sim_summary,
        task_id=task_id,
    )
    lines = [f"# {REPORT_TITLE}", ""]
    for section in sections:
        lines.extend([f"## {section.title}", ""])
        lines.extend(section.lines)
        lines.append("")
    return "\n".join(lines)


def render_offline_report_html(markdown: str) -> str:
    escaped = escape(markdown)
    return (
        "<!doctype html>\n"
        "<html lang=\"zh-CN\">\n"
        f"<head><meta charset=\"utf-8\"><title>{escape(REPORT_TITLE)}</title></head>\n"
        "<body>\n"
        "<pre>"
        + escaped
        + "</pre>\n"
        "</body>\n"
        "</html>\n"
    )


def build_report_sections(
    *,
    stats: ProtocolStats,
    validation_result: ValidationResult,
    candidate_testcases: Iterable[CandidateTestCase],
    generated_seed_count: int,
    seed_rows: Iterable[Mapping[str, Any]] = (),
    sim_summary: SimFuzzSummary | Mapping[str, Any] | None = None,
    task_id: str = "offline_task",
    generated_at: datetime | None = None,
) -> list[ReportSection]:
    cases = list(candidate_testcases)
    seed_rows_list = [dict(row) for row in seed_rows]
    seed_grades = _grade_counts(seed_rows_list)
    sim = _sim_summary_dict(sim_summary)

    return [
        ReportSection(
            "1. 报告摘要",
            [
                f"报告标题：{REPORT_TITLE}",
                f"生成时间：{(generated_at or datetime.now()).strftime('%Y-%m-%d %H:%M:%S')}",
                f"任务 ID：{task_id}",
                "本报告面向甲方本地功能验证，覆盖 CSV/样例数据导入、数据质量检查、协议统计、种子与候选用例生成，以及内置 UDS UDP 模拟器 fuzz 执行闭环。",
            ],
        ),
        ReportSection(
            "2. 项目任务完成情况",
            _completion_lines(
                stats=stats,
                validation_result=validation_result,
                generated_seed_count=generated_seed_count,
                candidate_count=len(cases),
                sim_summary=sim,
            ),
        ),
        ReportSection(
            "3. 关键统计指标",
            [
                f"输入记录总数：{validation_result.total_rows or stats.total_records}",
                f"有效数据行数：{validation_result.valid_rows}",
                f"协议类型数量：{sum(1 for value in stats.protocol_counts.values() if value > 0)}",
                f"CAN 记录数：{stats.protocol_counts.get('CAN', 0)}",
                f"UDS 记录数：{stats.protocol_counts.get('UDS', 0)}",
                f"DoIP 记录数：{stats.protocol_counts.get('DOIP', 0)}",
                f"SOME/IP 记录数：{stats.protocol_counts.get('SOMEIP', 0)}",
                f"UNKNOWN 记录数：{stats.protocol_counts.get('UNKNOWN', 0)}",
                f"识别出的 UDS 服务数量：{len(stats.uds_service_counts)}",
                f"生成种子数量：{generated_seed_count}",
                f"高价值种子数量：{seed_grades.get('high', 0)}",
                f"中价值种子数量：{seed_grades.get('medium', 0)}",
                f"低价值种子数量：{seed_grades.get('low', 0)}",
                f"候选用例数量：{len(cases)}",
                f"模拟器 fuzz Cases：{sim['cases']}",
                f"模拟器 fuzz Transmit：{sim['tx']}",
                f"模拟器 fuzz Receive：{sim['rx']}",
                f"模拟器 fuzz Errors：{sim['errors']}",
                f"模拟器 fuzz Anomalies：{sim['anomalies']}",
            ],
        ),
        ReportSection(
            "4. 数据源与数据质量",
            [
                f"数据来源：甲方 CSV 或内置样例数据。",
                f"校验错误数：{validation_result.error_count}",
                f"校验警告数：{validation_result.warning_count}",
                f"有效数据行数：{validation_result.valid_rows}",
            ],
        ),
        ReportSection(
            "5. 协议分析结果",
            _protocol_analysis_lines(stats),
        ),
        ReportSection(
            "6. 高价值测试入口",
            _high_value_entry_lines(stats.high_value_entries),
        ),
        ReportSection(
            "7. 高价值种子",
            _high_grade_seed_lines(seed_rows_list),
        ),
        ReportSection(
            "8. 候选用例统计",
            _candidate_stat_lines(cases),
        ),
        ReportSection(
            "9. 内置 UDS UDP 模拟器 fuzz 结果",
            [
                f"mode：{sim['mode']}",
                "target：127.0.0.1 内置 UDS UDP 模拟器",
                f"cases：{sim['cases']}",
                f"tx：{sim['tx']}",
                f"rx：{sim['rx']}",
                f"errors：{sim['errors']}",
                f"anomalies：{sim['anomalies']}",
                f"duration_s：{sim['duration_s']}",
                "结论：内置模拟器 fuzz 执行闭环已完成。" if int(sim["cases"]) > 0 else "结论：内置模拟器 fuzz 尚未执行。",
            ],
        ),
        ReportSection(
            "10. 当前版本边界",
            [
                SAFETY_BOUNDARY_TEXT,
                "candidate_testcases 均未发送到真实 ECU，execution_status=not_executed。",
                "PDF 报告为本地报告，可以包含本地分析 payload 摘要；privacy_feedback.json 仍不包含 payload_hex、raw_bytes_hex 或 data_hex。",
            ],
        ),
        ReportSection(
            "11. v0.2 后续计划",
            [
                "v0.2 进入真实台架在线回放和有限度 fuzz。",
                "建议先实现连接参数、服务白名单、低风险 replay、tx/rx/error 日志和人工确认门禁，再逐步开放有限变异。",
            ],
        ),
    ]


def _dict_table(title: str, values: Mapping[Any, Any]) -> list[str]:
    lines = [f"{title}："]
    if not values:
        lines.append("  - (none)：0")
    else:
        for key, count in sorted(values.items(), key=lambda item: str(item[0])):
            lines.append(f"  - {key}：{count}")
    return lines


def _top_lines(title: str, values: Mapping[Any, Any], *, limit: int = 10) -> list[str]:
    lines = [f"{title} Top {limit}："]
    if not values:
        lines.append("  - (none)：0")
        return lines
    ordered = sorted(values.items(), key=lambda item: int(item[1]), reverse=True)
    for key, count in ordered[:limit]:
        lines.append(f"  - {key}：{count}")
    return lines


def _protocol_analysis_lines(stats: ProtocolStats) -> list[str]:
    lines: list[str] = []
    for block in (
        _dict_table("协议分布", stats.protocol_counts),
        _top_lines("CAN ID", stats.can_id_counts),
        _top_lines("UDS Service", stats.uds_service_counts),
        _top_lines("UDS DID", stats.uds_did_counts),
        _dict_table("UDS NRC 分布", stats.uds_nrc_counts),
        _dict_table("DoIP source address 分布", stats.doip_source_addr_counts),
        _dict_table("DoIP target address 分布", stats.doip_target_addr_counts),
        _dict_table("SOME/IP service 分布", stats.someip_service_counts),
        _dict_table("SOME/IP method 分布", stats.someip_method_counts),
    ):
        lines.extend(block)
    return lines


def _high_value_entry_lines(entries: Iterable[Mapping[str, Any]]) -> list[str]:
    lines: list[str] = []
    for item in entries:
        protocol = str(item.get("protocol") or "UNKNOWN")
        entry_type = str(item.get("entry_type") or "entry")
        value = str(item.get("value") or "")
        reason = str(item.get("reason") or "")
        row_id = str(item.get("row_id") or "")
        value_name = "method_id" if protocol == "SOMEIP" else "service_id"
        if protocol == "DOIP":
            value_name = "address"
        lines.append(
            f"- protocol={protocol}, {value_name}={value}, frame_id/address={row_id}, "
            f"reason={entry_type} / {reason}, value_level=high"
        )
    return lines or ["暂无高价值测试入口。"]


def _high_grade_seed_lines(seed_rows: list[Mapping[str, Any]]) -> list[str]:
    lines: list[str] = []
    for row in seed_rows:
        if str(row.get("grade") or "").lower() != "high":
            continue
        seed_id = row.get("seed_id") or row.get("id") or ""
        protocol = row.get("protocol") or ""
        frame_id = row.get("frame_id") or row.get("message_class_id") or ""
        payload = _payload_summary(row.get("payload_hex") or row.get("payload") or "")
        reason = row.get("reason") or "high grade seed selected by fuzz_seed_gen"
        source = row.get("source_sample_id") or row.get("conversation_id") or row.get("source") or ""
        lines.append(
            f"- seed_id={seed_id}, protocol={protocol}, frame_id={frame_id}, "
            f"payload={payload}, grade=high, reason={reason}, source/conversation_id={source}"
        )
    return lines or ["暂无 high grade seeds。"]


def _candidate_stat_lines(cases: list[CandidateTestCase]) -> list[str]:
    mutation_counts = Counter(case.mutation_type for case in cases)
    risk_counts = Counter(case.risk_level for case in cases)
    lines = ["按 mutation_type 统计："]
    lines.extend(f"  - {key}：{count}" for key, count in sorted(mutation_counts.items()))
    if not mutation_counts:
        lines.append("  - (none)：0")
    lines.append("按 risk_level 统计：")
    lines.extend(f"  - {key}：{count}" for key, count in sorted(risk_counts.items()))
    if not risk_counts:
        lines.append("  - (none)：0")
    lines.append("candidate_testcases 均未发送到真实 ECU，execution_status=not_executed。")
    return lines


def _completion_lines(
    *,
    stats: ProtocolStats,
    validation_result: ValidationResult,
    generated_seed_count: int,
    candidate_count: int,
    sim_summary: Mapping[str, Any],
) -> list[str]:
    sim_completed = int(sim_summary.get("cases") or 0) > 0
    return [
        f"CSV 导入/内置样例数据：{_done(stats.total_records > 0 or validation_result.total_rows > 0)}",
        f"数据校验：{_done(validation_result.total_rows > 0)}",
        f"协议统计：{_done(stats.total_records > 0)}",
        f"种子生成：{_done(generated_seed_count > 0)}",
        f"候选用例生成：{_done(candidate_count > 0)}",
        f"内置 UDS UDP 模拟器 fuzz：{_done(sim_completed)}",
        "报告生成：完成",
    ]


def _grade_counts(seed_rows: Iterable[Mapping[str, Any]]) -> Counter[str]:
    grades: Counter[str] = Counter()
    for row in seed_rows:
        grade = str(row.get("grade") or "unknown").lower()
        grades[grade] += 1
    return grades


def _sim_summary_dict(summary: SimFuzzSummary | Mapping[str, Any] | None) -> dict[str, Any]:
    if summary is None:
        return {
            "mode": "not_run",
            "run_dir": "",
            "cases": 0,
            "tx": 0,
            "rx": 0,
            "errors": 0,
            "anomalies": 0,
            "duration_s": 0.0,
        }
    if isinstance(summary, Mapping):
        raw = summary
    else:
        raw = summary.to_dict()
    return {
        "mode": raw.get("mode") or "not_run",
        "run_dir": raw.get("run_dir") or "",
        "cases": int(raw.get("cases") or 0),
        "tx": int(raw.get("tx") or 0),
        "rx": int(raw.get("rx") or 0),
        "errors": int(raw.get("errors") or 0),
        "anomalies": int(raw.get("anomalies") or 0),
        "duration_s": float(raw.get("duration_s") or 0.0),
    }


def _payload_summary(value: Any) -> str:
    payload = str(value or "").strip()
    if not payload:
        return ""
    if len(payload) <= 48:
        return payload
    return f"{payload[:24]}...{payload[-8:]} ({len(payload) // 2} bytes)"


def _done(value: bool) -> str:
    return "完成" if value else "未完成"
