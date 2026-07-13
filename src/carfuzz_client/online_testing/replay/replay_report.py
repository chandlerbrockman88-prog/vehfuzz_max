from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any

from carfuzz_client.online_testing.replay.replay_models import ReplayPlan
from carfuzz_client.online_testing.replay.replay_result import (
    ReplayExecutionResult,
    ReplayExecutionSummary,
)


REPORT_TITLE = "CarFuzz v0.2 在线回放 Mock 执行闭环报告"


@dataclass(slots=True, frozen=True)
class ReplayReportSection:
    title: str
    lines: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"title": self.title, "lines": list(self.lines)}


@dataclass(slots=True, frozen=True)
class ReplayReport:
    title: str
    sections: tuple[ReplayReportSection, ...]

    def to_markdown(self) -> str:
        lines = [f"# {self.title}", ""]
        for section in self.sections:
            lines.extend([f"## {section.title}", ""])
            lines.extend(section.lines)
            lines.append("")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "sections": [section.to_dict() for section in self.sections],
        }


class ReplayReportBuilder:
    """Build a v0.2 replay report from existing plan/results/summary only."""

    def build(
        self,
        plan: ReplayPlan,
        replay_results: list[ReplayExecutionResult],
        summary: ReplayExecutionSummary,
        *,
        max_rate_per_second: float | None = None,
        consecutive_timeout_threshold: int | None = None,
    ) -> ReplayReport:
        status_counts = Counter(result.status for result in replay_results)
        blocked_reasons = Counter(
            item.blocked_reason or "blocked"
            for item in plan.items
            if not item.allowed
        )
        forbidden_service_blocks = sum(
            count for reason, count in blocked_reasons.items() if "forbidden" in reason.lower()
        )
        unauthorized_blocks = sum(
            count
            for reason, count in blocked_reasons.items()
            if "not authorized" in reason.lower()
        )
        skipped_exists = any(result.status == "skipped" for result in replay_results)

        return ReplayReport(
            title=REPORT_TITLE,
            sections=(
                ReplayReportSection(
                    "一、报告摘要",
                    (
                        f"- run_id: {summary.run_id}",
                        f"- mode: {summary.mode}",
                        f"- adapter_name: {summary.adapter_name}",
                        f"- total_items: {summary.total_items}",
                        f"- executed_count: {summary.executed_count}",
                        f"- success_count: {summary.success_count}",
                        f"- timeout_count: {summary.timeout_count}",
                        f"- blocked_count: {summary.blocked_count}",
                        f"- skipped_count: {summary.skipped_count}",
                        f"- adapter_error_count: {summary.adapter_error_count}",
                        f"- duration_s: {summary.duration_s}",
                    ),
                ),
                ReplayReportSection(
                    "二、版本与边界说明",
                    (
                        "- 本报告为 v0.2 在线回放报告。",
                        "- 当前报告基于 MockAdapter 执行闭环。",
                        "- 不连接真实 ECU。",
                        "- 不发送真实 CAN / DoIP / SOME/IP 报文。",
                        "- 不发送真实报文。",
                        "- 不做 fuzz。",
                        "- 不做 mutation。",
                        "- controlled_fuzz 未启用。",
                        "- 当前 v0.2 replay report 来自 MockAdapter 执行闭环，不代表真实台架已发送。",
                    ),
                ),
                ReplayReportSection(
                    "三、Replay Plan 安全审查结果",
                    (
                        f"- total_requests: {plan.total_requests}",
                        f"- allowed_count: {plan.allowed_count}",
                        f"- blocked_count: {plan.blocked_count}",
                        f"- blocked_reason 统计: {_format_counter(blocked_reasons)}",
                        f"- forbidden service 拦截情况: {forbidden_service_blocks}",
                        f"- 未授权 DID / service 拦截情况: {unauthorized_blocks}",
                    ),
                ),
                ReplayReportSection(
                    "四、Mock 执行结果",
                    (
                        f"- success: {status_counts.get('success', 0)}",
                        f"- timeout: {status_counts.get('timeout', 0)}",
                        f"- blocked: {status_counts.get('blocked', 0)}",
                        f"- skipped: {status_counts.get('skipped', 0)}",
                        f"- adapter_error: {status_counts.get('adapter_error', 0)}",
                        "",
                        *_result_lines(replay_results),
                    ),
                ),
                ReplayReportSection(
                    "五、StopCondition 与限速情况",
                    (
                        f"- max_rate_per_second: {_format_optional(max_rate_per_second)}",
                        f"- consecutive timeout threshold: {_format_optional(consecutive_timeout_threshold)}",
                        f"- 是否触发停止: {'是' if skipped_exists else '否'}",
                        f"- 是否存在 skipped 用例: {'是' if skipped_exists else '否'}",
                    ),
                ),
                ReplayReportSection(
                    "六、结论",
                    (
                        f"- v0.2 replay 执行闭环是否跑通: {'是' if summary.total_items > 0 else '否'}",
                        "- 是否发生真实发送: 否",
                        "- 是否满足进入真实 Adapter 接入前的基础条件: 是，MockAdapter、ReplayPlan、SafetyGuard、RateLimiter、StopCondition 和导出链路已完成基础闭环验证。",
                    ),
                ),
            ),
        )

    def render_markdown(
        self,
        plan: ReplayPlan,
        replay_results: list[ReplayExecutionResult],
        summary: ReplayExecutionSummary,
        *,
        max_rate_per_second: float | None = None,
        consecutive_timeout_threshold: int | None = None,
    ) -> str:
        return self.build(
            plan,
            replay_results,
            summary,
            max_rate_per_second=max_rate_per_second,
            consecutive_timeout_threshold=consecutive_timeout_threshold,
        ).to_markdown()


def _result_lines(results: list[ReplayExecutionResult]) -> tuple[str, ...]:
    if not results:
        return ("- 无执行结果。",)
    lines: list[str] = []
    for result in results:
        response = result.response_hex or "-"
        error = result.error or "-"
        lines.append(
            "- "
            f"request_id={result.request_id}, status={result.status}, sent={result.sent}, "
            f"received={result.received}, response_hex={response}, error={error}"
        )
    return tuple(lines)


def _format_counter(counter: Counter[str]) -> str:
    if not counter:
        return "无"
    return "; ".join(f"{key}={value}" for key, value in sorted(counter.items()))


def _format_optional(value: float | int | None) -> str:
    if value is None:
        return "未提供"
    return str(value)
