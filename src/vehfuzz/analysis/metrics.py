"""Runtime metrics used by the online run chain."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class ParsingMetrics:
    total_parsed: int = 0
    successful_parses: int = 0
    failed_parses: int = 0

    @property
    def accuracy(self) -> float:
        if self.total_parsed == 0:
            return 0.0
        return (self.successful_parses / self.total_parsed) * 100.0

    def record_success(self) -> None:
        self.total_parsed += 1
        self.successful_parses += 1

    def record_failure(self) -> None:
        self.total_parsed += 1
        self.failed_parses += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_parsed": self.total_parsed,
            "successful_parses": self.successful_parses,
            "failed_parses": self.failed_parses,
            "accuracy_percent": round(self.accuracy, 2),
        }


@dataclass
class ExecutionMetrics:
    total_executed: int = 0
    successful_executions: int = 0
    failed_executions: int = 0
    timeout_count: int = 0
    error_count: int = 0

    @property
    def success_rate(self) -> float:
        if self.total_executed == 0:
            return 0.0
        return (self.successful_executions / self.total_executed) * 100.0

    def record_success(self) -> None:
        self.total_executed += 1
        self.successful_executions += 1

    def record_failure(self, *, is_timeout: bool = False, is_error: bool = False) -> None:
        self.total_executed += 1
        self.failed_executions += 1
        if is_timeout:
            self.timeout_count += 1
        if is_error:
            self.error_count += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_executed": self.total_executed,
            "successful_executions": self.successful_executions,
            "failed_executions": self.failed_executions,
            "timeout_count": self.timeout_count,
            "error_count": self.error_count,
            "success_rate_percent": round(self.success_rate, 2),
        }


@dataclass
class RuntimeMetrics:
    heartbeat_count: int = 0
    error_count: int = 0

    def record_heartbeat(self) -> None:
        self.heartbeat_count += 1

    def record_error(self) -> None:
        self.error_count += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "heartbeat_count": self.heartbeat_count,
            "error_count": self.error_count,
        }


class MetricsCollector:
    def __init__(self) -> None:
        self.parsing = ParsingMetrics()
        self.execution = ExecutionMetrics()
        self.runtime = RuntimeMetrics()
        self._custom_metrics: dict[str, Any] = {}

    def record_parse(self, success: bool) -> None:
        if success:
            self.parsing.record_success()
            return
        self.parsing.record_failure()

    def record_execution(
        self,
        success: bool,
        is_timeout: bool = False,
        is_error: bool = False,
    ) -> None:
        if success:
            self.execution.record_success()
            return
        self.execution.record_failure(is_timeout=is_timeout, is_error=is_error)

    def heartbeat(self) -> None:
        self.runtime.record_heartbeat()

    def record_error(self) -> None:
        self.runtime.record_error()

    def set_custom_metric(self, name: str, value: Any) -> None:
        self._custom_metrics[name] = value

    def get_summary(self) -> dict[str, Any]:
        return {
            "parsing": self.parsing.to_dict(),
            "execution": self.execution.to_dict(),
            "runtime": self.runtime.to_dict(),
            "custom": self._custom_metrics,
            "overall": self._get_overall_status(),
        }

    def _get_overall_status(self) -> dict[str, Any]:
        runtime_errors = self.runtime.error_count + self.execution.error_count
        status = "ok" if runtime_errors == 0 and self.parsing.failed_parses == 0 else "warn"
        return {
            "status": status,
            "summary": {
                "parsing_accuracy": f"{self.parsing.accuracy:.1f}%",
                "execution_success_rate": f"{self.execution.success_rate:.1f}%",
                "runtime_errors": runtime_errors,
            },
        }


def create_metrics_collector() -> MetricsCollector:
    return MetricsCollector()
