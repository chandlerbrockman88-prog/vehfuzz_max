from __future__ import annotations

from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

from carfuzz_client.online_testing.adapters.base_adapter import AdapterResponse, BaseAdapter
from carfuzz_client.online_testing.adapters.mock_adapter import MockAdapter
from carfuzz_client.online_testing.replay.replay_models import ReplayPlan, ReplayPlanItem
from carfuzz_client.online_testing.replay.replay_result import (
    ReplayExecutionResult,
    ReplayExecutionSummary,
)
from carfuzz_client.online_testing.safety.rate_limiter import RateLimiter
from carfuzz_client.online_testing.safety.stop_conditions import StopCondition


class ReplayRunner:
    """Execute allowed replay plan items through a mock/simulator adapter only."""

    ALLOWED_ADAPTER_NAMES = {"MockAdapter", "SimulatorAdapter"}

    def __init__(
        self,
        adapter: BaseAdapter | None = None,
        rate_limiter: RateLimiter | None = None,
        stop_condition: StopCondition | None = None,
        timeout_ms: int = 1000,
    ) -> None:
        self.adapter = adapter or MockAdapter()
        self.rate_limiter = rate_limiter or RateLimiter(max_per_second=0)
        self.stop_condition = stop_condition or StopCondition(stop_after_consecutive_timeout=0)
        self.timeout_ms = timeout_ms
        self.adapter_name = self.adapter.__class__.__name__
        if self.adapter_name not in self.ALLOWED_ADAPTER_NAMES:
            raise ValueError(
                "Mock replay can only use MockAdapter or SimulatorAdapter; "
                f"got {self.adapter_name}"
            )

    def run(self, plan: ReplayPlan, run_id: str | None = None) -> tuple[list[ReplayExecutionResult], ReplayExecutionSummary]:
        started_perf = perf_counter()
        started_at = _utc_now()
        results: list[ReplayExecutionResult] = []
        stopped = False

        self.adapter.open({"mode": "replay", "plan_id": plan.plan_id, "adapter_name": self.adapter_name})
        try:
            for item in plan.items:
                if not item.allowed:
                    results.append(self._blocked_result(item, "blocked", item.blocked_reason))
                    continue

                if stopped:
                    results.append(self._blocked_result(item, "skipped", "StopCondition already triggered"))
                    continue

                result = self._execute_allowed_item(item)
                results.append(result)
                if self.stop_condition.record_result(result.status):
                    stopped = True
        finally:
            self.adapter.close()

        finished_at = _utc_now()
        duration_s = round(perf_counter() - started_perf, 6)
        summary = self._build_summary(
            run_id=run_id or f"mock_replay_{uuid4().hex[:12]}",
            results=results,
            started_at=started_at,
            finished_at=finished_at,
            duration_s=duration_s,
        )
        return results, summary

    def _execute_allowed_item(self, item: ReplayPlanItem) -> ReplayExecutionResult:
        request = item.request
        started_perf = perf_counter()
        started_at = _utc_now()
        sent = False
        received = False
        response_hex = ""
        error = ""
        status = "success"

        try:
            self.rate_limiter.wait_if_needed()
            self.adapter.send(request.to_safety_dict())
            sent = True
            response = self.adapter.receive(self.timeout_ms)
            if response is None:
                status = "timeout"
            else:
                received = True
                response_hex = _response_hex(response)
                if response.status == "timeout":
                    status = "timeout"
                    error = response.error
                elif response.status in {"adapter_error", "error"}:
                    status = "adapter_error"
                    error = response.error or response.status
                else:
                    status = "success"
        except Exception as exc:  # noqa: BLE001 - convert adapter exceptions into result rows.
            status = "adapter_error"
            error = str(exc)

        finished_at = _utc_now()
        latency_ms = round((perf_counter() - started_perf) * 1000.0, 3)
        return ReplayExecutionResult(
            request_id=request.request_id,
            protocol=request.protocol,
            target_ecu=request.target_ecu,
            service_id=request.service_id,
            did=request.did,
            frame_id=request.frame_id,
            payload_hex=request.payload_hex,
            allowed=True,
            status=status,
            sent=sent,
            received=received,
            response_hex=response_hex,
            error=error,
            latency_ms=latency_ms,
            adapter_name=self.adapter_name,
            started_at=started_at,
            finished_at=finished_at,
            metadata={"plan_item_risk_level": item.risk_level},
        )

    def _blocked_result(self, item: ReplayPlanItem, status: str, reason: str) -> ReplayExecutionResult:
        now = _utc_now()
        request = item.request
        return ReplayExecutionResult(
            request_id=request.request_id,
            protocol=request.protocol,
            target_ecu=request.target_ecu,
            service_id=request.service_id,
            did=request.did,
            frame_id=request.frame_id,
            payload_hex=request.payload_hex,
            allowed=item.allowed,
            status=status,
            sent=False,
            received=False,
            response_hex="",
            error=reason,
            latency_ms=0.0,
            adapter_name=self.adapter_name,
            started_at=now,
            finished_at=now,
            metadata={"plan_item_risk_level": item.risk_level},
        )

    def _build_summary(
        self,
        *,
        run_id: str,
        results: list[ReplayExecutionResult],
        started_at: str,
        finished_at: str,
        duration_s: float,
    ) -> ReplayExecutionSummary:
        return ReplayExecutionSummary(
            run_id=run_id,
            adapter_name=self.adapter_name,
            total_items=len(results),
            executed_count=sum(1 for result in results if result.status in {"success", "timeout", "adapter_error"}),
            success_count=sum(1 for result in results if result.status == "success"),
            timeout_count=sum(1 for result in results if result.status == "timeout"),
            blocked_count=sum(1 for result in results if result.status == "blocked"),
            skipped_count=sum(1 for result in results if result.status == "skipped"),
            adapter_error_count=sum(1 for result in results if result.status == "adapter_error"),
            started_at=started_at,
            finished_at=finished_at,
            duration_s=duration_s,
        )


def _response_hex(response: AdapterResponse) -> str:
    return response.raw_response_hex or response.payload_hex


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
