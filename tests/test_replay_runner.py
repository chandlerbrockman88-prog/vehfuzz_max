from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carfuzz_client.online_testing.adapters.base_adapter import AdapterResponse, BaseAdapter
from carfuzz_client.online_testing.adapters.mock_adapter import MockAdapter
from carfuzz_client.online_testing.replay.replay_models import ReplayPlan, ReplayPlanItem, ReplayRequest
from carfuzz_client.online_testing.replay.replay_runner import ReplayRunner
from carfuzz_client.online_testing.safety.rate_limiter import RateLimiter
from carfuzz_client.online_testing.safety.stop_conditions import StopCondition


class ReplayRunnerTests(unittest.TestCase):
    def test_allowed_item_executes_through_mock_adapter(self) -> None:
        adapter = MockAdapter([{"payload_hex": "62F190", "status": "ok"}])
        runner = ReplayRunner(adapter=adapter)

        results, summary = runner.run(_plan([_item("allowed", allowed=True)]), run_id="run_ok")

        self.assertEqual(len(adapter.sent_requests), 1)
        self.assertEqual(results[0].status, "success")
        self.assertTrue(results[0].sent)
        self.assertTrue(results[0].received)
        self.assertEqual(results[0].response_hex, "62F190")
        self.assertEqual(summary.executed_count, 1)
        self.assertEqual(summary.success_count, 1)

    def test_blocked_item_is_not_sent(self) -> None:
        adapter = MockAdapter([{"payload_hex": "62F190"}])
        runner = ReplayRunner(adapter=adapter)

        results, summary = runner.run(_plan([_item("blocked", allowed=False, reason="forbidden")]))

        self.assertEqual(len(adapter.sent_requests), 0)
        self.assertEqual(results[0].status, "blocked")
        self.assertFalse(results[0].sent)
        self.assertEqual(summary.blocked_count, 1)

    def test_timeout_is_recorded_when_mock_has_no_response(self) -> None:
        adapter = MockAdapter()
        runner = ReplayRunner(adapter=adapter)

        results, summary = runner.run(_plan([_item("timeout", allowed=True)]))

        self.assertEqual(results[0].status, "timeout")
        self.assertTrue(results[0].sent)
        self.assertFalse(results[0].received)
        self.assertEqual(summary.timeout_count, 1)

    def test_stop_condition_skips_remaining_allowed_items(self) -> None:
        adapter = MockAdapter()
        runner = ReplayRunner(
            adapter=adapter,
            rate_limiter=RateLimiter(max_per_second=0),
            stop_condition=StopCondition(stop_after_consecutive_timeout=1),
        )

        results, summary = runner.run(
            _plan(
                [
                    _item("timeout", allowed=True),
                    _item("skipped", allowed=True),
                    _item("blocked", allowed=False, reason="forbidden"),
                ]
            )
        )

        self.assertEqual([result.status for result in results], ["timeout", "skipped", "blocked"])
        self.assertEqual(len(adapter.sent_requests), 1)
        self.assertEqual(summary.executed_count, 1)
        self.assertEqual(summary.timeout_count, 1)
        self.assertEqual(summary.skipped_count, 1)
        self.assertEqual(summary.blocked_count, 1)

    def test_runner_rejects_non_mock_adapter(self) -> None:
        class RealLookingAdapter(BaseAdapter):
            def open(self, config=None):  # type: ignore[no-untyped-def]
                raise AssertionError("must not open")

            def send(self, request):  # type: ignore[no-untyped-def]
                raise AssertionError("must not send")

            def receive(self, timeout_ms):  # type: ignore[no-untyped-def]
                return None

            def close(self):  # type: ignore[no-untyped-def]
                return None

            def health_check(self):  # type: ignore[no-untyped-def]
                return AdapterResponse()

        with self.assertRaises(ValueError):
            ReplayRunner(adapter=RealLookingAdapter())


def _request(request_id: str) -> ReplayRequest:
    return ReplayRequest(
        request_id=request_id,
        source="test",
        protocol="UDS",
        target_ecu="Gateway_Test",
        service_id="0x22",
        did="0xF190",
        frame_id="0x7E0",
        payload_hex="22F190",
    )


def _item(request_id: str, *, allowed: bool, reason: str = "") -> ReplayPlanItem:
    return ReplayPlanItem(
        request=_request(request_id),
        allowed=allowed,
        blocked_reason=reason,
        risk_level="low" if allowed else "blocked",
        safety_notes=(reason or "allowed",),
    )


def _plan(items: list[ReplayPlanItem]) -> ReplayPlan:
    return ReplayPlan(
        plan_id="plan_runner",
        created_at="2026-07-08T00:00:00+00:00",
        total_requests=len(items),
        allowed_count=sum(1 for item in items if item.allowed),
        blocked_count=sum(1 for item in items if not item.allowed),
        items=tuple(items),
    )


if __name__ == "__main__":
    unittest.main()
