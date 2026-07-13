from __future__ import annotations

from pathlib import Path

from carfuzz_client.online_testing.adapters.mock_adapter import MockAdapter
from carfuzz_client.online_testing.replay.replay_models import ReplayPlan
from carfuzz_client.online_testing.replay.replay_result import (
    ReplayExecutionResult,
    ReplayExecutionSummary,
)
from carfuzz_client.online_testing.replay.replay_result_exporter import export_replay_results
from carfuzz_client.online_testing.replay.replay_runner import ReplayRunner
from carfuzz_client.online_testing.safety.authorization_profile import AuthorizationProfile
from carfuzz_client.online_testing.safety.rate_limiter import RateLimiter
from carfuzz_client.online_testing.safety.stop_conditions import StopCondition


def run_mock_replay(
    plan: ReplayPlan,
    profile: AuthorizationProfile,
    output_dir: str | Path,
    adapter: MockAdapter | None = None,
) -> tuple[list[ReplayExecutionResult], ReplayExecutionSummary]:
    constraints = profile.safety_constraints
    runner = ReplayRunner(
        adapter=adapter or MockAdapter(),
        rate_limiter=RateLimiter(max_per_second=constraints.max_rate_per_second),
        stop_condition=StopCondition(
            stop_after_consecutive_timeout=constraints.stop_after_consecutive_timeout
        ),
        timeout_ms=int(profile.target_interface.get("timeout_ms", 1000) or 1000),
    )
    results, summary = runner.run(plan)
    export_replay_results(results, summary, output_dir)
    return results, summary
