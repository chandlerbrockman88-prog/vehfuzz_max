from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from uuid import uuid4

from carfuzz_client.online_testing.replay.replay_exporter import export_replay_plan
from carfuzz_client.online_testing.replay.replay_models import (
    ReplayPlan,
    ReplayPlanItem,
    ReplayRequest,
)
from carfuzz_client.online_testing.safety.safety_guard import SafetyGuard


class ReplayPlanBuilder:
    """Build a v0.2 replay review plan. It never sends requests."""

    def __init__(self, safety_guard: SafetyGuard) -> None:
        self.safety_guard = safety_guard

    def build(self, requests: Iterable[ReplayRequest], plan_id: str | None = None) -> ReplayPlan:
        items: list[ReplayPlanItem] = []
        for request in requests:
            decision = self.safety_guard.check_replay_request(request.to_safety_dict())
            items.append(
                ReplayPlanItem(
                    request=request,
                    allowed=decision.allowed,
                    blocked_reason="" if decision.allowed else decision.reason,
                    risk_level="low" if decision.allowed else "blocked",
                    safety_notes=(decision.reason,),
                )
            )

        allowed_count = sum(1 for item in items if item.allowed)
        blocked_count = len(items) - allowed_count
        return ReplayPlan(
            plan_id=plan_id or f"replay_plan_{uuid4().hex[:12]}",
            created_at=datetime.now(timezone.utc).isoformat(),
            total_requests=len(items),
            allowed_count=allowed_count,
            blocked_count=blocked_count,
            items=tuple(items),
        )

    def export(self, plan: ReplayPlan, output_path: str | Path) -> Path:
        return export_replay_plan(plan, output_path)
