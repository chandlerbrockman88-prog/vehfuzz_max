from __future__ import annotations

import json
from pathlib import Path

from carfuzz_client.online_testing.replay.replay_models import ReplayPlan


def export_replay_plan(plan: ReplayPlan, output_path: str | Path) -> Path:
    target = Path(output_path)
    if target.is_dir() or target.suffix == "":
        target = target / "replay_plan.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(plan.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target
