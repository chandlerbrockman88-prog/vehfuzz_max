from __future__ import annotations

import json
from pathlib import Path

from carfuzz_client.online_testing.replay.replay_result import (
    ReplayExecutionResult,
    ReplayExecutionSummary,
)


def export_replay_results(
    results: list[ReplayExecutionResult],
    summary: ReplayExecutionSummary,
    output_dir: str | Path,
) -> tuple[Path, Path]:
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    results_path = target_dir / "replay_results.json"
    summary_path = target_dir / "replay_summary.json"

    results_payload = {
        "mode": "replay",
        "adapter_name": summary.adapter_name,
        "result_count": len(results),
        "notice": "Mock replay results only. No real hardware connection information is included.",
        "results": [result.to_dict() for result in results],
    }
    results_path.write_text(
        json.dumps(results_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    summary_path.write_text(
        json.dumps(summary.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return results_path, summary_path
