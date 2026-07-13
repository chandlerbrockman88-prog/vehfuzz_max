from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping


@dataclass(slots=True, frozen=True)
class SimFuzzSummary:
    mode: str = "real-run"
    run_dir: str = ""
    cases: int = 0
    tx: int = 0
    rx: int = 0
    errors: int = 0
    anomalies: int = 0
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, str | int | float]:
        return asdict(self)


def parse_summary_file(path: str | Path) -> SimFuzzSummary:
    summary_path = Path(path)
    payload = json.loads(summary_path.read_text(encoding="utf-8"))
    return parse_summary_payload(payload)


def parse_summary_payload(payload: Mapping[str, Any]) -> SimFuzzSummary:
    stats = payload.get("stats", payload)
    if not isinstance(stats, Mapping):
        stats = {}
    mode = str(payload.get("mode") or "real-run")
    run_dir = str(payload.get("run_dir") or "")
    return SimFuzzSummary(
        mode=mode,
        run_dir=run_dir,
        cases=_as_int(stats.get("cases")),
        tx=_as_int(stats.get("tx")),
        rx=_as_int(stats.get("rx")),
        errors=_as_int(stats.get("errors")),
        anomalies=_as_int(stats.get("anomalies")),
        duration_s=_as_float(stats.get("duration_s", payload.get("duration_s"))),
    )


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _as_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0
