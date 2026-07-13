from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from carfuzz_client import __version__
from carfuzz_client.analyzers.protocol_stats import ProtocolStats
from carfuzz_client.validators.bench_data_validator import ValidationResult


FORBIDDEN_PRIVACY_TOKENS: tuple[str, ...] = (
    "payload_hex",
    "raw_bytes_hex",
    "data_hex",
    "original_payload_hex",
    "mutated_payload_hex",
    "complete_seed",
    "complete_testcase",
    "candidate_testcases",
    "VIN",
    "vin",
    "uds_did",
    "sensitive_did",
)


def build_privacy_feedback(
    *,
    task_id: str,
    stats: ProtocolStats,
    validation_result: ValidationResult,
    generated_seed_count: int,
    generated_candidate_testcase_count: int,
    mode: str = "offline_v0.1",
    client_version: str = __version__,
    sim_demo_status: str | None = None,
) -> dict[str, Any]:
    feedback: dict[str, Any] = {
        "client_version": client_version,
        "mode": mode,
        "task_id": task_id,
        "protocol_counts": dict(stats.protocol_counts),
        "uds_service_counts": dict(stats.uds_service_counts),
        "generated_seed_count": int(generated_seed_count),
        "generated_candidate_testcase_count": int(generated_candidate_testcase_count),
        "validation_error_count": int(validation_result.error_count),
    }
    if sim_demo_status is not None:
        feedback["sim_demo_status"] = str(sim_demo_status)
    ensure_privacy_feedback_safe(feedback)
    return feedback


def write_privacy_feedback(path: str | Path, feedback: dict[str, Any]) -> Path:
    ensure_privacy_feedback_safe(feedback)
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(feedback, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return output_path


def ensure_privacy_feedback_safe(feedback: dict[str, Any]) -> None:
    serialized = json.dumps(feedback, ensure_ascii=False)
    for token in FORBIDDEN_PRIVACY_TOKENS:
        if token in serialized:
            raise ValueError(f"privacy feedback contains forbidden token: {token}")
