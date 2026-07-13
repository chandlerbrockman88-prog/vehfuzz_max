from __future__ import annotations

import asyncio
import hashlib
import math
import random
import time
from typing import Any, Callable

from vehfuzz.analysis.metrics import MetricsCollector
from vehfuzz.config.models import TestCase
from vehfuzz.core.blackbox_runtime import (
    build_observation,
    build_transition_event_metadata,
    build_trace_metadata,
    build_testcase_metadata,
    evaluate_transition_observation,
    supports_transition_observation,
)
from vehfuzz.core.executor import CaseExecutor
from vehfuzz.core.genetic import (
    CONDITIONS_BLOCKED_NRCS,
    EXHAUSTION_NEGATIVE_NRCS,
    FitnessResult,
    OBJECT_TRACKED_SIDS,
    SECURITY_PAIR_SIGNAL_NRCS,
    SECURITY_BLOCK_NRCS,
    SECURITY_PENALTY_NRCS,
    SEQUENCE_ERROR_NRCS,
    SESSION_BLOCK_NRCS,
    UNSUPPORTED_REQUEST_NRCS,
    _normalize_security_stage_hint,
    create_genetic_fuzzer,
    runtime_penalty_for_nrc,
    security_stage_blocks_probe,
    security_stage_blocks_request,
    security_stage_is_locked_out,
    security_stage_is_unlocked,
    security_stage_needs_session_recovery,
    security_stage_prefers_key,
    security_stage_requires_seed_request,
    security_stage_from_nrc,
)
from vehfuzz.core.sequence_plan import (
    build_template_execution_plan,
    build_template_sequence_definition,
    materialize_sequence_case,
    prioritize_runtime_seeds,
    supports_template_sequences,
)
from vehfuzz.core.mutators.template import summarize_template_dict, template_mutate
from vehfuzz.core.plugins import Message
from vehfuzz.core.reverse_analysis import analysis_group_key, build_analysis_view
from vehfuzz.core.scheduler import TestCase as ScheduledTestCase, create_test_case
from vehfuzz.output.artifacts import ArtifactPaths, EventLogger
from vehfuzz.output.monitor import RealtimeMonitor
from vehfuzz.core.strategy_runtime import (
    event_base,
    record_error_runtime,
    record_rx_runtime,
    record_timeout_runtime,
    record_tx_runtime,
)
from vehfuzz.protocols.parsers.uds_parser import parse_uds_payload
from vehfuzz.protocols.uds_variant import UdsVariant, build_uds_variant
from vehfuzz.utils.replay import SessionRecorder


def _uds_request_keys(data: bytes) -> tuple[str | None, str | None]:
    if not data:
        return None, None
    parsed = parse_uds_payload(bytes(data), direction="request")
    sid = int(parsed.get("request_sid", parsed.get("sid", 0))) if isinstance(parsed, dict) else 0
    if sid <= 0:
        return None, None
    view = build_analysis_view({"protocol": "uds", "fields": parsed})
    request_key = analysis_group_key(view) if isinstance(view, dict) else None
    return request_key, f"uds:request:0x{sid:02x}"


def _group_family_key(group_key: str | None) -> str:
    if not isinstance(group_key, str):
        return ""
    parts = [part for part in group_key.split(":") if part]
    if len(parts) >= 3 and parts[0] == "uds" and parts[1] == "request":
        return ":".join(parts[:3])
    return group_key


NEGATIVE_FOLLOWUP_OVERRIDE_STRATEGIES = {
    "session_recovery",
    "dynamic_observed_recovery",
    "dynamic_recovery_bootstrap",
    "dynamic_generation_recovery",
    "dynamic_generation_recovery_bootstrap",
    "security_retry_after_seed",
    "security_retry_bootstrap",
    "security_subfunction_probe",
    "security_subfunction_probe_bootstrap",
}


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _build_seed_catalog(seeds: list[Message]) -> dict[str, Any]:
    by_data: dict[bytes, Message] = {}
    by_group: dict[str, list[Message]] = {}
    by_family: dict[str, list[Message]] = {}
    by_index: dict[int, Message] = {}
    for index, seed in enumerate(seeds):
        msg = seed if isinstance(seed, Message) else Message(data=bytes(seed))
        data = bytes(msg.data)
        by_data[data] = msg
        request_key, family_key = _uds_request_keys(data)
        if request_key:
            by_group.setdefault(request_key, []).append(msg)
        if family_key:
            by_family.setdefault(family_key, []).append(msg)
        meta_index = msg.meta.get("seed_index")
        try:
            normalized_index = int(meta_index)
        except (TypeError, ValueError):
            normalized_index = index
        by_index[normalized_index] = msg
    return {
        "by_data": by_data,
        "by_group": by_group,
        "by_family": by_family,
        "by_index": by_index,
    }


def _seed_runtime_key(seed: Message) -> str:
    return bytes(seed.data).hex()


def _new_seed_runtime_entry(index: int) -> dict[str, Any]:
    return {
        "index": index,
        "scheduled": 0,
        "candidate_attempts": 0,
        "candidate_effective": 0,
        "executions": 0,
        "candidate_keys": set(),
        "outcome_keys": set(),
        "transition_keys": set(),
    }


def _init_seed_runtime_stats(seeds: list[Message]) -> dict[str, dict[str, Any]]:
    stats: dict[str, dict[str, Any]] = {}
    for index, seed in enumerate(seeds):
        stats[_seed_runtime_key(seed)] = _new_seed_runtime_entry(index)
    return stats


def _new_seed_runtime_meta() -> dict[str, dict[str, int]]:
    return {
        "candidate_counts": {},
        "outcome_counts": {},
        "transition_counts": {},
    }


def _new_request_runtime_entry() -> dict[str, Any]:
    return {
        "scheduled": 0,
        "executions": 0,
        "positive": 0,
        "negative": 0,
        "timeouts": 0,
        "errors": 0,
        "distinct_outcomes": set(),
        "last_outcome": None,
        "repeat_streak": 0,
        "reward_ema": 0.0,
        "penalty_ema": 0.0,
        "cooldown_until": 0,
        "positive_transition_hits": 0,
        "exploration_hits": 0,
        "terminal_hits": 0,
    }


def _request_runtime_key(data: bytes) -> str:
    return bytes(data).hex()


def _ensure_request_runtime_entry(
    request_runtime_stats: dict[str, dict[str, Any]],
    data: bytes,
) -> dict[str, Any]:
    key = _request_runtime_key(data)
    entry = request_runtime_stats.get(key)
    if isinstance(entry, dict):
        return entry
    entry = _new_request_runtime_entry()
    request_runtime_stats[key] = entry
    return entry


def _request_outcome_signature(
    *,
    response: Message | None,
    error_stage: str | None,
    timed_out: bool,
) -> str:
    if timed_out:
        return "timeout"
    if error_stage:
        return f"error:{error_stage}"
    if not isinstance(response, Message) or not response.data:
        return "rx:none"
    data = bytes(response.data)
    if data[0] == 0x7F and len(data) >= 3:
        return f"negative:0x{data[2]:02X}"
    return f"positive:{data.hex()}"


def _record_request_scheduled(
    request_runtime_stats: dict[str, dict[str, Any]],
    data: bytes,
) -> None:
    if not data:
        return
    entry = _ensure_request_runtime_entry(request_runtime_stats, data)
    entry["scheduled"] = int(entry.get("scheduled", 0) or 0) + 1


def _record_request_execution(
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    data: bytes,
    response: Message | None,
    error_stage: str | None,
    timed_out: bool,
    transition_observation: dict[str, Any] | None,
) -> None:
    if not data:
        return
    entry = _ensure_request_runtime_entry(request_runtime_stats, data)
    entry["executions"] = int(entry.get("executions", 0) or 0) + 1
    negative_nrc: int | None = None
    signature = _request_outcome_signature(
        response=response,
        error_stage=error_stage,
        timed_out=timed_out,
    )
    distinct_outcomes = set(entry.get("distinct_outcomes", set()) or set())
    novelty = signature not in distinct_outcomes
    distinct_outcomes.add(signature)
    entry["distinct_outcomes"] = distinct_outcomes

    if timed_out:
        entry["timeouts"] = int(entry.get("timeouts", 0) or 0) + 1
    elif error_stage:
        entry["errors"] = int(entry.get("errors", 0) or 0) + 1
    elif isinstance(response, Message) and response.data and response.data[0] == 0x7F:
        entry["negative"] = int(entry.get("negative", 0) or 0) + 1
        if len(response.data) >= 3:
            negative_nrc = int(response.data[2])
    elif isinstance(response, Message) and response.data:
        entry["positive"] = int(entry.get("positive", 0) or 0) + 1

    last_outcome = entry.get("last_outcome")
    if signature == last_outcome:
        entry["repeat_streak"] = int(entry.get("repeat_streak", 0) or 0) + 1
    else:
        entry["repeat_streak"] = 0
    entry["last_outcome"] = signature

    reward = 0.0
    if novelty:
        reward += 2.0
    if isinstance(response, Message) and response.data and response.data[0] != 0x7F:
        reward += 1.0
    if isinstance(response, Message) and response.data and response.data[0] != 0x7F and data and data[0] in OBJECT_TRACKED_SIDS:
        reward += 2.0
    if isinstance(transition_observation, dict):
        if bool(transition_observation.get("positive_hit", False)):
            entry["positive_transition_hits"] = int(entry.get("positive_transition_hits", 0) or 0) + 1
            reward += 2.0
        elif bool(transition_observation.get("observed_hit", False)):
            reward += 1.0
    if negative_nrc is not None:
        if negative_nrc in SESSION_BLOCK_NRCS or negative_nrc in SECURITY_BLOCK_NRCS:
            if novelty:
                reward += 1.5
            entry["exploration_hits"] = int(entry.get("exploration_hits", 0) or 0) + 1
        elif negative_nrc in SEQUENCE_ERROR_NRCS or negative_nrc in CONDITIONS_BLOCKED_NRCS:
            if novelty:
                reward += 1.0
            entry["exploration_hits"] = int(entry.get("exploration_hits", 0) or 0) + 1

    reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
    entry["reward_ema"] = (reward_ema * 0.8) + (reward * 0.2)
    penalty = 0.0
    if timed_out or error_stage:
        penalty += 2.0
    elif negative_nrc is not None:
        penalty += runtime_penalty_for_nrc(negative_nrc)
        if negative_nrc in {0x36, 0x37}:
            penalty += 2.5
            entry["terminal_hits"] = int(entry.get("terminal_hits", 0) or 0) + 1
        elif negative_nrc in SECURITY_PENALTY_NRCS:
            penalty += 1.5
            entry["terminal_hits"] = int(entry.get("terminal_hits", 0) or 0) + 1
        elif negative_nrc in UNSUPPORTED_REQUEST_NRCS or negative_nrc in EXHAUSTION_NEGATIVE_NRCS:
            penalty += 1.0
            entry["terminal_hits"] = int(entry.get("terminal_hits", 0) or 0) + 1
    if not novelty and signature == last_outcome:
        penalty += min(3.0, float(int(entry.get("repeat_streak", 0) or 0)) * 0.5)
    penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)
    entry["penalty_ema"] = (penalty_ema * 0.8) + (penalty * 0.2)


def _refresh_request_runtime_control(
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    data: bytes,
    current_case_id: int,
) -> None:
    if not data:
        return
    entry = _ensure_request_runtime_entry(request_runtime_stats, data)
    reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
    penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)
    repeat_streak = int(entry.get("repeat_streak", 0) or 0)
    cooldown_until = int(entry.get("cooldown_until", 0) or 0)
    positive_transition_hits = int(entry.get("positive_transition_hits", 0) or 0)
    exploration_hits = int(entry.get("exploration_hits", 0) or 0)
    terminal_hits = int(entry.get("terminal_hits", 0) or 0)
    executions = int(entry.get("executions", 0) or 0)
    distinct_outcome_count = len(set(entry.get("distinct_outcomes", set()) or set()))
    repeat_pressure = max(0, executions - max(1, distinct_outcome_count) - 1)
    repeat_threshold = 5 if positive_transition_hits > 0 else 3
    if penalty_ema >= 2.5:
        repeat_threshold = max(1, repeat_threshold - 1)
    if distinct_outcome_count <= 1 and executions >= 2:
        repeat_threshold = min(repeat_threshold, 1)
    elif repeat_pressure > 0:
        repeat_threshold = min(repeat_threshold, 2)
    if terminal_hits > exploration_hits and executions >= 2:
        repeat_threshold = min(repeat_threshold, 1)
    if executions >= 2 and repeat_streak > 0 and penalty_ema >= reward_ema:
        repeat_threshold = min(repeat_threshold, 1)
    if repeat_streak < repeat_threshold:
        if cooldown_until <= current_case_id:
            entry["cooldown_until"] = 0
        return
    if cooldown_until > current_case_id:
        return
    backoff = min(12, 2 + repeat_streak)
    if positive_transition_hits > 0 or reward_ema >= 0.75:
        backoff = max(2, backoff - 2)
    if penalty_ema > 0.0:
        backoff = min(24, backoff + int(math.ceil(penalty_ema)))
    if repeat_pressure > 0:
        backoff = min(24, backoff + min(6, repeat_pressure))
    if terminal_hits > exploration_hits:
        backoff = min(24, backoff + min(8, terminal_hits - exploration_hits))
    elif exploration_hits > terminal_hits and distinct_outcome_count > 1 and repeat_streak == 0:
        backoff = max(2, backoff - 1)
    if repeat_streak > 0 and penalty_ema >= reward_ema:
        backoff = min(24, backoff + 2)
    entry["cooldown_until"] = int(current_case_id) + backoff


def _request_runtime_allowed(
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    data: bytes,
    current_case_id: int,
) -> bool:
    if not data:
        return False
    entry = _ensure_request_runtime_entry(request_runtime_stats, data)
    scheduled = int(entry.get("scheduled", 0) or 0)
    executions = int(entry.get("executions", 0) or 0)
    if scheduled > executions:
        return False
    _refresh_request_runtime_control(
        request_runtime_stats,
        data=data,
        current_case_id=current_case_id,
    )
    cooldown_until = int(entry.get("cooldown_until", 0) or 0)
    return cooldown_until <= int(current_case_id)


def _request_runtime_score(
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    data: bytes,
    current_case_id: int,
) -> float:
    if not data:
        return -1000.0
    entry = _ensure_request_runtime_entry(request_runtime_stats, data)
    scheduled = int(entry.get("scheduled", 0) or 0)
    executions = int(entry.get("executions", 0) or 0)
    if scheduled > executions:
        return -1500.0
    _refresh_request_runtime_control(
        request_runtime_stats,
        data=data,
        current_case_id=current_case_id,
    )
    cooldown_until = int(entry.get("cooldown_until", 0) or 0)
    if cooldown_until > int(current_case_id):
        return -1000.0
    reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
    penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)
    distinct_outcome_count = len(set(entry.get("distinct_outcomes", set()) or set()))
    repeat_pressure = max(0, executions - max(1, distinct_outcome_count) - 1)
    exploration_hits = int(entry.get("exploration_hits", 0) or 0)
    terminal_hits = int(entry.get("terminal_hits", 0) or 0)
    score = (1.0 / math.sqrt(1.0 + scheduled)) + reward_ema - penalty_ema - min(2.5, repeat_pressure * 0.35)
    score += min(1.0, float(exploration_hits) * 0.25)
    score -= min(2.0, float(terminal_hits) * 0.4)
    if terminal_hits > exploration_hits and distinct_outcome_count <= 1:
        score -= 1.0
    return score


def _new_sequence_runtime_entry() -> dict[str, Any]:
    return {
        "scheduled": 0,
        "executions": 0,
        "positive_hits": 0,
        "negative_hits": 0,
        "observed_hits": 0,
        "source_negative_hits": 0,
        "distinct_statuses": set(),
        "last_status": None,
        "repeat_streak": 0,
        "reward_ema": 0.0,
        "penalty_ema": 0.0,
        "cooldown_until": 0,
    }


def _sequence_runtime_key(
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> str:
    if isinstance(sequence_case, dict):
        source = str(sequence_case.get("source") or "")
        if source == "sequence_template":
            parts: list[str] = [
                source,
                str(sequence_case.get("sequence_id") or ""),
                str(sequence_case.get("target_group") or ""),
                str(sequence_case.get("target_index") or ""),
            ]
            step_groups: list[str] = []
            steps = sequence_case.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    group_key = str(step.get("group_key") or "")
                    if group_key:
                        step_groups.append(group_key)
            if step_groups:
                parts.append(">".join(step_groups))
            key = "|".join(item for item in parts if item)
            if key:
                return key
        return _sequence_case_signature(sequence_case)
    if isinstance(sequence_plan, dict):
        source = str(sequence_plan.get("source") or "")
        if source == "lineage_replay":
            target_group = str(sequence_plan.get("target_group") or "")
            step_groups: list[str] = []
            steps = sequence_plan.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    group_key = str(step.get("group_key") or "")
                    if group_key:
                        step_groups.append(group_key)
            return "|".join(
                item for item in [
                    source,
                    target_group,
                    ">".join(step_groups),
                ] if item
            )
        if source in {"runtime_followup", "runtime_catalog_followup", "runtime_recovery", "runtime_object_probe"}:
            target_group = _group_family_key(str(sequence_plan.get("target_group") or ""))
            step_groups: list[str] = []
            steps = sequence_plan.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    group_key = _group_family_key(str(step.get("group_key") or ""))
                    if group_key:
                        step_groups.append(group_key)
            return "|".join(
                item for item in [
                    source,
                    target_group,
                    ">".join(step_groups),
                ] if item
            )
        return _sequence_plan_signature(sequence_plan)
    return ""


def _sequence_source_name(
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> str:
    if isinstance(sequence_case, dict):
        return str(sequence_case.get("source") or "")
    if isinstance(sequence_plan, dict):
        return str(sequence_plan.get("source") or "")
    return ""


def _sequence_plan_targets_security_key(sequence_plan: dict[str, Any] | None) -> bool:
    if not isinstance(sequence_plan, dict):
        return False
    target_hex = str(sequence_plan.get("target_hex") or "").strip().lower()
    if not target_hex:
        return False
    try:
        payload = bytes.fromhex(target_hex)
    except ValueError:
        return False
    return len(payload) > 2 and int(payload[0]) == 0x27


def _sequence_status_key(transition_observation: dict[str, Any] | None) -> str:
    if not isinstance(transition_observation, dict):
        return "unknown"
    status = str(transition_observation.get("status") or "").strip() or "unknown"
    target_response_key = str(transition_observation.get("target_response_key") or "").strip()
    if target_response_key:
        return f"{status}|{target_response_key}"
    source_response_key = str(transition_observation.get("source_response_key") or "").strip()
    if source_response_key and status.startswith("source_"):
        return f"{status}|{source_response_key}"
    target_nrc = transition_observation.get("target_nrc")
    try:
        normalized_nrc = int(target_nrc) if target_nrc is not None else None
    except (TypeError, ValueError):
        normalized_nrc = None
    if normalized_nrc is not None:
        return f"{status}|nrc=0x{normalized_nrc:02x}"
    return status


def _ensure_sequence_runtime_entry(
    sequence_runtime_stats: dict[str, dict[str, Any]],
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    key = _sequence_runtime_key(sequence_case=sequence_case, sequence_plan=sequence_plan)
    if not key:
        return None
    entry = sequence_runtime_stats.get(key)
    if isinstance(entry, dict):
        return entry
    entry = _new_sequence_runtime_entry()
    sequence_runtime_stats[key] = entry
    return entry


def _apply_sequence_transition_feedback(
    entry: dict[str, Any],
    transition_observation: dict[str, Any],
) -> None:
    entry["executions"] = int(entry.get("executions", 0) or 0) + 1
    status = str(transition_observation.get("status") or "").strip() or "unknown"
    status_key = _sequence_status_key(transition_observation)
    distinct_statuses = set(entry.get("distinct_statuses", set()) or set())
    novelty = status_key not in distinct_statuses
    distinct_statuses.add(status_key)
    entry["distinct_statuses"] = distinct_statuses
    if status_key == str(entry.get("last_status") or ""):
        entry["repeat_streak"] = int(entry.get("repeat_streak", 0) or 0) + 1
    else:
        entry["repeat_streak"] = 0
    entry["last_status"] = status_key

    reward = 0.0
    penalty = 0.0
    if novelty:
        reward += 1.5
    if bool(transition_observation.get("positive_hit", False)):
        entry["positive_hits"] = int(entry.get("positive_hits", 0) or 0) + 1
        reward += 2.5
    elif bool(transition_observation.get("observed_hit", False)):
        entry["observed_hits"] = int(entry.get("observed_hits", 0) or 0) + 1
        reward += 1.0
    if bool(transition_observation.get("negative_hit", False)):
        entry["negative_hits"] = int(entry.get("negative_hits", 0) or 0) + 1
        penalty += 2.5
    if status == "source_negative":
        entry["source_negative_hits"] = int(entry.get("source_negative_hits", 0) or 0) + 1
        penalty += 1.5
    if not novelty:
        penalty += min(3.0, float(int(entry.get("repeat_streak", 0) or 0)) * 0.5)

    reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
    penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)
    entry["reward_ema"] = (reward_ema * 0.8) + (reward * 0.2)
    entry["penalty_ema"] = (penalty_ema * 0.8) + (penalty * 0.2)


def _record_sequence_scheduled(
    sequence_runtime_stats: dict[str, dict[str, Any]],
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> None:
    entry = _ensure_sequence_runtime_entry(
        sequence_runtime_stats,
        sequence_case=sequence_case,
        sequence_plan=sequence_plan,
    )
    if entry is None:
        return
    entry["scheduled"] = int(entry.get("scheduled", 0) or 0) + 1


def _record_sequence_execution(
    sequence_runtime_stats: dict[str, dict[str, Any]],
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
    transition_observation: dict[str, Any] | None,
) -> None:
    entry = _ensure_sequence_runtime_entry(
        sequence_runtime_stats,
        sequence_case=sequence_case,
        sequence_plan=sequence_plan,
    )
    if entry is None or not isinstance(transition_observation, dict):
        return
    _apply_sequence_transition_feedback(entry, transition_observation)


def _refresh_sequence_runtime_control(
    sequence_runtime_stats: dict[str, dict[str, Any]],
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
    current_case_id: int,
) -> None:
    entry = _ensure_sequence_runtime_entry(
        sequence_runtime_stats,
        sequence_case=sequence_case,
        sequence_plan=sequence_plan,
    )
    if entry is None:
        return
    reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
    penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)
    repeat_streak = int(entry.get("repeat_streak", 0) or 0)
    cooldown_until = int(entry.get("cooldown_until", 0) or 0)
    executions = int(entry.get("executions", 0) or 0)
    positive_hits = int(entry.get("positive_hits", 0) or 0)
    negative_hits = int(entry.get("negative_hits", 0) or 0)
    observed_hits = int(entry.get("observed_hits", 0) or 0)
    source_negative_hits = int(entry.get("source_negative_hits", 0) or 0)
    distinct_status_count = len(set(entry.get("distinct_statuses", set()) or set()))
    stagnation = max(0, executions - max(1, distinct_status_count))
    source = _sequence_source_name(
        sequence_case=sequence_case,
        sequence_plan=sequence_plan,
    )

    if (
        source == "sequence_template"
        and source_negative_hits > 0
        and positive_hits <= 0
        and observed_hits <= 0
        and distinct_status_count <= 1
    ):
        if cooldown_until <= current_case_id:
            entry["cooldown_until"] = int(current_case_id) + min(20, 8 + executions)
        return

    repetition_signal = repeat_streak

    repeat_threshold = 4 if positive_hits > 0 else 2
    if source in {"runtime_followup", "runtime_catalog_followup"}:
        repeat_threshold = 0 if (
            positive_hits > 0
            or negative_hits > 0
            or observed_hits > 0
            or source_negative_hits > 0
        ) else 2
    elif source == "runtime_recovery":
        repeat_threshold = 1 if positive_hits <= 0 else 2
    elif source == "runtime_object_probe":
        repeat_threshold = 1 if negative_hits > 0 else 2
    elif source == "seed_bootstrap":
        repeat_threshold = 1
    elif source == "sequence_template":
        repeat_threshold = 1 if negative_hits > 0 or observed_hits > 0 else 2
    elif source == "lineage_replay":
        repeat_threshold = 1 if positive_hits > 0 or negative_hits > 0 or observed_hits > 0 else 2
        if distinct_status_count <= 1 and (
            positive_hits > 0
            or negative_hits > 0
            or observed_hits > 0
            or source_negative_hits > 0
        ):
            repeat_threshold = 0
        if positive_hits <= 0 and (negative_hits > 0 or source_negative_hits > 0):
            repetition_signal = max(
                repetition_signal,
                stagnation + negative_hits + source_negative_hits,
            )
            if _sequence_plan_targets_security_key(sequence_plan):
                repetition_signal = max(
                    repetition_signal,
                    stagnation + (negative_hits * 2) + source_negative_hits,
                )
        if distinct_status_count > 1 and stagnation <= 1:
            repeat_threshold = 2

    if penalty_ema >= 1.5 or source_negative_hits > positive_hits:
        repeat_threshold = max(1, repeat_threshold - 1)
    if repetition_signal < repeat_threshold:
        if cooldown_until <= current_case_id:
            entry["cooldown_until"] = 0
        return
    if cooldown_until > current_case_id:
        return

    backoff = min(20, 2 + repetition_signal + int(math.ceil(penalty_ema)))
    if source in {"runtime_followup", "runtime_catalog_followup"}:
        backoff = max(backoff, 6)
        if positive_hits > 0 and observed_hits <= positive_hits:
            backoff += 2
        if negative_hits > 0:
            backoff += 2
    elif source == "runtime_recovery":
        backoff = max(backoff, 8)
        if positive_hits <= 0:
            backoff += 4
        if negative_hits > 0 or source_negative_hits > 0:
            backoff += 3
    elif source == "runtime_object_probe":
        backoff = max(backoff, 6 if negative_hits > 0 else 4)
    elif source == "seed_bootstrap":
        backoff = max(backoff, 12)
    elif source == "sequence_template":
        backoff = max(backoff, 8)
        if source_negative_hits > 0 and positive_hits <= 0:
            backoff += 4
    elif source == "lineage_replay":
        backoff = max(backoff, 4)
        if stagnation > 0:
            backoff += min(6, stagnation)
    if reward_ema >= 1.0 and positive_hits >= negative_hits and source not in {"runtime_followup", "runtime_recovery", "lineage_replay"}:
        backoff = max(1, backoff - 2)
    entry["cooldown_until"] = int(current_case_id) + backoff


def _sequence_runtime_allowed(
    sequence_runtime_stats: dict[str, dict[str, Any]],
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
    current_case_id: int,
) -> bool:
    key = _sequence_runtime_key(sequence_case=sequence_case, sequence_plan=sequence_plan)
    if not key:
        return True
    entry = _ensure_sequence_runtime_entry(
        sequence_runtime_stats,
        sequence_case=sequence_case,
        sequence_plan=sequence_plan,
    )
    if entry is None:
        return True
    _refresh_sequence_runtime_control(
        sequence_runtime_stats,
        sequence_case=sequence_case,
        sequence_plan=sequence_plan,
        current_case_id=current_case_id,
    )
    cooldown_until = int(entry.get("cooldown_until", 0) or 0)
    return cooldown_until <= int(current_case_id)


def _runtime_object_state_score(entry: dict[str, Any] | None) -> float:
    if not isinstance(entry, dict):
        return 0.0
    if bool(entry.get("exhausted", False)):
        return -1000.0
    positive_count = int(entry.get("positive_count", 0) or 0)
    negative_count = int(entry.get("negative_count", 0) or 0)
    blocked_by_session = int(entry.get("blocked_by_session", 0) or 0)
    blocked_by_security = int(entry.get("blocked_by_security", 0) or 0)
    sequence_errors = int(entry.get("sequence_errors", 0) or 0)
    conditions_blocked = int(entry.get("conditions_blocked", 0) or 0)
    success_chain_len = len(list(entry.get("last_success_chain") or []))
    preferred_session_count = len(list(entry.get("preferred_session_types") or []))
    preferred_security_count = len(list(entry.get("preferred_security_seed_subfunctions") or []))
    negative_nrcs = {
        int(item)
        for item in (entry.get("negative_nrcs") or [])
        if isinstance(item, int) or isinstance(item, str)
    }

    score = 0.0
    if positive_count == 0 and negative_count == 0:
        score += 2.0
    if positive_count > 0:
        score += min(2.0, math.log1p(float(positive_count)))
    if success_chain_len > 0:
        score += min(1.5, float(success_chain_len) * 0.35)
    if preferred_session_count > 0:
        score += min(0.75, float(preferred_session_count) * 0.25)
    if preferred_security_count > 0:
        score += min(1.0, float(preferred_security_count) * 0.35)
    score += min(2.5, float(blocked_by_security) * 1.25)
    score += min(2.0, float(blocked_by_session) * 1.0)
    score += min(1.5, float(sequence_errors) * 0.5)
    score += min(1.5, float(conditions_blocked) * 0.5)
    if positive_count == 0 and negative_count > 0:
        if blocked_by_session == 0 and blocked_by_security == 0 and sequence_errors == 0 and conditions_blocked == 0:
            score -= min(3.0, float(negative_count) * 0.5)
            if negative_nrcs and negative_nrcs.issubset(EXHAUSTION_NEGATIVE_NRCS):
                score -= 1.5
    return score


def _runtime_request_state_score(request_record: dict[str, Any] | None) -> float:
    if not isinstance(request_record, dict):
        return 0.0
    positive_count = int(request_record.get("positive_count", 0) or 0)
    negative_count = int(request_record.get("negative_count", 0) or 0)
    blocked_by_session = int(request_record.get("blocked_by_session", 0) or 0)
    blocked_by_security = int(request_record.get("blocked_by_security", 0) or 0)
    sequence_errors = int(request_record.get("sequence_errors", 0) or 0)
    conditions_blocked = int(request_record.get("conditions_blocked", 0) or 0)
    success_chain_len = len(list(request_record.get("last_success_chain") or []))
    preferred_session_count = len(list(request_record.get("preferred_session_types") or []))
    preferred_security_count = len(list(request_record.get("preferred_security_seed_subfunctions") or []))
    negative_nrcs = {
        int(item)
        for item in (request_record.get("negative_nrcs") or [])
        if isinstance(item, int) or isinstance(item, str)
    }

    score = 0.0
    if positive_count == 0 and negative_count == 0:
        score += 1.0
    if positive_count > 0:
        score += min(1.5, math.log1p(float(positive_count)))
    if success_chain_len > 0:
        score += min(1.0, float(success_chain_len) * 0.3)
    if preferred_session_count > 0:
        score += min(0.5, float(preferred_session_count) * 0.2)
    if preferred_security_count > 0:
        score += min(0.75, float(preferred_security_count) * 0.25)
    score += min(1.5, float(blocked_by_security) * 0.75)
    score += min(1.25, float(blocked_by_session) * 0.5)
    score += min(1.0, float(sequence_errors) * 0.25)
    score += min(1.0, float(conditions_blocked) * 0.25)
    if positive_count == 0 and negative_count > 0:
        if blocked_by_session == 0 and blocked_by_security == 0 and sequence_errors == 0 and conditions_blocked == 0:
            score -= min(2.5, float(negative_count) * 0.35)
            if negative_nrcs and negative_nrcs.issubset(EXHAUSTION_NEGATIVE_NRCS):
                score -= 1.0
    return score


def _runtime_request_priority(
    feedback_context: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    data: bytes,
    current_case_id: int,
) -> float:
    if not data:
        return -2000.0
    if _request_temporarily_blocked(feedback_context, data):
        return -2000.0
    score = _request_runtime_score(
        request_runtime_stats,
        data=data,
        current_case_id=current_case_id,
    )
    if score <= -1000.0:
        return score
    score += _runtime_object_state_score(_runtime_object_state(feedback_context, data))
    score += _runtime_request_state_score(_runtime_request_record(feedback_context, data))
    return score


def _reset_active_request_cooldowns(
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    current_case_id: int,
) -> bool:
    reset_any = False
    for entry in request_runtime_stats.values():
        if not isinstance(entry, dict):
            continue
        cooldown_until = int(entry.get("cooldown_until", 0) or 0)
        if cooldown_until <= int(current_case_id):
            continue
        entry["cooldown_until"] = 0
        reset_any = True
    return reset_any


def _ensure_seed_runtime_entry(
    seed_runtime_stats: dict[str, dict[str, Any]],
    seed: Message,
) -> dict[str, Any]:
    key = _seed_runtime_key(seed)
    entry = seed_runtime_stats.get(key)
    if isinstance(entry, dict):
        return entry
    entry = _new_seed_runtime_entry(len(seed_runtime_stats))
    seed_runtime_stats[key] = entry
    return entry


def _register_runtime_signal(counts: dict[str, int], key: str | None) -> None:
    if not isinstance(key, str) or not key:
        return
    counts[key] = int(counts.get(key, 0) or 0) + 1


def _seed_signal_score(keys: set[str], counts: dict[str, int]) -> float:
    if not keys:
        return 0.0
    rarity_sum = 0.0
    for key in keys:
        rarity_sum += 1.0 / math.sqrt(max(1, int(counts.get(key, 0) or 0)))
    return math.log1p(len(keys)) + (rarity_sum / len(keys))


def _seed_dynamic_score(
    seed: Message,
    *,
    seed_runtime_stats: dict[str, dict[str, Any]],
    seed_runtime_meta: dict[str, dict[str, int]],
) -> float:
    entry = _ensure_seed_runtime_entry(seed_runtime_stats, seed)
    scheduled = int(entry.get("scheduled", 0) or 0)
    executions = int(entry.get("executions", 0) or 0)
    candidate_attempts = int(entry.get("candidate_attempts", 0) or 0)
    candidate_effective = int(entry.get("candidate_effective", 0) or 0)
    exploration = 1.0 / math.sqrt(1.0 + scheduled)
    bootstrap = 3.0 if executions == 0 else 0.0
    candidate_quality = (
        float(candidate_effective) / float(candidate_attempts)
        if candidate_attempts > 0
        else 0.0
    )
    candidate_signal = _seed_signal_score(
        set(entry.get("candidate_keys", set()) or set()),
        seed_runtime_meta["candidate_counts"],
    )
    outcome_signal = _seed_signal_score(
        set(entry.get("outcome_keys", set()) or set()),
        seed_runtime_meta["outcome_counts"],
    )
    transition_signal = _seed_signal_score(
        set(entry.get("transition_keys", set()) or set()),
        seed_runtime_meta["transition_counts"],
    )
    return bootstrap + exploration + candidate_quality + candidate_signal + outcome_signal + transition_signal


def _record_candidate_effect(
    seed_runtime_stats: dict[str, dict[str, Any]],
    seed_runtime_meta: dict[str, dict[str, int]],
    seed: Message,
    *,
    candidate_key: str,
    effective: bool,
) -> None:
    entry = _ensure_seed_runtime_entry(seed_runtime_stats, seed)
    entry["candidate_attempts"] = int(entry.get("candidate_attempts", 0) or 0) + 1
    if not effective:
        return
    entry["candidate_effective"] = int(entry.get("candidate_effective", 0) or 0) + 1
    candidate_keys = set(entry.get("candidate_keys", set()) or set())
    candidate_keys.add(candidate_key)
    entry["candidate_keys"] = candidate_keys
    _register_runtime_signal(seed_runtime_meta["candidate_counts"], candidate_key)


def _seed_outcome_key(
    *,
    response: Message | None,
    error_stage: str | None,
    timed_out: bool,
) -> str:
    if timed_out:
        return "timeout"
    if error_stage:
        return f"error:{error_stage}"
    if not isinstance(response, Message) or not response.data:
        return "rx:none"
    response_data = bytes(response.data)
    first_byte = response_data[0]
    length_bucket = int(math.floor(math.log2(max(1, len(response_data)))))
    if first_byte == 0x7F and len(response_data) >= 3:
        return f"rx:negative:nrc=0x{response_data[2]:02x}:len={length_bucket}"
    return f"rx:first=0x{first_byte:02x}:len={length_bucket}"


def _seed_transition_key(transition_observation: dict[str, Any] | None) -> str | None:
    if not isinstance(transition_observation, dict):
        return None
    status = str(transition_observation.get("status") or "").strip()
    if not status:
        return None
    if bool(transition_observation.get("positive_hit", False)):
        return f"transition:{status}:positive"
    if bool(transition_observation.get("negative_hit", False)):
        return f"transition:{status}:negative"
    if bool(transition_observation.get("observed_hit", False)):
        return f"transition:{status}:observed"
    return f"transition:{status}"


def _record_seed_execution(
    seed_runtime_stats: dict[str, dict[str, Any]],
    seed_runtime_meta: dict[str, dict[str, int]],
    seed: Message,
    *,
    response: Message | None,
    error_stage: str | None,
    timed_out: bool,
    transition_observation: dict[str, Any] | None,
) -> None:
    entry = _ensure_seed_runtime_entry(seed_runtime_stats, seed)
    entry["executions"] = int(entry.get("executions", 0) or 0) + 1

    outcome_key = _seed_outcome_key(
        response=response,
        error_stage=error_stage,
        timed_out=timed_out,
    )
    outcome_keys = set(entry.get("outcome_keys", set()) or set())
    outcome_keys.add(outcome_key)
    entry["outcome_keys"] = outcome_keys
    _register_runtime_signal(seed_runtime_meta["outcome_counts"], outcome_key)

    transition_key = _seed_transition_key(transition_observation)
    if transition_key:
        transition_keys = set(entry.get("transition_keys", set()) or set())
        transition_keys.add(transition_key)
        entry["transition_keys"] = transition_keys
        _register_runtime_signal(seed_runtime_meta["transition_counts"], transition_key)


def _resolve_seed_for_individual(
    individual: Any,
    ordered_seeds: list[Message],
    seed_catalog: dict[str, Any],
    *,
    protocol: Any,
    protocol_type: str,
    protocol_template: dict[str, Any] | None,
    seed_runtime_stats: dict[str, dict[str, Any]],
    seed_runtime_meta: dict[str, dict[str, int]],
    request_runtime_stats: dict[str, dict[str, Any]],
    feedback_context: dict[str, Any] | None,
    selection_index: int,
    excluded_keys: set[str] | None = None,
) -> Message | None:
    reference_data = bytes(getattr(individual, "reference_data", b"") or b"")
    candidate_relation_rank: dict[str, int] = {}
    candidate_messages: dict[str, Message] = {}

    def _collect(items: list[Message], relation_rank: int) -> None:
        for item in items:
            key = _seed_runtime_key(item)
            candidate_messages[key] = item
            candidate_relation_rank[key] = max(
                int(relation_rank),
                int(candidate_relation_rank.get(key, -1)),
            )

    if reference_data:
        exact = seed_catalog["by_data"].get(reference_data)
        if isinstance(exact, Message):
            _collect([exact], 4)
    group_key = getattr(individual, "group_key", None)
    if isinstance(group_key, str) and group_key:
        matches = seed_catalog["by_group"].get(group_key) or []
        _collect(matches, 3)
    family_key = getattr(individual, "family_key", None)
    if isinstance(family_key, str) and family_key:
        matches = seed_catalog["by_family"].get(family_key) or []
        _collect(matches, 2)
    seed_index = getattr(individual, "seed_index", None)
    try:
        normalized_index = int(seed_index)
    except (TypeError, ValueError):
        normalized_index = None
    if normalized_index is not None:
        indexed = seed_catalog["by_index"].get(normalized_index)
        if isinstance(indexed, Message):
            _collect([indexed], 1)
    _collect(list(ordered_seeds), 0)
    ranked_candidates = [
        seed
        for seed in candidate_messages.values()
        if _seed_runtime_key(seed) not in (excluded_keys or set())
    ]
    if not ranked_candidates:
        return None
    ranked = sorted(
        ranked_candidates,
        key=lambda seed: (
            -int(int(_ensure_seed_runtime_entry(seed_runtime_stats, seed).get("executions", 0) or 0) == 0),
            -_runtime_request_priority(
                feedback_context,
                request_runtime_stats,
                data=bytes(seed.data),
                current_case_id=selection_index,
            ),
            -int(candidate_relation_rank.get(_seed_runtime_key(seed), 0)),
            -_template_seed_rank(
                protocol=protocol,
                protocol_type=protocol_type,
                seed=seed,
                protocol_template=protocol_template,
                selection_index=selection_index,
            ),
            -_seed_dynamic_score(
                seed,
                seed_runtime_stats=seed_runtime_stats,
                seed_runtime_meta=seed_runtime_meta,
            ),
            (int(_ensure_seed_runtime_entry(seed_runtime_stats, seed).get("index", 0) or 0) - max(0, int(selection_index))) % max(1, len(ranked_candidates)),
        ),
    )
    return ranked[0]


def _bind_individual_seed(individual: Any, seed: Message) -> None:
    if hasattr(individual, "reference_data"):
        individual.reference_data = bytes(seed.data)
    if hasattr(individual, "seed_meta"):
        individual.seed_meta = dict(seed.meta)
    if hasattr(individual, "seed_index"):
        seed_index = seed.meta.get("seed_index")
        normalized_seed_index = _int_or_none(seed_index)
        if normalized_seed_index is not None:
            individual.seed_index = normalized_seed_index
    group_key, family_key = _uds_request_keys(seed.data)
    if hasattr(individual, "group_key"):
        individual.group_key = group_key
    if hasattr(individual, "family_key"):
        individual.family_key = family_key


def _candidate_has_effect(reference_data: bytes, scheduled_data: bytes) -> bool:
    return bytes(reference_data) != bytes(scheduled_data)


def _feedback_text(feedback_context: dict[str, Any] | None, key: str) -> str | None:
    if not isinstance(feedback_context, dict):
        return None
    value = feedback_context.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _feedback_single_bytes(feedback_context: dict[str, Any] | None, key: str) -> bytes | None:
    value = _feedback_text(feedback_context, key)
    if value is None:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def _feedback_bytes(feedback_context: dict[str, Any] | None, key: str) -> list[bytes]:
    if not isinstance(feedback_context, dict):
        return []
    values = feedback_context.get(key)
    if not isinstance(values, list):
        return []
    result: list[bytes] = []
    for item in values:
        if not isinstance(item, str) or not item:
            continue
        try:
            result.append(bytes.fromhex(item))
        except ValueError:
            continue
    return result


def _feedback_ints(feedback_context: dict[str, Any] | None, key: str) -> list[int]:
    if not isinstance(feedback_context, dict):
        return []
    values = feedback_context.get(key)
    if not isinstance(values, list):
        return []
    result: list[int] = []
    for item in values:
        try:
            result.append(int(item))
        except (TypeError, ValueError):
            continue
    return result


def _feedback_request_candidates(feedback_context: dict[str, Any] | None, key: str) -> list[bytes]:
    return _feedback_bytes(feedback_context, key)


def _feedback_uds_variant(feedback_context: dict[str, Any] | None) -> UdsVariant:
    if not isinstance(feedback_context, dict):
        return build_uds_variant(None)
    return build_uds_variant(feedback_context.get("uds_variant"))


def _best_feedback_request_candidate(
    feedback_context: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    current_case_id: int,
    candidate_keys: list[str],
    excluded_payloads: set[bytes] | None = None,
) -> bytes | None:
    ranked: list[tuple[float, bytes]] = []
    for key in candidate_keys:
        for request in _feedback_request_candidates(feedback_context, key):
            payload = bytes(request)
            if not payload:
                continue
            if isinstance(excluded_payloads, set) and payload in excluded_payloads:
                continue
            score = _runtime_request_priority(
                feedback_context,
                request_runtime_stats,
                data=payload,
                current_case_id=current_case_id,
            )
            if score <= -1000.0:
                continue
            ranked.append((score, payload))
    if not ranked:
        return None
    ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return ranked[0][1]


def _runtime_state(feedback_context: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(feedback_context, dict):
        return {}
    value = feedback_context.get("runtime_state")
    return dict(value) if isinstance(value, dict) else {}


def _catalog_security_seed_subfunction(
    feedback_context: dict[str, Any] | None,
    subfunction: int | None,
) -> int | None:
    try:
        normalized = int(subfunction) & 0x7F if subfunction is not None else None
    except (TypeError, ValueError):
        normalized = None
    if normalized is None or normalized <= 0:
        return None
    catalog = feedback_context.get("security_family_catalog") if isinstance(feedback_context, dict) else None
    if isinstance(catalog, list):
        for item in catalog:
            if not isinstance(item, dict):
                continue
            try:
                seed_subfunction = int(item.get("seed_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                continue
            try:
                key_subfunction = int(item.get("key_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                key_subfunction = 0
            if normalized == seed_subfunction:
                return seed_subfunction
            if key_subfunction > 0 and normalized == key_subfunction:
                return seed_subfunction
    variant = _feedback_uds_variant(feedback_context)
    seed_subfunction = variant.seed_subfunction(normalized)
    if seed_subfunction is None or int(seed_subfunction) <= 0:
        return None
    return int(seed_subfunction) & 0x7F


def _catalog_security_key_subfunction(
    feedback_context: dict[str, Any] | None,
    seed_subfunction: int | None,
) -> int | None:
    try:
        normalized_seed = int(seed_subfunction) & 0x7F if seed_subfunction is not None else None
    except (TypeError, ValueError):
        normalized_seed = None
    if normalized_seed is None or normalized_seed <= 0:
        return None
    catalog = feedback_context.get("security_family_catalog") if isinstance(feedback_context, dict) else None
    if isinstance(catalog, list):
        for item in catalog:
            if not isinstance(item, dict):
                continue
            try:
                candidate_seed = int(item.get("seed_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                continue
            if candidate_seed != normalized_seed:
                continue
            try:
                key_subfunction = int(item.get("key_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                key_subfunction = 0
            if key_subfunction > 0:
                return key_subfunction
    variant = _feedback_uds_variant(feedback_context)
    key_subfunction = variant.key_subfunction(normalized_seed)
    if key_subfunction is None or int(key_subfunction) <= 0:
        return None
    return int(key_subfunction) & 0x7F


def _security_family_state(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> dict[str, Any] | None:
    if not isinstance(feedback_context, dict):
        return None
    target_seed_subfunction: int | None = None
    if request_data:
        if int(request_data[0]) != 0x27:
            return None
        if len(request_data) >= 2:
            subfunction = int(request_data[1]) & 0x7F
            if len(request_data) == 2:
                target_seed_subfunction = subfunction
            else:
                target_seed_subfunction = _catalog_security_seed_subfunction(feedback_context, subfunction)
        if target_seed_subfunction is None:
            active = feedback_context.get("active_security_family")
            if isinstance(active, dict):
                return dict(active)
            return None
    catalog = feedback_context.get("security_family_catalog")
    if isinstance(catalog, list):
        for item in catalog:
            if not isinstance(item, dict):
                continue
            if target_seed_subfunction is None:
                return dict(item)
            try:
                seed_subfunction = int(item.get("seed_subfunction", 0) or 0)
            except (TypeError, ValueError):
                continue
            if seed_subfunction == target_seed_subfunction:
                return dict(item)
    active = feedback_context.get("active_security_family")
    if isinstance(active, dict):
        return dict(active)
    return None


def _observed_security_seed_subfunction(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> int | None:
    if request_data and int(request_data[0]) == 0x27 and len(request_data) >= 2:
        current_subfunction = int(request_data[1]) & 0x7F
        if len(request_data) == 2 and current_subfunction > 0:
            return current_subfunction
    runtime_state = _runtime_state(feedback_context)
    for key in ("pending_security_seed_subfunction", "security_seed_subfunction"):
        value = runtime_state.get(key)
        if isinstance(value, int) and value > 0:
            return int(value) & 0x7F
    preferred_families = _preferred_request_security_seed_subfunctions(feedback_context, request_data)
    if preferred_families:
        return int(preferred_families[0]) & 0x7F
    family = _recovery_security_family(feedback_context, request_data=request_data)
    if isinstance(family, dict):
        try:
            seed_subfunction = int(family.get("seed_subfunction", 0) or 0) & 0x7F
        except (TypeError, ValueError):
            seed_subfunction = 0
        if seed_subfunction > 0:
            return seed_subfunction
    variant = _feedback_uds_variant(feedback_context)
    if variant.security_pairs:
        return sorted(int(item) & 0x7F for item in variant.security_pairs)[0]
    return None


def _observed_security_key_subfunction(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> int | None:
    if request_data and int(request_data[0]) == 0x27 and len(request_data) > 2:
        current_subfunction = int(request_data[1]) & 0x7F
        if current_subfunction > 0:
            return current_subfunction
    runtime_state = _runtime_state(feedback_context)
    value = runtime_state.get("security_key_subfunction")
    if isinstance(value, int) and value > 0:
        return int(value) & 0x7F
    family = _recovery_security_family(feedback_context, request_data=request_data)
    if isinstance(family, dict):
        has_positive_key_evidence = bool(family.get("positive_keys") or family.get("last_positive_key"))
        has_positive_key_evidence = has_positive_key_evidence or int(family.get("key_positive_count", 0) or 0) > 0
        if has_positive_key_evidence:
            try:
                key_subfunction = int(family.get("key_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                key_subfunction = 0
            if key_subfunction > 0:
                return key_subfunction
    seed_subfunction = _observed_security_seed_subfunction(feedback_context, request_data=request_data)
    variant = _feedback_uds_variant(feedback_context)
    if seed_subfunction is not None:
        key_subfunction = variant.security_pairs.get(int(seed_subfunction) & 0x7F)
        if key_subfunction is not None:
            return int(key_subfunction) & 0x7F
    return None


def _security_family_exhausted(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> bool:
    state = _security_family_state(feedback_context, request_data)
    return bool(state.get("exhausted", False)) if isinstance(state, dict) else False


def _request_runtime_override_allowed(
    feedback_context: dict[str, Any] | None,
    request_data: bytes,
) -> bool:
    if not isinstance(feedback_context, dict) or not request_data:
        return False
    variant = _feedback_uds_variant(feedback_context)
    request_hex = bytes(request_data).hex()
    runtime_state = _runtime_state(feedback_context)
    active_session_type = feedback_context.get("active_session_type", runtime_state.get("active_session_type"))
    try:
        session_value = int(active_session_type) if active_session_type is not None else 0x01
    except (TypeError, ValueError):
        session_value = 0x01
    security_unlocked = bool(runtime_state.get("security_unlocked", False))
    security_stage = _resolved_security_stage(feedback_context) or ""
    if request_hex in {
        item.hex()
        for item in _feedback_request_candidates(feedback_context, "security_blocked_requests")
    }:
        return security_unlocked or security_stage_is_unlocked(security_stage)
    if request_hex in {
        item.hex()
        for item in _feedback_request_candidates(feedback_context, "session_blocked_requests")
    }:
        return variant.is_privileged_session(session_value)
    return False


def _request_temporarily_blocked(
    feedback_context: dict[str, Any] | None,
    request_data: bytes,
) -> bool:
    if not isinstance(feedback_context, dict) or not request_data:
        return False
    if int(request_data[0]) == 0x27 and _security_family_exhausted(feedback_context, request_data):
        return True
    if int(request_data[0]) in OBJECT_TRACKED_SIDS and _runtime_object_exhausted(feedback_context, request_data):
        return True
    security_retry_allowed = _feedback_security_retry_allowed(feedback_context)
    security_stage = _resolved_security_stage(feedback_context) or ""
    if int(request_data[0]) == 0x27 and security_stage_blocks_request(security_stage, security_retry_allowed=security_retry_allowed):
        return True
    return False


def _feedback_security_retry_allowed(
    feedback_context: dict[str, Any] | None,
) -> bool:
    runtime_state = _runtime_state(feedback_context)
    if not isinstance(feedback_context, dict):
        return bool(runtime_state.get("security_retry_allowed", True))
    return bool(feedback_context.get("security_retry_allowed", runtime_state.get("security_retry_allowed", True)))


def _resolved_security_stage(
    feedback_context: dict[str, Any] | None,
    *,
    nrc: int | None = None,
) -> str | None:
    runtime_state = _runtime_state(feedback_context)
    stage = security_stage_from_nrc(nrc)
    if stage is None:
        stage = _feedback_text(feedback_context, "security_stage_hint") or runtime_state.get("security_stage_hint")
    return _normalize_security_stage_hint(
        stage,
        security_retry_allowed=_feedback_security_retry_allowed(feedback_context),
    )


def _runtime_retry_wait_seconds(fuzzer: Any) -> float:
    feedback_context = fuzzer.feedback_context_for_mutation(group_key=None, family_key=None)
    if not isinstance(feedback_context, dict):
        return 0.0
    if _feedback_security_retry_allowed(feedback_context):
        return 0.0
    remaining_s = float(feedback_context.get("security_cooldown_remaining_s", 0.0) or 0.0)
    return max(0.0, remaining_s)


def _runtime_request_record(
    feedback_context: dict[str, Any] | None,
    request_data: bytes,
) -> dict[str, Any] | None:
    if not isinstance(feedback_context, dict) or not request_data:
        return None
    request_feedback = feedback_context.get("runtime_request_feedback")
    request_hex = bytes(request_data).hex()
    if isinstance(request_feedback, dict):
        exact = request_feedback.get(request_hex)
        if isinstance(exact, dict):
            return dict(exact)
    catalog = feedback_context.get("runtime_object_catalog")
    if not isinstance(catalog, list):
        return None
    for entry in catalog:
        if not isinstance(entry, dict):
            continue
        requests = entry.get("requests")
        if not isinstance(requests, list):
            continue
        for request in requests:
            if not isinstance(request, dict):
                continue
            if str(request.get("request_hex") or "").strip().lower() == request_hex:
                return dict(request)
            successful_hexes = {
                str(item).strip().lower()
                for item in (request.get("successful_request_hexes") or [])
                if str(item).strip()
            }
            if request_hex in successful_hexes:
                matched = dict(request)
                success_chains = request.get("success_chains_by_request_hex")
                if isinstance(success_chains, dict):
                    exact_chain = success_chains.get(request_hex)
                    if isinstance(exact_chain, list):
                        matched["last_success_chain"] = list(exact_chain)
                matched["request_hex"] = request_hex
                return matched
    return None


def _runtime_request_group_record(
    feedback_context: dict[str, Any] | None,
    request_data: bytes,
) -> dict[str, Any] | None:
    if not isinstance(feedback_context, dict) or not request_data:
        return None
    request_group_key, _ = _uds_request_keys(bytes(request_data))
    if not isinstance(request_group_key, str) or not request_group_key:
        return None
    catalog = feedback_context.get("runtime_object_catalog")
    if not isinstance(catalog, list):
        return None
    for entry in catalog:
        if not isinstance(entry, dict):
            continue
        requests = entry.get("requests")
        if not isinstance(requests, list):
            continue
        for request in requests:
            if not isinstance(request, dict):
                continue
            if str(request.get("group_key") or "") == request_group_key:
                matched = dict(request)
                matched["request_hex"] = bytes(request_data).hex()
                return matched
    return None


def _runtime_request_successful_lengths(request_record: dict[str, Any] | None) -> set[int]:
    if not isinstance(request_record, dict):
        return set()
    lengths: set[int] = set()
    for request_hex in list(request_record.get("successful_request_hexes") or []):
        if not isinstance(request_hex, str) or not request_hex:
            continue
        try:
            lengths.add(len(bytes.fromhex(request_hex)))
        except ValueError:
            continue
    if lengths:
        return lengths
    request_hex = str(request_record.get("request_hex") or "").strip().lower()
    if request_hex and int(request_record.get("positive_count", 0) or 0) > 0:
        try:
            lengths.add(len(bytes.fromhex(request_hex)))
        except ValueError:
            return set()
    return lengths


def _runtime_request_successful_payloads(request_record: dict[str, Any] | None) -> list[bytes]:
    if not isinstance(request_record, dict):
        return []
    payloads: list[bytes] = []
    seen: set[bytes] = set()
    for request_hex in list(request_record.get("successful_request_hexes") or []):
        if not isinstance(request_hex, str) or not request_hex:
            continue
        try:
            payload = bytes.fromhex(request_hex)
        except ValueError:
            continue
        if not payload or payload in seen:
            continue
        seen.add(payload)
        payloads.append(payload)
    if payloads:
        return payloads
    request_hex = str(request_record.get("request_hex") or "").strip().lower()
    if request_hex and int(request_record.get("positive_count", 0) or 0) > 0:
        try:
            payload = bytes.fromhex(request_hex)
        except ValueError:
            return []
        if payload:
            payloads.append(payload)
    return payloads


def _runtime_object_successful_request_payloads_for_data(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> list[bytes]:
    state = _runtime_object_state(feedback_context, request_data)
    if not isinstance(state, dict):
        return []
    requests = state.get("requests")
    if not isinstance(requests, list):
        return []
    payloads: list[bytes] = []
    seen: set[bytes] = set()
    for request in requests:
        if not isinstance(request, dict):
            continue
        if int(request.get("positive_count", 0) or 0) <= 0:
            continue
        successful_request_hexes = request.get("successful_request_hexes")
        if isinstance(successful_request_hexes, list):
            for item in successful_request_hexes:
                try:
                    payload = bytes.fromhex(str(item))
                except ValueError:
                    continue
                if not payload or payload in seen:
                    continue
                seen.add(payload)
                payloads.append(payload)
            continue
        request_hex = str(request.get("request_hex") or "").strip()
        if not request_hex:
            continue
        try:
            payload = bytes.fromhex(request_hex)
        except ValueError:
            continue
        if not payload or payload in seen:
            continue
        seen.add(payload)
        payloads.append(payload)
    return payloads


def _runtime_successful_write_values(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
    request_record: dict[str, Any] | None = None,
) -> list[bytes]:
    if not isinstance(request_data, (bytes, bytearray)) or len(request_data) < 4:
        return []
    values: list[bytes] = []
    seen: set[bytes] = set()
    for item in _runtime_object_readback_values(feedback_context, bytes(request_data)):
        if item and item not in seen:
            seen.add(item)
            values.append(item)
    for payload in _runtime_request_successful_payloads(request_record):
        if len(payload) < 4 or int(payload[0]) != 0x2E:
            continue
        value = bytes(payload[3:])
        if value and value not in seen:
            seen.add(value)
            values.append(value)
    return values


def _runtime_successful_routine_payloads(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
    request_record: dict[str, Any] | None = None,
) -> list[bytes]:
    current_subfunction, current_routine_id = _routine_request_context(request_data)
    if current_subfunction is None or current_routine_id is None:
        return []
    payloads = _runtime_object_successful_request_payloads_for_data(feedback_context, request_data)
    if not payloads:
        payloads = _runtime_request_successful_payloads(request_record)
    result: list[bytes] = []
    seen: set[bytes] = set()
    for payload in payloads:
        subfunction, routine_id = _routine_request_context(payload)
        if subfunction != current_subfunction or routine_id != current_routine_id:
            continue
        if payload in seen:
            continue
        seen.add(payload)
        result.append(payload)
    return result


def _routine_running_hint(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bool | None:
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        value = object_state.get("routine_running_hint")
        if isinstance(value, bool):
            return value
    return None


def _routine_followup_subfunctions(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> set[int]:
    request_record = _runtime_request_record(feedback_context, bytes(request_data)) if request_data else None
    subfunctions: set[int] = set()
    for payload in _runtime_successful_routine_payloads(
        feedback_context,
        request_data,
        request_record,
    ):
        subfunction, _ = _routine_request_context(payload)
        if subfunction is None:
            continue
        subfunctions.add(int(subfunction) & 0x7F)
    return subfunctions


def _observed_variable_byte_positions(values: list[bytes]) -> set[int]:
    comparable = [bytes(item) for item in values if isinstance(item, (bytes, bytearray))]
    if len(comparable) < 2:
        return set()
    lengths = {len(item) for item in comparable}
    if len(lengths) != 1:
        return set()
    variable_positions: set[int] = set()
    for index in range(len(comparable[0])):
        if len({item[index] for item in comparable}) > 1:
            variable_positions.add(index)
    return variable_positions


def _byte_position_differences(left: bytes, right: bytes) -> list[int] | None:
    if len(left) != len(right):
        return None
    return [index for index, (left_byte, right_byte) in enumerate(zip(left, right)) if left_byte != right_byte]


def _byte_position_difference_count(left: bytes, right: bytes) -> int | None:
    differences = _byte_position_differences(left, right)
    return len(differences) if differences is not None else None


def _routine_request_context(request_data: bytes | None) -> tuple[int | None, int | None]:
    if not isinstance(request_data, (bytes, bytearray)) or len(request_data) < 4:
        return None, None
    parsed = parse_uds_payload(bytes(request_data), direction="request")
    try:
        sid = int(parsed.get("request_sid", parsed.get("sid", 0)) or 0)
    except (TypeError, ValueError):
        return None, None
    if sid != 0x31:
        return None, None
    try:
        subfunction = int(parsed.get("subfunction"))
        routine_id = int(parsed.get("routine_id"))
    except (TypeError, ValueError):
        return None, None
    return subfunction & 0x7F, routine_id & 0xFFFF


def _preconditions_contain_routine_start(
    precondition_steps: list[bytes] | None,
    *,
    routine_id: int | None,
) -> bool:
    if routine_id is None:
        return False
    for payload in list(precondition_steps or []):
        subfunction, candidate_routine_id = _routine_request_context(payload)
        if subfunction != 0x01:
            continue
        if candidate_routine_id == routine_id:
            return True
    return False


def _security_key_lineage_replay_allowed(
    feedback_context: dict[str, Any] | None,
    request_data: bytes,
    *,
    precondition_steps: list[bytes] | None = None,
) -> bool:
    request_context = _uds_security_request_context(feedback_context, request_data)
    if request_context is None or not bool(request_context["is_key"]):
        return False
    seed_subfunction = int(request_context.get("seed_subfunction", 0) or 0) & 0x7F
    if seed_subfunction <= 0:
        return False
    if not _security_key_has_matching_seed_precondition(
        feedback_context,
        request_data,
        precondition_steps,
    ):
        return False
    family = _security_family_state(feedback_context, request_data)
    seed_positive_count = int(family.get("seed_positive_count", 0) or 0) if isinstance(family, dict) else 0
    if seed_positive_count <= 0:
        return False
    lineage_record = _runtime_request_record(feedback_context, request_data)
    if not isinstance(lineage_record, dict):
        lineage_record = _runtime_request_group_record(feedback_context, request_data)
    positive_count = int(lineage_record.get("positive_count", 0) or 0) if isinstance(lineage_record, dict) else 0
    negative_count = int(lineage_record.get("negative_count", 0) or 0) if isinstance(lineage_record, dict) else 0
    blocked_by_session = int(lineage_record.get("blocked_by_session", 0) or 0) if isinstance(lineage_record, dict) else 0
    blocked_by_security = int(lineage_record.get("blocked_by_security", 0) or 0) if isinstance(lineage_record, dict) else 0
    sequence_errors = int(lineage_record.get("sequence_errors", 0) or 0) if isinstance(lineage_record, dict) else 0
    conditions_blocked = int(lineage_record.get("conditions_blocked", 0) or 0) if isinstance(lineage_record, dict) else 0
    if positive_count <= 0:
        if negative_count <= 0:
            return True
        if (
            blocked_by_session > 0
            or blocked_by_security > 0
            or sequence_errors > 0
            or conditions_blocked > 0
        ):
            return True
        return False
    key_payload = bytes(request_data[2:])
    if not key_payload:
        return False
    positive_keys = [
        bytes(item)
        for item in _security_family_positive_keys(feedback_context, request_data=request_data)
        if isinstance(item, (bytes, bytearray)) and bytes(item)
    ]
    if not positive_keys:
        return False
    comparable_keys = [item for item in positive_keys if len(item) == len(key_payload)]
    if not comparable_keys:
        return False
    variable_positions = _observed_variable_byte_positions(comparable_keys)
    for positive_key in comparable_keys:
        differing_positions = _byte_position_differences(key_payload, positive_key)
        if differing_positions is None or len(differing_positions) > 1:
            continue
        if not differing_positions:
            return True
        if len(comparable_keys) == 1:
            return True
        if all(position in variable_positions for position in differing_positions):
            return True
    return False


def _security_key_lineage_retry_target(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bytes | None:
    request_context = _uds_security_request_context(feedback_context, request_data)
    if request_context is None or not bool(request_context["is_key"]):
        return None
    seed_request = _security_seed_request(feedback_context, request_data=request_data)
    if seed_request is not None:
        return seed_request
    return _security_seed_probe_request(feedback_context, request_data=request_data)


def _runtime_request_precondition_chain(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> list[bytes]:
    if isinstance(request_data, (bytes, bytearray)):
        if isinstance(feedback_context, dict):
            successful_request_chains = feedback_context.get("successful_request_chains")
            if isinstance(successful_request_chains, dict):
                chain = successful_request_chains.get(bytes(request_data).hex())
                if isinstance(chain, list):
                    result: list[bytes] = []
                    seen: set[bytes] = set()
                    for item in chain:
                        try:
                            payload = bytes.fromhex(str(item))
                        except ValueError:
                            continue
                        if not payload or payload in seen:
                            continue
                        seen.add(payload)
                        result.append(payload)
                    if result:
                        return result
        request_record = _runtime_request_record(feedback_context, bytes(request_data))
        if isinstance(request_record, dict):
            chain = _runtime_object_entry_precondition_chain(request_record)
            if chain:
                return chain
    return _runtime_object_precondition_chain(feedback_context, request_data)


def _lineage_replay_allowed(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
    *,
    precondition_steps: list[bytes] | None = None,
) -> bool:
    if not isinstance(request_data, (bytes, bytearray)) or not request_data:
        return False
    if not _uds_request_allows_stateful_replay(bytes(request_data), feedback_context):
        return False
    normalized_preconditions = [bytes(item) for item in list(precondition_steps or []) if bytes(item)]
    if normalized_preconditions and not _planned_steps_runtime_viable(
        protocol_type="uds",
        feedback_context=feedback_context,
        target_data=bytes(request_data),
        planned_steps=normalized_preconditions,
    ):
        return False
    request_record = _runtime_request_record(feedback_context, bytes(request_data))
    sid = int(request_data[0])
    if sid == 0x27 and not _security_key_lineage_replay_allowed(
        feedback_context,
        bytes(request_data),
        precondition_steps=normalized_preconditions,
    ):
        request_context = _uds_security_request_context(feedback_context, bytes(request_data))
        if isinstance(request_context, dict) and bool(request_context["is_key"]):
            return False
    if sid == 0x2E:
        lineage_record = request_record
        if not isinstance(lineage_record, dict):
            lineage_record = _runtime_request_group_record(feedback_context, bytes(request_data))
        if not isinstance(lineage_record, dict):
            return False
        if isinstance(lineage_record, dict):
            positive_count = int(lineage_record.get("positive_count", 0) or 0)
            negative_count = int(lineage_record.get("negative_count", 0) or 0)
            blocked_by_session = int(lineage_record.get("blocked_by_session", 0) or 0)
            blocked_by_security = int(lineage_record.get("blocked_by_security", 0) or 0)
            sequence_errors = int(lineage_record.get("sequence_errors", 0) or 0)
            conditions_blocked = int(lineage_record.get("conditions_blocked", 0) or 0)
            if positive_count > 0:
                successful_lengths = _runtime_request_successful_lengths(lineage_record)
                if successful_lengths and len(request_data) not in successful_lengths:
                    return False
                successful_values = _runtime_successful_write_values(
                    feedback_context,
                    bytes(request_data),
                    lineage_record,
                )
                write_value = bytes(request_data[3:]) if len(request_data) > 3 else b""
                if write_value and successful_values:
                    variable_positions = _observed_variable_byte_positions(successful_values)
                    allowed = False
                    for successful_value in successful_values:
                        differing_positions = _byte_position_differences(write_value, successful_value)
                        if differing_positions is None or len(differing_positions) > 1:
                            continue
                        if not differing_positions:
                            allowed = True
                            break
                        if all(position in variable_positions for position in differing_positions):
                            allowed = True
                            break
                    if not allowed:
                        return False
                if write_value:
                    for readback_value in _runtime_object_readback_values(feedback_context, bytes(request_data)):
                        if readback_value == write_value:
                            return False
            elif (
                negative_count > 0
                and blocked_by_session == 0
                and blocked_by_security == 0
                and sequence_errors == 0
                and conditions_blocked == 0
            ):
                negative_nrcs = {
                    int(item)
                    for item in (lineage_record.get("negative_nrcs") or [])
                    if isinstance(item, int) or isinstance(item, str)
                }
                if negative_nrcs and negative_nrcs.issubset(EXHAUSTION_NEGATIVE_NRCS):
                    return False
    if sid == 0x31:
        current_subfunction, current_routine_id = _routine_request_context(bytes(request_data))
        if current_subfunction == 0x01 and _preconditions_contain_routine_start(
            normalized_preconditions,
            routine_id=current_routine_id,
        ):
            return False
        successful_payloads = _runtime_successful_routine_payloads(
            feedback_context,
            bytes(request_data),
            request_record,
        )
        if current_subfunction in {0x02, 0x03} and not successful_payloads:
            return False
        lineage_record = request_record
        if not isinstance(lineage_record, dict):
            lineage_record = _runtime_request_group_record(feedback_context, bytes(request_data))
        if isinstance(lineage_record, dict):
            positive_count = int(lineage_record.get("positive_count", 0) or 0)
            if positive_count > 0:
                if not successful_payloads:
                    successful_payloads = _runtime_successful_routine_payloads(
                        feedback_context,
                        bytes(request_data),
                        lineage_record,
                    )
                successful_lengths = {len(item) for item in successful_payloads}
                if not successful_lengths:
                    successful_lengths = _runtime_request_successful_lengths(lineage_record)
                if successful_lengths and len(request_data) not in successful_lengths:
                    return False
                current_option = bytes(request_data[4:]) if len(request_data) > 4 else b""
                exact_positive_count = int(request_record.get("positive_count", 0) or 0) if isinstance(request_record, dict) else 0
                if current_subfunction in {0x02, 0x03} and exact_positive_count > 0:
                    return False
                if current_option and successful_payloads:
                    comparable_options = [
                        bytes(payload[4:])
                        for payload in successful_payloads
                        if len(payload) >= 4 and len(payload[4:]) == len(current_option)
                    ]
                    if not comparable_options:
                        return False
                    variable_positions = _observed_variable_byte_positions(comparable_options)
                    allowed = False
                    for successful_option in comparable_options:
                        differing_positions = _byte_position_differences(current_option, successful_option)
                        if differing_positions is None or len(differing_positions) > 1:
                            continue
                        if not differing_positions:
                            allowed = True
                            break
                        if all(position in variable_positions for position in differing_positions):
                            allowed = True
                            break
                    if not allowed:
                        return False
                elif current_option and current_subfunction in {0x02, 0x03}:
                    return False
            running_hint = _routine_running_hint(feedback_context, bytes(request_data))
            if current_subfunction == 0x01 and isinstance(running_hint, bool) and running_hint:
                return False
    if not isinstance(request_record, dict):
        return True
    if sid == 0x10 and len(request_data) >= 2 and (int(request_data[1]) & 0x7F) == 0x01:
        return False
    success_chain = _runtime_object_entry_precondition_chain(request_record)
    positive_count = int(request_record.get("positive_count", 0) or 0)
    negative_count = int(request_record.get("negative_count", 0) or 0)
    blocked_by_session = int(request_record.get("blocked_by_session", 0) or 0)
    blocked_by_security = int(request_record.get("blocked_by_security", 0) or 0)
    sequence_errors = int(request_record.get("sequence_errors", 0) or 0)
    conditions_blocked = int(request_record.get("conditions_blocked", 0) or 0)
    if positive_count > 0 and success_chain and normalized_preconditions:
        if [item.hex() for item in success_chain] == [item.hex() for item in normalized_preconditions]:
            return False
    if (
        blocked_by_session > 0
        or blocked_by_security > 0
        or sequence_errors > 0
        or conditions_blocked > 0
    ):
        return True
    if _request_needs_session_recovery(feedback_context, request_data):
        return True
    if _request_needs_security_recovery(feedback_context, request_data):
        return True
    if positive_count > 0 and negative_count == 0:
        return False
    return True


def _uds_request_allows_stateful_replay(
    request_data: bytes,
    feedback_context: dict[str, Any] | None,
) -> bool:
    if not request_data:
        return False
    sid = int(request_data[0])
    if sid == 0x10:
        return len(request_data) == 2
    if sid == 0x22:
        return len(request_data) >= 3 and (len(request_data) % 2) == 1
    if sid == 0x27:
        request_context = _uds_security_request_context(feedback_context, request_data)
        if request_context is None:
            return len(request_data) >= 2
        if bool(request_context["is_seed"]):
            return len(request_data) == 2
        return len(request_data) > 2
    if sid == 0x2E:
        return len(request_data) >= 4
    if sid == 0x31:
        return len(request_data) >= 4 and (int(request_data[1]) & 0x7F) in {0x01, 0x02, 0x03}
    return True


def _exact_request_has_known_preconditions(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bool:
    if not isinstance(request_data, (bytes, bytearray)) or not request_data:
        return False
    request_hex = bytes(request_data).hex()
    if isinstance(feedback_context, dict):
        successful_request_chains = feedback_context.get("successful_request_chains")
        if isinstance(successful_request_chains, dict):
            chain = successful_request_chains.get(request_hex)
            if isinstance(chain, list) and chain:
                return True
    request_record = _runtime_request_record(feedback_context, bytes(request_data))
    if not isinstance(request_record, dict):
        return False
    success_chain = _runtime_object_entry_precondition_chain(request_record)
    return bool(success_chain)


def _request_has_dynamic_preconditions(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bool:
    if not isinstance(request_data, (bytes, bytearray)) or not request_data:
        return False
    parsed = parse_uds_payload(bytes(request_data), direction="request")
    return bool(
        _dynamic_precondition_steps_for_request(
            protocol_type="uds",
            request_data=bytes(request_data),
            feedback_context=feedback_context,
        )
    )


def _security_key_requires_recovery_only(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bool:
    if not isinstance(request_data, (bytes, bytearray)) or not request_data:
        return False
    request_context = _uds_security_request_context(feedback_context, bytes(request_data))
    if request_context is None or not bool(request_context["is_key"]):
        return False
    return True


def _request_block_metric(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
    key: str,
) -> int:
    score = 0
    if isinstance(request_data, (bytes, bytearray)):
        request_record = _runtime_request_record(feedback_context, bytes(request_data))
        if isinstance(request_record, dict):
            score = max(score, int(request_record.get(key, 0) or 0))
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        score = max(score, int(object_state.get(key, 0) or 0))
    return score


def _preferred_request_session_types(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> list[int]:
    ordered: list[int] = []
    if isinstance(request_data, (bytes, bytearray)):
        request_record = _runtime_request_record(feedback_context, bytes(request_data))
        if isinstance(request_record, dict):
            for session_type in list(request_record.get("preferred_session_types") or []):
                normalized = int(session_type) & 0x7F
                if normalized <= 0 or normalized == 0x01 or normalized in ordered:
                    continue
                ordered.append(normalized)
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        for session_type in list(object_state.get("preferred_session_types") or []):
            normalized = int(session_type) & 0x7F
            if normalized <= 0 or normalized == 0x01 or normalized in ordered:
                continue
            ordered.append(normalized)
    return ordered


def _active_session_type(feedback_context: dict[str, Any] | None) -> int | None:
    runtime_state = _runtime_state(feedback_context)
    active_session = None
    if isinstance(feedback_context, dict):
        active_session = feedback_context.get("active_session_type", runtime_state.get("active_session_type"))
    else:
        active_session = runtime_state.get("active_session_type")
    try:
        normalized = int(active_session) if active_session is not None else None
    except (TypeError, ValueError):
        return None
    return None if normalized is None else (normalized & 0x7F)


def _request_needs_session_recovery(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bool:
    preferred_sessions = _preferred_request_session_types(feedback_context, request_data)
    blocked_by_session = _request_block_metric(feedback_context, request_data, "blocked_by_session")
    active_session = _active_session_type(feedback_context)
    if preferred_sessions and active_session not in preferred_sessions:
        return True
    return blocked_by_session > 0


def _preferred_request_security_seed_subfunctions(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> list[int]:
    ordered: list[int] = []
    if isinstance(request_data, (bytes, bytearray)):
        request_record = _runtime_request_record(feedback_context, bytes(request_data))
        if isinstance(request_record, dict):
            for item in list(request_record.get("preferred_security_seed_subfunctions") or []):
                normalized = int(item) & 0x7F
                if normalized <= 0 or normalized in ordered:
                    continue
                ordered.append(normalized)
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        for item in list(object_state.get("preferred_security_seed_subfunctions") or []):
            normalized = int(item) & 0x7F
            if normalized <= 0 or normalized in ordered:
                continue
            ordered.append(normalized)
    return ordered


def _active_security_seed_subfunction(feedback_context: dict[str, Any] | None) -> int | None:
    runtime_state = _runtime_state(feedback_context)
    active_family = feedback_context.get("active_security_family") if isinstance(feedback_context, dict) else None
    if isinstance(active_family, dict):
        normalized_active_family = _int_or_none(active_family.get("seed_subfunction", 0) or 0)
        if normalized_active_family is not None:
            return normalized_active_family & 0x7F
    value = runtime_state.get("security_seed_subfunction")
    try:
        normalized = int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
    return None if normalized is None else (normalized & 0x7F)


def _request_needs_security_recovery(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bool:
    preferred_families = _preferred_request_security_seed_subfunctions(feedback_context, request_data)
    blocked_by_security = _request_block_metric(feedback_context, request_data, "blocked_by_security")
    runtime_state = _runtime_state(feedback_context)
    security_unlocked = bool(runtime_state.get("security_unlocked", False))
    active_seed = _active_security_seed_subfunction(feedback_context)
    request_context = _uds_security_request_context(feedback_context, request_data)
    if request_context is not None and bool(request_context["is_seed"]):
        return False
    if request_context is not None and bool(request_context["is_key"]):
        if preferred_families:
            return active_seed not in preferred_families
        return blocked_by_security > 0 and active_seed is None
    if preferred_families:
        if not security_unlocked:
            return True
        if active_seed not in preferred_families:
            return True
    return blocked_by_security > 0


def _runtime_object_key(request_data: bytes) -> str | None:
    if not request_data:
        return None
    parsed = parse_uds_payload(bytes(request_data), direction="request")
    try:
        sid = int(parsed.get("request_sid", parsed.get("sid", 0)) or 0)
    except (TypeError, ValueError):
        return None
    if sid in {0x22, 0x2E}:
        did = parsed.get("did")
        if did is None:
            dids = list(parsed.get("dids") or [])
            if len(dids) == 1:
                did = dids[0]
        try:
            object_id = int(did)
        except (TypeError, ValueError):
            return None
        return f"did:0x{object_id & 0xFFFF:04X}"
    if sid == 0x31:
        try:
            object_id = int(parsed.get("routine_id"))
        except (TypeError, ValueError):
            return None
        return f"routine:0x{object_id & 0xFFFF:04X}"
    return None


def _runtime_object_state(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> dict[str, Any] | None:
    if not isinstance(feedback_context, dict) or not request_data:
        return None
    object_key = _runtime_object_key(bytes(request_data))
    if not object_key:
        return None
    catalog = feedback_context.get("runtime_object_catalog")
    if not isinstance(catalog, list):
        return None
    for entry in catalog:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("key") or "") == object_key:
            return dict(entry)
    return None


def _runtime_object_readback_values(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> list[bytes]:
    state = _runtime_object_state(feedback_context, request_data)
    if not isinstance(state, dict):
        return []
    values = state.get("successful_readback_values")
    if not isinstance(values, list):
        return []
    result: list[bytes] = []
    for item in values:
        if not isinstance(item, str) or not item:
            continue
        try:
            result.append(bytes.fromhex(item))
        except ValueError:
            continue
    return result


def _runtime_object_exhausted(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> bool:
    state = _runtime_object_state(feedback_context, request_data)
    return bool(state.get("exhausted", False)) if isinstance(state, dict) else False


def _runtime_object_precondition_chain(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
) -> list[bytes]:
    state = _runtime_object_state(feedback_context, request_data)
    return _runtime_object_entry_precondition_chain(state)


def _runtime_object_entry_precondition_chain(
    state: dict[str, Any] | None,
) -> list[bytes]:
    if not isinstance(state, dict):
        return []
    result: list[bytes] = []
    seen: set[bytes] = set()
    for item in list(state.get("last_success_chain") or []):
        try:
            payload = bytes.fromhex(str(item))
        except ValueError:
            continue
        if not payload or payload in seen:
            continue
        seen.add(payload)
        result.append(payload)
    return result


def _merge_precondition_steps(*step_groups: list[bytes]) -> list[bytes]:
    merged: list[bytes] = []
    seen: set[bytes] = set()
    for group in step_groups:
        for payload in group:
            data = bytes(payload)
            if not data or data in seen:
                continue
            seen.add(data)
            merged.append(data)
    return merged


def _normalize_runtime_precondition_steps(
    feedback_context: dict[str, Any] | None,
    *,
    request_data: bytes | None,
    precondition_steps: list[bytes],
) -> list[bytes]:
    normalized = _merge_precondition_steps(precondition_steps)
    if not normalized or not request_data:
        return normalized
    selected_session: int | None = None
    selected_family: int | None = None
    request_record = _runtime_request_record(feedback_context, bytes(request_data))
    success_chain = _runtime_object_entry_precondition_chain(request_record)
    for payload in success_chain:
        if not payload:
            continue
        sid = int(payload[0])
        if sid == 0x10 and len(payload) >= 2:
            selected_session = int(payload[1]) & 0x7F
        elif sid == 0x27:
            request_context = _uds_security_request_context(feedback_context, payload)
            if request_context is not None:
                selected_family = int(request_context["seed_subfunction"])
    if selected_session is None:
        preferred_sessions = _preferred_request_session_types(feedback_context, request_data)
        if preferred_sessions:
            selected_session = int(preferred_sessions[0]) & 0x7F
    if selected_family is None:
        preferred_families = _preferred_request_security_seed_subfunctions(feedback_context, request_data)
        if preferred_families:
            selected_family = int(preferred_families[0]) & 0x7F
    if selected_session is None and selected_family is None:
        return normalized

    filtered: list[bytes] = []
    for payload in normalized:
        if not payload:
            continue
        sid = int(payload[0])
        if sid == 0x10 and selected_session is not None:
            if len(payload) < 2 or (int(payload[1]) & 0x7F) != selected_session:
                continue
        elif sid == 0x27 and selected_family is not None:
            request_context = _uds_security_request_context(feedback_context, payload)
            if request_context is None:
                continue
            if int(request_context["seed_subfunction"]) != selected_family:
                continue
        filtered.append(bytes(payload))
    return filtered or normalized


def _dynamic_precondition_steps_for_request(
    *,
    protocol_type: str,
    request_data: bytes,
    feedback_context: dict[str, Any] | None,
) -> list[bytes]:
    if protocol_type != "uds" or not request_data:
        return []
    return _runtime_recovery_precondition_steps(
        feedback_context,
        request_data=request_data,
    )


def _runtime_recovery_precondition_steps(
    feedback_context: dict[str, Any] | None,
    *,
    request_data: bytes | None,
) -> list[bytes]:
    if not request_data:
        return []
    preconditions = _runtime_request_precondition_chain(feedback_context, request_data)
    if _request_needs_session_recovery(feedback_context, request_data):
        session_request = _preferred_session_request(feedback_context, request_data=request_data)
        preconditions = _merge_precondition_steps(
            [session_request] if session_request is not None else [],
            preconditions,
        )
    security_steps = _security_recovery_precondition_steps(
        feedback_context,
        request_data=request_data,
    )
    if security_steps:
        preconditions = _merge_precondition_steps(
            preconditions,
            security_steps,
        )
    normalized = _normalize_runtime_precondition_steps(
        feedback_context,
        request_data=request_data,
        precondition_steps=preconditions,
    )
    target = bytes(request_data)
    return [payload for payload in normalized if payload != target]


def _security_recovery_precondition_steps(
    feedback_context: dict[str, Any] | None,
    *,
    request_data: bytes | None,
) -> list[bytes]:
    request_context = _uds_security_request_context(feedback_context, request_data)
    force_seed_pair = request_context is not None and bool(request_context["is_key"])
    if not force_seed_pair and not _request_needs_security_recovery(feedback_context, request_data):
        return []
    if not _feedback_security_retry_allowed(feedback_context):
        return []
    seed_request = _security_seed_request(feedback_context, request_data=request_data)
    if force_seed_pair:
        return _merge_precondition_steps([seed_request] if seed_request is not None else [])
    key_request = _security_key_request(feedback_context, request_data=request_data)
    return _merge_precondition_steps(
        [seed_request] if seed_request is not None else [],
        [key_request] if key_request is not None else [],
    )


def _security_key_has_matching_seed_precondition(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
    precondition_steps: list[bytes] | None,
) -> bool:
    request_context = _uds_security_request_context(feedback_context, request_data)
    if request_context is None or not bool(request_context["is_key"]):
        return True
    target_seed_subfunction = int(request_context["seed_subfunction"])
    for payload in list(precondition_steps or []):
        candidate_context = _uds_security_request_context(feedback_context, payload)
        if candidate_context is None or not bool(candidate_context["is_seed"]):
            continue
        if int(candidate_context["seed_subfunction"]) == target_seed_subfunction:
            return True
    return False


def _security_family_score(entry: dict[str, Any]) -> float:
    score = 0.0
    if not bool(entry.get("exhausted", False)):
        score += 100.0
    score += float(int(entry.get("key_positive_count", 0) or 0)) * 20.0
    score += float(int(entry.get("seed_positive_count", 0) or 0)) * 5.0
    score -= float(int(entry.get("lockout_count", 0) or 0)) * 10.0
    score -= float(int(entry.get("delayed_count", 0) or 0)) * 6.0
    score -= float(int(entry.get("invalid_key_count", 0) or 0)) * 3.0
    score -= float(int(entry.get("bad_length_count", 0) or 0)) * 2.0
    score -= float(int(entry.get("need_seed_count", 0) or 0))
    return score


def _security_family_catalog(feedback_context: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(feedback_context, dict):
        return []
    catalog = feedback_context.get("security_family_catalog")
    if not isinstance(catalog, list):
        return []
    result: list[dict[str, Any]] = []
    for item in catalog:
        if isinstance(item, dict):
            result.append(dict(item))
    return result


def _select_security_family(candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not candidates:
        return None
    available = [item for item in candidates if not bool(item.get("exhausted", False))]
    ranked = available or candidates
    ranked.sort(
        key=lambda item: (
            _security_family_score(item),
            int(item.get("seed_subfunction", 0) or 0),
            str(item.get("family_key") or ""),
        ),
        reverse=True,
    )
    return dict(ranked[0]) if ranked else None


def _preferred_security_family(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> dict[str, Any] | None:
    preferred_seed_subfunctions: set[int] = set()
    if request_data and len(request_data) >= 2 and int(request_data[0]) == 0x27:
        subfunction = int(request_data[1]) & 0x7F
        if len(request_data) == 2:
            preferred_seed_subfunctions.add(subfunction)
        else:
            seed_subfunction = _catalog_security_seed_subfunction(feedback_context, subfunction)
            if seed_subfunction is not None and int(seed_subfunction) > 0:
                preferred_seed_subfunctions.add(int(seed_subfunction) & 0x7F)
    request_record = _runtime_request_record(feedback_context, bytes(request_data)) if request_data else None
    if isinstance(request_record, dict):
        for item in list(request_record.get("preferred_security_seed_subfunctions") or []):
            try:
                preferred_seed_subfunctions.add(int(item) & 0x7F)
            except (TypeError, ValueError):
                continue
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        for item in list(object_state.get("preferred_security_seed_subfunctions") or []):
            try:
                preferred_seed_subfunctions.add(int(item) & 0x7F)
            except (TypeError, ValueError):
                continue

    catalog = _security_family_catalog(feedback_context)
    if preferred_seed_subfunctions:
        matched = []
        for item in catalog:
            try:
                seed_subfunction = int(item.get("seed_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                continue
            if seed_subfunction in preferred_seed_subfunctions:
                matched.append(item)
        selected = _select_security_family(matched)
        if selected is not None:
            return selected

    active = _security_family_state(feedback_context)
    if isinstance(active, dict):
        active_selected = _select_security_family([active])
        if active_selected is not None:
            return active_selected

    selected = _select_security_family(catalog)
    if selected is not None:
        return selected
    return active if isinstance(active, dict) else None


def _recovery_security_family(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> dict[str, Any] | None:
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        preferred = list(object_state.get("preferred_security_seed_subfunctions") or [])
        if preferred:
            return _preferred_security_family(feedback_context, request_data=request_data)
        blocked_by_security = int(object_state.get("blocked_by_security", 0) or 0)
        if blocked_by_security > 0:
            active_family = _security_family_state(feedback_context)
            active_seed_subfunction = None
            if isinstance(active_family, dict):
                try:
                    active_seed_subfunction = int(active_family.get("seed_subfunction", 0) or 0) & 0x7F
                except (TypeError, ValueError):
                    active_seed_subfunction = None
            catalog = []
            for item in _security_family_catalog(feedback_context):
                try:
                    seed_subfunction = int(item.get("seed_subfunction", 0) or 0) & 0x7F
                except (TypeError, ValueError):
                    continue
                if active_seed_subfunction is not None and seed_subfunction == active_seed_subfunction:
                    continue
                catalog.append(item)
            selected = _select_security_family(catalog)
            if selected is not None:
                return selected
    return _preferred_security_family(feedback_context, request_data=request_data)


def _security_family_positive_keys(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> list[bytes]:
    family = _recovery_security_family(feedback_context, request_data=request_data)
    result: list[bytes] = []
    seen: set[bytes] = set()

    def add_key_hex(key_hex: Any) -> None:
        text = str(key_hex or "").strip().lower()
        if not text:
            return
        try:
            payload = bytes.fromhex(text)
        except ValueError:
            return
        if not payload or payload in seen:
            return
        seen.add(payload)
        result.append(payload)

    if isinstance(family, dict):
        add_key_hex(family.get("last_positive_key"))
        for item in list(family.get("positive_keys") or []):
            add_key_hex(item)
    if result:
        return result
    fallback = [item for item in _feedback_bytes(feedback_context, "positive_security_keys") if item]
    if len(fallback) == 1:
        return [fallback[0]]
    return []


def _seed_bootstrap_security_pair(
    *,
    ordered_seeds: list[Message],
    target_seed_subfunction: int | None,
    exclude_data: bytes,
    exclude_seed_index: Any,
    feedback_context: dict[str, Any] | None = None,
    request_data: bytes | None = None,
) -> tuple[bytes | None, bytes | None]:
    matched_seed_request: bytes | None = None
    matched_key_request: bytes | None = None
    latest_seed_request: bytes | None = None
    latest_key_request: bytes | None = None
    latest_before_target_seed_request: bytes | None = None
    latest_before_target_key_request: bytes | None = None
    pending_seed_requests: dict[int, bytes] = {}
    pairs: dict[int, tuple[bytes, bytes]] = {}
    target_reached = False
    object_preferred_seed_subfunctions: list[int] = []

    request_record = _runtime_request_record(feedback_context, bytes(request_data)) if request_data else None
    if isinstance(request_record, dict):
        for item in list(request_record.get("preferred_security_seed_subfunctions") or []):
            try:
                normalized = int(item) & 0x7F
            except (TypeError, ValueError):
                continue
            if normalized > 0:
                object_preferred_seed_subfunctions.append(normalized)
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        for item in list(object_state.get("preferred_security_seed_subfunctions") or []):
            try:
                normalized = int(item) & 0x7F
            except (TypeError, ValueError):
                continue
            if normalized > 0:
                object_preferred_seed_subfunctions.append(normalized)

    for item in ordered_seeds:
        payload = bytes(item.data)
        is_target = payload == exclude_data and item.meta.get("seed_index") == exclude_seed_index
        if is_target:
            target_reached = True
            continue
        request_context = _uds_security_request_context(feedback_context, payload)
        if request_context is None:
            continue
        current_seed_subfunction = int(request_context["seed_subfunction"])
        if bool(request_context["is_seed"]):
            pending_seed_requests[current_seed_subfunction] = payload
            if target_seed_subfunction is None:
                latest_seed_request = payload
            elif current_seed_subfunction == target_seed_subfunction:
                matched_seed_request = payload
            continue
        if not bool(request_context["is_key"]):
            continue
        paired_seed_subfunction = current_seed_subfunction
        seed_request = pending_seed_requests.get(paired_seed_subfunction)
        if seed_request is None:
            continue
        pairs[paired_seed_subfunction] = (seed_request, payload)
        if paired_seed_subfunction == target_seed_subfunction:
            matched_seed_request = seed_request
            matched_key_request = payload
        if target_seed_subfunction is None:
            latest_seed_request = seed_request
            latest_key_request = payload
            if not target_reached:
                latest_before_target_seed_request = seed_request
                latest_before_target_key_request = payload
            continue
    if target_seed_subfunction is not None:
        return matched_seed_request, matched_key_request
    for preferred_seed_subfunction in object_preferred_seed_subfunctions:
        if preferred_seed_subfunction in pairs:
            return pairs[preferred_seed_subfunction]
    if latest_before_target_seed_request is not None:
        return latest_before_target_seed_request, latest_before_target_key_request
    preferred_family = _preferred_security_family(feedback_context, request_data=request_data)
    if isinstance(preferred_family, dict):
        try:
            preferred_seed_subfunction = int(preferred_family.get("seed_subfunction", 0) or 0) & 0x7F
        except (TypeError, ValueError):
            preferred_seed_subfunction = 0
        if preferred_seed_subfunction > 0 and preferred_seed_subfunction in pairs:
            return pairs[preferred_seed_subfunction]
    return latest_seed_request, latest_key_request


def _seed_bootstrap_precondition_steps(
    *,
    protocol_type: str,
    seed: Message,
    ordered_seeds: list[Message],
    feedback_context: dict[str, Any] | None = None,
) -> list[bytes]:
    if protocol_type != "uds" or not isinstance(seed, Message) or not seed.data:
        return []
    target_data = bytes(seed.data)
    session_request: bytes | None = None
    routine_start_request: bytes | None = None
    target_seed_index = seed.meta.get("seed_index")
    target_sid = int(target_data[0])
    target_parsed = parse_uds_payload(target_data, direction="request")
    target_routine_id: int | None = None
    target_is_security_seed_request = False
    if target_sid == 0x31:
        try:
            target_routine_id = int(target_parsed.get("routine_id"))
        except (TypeError, ValueError):
            target_routine_id = None
    target_seed_subfunction: int | None = None
    if target_sid == 0x27:
        request_context = _uds_security_request_context(feedback_context, target_data)
        if request_context is not None:
            target_is_security_seed_request = bool(request_context["is_seed"])
            if not target_is_security_seed_request:
                target_seed_subfunction = int(request_context["seed_subfunction"])
    for item in ordered_seeds:
        payload = bytes(item.data)
        if not payload:
            continue
        if payload == target_data and item.meta.get("seed_index") == target_seed_index:
            continue
        if int(payload[0]) == 0x10 and len(payload) >= 2:
            session_request = payload
            continue
        if target_sid == 0x31 and int(payload[0]) == 0x31 and len(payload) >= 4:
            payload_parsed = parse_uds_payload(payload, direction="request")
            try:
                routine_id = int(payload_parsed.get("routine_id"))
                subfunction = int(payload_parsed.get("subfunction"))
            except (TypeError, ValueError):
                continue
            if target_routine_id is not None and routine_id == target_routine_id and subfunction == 0x01:
                routine_start_request = payload
    seed_request: bytes | None = None
    key_request: bytes | None = None
    if not target_is_security_seed_request:
        security_seed_subfunction = target_seed_subfunction if target_sid == 0x27 else None
        seed_request, key_request = _seed_bootstrap_security_pair(
            ordered_seeds=ordered_seeds,
            target_seed_subfunction=security_seed_subfunction,
            exclude_data=target_data,
            exclude_seed_index=target_seed_index,
            feedback_context=feedback_context,
            request_data=target_data,
        )
    if target_sid == 0x27:
        return _merge_precondition_steps(
            [session_request] if session_request is not None else [],
            [seed_request] if seed_request is not None else [],
        )
    if target_sid == 0x22:
        return _merge_precondition_steps(
            [session_request] if session_request is not None else [],
            [seed_request] if seed_request is not None else [],
            [key_request] if key_request is not None else [],
        )
    if target_sid == 0x2E:
        return _merge_precondition_steps(
            [session_request] if session_request is not None else [],
            [seed_request] if seed_request is not None else [],
            [key_request] if key_request is not None else [],
        )
    if target_sid == 0x31:
        current_subfunction = int(target_data[1]) & 0x7F if len(target_data) >= 2 else 0
        return _merge_precondition_steps(
            [session_request] if session_request is not None else [],
            [seed_request] if seed_request is not None else [],
            [key_request] if key_request is not None else [],
            [routine_start_request] if current_subfunction in {0x02, 0x03} and routine_start_request is not None else [],
        )
    return []


def _preferred_session_request(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> bytes | None:
    variant = _feedback_uds_variant(feedback_context)
    ordered: list[int] = []
    request_record = _runtime_request_record(feedback_context, bytes(request_data)) if request_data else None
    if isinstance(request_record, dict):
        for session_type in list(request_record.get("preferred_session_types") or []):
            normalized = int(session_type) & 0x7F
            if normalized <= 0 or normalized == 0x01 or normalized in ordered:
                continue
            ordered.append(normalized)
    object_state = _runtime_object_state(feedback_context, request_data)
    if isinstance(object_state, dict):
        for session_type in list(object_state.get("preferred_session_types") or []):
            normalized = int(session_type) & 0x7F
            if normalized <= 0 or normalized == 0x01 or normalized in ordered:
                continue
            ordered.append(normalized)
    preferred_sessions = _feedback_ints(feedback_context, "preferred_session_types")
    for session_type in preferred_sessions:
        normalized = int(session_type) & 0x7F
        if normalized <= 0 or normalized == 0x01 or normalized in ordered:
            continue
        ordered.append(normalized)
    for session_type in variant.privileged_sessions:
        normalized = int(session_type) & 0x7F
        if normalized <= 0 or normalized == 0x01 or normalized in ordered:
            continue
        ordered.append(normalized)
    if not ordered:
        return None
    return bytes((0x10, ordered[0] & 0x7F))


def _session_probe_request(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> bytes | None:
    variant = _feedback_uds_variant(feedback_context)
    active_session = _active_session_type(feedback_context)
    current_session = None
    if request_data and int(request_data[0]) == 0x10 and len(request_data) >= 2:
        current_session = int(request_data[1]) & 0x7F

    ordered: list[int] = []

    def add(value: int | None) -> None:
        if value is None:
            return
        normalized = int(value) & 0x7F
        if normalized <= 0 or normalized == 0x01 or normalized in ordered:
            return
        ordered.append(normalized)

    for session_type in _preferred_request_session_types(feedback_context, request_data):
        add(session_type)
    for session_type in _feedback_ints(feedback_context, "preferred_session_types"):
        add(session_type)
    for session_type in variant.privileged_sessions:
        add(session_type)
    add(0x03)
    add(0x02)
    add(0x04)
    add(0x05)

    for session_type in ordered:
        if current_session is not None and session_type == current_session:
            continue
        return bytes((0x10, session_type))
    return None


def _security_seed_request(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> bytes | None:
    seed_subfunction = _observed_security_seed_subfunction(
        feedback_context,
        request_data=request_data,
    )
    if seed_subfunction is None or int(seed_subfunction) <= 0:
        return None
    return bytes((0x27, int(seed_subfunction) & 0x7F))


def _security_seed_probe_request(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> bytes | None:
    current_subfunction = None
    if request_data and int(request_data[0]) == 0x27 and len(request_data) >= 2:
        current_subfunction = int(request_data[1]) & 0x7F

    ordered: list[int] = []

    def add(value: int | None) -> None:
        if value is None:
            return
        normalized = int(value) & 0x7F
        if normalized <= 0 or normalized in ordered:
            return
        ordered.append(normalized)

    for value in _preferred_request_security_seed_subfunctions(feedback_context, request_data):
        add(value)
    family = _recovery_security_family(feedback_context, request_data=request_data)
    if isinstance(family, dict):
        normalized_seed_subfunction = _int_or_none(family.get("seed_subfunction", 0) or 0)
        if normalized_seed_subfunction is not None:
            add(normalized_seed_subfunction)
    variant = _feedback_uds_variant(feedback_context)
    for value in variant.security_pairs:
        add(int(value))
    add(0x01)
    add(0x03)

    for value in ordered:
        if current_subfunction is not None and value == current_subfunction:
            continue
        return bytes((0x27, value))
    return None


def _security_key_request(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
) -> bytes | None:
    known_keys = _security_family_positive_keys(feedback_context, request_data=request_data)
    if not known_keys:
        return None
    key_subfunction = _observed_security_key_subfunction(
        feedback_context,
        request_data=request_data,
    )
    if key_subfunction is None or int(key_subfunction) <= 0:
        return None
    return bytes((0x27, key_subfunction & 0x7F)) + known_keys[0]


def _security_key_probe_request(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None = None,
    *,
    seed_response: bytes | None = None,
) -> bytes | None:
    current_subfunction = None
    if request_data and int(request_data[0]) == 0x27 and len(request_data) >= 2:
        current_subfunction = int(request_data[1]) & 0x7F
    seed_subfunction = _observed_security_seed_subfunction(feedback_context, request_data=request_data)

    ordered: list[int] = []

    def add(value: int | None) -> None:
        if value is None:
            return
        normalized = int(value) & 0x7F
        if normalized <= 0 or normalized in ordered:
            return
        ordered.append(normalized)

    if seed_subfunction is not None:
        add(_catalog_security_key_subfunction(feedback_context, seed_subfunction))
    family = _recovery_security_family(feedback_context, request_data=request_data)
    if isinstance(family, dict):
        normalized_key_subfunction = _int_or_none(family.get("key_subfunction", 0) or 0)
        if normalized_key_subfunction is not None:
            add(normalized_key_subfunction)
    variant = _feedback_uds_variant(feedback_context)
    if seed_subfunction is not None:
        add(variant.key_subfunction(seed_subfunction))
    add(0x02)
    add(0x04)

    payload = b""
    if isinstance(seed_response, (bytes, bytearray)) and len(seed_response) > 2 and int(seed_response[0]) == 0x67:
        payload = bytes(seed_response[2:])
    elif request_data and len(request_data) > 2:
        payload = bytes(request_data[2:])
    if not payload:
        payload = b"\x00\x00"

    for value in ordered:
        if current_subfunction is not None and value == current_subfunction:
            continue
        return bytes((0x27, value)) + payload
    return None


def _uds_security_request_context(
    feedback_context: dict[str, Any] | None,
    request_data: bytes | None,
    *,
    nrc: int | None = None,
) -> dict[str, Any] | None:
    if not request_data or int(request_data[0]) != 0x27 or len(request_data) < 2:
        return None
    subfunction = int(request_data[1]) & 0x7F
    catalog_seed_subfunction = _catalog_security_seed_subfunction(feedback_context, subfunction)
    if catalog_seed_subfunction is not None and int(catalog_seed_subfunction) > 0:
        is_seed = int(catalog_seed_subfunction) == subfunction
    else:
        is_seed = (subfunction % 2) == 1
    if is_seed:
        seed_subfunction = subfunction
        key_subfunction = _catalog_security_key_subfunction(feedback_context, seed_subfunction) or 0
    else:
        seed_subfunction = _catalog_security_seed_subfunction(feedback_context, subfunction) or 0
        if seed_subfunction <= 0 and (subfunction % 2) == 0 and subfunction > 0:
            seed_subfunction = (subfunction - 1) & 0x7F
        if seed_subfunction <= 0:
            observed_seed_subfunction = _observed_security_seed_subfunction(
                feedback_context,
                request_data=request_data,
            )
            if observed_seed_subfunction is not None and int(observed_seed_subfunction) > 0:
                seed_subfunction = int(observed_seed_subfunction) & 0x7F
        key_subfunction = subfunction
    return {
        "subfunction": subfunction,
        "seed_subfunction": seed_subfunction,
        "key_subfunction": key_subfunction,
        "is_seed": is_seed,
        "is_key": not is_seed,
        "family_exhausted": _security_family_exhausted(feedback_context, request_data),
        "security_stage": _resolved_security_stage(feedback_context, nrc=nrc),
    }


def _template_followup_candidate(
    *,
    protocol_type: str,
    reference_data: bytes,
    protocol_template: dict[str, Any] | None,
) -> bytes | None:
    if protocol_type != "uds" or not reference_data or not isinstance(protocol_template, dict):
        return None
    current_group, _ = _uds_request_keys(reference_data)
    if not current_group:
        return None

    candidates: list[tuple[float, bytes]] = []

    def _collect_next_steps(steps: list[dict[str, Any]], count: int) -> None:
        for index, step in enumerate(steps[:-1]):
            if not isinstance(step, dict):
                continue
            if str(step.get("group_key") or "") != current_group:
                continue
            next_step = steps[index + 1]
            if not isinstance(next_step, dict):
                continue
            sample_hex = str(next_step.get("sample_hex") or "").strip()
            if not sample_hex:
                continue
            try:
                payload = bytes.fromhex(sample_hex)
            except ValueError:
                continue
            distance_score = 1.0 / float(index + 1)
            candidates.append((float(count) + distance_score, payload))

    for precondition in protocol_template.get("preconditions", []):
        if not isinstance(precondition, dict):
            continue
        steps: list[dict[str, Any]] = []
        history_steps = precondition.get("history_steps")
        if isinstance(history_steps, list):
            steps.extend(item for item in history_steps if isinstance(item, dict))
        target_step = precondition.get("target_step")
        if isinstance(target_step, dict):
            steps.append(target_step)
        _collect_next_steps(steps, int(precondition.get("count", 0) or 0))

    for sequence_template in protocol_template.get("sequence_templates", []):
        if not isinstance(sequence_template, dict):
            continue
        raw_steps = sequence_template.get("steps")
        if not isinstance(raw_steps, list):
            continue
        request_steps = [
            item for item in raw_steps
            if isinstance(item, dict) and str(item.get("role") or "request").strip().lower() == "request"
        ]
        _collect_next_steps(request_steps, int(sequence_template.get("count", 0) or 0))

    for hint in protocol_template.get("transition_hints", []):
        if not isinstance(hint, dict):
            continue
        from_step = hint.get("from_step")
        to_step = hint.get("to_step")
        if not isinstance(from_step, dict) or not isinstance(to_step, dict):
            continue
        _collect_next_steps([from_step, to_step], int(hint.get("count", 0) or 0))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _security_family_followup_candidate(
    *,
    protocol_type: str,
    reference_data: bytes,
    feedback_context: dict[str, Any] | None,
    seed_catalog: dict[str, Any] | None,
) -> bytes | None:
    if protocol_type != "uds" or not reference_data or not isinstance(seed_catalog, dict):
        return None
    request_context = _uds_security_request_context(feedback_context, reference_data)
    if request_context is None:
        return None
    if not bool(request_context["is_seed"]) or bool(request_context["family_exhausted"]):
        return None
    _, family_key = _uds_request_keys(reference_data)
    if not family_key:
        return None
    family_items = seed_catalog.get("by_family", {}).get(family_key) or []
    ranked: list[tuple[int, bytes]] = []
    for item in family_items:
        if not isinstance(item, Message):
            continue
        payload = bytes(item.data)
        candidate_context = _uds_security_request_context(feedback_context, payload)
        if candidate_context is None or not bool(candidate_context["is_key"]):
            continue
        same_family = int(candidate_context["seed_subfunction"]) == int(request_context["seed_subfunction"])
        closeness = 1 if same_family and int(candidate_context["subfunction"]) == int(request_context["key_subfunction"]) else 0
        ranked.append((closeness, payload))
    if not ranked:
        return None
    ranked.sort(key=lambda item: (item[0], len(item[1])), reverse=True)
    return ranked[0][1]


def _stateful_followup_candidate(
    *,
    protocol_type: str,
    reference_data: bytes,
    feedback_context: dict[str, Any] | None,
) -> bytes | None:
    if protocol_type != "uds" or not reference_data:
        return None
    sid = int(reference_data[0])
    if not isinstance(feedback_context, dict):
        return None
    if sid == 0x27:
        request_context = _uds_security_request_context(feedback_context, reference_data)
        if request_context is None or bool(request_context["family_exhausted"]):
            return None
        security_stage = request_context["security_stage"]
        if security_stage_is_locked_out(security_stage):
            return None
        if bool(request_context["is_seed"]) and security_stage_prefers_key(security_stage):
            key_request = _security_key_request(feedback_context, request_data=reference_data)
            if key_request is not None:
                return key_request
        if bool(request_context["is_seed"]):
            return None
        if security_stage_requires_seed_request(security_stage):
            return _security_seed_request(feedback_context, request_data=reference_data)
        return None
    if sid == 0x2E and len(reference_data) >= 3:
        request_record = _runtime_request_record(feedback_context, reference_data)
        if not isinstance(request_record, dict):
            return None
        if int(request_record.get("positive_count", 0) or 0) <= 0:
            return None
        write_value = bytes(reference_data[3:]) if len(reference_data) > 3 else b""
        readback_values = _runtime_object_readback_values(feedback_context, reference_data)
        for readback_value in readback_values:
            if readback_value == write_value:
                return None
        if not write_value and readback_values:
            return None
        return bytes((0x22, int(reference_data[1]), int(reference_data[2])))
    if sid != 0x31 or len(reference_data) < 4:
        return None
    running_hint = _routine_running_hint(feedback_context, reference_data)
    current_subfunction = int(reference_data[1]) & 0x7F
    positive_subfunctions = _routine_followup_subfunctions(feedback_context, reference_data)
    routine_hi = int(reference_data[2])
    routine_lo = int(reference_data[3])
    if current_subfunction == 0x02:
        return None
    if current_subfunction == 0x01:
        if 0x03 in positive_subfunctions:
            return bytes((0x31, 0x03, routine_hi, routine_lo))
        if 0x02 in positive_subfunctions:
            return bytes((0x31, 0x02, routine_hi, routine_lo))
        if running_hint is True:
            return bytes((0x31, 0x03, routine_hi, routine_lo))
        return None
    if current_subfunction == 0x03 and (0x02 in positive_subfunctions or running_hint is True):
        return bytes((0x31, 0x02, routine_hi, routine_lo))
    return None


def _runtime_followup_plan(
    *,
    protocol_type: str,
    seed: Message,
    followup_bytes: bytes,
    feedback_context: dict[str, Any] | None,
    base_sequence_plan: dict[str, Any] | None = None,
    source: str = "runtime_followup",
) -> dict[str, Any] | None:
    if not _uds_followup_pair_allowed(bytes(seed.data), bytes(followup_bytes), feedback_context=feedback_context):
        return None
    precondition_steps = _runtime_followup_precondition_steps(
        protocol_type=protocol_type,
        seed_data=bytes(seed.data),
        followup_bytes=bytes(followup_bytes),
        feedback_context=feedback_context,
    )
    if not precondition_steps:
        return None
    return _runtime_precondition_plan(
        protocol_type=protocol_type,
        target_bytes=followup_bytes,
        precondition_steps=precondition_steps,
        base_sequence_plan=base_sequence_plan,
        source=source,
    )


def _runtime_followup_precondition_steps(
    *,
    protocol_type: str,
    seed_data: bytes,
    followup_bytes: bytes,
    feedback_context: dict[str, Any] | None,
) -> list[bytes]:
    if not seed_data:
        return []
    if protocol_type != "uds":
        return [bytes(seed_data)]

    source_data = bytes(seed_data)
    target_data = bytes(followup_bytes)
    source_context = _uds_security_request_context(feedback_context, source_data)
    target_context = _uds_security_request_context(feedback_context, target_data)

    if (
        source_context is not None
        and target_context is not None
        and bool(source_context["is_seed"])
        and bool(target_context["is_key"])
        and int(source_context["seed_subfunction"]) == int(target_context["seed_subfunction"])
    ):
        if _exact_request_has_known_preconditions(feedback_context, target_data):
            return []
        canonical_seed_request = _security_seed_request(feedback_context, request_data=target_data)
        return _normalize_runtime_precondition_steps(
            feedback_context,
            request_data=target_data,
            precondition_steps=_merge_precondition_steps(
                _dynamic_precondition_steps_for_request(
                    protocol_type=protocol_type,
                    request_data=source_data,
                    feedback_context=feedback_context,
                ),
                _dynamic_precondition_steps_for_request(
                    protocol_type=protocol_type,
                    request_data=canonical_seed_request,
                    feedback_context=feedback_context,
                ) if canonical_seed_request is not None else [],
                [canonical_seed_request] if canonical_seed_request is not None else [],
            ),
        )

    source_sid = int(source_data[0]) if source_data else 0
    precondition_steps = [source_data]
    if (source_context is not None and bool(source_context["is_key"])) or source_sid in OBJECT_TRACKED_SIDS:
        precondition_steps = _merge_precondition_steps(
            _dynamic_precondition_steps_for_request(
                protocol_type=protocol_type,
                request_data=source_data,
                feedback_context=feedback_context,
            ),
            [source_data],
        )
    return _normalize_runtime_precondition_steps(
        feedback_context,
        request_data=target_data,
        precondition_steps=precondition_steps,
    )


def _uds_followup_pair_allowed(
    source_data: bytes,
    target_data: bytes,
    *,
    feedback_context: dict[str, Any] | None,
) -> bool:
    if not source_data or not target_data:
        return False
    source_sid = int(source_data[0])
    target_sid = int(target_data[0])
    if source_sid == 0x10:
        return target_sid in {0x10, 0x22, 0x27, 0x2E, 0x31, 0x3E}
    if source_sid == 0x27:
        source_context = _uds_security_request_context(feedback_context, source_data)
        if source_context is None:
            return False
        if bool(source_context["is_seed"]):
            target_context = _uds_security_request_context(feedback_context, target_data)
            return bool(
                target_context is not None
                and bool(target_context["is_key"])
                and int(target_context["seed_subfunction"]) == int(source_context["seed_subfunction"])
            )
        return target_sid in OBJECT_TRACKED_SIDS
    if source_sid == 0x2E and len(source_data) >= 3 and len(target_data) >= 3:
        return target_sid == 0x22 and bytes(source_data[1:3]) == bytes(target_data[1:3])
    if source_sid == 0x31 and len(source_data) >= 4 and len(target_data) >= 4:
        if bytes(source_data[2:4]) != bytes(target_data[2:4]):
            return False
        source_subfunction = int(source_data[1]) & 0x7F
        target_subfunction = int(target_data[1]) & 0x7F
        if source_subfunction == 0x01:
            return target_subfunction in {0x02, 0x03}
        if source_subfunction == 0x03:
            return target_subfunction == 0x02
    return False


def _runtime_precondition_plan(
    *,
    protocol_type: str,
    target_bytes: bytes,
    precondition_steps: list[bytes],
    base_sequence_plan: dict[str, Any] | None = None,
    source: str = "runtime_preconditions",
) -> dict[str, Any] | None:
    if protocol_type != "uds" or not target_bytes:
        return None
    target_hex = bytes(target_bytes).hex()
    desired_step_keys: set[tuple[str, str]] = set()
    for payload in precondition_steps:
        source_group, _ = _uds_request_keys(payload)
        if not source_group:
            continue
        mutation_hex = bytes(payload).hex()
        if mutation_hex == target_hex:
            continue
        desired_step_keys.add((source_group, mutation_hex))
    steps: list[dict[str, Any]] = []
    history: list[str] = []
    seen_steps: set[tuple[str, str]] = set()
    if isinstance(base_sequence_plan, dict):
        plan_steps = base_sequence_plan.get("steps")
        if isinstance(plan_steps, list):
            for step in plan_steps:
                if not isinstance(step, dict):
                    continue
                copied = {
                    "index": int(step.get("index", len(steps))),
                    "group_key": str(step.get("group_key") or "unknown"),
                    "sample_hex": str(step.get("sample_hex") or ""),
                    "mutation_hex": str(step.get("mutation_hex") or step.get("sample_hex") or ""),
                    "seed_meta_overrides": dict(step.get("seed_meta_overrides") or {}),
                }
                step_key = (copied["group_key"], copied["mutation_hex"])
                if step_key in desired_step_keys:
                    continue
                if copied["mutation_hex"] and copied["mutation_hex"] != target_hex:
                    steps.append(copied)
                    history.append(copied["group_key"])
                    seen_steps.add(step_key)

    for payload in precondition_steps:
        source_group, _ = _uds_request_keys(payload)
        if not source_group:
            continue
        mutation_hex = bytes(payload).hex()
        if mutation_hex == target_hex:
            continue
        step_key = (source_group, mutation_hex)
        if step_key in seen_steps:
            continue
        source_step = {
            "index": len(steps),
            "group_key": source_group,
            "sample_hex": mutation_hex,
            "mutation_hex": mutation_hex,
            "seed_meta_overrides": {},
        }
        steps.append(source_step)
        history.append(source_group)
        seen_steps.add(step_key)

    target_group, _ = _uds_request_keys(target_bytes)
    if not target_group or not steps:
        return None
    return {
        "source": source,
        "target_group": target_group,
        "target_hex": target_hex,
        "selected_count": len(steps),
        "history": history,
        "steps": steps,
    }


def _runtime_followup_sequence_plan(
    *,
    protocol_type: str,
    seed: Message,
    followup_bytes: bytes,
    feedback_context: dict[str, Any] | None,
    base_sequence_plan: dict[str, Any] | None = None,
    source: str = "runtime_followup",
    explicit_preconditions: list[bytes] | None = None,
) -> dict[str, Any] | None:
    normalized_source = str(source or "runtime_followup")
    if normalized_source == "runtime_object_probe":
        return _runtime_precondition_plan(
            protocol_type=protocol_type,
            target_bytes=followup_bytes,
            precondition_steps=_merge_precondition_steps(list(explicit_preconditions or [])),
            base_sequence_plan=None,
            source=normalized_source,
        )
    return _runtime_followup_plan(
        protocol_type=protocol_type,
        seed=seed,
        followup_bytes=followup_bytes,
        feedback_context=feedback_context,
        base_sequence_plan=base_sequence_plan,
        source=normalized_source,
    )


def _sequence_plan_structure_signature(sequence_plan: dict[str, Any] | None) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    if not isinstance(sequence_plan, dict):
        return None
    target_hex = str(sequence_plan.get("target_hex") or "").strip().lower()
    steps = sequence_plan.get("steps")
    if not target_hex or not isinstance(steps, list):
        return None
    normalized_steps: list[tuple[str, str]] = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        group_key = str(step.get("group_key") or "").strip()
        mutation_hex = str(step.get("mutation_hex") or step.get("sample_hex") or "").strip().lower()
        if not group_key or not mutation_hex:
            continue
        normalized_steps.append((group_key, mutation_hex))
    return target_hex, tuple(normalized_steps)


def _sequence_plan_covers_preconditions(
    sequence_plan: dict[str, Any] | None,
    *,
    target_bytes: bytes,
    precondition_steps: list[bytes],
) -> bool:
    signature = _sequence_plan_structure_signature(sequence_plan)
    if signature is None:
        return False
    target_hex, step_pairs = signature
    if target_hex != bytes(target_bytes).hex():
        return False
    covered = set(step_pairs)
    for payload in precondition_steps:
        source_group, _ = _uds_request_keys(payload)
        if not source_group:
            continue
        if (source_group, bytes(payload).hex()) not in covered:
            return False
    return True


def _sequence_plan_precondition_steps(sequence_plan: dict[str, Any] | None) -> list[bytes]:
    if not isinstance(sequence_plan, dict):
        return []
    steps = sequence_plan.get("steps")
    if not isinstance(steps, list):
        return []
    result: list[bytes] = []
    seen: set[bytes] = set()
    for step in steps:
        if not isinstance(step, dict):
            continue
        mutation_hex = str(step.get("mutation_hex") or step.get("sample_hex") or "").strip().lower()
        if not mutation_hex:
            continue
        try:
            payload = bytes.fromhex(mutation_hex)
        except ValueError:
            continue
        if not payload or payload in seen:
            continue
        seen.add(payload)
        result.append(payload)
    return result


def _sequence_case_precondition_steps(sequence_case: dict[str, Any] | None) -> list[bytes]:
    if not isinstance(sequence_case, dict):
        return []
    steps = sequence_case.get("steps")
    if not isinstance(steps, list):
        return []
    try:
        target_index = int(sequence_case.get("target_index", len(steps) - 1))
    except (TypeError, ValueError):
        return []
    if target_index <= 0:
        return []
    result: list[bytes] = []
    seen: set[bytes] = set()
    for step in steps[:target_index]:
        if not isinstance(step, dict):
            continue
        mutation_hex = str(step.get("mutation_hex") or step.get("payload_hex") or step.get("sample_hex") or "").strip().lower()
        if not mutation_hex:
            continue
        try:
            payload = bytes.fromhex(mutation_hex)
        except ValueError:
            continue
        if not payload or payload in seen:
            continue
        seen.add(payload)
        result.append(payload)
    return result


def _sequence_case_has_effect(sequence_case: dict[str, Any] | None) -> bool:
    if not isinstance(sequence_case, dict):
        return False
    steps = sequence_case.get("steps")
    if not isinstance(steps, list):
        return False
    for step in steps:
        if not isinstance(step, dict):
            continue
        payload_hex = str(step.get("payload_hex") or step.get("sample_hex") or "").strip().lower()
        mutation_hex = str(step.get("mutation_hex") or payload_hex).strip().lower()
        if payload_hex and mutation_hex and payload_hex != mutation_hex:
            return True
    return False


def _precondition_step_matches(
    feedback_context: dict[str, Any] | None,
    *,
    required_payload: bytes,
    planned_payload: bytes,
) -> bool:
    required_context = _uds_security_request_context(feedback_context, required_payload)
    planned_context = _uds_security_request_context(feedback_context, planned_payload)
    if required_context is not None and planned_context is not None:
        if bool(required_context["is_seed"]) != bool(planned_context["is_seed"]):
            return False
        if bool(required_context["is_key"]) != bool(planned_context["is_key"]):
            return False
        if bool(required_context["is_seed"]) and bool(planned_context["is_seed"]):
            return int(required_context["seed_subfunction"]) == int(planned_context["seed_subfunction"])
        if bool(required_context["is_key"]) and bool(planned_context["is_key"]):
            required_family = int(required_context["seed_subfunction"])
            planned_family = int(planned_context["seed_subfunction"])
            if required_family > 0 and planned_family > 0:
                return required_family == planned_family

    required_group, _ = _uds_request_keys(required_payload)
    planned_group, _ = _uds_request_keys(planned_payload)
    if required_group and required_group == planned_group:
        return True
    return required_payload == planned_payload


def _planned_steps_runtime_viable(
    *,
    protocol_type: str,
    feedback_context: dict[str, Any] | None,
    target_data: bytes,
    planned_steps: list[bytes],
) -> bool:
    if protocol_type != "uds" or not target_data:
        return True

    required_steps = _dynamic_precondition_steps_for_request(
        protocol_type=protocol_type,
        request_data=bytes(target_data),
        feedback_context=feedback_context,
    )
    if required_steps:
        if not planned_steps:
            return False
        for required_payload in required_steps:
            if not any(
                _precondition_step_matches(
                    feedback_context,
                    required_payload=required_payload,
                    planned_payload=planned_payload,
                )
                for planned_payload in planned_steps
            ):
                return False

    request_context = _uds_security_request_context(feedback_context, target_data)
    if request_context is not None and bool(request_context["is_key"]):
        return True
    if not _request_needs_security_recovery(feedback_context, target_data):
        return True
    if not planned_steps:
        return False

    preferred_families = _preferred_request_security_seed_subfunctions(feedback_context, target_data)
    for payload in planned_steps:
        planned_context = _uds_security_request_context(feedback_context, payload)
        if planned_context is None or not bool(planned_context["is_key"]):
            continue
        planned_family = int(planned_context["seed_subfunction"])
        if not preferred_families or planned_family in preferred_families:
            return True
    return False


def _sequence_case_runtime_viable(
    *,
    protocol_type: str,
    feedback_context: dict[str, Any] | None,
    target_data: bytes,
    sequence_case: dict[str, Any] | None,
) -> bool:
    if protocol_type != "uds" or not target_data or not isinstance(sequence_case, dict):
        return True

    source = str(sequence_case.get("source") or "").strip()
    expected_group = str(sequence_case.get("target_group") or "").strip()
    actual_group, _ = _uds_request_keys(target_data)
    if source in {"sequence_template", "transition_hint"} and expected_group and actual_group and actual_group != expected_group:
        return False

    planned_steps = _sequence_case_precondition_steps(sequence_case)
    return _planned_steps_runtime_viable(
        protocol_type=protocol_type,
        feedback_context=feedback_context,
        target_data=target_data,
        planned_steps=planned_steps,
    )


def _sequence_plan_repeats_known_success(
    feedback_context: dict[str, Any] | None,
    *,
    target_data: bytes,
    sequence_plan: dict[str, Any] | None,
) -> bool:
    if not isinstance(target_data, (bytes, bytearray)) or not target_data or not isinstance(sequence_plan, dict):
        return False
    if _request_needs_session_recovery(feedback_context, target_data):
        return False
    if _request_needs_security_recovery(feedback_context, target_data):
        return False
    known_chain = _runtime_request_precondition_chain(feedback_context, target_data)
    planned_chain = _sequence_plan_precondition_steps(sequence_plan)
    if not known_chain or not planned_chain:
        return False
    return [item.hex() for item in known_chain] == [item.hex() for item in planned_chain]


def _sequence_plan_repeats_terminal_negative(
    feedback_context: dict[str, Any] | None,
    *,
    target_data: bytes,
    sequence_plan: dict[str, Any] | None,
) -> bool:
    if not isinstance(target_data, (bytes, bytearray)) or not target_data or not isinstance(sequence_plan, dict):
        return False
    request_record = _runtime_request_record(feedback_context, bytes(target_data))
    if not isinstance(request_record, dict):
        return False
    if int(request_record.get("positive_count", 0) or 0) > 0:
        return False
    if int(request_record.get("negative_count", 0) or 0) <= 0:
        return False
    known_chain = _dynamic_precondition_steps_for_request(
        protocol_type="uds",
        request_data=bytes(target_data),
        feedback_context=feedback_context,
    )
    planned_chain = _sequence_plan_precondition_steps(sequence_plan)
    if not known_chain or not planned_chain:
        return False
    chain_matches = [item.hex() for item in known_chain] == [item.hex() for item in planned_chain]
    if not chain_matches:
        return False
    if (
        int(request_record.get("blocked_by_session", 0) or 0) > 0
        or int(request_record.get("blocked_by_security", 0) or 0) > 0
        or int(request_record.get("sequence_errors", 0) or 0) > 0
        or int(request_record.get("conditions_blocked", 0) or 0) > 0
    ):
        return int(request_record.get("negative_count", 0) or 0) > 1
    return True


def _runtime_recovery_candidate(
    *,
    protocol_type: str,
    seed: Message,
    target_bytes: bytes,
    feedback_context: dict[str, Any] | None,
    history: list[str],
    details: list[dict[str, Any]],
    precondition_steps: list[bytes],
    base_sequence_plan: dict[str, Any] | None,
    plan_strategy: str,
    bootstrap_strategy: str,
) -> CandidateSelection | None:
    if not precondition_steps:
        return None
    if not _security_key_has_matching_seed_precondition(feedback_context, target_bytes, precondition_steps):
        return None
    if _sequence_plan_covers_preconditions(
        base_sequence_plan,
        target_bytes=target_bytes,
        precondition_steps=precondition_steps,
    ):
        return None
    plan = _runtime_precondition_plan(
        protocol_type=protocol_type,
        target_bytes=target_bytes,
        precondition_steps=precondition_steps,
        base_sequence_plan=None,
        source="runtime_recovery",
    )
    if plan is not None:
        details[0]["strategy"] = plan_strategy
        return _selected_candidate(
            seed=seed,
            data=target_bytes,
            history=history,
            details=details,
            sequence_plan=plan,
        )
    first_step = precondition_steps[0]
    if first_step != bytes(target_bytes):
        details[0]["strategy"] = bootstrap_strategy
        return _selected_candidate(
            seed=seed,
            data=first_step,
            history=history,
            details=details,
        )
    return None


def _uds_catalog_followup_bytes(
    *,
    protocol_type: str,
    tx_data: bytes,
    rx_data: bytes | None,
    feedback_context: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> bytes | None:
    if protocol_type != "uds" or not tx_data or not isinstance(rx_data, (bytes, bytearray)):
        return None
    tx_parsed = parse_uds_payload(bytes(tx_data), direction="request")
    rx_parsed = parse_uds_payload(bytes(rx_data))
    if str(tx_parsed.get("kind") or "") != "request":
        return None
    if str(rx_parsed.get("kind") or "") != "positive_response":
        return None

    sid = int(tx_parsed.get("request_sid", tx_parsed.get("sid", 0)) or 0)
    if sid == 0x10:
        variant = _feedback_uds_variant(feedback_context)
        session_type = tx_parsed.get("session_type")
        try:
            normalized_session = int(session_type) if session_type is not None else None
        except (TypeError, ValueError):
            normalized_session = None
        if variant.is_privileged_session(normalized_session):
            security_blocked = _feedback_request_candidates(feedback_context, "security_blocked_requests")
            if security_blocked and _feedback_security_retry_allowed(feedback_context):
                blocked_request = _best_feedback_request_candidate(
                    feedback_context,
                    request_runtime_stats,
                    current_case_id=current_case_id,
                    candidate_keys=["security_blocked_requests"],
                )
                return _security_seed_request(feedback_context, request_data=blocked_request)
            session_blocked = _best_feedback_request_candidate(
                feedback_context,
                request_runtime_stats,
                current_case_id=current_case_id,
                candidate_keys=["session_blocked_requests"],
            )
            if session_blocked is not None:
                return session_blocked
        return None

    if sid == 0x27:
        request_context = _uds_security_request_context(feedback_context, tx_data)
        if request_context is not None and bool(request_context["is_key"]):
            best_request = _best_feedback_request_candidate(
                feedback_context,
                request_runtime_stats,
                current_case_id=current_case_id,
                candidate_keys=[
                    "security_blocked_requests",
                    "conditional_object_requests",
                    "successful_object_requests",
                    "session_blocked_requests",
                ],
                excluded_payloads={bytes(tx_data)},
            )
            if best_request is not None:
                return best_request
            for key in (
                "security_blocked_requests",
                "conditional_object_requests",
                "successful_object_requests",
                "session_blocked_requests",
            ):
                requests = _feedback_request_candidates(feedback_context, key)
                for request in requests:
                    if request != bytes(tx_data):
                        return request
    return None


def _observed_did_values(feedback_context: dict[str, Any] | None) -> list[int]:
    observed: set[int] = set()
    for item in _feedback_ints(feedback_context, "positive_read_dids"):
        observed.add(int(item) & 0xFFFF)
    if isinstance(feedback_context, dict):
        catalog = feedback_context.get("runtime_object_catalog")
        if isinstance(catalog, list):
            for entry in catalog:
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("kind") or "") != "did":
                    continue
                requests = entry.get("requests")
                if not isinstance(requests, list):
                    continue
                has_positive_read = False
                for request in requests:
                    if not isinstance(request, dict):
                        continue
                    if int(request.get("sid", 0) or 0) != 0x22:
                        continue
                    if int(request.get("positive_count", 0) or 0) <= 0:
                        continue
                    has_positive_read = True
                    break
                if not has_positive_read:
                    continue
                try:
                    observed.add(int(entry.get("object_id", -1)) & 0xFFFF)
                except (TypeError, ValueError):
                    continue
    return sorted(observed)


def _did_probe_candidate_tiers(
    object_id: int,
    feedback_context: dict[str, Any] | None = None,
) -> list[list[int]]:
    base_id = int(object_id) & 0xFFFF
    observed = _observed_did_values(feedback_context)
    if base_id == 0 or not observed:
        return []
    tiers: list[list[int]] = []
    seen: set[int] = set()
    for delta in (1, 2):
        tier: list[int] = []
        for item in (base_id - delta, base_id + delta):
            value = int(item) & 0xFFFF
            if value == 0 or value == base_id or value in seen:
                continue
            seen.add(value)
            tier.append(value)
        if tier:
            tiers.append(tier)
    return tiers


def _observed_routine_values(feedback_context: dict[str, Any] | None) -> list[int]:
    observed: set[int] = set()
    for item in _feedback_ints(feedback_context, "positive_routine_ids"):
        observed.add(int(item) & 0xFFFF)
    if isinstance(feedback_context, dict):
        catalog = feedback_context.get("runtime_object_catalog")
        if isinstance(catalog, list):
            for entry in catalog:
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("kind") or "") != "routine":
                    continue
                requests = entry.get("requests")
                if not isinstance(requests, list):
                    continue
                has_positive_start = False
                for request in requests:
                    if not isinstance(request, dict):
                        continue
                    if int(request.get("sid", 0) or 0) != 0x31:
                        continue
                    if int(request.get("positive_count", 0) or 0) <= 0:
                        continue
                    request_hex = str(request.get("request_hex") or "").strip()
                    if not request_hex:
                        continue
                    try:
                        payload = bytes.fromhex(request_hex)
                    except ValueError:
                        continue
                    if len(payload) < 4 or int(payload[0]) != 0x31 or (int(payload[1]) & 0x7F) != 0x01:
                        continue
                    has_positive_start = True
                    break
                if not has_positive_start:
                    continue
                try:
                    observed.add(int(entry.get("object_id", -1)) & 0xFFFF)
                except (TypeError, ValueError):
                    continue
    return sorted(observed)


def _routine_probe_candidate_tiers(
    object_id: int,
    feedback_context: dict[str, Any] | None = None,
) -> list[list[int]]:
    base_id = int(object_id) & 0xFFFF
    observed = _observed_routine_values(feedback_context)
    if base_id == 0 or not observed:
        return []
    tiers: list[list[int]] = []
    seen: set[int] = set()
    for delta in (1, 2):
        tier: list[int] = []
        for item in (base_id - delta, base_id + delta):
            value = int(item) & 0xFFFF
            if value == 0 or value == base_id or value in seen:
                continue
            seen.add(value)
            tier.append(value)
        if tier:
            tiers.append(tier)
    return tiers


def _runtime_object_successful_request_payloads(entry: dict[str, Any] | None) -> list[bytes]:
    if not isinstance(entry, dict):
        return []
    requests = entry.get("requests")
    if not isinstance(requests, list):
        return []
    payloads: list[bytes] = []
    seen: set[bytes] = set()
    for request in requests:
        if not isinstance(request, dict):
            continue
        if int(request.get("positive_count", 0) or 0) <= 0:
            continue
        successful_request_hexes = request.get("successful_request_hexes")
        if isinstance(successful_request_hexes, list):
            for item in successful_request_hexes:
                try:
                    payload = bytes.fromhex(str(item))
                except ValueError:
                    continue
                if not payload or payload in seen:
                    continue
                seen.add(payload)
                payloads.append(payload)
            continue
        request_hex = str(request.get("request_hex") or "").strip()
        if not request_hex:
            continue
        try:
            payload = bytes.fromhex(request_hex)
        except ValueError:
            continue
        if not payload or payload in seen:
            continue
        seen.add(payload)
        payloads.append(payload)
    return payloads


def _routine_entry_probe_options(entry: dict[str, Any] | None) -> list[bytes]:
    options: list[bytes] = []
    seen: set[bytes] = set()
    for payload in _runtime_object_successful_request_payloads(entry):
        if len(payload) < 4 or int(payload[0]) != 0x31 or (int(payload[1]) & 0x7F) != 0x01:
            continue
        option = bytes(payload[4:]) if len(payload) > 4 else b""
        if option in seen:
            continue
        seen.add(option)
        options.append(option)
    return options


def _runtime_object_probe_candidate(
    *,
    protocol_type: str,
    reference_data: bytes | None,
    feedback_context: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> tuple[bytes, list[bytes]] | None:
    if protocol_type != "uds" or not isinstance(feedback_context, dict):
        return None
    reference_request = bytes(reference_data or b"")
    catalog = feedback_context.get("runtime_object_catalog")
    if not isinstance(catalog, list):
        return None
    candidates: list[tuple[float, bytes, list[bytes]]] = []

    def collect_did_tier(
        *,
        base_entry: dict[str, Any],
        precondition_chain: list[bytes],
        reference_request: bytes,
        feedback_context: dict[str, Any],
        request_runtime_stats: dict[str, dict[str, Any]],
        current_case_id: int,
    ) -> list[tuple[float, bytes, list[bytes]]]:
        try:
            object_id = int(base_entry.get("object_id", -1))
        except (TypeError, ValueError):
            return []
        for tier in _did_probe_candidate_tiers(object_id, feedback_context):
            tier_candidates: list[tuple[float, bytes, list[bytes]]] = []
            for candidate_did in tier:
                payload = bytes((0x22, (candidate_did >> 8) & 0xFF, candidate_did & 0xFF))
                if reference_request and payload == reference_request:
                    continue
                request_record = _runtime_request_record(feedback_context, payload)
                if isinstance(request_record, dict) and int(request_record.get("positive_count", 0) or 0) > 0:
                    continue
                if isinstance(request_record, dict):
                    negative_count = int(request_record.get("negative_count", 0) or 0)
                    blocked_by_session = int(request_record.get("blocked_by_session", 0) or 0)
                    blocked_by_security = int(request_record.get("blocked_by_security", 0) or 0)
                    sequence_errors = int(request_record.get("sequence_errors", 0) or 0)
                    conditions_blocked = int(request_record.get("conditions_blocked", 0) or 0)
                    if (
                        negative_count > 0
                        and blocked_by_session <= 0
                        and blocked_by_security <= 0
                        and sequence_errors <= 0
                        and conditions_blocked <= 0
                    ):
                        continue
                score = _runtime_request_priority(
                    feedback_context,
                    request_runtime_stats,
                    data=payload,
                    current_case_id=current_case_id,
                )
                if score <= -1000.0:
                    continue
                tier_candidates.append((score, payload, precondition_chain))
            if tier_candidates:
                return tier_candidates
        return []

    def collect_routine_tier(
        *,
        base_entry: dict[str, Any],
        precondition_chain: list[bytes],
        reference_request: bytes,
        feedback_context: dict[str, Any],
        request_runtime_stats: dict[str, dict[str, Any]],
        current_case_id: int,
    ) -> list[tuple[float, bytes, list[bytes]]]:
        try:
            object_id = int(base_entry.get("object_id", -1))
        except (TypeError, ValueError):
            return []
        options = _routine_entry_probe_options(base_entry) or [b""]
        for tier in _routine_probe_candidate_tiers(object_id, feedback_context):
            tier_candidates: list[tuple[float, bytes, list[bytes]]] = []
            for candidate_routine in tier:
                for option in options[:2]:
                    payload = bytes((0x31, 0x01, (candidate_routine >> 8) & 0xFF, candidate_routine & 0xFF)) + option
                    if reference_request and payload == reference_request:
                        continue
                    request_record = _runtime_request_record(feedback_context, payload)
                    if isinstance(request_record, dict) and int(request_record.get("positive_count", 0) or 0) > 0:
                        continue
                    if isinstance(request_record, dict):
                        negative_count = int(request_record.get("negative_count", 0) or 0)
                        blocked_by_session = int(request_record.get("blocked_by_session", 0) or 0)
                        blocked_by_security = int(request_record.get("blocked_by_security", 0) or 0)
                        sequence_errors = int(request_record.get("sequence_errors", 0) or 0)
                        conditions_blocked = int(request_record.get("conditions_blocked", 0) or 0)
                        if (
                            negative_count > 0
                            and blocked_by_session <= 0
                            and blocked_by_security <= 0
                            and sequence_errors <= 0
                            and conditions_blocked <= 0
                        ):
                            continue
                    score = _runtime_request_priority(
                        feedback_context,
                        request_runtime_stats,
                        data=payload,
                        current_case_id=current_case_id,
                    )
                    if score <= -1000.0:
                        continue
                    tier_candidates.append((score, payload, precondition_chain))
            if tier_candidates:
                return tier_candidates
        return []

    for entry in catalog:
        if not isinstance(entry, dict):
            continue
        if bool(entry.get("exhausted", False)):
            continue
        positive_count = int(entry.get("positive_count", 0) or 0)
        if positive_count <= 0:
            continue
        try:
            object_id = int(entry.get("object_id", -1))
        except (TypeError, ValueError):
            continue
        if object_id < 0:
            continue
        precondition_chain = _runtime_object_entry_precondition_chain(entry)
        object_kind = str(entry.get("kind") or "")
        if object_kind == "did":
            candidates.extend(
                collect_did_tier(
                    base_entry=entry,
                    precondition_chain=precondition_chain,
                    reference_request=reference_request,
                    feedback_context=feedback_context,
                    request_runtime_stats=request_runtime_stats,
                    current_case_id=current_case_id,
                )
            )
        elif object_kind == "routine":
            candidates.extend(
                collect_routine_tier(
                    base_entry=entry,
                    precondition_chain=precondition_chain,
                    reference_request=reference_request,
                    feedback_context=feedback_context,
                    request_runtime_stats=request_runtime_stats,
                    current_case_id=current_case_id,
                )
            )
    if not candidates:
        return None
    candidates.sort(
        key=lambda item: (
            int(bool(item[2])),
            item[0],
            len(item[2]),
            item[1],
        ),
        reverse=True,
    )
    _, payload, precondition_chain = candidates[0]
    return payload, list(precondition_chain)


def _uds_negative_followup_candidate(
    *,
    protocol_type: str,
    tx_data: bytes,
    rx_data: bytes | None,
    seed_meta: dict[str, Any],
    current_sequence_plan: dict[str, Any] | None,
    feedback_context: dict[str, Any] | None,
) -> CandidateSelection | None:
    if protocol_type != "uds" or not tx_data or not isinstance(rx_data, (bytes, bytearray)):
        return None
    security_request = _uds_security_request_context(feedback_context, tx_data)
    if security_request is not None and bool(security_request["family_exhausted"]):
        return None
    tx_parsed = parse_uds_payload(bytes(tx_data), direction="request")
    rx_parsed = parse_uds_payload(bytes(rx_data))
    if str(tx_parsed.get("kind") or "") != "request":
        return None
    if str(rx_parsed.get("kind") or "") != "negative_response":
        return None

    sid = int(tx_parsed.get("request_sid", tx_parsed.get("sid", 0)) or 0)
    if sid in OBJECT_TRACKED_SIDS and _runtime_object_exhausted(feedback_context, tx_data):
        return None
    nrc = int(rx_parsed.get("nrc", 0) or 0)
    seed = Message(data=bytes(tx_data), meta=dict(seed_meta))
    details = [{"type": "negative_feedback", "nrc": nrc, "request_hex": bytes(tx_data).hex()}]
    history = ["replay+negative_feedback"]

    if sid in OBJECT_TRACKED_SIDS:
        preconditions = _runtime_recovery_precondition_steps(
            feedback_context,
            request_data=tx_data,
        )
        if _request_needs_security_recovery(feedback_context, tx_data) and not _feedback_security_retry_allowed(feedback_context):
            return None
        recovery_candidate = _runtime_recovery_candidate(
            protocol_type=protocol_type,
            seed=seed,
            target_bytes=bytes(tx_data),
            feedback_context=feedback_context,
            history=history,
            details=details,
            precondition_steps=preconditions,
            base_sequence_plan=current_sequence_plan,
            plan_strategy="dynamic_observed_recovery",
            bootstrap_strategy="dynamic_recovery_bootstrap",
        )
        if recovery_candidate is not None:
            return recovery_candidate
    if sid == 0x27:
        security_request = _uds_security_request_context(feedback_context, tx_data, nrc=nrc)
        if security_request is None:
            return None
        security_stage = security_request["security_stage"]
        if nrc in UNSUPPORTED_REQUEST_NRCS:
            probe_request = _security_seed_probe_request(feedback_context, request_data=tx_data)
            if probe_request is not None:
                preconditions: list[bytes] = []
                session_request = _session_probe_request(feedback_context, request_data=tx_data)
                if session_request is None:
                    session_request = _preferred_session_request(feedback_context, request_data=tx_data)
                active_session = feedback_context.get("active_session_type") if isinstance(feedback_context, dict) else None
                try:
                    active_session_type = int(active_session) if active_session is not None else None
                except (TypeError, ValueError):
                    active_session_type = None
                if session_request is not None and active_session_type != int(session_request[1] & 0x7F):
                    preconditions.append(session_request)
                if preconditions:
                    recovery_candidate = _runtime_recovery_candidate(
                        protocol_type=protocol_type,
                        seed=seed,
                        target_bytes=probe_request,
                        feedback_context=feedback_context,
                        history=history,
                        details=details,
                        precondition_steps=preconditions,
                        base_sequence_plan=current_sequence_plan,
                        plan_strategy="security_subfunction_probe",
                        bootstrap_strategy="security_subfunction_probe_bootstrap",
                    )
                    if recovery_candidate is not None:
                        return recovery_candidate
                if probe_request != bytes(tx_data):
                    details[0]["strategy"] = "security_subfunction_probe"
                    return _selected_candidate(
                        seed=seed,
                        data=probe_request,
                        history=history,
                        details=details,
                    )
        if bool(security_request["is_key"]):
            seed_request = _security_seed_request(feedback_context, request_data=tx_data)
            if seed_request is None:
                seed_request = _security_seed_probe_request(feedback_context, request_data=tx_data)
            if security_stage_requires_seed_request(security_stage):
                preconditions: list[bytes] = []
                session_request = _session_probe_request(feedback_context, request_data=tx_data)
                if session_request is None:
                    session_request = _preferred_session_request(feedback_context, request_data=tx_data)
                active_session = feedback_context.get("active_session_type") if isinstance(feedback_context, dict) else None
                try:
                    active_session_type = int(active_session) if active_session is not None else None
                except (TypeError, ValueError):
                    active_session_type = None
                if session_request is not None and active_session_type != int(session_request[1] & 0x7F):
                    preconditions.append(session_request)
                if seed_request is not None:
                    preconditions.append(seed_request)
                recovery_candidate = _runtime_recovery_candidate(
                    protocol_type=protocol_type,
                    seed=seed,
                    target_bytes=bytes(tx_data),
                    feedback_context=feedback_context,
                    history=history,
                    details=details,
                    precondition_steps=preconditions,
                    base_sequence_plan=current_sequence_plan,
                    plan_strategy="security_retry_after_seed",
                    bootstrap_strategy="security_retry_bootstrap",
                )
                if recovery_candidate is not None:
                    return recovery_candidate
            if security_stage_is_locked_out(security_stage):
                details[0]["strategy"] = "security_retry_delayed"
                return None
        if bool(security_request["is_seed"]) and security_stage_needs_session_recovery(security_stage):
            session_request = _session_probe_request(feedback_context, request_data=tx_data)
            if session_request is None:
                session_request = _preferred_session_request(feedback_context, request_data=tx_data)
            if nrc in SESSION_BLOCK_NRCS and session_request is not None:
                details[0]["strategy"] = "session_recovery"
                return _selected_candidate(
                    seed=seed,
                    data=session_request,
                    history=history,
                    details=details,
                )
    return None


def _uds_positive_followup_decision(
    *,
    protocol_type: str,
    tx_data: bytes,
    rx_data: bytes | None,
    feedback_context: dict[str, Any] | None,
    protocol_template: dict[str, Any] | None,
    seed_catalog: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> tuple[bytes | None, str | None, list[bytes]]:
    if protocol_type != "uds" or not tx_data or not isinstance(rx_data, (bytes, bytearray)):
        return None, None, []
    options: list[tuple[float, bytes, str, list[bytes]]] = []
    tx_parsed = parse_uds_payload(bytes(tx_data), direction="request")
    rx_parsed = parse_uds_payload(bytes(rx_data))
    source_sid = int(tx_parsed.get("request_sid", tx_parsed.get("sid", 0)) or 0)
    source_subfunction, _ = _routine_request_context(bytes(tx_data))

    def add_option(
        payload: bytes | None,
        *,
        source: str,
        preconditions: list[bytes] | None = None,
    ) -> None:
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            return
        if not _request_runtime_allowed(
            request_runtime_stats,
            data=bytes(payload),
            current_case_id=current_case_id,
        ) and not _request_runtime_override_allowed(
            feedback_context,
            bytes(payload),
        ):
            return
        score = _runtime_request_priority(
            feedback_context,
            request_runtime_stats,
            data=bytes(payload),
            current_case_id=current_case_id,
        )
        if score <= -1000.0:
            return
        options.append((score, bytes(payload), source, list(preconditions or [])))

    followup_bytes = _stateful_followup_candidate(
        protocol_type=protocol_type,
        reference_data=bytes(tx_data),
        feedback_context=feedback_context,
    )
    add_option(followup_bytes, source="runtime_followup")

    add_option(
        _security_family_followup_candidate(
            protocol_type=protocol_type,
            reference_data=bytes(tx_data),
            feedback_context=feedback_context,
            seed_catalog=seed_catalog,
        ),
        source="runtime_followup",
    )
    if source_sid == 0x27 and str(rx_parsed.get("kind") or "") == "positive_response" and len(tx_data) == 2:
        key_probe_request = _security_key_probe_request(
            feedback_context,
            request_data=bytes(tx_data),
            seed_response=bytes(rx_data),
        )
        if isinstance(key_probe_request, (bytes, bytearray)) and key_probe_request:
            key_probe_bytes = bytes(key_probe_request)
            if (
                _request_runtime_allowed(
                    request_runtime_stats,
                    data=key_probe_bytes,
                    current_case_id=current_case_id,
                )
                or _request_runtime_override_allowed(
                    feedback_context,
                    key_probe_bytes,
                )
            ):
                return key_probe_bytes, "runtime_followup", []

    add_option(
        _uds_catalog_followup_bytes(
            protocol_type=protocol_type,
            tx_data=bytes(tx_data),
            rx_data=rx_data,
            feedback_context=feedback_context,
            request_runtime_stats=request_runtime_stats,
            current_case_id=current_case_id,
        ),
        source="runtime_catalog_followup",
    )

    add_option(
        _template_followup_candidate(
            protocol_type=protocol_type,
            reference_data=bytes(tx_data),
            protocol_template=protocol_template,
        ),
        source="runtime_followup",
    )

    object_probe = _runtime_object_probe_candidate(
        protocol_type=protocol_type,
        reference_data=bytes(tx_data),
        feedback_context=feedback_context,
        request_runtime_stats=request_runtime_stats,
        current_case_id=current_case_id,
    )
    if object_probe is not None:
        probe_bytes, probe_preconditions = object_probe
        add_option(
            probe_bytes,
            source="runtime_object_probe",
            preconditions=probe_preconditions,
        )

    if not options:
        return None, None, []
    if int(tx_data[0]) == 0x31 and source_subfunction == 0x01:
        routine_followups = [
            item for item in options
            if item[2] in {"runtime_followup", "runtime_catalog_followup"}
        ]
        if routine_followups:
            routine_followups.sort(
                key=lambda item: (
                    item[0],
                    int(bool(item[3])),
                    item[2],
                    item[1],
                ),
                reverse=True,
            )
            _, selected_bytes, selected_source, selected_preconditions = routine_followups[0]
            return selected_bytes, selected_source, selected_preconditions
    options.sort(
        key=lambda item: (
            item[0],
            int(bool(item[3])),
            item[2],
            item[1],
        ),
        reverse=True,
    )
    _, selected_bytes, selected_source, selected_preconditions = options[0]
    return selected_bytes, selected_source, selected_preconditions


def _uds_immediate_followup_decision(
    *,
    protocol_type: str,
    tx_data: bytes,
    rx_data: bytes | None,
    seed_meta: dict[str, Any],
    current_sequence_plan: dict[str, Any] | None,
    feedback_context: dict[str, Any] | None,
    protocol_template: dict[str, Any] | None,
    seed_catalog: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> tuple[CandidateSelection | None, bytes | None, str | None, list[bytes]]:
    if protocol_type != "uds" or not tx_data or not isinstance(rx_data, (bytes, bytearray)):
        return None, None, None, []
    rx_parsed = parse_uds_payload(bytes(rx_data))
    response_kind = str(rx_parsed.get("kind") or "")
    if response_kind == "negative_response":
        return _uds_negative_followup_candidate(
            protocol_type=protocol_type,
            tx_data=tx_data,
            rx_data=rx_data,
            seed_meta=seed_meta,
            current_sequence_plan=current_sequence_plan,
            feedback_context=feedback_context,
        ), None, None, []
    if response_kind == "positive_response":
        followup_bytes, followup_source, followup_probe_preconditions = _uds_positive_followup_decision(
            protocol_type=protocol_type,
            tx_data=tx_data,
            rx_data=rx_data,
            feedback_context=feedback_context,
            protocol_template=protocol_template,
            seed_catalog=seed_catalog,
            request_runtime_stats=request_runtime_stats,
            current_case_id=current_case_id,
        )
        return None, followup_bytes, followup_source, followup_probe_preconditions
    return None, None, None, []


def _immediate_runtime_followup_candidate(
    *,
    protocol_type: str,
    tx_data: bytes,
    rx_data: bytes | None,
    seed_meta: dict[str, Any],
    current_sequence_plan: dict[str, Any] | None,
    feedback_context: dict[str, Any] | None,
    protocol_template: dict[str, Any] | None,
    seed_catalog: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> CandidateSelection | None:
    if not tx_data:
        return None
    negative_candidate, followup_bytes, followup_source, followup_probe_preconditions = _uds_immediate_followup_decision(
        protocol_type=protocol_type,
        tx_data=bytes(tx_data),
        rx_data=rx_data,
        seed_meta=seed_meta,
        current_sequence_plan=current_sequence_plan,
        feedback_context=feedback_context,
        protocol_template=protocol_template,
        seed_catalog=seed_catalog,
        request_runtime_stats=request_runtime_stats,
        current_case_id=current_case_id,
    )
    if negative_candidate is not None:
        if _negative_followup_candidate_allowed(
            candidate=negative_candidate,
            feedback_context=feedback_context,
            request_runtime_stats=request_runtime_stats,
            current_case_id=current_case_id,
        ):
            return negative_candidate
        return None
    if followup_bytes is None:
        return None
    followup_seed = Message(data=bytes(tx_data), meta=dict(seed_meta))
    return _runtime_followup_candidate_selection(
        seed=followup_seed,
        protocol_type=protocol_type,
        followup_bytes=followup_bytes,
        feedback_context=feedback_context,
        base_sequence_plan=current_sequence_plan,
        source=followup_source or "runtime_followup",
        explicit_preconditions=followup_probe_preconditions,
    )


CandidateSelection = tuple[
    Message,
    bytes,
    list[str],
    list[dict[str, Any]],
    dict[str, Any] | None,
    dict[str, Any] | None,
]


def _sequence_case_target_data(sequence_case: dict[str, Any]) -> bytes:
    target_index = int(sequence_case.get("target_index", 0))
    return bytes.fromhex(str(sequence_case["steps"][target_index].get("mutation_hex") or ""))


def _selected_candidate(
    *,
    seed: Message,
    data: bytes,
    history: list[str],
    details: list[dict[str, Any]],
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> CandidateSelection:
    return (
        seed,
        bytes(data),
        list(history),
        list(details),
        sequence_case,
        sequence_plan,
    )


def _runtime_followup_candidate_selection(
    *,
    seed: Message,
    protocol_type: str,
    followup_bytes: bytes,
    feedback_context: dict[str, Any] | None,
    base_sequence_plan: dict[str, Any] | None = None,
    fallback_sequence_plan: dict[str, Any] | None = None,
    source: str = "runtime_followup",
    explicit_preconditions: list[bytes] | None = None,
    history: list[str] | None = None,
    details: list[dict[str, Any]] | None = None,
) -> CandidateSelection | None:
    if not isinstance(followup_bytes, (bytes, bytearray)) or not followup_bytes:
        return None
    sequence_plan = _runtime_followup_sequence_plan(
        protocol_type=protocol_type,
        seed=seed,
        followup_bytes=bytes(followup_bytes),
        feedback_context=feedback_context,
        base_sequence_plan=base_sequence_plan,
        source=source,
        explicit_preconditions=explicit_preconditions,
    )
    if sequence_plan is None and isinstance(fallback_sequence_plan, dict):
        sequence_plan = fallback_sequence_plan
    return _selected_candidate(
        seed=seed,
        data=bytes(followup_bytes),
        history=list(history or ["replay+stateful_followup"]),
        details=list(details or [{"type": "stateful_followup", "request_hex": bytes(followup_bytes).hex()}]),
        sequence_plan=sequence_plan,
    )


def _candidate_target_bytes(candidate: CandidateSelection) -> bytes:
    return bytes(candidate[1])


def _negative_followup_candidate_allowed(
    *,
    candidate: CandidateSelection,
    feedback_context: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> bool:
    target_data = bytes(candidate[1])
    if _request_temporarily_blocked(feedback_context, target_data):
        return False
    strategy = ""
    detail_list = candidate[3]
    if isinstance(detail_list, list) and detail_list and isinstance(detail_list[0], dict):
        strategy = str(detail_list[0].get("strategy") or "")
    if strategy in NEGATIVE_FOLLOWUP_OVERRIDE_STRATEGIES:
        return True
    if _request_runtime_override_allowed(feedback_context, target_data):
        return True
    return _request_runtime_allowed(
        request_runtime_stats,
        data=target_data,
        current_case_id=current_case_id,
    )


def _consider_candidate(
    *,
    candidate: CandidateSelection | None,
    sequence_runtime_stats: dict[str, dict[str, Any]],
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
    feedback_context: dict[str, Any] | None,
    scheduled_candidate_keys: set[str] | None,
    fallback: CandidateSelection | None,
) -> tuple[CandidateSelection | None, CandidateSelection | None]:
    if candidate is None:
        return None, fallback
    target_data = _candidate_target_bytes(candidate)
    if not _sequence_runtime_allowed(
        sequence_runtime_stats,
        sequence_case=candidate[4],
        sequence_plan=candidate[5],
        current_case_id=current_case_id,
    ):
        return None, fallback
    if _request_temporarily_blocked(feedback_context, target_data):
        return None, fallback
    if candidate[4] is None and candidate[5] is None and _security_key_requires_recovery_only(feedback_context, target_data):
        return None, fallback
    if candidate[4] is None and candidate[5] is None and _exact_request_has_known_preconditions(feedback_context, target_data):
        return None, fallback
    if candidate[4] is None and candidate[5] is None and _request_has_dynamic_preconditions(feedback_context, target_data):
        return None, fallback
    if candidate[5] is not None and _sequence_plan_repeats_known_success(
        feedback_context,
        target_data=target_data,
        sequence_plan=candidate[5],
    ):
        return None, fallback
    if candidate[5] is not None and _sequence_plan_repeats_terminal_negative(
        feedback_context,
        target_data=target_data,
        sequence_plan=candidate[5],
    ):
        return None, fallback
    if not _request_runtime_allowed(
        request_runtime_stats,
        data=target_data,
        current_case_id=current_case_id,
    ):
        return None, fallback
    if _candidate_is_unique(
        data=target_data,
        scheduled_candidate_keys=scheduled_candidate_keys,
        sequence_case=candidate[4],
        sequence_plan=candidate[5],
    ):
        return candidate, fallback
    if fallback is None:
        fallback = candidate
    return None, fallback


def _candidate_preference_score(
    *,
    candidate: CandidateSelection,
    sequence_runtime_stats: dict[str, dict[str, Any]],
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> float:
    target_data = _candidate_target_bytes(candidate)
    score = _request_runtime_score(
        request_runtime_stats,
        data=target_data,
        current_case_id=current_case_id,
    )
    entry = _ensure_sequence_runtime_entry(
        sequence_runtime_stats,
        sequence_case=candidate[4],
        sequence_plan=candidate[5],
    )
    if entry is None:
        return score
    reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
    penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)
    positive_hits = int(entry.get("positive_hits", 0) or 0)
    negative_hits = int(entry.get("negative_hits", 0) or 0)
    observed_hits = int(entry.get("observed_hits", 0) or 0)
    source_negative_hits = int(entry.get("source_negative_hits", 0) or 0)
    executions = int(entry.get("executions", 0) or 0)
    distinct_status_count = len(set(entry.get("distinct_statuses", set()) or set()))
    stagnation = max(0, executions - max(1, distinct_status_count))
    score += reward_ema - penalty_ema
    score += min(2.0, float(positive_hits) * 0.5)
    score += min(1.0, float(observed_hits) * 0.25)
    score -= min(2.5, float(negative_hits) * 0.5)
    score -= min(1.5, float(source_negative_hits) * 0.25)
    score -= min(2.0, float(stagnation) * 0.25)
    return score


def _prefer_candidate_by_score(
    *,
    current: CandidateSelection | None,
    candidate: CandidateSelection | None,
    sequence_runtime_stats: dict[str, dict[str, Any]],
    request_runtime_stats: dict[str, dict[str, Any]],
    feedback_context: dict[str, Any] | None = None,
    current_case_id: int,
) -> CandidateSelection | None:
    if candidate is None:
        return current
    if current is None:
        return candidate
    current_score = _candidate_preference_score(
        candidate=current,
        sequence_runtime_stats=sequence_runtime_stats,
        request_runtime_stats=request_runtime_stats,
        current_case_id=current_case_id,
    )
    candidate_score = _candidate_preference_score(
        candidate=candidate,
        sequence_runtime_stats=sequence_runtime_stats,
        request_runtime_stats=request_runtime_stats,
        current_case_id=current_case_id,
    )
    if candidate_score > current_score:
        return candidate
    return current


def _consider_and_record_candidate(
    *,
    seed_runtime_stats: dict[str, dict[str, Any]],
    seed_runtime_meta: dict[str, dict[str, int]],
    seed: Message,
    candidate_key: str,
    candidate: CandidateSelection | None,
    sequence_runtime_stats: dict[str, dict[str, Any]],
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
    feedback_context: dict[str, Any] | None,
    scheduled_candidate_keys: set[str] | None,
    fallback: CandidateSelection | None,
) -> tuple[CandidateSelection | None, CandidateSelection | None]:
    previous_fallback = fallback
    selected, fallback = _consider_candidate(
        candidate=candidate,
        sequence_runtime_stats=sequence_runtime_stats,
        request_runtime_stats=request_runtime_stats,
        current_case_id=current_case_id,
        feedback_context=feedback_context,
        scheduled_candidate_keys=scheduled_candidate_keys,
        fallback=fallback,
    )
    effective = selected is not None or (previous_fallback is None and fallback is not None)
    _record_candidate_effect(
        seed_runtime_stats,
        seed_runtime_meta,
        seed,
        candidate_key=candidate_key,
        effective=effective,
    )
    return selected, fallback


def _remutate_individual(fuzzer: Any, individual: Any) -> tuple[bytes, list[str], list[dict[str, Any]]]:
    base_data = bytes(getattr(individual, "data", b"") or getattr(individual, "reference_data", b""))
    reference_data = bytes(getattr(individual, "reference_data", b"") or base_data)
    mutated, mutation_name, mutation_detail = fuzzer.mutate(
        base_data,
        mutation_rate=1.0,
        reference_data=reference_data,
        seed_meta=dict(getattr(individual, "seed_meta", {}) or {}),
        group_key=getattr(individual, "group_key", None),
        family_key=getattr(individual, "family_key", None),
    )
    history = [f"retry+{mutation_name}"] if mutation_name and mutation_name != "none" else []
    details = [mutation_detail] if isinstance(mutation_detail, dict) else []
    return mutated, history, details


def _project_stateful_candidate(
    *,
    candidate_data: bytes,
    reference_data: bytes,
    protocol_type: str,
    protocol_template: dict[str, Any] | None,
) -> tuple[bytes, dict[str, Any] | None]:
    if not isinstance(protocol_template, dict) or not protocol_template:
        return candidate_data, None
    if not isinstance(reference_data, (bytes, bytearray)) or not reference_data:
        return candidate_data, None

    seed = int.from_bytes(hashlib.sha256(candidate_data).digest()[:8], "big")
    projected, detail = template_mutate(
        bytes(candidate_data),
        protocol_template,
        random.Random(seed),
        max_mutations=0,
        protocol_hint=protocol_type,
        reference_data=bytes(reference_data),
    )
    if not isinstance(detail, dict):
        return projected, None
    locked_offsets = {
        int(offset)
        for offset in detail.get("locked_offsets", [])
        if isinstance(offset, int) or isinstance(offset, str)
    }
    preserve_tail = True
    same_family_projection = True
    candidate_request_family: str | None = None
    reference_request_family: str | None = None
    if protocol_type == "uds":
        _, candidate_request_family = _uds_request_keys(bytes(candidate_data))
        _, reference_request_family = _uds_request_keys(bytes(reference_data))
        same_family_projection = bool(
            candidate_request_family
            and reference_request_family
            and candidate_request_family == reference_request_family
        )
        preserve_tail = bool(candidate_request_family and reference_request_family and candidate_request_family == reference_request_family)
    if str(detail.get("context_mode") or "") == "state_preserving":
        detail = dict(detail)
        if protocol_type == "uds" and not same_family_projection:
            projected = bytes(reference_data)
            detail["group_preserved"] = False
            detail["reference_backed"] = False
            detail["cross_family_projection_blocked"] = True
        else:
            projected = _overlay_reference_payload(
                candidate_data=bytes(candidate_data),
                reference_data=bytes(reference_data),
                locked_offsets=locked_offsets,
                preserve_tail=preserve_tail,
            )
            detail["group_preserved"] = True
            detail["reference_backed"] = True
    if (
        protocol_type == "uds"
        and projected == bytes(reference_data)
        and str(detail.get("context_mode") or "") == "state_preserving"
        and same_family_projection
    ):
        family_guided = _project_uds_family_candidate(
            candidate_data=bytes(candidate_data),
            reference_data=bytes(reference_data),
        )
        if family_guided != bytes(reference_data):
            projected = family_guided
            detail = dict(detail)
            detail["context_mode"] = "family_guided"
            detail["family_guided_fallback"] = True
            detail["locked_offsets"] = sorted(_uds_family_anchor_offsets(reference_data))
            detail["group_preserved"] = False
            detail["reference_backed"] = False
    candidate_change_count = sum(
        1
        for index in range(min(len(candidate_data), len(reference_data)))
        if candidate_data[index] != reference_data[index]
    )
    effective_change_count = sum(
        1
        for index in range(min(len(projected), len(reference_data)))
        if projected[index] != reference_data[index]
    )
    return projected, {
        "type": "target_group_projection",
        "protocol_hint": protocol_type,
        "candidate_len": len(candidate_data),
        "projected_len": len(projected),
        "reference_hex": bytes(reference_data).hex(),
        "projected_hex": projected.hex(),
        "request_key": detail.get("request_key"),
        "request_family": detail.get("request_family"),
        "request_profile": detail.get("request_profile"),
        "request_profile_type": detail.get("request_profile_type"),
        "group_preserved": bool(detail.get("group_preserved", False)),
        "reference_backed": bool(detail.get("reference_backed", False)),
        "locked_offsets": list(detail.get("locked_offsets", [])),
        "context_mode": detail.get("context_mode"),
        "matched_preconditions": detail.get("matched_preconditions"),
        "matched_sequences": detail.get("matched_sequences"),
        "matched_transitions": detail.get("matched_transitions"),
        "candidate_change_count": candidate_change_count,
        "effective_change_count": effective_change_count,
        "effective_change": effective_change_count > 0,
    }


def _uds_family_anchor_offsets(reference_data: bytes) -> set[int]:
    if not reference_data:
        return set()
    sid = int(reference_data[0])
    anchors = {0}
    if sid == 0x31 and len(reference_data) >= 4:
        anchors.update({2, 3})
        return anchors
    if sid in {0x10, 0x11, 0x19, 0x27, 0x28, 0x3E, 0x85} and len(reference_data) >= 2:
        anchors.add(1)
    return anchors


def _project_uds_family_candidate(
    *,
    candidate_data: bytes,
    reference_data: bytes,
) -> bytes:
    if not isinstance(reference_data, (bytes, bytearray)) or not reference_data:
        return bytes(candidate_data)
    projected = bytearray(candidate_data if candidate_data else reference_data)
    if len(projected) < len(reference_data):
        projected.extend(reference_data[len(projected):])
    for offset in _uds_family_anchor_offsets(bytes(reference_data)):
        if offset >= len(reference_data):
            continue
        if offset >= len(projected):
            projected.extend(reference_data[len(projected): offset + 1])
        projected[offset] = reference_data[offset]
    return bytes(projected)


def _overlay_reference_payload(
    *,
    candidate_data: bytes,
    reference_data: bytes,
    locked_offsets: set[int],
    preserve_tail: bool,
) -> bytes:
    projected = bytearray(reference_data)
    if preserve_tail and len(candidate_data) > len(projected):
        projected.extend(candidate_data[len(projected):])
    for index in range(min(len(candidate_data), len(projected))):
        if index in locked_offsets:
            continue
        projected[index] = candidate_data[index]
    return bytes(projected)


def _apply_projection_detail(
    *,
    history: list[str],
    details: list[dict[str, Any]],
    projection_detail: dict[str, Any] | None,
) -> tuple[list[str], list[dict[str, Any]]]:
    if not isinstance(projection_detail, dict):
        return history, details
    if bool(projection_detail.get("effective_change", False)):
        history.append("projection+target_group")
        details.append(projection_detail)
        return history, details
    return [], [projection_detail]


def _completed_latency_ms(test_case: ScheduledTestCase) -> float:
    if test_case.start_time is None or test_case.end_time is None:
        return 0.0
    return max(0.0, test_case.end_time - test_case.start_time) * 1000.0


def _runtime_message_view(
    source: dict[str, Any],
    *,
    parsed_key: str,
    error_key: str,
    payload_key: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None, str | None]:
    parsed = source.get(parsed_key)
    parsed_dict = parsed if isinstance(parsed, dict) else None
    return (
        parsed_dict,
        build_observation(parsed_dict),
        str(source.get(error_key)) if source.get(error_key) is not None else None,
        str(source.get(payload_key)) if source.get(payload_key) is not None else None,
    )


def _runtime_result_view(result: dict[str, Any]) -> dict[str, Any]:
    tx_parsed, tx_observation, tx_parse_error, tx_payload_hex = _runtime_message_view(
        result,
        parsed_key="tx_parsed",
        error_key="tx_parse_error",
        payload_key="tx_payload_hex",
    )
    rx_parsed, rx_observation, rx_parse_error, rx_payload_hex = _runtime_message_view(
        result,
        parsed_key="rx_parsed",
        error_key="rx_parse_error",
        payload_key="rx_payload_hex",
    )
    return {
        "tx_parsed": tx_parsed,
        "tx_observation": tx_observation,
        "tx_parse_error": tx_parse_error,
        "tx_payload_hex": tx_payload_hex,
        "rx_parsed": rx_parsed,
        "rx_observation": rx_observation,
        "rx_parse_error": rx_parse_error,
        "rx_payload_hex": rx_payload_hex,
        "sequence_plan": result.get("sequence_plan") if isinstance(result.get("sequence_plan"), dict) else None,
        "precondition_trace": result.get("precondition_trace") if isinstance(result.get("precondition_trace"), list) else [],
        "sequence_case": result.get("sequence_case") if isinstance(result.get("sequence_case"), dict) else None,
        "sequence_trace": result.get("sequence_trace") if isinstance(result.get("sequence_trace"), list) else [],
        "error_stage": str(result.get("error_stage")) if result.get("error_stage") is not None else None,
        "error_message": str(result.get("error_message")) if result.get("error_message") is not None else None,
        "timed_out": bool(result.get("required_rx_timeout", False)),
        "response": result.get("response") if isinstance(result.get("response"), Message) else None,
    }


def _record_trace_request_executions(
    request_runtime_stats: dict[str, dict[str, Any]],
    *,
    precondition_trace: list[dict[str, Any]] | None,
    sequence_trace: list[dict[str, Any]] | None,
) -> None:
    def record_step(step: dict[str, Any]) -> None:
        if not isinstance(step, dict):
            return
        tx_msg = step.get("tx_msg")
        if not isinstance(tx_msg, Message) or not tx_msg.data:
            return
        response = step.get("response") if isinstance(step.get("response"), Message) else None
        error_stage = str(step.get("error_stage")) if step.get("error_stage") is not None else None
        timed_out = bool(step.get("required_rx_timeout", False))
        _record_request_execution(
            request_runtime_stats,
            data=tx_msg.data,
            response=response,
            error_stage=error_stage,
            timed_out=timed_out,
            transition_observation=None,
        )

    if isinstance(precondition_trace, list):
        for step in precondition_trace:
            record_step(step)
    if isinstance(sequence_trace, list) and sequence_trace:
        for step in sequence_trace[:-1]:
            record_step(step)


def _candidate_is_live_runtime_followup(candidate: CandidateSelection | None) -> bool:
    if candidate is None:
        return False
    sequence_case = candidate[4]
    if isinstance(sequence_case, dict):
        source = str(sequence_case.get("source") or "").strip()
        if source.startswith("runtime_"):
            return True
    sequence_plan = candidate[5]
    if isinstance(sequence_plan, dict):
        source = str(sequence_plan.get("source") or "").strip()
        if source.startswith("runtime_"):
            return True
    for detail in candidate[3]:
        if not isinstance(detail, dict):
            continue
        detail_type = str(detail.get("type") or "").strip()
        if detail_type in {"negative_feedback", "stateful_followup"}:
            return True
    return False


def _trace_runtime_followup_candidates(
    *,
    protocol_type: str,
    precondition_trace: list[dict[str, Any]] | None,
    sequence_trace: list[dict[str, Any]] | None,
    seed_meta: dict[str, Any],
    feedback_context: dict[str, Any] | None,
    protocol_template: dict[str, Any] | None,
    seed_catalog: dict[str, Any] | None,
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
) -> list[CandidateSelection]:
    candidates: list[CandidateSelection] = []
    seen: set[str] = set()

    def add_from_trace(trace: list[dict[str, Any]]) -> None:
        for step in reversed(trace):
            if not isinstance(step, dict):
                continue
            tx_msg = step.get("tx_msg")
            response = step.get("response")
            if not isinstance(tx_msg, Message) or not tx_msg.data:
                continue
            if not isinstance(response, Message) or not response.data:
                continue
            candidate = _immediate_runtime_followup_candidate(
                protocol_type=protocol_type,
                tx_data=tx_msg.data,
                rx_data=response.data,
                seed_meta=seed_meta,
                current_sequence_plan=None,
                feedback_context=feedback_context,
                protocol_template=protocol_template,
                seed_catalog=seed_catalog,
                request_runtime_stats=request_runtime_stats,
                current_case_id=current_case_id,
            )
            if candidate is None:
                continue
            candidate_key = _candidate_schedule_key(
                data=_candidate_target_bytes(candidate),
                sequence_case=candidate[4],
                sequence_plan=candidate[5],
            )
            if candidate_key in seen:
                continue
            seen.add(candidate_key)
            candidates.append(candidate)

    if isinstance(sequence_trace, list) and len(sequence_trace) >= 2:
        add_from_trace(sequence_trace[:-1])
    if isinstance(precondition_trace, list) and precondition_trace:
        add_from_trace(precondition_trace)
    return candidates


def _trace_step_event_base(
    *,
    run_id: str,
    campaign_name: str,
    case_id: int,
    protocol_type: str,
    generation: int,
    individual_id: str,
    stage: str,
    step: dict[str, Any],
    transition_event_meta: dict[str, Any],
) -> dict[str, Any]:
    extra = {
        "generation": generation,
        "individual_id": individual_id,
        "sequence_stage": stage,
        "sequence_index": int(step.get("step_index", 0)),
        "sequence_group": str(step.get("group_key") or "unknown"),
    }
    if stage == "sequence":
        extra["sequence_mutated"] = bool(step.get("mutated", False))
        extra["sequence_target"] = bool(step.get("target_step", False))
    if transition_event_meta:
        extra.update(transition_event_meta)
    return event_base(
        run_id=run_id,
        campaign_name=campaign_name,
        case_id=case_id,
        protocol_type=protocol_type,
        extra=extra,
    )


def _case_event_base(
    *,
    run_id: str,
    campaign_name: str,
    case_id: int,
    protocol_type: str,
    generation: int,
    individual_id: str,
    transition_event_meta: dict[str, Any],
    sequence_trace: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    extra = {
        "generation": generation,
        "individual_id": individual_id,
    }
    if sequence_trace:
        last_step = sequence_trace[-1]
        extra.update(
            {
                "sequence_stage": "sequence",
                "sequence_index": int(last_step.get("step_index", 0)),
                "sequence_group": str(last_step.get("group_key") or "unknown"),
            }
        )
    if transition_event_meta:
        extra.update(transition_event_meta)
    return event_base(
        run_id=run_id,
        campaign_name=campaign_name,
        case_id=case_id,
        protocol_type=protocol_type,
        extra=extra,
    )


def _record_trace_tx(
    *,
    recorder: SessionRecorder,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    events: EventLogger,
    node_id: str,
    event_payload: dict[str, Any],
    case_id: int,
    tx_msg: Message,
    source: dict[str, Any],
    oracle: Any,
    mutation_event: dict[str, Any] | None = None,
) -> int:
    tx_parsed, tx_observation, tx_parse_error, tx_payload_hex = _runtime_message_view(
        source,
        parsed_key="tx_parsed",
        error_key="tx_parse_error",
        payload_key="tx_payload_hex",
    )
    record_tx_runtime(
        recorder=recorder,
        metrics=metrics,
        monitor=monitor,
        events=events,
        node_id=node_id,
        event_base=event_payload,
        case_id=case_id,
        tx_msg=tx_msg,
        parsed=tx_parsed,
        observation=tx_observation,
        parse_error=tx_parse_error,
        payload_hex=tx_payload_hex,
        mutation_event=mutation_event,
    )
    oracle.on_tx(case_id=case_id, msg=tx_msg)
    return 1


def _main_mutation_event(
    *,
    seed: Message,
    scheduled_data: bytes,
    tx_msg: Message,
    mutation_history: list[str],
    mutation_details: list[dict[str, Any]],
    transition_event_meta: dict[str, Any],
) -> dict[str, Any]:
    return {
        "seed_len": len(seed.data),
        "mutated_len": len(scheduled_data),
        "tx_hex": tx_msg.data.hex(),
        "mutation_history": list(mutation_history),
        "ops": list(mutation_details),
        **transition_event_meta,
    }


def _sequence_step_mutation_event(
    *,
    step: dict[str, Any],
    step_tx: Message,
    mutation_history: list[str],
    mutation_details: list[dict[str, Any]],
    sequence_case: dict[str, Any] | None,
    transition_event_meta: dict[str, Any],
) -> dict[str, Any] | None:
    if not bool(step.get("mutated", False)):
        return None
    step_tx_parsed, _, step_tx_parse_error, step_tx_payload_hex = _runtime_message_view(
        step,
        parsed_key="tx_parsed",
        error_key="tx_parse_error",
        payload_key="tx_payload_hex",
    )
    return {
        "seed_len": len(bytes.fromhex(str(step.get("payload_hex") or ""))),
        "mutated_len": len(bytes.fromhex(str(step.get("mutation_hex") or ""))),
        "seed_hex": str(step.get("payload_hex") or ""),
        "mutated_hex": str(step.get("mutation_hex") or ""),
        "mutation_history": list(mutation_history),
        "ops": list(mutation_details),
        "tx_len": len(step_tx.data),
        "tx_hex": step_tx.data.hex(),
        "tx_meta": step_tx.meta,
        "tx_parsed": step_tx_parsed,
        "tx_parse_error": step_tx_parse_error,
        "tx_payload_hex": str(step_tx_payload_hex or ""),
        "sequence_case": sequence_case,
        **transition_event_meta,
    }


def _record_trace_steps(
    *,
    trace: list[dict[str, Any]],
    stage: str,
    run_id: str,
    campaign_name: str,
    case_id: int,
    protocol_type: str,
    generation: int,
    individual_id: str,
    recorder: SessionRecorder,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    events: EventLogger,
    node_id: str,
    oracle: Any,
    transition_event_meta: dict[str, Any],
    mutation_history: list[str] | None = None,
    mutation_details: list[dict[str, Any]] | None = None,
    sequence_case: dict[str, Any] | None = None,
    runtime_feedback_hook: Callable[[bytes, bytes | None, str | None], None] | None = None,
) -> tuple[int, int]:
    tx = rx = 0
    step_transition_meta = transition_event_meta if stage == "precondition" else {}
    for step in trace:
        if not isinstance(step, dict):
            continue
        step_evt = _trace_step_event_base(
            run_id=run_id,
            campaign_name=campaign_name,
            case_id=case_id,
            protocol_type=protocol_type,
            generation=generation,
            individual_id=individual_id,
            stage=stage,
            step=step,
            transition_event_meta=step_transition_meta,
        )
        step_tx = step.get("tx_msg")
        if isinstance(step_tx, Message):
            mutation_event = None
            if stage == "sequence":
                mutation_event = _sequence_step_mutation_event(
                    step=step,
                    step_tx=step_tx,
                    mutation_history=list(mutation_history or []),
                    mutation_details=list(mutation_details or []),
                    sequence_case=sequence_case,
                    transition_event_meta=transition_event_meta,
                )
            tx += _record_trace_tx(
                recorder=recorder,
                metrics=metrics,
                monitor=monitor,
                events=events,
                node_id=node_id,
                event_payload=step_evt,
                case_id=case_id,
                tx_msg=step_tx,
                source=step,
                oracle=oracle,
                mutation_event=mutation_event,
            )
        step_response = step.get("response")
        if isinstance(step_response, Message):
            rx += _record_trace_rx(
                recorder=recorder,
                metrics=metrics,
                monitor=monitor,
                events=events,
                node_id=node_id,
                event_payload=step_evt,
                case_id=case_id,
                response=step_response,
                source=step,
                oracle=oracle,
            )
        if callable(runtime_feedback_hook) and isinstance(step_tx, Message):
            step_error_stage = str(step.get("error_stage") or "").strip() or None
            step_timed_out = bool(step.get("timed_out", False))
            if isinstance(step_response, Message):
                runtime_feedback_hook(tx_data=step_tx.data, rx_data=step_response.data, error=None)
            elif step_error_stage is not None:
                runtime_feedback_hook(tx_data=step_tx.data, rx_data=None, error=step_error_stage)
            elif step_timed_out:
                runtime_feedback_hook(tx_data=step_tx.data, rx_data=None, error="rx_timeout")
    return tx, rx


def _case_runtime_labels(
    *,
    error_stage: str | None,
    error_message: str | None,
    timed_out: bool,
) -> tuple[str | None, str | None]:
    if error_stage:
        return error_stage, error_message
    if timed_out:
        return "rx_timeout", "rx_timeout"
    return None, None


def _case_metadata_base(
    *,
    generation: int,
    individual_id: str,
    mutation_history: list[str],
    mutation_details: list[dict[str, Any]],
    sequence_plan: dict[str, Any] | None,
    precondition_trace: list[dict[str, Any]],
    sequence_case: dict[str, Any] | None,
    sequence_trace: list[dict[str, Any]],
    transition_observation: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "generation": generation,
        "individual_id": individual_id,
        "mutation_history": list(mutation_history),
        "mutation_details": list(mutation_details),
        "sequence_plan": sequence_plan,
        "precondition_trace": build_trace_metadata(precondition_trace),
        "sequence_case": sequence_case,
        "sequence_trace": build_trace_metadata(sequence_trace),
        "transition_observation": transition_observation,
    }


def _strategy_profile(
    *,
    execution_unit: str,
    population_size: int,
    mutation_rate: float,
    adaptive_mutation: bool,
    template_summary: dict[str, Any],
    protocol_type: str,
    planned_sequence_cases: int,
    planned_precondition_cases: int,
) -> dict[str, Any]:
    return {
        "execution_unit": execution_unit,
        "population_size": population_size,
        "mutation_rate": mutation_rate,
        "adaptive_mutation": adaptive_mutation,
        "template_enabled": bool(template_summary),
        "template_mode": "field_mutation" if template_summary else "none",
        "template_sequence_supported": supports_template_sequences(protocol_type),
        "transition_observation_supported": supports_transition_observation(protocol_type),
        "planned_sequence_cases": planned_sequence_cases,
        "planned_precondition_cases": planned_precondition_cases,
        "sequence_templates_present": int(template_summary.get("sequence_template_count", 0)) if template_summary else 0,
        "preconditions_present": int(template_summary.get("precondition_count", 0)) if template_summary else 0,
        "transition_hints_present": int(template_summary.get("transition_hint_count", 0)) if template_summary else 0,
        "response_features_present": int(template_summary.get("response_feature_count", 0)) if template_summary else 0,
    }


def _refresh_seed_context(
    *,
    seed_pool: list[Message],
    seed_runtime_stats: dict[str, dict[str, Any]],
) -> tuple[list[Message], dict[str, Any]]:
    ordered_seeds = list(seed_pool)
    seed_catalog = _build_seed_catalog(ordered_seeds)
    for seed in ordered_seeds:
        _ensure_seed_runtime_entry(seed_runtime_stats, seed)
    return ordered_seeds, seed_catalog


def _lineage_priority(individual: Any) -> tuple[float, int, int]:
    history = list(getattr(individual, "mutation_history", []) or [])
    crossover_bonus = 1 if "crossover" in history else 0
    mutation_bonus = 1 if any(str(item).startswith("mutation+") for item in history) else 0
    return (
        float(getattr(individual, "fitness", 0.0) or 0.0),
        int(len(getattr(individual, "response_signature_ids", set()) or set())),
        crossover_bonus + mutation_bonus,
    )


def _is_seed_individual(individual: Any) -> bool:
    data = bytes(getattr(individual, "data", b"") or b"")
    reference_data = bytes(getattr(individual, "reference_data", b"") or b"")
    if not data or data != reference_data:
        return False
    if getattr(individual, "seed_index", None) is None:
        return False
    history = list(getattr(individual, "mutation_history", []) or [])
    return not history


def _seed_bootstrap_pending(
    ordered_seeds: list[Message],
    request_runtime_stats: dict[str, dict[str, Any]],
) -> bool:
    seen: set[bytes] = set()
    for seed in ordered_seeds:
        payload = bytes(seed.data)
        if not payload or payload in seen:
            continue
        seen.add(payload)
        entry = _ensure_request_runtime_entry(request_runtime_stats, payload)
        if int(entry.get("executions", 0) or 0) <= 0:
            return True
    return False


def _seed_order_priority(individual: Any) -> int:
    if not _is_seed_individual(individual):
        return 0
    try:
        seed_index = int(getattr(individual, "seed_index", 0))
    except (TypeError, ValueError):
        seed_index = 0
    return -seed_index


def _ordered_generation_population(population: list[Any]) -> list[Any]:
    return sorted(
        list(population),
        key=lambda individual: (
            int(_is_seed_individual(individual)),
            _seed_order_priority(individual),
            *_lineage_priority(individual),
            str(getattr(individual, "id", "")),
        ),
        reverse=True,
    )


def _schedule_generation_case(
    *,
    individual: Any,
    seed: Message,
    case_id: int,
    generation: int,
    accepted_data: bytes,
    accepted_history: list[str],
    accepted_details: list[dict[str, Any]],
    sequence_plan: dict[str, Any] | None,
    sequence_case: dict[str, Any] | None,
    default_timeout_s: float,
) -> tuple[ScheduledTestCase, tuple[Message, Any, int, bytes, list[str], list[dict[str, Any]]]]:
    promote_to_individual = any(
        str(item).startswith("retry+") or str(item).startswith("direct+")
        for item in accepted_history
    )
    if promote_to_individual:
        individual.data = bytes(accepted_data)
        if hasattr(individual, "reference_data"):
            individual.reference_data = bytes(accepted_data)
        if hasattr(individual, "seed_meta"):
            individual.seed_meta = dict(getattr(seed, "meta", {}) or {})
        if hasattr(individual, "seed_index"):
            seed_index = getattr(seed, "meta", {}).get("seed_index")
            normalized_seed_index = _int_or_none(seed_index)
            if normalized_seed_index is not None:
                individual.seed_index = normalized_seed_index
        accepted_group_key, accepted_family_key = _uds_request_keys(accepted_data)
        if hasattr(individual, "group_key") and accepted_group_key is not None:
            individual.group_key = accepted_group_key
        if hasattr(individual, "family_key") and accepted_family_key is not None:
            individual.family_key = accepted_family_key
        if hasattr(individual, "mutation_history"):
            individual.mutation_history = list(accepted_history)
        if hasattr(individual, "mutation_details"):
            individual.mutation_details = list(accepted_details)
        if hasattr(individual, "generation"):
            individual.generation = generation
    scheduled = create_test_case(
        test_id=str(case_id),
        name=f"genetic-case-{case_id}",
        data=accepted_data,
        priority="medium",
        timeout_s=max(0.1, float(default_timeout_s)),
        max_retries=0,
        metadata={
            "case_id": case_id,
            "seed": seed,
            "mutation": accepted_data,
            "generation": generation,
            "individual_id": individual.id,
            "lineage_history": list(getattr(individual, "mutation_history", []) or []),
            "lineage_details": list(getattr(individual, "mutation_details", []) or []),
            "mutation_history": list(accepted_history),
            "mutation_details": list(accepted_details),
            "sequence_plan": sequence_plan,
            "sequence_case": sequence_case,
        },
    )
    return scheduled, (
        seed,
        individual,
        case_id,
        accepted_data,
        accepted_history,
        accepted_details,
    )


def _execute_scheduled_case(
    *,
    executor: CaseExecutor,
    scheduled: ScheduledTestCase,
) -> ScheduledTestCase:
    async def _run_case() -> dict[str, Any]:
        return await asyncio.wait_for(
            executor.execute(scheduled),
            timeout=max(0.1, float(scheduled.timeout_s)),
        )

    scheduled.start_time = time.time()
    try:
        result = asyncio.run(_run_case())
        scheduled.result = result if isinstance(result, dict) else {}
    except asyncio.TimeoutError:
        scheduled.result = {
            "error_stage": "case_timeout",
            "error_message": f"case_timeout:{scheduled.timeout_s}s",
        }
        scheduled.error = str(scheduled.result["error_message"])
    except (RuntimeError, OSError, ValueError, TypeError) as exc:
        scheduled.result = {
            "error_stage": "case_error",
            "error_message": str(exc),
        }
        scheduled.error = str(exc)
    finally:
        scheduled.end_time = time.time()
    return scheduled


def _record_trace_rx(
    *,
    recorder: SessionRecorder,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    events: EventLogger,
    node_id: str,
    event_payload: dict[str, Any],
    case_id: int,
    response: Message,
    source: dict[str, Any],
    oracle: Any,
) -> int:
    rx_parsed, rx_observation, rx_parse_error, rx_payload_hex = _runtime_message_view(
        source,
        parsed_key="rx_parsed",
        error_key="rx_parse_error",
        payload_key="rx_payload_hex",
    )
    record_rx_runtime(
        recorder=recorder,
        metrics=metrics,
        monitor=monitor,
        events=events,
        node_id=node_id,
        event_base=event_payload,
        case_id=case_id,
        response=response,
        parsed=rx_parsed,
        observation=rx_observation,
        parse_error=rx_parse_error,
        payload_hex=rx_payload_hex,
    )
    oracle.on_rx(case_id=case_id, msg=response)
    return 1


def _template_seed_rank(
    *,
    protocol: Any,
    protocol_type: str,
    seed: Message,
    protocol_template: dict[str, Any] | None,
    selection_index: int,
) -> float:
    if isinstance(
        build_template_sequence_definition(
            protocol=protocol,
            protocol_type=protocol_type,
            seed=seed,
            template=protocol_template,
            selection_index=selection_index,
        ),
        dict,
    ):
        return 2.0
    if isinstance(
        build_template_execution_plan(
            protocol=protocol,
            protocol_type=protocol_type,
            seed=seed,
            template=protocol_template,
            selection_index=selection_index,
        ),
        dict,
    ):
        return 1.0
    return 0.0


def _direct_template_candidate(
    *,
    reference_data: bytes,
    protocol_type: str,
    protocol_template: dict[str, Any] | None,
    variation_key: int = 0,
    avoid_payloads: set[bytes] | None = None,
) -> tuple[bytes, list[str], list[dict[str, Any]]] | None:
    if not isinstance(protocol_template, dict) or not protocol_template:
        return None
    seen_keys: set[int] = set()
    variation_keys: list[int] = []
    key_offsets = [0, 1, 3, 7]
    if isinstance(avoid_payloads, set):
        key_offsets.extend([11, 17, 23, 29, 37, 47, 59, 71])
    key_offsets.append(-int(variation_key))
    for offset in key_offsets:
        candidate_key = int(variation_key) + int(offset)
        normalized_key = int(candidate_key) & ((1 << 64) - 1)
        if normalized_key in seen_keys:
            continue
        seen_keys.add(normalized_key)
        variation_keys.append(normalized_key)
    fallback: tuple[bytes, list[str], list[dict[str, Any]]] | None = None
    mutation_budgets = [1, 2] if isinstance(avoid_payloads, set) else [1]
    for mutation_budget in mutation_budgets:
        for candidate_key in variation_keys:
            seed_material = bytes(reference_data) + int(candidate_key).to_bytes(8, "big", signed=False)
            mutated, detail = template_mutate(
                reference_data,
                protocol_template,
                random.Random(int.from_bytes(hashlib.sha256(seed_material).digest()[:8], "big")),
                max_mutations=mutation_budget,
                protocol_hint=protocol_type,
                reference_data=reference_data,
            )
            if _candidate_has_effect(reference_data, mutated):
                candidate_detail = dict(detail) if isinstance(detail, dict) else {}
                candidate_detail["variation_key"] = int(candidate_key)
                candidate_detail["max_mutations"] = mutation_budget
                candidate = (mutated, ["direct+template"], [candidate_detail] if candidate_detail else [])
                if bytes(mutated) not in (avoid_payloads or set()):
                    return candidate
                if fallback is None:
                    fallback = candidate
    return fallback


def _sequence_plan_signature(sequence_plan: dict[str, Any] | None) -> str:
    if not isinstance(sequence_plan, dict):
        return ""
    parts: list[str] = [
        str(sequence_plan.get("source") or ""),
        str(sequence_plan.get("target_group") or ""),
    ]
    steps = sequence_plan.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, dict):
                continue
            group_key = str(step.get("group_key") or "")
            mutation_hex = str(step.get("mutation_hex") or step.get("sample_hex") or "")
            if group_key or mutation_hex:
                parts.append(f"{group_key}:{mutation_hex}")
    return "|".join(item for item in parts if item)


def _sequence_case_signature(sequence_case: dict[str, Any] | None) -> str:
    if not isinstance(sequence_case, dict):
        return ""
    parts: list[str] = [
        str(sequence_case.get("sequence_id") or ""),
        str(sequence_case.get("source") or ""),
        str(sequence_case.get("target_index") or ""),
    ]
    steps = sequence_case.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, dict):
                continue
            role = str(step.get("role") or "request")
            group_key = str(step.get("group_key") or "")
            mutation_hex = str(step.get("mutation_hex") or step.get("payload_hex") or "")
            if role or group_key or mutation_hex:
                parts.append(f"{role}:{group_key}:{mutation_hex}")
    return "|".join(item for item in parts if item)


def _candidate_schedule_key(
    *,
    data: bytes,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> str:
    base = bytes(data).hex()
    if isinstance(sequence_case, dict):
        signature = _sequence_case_signature(sequence_case)
        return f"{base}|sequence_case|{signature}" if signature else f"{base}|sequence_case"
    if isinstance(sequence_plan, dict):
        signature = _sequence_plan_signature(sequence_plan)
        return f"{base}|sequence_plan|{signature}" if signature else f"{base}|sequence_plan"
    return base


def _candidate_is_unique(
    *,
    data: bytes,
    scheduled_candidate_keys: set[str] | None,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> bool:
    if not isinstance(sequence_case, dict) and not isinstance(sequence_plan, dict):
        return True
    if not isinstance(scheduled_candidate_keys, set):
        return True
    candidate_key = _candidate_schedule_key(
        data=data,
        sequence_case=sequence_case,
        sequence_plan=sequence_plan,
    )
    return candidate_key not in scheduled_candidate_keys


def _baseline_probe_candidate(
    *,
    protocol_type: str,
    seed: Message,
    feedback_context: dict[str, Any] | None,
) -> CandidateSelection | None:
    if protocol_type != "uds" or not seed.data:
        return None
    sid = int(seed.data[0])
    if sid in OBJECT_TRACKED_SIDS:
        if _runtime_object_exhausted(feedback_context, bytes(seed.data)):
            return None
        request_record = _runtime_request_record(feedback_context, bytes(seed.data))
        if isinstance(request_record, dict):
            positive_count = int(request_record.get("positive_count", 0) or 0)
            negative_count = int(request_record.get("negative_count", 0) or 0)
            if positive_count > 0 or negative_count > 0:
                return None
    elif sid == 0x27 and len(seed.data) > 2:
        request_context = _uds_security_request_context(feedback_context, bytes(seed.data))
        if request_context is None or bool(request_context["family_exhausted"]):
            return None
        security_stage = request_context["security_stage"]
        if security_stage_blocks_probe(security_stage):
            return None
        if _feedback_bytes(feedback_context, "positive_security_keys"):
            return None
    else:
        return None
    return _selected_candidate(
        seed=seed,
        data=bytes(seed.data),
        history=["replay+baseline_probe"],
        details=[{"type": "baseline_probe", "request_hex": bytes(seed.data).hex()}],
    )


def _select_generation_candidate(
    *,
    fuzzer: Any,
    individual: Any,
    ordered_seeds: list[Message],
    seed_catalog: dict[str, Any],
    protocol: Any,
    protocol_type: str,
    protocol_template: dict[str, Any] | None,
    seed_runtime_stats: dict[str, dict[str, Any]],
    seed_runtime_meta: dict[str, dict[str, int]],
    sequence_runtime_stats: dict[str, dict[str, Any]],
    request_runtime_stats: dict[str, dict[str, Any]],
    current_case_id: int,
    candidate_attempts: int,
    scheduled_candidate_keys: set[str] | None = None,
    scheduled_payloads: set[bytes] | None = None,
) -> CandidateSelection | None:
    attempted_seed_keys: set[str] = set()
    fallback: CandidateSelection | None = None
    best_candidate: CandidateSelection | None = None
    seed_feedback_context = fuzzer.feedback_context_for_mutation(
        group_key=getattr(individual, "group_key", None),
        family_key=getattr(individual, "family_key", None),
    )
    if _is_seed_individual(individual):
        bootstrap_reference = bytes(getattr(individual, "reference_data", b"") or b"")
        bootstrap_seed = seed_catalog.get("by_data", {}).get(bootstrap_reference)
        if isinstance(bootstrap_seed, Message) and bootstrap_reference:
            bootstrap_entry = _ensure_request_runtime_entry(request_runtime_stats, bootstrap_reference)
            if int(bootstrap_entry.get("executions", 0) or 0) == 0:
                bootstrap_preconditions = _seed_bootstrap_precondition_steps(
                    protocol_type=protocol_type,
                    seed=bootstrap_seed,
                    ordered_seeds=ordered_seeds,
                    feedback_context=seed_feedback_context,
                )
                bootstrap_plan = (
                    _runtime_precondition_plan(
                        protocol_type=protocol_type,
                        target_bytes=bootstrap_reference,
                        precondition_steps=bootstrap_preconditions,
                        base_sequence_plan=None,
                        source="seed_bootstrap",
                    )
                    if bootstrap_preconditions
                    else None
                )
                bootstrap_candidate = _selected_candidate(
                    seed=bootstrap_seed,
                    data=bootstrap_reference,
                    history=["replay+seed_bootstrap"],
                    details=[{"type": "seed_bootstrap", "request_hex": bootstrap_reference.hex()}],
                    sequence_plan=bootstrap_plan,
                )
                selected, fallback = _consider_and_record_candidate(
                    seed_runtime_stats=seed_runtime_stats,
                    seed_runtime_meta=seed_runtime_meta,
                    seed=bootstrap_seed,
                    candidate_key="single_message:seed_bootstrap",
                    candidate=bootstrap_candidate,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    current_case_id=current_case_id,
                    feedback_context=seed_feedback_context,
                    scheduled_candidate_keys=scheduled_candidate_keys,
                    fallback=fallback,
                )
                best_candidate = _prefer_candidate_by_score(
                    current=best_candidate,
                    candidate=selected,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    feedback_context=seed_feedback_context,
                    current_case_id=current_case_id,
                )

    for attempt_index in range(candidate_attempts):
        seed = _resolve_seed_for_individual(
            individual,
            ordered_seeds,
            seed_catalog,
            protocol=protocol,
            protocol_type=protocol_type,
            protocol_template=protocol_template,
            seed_runtime_stats=seed_runtime_stats,
            seed_runtime_meta=seed_runtime_meta,
            request_runtime_stats=request_runtime_stats,
            feedback_context=seed_feedback_context,
            selection_index=current_case_id + attempt_index,
            excluded_keys=attempted_seed_keys,
        )
        if seed is None:
            break
        attempted_seed_keys.add(_seed_runtime_key(seed))
        _bind_individual_seed(individual, seed)
        feedback_context = fuzzer.feedback_context_for_mutation(
            group_key=getattr(individual, "group_key", None),
            family_key=getattr(individual, "family_key", None),
        )

        baseline_probe = _baseline_probe_candidate(
            protocol_type=protocol_type,
            seed=seed,
            feedback_context=feedback_context,
        )
        if baseline_probe is not None:
            selected, fallback = _consider_and_record_candidate(
                seed_runtime_stats=seed_runtime_stats,
                seed_runtime_meta=seed_runtime_meta,
                seed=seed,
                candidate_key="single_message:baseline_probe",
                candidate=baseline_probe,
                sequence_runtime_stats=sequence_runtime_stats,
                request_runtime_stats=request_runtime_stats,
                current_case_id=current_case_id,
                feedback_context=feedback_context,
                scheduled_candidate_keys=scheduled_candidate_keys,
                fallback=fallback,
            )
            best_candidate = _prefer_candidate_by_score(
                current=best_candidate,
                candidate=selected,
                sequence_runtime_stats=sequence_runtime_stats,
                request_runtime_stats=request_runtime_stats,
                feedback_context=feedback_context,
                current_case_id=current_case_id,
            )

        individual_history = list(getattr(individual, "mutation_history", []) or [])
        if individual_history and any(not str(item).startswith("replay+") for item in individual_history):
            current_payload = bytes(getattr(individual, "data", b"") or b"")
            current_preconditions: list[bytes] = []
            current_branch_best: CandidateSelection | None = None
            if current_payload:
                current_preconditions = _dynamic_precondition_steps_for_request(
                    protocol_type=protocol_type,
                    request_data=current_payload,
                    feedback_context=feedback_context,
                )
                if not _security_key_has_matching_seed_precondition(
                    feedback_context,
                    current_payload,
                    current_preconditions,
                ):
                    current_preconditions = []
                    current_payload = b""
            if current_payload and current_preconditions and (
                _request_needs_session_recovery(feedback_context, current_payload)
                or _request_needs_security_recovery(feedback_context, current_payload)
            ):
                recovery_details = list(getattr(individual, "mutation_details", []) or [])
                if not recovery_details:
                    recovery_details = [{"type": "negative_feedback", "request_hex": current_payload.hex()}]
                recovery_candidate = _runtime_recovery_candidate(
                    protocol_type=protocol_type,
                    seed=seed,
                    target_bytes=current_payload,
                    feedback_context=feedback_context,
                    history=individual_history,
                    details=recovery_details,
                    precondition_steps=current_preconditions,
                    base_sequence_plan=None,
                    plan_strategy="dynamic_generation_recovery",
                    bootstrap_strategy="dynamic_generation_recovery_bootstrap",
                )
                if recovery_candidate is not None:
                    selected, fallback = _consider_and_record_candidate(
                        seed_runtime_stats=seed_runtime_stats,
                        seed_runtime_meta=seed_runtime_meta,
                        seed=seed,
                        candidate_key="runtime_recovery:current",
                        candidate=recovery_candidate,
                        sequence_runtime_stats=sequence_runtime_stats,
                        request_runtime_stats=request_runtime_stats,
                        current_case_id=current_case_id,
                        feedback_context=feedback_context,
                        scheduled_candidate_keys=scheduled_candidate_keys,
                        fallback=fallback,
                    )
                    current_branch_best = _prefer_candidate_by_score(
                        current=current_branch_best,
                        candidate=selected,
                        sequence_runtime_stats=sequence_runtime_stats,
                        request_runtime_stats=request_runtime_stats,
                        feedback_context=feedback_context,
                        current_case_id=current_case_id,
                    )
            if current_payload:
                if not _lineage_replay_allowed(
                    feedback_context,
                    current_payload,
                    precondition_steps=current_preconditions,
                ):
                    retry_payload = _security_key_lineage_retry_target(
                        feedback_context,
                        current_payload,
                    )
                    if isinstance(retry_payload, (bytes, bytearray)) and bytes(retry_payload) and bytes(retry_payload) != current_payload:
                        retry_candidate = _selected_candidate(
                            seed=seed,
                            data=bytes(retry_payload),
                            history=["replay+security_seed_retry"],
                            details=[{"type": "security_seed_retry", "request_hex": bytes(retry_payload).hex()}],
                        )
                        selected, fallback = _consider_and_record_candidate(
                            seed_runtime_stats=seed_runtime_stats,
                            seed_runtime_meta=seed_runtime_meta,
                            seed=seed,
                            candidate_key="single_message:security_seed_retry",
                            candidate=retry_candidate,
                            sequence_runtime_stats=sequence_runtime_stats,
                            request_runtime_stats=request_runtime_stats,
                            current_case_id=current_case_id,
                            feedback_context=feedback_context,
                            scheduled_candidate_keys=scheduled_candidate_keys,
                            fallback=fallback,
                        )
                        current_branch_best = _prefer_candidate_by_score(
                            current=current_branch_best,
                            candidate=selected,
                            sequence_runtime_stats=sequence_runtime_stats,
                            request_runtime_stats=request_runtime_stats,
                            feedback_context=feedback_context,
                            current_case_id=current_case_id,
                        )
                    current_preconditions = []
                    current_payload = b""
            if current_payload:
                current_plan = (
                    _runtime_precondition_plan(
                        protocol_type=protocol_type,
                        target_bytes=current_payload,
                        precondition_steps=current_preconditions,
                        base_sequence_plan=None,
                        source="lineage_replay",
                    )
                    if current_preconditions
                    else None
                )
                lineage_candidate = _selected_candidate(
                    seed=seed,
                    data=current_payload,
                    history=individual_history,
                    details=list(getattr(individual, "mutation_details", []) or []),
                    sequence_plan=current_plan,
                )
                selected, fallback = _consider_and_record_candidate(
                    seed_runtime_stats=seed_runtime_stats,
                    seed_runtime_meta=seed_runtime_meta,
                    seed=seed,
                    candidate_key="lineage:current",
                    candidate=lineage_candidate,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    current_case_id=current_case_id,
                    feedback_context=feedback_context,
                    scheduled_candidate_keys=scheduled_candidate_keys,
                    fallback=fallback,
                )
                current_branch_best = _prefer_candidate_by_score(
                    current=current_branch_best,
                    candidate=selected,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    feedback_context=feedback_context,
                    current_case_id=current_case_id,
                )
            if current_branch_best is not None:
                best_candidate = _prefer_candidate_by_score(
                    current=best_candidate,
                    candidate=current_branch_best,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    feedback_context=feedback_context,
                    current_case_id=current_case_id,
                )

        candidate_bytes, attempt_history, attempt_details = _remutate_individual(fuzzer, individual)
        reference_payload = bytes(seed.data)
        sequence_definition = build_template_sequence_definition(
            protocol=protocol,
            protocol_type=protocol_type,
            seed=seed,
            template=protocol_template,
            selection_index=current_case_id,
        )
        if isinstance(sequence_definition, dict):
            sequence_steps = sequence_definition.get("steps")
            if isinstance(sequence_steps, list) and len(sequence_steps) >= 2:
                mutation_index = int(sequence_definition.get("target_index", len(sequence_steps) - 1))
                if mutation_index < 0 or mutation_index >= len(sequence_steps):
                    continue
                selected_step = sequence_steps[mutation_index] if mutation_index < len(sequence_steps) else None
                reference_payload = (
                    bytes.fromhex(str(selected_step.get("payload_hex") or ""))
                    if isinstance(selected_step, dict)
                    else b""
                )
                projected_bytes, projection_detail = _project_stateful_candidate(
                    candidate_data=candidate_bytes,
                    reference_data=reference_payload,
                    protocol_type=protocol_type,
                    protocol_template=protocol_template,
                )
                attempt_history, attempt_details = _apply_projection_detail(
                    history=attempt_history,
                    details=attempt_details,
                    projection_detail=projection_detail,
                )
                attempt_sequence_case = materialize_sequence_case(
                    sequence_definition=sequence_definition,
                    mutation_index=mutation_index,
                    mutation_bytes=projected_bytes,
                )
                attempt_scheduled_data = _sequence_case_target_data(attempt_sequence_case)
                template_history_groups: list[str] = []
                sequence_case_steps = attempt_sequence_case.get("steps") if isinstance(attempt_sequence_case, dict) else None
                target_index = int(attempt_sequence_case.get("target_index", 0)) if isinstance(attempt_sequence_case, dict) else 0
                if isinstance(sequence_case_steps, list) and target_index > 0:
                    for step in sequence_case_steps[:target_index]:
                        if not isinstance(step, dict):
                            continue
                        group_key = str(step.get("group_key") or "")
                        if group_key and group_key not in template_history_groups:
                            template_history_groups.append(group_key)
                dynamic_template_preconditions = _dynamic_precondition_steps_for_request(
                    protocol_type=protocol_type,
                    request_data=attempt_scheduled_data,
                    feedback_context=feedback_context,
                )
                dynamic_precondition_groups: list[str] = []
                for payload in dynamic_template_preconditions:
                    group_key, _ = _uds_request_keys(payload)
                    if group_key and group_key not in dynamic_precondition_groups:
                        dynamic_precondition_groups.append(group_key)
                missing_dynamic_preconditions = any(
                    group_key not in template_history_groups
                    for group_key in dynamic_precondition_groups
                )
                if (
                    attempt_scheduled_data
                    and dynamic_template_preconditions
                    and missing_dynamic_preconditions
                    and _security_key_has_matching_seed_precondition(
                        feedback_context,
                        attempt_scheduled_data,
                        dynamic_template_preconditions,
                    )
                ):
                    template_recovery_candidate = _runtime_recovery_candidate(
                        protocol_type=protocol_type,
                        seed=seed,
                        target_bytes=attempt_scheduled_data,
                        feedback_context=feedback_context,
                        history=attempt_history,
                        details=list(attempt_details),
                        precondition_steps=dynamic_template_preconditions,
                        base_sequence_plan=None,
                        plan_strategy="template_observed_recovery",
                        bootstrap_strategy="template_recovery_bootstrap",
                    )
                    if template_recovery_candidate is not None:
                        selected, fallback = _consider_and_record_candidate(
                            seed_runtime_stats=seed_runtime_stats,
                            seed_runtime_meta=seed_runtime_meta,
                            seed=seed,
                            candidate_key="sequence_case:runtime_recovery",
                            candidate=template_recovery_candidate,
                            sequence_runtime_stats=sequence_runtime_stats,
                            request_runtime_stats=request_runtime_stats,
                            current_case_id=current_case_id,
                            feedback_context=feedback_context,
                            scheduled_candidate_keys=scheduled_candidate_keys,
                            fallback=fallback,
                        )
                        best_candidate = _prefer_candidate_by_score(
                            current=best_candidate,
                            candidate=selected,
                            sequence_runtime_stats=sequence_runtime_stats,
                            request_runtime_stats=request_runtime_stats,
                            feedback_context=feedback_context,
                            current_case_id=current_case_id,
                        )
                projected_candidate: CandidateSelection | None = None
                projected_considered = False
                prefer_direct_template = isinstance(projection_detail, dict) and (
                    str(projection_detail.get("request_profile_type") or "") != "request_key"
                    or not bool(projection_detail.get("group_preserved", False))
                )
                if _candidate_has_effect(reference_payload, attempt_scheduled_data):
                    sequence_case_effective = _sequence_case_has_effect(attempt_sequence_case)
                    sequence_case_viable = _sequence_case_runtime_viable(
                        protocol_type=protocol_type,
                        feedback_context=feedback_context,
                        target_data=attempt_scheduled_data,
                        sequence_case=attempt_sequence_case,
                    )
                    if sequence_case_effective and sequence_case_viable:
                        projected_candidate = _selected_candidate(
                            seed=seed,
                            data=attempt_scheduled_data,
                            history=attempt_history,
                            details=attempt_details,
                            sequence_case=attempt_sequence_case,
                        )
                        if not prefer_direct_template:
                            projected_considered = True
                            selected, fallback = _consider_and_record_candidate(
                                seed_runtime_stats=seed_runtime_stats,
                                seed_runtime_meta=seed_runtime_meta,
                                seed=seed,
                                candidate_key="sequence_case:projected",
                                candidate=projected_candidate,
                                sequence_runtime_stats=sequence_runtime_stats,
                                request_runtime_stats=request_runtime_stats,
                                current_case_id=current_case_id,
                                feedback_context=feedback_context,
                                scheduled_candidate_keys=scheduled_candidate_keys,
                                fallback=fallback,
                            )
                            best_candidate = _prefer_candidate_by_score(
                                current=best_candidate,
                                candidate=selected,
                                sequence_runtime_stats=sequence_runtime_stats,
                                request_runtime_stats=request_runtime_stats,
                                feedback_context=feedback_context,
                                current_case_id=current_case_id,
                            )

                direct_template = _direct_template_candidate(
                    reference_data=reference_payload,
                    protocol_type=protocol_type,
                    protocol_template=protocol_template,
                    variation_key=current_case_id + attempt_index,
                    avoid_payloads=scheduled_payloads,
                )
                if direct_template is not None:
                    direct_bytes, direct_history, direct_details = direct_template
                    direct_sequence_case = materialize_sequence_case(
                        sequence_definition=sequence_definition,
                        mutation_index=mutation_index,
                        mutation_bytes=direct_bytes,
                    )
                    direct_scheduled_data = _sequence_case_target_data(direct_sequence_case)
                    if _sequence_case_has_effect(direct_sequence_case) and _sequence_case_runtime_viable(
                        protocol_type=protocol_type,
                        feedback_context=feedback_context,
                        target_data=direct_scheduled_data,
                        sequence_case=direct_sequence_case,
                    ):
                        direct_candidate = _selected_candidate(
                            seed=seed,
                            data=direct_scheduled_data,
                            history=direct_history,
                            details=direct_details,
                            sequence_case=direct_sequence_case,
                        )
                        selected, fallback = _consider_and_record_candidate(
                            seed_runtime_stats=seed_runtime_stats,
                            seed_runtime_meta=seed_runtime_meta,
                            seed=seed,
                            candidate_key="sequence_case:direct_template",
                            candidate=direct_candidate,
                            sequence_runtime_stats=sequence_runtime_stats,
                            request_runtime_stats=request_runtime_stats,
                            current_case_id=current_case_id,
                            feedback_context=feedback_context,
                            scheduled_candidate_keys=scheduled_candidate_keys,
                            fallback=fallback,
                        )
                        best_candidate = _prefer_candidate_by_score(
                            current=best_candidate,
                            candidate=selected,
                            sequence_runtime_stats=sequence_runtime_stats,
                            request_runtime_stats=request_runtime_stats,
                            feedback_context=feedback_context,
                            current_case_id=current_case_id,
                        )

                if projected_candidate is not None and not projected_considered:
                    selected, fallback = _consider_and_record_candidate(
                        seed_runtime_stats=seed_runtime_stats,
                        seed_runtime_meta=seed_runtime_meta,
                        seed=seed,
                        candidate_key="sequence_case:projected",
                        candidate=projected_candidate,
                        sequence_runtime_stats=sequence_runtime_stats,
                        request_runtime_stats=request_runtime_stats,
                        current_case_id=current_case_id,
                        feedback_context=feedback_context,
                        scheduled_candidate_keys=scheduled_candidate_keys,
                        fallback=fallback,
                    )
                    best_candidate = _prefer_candidate_by_score(
                        current=best_candidate,
                        candidate=selected,
                        sequence_runtime_stats=sequence_runtime_stats,
                        request_runtime_stats=request_runtime_stats,
                        feedback_context=feedback_context,
                        current_case_id=current_case_id,
                    )

                continue

        attempt_sequence_plan = build_template_execution_plan(
            protocol=protocol,
            protocol_type=protocol_type,
            seed=seed,
            template=protocol_template,
            selection_index=current_case_id,
        )
        followup_bytes = _stateful_followup_candidate(
            protocol_type=protocol_type,
            reference_data=bytes(seed.data),
            feedback_context=feedback_context,
        )
        attempt_scheduled_data = candidate_bytes
        if attempt_sequence_plan:
            projected_bytes, projection_detail = _project_stateful_candidate(
                candidate_data=candidate_bytes,
                reference_data=seed.data,
                protocol_type=protocol_type,
                protocol_template=protocol_template,
            )
            attempt_history, attempt_details = _apply_projection_detail(
                history=attempt_history,
                details=attempt_details,
                projection_detail=projection_detail,
            )
            attempt_scheduled_data = projected_bytes

        if _candidate_has_effect(seed.data, attempt_scheduled_data):
            selected = _selected_candidate(
                seed=seed,
                data=attempt_scheduled_data,
                history=attempt_history,
                details=attempt_details,
                sequence_plan=attempt_sequence_plan,
            )
            accepted, fallback = _consider_and_record_candidate(
                seed_runtime_stats=seed_runtime_stats,
                seed_runtime_meta=seed_runtime_meta,
                seed=seed,
                candidate_key="sequence_plan:projected" if attempt_sequence_plan else "single_message:mutated",
                candidate=selected,
                sequence_runtime_stats=sequence_runtime_stats,
                request_runtime_stats=request_runtime_stats,
                current_case_id=current_case_id,
                feedback_context=feedback_context,
                scheduled_candidate_keys=scheduled_candidate_keys,
                fallback=fallback,
            )
            best_candidate = _prefer_candidate_by_score(
                current=best_candidate,
                candidate=accepted,
                sequence_runtime_stats=sequence_runtime_stats,
                request_runtime_stats=request_runtime_stats,
                feedback_context=feedback_context,
                current_case_id=current_case_id,
            )
            if not attempt_sequence_plan:
                continue

        if followup_bytes is not None and not attempt_sequence_plan:
            followup_candidate = _runtime_followup_candidate_selection(
                seed=seed,
                protocol_type=protocol_type,
                followup_bytes=followup_bytes,
                feedback_context=feedback_context,
            )
            selected, fallback = _consider_and_record_candidate(
                seed_runtime_stats=seed_runtime_stats,
                seed_runtime_meta=seed_runtime_meta,
                seed=seed,
                candidate_key="single_message:stateful_followup",
                candidate=followup_candidate,
                sequence_runtime_stats=sequence_runtime_stats,
                request_runtime_stats=request_runtime_stats,
                current_case_id=current_case_id,
                feedback_context=feedback_context,
                scheduled_candidate_keys=scheduled_candidate_keys,
                fallback=fallback,
            )
            best_candidate = _prefer_candidate_by_score(
                current=best_candidate,
                candidate=selected,
                sequence_runtime_stats=sequence_runtime_stats,
                request_runtime_stats=request_runtime_stats,
                feedback_context=feedback_context,
                current_case_id=current_case_id,
            )

        if attempt_sequence_plan:
            if followup_bytes is not None:
                followup_candidate = _runtime_followup_candidate_selection(
                    seed=seed,
                    protocol_type=protocol_type,
                    followup_bytes=followup_bytes,
                    feedback_context=feedback_context,
                    base_sequence_plan=attempt_sequence_plan,
                    fallback_sequence_plan=attempt_sequence_plan,
                )
                selected, fallback = _consider_and_record_candidate(
                    seed_runtime_stats=seed_runtime_stats,
                    seed_runtime_meta=seed_runtime_meta,
                    seed=seed,
                    candidate_key="sequence_plan:stateful_followup",
                    candidate=followup_candidate,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    current_case_id=current_case_id,
                    feedback_context=feedback_context,
                    scheduled_candidate_keys=scheduled_candidate_keys,
                    fallback=fallback,
                )
                best_candidate = _prefer_candidate_by_score(
                    current=best_candidate,
                    candidate=selected,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    feedback_context=feedback_context,
                    current_case_id=current_case_id,
                )
                continue

            direct_template = _direct_template_candidate(
                reference_data=seed.data,
                protocol_type=protocol_type,
                protocol_template=protocol_template,
                variation_key=current_case_id + attempt_index,
                avoid_payloads=scheduled_payloads,
            )
            if direct_template is not None:
                direct_bytes, direct_history, direct_details = direct_template
                direct_candidate = _selected_candidate(
                    seed=seed,
                    data=direct_bytes,
                    history=direct_history,
                    details=direct_details,
                    sequence_plan=attempt_sequence_plan,
                )
                selected, fallback = _consider_and_record_candidate(
                    seed_runtime_stats=seed_runtime_stats,
                    seed_runtime_meta=seed_runtime_meta,
                    seed=seed,
                    candidate_key="sequence_plan:direct_template",
                    candidate=direct_candidate,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    current_case_id=current_case_id,
                    feedback_context=feedback_context,
                    scheduled_candidate_keys=scheduled_candidate_keys,
                    fallback=fallback,
                )
                best_candidate = _prefer_candidate_by_score(
                    current=best_candidate,
                    candidate=selected,
                    sequence_runtime_stats=sequence_runtime_stats,
                    request_runtime_stats=request_runtime_stats,
                    feedback_context=feedback_context,
                    current_case_id=current_case_id,
                )
                continue

    if best_candidate is not None:
        _bind_individual_seed(individual, best_candidate[0])
        return best_candidate
    return fallback


def run_genetic_strategy(
    *,
    run_id: str,
    campaign_name: str,
    protocol_type: str,
    protocol: Any,
    adapter_pool: Any,
    oracle: Any,
    paths: ArtifactPaths,
    cases: int,
    seeds: list[Message],
    genetic_cfg: dict[str, Any],
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    monitor_node_id: str,
    recorder: SessionRecorder,
    default_timeout_s: float,
    rx_timeout_s: float,
    require_rx: bool,
    interval_s: float,
    stability_policy: Any,
    testcase_builder: Callable[..., TestCase],
    fitness_builder: Callable[..., FitnessResult],
    case_offset: int = 0,
    template_refresh_hook: Callable[[int, int], tuple[dict[str, Any] | None, dict[str, Any] | None]] | None = None,
    seed_refresh_hook: Callable[[list[Message], list[TestCase], int], tuple[list[Message], dict[str, Any] | None]] | None = None,
) -> tuple[int, int, int, dict[str, Any], list[TestCase]]:
    events = EventLogger(paths.events_path)
    tx = rx = errors = 0
    testcase_records: list[TestCase] = []
    strategy_cfg = dict(genetic_cfg)
    configured_population_size = max(1, int(strategy_cfg.get("population_size", 100)))
    strategy_cfg["population_size"] = min(configured_population_size, max(1, int(cases)))
    protocol_template = strategy_cfg.get("protocol_template")
    template_summary = summarize_template_dict(protocol_template)
    template_bootstrap_cases = max(0, int(strategy_cfg.get("runtime_template_bootstrap_cases", 0) or 0))
    mutation_rate = float(strategy_cfg.get("mutation_rate", 0.1))
    adaptive_mutation = bool(strategy_cfg.get("adaptive_mutation", True))

    fuzzer = create_genetic_fuzzer(strategy_cfg)
    seed_pool = list(seeds)
    ordered_seeds = prioritize_runtime_seeds(
        protocol=protocol,
        protocol_type=protocol_type,
        seeds=seed_pool,
        template=protocol_template,
    )
    seed_runtime_stats = _init_seed_runtime_stats(ordered_seeds)
    seed_runtime_meta = _new_seed_runtime_meta()
    sequence_runtime_stats: dict[str, dict[str, Any]] = {}
    request_runtime_stats: dict[str, dict[str, Any]] = {}
    seed_catalog = _build_seed_catalog(ordered_seeds)
    for seed in ordered_seeds:
        _ensure_seed_runtime_entry(seed_runtime_stats, seed)
    fuzzer.initialize(ordered_seeds)
    population_size = max(1, fuzzer._population_size)
    candidate_attempts = max(1, int(strategy_cfg.get("candidate_attempts", 4)))
    sequence_case_count = 0
    sequence_plan_count = 0
    metrics.set_custom_metric(
        "strategy_profile",
        _strategy_profile(
            execution_unit="single_message",
            population_size=population_size,
            mutation_rate=mutation_rate,
            adaptive_mutation=adaptive_mutation,
            template_summary=template_summary,
            protocol_type=protocol_type,
            planned_sequence_cases=0,
            planned_precondition_cases=0,
        ),
    )

    executor = CaseExecutor(
        protocol=protocol,
        adapter_pool=adapter_pool,
        rx_timeout_s=rx_timeout_s,
        require_rx=require_rx,
        stability_policy=stability_policy,
    )

    case_id = int(case_offset)
    case_limit = int(case_offset) + int(cases)
    gen = 0
    last_template_refresh_case_count = 0
    scheduled_candidate_keys: set[str] = set()
    scheduled_payloads: set[bytes] = set()
    stall_recovery_used = False

    def _refresh_seed_order() -> None:
        nonlocal ordered_seeds, seed_catalog
        ordered_seeds = prioritize_runtime_seeds(
            protocol=protocol,
            protocol_type=protocol_type,
            seeds=seed_pool,
            template=protocol_template,
        )
        seed_catalog = _build_seed_catalog(ordered_seeds)
        for seed in ordered_seeds:
            _ensure_seed_runtime_entry(seed_runtime_stats, seed)

    def _apply_refreshed_template(
        refreshed_template: dict[str, Any],
        refresh_meta: dict[str, Any] | None,
        *,
        generation_index: int,
        executed_cases: int,
        rebuild_population: bool,
        phase: str,
    ) -> None:
        nonlocal protocol_template, template_summary
        protocol_template = refreshed_template
        strategy_cfg["protocol_template"] = refreshed_template
        template_summary = summarize_template_dict(refreshed_template)
        fuzzer.update_protocol_template(refreshed_template)
        _refresh_seed_order()

        refresh_details = dict(refresh_meta or {})
        refresh_details.setdefault("generation", generation_index)
        refresh_details.setdefault("case_count", executed_cases)
        refresh_details["phase"] = phase
        refresh_details["population_rebuilt"] = rebuild_population
        refresh_details["seed_count"] = len(ordered_seeds)

        if rebuild_population:
            rebuilt_population_size = fuzzer.rebuild_population(ordered_seeds)
            refresh_details["rebuilt_population_size"] = rebuilt_population_size

        metrics.set_custom_metric("template_refresh", refresh_details)

    try:
        while case_id < case_limit:
            generation_testcases: list[TestCase] = []
            if gen > 0:
                fuzzer.evolve()
            generation_has_cases = False
            for individual in _ordered_generation_population(fuzzer._population):
                pending_selected_candidate: CandidateSelection | None = None
                immediate_followup_depth = 0
                while case_id < case_limit:
                    current_case_id = case_id
                    if pending_selected_candidate is None:
                        selected_candidate = _select_generation_candidate(
                            fuzzer=fuzzer,
                            individual=individual,
                            ordered_seeds=ordered_seeds,
                            seed_catalog=seed_catalog,
                            protocol=protocol,
                            protocol_type=protocol_type,
                            protocol_template=protocol_template,
                            seed_runtime_stats=seed_runtime_stats,
                            seed_runtime_meta=seed_runtime_meta,
                            sequence_runtime_stats=sequence_runtime_stats,
                            request_runtime_stats=request_runtime_stats,
                            current_case_id=current_case_id,
                            candidate_attempts=candidate_attempts,
                            scheduled_candidate_keys=scheduled_candidate_keys,
                            scheduled_payloads=scheduled_payloads,
                        )
                    else:
                        selected_candidate = pending_selected_candidate
                        pending_selected_candidate = None
                        immediate_followup_depth += 1
                    if selected_candidate is None:
                        break
                    (
                        accepted_seed,
                        accepted_data,
                        accepted_history,
                        accepted_details,
                        sequence_case,
                        sequence_plan,
                    ) = selected_candidate
                    seed_entry = _ensure_seed_runtime_entry(seed_runtime_stats, accepted_seed)
                    seed_entry["scheduled"] = int(seed_entry.get("scheduled", 0) or 0) + 1
                    if sequence_case is not None:
                        sequence_case_count += 1
                    elif sequence_plan is not None:
                        sequence_plan_count += 1
                    scheduled_candidate_keys.add(
                        _candidate_schedule_key(
                            data=bytes(accepted_data),
                            sequence_case=sequence_case,
                            sequence_plan=sequence_plan,
                        )
                    )
                    scheduled_payloads.add(bytes(accepted_data))
                    _record_sequence_scheduled(
                        sequence_runtime_stats,
                        sequence_case=sequence_case,
                        sequence_plan=sequence_plan,
                    )
                    _record_request_scheduled(
                        request_runtime_stats,
                        bytes(accepted_data),
                    )
                    scheduled, generation_case = _schedule_generation_case(
                        individual=individual,
                        seed=accepted_seed,
                        case_id=current_case_id,
                        generation=gen,
                        accepted_data=accepted_data,
                        accepted_history=accepted_history,
                        accepted_details=accepted_details,
                        sequence_plan=sequence_plan,
                        sequence_case=sequence_case,
                        default_timeout_s=default_timeout_s,
                    )
                    case_id += 1
                    generation_has_cases = True
                    (
                        seed,
                        individual,
                        current_case_id,
                        scheduled_data,
                        case_mutation_history,
                        case_mutation_details,
                    ) = generation_case
                    completed = _execute_scheduled_case(
                        executor=executor,
                        scheduled=scheduled,
                    )

                    result = completed.result if isinstance(completed.result, dict) else {}
                    tx_msg = result.get("tx_msg")
                    if not isinstance(tx_msg, Message):
                        tx_msg = protocol.build_tx(seed, scheduled_data)

                    result_view = _runtime_result_view(result)
                    tx_parsed = result_view["tx_parsed"]
                    tx_observation = result_view["tx_observation"]
                    tx_parse_error = result_view["tx_parse_error"]
                    tx_payload_hex = result_view["tx_payload_hex"]
                    rx_parsed = result_view["rx_parsed"]
                    rx_observation = result_view["rx_observation"]
                    rx_parse_error = result_view["rx_parse_error"]
                    rx_payload_hex = result_view["rx_payload_hex"]
                    sequence_plan = result_view["sequence_plan"]
                    precondition_trace = result_view["precondition_trace"]
                    sequence_case = result_view["sequence_case"]
                    sequence_trace = result_view["sequence_trace"]
                    error_stage = result_view["error_stage"]
                    error_message = result_view["error_message"]
                    timed_out = result_view["timed_out"]
                    response = result_view["response"]
                    transition_event_meta = build_transition_event_metadata(
                        sequence_case=sequence_case,
                        sequence_plan=sequence_plan,
                    )
                    transition_observation = evaluate_transition_observation(
                        sequence_case=sequence_case,
                        sequence_plan=sequence_plan,
                        precondition_trace=precondition_trace,
                        sequence_trace=sequence_trace,
                        tx_observation=tx_observation,
                        rx_observation=rx_observation,
                        error_stage=error_stage,
                        required_rx_timeout=timed_out,
                    )

                    if precondition_trace:
                        step_tx_count, step_rx_count = _record_trace_steps(
                            trace=precondition_trace,
                            stage="precondition",
                            run_id=run_id,
                            campaign_name=campaign_name,
                            case_id=current_case_id,
                            protocol_type=protocol_type,
                            generation=gen,
                            individual_id=individual.id,
                            recorder=recorder,
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            oracle=oracle,
                            transition_event_meta=transition_event_meta,
                            runtime_feedback_hook=fuzzer.observe_runtime_feedback,
                        )
                        tx += step_tx_count
                        rx += step_rx_count

                    if sequence_trace:
                        step_tx_count, step_rx_count = _record_trace_steps(
                            trace=sequence_trace,
                            stage="sequence",
                            run_id=run_id,
                            campaign_name=campaign_name,
                            case_id=current_case_id,
                            protocol_type=protocol_type,
                            generation=gen,
                            individual_id=individual.id,
                            recorder=recorder,
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            oracle=oracle,
                            transition_event_meta=transition_event_meta,
                            mutation_history=case_mutation_history,
                            mutation_details=case_mutation_details,
                            sequence_case=sequence_case,
                            runtime_feedback_hook=fuzzer.observe_runtime_feedback,
                        )
                        tx += step_tx_count
                        rx += step_rx_count

                    evt_base = _case_event_base(
                        run_id=run_id,
                        campaign_name=campaign_name,
                        case_id=current_case_id,
                        protocol_type=protocol_type,
                        generation=gen,
                        individual_id=individual.id,
                        transition_event_meta=transition_event_meta,
                        sequence_trace=sequence_trace,
                    )
                    if not sequence_trace:
                        tx += _record_trace_tx(
                            recorder=recorder,
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            event_payload=evt_base,
                            case_id=current_case_id,
                            tx_msg=tx_msg,
                            source=result,
                            oracle=oracle,
                            mutation_event=_main_mutation_event(
                                seed=seed,
                                scheduled_data=scheduled_data,
                                tx_msg=tx_msg,
                                mutation_history=case_mutation_history,
                                mutation_details=case_mutation_details,
                                transition_event_meta=transition_event_meta,
                            ),
                        )

                    if error_stage:
                        errors += 1
                        oracle.on_error(case_id=current_case_id, error=error_message or error_stage)
                        record_error_runtime(
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            event_base=evt_base,
                            error_stage=error_stage,
                            error_message=error_message,
                        )
                    elif isinstance(response, Message):
                        if not sequence_trace:
                            rx += _record_trace_rx(
                                recorder=recorder,
                                metrics=metrics,
                                monitor=monitor,
                                events=events,
                                node_id=monitor_node_id,
                                event_payload=evt_base,
                                case_id=current_case_id,
                                response=response,
                                source=result,
                                oracle=oracle,
                            )
                    elif timed_out:
                        oracle.on_error(case_id=current_case_id, error="rx_timeout")
                        record_timeout_runtime(
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            event_base=evt_base,
                            rx_timeout_s=rx_timeout_s,
                        )
                    else:
                        metrics.record_execution(success=True)

                    latency_ms = _completed_latency_ms(completed)
                    latency_s = latency_ms / 1000.0
                    case_error_stage, case_error_message = _case_runtime_labels(
                        error_stage=error_stage,
                        error_message=error_message,
                        timed_out=timed_out,
                    )
                    case_metadata_base = _case_metadata_base(
                        generation=gen,
                        individual_id=individual.id,
                        mutation_history=case_mutation_history,
                        mutation_details=case_mutation_details,
                        sequence_plan=sequence_plan,
                        precondition_trace=precondition_trace,
                        sequence_case=sequence_case,
                        sequence_trace=sequence_trace,
                        transition_observation=transition_observation,
                    )

                    testcase_records.append(
                        testcase_builder(
                            case_id=current_case_id,
                            protocol_type=protocol_type,
                            request_data=tx_msg.data,
                            response_data=response.data if isinstance(response, Message) else None,
                            timestamp=completed.start_time,
                            response_time_ms=latency_ms,
                            error_stage=case_error_stage,
                            error_message=case_error_message,
                            metadata=build_testcase_metadata(
                                base=case_metadata_base,
                                tx_observation=tx_observation,
                                response=response,
                                rx_observation=rx_observation,
                            ),
                        )
                    )
                    generation_testcases.append(testcase_records[-1])

                    fitness_result = fitness_builder(
                        response=response,
                        tx_data=tx_msg.data,
                        tx_parsed=tx_parsed,
                        rx_parsed=rx_parsed,
                        error_stage=case_error_stage,
                        latency_s=latency_s,
                        sequence_trace=sequence_trace,
                        sequence_case=sequence_case,
                        sequence_plan=sequence_plan,
                        mutation_details=case_metadata_base["mutation_details"],
                        transition_observation=transition_observation,
                    )
                    fuzzer.observe_runtime_feedback(
                        tx_data=tx_msg.data,
                        rx_data=response.data if isinstance(response, Message) else None,
                        precondition_trace=precondition_trace,
                        error=case_error_stage,
                    )
                    fuzzer.evaluate_fitness(individual, fitness_result)
                    _record_trace_request_executions(
                        request_runtime_stats,
                        precondition_trace=precondition_trace,
                        sequence_trace=sequence_trace,
                    )
                    _record_seed_execution(
                        seed_runtime_stats,
                        seed_runtime_meta,
                        seed,
                        response=response,
                        error_stage=error_stage,
                        timed_out=timed_out,
                        transition_observation=transition_observation,
                    )
                    _record_request_execution(
                        request_runtime_stats,
                        data=tx_msg.data,
                        response=response if isinstance(response, Message) else None,
                        error_stage=error_stage,
                        timed_out=timed_out,
                        transition_observation=transition_observation,
                    )
                    _record_sequence_execution(
                        sequence_runtime_stats,
                        sequence_case=sequence_case,
                        sequence_plan=sequence_plan,
                        transition_observation=transition_observation,
                    )

                    executed_cases = case_id - case_offset
                    if (
                        template_refresh_hook is not None
                        and template_summary is None
                        and template_bootstrap_cases > 0
                        and executed_cases - last_template_refresh_case_count >= template_bootstrap_cases
                    ):
                        refreshed_template, refresh_meta = template_refresh_hook(gen + 1, executed_cases)
                        last_template_refresh_case_count = executed_cases
                        if refreshed_template is not None:
                            _apply_refreshed_template(
                                refreshed_template,
                                refresh_meta,
                                generation_index=gen + 1,
                                executed_cases=executed_cases,
                                rebuild_population=False,
                                phase="bootstrap_cases",
                            )

                    metrics.heartbeat()
                    if interval_s > 0:
                        time.sleep(interval_s)

                    request_group_key, request_family_key = _uds_request_keys(tx_msg.data)
                    feedback_context = fuzzer.feedback_context_for_mutation(
                        group_key=request_group_key,
                        family_key=request_family_key,
                    )
                    pending_selected_candidate = _immediate_runtime_followup_candidate(
                        protocol_type=protocol_type,
                        tx_data=tx_msg.data,
                        rx_data=response.data if isinstance(response, Message) else None,
                        seed_meta=dict(getattr(seed, "meta", {}) or {}),
                        current_sequence_plan=sequence_plan,
                        feedback_context=feedback_context,
                        protocol_template=protocol_template,
                        seed_catalog=seed_catalog,
                        request_runtime_stats=request_runtime_stats,
                        current_case_id=case_id,
                    )
                    pending_selected_candidate, immediate_fallback = _consider_candidate(
                        candidate=pending_selected_candidate,
                        sequence_runtime_stats=sequence_runtime_stats,
                        request_runtime_stats=request_runtime_stats,
                        current_case_id=case_id,
                        feedback_context=feedback_context,
                        scheduled_candidate_keys=scheduled_candidate_keys,
                        fallback=None,
                    )
                    immediate_best = pending_selected_candidate
                    if pending_selected_candidate is None:
                        trace_followup_candidates = _trace_runtime_followup_candidates(
                            protocol_type=protocol_type,
                            precondition_trace=precondition_trace,
                            sequence_trace=sequence_trace,
                            seed_meta=dict(getattr(seed, "meta", {}) or {}),
                            feedback_context=feedback_context,
                            protocol_template=protocol_template,
                            seed_catalog=seed_catalog,
                            request_runtime_stats=request_runtime_stats,
                            current_case_id=case_id,
                        )
                        for trace_candidate in trace_followup_candidates:
                            selected_trace_candidate, immediate_fallback = _consider_candidate(
                                candidate=trace_candidate,
                                sequence_runtime_stats=sequence_runtime_stats,
                                request_runtime_stats=request_runtime_stats,
                                current_case_id=case_id,
                                feedback_context=feedback_context,
                                scheduled_candidate_keys=scheduled_candidate_keys,
                                fallback=immediate_fallback,
                            )
                            immediate_best = _prefer_candidate_by_score(
                                current=immediate_best,
                                candidate=selected_trace_candidate,
                                sequence_runtime_stats=sequence_runtime_stats,
                                request_runtime_stats=request_runtime_stats,
                                feedback_context=feedback_context,
                                current_case_id=case_id,
                            )
                    pending_selected_candidate = immediate_best
                    if pending_selected_candidate is None and immediate_fallback is not None:
                        pending_selected_candidate = immediate_fallback
                    if pending_selected_candidate is None:
                        break
                    if immediate_followup_depth >= 1:
                        pending_selected_candidate = None
                        break
                    if (
                        gen == 0
                        and _seed_bootstrap_pending(ordered_seeds, request_runtime_stats)
                        and not _candidate_is_live_runtime_followup(pending_selected_candidate)
                    ):
                        pending_selected_candidate = None
                        break

            if not generation_has_cases:
                runtime_wait_s = _runtime_retry_wait_seconds(fuzzer)
                if runtime_wait_s > 0.0:
                    time.sleep(min(runtime_wait_s, 5.0))
                    stall_recovery_used = False
                    continue
                if not stall_recovery_used and _reset_active_request_cooldowns(
                    request_runtime_stats,
                    current_case_id=case_id,
                ):
                    stall_recovery_used = True
                    continue
                break
            stall_recovery_used = False

            if seed_refresh_hook is not None and generation_testcases:
                seed_pool, _ = seed_refresh_hook(seed_pool, generation_testcases, gen + 1)
                _refresh_seed_order()

            if template_refresh_hook is not None and case_id < case_limit:
                executed_cases = case_id - case_offset
                if executed_cases <= last_template_refresh_case_count:
                    refreshed_template = None
                    refresh_meta = None
                else:
                    refreshed_template, refresh_meta = template_refresh_hook(gen + 1, executed_cases)
                    last_template_refresh_case_count = executed_cases
                if refreshed_template is not None:
                    _apply_refreshed_template(
                        refreshed_template,
                        refresh_meta,
                        generation_index=gen + 1,
                        executed_cases=executed_cases,
                        rebuild_population=True,
                        phase="generation_boundary",
                    )
            gen += 1
    finally:
        events.close()

    execution_unit = "single_message"
    if sequence_case_count and sequence_plan_count:
        execution_unit = "mixed_sequence_modes"
    elif sequence_case_count:
        execution_unit = "message_sequence"
    elif sequence_plan_count:
        execution_unit = "message_with_preconditions"

    metrics.set_custom_metric(
        "strategy_profile",
        _strategy_profile(
            execution_unit=execution_unit,
            population_size=population_size,
            mutation_rate=mutation_rate,
            adaptive_mutation=adaptive_mutation,
            template_summary=template_summary,
            protocol_type=protocol_type,
            planned_sequence_cases=sequence_case_count,
            planned_precondition_cases=sequence_plan_count,
        ),
    )

    return tx, rx, errors, fuzzer.get_statistics(), testcase_records
