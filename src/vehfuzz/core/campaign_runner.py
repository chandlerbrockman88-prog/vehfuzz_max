from __future__ import annotations

import hashlib
import json
import os
import random
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vehfuzz.adapters.pool import (
    AdapterPool,
    create_adapter_pool,
    create_stability_policy,
)
from vehfuzz.output.artifacts import ArtifactPaths, EventLogger
from vehfuzz.output.runtime_reports import (
    artifact_index,
    write_summary,
)
from vehfuzz.runners.boofuzz_runner import run_boofuzz_campaign
from vehfuzz.corpus.corpus import load_seed_messages
from vehfuzz.analysis.metrics import MetricsCollector, create_metrics_collector
from vehfuzz.config.models import TestCase, build_test_target
from vehfuzz.output.monitor import RealtimeMonitor, create_monitor
from vehfuzz.core.blackbox_results import (
    finalize_blackbox_outputs,
)
from vehfuzz.core.blackbox_runtime import response_to_fitness_result
from vehfuzz.core.mutators.template import normalize_template_dict, summarize_template_dict
from vehfuzz.core.runtime_corpus import update_runtime_seed_pool
from vehfuzz.core.reverse_runtime import build_runtime_reverse_outputs
from vehfuzz.core.strategies import run_basic_strategy, run_genetic_strategy
from vehfuzz.core.plugins import Message, create_oracle, create_protocol, load_builtin_plugins
from vehfuzz.utils.replay import create_recorder
from vehfuzz.core.scheduler import ScheduleMode


@dataclass(frozen=True)
class RunStats:
    cases: int
    tx: int
    rx: int
    errors: int
    anomalies: int
    duration_s: float


def _as_mapping(value: Any, field_name: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be a mapping")
    return dict(value)


def _monitor_bus_type(protocol_type: str) -> str:
    normalized = protocol_type.lower().strip()
    if normalized in {"can", "can_fd", "canfd", "j1939", "uds"}:
        return "can"
    if normalized in {"doip", "someip", "someip_sd", "ethernet"}:
        return "ethernet"
    if normalized.startswith("bluetooth"):
        return "bluetooth"
    if normalized in {"wifi", "802.11"}:
        return "wifi"
    return "serial"


def _build_report_base(
    *,
    run_id: str,
    campaign_name: str,
    backend_type: str,
    strategy_type: str | None,
    mode: str,
    protocol_type: str,
    stats: dict[str, Any],
    oracle_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    report = {
        "run_id": run_id,
        "campaign": campaign_name,
        "backend": backend_type,
        "strategy": strategy_type,
        "mode": mode,
        "protocol": protocol_type,
        "stats": stats,
    }
    if oracle_summary is not None:
        report["oracle"] = oracle_summary
    return report


def _normalize_oracle_summary(oracle_summary: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(oracle_summary, dict):
        return {}

    summary_type = str(oracle_summary.get("type") or "unknown")
    normalized = {"type": summary_type}

    if summary_type in {"basic", "boofuzz"}:
        return normalized

    if summary_type == "anomaly":
        normalized["anomaly_by_category"] = dict(oracle_summary.get("by_category", {}))
        normalized["anomaly_by_severity"] = dict(oracle_summary.get("by_severity", {}))
        timing = oracle_summary.get("timing")
        if isinstance(timing, dict) and timing:
            normalized["timing"] = dict(timing)
        return normalized

    if summary_type == "crash_classifier":
        normalized["crash_summary"] = {
            "unique_crashes": int(oracle_summary.get("unique_crashes", 0) or 0),
            "total_crashes": int(oracle_summary.get("total_crashes", 0) or 0),
            "by_category": dict(oracle_summary.get("by_category", {})),
            "by_severity": dict(oracle_summary.get("by_severity", {})),
        }
        return normalized

    if summary_type == "ml":
        return normalized

    if summary_type == "composite":
        child_oracles: list[dict[str, Any]] = []
        for item in oracle_summary.get("oracles", []) or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("type") or "").strip()
            if not name:
                continue

            child_summary: dict[str, Any] = {"type": name}
            if item.get("anomalies") is not None:
                child_summary["anomalies"] = int(item.get("anomalies", 0) or 0)

            if name == "anomaly":
                child_summary["anomaly_by_category"] = dict(item.get("by_category", {}))
                child_summary["anomaly_by_severity"] = dict(item.get("by_severity", {}))
                timing = item.get("timing")
                if isinstance(timing, dict) and timing:
                    child_summary["timing"] = dict(timing)
            elif name == "crash_classifier":
                child_summary["crash_summary"] = {
                    "unique_crashes": int(item.get("unique_crashes", 0) or 0),
                    "total_crashes": int(item.get("total_crashes", 0) or 0),
                    "by_category": dict(item.get("by_category", {})),
                    "by_severity": dict(item.get("by_severity", {})),
                }

            child_oracles.append(child_summary)

        if child_oracles:
            normalized["child_oracles"] = child_oracles

        for item in child_oracles:
            item_type = str(item.get("type") or "")
            if item_type == "anomaly":
                normalized["anomaly_by_category"] = dict(item.get("anomaly_by_category", {}))
                normalized["anomaly_by_severity"] = dict(item.get("anomaly_by_severity", {}))
                timing = item.get("timing")
                if isinstance(timing, dict) and timing:
                    normalized["timing"] = dict(timing)
            elif item_type == "crash_classifier":
                crash_summary = item.get("crash_summary")
                if isinstance(crash_summary, dict):
                    normalized["crash_summary"] = {
                        "unique_crashes": int(crash_summary.get("unique_crashes", 0) or 0),
                        "total_crashes": int(crash_summary.get("total_crashes", 0) or 0),
                        "by_category": dict(crash_summary.get("by_category", {})),
                        "by_severity": dict(crash_summary.get("by_severity", {})),
                    }

        findings = oracle_summary.get("findings")
        if isinstance(findings, dict):
            anomaly_summary = findings.get("anomaly_summary")
            if isinstance(anomaly_summary, dict):
                normalized["anomaly_by_category"] = dict(anomaly_summary.get("by_category", {}))
                normalized["anomaly_by_severity"] = dict(anomaly_summary.get("by_severity", {}))
            crash_summary = findings.get("crash_summary")
            if isinstance(crash_summary, dict):
                normalized["crash_summary"] = {
                    "unique_crashes": int(crash_summary.get("unique_crashes", 0) or 0),
                    "total_crashes": int(crash_summary.get("total_crashes", 0) or 0),
                    "by_category": dict(crash_summary.get("by_category", {})),
                    "by_severity": dict(crash_summary.get("by_severity", {})),
                }
        return normalized

    return normalized


def _finalize_runtime_report(
    *,
    report: dict[str, Any],
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    recorder: Any,
    session_result: dict[str, Any],
    extra_artifacts: dict[str, str] | None = None,
) -> tuple[dict[str, Any], Any]:
    report["metrics"] = metrics.get_summary()
    report["monitor"] = monitor.get_summary()
    session = recorder.end_session(result=session_result)
    replay_session_file = f"{session.session_id}.json" if session is not None else None
    report["artifacts"] = artifact_index(
        replay_session_file=replay_session_file,
        extra=extra_artifacts,
    )
    return report, session


def _response_type_from_case(*, rx_hex: str | None, error_stage: str | None, error_message: str | None) -> str:
    if error_stage:
        if error_stage == "rx_timeout":
            return "timeout"
        if error_message and "timeout" in error_message.lower():
            return "timeout"
        return "error"
    if not rx_hex:
        return "timeout"
    try:
        response = bytes.fromhex(rx_hex)
    except ValueError:
        return "unknown"
    if response[:1] == b"\x7f":
        return "negative"
    return "positive"


def _iso_to_timestamp(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except ValueError:
        return None


def _build_runtime_testcase(
    *,
    case_id: str | int,
    protocol_type: str,
    request_data: bytes,
    response_data: bytes | None,
    timestamp: float | None,
    response_time_ms: float,
    error_stage: str | None,
    error_message: str | None,
    metadata: dict[str, Any] | None = None,
) -> TestCase:
    response_type = _response_type_from_case(
        rx_hex=response_data.hex() if isinstance(response_data, (bytes, bytearray)) else None,
        error_stage=error_stage,
        error_message=error_message,
    )
    anomaly_detected = bool(error_stage)
    testcase_metadata = dict(metadata or {})
    if error_message is not None:
        testcase_metadata["error_message"] = error_message
    if error_stage is not None:
        testcase_metadata["error_stage"] = error_stage
    anomaly_type = _classify_runtime_anomaly(
        error_stage=error_stage,
        error_message=error_message,
    )

    return TestCase(
        case_id=str(case_id),
        timestamp=timestamp if timestamp is not None else datetime.now(timezone.utc).timestamp(),
        request_data=bytes(request_data),
        request_protocol=protocol_type,
        response_data=bytes(response_data) if isinstance(response_data, (bytes, bytearray)) else None,
        response_time_ms=max(0.0, float(response_time_ms)),
        response_type=response_type,
        state_before=None,
        state_after=None,
        anomaly_detected=anomaly_detected,
        anomaly_score=1.0 if anomaly_detected else 0.0,
        anomaly_type=anomaly_type if anomaly_detected else None,
        metadata=testcase_metadata,
    )


def _classify_runtime_anomaly(*, error_stage: str | None, error_message: str | None) -> str | None:
    if error_stage is None and error_message is None:
        return None
    stage = str(error_stage or "").strip().lower()
    message = str(error_message or "").strip().lower()
    text = f"{stage} {message}".strip()

    if "rx_timeout" in stage or "timeout" in text:
        return "timeout"
    if any(token in text for token in ("disconnect", "reset", "refused", "broken pipe", "closed", "restart", "crash")):
        return "connection_failure"
    if "parse" in text or "malformed" in text:
        return "parse_error"
    if stage.startswith("precondition_"):
        return "precondition_failure"
    if stage.startswith("sequence_"):
        return "sequence_failure"
    return "runtime_error"


def _scheduler_mode_from_campaign(value: Any) -> ScheduleMode:
    if value is None:
        return ScheduleMode.SEQUENTIAL
    raw = str(value).strip().lower()
    mapping = {
        "sequential": ScheduleMode.SEQUENTIAL,
        "parallel": ScheduleMode.PARALLEL,
    }
    if raw not in mapping:
        raise ValueError(f"Unsupported campaign.schedule.mode: {raw}")
    return mapping[raw]


def _read_protocol_template(template_path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(template_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid template JSON: {template_path}") from exc
    try:
        return normalize_template_dict(raw)
    except ValueError as exc:
        raise ValueError(f"invalid protocol template: {template_path}: {exc}") from exc


def _resolve_template_reference_path(config_dir: Path, candidate: Any) -> Path:
    path = Path(str(candidate))
    if not path.is_absolute():
        path = config_dir / path
    return path


def _render_template_selection_path(
    *,
    config_dir: Path,
    resolved_path: Path,
) -> str:
    try:
        return Path(os.path.relpath(resolved_path, start=config_dir)).as_posix()
    except ValueError:
        return resolved_path.as_posix()


def _resolve_selected_template_path(
    *,
    config_dir: Path,
    mode: str,
    candidate: Any,
    version: int | None = None,
) -> Path:
    if candidate is None:
        raise ValueError(f"campaign.template.path is required for source={mode}")

    base_path = _resolve_template_reference_path(config_dir, candidate)
    if mode == "config":
        if not base_path.is_file():
            raise ValueError(f"template_path not found: {base_path}")
        return base_path

    if mode == "active":
        if base_path.is_file():
            return base_path
        candidates = (
            base_path / "active_protocol_template.json",
            base_path / "reverse" / "active_protocol_template.json",
        )
        for item in candidates:
            if item.is_file():
                return item
        raise ValueError(f"active template not found under: {base_path}")

    if mode == "latest_reverse":
        if base_path.is_file():
            return base_path
        candidates = (
            base_path / "protocol_template.json",
            base_path / "reverse" / "protocol_template.json",
        )
        for item in candidates:
            if item.is_file():
                return item
        raise ValueError(f"reverse template not found under: {base_path}")

    if mode == "version":
        if version is None or int(version) <= 0:
            raise ValueError("campaign.template.version must be > 0 for source=version")
        version_number = int(version)
        if base_path.is_file() and base_path.name.startswith("template_") and base_path.suffix.lower() == ".json":
            return base_path
        if base_path.is_file() and base_path.name == "index.json":
            versions_dir = base_path.parent
        elif base_path.is_dir() and base_path.name == "versions":
            versions_dir = base_path
        elif base_path.is_dir() and (base_path / "versions").is_dir():
            versions_dir = base_path / "versions"
        elif base_path.is_dir() and (base_path / "reverse" / "versions").is_dir():
            versions_dir = base_path / "reverse" / "versions"
        else:
            raise ValueError(f"template versions directory not found under: {base_path}")
        template_path = versions_dir / f"template_{version_number:03d}.json"
        if not template_path.is_file():
            raise ValueError(f"template version not found: {template_path}")
        return template_path

    raise ValueError(f"Unsupported campaign.template.source: {mode}")


def _load_initial_protocol_template(
    config_dir: Path,
    campaign_cfg: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    template_cfg = _as_mapping(campaign_cfg.get("template"), "campaign.template")

    if template_cfg:
        mode = str(template_cfg.get("source", "config")).strip().lower()
        candidate = template_cfg.get("path")
        version_raw = template_cfg.get("version")
        version = int(version_raw) if version_raw is not None else None
        resolved_path = _resolve_selected_template_path(
            config_dir=config_dir,
            mode=mode,
            candidate=candidate,
            version=version,
        )
        return _read_protocol_template(resolved_path), {
            "mode": mode,
            "resolved_path": _render_template_selection_path(
                config_dir=config_dir,
                resolved_path=resolved_path,
            ),
            "version": version,
        }

    return None, {"mode": "none"}


def _load_seed_config(campaign_cfg: dict[str, Any]) -> tuple[dict[str, Any], str]:
    seed_cfg = campaign_cfg.get("seed", {})
    if not isinstance(seed_cfg, dict):
        raise ValueError("campaign.seed must be a mapping")
    return seed_cfg, str(seed_cfg.get("type", "hex")).lower()


def _load_mutators_config(campaign_cfg: dict[str, Any]) -> list[Any]:
    mutators_cfg = campaign_cfg.get("mutators", [])
    if not isinstance(mutators_cfg, list):
        raise ValueError("campaign.mutators must be a list")
    return mutators_cfg


def _load_runtime_controls(campaign_cfg: dict[str, Any]) -> tuple[float, bool, float]:
    return (
        float(campaign_cfg.get("rx_timeout_s", 0.2)),
        bool(campaign_cfg.get("require_rx", False)),
        float(campaign_cfg.get("interval_s", 0.0)),
    )


def _load_reverse_config(campaign_cfg: dict[str, Any], protocol_type: str) -> dict[str, Any]:
    reverse_cfg = _as_mapping(campaign_cfg.get("reverse"), "campaign.reverse")
    reverse_cfg.setdefault("enabled", True)
    reverse_cfg.setdefault("protocol_hint", protocol_type)
    reverse_cfg.setdefault("update_interval_cases", 8)
    reverse_cfg.setdefault("update_interval_generations", 1)
    return reverse_cfg


def _load_runtime_corpus_config(campaign_cfg: dict[str, Any]) -> dict[str, Any]:
    corpus_cfg = _as_mapping(campaign_cfg.get("runtime_corpus"), "campaign.runtime_corpus")
    corpus_cfg.setdefault("enabled", False)
    corpus_cfg.setdefault("update_interval_cases", 8)
    corpus_cfg.setdefault("update_interval_generations", 1)
    corpus_cfg.setdefault("max_pool_size", 64)
    corpus_cfg.setdefault("max_new_seeds_per_update", 8)
    return corpus_cfg


def _reverse_case_update_interval(cases: int, reverse_cfg: dict[str, Any]) -> int:
    raw = int(reverse_cfg.get("update_interval_cases", 0) or 0)
    if raw <= 0:
        return 0
    return max(1, min(raw, cases))


def _reverse_generation_update_interval(genetic_cfg: dict[str, Any], reverse_cfg: dict[str, Any]) -> int:
    raw = int(reverse_cfg.get("update_interval_generations", 0) or 0)
    if raw > 0:
        return max(1, raw)

    by_cases = int(reverse_cfg.get("update_interval_cases", 0) or 0)
    if by_cases <= 0:
        return 0

    population_size = max(1, int(genetic_cfg.get("population_size", 100)))
    return max(1, (by_cases + population_size - 1) // population_size)


def _runtime_corpus_case_update_interval(cases: int, runtime_corpus_cfg: dict[str, Any]) -> int:
    raw = int(runtime_corpus_cfg.get("update_interval_cases", 0) or 0)
    if raw <= 0:
        return 0
    return max(1, min(raw, cases))


def _runtime_corpus_generation_update_interval(runtime_corpus_cfg: dict[str, Any]) -> int:
    raw = int(runtime_corpus_cfg.get("update_interval_generations", 0) or 0)
    if raw <= 0:
        return 0
    return max(1, raw)


def _load_runtime_generated_template(paths: ArtifactPaths) -> dict[str, Any] | None:
    template_path = paths.artifacts_dir / "reverse" / "protocol_template.json"
    if not template_path.is_file():
        return None
    template = _read_protocol_template(template_path)
    summary = template.get("blackbox_summary") if isinstance(template, dict) else None
    if not isinstance(summary, dict):
        return None

    useful = any(
        int(summary.get(key, 0) or 0) > 0
        for key in (
            "field_count",
            "response_rule_count",
            "sequence_template_count",
            "precondition_count",
            "transition_hint_count",
        )
    )
    return template if useful else None


def _write_active_runtime_template(
    *,
    paths: ArtifactPaths,
    template: dict[str, Any],
) -> str:
    reverse_dir = paths.artifacts_dir / "reverse"
    reverse_dir.mkdir(parents=True, exist_ok=True)
    active_path = reverse_dir / "active_protocol_template.json"
    active_path.write_text(
        json.dumps(template, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return "artifacts/reverse/active_protocol_template.json"


def _build_active_template_info(
    *,
    template: dict[str, Any],
    artifact_path: str,
) -> dict[str, Any]:
    return {
        "path": artifact_path,
        "summary": summarize_template_dict(template) or {},
    }


def _adapter_family(adapter_type: str) -> str:
    normalized = str(adapter_type or "").strip().lower()
    if normalized in {"socketcan", "isotp"}:
        return "can"
    if normalized in {"udp", "tcp", "doip"}:
        return "ip"
    if normalized in {"serial", "gnss", "gnss_serial", "gps", "gpsd", "cellular_at", "usb_serial"}:
        return "serial"
    if normalized.startswith("bluetooth"):
        return "bluetooth"
    if normalized.startswith("wifi"):
        return "wifi"
    if normalized.startswith("usb"):
        return "usb"
    if normalized in {"cellular", "cellular_http"}:
        return "cellular"
    if normalized in {"null", "pcap_replay"}:
        return "virtual"
    return "unknown"


def _expected_adapter_families(protocol_type: str) -> list[str] | None:
    normalized = str(protocol_type or "").strip().lower()
    mapping = {
        "can": ["can", "virtual"],
        "can_dbc": ["can", "virtual"],
        "uds": ["can", "ip", "virtual"],
        "doip": ["ip", "virtual"],
        "someip": ["ip", "virtual"],
        "someip_sd": ["ip", "virtual"],
        "nmea": ["serial", "virtual"],
        "gnss": ["serial", "virtual"],
        "bluetooth": ["bluetooth", "virtual"],
        "wifi": ["wifi", "virtual"],
    }
    return mapping.get(normalized)


def _validate_adapter_target(protocol_type: str, adapter_type: str) -> None:
    expected_families = _expected_adapter_families(protocol_type)
    if not isinstance(expected_families, list):
        return
    adapter_family = _adapter_family(adapter_type)
    if adapter_family in expected_families:
        return
    raise ValueError(
        f"protocol={protocol_type} requires adapter family {expected_families}, got {adapter_type} ({adapter_family})"
    )


def _build_run_stack_summary(
    *,
    target_cfg: dict[str, Any],
    seed_type: str | None,
    seed_count: int | None,
) -> dict[str, Any]:
    adapter_cfg = target_cfg.get("adapter") if isinstance(target_cfg, dict) else {}
    if not isinstance(adapter_cfg, dict):
        adapter_cfg = {}
    adapter_type = str(adapter_cfg.get("type", "unknown")).strip().lower()
    adapter_family = _adapter_family(adapter_type)
    return {
        "adapter_type": adapter_type,
        "adapter_family": adapter_family,
        "seed_type": seed_type,
        "seed_count": seed_count,
    }


def inspect_run_configuration(
    *,
    config_dir: Path,
    target_cfg: dict[str, Any],
    campaign_cfg: dict[str, Any],
    oracle_cfg: dict[str, Any],
) -> dict[str, Any]:
    backend_type, strategy_type = _resolve_backend_and_strategy(campaign_cfg)
    mode = str(campaign_cfg.get("mode", "online")).lower()
    if mode != "online":
        raise ValueError("campaign.mode only supports online")

    cases = int(campaign_cfg.get("cases", 100))
    if cases <= 0:
        raise ValueError("campaign.cases must be > 0")

    protocol_type = str(campaign_cfg.get("protocol", "raw")).lower()
    adapter_cfg = target_cfg.get("adapter") if isinstance(target_cfg, dict) else {}
    if not isinstance(adapter_cfg, dict):
        adapter_cfg = {}
    _validate_adapter_target(protocol_type, str(adapter_cfg.get("type", "unknown")))
    seed_cfg, seed_type = _load_seed_config(campaign_cfg)
    seeds = load_seed_messages(config_dir, seed_cfg)
    selected_template, template_selection = _load_initial_protocol_template(config_dir, campaign_cfg)

    selected_template_info: dict[str, Any] | None = None
    if selected_template is not None:
        selected_template_info = _build_active_template_info(
            template=selected_template,
            artifact_path=str(template_selection.get("resolved_path") or ""),
        )

    run_stack = _build_run_stack_summary(
        target_cfg=target_cfg,
        seed_type=seed_type,
        seed_count=len(seeds),
    )
    schedule_mode, max_parallel = _load_schedule_config(campaign_cfg)

    profile = {
        "backend": backend_type,
        "strategy": strategy_type,
        "protocol": protocol_type,
        "cases": cases,
        "schedule_mode": schedule_mode.value,
        "max_parallel": max_parallel,
        "rx_timeout_s": float(campaign_cfg.get("rx_timeout_s", 0.2)),
        "require_rx": bool(campaign_cfg.get("require_rx", False)),
    }

    return {
        "profile": profile,
        "run_stack": run_stack,
        "template_selection": template_selection,
        "selected_template": selected_template_info,
    }


def _build_reverse_update_checkpoint(
    *,
    after_case: int,
) -> dict[str, Any]:
    return {
        "after_case": after_case,
    }


def _template_signature(template: dict[str, Any] | None) -> str | None:
    if not isinstance(template, dict):
        return None
    normalized = normalize_template_dict(template)
    if not normalized.get("fields"):
        return None
    payload = json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _annotate_template_origin(
    template: dict[str, Any] | None,
    *,
    origin: str,
    base_mode: str,
) -> dict[str, Any] | None:
    if not isinstance(template, dict):
        return template
    annotated = dict(template)
    summary = annotated.get("blackbox_summary")
    summary_dict = dict(summary) if isinstance(summary, dict) else {}
    if origin:
        summary_dict["template_origin"] = str(origin)
    if base_mode:
        summary_dict["template_base_mode"] = str(base_mode)
    if summary_dict:
        annotated["blackbox_summary"] = summary_dict
    return annotated


def _should_apply_runtime_template(
    current_template: dict[str, Any] | None,
    candidate_template: dict[str, Any] | None,
) -> tuple[bool, str]:
    candidate_summary = summarize_template_dict(candidate_template)
    if candidate_summary is None:
        return False, "candidate_missing"
    if not _template_summary_is_useful(candidate_summary):
        return False, "candidate_not_useful"

    current_summary = summarize_template_dict(current_template)
    if current_summary is None:
        return True, "bootstrap"

    for key in (
        "mutable_field_count",
        "response_rule_count",
        "sequence_template_count",
        "precondition_count",
        "transition_hint_count",
        "response_feature_count",
        "priority_group_count",
    ):
        if int(candidate_summary.get(key, 0) or 0) > int(current_summary.get(key, 0) or 0):
            return True, f"more_{key}"

    if bool(candidate_summary.get("has_state_machine", False)) and not bool(current_summary.get("has_state_machine", False)):
        return True, "new_state_machine"

    if _summary_item_keys(candidate_summary.get("mutable_ranges")) != _summary_item_keys(current_summary.get("mutable_ranges")):
        return True, "mutable_ranges_changed"

    if _summary_item_keys(candidate_summary.get("priority_groups"), name_key="name") != _summary_item_keys(
        current_summary.get("priority_groups"),
        name_key="name",
    ):
        return True, "priority_groups_changed"

    if _template_signature(candidate_template) != _template_signature(current_template):
        return True, "template_changed"

    return False, "no_material_gain"


def _template_summary_is_useful(summary: dict[str, Any]) -> bool:
    return any(
        int(summary.get(key, 0) or 0) > 0
        for key in (
            "mutable_field_count",
            "response_rule_count",
            "sequence_template_count",
            "precondition_count",
            "transition_hint_count",
            "response_feature_count",
            "priority_group_count",
        )
    )


def _summary_item_keys(items: Any, *, name_key: str | None = None) -> set[str]:
    if not isinstance(items, list):
        return set()
    result: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        if name_key is not None:
            name = str(item.get(name_key) or "").strip()
            if name:
                result.add(name)
            continue
        result.add(
            ":".join(
                (
                    str(int(item.get("offset", 0) or 0)),
                    str(int(item.get("length", 0) or 0)),
                    str(item.get("type") or ""),
                )
            )
        )
    return result


def _apply_runtime_generated_template(
    *,
    paths: ArtifactPaths,
    current_template: dict[str, Any] | None,
    candidate_template: dict[str, Any] | None,
    reverse_summary: dict[str, Any] | None,
    source: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
    apply_reason = "no_candidate"
    if candidate_template is not None:
        template_applied, apply_reason = _should_apply_runtime_template(
            current_template,
            candidate_template,
        )
        if not template_applied:
            return current_template, None, False
        base_mode = "none"
        if isinstance(current_template, dict):
            current_summary = current_template.get("blackbox_summary")
            if isinstance(current_summary, dict):
                base_mode = str(
                    current_summary.get("template_base_mode")
                    or current_summary.get("template_origin")
                    or "none"
                )
        annotated_candidate = _annotate_template_origin(
            candidate_template,
            origin=source,
            base_mode=base_mode,
        )
        active_template_path = _write_active_runtime_template(paths=paths, template=annotated_candidate)
        active_template_info = _build_active_template_info(
            template=annotated_candidate,
            artifact_path=active_template_path,
        )
        return annotated_candidate, active_template_info, True
    return current_template, None, False


def _load_schedule_config(campaign_cfg: dict[str, Any]) -> tuple[ScheduleMode, int]:
    schedule_cfg = _as_mapping(campaign_cfg.get("schedule"), "campaign.schedule")
    schedule_mode = _scheduler_mode_from_campaign(schedule_cfg.get("mode", "sequential"))
    max_parallel = max(1, int(schedule_cfg.get("max_parallel", 4)))
    return schedule_mode, max_parallel


def _create_protocol_instance(config_dir: Path, campaign_cfg: dict[str, Any], protocol_type: str) -> Any:
    protocol_cfg = campaign_cfg.get("protocol_config", {}) or {}
    if not isinstance(protocol_cfg, dict):
        raise ValueError("campaign.protocol_config must be a mapping")
    protocol_cfg = dict(protocol_cfg)
    protocol_cfg.setdefault("__config_dir", str(config_dir))
    return create_protocol(protocol_type, protocol_cfg)


def _create_oracle_instance(oracle_cfg: dict[str, Any]) -> Any:
    oracle_type = str(oracle_cfg.get("type", "basic")).lower() if oracle_cfg else "basic"
    oracle_options = oracle_cfg.get("config", {}) if oracle_cfg else {}
    return create_oracle(oracle_type, oracle_options)


def _create_adapter_pool_for_run(
    *,
    target_cfg: dict[str, Any],
    protocol_type: str,
    schedule_mode: ScheduleMode,
    max_parallel: int,
) -> AdapterPool:
    adapter_cfg = target_cfg.get("adapter", {})
    if not isinstance(adapter_cfg, dict):
        raise ValueError("target.adapter must be a mapping")
    adapter_cfg = dict(adapter_cfg)
    adapter_cfg.setdefault("protocol_type", protocol_type)
    adapter_type = str(adapter_cfg.get("type", "null")).lower()
    requested_size = max_parallel if schedule_mode == ScheduleMode.PARALLEL else 1
    return create_adapter_pool(
        adapter_type=adapter_type,
        adapter_cfg=adapter_cfg,
        requested_size=requested_size,
    )


def _resolve_backend_and_strategy(campaign_cfg: dict[str, Any]) -> tuple[str, str | None]:
    backend = str(campaign_cfg.get("backend", "")).strip().lower()
    strategy = campaign_cfg.get("strategy")
    strategy_name = str(strategy).strip().lower() if strategy is not None else None

    if not backend:
        backend = "vehfuzz"

    if backend == "boofuzz":
        return "boofuzz", None
    if backend != "vehfuzz":
        raise ValueError(f"Unsupported campaign.backend: {backend}")

    if not strategy_name:
        strategy_name = "basic"

    if strategy_name not in {"basic", "genetic"}:
        raise ValueError(f"Unsupported campaign.strategy: {strategy_name}")
    return "vehfuzz", strategy_name


def run_campaign(
    *,
    run_id: str,
    config_dir: Path,
    target_cfg: dict[str, Any],
    campaign_cfg: dict[str, Any],
    oracle_cfg: dict[str, Any],
    paths: ArtifactPaths,
) -> RunStats:
    load_builtin_plugins()

    campaign_name = str(campaign_cfg.get("name", "campaign"))
    backend_type, strategy_type = _resolve_backend_and_strategy(campaign_cfg)
    mode = str(campaign_cfg.get("mode", "online")).lower()
    if mode != "online":
        raise ValueError("campaign.mode only supports online")
    protocol_type = str(campaign_cfg.get("protocol", "raw")).lower()
    target_model = build_test_target(target_cfg=target_cfg, campaign_cfg=campaign_cfg)
    adapter_cfg = target_cfg.get("adapter") if isinstance(target_cfg, dict) else {}
    if not isinstance(adapter_cfg, dict):
        adapter_cfg = {}
    _validate_adapter_target(protocol_type, str(adapter_cfg.get("type", "unknown")))
    monitor_cfg = _as_mapping(campaign_cfg.get("monitor"), "campaign.monitor")
    replay_cfg = _as_mapping(campaign_cfg.get("replay"), "campaign.replay")

    metrics = create_metrics_collector()
    monitor = create_monitor(monitor_cfg)
    monitor.register_bus("main", _monitor_bus_type(protocol_type))
    target_adapter = target_cfg.get("adapter") if isinstance(target_cfg, dict) else {}
    if not isinstance(target_adapter, dict):
        target_adapter = {}
    monitor_node_id = str(target_cfg.get("name") or target_cfg.get("entrypoint") or target_adapter.get("type") or "target")
    monitor.register_node(
        monitor_node_id,
        _monitor_bus_type(protocol_type),
        metadata={"backend": backend_type, "strategy": strategy_type, "mode": mode},
    )

    replay_storage = paths.artifacts_dir / "replay"
    replay_storage.mkdir(parents=True, exist_ok=True)
    recorder = create_recorder(
        {
            "storage_path": str(replay_storage),
            "max_sessions": replay_cfg.get("max_sessions", 200),
            "max_messages": replay_cfg.get("max_messages", 50000),
        }
    )
    recorder.start_session(
        f"{run_id}-session",
        {
            "run_id": run_id,
            "backend": backend_type,
            "strategy": strategy_type,
            "mode": mode,
            "protocol": protocol_type,
            "campaign": campaign_name,
        },
    )

    if backend_type == "boofuzz":
        events = EventLogger(paths.events_path)
        try:
            boofuzz_run, boofuzz_details = run_boofuzz_campaign(
                run_id=run_id,
                config_dir=config_dir,
                target_cfg=target_cfg,
                campaign_cfg=campaign_cfg,
                oracle_cfg=oracle_cfg,
                paths=paths,
                events=events,
            )
        finally:
            events.close()

        anomalies = int(boofuzz_run.fails + boofuzz_run.errors)
        if boofuzz_run.timed_out:
            anomalies += 1
        if boofuzz_run.returncode not in (None, 0):
            anomalies += 1
        oracle_summary = {
            "type": "boofuzz",
            "tx": boofuzz_run.tx,
            "rx": boofuzz_run.rx,
            "errors": boofuzz_run.errors,
            "anomalies": anomalies,
            "anomaly_samples": boofuzz_run.anomaly_samples,
        }

        normalized_oracle_summary = _normalize_oracle_summary(oracle_summary)
        report = _build_report_base(
            run_id=run_id,
            campaign_name=campaign_name,
            backend_type=backend_type,
            strategy_type=strategy_type,
            mode=mode,
            protocol_type=protocol_type,
            stats={
                "cases": boofuzz_run.cases,
                "tx": boofuzz_run.tx,
                "rx": boofuzz_run.rx,
                "errors": boofuzz_run.errors,
                "anomalies": anomalies,
                "duration_s": boofuzz_run.duration_s,
            },
            oracle_summary=normalized_oracle_summary,
        )
        report["boofuzz"] = boofuzz_details

        runtime_report, session = _finalize_runtime_report(
            report=report,
            metrics=metrics,
            monitor=monitor,
            recorder=recorder,
            session_result={"stats": report.get("stats", {}), "oracle": normalized_oracle_summary},
            extra_artifacts={
                "boofuzz_csv": "artifacts/boofuzz.csv",
                "boofuzz_stdout": "artifacts/boofuzz.stdout.log",
                "boofuzz_stderr": "artifacts/boofuzz.stderr.log",
            },
        )
        finalize_blackbox_outputs(
            paths=paths,
            run_id=run_id,
            oracle_summary=oracle_summary,
            target_model=target_model,
            testcase_builder=_build_runtime_testcase,
            runtime_report=runtime_report,
            oracle_evidence_records=[],
            oracle_finding_records=[],
            replay_session_obj=session,
        )
        write_summary(paths, runtime_report)

        return RunStats(
            cases=boofuzz_run.cases,
            tx=boofuzz_run.tx,
            rx=boofuzz_run.rx,
            errors=boofuzz_run.errors,
            anomalies=anomalies,
            duration_s=boofuzz_run.duration_s,
        )

    seed_cfg, seed_type = _load_seed_config(campaign_cfg)
    mutators_cfg = _load_mutators_config(campaign_cfg)

    cases = int(campaign_cfg.get("cases", 100))
    if cases <= 0:
        raise ValueError("campaign.cases must be > 0")

    rng_seed = campaign_cfg.get("rng_seed")
    if rng_seed is None:
        rng_seed = int(time.time() * 1000) & 0xFFFFFFFF
    rng = random.Random(int(rng_seed))

    loaded_template, template_selection = _load_initial_protocol_template(config_dir, campaign_cfg)
    initial_template_mode = str(template_selection.get("mode") or "none")
    runtime_template_base_mode = initial_template_mode
    loaded_template = _annotate_template_origin(
        loaded_template,
        origin=initial_template_mode,
        base_mode=initial_template_mode,
    )
    active_runtime_template = loaded_template
    active_template_info: dict[str, Any] | None = None
    if loaded_template is not None:
        active_template_path = _write_active_runtime_template(paths=paths, template=loaded_template)
        active_template_info = _build_active_template_info(
            template=loaded_template,
            artifact_path=active_template_path,
        )

    seeds = load_seed_messages(config_dir, seed_cfg)
    if not seeds:
        raise ValueError("No seed messages loaded; check campaign.seed configuration")
    run_stack = _build_run_stack_summary(
        target_cfg=target_cfg,
        seed_type=seed_type,
        seed_count=len(seeds),
    )
    protocol = _create_protocol_instance(config_dir, campaign_cfg, protocol_type)
    oracle = _create_oracle_instance(oracle_cfg)

    start = time.time()
    tx = rx = errors = anomalies = 0

    schedule_mode, max_parallel = _load_schedule_config(campaign_cfg)
    if strategy_type == "genetic" and schedule_mode != ScheduleMode.SEQUENTIAL:
        raise ValueError("campaign.schedule.mode only supports sequential for campaign.strategy=genetic")
    adapter_stability = create_stability_policy(
        campaign_cfg.get("adapter_stability"),
        online=True,
    )
    adapter_pool = _create_adapter_pool_for_run(
        target_cfg=target_cfg,
        protocol_type=protocol_type,
        schedule_mode=schedule_mode,
        max_parallel=max_parallel,
    )
    rx_timeout_s, require_rx, interval_s = _load_runtime_controls(campaign_cfg)
    reverse_cfg = _load_reverse_config(campaign_cfg, protocol_type)
    runtime_corpus_cfg = _load_runtime_corpus_config(campaign_cfg)

    reverse_update_checkpoint_count = 0
    reverse_update_applied_count = 0
    reverse_update_last_checkpoint: dict[str, Any] | None = None
    reverse_update_mode: str | None = None
    reverse_update_interval: int = 0
    latest_reverse_summary: dict[str, Any] | None = None
    latest_reverse_after_case = 0
    runtime_corpus_interval: int = 0
    runtime_corpus_update_count = 0
    runtime_corpus_total_added_seeds = 0
    runtime_corpus_last_update: dict[str, Any] | None = None

    genetic_stats: dict[str, Any] | None = None
    blackbox_testcases: list[TestCase] = []
    try:
        current_seeds = list(seeds)
        if strategy_type == "genetic":
            genetic_cfg = _as_mapping(campaign_cfg.get("genetic"), "campaign.genetic")
            genetic_cfg.setdefault("protocol", protocol_type)
            genetic_cfg.setdefault("seed", int(rng_seed))
            protocol_config = campaign_cfg.get("protocol_config", {}) or {}
            if not isinstance(protocol_config, dict):
                raise ValueError("campaign.protocol_config must be a mapping")
            genetic_cfg["protocol_config"] = dict(protocol_config)
            if isinstance(campaign_cfg.get("mutators"), list):
                genetic_cfg["mutators"] = [item for item in campaign_cfg.get("mutators", []) if isinstance(item, dict)]
            current_genetic_template = loaded_template
            if loaded_template is not None:
                genetic_cfg["protocol_template"] = loaded_template
            else:
                genetic_cfg.pop("protocol_template", None)
            genetic_cfg["runtime_template_bootstrap_cases"] = _reverse_case_update_interval(cases, reverse_cfg)

            reverse_update_interval = _reverse_generation_update_interval(genetic_cfg, reverse_cfg)
            reverse_update_mode = "generations" if reverse_update_interval > 0 else None
            runtime_corpus_interval = _runtime_corpus_generation_update_interval(runtime_corpus_cfg)

            def _refresh_genetic_template(
                generation_index: int,
                executed_cases: int,
            ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
                nonlocal active_runtime_template, active_template_info, current_genetic_template
                nonlocal latest_reverse_summary, latest_reverse_after_case
                nonlocal reverse_update_checkpoint_count, reverse_update_applied_count, reverse_update_last_checkpoint
                if not bool(reverse_cfg.get("enabled", True)):
                    return None, None
                if reverse_update_interval <= 0 or generation_index % reverse_update_interval != 0:
                    return None, None

                reverse_summary = build_runtime_reverse_outputs(
                    events_path=paths.events_path,
                    paths=paths,
                    campaign_name=campaign_name,
                    protocol_type=protocol_type,
                    reverse_cfg=reverse_cfg,
                    template_base_mode=runtime_template_base_mode,
                )
                if isinstance(reverse_summary, dict):
                    latest_reverse_summary = reverse_summary
                    latest_reverse_after_case = executed_cases
                updated_template = _load_runtime_generated_template(paths)
                current_genetic_template, refreshed_template_info, template_applied = _apply_runtime_generated_template(
                    paths=paths,
                    current_template=current_genetic_template,
                    candidate_template=updated_template,
                    reverse_summary=reverse_summary,
                    source="runtime_reverse_update",
                )
                checkpoint = _build_reverse_update_checkpoint(
                    after_case=executed_cases,
                )
                reverse_update_checkpoint_count += 1
                reverse_update_last_checkpoint = checkpoint
                if template_applied:
                    reverse_update_applied_count += 1
                    active_runtime_template = current_genetic_template
                    active_template_info = refreshed_template_info
                    return current_genetic_template, checkpoint
                return None, checkpoint

            def _refresh_genetic_seed_pool(
                seed_pool: list[Message],
                generation_testcases: list[TestCase],
                generation_index: int,
            ) -> tuple[list[Message], dict[str, Any] | None]:
                nonlocal current_seeds, runtime_corpus_update_count, runtime_corpus_total_added_seeds, runtime_corpus_last_update
                if not bool(runtime_corpus_cfg.get("enabled", False)):
                    return seed_pool, None
                if runtime_corpus_interval <= 0 or generation_index % runtime_corpus_interval != 0:
                    return seed_pool, None
                updated_pool, corpus_meta = update_runtime_seed_pool(
                    seed_pool,
                    generation_testcases,
                    max_pool_size=max(1, int(runtime_corpus_cfg.get("max_pool_size", 64))),
                    max_new_seeds=max(1, int(runtime_corpus_cfg.get("max_new_seeds_per_update", 8))),
                )
                current_seeds = updated_pool
                meta = {
                    "checkpoint_type": "generation",
                    "checkpoint_index": generation_index,
                    **corpus_meta,
                }
                runtime_corpus_update_count += 1
                runtime_corpus_total_added_seeds += int(meta.get("added_seeds", 0) or 0)
                runtime_corpus_last_update = meta
                return updated_pool, meta

            tx, rx, errors, genetic_stats, blackbox_testcases = run_genetic_strategy(
                run_id=run_id,
                campaign_name=campaign_name,
                protocol_type=protocol_type,
                protocol=protocol,
                adapter_pool=adapter_pool,
                oracle=oracle,
                paths=paths,
                cases=cases,
                seeds=current_seeds,
                genetic_cfg=genetic_cfg,
                metrics=metrics,
                monitor=monitor,
                monitor_node_id=monitor_node_id,
                recorder=recorder,
                default_timeout_s=max(1.0, rx_timeout_s + 2.0),
                rx_timeout_s=rx_timeout_s,
                require_rx=require_rx,
                interval_s=interval_s,
                stability_policy=adapter_stability,
                testcase_builder=_build_runtime_testcase,
                fitness_builder=response_to_fitness_result,
                template_refresh_hook=_refresh_genetic_template if reverse_update_mode else None,
                seed_refresh_hook=_refresh_genetic_seed_pool if bool(runtime_corpus_cfg.get("enabled", False)) else None,
            )
        else:
            current_template = loaded_template
            case_offset = 0
            reverse_update_interval = _reverse_case_update_interval(cases, reverse_cfg)
            runtime_corpus_interval = _runtime_corpus_case_update_interval(cases, runtime_corpus_cfg)
            reverse_update_mode = "cases" if reverse_update_interval > 0 else None
            reverse_checkpoint_index = 0
            runtime_corpus_checkpoint_index = 0

            while case_offset < cases:
                remaining = cases - case_offset
                active_intervals = [
                    interval
                    for interval in (reverse_update_interval, runtime_corpus_interval)
                    if interval > 0
                ]
                batch_cases = remaining if not active_intervals else min(remaining, *active_intervals)

                batch_tx, batch_rx, batch_errors, batch_testcases = run_basic_strategy(
                    run_id=run_id,
                    campaign_name=campaign_name,
                    protocol_type=protocol_type,
                    protocol=protocol,
                    adapter_pool=adapter_pool,
                    oracle=oracle,
                    paths=paths,
                    cases=batch_cases,
                    seeds=current_seeds,
                    mutators_cfg=mutators_cfg,
                    rng=rng,
                    metrics=metrics,
                    monitor=monitor,
                    monitor_node_id=monitor_node_id,
                    recorder=recorder,
                    schedule_mode=schedule_mode,
                    max_parallel=max_parallel,
                    default_timeout_s=max(1.0, rx_timeout_s + 2.0),
                    rx_timeout_s=rx_timeout_s,
                    require_rx=require_rx,
                    interval_s=interval_s,
                    stability_policy=adapter_stability,
                    protocol_template=current_template,
                    testcase_builder=_build_runtime_testcase,
                    case_offset=case_offset,
                )

                tx += batch_tx
                rx += batch_rx
                errors += batch_errors
                blackbox_testcases.extend(batch_testcases)
                case_offset += batch_cases

                if bool(runtime_corpus_cfg.get("enabled", False)) and runtime_corpus_interval > 0 and (
                    case_offset % runtime_corpus_interval == 0 or case_offset >= cases
                ):
                    current_seeds, corpus_meta = update_runtime_seed_pool(
                        current_seeds,
                        batch_testcases,
                        max_pool_size=max(1, int(runtime_corpus_cfg.get("max_pool_size", 64))),
                        max_new_seeds=max(1, int(runtime_corpus_cfg.get("max_new_seeds_per_update", 8))),
                    )
                    runtime_corpus_checkpoint_index += 1
                    runtime_corpus_update_count += 1
                    runtime_corpus_last_update = {
                        "checkpoint_type": "cases",
                        "checkpoint_index": runtime_corpus_checkpoint_index,
                        "after_case": case_offset,
                        **corpus_meta,
                    }
                    runtime_corpus_total_added_seeds += int(runtime_corpus_last_update.get("added_seeds", 0) or 0)

                if (
                    not bool(reverse_cfg.get("enabled", True))
                    or case_offset >= cases
                    or reverse_update_interval <= 0
                    or case_offset % reverse_update_interval != 0
                ):
                    continue

                reverse_summary = build_runtime_reverse_outputs(
                    events_path=paths.events_path,
                    paths=paths,
                    campaign_name=campaign_name,
                    protocol_type=protocol_type,
                    reverse_cfg=reverse_cfg,
                    template_base_mode=runtime_template_base_mode,
                )
                if isinstance(reverse_summary, dict):
                    latest_reverse_summary = reverse_summary
                    latest_reverse_after_case = case_offset
                updated_template = _load_runtime_generated_template(paths)
                current_template, refreshed_template_info, template_applied = _apply_runtime_generated_template(
                    paths=paths,
                    current_template=current_template,
                    candidate_template=updated_template,
                    reverse_summary=reverse_summary,
                    source="runtime_reverse_update",
                )
                if template_applied:
                    active_runtime_template = current_template
                    active_template_info = refreshed_template_info

                reverse_checkpoint_index += 1
                reverse_update_checkpoint_count += 1
                reverse_update_last_checkpoint = _build_reverse_update_checkpoint(
                    after_case=case_offset,
                )
                if template_applied:
                    reverse_update_applied_count += 1

    finally:
        adapter_pool.close_all()

    oracle_summary = oracle.finalize() or {}
    oracle_evidence_records = oracle.get_evidence_records()
    oracle_finding_records = oracle.get_finding_records()
    anomalies = int(oracle_summary.get("anomalies", 0))
    duration_s = max(0.0, time.time() - start)

    final_seed_count = len(current_seeds)
    run_stack = _build_run_stack_summary(
        target_cfg=target_cfg,
        seed_type=seed_type,
        seed_count=final_seed_count,
    )

    normalized_oracle_summary = _normalize_oracle_summary(oracle_summary)
    report = _build_report_base(
        run_id=run_id,
        campaign_name=campaign_name,
        backend_type=backend_type,
        strategy_type=strategy_type,
        mode=mode,
        protocol_type=protocol_type,
        stats={"cases": cases, "tx": tx, "rx": rx, "errors": errors, "anomalies": anomalies, "duration_s": duration_s},
        oracle_summary=normalized_oracle_summary,
    )
    if genetic_stats is not None:
        report["genetic"] = genetic_stats
    report["template_selection"] = template_selection
    report["run_stack"] = run_stack
    if isinstance(active_template_info, dict):
        report["active_template"] = active_template_info
    if reverse_update_mode is not None:
        report["reverse_updates"] = {
            "checkpoint_count": reverse_update_checkpoint_count,
            "template_updates_applied": reverse_update_applied_count,
        }
        if isinstance(reverse_update_last_checkpoint, dict):
            report["reverse_updates"]["last_checkpoint"] = reverse_update_last_checkpoint
    if bool(runtime_corpus_cfg.get("enabled", False)):
        report["runtime_corpus"] = {
            "update_count": runtime_corpus_update_count,
            "total_added_seeds": runtime_corpus_total_added_seeds,
            "final_pool_size": len(current_seeds),
        }
        if isinstance(runtime_corpus_last_update, dict):
            report["runtime_corpus"]["last_update"] = runtime_corpus_last_update

    runtime_report, session = _finalize_runtime_report(
        report=report,
        metrics=metrics,
        monitor=monitor,
        recorder=recorder,
        session_result={"stats": report.get("stats", {}), "oracle": normalized_oracle_summary},
    )
    artifacts = runtime_report.get("artifacts")
    if isinstance(active_template_info, dict) and isinstance(artifacts, dict):
        artifacts["reverse_active_template"] = "artifacts/reverse/active_protocol_template.json"

    finalize_blackbox_outputs(
        paths=paths,
        run_id=run_id,
        oracle_summary=oracle_summary,
        target_model=target_model,
        testcase_builder=_build_runtime_testcase,
        runtime_report=runtime_report,
        testcases=blackbox_testcases,
        oracle_evidence_records=oracle_evidence_records,
        oracle_finding_records=oracle_finding_records,
        replay_session_obj=session,
    )
    if bool(reverse_cfg.get("enabled", True)):
        reverse_summary = latest_reverse_summary if latest_reverse_after_case >= cases else build_runtime_reverse_outputs(
            events_path=paths.events_path,
            paths=paths,
            campaign_name=campaign_name,
            protocol_type=protocol_type,
            reverse_cfg=reverse_cfg,
            template_base_mode=runtime_template_base_mode,
        )
        if isinstance(reverse_summary, dict):
            latest_reverse_summary = reverse_summary
            updated_template = _load_runtime_generated_template(paths)
            active_runtime_template, refreshed_template_info, template_applied = _apply_runtime_generated_template(
                paths=paths,
                current_template=active_runtime_template,
                candidate_template=updated_template,
                reverse_summary=reverse_summary,
                source="runtime_reverse_final",
            )
            if template_applied:
                active_template_info = refreshed_template_info
                if isinstance(active_template_info, dict):
                    runtime_report["active_template"] = active_template_info
            runtime_report["reverse"] = reverse_summary
            artifacts = runtime_report.get("artifacts")
            if isinstance(artifacts, dict):
                reverse_artifacts = reverse_summary.get("artifacts") if isinstance(reverse_summary, dict) else {}
                if not isinstance(reverse_artifacts, dict):
                    reverse_artifacts = {}
                artifacts["reverse_active_template"] = "artifacts/reverse/active_protocol_template.json"
                artifacts["reverse_analysis"] = "artifacts/reverse/analysis.json"
                artifacts["reverse_protocol_template"] = "artifacts/reverse/protocol_template.json"

    write_summary(paths, runtime_report)

    return RunStats(
        cases=cases,
        tx=tx,
        rx=rx,
        errors=errors,
        anomalies=anomalies,
        duration_s=duration_s,
    )
