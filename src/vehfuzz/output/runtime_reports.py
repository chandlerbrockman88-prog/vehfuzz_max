from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from vehfuzz.output.artifacts import ArtifactPaths


def _copy_fields(source: dict[str, Any], *keys: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in keys:
        if key in source:
            result[key] = source[key]
    return result


def _has_content(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, (dict, list, tuple, set, str)):
        return bool(value)
    return True


def _top_counts(values: dict[str, Any], *, limit: int, min_count: int = 1) -> dict[str, Any]:
    ranked: list[tuple[str, int]] = []
    for key, value in values.items():
        try:
            count = int(value)
        except (TypeError, ValueError):
            continue
        if count < int(min_count):
            continue
        ranked.append((str(key), count))
    ranked.sort(key=lambda item: (-item[1], item[0]))
    return {key: value for key, value in ranked[: max(1, int(limit))]}


def _compact_oracle(oracle: dict[str, Any]) -> dict[str, Any]:
    compact = _copy_fields(oracle, "type")
    child_oracles = oracle.get("child_oracles")
    if isinstance(child_oracles, list):
        compact_children: list[dict[str, Any]] = []
        for item in child_oracles:
            if not isinstance(item, dict):
                continue
            child = _copy_fields(item, "type", "anomalies")
            if child:
                compact_children.append(child)
        if compact_children:
            compact["child_oracles"] = compact_children
    anomaly_by_category = oracle.get("anomaly_by_category")
    if isinstance(anomaly_by_category, dict) and anomaly_by_category:
        compact["anomaly_by_category"] = dict(anomaly_by_category)
    anomaly_by_severity = oracle.get("anomaly_by_severity")
    if isinstance(anomaly_by_severity, dict):
        nonzero_severity = {
            str(key): int(value)
            for key, value in anomaly_by_severity.items()
            if isinstance(value, (int, float)) and int(value) > 0
        }
        if nonzero_severity:
            compact["anomaly_by_severity"] = nonzero_severity
    timing = oracle.get("timing")
    if isinstance(timing, dict):
        response_count = int(timing.get("response_count", 0) or 0)
        if response_count > 0:
            compact["timing"] = dict(timing)
    crash_summary = oracle.get("crash_summary")
    if isinstance(crash_summary, dict):
        total_crashes = int(crash_summary.get("total_crashes", 0) or 0)
        if total_crashes > 0:
            compact["crash_summary"] = _copy_fields(
                crash_summary,
                "unique_crashes",
                "total_crashes",
                "by_category",
                "by_severity",
            )
    return compact


def _compact_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    overall = metrics.get("overall")
    if isinstance(overall, dict):
        status = str(overall.get("status") or "").strip()
        summary = overall.get("summary")
        runtime_errors = 0
        if isinstance(summary, dict):
            runtime_errors = int(summary.get("runtime_errors", 0) or 0)
        if status and status != "ok":
            compact["overall"] = {"status": status}
        elif runtime_errors > 0:
            compact["overall"] = {"runtime_errors": runtime_errors}

    parsing = metrics.get("parsing")
    if isinstance(parsing, dict):
        failed_parses = int(parsing.get("failed_parses", 0) or 0)
        accuracy_percent = parsing.get("accuracy_percent")
        if failed_parses > 0 or (isinstance(accuracy_percent, (int, float)) and float(accuracy_percent) < 100.0):
            compact["parsing"] = _copy_fields(
                parsing,
                "total_parsed",
                "successful_parses",
                "failed_parses",
                "accuracy_percent",
            )

    return compact


def _compact_monitor(monitor: dict[str, Any]) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    alerts_triggered = monitor.get("alerts_triggered")
    if isinstance(alerts_triggered, int) and alerts_triggered > 0:
        compact["alerts_triggered"] = alerts_triggered
    buses = monitor.get("buses")
    if isinstance(buses, dict):
        error_rate = buses.get("error_rate")
        if isinstance(error_rate, (int, float)) and float(error_rate) > 0.0:
            compact["buses"] = {"error_rate": error_rate}
    nodes = monitor.get("nodes")
    if isinstance(nodes, dict):
        error_count = int(nodes.get("error", 0) or 0)
        offline_count = int(nodes.get("offline", 0) or 0)
        if error_count > 0 or offline_count > 0:
            compact["nodes"] = {
                "error": error_count,
                "offline": offline_count,
            }
    return compact


def _compact_active_template(active_template: dict[str, Any]) -> dict[str, Any]:
    compact = _copy_fields(active_template, "path")
    summary = active_template.get("summary")
    if isinstance(summary, dict):
        compact["summary"] = _copy_fields(
            summary,
            "response_rule_count",
            "sequence_template_count",
            "precondition_count",
            "transition_hint_count",
        )
    return compact


def _compact_artifacts(summary: dict[str, Any]) -> dict[str, str]:
    artifacts = summary.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        return {}

    compact: dict[str, str] = {}
    for key in (
        "events",
        "testcases",
        "replay_session",
        "reverse_active_template",
        "reverse_analysis",
        "reverse_protocol_template",
    ):
        value = artifacts.get(key)
        if isinstance(value, str) and value:
            compact[key] = value

    stats = summary.get("stats")
    anomalies = int(stats.get("anomalies", 0) or 0) if isinstance(stats, dict) else 0
    if anomalies > 0:
        for key in ("evidences", "findings"):
            value = artifacts.get(key)
            if isinstance(value, str) and value:
                compact[key] = value
    return compact


def _compact_template_selection(template_selection: dict[str, Any]) -> dict[str, Any]:
    mode = str(template_selection.get("mode") or "").strip()
    if not mode or mode == "none":
        return {}
    compact = {"mode": mode}
    resolved_path = template_selection.get("resolved_path")
    if isinstance(resolved_path, str) and resolved_path:
        compact["resolved_path"] = resolved_path
    version = template_selection.get("version")
    if version is not None:
        compact["version"] = version
    return compact


def _compact_run_stack(run_stack: dict[str, Any]) -> dict[str, Any]:
    return _copy_fields(
        run_stack,
        "adapter_type",
        "adapter_family",
        "seed_type",
        "seed_count",
    )


def _compact_blackbox_feedback(blackbox_feedback: dict[str, Any]) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    for key in (
        "unique_request_count",
        "guided_cases",
        "targeted_transition_cases",
    ):
        value = blackbox_feedback.get(key)
        if isinstance(value, (int, float)) and value > 0:
            compact[key] = value
    targeted_transition_cases = int(blackbox_feedback.get("targeted_transition_cases", 0) or 0)
    if targeted_transition_cases > 0:
        for key in ("observed_transition_hit_rate", "positive_transition_hit_rate"):
            value = blackbox_feedback.get(key)
            if isinstance(value, (int, float)):
                compact[key] = value
    response_types = blackbox_feedback.get("response_types")
    if isinstance(response_types, dict) and response_types:
        compact["response_types"] = dict(response_types)
    anomaly_types = blackbox_feedback.get("anomaly_types")
    if isinstance(anomaly_types, dict) and anomaly_types:
        compact["anomaly_types"] = dict(anomaly_types)
    mutator_usage = blackbox_feedback.get("mutator_usage")
    if isinstance(mutator_usage, dict) and mutator_usage:
        compact_mutator_usage = _top_counts(mutator_usage, limit=5, min_count=2)
        if compact_mutator_usage:
            compact["mutator_usage"] = compact_mutator_usage
    return compact


def _compact_reverse_summary(reverse_summary: dict[str, Any]) -> dict[str, Any]:
    compact = _copy_fields(
        reverse_summary,
        "total_messages_analyzed",
        "parsed_ok",
        "has_state_machine",
    )
    parsed_errors = reverse_summary.get("parsed_errors")
    if isinstance(parsed_errors, int) and parsed_errors > 0:
        compact["parsed_errors"] = parsed_errors
    parsed_message_summary = reverse_summary.get("parsed_message_summary")
    if isinstance(parsed_message_summary, dict):
        compact_parsed = {}
        message_kinds = parsed_message_summary.get("message_kinds")
        if isinstance(message_kinds, dict) and message_kinds:
            compact_parsed["message_kinds"] = dict(message_kinds)
        top_flow_keys = parsed_message_summary.get("top_flow_keys")
        if isinstance(top_flow_keys, dict) and top_flow_keys:
            compact_parsed["top_flow_keys"] = _top_counts(top_flow_keys, limit=8)
        analysis_data_scope = parsed_message_summary.get("analysis_data_scope")
        if isinstance(analysis_data_scope, dict) and analysis_data_scope and not (
            len(analysis_data_scope) == 1 and "payload" in analysis_data_scope
        ):
            compact_parsed["analysis_data_scope"] = dict(analysis_data_scope)
        if compact_parsed:
            compact["parsed_message_summary"] = compact_parsed
    runtime_chain_summary = reverse_summary.get("runtime_chain_summary")
    if isinstance(runtime_chain_summary, dict):
        compact_chain = {}
        sequence_stages = runtime_chain_summary.get("sequence_stages")
        if isinstance(sequence_stages, dict) and sequence_stages:
            compact_chain["sequence_stages"] = dict(sequence_stages)
        transition_sources = runtime_chain_summary.get("transition_sources")
        if isinstance(transition_sources, dict) and transition_sources:
            compact_chain["transition_sources"] = _top_counts(transition_sources, limit=6)
        transition_targets = runtime_chain_summary.get("transition_targets")
        if isinstance(transition_targets, dict) and transition_targets:
            compact_chain["transition_targets"] = _top_counts(transition_targets, limit=8)
        if compact_chain:
            compact["runtime_chain_summary"] = compact_chain
    return compact


def _compact_reverse_checkpoint(checkpoint: dict[str, Any]) -> dict[str, Any]:
    return _copy_fields(checkpoint, "after_case")


def _compact_reverse_updates(reverse_updates: dict[str, Any]) -> dict[str, Any]:
    compact = _copy_fields(reverse_updates, "checkpoint_count", "template_updates_applied")
    last_checkpoint = reverse_updates.get("last_checkpoint")
    if isinstance(last_checkpoint, dict) and last_checkpoint:
        compact["last_checkpoint"] = _compact_reverse_checkpoint(last_checkpoint)
        return compact
    history = reverse_updates.get("history")
    if isinstance(history, list) and history:
        last_item = history[-1]
        if isinstance(last_item, dict):
            compact["last_checkpoint"] = _compact_reverse_checkpoint(last_item)
    return compact


def _compact_runtime_corpus(runtime_corpus: dict[str, Any]) -> dict[str, Any]:
    compact = _copy_fields(
        runtime_corpus,
        "update_count",
        "total_added_seeds",
        "final_pool_size",
    )
    last_update = runtime_corpus.get("last_update")
    if isinstance(last_update, dict) and last_update:
        compact["last_update"] = dict(last_update)
        return compact
    history = runtime_corpus.get("history")
    if isinstance(history, list) and history:
        last_item = history[-1]
        if isinstance(last_item, dict):
            compact["last_update"] = dict(last_item)
    return compact


def _compact_genetic(genetic: dict[str, Any]) -> dict[str, Any]:
    return _copy_fields(
        genetic,
        "generation",
        "best_fitness",
        "stagnation_count",
        "current_mutation_rate",
    )


def build_compact_runtime_summary(summary: dict[str, Any]) -> dict[str, Any]:
    metrics_obj = summary.get("metrics", {}) if isinstance(summary, dict) else {}
    monitor_obj = summary.get("monitor", {}) if isinstance(summary, dict) else {}
    active_template = summary.get("active_template", {}) if isinstance(summary, dict) else {}
    blackbox_feedback = summary.get("blackbox_feedback", {}) if isinstance(summary, dict) else {}
    reverse_summary = summary.get("reverse", {}) if isinstance(summary, dict) else {}
    reverse_updates = summary.get("reverse_updates", {}) if isinstance(summary, dict) else {}
    runtime_corpus = summary.get("runtime_corpus", {}) if isinstance(summary, dict) else {}
    genetic = summary.get("genetic", {}) if isinstance(summary, dict) else {}
    oracle = summary.get("oracle", {}) if isinstance(summary, dict) else {}

    compact_summary = {
        "run_id": summary.get("run_id") if isinstance(summary, dict) else None,
        "campaign": summary.get("campaign") if isinstance(summary, dict) else None,
        "backend": summary.get("backend") if isinstance(summary, dict) else None,
        "strategy": summary.get("strategy") if isinstance(summary, dict) else None,
        "mode": summary.get("mode") if isinstance(summary, dict) else None,
        "protocol": summary.get("protocol") if isinstance(summary, dict) else None,
        "stats": summary.get("stats", {}) if isinstance(summary, dict) else {},
        "artifacts": _compact_artifacts(summary) if isinstance(summary, dict) else {},
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    optional_sections = {
        "metrics": _compact_metrics(metrics_obj) if isinstance(metrics_obj, dict) else {},
        "oracle": _compact_oracle(oracle) if isinstance(oracle, dict) else {},
        "blackbox_feedback": _compact_blackbox_feedback(blackbox_feedback) if isinstance(blackbox_feedback, dict) else {},
        "template_selection": _compact_template_selection(summary.get("template_selection", {})) if isinstance(summary, dict) else {},
        "run_stack": _compact_run_stack(summary.get("run_stack", {})) if isinstance(summary, dict) else {},
        "active_template": _compact_active_template(active_template) if isinstance(active_template, dict) else {},
        "reverse": _compact_reverse_summary(reverse_summary) if isinstance(reverse_summary, dict) else {},
        "reverse_updates": _compact_reverse_updates(reverse_updates) if isinstance(reverse_updates, dict) else {},
        "runtime_corpus": _compact_runtime_corpus(runtime_corpus) if isinstance(runtime_corpus, dict) else {},
        "genetic": _compact_genetic(genetic) if isinstance(genetic, dict) else {},
        "monitor": _compact_monitor(monitor_obj) if isinstance(monitor_obj, dict) else {},
    }
    for key, value in optional_sections.items():
        if _has_content(value):
            compact_summary[key] = value
    return compact_summary


def artifact_index(*, replay_session_file: str | None, extra: dict[str, str] | None = None) -> dict[str, str]:
    artifacts = {
        "events": "artifacts/events.jsonl",
        "target": "artifacts/target.json",
        "testcases": "artifacts/testcases.jsonl",
        "evidences": "artifacts/evidences.jsonl",
        "findings": "artifacts/findings.json",
    }
    if replay_session_file:
        artifacts["replay_session"] = f"artifacts/replay/{replay_session_file}"
    if extra:
        artifacts.update(extra)
    return artifacts


def write_summary(paths: ArtifactPaths, summary: dict[str, Any]) -> None:
    compact_summary = build_compact_runtime_summary(summary)
    (paths.artifacts_dir / "summary.json").write_text(
        json.dumps(compact_summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
