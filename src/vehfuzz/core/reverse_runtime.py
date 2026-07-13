from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vehfuzz.analysis.reverse import (
    ProtocolTemplate,
    build_protocol_template,
    create_analyzer,
    create_clusterer,
    create_correlator,
)
from vehfuzz.core.reverse_analysis import analysis_group_key, build_analysis_view
from vehfuzz.output.artifacts import ArtifactPaths
from vehfuzz.protocols.parsers.uds_parser import UDS_SERVICES


def create_reverse_pipeline(reverse_cfg: dict[str, Any]) -> tuple[Any, Any, Any]:
    analyzer = create_analyzer(
        {
            "min_samples": int(reverse_cfg.get("min_samples", 5)),
            "max_field_len": int(reverse_cfg.get("max_field_len", 8)),
            "constant_threshold": float(reverse_cfg.get("constant_threshold", 0.95)),
            "protocol_hint": reverse_cfg.get("protocol_hint"),
        }
    )
    correlator = create_correlator(
        {
            "max_latency_s": float(reverse_cfg.get("max_latency_s", 1.0)),
        }
    )
    clusterer = create_clusterer(
        {
            "similarity_threshold": float(reverse_cfg.get("similarity_threshold", 0.6)),
            "max_clusters": int(reverse_cfg.get("max_clusters", 50)),
        }
    )
    return analyzer, correlator, clusterer


def build_reverse_outputs(
    *,
    analyzer: Any,
    correlator: Any,
    clusterer: Any,
    campaign_name: str,
    protocol_type: str,
    field_layout_scope: str,
    projection_inputs: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    template = build_protocol_template(
        analyzer=analyzer,
        correlator=correlator,
        clusterer=clusterer,
        name=campaign_name,
    )
    analysis_result = analyzer.analyze()
    template_dict = _ensure_runtime_mutation_template(
        template.to_dict(),
        protocol_type=protocol_type,
        field_layout_scope=field_layout_scope,
        projection_inputs=projection_inputs,
    )
    template_summary = template_dict.get("blackbox_summary", {}) if isinstance(template_dict, dict) else {}
    return analysis_result, template_dict, template_summary


def write_reverse_artifacts(
    *,
    paths: ArtifactPaths,
    analysis_result: dict[str, Any],
    template_dict: dict[str, Any],
) -> dict[str, Any]:
    reverse_dir = paths.artifacts_dir / "reverse"
    reverse_dir.mkdir(parents=True, exist_ok=True)
    (reverse_dir / "analysis.json").write_text(
        json.dumps(analysis_result, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    (reverse_dir / "protocol_template.json").write_text(
        json.dumps(template_dict, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    diagnostics = _runtime_template_diagnostics_from_template(template_dict)
    if isinstance(diagnostics, dict) and diagnostics:
        (reverse_dir / "template_diagnostics.json").write_text(
            json.dumps(diagnostics, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
    clean_view = _build_runtime_template_clean_view(template_dict)
    if isinstance(clean_view, dict) and clean_view:
        (reverse_dir / "template_clean_view.json").write_text(
            json.dumps(clean_view, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
    result = _write_template_version_artifacts(
        reverse_dir=reverse_dir,
        template_dict=template_dict,
    )
    if isinstance(diagnostics, dict) and diagnostics:
        result["template_diagnostics_path"] = "artifacts/reverse/template_diagnostics.json"
    if isinstance(clean_view, dict) and clean_view:
        result["template_clean_view_path"] = "artifacts/reverse/template_clean_view.json"
    return result


def build_reverse_summary(
    *,
    total_tx: int,
    total_rx: int,
    analysis_result: dict[str, Any],
    correlator: Any,
    template_dict: dict[str, Any],
    template_summary: dict[str, Any],
    version_meta: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    artifacts = {
        "analysis": "artifacts/reverse/analysis.json",
        "protocol_template": "artifacts/reverse/protocol_template.json",
    }
    if isinstance(version_meta, dict):
        index_path = version_meta.get("template_versions_index_path")
        version_path = version_meta.get("template_version_path")
        diff_path = version_meta.get("template_diff_path")
        diagnostics_path = version_meta.get("template_diagnostics_path")
        clean_view_path = version_meta.get("template_clean_view_path")
        clean_view_diff_path = version_meta.get("template_clean_view_diff_path")
        if isinstance(index_path, str) and index_path:
            artifacts["template_versions_index"] = index_path
        if isinstance(version_path, str) and version_path:
            artifacts["template_version"] = version_path
        if isinstance(diff_path, str) and diff_path:
            artifacts["template_diff"] = diff_path
        if isinstance(diagnostics_path, str) and diagnostics_path:
            artifacts["template_diagnostics"] = diagnostics_path
        if isinstance(clean_view_path, str) and clean_view_path:
            artifacts["template_clean_view"] = clean_view_path
        if isinstance(clean_view_diff_path, str) and clean_view_diff_path:
            artifacts["template_clean_view_diff"] = clean_view_diff_path

    summary = {
        "total_tx": total_tx,
        "total_rx": total_rx,
        "analysis_groups": analysis_result.get("message_groups", 0),
        "grouping_strategy": analysis_result.get("grouping_strategy"),
        "inferred_messages": len(analysis_result.get("inferred_messages", [])),
        "correlated_pairs": correlator.to_dict().get("correlated_pairs", 0),
        "response_map": correlator.get_response_map(),
        "response_rule_count": int(template_summary.get("response_rule_count", 0)),
        "template_fields": int(template_summary.get("field_count", len(template_dict.get("fields", [])))),
        "template_constraints": int(template_summary.get("constraint_count", len(template_dict.get("constraints", [])))),
        "clusters": int(template_summary.get("cluster_count", len(template_dict.get("clusters", [])))),
        "sequence_templates": int(template_summary.get("sequence_template_count", len(template_dict.get("sequence_templates", [])))),
        "preconditions": int(template_summary.get("precondition_count", len(template_dict.get("preconditions", [])))),
        "transition_hints": int(template_summary.get("transition_hint_count", len(template_dict.get("transition_hints", [])))),
        "response_features": int(template_summary.get("response_feature_count", len(template_dict.get("response_features", [])))),
        "has_state_machine": bool(
            template_summary.get("has_state_machine", template_dict.get("state_machine") is not None)
        ),
        "artifacts": artifacts,
    }
    field_layout_source = template_summary.get("field_layout_source")
    if isinstance(field_layout_source, str) and field_layout_source:
        summary["field_layout_source"] = field_layout_source
    projection_sample_count = template_summary.get("runtime_projection_sample_count")
    if projection_sample_count is not None:
        summary["runtime_projection_sample_count"] = int(projection_sample_count)
    field_layout_scope = template_summary.get("field_layout_scope")
    if isinstance(field_layout_scope, str) and field_layout_scope:
        summary["field_layout_scope"] = field_layout_scope
    request_profile_count = template_summary.get("request_profile_count")
    if request_profile_count is not None:
        summary["request_profiles"] = int(request_profile_count)
    diagnostics = template_summary.get("runtime_template_diagnostics")
    if isinstance(diagnostics, dict) and diagnostics:
        summary["template_diagnostics"] = diagnostics
    clean_view_summary = template_summary.get("runtime_template_clean_view_summary")
    if isinstance(clean_view_summary, dict) and clean_view_summary:
        summary["template_clean_view"] = clean_view_summary
    if isinstance(version_meta, dict):
        clean_view_diff_summary = version_meta.get("template_clean_view_diff_summary")
        if isinstance(clean_view_diff_summary, dict) and clean_view_diff_summary:
            summary["template_clean_view_diff"] = clean_view_diff_summary
        for key in (
            "template_version",
            "template_version_created",
            "template_version_path",
            "template_diff_path",
            "template_diagnostics_path",
            "template_clean_view_path",
            "template_clean_view_diff_path",
            "template_versions_index_path",
        ):
            value = version_meta.get(key)
            if value is None:
                continue
            if isinstance(value, str) and not value:
                continue
            summary[key] = value
    if extra:
        summary.update(extra)
    return summary


def build_runtime_reverse_outputs(
    *,
    events_path: Path,
    paths: ArtifactPaths,
    campaign_name: str,
    protocol_type: str,
    reverse_cfg: dict[str, Any],
    template_base_mode: str = "none",
) -> dict[str, Any] | None:
    if not events_path.is_file():
        return None

    cfg = dict(reverse_cfg)
    cfg.setdefault("protocol_hint", protocol_type)
    analyzer, correlator, clusterer = create_reverse_pipeline(cfg)

    total_tx = 0
    total_rx = 0
    parsed_ok = 0
    parsed_errors = 0
    message_kind_counts: dict[str, int] = {}
    analysis_group_counts: dict[str, int] = {}
    flow_key_counts: dict[str, int] = {}
    analysis_scope_counts: dict[str, int] = {}
    parsed_samples: list[dict[str, Any]] = []
    request_projection_inputs: list[dict[str, Any]] = []
    runtime_stage_counts: dict[str, int] = {}
    transition_source_counts: dict[str, int] = {}
    transition_target_counts: dict[str, int] = {}

    for line in events_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue

        event_name = str(event.get("event") or "")
        if event_name not in {"tx", "rx"}:
            continue

        payload, analysis_scope = _analysis_bytes_from_event(event)
        if payload is None:
            continue
        analysis_scope_counts[analysis_scope] = analysis_scope_counts.get(analysis_scope, 0) + 1

        timestamp = _iso_to_timestamp(event.get("ts"))
        parsed = event.get("parsed") if isinstance(event.get("parsed"), dict) else None
        parse_error = str(event.get("parse_error")) if event.get("parse_error") is not None else None
        parsed_view = build_analysis_view(parsed)
        group_key = analysis_group_key(parsed_view)

        message_meta = _build_runtime_analysis_meta(
            event=event,
            parsed_view=parsed_view,
            protocol_type=protocol_type,
            event_name=event_name,
            analysis_scope=analysis_scope,
        )

        analyzer.add_message(
            payload,
            group_key=group_key,
            meta=message_meta,
            timestamp=timestamp,
        )

        if event_name == "tx":
            total_tx += 1
            correlator.add_tx(payload, timestamp, parsed_view)
            runtime_stage = _runtime_stage_from_event(event, event_name)
            if runtime_stage:
                runtime_stage_counts[runtime_stage] = runtime_stage_counts.get(runtime_stage, 0) + 1
            transition_source = str(event.get("transition_source") or "").strip()
            if transition_source:
                transition_source_counts[transition_source] = transition_source_counts.get(transition_source, 0) + 1
            transition_target = str(event.get("transition_target") or "").strip()
            if transition_target:
                transition_target_counts[transition_target] = transition_target_counts.get(transition_target, 0) + 1
            request_projection_inputs.append(
                {
                    "payload": bytes(payload),
                    "parsed_view": dict(parsed_view) if isinstance(parsed_view, dict) else None,
                }
            )
        else:
            total_rx += 1
            correlator.add_rx(payload, timestamp, parsed_view)

        if parse_error is None:
            parsed_ok += 1
        else:
            parsed_errors += 1

        if isinstance(parsed_view, dict):
            message_kind = parsed_view.get("message_kind")
            if isinstance(message_kind, str) and message_kind:
                message_kind_counts[message_kind] = message_kind_counts.get(message_kind, 0) + 1
            flow_key = parsed_view.get("flow_key")
            if isinstance(flow_key, str) and flow_key:
                flow_key_counts[flow_key] = flow_key_counts.get(flow_key, 0) + 1
            if isinstance(group_key, str) and group_key:
                analysis_group_counts[group_key] = analysis_group_counts.get(group_key, 0) + 1
            if len(parsed_samples) < 20:
                parsed_samples.append(parsed_view)

    if total_tx + total_rx == 0:
        return None

    field_layout_scope = _dominant_analysis_scope(analysis_scope_counts)

    analysis_result, template_dict, template_summary = build_reverse_outputs(
        analyzer=analyzer,
        correlator=correlator,
        clusterer=clusterer,
        campaign_name=f"{campaign_name}_runtime",
        protocol_type=protocol_type,
        field_layout_scope=field_layout_scope,
        projection_inputs=request_projection_inputs,
    )
    _finalize_runtime_generated_template(
        template_dict=template_dict,
        template_summary=template_summary,
        protocol_type=protocol_type,
        template_base_mode=template_base_mode,
    )
    runtime_chain_summary = _runtime_chain_summary(
        runtime_stage_counts=runtime_stage_counts,
        transition_source_counts=transition_source_counts,
        transition_target_counts=transition_target_counts,
    )
    _attach_runtime_chain_summary(
        template_dict=template_dict,
        template_summary=template_summary,
        runtime_chain_summary=runtime_chain_summary,
    )
    version_meta = write_reverse_artifacts(
        paths=paths,
        analysis_result=analysis_result,
        template_dict=template_dict,
    )
    return build_reverse_summary(
        total_tx=total_tx,
        total_rx=total_rx,
        analysis_result=analysis_result,
        correlator=correlator,
        template_dict=template_dict,
        template_summary=template_summary,
        version_meta=version_meta,
        extra={
            "total_messages_analyzed": total_tx + total_rx,
            "parsed_ok": parsed_ok,
            "parsed_errors": parsed_errors,
            "parsed_message_summary": {
                "message_kinds": _sorted_count_map(message_kind_counts),
                "analysis_groups": _sorted_count_map(analysis_group_counts),
                "top_flow_keys": _sorted_count_map(flow_key_counts, limit=20),
                "analysis_data_scope": _sorted_count_map(analysis_scope_counts),
                "samples": parsed_samples,
            },
            "runtime_chain_summary": runtime_chain_summary,
        },
    )


def _iso_to_timestamp(value: Any) -> float:
    if not isinstance(value, str) or not value:
        return 0.0
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return 0.0


def _sorted_count_map(values: dict[str, int], *, limit: int | None = None) -> dict[str, int]:
    items = sorted(values.items(), key=lambda item: (-item[1], item[0]))
    if limit is not None:
        items = items[:limit]
    return dict(items)


def _analysis_bytes_from_event(event: dict[str, Any]) -> tuple[bytes | None, str]:
    payload_invalid = False
    payload_hex = event.get("payload_hex")
    if isinstance(payload_hex, str) and payload_hex:
        try:
            return bytes.fromhex(payload_hex), "payload"
        except ValueError:
            payload_invalid = True

    message_hex = event.get("hex")
    if isinstance(message_hex, str) and message_hex:
        try:
            scope = "message_fallback" if payload_invalid else "message"
            return bytes.fromhex(message_hex), scope
        except ValueError:
            return None, "invalid"
    return None, "invalid_payload" if payload_invalid else "missing"


def _dominant_analysis_scope(scope_counts: dict[str, int]) -> str:
    if not scope_counts:
        return "message"
    return sorted(scope_counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def _build_runtime_analysis_meta(
    *,
    event: dict[str, Any],
    parsed_view: dict[str, Any] | None,
    protocol_type: str,
    event_name: str,
    analysis_scope: str,
) -> dict[str, Any]:
    meta = dict(event.get("meta")) if isinstance(event.get("meta"), dict) else {}
    meta.setdefault(
        "protocol",
        str(parsed_view.get("protocol") if isinstance(parsed_view, dict) else protocol_type),
    )
    if isinstance(parsed_view, dict):
        meta["analysis_view"] = dict(parsed_view)
    meta["analysis_role"] = "request" if event_name == "tx" else "response"
    meta["analysis_data_scope"] = analysis_scope

    for key in (
        "case_id",
        "generation",
        "individual_id",
        "sequence_stage",
        "sequence_index",
        "sequence_group",
        "transition_source",
        "transition_target",
        "transition_from",
        "transition_to",
        "transition_count",
    ):
        value = event.get(key)
        if value is None:
            continue
        meta[key] = value

    runtime_stage = _runtime_stage_from_event(event, event_name)
    if runtime_stage:
        meta["runtime_stage"] = runtime_stage
    return meta


def _runtime_stage_from_event(event: dict[str, Any], event_name: str) -> str | None:
    stage = event.get("sequence_stage")
    if isinstance(stage, str) and stage.strip():
        return stage.strip()
    if event_name == "tx":
        return "target"
    if event_name == "rx":
        return "response"
    return None


def _runtime_chain_summary(
    *,
    runtime_stage_counts: dict[str, int],
    transition_source_counts: dict[str, int],
    transition_target_counts: dict[str, int],
) -> dict[str, Any]:
    return {
        "sequence_stages": _sorted_count_map(runtime_stage_counts),
        "transition_sources": _sorted_count_map(transition_source_counts),
        "transition_targets": _sorted_count_map(transition_target_counts, limit=20),
    }


def _attach_runtime_chain_summary(
    *,
    template_dict: dict[str, Any],
    template_summary: dict[str, Any],
    runtime_chain_summary: dict[str, Any],
) -> None:
    if not isinstance(template_dict, dict):
        return
    summary = template_dict.get("blackbox_summary")
    if not isinstance(summary, dict):
        summary = {}
        template_dict["blackbox_summary"] = summary
    summary["runtime_chain_summary"] = dict(runtime_chain_summary)
    summary["runtime_sequence_stage_count"] = len(runtime_chain_summary.get("sequence_stages", {}))
    summary["runtime_transition_source_count"] = len(runtime_chain_summary.get("transition_sources", {}))
    summary["runtime_transition_target_count"] = len(runtime_chain_summary.get("transition_targets", {}))
    if isinstance(template_summary, dict):
        template_summary["runtime_chain_summary"] = dict(runtime_chain_summary)
        template_summary["runtime_sequence_stage_count"] = len(runtime_chain_summary.get("sequence_stages", {}))
        template_summary["runtime_transition_source_count"] = len(runtime_chain_summary.get("transition_sources", {}))
        template_summary["runtime_transition_target_count"] = len(runtime_chain_summary.get("transition_targets", {}))


def _ensure_runtime_mutation_template(
    template_dict: dict[str, Any],
    protocol_type: str,
    *,
    field_layout_scope: str,
    projection_inputs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if not isinstance(template_dict, dict):
        return template_dict

    summary = template_dict.get("blackbox_summary") if isinstance(template_dict.get("blackbox_summary"), dict) else {}
    mutable_ranges = summary.get("mutable_ranges")
    priority_groups = summary.get("priority_groups")
    has_mutable_ranges = isinstance(mutable_ranges, list) and bool(mutable_ranges)
    has_priority_groups = isinstance(priority_groups, list) and bool(priority_groups)
    if isinstance(field_layout_scope, str) and field_layout_scope:
        summary["field_layout_scope"] = field_layout_scope
        template_dict["blackbox_summary"] = summary
    if has_mutable_ranges and has_priority_groups:
        request_projection = _collect_runtime_request_projection_inputs(
            template_dict,
            projection_inputs=projection_inputs,
        )
        request_profiles = _derive_runtime_request_profiles(request_projection, protocol_type)
        if request_profiles:
            summary["request_profiles"] = request_profiles
            summary["request_profile_count"] = len(request_profiles)
            template_dict["blackbox_summary"] = summary
        return template_dict

    request_projection = _collect_runtime_request_projection_inputs(
        template_dict,
        projection_inputs=projection_inputs,
    )
    request_profiles = _derive_runtime_request_profiles(request_projection, protocol_type)
    if len(request_projection) < 2:
        if request_profiles:
            summary["request_profiles"] = request_profiles
            summary["request_profile_count"] = len(request_profiles)
            template_dict["blackbox_summary"] = summary
        return template_dict

    fields, constraints = _derive_request_field_layout(request_projection, protocol_type)
    if not any(str(field.get("type")) not in {"constant", "checksum", "length", "padding"} for field in fields):
        if request_profiles:
            summary["request_profiles"] = request_profiles
            summary["request_profile_count"] = len(request_profiles)
            template_dict["blackbox_summary"] = summary
        return template_dict

    rebuilt = ProtocolTemplate(
        name=str(template_dict.get("name") or "runtime_template"),
        fields=fields,
        constraints=constraints,
        response_map=dict(template_dict.get("response_map") or {}),
        response_rules=list(template_dict.get("response_rules") or []),
        clusters=list(template_dict.get("clusters") or []),
        state_machine=template_dict.get("state_machine") if isinstance(template_dict.get("state_machine"), dict) else None,
        sequence_templates=list(template_dict.get("sequence_templates") or []),
        preconditions=list(template_dict.get("preconditions") or []),
        transition_hints=list(template_dict.get("transition_hints") or []),
        response_features=list(template_dict.get("response_features") or []),
    ).to_dict()
    rebuilt_summary = rebuilt.get("blackbox_summary") if isinstance(rebuilt.get("blackbox_summary"), dict) else {}
    rebuilt_summary["runtime_field_layout"] = "derived_from_requests"
    rebuilt_summary["field_layout_source"] = "runtime_request_projection"
    rebuilt_summary["field_layout_scope"] = field_layout_scope
    rebuilt_summary["runtime_projection_sample_count"] = len(request_projection)
    if request_profiles:
        rebuilt_summary["request_profiles"] = request_profiles
        rebuilt_summary["request_profile_count"] = len(request_profiles)
    rebuilt["blackbox_summary"] = rebuilt_summary
    return rebuilt


def _finalize_runtime_generated_template(
    *,
    template_dict: dict[str, Any],
    template_summary: dict[str, Any],
    protocol_type: str,
    template_base_mode: str,
) -> None:
    if not isinstance(template_dict, dict):
        return
    summary = template_dict.get("blackbox_summary")
    if not isinstance(summary, dict):
        summary = {}
        template_dict["blackbox_summary"] = summary
    normalized_base_mode = str(template_base_mode or "none").strip().lower() or "none"
    summary["template_origin"] = "runtime_generated"
    summary["template_base_mode"] = normalized_base_mode
    if isinstance(template_summary, dict):
        template_summary["template_origin"] = "runtime_generated"
        template_summary["template_base_mode"] = normalized_base_mode

    _refresh_runtime_template_summary(template_dict)
    _attach_runtime_template_diagnostics(template_dict, protocol_type=protocol_type)
    _attach_runtime_template_clean_view_summary(template_dict, protocol_type=protocol_type)


def _refresh_runtime_template_summary(template_dict: dict[str, Any]) -> None:
    summary = template_dict.get("blackbox_summary")
    if not isinstance(summary, dict):
        summary = {}
        template_dict["blackbox_summary"] = summary

    fields = template_dict.get("fields") if isinstance(template_dict.get("fields"), list) else []
    constraints = template_dict.get("constraints") if isinstance(template_dict.get("constraints"), list) else []
    response_rules = template_dict.get("response_rules") if isinstance(template_dict.get("response_rules"), list) else []
    response_map = template_dict.get("response_map") if isinstance(template_dict.get("response_map"), dict) else {}
    clusters = template_dict.get("clusters") if isinstance(template_dict.get("clusters"), list) else []
    state_machine = template_dict.get("state_machine") if isinstance(template_dict.get("state_machine"), dict) else None
    sequence_templates = (
        template_dict.get("sequence_templates") if isinstance(template_dict.get("sequence_templates"), list) else []
    )
    preconditions = template_dict.get("preconditions") if isinstance(template_dict.get("preconditions"), list) else []
    transition_hints = (
        template_dict.get("transition_hints") if isinstance(template_dict.get("transition_hints"), list) else []
    )
    response_features = (
        template_dict.get("response_features") if isinstance(template_dict.get("response_features"), list) else []
    )
    request_profiles = summary.get("request_profiles") if isinstance(summary.get("request_profiles"), list) else []

    summary["field_count"] = len(fields)
    summary["constraint_count"] = len(constraints)
    summary["response_rule_count"] = len(response_rules)
    summary["response_keys"] = sorted(str(key) for key in response_map.keys())
    summary["cluster_count"] = len(clusters)
    summary["has_state_machine"] = state_machine is not None
    summary["state_count"] = len(state_machine.get("states", [])) if state_machine else 0
    summary["transition_count"] = len(state_machine.get("transitions", [])) if state_machine else 0
    summary["sequence_template_count"] = len(sequence_templates)
    summary["precondition_count"] = len(preconditions)
    summary["transition_hint_count"] = len(transition_hints)
    summary["response_feature_count"] = len(response_features)
    summary["request_profile_count"] = len(request_profiles)


def _attach_runtime_template_diagnostics(
    template_dict: dict[str, Any],
    *,
    protocol_type: str,
) -> None:
    summary = template_dict.get("blackbox_summary")
    if not isinstance(summary, dict):
        summary = {}
        template_dict["blackbox_summary"] = summary
    diagnostics = _build_runtime_template_diagnostics(template_dict, protocol_type=protocol_type)
    if diagnostics:
        summary["runtime_template_diagnostics"] = diagnostics


def _attach_runtime_template_clean_view_summary(
    template_dict: dict[str, Any],
    *,
    protocol_type: str,
) -> None:
    summary = template_dict.get("blackbox_summary")
    if not isinstance(summary, dict):
        summary = {}
        template_dict["blackbox_summary"] = summary
    clean_view = _build_runtime_template_clean_view(
        template_dict,
        protocol_type=protocol_type,
    )
    if not clean_view:
        return
    summary_payload = {
        "protocol": clean_view.get("protocol"),
        "template_origin": clean_view.get("template_origin"),
        "template_base_mode": clean_view.get("template_base_mode"),
        "field_layout_source": clean_view.get("field_layout_source"),
    }
    summary_payload.update(dict(clean_view.get("summary") or {}))
    summary["runtime_template_clean_view_summary"] = summary_payload


def _runtime_template_diagnostics_from_template(template_dict: dict[str, Any]) -> dict[str, Any] | None:
    summary = template_dict.get("blackbox_summary")
    if not isinstance(summary, dict):
        return None
    diagnostics = summary.get("runtime_template_diagnostics")
    return dict(diagnostics) if isinstance(diagnostics, dict) else None


def _build_runtime_template_diagnostics(
    template_dict: dict[str, Any],
    *,
    protocol_type: str,
) -> dict[str, Any]:
    summary = template_dict.get("blackbox_summary")
    summary_dict = dict(summary) if isinstance(summary, dict) else {}
    normalized_protocol = str(protocol_type or template_dict.get("protocol_hint") or "unknown").strip().lower() or "unknown"
    diagnostics: dict[str, Any] = {
        "protocol": normalized_protocol,
        "template_origin": str(summary_dict.get("template_origin") or ""),
        "template_base_mode": str(summary_dict.get("template_base_mode") or ""),
        "structure_counts": {
            "response_features": len(template_dict.get("response_features", []) or []),
            "transition_hints": len(template_dict.get("transition_hints", []) or []),
            "sequence_templates": len(template_dict.get("sequence_templates", []) or []),
            "preconditions": len(template_dict.get("preconditions", []) or []),
            "request_profiles": len(summary_dict.get("request_profiles", []) or []),
        },
    }
    field_layout_source = str(summary_dict.get("field_layout_source") or "").strip()
    if field_layout_source:
        diagnostics["field_layout_source"] = field_layout_source
    if normalized_protocol == "uds":
        diagnostics.update(_build_uds_runtime_template_diagnostics(template_dict))
    return diagnostics


def _build_runtime_template_clean_view(
    template_dict: dict[str, Any],
    *,
    protocol_type: str | None = None,
) -> dict[str, Any]:
    summary = template_dict.get("blackbox_summary")
    summary_dict = dict(summary) if isinstance(summary, dict) else {}
    normalized_protocol = str(
        protocol_type
        or template_dict.get("protocol_hint")
        or summary_dict.get("protocol_hint")
        or "unknown"
    ).strip().lower() or "unknown"
    clean_view = {
        "protocol": normalized_protocol,
        "template_origin": str(summary_dict.get("template_origin") or ""),
        "template_base_mode": str(summary_dict.get("template_base_mode") or ""),
        "field_layout_source": str(summary_dict.get("field_layout_source") or ""),
        "summary": {},
        "views": {},
    }
    if normalized_protocol == "uds":
        _populate_uds_runtime_template_clean_view(clean_view, template_dict)
    else:
        _populate_generic_runtime_template_clean_view(clean_view, template_dict)
    return clean_view


def _populate_generic_runtime_template_clean_view(
    clean_view: dict[str, Any],
    template_dict: dict[str, Any],
) -> None:
    views = clean_view["views"]
    summary = clean_view["summary"]
    for key, source in (
        ("response_features", template_dict.get("response_features")),
        ("transition_hints", template_dict.get("transition_hints")),
        ("sequence_templates", template_dict.get("sequence_templates")),
        ("preconditions", template_dict.get("preconditions")),
    ):
        items = [dict(item) for item in source] if isinstance(source, list) else []
        views[key] = {"kept": items, "flagged": []}
        summary[key] = {"kept": len(items), "flagged": 0}
    blackbox_summary = template_dict.get("blackbox_summary")
    request_profiles = blackbox_summary.get("request_profiles") if isinstance(blackbox_summary, dict) else None
    profiles = [dict(item) for item in request_profiles] if isinstance(request_profiles, list) else []
    views["request_profiles"] = {"kept": profiles, "flagged": []}
    summary["request_profiles"] = {"kept": len(profiles), "flagged": 0}


def _populate_uds_runtime_template_clean_view(
    clean_view: dict[str, Any],
    template_dict: dict[str, Any],
) -> None:
    known_sids = {int(sid) & 0xFF for sid in UDS_SERVICES}
    views = clean_view["views"]
    summary = clean_view["summary"]

    response_kept: list[dict[str, Any]] = []
    response_flagged: list[dict[str, Any]] = []
    for item in template_dict.get("response_features") or []:
        if not isinstance(item, dict):
            continue
        compact = _compact_clean_response_feature(item)
        sid = _uds_selector_sid(item.get("request_key"))
        if sid in known_sids:
            response_kept.append(compact)
        else:
            response_flagged.append(compact)
    views["response_features"] = {"kept": response_kept, "flagged": response_flagged}
    summary["response_features"] = {"kept": len(response_kept), "flagged": len(response_flagged)}

    hint_kept: list[dict[str, Any]] = []
    hint_flagged: list[dict[str, Any]] = []
    for item in template_dict.get("transition_hints") or []:
        if not isinstance(item, dict):
            continue
        compact = _compact_clean_transition_hint(item)
        from_sid = _uds_step_sid(item.get("from_step"))
        to_sid = _uds_step_sid(item.get("to_step"))
        if from_sid in known_sids and to_sid in known_sids:
            hint_kept.append(compact)
        else:
            hint_flagged.append(compact)
    views["transition_hints"] = {"kept": hint_kept, "flagged": hint_flagged}
    summary["transition_hints"] = {"kept": len(hint_kept), "flagged": len(hint_flagged)}

    sequence_kept, sequence_flagged = _split_sequence_like_clean_items(
        template_dict.get("sequence_templates"),
        kind="sequence_template",
        known_sids=known_sids,
    )
    views["sequence_templates"] = {"kept": sequence_kept, "flagged": sequence_flagged}
    summary["sequence_templates"] = {"kept": len(sequence_kept), "flagged": len(sequence_flagged)}

    precondition_kept, precondition_flagged = _split_precondition_clean_items(
        template_dict.get("preconditions"),
        known_sids=known_sids,
    )
    views["preconditions"] = {"kept": precondition_kept, "flagged": precondition_flagged}
    summary["preconditions"] = {"kept": len(precondition_kept), "flagged": len(precondition_flagged)}

    blackbox_summary = template_dict.get("blackbox_summary")
    request_profiles = blackbox_summary.get("request_profiles") if isinstance(blackbox_summary, dict) else None
    profile_kept: list[dict[str, Any]] = []
    profile_flagged: list[dict[str, Any]] = []
    if isinstance(request_profiles, list):
        for item in request_profiles:
            if not isinstance(item, dict):
                continue
            compact = _compact_clean_request_profile(item)
            sid = _uds_selector_sid(item.get("selector"))
            if sid in known_sids:
                profile_kept.append(compact)
            else:
                profile_flagged.append(compact)
    views["request_profiles"] = {"kept": profile_kept, "flagged": profile_flagged}
    summary["request_profiles"] = {"kept": len(profile_kept), "flagged": len(profile_flagged)}


def _compact_clean_response_feature(item: dict[str, Any]) -> dict[str, Any]:
    compact = {
        "request_key": str(item.get("request_key") or ""),
        "count": _int_or_zero(item.get("count")),
        "rule_family": str(item.get("rule_family") or ""),
        "response_types": dict(item.get("response_types", {})) if isinstance(item.get("response_types"), dict) else {},
        "response_keys": dict(item.get("response_keys", {})) if isinstance(item.get("response_keys"), dict) else {},
    }
    examples = item.get("examples")
    if isinstance(examples, list) and examples:
        compact["examples"] = [dict(example) for example in examples[:5] if isinstance(example, dict)]
    return compact


def _compact_clean_transition_hint(item: dict[str, Any]) -> dict[str, Any]:
    compact = {
        "from": str(item.get("from") or ""),
        "to": str(item.get("to") or ""),
        "count": _int_or_zero(item.get("count")),
    }
    for key in ("avg_gap_s", "min_gap_s", "max_gap_s"):
        value = item.get(key)
        if isinstance(value, (int, float)):
            compact[key] = float(value)
    from_step = item.get("from_step")
    to_step = item.get("to_step")
    if isinstance(from_step, dict):
        compact["from_step"] = _compact_clean_step(from_step)
    if isinstance(to_step, dict):
        compact["to_step"] = _compact_clean_step(to_step)
    return compact


def _compact_clean_step(step: dict[str, Any]) -> dict[str, Any]:
    compact = {
        "group_key": str(step.get("group_key") or ""),
        "sample_hex": str(step.get("sample_hex") or ""),
        "stage": str(step.get("stage") or ""),
    }
    observation = step.get("observation")
    if isinstance(observation, dict):
        compact["observation"] = {
            key: value
            for key, value in observation.items()
            if key in {"protocol", "message_kind", "flow_key", "sid", "request_sid", "service_name", "did", "subfunction", "session_type", "routine_id", "reset_type"}
        }
    return compact


def _split_sequence_like_clean_items(
    items: Any,
    *,
    kind: str,
    known_sids: set[int],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    flagged: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return kept, flagged
    for item in items:
        if not isinstance(item, dict):
            continue
        steps = item.get("steps")
        if not isinstance(steps, list) or not steps:
            continue
        compact = {
            "kind": kind,
            "id": str(item.get("id") or ""),
            "count": _int_or_zero(item.get("count")),
            "group_keys": [str(value) for value in item.get("group_keys", []) if isinstance(value, str)],
            "steps": [_compact_clean_step(step) for step in steps if isinstance(step, dict)],
        }
        if _steps_all_known(steps, known_sids):
            kept.append(compact)
        else:
            flagged.append(compact)
    return kept, flagged


def _split_precondition_clean_items(
    items: Any,
    *,
    known_sids: set[int],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    flagged: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return kept, flagged
    for item in items:
        if not isinstance(item, dict):
            continue
        history_steps = item.get("history_steps")
        target_step = item.get("target_step")
        steps: list[dict[str, Any]] = []
        if isinstance(history_steps, list):
            steps.extend(step for step in history_steps if isinstance(step, dict))
        if isinstance(target_step, dict):
            steps.append(target_step)
        if not steps:
            continue
        compact = {
            "target_group": str(item.get("target_group") or ""),
            "count": _int_or_zero(item.get("count")),
            "history": [str(value) for value in item.get("history", []) if isinstance(value, str)],
            "steps": [_compact_clean_step(step) for step in steps],
        }
        if _steps_all_known(steps, known_sids):
            kept.append(compact)
        else:
            flagged.append(compact)
    return kept, flagged


def _compact_clean_request_profile(item: dict[str, Any]) -> dict[str, Any]:
    compact = {
        "match_type": str(item.get("match_type") or ""),
        "selector": str(item.get("selector") or ""),
        "sample_count": _int_or_zero(item.get("sample_count")),
        "mutable_ranges": [dict(value) for value in item.get("mutable_ranges", []) if isinstance(value, dict)],
        "priority_groups": [dict(value) for value in item.get("priority_groups", []) if isinstance(value, dict)],
    }
    tail_extension = item.get("tail_extension")
    if isinstance(tail_extension, dict):
        compact["tail_extension"] = dict(tail_extension)
    return compact


def _steps_all_known(steps: list[dict[str, Any]], known_sids: set[int]) -> bool:
    for step in steps:
        if _uds_step_sid(step) not in known_sids:
            return False
    return True


def _build_uds_runtime_template_diagnostics(template_dict: dict[str, Any]) -> dict[str, Any]:
    known_sids = {int(sid) & 0xFF for sid in UDS_SERVICES}
    diagnostics: dict[str, Any] = {}

    response_features = template_dict.get("response_features")
    if isinstance(response_features, list):
        known_items = 0
        unknown_items = 0
        known_observation_count = 0
        unknown_observation_count = 0
        unknown_examples: list[dict[str, Any]] = []
        for item in response_features:
            if not isinstance(item, dict):
                continue
            request_key = str(item.get("request_key") or "")
            sid = _uds_selector_sid(request_key)
            count = _int_or_zero(item.get("count"))
            if sid in known_sids:
                known_items += 1
                known_observation_count += count
                continue
            unknown_items += 1
            unknown_observation_count += count
            if len(unknown_examples) < 8:
                unknown_examples.append({"request_key": request_key, "count": count})
        diagnostics["response_feature_quality"] = {
            "known_items": known_items,
            "unknown_items": unknown_items,
            "known_observation_count": known_observation_count,
            "unknown_observation_count": unknown_observation_count,
        }
        if unknown_examples:
            diagnostics["response_feature_quality"]["unknown_examples"] = unknown_examples

    transition_hints = template_dict.get("transition_hints")
    if isinstance(transition_hints, list):
        all_known = 0
        contains_unknown = 0
        unknown_examples: list[dict[str, Any]] = []
        for item in transition_hints:
            if not isinstance(item, dict):
                continue
            from_sid = _uds_step_sid(item.get("from_step"))
            to_sid = _uds_step_sid(item.get("to_step"))
            count = _int_or_zero(item.get("count"))
            if from_sid in known_sids and to_sid in known_sids:
                all_known += 1
                continue
            contains_unknown += 1
            if len(unknown_examples) < 8:
                unknown_examples.append(
                    {
                        "from": str(item.get("from") or ""),
                        "to": str(item.get("to") or ""),
                        "count": count,
                    }
                )
        diagnostics["transition_hint_quality"] = {
            "all_known": all_known,
            "contains_unknown": contains_unknown,
        }
        if unknown_examples:
            diagnostics["transition_hint_quality"]["unknown_examples"] = unknown_examples

    diagnostics["sequence_template_quality"] = _uds_sequence_like_quality(
        template_dict.get("sequence_templates"),
        steps_key="steps",
        known_sids=known_sids,
    )
    diagnostics["precondition_quality"] = _uds_precondition_quality(
        template_dict.get("preconditions"),
        known_sids=known_sids,
    )

    summary = template_dict.get("blackbox_summary")
    request_profiles = summary.get("request_profiles") if isinstance(summary, dict) else None
    if isinstance(request_profiles, list):
        known_selectors = 0
        unknown_selectors = 0
        unknown_examples: list[dict[str, Any]] = []
        for item in request_profiles:
            if not isinstance(item, dict):
                continue
            selector = str(item.get("selector") or "")
            sid = _uds_selector_sid(selector)
            sample_count = _int_or_zero(item.get("sample_count"))
            if sid in known_sids:
                known_selectors += 1
                continue
            unknown_selectors += 1
            if len(unknown_examples) < 8:
                unknown_examples.append(
                    {
                        "match_type": str(item.get("match_type") or ""),
                        "selector": selector,
                        "sample_count": sample_count,
                    }
                )
        diagnostics["request_profile_quality"] = {
            "known_selectors": known_selectors,
            "unknown_selectors": unknown_selectors,
        }
        if unknown_examples:
            diagnostics["request_profile_quality"]["unknown_examples"] = unknown_examples

    return diagnostics


def _uds_sequence_like_quality(
    items: Any,
    *,
    steps_key: str,
    known_sids: set[int],
) -> dict[str, Any]:
    if not isinstance(items, list):
        return {"all_known": 0, "contains_unknown": 0}
    all_known = 0
    contains_unknown = 0
    unknown_examples: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        steps = item.get(steps_key)
        if not isinstance(steps, list) or not steps:
            continue
        unknown = False
        for step in steps:
            sid = _uds_step_sid(step)
            if sid not in known_sids:
                unknown = True
                break
        if unknown:
            contains_unknown += 1
            if len(unknown_examples) < 6:
                example = {
                    "count": _int_or_zero(item.get("count")),
                    "groups": [str(step.get("group_key") or "") for step in steps if isinstance(step, dict)],
                }
                unknown_examples.append(example)
        else:
            all_known += 1
    result = {"all_known": all_known, "contains_unknown": contains_unknown}
    if unknown_examples:
        result["unknown_examples"] = unknown_examples
    return result


def _uds_precondition_quality(items: Any, *, known_sids: set[int]) -> dict[str, Any]:
    if not isinstance(items, list):
        return {"all_known": 0, "contains_unknown": 0}
    all_known = 0
    contains_unknown = 0
    unknown_examples: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        history_steps = item.get("history_steps")
        target_step = item.get("target_step")
        steps: list[Any] = []
        if isinstance(history_steps, list):
            steps.extend(history_steps)
        if isinstance(target_step, dict):
            steps.append(target_step)
        if not steps:
            continue
        unknown = False
        for step in steps:
            sid = _uds_step_sid(step)
            if sid not in known_sids:
                unknown = True
                break
        if unknown:
            contains_unknown += 1
            if len(unknown_examples) < 6:
                unknown_examples.append(
                    {
                        "target_group": str(item.get("target_group") or ""),
                        "count": _int_or_zero(item.get("count")),
                    }
                )
        else:
            all_known += 1
    result = {"all_known": all_known, "contains_unknown": contains_unknown}
    if unknown_examples:
        result["unknown_examples"] = unknown_examples
    return result


def _uds_step_sid(step: Any) -> int | None:
    if not isinstance(step, dict):
        return None
    observation = step.get("observation")
    if isinstance(observation, dict):
        sid = observation.get("request_sid", observation.get("sid"))
        if sid is not None:
            try:
                return int(sid) & 0xFF
            except (TypeError, ValueError):
                pass
    sample_hex = step.get("sample_hex")
    if isinstance(sample_hex, str):
        try:
            payload = bytes.fromhex(sample_hex)
        except ValueError:
            payload = b""
        if payload:
            return int(payload[0]) & 0xFF
    return _uds_selector_sid(step.get("group_key"))


def _uds_selector_sid(selector: Any) -> int | None:
    if not isinstance(selector, str):
        return None
    text = selector.strip().lower()
    if not text.startswith("uds:request:"):
        return None
    remainder = text[len("uds:request:") :]
    if not remainder:
        return None
    token = remainder.split(":", 1)[0]
    if token.startswith("0x"):
        token = token[2:]
    if not token:
        return None
    try:
        return int(token, 16) & 0xFF
    except ValueError:
        return None


def _int_or_zero(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _collect_runtime_request_projection_inputs(
    template_dict: dict[str, Any],
    *,
    projection_inputs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    prepared = _prepare_projection_inputs(projection_inputs)
    if prepared:
        return prepared

    fallback: list[dict[str, Any]] = []

    def _append_hex(value: Any, observation: Any) -> None:
        if not isinstance(value, str):
            return
        text = value.strip().lower()
        if not text:
            return
        try:
            payload = bytes.fromhex(text)
        except ValueError:
            return
        if not payload:
            return
        fallback.append(
            {
                "payload": payload,
                "parsed_view": dict(observation) if isinstance(observation, dict) else None,
            }
        )

    for feature in template_dict.get("response_features") or []:
        if not isinstance(feature, dict):
            continue
        for example in feature.get("examples") or []:
            if not isinstance(example, dict):
                continue
            _append_hex(example.get("request_hex"), example.get("request_observation"))

    response_map = template_dict.get("response_map")
    if isinstance(response_map, dict):
        for entries in response_map.values():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                _append_hex(entry.get("request_hex"), entry.get("request_observation"))

    return fallback


def _prepare_projection_inputs(items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []

    prepared: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        payload = item.get("payload")
        if not isinstance(payload, (bytes, bytearray)):
            continue
        payload_bytes = bytes(payload)
        if not payload_bytes:
            continue
        prepared.append(
            {
                "payload": payload_bytes,
                "parsed_view": dict(item.get("parsed_view")) if isinstance(item.get("parsed_view"), dict) else None,
            }
        )
    return prepared


def _derive_request_field_layout(
    request_projection: list[dict[str, Any]],
    protocol_type: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    request_samples = [
        bytes(item.get("payload"))
        for item in request_projection
        if isinstance(item, dict) and isinstance(item.get("payload"), (bytes, bytearray)) and item.get("payload")
    ]
    if not request_samples:
        return [], []

    normalized = str(protocol_type).strip().lower()
    if normalized == "uds":
        return _derive_uds_request_field_layout(request_projection)
    return _derive_generic_request_field_layout(request_samples, normalized)


def _derive_generic_request_field_layout(
    request_samples: list[bytes],
    protocol_type: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    max_length = max(len(sample) for sample in request_samples)
    fields: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    min_support = _projection_min_support(len(request_samples))

    for offset in range(max_length):
        values = [sample[offset] for sample in request_samples if len(sample) > offset]
        if not values:
            continue
        if len(values) < min_support:
            continue

        unique_values = sorted(set(values))
        observed_samples = len(values)
        field_type = _projection_field_type(
            unique_values=unique_values,
            observed_samples=observed_samples,
            offset=offset,
            protocol_type=protocol_type,
        )
        statistics: dict[str, Any] = {
            "source": "runtime_request_projection",
            "observed_samples": observed_samples,
            "min_value": unique_values[0],
            "max_value": unique_values[-1],
        }
        if field_type == "constant":
            statistics["value_hex"] = f"{unique_values[0]:02x}"
            constraints.append(
                {
                    "type": "fixed_value",
                    "offset": offset,
                    "length": 1,
                    "value_hex": f"{unique_values[0]:02x}",
                }
            )
        elif field_type == "enum":
            statistics["values"] = unique_values[:64]

        fields.append(
            {
                "offset": offset,
                "length": 1,
                "name": _runtime_field_name(protocol_type, offset),
                "type": field_type,
                "confidence": 0.75 if field_type != "constant" else 1.0,
                "unique_values": len(unique_values),
                "source": "runtime_request_projection",
                "statistics": statistics,
            }
        )

    return fields, constraints


def _derive_uds_request_field_layout(
    request_projection: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    request_samples = [
        bytes(item.get("payload"))
        for item in request_projection
        if isinstance(item, dict) and isinstance(item.get("payload"), (bytes, bytearray)) and item.get("payload")
    ]
    if not request_samples:
        return [], []

    max_length = max(len(sample) for sample in request_samples)
    min_support = _projection_min_support(len(request_samples))
    semantic_roles = _uds_projection_semantic_roles(request_projection)

    fields: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []

    for offset in range(max_length):
        values = [sample[offset] for sample in request_samples if len(sample) > offset]
        if not values:
            continue
        if len(values) < min_support:
            continue

        unique_values = sorted(set(values))
        observed_samples = len(values)
        field_type = _projection_field_type(
            unique_values=unique_values,
            observed_samples=observed_samples,
            offset=offset,
            protocol_type="uds",
        )
        role_counts = semantic_roles.get(offset, {})
        dominant_role = _dominant_role(role_counts)
        statistics: dict[str, Any] = {
            "source": "runtime_request_projection",
            "observed_samples": observed_samples,
            "min_value": unique_values[0],
            "max_value": unique_values[-1],
        }
        if dominant_role is not None:
            statistics["semantic_role"] = dominant_role
        if role_counts:
            statistics["semantic_roles"] = dict(sorted(role_counts.items(), key=lambda item: (-item[1], item[0])))
        if field_type == "constant":
            statistics["value_hex"] = f"{unique_values[0]:02x}"
            constraints.append(
                {
                    "type": "fixed_value",
                    "offset": offset,
                    "length": 1,
                    "value_hex": f"{unique_values[0]:02x}",
                }
            )
        elif field_type == "enum":
            statistics["values"] = unique_values[:64]

        fields.append(
            {
                "offset": offset,
                "length": 1,
                "name": _uds_runtime_field_name(offset, dominant_role),
                "type": field_type,
                "confidence": 0.8 if field_type != "constant" else 1.0,
                "unique_values": len(unique_values),
                "source": "runtime_request_projection",
                "statistics": statistics,
            }
        )

    return fields, constraints


def _derive_runtime_request_profiles(
    request_projection: list[dict[str, Any]],
    protocol_type: str,
) -> list[dict[str, Any]]:
    normalized = str(protocol_type).strip().lower()
    if normalized != "uds":
        return []

    request_key_groups: dict[str, list[dict[str, Any]]] = {}
    request_family_groups: dict[str, list[dict[str, Any]]] = {}
    for item in request_projection:
        if not isinstance(item, dict):
            continue
        payload = item.get("payload")
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            continue
        parsed_view = item.get("parsed_view")
        if not _is_request_projection_view(parsed_view):
            continue

        request_key = analysis_group_key(parsed_view) if isinstance(parsed_view, dict) else None
        request_family = _projection_request_family(normalized, bytes(payload), parsed_view)
        if isinstance(request_key, str) and request_key:
            request_key_groups.setdefault(request_key, []).append(item)
        if isinstance(request_family, str) and request_family:
            request_family_groups.setdefault(request_family, []).append(item)

    profiles: list[dict[str, Any]] = []
    profiles.extend(
        _build_runtime_request_profiles_for_groups(
            request_key_groups,
            protocol_type=normalized,
            match_type="request_key",
        )
    )
    profiles.extend(
        _build_runtime_request_profiles_for_groups(
            request_family_groups,
            protocol_type=normalized,
            match_type="request_family",
        )
    )
    profiles.sort(key=lambda item: (str(item.get("match_type") or ""), -int(item.get("sample_count", 0) or 0), str(item.get("selector") or "")))
    return profiles


def _build_runtime_request_profiles_for_groups(
    groups: dict[str, list[dict[str, Any]]],
    *,
    protocol_type: str,
    match_type: str,
) -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    min_items = 1 if protocol_type == "uds" and match_type == "request_key" else 2
    for selector, items in sorted(groups.items()):
        if not isinstance(selector, str) or not selector or len(items) < min_items:
            continue
        fields, constraints = _derive_request_field_layout(items, protocol_type)
        if not fields:
            continue
        summary = ProtocolTemplate(
            name=f"{protocol_type}_{match_type}_{selector}",
            fields=fields,
            constraints=constraints,
            response_map={},
            response_rules=[],
            clusters=[],
            state_machine=None,
            sequence_templates=[],
            preconditions=[],
            transition_hints=[],
            response_features=[],
        ).to_dict().get("blackbox_summary", {})
        mutable_ranges = list(summary.get("mutable_ranges") or [])
        priority_groups = list(summary.get("priority_groups") or [])
        tail_extension: dict[str, Any] | None = None
        if protocol_type == "uds" and not mutable_ranges:
            mutable_ranges, priority_groups, tail_extension = _derive_uds_semantic_profile_layout(
                items,
                match_type=match_type,
            )
        if not mutable_ranges and not isinstance(tail_extension, dict):
            continue
        profile = {
            "match_type": match_type,
            "selector": selector,
            "sample_count": len(items),
            "mutable_ranges": mutable_ranges,
            "priority_groups": priority_groups,
        }
        if isinstance(tail_extension, dict):
            profile["tail_extension"] = tail_extension
        profiles.append(profile)
    return profiles


def _derive_uds_semantic_profile_layout(
    request_projection: list[dict[str, Any]],
    *,
    match_type: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any] | None]:
    role_counts = _uds_projection_semantic_roles(request_projection)
    if not role_counts:
        return [], [], None

    mutable_offsets: list[int] = []
    service_offsets: list[int] = []
    payload_offsets: list[int] = []
    request_samples = [
        bytes(item.get("payload"))
        for item in request_projection
        if isinstance(item, dict) and isinstance(item.get("payload"), (bytes, bytearray))
    ]
    max_length = max((len(sample) for sample in request_samples), default=0)
    if max_length <= 0:
        return [], [], None

    for offset in range(1, max_length):
        dominant_role = _dominant_role(role_counts.get(offset, {}))
        if dominant_role is None:
            continue
        if match_type == "request_key":
            if dominant_role != "payload":
                continue
        elif dominant_role not in {"subfunction", "identifier", "addressing", "payload"}:
            continue

        mutable_offsets.append(offset)
        if dominant_role == "payload":
            payload_offsets.append(offset)
        else:
            service_offsets.append(offset)

    if not mutable_offsets:
        tail_extension = _derive_uds_profile_tail_extension(
            request_samples,
            match_type=match_type,
        )
        return [], [], tail_extension

    mutable_ranges = [
        {"offset": offset, "length": 1, "type": "value"}
        for offset in mutable_offsets
    ]
    priority_groups: list[dict[str, Any]] = []
    if service_offsets:
        priority_groups.append(
            {
                "name": "service",
                "field_count": len(service_offsets),
                "offsets": service_offsets,
            }
        )
    if payload_offsets:
        priority_groups.append(
            {
                "name": "payload",
                "field_count": len(payload_offsets),
                "offsets": payload_offsets,
            }
        )
    return mutable_ranges, priority_groups, None


def _derive_uds_profile_tail_extension(
    request_samples: list[bytes],
    *,
    match_type: str,
) -> dict[str, Any] | None:
    if match_type != "request_key" or not request_samples:
        return None

    payload_starts = {
        int(payload_start)
        for sample in request_samples
        for payload_start in (_uds_payload_start_offset(int(sample[0]), sample),)
        if payload_start is not None
    }
    if len(payload_starts) != 1:
        return None

    tail_offset = next(iter(payload_starts))
    if max(len(sample) for sample in request_samples) > tail_offset:
        return None

    return {
        "offset": tail_offset,
        "min_bytes": 1,
        "max_bytes": 4,
    }


def _projection_request_family(
    protocol_type: str,
    payload: bytes,
    parsed_view: dict[str, Any] | None,
) -> str | None:
    normalized = str(protocol_type).strip().lower()
    if normalized != "uds":
        return None
    if isinstance(parsed_view, dict):
        sid = parsed_view.get("request_sid", parsed_view.get("sid"))
        if sid is not None:
            return f"uds:request:0x{int(sid):02x}"
    if payload:
        return f"uds:request:0x{int(payload[0]):02x}"
    return None


def _projection_min_support(total_samples: int) -> int:
    if total_samples <= 8:
        return 2
    return max(3, int(math.ceil(total_samples * 0.08)))


def _projection_field_type(
    *,
    unique_values: list[int],
    observed_samples: int,
    offset: int,
    protocol_type: str,
) -> str:
    unique_count = len(unique_values)
    if unique_count == 1:
        return "constant"
    if str(protocol_type).strip().lower() == "uds" and offset == 0:
        return "enum"
    enum_limit = min(32, max(3, observed_samples // 3))
    if unique_count <= enum_limit:
        return "enum"
    return "value"


def _runtime_field_name(protocol_type: str, offset: int) -> str:
    normalized = str(protocol_type).strip().lower()
    if normalized:
        return f"{normalized}_byte_{offset:02d}"
    return f"byte_{offset:02d}"


def _uds_runtime_field_name(offset: int, semantic_role: str | None) -> str:
    if offset == 0:
        return "uds_sid"
    if semantic_role == "subfunction":
        return "uds_subfunction"
    if semantic_role == "identifier":
        return f"uds_identifier_{offset:02d}"
    if semantic_role == "payload":
        return f"uds_payload_{offset:02d}"
    if semantic_role == "addressing":
        return f"uds_addressing_{offset:02d}"
    return f"uds_param_{offset:02d}"


def _uds_projection_semantic_roles(
    request_projection: list[dict[str, Any]],
) -> dict[int, dict[str, int]]:
    role_counts: dict[int, dict[str, int]] = {}

    def _add(offset: int, role: str) -> None:
        bucket = role_counts.setdefault(offset, {})
        bucket[role] = bucket.get(role, 0) + 1

    for item in request_projection:
        if not isinstance(item, dict):
            continue
        payload = item.get("payload")
        if not isinstance(payload, (bytes, bytearray)):
            continue
        payload_bytes = bytes(payload)
        if not payload_bytes:
            continue
        _add(0, "sid")

        view = item.get("parsed_view")
        if not _is_request_projection_view(view):
            continue

        sid_value = view.get("request_sid", view.get("sid"))
        sid = int(sid_value) if sid_value is not None else int(payload_bytes[0])

        if len(payload_bytes) > 1 and (
            view.get("session_type") is not None
            or view.get("reset_type") is not None
            or view.get("subfunction") is not None
            or view.get("security_subfunction") is not None
        ):
            _add(1, "subfunction")

        if sid in {0x22, 0x24, 0x2E, 0x2F} and len(payload_bytes) > 2:
            _add(1, "identifier")
            _add(2, "identifier")
        elif sid == 0x31 and len(payload_bytes) > 3:
            _add(1, "subfunction")
            _add(2, "identifier")
            _add(3, "identifier")
        elif sid == 0x23 and len(payload_bytes) > 1:
            _add(1, "addressing")

        payload_start = _uds_payload_start_offset(sid, payload_bytes)
        if payload_start is not None:
            for offset in range(payload_start, len(payload_bytes)):
                _add(offset, "payload")

    return role_counts


def _is_request_projection_view(view: Any) -> bool:
    if not isinstance(view, dict):
        return False
    message_kind = str(view.get("message_kind") or "").strip().lower()
    if message_kind == "request":
        return True
    sid = view.get("sid")
    request_sid = view.get("request_sid")
    return sid is not None and request_sid is not None and int(sid) == int(request_sid)


def _uds_payload_start_offset(sid: int, payload: bytes) -> int | None:
    if sid in {0x27, 0x36} and len(payload) >= 2:
        return 2
    if sid == 0x2E and len(payload) >= 3:
        return 3
    if sid == 0x31 and len(payload) >= 4:
        return 4
    return None


def _dominant_role(role_counts: dict[str, int]) -> str | None:
    if not role_counts:
        return None
    return sorted(role_counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def _write_template_version_artifacts(
    *,
    reverse_dir: Path,
    template_dict: dict[str, Any],
) -> dict[str, Any]:
    versions_dir = reverse_dir / "versions"
    diffs_dir = reverse_dir / "diffs"
    versions_dir.mkdir(parents=True, exist_ok=True)
    diffs_dir.mkdir(parents=True, exist_ok=True)

    index_path = versions_dir / "index.json"
    versions = _load_template_versions(index_path)
    latest = versions[-1] if versions else None
    current_hash = _stable_template_hash(template_dict)
    current_clean_view = _build_runtime_template_clean_view(template_dict)
    current_clean_view_summary = _clean_view_shape_summary(current_clean_view)
    index_artifact_path = "artifacts/reverse/versions/index.json"

    if latest is not None and str(latest.get("sha256") or "") == current_hash:
        result = {
            "template_version": int(latest.get("version", 0) or 0),
            "template_version_created": False,
            "template_version_path": str(latest.get("path") or ""),
            "template_versions_index_path": index_artifact_path,
        }
        clean_view_diff_path = latest.get("clean_view_diff_path")
        if isinstance(clean_view_diff_path, str) and clean_view_diff_path:
            result["template_clean_view_diff_path"] = clean_view_diff_path
        clean_view_diff_summary = latest.get("clean_view_diff_summary")
        if isinstance(clean_view_diff_summary, dict) and clean_view_diff_summary:
            result["template_clean_view_diff_summary"] = dict(clean_view_diff_summary)
        return result

    version = int(latest.get("version", 0) or 0) + 1 if latest is not None else 1
    version_filename = f"template_{version:03d}.json"
    version_artifact_path = f"artifacts/reverse/versions/{version_filename}"
    version_path = versions_dir / version_filename
    version_path.write_text(
        json.dumps(template_dict, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )

    diff_artifact_path: str | None = None
    clean_view_diff_artifact_path: str | None = None
    clean_view_diff_summary: dict[str, Any] | None = None
    if latest is not None:
        previous_version = int(latest.get("version", 0) or 0)
        previous_path = versions_dir / f"template_{previous_version:03d}.json"
        previous_template = json.loads(previous_path.read_text(encoding="utf-8"))
        previous_clean_view = _build_runtime_template_clean_view(previous_template)
        diff_filename = f"template_diff_{previous_version:03d}_to_{version:03d}.json"
        diff_artifact_path = f"artifacts/reverse/diffs/{diff_filename}"
        diff_path = diffs_dir / diff_filename
        diff_path.write_text(
            json.dumps(
                _build_template_diff(
                    previous_template=previous_template,
                    current_template=template_dict,
                    previous_version=previous_version,
                    current_version=version,
                    previous_hash=str(latest.get("sha256") or ""),
                    current_hash=current_hash,
                ),
                ensure_ascii=False,
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )
        clean_view_diff = _build_clean_view_diff(
            previous_clean_view=previous_clean_view,
            current_clean_view=current_clean_view,
            previous_version=previous_version,
            current_version=version,
        )
        clean_view_diff_filename = f"template_clean_view_diff_{previous_version:03d}_to_{version:03d}.json"
        clean_view_diff_artifact_path = f"artifacts/reverse/diffs/{clean_view_diff_filename}"
        clean_view_diff_path = diffs_dir / clean_view_diff_filename
        clean_view_diff_path.write_text(
            json.dumps(
                clean_view_diff,
                ensure_ascii=False,
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )
        clean_view_diff_summary = dict(clean_view_diff.get("summary_changes") or {})

    version_entry = {
        "version": version,
        "path": version_artifact_path,
        "sha256": current_hash,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "summary": _template_shape_summary(template_dict),
        "clean_view_summary": current_clean_view_summary,
    }
    if diff_artifact_path is not None:
        version_entry["diff_path"] = diff_artifact_path
    if clean_view_diff_artifact_path is not None:
        version_entry["clean_view_diff_path"] = clean_view_diff_artifact_path
    if isinstance(clean_view_diff_summary, dict) and clean_view_diff_summary:
        version_entry["clean_view_diff_summary"] = clean_view_diff_summary
    versions.append(version_entry)
    index_path.write_text(
        json.dumps(
            {
                "current_version": version,
                "versions": versions,
            },
            ensure_ascii=False,
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    result = {
        "template_version": version,
        "template_version_created": True,
        "template_version_path": version_artifact_path,
        "template_versions_index_path": index_artifact_path,
    }
    if diff_artifact_path is not None:
        result["template_diff_path"] = diff_artifact_path
    if clean_view_diff_artifact_path is not None:
        result["template_clean_view_diff_path"] = clean_view_diff_artifact_path
    if isinstance(clean_view_diff_summary, dict) and clean_view_diff_summary:
        result["template_clean_view_diff_summary"] = clean_view_diff_summary
    return result


def _load_template_versions(index_path: Path) -> list[dict[str, Any]]:
    if not index_path.is_file():
        return []
    raw = json.loads(index_path.read_text(encoding="utf-8"))
    versions = raw.get("versions")
    if not isinstance(versions, list):
        return []
    return [dict(item) for item in versions if isinstance(item, dict)]


def _stable_template_hash(template_dict: dict[str, Any]) -> str:
    payload = json.dumps(
        template_dict,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _template_shape_summary(template_dict: dict[str, Any]) -> dict[str, Any]:
    summary = template_dict.get("blackbox_summary") if isinstance(template_dict.get("blackbox_summary"), dict) else {}
    mutable_ranges = summary.get("mutable_ranges") if isinstance(summary.get("mutable_ranges"), list) else []
    priority_groups = summary.get("priority_groups") if isinstance(summary.get("priority_groups"), list) else []
    request_profiles = summary.get("request_profiles") if isinstance(summary.get("request_profiles"), list) else []
    response_keys = summary.get("response_keys") if isinstance(summary.get("response_keys"), list) else []
    state_machine = template_dict.get("state_machine") if isinstance(template_dict.get("state_machine"), dict) else None
    result = {
        "field_count": int(summary.get("field_count", len(template_dict.get("fields", []))) or 0),
        "constraint_count": int(summary.get("constraint_count", len(template_dict.get("constraints", []))) or 0),
        "response_rule_count": int(summary.get("response_rule_count", len(template_dict.get("response_rules", []))) or 0),
        "response_key_count": len(response_keys) if response_keys else len(template_dict.get("response_map", {})),
        "cluster_count": int(summary.get("cluster_count", len(template_dict.get("clusters", []))) or 0),
        "has_state_machine": bool(summary.get("has_state_machine", state_machine is not None)),
        "state_count": int(summary.get("state_count", len(state_machine.get("states", [])) if state_machine else 0) or 0),
        "transition_count": int(
            summary.get("transition_count", len(state_machine.get("transitions", [])) if state_machine else 0) or 0
        ),
        "sequence_template_count": int(
            summary.get("sequence_template_count", len(template_dict.get("sequence_templates", []))) or 0
        ),
        "precondition_count": int(summary.get("precondition_count", len(template_dict.get("preconditions", []))) or 0),
        "transition_hint_count": int(
            summary.get("transition_hint_count", len(template_dict.get("transition_hints", []))) or 0
        ),
        "response_feature_count": int(
            summary.get("response_feature_count", len(template_dict.get("response_features", []))) or 0
        ),
        "mutable_field_count": int(summary.get("mutable_field_count", len(mutable_ranges)) or 0),
        "mutable_range_count": len(mutable_ranges),
        "priority_group_count": len(priority_groups),
        "request_profile_count": len(request_profiles),
    }
    field_layout_source = summary.get("field_layout_source")
    if isinstance(field_layout_source, str) and field_layout_source:
        result["field_layout_source"] = field_layout_source
    return result


def _build_template_diff(
    *,
    previous_template: dict[str, Any],
    current_template: dict[str, Any],
    previous_version: int,
    current_version: int,
    previous_hash: str,
    current_hash: str,
) -> dict[str, Any]:
    previous_summary = _template_shape_summary(previous_template)
    current_summary = _template_shape_summary(current_template)
    summary_changes = {}
    for key, before in previous_summary.items():
        after = current_summary.get(key)
        if before == after:
            continue
        if isinstance(before, bool) or isinstance(after, bool):
            summary_changes[key] = {"before": bool(before), "after": bool(after)}
        elif isinstance(before, str) or isinstance(after, str):
            summary_changes[key] = {
                "before": str(before or ""),
                "after": str(after or ""),
            }
        else:
            summary_changes[key] = {
                "before": int(before or 0),
                "after": int(after or 0),
                "delta": int(after or 0) - int(before or 0),
            }

    return {
        "from_version": previous_version,
        "to_version": current_version,
        "from_sha256": previous_hash,
        "to_sha256": current_hash,
        "summary_changes": summary_changes,
        "field_name_changes": _set_change(
            _field_names(previous_template),
            _field_names(current_template),
        ),
        "response_key_changes": _set_change(
            _response_keys(previous_template),
            _response_keys(current_template),
        ),
        "priority_group_changes": _set_change(
            _priority_group_names(previous_template),
            _priority_group_names(current_template),
        ),
        "mutable_range_changes": _set_change(
            _mutable_range_keys(previous_template),
            _mutable_range_keys(current_template),
        ),
    }


def _clean_view_shape_summary(clean_view: dict[str, Any]) -> dict[str, Any]:
    summary = clean_view.get("summary")
    if not isinstance(summary, dict):
        return {}
    result: dict[str, Any] = {}
    for key, value in summary.items():
        if not isinstance(value, dict):
            continue
        result[key] = {
            "kept": _int_or_zero(value.get("kept")),
            "flagged": _int_or_zero(value.get("flagged")),
        }
    protocol = clean_view.get("protocol")
    if isinstance(protocol, str) and protocol:
        result["protocol"] = protocol
    template_origin = clean_view.get("template_origin")
    if isinstance(template_origin, str) and template_origin:
        result["template_origin"] = template_origin
    template_base_mode = clean_view.get("template_base_mode")
    if isinstance(template_base_mode, str) and template_base_mode:
        result["template_base_mode"] = template_base_mode
    return result


def _build_clean_view_diff(
    *,
    previous_clean_view: dict[str, Any],
    current_clean_view: dict[str, Any],
    previous_version: int,
    current_version: int,
) -> dict[str, Any]:
    previous_summary = _clean_view_shape_summary(previous_clean_view)
    current_summary = _clean_view_shape_summary(current_clean_view)
    summary_changes: dict[str, Any] = {}
    for key in (
        "response_features",
        "transition_hints",
        "sequence_templates",
        "preconditions",
        "request_profiles",
    ):
        before = previous_summary.get(key)
        after = current_summary.get(key)
        if not isinstance(before, dict) or not isinstance(after, dict):
            continue
        kept_before = _int_or_zero(before.get("kept"))
        kept_after = _int_or_zero(after.get("kept"))
        flagged_before = _int_or_zero(before.get("flagged"))
        flagged_after = _int_or_zero(after.get("flagged"))
        if kept_before == kept_after and flagged_before == flagged_after:
            continue
        summary_changes[key] = {
            "kept": {
                "before": kept_before,
                "after": kept_after,
                "delta": kept_after - kept_before,
            },
            "flagged": {
                "before": flagged_before,
                "after": flagged_after,
                "delta": flagged_after - flagged_before,
            },
        }

    return {
        "from_version": previous_version,
        "to_version": current_version,
        "summary_changes": summary_changes,
        "flagged_response_key_changes": _set_change(
            _clean_view_response_keys(previous_clean_view, bucket="flagged"),
            _clean_view_response_keys(current_clean_view, bucket="flagged"),
        ),
        "flagged_transition_changes": _set_change(
            _clean_view_transition_pairs(previous_clean_view, bucket="flagged"),
            _clean_view_transition_pairs(current_clean_view, bucket="flagged"),
        ),
        "flagged_sequence_group_changes": _set_change(
            _clean_view_sequence_groups(previous_clean_view, bucket="flagged"),
            _clean_view_sequence_groups(current_clean_view, bucket="flagged"),
        ),
        "flagged_precondition_target_changes": _set_change(
            _clean_view_precondition_targets(previous_clean_view, bucket="flagged"),
            _clean_view_precondition_targets(current_clean_view, bucket="flagged"),
        ),
        "flagged_request_profile_changes": _set_change(
            _clean_view_profile_selectors(previous_clean_view, bucket="flagged"),
            _clean_view_profile_selectors(current_clean_view, bucket="flagged"),
        ),
    }


def _clean_view_response_keys(clean_view: dict[str, Any], *, bucket: str) -> set[str]:
    return {
        str(item.get("request_key") or "").strip()
        for item in _clean_view_bucket_items(clean_view, "response_features", bucket)
        if isinstance(item, dict) and str(item.get("request_key") or "").strip()
    }


def _clean_view_transition_pairs(clean_view: dict[str, Any], *, bucket: str) -> set[str]:
    result: set[str] = set()
    for item in _clean_view_bucket_items(clean_view, "transition_hints", bucket):
        if not isinstance(item, dict):
            continue
        source = str(item.get("from") or "").strip()
        target = str(item.get("to") or "").strip()
        if source or target:
            result.add(f"{source}->{target}")
    return result


def _clean_view_sequence_groups(clean_view: dict[str, Any], *, bucket: str) -> set[str]:
    result: set[str] = set()
    for item in _clean_view_bucket_items(clean_view, "sequence_templates", bucket):
        if not isinstance(item, dict):
            continue
        groups = item.get("group_keys")
        if isinstance(groups, list) and groups:
            result.add(" | ".join(str(value) for value in groups if isinstance(value, str)))
    return result


def _clean_view_precondition_targets(clean_view: dict[str, Any], *, bucket: str) -> set[str]:
    return {
        str(item.get("target_group") or "").strip()
        for item in _clean_view_bucket_items(clean_view, "preconditions", bucket)
        if isinstance(item, dict) and str(item.get("target_group") or "").strip()
    }


def _clean_view_profile_selectors(clean_view: dict[str, Any], *, bucket: str) -> set[str]:
    return {
        str(item.get("selector") or "").strip()
        for item in _clean_view_bucket_items(clean_view, "request_profiles", bucket)
        if isinstance(item, dict) and str(item.get("selector") or "").strip()
    }


def _clean_view_bucket_items(clean_view: dict[str, Any], section: str, bucket: str) -> list[Any]:
    views = clean_view.get("views")
    if not isinstance(views, dict):
        return []
    current = views.get(section)
    if not isinstance(current, dict):
        return []
    items = current.get(bucket)
    return list(items) if isinstance(items, list) else []


def _field_names(template_dict: dict[str, Any]) -> set[str]:
    result: set[str] = set()
    for field in template_dict.get("fields") or []:
        if not isinstance(field, dict):
            continue
        name = str(field.get("name") or "").strip()
        if name:
            result.add(name)
    return result


def _response_keys(template_dict: dict[str, Any]) -> set[str]:
    summary = template_dict.get("blackbox_summary") if isinstance(template_dict.get("blackbox_summary"), dict) else {}
    keys = summary.get("response_keys")
    if isinstance(keys, list) and keys:
        return {str(item) for item in keys if str(item)}
    response_map = template_dict.get("response_map")
    if not isinstance(response_map, dict):
        return set()
    return {str(item) for item in response_map.keys() if str(item)}


def _priority_group_names(template_dict: dict[str, Any]) -> set[str]:
    summary = template_dict.get("blackbox_summary") if isinstance(template_dict.get("blackbox_summary"), dict) else {}
    groups = summary.get("priority_groups")
    if not isinstance(groups, list):
        return set()
    result: set[str] = set()
    for group in groups:
        if not isinstance(group, dict):
            continue
        name = str(group.get("name") or "").strip()
        if name:
            result.add(name)
    return result


def _mutable_range_keys(template_dict: dict[str, Any]) -> set[str]:
    summary = template_dict.get("blackbox_summary") if isinstance(template_dict.get("blackbox_summary"), dict) else {}
    ranges = summary.get("mutable_ranges")
    if not isinstance(ranges, list):
        return set()
    result: set[str] = set()
    for item in ranges:
        if not isinstance(item, dict):
            continue
        result.add(
            f"{int(item.get('offset', 0) or 0)}:{int(item.get('length', 0) or 0)}:{str(item.get('type') or '')}"
        )
    return result


def _set_change(previous: set[str], current: set[str]) -> dict[str, list[str]]:
    return {
        "added": sorted(current - previous),
        "removed": sorted(previous - current),
    }
