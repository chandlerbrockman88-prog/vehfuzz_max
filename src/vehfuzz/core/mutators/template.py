"""Structure-aware mutator using inferred ProtocolTemplate.

Mutates only within protocol-safe ranges (skipping constants, checksums,
length fields), then recalculates checksums and length fields to maintain
protocol validity.  This produces inputs that are structurally valid but
semantically unexpected — the sweet spot for black-box ECU fuzzing.
"""
from __future__ import annotations

import random
from typing import Any

from vehfuzz.core.reverse_analysis import analysis_group_key, build_analysis_view
from vehfuzz.protocols.parsers.uds_parser import parse_uds_payload


NON_MUTABLE_FIELD_TYPES = {"constant", "checksum", "length", "padding"}
EMPTY_TEMPLATE = {
    "name": "template",
    "fields": [],
    "constraints": [],
    "response_map": {},
    "response_rules": [],
    "clusters": [],
    "state_machine": None,
    "sequence_templates": [],
    "preconditions": [],
    "transition_hints": [],
    "response_features": [],
    "blackbox_summary": {},
    "priority_groups": [],
    "protocol_hint": None,
}


def _int_value(value: Any, field_name: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer") from exc


def _non_negative_int(value: Any, field_name: str) -> int:
    normalized = _int_value(value, field_name)
    if normalized < 0:
        raise ValueError(f"{field_name} must be >= 0")
    return normalized


def _positive_int(value: Any, field_name: str) -> int:
    normalized = _int_value(value, field_name)
    if normalized <= 0:
        raise ValueError(f"{field_name} must be > 0")
    return normalized


def _string_value(value: Any, field_name: str, *, default: str | None = None) -> str:
    if value is None:
        if default is None:
            raise ValueError(f"{field_name} is required")
        return default
    if isinstance(value, str):
        text = value.strip()
    else:
        text = str(value).strip()
    if not text:
        if default is None:
            raise ValueError(f"{field_name} must not be empty")
        return default
    return text


def _mapping(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be a mapping")
    return dict(value)


def _mapping_list(value: Any, field_name: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{field_name} must be a list")
    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise ValueError(f"{field_name}[{index}] must be a mapping")
        normalized.append(dict(item))
    return normalized


def _field_statistics(field: dict[str, Any]) -> dict[str, Any]:
    statistics = field.get("statistics")
    return dict(statistics) if isinstance(statistics, dict) else {}


def _apply_length_fixup(payload: bytearray, field: dict[str, Any]) -> dict[str, Any]:
    offset = int(field["offset"])
    length = int(field["length"])
    end = offset + length
    if end > len(payload):
        return {"op": "length_fixup_skipped", "offset": offset, "length": length, "reason": "out_of_bounds"}

    statistics = _field_statistics(field)
    endian = str(statistics.get("endian") or statistics.get("endianness") or "").strip().lower()
    basis = str(statistics.get("basis") or statistics.get("length_basis") or "").strip().lower()
    raw_adjust = statistics.get("offset_adjust", 0)
    try:
        offset_adjust = int(raw_adjust)
    except (TypeError, ValueError):
        offset_adjust = 0

    if endian not in {"big", "little"} or basis not in {"total_length", "payload_length", "remaining_length"}:
        return {
            "op": "length_fixup_skipped",
            "offset": offset,
            "length": length,
            "reason": "missing_explicit_semantics",
        }

    if basis == "total_length":
        value = len(payload) - offset_adjust
    elif basis == "payload_length":
        value = len(payload) - end - offset_adjust
    else:
        value = len(payload) - offset - offset_adjust

    max_value = (1 << (length * 8)) - 1
    if value < 0 or value > max_value:
        return {
            "op": "length_fixup_skipped",
            "offset": offset,
            "length": length,
            "reason": "value_out_of_range",
        }

    payload[offset:end] = int(value).to_bytes(length, endian)
    return {
        "op": "length_fixup",
        "offset": offset,
        "length": length,
        "value": int(value),
        "basis": basis,
        "endian": endian,
        "offset_adjust": offset_adjust,
    }


def _apply_checksum_fixup(payload: bytearray, field: dict[str, Any]) -> dict[str, Any]:
    offset = int(field["offset"])
    length = int(field["length"])
    end = offset + length
    if end > len(payload):
        return {"op": "checksum_fixup_skipped", "offset": offset, "length": length, "reason": "out_of_bounds"}

    statistics = _field_statistics(field)
    algorithm = str(statistics.get("algorithm") or "").strip().lower()
    endian = str(statistics.get("endian") or statistics.get("endianness") or "big").strip().lower()

    if algorithm not in {"sum", "xor"}:
        return {
            "op": "checksum_fixup_skipped",
            "offset": offset,
            "length": length,
            "reason": "unsupported_algorithm",
            "algorithm": algorithm or None,
        }

    if algorithm == "sum" and endian not in {"big", "little"}:
        return {
            "op": "checksum_fixup_skipped",
            "offset": offset,
            "length": length,
            "reason": "unsupported_endian",
            "algorithm": algorithm,
            "endian": endian or None,
        }

    saved = bytes(payload[offset:end])
    payload[offset:end] = bytes(length)
    data_for_checksum = bytes(payload[:offset]) + bytes(payload[end:])

    if algorithm == "sum":
        checksum = sum(data_for_checksum) & ((1 << (length * 8)) - 1)
        checksum_bytes = checksum.to_bytes(length, endian)
    else:
        if length != 1:
            return {
                "op": "checksum_fixup_skipped",
                "offset": offset,
                "length": length,
                "reason": "xor_requires_length_1",
                "algorithm": algorithm,
            }
        xor_sum = 0
        for byte in data_for_checksum:
            xor_sum ^= byte
        checksum_bytes = bytes([xor_sum])

    payload[offset:end] = checksum_bytes
    return {
        "op": "checksum_fixup",
        "offset": offset,
        "length": length,
        "old": saved.hex(),
        "new": checksum_bytes.hex(),
        "algorithm": algorithm,
        "endian": endian if algorithm == "sum" else None,
    }


def _validate_fields(value: Any) -> list[dict[str, Any]]:
    fields = _mapping_list(value, "template.fields")
    if not fields:
        raise ValueError("template.fields must contain at least one field")

    normalized_fields: list[dict[str, Any]] = []
    for index, item in enumerate(fields):
        field_name = f"template.fields[{index}]"
        statistics = item.get("statistics")
        if statistics is None:
            statistics = {}
        elif not isinstance(statistics, dict):
            raise ValueError(f"{field_name}.statistics must be a mapping")

        normalized = dict(item)
        offset = _non_negative_int(item.get("offset"), f"{field_name}.offset")
        length = _positive_int(item.get("length"), f"{field_name}.length")
        normalized["offset"] = offset
        normalized["length"] = length
        normalized["type"] = _string_value(item.get("type"), f"{field_name}.type", default="unknown")
        normalized["name"] = _string_value(item.get("name"), f"{field_name}.name", default=f"field_{offset}")
        normalized["statistics"] = dict(statistics)
        normalized_fields.append(normalized)
    return normalized_fields


def _validate_response_map(value: Any) -> dict[str, list[dict[str, Any]]]:
    if value is None:
        return {}
    response_map = _mapping(value, "template.response_map")
    normalized: dict[str, list[dict[str, Any]]] = {}
    for key, entries in response_map.items():
        entry_name = f"template.response_map[{key!r}]"
        normalized[_string_value(key, "template.response_map key")] = _mapping_list(entries, entry_name)
    return normalized


def _validate_response_rules(value: Any) -> list[dict[str, Any]]:
    rules = _mapping_list(value, "template.response_rules")
    normalized_rules: list[dict[str, Any]] = []
    for index, item in enumerate(rules):
        rule_name = f"template.response_rules[{index}]"
        normalized = dict(item)
        if "request_key" in item:
            normalized["request_key"] = _string_value(item.get("request_key"), f"{rule_name}.request_key")
        if "count" in item:
            normalized["count"] = _non_negative_int(item.get("count"), f"{rule_name}.count")
        if "response_types" in item and not isinstance(item.get("response_types"), dict):
            raise ValueError(f"{rule_name}.response_types must be a mapping")
        if "top_responses" in item and not isinstance(item.get("top_responses"), list):
            raise ValueError(f"{rule_name}.top_responses must be a list")
        normalized_rules.append(normalized)
    return normalized_rules


def _validate_state_machine(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    state_machine = _mapping(value, "template.state_machine")
    normalized = dict(state_machine)

    if "states" in state_machine:
        states = state_machine.get("states")
        if not isinstance(states, list):
            raise ValueError("template.state_machine.states must be a list")
        normalized["states"] = [_string_value(state, "template.state_machine.states[]") for state in states]

    if "initial_state" in state_machine:
        normalized["initial_state"] = _string_value(
            state_machine.get("initial_state"),
            "template.state_machine.initial_state",
        )

    transitions = state_machine.get("transitions")
    if transitions is not None:
        normalized_transitions: list[dict[str, Any]] = []
        for index, item in enumerate(_mapping_list(transitions, "template.state_machine.transitions")):
            transition_name = f"template.state_machine.transitions[{index}]"
            source = item.get("from_state", item.get("from"))
            target = item.get("to_state", item.get("to"))
            trigger = item.get("trigger_message", item.get("trigger"))
            if source is None:
                raise ValueError(f"{transition_name}.from is required")
            if target is None:
                raise ValueError(f"{transition_name}.to is required")
            if trigger is None:
                raise ValueError(f"{transition_name}.trigger is required")
            normalized_item = dict(item)
            normalized_item["from"] = _string_value(source, f"{transition_name}.from")
            normalized_item["to"] = _string_value(target, f"{transition_name}.to")
            normalized_item["trigger"] = _string_value(trigger, f"{transition_name}.trigger")
            if "count" in item:
                normalized_item["count"] = _non_negative_int(item.get("count"), f"{transition_name}.count")
            normalized_transitions.append(normalized_item)
        normalized["transitions"] = normalized_transitions

    return normalized


def _validate_sequence_steps(value: Any, field_name: str) -> list[dict[str, Any]]:
    steps = _mapping_list(value, field_name)
    normalized_steps: list[dict[str, Any]] = []
    for index, item in enumerate(steps):
        step_name = f"{field_name}[{index}]"
        normalized_item = dict(item)
        normalized_item["group_key"] = _string_value(item.get("group_key"), f"{step_name}.group_key")
        if "index" in item:
            normalized_item["index"] = _non_negative_int(item.get("index"), f"{step_name}.index")
        if "sample_hex" in item:
            normalized_item["sample_hex"] = _string_value(item.get("sample_hex"), f"{step_name}.sample_hex")
        if "role" in item:
            normalized_item["role"] = _string_value(item.get("role"), f"{step_name}.role")
        if "observation" in item and not isinstance(item.get("observation"), dict):
            raise ValueError(f"{step_name}.observation must be a mapping")
        normalized_steps.append(normalized_item)
    return normalized_steps


def _validate_sequence_templates(value: Any) -> list[dict[str, Any]]:
    templates = _mapping_list(value, "template.sequence_templates")
    normalized_templates: list[dict[str, Any]] = []
    for index, item in enumerate(templates):
        template_name = f"template.sequence_templates[{index}]"
        group_keys = item.get("group_keys")
        if not isinstance(group_keys, list) or not group_keys:
            raise ValueError(f"{template_name}.group_keys must be a non-empty list")
        normalized_item = dict(item)
        normalized_item["group_keys"] = [
            _string_value(group_key, f"{template_name}.group_keys[{group_index}]")
            for group_index, group_key in enumerate(group_keys)
        ]
        normalized_item["count"] = _positive_int(item.get("count"), f"{template_name}.count")
        normalized_item["steps"] = _validate_sequence_steps(item.get("steps"), f"{template_name}.steps")
        if not normalized_item["steps"]:
            raise ValueError(f"{template_name}.steps must contain at least one step")
        if len(normalized_item["steps"]) != len(normalized_item["group_keys"]):
            raise ValueError(f"{template_name}.steps must match template.group_keys length")
        if "id" in item:
            normalized_item["id"] = _string_value(item.get("id"), f"{template_name}.id")
        if "length" in item:
            normalized_item["length"] = _positive_int(item.get("length"), f"{template_name}.length")
            if normalized_item["length"] != len(normalized_item["group_keys"]):
                raise ValueError(f"{template_name}.length must match template.group_keys length")
        for key in ("avg_span_s", "min_span_s", "max_span_s"):
            if key in item:
                try:
                    normalized_item[key] = float(item.get(key))
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"{template_name}.{key} must be numeric") from exc
        normalized_templates.append(normalized_item)
    return normalized_templates


def _validate_preconditions(value: Any) -> list[dict[str, Any]]:
    preconditions = _mapping_list(value, "template.preconditions")
    normalized_preconditions: list[dict[str, Any]] = []
    for index, item in enumerate(preconditions):
        precondition_name = f"template.preconditions[{index}]"
        history = item.get("history")
        if not isinstance(history, list) or not history:
            raise ValueError(f"{precondition_name}.history must be a non-empty list")
        normalized_item = dict(item)
        normalized_item["target_group"] = _string_value(item.get("target_group"), f"{precondition_name}.target_group")
        normalized_item["count"] = _positive_int(item.get("count"), f"{precondition_name}.count")
        normalized_item["history"] = [
            _string_value(group_key, f"{precondition_name}.history[{history_index}]")
            for history_index, group_key in enumerate(history)
        ]
        normalized_item["history_steps"] = _validate_sequence_steps(item.get("history_steps"), f"{precondition_name}.history_steps")
        if not normalized_item["history_steps"]:
            raise ValueError(f"{precondition_name}.history_steps must contain at least one step")
        if len(normalized_item["history_steps"]) != len(normalized_item["history"]):
            raise ValueError(f"{precondition_name}.history_steps must match template.history length")
        if "target_step" not in item:
            raise ValueError(f"{precondition_name}.target_step is required")
        target_steps = _validate_sequence_steps([item.get("target_step")], f"{precondition_name}.target_step")
        normalized_item["target_step"] = target_steps[0]
        normalized_preconditions.append(normalized_item)
    return normalized_preconditions


def _validate_transition_hints(value: Any) -> list[dict[str, Any]]:
    hints = _mapping_list(value, "template.transition_hints")
    normalized_hints: list[dict[str, Any]] = []
    for index, item in enumerate(hints):
        hint_name = f"template.transition_hints[{index}]"
        normalized_item = dict(item)
        normalized_item["from"] = _string_value(item.get("from"), f"{hint_name}.from")
        normalized_item["to"] = _string_value(item.get("to"), f"{hint_name}.to")
        normalized_item["count"] = _positive_int(item.get("count"), f"{hint_name}.count")
        if "from_step" not in item:
            raise ValueError(f"{hint_name}.from_step is required")
        if "to_step" not in item:
            raise ValueError(f"{hint_name}.to_step is required")
        normalized_item["from_step"] = _validate_sequence_steps([item.get("from_step")], f"{hint_name}.from_step")[0]
        normalized_item["to_step"] = _validate_sequence_steps([item.get("to_step")], f"{hint_name}.to_step")[0]
        for key in ("avg_gap_s", "min_gap_s", "max_gap_s"):
            if key in item:
                try:
                    normalized_item[key] = float(item.get(key))
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"{hint_name}.{key} must be numeric") from exc
        normalized_hints.append(normalized_item)
    return normalized_hints


def _validate_response_features(value: Any) -> list[dict[str, Any]]:
    features = _mapping_list(value, "template.response_features")
    normalized_features: list[dict[str, Any]] = []
    for index, item in enumerate(features):
        feature_name = f"template.response_features[{index}]"
        normalized_item = dict(item)
        normalized_item["request_key"] = _string_value(item.get("request_key"), f"{feature_name}.request_key")
        normalized_item["count"] = _positive_int(item.get("count"), f"{feature_name}.count")
        if "protocol" in item:
            normalized_item["protocol"] = _string_value(item.get("protocol"), f"{feature_name}.protocol")
        if "rule_family" in item:
            normalized_item["rule_family"] = _string_value(item.get("rule_family"), f"{feature_name}.rule_family")
        if "request" in item and not isinstance(item.get("request"), dict):
            raise ValueError(f"{feature_name}.request must be a mapping")
        if "response_types" in item and not isinstance(item.get("response_types"), dict):
            raise ValueError(f"{feature_name}.response_types must be a mapping")
        if "response_keys" in item and not isinstance(item.get("response_keys"), dict):
            raise ValueError(f"{feature_name}.response_keys must be a mapping")
        if "examples" not in item:
            raise ValueError(f"{feature_name}.examples is required")
        normalized_item["examples"] = _mapping_list(item.get("examples"), f"{feature_name}.examples")
        if not normalized_item["examples"]:
            raise ValueError(f"{feature_name}.examples must contain at least one example")
        for key in ("avg_latency_s", "min_latency_s", "max_latency_s"):
            if key in item:
                try:
                    normalized_item[key] = float(item.get(key))
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"{feature_name}.{key} must be numeric") from exc
        normalized_features.append(normalized_item)
    return normalized_features


def _validate_priority_groups(value: Any) -> list[dict[str, Any]]:
    groups = _mapping_list(value, "template.blackbox_summary.priority_groups")
    normalized_groups: list[dict[str, Any]] = []
    for index, item in enumerate(groups):
        group_name = f"template.blackbox_summary.priority_groups[{index}]"
        offsets = item.get("offsets")
        if not isinstance(offsets, list):
            raise ValueError(f"{group_name}.offsets must be a list")
        normalized_item = dict(item)
        normalized_item["name"] = _string_value(item.get("name"), f"{group_name}.name")
        normalized_item["offsets"] = [
            _non_negative_int(offset, f"{group_name}.offsets[{offset_index}]")
            for offset_index, offset in enumerate(offsets)
        ]
        if "field_count" in item:
            normalized_item["field_count"] = _non_negative_int(item.get("field_count"), f"{group_name}.field_count")
        normalized_groups.append(normalized_item)
    return normalized_groups


def _validate_mutable_ranges(value: Any) -> list[dict[str, Any]]:
    ranges = _mapping_list(value, "template.blackbox_summary.mutable_ranges")
    normalized_ranges: list[dict[str, Any]] = []
    for index, item in enumerate(ranges):
        range_name = f"template.blackbox_summary.mutable_ranges[{index}]"
        normalized_item = dict(item)
        normalized_item["offset"] = _non_negative_int(item.get("offset"), f"{range_name}.offset")
        normalized_item["length"] = _positive_int(item.get("length"), f"{range_name}.length")
        normalized_item["type"] = _string_value(item.get("type"), f"{range_name}.type", default="unknown")
        normalized_ranges.append(normalized_item)
    return normalized_ranges


def _validate_blackbox_summary(value: Any, template: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]], str | None]:
    if value is None:
        summary: dict[str, Any] = {}
    else:
        summary = _mapping(value, "template.blackbox_summary")

    normalized = dict(summary)
    protocol_hint_raw = summary.get("protocol_hint", template.get("protocol_hint"))
    protocol_hint = None
    if protocol_hint_raw is not None:
        protocol_hint = _string_value(protocol_hint_raw, "template.blackbox_summary.protocol_hint")
        normalized["protocol_hint"] = protocol_hint

    priority_groups_raw = summary.get("priority_groups", template.get("priority_groups"))
    priority_groups = _validate_priority_groups(priority_groups_raw)
    if priority_groups:
        normalized["priority_groups"] = priority_groups

    if "mutable_ranges" in summary:
        normalized["mutable_ranges"] = _validate_mutable_ranges(summary.get("mutable_ranges"))

    if "field_types" in summary:
        field_types = summary.get("field_types")
        if not isinstance(field_types, dict):
            raise ValueError("template.blackbox_summary.field_types must be a mapping")
        normalized["field_types"] = {
            _string_value(key, "template.blackbox_summary.field_types key"): _non_negative_int(
                count,
                f"template.blackbox_summary.field_types[{key!r}]",
            )
            for key, count in field_types.items()
        }

    if "response_keys" in summary:
        response_keys = summary.get("response_keys")
        if not isinstance(response_keys, list):
            raise ValueError("template.blackbox_summary.response_keys must be a list")
        normalized["response_keys"] = [
            _string_value(item, "template.blackbox_summary.response_keys[]")
            for item in response_keys
        ]

    for key in (
        "field_count",
        "mutable_field_count",
        "constraint_count",
        "checksum_field_count",
        "length_field_count",
        "response_rule_count",
        "cluster_count",
        "state_count",
        "transition_count",
        "sequence_template_count",
        "precondition_count",
        "transition_hint_count",
        "response_feature_count",
    ):
        if key in summary:
            normalized[key] = _non_negative_int(summary.get(key), f"template.blackbox_summary.{key}")

    if "has_state_machine" in summary:
        normalized["has_state_machine"] = bool(summary.get("has_state_machine"))

    return normalized, priority_groups, protocol_hint


def validate_template_dict(template: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalize a protocol template for runtime use."""
    if template is None:
        return dict(EMPTY_TEMPLATE)
    if not isinstance(template, dict):
        raise ValueError("template must be a mapping")

    normalized_template = dict(template)
    normalized_template["name"] = _string_value(template.get("name"), "template.name", default="template")
    normalized_template["fields"] = _validate_fields(template.get("fields"))
    normalized_template["constraints"] = _mapping_list(template.get("constraints"), "template.constraints")
    normalized_template["response_map"] = _validate_response_map(template.get("response_map"))
    normalized_template["response_rules"] = _validate_response_rules(template.get("response_rules"))
    normalized_template["clusters"] = _mapping_list(template.get("clusters"), "template.clusters")
    normalized_template["state_machine"] = _validate_state_machine(template.get("state_machine"))
    normalized_template["sequence_templates"] = _validate_sequence_templates(template.get("sequence_templates"))
    normalized_template["preconditions"] = _validate_preconditions(template.get("preconditions"))
    normalized_template["transition_hints"] = _validate_transition_hints(template.get("transition_hints"))
    normalized_template["response_features"] = _validate_response_features(template.get("response_features"))
    (
        normalized_template["blackbox_summary"],
        normalized_template["priority_groups"],
        normalized_template["protocol_hint"],
    ) = _validate_blackbox_summary(template.get("blackbox_summary"), template)
    return normalized_template


def normalize_template_dict(template: dict[str, Any] | None) -> dict[str, Any]:
    """Return the stable runtime form of a validated protocol template."""
    return validate_template_dict(template)


def summarize_template_dict(template: dict[str, Any] | None) -> dict[str, Any] | None:
    normalized = normalize_template_dict(template)
    fields = normalized["fields"]
    if not fields:
        return None
    blackbox_summary = normalized.get("blackbox_summary", {})
    result = {
        "name": normalized["name"],
        "protocol_hint": normalized.get("protocol_hint"),
        "field_count": len(fields),
        "mutable_field_count": sum(
            1 for field in fields if field.get("type") not in NON_MUTABLE_FIELD_TYPES
        ),
        "has_state_machine": normalized["state_machine"] is not None,
        "response_rule_count": len(normalized.get("response_rules", [])),
        "sequence_template_count": len(normalized.get("sequence_templates", [])),
        "precondition_count": len(normalized.get("preconditions", [])),
        "transition_hint_count": len(normalized.get("transition_hints", [])),
        "response_feature_count": len(normalized.get("response_features", [])),
        "field_types": sorted({str(field.get("type", "unknown")) for field in fields}),
        "priority_group_count": len(normalized.get("priority_groups", [])),
        "priority_groups": normalized.get("priority_groups", []),
        "mutable_ranges": blackbox_summary.get("mutable_ranges", []),
        "constraint_count": len(normalized.get("constraints", [])),
    }
    field_layout_source = blackbox_summary.get("field_layout_source")
    if isinstance(field_layout_source, str) and field_layout_source:
        result["field_layout_source"] = field_layout_source
    field_layout_scope = blackbox_summary.get("field_layout_scope")
    if isinstance(field_layout_scope, str) and field_layout_scope:
        result["field_layout_scope"] = field_layout_scope
    return result


def template_mutate(
    data: bytes,
    template: dict[str, Any],
    rng: random.Random,
    *,
    max_mutations: int = 3,
    protocol_hint: str | None = None,
    reference_data: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Mutate *data* guided by a ProtocolTemplate dict.

    Strategy:
    1. Pick random mutable fields (excluding constant/checksum/length).
    2. Apply targeted mutations (byte flip, interesting value, random replace).
    3. Recalculate length fields.
    4. Recalculate checksum fields.

    Returns (mutated_bytes, detail_dict).
    """
    template = normalize_template_dict(template)

    if not data:
        return data, {"type": "template", "applied": False, "reason": "empty_data"}

    fields = template.get("fields", [])
    if not fields:
        return data, {"type": "template", "applied": False, "reason": "no_fields"}

    # Identify mutable ranges
    mutable = [
        f for f in fields
        if f.get("type") not in NON_MUTABLE_FIELD_TYPES
        and f.get("offset", 0) + f.get("length", 0) <= len(data)
    ]

    if not mutable:
        return data, {"type": "template", "applied": False, "reason": "no_mutable_fields"}

    b = bytearray(data)
    ops: list[dict[str, Any]] = []
    effective_protocol_hint = protocol_hint or template.get("protocol_hint")
    context_data = reference_data if isinstance(reference_data, (bytes, bytearray)) and reference_data else data
    request_context = _build_request_context(bytes(context_data), template, effective_protocol_hint)

    # Apply targeted mutations on protocol-prioritized mutable fields
    n_mutations = min(max_mutations, len(mutable))
    targets = _select_priority_targets(
        mutable,
        rng,
        k=min(n_mutations, len(mutable)),
        protocol_hint=effective_protocol_hint,
        priority_groups=template.get("priority_groups"),
        request_context=request_context,
    )
    active_priority_groups = _context_priority_groups(request_context, template.get("priority_groups"))
    if not targets:
        tail_extension = _apply_profile_tail_extension(
            data=bytes(b),
            template=template,
            rng=rng,
            request_context=request_context,
            max_mutations=max_mutations,
        )
        if tail_extension is not None:
            repaired = _restore_group_locked_bytes(tail_extension[0], bytes(context_data), request_context)
            return repaired, {
                "type": "template",
                "applied": repaired != data,
                "reason": "profile_tail_extension",
                "protocol_hint": effective_protocol_hint,
                "target_offsets": [],
                "touched_priority_groups": [],
                "request_key": request_context.get("request_key"),
                "request_family": request_context.get("request_family"),
                "request_profile": request_context.get("request_profile_selector"),
                "request_profile_type": request_context.get("request_profile_type"),
                "context_mode": request_context.get("context_mode"),
                "matched_response_features": request_context.get("matched_response_features"),
                "matched_preconditions": request_context.get("matched_preconditions"),
                "matched_sequences": request_context.get("matched_sequences"),
                "matched_transitions": request_context.get("matched_transitions"),
                "locked_offsets": sorted(int(item) for item in request_context.get("locked_offsets", set())),
                "group_preserved": _payload_group_key(repaired, effective_protocol_hint) == request_context.get("request_key"),
                "ops": [tail_extension[1]],
            }
        repaired = _restore_group_locked_bytes(bytes(b), bytes(context_data), request_context)
        return repaired, {
            "type": "template",
            "applied": repaired != data,
            "reason": "group_locked_fields_only",
            "protocol_hint": effective_protocol_hint,
            "target_offsets": [],
            "touched_priority_groups": [],
            "request_key": request_context.get("request_key"),
            "request_family": request_context.get("request_family"),
            "request_profile": request_context.get("request_profile_selector"),
            "request_profile_type": request_context.get("request_profile_type"),
            "context_mode": request_context.get("context_mode"),
            "matched_response_features": request_context.get("matched_response_features"),
            "matched_preconditions": request_context.get("matched_preconditions"),
            "matched_sequences": request_context.get("matched_sequences"),
            "matched_transitions": request_context.get("matched_transitions"),
            "locked_offsets": sorted(int(item) for item in request_context.get("locked_offsets", set())),
            "group_preserved": _payload_group_key(repaired, effective_protocol_hint) == request_context.get("request_key"),
            "ops": [],
        }
    target_offsets = [int(field.get("offset", 0)) for field in targets]
    touched_priority_groups = _match_priority_groups(target_offsets, active_priority_groups)

    for field in targets:
        offset = int(field["offset"])
        length = int(field["length"])
        field_type = field.get("type", "unknown")
        end = offset + length

        if end > len(b):
            continue

        strategy = rng.choice(["flip", "interesting", "random", "boundary"])

        if strategy == "flip":
            # Flip random bits within this field only
            for i in range(offset, end):
                if rng.random() < 0.15:
                    bit = rng.randrange(8)
                    b[i] ^= 1 << bit
            ops.append({
                "op": "field_bitflip", "offset": offset,
                "length": length, "field_type": field_type,
            })

        elif strategy == "interesting":
            # Replace field with interesting boundary values
            interesting_1 = [0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF]
            interesting_2 = [0x0000, 0x0001, 0x00FF, 0x0100, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF]
            if length == 1:
                b[offset] = rng.choice(interesting_1)
            elif length == 2:
                val = rng.choice(interesting_2)
                endian = rng.choice(["big", "little"])
                b[offset:end] = val.to_bytes(2, endian)
            elif length >= 4:
                val = rng.choice([0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF])
                endian = rng.choice(["big", "little"])
                b[offset:offset + 4] = (val & 0xFFFFFFFF).to_bytes(4, endian)
            else:
                b[offset:end] = bytes(rng.choice(interesting_1) for _ in range(length))
            ops.append({
                "op": "field_interesting", "offset": offset,
                "length": length, "field_type": field_type,
            })

        elif strategy == "random":
            # Replace entire field with random bytes
            b[offset:end] = bytes(rng.randrange(256) for _ in range(length))
            ops.append({
                "op": "field_random", "offset": offset,
                "length": length, "field_type": field_type,
            })

        elif strategy == "boundary":
            # Set all bytes to 0x00 or 0xFF (test zero/max boundaries)
            fill = rng.choice([0x00, 0xFF])
            b[offset:end] = bytes([fill] * length)
            ops.append({
                "op": "field_boundary", "offset": offset,
                "length": length, "fill": f"0x{fill:02X}",
                "field_type": field_type,
            })

    # Recalculate length fields only when explicit semantics are available.
    length_fields = [f for f in fields if f.get("type") == "length"]
    for lf in length_fields:
        ops.append(_apply_length_fixup(b, lf))

    # Recalculate checksum fields only when explicit algorithm metadata is available.
    checksum_fields = [f for f in fields if f.get("type") == "checksum"]
    for cf in checksum_fields:
        ops.append(_apply_checksum_fixup(b, cf))

    mutated = _restore_group_locked_bytes(bytes(b), bytes(context_data), request_context)

    return mutated, {
        "type": "template",
        "applied": True,
        "mutations": len(targets),
        "protocol_hint": effective_protocol_hint,
        "target_offsets": target_offsets,
        "touched_priority_groups": touched_priority_groups,
        "request_key": request_context.get("request_key"),
        "request_family": request_context.get("request_family"),
        "request_profile": request_context.get("request_profile_selector"),
        "request_profile_type": request_context.get("request_profile_type"),
        "context_mode": request_context.get("context_mode"),
        "matched_response_features": request_context.get("matched_response_features"),
        "matched_preconditions": request_context.get("matched_preconditions"),
        "matched_sequences": request_context.get("matched_sequences"),
        "matched_transitions": request_context.get("matched_transitions"),
        "locked_offsets": sorted(int(item) for item in request_context.get("locked_offsets", set())),
        "group_preserved": _payload_group_key(mutated, effective_protocol_hint) == request_context.get("request_key"),
        "ops": ops,
    }


def _select_priority_targets(
    fields: list[dict[str, Any]],
    rng: random.Random,
    *,
    k: int,
    protocol_hint: str | None,
    priority_groups: list[dict[str, Any]] | None = None,
    request_context: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    remaining = list(fields)
    chosen: list[dict[str, Any]] = []
    normalized_protocol = str(protocol_hint or "").strip().lower()
    priority_offsets: set[int] = set()
    active_priority_groups = _context_priority_groups(request_context, priority_groups)
    if isinstance(active_priority_groups, list):
        for group in active_priority_groups:
            if not isinstance(group, dict):
                continue
            offsets = group.get("offsets")
            if not isinstance(offsets, list):
                continue
            for offset in offsets:
                try:
                    priority_offsets.add(int(offset))
                except (TypeError, ValueError):
                    continue

    while remaining and len(chosen) < k:
        candidate_pool = _select_request_context_pool(remaining, request_context)
        if not candidate_pool:
            break
        scores = [
            _field_priority_score(
                field,
                normalized_protocol,
                priority_offsets,
                request_context=request_context,
            )
            for field in candidate_pool
        ]
        total = sum(scores)
        if total <= 0:
            picked = candidate_pool[rng.randrange(len(candidate_pool))]
            remaining.remove(picked)
            chosen.append(picked)
            continue
        pick = rng.uniform(0, total)
        acc = 0.0
        chosen_index = 0
        for index, score in enumerate(scores):
            acc += score
            if acc >= pick:
                chosen_index = index
                break
        picked = candidate_pool[chosen_index]
        remaining.remove(picked)
        chosen.append(picked)

    return chosen


def _field_priority_score(
    field: dict[str, Any],
    protocol_hint: str,
    priority_offsets: set[int],
    *,
    request_context: dict[str, Any] | None = None,
) -> float:
    offset = int(field.get("offset", 0))
    length = int(field.get("length", 1))
    field_type = str(field.get("type", "unknown"))
    name = str(field.get("name", ""))

    score = 1.0
    if field_type in {"counter", "enum"}:
        score += 1.0
    if field_type in {"unknown", "binary"}:
        score += 0.5
    if offset <= 4:
        score += 1.0
    if length in {1, 2, 4}:
        score += 0.5
    if offset in priority_offsets:
        score += 3.0

    field_layout_scope = ""
    if isinstance(request_context, dict):
        field_layout_scope = str(request_context.get("field_layout_scope") or "").strip().lower()

    if protocol_hint == "uds":
        if offset == 0:
            score += 4.0
        elif offset in {1, 2, 3}:
            score += 2.5
        if length in {1, 2}:
            score += 1.0
        if "service" in name or "sid" in name or "did" in name:
            score += 2.0

    elif protocol_hint == "doip" and field_layout_scope != "payload":
        if offset <= 7:
            score += 3.0
        elif offset <= 11:
            score += 2.0
        if length in {2, 4}:
            score += 1.5
        if "addr" in name or "type" in name or "length" in name:
            score += 1.5

    elif protocol_hint in {"someip", "someip_sd"} and field_layout_scope != "payload":
        if offset <= 15:
            score += 3.0
        elif offset <= 23:
            score += 1.5
        if length in {2, 4}:
            score += 1.5
        if "service" in name or "method" in name or "session" in name or "type" in name:
            score += 1.5

    elif protocol_hint == "can":
        if offset <= 1:
            score += 2.0
        if field_type in {"counter", "enum"}:
            score += 1.5
        if "counter" in name or "seq" in name:
            score += 1.5

    if isinstance(request_context, dict):
        anchor_offsets = request_context.get("anchor_offsets")
        focus_offsets = request_context.get("focus_offsets")
        if isinstance(focus_offsets, set) and offset in focus_offsets:
            score += 4.0
        if isinstance(anchor_offsets, set) and offset in anchor_offsets:
            if request_context.get("preserve_anchor"):
                score *= 0.2
            else:
                score += 1.0
        if request_context.get("mixed_response_profile") and isinstance(focus_offsets, set) and offset in focus_offsets:
            score += 1.5
        if request_context.get("stateful_target") and offset > 0:
            score += 0.5

    return max(score, 0.1)


def _context_priority_groups(
    request_context: dict[str, Any] | None,
    priority_groups: list[dict[str, Any]] | None,
) -> list[dict[str, Any]] | None:
    if isinstance(request_context, dict):
        profile_priority_groups = request_context.get("profile_priority_groups")
        if isinstance(profile_priority_groups, list) and profile_priority_groups:
            return profile_priority_groups
    return priority_groups


def _match_priority_groups(target_offsets: list[int], priority_groups: list[dict[str, Any]] | None) -> list[str]:
    if not isinstance(priority_groups, list) or not target_offsets:
        return []
    touched: list[str] = []
    target_set = set(target_offsets)
    for group in priority_groups:
        if not isinstance(group, dict):
            continue
        offsets = group.get("offsets")
        if not isinstance(offsets, list):
            continue
        normalized_offsets: set[int] = set()
        for offset in offsets:
            try:
                normalized_offsets.add(int(offset))
            except (TypeError, ValueError):
                continue
        if target_set & normalized_offsets:
            touched.append(str(group.get("name", "group")))
    return touched


def _select_request_context_pool(
    fields: list[dict[str, Any]],
    request_context: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if not isinstance(request_context, dict):
        return list(fields)

    profile_mutable_offsets = request_context.get("profile_mutable_offsets")
    working_fields = list(fields)
    if isinstance(profile_mutable_offsets, set) and profile_mutable_offsets:
        scoped_fields = [
            field
            for field in working_fields
            if int(field.get("offset", 0)) in profile_mutable_offsets
        ]
        if scoped_fields:
            working_fields = scoped_fields

    if not request_context.get("preserve_anchor"):
        return working_fields

    anchor_offsets = request_context.get("anchor_offsets")
    focus_offsets = request_context.get("focus_offsets")
    locked_offsets = request_context.get("locked_offsets")
    if not isinstance(anchor_offsets, set):
        anchor_offsets = set()
    if not isinstance(focus_offsets, set):
        focus_offsets = set()
    if not isinstance(locked_offsets, set):
        locked_offsets = set()

    non_anchor_focus = [
        field
        for field in working_fields
        if int(field.get("offset", 0)) in focus_offsets
        and int(field.get("offset", 0)) not in anchor_offsets
        and int(field.get("offset", 0)) not in locked_offsets
    ]
    if non_anchor_focus:
        return non_anchor_focus

    non_anchor = [
        field
        for field in working_fields
        if int(field.get("offset", 0)) not in anchor_offsets
        and int(field.get("offset", 0)) not in locked_offsets
    ]
    if non_anchor:
        return non_anchor

    return []


def _build_request_context(
    data: bytes,
    template: dict[str, Any],
    protocol_hint: str | None,
) -> dict[str, Any]:
    normalized_protocol = str(protocol_hint or template.get("protocol_hint") or "").strip().lower()
    field_layout_scope = _template_field_layout_scope(template)
    if not data:
        return _empty_request_context(field_layout_scope=field_layout_scope)
    if normalized_protocol == "uds":
        return _build_uds_payload_request_context(data, template, field_layout_scope=field_layout_scope)
    if normalized_protocol == "doip":
        return _build_doip_payload_request_context(data, template, field_layout_scope=field_layout_scope)
    if normalized_protocol == "can":
        return _build_can_payload_request_context(data, template, field_layout_scope=field_layout_scope)
    if normalized_protocol in {"someip", "someip_sd"}:
        return _empty_request_context(field_layout_scope=field_layout_scope, context_mode="payload_only")
    return _empty_request_context(field_layout_scope=field_layout_scope)


def _empty_request_context(
    *,
    field_layout_scope: str | None = None,
    context_mode: str = "generic",
) -> dict[str, Any]:
    context = {
        "request_key": None,
        "request_family": None,
        "context_mode": context_mode,
        "anchor_offsets": set(),
        "focus_offsets": set(),
        "preserve_anchor": False,
        "mixed_response_profile": False,
        "stateful_target": False,
        "matched_response_features": 0,
        "matched_preconditions": 0,
        "matched_sequences": 0,
        "matched_transitions": 0,
        "locked_offsets": set(),
    }
    if field_layout_scope:
        context["field_layout_scope"] = field_layout_scope
    return context


def _template_field_layout_scope(template: dict[str, Any]) -> str | None:
    blackbox_summary = template.get("blackbox_summary")
    if not isinstance(blackbox_summary, dict):
        return None
    scope = blackbox_summary.get("field_layout_scope")
    if not isinstance(scope, str) or not scope.strip():
        return None
    return scope.strip().lower()


def _template_request_profile(
    template: dict[str, Any],
    *,
    request_key: str | None,
    request_family: str | None,
) -> dict[str, Any] | None:
    blackbox_summary = template.get("blackbox_summary")
    if not isinstance(blackbox_summary, dict):
        return None
    profiles = blackbox_summary.get("request_profiles")
    if not isinstance(profiles, list):
        return None

    def _rank(item: dict[str, Any]) -> tuple[int, int, str]:
        return (
            int(item.get("sample_count", 0) or 0),
            len(item.get("mutable_ranges") or []),
            str(item.get("selector") or ""),
        )

    exact_matches: list[dict[str, Any]] = []
    family_matches: list[dict[str, Any]] = []
    for item in profiles:
        if not isinstance(item, dict):
            continue
        match_type = str(item.get("match_type") or "").strip().lower()
        selector = str(item.get("selector") or "").strip()
        if request_key and match_type == "request_key" and selector == request_key:
            exact_matches.append(item)
        elif request_family and match_type == "request_family" and selector == request_family:
            family_matches.append(item)

    if exact_matches:
        return max(exact_matches, key=_rank)
    if family_matches:
        return max(family_matches, key=_rank)
    return None


def _request_profile_mutable_offsets(profile: dict[str, Any] | None) -> set[int]:
    if not isinstance(profile, dict):
        return set()
    ranges = profile.get("mutable_ranges")
    if not isinstance(ranges, list):
        return set()
    offsets: set[int] = set()
    for item in ranges:
        if not isinstance(item, dict):
            continue
        try:
            offset = int(item.get("offset", 0))
            length = int(item.get("length", 1))
        except (TypeError, ValueError):
            continue
        if length <= 0:
            continue
        for current in range(offset, offset + length):
            offsets.add(current)
    return offsets


def _request_profile_priority_groups(profile: dict[str, Any] | None) -> list[dict[str, Any]] | None:
    if not isinstance(profile, dict):
        return None
    groups = profile.get("priority_groups")
    if not isinstance(groups, list) or not groups:
        return None
    return [dict(item) for item in groups if isinstance(item, dict)]


def _request_profile_tail_extension(profile: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(profile, dict):
        return None
    tail_extension = profile.get("tail_extension")
    if not isinstance(tail_extension, dict):
        return None
    offset = tail_extension.get("offset")
    if not isinstance(offset, int):
        return None
    min_bytes = tail_extension.get("min_bytes")
    max_bytes = tail_extension.get("max_bytes")
    return {
        "offset": offset,
        "min_bytes": int(min_bytes) if isinstance(min_bytes, int) else 1,
        "max_bytes": int(max_bytes) if isinstance(max_bytes, int) else 1,
    }


def _iter_template_request_samples(template: dict[str, Any]) -> list[tuple[str, bytes]]:
    samples: list[tuple[str, bytes]] = []

    def _append_step(step: Any) -> None:
        if not isinstance(step, dict):
            return
        group_key = str(step.get("group_key") or "").strip()
        sample_hex = str(step.get("sample_hex") or "").strip()
        if not group_key or not sample_hex:
            return
        try:
            sample = bytes.fromhex(sample_hex)
        except ValueError:
            return
        if sample:
            samples.append((group_key, sample))

    for item in template.get("sequence_templates") or []:
        if not isinstance(item, dict):
            continue
        for step in item.get("steps") or []:
            _append_step(step)

    for item in template.get("preconditions") or []:
        if not isinstance(item, dict):
            continue
        for step in item.get("history_steps") or []:
            _append_step(step)
        _append_step(item.get("target_step"))

    for item in template.get("transition_hints") or []:
        if not isinstance(item, dict):
            continue
        _append_step(item.get("from_step"))
        _append_step(item.get("to_step"))

    return samples


def _iter_template_response_examples(template: dict[str, Any]) -> list[tuple[str, bytes, bytes]]:
    examples: list[tuple[str, bytes, bytes]] = []
    for item in template.get("response_features") or []:
        if not isinstance(item, dict):
            continue
        feature_key = str(item.get("request_key") or "").strip()
        for example in item.get("examples") or []:
            if not isinstance(example, dict):
                continue
            request_hex = str(example.get("request_hex") or "").strip()
            response_hex = str(example.get("response_hex") or "").strip()
            if not request_hex or not response_hex:
                continue
            try:
                request_sample = bytes.fromhex(request_hex)
                response_sample = bytes.fromhex(response_hex)
            except ValueError:
                continue
            if request_sample and response_sample:
                examples.append((feature_key, request_sample, response_sample))
    return examples


def _uds_group_family_key(group_key: str) -> str | None:
    text = str(group_key or "").strip()
    if not text.startswith("uds:request:"):
        return None
    parts = text.split(":")
    if len(parts) < 3:
        return None
    service = parts[2]
    if service.startswith("0x"):
        try:
            return f"uds:request:0x{int(service, 16):02x}"
        except ValueError:
            return None
    try:
        return f"uds:request:0x{int(service, 16):02x}"
    except ValueError:
        return None


def _default_tail_extension_candidates(
    data: bytes,
    *,
    offset: int,
    min_bytes: int,
    max_bytes: int,
) -> list[bytes]:
    lengths: list[int] = []
    for length in (max_bytes, 2, 1, 3, 4):
        normalized = max(min_bytes, min(max_bytes, int(length)))
        if normalized not in lengths:
            lengths.append(normalized)

    last_byte = int(data[offset - 1]) if offset > 0 and len(data) >= offset else 0x00
    candidates: list[bytes] = []
    seen: set[bytes] = set()
    for length in lengths:
        for candidate in (
            bytes([0x00]) * length,
            bytes([0xFF]) * length,
            bytes([0x01]) * length,
            bytes([0x7F]) * length,
            bytes([last_byte]) * length,
            bytes((index + 1) & 0xFF for index in range(length)),
        ):
            if candidate not in seen:
                seen.add(candidate)
                candidates.append(candidate)
    return candidates


def _append_tail_candidate(
    *,
    bucket: list[bytes],
    seen: set[bytes],
    current_tail: bytes,
    candidate: bytes | None,
    min_bytes: int,
    max_bytes: int,
) -> None:
    if not isinstance(candidate, (bytes, bytearray)):
        return
    normalized = bytes(candidate[:max_bytes])
    if len(normalized) < min_bytes:
        return
    if normalized == current_tail[:len(normalized)]:
        return
    if normalized in seen:
        return
    seen.add(normalized)
    bucket.append(normalized)


def _uds_response_tail_candidate(request_sample: bytes, response_sample: bytes) -> bytes | None:
    if not request_sample or not response_sample:
        return None
    request_sid = int(request_sample[0])
    response_sid = int(response_sample[0])
    if response_sid == ((request_sid + 0x40) & 0xFF):
        response_body = bytes(response_sample[1:])
        request_body = bytes(request_sample[1:])
        shared = 0
        while (
            shared < len(response_body)
            and shared < len(request_body)
            and response_body[shared] == request_body[shared]
        ):
            shared += 1
        candidate = bytes(response_body[shared:])
        return candidate or None
    if response_sid == 0x7F and len(response_sample) >= 3 and int(response_sample[1]) == request_sid:
        candidate = bytes(response_sample[2:])
        return candidate or None
    return None


def _high_information_tail_candidates(candidates: list[bytes]) -> list[bytes]:
    return [
        candidate
        for candidate in candidates
        if len(candidate) >= 2 and len(set(candidate)) >= 2
    ]


def _profile_tail_extension_candidates(
    *,
    data: bytes,
    template: dict[str, Any],
    request_context: dict[str, Any],
    min_bytes: int,
    max_bytes: int,
) -> list[bytes]:
    request_key = str(request_context.get("request_key") or "").strip()
    request_family = str(request_context.get("request_family") or "").strip()
    if not request_key or not request_family:
        return []

    tail_extension = request_context.get("profile_tail_extension")
    if not isinstance(tail_extension, dict):
        return []
    offset = int(tail_extension.get("offset", -1))
    if offset < 0:
        return []

    exact_request: list[bytes] = []
    exact_response: list[bytes] = []
    family_request: list[bytes] = []
    family_response: list[bytes] = []
    seen: set[bytes] = set()
    current_tail = bytes(data[offset:]) if len(data) > offset else b""

    for group_key, sample in _iter_template_request_samples(template):
        if len(sample) <= offset:
            continue
        sample_family = _uds_group_family_key(group_key)
        if group_key == request_key:
            bucket = exact_request
        elif sample_family == request_family:
            bucket = family_request
        else:
            continue
        _append_tail_candidate(
            bucket=bucket,
            seen=seen,
            current_tail=current_tail,
            candidate=bytes(sample[offset:offset + max_bytes]),
            min_bytes=min_bytes,
            max_bytes=max_bytes,
        )

    for feature_key, request_sample, response_sample in _iter_template_response_examples(template):
        sample_key = _payload_group_key(request_sample, "uds")
        sample_family = _uds_group_family_key(sample_key or feature_key)
        if sample_key == request_key:
            bucket = exact_response
        elif sample_family == request_family:
            bucket = family_response
        else:
            continue
        _append_tail_candidate(
            bucket=bucket,
            seen=seen,
            current_tail=current_tail,
            candidate=request_sample[offset:],
            min_bytes=min_bytes,
            max_bytes=max_bytes,
        )
        _append_tail_candidate(
            bucket=bucket,
            seen=seen,
            current_tail=current_tail,
            candidate=_uds_response_tail_candidate(request_sample, response_sample),
            min_bytes=min_bytes,
            max_bytes=max_bytes,
        )

    exact_candidates = exact_request + exact_response
    family_candidates = family_request + family_response
    exact_rich = _high_information_tail_candidates(exact_candidates)
    if exact_rich:
        return exact_rich
    family_rich = _high_information_tail_candidates(family_candidates)
    if family_rich:
        return family_rich
    if exact_candidates:
        return exact_candidates
    return family_candidates


def _build_uds_payload_request_context(
    data: bytes,
    template: dict[str, Any],
    *,
    field_layout_scope: str | None,
) -> dict[str, Any]:
    if not _is_likely_uds_request(data):
        return _empty_request_context(field_layout_scope=field_layout_scope)
    parsed = parse_uds_payload(data, direction="request")
    view = build_analysis_view({"protocol": "uds", "fields": parsed})
    request_key = analysis_group_key(view) if isinstance(view, dict) else None
    return _build_parsed_uds_context(
        parsed=parsed,
        payload_len=len(data),
        template=template,
        request_key=request_key,
        request_family=_uds_request_family(parsed),
        field_layout_scope=field_layout_scope,
    )


def _build_doip_payload_request_context(
    data: bytes,
    template: dict[str, Any],
    *,
    field_layout_scope: str | None,
) -> dict[str, Any]:
    base = _empty_request_context(field_layout_scope=field_layout_scope, context_mode="payload_only")
    if len(data) < 4:
        return base
    base["anchor_offsets"] = {0, 1, 2, 3}
    base["locked_offsets"] = {0, 1, 2, 3}
    base["preserve_anchor"] = True
    base["context_mode"] = "address_preserving"

    uds_payload = bytes(data[4:])
    if not _is_likely_uds_request(uds_payload):
        return base

    parsed = parse_uds_payload(uds_payload, direction="request")
    view = build_analysis_view({"protocol": "uds", "fields": parsed})
    embedded_key = analysis_group_key(view) if isinstance(view, dict) else None
    if not embedded_key:
        return base

    diag_src = int.from_bytes(data[0:2], "big")
    diag_dst = int.from_bytes(data[2:4], "big")
    request_key = f"doip:8001:{diag_src:04x}:{diag_dst:04x}:{embedded_key}"
    return _build_parsed_uds_context(
        parsed=parsed,
        payload_len=len(uds_payload),
        template=template,
        request_key=request_key,
        request_family=_uds_request_family(parsed),
        offset_base=4,
        anchor_offsets={0, 1, 2, 3},
        force_preserve_anchor=True,
        field_layout_scope=field_layout_scope,
    )


def _build_can_payload_request_context(
    data: bytes,
    template: dict[str, Any],
    *,
    field_layout_scope: str | None,
) -> dict[str, Any]:
    parsed = _parse_can_single_frame_uds(data)
    if not isinstance(parsed, dict):
        return _empty_request_context(field_layout_scope=field_layout_scope)
    view = build_analysis_view({"protocol": "uds", "fields": parsed})
    embedded_key = analysis_group_key(view) if isinstance(view, dict) else None
    if not embedded_key:
        return _empty_request_context(field_layout_scope=field_layout_scope)
    return _build_parsed_uds_context(
        parsed=parsed,
        payload_len=min(len(data) - 1, int(data[0]) & 0x0F),
        template=template,
        request_key=f"can:{embedded_key}",
        request_family=_uds_request_family(parsed),
        offset_base=1,
        anchor_offsets={0},
        force_preserve_anchor=True,
        field_layout_scope=field_layout_scope,
    )


def _build_parsed_uds_context(
    *,
    parsed: dict[str, Any],
    payload_len: int,
    template: dict[str, Any],
    request_key: str | None,
    request_family: str,
    offset_base: int = 0,
    anchor_offsets: set[int] | None = None,
    force_preserve_anchor: bool = False,
    field_layout_scope: str | None = None,
) -> dict[str, Any]:
    matched_features, matched_preconditions, matched_sequences, matched_transitions = _match_request_context_items(
        template,
        request_key=request_key,
        feature_keys=[item for item in (request_key, request_family) if isinstance(item, str) and item],
    )
    sid = int(parsed.get("request_sid", parsed.get("sid", 0))) if isinstance(parsed, dict) else 0
    focus_offsets = {offset_base + offset for offset in _uds_focus_offsets(parsed, payload_len)}
    locked_offsets = {offset_base + offset for offset in _uds_group_lock_offsets(parsed, payload_len)}
    request_profile = _template_request_profile(
        template,
        request_key=request_key,
        request_family=request_family,
    )
    profile_mutable_offsets = {
        offset_base + offset
        for offset in _request_profile_mutable_offsets(request_profile)
    }
    profile_priority_groups = _request_profile_priority_groups(request_profile)
    profile_tail_extension = _request_profile_tail_extension(request_profile)
    if profile_mutable_offsets:
        focus_offsets.update(profile_mutable_offsets)
    normalized_anchor_offsets = set(anchor_offsets or set())
    if normalized_anchor_offsets:
        locked_offsets.update(normalized_anchor_offsets)
    request_profile_type = str(request_profile.get("match_type") or "") if isinstance(request_profile, dict) else ""
    if (
        isinstance(profile_tail_extension, dict)
        and not profile_mutable_offsets
        and request_profile_type == "request_key"
    ):
        tail_offset = offset_base + int(profile_tail_extension.get("offset", 0))
        locked_offsets.update(range(max(0, tail_offset)))
        focus_offsets = set()
    mixed_response_profile = any(
        isinstance(feature.get("response_types"), dict) and len(feature.get("response_types", {})) >= 2
        for feature in matched_features
    )
    stateful_target = bool(matched_preconditions or matched_sequences or matched_transitions)
    preserve_anchor = force_preserve_anchor or stateful_target or sid in {0x22, 0x27, 0x2E, 0x31}
    context_mode = "state_preserving" if preserve_anchor else "family_guided"

    context = {
        "request_key": request_key,
        "request_family": request_family,
        "context_mode": context_mode,
        "anchor_offsets": normalized_anchor_offsets,
        "focus_offsets": focus_offsets,
        "preserve_anchor": preserve_anchor,
        "mixed_response_profile": mixed_response_profile,
        "stateful_target": stateful_target,
        "matched_response_features": len(matched_features),
        "matched_preconditions": len(matched_preconditions),
        "matched_sequences": len(matched_sequences),
        "matched_transitions": len(matched_transitions),
        "locked_offsets": locked_offsets,
        "profile_mutable_offsets": profile_mutable_offsets,
        "profile_priority_groups": profile_priority_groups or [],
        "profile_tail_extension": (
            {
                "offset": offset_base + int(profile_tail_extension.get("offset", 0)),
                "min_bytes": int(profile_tail_extension.get("min_bytes", 1)),
                "max_bytes": int(profile_tail_extension.get("max_bytes", 1)),
            }
            if isinstance(profile_tail_extension, dict)
            else None
        ),
        "request_profile_selector": str(request_profile.get("selector") or "") if isinstance(request_profile, dict) else None,
        "request_profile_type": request_profile_type or None,
    }
    if field_layout_scope:
        context["field_layout_scope"] = field_layout_scope
    return context


def _apply_profile_tail_extension(
    *,
    data: bytes,
    template: dict[str, Any],
    rng: random.Random,
    request_context: dict[str, Any] | None,
    max_mutations: int,
) -> tuple[bytes, dict[str, Any]] | None:
    if max_mutations <= 0 or not isinstance(request_context, dict):
        return None
    tail_extension = request_context.get("profile_tail_extension")
    if not isinstance(tail_extension, dict):
        return None

    offset = int(tail_extension.get("offset", -1))
    min_bytes = max(1, int(tail_extension.get("min_bytes", 1)))
    max_bytes = max(min_bytes, int(tail_extension.get("max_bytes", min_bytes)))
    if offset < 0 or len(data) < offset:
        return None

    candidates = _profile_tail_extension_candidates(
        data=data,
        template=template,
        request_context=request_context,
        min_bytes=min_bytes,
        max_bytes=max_bytes,
    )
    if not candidates:
        candidates = _default_tail_extension_candidates(
            data,
            offset=offset,
            min_bytes=min_bytes,
            max_bytes=max_bytes,
        )
    if candidates:
        extra = bytes(rng.choice(candidates))
    else:
        append_len = max(min_bytes, max_bytes)
        extra = bytes(rng.randrange(256) for _ in range(append_len))
    if not extra:
        return None

    extended = bytearray(data)
    if len(extended) < offset + len(extra):
        extended.extend(b"\x00" * (offset + len(extra) - len(extended)))
    extended[offset: offset + len(extra)] = extra
    return bytes(extended), {
        "op": "tail_extend",
        "offset": offset,
        "length": len(extra),
        "fill_hex": extra.hex(),
    }


def _match_request_context_items(
    template: dict[str, Any],
    *,
    request_key: str | None,
    feature_keys: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    matched_features: list[dict[str, Any]] = []
    response_features = template.get("response_features")
    if isinstance(response_features, list):
        for item in response_features:
            if not isinstance(item, dict):
                continue
            request_feature_key = str(item.get("request_key") or "")
            if request_feature_key in feature_keys:
                matched_features.append(item)

    matched_preconditions = [
        item
        for item in (template.get("preconditions") or [])
        if isinstance(item, dict) and str(item.get("target_group") or "") == str(request_key or "")
    ]
    matched_sequences = [
        item
        for item in (template.get("sequence_templates") or [])
        if isinstance(item, dict)
        and isinstance(item.get("group_keys"), list)
        and str(request_key or "") in {str(group) for group in item.get("group_keys", [])}
    ]
    matched_transitions = [
        item
        for item in (template.get("transition_hints") or [])
        if isinstance(item, dict) and str(item.get("to") or "") == str(request_key or "")
    ]
    return matched_features, matched_preconditions, matched_sequences, matched_transitions


def _uds_request_family(parsed: dict[str, Any]) -> str:
    sid = int(parsed.get("request_sid", parsed.get("sid", 0))) if isinstance(parsed, dict) else 0
    return f"uds:request:0x{sid:02x}"


def _is_likely_uds_request(data: bytes) -> bool:
    if not data:
        return False
    parsed = parse_uds_payload(data, direction="request")
    service_name = str(parsed.get("service_name") or "")
    return not service_name.startswith("Unknown_")


def _parse_can_single_frame_uds(data: bytes) -> dict[str, Any] | None:
    if len(data) < 2:
        return None
    pci = int(data[0])
    if (pci >> 4) != 0:
        return None
    payload_len = pci & 0x0F
    if payload_len <= 0 or payload_len > len(data) - 1:
        return None
    uds_payload = bytes(data[1:1 + payload_len])
    if not _is_likely_uds_request(uds_payload):
        return None
    return parse_uds_payload(uds_payload, direction="request")


def _uds_focus_offsets(parsed: dict[str, Any], payload_len: int) -> set[int]:
    sid = int(parsed.get("request_sid", parsed.get("sid", 0))) if isinstance(parsed, dict) else 0
    if payload_len <= 1:
        return set()

    if sid in {0x22, 0x2E, 0x2F}:
        return {offset for offset in (1, 2, 3, 4) if offset < payload_len}
    if sid == 0x31:
        return {offset for offset in (1, 2, 3, 4) if offset < payload_len}
    if sid in {0x10, 0x11, 0x19, 0x27, 0x28, 0x3E, 0x85}:
        return {offset for offset in (1, 2) if offset < payload_len}
    return {offset for offset in range(1, min(payload_len, 4))}


def _uds_group_lock_offsets(parsed: dict[str, Any], payload_len: int) -> set[int]:
    sid = int(parsed.get("request_sid", parsed.get("sid", 0))) if isinstance(parsed, dict) else 0
    locked = {0} if payload_len > 0 else set()
    if sid in {0x22, 0x2E, 0x2F}:
        locked.update(offset for offset in (1, 2) if offset < payload_len)
    elif sid == 0x31:
        locked.update(offset for offset in (1, 2, 3) if offset < payload_len)
    elif sid in {0x10, 0x11, 0x19, 0x27, 0x28, 0x3E, 0x85}:
        locked.update(offset for offset in (1,) if offset < payload_len)
    return locked


def _restore_group_locked_bytes(
    mutated: bytes,
    reference_data: bytes,
    request_context: dict[str, Any] | None,
) -> bytes:
    if not isinstance(request_context, dict):
        return mutated
    locked_offsets = request_context.get("locked_offsets")
    if not isinstance(locked_offsets, set) or not locked_offsets:
        return mutated
    restored = bytearray(mutated)
    for offset in locked_offsets:
        index = int(offset)
        if index < 0 or index >= len(restored) or index >= len(reference_data):
            continue
        restored[index] = reference_data[index]
    return bytes(restored)


def _payload_group_key(data: bytes, protocol_hint: str | None) -> str | None:
    normalized_protocol = str(protocol_hint or "").strip().lower()
    if not data:
        return None
    if normalized_protocol == "uds":
        parsed = parse_uds_payload(data, direction="request")
        view = build_analysis_view({"protocol": "uds", "fields": parsed})
        return analysis_group_key(view) if isinstance(view, dict) else None
    if normalized_protocol == "doip" and len(data) >= 4:
        uds_payload = bytes(data[4:])
        if not _is_likely_uds_request(uds_payload):
            return None
        parsed = parse_uds_payload(uds_payload, direction="request")
        view = build_analysis_view({"protocol": "uds", "fields": parsed})
        embedded_key = analysis_group_key(view) if isinstance(view, dict) else None
        if not embedded_key:
            return None
        diag_src = int.from_bytes(data[0:2], "big")
        diag_dst = int.from_bytes(data[2:4], "big")
        return f"doip:8001:{diag_src:04x}:{diag_dst:04x}:{embedded_key}"
    if normalized_protocol == "can":
        parsed = _parse_can_single_frame_uds(data)
        if not isinstance(parsed, dict):
            return None
        view = build_analysis_view({"protocol": "uds", "fields": parsed})
        embedded_key = analysis_group_key(view) if isinstance(view, dict) else None
        if not embedded_key:
            return None
        return f"can:{embedded_key}"
    return None
