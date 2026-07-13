from __future__ import annotations

from collections import defaultdict
from typing import Any

from .models import NormalizedRecord


def _group_by_class(
    records: list[NormalizedRecord],
    record_to_class: dict[str, str],
) -> dict[str, list[NormalizedRecord]]:
    grouped: dict[str, list[NormalizedRecord]] = defaultdict(list)
    for record in records:
        grouped[record_to_class[record.record_id]].append(record)
    return dict(grouped)


def _find_fixed_offsets(payloads: list[bytes]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not payloads:
        return [], []
    min_len = min(len(item) for item in payloads)
    fixed_offsets: list[dict[str, Any]] = []
    variable_flags = [False] * min_len

    for offset in range(min_len):
        values = {payload[offset] for payload in payloads}
        if len(values) == 1:
            fixed_offsets.append(
                {
                    "offset": offset,
                    "size": 1,
                    "value_hex": f"{next(iter(values)):02X}",
                }
            )
        else:
            variable_flags[offset] = True

    variable_offsets: list[dict[str, Any]] = []
    start: int | None = None
    for offset, is_variable in enumerate(variable_flags):
        if is_variable and start is None:
            start = offset
        elif not is_variable and start is not None:
            variable_offsets.append(
                {
                    "offset": start,
                    "size": offset - start,
                }
            )
            start = None
    if start is not None:
        variable_offsets.append(
            {
                "offset": start,
                "size": len(variable_flags) - start,
            }
        )

    if len({len(item) for item in payloads}) > 1:
        variable_offsets.append({"offset": min_len, "size": "dynamic"})

    return fixed_offsets, variable_offsets


def _detect_counter_candidates(items: list[NormalizedRecord]) -> list[dict[str, Any]]:
    if len(items) < 3:
        return []
    payloads = [item.payload_bytes() for item in items]
    if len({len(payload) for payload in payloads}) != 1:
        return []

    candidates: list[dict[str, Any]] = []
    payload_len = len(payloads[0])
    ordered = sorted(items, key=lambda item: item.timestamp)

    for offset in range(payload_len):
        values = [item.payload_bytes()[offset] for item in ordered]
        diffs = [curr - prev for prev, curr in zip(values, values[1:])]
        if diffs and all(diff in {0, 1} for diff in diffs) and len(set(values)) > 1:
            candidates.append({"offset": offset, "size": 1, "pattern": "monotonic_byte"})

    return candidates


def _length_field_candidates(protocol: str, items: list[NormalizedRecord]) -> list[dict[str, Any]]:
    if protocol == "SOMEIP":
        return [{"offset": 4, "size": 4}]
    if protocol == "DOIP":
        return [{"offset": 4, "size": 4}]
    return []


def _sequence_preconditions(protocol: str, selector: str, direction: str) -> list[str]:
    if protocol == "SOMEIP" and direction == "client_to_server":
        return ["service_discovery_ready"]
    if protocol == "DOIP" and direction == "client_to_server":
        return ["vehicle_announcement_or_tcp_session_ready"]
    if protocol == "UDS" and direction == "tester_to_ecu":
        if selector == "0x27":
            return ["diagnostic_session_active"]
        return ["diagnostic_channel_ready"]
    return []


def build_templates(
    catalog: list[dict[str, Any]],
    records: list[NormalizedRecord],
    record_to_class: dict[str, str],
    response_lookup: dict[str, list[str]],
) -> dict[str, dict[str, Any]]:
    grouped = _group_by_class(records, record_to_class)
    catalog_lookup = {item["message_class_id"]: item for item in catalog}
    templates: dict[str, dict[str, Any]] = {}

    for class_id, items in grouped.items():
        payloads = [item.payload_bytes() for item in items]
        fixed_offsets, variable_offsets = _find_fixed_offsets(payloads)
        meta = catalog_lookup[class_id]
        template = {
            "protocol": meta["protocol"],
            "transport": meta["transport"],
            "message_class_id": class_id,
            "direction": meta["direction"],
            "selector": meta["selector"],
            "length_profile": {
                "min": meta["min_length"],
                "max": meta["max_length"],
            },
            "fixed_offsets": fixed_offsets,
            "variable_offsets": variable_offsets,
            "length_field_candidates": _length_field_candidates(meta["protocol"], items),
            "counter_field_candidates": _detect_counter_candidates(items),
            "response_candidates": response_lookup.get(class_id, []),
            "sequence_preconditions": _sequence_preconditions(
                meta["protocol"],
                meta["selector"],
                meta["direction"],
            ),
            "confidence": "medium" if len(items) >= 2 else "low",
            "evidence": [
                {"sample_id": item.sample_id, "record_id": item.record_id}
                for item in items[:3]
            ],
        }
        templates[class_id] = template

    return templates
