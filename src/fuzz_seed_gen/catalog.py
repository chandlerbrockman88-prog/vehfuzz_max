from __future__ import annotations

from collections import defaultdict
from typing import Any

from .models import NormalizedRecord, is_request_direction, is_response_direction


def _selector(record: NormalizedRecord) -> str:
    if record.service_hint:
        return record.service_hint
    if record.frame_id:
        return record.frame_id
    return record.payload_hex[: min(8, len(record.payload_hex))]


def _class_role(direction: str) -> str:
    if is_request_direction(direction):
        return "req"
    if is_response_direction(direction):
        return "resp"
    return "msg"


def build_message_catalog(
    records: list[NormalizedRecord],
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    grouped: dict[
        tuple[str, str, str, str, str],
        list[NormalizedRecord],
    ] = defaultdict(list)
    for record in records:
        key = (
            record.protocol,
            record.transport,
            record.channel,
            record.direction,
            _selector(record),
        )
        grouped[key].append(record)

    catalog: list[dict[str, Any]] = []
    record_to_class: dict[str, str] = {}
    protocol_counters: dict[tuple[str, str], int] = defaultdict(int)

    for key in sorted(grouped):
        protocol, transport, channel, direction, selector = key
        role = _class_role(direction)
        protocol_counters[(protocol, role)] += 1
        class_id = f"{protocol.lower()}_{role}_{protocol_counters[(protocol, role)]:03d}"
        items = grouped[key]
        unique_payloads = len({item.payload_hex for item in items})
        avg_length = round(sum(item.length for item in items) / len(items), 2)
        catalog_entry = {
            "message_class_id": class_id,
            "protocol": protocol,
            "transport": transport,
            "channel": channel,
            "direction": direction,
            "selector": selector,
            "count": len(items),
            "unique_payloads": unique_payloads,
            "min_length": min(item.length for item in items),
            "max_length": max(item.length for item in items),
            "avg_length": avg_length,
            "sample_ids": sorted({item.sample_id for item in items}),
        }
        catalog.append(catalog_entry)
        for item in items:
            record_to_class[item.record_id] = class_id

    return catalog, record_to_class
