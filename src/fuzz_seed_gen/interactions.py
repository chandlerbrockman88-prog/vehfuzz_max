from __future__ import annotations

from collections import defaultdict
from typing import Any

from .models import NormalizedRecord, is_request_direction, is_response_direction


def _same_selector(a: NormalizedRecord, b: NormalizedRecord) -> bool:
    if a.conversation_id and b.conversation_id:
        return a.conversation_id == b.conversation_id
    if a.service_hint and b.service_hint:
        if a.protocol == "DOIP":
            return a.channel == b.channel
        return a.service_hint == b.service_hint
    return a.protocol == b.protocol and a.channel == b.channel


def build_interaction_map(
    records: list[NormalizedRecord],
    record_to_class: dict[str, str],
    window_ms: float = 500.0,
    max_examples: int = 3,
) -> list[dict[str, Any]]:
    ordered = sorted(records, key=lambda item: item.timestamp)
    pairs: dict[tuple[str, str], dict[str, Any]] = {}

    for index, record in enumerate(ordered):
        if not is_request_direction(record.direction):
            continue

        for candidate in ordered[index + 1 :]:
            if candidate.timestamp < record.timestamp:
                continue
            if (candidate.timestamp - record.timestamp) * 1000.0 > window_ms:
                break
            if not is_response_direction(candidate.direction):
                continue
            if record.protocol != candidate.protocol:
                continue
            if not _same_selector(record, candidate):
                continue

            request_class_id = record_to_class[record.record_id]
            response_class_id = record_to_class[candidate.record_id]
            key = (request_class_id, response_class_id)
            if key not in pairs:
                pairs[key] = {
                    "request_class_id": request_class_id,
                    "response_class_id": response_class_id,
                    "count": 0,
                    "examples": [],
                }
            pairs[key]["count"] += 1
            if len(pairs[key]["examples"]) < max_examples:
                pairs[key]["examples"].append(
                    {
                        "request_record_id": record.record_id,
                        "response_record_id": candidate.record_id,
                        "delta_ms": round((candidate.timestamp - record.timestamp) * 1000.0, 3),
                    }
                )
            break

    return sorted(pairs.values(), key=lambda item: (-item["count"], item["request_class_id"]))


def build_response_lookup(
    interactions: list[dict[str, Any]],
) -> dict[str, list[str]]:
    lookup: dict[str, list[str]] = defaultdict(list)
    for item in interactions:
        lookup[item["request_class_id"]].append(item["response_class_id"])
    return dict(lookup)
