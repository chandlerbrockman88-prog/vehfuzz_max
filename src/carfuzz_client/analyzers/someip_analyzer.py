from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from carfuzz_client.importers.schema import BenchRecord

from .uds_analyzer import normalize_hex_token


def analyze_someip_records(records: Iterable[BenchRecord]) -> dict[str, Any]:
    service_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    high_value_entries: list[dict[str, str]] = []

    for record in records:
        if record.protocol.upper() != "SOMEIP":
            continue

        service_id = normalize_hex_token(record.someip_service_id, width=4)
        if service_id:
            service_counts[service_id] += 1

        method_id = normalize_hex_token(record.someip_method_id, width=4)
        if method_id:
            method_counts[method_id] += 1

        message_type = str(record.someip_message_type or record.request_response_hint).strip()
        if service_id and method_id and message_type.lower() in {"request", "response"}:
            high_value_entries.append(
                {
                    "row_id": record.row_id,
                    "protocol": "SOMEIP",
                    "entry_type": "someip_method",
                    "value": f"{service_id}:{method_id}",
                    "reason": f"SOME/IP {message_type.lower()} method",
                }
            )

    return {
        "someip_service_counts": dict(service_counts),
        "someip_method_counts": dict(method_counts),
        "high_value_entries": high_value_entries,
    }

