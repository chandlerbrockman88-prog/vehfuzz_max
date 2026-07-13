from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from carfuzz_client.importers.schema import BenchRecord

from .uds_analyzer import normalize_hex_token


DIAGNOSTIC_PAYLOAD_TYPES: frozenset[str] = frozenset({"0x8001", "0x8002"})


def analyze_doip_records(records: Iterable[BenchRecord]) -> dict[str, Any]:
    source_addr_counts: Counter[str] = Counter()
    target_addr_counts: Counter[str] = Counter()
    high_value_entries: list[dict[str, str]] = []

    for record in records:
        if record.protocol.upper() != "DOIP":
            continue

        source_addr = normalize_hex_token(record.doip_source_addr, width=4)
        if source_addr:
            source_addr_counts[source_addr] += 1

        target_addr = normalize_hex_token(record.doip_target_addr, width=4)
        if target_addr:
            target_addr_counts[target_addr] += 1

        payload_type = normalize_hex_token(record.doip_payload_type, width=4)
        if payload_type in DIAGNOSTIC_PAYLOAD_TYPES or record.payload_hex:
            high_value_entries.append(
                {
                    "row_id": record.row_id,
                    "protocol": "DOIP",
                    "entry_type": "doip_diagnostic_payload",
                    "value": payload_type or "payload",
                    "reason": "DoIP diagnostic payload",
                }
            )

    return {
        "doip_source_addr_counts": dict(source_addr_counts),
        "doip_target_addr_counts": dict(target_addr_counts),
        "high_value_entries": high_value_entries,
    }

