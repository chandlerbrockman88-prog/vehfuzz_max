from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from carfuzz_client.importers.schema import BenchRecord


HIGH_VALUE_UDS_SERVICES: dict[str, str] = {
    "0x10": "DiagnosticSessionControl",
    "0x22": "ReadDataByIdentifier",
    "0x27": "SecurityAccess",
    "0x2E": "WriteDataByIdentifier",
    "0x31": "RoutineControl",
}


def analyze_uds_records(records: Iterable[BenchRecord]) -> dict[str, Any]:
    service_counts: Counter[str] = Counter()
    did_counts: Counter[str] = Counter()
    nrc_counts: Counter[str] = Counter()
    high_value_entries: list[dict[str, str]] = []

    for record in records:
        if record.protocol.upper() != "UDS":
            continue

        service_id = normalize_hex_token(record.uds_service_id)
        if service_id:
            service_counts[service_id] += 1
            if service_id in HIGH_VALUE_UDS_SERVICES:
                high_value_entries.append(
                    {
                        "row_id": record.row_id,
                        "protocol": "UDS",
                        "entry_type": "uds_service",
                        "value": service_id,
                        "reason": HIGH_VALUE_UDS_SERVICES[service_id],
                    }
                )

        did = normalize_hex_token(record.uds_did, width=4)
        if did:
            did_counts[did] += 1

        nrc = normalize_hex_token(record.uds_nrc)
        if nrc:
            nrc_counts[nrc] += 1

    return {
        "uds_service_counts": dict(service_counts),
        "uds_did_counts": dict(did_counts),
        "uds_nrc_counts": dict(nrc_counts),
        "high_value_entries": high_value_entries,
    }


def normalize_hex_token(value: str, *, width: int = 2) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("0x"):
        raw = raw[2:]
    raw = raw.replace(" ", "").replace(":", "").replace("-", "")
    if not raw:
        return ""
    try:
        numeric = int(raw, 16)
    except ValueError:
        return ""
    return f"0x{numeric:0{width}X}"

