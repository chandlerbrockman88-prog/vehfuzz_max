from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from carfuzz_client.importers.schema import BenchRecord


@dataclass(slots=True)
class TraceConversionResult:
    rows: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped_row_ids: list[str] = field(default_factory=list)


def bench_records_to_trace_rows(records: Iterable[BenchRecord]) -> TraceConversionResult:
    result = TraceConversionResult()
    for record in records:
        if record.record_type.lower() != "data":
            continue

        row_id = record.row_id or "<missing row_id>"
        protocol = record.protocol.upper()
        if protocol == "UNKNOWN":
            _skip(result, row_id, "protocol is UNKNOWN; fuzz_seed_gen requires a known protocol")
            continue

        timestamp = _float_or_none(record.timestamp)
        if timestamp is None:
            _skip(result, row_id, f"timestamp is not numeric: {record.timestamp!r}")
            continue

        payload_hex = _select_payload_hex(record, result)
        if not payload_hex:
            _skip(result, row_id, "payload_hex/raw_bytes_hex/data_hex are missing or invalid")
            continue

        trace_row: dict[str, Any] = {
            "timestamp": timestamp,
            "protocol": protocol,
            "transport": record.transport.upper() if record.transport else _default_transport(protocol),
            "channel": record.channel or "unknown",
            "direction": _direction(record),
            "frame_id": record.frame_id,
            "service_hint": _service_hint(record),
            "payload_hex": payload_hex,
            "source_type": "bench_csv",
            "source_file": record.source_file,
            "vehicle_model": record.project_name or record.bench_name or "unknown",
            "capture_batch": record.capture_batch or "default",
            "conversation_id": record.conversation_id or None,
            "note": _note(record),
        }
        result.rows.append({key: value for key, value in trace_row.items() if value not in ("", None)})

    return result


def _skip(result: TraceConversionResult, row_id: str, message: str) -> None:
    result.skipped_row_ids.append(row_id)
    result.warnings.append(f"{row_id}: skipped because {message}")


def _float_or_none(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _select_payload_hex(record: BenchRecord, result: TraceConversionResult) -> str | None:
    for field_name in ("payload_hex", "raw_bytes_hex", "data_hex"):
        value = getattr(record, field_name)
        cleaned = _clean_hex(value)
        if _is_even_hex(cleaned):
            if field_name != "payload_hex":
                result.warnings.append(
                    f"{record.row_id}: payload_hex missing; using {field_name}"
                )
            return cleaned
    return None


def _direction(record: BenchRecord) -> str:
    if record.direction and record.direction != "unknown":
        return record.direction
    hint = record.request_response_hint.lower()
    if hint in {"request", "response"}:
        return hint
    return "unknown"


def _service_hint(record: BenchRecord) -> str | None:
    protocol = record.protocol.upper()
    if protocol == "UDS" and record.uds_service_id:
        return record.uds_service_id
    if protocol == "DOIP" and record.doip_payload_type:
        return record.doip_payload_type
    if protocol == "SOMEIP":
        parts = [record.someip_service_id, record.someip_method_id]
        if all(parts):
            return f"{parts[0]}:{parts[1]}"
    return None


def _note(record: BenchRecord) -> str:
    parts = [record.description]
    if record.row_id:
        parts.append(f"row_id={record.row_id}")
    return "; ".join(part for part in parts if part)


def _default_transport(protocol: str) -> str:
    if protocol in {"DOIP", "SOMEIP"}:
        return protocol
    return "CAN"


def _clean_hex(value: str) -> str:
    return (
        str(value or "")
        .strip()
        .replace("0x", "")
        .replace("0X", "")
        .replace(" ", "")
        .replace(":", "")
        .replace("-", "")
        .upper()
    )


def _is_even_hex(value: str) -> bool:
    if not value or len(value) % 2 != 0:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True

