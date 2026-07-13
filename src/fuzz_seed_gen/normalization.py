from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import NormalizedRecord

KNOWN_DIRECTIONS = {
    "tx",
    "rx",
    "tester_to_ecu",
    "ecu_to_tester",
    "client_to_server",
    "server_to_client",
    "request",
    "response",
    "unknown",
}


def _canonical_hex(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, int):
        return hex(value).upper().replace("X", "x")
    text = str(value).strip()
    if not text:
        return None
    if text.startswith("0x") or text.startswith("0X"):
        return "0x" + text[2:].upper()
    return text.upper()


def _canonical_payload_hex(value: Any) -> str:
    text = str(value).replace(" ", "").replace("-", "").strip()
    if text.startswith("0x") or text.startswith("0X"):
        text = text[2:]
    if len(text) % 2 != 0:
        raise ValueError(f"payload_hex length must be even: {value}")
    return text.upper()


def _canonical_protocol(value: Any) -> str:
    return str(value or "UNKNOWN").strip().upper()


def _canonical_transport(row: dict[str, Any], protocol: str) -> str:
    if row.get("transport"):
        return str(row["transport"]).strip().upper()
    if protocol in {"SOMEIP", "DOIP"}:
        return "ETHERNET"
    return "CAN"


def _canonical_direction(value: Any) -> str:
    mapping = {
        "tx": "tx",
        "rx": "rx",
        "tester_to_ecu": "tester_to_ecu",
        "ecu_to_tester": "ecu_to_tester",
        "client_to_server": "client_to_server",
        "server_to_client": "server_to_client",
        "request": "request",
        "response": "response",
        "unknown": "unknown",
    }
    key = str(value or "unknown").strip().lower()
    return mapping.get(key, key)


def _parse_timestamp(value: Any) -> float:
    return float(value)


def load_raw_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rows.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid jsonl at line {line_no} in {path}") from exc
    return rows


def validate_raw_rows(raw_rows: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    parsed_timestamps: list[tuple[int, float]] = []

    if not raw_rows:
        errors.append("input does not contain any non-empty JSON object rows")
        return errors, warnings

    for index, row in enumerate(raw_rows, start=1):
        if not isinstance(row, dict):
            errors.append(f"row {index}: expected JSON object, got {type(row).__name__}")
            continue

        if "timestamp" not in row:
            errors.append(f"row {index}: missing required field `timestamp`")
        else:
            try:
                parsed_timestamps.append((index, _parse_timestamp(row["timestamp"])))
            except (TypeError, ValueError):
                errors.append(
                    f"row {index}: `timestamp` must be numeric, got {row['timestamp']!r}"
                )

        protocol = _canonical_protocol(row.get("protocol"))
        if protocol == "UNKNOWN":
            errors.append(f"row {index}: missing required field `protocol`")

        payload_value = row.get("payload_hex")
        if payload_value is None or str(payload_value).strip() == "":
            errors.append(f"row {index}: missing required field `payload_hex`")
        else:
            try:
                _canonical_payload_hex(payload_value)
            except ValueError as exc:
                errors.append(f"row {index}: invalid `payload_hex`: {exc}")

        direction = _canonical_direction(row.get("direction"))
        if direction not in KNOWN_DIRECTIONS:
            warnings.append(
                f"row {index}: direction {row.get('direction')!r} is not recognized; "
                "it will be preserved as-is and classified as a generic message"
            )
        elif direction == "unknown":
            warnings.append(
                f"row {index}: direction is missing or unknown; "
                "request/response inference may be skipped"
            )

        if protocol in {"CAN", "UDS"} and not row.get("frame_id") and not row.get("service_hint"):
            warnings.append(
                f"row {index}: {protocol} row has neither `frame_id` nor `service_hint`; "
                "message grouping quality may be reduced"
            )

    for (prev_index, prev_ts), (curr_index, curr_ts) in zip(
        parsed_timestamps,
        parsed_timestamps[1:],
    ):
        if curr_ts < prev_ts:
            warnings.append(
                "timestamp order is not monotonic between "
                f"row {prev_index} ({prev_ts}) and row {curr_index} ({curr_ts}); "
                "downstream timing analysis will sort by timestamp"
            )

    return errors, warnings


def normalize_records(
    raw_rows: list[dict[str, Any]],
    sample_id: str,
) -> list[NormalizedRecord]:
    if not raw_rows:
        return []

    base_ts = min(_parse_timestamp(row["timestamp"]) for row in raw_rows)
    records: list[NormalizedRecord] = []

    for index, row in enumerate(raw_rows, start=1):
        timestamp = _parse_timestamp(row["timestamp"])
        protocol = _canonical_protocol(row.get("protocol"))
        payload_hex = _canonical_payload_hex(row.get("payload_hex", ""))
        record = NormalizedRecord(
            record_id=f"{sample_id}_{index:05d}",
            sample_id=sample_id,
            protocol=protocol,
            transport=_canonical_transport(row, protocol),
            channel=str(row.get("channel", "unknown")).strip(),
            direction=_canonical_direction(row.get("direction")),
            timestamp=timestamp,
            ts_relative_ms=round((timestamp - base_ts) * 1000.0, 3),
            frame_id=_canonical_hex(row.get("frame_id")),
            service_hint=_canonical_hex(row.get("service_hint"))
            if row.get("service_hint") and ":" not in str(row.get("service_hint"))
            else str(row.get("service_hint")).strip().upper()
            if row.get("service_hint")
            else None,
            payload_hex=payload_hex,
            length=len(payload_hex) // 2,
            source_type=str(row.get("source_type", "unknown")).strip(),
            source_file=str(row.get("source_file", "")).strip(),
            vehicle_model=str(row.get("vehicle_model", "unknown")).strip(),
            capture_batch=str(row.get("capture_batch", "default")).strip(),
            conversation_id=str(row["conversation_id"]).strip()
            if row.get("conversation_id")
            else None,
            note=str(row.get("note", "")).strip(),
        )
        records.append(record)

    return records


def write_normalized_jsonl(records: list[NormalizedRecord], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
