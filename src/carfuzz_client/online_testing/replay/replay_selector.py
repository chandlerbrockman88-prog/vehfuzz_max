from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Iterable

from carfuzz_client.online_testing.replay.replay_models import ReplayRequest


class ReplaySelector:
    """Build replay candidates from historical rows without sending anything."""

    def select(self, rows: Iterable[Mapping[str, Any] | Any], source: str = "history") -> list[ReplayRequest]:
        requests: list[ReplayRequest] = []
        for index, row in enumerate(rows):
            requests.append(self.from_row(row, index=index, default_source=source))
        return requests

    def from_row(
        self,
        row: Mapping[str, Any] | Any,
        *,
        index: int = 0,
        default_source: str = "history",
    ) -> ReplayRequest:
        data = _row_to_mapping(row)
        payload_hex = _compact_hex(_first_text(data, "payload_hex", "data_hex", "raw_bytes_hex"))
        protocol = _first_text(data, "protocol") or _infer_protocol(payload_hex)
        service_id = _normalize_hex(_first_text(data, "service_id", "uds_service_id"))
        did = _normalize_hex(_first_text(data, "did", "uds_did"))
        subfunction = _normalize_hex(_first_text(data, "subfunction", "uds_sub_function"))

        payload_bytes = _parse_hex_bytes(payload_hex)
        if not service_id and _looks_like_uds_request(protocol, payload_bytes):
            service_id = _normalize_hex(f"{payload_bytes[0]:02X}")
        if not did and service_id == "0x22" and len(payload_bytes) >= 3:
            did = _normalize_hex(f"{payload_bytes[1]:02X}{payload_bytes[2]:02X}")

        request_id = _first_text(data, "request_id", "row_id", "id") or f"replay_req_{index + 1:04d}"
        return ReplayRequest(
            request_id=request_id,
            source=_first_text(data, "source") or default_source,
            protocol=protocol or "UNKNOWN",
            target_ecu=_first_text(data, "target_ecu", "ecu", "dst") or "",
            service_id=service_id,
            subfunction=subfunction,
            did=did,
            method_id=_normalize_hex(_first_text(data, "method_id", "someip_method_id")),
            frame_id=_normalize_hex(_first_text(data, "frame_id")),
            payload_hex=payload_hex,
            original_index=index,
            metadata={
                "row_id": _first_text(data, "row_id"),
                "conversation_id": _first_text(data, "conversation_id"),
                "parse_level": _first_text(data, "parse_level"),
            },
        )


def _row_to_mapping(row: Mapping[str, Any] | Any) -> Mapping[str, Any]:
    if isinstance(row, Mapping):
        return row
    if hasattr(row, "__dataclass_fields__"):
        return {field: getattr(row, field) for field in row.__dataclass_fields__}
    if hasattr(row, "_asdict"):
        return row._asdict()
    return {}


def _first_text(data: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = data.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def _compact_hex(value: str) -> str:
    return "".join(str(value).strip().split()).upper()


def _parse_hex_bytes(value: str) -> bytes:
    compact = _compact_hex(value)
    if not compact or len(compact) % 2:
        return b""
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return b""


def _looks_like_uds_request(protocol: str, payload_bytes: bytes) -> bool:
    if not payload_bytes:
        return False
    return protocol.upper() in {"UDS", "UNKNOWN", ""}


def _infer_protocol(payload_hex: str) -> str:
    payload_bytes = _parse_hex_bytes(payload_hex)
    if payload_bytes:
        return "UNKNOWN"
    return "UNKNOWN"


def _normalize_hex(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip().replace(" ", "")
    if not text:
        return ""
    if text.lower().startswith("0x"):
        return "0x" + text[2:].upper()
    return "0x" + text.upper()
