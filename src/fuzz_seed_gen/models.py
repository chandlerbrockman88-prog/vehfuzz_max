from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(slots=True)
class NormalizedRecord:
    record_id: str
    sample_id: str
    protocol: str
    transport: str
    channel: str
    direction: str
    timestamp: float
    ts_relative_ms: float
    frame_id: str | None
    service_hint: str | None
    payload_hex: str
    length: int
    source_type: str
    source_file: str
    vehicle_model: str
    capture_batch: str
    conversation_id: str | None = None
    note: str = ""

    def payload_bytes(self) -> bytes:
        return bytes.fromhex(self.payload_hex)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_request_direction(direction: str) -> bool:
    return direction in {
        "tester_to_ecu",
        "client_to_server",
        "request",
    }


def is_response_direction(direction: str) -> bool:
    return direction in {
        "ecu_to_tester",
        "server_to_client",
        "response",
    }
