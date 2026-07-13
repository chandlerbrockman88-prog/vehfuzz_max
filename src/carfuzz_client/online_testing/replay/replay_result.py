from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(slots=True, frozen=True)
class ReplayExecutionResult:
    request_id: str
    protocol: str
    target_ecu: str
    service_id: str
    did: str
    frame_id: str
    payload_hex: str
    allowed: bool
    status: str
    sent: bool
    received: bool
    response_hex: str
    error: str
    latency_ms: float
    adapter_name: str
    started_at: str
    finished_at: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "protocol": self.protocol,
            "target_ecu": self.target_ecu,
            "service_id": self.service_id,
            "did": self.did,
            "frame_id": self.frame_id,
            "payload_hex": self.payload_hex,
            "allowed": self.allowed,
            "status": self.status,
            "sent": self.sent,
            "received": self.received,
            "response_hex": self.response_hex,
            "error": self.error,
            "latency_ms": self.latency_ms,
            "adapter_name": self.adapter_name,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "metadata": dict(self.metadata),
        }


@dataclass(slots=True, frozen=True)
class ReplayExecutionSummary:
    run_id: str
    adapter_name: str
    total_items: int
    executed_count: int
    success_count: int
    timeout_count: int
    blocked_count: int
    skipped_count: int
    adapter_error_count: int
    started_at: str
    finished_at: str
    duration_s: float
    mode: str = "replay"

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "adapter_name": self.adapter_name,
            "total_items": self.total_items,
            "executed_count": self.executed_count,
            "success_count": self.success_count,
            "timeout_count": self.timeout_count,
            "blocked_count": self.blocked_count,
            "skipped_count": self.skipped_count,
            "adapter_error_count": self.adapter_error_count,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": self.duration_s,
            "notice": "Mock replay summary only. No real CAN, DoIP, or SOME/IP messages were sent.",
        }
