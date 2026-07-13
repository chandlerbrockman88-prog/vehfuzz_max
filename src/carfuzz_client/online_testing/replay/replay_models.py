from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(slots=True, frozen=True)
class ReplayRequest:
    request_id: str
    source: str
    protocol: str
    target_ecu: str
    service_id: str
    payload_hex: str
    subfunction: str = ""
    did: str = ""
    method_id: str = ""
    frame_id: str = ""
    original_index: int | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "source": self.source,
            "protocol": self.protocol,
            "target_ecu": self.target_ecu,
            "service_id": self.service_id,
            "subfunction": self.subfunction,
            "did": self.did,
            "method_id": self.method_id,
            "frame_id": self.frame_id,
            "payload_hex": self.payload_hex,
            "original_index": self.original_index,
            "metadata": dict(self.metadata),
        }

    def to_safety_dict(self) -> dict[str, Any]:
        data = self.to_dict()
        data.update(
            {
                "mode": "replay",
                "uds_service_id": self.service_id,
                "uds_sub_function": self.subfunction,
                "uds_did": self.did,
                "someip_method_id": self.method_id,
            }
        )
        return data


@dataclass(slots=True, frozen=True)
class ReplayPlanItem:
    request: ReplayRequest
    allowed: bool
    blocked_reason: str
    risk_level: str
    safety_notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "request": self.request.to_dict(),
            "allowed": self.allowed,
            "blocked_reason": self.blocked_reason,
            "risk_level": self.risk_level,
            "safety_notes": list(self.safety_notes),
        }


@dataclass(slots=True, frozen=True)
class ReplayPlan:
    plan_id: str
    created_at: str
    total_requests: int
    allowed_count: int
    blocked_count: int
    items: tuple[ReplayPlanItem, ...]
    mode: str = "replay"

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "created_at": self.created_at,
            "mode": self.mode,
            "total_requests": self.total_requests,
            "allowed_count": self.allowed_count,
            "blocked_count": self.blocked_count,
            "items": [item.to_dict() for item in self.items],
            "notice": "Replay plan only. No real messages were sent and no fuzz was executed.",
        }
