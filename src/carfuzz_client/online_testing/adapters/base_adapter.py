from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(slots=True, frozen=True)
class AdapterResponse:
    payload_hex: str = ""
    raw_response_hex: str = ""
    status: str = "ok"
    error: str = ""
    meta: Mapping[str, Any] = field(default_factory=dict)


@dataclass(slots=True, frozen=True)
class AdapterHealth:
    ok: bool
    status: str
    details: Mapping[str, Any] = field(default_factory=dict)


class BaseAdapter(ABC):
    """Abstract transport boundary for future online replay and controlled fuzz.

    Implementations must not bypass SafetyGuard. Product code should validate a
    request before it reaches any concrete adapter.
    """

    @abstractmethod
    def open(self, config: Mapping[str, Any] | None = None) -> None:
        raise NotImplementedError

    @abstractmethod
    def send(self, request: Mapping[str, Any]) -> AdapterResponse:
        raise NotImplementedError

    @abstractmethod
    def receive(self, timeout_ms: int) -> AdapterResponse | None:
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def health_check(self) -> AdapterHealth:
        raise NotImplementedError
