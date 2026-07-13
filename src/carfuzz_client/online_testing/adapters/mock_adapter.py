from __future__ import annotations

from collections import deque
from typing import Any, Iterable, Mapping

from carfuzz_client.online_testing.adapters.base_adapter import (
    AdapterHealth,
    AdapterResponse,
    BaseAdapter,
)


class MockAdapter(BaseAdapter):
    """In-memory adapter used by tests; it never connects to real hardware."""

    def __init__(self, responses: Iterable[AdapterResponse | Mapping[str, Any]] = ()) -> None:
        self.is_open = False
        self.config: Mapping[str, Any] = {}
        self.sent_requests: list[Mapping[str, Any]] = []
        self._responses: deque[AdapterResponse] = deque(
            self._coerce_response(response) for response in responses
        )

    def open(self, config: Mapping[str, Any] | None = None) -> None:
        self.config = dict(config or {})
        self.is_open = True

    def send(self, request: Mapping[str, Any]) -> AdapterResponse:
        if not self.is_open:
            raise RuntimeError("MockAdapter is not open")
        self.sent_requests.append(dict(request))
        return AdapterResponse(status="sent", meta={"sent_count": len(self.sent_requests)})

    def receive(self, timeout_ms: int) -> AdapterResponse | None:
        if not self.is_open:
            raise RuntimeError("MockAdapter is not open")
        if timeout_ms < 0:
            raise ValueError("timeout_ms must be non-negative")
        if not self._responses:
            return None
        return self._responses.popleft()

    def queue_response(self, response: AdapterResponse | Mapping[str, Any]) -> None:
        self._responses.append(self._coerce_response(response))

    def close(self) -> None:
        self.is_open = False

    def health_check(self) -> AdapterHealth:
        if self.is_open:
            return AdapterHealth(ok=True, status="open", details={"queued_responses": len(self._responses)})
        return AdapterHealth(ok=False, status="closed", details={"queued_responses": len(self._responses)})

    @staticmethod
    def _coerce_response(response: AdapterResponse | Mapping[str, Any]) -> AdapterResponse:
        if isinstance(response, AdapterResponse):
            return response
        return AdapterResponse(
            payload_hex=str(response.get("payload_hex", "")),
            raw_response_hex=str(response.get("raw_response_hex", "")),
            status=str(response.get("status", "ok")),
            error=str(response.get("error", "")),
            meta=dict(response.get("meta", {})),
        )
