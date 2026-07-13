from __future__ import annotations

from typing import Any, Mapping

from carfuzz_client.online_testing.adapters.base_adapter import (
    AdapterHealth,
    AdapterResponse,
    BaseAdapter,
)


class SomeipAdapter(BaseAdapter):
    """Placeholder for future SOME/IP white-list method calls.

    This skeleton intentionally provides no real SOME/IP send capability.
    """

    def open(self, config: Mapping[str, Any] | None = None) -> None:
        raise NotImplementedError("SomeipAdapter is not implemented in this skeleton")

    def send(self, request: Mapping[str, Any]) -> AdapterResponse:
        raise NotImplementedError("SomeipAdapter is not implemented in this skeleton")

    def receive(self, timeout_ms: int) -> AdapterResponse | None:
        raise NotImplementedError("SomeipAdapter is not implemented in this skeleton")

    def close(self) -> None:
        raise NotImplementedError("SomeipAdapter is not implemented in this skeleton")

    def health_check(self) -> AdapterHealth:
        raise NotImplementedError("SomeipAdapter is not implemented in this skeleton")
