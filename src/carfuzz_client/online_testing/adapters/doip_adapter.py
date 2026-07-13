from __future__ import annotations

from typing import Any, Mapping

from carfuzz_client.online_testing.adapters.base_adapter import (
    AdapterHealth,
    AdapterResponse,
    BaseAdapter,
)


class DoipAdapter(BaseAdapter):
    """Placeholder for future UDS over DoIP replay.

    This skeleton intentionally provides no real DoIP send capability.
    """

    def open(self, config: Mapping[str, Any] | None = None) -> None:
        raise NotImplementedError("DoipAdapter is not implemented in this skeleton")

    def send(self, request: Mapping[str, Any]) -> AdapterResponse:
        raise NotImplementedError("DoipAdapter is not implemented in this skeleton")

    def receive(self, timeout_ms: int) -> AdapterResponse | None:
        raise NotImplementedError("DoipAdapter is not implemented in this skeleton")

    def close(self) -> None:
        raise NotImplementedError("DoipAdapter is not implemented in this skeleton")

    def health_check(self) -> AdapterHealth:
        raise NotImplementedError("DoipAdapter is not implemented in this skeleton")
