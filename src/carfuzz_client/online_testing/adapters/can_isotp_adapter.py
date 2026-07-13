from __future__ import annotations

from typing import Any, Mapping

from carfuzz_client.online_testing.adapters.base_adapter import (
    AdapterHealth,
    AdapterResponse,
    BaseAdapter,
)


class CanIsoTpAdapter(BaseAdapter):
    """Placeholder for future UDS over CAN / ISO-TP replay.

    v0.2-v0.3 online sending must be implemented behind SafetyGuard. This
    placeholder intentionally provides no real CAN send capability.
    """

    def open(self, config: Mapping[str, Any] | None = None) -> None:
        raise NotImplementedError("CanIsoTpAdapter is not implemented in this skeleton")

    def send(self, request: Mapping[str, Any]) -> AdapterResponse:
        raise NotImplementedError("CanIsoTpAdapter is not implemented in this skeleton")

    def receive(self, timeout_ms: int) -> AdapterResponse | None:
        raise NotImplementedError("CanIsoTpAdapter is not implemented in this skeleton")

    def close(self) -> None:
        raise NotImplementedError("CanIsoTpAdapter is not implemented in this skeleton")

    def health_check(self) -> AdapterHealth:
        raise NotImplementedError("CanIsoTpAdapter is not implemented in this skeleton")
