"""Adapter pool management for fuzzing campaigns.

Provides connection pooling, retry logic, and stability policies for adapters.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from vehfuzz.core.plugins import create_adapter

_RUNTIME_BOUNDARY_ERRORS = (RuntimeError, OSError, ValueError, TypeError)


@dataclass(frozen=True)
class AdapterStabilityPolicy:
    """Policy for adapter stability and retry behavior."""
    send_retries: int = 0
    recv_retries: int = 0
    send_retry_backoff_s: float = 0.0
    recv_retry_backoff_s: float = 0.0
    reconnect_on_error: bool = True


@dataclass
class AdapterRuntime:
    """Runtime wrapper for an adapter instance with thread-safe lock."""
    adapter: Any
    lock: threading.Lock = field(default_factory=threading.Lock)


class AdapterPool:
    """Pool of adapter instances for parallel execution.

    Manages multiple adapter connections and provides round-robin access
    for parallel test execution.
    """

    def __init__(self, runtimes: list[AdapterRuntime]) -> None:
        if not runtimes:
            raise ValueError("adapter pool requires at least one runtime")
        self._runtimes = runtimes

    @property
    def size(self) -> int:
        """Number of adapters in the pool."""
        return len(self._runtimes)

    def runtime_for_case(self, case_id: int) -> AdapterRuntime:
        """Get adapter runtime for a test case (round-robin)."""
        return self._runtimes[int(case_id) % len(self._runtimes)]

    def close_all(self) -> None:
        """Close all adapters in the pool."""
        close_errors: list[str] = []
        for runtime in self._runtimes:
            try:
                runtime.adapter.close()
            except _RUNTIME_BOUNDARY_ERRORS as exc:
                close_errors.append(str(exc))
        if close_errors:
            raise RuntimeError(f"adapter close failed: {'; '.join(close_errors[:3])}")


def _as_mapping(value: Any, field_name: str) -> dict[str, Any]:
    """Convert value to mapping or return empty dict."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be a mapping")
    return dict(value)


def _as_non_negative_int(value: Any, field_name: str, default: int) -> int:
    """Parse non-negative integer with default."""
    if value is None:
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer") from exc
    if parsed < 0:
        raise ValueError(f"{field_name} must be >= 0")
    return parsed


def _as_non_negative_float(value: Any, field_name: str, default: float) -> float:
    """Parse non-negative float with default."""
    if value is None:
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be a number") from exc
    if parsed < 0:
        raise ValueError(f"{field_name} must be >= 0")
    return parsed


def create_stability_policy(config: Any, *, online: bool) -> AdapterStabilityPolicy:
    """Create adapter stability policy from configuration.

    Args:
        config: Configuration dict or None
        online: Whether this is online mode (affects defaults)

    Returns:
        AdapterStabilityPolicy instance
    """
    cfg = _as_mapping(config, "adapter_stability")
    default_retries = 1 if online else 0
    default_backoff = 0.02 if online else 0.0
    reconnect_default = online

    return AdapterStabilityPolicy(
        send_retries=_as_non_negative_int(
            cfg.get("send_retries"), "adapter_stability.send_retries", default_retries
        ),
        recv_retries=_as_non_negative_int(
            cfg.get("recv_retries"), "adapter_stability.recv_retries", default_retries
        ),
        send_retry_backoff_s=_as_non_negative_float(
            cfg.get("send_retry_backoff_s"), "adapter_stability.send_retry_backoff_s", default_backoff
        ),
        recv_retry_backoff_s=_as_non_negative_float(
            cfg.get("recv_retry_backoff_s"), "adapter_stability.recv_retry_backoff_s", default_backoff
        ),
        reconnect_on_error=bool(cfg.get("reconnect_on_error", reconnect_default)),
    )


def build_adapter_pool(
    *,
    adapter_type: str,
    adapter_cfg: dict[str, Any],
    pool_size: int,
) -> AdapterPool:
    """Build adapter pool with specified size.

    Args:
        adapter_type: Adapter type string
        adapter_cfg: Adapter configuration
        pool_size: Number of adapters to create

    Returns:
        AdapterPool instance

    Raises:
        Exception: If adapter creation or opening fails
    """
    runtime_list: list[AdapterRuntime] = []
    try:
        for _ in range(max(1, int(pool_size))):
            adapter = create_adapter(adapter_type, dict(adapter_cfg))
            adapter.open()
            runtime_list.append(AdapterRuntime(adapter=adapter))
    except _RUNTIME_BOUNDARY_ERRORS:
        # Cleanup on failure
        cleanup_errors: list[str] = []
        for runtime in runtime_list:
            try:
                runtime.adapter.close()
            except _RUNTIME_BOUNDARY_ERRORS as exc:
                cleanup_errors.append(str(exc))
        if cleanup_errors:
            runtime_list.clear()
        raise
    return AdapterPool(runtime_list)


def create_adapter_pool(
    *,
    adapter_type: str,
    adapter_cfg: dict[str, Any],
    requested_size: int,
) -> AdapterPool:
    """Create adapter pool with explicit size."""
    target_size = max(1, int(requested_size))
    return build_adapter_pool(
        adapter_type=adapter_type,
        adapter_cfg=adapter_cfg,
        pool_size=target_size,
    )
