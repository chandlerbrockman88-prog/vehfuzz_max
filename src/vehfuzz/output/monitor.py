"""Real-time runtime monitoring."""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class NodeStatus(Enum):
    """Status of a monitored node."""
    UNKNOWN = "unknown"
    ACTIVE = "active"
    IDLE = "idle"
    ERROR = "error"
    OFFLINE = "offline"


class BusType(Enum):
    """Type of communication bus."""
    CAN = "can"
    CAN_FD = "can_fd"
    ETHERNET = "ethernet"
    BLUETOOTH = "bluetooth"
    WIFI = "wifi"
    SERIAL = "serial"


@dataclass
class NodeInfo:
    """Information about a monitored node."""
    node_id: str
    bus_type: BusType
    status: NodeStatus = NodeStatus.UNKNOWN
    last_seen: float = 0.0
    tx_count: int = 0
    rx_count: int = 0
    error_count: int = 0
    last_error: str | None = None
    response_times: deque = field(default_factory=lambda: deque(maxlen=100))
    metadata: dict[str, Any] = field(default_factory=dict)

    def update_status(self, timeout_s: float = 5.0) -> None:
        """Update node status based on activity."""
        now = time.time()
        if self.error_count > 10:
            self.status = NodeStatus.ERROR
        elif now - self.last_seen > timeout_s:
            self.status = NodeStatus.OFFLINE if self.last_seen > 0 else NodeStatus.UNKNOWN
        elif now - self.last_seen > timeout_s / 2:
            self.status = NodeStatus.IDLE
        else:
            self.status = NodeStatus.ACTIVE

    def get_avg_response_time(self) -> float:
        """Get average response time in milliseconds."""
        if not self.response_times:
            return 0.0
        return sum(self.response_times) / len(self.response_times)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "bus_type": self.bus_type.value,
            "status": self.status.value,
            "last_seen": self.last_seen,
            "tx_count": self.tx_count,
            "rx_count": self.rx_count,
            "error_count": self.error_count,
            "last_error": self.last_error,
            "avg_response_time_ms": round(self.get_avg_response_time(), 2),
            "metadata": self.metadata,
        }


@dataclass
class BusMetrics:
    """Metrics for a communication bus."""
    bus_type: BusType
    bus_id: str = "default"

    # Traffic counters
    tx_frames: int = 0
    rx_frames: int = 0
    tx_bytes: int = 0
    rx_bytes: int = 0

    # Error counters
    error_frames: int = 0
    crc_errors: int = 0
    timeout_errors: int = 0
    protocol_errors: int = 0

    # Load tracking (samples per second)
    load_samples: deque = field(default_factory=lambda: deque(maxlen=60))
    last_sample_time: float = 0.0
    frames_since_sample: int = 0

    # Timing
    start_time: float = field(default_factory=time.time)

    def record_frame(self, size: int, is_tx: bool = True) -> None:
        """Record a frame transmission/reception."""
        if is_tx:
            self.tx_frames += 1
            self.tx_bytes += size
        else:
            self.rx_frames += 1
            self.rx_bytes += size
        self.frames_since_sample += 1
        self._update_load_sample()

    def record_error(self, error_type: str) -> None:
        """Record an error."""
        self.error_frames += 1
        if "crc" in error_type.lower():
            self.crc_errors += 1
        elif "timeout" in error_type.lower():
            self.timeout_errors += 1
        else:
            self.protocol_errors += 1

    def _update_load_sample(self) -> None:
        """Update load sample if interval elapsed."""
        now = time.time()
        if now - self.last_sample_time >= 1.0:
            self.load_samples.append(self.frames_since_sample)
            self.frames_since_sample = 0
            self.last_sample_time = now

    def get_current_load(self) -> float:
        """Get current bus load (frames per second)."""
        if not self.load_samples:
            return 0.0
        return float(self.load_samples[-1]) if self.load_samples else 0.0

    def get_average_load(self) -> float:
        """Get average bus load over sample window."""
        if not self.load_samples:
            return 0.0
        return sum(self.load_samples) / len(self.load_samples)

    def get_peak_load(self) -> float:
        """Get peak bus load."""
        if not self.load_samples:
            return 0.0
        return float(max(self.load_samples))

    def get_uptime(self) -> float:
        """Get monitoring uptime in seconds."""
        return time.time() - self.start_time

    def to_dict(self) -> dict[str, Any]:
        uptime = self.get_uptime()
        return {
            "bus_type": self.bus_type.value,
            "bus_id": self.bus_id,
            "tx_frames": self.tx_frames,
            "rx_frames": self.rx_frames,
            "tx_bytes": self.tx_bytes,
            "rx_bytes": self.rx_bytes,
            "total_frames": self.tx_frames + self.rx_frames,
            "error_frames": self.error_frames,
            "crc_errors": self.crc_errors,
            "timeout_errors": self.timeout_errors,
            "protocol_errors": self.protocol_errors,
            "error_rate": round(self.error_frames / max(1, self.tx_frames + self.rx_frames) * 100, 2),
            "current_load_fps": round(self.get_current_load(), 1),
            "average_load_fps": round(self.get_average_load(), 1),
            "peak_load_fps": round(self.get_peak_load(), 1),
            "uptime_s": round(uptime, 1),
            "avg_tx_rate_fps": round(self.tx_frames / max(1, uptime), 1),
            "avg_rx_rate_fps": round(self.rx_frames / max(1, uptime), 1),
        }


class RealtimeMonitor:
    """Real-time monitoring for fuzzing sessions."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._lock = threading.RLock()

        # Node tracking
        self._nodes: dict[str, NodeInfo] = {}
        self._node_timeout_s = float(config.get("node_timeout_s", 5.0))

        # Bus metrics
        self._buses: dict[str, BusMetrics] = {}

        # Alert thresholds
        self._error_rate_threshold = float(config.get("error_rate_threshold", 0.1))
        self._load_threshold_fps = float(config.get("load_threshold_fps", 10000))
        self._response_time_threshold_ms = float(config.get("response_time_threshold_ms", 1000))

        # Statistics
        self._start_time = time.time()
        self._alerts_triggered = 0

    def register_node(
        self,
        node_id: str,
        bus_type: BusType | str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Register a node for monitoring."""
        if isinstance(bus_type, str):
            bus_type = BusType(bus_type)

        with self._lock:
            if node_id not in self._nodes:
                self._nodes[node_id] = NodeInfo(
                    node_id=node_id,
                    bus_type=bus_type,
                    metadata=metadata or {},
                )

    def register_bus(
        self,
        bus_id: str,
        bus_type: BusType | str,
    ) -> None:
        """Register a bus for monitoring."""
        if isinstance(bus_type, str):
            bus_type = BusType(bus_type)

        with self._lock:
            if bus_id not in self._buses:
                self._buses[bus_id] = BusMetrics(
                    bus_type=bus_type,
                    bus_id=bus_id,
                )

    def record_tx(
        self,
        node_id: str | None = None,
        bus_id: str = "default",
        size: int = 0,
        response_time_ms: float | None = None,
    ) -> None:
        """Record a transmission."""
        with self._lock:
            # Update node
            if node_id and node_id in self._nodes:
                node = self._nodes[node_id]
                node.tx_count += 1
                node.last_seen = time.time()
                if response_time_ms is not None:
                    node.response_times.append(response_time_ms)
                node.update_status(self._node_timeout_s)

            # Update bus
            if bus_id in self._buses:
                self._buses[bus_id].record_frame(size, is_tx=True)

    def record_rx(
        self,
        node_id: str | None = None,
        bus_id: str = "default",
        size: int = 0,
    ) -> None:
        """Record a reception."""
        with self._lock:
            # Update node
            if node_id and node_id in self._nodes:
                node = self._nodes[node_id]
                node.rx_count += 1
                node.last_seen = time.time()
                node.update_status(self._node_timeout_s)

            # Update bus
            if bus_id in self._buses:
                self._buses[bus_id].record_frame(size, is_tx=False)

    def record_error(
        self,
        error_type: str,
        node_id: str | None = None,
        bus_id: str = "default",
        error_message: str | None = None,
    ) -> None:
        """Record an error."""
        with self._lock:
            # Update node
            if node_id and node_id in self._nodes:
                node = self._nodes[node_id]
                node.error_count += 1
                node.last_error = error_message or error_type
                node.update_status(self._node_timeout_s)

            # Update bus
            if bus_id in self._buses:
                self._buses[bus_id].record_error(error_type)

            # Check for alerts
            self._check_alerts()

    def _check_alerts(self) -> None:
        """Check for alert conditions."""
        for bus_id, bus in self._buses.items():
            total_frames = bus.tx_frames + bus.rx_frames
            if total_frames > 0:
                error_rate = bus.error_frames / total_frames
                if error_rate > self._error_rate_threshold:
                    self._trigger_alert(
                        f"High error rate on bus {bus_id}",
                        {"bus_id": bus_id, "error_rate": error_rate},
                    )

            if bus.get_current_load() > self._load_threshold_fps:
                self._trigger_alert(
                    f"High load on bus {bus_id}",
                    {"bus_id": bus_id, "load_fps": bus.get_current_load()},
                )

        for node_id, node in self._nodes.items():
            avg_rt = node.get_avg_response_time()
            if avg_rt > self._response_time_threshold_ms:
                self._trigger_alert(
                    f"Slow response from node {node_id}",
                    {"node_id": node_id, "avg_response_time_ms": avg_rt},
                )

    def _trigger_alert(self, message: str, details: dict[str, Any]) -> None:
        """Trigger an alert."""
        _ = message
        _ = details
        self._alerts_triggered += 1

    def get_node_status(self, node_id: str) -> NodeInfo | None:
        """Get status of a specific node."""
        with self._lock:
            node = self._nodes.get(node_id)
            if node:
                node.update_status(self._node_timeout_s)
            return node

    def get_bus_metrics(self, bus_id: str) -> BusMetrics | None:
        """Get metrics for a specific bus."""
        with self._lock:
            return self._buses.get(bus_id)

    def get_summary(self) -> dict[str, Any]:
        """Get monitoring summary."""
        with self._lock:
            # Update all node statuses
            for node in self._nodes.values():
                node.update_status(self._node_timeout_s)

            # Aggregate metrics
            total_tx = sum(b.tx_frames for b in self._buses.values())
            total_rx = sum(b.rx_frames for b in self._buses.values())
            total_errors = sum(b.error_frames for b in self._buses.values())

            active_nodes = len([n for n in self._nodes.values() if n.status == NodeStatus.ACTIVE])
            error_nodes = len([n for n in self._nodes.values() if n.status == NodeStatus.ERROR])
            offline_nodes = len([n for n in self._nodes.values() if n.status == NodeStatus.OFFLINE])

            uptime = time.time() - self._start_time

            return {
                "uptime_s": round(uptime, 1),
                "buses": {
                    "count": len(self._buses),
                    "total_tx_frames": total_tx,
                    "total_rx_frames": total_rx,
                    "total_errors": total_errors,
                    "error_rate": round(total_errors / max(1, total_tx + total_rx) * 100, 2),
                },
                "nodes": {
                    "count": len(self._nodes),
                    "active": active_nodes,
                    "error": error_nodes,
                    "offline": offline_nodes,
                },
                "alerts_triggered": self._alerts_triggered,
            }


def create_monitor(config: dict[str, Any]) -> RealtimeMonitor:
    """Factory function to create a monitor."""
    return RealtimeMonitor(config)
