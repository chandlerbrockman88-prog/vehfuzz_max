"""Anomaly detection Oracle for response and transport-side runtime anomalies.

Detects:
- Transport-side failures (connection reset, unexpected disconnect)
- Timeout bursts (repeated response timeout patterns)
- Abnormal responses (unexpected NRC, malformed data)
- Timing anomalies (unusually slow/fast responses)
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from vehfuzz.core.plugins import Message, Oracle, register_oracle
from vehfuzz.protocols.parsers.uds_parser import UDS_NRC


@dataclass
class Anomaly:
    """Represents a detected anomaly."""
    anomaly_id: str
    category: str  # transport_failure, timeout_burst, error_burst, abnormal_response, timing
    severity: str  # critical, high, medium, low
    case_id: int
    timestamp: float
    description: str
    test_data_hex: str = ""
    response_hex: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "anomaly_id": self.anomaly_id,
            "category": self.category,
            "severity": self.severity,
            "case_id": self.case_id,
            "timestamp": self.timestamp,
            "description": self.description,
            "test_data_hex": self.test_data_hex,
            "response_hex": self.response_hex,
            "details": self.details,
        }


class _AnomalyOracle(Oracle):
    """Oracle that detects anomalies during fuzzing."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._tx_count = 0
        self._rx_count = 0
        self._error_count = 0
        self._last_tx_data = b""

        # Anomaly tracking
        self._anomalies: list[Anomaly] = []
        self._anomaly_counter = 0

        # Timing tracking
        self._response_times: list[float] = []
        self._last_tx_time: float = 0
        self._avg_response_time: float = 0
        self._response_time_threshold: float = float(config.get("response_time_threshold_s", 5.0))

        # Pattern tracking
        self._consecutive_timeouts = 0
        self._consecutive_errors = 0
        self._last_responses: list[bytes] = []

        self._transport_error_patterns = [
            r"connection.*reset",
            r"connection.*refused",
            r"broken.*pipe",
            r"connection.*closed",
            r"socket.*error",
            r"timeout",
            r"no.*response",
            r"device.*not.*found",
            r"permission.*denied",
        ]

        # Expected NRCs (not anomalies)
        self._expected_nrcs = set(config.get("expected_nrcs", sorted(UDS_NRC.keys())))

        # Severity thresholds
        self._consecutive_timeout_threshold = int(config.get("consecutive_timeout_threshold", 5))
        self._consecutive_error_threshold = int(config.get("consecutive_error_threshold", 3))

    def on_tx(self, *, case_id: int, msg: Message) -> None:
        self._tx_count += 1
        self._last_tx_time = time.time()
        self._last_tx_data = msg.data

    def _last_tx_hex(self) -> str:
        return self._last_tx_data.hex()

    def on_rx(self, *, case_id: int, msg: Message) -> None:
        self._rx_count += 1

        # Calculate response time
        if self._last_tx_time > 0:
            response_time = time.time() - self._last_tx_time
            self._response_times.append(response_time)

            # Update average
            if len(self._response_times) > 10:
                self._avg_response_time = sum(self._response_times[-100:]) / min(100, len(self._response_times))

            # Check for timing anomaly
            if response_time > self._response_time_threshold:
                self._add_anomaly(
                    category="timing",
                    severity="medium",
                    case_id=case_id,
                    description=f"Slow response: {response_time:.2f}s (threshold: {self._response_time_threshold}s)",
                    test_data_hex=self._last_tx_hex(),
                    response_hex=msg.data.hex(),
                    details={"response_time_s": response_time},
                )

        # Reset consecutive counters
        self._consecutive_timeouts = 0
        self._consecutive_errors = 0

        # Check for abnormal response
        self._check_abnormal_response(case_id, msg)

        # Track last responses for pattern detection
        self._last_responses.append(msg.data)
        if len(self._last_responses) > 10:
            self._last_responses.pop(0)

    def on_error(self, *, case_id: int, error: str) -> None:
        self._error_count += 1

        error_lower = error.lower()

        is_transport_failure = False
        error_pattern = "unknown"
        for pattern in self._transport_error_patterns:
            if re.search(pattern, error_lower):
                is_transport_failure = True
                error_pattern = pattern.replace(".*", " ")
                break

        if "timeout" in error_lower:
            self._consecutive_timeouts += 1
            self._consecutive_errors = 0

            if self._consecutive_timeouts >= self._consecutive_timeout_threshold:
                self._add_anomaly(
                    category="timeout_burst",
                    severity="high",
                    case_id=case_id,
                    description=f"Consecutive timeouts observed: {self._consecutive_timeouts}",
                    test_data_hex=self._last_tx_hex(),
                    details={"consecutive_timeouts": self._consecutive_timeouts},
                )
        else:
            self._consecutive_errors += 1
            self._consecutive_timeouts = 0

            if is_transport_failure:
                severity = "critical" if "reset" in error_lower or "closed" in error_lower else "high"
                self._add_anomaly(
                    category="transport_failure",
                    severity=severity,
                    case_id=case_id,
                    description=f"Transport-side failure observed: {error}",
                    test_data_hex=self._last_tx_hex(),
                    details={"error": error, "error_pattern": error_pattern},
                )
            elif self._consecutive_errors >= self._consecutive_error_threshold:
                self._add_anomaly(
                    category="error_burst",
                    severity="high",
                    case_id=case_id,
                    description=f"Consecutive runtime errors observed: {self._consecutive_errors}",
                    test_data_hex=self._last_tx_hex(),
                    details={"consecutive_errors": self._consecutive_errors, "last_error": error},
                )

    def finalize(self) -> dict[str, Any]:
        # Categorize anomalies
        by_category: dict[str, list[dict]] = {}
        by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for anomaly in self._anomalies:
            cat = anomaly.category
            if cat not in by_category:
                by_category[cat] = []
            by_category[cat].append(anomaly.to_dict())
            by_severity[anomaly.severity] = by_severity.get(anomaly.severity, 0) + 1

        # Calculate timing stats
        timing_stats = {}
        if self._response_times:
            timing_stats = {
                "avg_response_time_s": round(sum(self._response_times) / len(self._response_times), 4),
                "min_response_time_s": round(min(self._response_times), 4),
                "max_response_time_s": round(max(self._response_times), 4),
                "response_count": len(self._response_times),
            }

        return {
            "type": "anomaly",
            "classification_basis": "response_and_error_patterns",
            "tx": self._tx_count,
            "rx": self._rx_count,
            "errors": self._error_count,
            "anomalies": len(self._anomalies),
            "by_severity": by_severity,
            "by_category": {k: len(v) for k, v in by_category.items()},
            "timing": timing_stats,
            "anomaly_details": by_category,
            "anomaly_samples": [a.to_dict() for a in self._anomalies[:20]],
        }

    def get_evidence_records(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._anomalies]

    def get_finding_records(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._anomalies]

    def _add_anomaly(
        self,
        *,
        category: str,
        severity: str,
        case_id: int,
        description: str,
        test_data_hex: str = "",
        response_hex: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        """Add an anomaly to the list."""
        self._anomaly_counter += 1
        anomaly = Anomaly(
            anomaly_id=f"anomaly_{self._anomaly_counter:04d}",
            category=category,
            severity=severity,
            case_id=case_id,
            timestamp=time.time(),
            description=description,
            test_data_hex=test_data_hex,
            response_hex=response_hex,
            details=details or {},
        )
        self._anomalies.append(anomaly)

    def _check_abnormal_response(self, case_id: int, msg: Message) -> None:
        """Check for abnormal response patterns."""
        if not msg.data:
            self._add_anomaly(
                category="abnormal_response",
                severity="low",
                case_id=case_id,
                description="Empty response received",
                test_data_hex=self._last_tx_hex(),
            )
            return

        # Check for UDS negative response with unexpected NRC
        if len(msg.data) >= 3 and msg.data[0] == 0x7F:
            nrc = msg.data[2]
            if nrc not in self._expected_nrcs:
                self._add_anomaly(
                    category="abnormal_response",
                    severity="medium",
                    case_id=case_id,
                    description=f"Unexpected NRC: 0x{nrc:02x}",
                    test_data_hex=self._last_tx_hex(),
                    response_hex=msg.data.hex(),
                    details={"nrc": nrc, "nrc_hex": f"0x{nrc:02x}"},
                )

        # Check for malformed response (too short for claimed content)
        if len(msg.data) >= 1:
            first_byte = msg.data[0]
            # Positive response should have at least SID + some data
            if first_byte >= 0x40 and first_byte <= 0x7E and len(msg.data) < 2:
                self._add_anomaly(
                    category="abnormal_response",
                    severity="low",
                    case_id=case_id,
                    description="Truncated positive response",
                    test_data_hex=self._last_tx_hex(),
                    response_hex=msg.data.hex(),
                )


@register_oracle("anomaly")
def anomaly_oracle(config: dict[str, Any]) -> Oracle:
    """Create anomaly detection oracle."""
    return _AnomalyOracle(config)
