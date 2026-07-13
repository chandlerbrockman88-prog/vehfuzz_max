"""Transport/runtime error-pattern classifier with crash-oriented grouping.

Features:
- Automatic crash signature generation
- Deduplication based on crash characteristics
- Severity classification
- Root cause hints
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any

from vehfuzz.core.plugins import Message, Oracle, register_oracle


@dataclass
class CrashSignature:
    """Unique crash signature for deduplication."""
    signature_id: str
    category: str
    severity: str
    first_seen: float
    last_seen: float
    count: int
    description: str
    sample_case_id: int
    sample_test_data: str
    sample_response: str
    root_cause_hint: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "signature_id": self.signature_id,
            "category": self.category,
            "severity": self.severity,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "count": self.count,
            "description": self.description,
            "sample_case_id": self.sample_case_id,
            "sample_test_data": self.sample_test_data,
            "sample_response": self.sample_response,
            "root_cause_hint": self.root_cause_hint,
            "details": self.details,
        }


# Crash categories and their characteristics
CRASH_CATEGORIES = {
    "connection_reset": {
        "patterns": [r"connection.*reset", r"econnreset"],
        "severity": "critical",
        "hint": "Connection reset observed during exchange",
    },
    "connection_refused": {
        "patterns": [r"connection.*refused", r"econnrefused"],
        "severity": "critical",
        "hint": "Service refused connection",
    },
    "broken_pipe": {
        "patterns": [r"broken.*pipe", r"epipe"],
        "severity": "high",
        "hint": "Connection closed during write",
    },
    "timeout": {
        "patterns": [r"timeout", r"timed.*out", r"etimedout"],
        "severity": "medium",
        "hint": "Response timeout observed",
    },
    "protocol_error": {
        "patterns": [r"protocol.*error", r"invalid.*response", r"malformed"],
        "severity": "medium",
        "hint": "Invalid protocol response observed",
    },
    "memory_error": {
        "patterns": [r"out.*of.*memory", r"memory.*allocation", r"enomem"],
        "severity": "critical",
        "hint": "Out-of-memory condition observed",
    },
    "buffer_overflow": {
        "patterns": [r"buffer.*overflow", r"stack.*smash", r"heap.*corrupt"],
        "severity": "critical",
        "hint": "Memory corruption pattern observed",
    },
    "segfault": {
        "patterns": [r"segmentation.*fault", r"sigsegv", r"access.*violation"],
        "severity": "critical",
        "hint": "Segmentation fault pattern observed",
    },
    "assertion": {
        "patterns": [r"assertion.*fail", r"assert", r"abort"],
        "severity": "high",
        "hint": "Assertion failure pattern observed",
    },
    "unknown": {
        "patterns": [],
        "severity": "medium",
        "hint": "Unknown error type",
    },
}

# UDS NRC severity classification
class _CrashClassifierOracle(Oracle):
    """Oracle that classifies transport/runtime error patterns and deduplicates signatures."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._tx_count = 0
        self._rx_count = 0
        self._error_count = 0

        # Crash signatures (deduplicated)
        self._signatures: dict[str, CrashSignature] = {}

        # All crashes (for statistics)
        self._total_crashes = 0

        # Last TX for correlation
        self._last_tx_data: bytes = b""
        self._last_case_id: int = 0

        # NRC tracking
        self._nrc_crashes: dict[int, int] = {}

    def on_tx(self, *, case_id: int, msg: Message) -> None:
        self._tx_count += 1
        self._last_tx_data = msg.data
        self._last_case_id = case_id

    def on_rx(self, *, case_id: int, msg: Message) -> None:
        self._rx_count += 1

        if msg.data and len(msg.data) >= 3 and msg.data[0] == 0x7F:
            nrc = msg.data[2]
            self._nrc_crashes[nrc] = self._nrc_crashes.get(nrc, 0) + 1

    def on_error(self, *, case_id: int, error: str) -> None:
        self._error_count += 1

        # Classify the error
        category, severity, hint = self._classify_error(error)

        self._record_crash(
            category=category,
            severity=severity,
            case_id=case_id,
            error=error,
            response=None,
            hint=hint,
        )

    def finalize(self) -> dict[str, Any]:
        # Sort signatures by severity and count
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        sorted_sigs = sorted(
            self._signatures.values(),
            key=lambda s: (severity_order.get(s.severity, 4), -s.count)
        )

        # Summary by severity
        by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for sig in sorted_sigs:
            by_severity[sig.severity] = by_severity.get(sig.severity, 0) + 1

        # Summary by category
        by_category: dict[str, int] = {}
        for sig in sorted_sigs:
            by_category[sig.category] = by_category.get(sig.category, 0) + 1

        return {
            "type": "crash_classifier",
            "classification_basis": "error_text_patterns",
            "tx": self._tx_count,
            "rx": self._rx_count,
            "errors": self._error_count,
            "anomalies": self._total_crashes,
            "total_crashes": self._total_crashes,
            "unique_crashes": len(self._signatures),
            "deduplication_ratio": round(
                (1 - len(self._signatures) / max(1, self._total_crashes)) * 100, 2
            ) if self._total_crashes > 0 else 0,
            "by_severity": by_severity,
            "by_category": by_category,
            "nrc_distribution": {f"0x{k:02x}": v for k, v in sorted(self._nrc_crashes.items())},
            "signatures": [s.to_dict() for s in sorted_sigs],
            "top_crashes": [s.to_dict() for s in sorted_sigs[:10]],
            "anomaly_samples": [
                {
                    "anomaly_id": sig.signature_id,
                    "category": sig.category,
                    "severity": sig.severity,
                    "case_id": sig.sample_case_id,
                    "description": sig.description,
                    "root_cause_hint": sig.root_cause_hint,
                    "count": sig.count,
                    "sample_test_data": sig.sample_test_data,
                    "sample_response": sig.sample_response,
                }
                for sig in sorted_sigs[:20]
            ],
        }

    def get_evidence_records(self) -> list[dict[str, Any]]:
        return [
            {
                "anomaly_id": sig.signature_id,
                "category": sig.category,
                "severity": sig.severity,
                "case_id": sig.sample_case_id,
                "description": sig.description,
                "root_cause_hint": sig.root_cause_hint,
                "sample_test_data": sig.sample_test_data,
                "sample_response": sig.sample_response,
                "details": dict(sig.details),
                "count": sig.count,
            }
            for sig in self._signatures.values()
        ]

    def get_finding_records(self) -> list[dict[str, Any]]:
        return self.get_evidence_records()

    def _classify_error(self, error: str) -> tuple[str, str, str]:
        """Classify error into category, severity, and hint."""
        error_lower = error.lower()

        for category, info in CRASH_CATEGORIES.items():
            for pattern in info["patterns"]:
                if re.search(pattern, error_lower):
                    return category, info["severity"], info["hint"]

        return "unknown", "medium", "Unknown error type - manual analysis required"

    def _record_crash(
        self,
        *,
        category: str,
        severity: str,
        case_id: int,
        error: str,
        response: bytes | None,
        hint: str,
    ) -> None:
        """Record a crash, deduplicating by signature."""
        self._total_crashes += 1

        # Generate signature
        sig_id = self._generate_signature(category, error, response)

        now = time.time()

        if sig_id in self._signatures:
            # Update existing signature
            sig = self._signatures[sig_id]
            sig.count += 1
            sig.last_seen = now
        else:
            # Create new signature
            self._signatures[sig_id] = CrashSignature(
                signature_id=sig_id,
                category=category,
                severity=severity,
                first_seen=now,
                last_seen=now,
                count=1,
                description=error,
                sample_case_id=case_id,
                sample_test_data=self._last_tx_data.hex() if self._last_tx_data else "",
                sample_response=response.hex() if response else "",
                root_cause_hint=hint,
            )

    def _generate_signature(
        self,
        category: str,
        error: str,
        response: bytes | None,
    ) -> str:
        """Generate unique signature for crash deduplication."""
        # Normalize error message
        normalized = error.lower()
        # Remove variable parts
        normalized = re.sub(r"0x[0-9a-f]+", "0xXXXX", normalized)
        normalized = re.sub(r"\d+\.\d+\.\d+\.\d+", "X.X.X.X", normalized)
        normalized = re.sub(r":\d+", ":PORT", normalized)
        normalized = re.sub(r"\d+", "N", normalized)

        # Build signature components
        parts = [category, normalized[:100]]

        if response:
            # Include response pattern
            if len(response) >= 3 and response[0] == 0x7F:
                parts.append(f"nrc:{response[2]:02x}")
            else:
                parts.append(f"resp:{response[0]:02x}")

        # Generate hash
        key = "|".join(parts)
        return hashlib.sha256(key.encode()).hexdigest()[:12]


@register_oracle("crash_classifier")
def crash_classifier_oracle(config: dict[str, Any]) -> Oracle:
    """Create crash classifier oracle."""
    return _CrashClassifierOracle(config)
