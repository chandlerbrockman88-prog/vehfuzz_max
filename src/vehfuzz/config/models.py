"""Data models for VehFuzz black-box testing.

Redesigned for black-box testing scenarios where:
- No access to target internal state
- No ability to enforce safety boundaries
- No control over target recovery behavior
- Only observable: request-response pairs, timing, external behavior
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any


# ============================================================================
# Enumerations
# ============================================================================

class TargetType(str, Enum):
    """Type of test target."""
    ECU = "ecu"
    GATEWAY = "gateway"
    DOMAIN_CONTROLLER = "domain_controller"
    SERVICE = "service"
    NETWORK_NODE = "network_node"
    UNKNOWN = "unknown"


class FindingSeverity(str, Enum):
    """Severity level for findings."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EvidenceSeverity(str, Enum):
    """Severity level for evidence."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ============================================================================
# Core Data Models
# ============================================================================

@dataclass(frozen=True)
class TestTarget:
    """Test target configuration for external-observation runs.

    Keeps the stable target identity used by the runtime path:
    - target_id
    - name
    - target_type
    """
    target_id: str
    name: str
    target_type: str  # TargetType enum value

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)


@dataclass
class TestCase:
    """Single test case execution record (black-box version).

    Records observable information from a single test execution:
    - Request sent to target
    - Response received from target
    - Timing information
    - State transitions (protocol state, not internal state)
    - Anomaly detection results
    """
    case_id: str
    timestamp: float

    # Request
    request_data: bytes
    request_protocol: str

    # Response
    response_data: bytes | None
    response_time_ms: float
    response_type: str  # "positive", "negative", "timeout", "error", "crash"

    # State (protocol state, not internal state)
    state_before: str | None
    state_after: str | None

    # Anomaly detection
    anomaly_detected: bool
    anomaly_score: float
    anomaly_type: str | None = None

    # Metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)


@dataclass(frozen=True)
class Finding:
    """Test finding built from externally observed behavior.

    Represents a potential security issue or protocol abnormality recorded
    from the request, response, timing, and execution context.
    """
    finding_id: str
    severity: str  # FindingSeverity enum value
    title: str
    description: str

    # Trigger condition
    trigger_case_id: str
    trigger_request: bytes
    trigger_response: bytes | None

    # Classification
    category: str  # "crash", "dos", "info_disclosure", "logic_error", "anomaly"

    # Metadata
    timestamp: float = field(default_factory=lambda: datetime.now(timezone.utc).timestamp())
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)


@dataclass(frozen=True)
class Evidence:
    """Evidence record for observed abnormal behavior.

    Stores runtime evidence that can be reproduced from the external test path.
    """
    evidence_id: str
    timestamp: float
    evidence_type: str  # "response_anomaly", "timing_anomaly", "state_violation", "crash"
    description: str
    data: bytes

    # Metadata
    severity: str = "medium"  # EvidenceSeverity enum value
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)


# ============================================================================
# Builder Functions
# ============================================================================

def build_test_target(
    *,
    target_cfg: dict[str, Any],
    campaign_cfg: dict[str, Any] | None = None,
) -> TestTarget:
    """Build TestTarget from configuration dict.

    Only extracts target_id, name, and target_type.
    Other fields (adapter, protocols, addresses) are read directly by the runtime path.
    """
    campaign_cfg = campaign_cfg or {}

    target_type = str(
        target_cfg.get("type") or target_cfg.get("target_type") or TargetType.UNKNOWN.value
    ).strip().lower()

    if target_type not in {member.value for member in TargetType}:
        target_type = TargetType.UNKNOWN.value

    target_id = str(target_cfg.get("target_id") or target_cfg.get("name") or "target").strip()
    name = str(target_cfg.get("name") or target_id).strip()

    return TestTarget(
        target_id=target_id,
        name=name,
        target_type=target_type,
    )

# ============================================================================
# Utility Functions
# ============================================================================

def _serialize(value: Any) -> Any:
    """Serialize dataclass to dict recursively."""
    if is_dataclass(value):
        return {key: _serialize(item) for key, item in asdict(value).items()}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, list):
        return [_serialize(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _serialize(item) for key, item in value.items()}
    return value
