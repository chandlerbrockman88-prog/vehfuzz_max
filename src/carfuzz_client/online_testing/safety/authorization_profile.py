from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml


class AuthorizationProfileError(ValueError):
    pass


@dataclass(slots=True, frozen=True)
class SafetyConstraints:
    max_cases_per_round: int = 0
    max_rate_per_second: float = 0.0
    stop_after_consecutive_timeout: int = 0
    require_manual_confirm: bool = True


@dataclass(slots=True, frozen=True)
class ProtocolGatekeeper:
    allowed_uds_services: tuple[str, ...] = ()
    conditionally_allowed_uds_services: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    forbidden_uds_services: tuple[str, ...] = ()


@dataclass(slots=True, frozen=True)
class SomeipGatekeeper:
    allowed_services: tuple[str, ...] = ()
    allow_state_changing_methods: bool = False
    allow_events: bool = False


@dataclass(slots=True, frozen=True)
class AuthorizationProfile:
    enabled_modes: Mapping[str, bool] = field(default_factory=dict)
    target_interface: Mapping[str, Any] = field(default_factory=dict)
    allowed_ecus: tuple[str, ...] = ()
    safety_constraints: SafetyConstraints = field(default_factory=SafetyConstraints)
    protocol_gatekeeper: ProtocolGatekeeper = field(default_factory=ProtocolGatekeeper)
    allowed_dids: tuple[str, ...] = ()
    forbidden_dids: tuple[str, ...] = ()
    someip_gatekeeper: SomeipGatekeeper = field(default_factory=SomeipGatekeeper)
    allowed_mutations: tuple[str, ...] = ()
    forbidden_mutations: tuple[str, ...] = ()
    meta: Mapping[str, Any] = field(default_factory=dict)

    def mode_enabled(self, mode: str) -> bool:
        return bool(self.enabled_modes.get(mode, False))


def load_authorization_profile(path: str | Path) -> AuthorizationProfile:
    source = Path(path)
    if not source.exists():
        raise AuthorizationProfileError(f"authorization profile not found: {source}")
    with source.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle)
    if not isinstance(loaded, dict):
        raise AuthorizationProfileError("authorization profile must be a YAML mapping")
    return authorization_profile_from_mapping(loaded)


def authorization_profile_from_mapping(data: Mapping[str, Any]) -> AuthorizationProfile:
    required = (
        "enabled_modes",
        "target_interface",
        "allowed_ecus",
        "safety_constraints",
        "protocol_gatekeeper",
        "allowed_dids",
        "someip_gatekeeper",
        "allowed_mutations",
        "forbidden_mutations",
    )
    missing = [key for key in required if key not in data]
    if missing:
        raise AuthorizationProfileError(f"authorization profile missing required keys: {', '.join(missing)}")

    safety = _as_mapping(data.get("safety_constraints"), "safety_constraints")
    protocol = _as_mapping(data.get("protocol_gatekeeper"), "protocol_gatekeeper")
    someip = _as_mapping(data.get("someip_gatekeeper"), "someip_gatekeeper")

    return AuthorizationProfile(
        enabled_modes={str(key): bool(value) for key, value in _as_mapping(data["enabled_modes"], "enabled_modes").items()},
        target_interface=dict(_as_mapping(data["target_interface"], "target_interface")),
        allowed_ecus=_as_tuple(data.get("allowed_ecus")),
        safety_constraints=SafetyConstraints(
            max_cases_per_round=int(safety.get("max_cases_per_round", 0) or 0),
            max_rate_per_second=float(safety.get("max_rate_per_second", 0.0) or 0.0),
            stop_after_consecutive_timeout=int(safety.get("stop_after_consecutive_timeout", 0) or 0),
            require_manual_confirm=bool(safety.get("require_manual_confirm", True)),
        ),
        protocol_gatekeeper=ProtocolGatekeeper(
            allowed_uds_services=_normalize_tuple(protocol.get("allowed_uds_services")),
            conditionally_allowed_uds_services={
                _normalize_hex(key): dict(value or {})
                for key, value in _as_mapping(
                    protocol.get("conditionally_allowed_uds_services", {}),
                    "protocol_gatekeeper.conditionally_allowed_uds_services",
                ).items()
            },
            forbidden_uds_services=_normalize_tuple(protocol.get("forbidden_uds_services")),
        ),
        allowed_dids=_normalize_tuple(data.get("allowed_dids")),
        forbidden_dids=_normalize_tuple(data.get("forbidden_dids", ())),
        someip_gatekeeper=SomeipGatekeeper(
            allowed_services=_normalize_tuple(someip.get("allowed_services")),
            allow_state_changing_methods=bool(someip.get("allow_state_changing_methods", False)),
            allow_events=bool(someip.get("allow_events", False)),
        ),
        allowed_mutations=tuple(str(item) for item in _as_tuple(data.get("allowed_mutations"))),
        forbidden_mutations=tuple(str(item) for item in _as_tuple(data.get("forbidden_mutations"))),
        meta=dict(_as_mapping(data.get("meta", {}), "meta")),
    )


def _as_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise AuthorizationProfileError(f"{field_name} must be a mapping")
    return value


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list | tuple):
        raise AuthorizationProfileError("list field must be a list")
    return tuple(str(item) for item in value)


def _normalize_tuple(value: Any) -> tuple[str, ...]:
    return tuple(_normalize_hex(item) for item in _as_tuple(value))


def _normalize_hex(value: Any) -> str:
    text = str(value).strip()
    if not text:
        return ""
    if text.lower().startswith("0x"):
        return "0x" + text[2:].upper()
    return "0x" + text.upper()
