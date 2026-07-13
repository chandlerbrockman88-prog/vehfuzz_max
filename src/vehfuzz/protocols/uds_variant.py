from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


DEFAULT_PRIVILEGED_SESSIONS: tuple[int, ...] = ()


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _normalized_subfunction(value: Any) -> int | None:
    parsed = _as_int(value)
    if parsed is None:
        return None
    return parsed & 0x7F


def _parse_security_pairs(config: Mapping[str, Any]) -> dict[int, int]:
    parsed: dict[int, int] = {}
    raw_pairs = config.get("security_pairs")
    if isinstance(raw_pairs, Mapping):
        for raw_seed, raw_key in raw_pairs.items():
            seed = _normalized_subfunction(raw_seed)
            key = _normalized_subfunction(raw_key)
            if seed is None or key is None:
                continue
            parsed[seed] = key
    elif isinstance(raw_pairs, list):
        for item in raw_pairs:
            if isinstance(item, Mapping):
                seed = _normalized_subfunction(item.get("seed_subfunction"))
                key = _normalized_subfunction(item.get("key_subfunction"))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                seed = _normalized_subfunction(item[0])
                key = _normalized_subfunction(item[1])
            else:
                continue
            if seed is None or key is None:
                continue
            parsed[seed] = key

    return parsed


def _parse_privileged_sessions(config: Mapping[str, Any]) -> tuple[int, ...]:
    raw = config.get("privileged_sessions")
    if not isinstance(raw, list):
        return DEFAULT_PRIVILEGED_SESSIONS
    values: list[int] = []
    seen: set[int] = set()
    for item in raw:
        session = _as_int(item)
        if session is None:
            continue
        normalized = session & 0x7F
        if normalized in seen:
            continue
        seen.add(normalized)
        values.append(normalized)
    return tuple(values)


@dataclass(frozen=True)
class UdsVariant:
    security_pairs: dict[int, int]
    privileged_sessions: tuple[int, ...]

    def is_privileged_session(self, session_type: int | None) -> bool:
        if session_type is None:
            return False
        return (int(session_type) & 0x7F) in set(self.privileged_sessions)

    def seed_subfunction(self, subfunction: int | None) -> int | None:
        normalized = _normalized_subfunction(subfunction)
        if normalized is None or normalized <= 0:
            return None
        if normalized in self.security_pairs:
            return normalized
        for seed_subfunction, key_subfunction in self.security_pairs.items():
            if key_subfunction == normalized:
                return seed_subfunction
        return None

    def key_subfunction(self, seed_subfunction: int | None) -> int | None:
        normalized = self.seed_subfunction(seed_subfunction)
        if normalized is None:
            return None
        key_subfunction = self.security_pairs.get(normalized)
        if key_subfunction is not None:
            return key_subfunction
        return None

    def is_security_seed(self, subfunction: int | None) -> bool:
        normalized = _normalized_subfunction(subfunction)
        return normalized in self.security_pairs if normalized is not None else False

    def is_security_key(self, subfunction: int | None) -> bool:
        normalized = _normalized_subfunction(subfunction)
        return normalized in set(self.security_pairs.values()) if normalized is not None else False

    def to_summary(self) -> dict[str, Any]:
        return {
            "security_pairs": {str(seed): int(key) for seed, key in sorted(self.security_pairs.items())},
            "privileged_sessions": [int(item) for item in self.privileged_sessions],
        }


def build_uds_variant(config: Mapping[str, Any] | None = None) -> UdsVariant:
    source = _as_mapping(config)
    variant_cfg = _as_mapping(source.get("uds_variant"))
    cfg = variant_cfg or source
    security_pairs = _parse_security_pairs(cfg)
    privileged_sessions = _parse_privileged_sessions(cfg)
    return UdsVariant(
        security_pairs=security_pairs,
        privileged_sessions=privileged_sessions,
    )
