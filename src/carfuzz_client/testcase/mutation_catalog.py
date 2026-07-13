from __future__ import annotations

from dataclasses import dataclass


MUTATION_REPLAY_SEED = "replay_seed"
MUTATION_LENGTH = "length_mutation"
MUTATION_BOUNDARY = "boundary_mutation"
MUTATION_DID = "did_mutation"
MUTATION_SERVICE = "service_mutation"
MUTATION_NEGATIVE = "negative_payload"
MUTATION_REPEATED = "repeated_request"

MUTATION_TYPES: tuple[str, ...] = (
    MUTATION_REPLAY_SEED,
    MUTATION_LENGTH,
    MUTATION_BOUNDARY,
    MUTATION_DID,
    MUTATION_SERVICE,
    MUTATION_NEGATIVE,
    MUTATION_REPEATED,
)


@dataclass(slots=True, frozen=True)
class MutationDefinition:
    mutation_type: str
    risk_level: str
    reason: str


MUTATION_CATALOG: dict[str, MutationDefinition] = {
    MUTATION_REPLAY_SEED: MutationDefinition(
        mutation_type=MUTATION_REPLAY_SEED,
        risk_level="low",
        reason="Replay the original seed as a baseline candidate; not executed in v0.1.",
    ),
    MUTATION_LENGTH: MutationDefinition(
        mutation_type=MUTATION_LENGTH,
        risk_level="medium",
        reason="Create a length variation candidate for offline review.",
    ),
    MUTATION_BOUNDARY: MutationDefinition(
        mutation_type=MUTATION_BOUNDARY,
        risk_level="medium",
        reason="Place a boundary byte value in the payload for offline review.",
    ),
    MUTATION_DID: MutationDefinition(
        mutation_type=MUTATION_DID,
        risk_level="medium",
        reason="Vary a diagnostic identifier-style field for offline review.",
    ),
    MUTATION_SERVICE: MutationDefinition(
        mutation_type=MUTATION_SERVICE,
        risk_level="medium",
        reason="Vary a service or method selector byte for offline review.",
    ),
    MUTATION_NEGATIVE: MutationDefinition(
        mutation_type=MUTATION_NEGATIVE,
        risk_level="medium",
        reason="Build a negative-response-shaped payload candidate for offline review.",
    ),
    MUTATION_REPEATED: MutationDefinition(
        mutation_type=MUTATION_REPEATED,
        risk_level="low",
        reason="Duplicate the request payload as a repeated-request candidate.",
    ),
}


def mutate_payload(payload_hex: str, mutation_type: str, *, protocol: str = "UNKNOWN") -> str:
    payload = _clean_hex(payload_hex)
    if mutation_type == MUTATION_REPLAY_SEED:
        return payload
    if mutation_type == MUTATION_LENGTH:
        return _length_mutation(payload)
    if mutation_type == MUTATION_BOUNDARY:
        return _boundary_mutation(payload)
    if mutation_type == MUTATION_DID:
        return _did_mutation(payload, protocol=protocol)
    if mutation_type == MUTATION_SERVICE:
        return _service_mutation(payload)
    if mutation_type == MUTATION_NEGATIVE:
        return _negative_payload(payload, protocol=protocol)
    if mutation_type == MUTATION_REPEATED:
        return payload + payload
    raise ValueError(f"unsupported mutation_type: {mutation_type}")


def _length_mutation(payload: str) -> str:
    if len(payload) >= 4:
        return payload[:-2]
    return payload + "00"


def _boundary_mutation(payload: str) -> str:
    if not payload:
        return "FF"
    return "FF" + payload[2:]


def _did_mutation(payload: str, *, protocol: str) -> str:
    if protocol.upper() == "UDS":
        if len(payload) >= 6:
            return payload[:2] + "FFFF" + payload[6:]
        if len(payload) >= 2:
            return payload[:2] + "FFFF"
    return payload + "FFFF"


def _service_mutation(payload: str) -> str:
    if not payload:
        return "3E"
    replacement = "3E" if payload[:2].upper() != "3E" else "22"
    return replacement + payload[2:]


def _negative_payload(payload: str, *, protocol: str) -> str:
    service_byte = payload[:2] if len(payload) >= 2 else "00"
    if protocol.upper() == "UDS":
        return f"7F{service_byte}13"
    return f"7F13{service_byte}"


def _clean_hex(value: str) -> str:
    cleaned = (
        str(value or "")
        .strip()
        .replace("0x", "")
        .replace("0X", "")
        .replace(" ", "")
        .replace(":", "")
        .replace("-", "")
        .upper()
    )
    if len(cleaned) % 2 != 0:
        cleaned = f"0{cleaned}"
    return cleaned

