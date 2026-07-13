from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable, Mapping

from carfuzz_client.importers.schema import BenchRecord

from .mutation_catalog import MUTATION_CATALOG, MUTATION_TYPES, mutate_payload

CANDIDATE_TESTCASE_NOTICE = (
    "These are candidate testcases for offline preparation, not execution results."
)
EXECUTION_STATUS_NOT_EXECUTED = "not_executed"


@dataclass(slots=True, frozen=True)
class CandidateTestCase:
    case_id: str
    protocol: str
    base_seed_id: str
    frame_id: str
    original_payload_hex: str
    mutated_payload_hex: str
    mutation_type: str
    risk_level: str
    reason: str
    execution_status: str = EXECUTION_STATUS_NOT_EXECUTED

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(slots=True, frozen=True)
class _SeedSource:
    base_seed_id: str
    protocol: str
    frame_id: str
    payload_hex: str


def generate_candidate_testcases(
    items: Iterable[BenchRecord | Mapping[str, Any]],
    *,
    mutation_types: Iterable[str] = MUTATION_TYPES,
) -> list[CandidateTestCase]:
    cases: list[CandidateTestCase] = []
    case_counter = 1

    for source in _iter_seed_sources(items):
        for mutation_type in mutation_types:
            definition = MUTATION_CATALOG[mutation_type]
            mutated_payload = mutate_payload(
                source.payload_hex,
                mutation_type,
                protocol=source.protocol,
            )
            cases.append(
                CandidateTestCase(
                    case_id=f"candidate_{case_counter:06d}",
                    protocol=source.protocol,
                    base_seed_id=source.base_seed_id,
                    frame_id=source.frame_id,
                    original_payload_hex=source.payload_hex,
                    mutated_payload_hex=mutated_payload,
                    mutation_type=definition.mutation_type,
                    risk_level=definition.risk_level,
                    reason=definition.reason,
                )
            )
            case_counter += 1

    return cases


def candidate_testcases_to_dicts(cases: Iterable[CandidateTestCase]) -> list[dict[str, str]]:
    return [case.to_dict() for case in cases]


def _iter_seed_sources(items: Iterable[BenchRecord | Mapping[str, Any]]) -> Iterable[_SeedSource]:
    for index, item in enumerate(items, start=1):
        if isinstance(item, BenchRecord):
            if item.record_type.lower() != "data":
                continue
            payload = _first_hex(item.payload_hex, item.raw_bytes_hex, item.data_hex)
            if not payload:
                continue
            yield _SeedSource(
                base_seed_id=item.row_id or f"record_{index:06d}",
                protocol=item.protocol.upper() if item.protocol else "UNKNOWN",
                frame_id=item.frame_id,
                payload_hex=payload,
            )
            continue

        payload = _first_hex(
            str(item.get("payload_hex", "")),
            str(item.get("original_payload_hex", "")),
        )
        if not payload:
            continue
        yield _SeedSource(
            base_seed_id=str(
                item.get("seed_id")
                or item.get("base_seed_id")
                or item.get("row_id")
                or f"seed_{index:06d}"
            ),
            protocol=str(item.get("protocol") or "UNKNOWN").upper(),
            frame_id=str(item.get("frame_id") or ""),
            payload_hex=payload,
        )


def _first_hex(*values: str) -> str:
    for value in values:
        cleaned = _clean_hex(value)
        if cleaned:
            return cleaned
    return ""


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
    if not cleaned or len(cleaned) % 2 != 0:
        return ""
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return ""
    return cleaned

