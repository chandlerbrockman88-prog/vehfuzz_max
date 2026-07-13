from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from carfuzz_client.importers.schema import BenchRecord

from .doip_analyzer import analyze_doip_records
from .raw_binary_analyzer import count_unknown_raw_records
from .someip_analyzer import analyze_someip_records
from .uds_analyzer import analyze_uds_records


@dataclass(slots=True)
class ProtocolStats:
    total_records: int = 0
    protocol_counts: dict[str, int] = field(default_factory=dict)
    transport_counts: dict[str, int] = field(default_factory=dict)
    parse_level_counts: dict[str, int] = field(default_factory=dict)
    direction_counts: dict[str, int] = field(default_factory=dict)
    can_id_counts: dict[str, int] = field(default_factory=dict)
    payload_length_distribution: dict[int, int] = field(default_factory=dict)
    uds_service_counts: dict[str, int] = field(default_factory=dict)
    uds_did_counts: dict[str, int] = field(default_factory=dict)
    uds_nrc_counts: dict[str, int] = field(default_factory=dict)
    doip_source_addr_counts: dict[str, int] = field(default_factory=dict)
    doip_target_addr_counts: dict[str, int] = field(default_factory=dict)
    someip_service_counts: dict[str, int] = field(default_factory=dict)
    someip_method_counts: dict[str, int] = field(default_factory=dict)
    unknown_raw_count: int = 0
    high_value_entries: list[dict[str, str]] = field(default_factory=list)


def analyze_protocol_stats(records: Iterable[BenchRecord]) -> ProtocolStats:
    data_records = [record for record in records if record.record_type.lower() == "data"]

    protocol_counts: Counter[str] = Counter()
    transport_counts: Counter[str] = Counter()
    parse_level_counts: Counter[str] = Counter()
    direction_counts: Counter[str] = Counter()
    can_id_counts: Counter[str] = Counter()
    payload_lengths: Counter[int] = Counter()

    for record in data_records:
        protocol = record.protocol.upper()
        protocol_counts[protocol] += 1
        transport_counts[record.transport] += 1
        parse_level_counts[record.parse_level] += 1
        direction_counts[record.direction] += 1

        if protocol == "CAN" and record.frame_id:
            can_id_counts[record.frame_id] += 1

        payload_lengths[_payload_length(record)] += 1

    uds = analyze_uds_records(data_records)
    doip = analyze_doip_records(data_records)
    someip = analyze_someip_records(data_records)

    high_value_entries: list[dict[str, str]] = []
    high_value_entries.extend(uds["high_value_entries"])
    high_value_entries.extend(doip["high_value_entries"])
    high_value_entries.extend(someip["high_value_entries"])

    return ProtocolStats(
        total_records=len(data_records),
        protocol_counts=dict(protocol_counts),
        transport_counts=dict(transport_counts),
        parse_level_counts=dict(parse_level_counts),
        direction_counts=dict(direction_counts),
        can_id_counts=dict(can_id_counts),
        payload_length_distribution=dict(payload_lengths),
        uds_service_counts=uds["uds_service_counts"],
        uds_did_counts=uds["uds_did_counts"],
        uds_nrc_counts=uds["uds_nrc_counts"],
        doip_source_addr_counts=doip["doip_source_addr_counts"],
        doip_target_addr_counts=doip["doip_target_addr_counts"],
        someip_service_counts=someip["someip_service_counts"],
        someip_method_counts=someip["someip_method_counts"],
        unknown_raw_count=count_unknown_raw_records(data_records),
        high_value_entries=high_value_entries,
    )


def _payload_length(record: BenchRecord) -> int:
    try:
        return max(0, int(record.payload_len))
    except ValueError:
        pass

    cleaned = (
        str(record.payload_hex or "")
        .replace("0x", "")
        .replace("0X", "")
        .replace(" ", "")
        .replace(":", "")
        .replace("-", "")
    )
    if cleaned and len(cleaned) % 2 == 0:
        return len(cleaned) // 2
    return 0

