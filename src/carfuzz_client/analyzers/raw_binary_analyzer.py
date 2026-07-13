from __future__ import annotations

from typing import Iterable

from carfuzz_client.importers.schema import BenchRecord


def count_unknown_raw_records(records: Iterable[BenchRecord]) -> int:
    total = 0
    for record in records:
        if record.protocol.upper() == "UNKNOWN" or record.parse_level == "unknown_raw":
            total += 1
    return total

