from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from carfuzz_client.importers.schema import BenchRecord
from carfuzz_client.seed_pipeline.csv_to_trace import bench_records_to_trace_rows
from fuzz_seed_gen.cli import _run_pipeline
from fuzz_seed_gen.config import PipelineConfig


@dataclass(slots=True)
class SeedGenerationResult:
    package_dir: Path
    trace_path: Path
    warnings: list[str] = field(default_factory=list)
    skipped_row_ids: list[str] = field(default_factory=list)
    seeds_dir: Path | None = None
    templates_dir: Path | None = None
    interactions_path: Path | None = None
    message_catalog_path: Path | None = None


def generate_seed_package(
    records: Iterable[BenchRecord],
    *,
    out_dir: str | Path,
    sample_id: str = "carfuzz_client_sample",
    config: PipelineConfig | None = None,
) -> SeedGenerationResult:
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    conversion = bench_records_to_trace_rows(records)
    if not conversion.rows:
        raise ValueError(
            "no convertible records for fuzz_seed_gen; "
            f"warnings={conversion.warnings}"
        )

    trace_path = output_dir / "trace" / f"{sample_id}.jsonl"
    _write_trace_jsonl(trace_path, conversion.rows)

    package_dir = _run_pipeline(
        input_path=trace_path,
        sample_id=sample_id,
        out_dir=output_dir,
        config=config or PipelineConfig(),
    )

    return SeedGenerationResult(
        package_dir=package_dir,
        trace_path=trace_path,
        warnings=conversion.warnings,
        skipped_row_ids=conversion.skipped_row_ids,
        seeds_dir=package_dir / "seeds",
        templates_dir=package_dir / "templates",
        interactions_path=package_dir / "interactions" / "interaction_map.json",
        message_catalog_path=package_dir / "message_catalog.csv",
    )


def _write_trace_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def read_seed_index(package_dir: str | Path) -> list[dict[str, str]]:
    index_path = Path(package_dir) / "seeds" / "seed_index.csv"
    with index_path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))

