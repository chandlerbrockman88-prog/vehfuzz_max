from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from .config import SeedStrategy
from .models import NormalizedRecord


def _group_by_class(
    records: list[NormalizedRecord],
    record_to_class: dict[str, str],
) -> dict[str, list[NormalizedRecord]]:
    grouped: dict[str, list[NormalizedRecord]] = defaultdict(list)
    for record in records:
        grouped[record_to_class[record.record_id]].append(record)
    return dict(grouped)


def _group_hex(payload_hex: str) -> str:
    return " ".join(
        payload_hex[index : index + 2]
        for index in range(0, len(payload_hex), 2)
    )


def _ascii_preview(payload_hex: str) -> str:
    chars: list[str] = []
    for value in bytes.fromhex(payload_hex):
        chars.append(chr(value) if 32 <= value <= 126 else ".")
    return "".join(chars)


def _build_seed_preview_text(
    seed: dict[str, Any],
    preview_context: dict[str, Any],
) -> str:
    lines = [
        "Seed Preview",
        "",
        f"seed_id: {seed['seed_id']}",
        f"file_name: {seed['file_name']}",
        f"message_class_id: {seed['message_class_id']}",
        f"protocol: {preview_context.get('protocol', 'unknown')}",
        f"transport: {preview_context.get('transport', 'unknown')}",
        f"channel: {preview_context.get('channel', 'unknown')}",
        f"direction: {preview_context.get('direction', 'unknown')}",
        f"selector: {preview_context.get('selector', 'unknown')}",
        f"record_id: {seed['record_id']}",
        f"source_sample_id: {seed['source_sample_id']}",
        f"length: {seed['length']}",
        f"grade: {seed['grade']}",
        f"representativeness: {seed['representativeness']}",
        f"reachability: {seed['reachability']}",
        f"payload_hex: {seed['payload_hex']}",
        f"payload_hex_grouped: {_group_hex(seed['payload_hex'])}",
        f"ascii_preview: {_ascii_preview(seed['payload_hex'])}",
    ]

    for key in ("frame_id", "service_hint", "conversation_id", "note"):
        value = preview_context.get(key)
        if value:
            lines.append(f"{key}: {value}")

    lines.extend(
        [
            "",
            "notes:",
            "- .bin stores the exact payload bytes for replay or mutation.",
            "- ascii_preview renders non-printable bytes as '.'.",
        ]
    )
    return "\n".join(lines) + "\n"


def _build_seed_preview_index(seed_index: list[dict[str, Any]]) -> str:
    lines = [
        "# Seed Preview Index",
        "",
        "Each `.bin` file stores raw payload bytes. The matching `.txt` file",
        "provides a human-readable preview for quick inspection in the IDE.",
        "",
    ]
    current_class_id = ""
    for item in seed_index:
        class_id = item["message_class_id"]
        if class_id != current_class_id:
            if current_class_id:
                lines.append("")
            lines.append(f"## {class_id}")
            lines.append("")
            current_class_id = class_id
        lines.extend(
            [
                f"### {item['seed_id']}",
                "",
                f"- Binary: `{item['file_name']}`",
                f"- Preview: `{item['preview_file']}`",
                f"- Length: `{item['length']}` bytes",
                f"- Payload: `{_group_hex(item['payload_hex'])}`",
                f"- ASCII: `{_ascii_preview(item['payload_hex'])}`",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def build_seed_plan(
    records: list[NormalizedRecord],
    record_to_class: dict[str, str],
    strategy: SeedStrategy = "representative",
    max_seeds_per_class: int = 3,
) -> dict[str, list[dict[str, Any]]]:
    grouped = _group_by_class(records, record_to_class)
    plan: dict[str, list[dict[str, Any]]] = {}

    for class_id, items in grouped.items():
        ordered = sorted(items, key=lambda item: (item.length, item.timestamp))
        unique_by_payload: dict[str, NormalizedRecord] = {}
        for item in ordered:
            unique_by_payload.setdefault(item.payload_hex, item)
        unique_items = list(unique_by_payload.values())

        selected = _select_seed_records(
            unique_items=unique_items,
            strategy=strategy,
            max_seeds_per_class=max_seeds_per_class,
        )

        seen: set[str] = set()
        seeds: list[dict[str, Any]] = []
        for index, item in enumerate(selected, start=1):
            if item.record_id in seen:
                continue
            seen.add(item.record_id)
            seeds.append(
                {
                    "seed_id": f"{class_id}_seed_{index:02d}",
                    "message_class_id": class_id,
                    "record_id": item.record_id,
                    "payload_hex": item.payload_hex,
                    "length": item.length,
                    "source_sample_id": item.sample_id,
                    "grade": "high" if index == 1 else "medium",
                    "representativeness": "high" if index == 1 else "medium",
                    "reachability": "medium",
                }
            )
        plan[class_id] = seeds

    return plan


def _select_seed_records(
    unique_items: list[NormalizedRecord],
    strategy: SeedStrategy,
    max_seeds_per_class: int,
) -> list[NormalizedRecord]:
    if not unique_items:
        return []

    if strategy == "all_unique":
        return unique_items[:max_seeds_per_class]

    if strategy == "first_n_unique":
        return unique_items[:max_seeds_per_class]

    selected: list[NormalizedRecord] = []
    candidate_indexes = [0, len(unique_items) - 1, len(unique_items) // 2]
    for index in candidate_indexes:
        item = unique_items[index]
        if item not in selected:
            selected.append(item)
        if len(selected) >= max_seeds_per_class:
            return selected

    for item in unique_items:
        if item in selected:
            continue
        selected.append(item)
        if len(selected) >= max_seeds_per_class:
            break

    return selected


def write_seed_files(
    seed_plan: dict[str, list[dict[str, Any]]],
    seed_dir: Path,
    preview_context_by_seed_id: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    seed_dir.mkdir(parents=True, exist_ok=True)
    seed_index: list[dict[str, Any]] = []
    preview_context_by_seed_id = preview_context_by_seed_id or {}

    for class_id in sorted(seed_plan):
        for seed in seed_plan[class_id]:
            file_name = f"{seed['seed_id']}.bin"
            path = seed_dir / file_name
            path.write_bytes(bytes.fromhex(seed["payload_hex"]))
            index_entry = dict(seed)
            index_entry["file_name"] = file_name
            preview_file = f"{seed['seed_id']}.txt"
            index_entry["preview_file"] = preview_file
            preview_context = preview_context_by_seed_id.get(seed["seed_id"], {})
            (seed_dir / preview_file).write_text(
                _build_seed_preview_text(index_entry, preview_context),
                encoding="utf-8",
            )
            seed_index.append(index_entry)

    (seed_dir / "seed_preview.md").write_text(
        _build_seed_preview_index(seed_index),
        encoding="utf-8",
    )
    return seed_index
