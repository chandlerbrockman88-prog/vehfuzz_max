"""Read artifacts produced by fuzz_seed_gen and vehfuzz.

Centralized so sections don't reinvent JSON/CSV parsing for the
package layout we just standardized.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


def package_manifest(package_dir: Path) -> dict[str, Any]:
    return json.loads((package_dir / "manifest.json").read_text(encoding="utf-8"))


def package_message_catalog(package_dir: Path) -> list[dict[str, Any]]:
    path = package_dir / "message_catalog.csv"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def package_seed_index(package_dir: Path) -> list[dict[str, Any]]:
    path = package_dir / "seeds" / "seed_index.csv"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        try:
            row["length_int"] = int(row.get("length", "0") or 0)
        except (TypeError, ValueError):
            row["length_int"] = 0
    return rows


def package_templates(package_dir: Path) -> dict[str, dict[str, Any]]:
    template_dir = package_dir / "templates"
    if not template_dir.is_dir():
        return {}
    out: dict[str, dict[str, Any]] = {}
    for path in sorted(template_dir.glob("*.json")):
        try:
            out[path.stem] = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
    return out


def package_interactions(package_dir: Path) -> list[dict[str, Any]]:
    candidates = [
        package_dir / "interactions" / "interactions.json",
        package_dir / "interactions" / "candidates.json",
        package_dir / "interactions.json",
    ]
    for path in candidates:
        if path.exists():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            if isinstance(payload, list):
                return payload
            if isinstance(payload, dict) and isinstance(payload.get("interactions"), list):
                return payload["interactions"]
    return []


def package_analysis_md(package_dir: Path) -> str | None:
    path = package_dir / "ANALYSIS.md"
    return path.read_text(encoding="utf-8") if path.exists() else None


def run_summary(run_dir: Path) -> dict[str, Any]:
    return json.loads((run_dir / "artifacts" / "summary.json").read_text(encoding="utf-8"))


def run_manifest(run_dir: Path) -> dict[str, Any]:
    path = run_dir / "manifest.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def run_report_md(run_dir: Path) -> str | None:
    path = run_dir / "report.md"
    return path.read_text(encoding="utf-8") if path.exists() else None


def run_testcases(run_dir: Path, limit: int = 200) -> list[dict[str, Any]]:
    return _read_jsonl(run_dir / "artifacts" / "testcases.jsonl", limit=limit)


def run_events(run_dir: Path, limit: int = 500) -> list[dict[str, Any]]:
    return _read_jsonl(run_dir / "artifacts" / "events.jsonl", limit=limit)


def run_findings(run_dir: Path) -> dict[str, Any]:
    path = run_dir / "artifacts" / "findings.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def run_active_template(run_dir: Path) -> dict[str, Any] | None:
    candidates = [
        run_dir / "artifacts" / "reverse" / "active_protocol_template.json",
        run_dir / "artifacts" / "reverse" / "protocol_template.json",
    ]
    for path in candidates:
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
    return None


def _read_jsonl(path: Path, *, limit: int) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
            if len(rows) >= limit:
                break
    return rows
