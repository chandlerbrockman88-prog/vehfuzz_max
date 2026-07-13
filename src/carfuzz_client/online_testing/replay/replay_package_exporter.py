from __future__ import annotations

import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path


PACKAGE_FILENAME = "replay_result.zip"


def export_replay_result_package(
    output_dir: str | Path,
    *,
    replay_plan_json: str | Path,
    replay_results_json: str | Path,
    replay_summary_json: str | Path,
    replay_report_md: str | Path,
    replay_report_pdf: str | Path | None = None,
) -> Path:
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    zip_path = target_dir / PACKAGE_FILENAME

    inputs = [
        Path(replay_plan_json),
        Path(replay_results_json),
        Path(replay_summary_json),
        Path(replay_report_md),
    ]
    if replay_report_pdf is not None:
        pdf_path = Path(replay_report_pdf)
        if pdf_path.exists():
            inputs.append(pdf_path)

    names: list[str] = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for source in inputs:
            if not source.exists():
                raise FileNotFoundError(f"replay package input not found: {source}")
            if _is_forbidden_archive_member(source):
                continue
            arcname = source.name
            archive.write(source, arcname)
            names.append(arcname)
        manifest = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "package": PACKAGE_FILENAME,
            "files": names,
            "notice": "Replay result package only. It contains no real hardware secrets or recursive output directories.",
        }
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
    return zip_path


def _is_forbidden_archive_member(path: Path) -> bool:
    name = path.name
    return name == "__pycache__" or name.endswith(".pyc") or name.endswith(".pyo") or name.endswith(".tmp")
