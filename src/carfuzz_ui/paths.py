"""Filesystem path helpers for the UI."""

from __future__ import annotations

from pathlib import Path


def repo_root() -> Path:
    # src/carfuzz_ui/paths.py -> src/carfuzz_ui -> src -> repo
    return Path(__file__).resolve().parents[2]


def outputs_dir() -> Path:
    path = repo_root() / "outputs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def runs_dir() -> Path:
    path = repo_root() / "runs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def configs_generated_dir() -> Path:
    path = repo_root() / "configs" / "generated"
    path.mkdir(parents=True, exist_ok=True)
    return path


def cache_uploads_dir() -> Path:
    path = repo_root() / ".cache" / "carfuzz_ui_uploads"
    path.mkdir(parents=True, exist_ok=True)
    return path
