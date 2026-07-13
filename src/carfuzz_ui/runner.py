"""Subprocess wrappers for fuzz_seed_gen and vehfuzz CLIs.

These shell out to the existing scripts so the UI doesn't drag in those
packages directly. Errors are surfaced via CalledProcessError; callers
should st.error() with stderr in that case.
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from carfuzz_ui.paths import repo_root


@dataclass(slots=True, frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    argv: list[str]


def _python() -> str:
    return sys.executable or "python3"


def _env_with_src() -> dict[str, str]:
    import os

    env = dict(os.environ)
    src = str(repo_root() / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src + (os.pathsep + existing if existing else "")
    return env


def _run(argv: Iterable[str], *, timeout: float | None = None) -> CommandResult:
    argv_list = list(argv)
    result = subprocess.run(
        argv_list,
        cwd=str(repo_root()),
        env=_env_with_src(),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return CommandResult(
        returncode=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
        argv=argv_list,
    )


def run_build_package(input_jsonl: Path, sample_id: str, out_dir: Path, *, pipeline_config: dict | None = None) -> CommandResult:
    argv = [
        _python(),
        "-m",
        "fuzz_seed_gen.cli",
        "build-package",
        "--input",
        str(input_jsonl),
        "--sample-id",
        sample_id,
        "--out",
        str(out_dir),
    ]
    if pipeline_config:
        if "interaction_window_ms" in pipeline_config:
            argv += ["--interaction-window-ms", str(pipeline_config["interaction_window_ms"])]
        if "max_interaction_examples" in pipeline_config:
            argv += ["--max-interaction-examples", str(pipeline_config["max_interaction_examples"])]
        if "seed_strategy" in pipeline_config:
            argv += ["--seed-strategy", str(pipeline_config["seed_strategy"])]
        if "max_seeds_per_class" in pipeline_config:
            argv += ["--max-seeds-per-class", str(pipeline_config["max_seeds_per_class"])]
    return _run(argv, timeout=120)


def run_export_vehfuzz_config(
    package_dir: Path,
    protocol: str,
    out_dir: Path,
    *,
    baseline_dir: Path | None = None,
    include_grades: list[str] | None = None,
) -> CommandResult:
    argv = [
        _python(),
        "-m",
        "fuzz_seed_gen.cli",
        "export-vehfuzz-config",
        "--package",
        str(package_dir),
        "--protocol",
        protocol,
        "--out",
        str(out_dir),
    ]
    if baseline_dir is not None:
        argv += ["--baseline-dir", str(baseline_dir)]
    if include_grades:
        argv += ["--include-grades", ",".join(include_grades)]
    return _run(argv, timeout=60)


def run_vehfuzz_run(config_dir: Path, runs_dir: Path) -> CommandResult:
    argv = [
        _python(),
        str(repo_root() / "scripts" / "vehfuzz.py"),
        "run",
        "--config-dir",
        str(config_dir),
        "--runs-dir",
        str(runs_dir),
    ]
    return _run(argv, timeout=600)
