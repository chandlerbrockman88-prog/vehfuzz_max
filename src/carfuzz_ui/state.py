"""Session-state schema and helpers for the CarFuzz Streamlit UI.

Each section reads and writes well-known keys on st.session_state. Centralizing
the schema here keeps section files small and prevents typo drift.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import streamlit as st

from carfuzz_ui.paths import repo_root


# Step gating: 1=Input, 2=SeedGen, 3=Bridge, 4=Run.
KEY_UNLOCKED_STEP = "unlocked_step"
# Input selection
KEY_INPUT_SOURCE = "input_source"  # "demo" | "demo_large" | "upload" | "existing_package"
KEY_INPUT_JSONL = "input_jsonl_path"  # Path or None
KEY_INPUT_SAMPLE_ID = "input_sample_id"
KEY_INPUT_EXISTING_PACKAGE = "input_existing_package"  # Path or None when source=existing_package
# Seed-gen results
KEY_PACKAGE_DIR = "package_dir"  # Path to ProtocolKnowledgePackage_v0.1
KEY_PIPELINE_CONFIG = "pipeline_config"  # dict mirroring PipelineConfig
# Bridge results
KEY_BRIDGE_MODE = "bridge_mode"  # "export" | "native"
KEY_BRIDGE_FILTER = "bridge_filter"  # dict {protocol, direction, grades, baseline}
KEY_GENERATED_CONFIG_DIR = "generated_config_dir"
# Run results
KEY_RUN_TARGET = "run_target"  # "simulator" | "custom"
KEY_RUN_CUSTOM_HOST = "run_custom_host"
KEY_RUN_CUSTOM_PORT = "run_custom_port"
KEY_RUN_STRATEGY = "run_strategy"  # "basic" | "genetic"
KEY_RUN_CASES = "run_cases"
KEY_RUN_DIR = "run_dir"  # Path to runs/<run_id> after completion
# Simulator subprocess
KEY_SIMULATOR_PROC = "_simulator_proc"  # subprocess.Popen, lazily managed


@dataclass(slots=True)
class StepSnapshot:
    """Lightweight record of "where the user is" for sidebar display."""

    input_label: str | None = None
    package_label: str | None = None
    config_label: str | None = None
    run_label: str | None = None
    breadcrumbs: list[str] = field(default_factory=list)


def ensure_defaults() -> None:
    """Populate session_state with first-run defaults. Idempotent."""

    root = repo_root()
    defaults: dict[str, Any] = {
        KEY_UNLOCKED_STEP: 1,
        KEY_INPUT_SOURCE: "demo",
        KEY_INPUT_JSONL: root / "fixtures" / "demo_trace.jsonl",
        KEY_INPUT_SAMPLE_ID: "demo_trace",
        KEY_INPUT_EXISTING_PACKAGE: None,
        KEY_PACKAGE_DIR: None,
        KEY_PIPELINE_CONFIG: {
            "interaction_window_ms": 500.0,
            "max_interaction_examples": 3,
            "seed_strategy": "representative",
            "max_seeds_per_class": 3,
        },
        KEY_BRIDGE_MODE: "export",
        KEY_BRIDGE_FILTER: {
            "protocol": "uds",
            "direction": "request",
            "grades": ["high", "medium"],
            "baseline_dir": None,
        },
        KEY_GENERATED_CONFIG_DIR: None,
        KEY_RUN_TARGET: "simulator",
        KEY_RUN_CUSTOM_HOST: "127.0.0.1",
        KEY_RUN_CUSTOM_PORT: 17001,
        KEY_RUN_STRATEGY: "basic",
        KEY_RUN_CASES: 40,
        KEY_RUN_DIR: None,
    }
    for key, value in defaults.items():
        st.session_state.setdefault(key, value)


def unlock_step(step: int) -> None:
    st.session_state[KEY_UNLOCKED_STEP] = max(st.session_state[KEY_UNLOCKED_STEP], step)


def reset() -> None:
    """Hard-reset the demo (keeps simulator process alive)."""

    keep = {KEY_SIMULATOR_PROC}
    preserved = {key: st.session_state[key] for key in list(st.session_state.keys()) if key in keep}
    st.session_state.clear()
    st.session_state.update(preserved)
    ensure_defaults()


def selected_input_path() -> Path | None:
    value = st.session_state.get(KEY_INPUT_JSONL)
    if value is None:
        return None
    return Path(value)


def snapshot() -> StepSnapshot:
    snap = StepSnapshot()

    source = st.session_state.get(KEY_INPUT_SOURCE)
    sample_id = st.session_state.get(KEY_INPUT_SAMPLE_ID)
    if source == "demo":
        snap.input_label = "demo_trace.jsonl"
    elif source == "demo_large":
        snap.input_label = "demo_trace_large.jsonl"
    elif source == "upload":
        path = st.session_state.get(KEY_INPUT_JSONL)
        snap.input_label = Path(path).name if path else "(uploaded)"
    elif source == "existing_package":
        pkg = st.session_state.get(KEY_INPUT_EXISTING_PACKAGE)
        snap.input_label = f"package: {Path(pkg).name}" if pkg else "package: ?"

    if sample_id:
        snap.breadcrumbs.append(f"sample={sample_id}")

    pkg_dir = st.session_state.get(KEY_PACKAGE_DIR)
    if pkg_dir:
        snap.package_label = Path(pkg_dir).name
        snap.breadcrumbs.append("package built")

    cfg_dir = st.session_state.get(KEY_GENERATED_CONFIG_DIR)
    if cfg_dir:
        snap.config_label = Path(cfg_dir).name
        snap.breadcrumbs.append("bridge ok")

    run_dir = st.session_state.get(KEY_RUN_DIR)
    if run_dir:
        snap.run_label = Path(run_dir).name
        snap.breadcrumbs.append("run done")

    return snap
