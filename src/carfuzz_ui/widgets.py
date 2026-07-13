"""Common UI helpers shared across sections."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import streamlit as st


def render_kv(rows: list[tuple[str, Any]]) -> None:
    """Render a tight 2-column key/value list."""

    for label, value in rows:
        left, right = st.columns([1, 3])
        left.markdown(f"**{label}**")
        right.code(str(value), language=None)


def render_json_block(payload: Any, *, height: int | None = None) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    st.code(text, language="json", line_numbers=False)


def render_path(label: str, path: Path | None) -> None:
    if path is None:
        st.markdown(f"**{label}**: _(none)_")
    else:
        st.markdown(f"**{label}**: `{path}`")


def render_stat_row(values: list[tuple[str, Any]]) -> None:
    cols = st.columns(len(values))
    for col, (label, value) in zip(cols, values):
        col.metric(label=label, value=value)


def step_header(step_num: int, title: str, *, unlocked: bool, current: bool) -> None:
    badge = ""
    if not unlocked:
        badge = " · 🔒"
    elif current:
        badge = " · 🟢 当前"
    st.markdown(f"### Step {step_num} — {title}{badge}")
