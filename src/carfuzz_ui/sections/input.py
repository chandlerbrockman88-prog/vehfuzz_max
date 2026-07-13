"""Step 1: pick an input — bundled fixture, upload, or existing package."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import streamlit as st

from carfuzz_ui import state
from carfuzz_ui.paths import cache_uploads_dir, outputs_dir, repo_root
from carfuzz_ui.widgets import render_path, step_header


def render() -> None:
    unlocked_step = st.session_state[state.KEY_UNLOCKED_STEP]
    step_header(1, "输入选择", unlocked=True, current=unlocked_step == 1)

    with st.container(border=True):
        choices = {
            "demo": "bundled 小样本 (fixtures/demo_trace.jsonl,24 records)",
            "demo_large": "bundled 大样本 (fixtures/demo_trace_large.jsonl,110 records)",
            "upload": "上传 .jsonl 文件",
            "existing_package": "已有 ProtocolKnowledgePackage 目录(跳过 Step 2)",
        }
        labels = list(choices.values())
        keys = list(choices.keys())
        current_key = st.session_state[state.KEY_INPUT_SOURCE]
        current_index = keys.index(current_key) if current_key in keys else 0
        picked_label = st.radio(
            "输入源",
            labels,
            index=current_index,
            key="_input_radio",
        )
        picked_key = keys[labels.index(picked_label)]
        st.session_state[state.KEY_INPUT_SOURCE] = picked_key

        root = repo_root()
        if picked_key == "demo":
            st.session_state[state.KEY_INPUT_JSONL] = root / "fixtures" / "demo_trace.jsonl"
            st.session_state[state.KEY_INPUT_SAMPLE_ID] = "demo_trace"
            st.session_state[state.KEY_INPUT_EXISTING_PACKAGE] = None
        elif picked_key == "demo_large":
            st.session_state[state.KEY_INPUT_JSONL] = root / "fixtures" / "demo_trace_large.jsonl"
            st.session_state[state.KEY_INPUT_SAMPLE_ID] = "demo_trace_large"
            st.session_state[state.KEY_INPUT_EXISTING_PACKAGE] = None
        elif picked_key == "upload":
            uploaded = st.file_uploader(
                "上传 .jsonl 文件",
                type=["jsonl"],
                accept_multiple_files=False,
                key="_input_upload",
            )
            if uploaded is not None:
                target = cache_uploads_dir() / uploaded.name
                target.write_bytes(uploaded.getvalue())
                st.session_state[state.KEY_INPUT_JSONL] = target
            sample_id = st.text_input(
                "sample_id",
                value=st.session_state.get(state.KEY_INPUT_SAMPLE_ID) or "uploaded_sample",
                key="_input_sample_id",
            )
            st.session_state[state.KEY_INPUT_SAMPLE_ID] = sample_id
            st.session_state[state.KEY_INPUT_EXISTING_PACKAGE] = None
        elif picked_key == "existing_package":
            outputs_root = outputs_dir()
            candidates = sorted(outputs_root.glob("*/ProtocolKnowledgePackage_*"))
            options = [str(path.relative_to(outputs_root)) for path in candidates]
            if not options:
                st.info("`outputs/` 下还没有 ProtocolKnowledgePackage,请先用其他输入源跑 Step 2。")
            else:
                picked = st.selectbox(
                    "选择已有的 ProtocolKnowledgePackage",
                    options,
                    key="_input_existing_package",
                )
                if picked:
                    full = outputs_root / picked
                    st.session_state[state.KEY_INPUT_EXISTING_PACKAGE] = full
                    st.session_state[state.KEY_INPUT_JSONL] = None
                    st.session_state[state.KEY_INPUT_SAMPLE_ID] = full.parent.name
                    st.session_state[state.KEY_PACKAGE_DIR] = full

    render_kv_input_summary()

    if picked_key == "existing_package":
        pkg = st.session_state.get(state.KEY_INPUT_EXISTING_PACKAGE)
        if pkg is None:
            return
        if st.button("下一步 → 桥接选种", type="primary", key="_input_next_skip"):
            state.unlock_step(3)
            st.rerun()
        return

    path = state.selected_input_path()
    if path is None or not Path(path).exists():
        return

    with st.expander("预览输入(前 5 行 + 协议分布)", expanded=False):
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            st.error(f"无法读取: {exc}")
            return

        st.caption(f"总行数: {len(lines)}")
        head = lines[:5]
        st.code("\n".join(head), language="json")

        protocols: dict[str, int] = {}
        for raw in lines:
            try:
                row = json.loads(raw)
            except json.JSONDecodeError:
                continue
            key = str(row.get("protocol", "?"))
            protocols[key] = protocols.get(key, 0) + 1
        if protocols:
            st.bar_chart({"count": protocols})

    if st.button("下一步 → 种子生产", type="primary", key="_input_next"):
        state.unlock_step(2)
        st.rerun()


def render_kv_input_summary() -> None:
    source = st.session_state.get(state.KEY_INPUT_SOURCE)
    if source == "existing_package":
        render_path("已选 package", st.session_state.get(state.KEY_INPUT_EXISTING_PACKAGE))
    else:
        render_path("input jsonl", state.selected_input_path())
        st.markdown(f"**sample_id**: `{st.session_state.get(state.KEY_INPUT_SAMPLE_ID)}`")
