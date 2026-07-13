"""Step 2: run fuzz_seed_gen build-package and preview artifacts."""

from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

from carfuzz_ui import artifacts, state
from carfuzz_ui.paths import outputs_dir
from carfuzz_ui.runner import run_build_package
from carfuzz_ui.widgets import render_path, render_stat_row, step_header


def render() -> None:
    unlocked_step = st.session_state[state.KEY_UNLOCKED_STEP]
    if unlocked_step < 2:
        step_header(2, "种子生产 (fuzz_seed_gen)", unlocked=False, current=False)
        st.caption("完成 Step 1 后解锁")
        return

    step_header(2, "种子生产 (fuzz_seed_gen)", unlocked=True, current=unlocked_step == 2)

    if st.session_state.get(state.KEY_INPUT_SOURCE) == "existing_package":
        pkg = st.session_state.get(state.KEY_INPUT_EXISTING_PACKAGE)
        st.info("已选择 existing_package,跳过此阶段。")
        if pkg is not None:
            st.session_state[state.KEY_PACKAGE_DIR] = pkg
            _render_artifacts(Path(pkg))
        return

    with st.container(border=True):
        st.markdown("**PipelineConfig**")
        cfg = dict(st.session_state[state.KEY_PIPELINE_CONFIG])
        cols = st.columns(4)
        cfg["interaction_window_ms"] = cols[0].number_input(
            "interaction_window_ms",
            min_value=10.0,
            max_value=5000.0,
            value=float(cfg["interaction_window_ms"]),
            step=50.0,
            key="_seedgen_iwm",
        )
        cfg["max_interaction_examples"] = cols[1].number_input(
            "max_interaction_examples",
            min_value=1,
            max_value=20,
            value=int(cfg["max_interaction_examples"]),
            key="_seedgen_mie",
        )
        cfg["seed_strategy"] = cols[2].selectbox(
            "seed_strategy",
            options=["representative", "first_n_unique", "all_unique"],
            index=["representative", "first_n_unique", "all_unique"].index(cfg["seed_strategy"]),
            key="_seedgen_strategy",
        )
        cfg["max_seeds_per_class"] = cols[3].number_input(
            "max_seeds_per_class",
            min_value=1,
            max_value=20,
            value=int(cfg["max_seeds_per_class"]),
            key="_seedgen_msc",
        )
        st.session_state[state.KEY_PIPELINE_CONFIG] = cfg

        if st.button("▶ 运行 build-package", key="_seedgen_run"):
            _execute(cfg)

    pkg_dir = st.session_state.get(state.KEY_PACKAGE_DIR)
    if pkg_dir:
        _render_artifacts(Path(pkg_dir))
        if st.button("下一步 → 桥接选种", type="primary", key="_seedgen_next"):
            state.unlock_step(3)
            st.rerun()


def _execute(cfg: dict) -> None:
    input_jsonl = state.selected_input_path()
    sample_id = st.session_state[state.KEY_INPUT_SAMPLE_ID]
    if input_jsonl is None or not input_jsonl.exists():
        st.error(f"输入文件不存在: {input_jsonl}")
        return
    out_dir = outputs_dir() / sample_id
    with st.spinner(f"build-package {sample_id} ..."):
        result = run_build_package(
            input_jsonl=input_jsonl,
            sample_id=sample_id,
            out_dir=out_dir,
            pipeline_config=cfg,
        )
    if result.returncode != 0:
        st.error(f"build-package 失败 (exit {result.returncode})")
        with st.expander("stderr", expanded=True):
            st.code(result.stderr or "(空)", language="text")
        return
    package_dir = out_dir / "ProtocolKnowledgePackage_v0.1"
    if not package_dir.exists():
        st.error(f"未找到包目录: {package_dir}")
        return
    st.session_state[state.KEY_PACKAGE_DIR] = package_dir
    st.success(f"包已生成: {package_dir}")
    st.rerun()


def _render_artifacts(package_dir: Path) -> None:
    try:
        manifest = artifacts.package_manifest(package_dir)
    except FileNotFoundError:
        st.error(f"manifest.json 缺失: {package_dir}")
        return

    render_path("package_dir", package_dir)

    render_stat_row(
        [
            ("records", manifest.get("record_count", "?")),
            ("classes", manifest.get("message_class_count", "?")),
            ("interactions", manifest.get("interaction_count", "?")),
            ("templates", manifest.get("template_count", "?")),
            ("seeds", manifest.get("seed_count", "?")),
        ]
    )
    protocols = manifest.get("protocols") or []
    if protocols:
        st.caption("protocols: " + ", ".join(protocols))

    tab_catalog, tab_seeds, tab_templates, tab_inter, tab_analysis = st.tabs(
        ["消息目录", "种子表", "模板", "交互候选", "ANALYSIS.md"]
    )

    with tab_catalog:
        catalog = artifacts.package_message_catalog(package_dir)
        if catalog:
            st.dataframe(catalog, use_container_width=True, hide_index=True)
        else:
            st.caption("(空)")

    with tab_seeds:
        seeds = artifacts.package_seed_index(package_dir)
        if seeds:
            view = [
                {
                    "seed_id": row.get("seed_id"),
                    "class": row.get("message_class_id"),
                    "grade": row.get("grade"),
                    "length": row.get("length"),
                    "payload_hex": row.get("payload_hex"),
                    "source": row.get("source_sample_id"),
                }
                for row in seeds
            ]
            st.dataframe(view, use_container_width=True, hide_index=True)
        else:
            st.caption("(空)")

    with tab_templates:
        templates = artifacts.package_templates(package_dir)
        if not templates:
            st.caption("(空)")
        else:
            picked = st.selectbox(
                "选择 message_class",
                options=sorted(templates.keys()),
                key="_seedgen_template_picker",
            )
            st.code(json.dumps(templates[picked], ensure_ascii=False, indent=2), language="json")

    with tab_inter:
        inter = artifacts.package_interactions(package_dir)
        if inter:
            st.dataframe(inter, use_container_width=True, hide_index=True)
        else:
            st.caption("(空)")

    with tab_analysis:
        text = artifacts.package_analysis_md(package_dir)
        if text:
            st.markdown(text)
        else:
            st.caption("(空)")
