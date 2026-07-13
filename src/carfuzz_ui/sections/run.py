"""Step 4: launch vehfuzz run and explore artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import streamlit as st

from carfuzz_ui import artifacts, state
from carfuzz_ui.paths import runs_dir as runs_dir_path
from carfuzz_ui.runner import run_vehfuzz_run
from carfuzz_ui.simulator import SIMULATOR_HOST, SIMULATOR_PORT, ensure_simulator
from carfuzz_ui.widgets import render_path, render_stat_row, step_header


def render() -> None:
    unlocked_step = st.session_state[state.KEY_UNLOCKED_STEP]
    if unlocked_step < 4:
        step_header(4, "在线 Fuzz (vehfuzz)", unlocked=False, current=False)
        st.caption("完成 Step 3 后解锁")
        return

    step_header(4, "在线 Fuzz (vehfuzz)", unlocked=True, current=unlocked_step == 4)

    config_dir = st.session_state.get(state.KEY_GENERATED_CONFIG_DIR)
    if not config_dir:
        st.warning("尚未物化 config-dir,请回到 Step 3。")
        return
    config_dir = Path(config_dir)

    with st.container(border=True):
        st.markdown("**目标**")
        target_cols = st.columns(2)
        target = target_cols[0].radio(
            "目标",
            options=["simulator", "custom"],
            format_func=lambda v: "bundled UDS UDP 模拟器" if v == "simulator" else "其它(自填 host/port)",
            index=0 if st.session_state[state.KEY_RUN_TARGET] == "simulator" else 1,
            key="_run_target",
        )
        st.session_state[state.KEY_RUN_TARGET] = target

        if target == "simulator":
            info = ensure_simulator()
            target_cols[1].metric("模拟器状态", info.get("status", "?"))
            target_cols[1].caption(
                f"{SIMULATOR_HOST}:{SIMULATOR_PORT}"
                + (f" · pid={info['pid']}" if info.get("pid") else "")
                + (" · 外部" if info.get("status") == "external" else "")
            )

        st.markdown("**campaign.yaml 预览**")
        campaign_path = config_dir / "campaign.yaml"
        if campaign_path.exists():
            with st.expander("展开 campaign.yaml", expanded=False):
                st.code(campaign_path.read_text(encoding="utf-8"), language="yaml")

        if st.button("▶ 开始 Fuzz", type="primary", key="_run_start"):
            _execute_run(config_dir)

    run_dir = st.session_state.get(state.KEY_RUN_DIR)
    if run_dir:
        _render_run_artifacts(Path(run_dir))


def _execute_run(config_dir: Path) -> None:
    with st.spinner("vehfuzz run ..."):
        result = run_vehfuzz_run(config_dir=config_dir, runs_dir=runs_dir_path())
    if result.returncode != 0:
        st.error(f"vehfuzz run 失败 (exit {result.returncode})")
        with st.expander("stderr", expanded=True):
            st.code(result.stderr or "(空)", language="text")
        return
    run_dir = _detect_run_dir(result.stdout)
    if run_dir is None:
        st.error("无法解析 run_id (stdout 异常)")
        with st.expander("stdout", expanded=True):
            st.code(result.stdout or "(空)", language="text")
        return
    st.session_state[state.KEY_RUN_DIR] = run_dir
    st.success(f"run 完成: {run_dir.name}")
    st.rerun()


def _detect_run_dir(stdout: str) -> Path | None:
    candidates = [line.strip() for line in stdout.strip().splitlines() if line.strip()]
    for line in reversed(candidates):
        path = Path(line)
        if path.is_dir() and (path / "manifest.json").exists():
            return path
    return None


def _render_run_artifacts(run_dir: Path) -> None:
    try:
        summary = artifacts.run_summary(run_dir)
    except FileNotFoundError:
        st.error(f"summary.json 缺失: {run_dir}")
        return

    render_path("run_dir", run_dir)
    stats = summary.get("stats", {})
    render_stat_row(
        [
            ("cases", stats.get("cases", "?")),
            ("tx", stats.get("tx", "?")),
            ("rx", stats.get("rx", "?")),
            ("errors", stats.get("errors", "?")),
            ("anomalies", stats.get("anomalies", "?")),
            ("duration_s", f"{float(stats.get('duration_s', 0)):.2f}"),
        ]
    )

    tab_report, tab_cases, tab_events, tab_findings, tab_template = st.tabs(
        ["report.md", "测试用例", "事件流", "异常 findings", "运行后模板"]
    )

    with tab_report:
        text = artifacts.run_report_md(run_dir)
        if text:
            st.markdown(text)
        else:
            st.caption("(无 report.md)")

    with tab_cases:
        cases = artifacts.run_testcases(run_dir, limit=200)
        if cases:
            view = [
                {
                    "case_id": c.get("case_id"),
                    "request_hex": _to_hex(c.get("request_data")),
                    "response_type": c.get("response_type"),
                    "response_hex": _to_hex(c.get("response_data")),
                    "rt_ms": c.get("response_time_ms"),
                    "anomaly": c.get("anomaly_detected"),
                }
                for c in cases
            ]
            st.dataframe(view, use_container_width=True, hide_index=True)
        else:
            st.caption("(无 testcases.jsonl)")

    with tab_events:
        events = artifacts.run_events(run_dir, limit=500)
        if events:
            view = [
                {
                    "event": e.get("event"),
                    "protocol": e.get("protocol"),
                    "ts": e.get("ts") or e.get("timestamp"),
                    "summary": _summarize_event(e),
                }
                for e in events
            ]
            st.dataframe(view, use_container_width=True, hide_index=True)
        else:
            st.caption("(无 events.jsonl)")

    with tab_findings:
        findings = artifacts.run_findings(run_dir)
        if findings:
            st.code(json.dumps(findings, ensure_ascii=False, indent=2), language="json")
        else:
            st.caption("(无 findings 或空 findings)")

    with tab_template:
        active = artifacts.run_active_template(run_dir)
        if active is None:
            st.caption("(本次 run 未产生 reverse 模板)")
        else:
            st.code(json.dumps(active, ensure_ascii=False, indent=2), language="json")


def _to_hex(payload: Any) -> str | None:
    if payload is None:
        return None
    if isinstance(payload, str):
        return payload
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload).hex()
    if isinstance(payload, list):
        try:
            return bytes(payload).hex()
        except (TypeError, ValueError):
            return str(payload)
    return str(payload)


def _summarize_event(event: dict[str, Any]) -> str:
    bits: list[str] = []
    for key in ("seed_id", "mutator", "size", "code", "result", "anomaly_type", "data"):
        if key in event and event[key] not in (None, ""):
            value = event[key]
            if isinstance(value, (bytes, bytearray, list)) and key == "data":
                value = _to_hex(value)
            bits.append(f"{key}={value}")
    return " ".join(bits)
