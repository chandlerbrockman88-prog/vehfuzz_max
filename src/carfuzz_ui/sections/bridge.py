"""Step 3: bridge (filter + rank seeds) — exporter mode or native mode."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import streamlit as st

from carfuzz_ui import artifacts, state
from carfuzz_ui.paths import configs_generated_dir, repo_root
from carfuzz_ui.runner import run_export_vehfuzz_config
from carfuzz_ui.widgets import render_kv, render_path, render_stat_row, step_header


_REQUEST_DIRECTIONS = {"tester_to_ecu", "client_to_server", "request", "tx"}
_RESPONSE_DIRECTIONS = {"ecu_to_tester", "server_to_client", "response", "rx"}
_GRADE_PRIORITY = {"high": 0, "medium": 1, "low": 2}


def render() -> None:
    unlocked_step = st.session_state[state.KEY_UNLOCKED_STEP]
    if unlocked_step < 3:
        step_header(3, "桥接 / 种子优选", unlocked=False, current=False)
        st.caption("完成 Step 2 后解锁")
        return

    step_header(3, "桥接 / 种子优选", unlocked=True, current=unlocked_step == 3)

    package_dir = st.session_state.get(state.KEY_PACKAGE_DIR)
    if not package_dir:
        st.warning("尚未生成 ProtocolKnowledgePackage,请回到 Step 2。")
        return
    package_dir = Path(package_dir)

    seeds = artifacts.package_seed_index(package_dir)
    templates = artifacts.package_templates(package_dir)
    if not seeds or not templates:
        st.error(f"package 数据不完整: {package_dir}")
        return

    available_protocols = sorted(
        {
            str(template.get("protocol", "")).lower()
            for template in templates.values()
            if template.get("protocol")
        }
    )

    with st.container(border=True):
        st.markdown("**桥接模式**")
        mode_choices = {
            "export": "静态导出 (stage-1) — 生成 config-dir + seeds.hex",
            "native": "原生加载 (stage-2) — campaign.yaml 直读 package",
        }
        labels = list(mode_choices.values())
        keys = list(mode_choices.keys())
        current_key = st.session_state.get(state.KEY_BRIDGE_MODE, "export")
        idx = keys.index(current_key) if current_key in keys else 0
        picked_label = st.radio("模式", labels, index=idx, key="_bridge_mode")
        st.session_state[state.KEY_BRIDGE_MODE] = keys[labels.index(picked_label)]

        st.markdown("**过滤条件**")
        filter_state = dict(st.session_state[state.KEY_BRIDGE_FILTER])

        cols = st.columns(3)
        default_protocol = filter_state.get("protocol", "uds")
        if default_protocol not in available_protocols and available_protocols:
            default_protocol = available_protocols[0]
        protocol = cols[0].selectbox(
            "Protocol",
            options=available_protocols or ["uds"],
            index=(available_protocols.index(default_protocol) if default_protocol in available_protocols else 0),
            key="_bridge_protocol",
        )
        direction_options = ["request", "response", "both"]
        direction = cols[1].selectbox(
            "方向",
            options=direction_options,
            index=direction_options.index(filter_state.get("direction", "request")),
            key="_bridge_direction",
        )
        baseline_options = _discover_baselines(protocol)
        baseline_choice = cols[2].selectbox(
            "Baseline",
            options=baseline_options or ["(none)"],
            index=0,
            key="_bridge_baseline",
        )
        baseline_dir = None if baseline_choice in ("(none)", None) else repo_root() / "configs" / "baselines" / baseline_choice

        grade_cols = st.columns(3)
        grade_high = grade_cols[0].checkbox("grade: high", value="high" in filter_state.get("grades", []), key="_bridge_grade_high")
        grade_medium = grade_cols[1].checkbox("grade: medium", value="medium" in filter_state.get("grades", []), key="_bridge_grade_medium")
        grade_low = grade_cols[2].checkbox("grade: low", value="low" in filter_state.get("grades", []), key="_bridge_grade_low")
        grades_allowed = [g for g, on in (("high", grade_high), ("medium", grade_medium), ("low", grade_low)) if on]
        if not grades_allowed:
            grades_allowed = ["high", "medium"]

        st.session_state[state.KEY_BRIDGE_FILTER] = {
            "protocol": protocol,
            "direction": direction,
            "grades": grades_allowed,
            "baseline_dir": str(baseline_dir) if baseline_dir else None,
        }

    selected, dropped = _filter_seeds(seeds, templates, protocol, direction, grades_allowed)

    st.markdown("**过滤前 → 过滤后**")
    render_stat_row(
        [
            ("总种子", len(seeds)),
            ("入选", len(selected)),
            ("剔除", sum(dropped.values())),
            ("消息类", len({row["message_class_id"] for row in selected})),
        ]
    )
    render_kv(
        [
            ("被剔除 · 其他协议", dropped.get("protocol", 0)),
            ("被剔除 · 方向不匹配", dropped.get("direction", 0)),
            ("被剔除 · grade 不在白名单", dropped.get("grade", 0)),
            ("被剔除 · payload 重复", dropped.get("dup", 0)),
            ("被剔除 · 无对应模板", dropped.get("no_template", 0)),
        ]
    )

    if selected:
        st.markdown("**入选种子(按 grade 排序)**")
        view = [
            {
                "#": index + 1,
                "seed_id": row["seed_id"],
                "class": row["message_class_id"],
                "grade": row["grade"],
                "length": row.get("length"),
                "payload_hex": row["payload_hex"],
            }
            for index, row in enumerate(selected)
        ]
        st.dataframe(view, use_container_width=True, hide_index=True)

    cfg_dir_default = configs_generated_dir() / f"{st.session_state[state.KEY_INPUT_SAMPLE_ID]}-{protocol}"

    with st.container(border=True):
        st.markdown(f"**目标 config-dir**: `{cfg_dir_default}`")
        if st.button("▶ 物化 config-dir", type="primary", key="_bridge_materialize"):
            if not selected:
                st.error("当前过滤条件下没有任何种子,无法物化。")
            else:
                _materialize(package_dir, cfg_dir_default, protocol, direction, grades_allowed, baseline_dir, selected)

    if st.session_state.get(state.KEY_GENERATED_CONFIG_DIR):
        render_path("已生成 config-dir", Path(st.session_state[state.KEY_GENERATED_CONFIG_DIR]))
        if st.button("下一步 → 在线 Fuzz", type="primary", key="_bridge_next"):
            state.unlock_step(4)
            st.rerun()


def _discover_baselines(protocol: str) -> list[str]:
    base = repo_root() / "configs" / "baselines"
    if not base.is_dir():
        return ["(none)"]
    matches = sorted(p.name for p in base.iterdir() if p.is_dir() and protocol in p.name)
    # Prefer UDP-simulator variants first so the demo target (bundled
    # uds_udp_simulator.py) lines up out of the box. Without this the
    # alphabetical sort puts uds-basic (ISO-TP / SocketCAN) at index 0,
    # which silently breaks the smoke run.
    preferred = [name for name in matches if "udp-sim" in name]
    rest = [name for name in matches if "udp-sim" not in name]
    return preferred + rest + ["(none)"]


def _filter_seeds(
    seeds: list[dict[str, Any]],
    templates: dict[str, dict[str, Any]],
    protocol: str,
    direction: str,
    grades_allowed: list[str],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    keep_direction = _direction_predicate(direction)
    grades = {g.lower() for g in grades_allowed}
    selected: list[dict[str, Any]] = []
    seen_payload: set[str] = set()
    dropped = {"protocol": 0, "direction": 0, "grade": 0, "dup": 0, "no_template": 0}

    for row in seeds:
        class_id = row.get("message_class_id", "")
        template = templates.get(class_id)
        if template is None:
            dropped["no_template"] += 1
            continue
        if str(template.get("protocol", "")).lower() != protocol.lower():
            dropped["protocol"] += 1
            continue
        if not keep_direction(str(template.get("direction", "")).lower()):
            dropped["direction"] += 1
            continue
        if row.get("grade", "").lower() not in grades:
            dropped["grade"] += 1
            continue
        payload = row.get("payload_hex", "")
        if not payload:
            continue
        if payload in seen_payload:
            dropped["dup"] += 1
            continue
        seen_payload.add(payload)
        selected.append(row)

    selected.sort(
        key=lambda row: (
            _GRADE_PRIORITY.get(row.get("grade", "").lower(), len(_GRADE_PRIORITY)),
            row.get("message_class_id", ""),
            row.get("seed_id", ""),
        )
    )
    return selected, dropped


def _direction_predicate(direction: str):
    if direction == "request":
        return lambda d: d in _REQUEST_DIRECTIONS
    if direction == "response":
        return lambda d: d in _RESPONSE_DIRECTIONS
    return lambda d: True


def _materialize(
    package_dir: Path,
    out_dir: Path,
    protocol: str,
    direction: str,
    grades_allowed: list[str],
    baseline_dir: Path | None,
    selected: list[dict[str, Any]],
) -> None:
    mode = st.session_state.get(state.KEY_BRIDGE_MODE, "export")
    if mode == "export":
        with st.spinner("调用 fuzz-seed-gen export-vehfuzz-config ..."):
            result = run_export_vehfuzz_config(
                package_dir=package_dir,
                protocol=protocol,
                out_dir=out_dir,
                baseline_dir=baseline_dir,
                include_grades=grades_allowed,
            )
        if result.returncode != 0:
            st.error(f"导出失败 (exit {result.returncode})")
            with st.expander("stderr", expanded=True):
                st.code(result.stderr or "(空)", language="text")
            return
        st.session_state[state.KEY_GENERATED_CONFIG_DIR] = out_dir
        st.success(f"config-dir 已生成: {out_dir}")
    else:
        # Native: copy baseline files, rewrite campaign.yaml seed block in-place.
        out_dir.mkdir(parents=True, exist_ok=True)
        if baseline_dir is None or not baseline_dir.is_dir():
            st.error("native 模式需要选择一个 baseline(用于 target/campaign/oracle 模板)。")
            return
        for name in ("target.yaml", "oracle.yaml"):
            src = baseline_dir / name
            if src.exists():
                (out_dir / name).write_bytes(src.read_bytes())
        template_src = baseline_dir / "protocol_template.json"
        if template_src.exists():
            (out_dir / "protocol_template.json").write_bytes(template_src.read_bytes())
        campaign_text = (baseline_dir / "campaign.yaml").read_text(encoding="utf-8")
        new_seed_block = _native_seed_block(package_dir, protocol, direction, grades_allowed)
        rewritten = _rewrite_seed_block(campaign_text, new_seed_block)
        (out_dir / "campaign.yaml").write_text(rewritten, encoding="utf-8")
        st.session_state[state.KEY_GENERATED_CONFIG_DIR] = out_dir
        st.success(f"native config-dir 已生成: {out_dir} (seed.type=knowledge_package)")
    st.rerun()


def _native_seed_block(package_dir: Path, protocol: str, direction: str, grades_allowed: list[str]) -> str:
    lines = [
        "  seed:",
        "    type: knowledge_package",
        f"    path: {package_dir}",
        "    filter:",
        f"      protocol: {protocol}",
        f"      direction: {direction}",
        "      grades:",
    ]
    for grade in grades_allowed:
        lines.append(f"        - {grade}")
    return "\n".join(lines)


def _rewrite_seed_block(campaign_text: str, new_block: str) -> str:
    """Replace the campaign.yaml `seed:` block with `new_block` (text-based)."""

    lines = campaign_text.splitlines()
    out: list[str] = []
    inside = False
    base_indent = 0
    replaced = False
    for line in lines:
        stripped = line.lstrip()
        if inside:
            current_indent = len(line) - len(stripped)
            if stripped and current_indent <= base_indent:
                inside = False
            else:
                continue
        if not inside and re.match(r"^\s*seed\s*:\s*$", line):
            base_indent = len(line) - len(stripped)
            out.append(new_block)
            inside = True
            replaced = True
            continue
        out.append(line)
    if not replaced:
        out.append(new_block)
    return "\n".join(out).rstrip() + "\n"
