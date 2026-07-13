"""Streamlit entry point for the CarFuzz demo console.

Launch with:  ./scripts/carfuzz-ui.sh
Or directly:  streamlit run src/carfuzz_ui/app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

# When invoked via `streamlit run`, src/ is not on sys.path by default.
_repo_root = Path(__file__).resolve().parents[2]
_src_dir = _repo_root / "src"
if str(_src_dir) not in sys.path:
    sys.path.insert(0, str(_src_dir))

from carfuzz_ui import state  # noqa: E402
from carfuzz_ui.paths import runs_dir  # noqa: E402
from carfuzz_ui.sections import bridge as bridge_section  # noqa: E402
from carfuzz_ui.sections import input as input_section  # noqa: E402
from carfuzz_ui.sections import run as run_section  # noqa: E402
from carfuzz_ui.sections import seed_gen as seed_gen_section  # noqa: E402
from carfuzz_ui.simulator import ensure_simulator, stop_simulator  # noqa: E402


def _sidebar() -> None:
    snap = state.snapshot()
    with st.sidebar:
        st.markdown("## 🚗 CarFuzz 控制台")
        st.caption(f"unlocked: Step {st.session_state[state.KEY_UNLOCKED_STEP]} / 4")

        st.markdown("### 当前 Run")
        st.write(f"input:   `{snap.input_label or '—'}`")
        st.write(f"package: `{snap.package_label or '—'}`")
        st.write(f"config:  `{snap.config_label or '—'}`")
        st.write(f"run:     `{snap.run_label or '—'}`")

        st.markdown("### Run 历史")
        history = _list_runs(limit=10)
        if not history:
            st.caption("(暂无)")
        else:
            for entry in history:
                st.write(f"• `{entry}`")

        st.markdown("---")
        sim_cols = st.columns(2)
        if sim_cols[0].button("▶ 起模拟器", key="_sb_sim_start"):
            info = ensure_simulator()
            st.toast(f"simulator: {info.get('status')}", icon="🟢")
        if sim_cols[1].button("■ 停模拟器", key="_sb_sim_stop"):
            stop_simulator()
            st.toast("simulator stopped", icon="🔴")

        if st.button("🔄 重置 demo", key="_sb_reset"):
            state.reset()
            st.rerun()


def _list_runs(*, limit: int) -> list[str]:
    base = runs_dir()
    if not base.is_dir():
        return []
    entries = sorted(
        (p for p in base.iterdir() if p.is_dir()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return [p.name for p in entries[:limit]]


def main() -> None:
    st.set_page_config(
        page_title="CarFuzz 演示控制台",
        page_icon="🚗",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    state.ensure_defaults()

    st.markdown("# 🚗 CarFuzz 演示控制台")
    st.caption("本地单机 · 分步驱动 · 一站式跑通 jsonl → ProtocolKnowledgePackage → 优选种子 → 在线 fuzz")

    _sidebar()

    input_section.render()
    st.markdown("---")
    seed_gen_section.render()
    st.markdown("---")
    bridge_section.render()
    st.markdown("---")
    run_section.render()


if __name__ == "__main__":
    main()
else:
    # `streamlit run` imports the module, so call main() unconditionally.
    main()
