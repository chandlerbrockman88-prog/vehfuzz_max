"""Streamlit entry point for CarFuzz Client v0.1."""

from __future__ import annotations

import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import streamlit as st

_REPO_ROOT = Path(os.environ.get("CARFUZZ_CLIENT_ROOT") or Path(__file__).resolve().parents[3])
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from carfuzz_client.analyzers.protocol_stats import ProtocolStats, analyze_protocol_stats  # noqa: E402
from carfuzz_client.demo.simulator_demo_service import run_simulator_demo  # noqa: E402
from carfuzz_client.importers.csv_importer import CsvImportError, load_bench_csv  # noqa: E402
from carfuzz_client.importers.schema import BenchRecord  # noqa: E402
from carfuzz_client.privacy.privacy_feedback import build_privacy_feedback  # noqa: E402
from carfuzz_client.reports.result_exporter import ExportedResultPaths, export_result_package  # noqa: E402
from carfuzz_client.seed_pipeline.seed_generation_service import (  # noqa: E402
    SeedGenerationResult,
    generate_seed_package,
    read_seed_index,
)
from carfuzz_client.testcase.mutation_catalog import (  # noqa: E402
    MUTATION_BOUNDARY,
    MUTATION_DID,
    MUTATION_LENGTH,
    MUTATION_NEGATIVE,
    MUTATION_REPEATED,
    MUTATION_REPLAY_SEED,
    MUTATION_SERVICE,
)
from carfuzz_client.testcase.offline_testcase_generator import (  # noqa: E402
    CandidateTestCase,
    generate_candidate_testcases,
)
from carfuzz_client.validators.bench_data_validator import (  # noqa: E402
    ValidationResult,
    validate_bench_records,
)


OUTPUT_ROOT = Path(
    os.environ.get("CARFUZZ_CLIENT_OUTPUT_ROOT")
    or (_REPO_ROOT / "outputs" / "carfuzz_client_ui")
)
SAMPLE_CSV = _REPO_ROOT / "sample_data" / "样例数据.csv"


def _ensure_state() -> None:
    defaults: dict[str, Any] = {
        "task_id": datetime.now().strftime("task_%Y%m%d_%H%M%S"),
        "csv_path": None,
        "records": None,
        "validation": None,
        "stats": None,
        "seed_result": None,
        "seed_rows": [],
        "candidate_testcases": [],
        "export_paths": None,
        "sim_demo_result": None,
    }
    for key, value in defaults.items():
        st.session_state.setdefault(key, value)


def _records() -> list[BenchRecord]:
    return list(st.session_state.get("records") or [])


def _validation() -> ValidationResult | None:
    return st.session_state.get("validation")


def _stats() -> ProtocolStats | None:
    return st.session_state.get("stats")


def _candidate_testcases() -> list[CandidateTestCase]:
    return list(st.session_state.get("candidate_testcases") or [])


def main() -> None:
    st.set_page_config(
        page_title="CarFuzz Client v0.1",
        page_icon="CF",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _ensure_state()
    OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)

    st.title("CarFuzz Client v0.1")

    _sidebar()
    _home()
    st.divider()
    _data_import()
    st.divider()
    _validation_section()
    st.divider()
    _protocol_analysis()
    st.divider()
    _seed_and_candidate_section()
    st.divider()
    _simulator_demo_section()
    st.divider()
    _report_export_section()


def _sidebar() -> None:
    with st.sidebar:
        st.header("任务")
        st.text_input("task_id", key="task_id")


def _home() -> None:
    st.info(
        "v0.1 版本可实现 CSV 导入/内置样例数据、数据校验、协议统计、"
        "种子与候选用例生成，默认内置 UDS UDP 模拟器实现 fuzz。"
        "v0.2 版本进入真实台架在线回放和有限度 fuzz。"
    )


def _data_import() -> None:
    st.header("离线数据导入")
    upload = st.file_uploader("上传 CSV", type=["csv"], key="csv_upload")
    cols = st.columns([1, 1, 3])
    if cols[0].button("加载上传 CSV", disabled=upload is None):
        assert upload is not None
        input_dir = OUTPUT_ROOT / "input"
        input_dir.mkdir(parents=True, exist_ok=True)
        path = input_dir / upload.name
        path.write_bytes(upload.getvalue())
        _load_csv(path)
    if cols[1].button("加载样例数据"):
        _load_csv(SAMPLE_CSV)

    csv_path = st.session_state.get("csv_path")
    records = _records()
    if csv_path:
        st.write(f"当前 CSV：`{csv_path}`")
    if records:
        st.metric("data rows", len(records))
        _preview_table(
            [
                {
                    "row_id": item.row_id,
                    "protocol": item.protocol,
                    "transport": item.transport,
                    "parse_level": item.parse_level,
                    "direction": item.direction,
                    "payload_len": item.payload_len,
                }
                for item in records[:20]
            ],
            total_rows=len(records),
        )


def _load_csv(path: Path) -> None:
    try:
        records = load_bench_csv(path)
    except CsvImportError as exc:
        st.error(str(exc))
        return
    st.session_state["csv_path"] = str(path)
    st.session_state["records"] = records
    st.session_state["validation"] = None
    st.session_state["stats"] = None
    st.session_state["seed_result"] = None
    st.session_state["seed_rows"] = []
    st.session_state["candidate_testcases"] = []
    st.session_state["export_paths"] = None
    st.success(f"已导入 {len(records)} 条 data 记录")


def _validation_section() -> None:
    st.header("数据校验")
    records = _records()
    if st.button("开始校验", disabled=not records):
        st.session_state["validation"] = validate_bench_records(records)

    validation = _validation()
    if validation is None:
        return

    cols = st.columns(4)
    cols[0].metric("total_rows", validation.total_rows)
    cols[1].metric("valid_rows", validation.valid_rows)
    cols[2].metric("errors", validation.error_count)
    cols[3].metric("warnings", validation.warning_count)
    if validation.errors:
        st.error("存在校验错误")
        _preview_table([_issue_row(item) for item in validation.errors], total_rows=len(validation.errors))
    if validation.warnings:
        st.warning("存在校验警告")
        _preview_table([_issue_row(item) for item in validation.warnings], total_rows=len(validation.warnings))


def _protocol_analysis() -> None:
    st.header("协议分析")
    records = _records()
    if st.button("开始离线分析", disabled=not records):
        st.session_state["stats"] = analyze_protocol_stats(records)

    stats = _stats()
    if stats is None:
        return

    cols = st.columns(5)
    cols[0].metric("records", stats.total_records)
    cols[1].metric("CAN", stats.protocol_counts.get("CAN", 0))
    cols[2].metric("UDS", stats.protocol_counts.get("UDS", 0))
    cols[3].metric("DoIP", stats.protocol_counts.get("DOIP", 0))
    cols[4].metric("SOME/IP", stats.protocol_counts.get("SOMEIP", 0))

    left, right = st.columns(2)
    left.subheader("protocol_counts")
    with left:
        _preview_table(_dict_rows(stats.protocol_counts), total_rows=len(stats.protocol_counts))
    right.subheader("high_value_entries")
    with right:
        _preview_table(stats.high_value_entries, total_rows=len(stats.high_value_entries), max_rows=50)


def _seed_and_candidate_section() -> None:
    st.header("种子与候选用例")
    records = _records()
    mutation_types = st.multiselect(
        "候选用例 mutation_type",
        [
            MUTATION_REPLAY_SEED,
            MUTATION_LENGTH,
            MUTATION_BOUNDARY,
            MUTATION_DID,
            MUTATION_SERVICE,
            MUTATION_NEGATIVE,
            MUTATION_REPEATED,
        ],
        default=[
            MUTATION_REPLAY_SEED,
            MUTATION_LENGTH,
            MUTATION_BOUNDARY,
            MUTATION_DID,
            MUTATION_SERVICE,
            MUTATION_NEGATIVE,
            MUTATION_REPEATED,
        ],
    )
    if st.button("生成候选用例", disabled=not records or not mutation_types):
        task_dir = OUTPUT_ROOT / st.session_state["task_id"] / "seed_pipeline"
        with st.spinner("正在生成 ProtocolKnowledgePackage 和 candidate_testcases"):
            seed_result = generate_seed_package(
                records,
                out_dir=task_dir,
                sample_id=st.session_state["task_id"],
            )
            st.session_state["seed_result"] = seed_result
            st.session_state["seed_rows"] = read_seed_index(seed_result.package_dir)
            st.session_state["candidate_testcases"] = generate_candidate_testcases(
                records,
                mutation_types=mutation_types,
            )
        st.success("已生成种子和 candidate_testcases")

    seed_result: SeedGenerationResult | None = st.session_state.get("seed_result")
    seed_rows = list(st.session_state.get("seed_rows") or [])
    cases = _candidate_testcases()
    if seed_result:
        st.write(f"ProtocolKnowledgePackage：`{seed_result.package_dir}`")
        if seed_result.warnings:
            st.warning("部分记录已跳过或降级处理")
            _preview_table([{"warning": item} for item in seed_result.warnings], total_rows=len(seed_result.warnings))
    if seed_rows:
        st.metric("seeds", len(seed_rows))
        _preview_table(seed_rows, total_rows=len(seed_rows), max_rows=20)
    if cases:
        st.metric("candidate_testcases", len(cases))
        st.caption("candidate_testcases 是候选用例，不是执行结果。")
        _preview_table([case.to_dict() for case in cases], total_rows=len(cases), max_rows=30)


def _simulator_demo_section() -> None:
    st.header("模拟器 fuzz 演示")
    st.write("模拟器 fuzz 演示使用内置 UDS UDP 模拟器；不代表真实 ECU 或真实台架测试结果。")
    if st.button("运行模拟器 fuzz 演示"):
        demo_dir = OUTPUT_ROOT / st.session_state["task_id"] / "sim_demo"
        try:
            with st.spinner("正在启动内置 UDS UDP 模拟器并运行 fuzz 演示"):
                st.session_state["sim_demo_result"] = run_simulator_demo(
                    out_dir=demo_dir,
                    repo_root=_REPO_ROOT,
                )
            st.success("模拟器 fuzz 演示已完成")
        except Exception as exc:
            st.session_state["sim_demo_result"] = None
            st.error(f"模拟器 fuzz 演示失败：{exc}")

    result = st.session_state.get("sim_demo_result")
    if result:
        cols = st.columns(6)
        cols[0].metric("cases", result.summary.cases)
        cols[1].metric("tx", result.summary.tx)
        cols[2].metric("rx", result.summary.rx)
        cols[3].metric("errors", result.summary.errors)
        cols[4].metric("anomalies", result.summary.anomalies)
        cols[5].metric("duration_s", f"{result.summary.duration_s:.2f}")
        st.write(f"sim_fuzz_summary：`{result.summary_path}`")
        st.write(f"sim_fuzz_report：`{result.report_path}`")


def _report_export_section() -> None:
    st.header("报告导出")
    stats = _stats()
    validation = _validation()
    cases = _candidate_testcases()
    seed_rows = list(st.session_state.get("seed_rows") or [])
    ready = stats is not None and validation is not None and cases

    if st.button("生成 PDF 报告和结果包", disabled=not ready):
        assert stats is not None and validation is not None
        export_dir = OUTPUT_ROOT / st.session_state["task_id"] / "result"
        feedback = build_privacy_feedback(
            task_id=st.session_state["task_id"],
            stats=stats,
            validation_result=validation,
            generated_seed_count=len(seed_rows),
            generated_candidate_testcase_count=len(cases),
            sim_demo_status="completed" if st.session_state.get("sim_demo_result") else "not_run",
        )
        st.session_state["export_paths"] = export_result_package(
            export_dir,
            stats=stats,
            validation_result=validation,
            seed_rows=seed_rows,
            candidate_testcases=cases,
            privacy_feedback=feedback,
            sim_summary=(
                st.session_state["sim_demo_result"].summary
                if st.session_state.get("sim_demo_result")
                else None
            ),
            task_id=st.session_state["task_id"],
        )
        st.success("报告和 result.zip 已生成")

    paths: ExportedResultPaths | None = st.session_state.get("export_paths")
    if not paths:
        return

    st.write(f"carfuzz_v0.1_report.pdf：`{paths.final_report_pdf}`")
    st.write(f"offline_report.html：`{paths.offline_report_html}`")
    st.write(f"result.zip：`{paths.result_zip}`")
    _download_button("下载 PDF 报告", paths.final_report_pdf, "application/pdf")
    _download_button("下载结果包 result.zip", paths.result_zip, "application/zip")
    _download_button("下载 HTML 调试报告", paths.offline_report_html, "text/html")


def _download_button(label: str, path: Path, mime: str) -> None:
    st.download_button(
        label,
        data=path.read_bytes(),
        file_name=path.name,
        mime=mime,
    )


def _dict_rows(values: dict[str, int]) -> list[dict[str, Any]]:
    return [{"key": key, "count": value} for key, value in sorted(values.items())]


def _issue_row(item: Any) -> dict[str, str]:
    return {
        "row_id": str(item.row_id),
        "field": str(item.field),
        "message": str(item.message),
    }


def _preview_table(
    rows: list[dict[str, Any]],
    *,
    total_rows: int | None = None,
    max_rows: int = 20,
    max_cell_chars: int = 120,
) -> None:
    """Render bounded static previews to avoid frontend data-grid render loops."""
    if not rows:
        st.caption("无可展示数据")
        return
    visible = rows[:max_rows]
    columns: list[str] = []
    for row in visible:
        for key in row:
            if key not in columns:
                columns.append(key)
    normalized = [
        {
            column: _preview_cell(row.get(column, ""), max_chars=max_cell_chars)
            for column in columns
        }
        for row in visible
    ]
    st.table(normalized)
    actual_total = total_rows if total_rows is not None else len(rows)
    if actual_total > len(visible):
        st.caption(f"仅预览前 {len(visible)} 行，共 {actual_total} 行；完整内容请通过报告或 result.zip 查看。")


def _preview_cell(value: Any, *, max_chars: int) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3] + "..."


if __name__ == "__main__":
    main()
else:
    main()
