from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vehfuzz import __version__
from vehfuzz.cli.common import (
    collect_artifact_lines,
    collect_runtime_health_lines,
    load_configs,
    safe_read_json,
    write_text,
)
from vehfuzz.config.config import merge_root_dicts, parse_run_config
from vehfuzz.core.campaign_runner import inspect_run_configuration, run_campaign
from vehfuzz.output.artifacts import create_run_dirs
from vehfuzz.output.junit_xml import write_junit_xml


EXIT_OK = 0
EXIT_ANOMALIES = 1


def _append_config_lines(lines: list[str], configs: list[Any]) -> None:
    lines.extend(["", "## Configs", ""])
    for cfg in configs:
        lines.append(f"- `{cfg.name}` sha256 `{cfg.sha256}`")


def _append_profile_lines(lines: list[str], profile: dict[str, Any]) -> None:
    if not isinstance(profile, dict) or not profile:
        return
    schedule_mode = str(profile.get("schedule_mode", "") or "").strip()
    max_parallel = profile.get("max_parallel")
    lines.extend(
        [
            "",
            "## Execution Profile",
            "",
            f"- backend: `{profile.get('backend', '')}`",
            f"- strategy: `{profile.get('strategy', '')}`",
            f"- protocol: `{profile.get('protocol', '')}`",
            f"- cases: `{profile.get('cases', 0)}` require_rx=`{profile.get('require_rx', False)}` rx_timeout_s=`{profile.get('rx_timeout_s', 0.0)}`",
        ]
    )
    if schedule_mode and (schedule_mode != "sequential" or (isinstance(max_parallel, int) and max_parallel > 1)):
        schedule_line = f"- schedule: `{schedule_mode}`"
        if isinstance(max_parallel, int) and max_parallel > 1:
            schedule_line = f"{schedule_line} max_parallel=`{max_parallel}`"
        lines.append(schedule_line)


def _append_run_stack_lines(lines: list[str], run_stack: dict[str, Any]) -> None:
    if not isinstance(run_stack, dict) or not run_stack:
        return
    lines.extend(
        [
            "",
            "## Run Stack",
            "",
            f"- adapter: `{run_stack.get('adapter_type', '')}` family=`{run_stack.get('adapter_family', '')}`",
            f"- seed: `{run_stack.get('seed_type', '')}` count=`{run_stack.get('seed_count', 0)}`",
        ]
    )


def _append_oracle_lines(lines: list[str], oracle: dict[str, Any] | None) -> None:
    if not isinstance(oracle, dict) or not oracle:
        return
    oracle_type = str(oracle.get("type") or "").strip()
    if not oracle_type:
        return
    lines.extend(["", "## Oracle", ""])
    lines.append(f"- type: `{oracle_type}`")
    child_oracles = oracle.get("child_oracles")
    if isinstance(child_oracles, list) and child_oracles:
        child_parts: list[str] = []
        for item in child_oracles:
            if not isinstance(item, dict):
                continue
            child_type = str(item.get("type") or "").strip()
            if not child_type:
                continue
            anomalies = int(item.get("anomalies", 0) or 0)
            child_parts.append(f"{child_type}:{anomalies}")
        if child_parts:
            lines.append(f"- child_oracles: `{'; '.join(child_parts)}`")


def _append_template_lines(
    lines: list[str],
    *,
    template_selection: dict[str, Any] | None,
    template_info: dict[str, Any] | None,
) -> None:
    if not isinstance(template_selection, dict) and not isinstance(template_info, dict):
        return

    selection_path = ""
    if isinstance(template_selection, dict):
        resolved_path = template_selection.get("resolved_path")
        if isinstance(resolved_path, str) and resolved_path:
            selection_path = resolved_path

    has_selection = bool(selection_path)
    has_template = isinstance(template_info, dict) and bool(template_info)
    if not has_selection and not has_template:
        return

    lines.extend(["", "## Template", ""])
    if has_selection:
        lines.append(f"- selected_path: `{selection_path}`")

    if has_template and isinstance(template_info, dict):
        path = template_info.get("path")
        if isinstance(path, str) and path:
            lines.append(f"- active_path: `{path}`")
        summary = template_info.get("summary")
        if isinstance(summary, dict) and summary:
            lines.append(
                "- summary: "
                f"responses=`{summary.get('response_rule_count', 0)}` "
                f"sequences=`{summary.get('sequence_template_count', 0)}` "
                f"preconditions=`{summary.get('precondition_count', 0)}` "
                f"transitions=`{summary.get('transition_hint_count', 0)}`"
            )


def _append_result_lines(lines: list[str], *, stats: Any) -> None:
    lines.extend(
        [
            "",
            "## Result",
            "",
            f"- cases: `{stats.cases}`",
            f"- tx: `{stats.tx}`",
            f"- rx: `{stats.rx}`",
            f"- errors: `{stats.errors}`",
            f"- anomalies: `{stats.anomalies}`",
            f"- duration_s: `{stats.duration_s:.3f}`",
        ]
    )


def _append_report_artifact_lines(lines: list[str], summary: dict[str, Any]) -> None:
    lines.extend(["", "## Artifacts", "", "- summary: `artifacts/summary.json`"])
    lines.extend(collect_artifact_lines(summary))


def default_run_id(configs: list[Any]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    digest = hashlib.sha256()
    for cfg in configs:
        digest.update(cfg.sha256.encode("utf-8"))
        digest.update(b"\n")
    return f"{timestamp}-{digest.hexdigest()[:8]}"


def cmd_run(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir).resolve()
    runs_dir = Path(args.runs_dir).resolve()

    configs = load_configs(config_dir)
    if not configs:
        raise SystemExit(f"No config files found in: {config_dir}")

    merged = merge_root_dicts([cfg.data for cfg in configs])
    run_cfg = parse_run_config(config_dir=config_dir, merged=merged)
    inspection = inspect_run_configuration(
        config_dir=run_cfg.config_dir,
        target_cfg=run_cfg.target,
        campaign_cfg=run_cfg.campaign,
        oracle_cfg=run_cfg.oracle,
    )

    run_id = args.run_id or default_run_id(configs)
    run_dir = runs_dir / run_id

    if args.dry_run:
        lines = [
            f"run_id: {run_id}",
            f"config_dir: {config_dir}",
            f"runs_dir: {runs_dir}",
            f"run_dir: {run_dir}",
            "configs:",
        ]
        for cfg in configs:
            lines.append(f"- {cfg.name}  sha256={cfg.sha256}")
        _append_profile_lines(lines, inspection.get("profile", {}))
        _append_run_stack_lines(lines, inspection.get("run_stack", {}))
        _append_template_lines(
            lines,
            template_selection=inspection.get("template_selection"),
            template_info=inspection.get("selected_template"),
        )
        print("\n".join(lines))
        return 0

    paths = create_run_dirs(run_dir)
    for cfg in configs:
        (paths.config_dir / cfg.name).write_bytes(cfg.path.read_bytes())

    manifest = {
        "tool": {"name": "vehfuzz", "version": __version__},
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "config_dir": str(config_dir),
        "runs_dir": str(runs_dir),
        "configs": [
            {"name": cfg.name, "path": str(cfg.path), "sha256": cfg.sha256}
            for cfg in configs
        ],
        "notes": "vehfuzz run",
    }
    write_text(paths.manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2))

    if args.no_exec:
        lines = [
            "# vehfuzz report (no-exec)",
            "",
            f"- run_id: `{run_id}`",
            f"- created_at: `{manifest['created_at']}`",
            "",
            "## Status",
            "",
            "- state: `no_exec`",
        ]
        _append_profile_lines(lines, inspection.get("profile", {}))
        _append_run_stack_lines(lines, inspection.get("run_stack", {}))
        _append_template_lines(
            lines,
            template_selection=inspection.get("template_selection"),
            template_info=inspection.get("selected_template"),
        )
        _append_config_lines(lines, configs)
        lines.append("")
        write_text(paths.report_path, "\n".join(lines))
        print(str(run_dir))
        return 0

    stats = run_campaign(
        run_id=run_id,
        config_dir=run_cfg.config_dir,
        target_cfg=run_cfg.target,
        campaign_cfg=run_cfg.campaign,
        oracle_cfg=run_cfg.oracle,
        paths=paths,
    )
    summary = safe_read_json(paths.artifacts_dir / "summary.json")
    lines = [
        "# vehfuzz report",
        "",
        f"- run_id: `{run_id}`",
        f"- created_at: `{manifest['created_at']}`",
    ]
    _append_result_lines(lines, stats=stats)
    _append_run_stack_lines(lines, summary.get("run_stack", {}) if isinstance(summary, dict) else {})
    _append_oracle_lines(lines, summary.get("oracle", {}) if isinstance(summary, dict) else {})
    _append_profile_lines(lines, inspection.get("profile", {}))
    _append_template_lines(
        lines,
        template_selection=summary.get("template_selection", {}) if isinstance(summary, dict) else {},
        template_info=summary.get("active_template", {}) if isinstance(summary, dict) else {},
    )

    health_lines = collect_runtime_health_lines(summary)
    if health_lines:
        lines.extend(["", "## Runtime Health", ""])
        lines.extend(health_lines)

    _append_config_lines(lines, configs)
    _append_report_artifact_lines(lines, summary)

    lines.append("")
    write_text(paths.report_path, "\n".join(lines))

    if args.output_junit:
        junit_path = Path(args.output_junit).resolve()
        oracle_summary = summary.get("oracle") if isinstance(summary, dict) else None
        findings_payload = safe_read_json(paths.artifacts_dir / "findings.json")
        findings = findings_payload.get("findings") if isinstance(findings_payload, dict) else None
        if isinstance(oracle_summary, dict) and isinstance(findings, list) and findings:
            oracle_summary = {
                **oracle_summary,
                "findings": findings,
            }
        write_junit_xml(
            junit_path,
            run_id=run_id,
            campaign_name=str(run_cfg.campaign.get("name", "campaign")),
            stats={
                "cases": stats.cases,
                "tx": stats.tx,
                "rx": stats.rx,
                "errors": stats.errors,
                "anomalies": stats.anomalies,
                "duration_s": stats.duration_s,
            },
            oracle_summary=oracle_summary if isinstance(oracle_summary, dict) else None,
            summary=summary,
        )

    print(str(run_dir))
    if args.ci:
        return EXIT_ANOMALIES if stats.anomalies > 0 else EXIT_OK
    return 0
