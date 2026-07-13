from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml

from vehfuzz import __version__
from vehfuzz.adapters.pool import create_adapter_pool
from vehfuzz.cli.common import (
    collect_artifact_lines,
    parse_key_value_pairs,
    write_text,
)
from vehfuzz.config.models import build_test_target
from vehfuzz.core.plugins import create_protocol, load_builtin_plugins
from vehfuzz.output.artifacts import ArtifactPaths, create_run_dirs
from vehfuzz.runners.discover import run_discover_session


def _discover_artifacts() -> dict[str, str]:
    return {
        "events": "artifacts/events.jsonl",
        "analysis": "artifacts/reverse/analysis.json",
        "protocol_template": "artifacts/reverse/protocol_template.json",
    }


def _write_discover_summary(paths: ArtifactPaths, summary: dict[str, object]) -> None:
    (paths.artifacts_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def cmd_discover(args: argparse.Namespace) -> int:
    runs_dir = Path(args.runs_dir).resolve()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    run_id = args.run_id or f"discover-{timestamp}"
    run_dir = runs_dir / run_id
    campaign_name = f"discover-{args.protocol}"

    adapter_cfg: dict[str, object] = {
        "type": args.adapter_type,
        "channel": args.channel,
    }
    if args.bitrate:
        adapter_cfg["bitrate"] = args.bitrate
    if args.adapter_path:
        adapter_cfg["path"] = args.adapter_path
    adapter_cfg.update(parse_key_value_pairs(args.adapter_option))

    if args.mode == "offline" and args.adapter_type != "pcap_replay":
        raise ValueError("discover offline mode requires --adapter-type pcap_replay")

    target_cfg = {
        "name": args.target_name,
        "entrypoint": args.entrypoint,
        "adapter": adapter_cfg,
    }
    reverse_cfg = {
        "min_samples": args.min_samples,
        "max_field_len": args.max_field_len,
        "constant_threshold": args.constant_threshold,
        "similarity_threshold": args.similarity_threshold,
        "max_clusters": args.max_clusters,
        "max_latency_s": args.max_latency,
    }

    if args.dry_run:
        print(f"run_id: {run_id}")
        print(f"runs_dir: {runs_dir}")
        print(f"adapter: {args.adapter_type} @ {args.channel}")
        print(f"protocol: {args.protocol}")
        print(f"duration: {args.duration}s")
        print(f"mode: {args.mode}")
        return 0

    paths = create_run_dirs(run_dir)
    generated_cfg = {
        "target": target_cfg,
        "campaign": {
            "name": campaign_name,
            "protocol": args.protocol,
            "mode": args.mode,
            "duration_s": args.duration,
            "rx_timeout_s": args.rx_timeout,
            "reverse_analysis": reverse_cfg,
        },
    }
    write_text(
        paths.config_dir / "discover_generated.yaml",
        yaml.dump(generated_cfg, default_flow_style=False, allow_unicode=True),
    )

    manifest = {
        "tool": {"name": "vehfuzz", "version": __version__},
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "command": "discover",
        "configs": [{"name": "discover_generated.yaml", "source": "cli"}],
    }
    write_text(paths.manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2))

    load_builtin_plugins()
    target_model = build_test_target(target_cfg=target_cfg)
    protocol = create_protocol(args.protocol, {"__config_dir": str(paths.config_dir)})
    adapter_pool = create_adapter_pool(
        adapter_type=args.adapter_type,
        adapter_cfg=target_cfg["adapter"],
        requested_size=1,
    )

    start_time = datetime.now(timezone.utc)
    try:
        rx, errors, reverse_summary = run_discover_session(
            run_id=run_id,
            campaign_name=campaign_name,
            protocol_type=args.protocol,
            protocol=protocol,
            adapter_pool=adapter_pool,
            paths=paths,
            duration_s=args.duration,
            reverse_cfg=reverse_cfg,
            rx_timeout_s=args.rx_timeout,
        )
    finally:
        adapter_pool.close_all()

    duration_s = (datetime.now(timezone.utc) - start_time).total_seconds()
    artifacts = _discover_artifacts()
    summary = {
        "run_id": run_id,
        "campaign": campaign_name,
        "command": "discover",
        "mode": args.mode,
        "protocol": args.protocol,
        "adapter": adapter_cfg,
        "target": target_model.to_dict(),
        "artifacts": artifacts,
        "stats": {
            "captured_messages": rx,
            "errors": errors,
            "duration_s": duration_s,
        },
        "reverse_analysis": reverse_summary,
    }
    _write_discover_summary(paths, summary)

    lines = [
        "# vehfuzz discover report",
        "",
        f"- run_id: `{run_id}`",
        f"- created_at: `{manifest['created_at']}`",
        f"- adapter: `{args.adapter_type}` @ `{args.channel}`",
        f"- protocol: `{args.protocol}`",
        f"- duration: `{args.duration}s`",
        "",
        "## Results",
        "",
        f"- captured_messages: `{rx}`",
        f"- errors: `{errors}`",
        f"- duration_s: `{duration_s:.3f}`",
        "",
        "## Artifacts",
        "",
    ]
    lines.extend(collect_artifact_lines(summary))

    if isinstance(reverse_summary, dict):
        lines.extend(["", "## Reverse Analysis", ""])
        lines.append(f"- fields_discovered: `{reverse_summary.get('template_fields', 0)}`")
        lines.append(f"- clusters: `{reverse_summary.get('clusters', 0)}`")
        lines.append(f"- request_response_pairs: `{reverse_summary.get('correlated_pairs', 0)}`")
        lines.append(f"- response_rules: `{reverse_summary.get('response_rule_count', 0)}`")
        grouping_strategy = reverse_summary.get("grouping_strategy")
        if grouping_strategy:
            lines.append(f"- grouping_strategy: `{grouping_strategy}`")
        lines.append(f"- parsed_ok: `{reverse_summary.get('parsed_ok', 0)}`")
        lines.append(f"- parsed_errors: `{reverse_summary.get('parsed_errors', 0)}`")
        parsed_message_summary = reverse_summary.get("parsed_message_summary")
        if isinstance(parsed_message_summary, dict):
            analysis_groups = parsed_message_summary.get("analysis_groups")
            if isinstance(analysis_groups, dict):
                lines.append(f"- analysis_groups: `{len(analysis_groups)}`")
        lines.append("- protocol_template: `artifacts/reverse/protocol_template.json`")
        lines.append("- analysis: `artifacts/reverse/analysis.json`")
    lines.append("")
    write_text(paths.report_path, "\n".join(lines))

    print(str(run_dir))
    return 0
