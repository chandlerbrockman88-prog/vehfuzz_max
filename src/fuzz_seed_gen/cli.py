from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import sys

from .catalog import build_message_catalog
from .config import PipelineConfig
from .exporters.vehfuzz_config import DEFAULT_GRADES, export_vehfuzz_config
from .interactions import build_interaction_map, build_response_lookup
from .normalization import (
    load_raw_jsonl,
    normalize_records,
    validate_raw_rows,
    write_normalized_jsonl,
)
from .package import build_protocol_knowledge_package
from .seeds import build_seed_plan
from .templates import build_templates


def _print_validation_messages(
    errors: list[str],
    warnings: list[str],
) -> None:
    for message in warnings:
        print(f"WARNING: {message}", file=sys.stderr)
    for message in errors:
        print(f"ERROR: {message}", file=sys.stderr)


def _load_and_validate_input(input_path: Path) -> list[dict]:
    raw_rows = load_raw_jsonl(input_path)
    errors, warnings = validate_raw_rows(raw_rows)
    _print_validation_messages(errors, warnings)
    if errors:
        raise ValueError(f"input validation failed for {input_path}")
    return raw_rows


def _pipeline_config_from_args(args: argparse.Namespace) -> PipelineConfig:
    return PipelineConfig(
        interaction_window_ms=args.interaction_window_ms,
        max_interaction_examples=args.max_interaction_examples,
        seed_strategy=args.seed_strategy,
        max_seeds_per_class=args.max_seeds_per_class,
    )


def _add_pipeline_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--interaction-window-ms",
        type=float,
        default=500.0,
        help="Maximum request/response pairing window in milliseconds.",
    )
    parser.add_argument(
        "--max-interaction-examples",
        type=int,
        default=3,
        help="Maximum number of example request/response pairs to store per class pair.",
    )
    parser.add_argument(
        "--seed-strategy",
        choices=["representative", "first_n_unique", "all_unique"],
        default="representative",
        help="Seed selection strategy per message class.",
    )
    parser.add_argument(
        "--max-seeds-per-class",
        type=int,
        default=3,
        help="Maximum number of seeds to export per message class.",
    )


def _run_pipeline(
    input_path: Path,
    sample_id: str,
    out_dir: Path,
    config: PipelineConfig,
) -> Path:
    raw_rows = _load_and_validate_input(input_path)
    records = normalize_records(raw_rows, sample_id=sample_id)
    catalog, record_to_class = build_message_catalog(records)
    interactions = build_interaction_map(
        records,
        record_to_class,
        window_ms=config.interaction_window_ms,
        max_examples=config.max_interaction_examples,
    )
    response_lookup = build_response_lookup(interactions)
    templates = build_templates(catalog, records, record_to_class, response_lookup)
    seed_plan = build_seed_plan(
        records,
        record_to_class,
        strategy=config.seed_strategy,
        max_seeds_per_class=config.max_seeds_per_class,
    )
    package_dir = build_protocol_knowledge_package(
        out_dir=out_dir,
        records=records,
        catalog=catalog,
        interactions=interactions,
        templates=templates,
        seed_plan=seed_plan,
        run_config=config,
    )
    return package_dir


def _cmd_demo(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    fixture = repo_root / "fixtures" / "demo_trace.jsonl"
    package_dir = _run_pipeline(
        input_path=fixture,
        sample_id="demo_trace",
        out_dir=Path(args.out),
        config=_pipeline_config_from_args(args),
    )
    print(f"Demo package generated at: {package_dir}")
    return 0


def _cmd_build_package(args: argparse.Namespace) -> int:
    package_dir = _run_pipeline(
        input_path=Path(args.input),
        sample_id=args.sample_id,
        out_dir=Path(args.out),
        config=_pipeline_config_from_args(args),
    )
    print(f"Package generated at: {package_dir}")
    return 0


def _cmd_normalize(args: argparse.Namespace) -> int:
    records = normalize_records(
        _load_and_validate_input(Path(args.input)),
        sample_id=args.sample_id,
    )
    write_normalized_jsonl(records, Path(args.out))
    print(f"Normalized records written to: {args.out}")
    return 0


def _cmd_export_vehfuzz_config(args: argparse.Namespace) -> int:
    package_dir = Path(args.package).resolve()
    out_dir = Path(args.out).resolve()
    baseline_dir = Path(args.baseline_dir).resolve() if args.baseline_dir else None
    grades = [grade.strip() for grade in args.include_grades.split(",") if grade.strip()]
    repo_root = Path(__file__).resolve().parents[2]

    summary = export_vehfuzz_config(
        package_dir=package_dir,
        protocol=args.protocol,
        out_dir=out_dir,
        baseline_dir=baseline_dir,
        include_grades=grades,
        repo_root=repo_root,
    )

    print(f"vehfuzz config written to: {summary['out_dir']}")
    print(f"  seeds.hex            : {summary['seeds_path']}")
    print(f"  seeds.manifest.json  : {summary['seeds_manifest']}")
    print(f"  seed_count           : {summary['seed_count']}")
    print(f"  grade_counts         : {summary['grade_counts']}")
    print(f"  message_classes      : {summary['message_classes']}")
    if summary["baseline_dir"]:
        print(f"  baseline_dir         : {summary['baseline_dir']}")
    else:
        print("  baseline_dir         : (none — placeholder configs written)")
    for name, path in summary["configs"].items():
        print(f"  {name:<21}: {path}")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    raw_rows = load_raw_jsonl(input_path)
    errors, warnings = validate_raw_rows(raw_rows)
    _print_validation_messages(errors, warnings)
    if errors:
        print(
            f"Validation failed for {input_path}: "
            f"{len(errors)} error(s), {len(warnings)} warning(s)."
        )
        return 1

    records = normalize_records(raw_rows, sample_id=args.sample_id)
    protocol_counts = Counter(record.protocol for record in records)
    direction_counts = Counter(record.direction for record in records)
    print(
        f"Validation passed for {input_path}: "
        f"{len(records)} row(s), {len(warnings)} warning(s)."
    )
    print(
        "Protocols: "
        + ", ".join(
            f"{protocol}={count}"
            for protocol, count in sorted(protocol_counts.items())
        )
    )
    print(
        "Directions: "
        + ", ".join(
            f"{direction}={count}"
            for direction, count in sorted(direction_counts.items())
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fuzz-seed-gen",
        description="Automotive fuzz seed generation pipeline.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="Run the bundled demo fixture.")
    demo.add_argument("--out", required=True, help="Output directory.")
    _add_pipeline_arguments(demo)
    demo.set_defaults(func=_cmd_demo)

    normalize = subparsers.add_parser("normalize", help="Normalize raw jsonl records.")
    normalize.add_argument("--input", required=True, help="Input jsonl file.")
    normalize.add_argument("--sample-id", required=True, help="Sample identifier.")
    normalize.add_argument("--out", required=True, help="Output normalized jsonl path.")
    normalize.set_defaults(func=_cmd_normalize)

    validate = subparsers.add_parser(
        "validate",
        help="Validate raw jsonl input against the current data contract.",
    )
    validate.add_argument("--input", required=True, help="Input jsonl file.")
    validate.add_argument(
        "--sample-id",
        default="validation_sample",
        help="Sample identifier used for validation normalization.",
    )
    validate.set_defaults(func=_cmd_validate)

    build_package = subparsers.add_parser(
        "build-package",
        help="Build a ProtocolKnowledgePackage from raw jsonl records.",
    )
    build_package.add_argument("--input", required=True, help="Input jsonl file.")
    build_package.add_argument("--sample-id", required=True, help="Sample identifier.")
    build_package.add_argument("--out", required=True, help="Output directory.")
    _add_pipeline_arguments(build_package)
    build_package.set_defaults(func=_cmd_build_package)

    export_vehfuzz = subparsers.add_parser(
        "export-vehfuzz-config",
        help="Export a vehfuzz run config-dir from a ProtocolKnowledgePackage.",
    )
    export_vehfuzz.add_argument(
        "--package",
        required=True,
        help="Path to a ProtocolKnowledgePackage directory.",
    )
    export_vehfuzz.add_argument(
        "--protocol",
        required=True,
        help="Protocol filter (e.g. uds, doip, someip, can). Matches templates[].protocol.",
    )
    export_vehfuzz.add_argument(
        "--out",
        required=True,
        help="Destination config-dir to materialize.",
    )
    export_vehfuzz.add_argument(
        "--baseline-dir",
        default=None,
        help=(
            "Optional baseline config-dir (target/campaign/oracle.yaml) to copy. "
            "Defaults to configs/baselines/<protocol>-udp-sim-basic or "
            "configs/baselines/<protocol>-basic when present."
        ),
    )
    export_vehfuzz.add_argument(
        "--include-grades",
        default=",".join(DEFAULT_GRADES),
        help="Comma-separated grades to keep (default: high,medium).",
    )
    export_vehfuzz.set_defaults(func=_cmd_export_vehfuzz_config)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
