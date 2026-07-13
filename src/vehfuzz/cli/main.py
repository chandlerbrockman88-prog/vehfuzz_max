from __future__ import annotations

import argparse

from vehfuzz import __version__
from vehfuzz.cli.common import project_root
from vehfuzz.cli.discover_command import cmd_discover
from vehfuzz.cli.run_command import cmd_run


def build_parser() -> argparse.ArgumentParser:
    root = project_root()
    default_config_dir = root / "configs"
    default_runs_dir = root / "runs"

    parser = argparse.ArgumentParser(
        prog="vehfuzz",
        description="vehfuzz - headless automotive black-box fuzzing platform",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    run_p = subparsers.add_parser("run", help="Create a run directory from configs")
    run_p.add_argument(
        "--config-dir",
        default=str(default_config_dir),
        help="Directory containing *.yaml/*.yml/*.json configs (default: %(default)s)",
    )
    run_p.add_argument(
        "--runs-dir",
        default=str(default_runs_dir),
        help="Directory to place run artifacts (default: %(default)s)",
    )
    run_p.add_argument("--run-id", default=None, help="Override run_id")
    run_p.add_argument("--dry-run", action="store_true", help="Print what would be done without creating files")
    run_p.add_argument("--no-exec", action="store_true", help="Create run directory and snapshots only")
    run_p.add_argument(
        "--output-junit",
        default=None,
        metavar="PATH",
        help="Write JUnit XML report to PATH",
    )
    run_p.add_argument("--ci", action="store_true", help="CI mode: exit 0=clean, 1=anomalies found, 2=error")
    run_p.set_defaults(func=cmd_run)

    disc_p = subparsers.add_parser(
        "discover",
        help="Passive listen + reverse-analyze traffic",
    )
    disc_p.add_argument("--adapter-type", default="socketcan", help="Adapter plugin name (default: %(default)s)")
    disc_p.add_argument("--channel", default="can0", help="Adapter channel / interface (default: %(default)s)")
    disc_p.add_argument("--bitrate", type=int, default=None, help="CAN bitrate (optional, adapter-specific)")
    disc_p.add_argument("--adapter-path", default=None, help="Adapter file path when required")
    disc_p.add_argument(
        "--adapter-option",
        action="append",
        default=[],
        help="Extra adapter option in key=value form; can be repeated",
    )
    disc_p.add_argument("--protocol", default="raw", help="Protocol plugin name (default: %(default)s)")
    disc_p.add_argument("--duration", type=float, default=30.0, help="Listen duration in seconds (default: %(default)s)")
    disc_p.add_argument("--rx-timeout", type=float, default=0.2, help="Single receive timeout in seconds")
    disc_p.add_argument("--mode", choices=["online", "offline"], default="online", help="Run mode")
    disc_p.add_argument("--target-name", default="target", help="Target label (default: %(default)s)")
    disc_p.add_argument("--entrypoint", default="external_interface", help="Target entrypoint (default: %(default)s)")
    disc_p.add_argument(
        "--runs-dir",
        default=str(default_runs_dir),
        help="Directory to place run artifacts (default: %(default)s)",
    )
    disc_p.add_argument("--run-id", default=None, help="Override run_id")
    disc_p.add_argument("--dry-run", action="store_true", help="Print config only")
    disc_p.add_argument("--min-samples", type=int, default=5)
    disc_p.add_argument("--max-field-len", type=int, default=8)
    disc_p.add_argument("--constant-threshold", type=float, default=0.95)
    disc_p.add_argument("--similarity-threshold", type=float, default=0.6)
    disc_p.add_argument("--max-clusters", type=int, default=50)
    disc_p.add_argument("--max-latency", type=float, default=1.0)
    disc_p.set_defaults(func=cmd_discover)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
