from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class LoadedConfig:
    name: str
    path: Path
    sha256: str
    data: Any


def project_root() -> Path:
    return Path(__file__).resolve().parents[3]


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def collect_config_files(config_dir: Path) -> list[Path]:
    if not config_dir.exists():
        return []
    files: set[Path] = set()
    for pattern in ("*.yaml", "*.yml", "*.json"):
        files.update(config_dir.glob(pattern))
    return sorted(files, key=lambda path: path.name.lower())


def load_config_file(path: Path) -> Any:
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        with path.open("r", encoding="utf-8") as handle:
            return yaml.safe_load(handle)
    if suffix == ".json":
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    raise ValueError(f"Unsupported config file type: {path.name}")


def load_configs(config_dir: Path) -> list[LoadedConfig]:
    return [
        LoadedConfig(
            name=path.name,
            path=path.resolve(),
            sha256=sha256_file(path),
            data=load_config_file(path),
        )
        for path in collect_config_files(config_dir)
    ]


def write_text(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8", newline="\n")


def safe_read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def collect_artifact_lines(summary: dict[str, Any]) -> list[str]:
    artifacts = summary.get("artifacts")
    if isinstance(artifacts, dict) and artifacts:
        lines: list[str] = []
        preferred_order = (
            "events",
            "testcases",
            "replay_session",
            "reverse_active_template",
            "reverse_analysis",
            "reverse_protocol_template",
            "evidences",
            "findings",
        )
        for key in preferred_order:
            value = artifacts.get(key)
            if isinstance(value, str) and value:
                lines.append(f"- {key}: `{value}`")
        if lines:
            return lines
    return [
        "- events: `artifacts/events.jsonl`",
        "- summary: `artifacts/summary.json`",
    ]


def collect_runtime_health_lines(summary: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    metrics = summary.get("metrics")
    if isinstance(metrics, dict):
        execution = metrics.get("execution")
        parsing = metrics.get("parsing")
        execution_total = int(execution.get("total_executed", 0)) if isinstance(execution, dict) else 0
        parsing_total = int(parsing.get("total_parsed", 0)) if isinstance(parsing, dict) else 0
        overall = metrics.get("overall")
        if isinstance(overall, dict) and (execution_total > 0 or parsing_total > 0):
            status = overall.get("status")
            if status is not None:
                lines.append(f"- metrics_status: `{status}`")
            summary_fields = overall.get("summary")
            if isinstance(summary_fields, dict):
                parsing_accuracy = summary_fields.get("parsing_accuracy")
                if parsing_accuracy is not None:
                    lines.append(f"- parsing_accuracy: `{parsing_accuracy}`")
                execution_success_rate = summary_fields.get("execution_success_rate")
                if execution_success_rate is not None:
                    lines.append(f"- execution_success_rate: `{execution_success_rate}`")
                runtime_errors = summary_fields.get("runtime_errors")
                if runtime_errors is not None:
                    lines.append(f"- runtime_errors: `{runtime_errors}`")

    monitor = summary.get("monitor")
    if isinstance(monitor, dict):
        buses = monitor.get("buses")
        bus_count = int(buses.get("count", 0)) if isinstance(buses, dict) else 0
        if isinstance(buses, dict) and bus_count > 0:
            error_rate = buses.get("error_rate")
            if error_rate is not None:
                lines.append(f"- monitor_error_rate_percent: `{error_rate}`")
        alerts = monitor.get("alerts_triggered")
        if alerts is not None and (int(alerts) > 0 or bus_count > 0):
            lines.append(f"- monitor_alerts_triggered: `{alerts}`")
    return lines


def parse_cli_scalar(value: str) -> Any:
    lowered = value.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered == "null":
        return None
    try:
        return int(value, 10)
    except ValueError:
        try:
            return float(value)
        except ValueError:
            return value


def parse_key_value_pairs(items: list[str] | None) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for item in items or []:
        if "=" not in item:
            raise ValueError(f"adapter option must use key=value form: {item}")
        key, raw_value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"adapter option key is empty: {item}")
        parsed[key] = parse_cli_scalar(raw_value.strip())
    return parsed
