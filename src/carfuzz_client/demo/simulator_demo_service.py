from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from carfuzz_client.demo.demo_result_parser import SimFuzzSummary, parse_summary_file
from carfuzz_client.reports.sim_fuzz_report import write_sim_fuzz_report


LOCALHOST = "127.0.0.1"
DEFAULT_PORT = 17001


@dataclass(slots=True, frozen=True)
class SimFuzzDemoResult:
    summary: SimFuzzSummary
    summary_path: Path
    report_path: Path
    run_dir: Path


def run_simulator_demo(
    *,
    out_dir: str | Path,
    repo_root: str | Path | None = None,
    host: str = LOCALHOST,
    port: int = DEFAULT_PORT,
    timeout_s: float = 30.0,
) -> SimFuzzDemoResult:
    root = Path(repo_root).resolve() if repo_root is not None else Path(__file__).resolve().parents[3]
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    _assert_simulator_boundary(root=root, host=host, port=port)

    run_dir = _run_real_demo(
        root=root,
        out_dir=output_dir,
        host=host,
        port=port,
        timeout_s=timeout_s,
    )
    summary_path = run_dir / "artifacts" / "summary.json"
    vehfuzz_summary = parse_summary_file(summary_path)
    summary = SimFuzzSummary(
        mode="real-run",
        run_dir=str(run_dir),
        cases=vehfuzz_summary.cases,
        tx=vehfuzz_summary.tx,
        rx=vehfuzz_summary.rx,
        errors=vehfuzz_summary.errors,
        anomalies=vehfuzz_summary.anomalies,
        duration_s=vehfuzz_summary.duration_s,
    )
    client_summary_path = _write_client_summary(output_dir, summary)
    report = write_sim_fuzz_report(
        output_dir,
        summary=summary,
        run_dir=run_dir,
    )
    return SimFuzzDemoResult(
        summary=summary,
        summary_path=client_summary_path,
        report_path=report,
        run_dir=run_dir,
    )


def _write_client_summary(out_dir: Path, summary: SimFuzzSummary) -> Path:
    summary_path = out_dir / "sim_fuzz_summary.json"
    summary_path.write_text(
        json.dumps(summary.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return summary_path


def _assert_simulator_boundary(*, root: Path, host: str, port: int) -> None:
    if host != LOCALHOST:
        raise ValueError("v0.1 simulator demo only allows host 127.0.0.1")
    if int(port) != DEFAULT_PORT:
        raise ValueError("v0.1 simulator demo only allows the bundled port 17001")

    config_dir = root / "configs" / "baselines" / "uds-udp-sim-basic"
    target_text = (config_dir / "target.yaml").read_text(encoding="utf-8").lower()
    if "type: udp" not in target_text or "host: 127.0.0.1" not in target_text:
        raise ValueError("uds-udp-sim-basic baseline must use UDP loopback")
    forbidden = ("type: socketcan", "type: isotp", "type: doip", "host: 0.0.0.0")
    if any(token in target_text for token in forbidden):
        raise ValueError("v0.1 simulator demo baseline must not target real CAN/DoIP")


def _run_real_demo(
    *,
    root: Path,
    out_dir: Path,
    host: str,
    port: int,
    timeout_s: float,
) -> Path:
    ready_file = out_dir / "simulator.ready"
    runs_dir = out_dir / "runs"
    run_id = f"carfuzz-client-sim-demo-{time.strftime('%Y%m%d-%H%M%S')}-{int(time.monotonic() * 1000)}"
    simulator_script = root / "scripts" / "simulators" / "uds_udp_simulator.py"
    vehfuzz_script = root / "scripts" / "vehfuzz.py"
    config_dir = root / "configs" / "baselines" / "uds-udp-sim-basic"

    simulator = subprocess.Popen(
        [
            *_script_runner_prefix(),
            str(simulator_script),
            "--host",
            host,
            "--port",
            str(port),
            "--ready-file",
            str(ready_file),
        ],
        cwd=str(root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_ready_file(ready_file, simulator, timeout_s=min(5.0, timeout_s))
        completed = subprocess.run(
            [
                *_script_runner_prefix(),
                str(vehfuzz_script),
                "run",
                "--config-dir",
                str(config_dir),
                "--runs-dir",
                str(runs_dir),
                "--run-id",
                run_id,
            ],
            cwd=str(root),
            text=True,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                "vehfuzz simulator demo failed: "
                f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
            )
        run_dir = runs_dir / run_id
        if not (run_dir / "artifacts" / "summary.json").exists():
            raise RuntimeError(f"vehfuzz demo summary not found under {run_dir}")
        return run_dir
    finally:
        if simulator.poll() is None:
            simulator.terminate()
            try:
                simulator.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                simulator.kill()
                simulator.wait(timeout=5.0)
        else:
            simulator.wait(timeout=5.0)


def _wait_for_ready_file(path: Path, process: subprocess.Popen, *, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            stdout, stderr = process.communicate(timeout=1.0)
            raise RuntimeError(
                "UDS UDP simulator exited before ready: "
                f"stdout={stdout!r} stderr={stderr!r}"
            )
        time.sleep(0.05)
    raise TimeoutError(f"UDS UDP simulator did not become ready within {timeout_s} seconds")


def _script_runner_prefix() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "--carfuzz-run-script"]
    return [sys.executable]
