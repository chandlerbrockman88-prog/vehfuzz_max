"""UDS UDP simulator lifecycle management.

The UI auto-starts the bundled simulator on launch and tears it down on
exit. Idempotent: re-calls don't double-spawn while the previous process
is still alive.
"""

from __future__ import annotations

import atexit
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import streamlit as st

from carfuzz_ui.paths import repo_root
from carfuzz_ui.state import KEY_SIMULATOR_PROC


SIMULATOR_HOST = "127.0.0.1"
SIMULATOR_PORT = 17001


def _port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return True
    return False


def ensure_simulator() -> dict[str, object]:
    """Ensure the bundled UDS UDP simulator is reachable on 127.0.0.1:17001.

    Returns a small status dict describing what was found / started.
    """

    info: dict[str, object] = {"host": SIMULATOR_HOST, "port": SIMULATOR_PORT}

    proc: subprocess.Popen | None = st.session_state.get(KEY_SIMULATOR_PROC)
    if proc is not None and proc.poll() is None:
        info["managed"] = True
        info["pid"] = proc.pid
        info["status"] = "running"
        return info

    if _port_in_use(SIMULATOR_HOST, SIMULATOR_PORT):
        # An external simulator (or a previous session) is already listening.
        info["managed"] = False
        info["pid"] = None
        info["status"] = "external"
        return info

    ready_file = Path(tempfile.gettempdir()) / "carfuzz_ui_uds_sim_ready"
    if ready_file.exists():
        ready_file.unlink()

    script = repo_root() / "scripts" / "simulators" / "uds_udp_simulator.py"
    args = [
        sys.executable or "python3",
        str(script),
        "--host",
        SIMULATOR_HOST,
        "--port",
        str(SIMULATOR_PORT),
        "--ready-file",
        str(ready_file),
    ]
    proc = subprocess.Popen(
        args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        preexec_fn=os.setsid if hasattr(os, "setsid") else None,
    )
    st.session_state[KEY_SIMULATOR_PROC] = proc
    atexit.register(_terminate_proc, proc)

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if ready_file.exists():
            break
        if proc.poll() is not None:
            info["managed"] = True
            info["pid"] = proc.pid
            info["status"] = f"exited:{proc.returncode}"
            return info
        time.sleep(0.05)

    info["managed"] = True
    info["pid"] = proc.pid
    info["status"] = "running" if proc.poll() is None else f"exited:{proc.returncode}"
    return info


def stop_simulator() -> None:
    proc: subprocess.Popen | None = st.session_state.get(KEY_SIMULATOR_PROC)
    if proc is None:
        return
    _terminate_proc(proc)
    st.session_state[KEY_SIMULATOR_PROC] = None


def _terminate_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, OSError):
        return
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except (ProcessLookupError, OSError):
            pass
