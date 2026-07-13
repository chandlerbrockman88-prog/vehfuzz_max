#!/usr/bin/env python3
from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    app_path = repo_root / "src" / "carfuzz_client" / "ui" / "app.py"
    return subprocess.call(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            str(app_path),
            "--server.headless",
            "false",
            *sys.argv[1:],
        ],
        cwd=str(repo_root),
    )


if __name__ == "__main__":
    raise SystemExit(main())

