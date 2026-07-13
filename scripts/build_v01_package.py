#!/usr/bin/env python3
from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
import os
from pathlib import Path


PACKAGE_NAME = "CarFuzz_Client_v0.1_Internal_Test"
EXE_NAME = "CarFuzzClient.exe"
SPEC_PATH = Path("build") / "carfuzz_client_v01.spec"
PYINSTALLER_DIST = Path("dist") / "_pyinstaller_v01"
PYINSTALLER_WORK = Path("build") / "_pyinstaller_v01_work"
PACKAGE_DIR = Path("dist") / PACKAGE_NAME
PACKAGE_ZIP = Path("dist") / f"{PACKAGE_NAME}.zip"
PYINSTALLER_TIMEOUT_S = int(os.environ.get("CARFUZZ_PYINSTALLER_TIMEOUT_S", "180"))


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    _assert_project_root(root)

    print("[1/6] Running compileall...")
    _run([sys.executable, "-m", "compileall", "-q", "src", "tests", "scripts"], cwd=root)

    print("[2/6] Running unittest...")
    _run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=root)

    print("[3/6] Cleaning old package outputs...")
    _clean_outputs(root)

    print("[4/6] Building PyInstaller onedir package when available...")
    exe_built = _run_pyinstaller(root)

    print("[5/6] Copying package resources...")
    _copy_runtime_resources(root)
    _prune_delivery_package(root)
    _write_package_readme(root, exe_built=exe_built)
    _write_packaging_status(root, exe_built=exe_built)
    _make_package_writable(root)
    _validate_package_contents(root)

    print("[6/6] Creating zip...")
    _zip_package(root)

    exe_path = (root / PACKAGE_DIR / EXE_NAME).resolve()
    zip_path = (root / PACKAGE_ZIP).resolve()
    print("")
    print("CarFuzz Client v0.1 internal test package is ready.")
    print(f"exe path: {exe_path if exe_path.exists() else 'NOT GENERATED'}")
    print(f"zip path: {zip_path}")
    print("start: double-click CarFuzzClient.exe, or use start_client.bat fallback.")
    print("check: open http://127.0.0.1:8501 and load the bundled sample CSV.")
    if not exe_built:
        print("known issue: PyInstaller is not available or failed in this environment; fallback package was generated.")
    return 0


def _assert_project_root(root: Path) -> None:
    required = [
        root / "pyproject.toml",
        root / "src" / "carfuzz_client" / "ui" / "app.py",
        root / "sample_data" / "样例数据.csv",
        root / "configs" / "baselines" / "uds-udp-sim-basic",
    ]
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        raise SystemExit("not at project root or required files are missing: " + ", ".join(missing))


def _run(command: list[str], *, cwd: Path) -> None:
    completed = subprocess.run(command, cwd=str(cwd), text=True)
    if completed.returncode != 0:
        raise SystemExit(completed.returncode)


def _clean_outputs(root: Path) -> None:
    for relative in (PACKAGE_DIR, PACKAGE_ZIP, PYINSTALLER_DIST, PYINSTALLER_WORK):
        target = (root / relative).resolve()
        _ensure_inside(root, target)
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()
    (root / PACKAGE_DIR).mkdir(parents=True, exist_ok=True)


def _run_pyinstaller(root: Path) -> bool:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller is not installed; generating fallback package without exe.")
        return False

    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        str(PYINSTALLER_DIST),
        "--workpath",
        str(PYINSTALLER_WORK),
        str(SPEC_PATH),
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=str(root),
            text=True,
            timeout=PYINSTALLER_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        print(
            "PyInstaller timed out after "
            f"{PYINSTALLER_TIMEOUT_S} seconds; generating fallback package without exe."
        )
        return False
    if completed.returncode != 0:
        print("PyInstaller failed; generating fallback package without exe.")
        return False

    generated_dir = root / PYINSTALLER_DIST / "CarFuzzClient"
    if not generated_dir.exists():
        print(f"PyInstaller output not found: {generated_dir}")
        return False

    shutil.copytree(generated_dir, root / PACKAGE_DIR, dirs_exist_ok=True)
    exe_path = root / PACKAGE_DIR / EXE_NAME
    return exe_path.exists()


def _copy_runtime_resources(root: Path) -> None:
    package = root / PACKAGE_DIR

    _copytree(root / "sample_data", package / "sample_data")
    _copytree(
        root / "configs" / "baselines" / "uds-udp-sim-basic",
        package / "configs" / "baselines" / "uds-udp-sim-basic",
    )
    for package_name in ("carfuzz_client", "fuzz_seed_gen", "vehfuzz"):
        _copytree(root / "src" / package_name, package / "src" / package_name)

    (package / "scripts" / "simulators").mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / "scripts" / "vehfuzz.py", package / "scripts" / "vehfuzz.py")
    shutil.copy2(
        root / "scripts" / "simulators" / "uds_udp_simulator.py",
        package / "scripts" / "simulators" / "uds_udp_simulator.py",
    )
    shutil.copy2(root / "start_client.bat", package / "start_client.bat")
    shutil.copy2(root / "使用说明.md", package / "使用说明.md")
    shutil.copy2(root / "测试边界说明.md", package / "测试边界说明.md")

    (package / "output").mkdir(parents=True, exist_ok=True)
    (package / "logs").mkdir(parents=True, exist_ok=True)
    (package / "output" / "README.txt").write_text(
        "CarFuzz Client output directory. Generated reports and result packages are written here.\n",
        encoding="utf-8",
    )


def _copytree(src: Path, dst: Path) -> None:
    shutil.copytree(
        src,
        dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(
            "__pycache__",
            "*.pyc",
            "*.pyo",
            ".pytest_cache",
            ".mypy_cache",
        ),
    )


def _write_package_readme(root: Path, *, exe_built: bool) -> None:
    package = root / PACKAGE_DIR
    lines = [
        "# CarFuzz Client v0.1 内部试测包",
        "",
        "## 启动",
        "",
        "优先双击 `CarFuzzClient.exe`。",
        "如果 exe 无法启动，双击 `start_client.bat`。",
        "",
        "启动后访问 `http://127.0.0.1:8501`。",
        "",
        "## 当前封装状态",
        "",
        f"- CarFuzzClient.exe：{'已生成' if exe_built else '未生成，使用 start_client.bat fallback'}",
        "- v0.1 仅使用内置 UDS UDP 模拟器做 fuzz 执行闭环验证。",
        "- v0.1 不连接真实 ECU，不发送真实 CAN / DoIP / SOME/IP 报文。",
        "",
        "详细步骤见 `使用说明.md`，测试边界见 `测试边界说明.md`。",
        "",
    ]
    (package / "README.md").write_text("\n".join(lines), encoding="utf-8")


def _write_packaging_status(root: Path, *, exe_built: bool) -> None:
    package = root / PACKAGE_DIR
    status = [
        "CarFuzz Client v0.1 packaging status",
        f"exe_built={str(exe_built).lower()}",
        "fallback=start_client.bat",
        "target=127.0.0.1 built-in UDS UDP simulator only",
        "",
    ]
    (package / "logs" / "packaging_status.txt").write_text("\n".join(status), encoding="utf-8")


def _make_package_writable(root: Path) -> None:
    package = root / PACKAGE_DIR
    if sys.platform != "win32":
        return
    subprocess.run(
        [
            "icacls",
            str(package),
            "/grant",
            "*S-1-5-32-545:(OI)(CI)M",
            "/T",
            "/C",
            "/Q",
        ],
        cwd=str(root),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def _prune_delivery_package(root: Path) -> None:
    package = root / PACKAGE_DIR
    for tests_dir in sorted(
        [path for path in package.rglob("tests") if path.is_dir()],
        key=lambda path: len(path.parts),
        reverse=True,
    ):
        shutil.rmtree(tests_dir, ignore_errors=True)
    for cache_dir in package.rglob("__pycache__"):
        if cache_dir.is_dir():
            shutil.rmtree(cache_dir, ignore_errors=True)
    for cache_dir in package.rglob(".pytest_cache"):
        if cache_dir.is_dir():
            shutil.rmtree(cache_dir, ignore_errors=True)


def _validate_package_contents(root: Path) -> None:
    package = root / PACKAGE_DIR
    required = [
        "start_client.bat",
        "使用说明.md",
        "测试边界说明.md",
        "sample_data/样例数据.csv",
        "configs/baselines/uds-udp-sim-basic",
        "output",
        "logs",
        "README.md",
    ]
    missing = [item for item in required if not (package / item).exists()]
    if missing:
        raise SystemExit("package missing required files: " + ", ".join(missing))

    forbidden_top_level = {
        ".git",
        "venv",
        ".venv",
        "tests",
        "planning",
        "personal",
        "AGENTS.md",
        "runs",
        "outputs",
    }
    present = {path.name for path in package.iterdir()}
    forbidden = sorted(present & forbidden_top_level)
    if forbidden:
        raise SystemExit("package contains forbidden top-level entries: " + ", ".join(forbidden))

    forbidden_path_parts = {"tests", "planning", "personal", ".git"}
    bad_paths = []
    for path in package.rglob("*"):
        relative_parts = set(path.relative_to(package).parts)
        if relative_parts & forbidden_path_parts:
            bad_paths.append(str(path.relative_to(package)))
            if len(bad_paths) >= 20:
                break
    if bad_paths:
        raise SystemExit("package contains forbidden paths: " + ", ".join(bad_paths))


def _zip_package(root: Path) -> None:
    package = root / PACKAGE_DIR
    zip_path = root / PACKAGE_ZIP
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for file_path in sorted(package.rglob("*")):
            if file_path.is_file():
                archive.write(file_path, arcname=file_path.relative_to(package.parent))


def _ensure_inside(root: Path, target: Path) -> None:
    root_resolved = root.resolve()
    target_resolved = target.resolve()
    if target_resolved == root_resolved:
        raise SystemExit(f"refusing to remove project root: {target}")
    try:
        target_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise SystemExit(f"refusing to operate outside project root: {target}") from exc


if __name__ == "__main__":
    raise SystemExit(main())
