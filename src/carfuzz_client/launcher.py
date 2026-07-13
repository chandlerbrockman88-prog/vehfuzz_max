from __future__ import annotations

import os
import runpy
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path


HOST = "127.0.0.1"
PORT = 8501
PORT_FALLBACK_END = 8510
APP_RELATIVE_PATH = Path("src") / "carfuzz_client" / "ui" / "app.py"


def main() -> int:
    root = _find_runtime_root()
    _prepare_runtime(root)

    if len(sys.argv) >= 3 and sys.argv[1] == "--carfuzz-run-script":
        script_path = Path(sys.argv[2])
        if not script_path.is_absolute():
            script_path = root / script_path
        script_path = script_path.resolve()
        sys.argv = [str(script_path), *sys.argv[3:]]
        runpy.run_path(str(script_path), run_name="__main__")
        return 0
    no_browser = "--carfuzz-no-browser" in sys.argv
    if no_browser:
        sys.argv = [item for item in sys.argv if item != "--carfuzz-no-browser"]

    app_path = _find_app_path(root)
    if app_path is None:
        print("CarFuzz Client 启动失败：无法定位 src/carfuzz_client/ui/app.py。")
        print(f"当前运行目录：{root}")
        return 2

    port = _select_port(HOST, PORT)
    if port is None:
        print(f"CarFuzz Client 启动失败：端口 {PORT}-{PORT_FALLBACK_END} 均不可用。")
        print("请关闭占用本地端口的程序，或检查 Windows 防火墙/安全软件限制后重试。")
        return 3
    if port != PORT:
        print(f"端口 {PORT} 当前不可用，已自动改用端口 {port}。")

    if not no_browser:
        _open_browser_later(f"http://{HOST}:{port}", delay_s=1.5)

    try:
        from streamlit.web.cli import main as streamlit_main
    except Exception as exc:
        print("CarFuzz Client 启动失败：未能加载 Streamlit。")
        print(f"错误信息：{exc}")
        print("请使用 start_client.bat fallback，或安装依赖：python -m pip install -e .[ui]")
        return 4

    sys.argv = [
        "streamlit",
        "run",
        str(app_path),
        "--server.address",
        HOST,
        "--server.port",
        str(port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
        "--global.developmentMode",
        "false",
    ]
    print(f"CarFuzz Client v0.1 正在启动：http://{HOST}:{port}")
    print("v0.1 仅使用内置 UDS UDP 模拟器做 fuzz 执行闭环验证。")
    return int(streamlit_main() or 0)


def _find_runtime_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def _find_app_path(root: Path) -> Path | None:
    candidates = [
        root / APP_RELATIVE_PATH,
        root / "_internal" / APP_RELATIVE_PATH,
    ]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / APP_RELATIVE_PATH)
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def _prepare_runtime(root: Path) -> None:
    src_dir = root / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    os.environ.setdefault("CARFUZZ_CLIENT_ROOT", str(root))
    os.environ.setdefault("CARFUZZ_CLIENT_OUTPUT_ROOT", str(_choose_output_root(root)))
    os.environ.setdefault("STREAMLIT_BROWSER_GATHER_USAGE_STATS", "false")
    os.environ.setdefault("STREAMLIT_SERVER_ADDRESS", HOST)
    os.environ.setdefault("STREAMLIT_SERVER_HEADLESS", "true")
    os.environ.setdefault("STREAMLIT_GLOBAL_DEVELOPMENTMODE", "false")


def _choose_output_root(root: Path) -> Path:
    candidates = [
        root / "output" / "carfuzz_client_ui",
        _local_appdata_output_root(),
    ]
    for candidate in candidates:
        if _is_writable_directory(candidate):
            return candidate
    return root / "output" / "carfuzz_client_ui"


def _local_appdata_output_root() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home())
    return Path(base) / "CarFuzzClient" / "v0.1" / "output" / "carfuzz_client_ui"


def _is_writable_directory(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _select_port(host: str, preferred_port: int) -> int | None:
    for port in range(preferred_port, PORT_FALLBACK_END + 1):
        if _port_can_bind(host, port):
            os.environ["STREAMLIT_SERVER_PORT"] = str(port)
            return port
    return None


def _port_can_bind(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False
        return True


def _open_browser_later(url: str, *, delay_s: float) -> None:
    def _open() -> None:
        time.sleep(delay_s)
        try:
            webbrowser.open(url)
        except Exception:
            print(f"浏览器未能自动打开，请手动访问：{url}")

    threading.Thread(target=_open, daemon=True).start()


if __name__ == "__main__":
    raise SystemExit(main())
