@echo off
setlocal

cd /d "%~dp0"
set "CARFUZZ_CLIENT_ROOT=%CD%"
set "CARFUZZ_CLIENT_OUTPUT_ROOT=%CD%\output\carfuzz_client_ui"
set "PYTHONPATH=%CD%\src;%PYTHONPATH%"

where python >nul 2>nul
if errorlevel 1 (
  echo CarFuzz Client 启动失败：未找到 python。
  echo 请安装 Python 3.11 或使用 CarFuzzClient.exe。
  pause
  exit /b 1
)

python -m streamlit run "%CD%\src\carfuzz_client\ui\app.py" --server.address 127.0.0.1 --server.port 8501 --server.headless false --browser.gatherUsageStats false
if errorlevel 1 (
  echo.
  echo CarFuzz Client 启动失败。请确认已安装依赖，且 8501 端口未被占用。
  pause
  exit /b 1
)

endlocal
