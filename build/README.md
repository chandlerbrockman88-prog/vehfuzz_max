# CarFuzz Client v0.1 Build Notes

This directory stores packaging files for the local internal test client.

Development entry point:

```bash
python scripts/start_carfuzz_client.py
```

Internal test package command:

```bash
python scripts/build_v01_package.py
```

Primary PyInstaller spec:

```text
build/carfuzz_client_v01.spec
```

Expected outputs:

```text
dist/CarFuzz_Client_v0.1_Internal_Test/CarFuzzClient.exe
dist/CarFuzz_Client_v0.1_Internal_Test/start_client.bat
dist/CarFuzz_Client_v0.1_Internal_Test.zip
```

The package only includes the built-in UDS UDP simulator baseline. It must not
include `.git`, `tests`, `planning`, `personal`, historical runs, or real ECU
send configurations.

Keep generated `build/_pyinstaller_*` and `dist/` outputs out of git.
