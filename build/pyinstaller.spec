# -*- mode: python ; coding: utf-8 -*-
#
# Draft PyInstaller spec for CarFuzz Client v0.1.
# This is a packaging preparation file; Task 10 does not require producing exe.

from pathlib import Path


repo_root = Path(SPECPATH).parent.parent
src_dir = repo_root / "src"
entry_script = repo_root / "scripts" / "start_carfuzz_client.py"


a = Analysis(
    [str(entry_script)],
    pathex=[str(repo_root), str(src_dir)],
    binaries=[],
    datas=[
        (str(repo_root / "sample_data"), "sample_data"),
        (str(repo_root / "configs" / "baselines" / "uds-udp-sim-basic"), "configs/baselines/uds-udp-sim-basic"),
        (str(repo_root / "scripts" / "simulators" / "uds_udp_simulator.py"), "scripts/simulators"),
        (str(repo_root / "src" / "carfuzz_client" / "ui" / "app.py"), "src/carfuzz_client/ui"),
    ],
    hiddenimports=[
        "streamlit",
        "carfuzz_client.ui.app",
        "carfuzz_client.importers.csv_importer",
        "carfuzz_client.validators.bench_data_validator",
        "carfuzz_client.analyzers.protocol_stats",
        "carfuzz_client.seed_pipeline.seed_generation_service",
        "carfuzz_client.testcase.offline_testcase_generator",
        "carfuzz_client.demo.simulator_demo_service",
        "carfuzz_client.reports.result_exporter",
        "fuzz_seed_gen.cli",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="CarFuzzClient",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

