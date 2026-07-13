"""GNSS/GPS Adapter for serial-connected GNSS modules.

Supports:
- Serial port GNSS modules (u-blox, SiRF, MTK, etc.)
- USB GNSS receivers
- Auto-detection of GNSS devices

Reference: NMEA 0183, u-blox protocol
"""
from __future__ import annotations

import platform
import time
from pathlib import Path
from typing import Any

from vehfuzz.core.plugins import Adapter, Message, register_adapter


def detect_gnss_devices() -> list[dict[str, Any]]:
    """Detect potential GNSS/GPS devices."""
    devices = []

    if platform.system() == "Linux":
        dev_path = Path("/dev")

        # Common GNSS device patterns
        patterns = ["ttyUSB*", "ttyACM*", "gps*"]
        for pattern in patterns:
            for dev in dev_path.glob(pattern):
                devices.append({
                    "name": dev.name,
                    "path": str(dev),
                    "type": "serial",
                })

        # Check for gpsd socket
        gpsd_sock = Path("/var/run/gpsd.sock")
        if gpsd_sock.exists():
            devices.append({
                "name": "gpsd",
                "path": str(gpsd_sock),
                "type": "gpsd",
            })

    elif platform.system() == "Windows":
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r"HARDWARE\DEVICEMAP\SERIALCOMM")
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    # GPS devices often show as USB Serial
                    if "USB" in name or "GPS" in name.upper():
                        devices.append({
                            "name": value,
                            "path": value,
                            "type": "serial",
                        })
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except (OSError, ImportError):
            return devices

    return devices


class _SerialGNSSAdapter(Adapter):
    """Serial port GNSS adapter."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._port = str(config.get("port", "/dev/ttyUSB0"))
        self._baudrate = int(config.get("baudrate", 9600))
        self._timeout = float(config.get("timeout_s", 1.0))
        self._serial: Any = None
        self._serial_module: Any = None

    def open(self) -> None:
        try:
            import serial
        except ImportError as e:
            raise RuntimeError("pyserial required: pip install pyserial") from e
        self._serial_module = serial

        try:
            self._serial = serial.Serial(
                port=self._port,
                baudrate=self._baudrate,
                timeout=self._timeout,
            )
        except (serial.SerialException, ValueError, OSError) as e:
            raise RuntimeError(f"Failed to open {self._port}: {e}") from e

    def close(self) -> None:
        if self._serial:
            try:
                self._serial.close()
            except OSError as e:
                raise RuntimeError(f"Failed to close {self._port}: {e}") from e
            self._serial = None

    def send(self, msg: Message) -> None:
        if self._serial is None:
            raise RuntimeError("Adapter not open")

        try:
            self._serial.write(msg.data)
            self._serial.flush()
        except (OSError, self._serial_module.SerialException) as e:
            raise RuntimeError(f"Serial write failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if self._serial is None:
            raise RuntimeError("Adapter not open")

        self._serial.timeout = timeout_s
        try:
            # Read NMEA sentence (line-based)
            line = self._serial.readline()
            if not line:
                return None

            return Message(
                data=line,
                meta={
                    "timestamp": time.time(),
                    "is_nmea": line.startswith(b"$"),
                },
            )
        except (OSError, self._serial_module.SerialException) as e:
            raise RuntimeError(f"GNSS read failed: {e}") from e


class _GPSDAdapter(Adapter):
    """GPSD client adapter."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._host = str(config.get("host", "localhost"))
        self._port = int(config.get("gpsd_port", 2947))
        self._timeout = float(config.get("timeout_s", 1.0))
        self._gpsd: Any = None
        self._gps_module: Any = None

    def open(self) -> None:
        try:
            import gps as gps_module
        except ImportError as e:
            raise RuntimeError("gpsd-py3 required: pip install gpsd-py3") from e
        self._gps_module = gps_module
        try:
            self._gpsd = gps_module.gps(host=self._host, port=self._port)
            self._gpsd.stream(gps_module.WATCH_ENABLE | gps_module.WATCH_NEWSTYLE)
        except (OSError, ValueError, RuntimeError) as e:
            raise RuntimeError(f"Failed to connect to gpsd: {e}") from e

    def close(self) -> None:
        if self._gpsd:
            try:
                self._gpsd.close()
            except (OSError, RuntimeError, AttributeError) as e:
                raise RuntimeError(f"gpsd close failed: {e}") from e
            self._gpsd = None

    def send(self, msg: Message) -> None:
        # GPSD is read-only, cannot send
        raise RuntimeError("GPSD adapter is read-only")

    def recv(self, timeout_s: float) -> Message | None:
        if self._gpsd is None:
            raise RuntimeError("Adapter not open")

        try:
            import json
            if self._gpsd.waiting(timeout=timeout_s):
                report = self._gpsd.next()
                if report:
                    data = json.dumps(report).encode("utf-8")
                    return Message(
                        data=data,
                        meta={
                            "timestamp": time.time(),
                            "gpsd_class": report.get("class"),
                        },
                    )
            return None
        except (OSError, RuntimeError, ValueError, TypeError, AttributeError) as e:
            raise RuntimeError(f"gpsd recv failed: {e}") from e


@register_adapter("gnss_serial")
@register_adapter("gnss")
@register_adapter("gps")
def gnss_serial_adapter(config: dict[str, Any]) -> Adapter:
    """Create serial GNSS adapter."""
    return _SerialGNSSAdapter(config)


@register_adapter("gpsd")
def gpsd_adapter(config: dict[str, Any]) -> Adapter:
    """Create GPSD client adapter."""
    return _GPSDAdapter(config)
