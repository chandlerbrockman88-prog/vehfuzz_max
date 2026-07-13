"""Bluetooth Adapter for HCI and serial-based Bluetooth testing.

Supports:
- Linux HCI socket interface (requires root/capabilities)
- Serial port Bluetooth modules (HC-05, HC-06, etc.)
- Auto-detection of available interfaces

Reference: Bluetooth Core Specification, Linux BlueZ
"""
from __future__ import annotations

import platform
import socket
import struct
import time
from pathlib import Path
from typing import Any

from vehfuzz.core.plugins import Adapter, Message, register_adapter


def detect_hci_interfaces() -> list[dict[str, Any]]:
    """Detect available HCI interfaces on Linux."""
    interfaces = []

    if platform.system() != "Linux":
        return interfaces

    bt_class = Path("/sys/class/bluetooth")
    if bt_class.exists():
        for hci_dir in bt_class.iterdir():
            if hci_dir.name.startswith("hci"):
                try:
                    hci_id = int(hci_dir.name[3:])
                    addr_file = hci_dir / "address"
                    address = ""
                    if addr_file.exists():
                        address = addr_file.read_text().strip()

                    interfaces.append({
                        "name": hci_dir.name,
                        "id": hci_id,
                        "address": address,
                        "type": "hci",
                    })
                except (ValueError, OSError):
                    continue

    return interfaces


def detect_serial_bluetooth() -> list[dict[str, Any]]:
    """Detect potential serial Bluetooth modules."""
    devices = []

    if platform.system() == "Linux":
        dev_path = Path("/dev")
        for pattern in ["rfcomm*"]:
            for dev in dev_path.glob(pattern):
                devices.append({
                    "name": dev.name,
                    "path": str(dev),
                    "type": "serial",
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
                    if "Bluetooth" in name or "BTHENUM" in name:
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


class _HCIAdapter(Adapter):
    """Bluetooth HCI socket adapter for Linux."""

    HCI_COMMAND_PKT = 0x01
    HCI_ACLDATA_PKT = 0x02
    HCI_SCODATA_PKT = 0x03
    HCI_EVENT_PKT = 0x04

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._hci_id = int(config.get("hci_id", 0))
        self._timeout = float(config.get("timeout_s", 1.0))
        self._socket: socket.socket | None = None

    def open(self) -> None:
        if platform.system() != "Linux":
            raise RuntimeError("HCI adapter only supported on Linux")

        try:
            # AF_BLUETOOTH = 31, BTPROTO_HCI = 1
            self._socket = socket.socket(31, socket.SOCK_RAW, 1)
            self._socket.bind((self._hci_id,))
            self._socket.settimeout(self._timeout)

            # Set HCI filter to receive all packets
            hci_filter = struct.pack("<IIII", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
            self._socket.setsockopt(0, 2, hci_filter)

        except OSError as e:
            raise RuntimeError(f"Failed to open HCI{self._hci_id}: {e}") from e

    def close(self) -> None:
        if self._socket:
            try:
                self._socket.close()
            except OSError as e:
                raise RuntimeError(f"Failed to close HCI{self._hci_id}: {e}") from e
            self._socket = None

    def send(self, msg: Message) -> None:
        if self._socket is None:
            raise RuntimeError("Adapter not open")

        pkt_type = msg.meta.get("hci_type", self.HCI_COMMAND_PKT)
        data = bytes([pkt_type]) + msg.data

        try:
            self._socket.send(data)
        except OSError as e:
            raise RuntimeError(f"HCI send failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if self._socket is None:
            raise RuntimeError("Adapter not open")

        self._socket.settimeout(timeout_s)
        try:
            data = self._socket.recv(4096)
            if not data:
                return None

            pkt_type = data[0]
            payload = data[1:]

            return Message(
                data=payload,
                meta={
                    "hci_type": pkt_type,
                    "hci_type_name": {
                        1: "command", 2: "acl", 3: "sco", 4: "event",
                    }.get(pkt_type, "unknown"),
                    "timestamp": time.time(),
                },
            )
        except socket.timeout:
            return None
        except OSError as e:
            raise RuntimeError(f"HCI recv failed: {e}") from e


class _SerialBluetoothAdapter(Adapter):
    """Serial port Bluetooth adapter (RFCOMM, HC-05, etc.)."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._port = str(config.get("port", "/dev/rfcomm0"))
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
            data = self._serial.read(self._serial.in_waiting or 1)
            if not data:
                return None

            time.sleep(0.01)
            if self._serial.in_waiting:
                data += self._serial.read(self._serial.in_waiting)

            return Message(data=data, meta={"timestamp": time.time()})
        except (OSError, self._serial_module.SerialException) as e:
            raise RuntimeError(f"Serial read failed: {e}") from e


@register_adapter("bluetooth_hci")
def bluetooth_hci_adapter(config: dict[str, Any]) -> Adapter:
    """Create HCI Bluetooth adapter (Linux only)."""
    return _HCIAdapter(config)


@register_adapter("bluetooth_serial")
@register_adapter("bluetooth")
def bluetooth_serial_adapter(config: dict[str, Any]) -> Adapter:
    """Create serial Bluetooth adapter."""
    return _SerialBluetoothAdapter(config)


def detect_bluetooth_devices() -> dict[str, Any]:
    """Detect all available Bluetooth interfaces."""
    return {
        "hci": detect_hci_interfaces(),
        "serial": detect_serial_bluetooth(),
    }
