"""Wi-Fi Adapter for monitor mode packet capture and injection.

Supports:
- Linux raw socket with monitor mode interface
- Scapy-based injection (if available)
- Auto-detection of monitor mode capable interfaces

Requirements:
- Linux with wireless interface in monitor mode
- Root privileges or CAP_NET_RAW capability

Reference: IEEE 802.11, Linux wireless extensions
"""
from __future__ import annotations

from contextlib import suppress
import platform
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import Any

from vehfuzz.core.plugins import Adapter, Message, register_adapter


def detect_wifi_interfaces() -> list[dict[str, Any]]:
    """Detect available Wi-Fi interfaces."""
    interfaces = []

    if platform.system() != "Linux":
        return interfaces

    # Check /sys/class/net for wireless interfaces
    net_class = Path("/sys/class/net")
    if not net_class.exists():
        return interfaces

    for iface_dir in net_class.iterdir():
        wireless_dir = iface_dir / "wireless"
        if wireless_dir.exists():
            iface_name = iface_dir.name

            # Get interface info
            info: dict[str, Any] = {
                "name": iface_name,
                "type": "wifi",
                "monitor_mode": False,
            }

            # Check if in monitor mode
            with suppress(subprocess.TimeoutExpired, FileNotFoundError, OSError):
                result = subprocess.run(
                    ["iwconfig", iface_name],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if "Mode:Monitor" in result.stdout:
                    info["monitor_mode"] = True

            # Get MAC address
            addr_file = iface_dir / "address"
            if addr_file.exists():
                with suppress(OSError):
                    info["address"] = addr_file.read_text().strip()

            interfaces.append(info)

    return interfaces


def detect_monitor_interfaces() -> list[str]:
    """Detect interfaces already in monitor mode."""
    interfaces = detect_wifi_interfaces()
    return [i["name"] for i in interfaces if i.get("monitor_mode")]


class _WifiMonitorAdapter(Adapter):
    """Wi-Fi adapter using raw socket on monitor mode interface."""

    # Ethernet protocol for 802.11
    ETH_P_ALL = 0x0003

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._interface = str(config.get("interface", "wlan0mon"))
        self._timeout = float(config.get("timeout_s", 1.0))
        self._socket: socket.socket | None = None

    def open(self) -> None:
        if platform.system() != "Linux":
            raise RuntimeError("Wi-Fi monitor adapter only supported on Linux")

        # Verify interface exists and is in monitor mode
        interfaces = detect_wifi_interfaces()
        iface_info = next((i for i in interfaces if i["name"] == self._interface), None)

        if iface_info is None:
            available = [i["name"] for i in interfaces]
            raise RuntimeError(
                f"Interface {self._interface} not found. "
                f"Available: {available}"
            )

        if not iface_info.get("monitor_mode"):
            raise RuntimeError(
                f"Interface {self._interface} is not in monitor mode. "
                f"Use 'airmon-ng start {self._interface}' or "
                f"'iw dev {self._interface} set type monitor'"
            )

        try:
            # Create raw socket
            self._socket = socket.socket(
                socket.AF_PACKET,
                socket.SOCK_RAW,
                socket.htons(self.ETH_P_ALL),
            )
            self._socket.bind((self._interface, 0))
            self._socket.settimeout(self._timeout)

        except OSError as e:
            raise RuntimeError(f"Failed to open {self._interface}: {e}") from e

    def close(self) -> None:
        if self._socket:
            try:
                self._socket.close()
            except OSError as e:
                raise RuntimeError(f"Failed to close {self._interface}: {e}") from e
            self._socket = None

    def send(self, msg: Message) -> None:
        if self._socket is None:
            raise RuntimeError("Adapter not open")

        try:
            self._socket.send(msg.data)
        except OSError as e:
            raise RuntimeError(f"Send failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if self._socket is None:
            raise RuntimeError("Adapter not open")

        self._socket.settimeout(timeout_s)
        try:
            data = self._socket.recv(65535)
            if not data:
                return None

            # Parse radiotap header if present
            meta: dict[str, Any] = {"timestamp": time.time()}

            if len(data) >= 4 and data[0] == 0x00:
                # Radiotap header
                rtap_len = struct.unpack("<H", data[2:4])[0]
                if rtap_len <= len(data):
                    meta["radiotap_len"] = rtap_len
                    meta["has_radiotap"] = True

            return Message(data=data, meta=meta)

        except socket.timeout:
            return None
        except OSError as e:
            raise RuntimeError(f"Wi-Fi recv failed: {e}") from e


class _ScapyWifiAdapter(Adapter):
    """Wi-Fi adapter using Scapy for packet injection/capture."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._interface = str(config.get("interface", "wlan0mon"))
        self._timeout = float(config.get("timeout_s", 1.0))
        self._scapy_conf: Any = None
        self._opened = False

    def open(self) -> None:
        try:
            from scapy.all import conf
            self._scapy_conf = conf
        except ImportError as e:
            raise RuntimeError("scapy required: pip install scapy") from e

        if platform.system() != "Linux":
            raise RuntimeError("Scapy Wi-Fi adapter only supported on Linux")

        # Verify interface
        interfaces = detect_wifi_interfaces()
        iface_info = next((i for i in interfaces if i["name"] == self._interface), None)

        if iface_info is None:
            raise RuntimeError(f"Interface {self._interface} not found")

        if not iface_info.get("monitor_mode"):
            raise RuntimeError(f"Interface {self._interface} not in monitor mode")

        self._scapy_conf.iface = self._interface
        self._opened = True

    def close(self) -> None:
        self._opened = False

    def send(self, msg: Message) -> None:
        if not self._opened:
            raise RuntimeError("Adapter not open")

        try:
            from scapy.all import sendp, Raw
            pkt = Raw(msg.data)
            sendp(pkt, iface=self._interface, verbose=False)
        except (ImportError, OSError, RuntimeError, ValueError) as e:
            raise RuntimeError(f"Scapy send failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if not self._opened:
            raise RuntimeError("Adapter not open")

        try:
            from scapy.all import sniff
            packets = sniff(iface=self._interface, count=1, timeout=timeout_s)
            if packets:
                pkt = packets[0]
                return Message(
                    data=bytes(pkt),
                    meta={"timestamp": time.time()},
                )
            return None
        except (ImportError, OSError, RuntimeError, ValueError) as e:
            raise RuntimeError(f"Scapy recv failed: {e}") from e


@register_adapter("wifi_monitor")
@register_adapter("wifi")
def wifi_monitor_adapter(config: dict[str, Any]) -> Adapter:
    """Create Wi-Fi monitor mode adapter."""
    use_scapy = config.get("use_scapy", False)
    if use_scapy:
        return _ScapyWifiAdapter(config)
    return _WifiMonitorAdapter(config)


@register_adapter("wifi_scapy")
def wifi_scapy_adapter(config: dict[str, Any]) -> Adapter:
    """Create Scapy-based Wi-Fi adapter."""
    return _ScapyWifiAdapter(config)
