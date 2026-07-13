"""USB adapter for vehicle fuzzing.

Supports:
- PyUSB for direct USB device access
- Serial-over-USB (CDC ACM)
- USB bulk transfers
"""
from __future__ import annotations

from contextlib import suppress
from typing import Any

from vehfuzz.core.plugins import Adapter, Message, register_adapter


class _UsbBulkAdapter(Adapter):
    """USB bulk transfer adapter using PyUSB."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._dev = None
        self._ep_in = None
        self._ep_out = None
        self._usb_core = None
        self._usb_util = None

    def open(self) -> None:
        try:
            import usb.core  # type: ignore
            import usb.util  # type: ignore
        except ImportError as e:
            raise RuntimeError("pyusb is required for USB adapter (pip install pyusb)") from e
        self._usb_core = usb.core
        self._usb_util = usb.util

        vid = self._cfg.get("vid")
        pid = self._cfg.get("pid")

        if vid is None or pid is None:
            raise ValueError("USB adapter requires vid and pid")

        vid = int(vid, 16) if isinstance(vid, str) else int(vid)
        pid = int(pid, 16) if isinstance(pid, str) else int(pid)

        # Find device
        dev = self._usb_core.find(idVendor=vid, idProduct=pid)
        if dev is None:
            raise RuntimeError(f"USB device not found: VID={vid:04x} PID={pid:04x}")

        # Detach kernel driver if needed
        if dev.is_kernel_driver_active(0):
            with suppress(self._usb_core.USBError):
                dev.detach_kernel_driver(0)

        # Set configuration
        with suppress(self._usb_core.USBError):
            dev.set_configuration()

        # Get interface and endpoints
        cfg = dev.get_active_configuration()
        intf_num = int(self._cfg.get("interface", 0))
        intf = cfg[(intf_num, 0)]

        # Find bulk endpoints
        ep_in_addr = self._cfg.get("ep_in")
        ep_out_addr = self._cfg.get("ep_out")

        if ep_in_addr is not None:
            ep_in_addr = int(ep_in_addr, 16) if isinstance(ep_in_addr, str) else int(ep_in_addr)
            self._ep_in = self._usb_util.find_descriptor(
                intf, custom_match=lambda e: e.bEndpointAddress == ep_in_addr
            )
        else:
            # Auto-detect IN endpoint
            self._ep_in = self._usb_util.find_descriptor(
                intf,
                custom_match=lambda e: self._usb_util.endpoint_direction(e.bEndpointAddress) == self._usb_util.ENDPOINT_IN
                and self._usb_util.endpoint_type(e.bmAttributes) == self._usb_util.ENDPOINT_TYPE_BULK
            )

        if ep_out_addr is not None:
            ep_out_addr = int(ep_out_addr, 16) if isinstance(ep_out_addr, str) else int(ep_out_addr)
            self._ep_out = self._usb_util.find_descriptor(
                intf, custom_match=lambda e: e.bEndpointAddress == ep_out_addr
            )
        else:
            # Auto-detect OUT endpoint
            self._ep_out = self._usb_util.find_descriptor(
                intf,
                custom_match=lambda e: self._usb_util.endpoint_direction(e.bEndpointAddress) == self._usb_util.ENDPOINT_OUT
                and self._usb_util.endpoint_type(e.bmAttributes) == self._usb_util.ENDPOINT_TYPE_BULK
            )

        if self._ep_out is None:
            raise RuntimeError("No bulk OUT endpoint found")

        self._dev = dev

    def close(self) -> None:
        if self._dev is not None:
            try:
                self._usb_util.dispose_resources(self._dev)
            except self._usb_core.USBError as e:
                raise RuntimeError(f"USB close failed: {e}") from e
            self._dev = None
            self._ep_in = None
            self._ep_out = None

    def send(self, msg: Message) -> None:
        if self._dev is None or self._ep_out is None:
            raise RuntimeError("USB adapter not open")

        timeout_ms = int(self._cfg.get("timeout_ms", 1000))
        try:
            self._ep_out.write(msg.data, timeout=timeout_ms)
        except self._usb_core.USBError as e:
            raise RuntimeError(f"USB write failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if self._dev is None:
            raise RuntimeError("USB adapter not open")

        if self._ep_in is None:
            return None

        timeout_ms = int(timeout_s * 1000)
        max_size = int(self._cfg.get("max_packet_size", 512))

        try:
            data = self._ep_in.read(max_size, timeout=timeout_ms)
            if data is not None and len(data) > 0:
                return Message(data=bytes(data), meta={"usb": {"endpoint": self._ep_in.bEndpointAddress}})
        except self._usb_core.USBError as e:
            raise RuntimeError(f"USB read failed: {e}") from e

        return None


class _UsbSerialAdapter(Adapter):
    """USB CDC ACM (serial) adapter."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._ser = None
        self._serial_module = None

    def open(self) -> None:
        try:
            import serial  # type: ignore
            import serial.tools.list_ports  # type: ignore
        except ImportError as e:
            raise RuntimeError("pyserial is required for USB serial adapter") from e
        self._serial_module = serial

        port = self._cfg.get("port")
        vid = self._cfg.get("vid")
        pid = self._cfg.get("pid")

        # Find port by VID/PID if not specified
        if port is None and (vid is not None or pid is not None):
            vid = int(vid, 16) if isinstance(vid, str) and vid else None
            pid = int(pid, 16) if isinstance(pid, str) and pid else None

            for p in serial.tools.list_ports.comports():
                if vid is not None and p.vid != vid:
                    continue
                if pid is not None and p.pid != pid:
                    continue
                port = p.device
                break

        if port is None:
            raise ValueError("USB serial adapter requires port or vid/pid")

        baudrate = int(self._cfg.get("baudrate", 115200))
        timeout_s = float(self._cfg.get("timeout_s", 0.1))

        self._ser = serial.Serial(
            port=str(port),
            baudrate=baudrate,
            timeout=timeout_s,
        )

    def close(self) -> None:
        if self._ser is not None:
            try:
                self._ser.close()
            except OSError as e:
                raise RuntimeError(f"USB serial close failed: {e}") from e
            self._ser = None

    def send(self, msg: Message) -> None:
        if self._ser is None:
            raise RuntimeError("USB serial adapter not open")
        try:
            self._ser.write(msg.data)
        except (OSError, self._serial_module.SerialException) as e:
            raise RuntimeError(f"USB serial write failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if self._ser is None:
            raise RuntimeError("USB serial adapter not open")

        # Set timeout for this read
        self._ser.timeout = timeout_s
        max_bytes = int(self._cfg.get("recv_buf", 4096))
        max_bytes = max(1, min(max_bytes, 1048576))

        try:
            data = self._ser.read(max_bytes)
        except (OSError, self._serial_module.SerialException) as e:
            raise RuntimeError(f"USB serial read failed: {e}") from e

        if not data:
            return None
        return Message(data=bytes(data), meta={})


@register_adapter("usb")
def usb_adapter(config: dict[str, Any]) -> Adapter:
    """Create USB adapter based on mode."""
    mode = str(config.get("mode", "bulk")).lower()
    if mode == "serial" or mode == "cdc":
        return _UsbSerialAdapter(config)
    return _UsbBulkAdapter(config)


@register_adapter("usb_bulk")
def usb_bulk_adapter(config: dict[str, Any]) -> Adapter:
    """Create USB bulk transfer adapter."""
    return _UsbBulkAdapter(config)


@register_adapter("usb_serial")
def usb_serial_adapter(config: dict[str, Any]) -> Adapter:
    """Create USB CDC serial adapter."""
    return _UsbSerialAdapter(config)
