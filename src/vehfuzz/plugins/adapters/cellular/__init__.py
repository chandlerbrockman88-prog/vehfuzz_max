"""Cellular network adapter for vehicle fuzzing.

Supports:
- AT command interface (via serial modem)
- TCP/UDP over cellular
- SMS sending (for testing telematics)
"""
from __future__ import annotations

from contextlib import suppress
import socket
import time
from typing import Any

from vehfuzz.core.plugins import Adapter, Message, register_adapter


class _CellularAtAdapter(Adapter):
    """Cellular modem adapter using AT commands."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._ser = None
        self._connected = False
        self._serial_module: Any = None

    def open(self) -> None:
        try:
            import serial  # type: ignore
        except ImportError as e:
            raise RuntimeError("pyserial is required for cellular AT adapter") from e
        self._serial_module = serial

        port = self._cfg.get("port")
        if not port:
            raise ValueError("Cellular AT adapter requires port")

        baudrate = int(self._cfg.get("baudrate", 115200))
        timeout_s = float(self._cfg.get("timeout_s", 1.0))

        self._ser = serial.Serial(
            port=str(port),
            baudrate=baudrate,
            timeout=timeout_s,
        )

        # Initialize modem
        self._send_at("AT")  # Basic test
        self._send_at("ATE0")  # Disable echo

        # Check registration
        if bool(self._cfg.get("check_registration", True)):
            resp = self._send_at("AT+CREG?")
            if "+CREG: 0,1" not in resp and "+CREG: 0,5" not in resp:
                raise RuntimeError(f"cellular modem not registered: {resp}")

        # Setup PDP context if needed
        apn = self._cfg.get("apn")
        if apn:
            self._send_at(f'AT+CGDCONT=1,"IP","{apn}"')
            self._send_at("AT+CGACT=1,1")

    def close(self) -> None:
        if self._ser is not None:
            close_errors: list[str] = []
            # Close any data connection
            if self._connected:
                try:
                    self._ser.write(b"+++")
                    time.sleep(1)
                    self._send_at("AT+CIPCLOSE")
                except (OSError, self._serial_module.SerialException, RuntimeError) as e:
                    close_errors.append(str(e))
            try:
                self._ser.close()
            except (OSError, self._serial_module.SerialException) as e:
                close_errors.append(str(e))
            self._ser = None
            self._connected = False
            if close_errors:
                raise RuntimeError(f"cellular close failed: {'; '.join(close_errors[:3])}")

    def send(self, msg: Message) -> None:
        if self._ser is None:
            raise RuntimeError("Cellular adapter not open")

        mode = str(self._cfg.get("mode", "tcp")).lower()

        if mode == "sms":
            # Send as SMS
            dest = self._cfg.get("sms_dest")
            if not dest:
                raise ValueError("SMS mode requires sms_dest")
            self._send_sms(str(dest), msg.data)
        elif mode in ("tcp", "udp"):
            # Send over data connection
            if not self._connected:
                self._connect_data()
            self._send_data(msg.data)
        else:
            # Raw AT command
            self._ser.write(msg.data)
            self._ser.write(b"\r\n")

    def recv(self, timeout_s: float) -> Message | None:
        if self._ser is None:
            raise RuntimeError("Cellular adapter not open")

        self._ser.timeout = timeout_s
        max_bytes = int(self._cfg.get("recv_buf", 4096))

        try:
            data = self._ser.read(max_bytes)
        except (OSError, self._serial_module.SerialException) as e:
            raise RuntimeError(f"cellular read failed: {e}") from e

        if not data:
            return None

        return Message(data=bytes(data), meta={"cellular": {"mode": self._cfg.get("mode", "at")}})

    def _send_at(self, cmd: str, timeout_s: float = 2.0) -> str:
        """Send AT command and wait for response."""
        if self._ser is None:
            return ""

        self._ser.timeout = timeout_s
        self._ser.write(f"{cmd}\r\n".encode())

        response = b""
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            chunk = self._ser.read(256)
            if chunk:
                response += chunk
                if b"OK" in response or b"ERROR" in response:
                    break

        return response.decode("utf-8", errors="replace")

    def _send_sms(self, dest: str, data: bytes) -> None:
        """Send SMS message."""
        # Set text mode
        self._send_at("AT+CMGF=1")

        # Send SMS
        self._send_at(f'AT+CMGS="{dest}"')
        time.sleep(0.1)

        # Send message content
        if self._ser:
            self._ser.write(data)
            self._ser.write(bytes([0x1A]))  # Ctrl+Z to send
            time.sleep(2)  # Wait for send

    def _connect_data(self) -> None:
        """Establish data connection."""
        mode = str(self._cfg.get("mode", "tcp")).upper()
        host = self._cfg.get("host", "")
        port = int(self._cfg.get("port", 0))

        if not host or not port:
            raise ValueError("Data mode requires host and port")

        # Start connection
        resp = self._send_at(f'AT+CIPSTART="{mode}","{host}",{port}', timeout_s=30)
        if "CONNECT" in resp or "OK" in resp:
            self._connected = True
        else:
            raise RuntimeError(f"Failed to connect: {resp}")

    def _send_data(self, data: bytes) -> None:
        """Send data over established connection."""
        if self._ser is None:
            return

        # Enter data send mode
        self._send_at(f"AT+CIPSEND={len(data)}")
        time.sleep(0.1)

        # Send data
        self._ser.write(data)
        time.sleep(0.5)


class _CellularSocketAdapter(Adapter):
    """Cellular adapter using system socket (assumes cellular interface is configured)."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._sock: socket.socket | None = None

    def open(self) -> None:
        host = self._cfg.get("host")
        port = self._cfg.get("port")

        if not host or not port:
            raise ValueError("Cellular socket adapter requires host and port")

        mode = str(self._cfg.get("mode", "tcp")).lower()
        timeout_s = float(self._cfg.get("timeout_s", 5.0))

        if mode == "udp":
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        sock.settimeout(timeout_s)

        # Bind to specific interface if specified
        interface = self._cfg.get("interface")
        if interface:
            with suppress(OSError, AttributeError):
                sock.setsockopt(socket.SOL_SOCKET, 25, interface.encode())  # SO_BINDTODEVICE

        if mode == "tcp":
            sock.connect((str(host), int(port)))
        else:
            self._dest = (str(host), int(port))

        self._sock = sock
        self._mode = mode

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError as e:
                raise RuntimeError(f"cellular socket close failed: {e}") from e
            self._sock = None

    def send(self, msg: Message) -> None:
        if self._sock is None:
            raise RuntimeError("Cellular socket adapter not open")

        try:
            if self._mode == "udp":
                self._sock.sendto(msg.data, self._dest)
            else:
                self._sock.sendall(msg.data)
        except OSError as e:
            raise RuntimeError(f"Cellular send failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if self._sock is None:
            raise RuntimeError("Cellular socket adapter not open")

        self._sock.settimeout(timeout_s)
        recv_buf = int(self._cfg.get("recv_buf", 65535))
        recv_buf = max(1, min(recv_buf, 1048576))

        try:
            if self._mode == "udp":
                data, addr = self._sock.recvfrom(recv_buf)
                return Message(data=data, meta={"src": {"host": addr[0], "port": addr[1]}})
            else:
                data = self._sock.recv(recv_buf)
                if not data:
                    return None
                return Message(data=data, meta={})
        except (TimeoutError, socket.timeout):
            return None
        except OSError as e:
            raise RuntimeError(f"cellular recv failed: {e}") from e


class _CellularHttpAdapter(Adapter):
    """Cellular adapter for HTTP-based telematics APIs."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._session = None
        self._requests_module: Any = None

    def open(self) -> None:
        try:
            import requests  # type: ignore
        except ImportError as e:
            raise RuntimeError("requests is required for cellular HTTP adapter") from e
        self._requests_module = requests

        self._session = requests.Session()

        # Set headers
        headers = self._cfg.get("headers", {})
        if headers:
            self._session.headers.update(headers)

        # Set auth
        auth = self._cfg.get("auth")
        if auth:
            auth_type = auth.get("type", "basic")
            if auth_type == "basic":
                self._session.auth = (auth.get("username", ""), auth.get("password", ""))
            elif auth_type == "bearer":
                self._session.headers["Authorization"] = f"Bearer {auth.get('token', '')}"

    def close(self) -> None:
        if self._session is not None:
            try:
                self._session.close()
            except (OSError, RuntimeError) as e:
                raise RuntimeError(f"HTTP session close failed: {e}") from e
            self._session = None

    def send(self, msg: Message) -> None:
        if self._session is None:
            raise RuntimeError("Cellular HTTP adapter not open")

        url = self._cfg.get("url")
        if not url:
            raise ValueError("HTTP adapter requires url")

        method = str(self._cfg.get("method", "POST")).upper()
        timeout_s = float(self._cfg.get("timeout_s", 10.0))
        content_type = self._cfg.get("content_type", "application/octet-stream")

        try:
            if method == "GET":
                self._last_response = self._session.get(url, timeout=timeout_s)
            elif method == "POST":
                self._last_response = self._session.post(
                    url,
                    data=msg.data,
                    headers={"Content-Type": content_type},
                    timeout=timeout_s,
                )
            elif method == "PUT":
                self._last_response = self._session.put(
                    url,
                    data=msg.data,
                    headers={"Content-Type": content_type},
                    timeout=timeout_s,
                )
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")
        except self._requests_module.RequestException as e:
            raise RuntimeError(f"HTTP request failed: {e}") from e

    def recv(self, timeout_s: float) -> Message | None:
        if not hasattr(self, "_last_response") or self._last_response is None:
            return None

        resp = self._last_response
        self._last_response = None

        return Message(
            data=resp.content,
            meta={
                "http": {
                    "status_code": resp.status_code,
                    "headers": dict(resp.headers),
                }
            },
        )


@register_adapter("cellular")
def cellular_adapter(config: dict[str, Any]) -> Adapter:
    """Create cellular adapter based on type."""
    adapter_type = str(config.get("type", "socket")).lower()

    if adapter_type == "at" or adapter_type == "modem":
        return _CellularAtAdapter(config)
    elif adapter_type == "http" or adapter_type == "api":
        return _CellularHttpAdapter(config)
    else:
        return _CellularSocketAdapter(config)


@register_adapter("cellular_at")
def cellular_at_adapter(config: dict[str, Any]) -> Adapter:
    """Create cellular AT modem adapter."""
    return _CellularAtAdapter(config)


@register_adapter("cellular_http")
def cellular_http_adapter(config: dict[str, Any]) -> Adapter:
    """Create cellular HTTP adapter."""
    return _CellularHttpAdapter(config)
