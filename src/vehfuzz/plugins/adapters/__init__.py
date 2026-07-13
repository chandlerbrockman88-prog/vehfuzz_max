from __future__ import annotations

# Import built-in adapters to register them.
from vehfuzz.plugins.adapters.ethernet.doip import doip_adapter  # noqa: F401
from vehfuzz.plugins.adapters.ethernet.tcp import tcp_adapter  # noqa: F401
from vehfuzz.plugins.adapters.ethernet.udp import udp_adapter  # noqa: F401
from vehfuzz.plugins.adapters.pcap.null import null_adapter  # noqa: F401
from vehfuzz.plugins.adapters.pcap.replay import pcap_replay_adapter  # noqa: F401
from vehfuzz.plugins.adapters.serial.adapter import serial_adapter  # noqa: F401
from vehfuzz.plugins.adapters.socketcan.adapter import socketcan_adapter  # noqa: F401
from vehfuzz.plugins.adapters.socketcan.isotp import isotp_adapter  # noqa: F401
from vehfuzz.plugins.adapters.usb import usb_adapter, usb_bulk_adapter, usb_serial_adapter  # noqa: F401
from vehfuzz.plugins.adapters.cellular import cellular_adapter, cellular_at_adapter, cellular_http_adapter  # noqa: F401
from vehfuzz.plugins.adapters.bluetooth import bluetooth_hci_adapter, bluetooth_serial_adapter  # noqa: F401
from vehfuzz.plugins.adapters.wifi import wifi_monitor_adapter, wifi_scapy_adapter  # noqa: F401
from vehfuzz.plugins.adapters.gnss import gnss_serial_adapter, gpsd_adapter  # noqa: F401
