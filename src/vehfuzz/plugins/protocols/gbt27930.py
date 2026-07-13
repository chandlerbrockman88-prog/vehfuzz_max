"""GB/T 27930 charging protocol for electric vehicles.

Implements the Chinese national standard for EV charging communication:
- BMS (Battery Management System) messages
- Charger messages
- Handshake and parameter exchange
- Charging control
"""
from __future__ import annotations

import struct
from typing import Any

from vehfuzz.protocols.parsed import ByteRange, ParsedMessage
from vehfuzz.core.plugins import Message, Protocol, register_protocol


# GB/T 27930 PGN (Parameter Group Numbers)
PGN_DEFINITIONS = {
    # BMS -> Charger
    0x1801: ("BHM", "BMS握手报文"),
    0x1802: ("BRM", "BMS辨识报文"),
    0x1803: ("BCP", "动力蓄电池充电参数"),
    0x1804: ("BRO", "电池充电准备就绪状态"),
    0x1805: ("BCL", "电池充电需求"),
    0x1806: ("BCS", "电池充电总状态"),
    0x1807: ("BSM", "动力蓄电池状态信息"),
    0x1808: ("BMV", "单体动力蓄电池电压"),
    0x1809: ("BMT", "动力蓄电池温度"),
    0x180A: ("BSP", "动力蓄电池预留报文"),
    0x180B: ("BST", "BMS中止充电"),
    0x180C: ("BSD", "BMS统计数据"),
    0x180D: ("BEM", "BMS错误报文"),

    # Charger -> BMS
    0x1901: ("CHM", "充电机握手报文"),
    0x1902: ("CRM", "充电机辨识报文"),
    0x1903: ("CTS", "充电机发送时间同步信息"),
    0x1904: ("CML", "充电机最大输出能力"),
    0x1905: ("CRO", "充电机输出准备就绪状态"),
    0x1906: ("CCS", "充电机充电状态"),
    0x1907: ("CST", "充电机中止充电"),
    0x1908: ("CSD", "充电机统计数据"),
    0x1909: ("CEM", "充电机错误报文"),
}

# BMS error codes
BMS_ERRORS = {
    0x00: "正常",
    0x01: "接收SPN2560超时",
    0x02: "接收SPN2816超时",
    0x03: "接收SPN3072超时",
    0x04: "接收SPN3328超时",
    0x05: "接收SPN3584超时",
}

# Charger error codes
CHARGER_ERRORS = {
    0x00: "正常",
    0x01: "接收SPN2304超时",
    0x02: "接收SPN2560超时",
    0x03: "接收SPN2816超时",
    0x04: "接收SPN3072超时",
    0x05: "接收SPN3328超时",
}

# Charging stages
CHARGING_STAGES = {
    0x00: "握手阶段",
    0x01: "辨识阶段",
    0x02: "参数配置阶段",
    0x03: "充电阶段",
    0x04: "充电结束阶段",
}


def _parse_bhm(data: bytes) -> dict[str, Any]:
    """Parse BMS handshake message (BHM)."""
    if len(data) < 2:
        return {"error": "data_too_short"}
    max_voltage = struct.unpack("<H", data[0:2])[0] * 0.1  # 0.1V/bit
    return {"max_charging_voltage_v": max_voltage}


def _parse_brm(data: bytes) -> dict[str, Any]:
    """Parse BMS recognition message (BRM)."""
    if len(data) < 41:
        return {"error": "data_too_short"}

    result: dict[str, Any] = {}

    # Protocol version (3 bytes)
    result["protocol_version"] = f"{data[0]}.{data[1]}.{data[2]}"

    # Battery type
    battery_types = {
        0x01: "铅酸电池",
        0x02: "镍氢电池",
        0x03: "磷酸铁锂电池",
        0x04: "锰酸锂电池",
        0x05: "钴酸锂电池",
        0x06: "三元材料电池",
        0x07: "聚合物锂离子电池",
        0x08: "钛酸锂电池",
        0xFF: "其他电池",
    }
    result["battery_type"] = battery_types.get(data[3], f"未知({data[3]})")

    # Rated capacity (Ah)
    result["rated_capacity_ah"] = struct.unpack("<H", data[4:6])[0] * 0.1

    # Rated voltage (V)
    result["rated_voltage_v"] = struct.unpack("<H", data[6:8])[0] * 0.1

    # Manufacturer (4 bytes ASCII)
    result["manufacturer"] = data[8:12].decode("ascii", errors="replace").strip("\x00")

    # Battery pack serial number (4 bytes)
    result["battery_serial"] = struct.unpack("<I", data[12:16])[0]

    # Production date (year, month, day)
    if len(data) >= 19:
        year = struct.unpack("<H", data[16:18])[0]
        month = data[18]
        day = data[19] if len(data) > 19 else 0
        result["production_date"] = f"{year}-{month:02d}-{day:02d}"

    # Charging count
    if len(data) >= 23:
        result["charging_count"] = struct.unpack("<I", data[20:24])[0] if len(data) >= 24 else 0

    # VIN (17 bytes)
    if len(data) >= 41:
        result["vin"] = data[24:41].decode("ascii", errors="replace").strip("\x00")

    return result


def _parse_bcp(data: bytes) -> dict[str, Any]:
    """Parse battery charging parameters (BCP)."""
    if len(data) < 13:
        return {"error": "data_too_short"}

    return {
        "max_charging_voltage_v": struct.unpack("<H", data[0:2])[0] * 0.1,
        "max_charging_current_a": (struct.unpack("<H", data[2:4])[0] - 4000) * 0.1,
        "total_energy_kwh": struct.unpack("<H", data[4:6])[0] * 0.1,
        "max_charging_voltage_single_v": struct.unpack("<H", data[6:8])[0] * 0.01,
        "current_soc_percent": data[8],
        "current_voltage_v": struct.unpack("<H", data[9:11])[0] * 0.1,
    }


def _parse_bcl(data: bytes) -> dict[str, Any]:
    """Parse battery charging demand (BCL)."""
    if len(data) < 5:
        return {"error": "data_too_short"}

    return {
        "voltage_demand_v": struct.unpack("<H", data[0:2])[0] * 0.1,
        "current_demand_a": (struct.unpack("<H", data[2:4])[0] - 4000) * 0.1,
        "charging_mode": "恒压" if data[4] == 0x01 else "恒流" if data[4] == 0x02 else f"未知({data[4]})",
    }


def _parse_bcs(data: bytes) -> dict[str, Any]:
    """Parse battery charging status (BCS)."""
    if len(data) < 9:
        return {"error": "data_too_short"}

    return {
        "charging_voltage_v": struct.unpack("<H", data[0:2])[0] * 0.1,
        "charging_current_a": (struct.unpack("<H", data[2:4])[0] - 4000) * 0.1,
        "max_single_voltage_v": struct.unpack("<H", data[4:6])[0] * 0.01,
        "max_single_voltage_group": data[6],
        "current_soc_percent": data[7],
        "remaining_time_min": struct.unpack("<H", data[8:10])[0] if len(data) >= 10 else 0,
    }


def _parse_bst(data: bytes) -> dict[str, Any]:
    """Parse BMS stop charging (BST)."""
    if len(data) < 4:
        return {"error": "data_too_short"}

    stop_reasons = []
    reason_byte = data[0]
    if reason_byte & 0x01:
        stop_reasons.append("达到SOC目标")
    if reason_byte & 0x02:
        stop_reasons.append("达到电压目标")
    if reason_byte & 0x04:
        stop_reasons.append("达到单体电压目标")
    if reason_byte & 0x08:
        stop_reasons.append("充电机主动停止")

    fault_reasons = []
    fault_byte = data[1]
    if fault_byte & 0x01:
        fault_reasons.append("绝缘故障")
    if fault_byte & 0x02:
        fault_reasons.append("输出连接器过温")
    if fault_byte & 0x04:
        fault_reasons.append("BMS元件过温")
    if fault_byte & 0x08:
        fault_reasons.append("充电连接器故障")
    if fault_byte & 0x10:
        fault_reasons.append("电池组温度过高")
    if fault_byte & 0x20:
        fault_reasons.append("高压继电器故障")
    if fault_byte & 0x40:
        fault_reasons.append("检测点2电压异常")
    if fault_byte & 0x80:
        fault_reasons.append("其他故障")

    error_reasons = []
    error_byte = data[2]
    if error_byte & 0x01:
        error_reasons.append("电流过大")
    if error_byte & 0x02:
        error_reasons.append("电压异常")

    return {
        "stop_reasons": stop_reasons or ["正常停止"],
        "fault_reasons": fault_reasons or ["无故障"],
        "error_reasons": error_reasons or ["无错误"],
        "raw": data[:4].hex(),
    }


def _parse_cml(data: bytes) -> dict[str, Any]:
    """Parse charger maximum output capability (CML)."""
    if len(data) < 8:
        return {"error": "data_too_short"}

    return {
        "max_output_voltage_v": struct.unpack("<H", data[0:2])[0] * 0.1,
        "min_output_voltage_v": struct.unpack("<H", data[2:4])[0] * 0.1,
        "max_output_current_a": (struct.unpack("<H", data[4:6])[0] - 4000) * 0.1,
        "min_output_current_a": (struct.unpack("<H", data[6:8])[0] - 4000) * 0.1,
    }


def _parse_ccs(data: bytes) -> dict[str, Any]:
    """Parse charger charging status (CCS)."""
    if len(data) < 6:
        return {"error": "data_too_short"}

    return {
        "output_voltage_v": struct.unpack("<H", data[0:2])[0] * 0.1,
        "output_current_a": (struct.unpack("<H", data[2:4])[0] - 4000) * 0.1,
        "charging_time_min": struct.unpack("<H", data[4:6])[0],
        "charging_enabled": bool(data[6] & 0x03) if len(data) > 6 else True,
    }


class _GBTChargingProtocol(Protocol):
    """GB/T 27930 charging protocol handler."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._role = str(config.get("role", "bms")).lower()  # bms or charger

    def parse(self, msg: Message) -> ParsedMessage:
        """Parse GB/T 27930 message."""
        data = bytes(msg.data)
        can_id = msg.meta.get("can_id")

        fields: dict[str, Any] = {
            "len": len(data),
        }

        if can_id is None:
            return ParsedMessage(
                protocol="gbt27930",
                level="raw",
                ok=True,
                fields=fields,
            )

        # Extract PGN from CAN ID (J1939 style for GB/T 27930)
        # CAN ID format: Priority(3) + Reserved(1) + DP(1) + PF(8) + PS(8) + SA(8)
        # For GB/T 27930: PGN is in bits 8-23
        can_id = int(can_id)
        pgn = (can_id >> 8) & 0x1FFFF  # 17-bit PGN
        source_addr = can_id & 0xFF

        # GB/T 27930 uses specific PGN format: 0x18XX or 0x19XX
        # Extract the meaningful part
        pgn_short = pgn & 0xFFFF

        fields["can_id"] = can_id
        fields["pgn"] = pgn_short
        fields["source_addr"] = source_addr

        # Look up PGN definition
        pgn_info = PGN_DEFINITIONS.get(pgn_short)
        if pgn_info:
            fields["message_name"] = pgn_info[0]
            fields["message_desc"] = pgn_info[1]

            # Parse specific message types
            parsed_data: dict[str, Any] = {}
            if pgn_short == 0x1801:
                parsed_data = _parse_bhm(data)
            elif pgn_short == 0x1802:
                parsed_data = _parse_brm(data)
            elif pgn_short == 0x1803:
                parsed_data = _parse_bcp(data)
            elif pgn_short == 0x1805:
                parsed_data = _parse_bcl(data)
            elif pgn_short == 0x1806:
                parsed_data = _parse_bcs(data)
            elif pgn_short == 0x180B:
                parsed_data = _parse_bst(data)
            elif pgn_short == 0x1904:
                parsed_data = _parse_cml(data)
            elif pgn_short == 0x1906:
                parsed_data = _parse_ccs(data)

            if parsed_data:
                fields["parsed"] = parsed_data

        flow_key = f"gbt27930:pgn=0x{pgn_short:04x}:sa=0x{source_addr:02x}"

        return ParsedMessage(
            protocol="gbt27930",
            level="app",
            ok=True,
            flow_key=flow_key,
            fields=fields,
            payload=ByteRange(0, len(data)),
        )

    def build_tx(self, seed: Message, mutated: bytes) -> Message:
        """Build TX message for GB/T 27930."""
        meta = dict(seed.meta)

        # Preserve CAN ID from seed or use default
        can_id = meta.get("can_id")
        if can_id is None:
            # Default to BHM if role is BMS, CHM if role is charger
            if self._role == "bms":
                can_id = 0x18010000 | 0xF4  # BHM from BMS (SA=0xF4)
            else:
                can_id = 0x19010000 | 0x56  # CHM from charger (SA=0x56)

        # Apply mutation
        preserve_len = bool(self._cfg.get("preserve_len", True))
        if preserve_len:
            data = mutated[:len(seed.data)].ljust(len(seed.data), b"\x00")
        else:
            max_len = int(self._cfg.get("max_len", 8))
            data = mutated[:max_len]

        meta["can_id"] = can_id
        meta["is_extended"] = True  # GB/T 27930 uses extended CAN IDs

        return Message(data=data, meta=meta)


@register_protocol("gbt27930")
def gbt27930_protocol(config: dict[str, Any]) -> Protocol:
    """Create GB/T 27930 charging protocol handler."""
    return _GBTChargingProtocol(config)


@register_protocol("charging")
def charging_protocol(config: dict[str, Any]) -> Protocol:
    """Alias for GB/T 27930 protocol."""
    return _GBTChargingProtocol(config)
