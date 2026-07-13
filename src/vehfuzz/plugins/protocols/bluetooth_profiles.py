"""Enhanced Bluetooth protocol definitions for automotive.

Provides additional parsing for:
- HFP (Hands-Free Profile) - 车载免提
- A2DP (Advanced Audio Distribution Profile) - 音频流
- AVRCP (Audio/Video Remote Control Profile) - 媒体控制
- PBAP (Phone Book Access Profile) - 电话簿
- MAP (Message Access Profile) - 消息访问
- SPP (Serial Port Profile) - 串口
"""
from __future__ import annotations

from typing import Any


# L2CAP PSM (Protocol/Service Multiplexer) values
L2CAP_PSM = {
    0x0001: "SDP",
    0x0003: "RFCOMM",
    0x0005: "TCS-BIN",
    0x0007: "TCS-BIN-CORDLESS",
    0x000F: "BNEP",
    0x0011: "HID-Control",
    0x0013: "HID-Interrupt",
    0x0015: "UPnP",
    0x0017: "AVCTP",
    0x0019: "AVDTP",
    0x001B: "AVCTP-Browsing",
    0x001D: "UDI_C-Plane",
    0x001F: "ATT",
    0x0021: "3DSP",
    0x0023: "LE_PSM_IPSP",
    0x0025: "OTS",
}

# RFCOMM Channel assignments (common)
RFCOMM_CHANNELS = {
    1: "DUN (Dial-up Networking)",
    2: "SPP (Serial Port)",
    3: "HFP-AG (Hands-Free Audio Gateway)",
    4: "HFP-HF (Hands-Free Unit)",
    5: "HSP-AG (Headset Audio Gateway)",
    6: "HSP-HS (Headset)",
    7: "OPP (Object Push)",
    8: "FTP (File Transfer)",
    9: "SYNC (Synchronization)",
    10: "PBAP-PCE (Phone Book Client)",
    11: "PBAP-PSE (Phone Book Server)",
    12: "MAP-MAS (Message Access Server)",
    13: "MAP-MNS (Message Notification Server)",
}

# HFP AT Commands
HFP_AT_COMMANDS = {
    "AT+BRSF": "Bluetooth Retrieve Supported Features",
    "AT+CIND": "Indicator Status",
    "AT+CMER": "Event Reporting",
    "AT+CHLD": "Call Hold and Multiparty",
    "AT+CLIP": "Calling Line Identification",
    "AT+CCWA": "Call Waiting Notification",
    "AT+COPS": "Operator Selection",
    "AT+CLCC": "List Current Calls",
    "AT+BVRA": "Bluetooth Voice Recognition Activation",
    "AT+VGS": "Gain of Speaker",
    "AT+VGM": "Gain of Microphone",
    "AT+NREC": "Noise Reduction and Echo Canceling",
    "AT+BTRH": "Bluetooth Response and Hold",
    "AT+BINP": "Bluetooth Input",
    "AT+BIA": "Bluetooth Indicators Activation",
    "AT+BCS": "Bluetooth Codec Selection",
    "AT+BCC": "Bluetooth Codec Connection",
    "AT+BAC": "Bluetooth Available Codecs",
    "ATA": "Answer Call",
    "ATD": "Dial",
    "AT+CHUP": "Hang Up",
    "+CIEV": "Indicator Event",
    "+RING": "Incoming Call",
    "+CLIP": "Calling Line ID",
    "+VGS": "Speaker Gain",
    "+VGM": "Microphone Gain",
}

# HFP Indicators
HFP_INDICATORS = {
    1: "service",
    2: "call",
    3: "callsetup",
    4: "callheld",
    5: "signal",
    6: "roam",
    7: "battchg",
}

# AVRCP Commands (AV/C)
AVRCP_COMMANDS = {
    0x00: "SELECT",
    0x01: "UP",
    0x02: "DOWN",
    0x03: "LEFT",
    0x04: "RIGHT",
    0x05: "RIGHT_UP",
    0x06: "RIGHT_DOWN",
    0x07: "LEFT_UP",
    0x08: "LEFT_DOWN",
    0x09: "ROOT_MENU",
    0x0A: "SETUP_MENU",
    0x0B: "CONTENTS_MENU",
    0x0C: "FAVORITE_MENU",
    0x0D: "EXIT",
    0x20: "0",
    0x21: "1",
    0x22: "2",
    0x23: "3",
    0x24: "4",
    0x25: "5",
    0x26: "6",
    0x27: "7",
    0x28: "8",
    0x29: "9",
    0x2A: "DOT",
    0x2B: "ENTER",
    0x2C: "CLEAR",
    0x40: "CHANNEL_UP",
    0x41: "CHANNEL_DOWN",
    0x42: "PREVIOUS_CHANNEL",
    0x43: "SOUND_SELECT",
    0x44: "INPUT_SELECT",
    0x45: "DISPLAY_INFORMATION",
    0x46: "HELP",
    0x47: "PAGE_UP",
    0x48: "PAGE_DOWN",
    0x60: "POWER",
    0x61: "VOLUME_UP",
    0x62: "VOLUME_DOWN",
    0x63: "MUTE",
    0x64: "PLAY",
    0x65: "STOP",
    0x66: "PAUSE",
    0x67: "RECORD",
    0x68: "REWIND",
    0x69: "FAST_FORWARD",
    0x6A: "EJECT",
    0x6B: "FORWARD",
    0x6C: "BACKWARD",
    0x76: "F1",
    0x77: "F2",
    0x78: "F3",
    0x79: "F4",
    0x7A: "F5",
}

# AVRCP PDU IDs
AVRCP_PDU_IDS = {
    0x10: "GET_CAPABILITIES",
    0x11: "LIST_PLAYER_APPLICATION_SETTING_ATTRIBUTES",
    0x12: "LIST_PLAYER_APPLICATION_SETTING_VALUES",
    0x13: "GET_CURRENT_PLAYER_APPLICATION_SETTING_VALUE",
    0x14: "SET_PLAYER_APPLICATION_SETTING_VALUE",
    0x15: "GET_PLAYER_APPLICATION_SETTING_ATTRIBUTE_TEXT",
    0x16: "GET_PLAYER_APPLICATION_SETTING_VALUE_TEXT",
    0x17: "INFORM_DISPLAYABLE_CHARACTER_SET",
    0x18: "INFORM_BATTERY_STATUS_OF_CT",
    0x20: "GET_ELEMENT_ATTRIBUTES",
    0x30: "GET_PLAY_STATUS",
    0x31: "REGISTER_NOTIFICATION",
    0x40: "REQUEST_CONTINUING_RESPONSE",
    0x41: "ABORT_CONTINUING_RESPONSE",
    0x50: "SET_ABSOLUTE_VOLUME",
    0x60: "SET_ADDRESSED_PLAYER",
    0x70: "SET_BROWSED_PLAYER",
    0x71: "GET_FOLDER_ITEMS",
    0x72: "CHANGE_PATH",
    0x73: "GET_ITEM_ATTRIBUTES",
    0x74: "PLAY_ITEM",
    0x80: "SEARCH",
    0x90: "ADD_TO_NOW_PLAYING",
}

# OBEX Operations
OBEX_OPERATIONS = {
    0x00: "CONNECT",
    0x01: "DISCONNECT",
    0x02: "PUT",
    0x03: "GET",
    0x04: "SETPATH",
    0x05: "ACTION",
    0x06: "SESSION",
    0x7F: "ABORT",
    0x10: "FINAL (flag)",
}

# OBEX Response Codes
OBEX_RESPONSES = {
    0x10: "Continue",
    0x20: "OK/Success",
    0x21: "Created",
    0x22: "Accepted",
    0x23: "Non-Authoritative Information",
    0x24: "No Content",
    0x25: "Reset Content",
    0x26: "Partial Content",
    0x30: "Multiple Choices",
    0x31: "Moved Permanently",
    0x32: "Moved Temporarily",
    0x33: "See Other",
    0x34: "Not Modified",
    0x35: "Use Proxy",
    0x40: "Bad Request",
    0x41: "Unauthorized",
    0x42: "Payment Required",
    0x43: "Forbidden",
    0x44: "Not Found",
    0x45: "Method Not Allowed",
    0x46: "Not Acceptable",
    0x47: "Proxy Authentication Required",
    0x48: "Request Timeout",
    0x49: "Conflict",
    0x4A: "Gone",
    0x4B: "Length Required",
    0x4C: "Precondition Failed",
    0x4D: "Requested Entity Too Large",
    0x4E: "Requested URL Too Large",
    0x4F: "Unsupported Media Type",
    0x50: "Internal Server Error",
    0x51: "Not Implemented",
    0x52: "Bad Gateway",
    0x53: "Service Unavailable",
    0x54: "Gateway Timeout",
    0x55: "HTTP Version Not Supported",
    0x60: "Database Full",
    0x61: "Database Locked",
}

# SDP Service Class UUIDs
SDP_SERVICE_CLASSES = {
    0x1101: "SerialPort",
    0x1102: "LANAccessUsingPPP",
    0x1103: "DialupNetworking",
    0x1104: "IrMCSync",
    0x1105: "OBEXObjectPush",
    0x1106: "OBEXFileTransfer",
    0x1107: "IrMCSyncCommand",
    0x1108: "Headset",
    0x1109: "CordlessTelephony",
    0x110A: "AudioSource",
    0x110B: "AudioSink",
    0x110C: "A/V_RemoteControlTarget",
    0x110D: "AdvancedAudioDistribution",
    0x110E: "A/V_RemoteControl",
    0x110F: "A/V_RemoteControlController",
    0x1110: "Intercom",
    0x1111: "Fax",
    0x1112: "Headset_Audio_Gateway",
    0x1113: "WAP",
    0x1114: "WAP_CLIENT",
    0x1115: "PANU",
    0x1116: "NAP",
    0x1117: "GN",
    0x1118: "DirectPrinting",
    0x1119: "ReferencePrinting",
    0x111A: "Basic_Imaging_Profile",
    0x111B: "ImagingResponder",
    0x111C: "ImagingAutomaticArchive",
    0x111D: "ImagingReferencedObjects",
    0x111E: "Handsfree",
    0x111F: "HandsfreeAudioGateway",
    0x1120: "DirectPrintingReferenceObjectsService",
    0x1121: "ReflectedUI",
    0x1122: "BasicPrinting",
    0x1123: "PrintingStatus",
    0x1124: "HumanInterfaceDeviceService",
    0x1125: "HardcopyCableReplacement",
    0x1126: "HCR_Print",
    0x1127: "HCR_Scan",
    0x1128: "Common_ISDN_Access",
    0x112D: "SIM_Access",
    0x112E: "Phonebook_Access_PCE",
    0x112F: "Phonebook_Access_PSE",
    0x1130: "Phonebook_Access",
    0x1131: "Headset_HS",
    0x1132: "Message_Access_Server",
    0x1133: "Message_Notification_Server",
    0x1134: "Message_Access_Profile",
    0x1200: "PnPInformation",
    0x1201: "GenericNetworking",
    0x1202: "GenericFileTransfer",
    0x1203: "GenericAudio",
    0x1204: "GenericTelephony",
}


def parse_hfp_at_command(data: bytes) -> dict[str, Any]:
    """Parse HFP AT command."""
    text = data.decode("utf-8", errors="replace").strip()

    result: dict[str, Any] = {"raw_text": text}

    # Find command
    for cmd, desc in HFP_AT_COMMANDS.items():
        if text.startswith(cmd):
            result["command"] = cmd
            result["description"] = desc

            # Parse parameters
            if "=" in text:
                params = text.split("=", 1)[1] if "=" in text else ""
                result["parameters"] = params
            elif ":" in text:
                params = text.split(":", 1)[1] if ":" in text else ""
                result["parameters"] = params

            break

    return result


def parse_avrcp_command(data: bytes) -> dict[str, Any]:
    """Parse AVRCP command."""
    if len(data) < 3:
        return {"error": "data_too_short"}

    result: dict[str, Any] = {}

    # AVCTP header
    transaction_label = (data[0] >> 4) & 0x0F
    packet_type = (data[0] >> 2) & 0x03
    cr = (data[0] >> 1) & 0x01
    ipid = data[0] & 0x01

    result["transaction_label"] = transaction_label
    result["packet_type"] = ["single", "start", "continue", "end"][packet_type]
    result["cr"] = "command" if cr == 0 else "response"
    result["ipid"] = ipid

    # PID (Profile ID)
    if len(data) >= 3:
        pid = (data[1] << 8) | data[2]
        result["pid"] = pid
        if pid == 0x110E:
            result["profile"] = "AVRCP"
        elif pid == 0x110C:
            result["profile"] = "AVRCP_Target"

    # AV/C frame
    if len(data) >= 6:
        ctype = data[3] & 0x0F
        subunit_type = (data[4] >> 3) & 0x1F
        subunit_id = data[4] & 0x07
        opcode = data[5]

        ctype_names = {
            0x00: "CONTROL",
            0x01: "STATUS",
            0x02: "SPECIFIC_INQUIRY",
            0x03: "NOTIFY",
            0x04: "GENERAL_INQUIRY",
            0x09: "ACCEPTED",
            0x0A: "REJECTED",
            0x0B: "IN_TRANSITION",
            0x0C: "IMPLEMENTED/STABLE",
            0x0D: "CHANGED",
            0x0F: "INTERIM",
        }

        result["ctype"] = ctype_names.get(ctype, f"0x{ctype:02x}")
        result["subunit_type"] = subunit_type
        result["subunit_id"] = subunit_id
        result["opcode"] = opcode

        if opcode == 0x7C:  # PASS THROUGH
            if len(data) >= 8:
                operation_id = data[6] & 0x7F
                state = "pressed" if (data[6] & 0x80) == 0 else "released"
                result["operation"] = AVRCP_COMMANDS.get(operation_id, f"0x{operation_id:02x}")
                result["state"] = state

        elif opcode == 0x00:  # VENDOR DEPENDENT
            if len(data) >= 10:
                company_id = (data[6] << 16) | (data[7] << 8) | data[8]
                pdu_id = data[9]
                result["company_id"] = f"0x{company_id:06x}"
                result["pdu_id"] = pdu_id
                result["pdu_name"] = AVRCP_PDU_IDS.get(pdu_id, f"0x{pdu_id:02x}")

    return result


def parse_obex_packet(data: bytes) -> dict[str, Any]:
    """Parse OBEX packet."""
    if len(data) < 3:
        return {"error": "data_too_short"}

    opcode = data[0]
    length = (data[1] << 8) | data[2]

    result: dict[str, Any] = {
        "opcode": opcode,
        "length": length,
    }

    # Determine if request or response
    if opcode & 0x80:
        # Response
        response_code = opcode & 0x7F
        result["type"] = "response"
        result["response_code"] = response_code
        result["response_name"] = OBEX_RESPONSES.get(response_code, f"0x{response_code:02x}")
        result["final"] = bool(opcode & 0x80)
    else:
        # Request
        result["type"] = "request"
        result["operation"] = OBEX_OPERATIONS.get(opcode & 0x7F, f"0x{opcode:02x}")
        result["final"] = bool(opcode & 0x80)

    # Parse headers
    headers: list[dict[str, Any]] = []
    offset = 3
    while offset < min(length, len(data)):
        if offset >= len(data):
            break

        header_id = data[offset]
        header_type = (header_id >> 6) & 0x03

        header: dict[str, Any] = {"id": header_id}

        if header_type == 0x00:  # Null-terminated Unicode
            if offset + 3 > len(data):
                break
            header_len = (data[offset + 1] << 8) | data[offset + 2]
            header["length"] = header_len
            if offset + header_len <= len(data):
                header["value"] = data[offset + 3:offset + header_len].decode("utf-16-be", errors="replace")
            offset += header_len
        elif header_type == 0x01:  # Byte sequence
            if offset + 3 > len(data):
                break
            header_len = (data[offset + 1] << 8) | data[offset + 2]
            header["length"] = header_len
            if offset + header_len <= len(data):
                header["value_hex"] = data[offset + 3:offset + header_len].hex()
            offset += header_len
        elif header_type == 0x02:  # 1-byte value
            if offset + 2 > len(data):
                break
            header["value"] = data[offset + 1]
            offset += 2
        elif header_type == 0x03:  # 4-byte value
            if offset + 5 > len(data):
                break
            header["value"] = (data[offset + 1] << 24) | (data[offset + 2] << 16) | (data[offset + 3] << 8) | data[offset + 4]
            offset += 5
        else:
            break

        headers.append(header)

    if headers:
        result["headers"] = headers

    return result


def get_service_class_name(uuid: int) -> str:
    """Get service class name from UUID."""
    return SDP_SERVICE_CLASSES.get(uuid, f"0x{uuid:04x}")


def get_psm_name(psm: int) -> str:
    """Get PSM name."""
    return L2CAP_PSM.get(psm, f"0x{psm:04x}")


def get_rfcomm_channel_name(channel: int) -> str:
    """Get RFCOMM channel name."""
    return RFCOMM_CHANNELS.get(channel, f"Channel {channel}")
