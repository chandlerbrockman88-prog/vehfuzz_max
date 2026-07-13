from __future__ import annotations

from dataclasses import dataclass


CSV_COLUMNS: tuple[str, ...] = (
    "record_type",
    "row_id",
    "timestamp",
    "project_name",
    "capture_batch",
    "source_file",
    "source_tool",
    "bench_name",
    "channel",
    "protocol",
    "transport",
    "parse_level",
    "direction",
    "src",
    "dst",
    "frame_id",
    "is_extended_id",
    "dlc",
    "data_hex",
    "raw_bytes_hex",
    "payload_hex",
    "payload_len",
    "uds_service_id",
    "uds_sub_function",
    "uds_did",
    "uds_nrc",
    "doip_payload_type",
    "doip_source_addr",
    "doip_target_addr",
    "someip_service_id",
    "someip_method_id",
    "someip_client_id",
    "someip_session_id",
    "someip_message_type",
    "someip_return_code",
    "conversation_id",
    "request_response_hint",
    "description",
)

REQUIRED_COLUMNS: tuple[str, ...] = CSV_COLUMNS

RECORD_TYPE_VALUES: frozenset[str] = frozenset({"data", "note"})

PROTOCOL_VALUES: frozenset[str] = frozenset(
    {
        "CAN",
        "UDS",
        "DOIP",
        "SOMEIP",
        "UNKNOWN",
    }
)

TRANSPORT_VALUES: frozenset[str] = frozenset(
    {
        "CAN",
        "CAN_FD",
        "ISO_TP",
        "DOIP",
        "SOMEIP",
        "RAW",
        "UNKNOWN",
    }
)

PARSE_LEVEL_VALUES: frozenset[str] = frozenset(
    {
        "raw_frame",
        "transport_reassembled",
        "protocol_parsed",
        "unknown_raw",
    }
)

DIRECTION_VALUES: frozenset[str] = frozenset(
    {
        "tx",
        "rx",
        "tester_to_ecu",
        "ecu_to_tester",
        "client_to_server",
        "server_to_client",
        "unknown",
    }
)


@dataclass(slots=True, frozen=True)
class BenchRecord:
    record_type: str
    row_id: str
    timestamp: str
    project_name: str
    capture_batch: str
    source_file: str
    source_tool: str
    bench_name: str
    channel: str
    protocol: str
    transport: str
    parse_level: str
    direction: str
    src: str
    dst: str
    frame_id: str
    is_extended_id: str
    dlc: str
    data_hex: str
    raw_bytes_hex: str
    payload_hex: str
    payload_len: str
    uds_service_id: str
    uds_sub_function: str
    uds_did: str
    uds_nrc: str
    doip_payload_type: str
    doip_source_addr: str
    doip_target_addr: str
    someip_service_id: str
    someip_method_id: str
    someip_client_id: str
    someip_session_id: str
    someip_message_type: str
    someip_return_code: str
    conversation_id: str
    request_response_hint: str
    description: str

