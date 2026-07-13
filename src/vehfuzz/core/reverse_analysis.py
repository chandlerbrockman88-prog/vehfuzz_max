from __future__ import annotations

from typing import Any

from vehfuzz.protocols.parsed import summarize_parsed_message


def build_analysis_view(parsed: dict[str, Any] | None) -> dict[str, Any] | None:
    return summarize_parsed_message(parsed)


def analysis_group_key(view: dict[str, Any] | None) -> str | None:
    if not isinstance(view, dict):
        return None

    protocol = str(view.get("protocol") or "").strip().lower()
    message_kind = str(view.get("message_kind") or "").strip().lower()
    flow_key = view.get("flow_key")

    if protocol == "uds":
        sid = view.get("sid")
        request_sid = view.get("request_sid")
        nrc = view.get("nrc")
        if request_sid is not None and nrc is not None:
            return f"uds:negative:{int(request_sid):02x}:{int(nrc):02x}"
        uds_sid = request_sid if request_sid is not None else sid
        if uds_sid is not None:
            parts = ["uds", _uds_group_kind(message_kind), f"{int(uds_sid):02x}"]
            parts.extend(_uds_group_details(view, int(uds_sid)))
            return ":".join(parts)

    if protocol == "can":
        can_id = view.get("can_id")
        frame_type = view.get("isotp_frame_type")
        embedded_uds = view.get("embedded_uds")
        if isinstance(embedded_uds, dict):
            embedded = analysis_group_key(embedded_uds)
            if embedded:
                return f"can:{embedded}"
        if can_id is not None and frame_type:
            return f"can:{int(can_id):x}:{frame_type}"
        if can_id is not None:
            return f"can:{int(can_id):x}:{message_kind or 'frame'}"

    if protocol == "doip":
        payload_type = view.get("payload_type")
        diag_src = view.get("diag_src")
        diag_dst = view.get("diag_dst")
        if payload_type is not None:
            embedded_uds = view.get("embedded_uds")
            if (
                int(payload_type) == 0x8001
                and diag_src is not None
                and diag_dst is not None
                and isinstance(embedded_uds, dict)
            ):
                embedded = analysis_group_key(embedded_uds)
                if embedded:
                    return f"doip:{int(payload_type):04x}:{int(diag_src):04x}:{int(diag_dst):04x}:{embedded}"
            if diag_src is not None and diag_dst is not None:
                return f"doip:{int(payload_type):04x}:{int(diag_src):04x}:{int(diag_dst):04x}"
            return f"doip:{int(payload_type):04x}"

    if protocol == "someip":
        service_id = view.get("service_id")
        method_id = view.get("method_id")
        if service_id is not None and method_id is not None:
            return f"someip:{int(service_id):04x}:{int(method_id):04x}:{message_kind or 'message'}"

    if protocol == "someip_sd":
        service_id = view.get("service_id")
        entry_type = view.get("entry_type")
        if service_id is not None:
            return f"someip_sd:{int(service_id):04x}:{entry_type or 'entry'}"

    if isinstance(flow_key, str) and flow_key:
        return flow_key
    if protocol and message_kind:
        return f"{protocol}:{message_kind}"
    if protocol:
        return protocol
    return None


def _uds_group_kind(message_kind: str) -> str:
    kind = str(message_kind or "").strip().lower()
    if kind == "positive_response":
        return "positive"
    if kind == "negative_response":
        return "negative"
    return kind or "message"


def _uds_group_details(view: dict[str, Any], sid: int) -> list[str]:
    if sid in {0x22, 0x24, 0x2E, 0x2F}:
        did = view.get("did")
        if did is not None:
            return [f"{int(did):04x}"]
        dids = view.get("dids")
        if isinstance(dids, list) and dids:
            normalized = [f"{int(did):04x}" for did in dids[:4]]
            if len(dids) > 4:
                normalized.append("more")
            return ["+".join(normalized)]

    if sid == 0x31:
        subfunction = view.get("subfunction")
        routine_id = view.get("routine_id")
        details: list[str] = []
        if subfunction is not None:
            details.append(f"{int(subfunction):02x}")
        if routine_id is not None:
            details.append(f"{int(routine_id):04x}")
        return details

    if sid == 0x27:
        subfunction = view.get("security_subfunction")
        if subfunction is None:
            subfunction = view.get("subfunction")
        if subfunction is not None:
            return [f"{int(subfunction):02x}"]

    if sid == 0x10:
        session_type = view.get("session_type")
        if session_type is not None:
            return [f"{int(session_type):02x}"]

    if sid == 0x11:
        reset_type = view.get("reset_type")
        if reset_type is not None:
            return [f"{int(reset_type):02x}"]

    if sid in {0x19, 0x28, 0x3E, 0x85}:
        subfunction = view.get("subfunction")
        if subfunction is not None:
            return [f"{int(subfunction):02x}"]

    return []


def analysis_role(view: dict[str, Any] | None) -> str:
    if not isinstance(view, dict):
        return "unknown"

    protocol = str(view.get("protocol") or "").strip().lower()
    message_kind = str(view.get("message_kind") or "").strip().lower()

    if protocol == "uds":
        if message_kind in {"request", "service_request"}:
            return "request"
        if message_kind in {"positive_response", "negative_response", "response"}:
            return "response"

    if protocol == "doip":
        if message_kind in {
            "diagnostic_message",
            "routing_activation_request",
            "vehicle_identification_request",
            "alive_check_request",
        }:
            return "request"
        if "response" in message_kind or "ack" in message_kind or "nack" in message_kind:
            return "response"
        embedded_uds = view.get("embedded_uds")
        if isinstance(embedded_uds, dict):
            return analysis_role(embedded_uds)

    if protocol == "someip":
        if message_kind in {"request", "request_no_return", "notification"}:
            return "request"
        if message_kind in {"response", "error"}:
            return "response"

    if protocol == "someip_sd":
        if message_kind == "service_discovery":
            entry_type = str(view.get("entry_type") or "").strip().lower()
            if entry_type in {"findservice", "subscribeeventgroup", "subscribe"}:
                return "request"
            if entry_type in {"offerservice", "subscribeack"}:
                return "response"

    if protocol == "can":
        embedded_uds = view.get("embedded_uds")
        if isinstance(embedded_uds, dict):
            return analysis_role(embedded_uds)

    return "unknown"
