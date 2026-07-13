from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


ParseLevel = Literal["raw", "l2", "l3", "l4", "app"]


@dataclass(frozen=True)
class ByteRange:
    offset: int
    length: int

    def to_dict(self) -> dict[str, int]:
        return {"offset": int(self.offset), "length": int(self.length)}


@dataclass(frozen=True)
class ParsedMessage:
    """
    A json-serializable, fuzz-oriented parse result.

    - level: how far we could reliably parse
    - ok: parser ran and produced a meaningful result (even if partial)
    - encrypted: payload is present but not visible (e.g. protected 802.11 data frame)
    - payload: best-effort location of the fuzzable payload (if any)
    """

    protocol: str
    level: ParseLevel = "raw"
    ok: bool = True
    encrypted: bool = False
    reason: str | None = None
    flow_key: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    payload: ByteRange | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "protocol": self.protocol,
            "level": self.level,
            "ok": bool(self.ok),
            "encrypted": bool(self.encrypted),
            "reason": self.reason,
            "flow_key": self.flow_key,
            "fields": self.fields,
        }
        if self.payload is not None:
            out["payload"] = self.payload.to_dict()
        return out


def summarize_parsed_message(parsed: ParsedMessage | dict[str, Any] | None) -> dict[str, Any] | None:
    """Build a normalized black-box observation summary from a parsed message.

    The goal is not to preserve every parser field, but to extract the small
    set of protocol identifiers that are stable enough to drive:
    - request/response assetization
    - testcase metadata
    - black-box fitness feedback
    """
    if parsed is None:
        return None

    if isinstance(parsed, ParsedMessage):
        parsed_dict = parsed.to_dict()
    elif isinstance(parsed, dict):
        parsed_dict = dict(parsed)
    else:
        return None

    protocol = str(parsed_dict.get("protocol") or "unknown")
    fields = parsed_dict.get("fields")
    if not isinstance(fields, dict):
        fields = {}

    summary: dict[str, Any] = {
        "protocol": protocol,
        "level": parsed_dict.get("level"),
        "ok": bool(parsed_dict.get("ok", True)),
        "reason": parsed_dict.get("reason"),
        "flow_key": parsed_dict.get("flow_key"),
    }

    payload = parsed_dict.get("payload")
    if isinstance(payload, dict):
        summary["payload"] = {
            "offset": int(payload.get("offset", 0)),
            "length": int(payload.get("length", 0)),
        }

    if protocol == "raw":
        summary["message_kind"] = "raw"
        summary["length"] = _as_int(fields.get("len"))
        return _drop_nones(summary)

    if protocol == "can":
        inner_uds = fields.get("inner_uds")
        isotp = fields.get("isotp")
        if not isinstance(isotp, dict):
            isotp = {}
        if isinstance(inner_uds, dict):
            summary["message_kind"] = "embedded_uds"
            summary["embedded_uds"] = summarize_parsed_message(
                {
                    "protocol": "uds",
                    "level": "app",
                    "ok": True,
                    "flow_key": parsed_dict.get("flow_key"),
                    "fields": inner_uds,
                }
            )
        else:
            summary["message_kind"] = "frame"
        summary["can_id"] = _as_int(fields.get("can_id"))
        summary["is_fd"] = _as_bool(fields.get("is_fd"))
        summary["is_extended"] = _as_bool(fields.get("is_extended"))
        summary["dlc"] = _as_int(fields.get("dlc"))
        summary["length"] = _as_int(fields.get("len"))
        summary["isotp_frame_type"] = isotp.get("frame_type")
        summary["isotp_seq"] = _as_int(isotp.get("seq"))
        summary["isotp_fc_status"] = _as_int(isotp.get("fc_status"))
        summary["isotp_total_len"] = _as_int(isotp.get("total_len"))
        summary["isotp_reassembly_complete"] = _as_bool(isotp.get("reassembly_complete"))
        return _drop_nones(summary)

    if protocol == "uds":
        kind = fields.get("kind")
        sid = _as_int(fields.get("sid"))
        request_sid = _as_int(fields.get("request_sid"))
        nrc = _as_int(fields.get("nrc"))
        summary.update(
            {
                "message_kind": str(kind) if kind is not None else None,
                "sid": sid,
                "request_sid": request_sid,
                "service_name": fields.get("service_name"),
                "nrc": nrc,
                "nrc_name": fields.get("nrc_name"),
                "did": _as_int(fields.get("did")),
                "dids": fields.get("dids") if isinstance(fields.get("dids"), list) else None,
                "session_type": _as_int(fields.get("session_type")),
                "subfunction": _as_int(fields.get("subfunction")),
                "security_subfunction": _as_int(fields.get("security_subfunction")),
                "routine_control": fields.get("routine_control"),
                "routine_id": _as_int(fields.get("routine_id")),
                "reset_type": _as_int(fields.get("reset_type")),
                "control_type": fields.get("control_type"),
                "communication_type": _as_int(fields.get("communication_type")),
                "length": _as_int(fields.get("len")),
            }
        )
        return _drop_nones(summary)

    if protocol == "doip":
        summary.update(
            {
                "message_kind": fields.get("payload_type_name"),
                "payload_type": _as_int(fields.get("payload_type")),
                "diag_src": _as_int(fields.get("diag_src")),
                "diag_dst": _as_int(fields.get("diag_dst")),
                "tester_addr": _as_int(fields.get("tester_addr")),
                "entity_addr": _as_int(fields.get("entity_addr")),
                "logical_addr": _as_int(fields.get("logical_addr")),
                "ack_code": _as_int(fields.get("ack_code")),
                "nack_code": _as_int(fields.get("nack_code")),
                "activation_response_code": _as_int(fields.get("activation_response_code")),
                "activation_type": _as_int(fields.get("activation_type")),
            }
        )
        inner_uds = fields.get("inner_uds")
        if isinstance(inner_uds, dict):
            summary["embedded_uds"] = summarize_parsed_message(
                {
                    "protocol": "uds",
                    "level": "app",
                    "ok": True,
                    "flow_key": parsed_dict.get("flow_key"),
                    "fields": inner_uds,
                }
            )
        return _drop_nones(summary)

    if protocol == "someip":
        summary.update(
            {
                "message_kind": fields.get("message_type_name"),
                "service_id": _as_int(fields.get("service_id")),
                "method_id": _as_int(fields.get("method_id")),
                "client_id": _as_int(fields.get("client_id")),
                "session_id": _as_int(fields.get("session_id")),
                "return_code": _as_int(fields.get("return_code")),
                "return_code_name": fields.get("return_code_name"),
                "interface_version": _as_int(fields.get("interface_version")),
                "protocol_version": _as_int(fields.get("protocol_version")),
                "payload_len": _as_int(fields.get("payload_len")),
            }
        )
        return _drop_nones(summary)

    if protocol == "someip_sd":
        sd_entries = fields.get("sd_entries")
        first_entry = sd_entries[0] if isinstance(sd_entries, list) and sd_entries else {}
        if not isinstance(first_entry, dict):
            first_entry = {}
        summary.update(
            {
                "message_kind": "service_discovery",
                "service_id": _as_int(first_entry.get("service_id")),
                "instance_id": _as_int(first_entry.get("instance_id")),
                "entry_type": first_entry.get("type_name"),
                "entries_count": _as_int(fields.get("sd_entries_count")),
                "options_count": _as_int(fields.get("sd_options_count")),
                "ttl": _as_int(first_entry.get("ttl")),
                "session_id": _as_int(fields.get("session_id")),
                "client_id": _as_int(fields.get("client_id")),
            }
        )
        return _drop_nones(summary)

    summary["fields"] = fields
    return _drop_nones(summary)


def _as_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return bool(value)


def _drop_nones(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if item is not None}
