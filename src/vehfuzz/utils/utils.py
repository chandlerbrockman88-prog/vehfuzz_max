"""Shared utility functions for VehFuzz core modules."""
from __future__ import annotations

from typing import Any

from vehfuzz.protocols.parsed import ParsedMessage
from vehfuzz.core.plugins import Message

_PARSE_BOUNDARY_ERRORS = (RuntimeError, OSError, ValueError, TypeError, AttributeError, KeyError, IndexError)


def safe_parse(protocol: Any, msg: Message) -> tuple[dict[str, Any] | None, str | None]:
    """Safely parse a message using a protocol parser.

    Args:
        protocol: Protocol instance with parse() method
        msg: Message to parse

    Returns:
        Tuple of (parsed_dict, error_message)
        - If successful: (parsed_dict, None)
        - If failed: (None, error_message)
    """
    try:
        parsed = getattr(protocol, "parse", None)
        if parsed is None:
            return None, None
        out = parsed(msg)
        if out is None:
            return None, None
        if isinstance(out, ParsedMessage):
            return out.to_dict(), None
        if isinstance(out, dict):
            return out, None
        return None, f"invalid_parse_return:{type(out).__name__}"
    except _PARSE_BOUNDARY_ERRORS as e:
        return None, str(e)


def payload_hex(msg: Message, parsed: dict[str, Any] | None) -> str | None:
    """Extract payload as hex string from parsed message.

    Args:
        msg: Original message
        parsed: Parsed message dictionary

    Returns:
        Hex string of payload, or None if not available
    """
    if not parsed:
        return None
    payload = parsed.get("payload")
    if not isinstance(payload, dict):
        return None
    try:
        off = int(payload.get("offset", 0))
        ln = int(payload.get("length", 0))
    except (TypeError, ValueError):
        return None
    if off < 0 or ln <= 0:
        return None
    data = bytes(msg.data)
    # Bounds check: ensure offset and length are within data
    if off >= len(data) or off + ln > len(data):
        return None
    return data[off : off + ln].hex()
