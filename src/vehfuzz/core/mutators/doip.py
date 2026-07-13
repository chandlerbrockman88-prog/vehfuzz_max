"""DoIP payload mutator for the current run-chain contract."""
from __future__ import annotations

import random
from typing import Any

from vehfuzz.core.mutators.uds import uds_mutate
from vehfuzz.protocols.parsers.uds_parser import parse_uds_payload


def doip_mutate(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any] | None = None,
    mutate_addresses: bool = True,
    mutate_payload: bool = True,
    boundary_test: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    if not data:
        return data, {"type": "doip", "applied": False, "reason": "empty_payload"}

    meta = meta or {}
    doip_meta = meta.get("doip") if isinstance(meta.get("doip"), dict) else {}
    payload_type = int(doip_meta.get("payload_type", 0x8001)) & 0xFFFF
    b = bytearray(data)
    ops: list[dict[str, Any]] = []

    is_diag_payload = payload_type == 0x8001 and len(b) >= 4
    strategies: list[str] = []
    if is_diag_payload and mutate_addresses:
        strategies.append("addresses")
    if mutate_payload and len(b) > (4 if is_diag_payload else 0):
        if is_diag_payload and _is_likely_uds_request(bytes(b[4:])):
            strategies.append("uds")
        strategies.append("payload")
    if boundary_test:
        strategies.append("boundary")
    if not strategies:
        return bytes(b), {"type": "doip", "applied": False, "reason": "no_enabled_strategy"}

    strategy = rng.choice(strategies)
    if strategy == "addresses" and is_diag_payload:
        src = int.from_bytes(b[0:2], "big")
        dst = int.from_bytes(b[2:4], "big")
        action = rng.choice(["swap", "broadcast", "boundary"])
        if action == "swap":
            b[0:2], b[2:4] = bytes(b[2:4]), bytes(b[0:2])
            ops.append({"op": "swap_addresses", "src": src, "dst": dst})
        elif action == "broadcast":
            target = rng.choice(("src", "dst"))
            start = 0 if target == "src" else 2
            b[start:start + 2] = b"\xff\xff"
            ops.append({"op": "broadcast_address", "target": target})
        else:
            target = rng.choice(("src", "dst"))
            value = rng.choice([0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF])
            start = 0 if target == "src" else 2
            b[start:start + 2] = value.to_bytes(2, "big")
            ops.append({"op": "boundary_address", "target": target, "value": value})

    elif strategy == "uds" and is_diag_payload and len(b) > 4:
        mutated, detail = uds_mutate(bytes(b[4:]), rng)
        b[4:] = mutated
        ops.append({"op": "nested_uds", "detail": detail})

    elif strategy == "payload":
        start = 4 if is_diag_payload else 0
        action = rng.choice(["flip", "set", "insert", "delete", "extend"])
        if action == "flip" and len(b) > start:
            index = rng.randrange(start, len(b))
            bit = rng.randrange(8)
            b[index] ^= 1 << bit
            ops.append({"op": "flip_bit", "offset": index - start, "bit": bit})
        elif action == "set" and len(b) > start:
            index = rng.randrange(start, len(b))
            old = b[index]
            new = rng.choice([0x00, 0x01, 0x7F, 0x80, 0xFF])
            b[index] = new
            ops.append({"op": "set_byte", "offset": index - start, "old": old, "new": new})
        elif action == "insert":
            index = rng.randrange(start, len(b) + 1)
            value = rng.randrange(256)
            b.insert(index, value)
            ops.append({"op": "insert_byte", "offset": index - start, "value": value})
        elif action == "delete" and len(b) > start:
            index = rng.randrange(start, len(b))
            old = b[index]
            del b[index]
            ops.append({"op": "delete_byte", "offset": index - start, "old": old})
        elif action == "extend":
            add = rng.randint(1, 16)
            extension = bytes(rng.randrange(256) for _ in range(add))
            b.extend(extension)
            ops.append({"op": "extend_payload", "added": add})

    else:
        action = rng.choice(["zero_payload", "max_payload", "truncate_payload"])
        start = 4 if is_diag_payload else 0
        if action == "zero_payload" and len(b) > start:
            b[start:] = bytes(len(b) - start)
            ops.append({"op": "zero_payload"})
        elif action == "max_payload" and len(b) > start:
            b[start:] = bytes([0xFF] * (len(b) - start))
            ops.append({"op": "max_payload"})
        elif len(b) > start:
            keep = start + max(1, (len(b) - start) // 2)
            removed = len(b) - keep
            del b[keep:]
            ops.append({"op": "truncate_payload", "removed": removed})

    return bytes(b), {
        "type": "doip",
        "payload_type": payload_type,
        "payload_scope": "diagnostic_payload" if is_diag_payload else "payload",
        "ops": ops,
    }


def _is_likely_uds_request(data: bytes) -> bool:
    if not data:
        return False
    parsed = parse_uds_payload(data, direction="request")
    service_name = str(parsed.get("service_name") or "")
    return not service_name.startswith("Unknown_")
