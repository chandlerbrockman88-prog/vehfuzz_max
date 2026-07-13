"""SOME/IP payload mutator for the current run-chain contract."""
from __future__ import annotations

import random
from typing import Any


def someip_mutate(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any] | None = None,
    mutate_payload: bool = True,
    boundary_test: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    if not data:
        return data, {"type": "someip", "applied": False, "reason": "empty_payload"}

    meta = meta or {}
    someip_meta = meta.get("someip") if isinstance(meta.get("someip"), dict) else {}
    b = bytearray(data)
    strategies: list[str] = []
    if mutate_payload:
        strategies.append("payload")
    if boundary_test:
        strategies.append("boundary")
    if not strategies:
        return bytes(b), {"type": "someip", "applied": False, "reason": "no_enabled_strategy"}

    ops: list[dict[str, Any]] = []
    strategy = rng.choice(strategies)
    if strategy == "payload":
        action = rng.choice(["flip", "set", "insert", "delete", "duplicate", "extend"])
        if action == "flip":
            index = rng.randrange(len(b))
            bit = rng.randrange(8)
            b[index] ^= 1 << bit
            ops.append({"op": "flip_bit", "offset": index, "bit": bit})
        elif action == "set":
            index = rng.randrange(len(b))
            old = b[index]
            new = rng.choice([0x00, 0x01, 0x7F, 0x80, 0xFF])
            b[index] = new
            ops.append({"op": "set_byte", "offset": index, "old": old, "new": new})
        elif action == "insert":
            index = rng.randrange(len(b) + 1)
            value = rng.randrange(256)
            b.insert(index, value)
            ops.append({"op": "insert_byte", "offset": index, "value": value})
        elif action == "delete" and b:
            index = rng.randrange(len(b))
            old = b[index]
            del b[index]
            ops.append({"op": "delete_byte", "offset": index, "old": old})
        elif action == "duplicate" and b:
            start = rng.randrange(len(b))
            length = rng.randint(1, min(8, len(b) - start))
            chunk = bytes(b[start:start + length])
            insert_at = rng.randrange(len(b) + 1)
            b[insert_at:insert_at] = chunk
            ops.append({"op": "duplicate_slice", "offset": start, "length": length, "insert_at": insert_at})
        else:
            add = rng.randint(1, 16)
            extension = bytes(rng.randrange(256) for _ in range(add))
            b.extend(extension)
            ops.append({"op": "extend_payload", "added": add})
    else:
        action = rng.choice(["zero", "max", "repeat"])
        if action == "zero":
            b[:] = bytes(len(b))
            ops.append({"op": "zero_payload"})
        elif action == "max":
            b[:] = bytes([0xFF] * len(b))
            ops.append({"op": "max_payload"})
        else:
            byte = rng.choice([0x00, 0x55, 0xAA, 0xFF])
            b[:] = bytes([byte] * len(b))
            ops.append({"op": "repeat_payload", "byte": byte})

    return bytes(b), {
        "type": "someip",
        "service_id": someip_meta.get("service_id"),
        "method_id": someip_meta.get("method_id"),
        "payload_scope": "payload",
        "ops": ops,
    }
