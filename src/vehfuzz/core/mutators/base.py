"""Base mutators for byte-level fuzzing."""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MutationResult:
    """Result of a mutation operation."""
    mutated: bytes
    ops: list[dict[str, Any]]


# Interesting values for integer fuzzing (common boundary cases)
INTERESTING_8 = [0, 1, 0x7F, 0x80, 0xFF]
INTERESTING_16 = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF]
INTERESTING_32 = [
    0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000,
    0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
]


def bitflip(data: bytes, probability: float, rng: random.Random) -> tuple[bytes, dict[str, Any]]:
    """Flip random bits with given probability."""
    if not data:
        return data, {"type": "bitflip", "flips": 0}

    b = bytearray(data)
    flips = 0
    for i in range(len(b)):
        for bit in range(8):
            if rng.random() < probability:
                b[i] ^= 1 << bit
                flips += 1
    return bytes(b), {"type": "bitflip", "probability": probability, "flips": flips}


def truncate(data: bytes, max_remove: int, rng: random.Random) -> tuple[bytes, dict[str, Any]]:
    """Remove bytes from the end."""
    if not data:
        return data, {"type": "truncate", "removed": 0}
    remove = rng.randint(0, max(0, min(max_remove, len(data))))
    if remove == 0:
        return data, {"type": "truncate", "removed": 0}
    return data[:-remove], {"type": "truncate", "removed": remove}


def append(data: bytes, max_add: int, rng: random.Random) -> tuple[bytes, dict[str, Any]]:
    """Append random bytes to the end."""
    add = rng.randint(0, max(0, max_add))
    if add == 0:
        return data, {"type": "append", "added": 0}
    extra = bytes(rng.randrange(0, 256) for _ in range(add))
    return data + extra, {"type": "append", "added": add}


def havoc(data: bytes, max_ops: int, rng: random.Random) -> tuple[bytes, dict[str, Any]]:
    """Apply random byte-level operations."""
    b = bytearray(data)
    ops: list[dict[str, Any]] = []
    n = rng.randint(1, max(1, max_ops))

    for _ in range(n):
        choice = rng.choice(["set_byte", "del_byte", "ins_byte", "swap_bytes", "dup_byte"])

        if choice == "set_byte" and b:
            idx = rng.randrange(0, len(b))
            old = b[idx]
            new = rng.randrange(0, 256)
            b[idx] = new
            ops.append({"op": "set_byte", "idx": idx, "old": old, "new": new})

        elif choice == "del_byte" and b:
            idx = rng.randrange(0, len(b))
            old = b[idx]
            del b[idx]
            ops.append({"op": "del_byte", "idx": idx, "old": old})

        elif choice == "ins_byte":
            idx = rng.randrange(0, len(b) + 1)
            new = rng.randrange(0, 256)
            b.insert(idx, new)
            ops.append({"op": "ins_byte", "idx": idx, "new": new})

        elif choice == "swap_bytes" and len(b) >= 2:
            i = rng.randrange(0, len(b))
            j = rng.randrange(0, len(b))
            if i != j:
                b[i], b[j] = b[j], b[i]
                ops.append({"op": "swap_bytes", "i": i, "j": j})

        elif choice == "dup_byte" and b:
            idx = rng.randrange(0, len(b))
            b.insert(idx, b[idx])
            ops.append({"op": "dup_byte", "idx": idx})

    return bytes(b), {"type": "havoc", "ops": ops}


def interesting_values(data: bytes, rng: random.Random) -> tuple[bytes, dict[str, Any]]:
    """Replace bytes with interesting boundary values."""
    if not data:
        return data, {"type": "interesting", "replaced": False}

    b = bytearray(data)
    idx = rng.randrange(0, len(b))

    # Choose width based on remaining bytes
    remaining = len(b) - idx
    if remaining >= 4 and rng.random() < 0.3:
        # 32-bit
        val = rng.choice(INTERESTING_32)
        endian = rng.choice(["big", "little"])
        b[idx:idx + 4] = val.to_bytes(4, endian)
        return bytes(b), {"type": "interesting", "width": 32, "idx": idx, "value": val, "endian": endian}
    elif remaining >= 2 and rng.random() < 0.5:
        # 16-bit
        val = rng.choice(INTERESTING_16)
        endian = rng.choice(["big", "little"])
        b[idx:idx + 2] = (val & 0xFFFF).to_bytes(2, endian)
        return bytes(b), {"type": "interesting", "width": 16, "idx": idx, "value": val, "endian": endian}
    else:
        # 8-bit
        val = rng.choice(INTERESTING_8)
        b[idx] = val & 0xFF
        return bytes(b), {"type": "interesting", "width": 8, "idx": idx, "value": val}


def dictionary(
    data: bytes,
    tokens: list[str | bytes],
    rng: random.Random,
) -> tuple[bytes, dict[str, Any]]:
    """Insert or replace with dictionary tokens."""
    if not tokens:
        return data, {"type": "dictionary", "applied": False}

    # Convert tokens to bytes
    byte_tokens: list[bytes] = []
    for t in tokens:
        if isinstance(t, str):
            # Try hex decode first
            try:
                byte_tokens.append(bytes.fromhex(t.replace(" ", "")))
            except ValueError:
                byte_tokens.append(t.encode("utf-8", errors="replace"))
        else:
            byte_tokens.append(bytes(t))

    if not byte_tokens:
        return data, {"type": "dictionary", "applied": False}

    token = rng.choice(byte_tokens)
    b = bytearray(data)

    action = rng.choice(["insert", "replace", "append"])

    if action == "insert" and b:
        idx = rng.randrange(0, len(b) + 1)
        b[idx:idx] = token
        return bytes(b), {"type": "dictionary", "action": "insert", "idx": idx, "token_len": len(token)}

    elif action == "replace" and b and len(token) <= len(b):
        idx = rng.randrange(0, max(1, len(b) - len(token) + 1))
        b[idx:idx + len(token)] = token
        return bytes(b), {"type": "dictionary", "action": "replace", "idx": idx, "token_len": len(token)}

    else:  # append
        b.extend(token)
        return bytes(b), {"type": "dictionary", "action": "append", "token_len": len(token)}
