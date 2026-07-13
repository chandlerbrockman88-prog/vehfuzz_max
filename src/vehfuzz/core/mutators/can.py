"""CAN protocol-aware mutator.

Understands CAN frame structure:
- CAN ID (standard 11-bit, extended 29-bit)
- DLC (Data Length Code)
- Data field
- CAN-FD extensions
"""
from __future__ import annotations

import random
from typing import Any


# Common CAN IDs in automotive
COMMON_CAN_IDS = {
    # OBD-II standard IDs
    0x7DF: "OBD broadcast request",
    0x7E0: "ECU 1 request",
    0x7E8: "ECU 1 response",
    0x7E1: "ECU 2 request",
    0x7E9: "ECU 2 response",
    # Common vehicle IDs
    0x100: "Engine RPM",
    0x200: "Vehicle speed",
    0x300: "Steering angle",
    0x400: "Brake status",
    0x500: "Transmission",
}

# Extended CAN IDs (J1939)
J1939_PGNS = {
    0x00FEE5: "Engine Hours",
    0x00FEEC: "Vehicle Identification",
    0x00FEF1: "Cruise Control",
    0x00FEF2: "Fuel Economy",
    0x00FEF5: "Ambient Conditions",
    0x00FEF6: "Inlet/Exhaust Conditions",
    0x00FEF7: "Vehicle Electrical Power",
    0x00FECA: "DM1 Active DTCs",
    0x00FECB: "DM2 Previously Active DTCs",
}

# Valid DLC values
VALID_DLC_CLASSIC = list(range(0, 9))  # 0-8 bytes
VALID_DLC_FD = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64]


def can_mutate(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any] | None = None,
    mutate_id: bool = False,
    mutate_dlc: bool = True,
    mutate_data: bool = True,
    is_fd: bool = False,
    boundary_test: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Apply CAN-aware mutations.

    Note: This mutates the CAN payload data. CAN ID is typically in metadata.

    Args:
        data: CAN data field bytes
        rng: Random number generator
        meta: Message metadata (may contain can_id, is_fd, etc.)
        mutate_id: Whether to suggest ID mutation (returned in ops)
        mutate_dlc: Whether to mutate data length
        mutate_data: Whether to mutate data content
        is_fd: Whether this is CAN-FD (allows >8 bytes)
        boundary_test: Include boundary value testing

    Returns:
        Tuple of (mutated_bytes, operation_details)
    """
    meta = meta or {}
    is_fd = is_fd or bool(meta.get("is_fd", False))
    can_id = meta.get("can_id")

    b = bytearray(data)
    ops: list[dict[str, Any]] = []

    # Determine valid DLC range
    valid_dlc = VALID_DLC_FD if is_fd else VALID_DLC_CLASSIC
    max_len = 64 if is_fd else 8

    # Choose mutation strategy
    strategies = []
    if mutate_dlc:
        strategies.append("dlc")
    if mutate_data and b:
        strategies.append("data")
    if boundary_test:
        strategies.append("boundary")
    if mutate_id:
        strategies.append("id")

    if not strategies:
        strategies = ["data"] if b else ["dlc"]

    strategy = rng.choice(strategies)

    if strategy == "dlc":
        old_len = len(b)

        action = rng.choice(["valid", "invalid", "boundary"])

        if action == "valid":
            # Change to a different valid DLC
            new_len = rng.choice(valid_dlc)
        elif action == "invalid" and not is_fd:
            # Invalid DLC for classic CAN (>8)
            new_len = rng.choice([9, 10, 15, 16, 32, 64])
        else:
            # Boundary values
            new_len = rng.choice([0, 1, 7, 8, 9, 12, 16, 63, 64])

        if new_len > old_len:
            # Extend with pattern
            pattern = rng.choice([0x00, 0x55, 0xAA, 0xFF])
            b.extend(bytes([pattern] * (new_len - old_len)))
        elif new_len < old_len:
            b = b[:new_len]

        ops.append({"op": "mutate_dlc", "old": old_len, "new": len(b)})

    elif strategy == "data":
        action = rng.choice(["flip", "set", "pattern", "shift", "swap"])

        if action == "flip" and b:
            # Flip random bits
            idx = rng.randrange(0, len(b))
            num_bits = rng.randint(1, 3)
            for _ in range(num_bits):
                bit = rng.randrange(8)
                b[idx] ^= (1 << bit)
            ops.append({"op": "flip_bits", "idx": idx, "num_bits": num_bits})

        elif action == "set" and b:
            # Set byte to interesting value
            idx = rng.randrange(0, len(b))
            old = b[idx]
            new = rng.choice([0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF])
            b[idx] = new
            ops.append({"op": "set_byte", "idx": idx, "old": old, "new": new})

        elif action == "pattern":
            # Fill with pattern
            pattern = rng.choice([
                bytes([0x00] * len(b)),
                bytes([0xFF] * len(b)),
                bytes([0x55] * len(b)),
                bytes([0xAA] * len(b)),
                bytes(range(len(b))) if len(b) <= 256 else b,
            ])
            b = bytearray(pattern[:len(b)])
            ops.append({"op": "fill_pattern", "pattern": pattern[0] if pattern else 0})

        elif action == "shift" and b:
            # Bit shift entire data
            direction = rng.choice(["left", "right"])
            shift = rng.randint(1, 4)
            if direction == "left":
                for i in range(len(b)):
                    b[i] = (b[i] << shift) & 0xFF
            else:
                for i in range(len(b)):
                    b[i] = (b[i] >> shift) & 0xFF
            ops.append({"op": "bit_shift", "direction": direction, "shift": shift})

        elif action == "swap" and len(b) >= 2:
            # Swap bytes
            i = rng.randrange(0, len(b))
            j = rng.randrange(0, len(b))
            if i != j:
                b[i], b[j] = b[j], b[i]
                ops.append({"op": "swap_bytes", "i": i, "j": j})

    elif strategy == "boundary":
        action = rng.choice(["zero", "max", "counter", "timestamp"])

        if action == "zero":
            # All zeros
            b = bytearray(len(b))
            ops.append({"op": "all_zeros"})

        elif action == "max":
            # All 0xFF
            b = bytearray([0xFF] * len(b))
            ops.append({"op": "all_max"})

        elif action == "counter":
            # Simulate counter overflow
            if len(b) >= 2:
                # Set 16-bit counter to boundary
                val = rng.choice([0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF])
                b[0] = (val >> 8) & 0xFF
                b[1] = val & 0xFF
                ops.append({"op": "counter_boundary", "value": val})

        elif action == "timestamp":
            # Simulate timestamp manipulation
            if len(b) >= 4:
                val = rng.choice([0x00000000, 0x00000001, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF])
                for i in range(4):
                    b[i] = (val >> (24 - i * 8)) & 0xFF
                ops.append({"op": "timestamp_boundary", "value": val})

    elif strategy == "id":
        # Suggest CAN ID mutation (actual ID is in metadata)
        if can_id is not None:
            old_id = int(can_id)
            is_extended = old_id > 0x7FF

            if rng.random() < 0.5:
                # Use common ID
                if is_extended:
                    new_id = rng.choice(list(J1939_PGNS.keys()))
                else:
                    new_id = rng.choice(list(COMMON_CAN_IDS.keys()))
            else:
                # Boundary ID
                if is_extended:
                    new_id = rng.choice([0x00000000, 0x00000001, 0x1FFFFFFF])
                else:
                    new_id = rng.choice([0x000, 0x001, 0x7FE, 0x7FF])

            ops.append({"op": "suggest_id", "old": old_id, "new": new_id, "extended": is_extended})

    return bytes(b), {"type": "can", "is_fd": is_fd, "ops": ops}
