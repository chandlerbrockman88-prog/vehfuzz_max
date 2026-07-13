"""UDS (Unified Diagnostic Services) protocol-aware mutator.

Understands UDS message structure:
- Service ID (SID)
- Sub-function
- Data Identifier (DID)
- Routine Identifier
- Negative Response Codes (NRC)
"""
from __future__ import annotations

import random
from typing import Any

from vehfuzz.protocols.uds_variant import UdsVariant, build_uds_variant


# UDS Service IDs (ISO 14229-1)
UDS_SERVICES = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x14: "ClearDiagnosticInformation",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress",
    0x24: "ReadScalingDataByIdentifier",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x29: "Authentication",
    0x2A: "ReadDataByPeriodicIdentifier",
    0x2C: "DynamicallyDefineDataIdentifier",
    0x2E: "WriteDataByIdentifier",
    0x2F: "InputOutputControlByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x35: "RequestUpload",
    0x36: "TransferData",
    0x37: "RequestTransferExit",
    0x38: "RequestFileTransfer",
    0x3D: "WriteMemoryByAddress",
    0x3E: "TesterPresent",
    0x83: "AccessTimingParameter",
    0x84: "SecuredDataTransmission",
    0x85: "ControlDTCSetting",
    0x86: "ResponseOnEvent",
    0x87: "LinkControl",
}

# Common sub-functions
SUBFUNCTIONS = {
    0x10: [0x01, 0x02, 0x03, 0x04],  # Session types
    0x11: [0x01, 0x02, 0x03, 0x04, 0x05],  # Reset types
    0x19: [0x01, 0x02, 0x03, 0x04, 0x06, 0x0A, 0x0B, 0x0E, 0x0F, 0x14],  # DTC sub-functions
    0x28: [0x00, 0x01, 0x02, 0x03],  # Communication types
    0x31: [0x01, 0x02, 0x03],  # Routine control types
    0x3E: [0x00, 0x80],  # Tester present
    0x85: [0x01, 0x02],  # DTC setting
}

# Negative Response Codes
NRC_CODES = [
    0x10,  # generalReject
    0x11,  # serviceNotSupported
    0x12,  # subFunctionNotSupported
    0x13,  # incorrectMessageLengthOrInvalidFormat
    0x14,  # responseTooLong
    0x21,  # busyRepeatRequest
    0x22,  # conditionsNotCorrect
    0x24,  # requestSequenceError
    0x25,  # noResponseFromSubnetComponent
    0x26,  # failurePreventsExecutionOfRequestedAction
    0x31,  # requestOutOfRange
    0x33,  # securityAccessDenied
    0x35,  # invalidKey
    0x36,  # exceededNumberOfAttempts
    0x37,  # requiredTimeDelayNotExpired
    0x70,  # uploadDownloadNotAccepted
    0x71,  # transferDataSuspended
    0x72,  # generalProgrammingFailure
    0x73,  # wrongBlockSequenceCounter
    0x78,  # requestCorrectlyReceivedResponsePending
    0x7E,  # subFunctionNotSupportedInActiveSession
    0x7F,  # serviceNotSupportedInActiveSession
]


def _is_request_sid(value: int) -> bool:
    sid = int(value) & 0xFF
    return sid != 0x7F and (sid < 0x40 or sid >= 0x80)


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def uds_mutate(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any] | None = None,
    mutate_sid: bool = True,
    mutate_subfunc: bool = True,
    mutate_did: bool = True,
    mutate_data: bool = True,
    use_valid_sids: bool = True,
    use_valid_dids: bool = True,
    boundary_test: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Apply UDS-aware mutations.

    Args:
        data: UDS payload bytes
        rng: Random number generator
        mutate_sid: Whether to mutate service ID
        mutate_subfunc: Whether to mutate sub-function
        mutate_did: Whether to mutate data identifiers
        mutate_data: Whether to mutate data payload
        use_valid_sids: Prefer valid UDS service IDs
        use_valid_dids: Prefer common DIDs
        boundary_test: Include boundary value testing

    Returns:
        Tuple of (mutated_bytes, operation_details)
    """
    meta = dict(meta or {})
    if not data:
        # Generate a random UDS request
        sid = rng.choice(list(UDS_SERVICES.keys())) if use_valid_sids else rng.randint(0, 0xFF)
        return bytes([sid]), {"type": "uds", "action": "generate", "sid": sid}

    b = bytearray(data)
    ops: list[dict[str, Any]] = []

    # Parse current structure
    sid = b[0] if b else 0
    base_sid = sid if sid < 0x40 else sid - 0x40
    is_response = sid >= 0x40 and sid != 0x7F
    is_negative = sid == 0x7F
    semantic_mutation = _semantic_uds_mutation(
        bytes(b),
        rng,
        meta=meta,
    )
    if semantic_mutation is not None and rng.random() < 0.75:
        return semantic_mutation

    # Choose mutation strategy
    strategies = []
    if mutate_sid:
        strategies.append("sid")
    if (
        mutate_subfunc
        and len(b) >= 2
        and base_sid in SUBFUNCTIONS
        and base_sid not in {0x10, 0x11, 0x27, 0x31, 0x3E}
    ):
        strategies.append("subfunc")
    if mutate_did and len(b) >= 3 and base_sid in {0x19, 0x22, 0x2E, 0x2F, 0x31}:
        strategies.append("did")
    if mutate_data and len(b) >= 2 and base_sid != 0x22:
        strategies.append("data")
    if boundary_test and base_sid not in {0x10, 0x11, 0x22, 0x27, 0x31, 0x3E}:
        strategies.append("boundary")

    if not strategies:
        strategies = ["sid"]

    strategy = rng.choice(strategies)

    if strategy == "sid":
        old_sid = b[0]
        reference = bytes(b)
        sid_pool = [value for value in _uds_request_sid_pool(meta, reference) if value != old_sid]
        near_pool = [value for value in _near_request_sids(old_sid) if value != old_sid]
        standard_pool = [value for value in UDS_SERVICES if value != old_sid]
        if not _can_build_routine_control(meta, reference):
            sid_pool = [value for value in sid_pool if value != 0x31]
            standard_pool = [value for value in standard_pool if value != 0x31]
            near_pool = [value for value in near_pool if value != 0x31]
        if use_valid_sids and sid_pool and rng.random() < 0.75:
            new_sid = rng.choice(sid_pool)
        elif use_valid_sids and standard_pool and rng.random() < 0.85:
            new_sid = rng.choice(standard_pool)
        elif near_pool:
            new_sid = rng.choice(near_pool)
        elif sid_pool:
            new_sid = rng.choice(sid_pool)
        elif standard_pool:
            new_sid = rng.choice(standard_pool)
        else:
            new_sid = old_sid
        rebuilt = _request_for_sid(new_sid, reference, rng, meta=meta)
        if rebuilt:
            b = bytearray(rebuilt)
        else:
            b[0] = new_sid
        ops.append({"op": "mutate_sid", "old": old_sid, "new": new_sid})

    elif strategy == "subfunc":
        old_subfunc = b[1]
        reference = _reference_bytes(meta, bytes(b))

        if base_sid == 0x27:
            valid_subfunctions = _uds_security_subfunctions_for_reference(meta, reference)
            invalid_subfunctions = _uds_invalid_security_subfunctions(meta, reference)
            if valid_subfunctions and rng.random() < 0.85:
                new_subfunc = rng.choice(valid_subfunctions)
            else:
                new_subfunc = rng.choice(invalid_subfunctions)
        elif base_sid == 0x10:
            valid_sessions = [value & 0x7F for value in _session_candidate_pool(meta)]
            invalid_sessions = _invalid_session_types(valid_sessions)
            if valid_sessions and rng.random() < 0.85:
                new_subfunc = rng.choice(valid_sessions)
            else:
                new_subfunc = rng.choice(invalid_sessions)
        elif base_sid == 0x3E:
            if rng.random() < 0.85:
                new_subfunc = rng.choice([0x00, 0x80])
            else:
                new_subfunc = 0x01
        elif base_sid == 0x11:
            valid_reset_types = _valid_reset_types(meta, reference)
            invalid_reset_types = _invalid_reset_types(valid_reset_types)
            if rng.random() < 0.85:
                new_subfunc = rng.choice(valid_reset_types)
            else:
                new_subfunc = rng.choice(invalid_reset_types)
        elif base_sid in SUBFUNCTIONS and rng.random() < 0.6:
            # Use valid sub-function for this service
            new_subfunc = rng.choice(SUBFUNCTIONS[base_sid])
        elif rng.random() < 0.3:
            # Boundary values
            new_subfunc = rng.choice([0x00, 0x01, 0x7F, 0x80, 0xFF])
        else:
            new_subfunc = rng.randint(0, 0xFF)

        allow_suppress_bit = True
        if base_sid == 0x27:
            allow_suppress_bit = False
        if base_sid in {0x10, 0x11, 0x3E}:
            allow_suppress_bit = False
        if base_sid == 0x31:
            local_positive_options, _ = _routine_runtime_start_options(meta, reference)
            has_local_positive_evidence = bool(
                _routine_runtime_ids(meta, reference)
                or _routine_runtime_subfunctions(meta, reference)
                or local_positive_options
            )
            allow_suppress_bit = not has_local_positive_evidence

        # Optionally set suppress positive response bit
        if allow_suppress_bit and rng.random() < 0.2:
            new_subfunc |= 0x80

        b[1] = new_subfunc
        ops.append({"op": "mutate_subfunc", "old": old_subfunc, "new": new_subfunc})

    elif strategy == "did":
        if base_sid == 0x27:
            return bytes(b), {"type": "uds", "ops": []}
        # Find DID position based on service
        did_offset = 1
        if base_sid in (0x22, 0x2E, 0x2F):  # Read/Write by DID
            did_offset = 1
        elif base_sid == 0x31:  # Routine control
            did_offset = 2
        elif base_sid in (0x19,):  # Read DTC
            did_offset = 2

        if did_offset + 1 < len(b):
            old_did = (b[did_offset] << 8) | b[did_offset + 1]
            reference = _reference_bytes(meta, bytes(b))

            if base_sid == 0x31:
                observed_runtime_ids = _routine_runtime_ids(meta, reference)
                runtime_ids = [value for value in observed_runtime_ids if value != old_did]
                if observed_runtime_ids:
                    if not runtime_ids:
                        return bytes(b), {"type": "uds", "ops": []}
                    new_did = rng.choice(runtime_ids)
                elif use_valid_dids and rng.random() < 0.6:
                    did_pool = [value for value in _uds_routine_id_pool(meta, reference) if value != old_did]
                    if did_pool:
                        new_did = rng.choice(did_pool)
                    elif old_did is not None:
                        new_did = _near_routine_id(old_did, observed_runtime_ids, rng)
                    else:
                        return bytes(b), {"type": "uds", "ops": []}
                elif rng.random() < 0.3:
                    new_did = _near_routine_id(old_did, observed_runtime_ids, rng) if old_did is not None else rng.randint(0, 0xFFFF)
                else:
                    new_did = _near_routine_id(old_did, observed_runtime_ids, rng) if old_did is not None else rng.randint(0, 0xFFFF)
            elif base_sid == 0x22:
                did_pool = _trusted_read_did_pool(meta, reference)
                if did_pool:
                    alternative_pool = [value for value in did_pool if value != old_did]
                    base_did = old_did if old_did in did_pool else rng.choice(did_pool)
                    if alternative_pool and rng.random() < 0.6:
                        new_did = rng.choice(alternative_pool)
                    elif rng.random() < 0.8:
                        new_did = _near_read_did(base_did, did_pool, rng)
                    else:
                        new_did = _invalid_read_dids()[0]
                else:
                    new_did = _invalid_read_dids()[0]
            elif use_valid_dids and rng.random() < 0.6:
                did_pool = _uds_did_pool(meta, reference)
                new_did = rng.choice(did_pool) if did_pool else rng.randint(0, 0xFFFF)
            elif rng.random() < 0.3:
                new_did = 0x0000
            else:
                new_did = rng.randint(0, 0xFFFF)

            b[did_offset] = (new_did >> 8) & 0xFF
            b[did_offset + 1] = new_did & 0xFF
            ops.append({"op": "mutate_did", "offset": did_offset, "old": old_did, "new": new_did})

    elif strategy == "data":
        # Mutate data portion (after SID and sub-function)
        if base_sid in {0x10, 0x11, 0x27, 0x3E}:
            data_start = 2
        else:
            data_start = 4 if base_sid == 0x31 else (2 if len(b) > 2 else 1)
        if data_start < len(b):
            action = rng.choice(["flip", "set", "insert", "delete", "duplicate"])

            if action == "flip" and data_start < len(b):
                idx = rng.randrange(data_start, len(b))
                bit = rng.randrange(8)
                b[idx] ^= (1 << bit)
                ops.append({"op": "flip_bit", "idx": idx, "bit": bit})

            elif action == "set" and data_start < len(b):
                idx = rng.randrange(data_start, len(b))
                old = b[idx]
                new = rng.choice([0x00, 0xFF, rng.randint(0, 255)])
                b[idx] = new
                ops.append({"op": "set_byte", "idx": idx, "old": old, "new": new})

            elif action == "insert":
                idx = rng.randrange(data_start, len(b) + 1)
                val = rng.randint(0, 255)
                b.insert(idx, val)
                ops.append({"op": "insert_byte", "idx": idx, "value": val})

            elif action == "delete" and len(b) > data_start:
                idx = rng.randrange(data_start, len(b))
                old = b[idx]
                del b[idx]
                ops.append({"op": "delete_byte", "idx": idx, "old": old})

            elif action == "duplicate" and data_start < len(b):
                idx = rng.randrange(data_start, len(b))
                b.insert(idx, b[idx])
                ops.append({"op": "duplicate_byte", "idx": idx})

    elif strategy == "boundary":
        if base_sid in {0x10, 0x11, 0x22, 0x27, 0x31, 0x3E}:
            return bytes(b), {"type": "uds", "ops": []}
        # Boundary testing: length manipulation
        action = rng.choice(["min_len", "max_len", "off_by_one", "zero_pad"])

        if action == "min_len":
            # Truncate to minimum (just SID)
            old_len = len(b)
            b = b[:1]
            ops.append({"op": "truncate_min", "old_len": old_len, "new_len": 1})

        elif action == "max_len":
            # Extend to maximum ISO-TP length
            old_len = len(b)
            target = rng.choice([7, 8, 64, 4095])  # CAN, CAN-FD, ISO-TP max
            if len(b) < target:
                b.extend(bytes(target - len(b)))
            ops.append({"op": "extend_max", "old_len": old_len, "new_len": len(b)})

        elif action == "off_by_one":
            # Add or remove one byte
            if rng.random() < 0.5 and len(b) > 1:
                old_len = len(b)
                b = b[:-1]
                ops.append({"op": "off_by_one_minus", "old_len": old_len})
            else:
                old_len = len(b)
                b.append(rng.randint(0, 255))
                ops.append({"op": "off_by_one_plus", "old_len": old_len})

        elif action == "zero_pad":
            # Pad with zeros
            old_len = len(b)
            pad_len = rng.randint(1, 8)
            b.extend(bytes(pad_len))
            ops.append({"op": "zero_pad", "old_len": old_len, "pad_len": pad_len})

    return bytes(b), {"type": "uds", "ops": ops}


def _semantic_uds_mutation(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> tuple[bytes, dict[str, Any]] | None:
    semantic_source = _reference_bytes(meta, data)
    if not semantic_source:
        return None
    sid = int(semantic_source[0])
    if sid >= 0x40 or sid == 0x7F:
        return None
    if sid == 0x22:
        return _mutate_read_did_request(semantic_source, rng, meta=meta)
    if sid == 0x27:
        return _mutate_security_access_request(semantic_source, rng, meta=meta)
    if sid == 0x2E:
        return _mutate_write_did_request(semantic_source, rng, meta=meta)
    if sid == 0x31:
        return _mutate_routine_control_request(semantic_source, rng, meta=meta)
    if sid == 0x10:
        return _mutate_session_control_request(semantic_source, rng, meta=meta)
    if sid == 0x11:
        return _mutate_reset_request(semantic_source, rng, meta=meta)
    if sid == 0x3E:
        return _mutate_tester_present_request(semantic_source, rng)
    return None


def _request_for_sid(
    sid: int,
    reference: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> bytes:
    normalized_sid = int(sid) & 0xFF
    reference_sid = int(reference[0]) & 0xFF if reference else None
    if normalized_sid == 0x10:
        session_pool = _session_candidate_pool(meta)
        session = rng.choice(session_pool) if session_pool else 0x01
        return bytes((0x10, session & 0x7F))
    if normalized_sid == 0x11:
        return bytes((0x11, rng.choice(_valid_reset_types(meta, reference))))
    if normalized_sid == 0x22:
        did_pool = _trusted_read_did_pool(meta, reference)
        did = _u16(reference, 1) if reference_sid in {0x22, 0x2E, 0x2F} else None
        if reference_sid == 0x22 and did is not None:
            chosen = did
        elif did is not None and did in did_pool:
            chosen = did
        else:
            chosen = rng.choice(did_pool) if did_pool else _invalid_read_dids()[0]
        return bytes((0x22, (chosen >> 8) & 0xFF, chosen & 0xFF))
    if normalized_sid == 0x27:
        stage_hint = _feedback_text(meta, "security_stage_hint")
        current_subfunction = int(reference[1]) & 0x7F if len(reference) >= 2 else None
        seed_pool = _uds_security_seed_subfunctions(meta)
        key_pool = _uds_security_key_subfunctions(meta)
        if stage_hint == "seed_issued":
            preferred_key = _feedback_int(meta, "security_key_subfunction")
            if preferred_key is not None and preferred_key in key_pool:
                subfunction = preferred_key & 0x7F
            elif key_pool:
                subfunction = rng.choice(key_pool)
            elif current_subfunction is not None:
                subfunction = current_subfunction
            else:
                subfunction = 0x00
        else:
            preferred_seed = _feedback_int(meta, "security_seed_subfunction")
            if preferred_seed is not None and preferred_seed in seed_pool:
                subfunction = preferred_seed & 0x7F
            elif seed_pool:
                subfunction = rng.choice(seed_pool)
            elif current_subfunction is not None:
                subfunction = current_subfunction
            else:
                subfunction = 0x00
        build_key_request = False
        if stage_hint == "seed_issued":
            build_key_request = True
        elif subfunction in key_pool and subfunction not in seed_pool:
            build_key_request = True
        elif len(reference) > 2 and subfunction not in seed_pool:
            build_key_request = True
        if not build_key_request:
            return bytes((0x27, subfunction & 0x7F))
        keys = _security_family_positive_keys(meta, subfunction)
        key = rng.choice(keys) if keys else b"\x00\x00"
        return bytes((0x27, subfunction & 0x7F)) + key
    if normalized_sid == 0x2E:
        did_pool = _trusted_write_did_pool(meta, reference)
        did = _u16(reference, 1) if reference_sid in {0x22, 0x2E, 0x2F} else None
        if reference_sid in {0x2E, 0x2F} and did is not None:
            chosen = did
        elif did is not None and did in did_pool:
            chosen = did
        else:
            chosen = rng.choice(did_pool) if did_pool else rng.randint(0, 0xFFFF)
        value_pool = _uds_write_value_pool(meta, reference)
        value = bytes(reference[3:]) if len(reference) > 3 else (rng.choice(value_pool) if value_pool else b"\x00")
        return bytes((0x2E, (chosen >> 8) & 0xFF, chosen & 0xFF)) + value
    if normalized_sid == 0x31:
        routine_pool = _uds_routine_id_pool(meta, reference)
        routine_id = _trusted_routine_reference_id(meta, reference) if reference_sid == 0x31 else None
        chosen = routine_id if routine_id is not None else (rng.choice(routine_pool) if routine_pool else rng.randint(0, 0xFFFF))
        return bytes((0x31, 0x01, (chosen >> 8) & 0xFF, chosen & 0xFF))
    if normalized_sid == 0x3E:
        return bytes((0x3E, rng.choice([0x00, 0x80])))
    subfunctions = SUBFUNCTIONS.get(normalized_sid)
    if subfunctions:
        return bytes((normalized_sid, rng.choice(subfunctions) & 0xFF))
    runtime_samples = _runtime_request_samples(meta, normalized_sid, useful_only=True)
    if runtime_samples:
        return bytes(rng.choice(runtime_samples))
    template_samples = _template_request_samples(meta, normalized_sid)
    if template_samples:
        return bytes(rng.choice(template_samples))
    if reference_sid == normalized_sid and len(reference) > 1:
        return bytes(reference)
    return bytes((normalized_sid,))


def _u16(data: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 1 >= len(data):
        return None
    return (int(data[offset]) << 8) | int(data[offset + 1])


def _set_u16(buffer: bytearray, offset: int, value: int) -> None:
    buffer[offset] = (int(value) >> 8) & 0xFF
    buffer[offset + 1] = int(value) & 0xFF


def _reference_bytes(meta: dict[str, Any], data: bytes) -> bytes:
    reference = meta.get("reference_data")
    if isinstance(reference, (bytes, bytearray)) and reference:
        return bytes(reference)
    return bytes(data)


def _feedback_context(meta: dict[str, Any]) -> dict[str, Any]:
    value = meta.get("feedback_context")
    return dict(value) if isinstance(value, dict) else {}


def _feedback_ints(meta: dict[str, Any], key: str) -> list[int]:
    values = _feedback_context(meta).get(key)
    if not isinstance(values, list):
        return []
    result: list[int] = []
    for item in values:
        try:
            result.append(int(item))
        except (TypeError, ValueError):
            continue
    return result


def _feedback_bytes(meta: dict[str, Any], key: str) -> list[bytes]:
    values = _feedback_context(meta).get(key)
    if not isinstance(values, list):
        return []
    result: list[bytes] = []
    for item in values:
        if not isinstance(item, str) or not item:
            continue
        try:
            result.append(bytes.fromhex(item))
        except ValueError:
            continue
    return result


def _feedback_flag(meta: dict[str, Any], key: str) -> bool | None:
    value = _feedback_context(meta).get(key)
    return value if isinstance(value, bool) else None


def _feedback_int(meta: dict[str, Any], key: str) -> int | None:
    value = _feedback_context(meta).get(key)
    return int(value) if isinstance(value, int) else None


def _feedback_uds_variant(meta: dict[str, Any]) -> UdsVariant:
    return build_uds_variant(_feedback_context(meta).get("uds_variant"))


def _runtime_request_is_useful(request: dict[str, Any]) -> bool:
    if int(request.get("positive_count", 0) or 0) > 0:
        return True
    for key in ("blocked_by_session", "blocked_by_security", "sequence_errors", "conditions_blocked"):
        if int(request.get(key, 0) or 0) > 0:
            return True
    return False


def _runtime_request_samples(
    meta: dict[str, Any],
    sid: int | None = None,
    *,
    useful_only: bool = False,
) -> list[bytes]:
    feedback = _feedback_context(meta).get("runtime_request_feedback")
    if not isinstance(feedback, dict):
        return []
    ranked: list[tuple[tuple[int, int, int, int], bytes]] = []
    normalized_sid = int(sid) & 0xFF if sid is not None else None
    for item in feedback.values():
        if not isinstance(item, dict):
            continue
        if useful_only and not _runtime_request_is_useful(item):
            continue
        request_hex = str(item.get("request_hex") or "").strip()
        if not request_hex:
            continue
        try:
            payload = bytes.fromhex(request_hex)
        except ValueError:
            continue
        if not payload or not _is_request_sid(payload[0]):
            continue
        if normalized_sid is not None and int(payload[0]) != normalized_sid:
            continue
        positive_count = int(item.get("positive_count", 0) or 0)
        negative_count = int(item.get("negative_count", 0) or 0)
        exploration = sum(
            int(item.get(key, 0) or 0)
            for key in ("blocked_by_session", "blocked_by_security", "sequence_errors", "conditions_blocked")
        )
        ranked.append(((1 if positive_count > 0 else 0, positive_count, exploration, -negative_count), payload))
    ranked.sort(key=lambda item: item[0], reverse=True)
    samples: list[bytes] = []
    seen: set[bytes] = set()
    for _, payload in ranked:
        if payload in seen:
            continue
        seen.add(payload)
        samples.append(payload)
    return samples


def _useful_runtime_request_hexes(meta: dict[str, Any]) -> set[str]:
    feedback = _feedback_context(meta).get("runtime_request_feedback")
    if not isinstance(feedback, dict):
        return set()
    result: set[str] = set()
    for item in feedback.values():
        if not isinstance(item, dict) or not _runtime_request_is_useful(item):
            continue
        request_hex = str(item.get("request_hex") or "").strip().lower()
        if request_hex:
            result.add(request_hex)
    return result


def _uds_template_request_sample_allowed(
    payload: bytes,
    observation: dict[str, Any] | None,
    *,
    useful_request_hexes: set[str],
) -> bool:
    if not payload or not _is_request_sid(payload[0]):
        return False
    sample_hex = payload.hex()
    if sample_hex in useful_request_hexes:
        return True
    sid = int(payload[0]) & 0xFF
    if sid in UDS_SERVICES:
        return True
    if isinstance(observation, dict):
        service_name = str(observation.get("service_name") or "").strip()
        if service_name and not service_name.startswith("Unknown_0x"):
            return True
    return False


def _resolved_security_seed_subfunction(meta: dict[str, Any], subfunction: int | None) -> int | None:
    try:
        normalized = int(subfunction) & 0x7F if subfunction is not None else None
    except (TypeError, ValueError):
        normalized = None
    if normalized is None or normalized <= 0:
        return None
    catalog = _feedback_context(meta).get("security_family_catalog")
    if isinstance(catalog, list):
        for item in catalog:
            if not isinstance(item, dict):
                continue
            try:
                seed_subfunction = int(item.get("seed_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                continue
            try:
                key_subfunction = int(item.get("key_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                key_subfunction = 0
            if normalized == seed_subfunction:
                return seed_subfunction
            if key_subfunction > 0 and normalized == key_subfunction:
                return seed_subfunction
    variant = _feedback_uds_variant(meta)
    seed_subfunction = variant.seed_subfunction(normalized)
    if seed_subfunction is None or int(seed_subfunction) <= 0:
        return None
    return int(seed_subfunction) & 0x7F


def _resolved_security_key_subfunction(meta: dict[str, Any], seed_subfunction: int | None) -> int | None:
    try:
        normalized_seed = int(seed_subfunction) & 0x7F if seed_subfunction is not None else None
    except (TypeError, ValueError):
        normalized_seed = None
    if normalized_seed is None or normalized_seed <= 0:
        return None
    catalog = _feedback_context(meta).get("security_family_catalog")
    if isinstance(catalog, list):
        for item in catalog:
            if not isinstance(item, dict):
                continue
            try:
                candidate_seed = int(item.get("seed_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                continue
            if candidate_seed != normalized_seed:
                continue
            try:
                key_subfunction = int(item.get("key_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                key_subfunction = 0
            if key_subfunction > 0:
                return key_subfunction
    variant = _feedback_uds_variant(meta)
    key_subfunction = variant.key_subfunction(normalized_seed)
    if key_subfunction is None or int(key_subfunction) <= 0:
        return None
    return int(key_subfunction) & 0x7F


def _is_security_key_subfunction(meta: dict[str, Any], subfunction: int | None) -> bool:
    try:
        normalized = int(subfunction) & 0x7F if subfunction is not None else None
    except (TypeError, ValueError):
        normalized = None
    if normalized is None or normalized <= 0:
        return False
    seed_subfunction = _resolved_security_seed_subfunction(meta, normalized)
    return seed_subfunction is not None and int(seed_subfunction) != normalized


def _protocol_template(meta: dict[str, Any]) -> dict[str, Any]:
    value = meta.get("protocol_template")
    return dict(value) if isinstance(value, dict) else {}


def _template_is_runtime_generated(meta: dict[str, Any]) -> bool:
    template = _protocol_template(meta)
    summary = template.get("blackbox_summary")
    if not isinstance(summary, dict):
        return False
    base_mode = str(summary.get("template_base_mode") or "").strip().lower()
    if base_mode and base_mode != "none":
        return False
    origin = str(summary.get("template_origin") or "").strip().lower()
    if origin.startswith("runtime_"):
        return True
    field_layout_source = str(summary.get("field_layout_source") or "").strip().lower()
    if field_layout_source == "runtime_request_projection":
        return True
    return summary.get("runtime_projection_sample_count") is not None


def _template_request_samples(meta: dict[str, Any], sid: int | None = None) -> list[bytes]:
    template = _protocol_template(meta)
    if not template:
        return []
    samples: list[bytes] = []
    seen: set[bytes] = set()
    protocol_hint = str(template.get("protocol_hint") or "").strip().lower()
    runtime_template = _template_is_runtime_generated(meta)
    useful_request_hexes = _useful_runtime_request_hexes(meta) if runtime_template and protocol_hint == "uds" else set()

    def add_sample(sample_hex: Any, observation: Any = None) -> None:
        if not isinstance(sample_hex, str):
            return
        text = sample_hex.strip()
        if not text:
            return
        try:
            payload = bytes.fromhex(text)
        except ValueError:
            return
        if not payload:
            return
        if sid is not None and int(payload[0]) != int(sid):
            return
        if runtime_template and protocol_hint == "uds" and not _uds_template_request_sample_allowed(
            payload,
            dict(observation) if isinstance(observation, dict) else None,
            useful_request_hexes=useful_request_hexes,
        ):
            return
        if payload in seen:
            return
        seen.add(payload)
        samples.append(payload)

    for item in template.get("response_features") or []:
        if not isinstance(item, dict):
            continue
        examples = item.get("examples")
        if not isinstance(examples, list):
            continue
        for example in examples:
            if isinstance(example, dict):
                add_sample(example.get("request_hex"), item.get("request"))

    for item in template.get("preconditions") or []:
        if not isinstance(item, dict):
            continue
        for step in item.get("history_steps") or []:
            if isinstance(step, dict):
                add_sample(step.get("sample_hex"), step.get("observation"))
        target_step = item.get("target_step")
        if isinstance(target_step, dict):
            add_sample(target_step.get("sample_hex"), target_step.get("observation"))

    for item in template.get("sequence_templates") or []:
        if not isinstance(item, dict):
            continue
        for step in item.get("steps") or []:
            if isinstance(step, dict):
                add_sample(step.get("sample_hex"), step.get("observation"))

    for item in template.get("transition_hints") or []:
        if not isinstance(item, dict):
            continue
        from_step = item.get("from_step")
        to_step = item.get("to_step")
        if isinstance(from_step, dict):
            add_sample(from_step.get("sample_hex"), from_step.get("observation"))
        if isinstance(to_step, dict):
            add_sample(to_step.get("sample_hex"), to_step.get("observation"))

    return samples


def _template_request_dicts(meta: dict[str, Any], sid: int | None = None) -> list[dict[str, Any]]:
    template = _protocol_template(meta)
    if not template:
        return []
    requests: list[dict[str, Any]] = []
    for item in template.get("response_features") or []:
        if not isinstance(item, dict):
            continue
        request = item.get("request")
        if not isinstance(request, dict):
            continue
        try:
            request_sid = int(request.get("sid", -1))
        except (TypeError, ValueError):
            continue
        if sid is not None and request_sid != int(sid):
            continue
        requests.append(request)
    return requests


def _near_request_sids(value: int) -> list[int]:
    candidates = [int(value) + delta for delta in (-0x10, -2, -1, 1, 2, 0x10)]
    return _dedupe_ints([candidate for candidate in candidates if _is_request_sid(candidate)])

def _uds_request_sid_pool(meta: dict[str, Any], reference: bytes) -> list[int]:
    sids: list[int] = []
    if reference:
        sid = int(reference[0]) & 0xFF
        if _is_request_sid(sid):
            sids.append(sid)
    for request in _template_request_dicts(meta):
        try:
            sid = int(request.get("sid", -1))
        except (TypeError, ValueError):
            continue
        if _is_request_sid(sid):
            sids.append(sid)
    for sample in _template_request_samples(meta):
        if sample and _is_request_sid(sample[0]):
            sids.append(int(sample[0]))
    sids.extend(int(sid) for sid in UDS_SERVICES)
    return _dedupe_ints(sids)


def _can_build_routine_control(meta: dict[str, Any], reference: bytes) -> bool:
    if _template_request_samples(meta, 0x31):
        return True
    if _uds_routine_id_pool(meta, reference):
        return True
    return bool(reference and int(reference[0]) == 0x31 and len(reference) >= 4)


def _uds_security_subfunctions(meta: dict[str, Any]) -> list[int]:
    variant = _feedback_uds_variant(meta)
    values = _dedupe_ints(
        [
            *[int(seed_subfunction) & 0x7F for seed_subfunction in variant.security_pairs],
            *[int(key_subfunction) & 0x7F for key_subfunction in variant.security_pairs.values()],
            *[
                int(sample[1]) & 0x7F
                for sample in _template_request_samples(meta, 0x27)
                if len(sample) >= 2
            ],
        ]
    )
    return values


def _uds_security_seed_subfunctions(meta: dict[str, Any]) -> list[int]:
    catalog_values: list[int] = []
    for item in _feedback_context(meta).get("security_family_catalog") or []:
        if not isinstance(item, dict):
            continue
        if int(item.get("seed_positive_count", 0) or 0) <= 0:
            continue
        try:
            catalog_values.append(int(item.get("seed_subfunction", 0)) & 0x7F)
        except (TypeError, ValueError):
            continue
    values = _dedupe_ints([value for value in catalog_values if value > 0])
    if values:
        return values
    return []


def _uds_security_key_subfunctions(meta: dict[str, Any]) -> list[int]:
    catalog_values: list[int] = []
    for item in _feedback_context(meta).get("security_family_catalog") or []:
        if not isinstance(item, dict):
            continue
        if int(item.get("key_positive_count", 0) or 0) <= 0:
            continue
        try:
            catalog_values.append(int(item.get("key_subfunction", 0)) & 0x7F)
        except (TypeError, ValueError):
            continue
    values = _dedupe_ints([value for value in catalog_values if value > 0])
    if values:
        return values
    return []


def _uds_security_seed_probe_subfunctions(
    meta: dict[str, Any],
    reference: bytes | None = None,
) -> list[int]:
    values: list[int] = []
    if reference and len(reference) >= 2 and int(reference[0]) == 0x27 and len(reference) == 2:
        values.append(int(reference[1]) & 0x7F)
    for sample in _template_request_samples(meta, 0x27):
        if len(sample) == 2:
            values.append(int(sample[1]) & 0x7F)
    feedback = _feedback_context(meta).get("runtime_request_feedback")
    if isinstance(feedback, dict):
        for item in feedback.values():
            if not isinstance(item, dict):
                continue
            try:
                sid = int(item.get("sid", -1))
            except (TypeError, ValueError):
                continue
            if sid != 0x27:
                continue
            request_hex = str(item.get("request_hex") or "").strip()
            if not request_hex:
                continue
            try:
                payload = bytes.fromhex(request_hex)
            except ValueError:
                continue
            if len(payload) == 2:
                values.append(int(payload[1]) & 0x7F)
    values.extend([0x01, 0x03])
    return _dedupe_ints([value for value in values if 0 < value < 0x80])


def _uds_security_key_probe_subfunctions(
    meta: dict[str, Any],
    reference: bytes | None = None,
) -> list[int]:
    values: list[int] = []
    if reference and len(reference) > 2 and int(reference[0]) == 0x27:
        values.append(int(reference[1]) & 0x7F)
    for sample in _template_request_samples(meta, 0x27):
        if len(sample) > 2:
            values.append(int(sample[1]) & 0x7F)
    feedback = _feedback_context(meta).get("runtime_request_feedback")
    if isinstance(feedback, dict):
        for item in feedback.values():
            if not isinstance(item, dict):
                continue
            try:
                sid = int(item.get("sid", -1))
            except (TypeError, ValueError):
                continue
            if sid != 0x27:
                continue
            request_hex = str(item.get("request_hex") or "").strip()
            if not request_hex:
                continue
            try:
                payload = bytes.fromhex(request_hex)
            except ValueError:
                continue
            if len(payload) > 2:
                values.append(int(payload[1]) & 0x7F)
    values.extend([0x02, 0x04])
    return _dedupe_ints([value for value in values if 0 < value < 0x80])


def _uds_security_subfunctions_for_reference(meta: dict[str, Any], reference: bytes) -> list[int]:
    current_subfunction = int(reference[1]) & 0x7F if len(reference) >= 2 else None
    seed_pool = _uds_security_seed_subfunctions(meta)
    key_pool = _uds_security_key_subfunctions(meta)
    stage_hint = _feedback_text(meta, "security_stage_hint")

    if stage_hint == "seed_issued":
        pool = list(key_pool)
        preferred = _feedback_int(meta, "security_key_subfunction")
    elif stage_hint in {"need_seed", "session_blocked", "locked_out"}:
        pool = list(seed_pool)
        preferred = _feedback_int(meta, "security_seed_subfunction")
    elif len(reference) > 2 or (current_subfunction is not None and current_subfunction in key_pool):
        pool = list(key_pool)
        preferred = _feedback_int(meta, "security_key_subfunction")
    else:
        pool = list(seed_pool)
        preferred = _feedback_int(meta, "security_seed_subfunction")

    ordered: list[int] = []
    if preferred is not None and preferred in pool:
        ordered.append(preferred & 0x7F)
    if current_subfunction is not None and current_subfunction in pool:
        ordered.append(current_subfunction)
    ordered.extend(pool)
    return _dedupe_ints([value for value in ordered if value > 0])


def _uds_invalid_security_subfunctions(meta: dict[str, Any], reference: bytes | None = None) -> list[int]:
    return [0x00]


def _dedupe_ints(values: list[int]) -> list[int]:
    result: list[int] = []
    seen: set[int] = set()
    for item in values:
        value = int(item) & 0xFFFF
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _dedupe_bytes(values: list[bytes]) -> list[bytes]:
    result: list[bytes] = []
    seen: set[bytes] = set()
    for item in values:
        value = bytes(item)
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _uds_routine_id_evidence(meta: dict[str, Any]) -> list[int]:
    routine_ids: list[int] = []
    routine_ids.extend(_feedback_ints(meta, "positive_routine_ids"))
    routine_ids.extend(_feedback_ints(meta, "negative_routine_ids"))
    for request in _template_request_dicts(meta, 0x31):
        routine_id = request.get("routine_id")
        if routine_id is None:
            continue
        try:
            routine_ids.append(int(routine_id))
        except (TypeError, ValueError):
            continue
    for sample in _template_request_samples(meta, 0x31):
        routine_id = _u16(sample, 2)
        if routine_id is not None:
            routine_ids.append(routine_id)
    return _dedupe_ints(routine_ids)


def _trusted_routine_reference_id(meta: dict[str, Any], reference: bytes) -> int | None:
    current_id = _u16(reference, 2) if reference and int(reference[0]) == 0x31 else None
    if current_id is None:
        return None
    evidence_ids = _uds_routine_id_evidence(meta)
    if not evidence_ids or current_id in evidence_ids:
        return current_id
    return None


def _uds_did_pool(meta: dict[str, Any], reference: bytes) -> list[int]:
    dids: list[int] = []
    if reference:
        sid = int(reference[0])
        if sid == 0x22 and len(reference) >= 3 and len(reference) % 2 == 1:
            for offset in range(1, len(reference), 2):
                did = _u16(reference, offset)
                if did is not None:
                    dids.append(did)
        elif sid in {0x2E, 0x2F} and len(reference) >= 3:
            did = _u16(reference, 1)
            if did is not None:
                dids.append(did)
    dids.extend(_feedback_ints(meta, "positive_read_dids"))
    dids.extend(_feedback_ints(meta, "positive_write_dids"))
    for request in _template_request_dicts(meta, 0x22):
        did = request.get("did")
        normalized_did = _int_or_none(did)
        if normalized_did is not None:
            dids.append(normalized_did)
    for request in _template_request_dicts(meta, 0x2E):
        did = request.get("did")
        normalized_did = _int_or_none(did)
        if normalized_did is not None:
            dids.append(normalized_did)
    for sample in _template_request_samples(meta):
        if not sample:
            continue
        sid = int(sample[0])
        if sid == 0x22 and len(sample) >= 3 and len(sample) % 2 == 1:
            for offset in range(1, len(sample), 2):
                did = _u16(sample, offset)
                if did is not None:
                    dids.append(did)
        elif sid in {0x2E, 0x2F} and len(sample) >= 3:
            did = _u16(sample, 1)
            if did is not None:
                dids.append(did)
    return _dedupe_ints(dids)


def _invalid_read_dids() -> list[int]:
    return [0x0000]


def _trusted_read_did_pool(meta: dict[str, Any], reference: bytes) -> list[int]:
    dids: list[int] = []
    positive_read_dids = _feedback_ints(meta, "positive_read_dids")
    dids.extend(positive_read_dids)
    for request in _template_request_dicts(meta, 0x22):
        did = request.get("did")
        if did is not None:
            try:
                dids.append(int(did))
            except (TypeError, ValueError):
                continue
    for sample in _template_request_samples(meta, 0x22):
        if len(sample) >= 3 and len(sample) % 2 == 1:
            for offset in range(1, len(sample), 2):
                did = _u16(sample, offset)
                if did is not None:
                    dids.append(did)
    if not dids and reference and int(reference[0]) == 0x22 and len(reference) >= 3 and len(reference) % 2 == 1:
        for offset in range(1, len(reference), 2):
            did = _u16(reference, offset)
            if did is not None:
                dids.append(did)
    invalid_dids = set(_invalid_read_dids())
    return [did for did in _dedupe_ints(dids) if did not in invalid_dids]


def _trusted_write_did_pool(meta: dict[str, Any], reference: bytes) -> list[int]:
    dids: list[int] = []
    if reference and int(reference[0]) in {0x2E, 0x2F} and len(reference) >= 3:
        did = _u16(reference, 1)
        if did is not None:
            dids.append(did)
    dids.extend(_feedback_ints(meta, "positive_write_dids"))
    for request in _template_request_dicts(meta, 0x2E):
        did = request.get("did")
        if did is not None:
            try:
                dids.append(int(did))
            except (TypeError, ValueError):
                continue
    for sample in _template_request_samples(meta, 0x2E):
        if len(sample) >= 3:
            did = _u16(sample, 1)
            if did is not None:
                dids.append(did)
    return _dedupe_ints(dids)


def _uds_write_value_pool(meta: dict[str, Any], reference: bytes) -> list[bytes]:
    values: list[bytes] = []
    did = _u16(reference, 1)
    if len(reference) > 3:
        values.append(bytes(reference[3:]))
    values.extend(_feedback_bytes(meta, "successful_write_values"))
    values.extend(_feedback_bytes(meta, "negative_write_values"))
    if did is not None:
        values.extend(
            _feedback_runtime_object_bytes(
                meta,
                kind="did",
                object_id=did,
                key="successful_readback_values",
            )
        )
    for sample in _template_request_samples(meta, 0x2E):
        if len(sample) > 3:
            values.append(bytes(sample[3:]))
    return _dedupe_bytes(values)


def _uds_routine_id_pool(meta: dict[str, Any], reference: bytes) -> list[int]:
    routine_ids = _uds_routine_id_evidence(meta)
    current_id = _trusted_routine_reference_id(meta, reference)
    if current_id is not None and current_id not in routine_ids:
        routine_ids.insert(0, current_id)
    return _dedupe_ints(routine_ids)


def _uds_routine_option_pool(meta: dict[str, Any], reference: bytes) -> list[bytes]:
    options: list[bytes] = []
    runtime_options, _ = _routine_runtime_start_options(meta, reference)
    if len(reference) > 4:
        options.append(bytes(reference[4:]))
    options.extend(_feedback_bytes(meta, "positive_routine_options"))
    options.extend(_feedback_bytes(meta, "negative_routine_options"))
    options.extend(runtime_options)
    for sample in _template_request_samples(meta, 0x31):
        if len(sample) > 4:
            options.append(bytes(sample[4:]))
    return _dedupe_bytes(options)


def _random_bytes(rng: random.Random, length: int) -> bytes:
    size = max(0, int(length))
    return bytes(rng.randint(0, 255) for _ in range(size))


def _mutate_like(value: bytes, rng: random.Random) -> bytes:
    if not value:
        return b"\x00"
    candidate = _near_bytes(value, rng)
    if candidate != value:
        return candidate
    return value[:-1] if len(value) > 1 and rng.random() < 0.5 else value + bytes((rng.randint(0, 255),))


def _feedback_text(meta: dict[str, Any], key: str) -> str | None:
    value = _feedback_context(meta).get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _feedback_runtime_object_catalog(meta: dict[str, Any]) -> list[dict[str, Any]]:
    catalog = _feedback_context(meta).get("runtime_object_catalog")
    return [item for item in catalog if isinstance(item, dict)] if isinstance(catalog, list) else []


def _feedback_runtime_object_entry(meta: dict[str, Any], *, kind: str, object_id: int) -> dict[str, Any] | None:
    target_kind = str(kind).strip().lower()
    target_id = int(object_id) & 0xFFFF
    for entry in _feedback_runtime_object_catalog(meta):
        if str(entry.get("kind") or "").strip().lower() != target_kind:
            continue
        try:
            candidate_id = int(entry.get("object_id", -1))
        except (TypeError, ValueError):
            continue
        if (candidate_id & 0xFFFF) == target_id:
            return entry
    return None


def _feedback_runtime_object_bytes(meta: dict[str, Any], *, kind: str, object_id: int, key: str) -> list[bytes]:
    entry = _feedback_runtime_object_entry(meta, kind=kind, object_id=object_id)
    if not isinstance(entry, dict):
        return []
    values = entry.get(key)
    if not isinstance(values, list):
        return []
    result: list[bytes] = []
    seen: set[bytes] = set()
    for item in values:
        if not isinstance(item, str) or not item:
            continue
        try:
            payload = bytes.fromhex(item)
        except ValueError:
            continue
        if not payload or payload in seen:
            continue
        seen.add(payload)
        result.append(payload)
    return result


def _feedback_runtime_object_flag(meta: dict[str, Any], *, kind: str, object_id: int, key: str) -> bool | None:
    entry = _feedback_runtime_object_entry(meta, kind=kind, object_id=object_id)
    if not isinstance(entry, dict):
        return None
    value = entry.get(key)
    return value if isinstance(value, bool) else None


def _feedback_runtime_object_request_payloads(
    meta: dict[str, Any],
    *,
    kind: str,
    object_id: int,
    successful_only: bool = False,
) -> list[bytes]:
    entry = _feedback_runtime_object_entry(meta, kind=kind, object_id=object_id)
    if not isinstance(entry, dict):
        return []
    requests = entry.get("requests")
    if not isinstance(requests, list):
        return []
    result: list[bytes] = []
    seen: set[bytes] = set()

    def add(payload_hex: str) -> None:
        if not isinstance(payload_hex, str) or not payload_hex:
            return
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError:
            return
        if not payload or payload in seen:
            return
        seen.add(payload)
        result.append(payload)

    for request in requests:
        if not isinstance(request, dict):
            continue
        positive_count = int(request.get("positive_count", 0) or 0)
        negative_count = int(request.get("negative_count", 0) or 0)
        if successful_only:
            if positive_count <= 0:
                continue
        elif positive_count <= 0 and negative_count <= 0:
            continue
        successful_request_hexes = request.get("successful_request_hexes")
        if successful_only and isinstance(successful_request_hexes, list):
            for payload_hex in successful_request_hexes:
                add(str(payload_hex))
            continue
        add(str(request.get("request_hex") or ""))
    return result


def _security_family_positive_keys(meta: dict[str, Any], subfunction: int | None) -> list[bytes]:
    seed_subfunction = _resolved_security_seed_subfunction(meta, subfunction)
    if seed_subfunction is None:
        preferred_seed = _feedback_int(meta, "security_seed_subfunction")
        if preferred_seed is not None:
            seed_subfunction = _resolved_security_seed_subfunction(meta, preferred_seed)

    result: list[bytes] = []
    seen: set[bytes] = set()

    def add_key_hex(value: Any) -> None:
        if not isinstance(value, str) or not value:
            return
        try:
            payload = bytes.fromhex(value)
        except ValueError:
            return
        if not payload or payload in seen:
            return
        seen.add(payload)
        result.append(payload)

    def add_entry(entry: dict[str, Any]) -> None:
        add_key_hex(str(entry.get("last_positive_key") or "").strip().lower())
        for item in list(entry.get("positive_keys") or []):
            add_key_hex(str(item).strip().lower())

    catalog = _feedback_context(meta).get("security_family_catalog")
    if isinstance(catalog, list):
        for item in catalog:
            if not isinstance(item, dict):
                continue
            try:
                candidate_seed = int(item.get("seed_subfunction", 0) or 0) & 0x7F
            except (TypeError, ValueError):
                continue
            if seed_subfunction is None or candidate_seed == seed_subfunction:
                add_entry(item)
    if result:
        return result

    active_family = _feedback_context(meta).get("active_security_family")
    if isinstance(active_family, dict):
        try:
            active_seed = int(active_family.get("seed_subfunction", 0) or 0) & 0x7F
        except (TypeError, ValueError):
            active_seed = None
        if seed_subfunction is None or active_seed == seed_subfunction:
            add_entry(active_family)
    if result:
        return result

    fallback = [item for item in _feedback_bytes(meta, "positive_security_keys") if item]
    if len(fallback) == 1:
        return [fallback[0]]
    return []


def _security_family_has_positive_evidence(meta: dict[str, Any], subfunction: int | None) -> bool:
    if _security_family_positive_keys(meta, subfunction):
        return True
    seed_subfunction = _resolved_security_seed_subfunction(meta, subfunction)
    catalog = _feedback_context(meta).get("security_family_catalog")
    if not isinstance(catalog, list):
        return False
    for item in catalog:
        if not isinstance(item, dict):
            continue
        try:
            candidate_seed = int(item.get("seed_subfunction", 0) or 0) & 0x7F
        except (TypeError, ValueError):
            continue
        if seed_subfunction is not None and candidate_seed != seed_subfunction:
            continue
        if int(item.get("seed_positive_count", 0) or 0) > 0:
            return True
        if int(item.get("key_positive_count", 0) or 0) > 0:
            return True
    return False


def _routine_runtime_running_hint(meta: dict[str, Any], reference: bytes) -> bool | None:
    routine_id = _trusted_routine_reference_id(meta, reference)
    if routine_id is None:
        return None
    return _feedback_runtime_object_flag(
        meta,
        kind="routine",
        object_id=routine_id,
        key="routine_running_hint",
    )


def uds_runtime_mutable_offsets(
    data: bytes,
    *,
    meta: dict[str, Any] | None = None,
) -> list[int] | None:
    current = bytes(data)
    reference = _reference_bytes(meta or {}, current)
    if current and reference and int(current[0]) != int(reference[0]):
        reference = current
    if not reference:
        return None
    if len(reference) <= 1:
        return []
    sid = int(reference[0])
    if sid in {0x10, 0x11, 0x3E}:
        if len(reference) <= 2:
            return []
        return [offset for offset in range(2, len(reference))]
    if sid == 0x22:
        return []
    if sid == 0x27:
        if len(reference) <= 2:
            return []
        return [offset for offset in range(2, len(reference))]
    if sid == 0x2E:
        evidence_values, _ = _write_did_runtime_evidence(meta or {}, reference)
        if not evidence_values:
            return [offset for offset in range(1, len(reference))]
        return [offset for offset in range(3, len(reference))]
    if sid != 0x31:
        return [offset for offset in range(1, len(reference))]
    if len(reference) < 4:
        return []
    if len(reference) <= 4:
        return []
    return [offset for offset in range(4, len(reference))]


def uds_interesting_values(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    offsets = uds_runtime_mutable_offsets(data, meta=meta)
    if offsets is None:
        return data, {"type": "interesting", "replaced": False, "reason": "no_runtime_bounds"}
    offsets = [offset for offset in offsets if 0 <= int(offset) < len(data)]
    if not offsets:
        return data, {"type": "interesting", "replaced": False, "reason": "no_mutable_offsets"}
    b = bytearray(data)
    offset_set = set(offsets)
    starts_32 = [idx for idx in offsets if all((idx + delta) in offset_set for delta in range(4))]
    starts_16 = [idx for idx in offsets if all((idx + delta) in offset_set for delta in range(2))]
    if starts_32 and rng.random() < 0.3:
        idx = rng.choice(starts_32)
        value = rng.choice([0, 1, 32768, 65535, 65536, 100663045, 2147483647, 4294967295])
        endian = rng.choice(["big", "little"])
        b[idx:idx + 4] = value.to_bytes(4, endian)
        return bytes(b), {"type": "interesting", "width": 32, "idx": idx, "value": value, "endian": endian}
    if starts_16 and rng.random() < 0.5:
        idx = rng.choice(starts_16)
        value = rng.choice([0, 128, 255, 256, 512, 1000, 1024, 4096, 32767, 65535])
        endian = rng.choice(["big", "little"])
        b[idx:idx + 2] = (value & 0xFFFF).to_bytes(2, endian)
        return bytes(b), {"type": "interesting", "width": 16, "idx": idx, "value": value, "endian": endian}
    idx = rng.choice(offsets)
    value = rng.choice([0, 1, 16, 32, 64, 100, 127, 128, 255])
    b[idx] = value & 0xFF
    return bytes(b), {"type": "interesting", "width": 8, "idx": idx, "value": value}


def _observed_session_types(meta: dict[str, Any]) -> list[int]:
    ordered: list[int] = []
    seen: set[int] = set()

    def add(value: Any) -> None:
        try:
            session_type = int(value) & 0x7F
        except (TypeError, ValueError):
            return
        if session_type <= 0 or session_type in seen:
            return
        seen.add(session_type)
        ordered.append(session_type)

    context = _feedback_context(meta)
    add(context.get("active_session_type"))
    for item in _feedback_ints(meta, "preferred_session_types"):
        add(item)
    variant = _feedback_uds_variant(meta)
    add(0x01)
    for item in variant.privileged_sessions:
        add(item)
    return ordered or [0x01]


def _session_candidate_pool(meta: dict[str, Any]) -> list[int]:
    return _dedupe_ints([*_observed_session_types(meta), 0x01, 0x02, 0x03, 0x04])


def _invalid_session_types(valid_sessions: list[int]) -> list[int]:
    known = {int(item) & 0x7F for item in valid_sessions}
    invalid = [0x00, 0x05, 0x06, 0x40, 0x7F]
    result = [value for value in invalid if (int(value) & 0x7F) not in known]
    return result or [0x00]


def _observed_reset_types(meta: dict[str, Any], reference: bytes | None = None) -> list[int]:
    ordered: list[int] = []
    seen: set[int] = set()

    def add(value: Any) -> None:
        try:
            reset_type = int(value) & 0x7F
        except (TypeError, ValueError):
            return
        if reset_type <= 0 or reset_type in seen:
            return
        seen.add(reset_type)
        ordered.append(reset_type)

    if reference and len(reference) >= 2 and int(reference[0]) == 0x11:
        add(reference[1])
    for sample in _template_request_samples(meta, 0x11):
        if len(sample) >= 2:
            add(sample[1])
    feedback = _feedback_context(meta).get("runtime_request_feedback")
    if isinstance(feedback, dict):
        for item in feedback.values():
            if not isinstance(item, dict):
                continue
            try:
                sid = int(item.get("sid", -1))
            except (TypeError, ValueError):
                continue
            if sid != 0x11 or int(item.get("positive_count", 0) or 0) <= 0:
                continue
            request_hex = str(item.get("request_hex") or "").strip()
            if not request_hex:
                continue
            try:
                payload = bytes.fromhex(request_hex)
            except ValueError:
                continue
            if len(payload) >= 2 and int(payload[0]) == 0x11:
                add(payload[1])
    return ordered


def _valid_reset_types(meta: dict[str, Any], reference: bytes | None = None) -> list[int]:
    return _dedupe_ints([*_observed_reset_types(meta, reference), 0x01, 0x02, 0x03, 0x04, 0x05])


def _invalid_reset_types(valid_reset_types: list[int]) -> list[int]:
    known = {int(item) & 0x7F for item in valid_reset_types}
    invalid = [0x00, 0x06, 0x07, 0x40, 0x7F]
    result = [value for value in invalid if (int(value) & 0x7F) not in known]
    return result or [0x00]


def _feedback_single_bytes(meta: dict[str, Any], key: str) -> bytes | None:
    value = _feedback_text(meta, key)
    if value is None:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def _near_u16(value: int, rng: random.Random) -> int:
    delta = rng.choice([-0x100, -1, 1, 0x100])
    return (int(value) + delta) & 0xFFFF


def _near_read_did(value: int, observed_dids: list[int], rng: random.Random) -> int:
    base = int(value) & 0xFFFF
    high = base & 0xFF00
    low = base & 0x00FF
    seen = {int(item) & 0xFFFF for item in observed_dids}
    for deltas in ((-1, 1), (-2, 2)):
        candidates: list[int] = []
        for delta in deltas:
            candidate_low = low + delta
            if 0 <= candidate_low <= 0xFF:
                candidate = high | candidate_low
                if candidate != base and candidate not in seen:
                    candidates.append(candidate)
        if candidates:
            return rng.choice(candidates)
    return base


def _near_routine_id(value: int, observed_ids: list[int], rng: random.Random) -> int:
    base = int(value) & 0xFFFF
    high = base & 0xFF00
    low = base & 0x00FF
    seen = {int(item) & 0xFFFF for item in observed_ids}
    for deltas in ((-1, 1), (-2, 2)):
        candidates: list[int] = []
        for delta in deltas:
            candidate_low = low + delta
            if 0 <= candidate_low <= 0xFF:
                candidate = high | candidate_low
                if candidate != base and candidate not in seen:
                    candidates.append(candidate)
        if candidates:
            return rng.choice(candidates)
    return base


def _near_bytes(value: bytes, rng: random.Random) -> bytes:
    if not value:
        return value
    arr = bytearray(value)
    idx = rng.randrange(len(arr))
    arr[idx] = (arr[idx] + rng.choice([-2, -1, 1, 2])) & 0xFF
    return bytes(arr)


def _near_bytes_at_offsets(
    value: bytes,
    rng: random.Random,
    mutable_offsets: list[int] | None = None,
) -> bytes:
    if not value:
        return value
    arr = bytearray(value)
    offsets = [
        int(offset)
        for offset in list(mutable_offsets or [])
        if 0 <= int(offset) < len(arr)
    ]
    idx = rng.choice(offsets) if offsets else rng.randrange(len(arr))
    arr[idx] = (arr[idx] + rng.choice([-2, -1, 1, 2])) & 0xFF
    return bytes(arr)


def _variable_byte_offsets(values: list[bytes]) -> list[int]:
    comparable = [bytes(item) for item in values if isinstance(item, (bytes, bytearray))]
    if len(comparable) < 2:
        return []
    lengths = {len(item) for item in comparable}
    if len(lengths) != 1:
        return []
    width = len(comparable[0])
    return [
        index
        for index in range(width)
        if len({item[index] for item in comparable}) > 1
    ]


def _write_did_runtime_evidence(meta: dict[str, Any], reference: bytes) -> tuple[list[bytes], list[int]]:
    did = _u16(reference, 1)
    values: list[bytes] = []
    seen: set[bytes] = set()

    def add(payload: bytes) -> None:
        if not payload or payload in seen:
            return
        seen.add(payload)
        values.append(payload)

    if len(reference) > 3:
        add(bytes(reference[3:]))
    if did is not None:
        for item in _feedback_runtime_object_bytes(
            meta,
            kind="did",
            object_id=did,
            key="successful_readback_values",
        ):
            add(bytes(item))
    return values, _variable_byte_offsets(values)


def _routine_runtime_successful_payloads(meta: dict[str, Any], reference: bytes) -> list[bytes]:
    routine_id = _trusted_routine_reference_id(meta, reference)
    if routine_id is None:
        return []
    payloads: list[bytes] = []
    seen: set[bytes] = set()
    for payload in _feedback_runtime_object_request_payloads(
        meta,
        kind="routine",
        object_id=routine_id,
        successful_only=True,
    ):
        if len(payload) < 4 or int(payload[0]) != 0x31:
            continue
        if payload in seen:
            continue
        seen.add(payload)
        payloads.append(payload)
    return payloads


def _routine_runtime_subfunctions(meta: dict[str, Any], reference: bytes) -> list[int]:
    subfunctions: list[int] = []
    seen: set[int] = set()
    for payload in _routine_runtime_successful_payloads(meta, reference):
        value = int(payload[1]) & 0x7F
        if value in seen:
            continue
        seen.add(value)
        subfunctions.append(value)
    return subfunctions


def _routine_runtime_ids(meta: dict[str, Any], reference: bytes) -> list[int]:
    routine_ids: list[int] = []
    seen: set[int] = set()
    for payload in _routine_runtime_successful_payloads(meta, reference):
        routine_id = _u16(payload, 2)
        if routine_id is None or routine_id in seen:
            continue
        seen.add(routine_id)
        routine_ids.append(routine_id)
    return routine_ids


def _routine_runtime_start_options(meta: dict[str, Any], reference: bytes) -> tuple[list[bytes], list[int]]:
    options: list[bytes] = []
    seen: set[bytes] = set()
    for payload in _routine_runtime_successful_payloads(meta, reference):
        if (int(payload[1]) & 0x7F) != 0x01:
            continue
        option = bytes(payload[4:]) if len(payload) > 4 else b""
        if option in seen:
            continue
        seen.add(option)
        options.append(option)
    comparable = [item for item in options if item]
    return options, _variable_byte_offsets(comparable)


def _mutate_read_did_request(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    invalid_dids = set(_invalid_read_dids())
    current_dids = []
    if len(data) >= 3 and len(data) % 2 == 1:
        for offset in range(1, len(data), 2):
            did = _u16(data, offset)
            if did is not None:
                current_dids.append(did)
    did_pool = _trusted_read_did_pool(meta, data)
    if not did_pool:
        did_pool = [did for did in _uds_did_pool(meta, data) if did not in invalid_dids]
    if not did_pool:
        did_pool = _invalid_read_dids()
    current_dids = [did for did in current_dids if did in did_pool]
    if not current_dids and did_pool and not invalid_dids.issuperset(did_pool):
        current_dids = [rng.choice(did_pool)]

    if invalid_dids.issuperset(did_pool):
        action = "invalid"
    else:
        action = rng.choice(["observed", "observed", "neighbor", "invalid"])
    if action == "observed":
        dids = [rng.choice(did_pool)]
    elif action == "neighbor":
        base = rng.choice(current_dids or did_pool)
        dids = [_near_read_did(base, did_pool, rng)]
    elif action == "invalid":
        dids = [rng.choice(_invalid_read_dids())]
    else:
        dids = [rng.choice(did_pool)]

    mutated = bytearray([0x22])
    for did in dids:
        mutated.extend(((did >> 8) & 0xFF, did & 0xFF))
    return bytes(mutated), {
        "type": "uds",
        "action": "semantic_read_did",
        "sid": 0x22,
        "dids": [f"0x{did:04X}" for did in dids],
    }


def _mutate_security_access_request(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    stage_hint = _feedback_text(meta, "security_stage_hint")
    current_sub_function = int(data[1]) & 0x7F if len(data) >= 2 else None
    request_levels = _uds_security_seed_subfunctions(meta)
    key_levels = _uds_security_key_subfunctions(meta)
    current_seed_sub_function = _resolved_security_seed_subfunction(meta, current_sub_function)
    current_is_key = len(data) > 2 or _is_security_key_subfunction(meta, current_sub_function)
    if current_sub_function is not None and current_sub_function in request_levels:
        request_sub_function = current_sub_function
    elif current_is_key and current_seed_sub_function is not None:
        request_sub_function = current_seed_sub_function
    else:
        request_sub_function = _feedback_int(meta, "security_seed_subfunction")
        if request_sub_function is None:
            request_sub_function = request_levels[0] if request_levels else current_sub_function
        if request_sub_function is None:
            request_sub_function = 0x00
    request_sub_function &= 0x7F
    if request_levels and request_sub_function not in request_levels:
        request_sub_function = request_levels[0]
    key_sub_function = _resolved_security_key_subfunction(meta, request_sub_function)
    if key_levels and key_sub_function not in key_levels:
        preferred_key = _feedback_int(meta, "security_key_subfunction")
        key_sub_function = (preferred_key if preferred_key in key_levels else key_levels[0]) & 0x7F
    elif key_sub_function is None:
        if current_is_key and current_sub_function is not None:
            key_sub_function = int(current_sub_function) & 0x7F
        else:
            key_sub_function = 0x00
    request_levels = _dedupe_ints([request_sub_function, *request_levels])
    known_keys = _security_family_positive_keys(meta, key_sub_function)

    deduped_keys: list[bytes] = []
    seen_keys: set[bytes] = set()
    for item in known_keys:
        value = bytes(item)
        if not value or value in seen_keys:
            continue
        seen_keys.add(value)
        deduped_keys.append(value)
    has_positive_family = _security_family_has_positive_evidence(meta, request_sub_function) or bool(deduped_keys)
    if not has_positive_family:
        current = current_sub_function if current_sub_function is not None else 0x00
        current &= 0x7F
        seed_probe_levels = _dedupe_ints([request_sub_function, *_uds_security_seed_probe_subfunctions(meta, data)])
        key_probe_levels = _dedupe_ints([
            value
            for value in [key_sub_function, *_uds_security_key_probe_subfunctions(meta, data)]
            if isinstance(value, int) and value > 0
        ])
        invalid_levels = [value for value in _uds_invalid_security_subfunctions(meta, data) if 0 <= value < 0x80]
        if not invalid_levels:
            invalid_levels = [0x00]
        if current_is_key:
            key_candidates = _dedupe_ints([value for value in [current, *key_probe_levels] if value > 0])
            key_sub_function = rng.choice(key_candidates) if key_candidates else 0x02
            action_pool = ["candidate_key", "candidate_key", "near_candidate_key", "wrong_length", "invalid_level", "request_seed"]
            action = rng.choice(action_pool)
            if action == "candidate_key":
                key_pool = deduped_keys or [b"\x00\x00", b"\xFF\xFF", _random_bytes(rng, 2)]
                mutated = bytes((0x27, key_sub_function & 0x7F)) + rng.choice(key_pool)
            elif action == "near_candidate_key":
                mutated = bytes((0x27, key_sub_function & 0x7F)) + _near_bytes(_random_bytes(rng, 2), rng)
            elif action == "wrong_length":
                payload = rng.choice([b"", b"\x00", b"\x00\x00\x00"])
                mutated = bytes((0x27, key_sub_function & 0x7F)) + payload
            elif action == "request_seed":
                seed_sub_function = rng.choice(seed_probe_levels) if seed_probe_levels else 0x01
                mutated = bytes((0x27, seed_sub_function & 0x7F))
            else:
                mutated = bytes((0x27, rng.choice(invalid_levels)))
        else:
            seed_candidates = _dedupe_ints([value for value in [current, *seed_probe_levels] if value > 0])
            request_sub_function = rng.choice(seed_candidates) if seed_candidates else 0x01
            action = rng.choice(["request_seed", "request_seed", "request_seed", "candidate_key", "wrong_length", "invalid_level"])
            if action == "request_seed":
                mutated = bytes((0x27, request_sub_function & 0x7F))
            elif action == "candidate_key":
                candidate_key_sub_function = rng.choice(key_probe_levels) if key_probe_levels else 0x02
                key_pool = deduped_keys or [b"\x00\x00", b"\xFF\xFF", _random_bytes(rng, 2)]
                mutated = bytes((0x27, candidate_key_sub_function & 0x7F)) + rng.choice(key_pool)
            elif action == "wrong_length":
                payload = rng.choice([b"\x00", b"\x00\x00", b"\x00\x00\x00"])
                mutated = bytes((0x27, request_sub_function & 0x7F)) + payload
            else:
                mutated = bytes((0x27, rng.choice(invalid_levels)))
        return mutated, {
            "type": "uds",
            "action": "semantic_security_access",
            "sid": 0x27,
            "sub_function": mutated[1] if len(mutated) >= 2 else None,
            "length": len(mutated),
        }
    if stage_hint == "seed_issued":
        action_pool = ["candidate_key", "candidate_key", "candidate_key", "near_candidate_key", "wrong_length", "request_seed"]
    elif stage_hint in {"need_seed", "session_blocked"}:
        action_pool = ["request_seed", "request_seed", "wrong_length", "invalid_level"]
    elif stage_hint == "locked_out":
        action_pool = ["invalid_level", "wrong_length", "request_seed"]
    else:
        action_pool = ["request_seed", "candidate_key", "wrong_length", "invalid_level"]
    if deduped_keys:
        action_pool.extend(["candidate_key", "near_candidate_key"])
    action = rng.choice(action_pool)
    if action == "request_seed":
        sub_function = rng.choice(request_levels) if request_levels else (current_sub_function if current_sub_function is not None else 0x00)
        mutated = bytes((0x27, sub_function))
    elif action == "candidate_key":
        key_pool = deduped_keys or [b"\x00\x00", b"\xFF\xFF", _random_bytes(rng, 2)]
        mutated = bytes((0x27, key_sub_function & 0x7F)) + rng.choice(key_pool)
    elif action == "near_candidate_key":
        base = rng.choice(deduped_keys) if deduped_keys else _random_bytes(rng, 2)
        mutated = bytes((0x27, key_sub_function & 0x7F)) + _near_bytes(base, rng)
    elif action == "wrong_length":
        payload = rng.choice([b"", b"\x00", b"\x00\x00\x00"])
        mutated = bytes((0x27, key_sub_function & 0x7F)) + payload
    else:
        sub_function = rng.choice(_uds_invalid_security_subfunctions(meta, data))
        mutated = bytes((0x27, sub_function))
    return mutated, {
        "type": "uds",
        "action": "semantic_security_access",
        "sid": 0x27,
        "sub_function": mutated[1] if len(mutated) >= 2 else None,
        "length": len(mutated),
    }


def _mutate_write_did_request(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    reference = _reference_bytes(meta, data)
    did = _u16(reference, 1)
    did_pool = _uds_did_pool(meta, reference)
    if did is None:
        did = rng.choice(did_pool) if did_pool else rng.randint(0, 0xFFFF)
    value_pool = _uds_write_value_pool(meta, reference)
    value = bytes(reference[3:]) if len(reference) > 3 else (rng.choice(value_pool) if value_pool else _random_bytes(rng, 2))
    positive_dids = _feedback_ints(meta, "positive_write_dids")
    negative_dids = _feedback_ints(meta, "negative_write_dids")
    local_positive_values, variable_offsets = _write_did_runtime_evidence(meta, reference)
    global_positive_values = [item for item in _feedback_bytes(meta, "successful_write_values") if item]
    positive_values = _dedupe_bytes(local_positive_values or global_positive_values)
    negative_values = [item for item in _feedback_bytes(meta, "negative_write_values") if item]
    evidence_values = list(local_positive_values)

    action_pool = ["reuse_reference", "mutate_reference", "boundary_value", "wrong_length", "other_did"]
    if positive_values:
        action_pool.extend(["reuse_positive", "near_positive"])
    if negative_values:
        action_pool.append("reuse_negative")
    if positive_dids:
        action_pool.append("known_positive_did")
    if negative_dids:
        action_pool.append("known_negative_did")
    action = rng.choice(action_pool)
    mutated = bytearray([0x2E, (did >> 8) & 0xFF, did & 0xFF])
    if action == "reuse_reference":
        mutated.extend(value)
    elif action == "mutate_reference":
        base = value
        candidate = _near_bytes_at_offsets(base, rng, variable_offsets)
        if candidate == base and evidence_values:
            candidate = _near_bytes_at_offsets(rng.choice(evidence_values), rng, variable_offsets)
        mutated.extend(candidate if candidate != base or variable_offsets else _mutate_like(base, rng))
    elif action == "reuse_positive":
        mutated.extend(rng.choice(positive_values))
    elif action == "near_positive":
        base = rng.choice(positive_values)
        candidate = _near_bytes_at_offsets(base, rng, variable_offsets)
        mutated.extend(candidate if candidate != base or variable_offsets else _near_bytes(base, rng))
    elif action == "reuse_negative":
        mutated.extend(rng.choice(negative_values))
    elif action == "boundary_value":
        base_length = max(1, len(value))
        mutated.extend(rng.choice([bytes(base_length), bytes([0xFF] * base_length), _random_bytes(rng, base_length)]))
    elif action == "wrong_length":
        base_length = max(1, len(value))
        candidate = rng.choice([b"", b"\x00", _random_bytes(rng, base_length + 1), _random_bytes(rng, base_length + 2)])
        mutated.extend(candidate)
    elif action == "known_positive_did":
        _set_u16(mutated, 1, rng.choice(positive_dids))
        mutated.extend(rng.choice(positive_values) if positive_values else value)
    elif action == "known_negative_did":
        _set_u16(mutated, 1, rng.choice(negative_dids))
        mutated.extend(rng.choice(negative_values) if negative_values else _mutate_like(value, rng))
    else:
        other_did = rng.choice(did_pool) if did_pool else _near_u16(did, rng)
        _set_u16(mutated, 1, other_did)
        mutated.extend(rng.choice(value_pool) if value_pool else _mutate_like(value, rng))
    return bytes(mutated), {
        "type": "uds",
        "action": "semantic_write_did",
        "sid": 0x2E,
        "did": f"0x{_u16(bytes(mutated), 1) or 0:04X}",
        "length": len(mutated),
    }


def _mutate_routine_control_request(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    reference = _reference_bytes(meta, data)
    routine_id_pool = _uds_routine_id_pool(meta, reference)
    routine_id = _trusted_routine_reference_id(meta, reference)
    if routine_id is None:
        routine_id = rng.choice(routine_id_pool) if routine_id_pool else rng.randint(0, 0xFFFF)
    runtime_positive_ids = _routine_runtime_ids(meta, reference)
    global_positive_ids = _feedback_ints(meta, "positive_routine_ids")
    positive_ids = runtime_positive_ids or global_positive_ids
    negative_ids = _feedback_ints(meta, "negative_routine_ids")
    runtime_positive_subfunctions = _routine_runtime_subfunctions(meta, reference)
    positive_subfunctions = list(runtime_positive_subfunctions)
    if not positive_subfunctions and routine_id is None:
        positive_subfunctions = _feedback_ints(meta, "positive_routine_subfunctions")
    negative_subfunctions = _feedback_ints(meta, "negative_routine_subfunctions")
    runtime_positive_options, runtime_variable_offsets = _routine_runtime_start_options(meta, reference)
    global_positive_options = _feedback_bytes(meta, "positive_routine_options")
    positive_options = _dedupe_bytes(runtime_positive_options or global_positive_options)
    negative_options = _feedback_bytes(meta, "negative_routine_options")
    routine_running = _routine_runtime_running_hint(meta, reference)
    routine_option_pool = _uds_routine_option_pool(meta, reference)
    routine_pool = runtime_positive_ids or routine_id_pool or [routine_id]
    has_local_positive_evidence = bool(runtime_positive_ids or runtime_positive_subfunctions or runtime_positive_options)

    if routine_running is True:
        action_pool = ["result", "result", "result", "result", "stop", "bad_option", "other_routine", "invalid_subfunc"]
        if positive_subfunctions:
            action_pool.extend(["known_positive_subfunc", "known_positive_subfunc"])
        if negative_subfunctions:
            action_pool.append("known_negative_subfunc")
    elif routine_running is False:
        action_pool = ["start", "bad_option", "other_routine", "invalid_subfunc"]
        if positive_options:
            action_pool.extend(["known_positive_start", "near_positive_option"])
        if negative_options:
            action_pool.append("known_negative_option")
        if positive_subfunctions:
            action_pool.append("known_positive_subfunc")
        if negative_subfunctions:
            action_pool.append("known_negative_subfunc")
    else:
        action_pool = ["start", "stop", "result", "bad_option", "other_routine", "invalid_subfunc"]
        if positive_options:
            action_pool.extend(["known_positive_start", "near_positive_option"])
        if negative_options:
            action_pool.append("known_negative_option")
        if positive_subfunctions:
            action_pool.append("known_positive_subfunc")
        if negative_subfunctions:
            action_pool.append("known_negative_subfunc")
    if has_local_positive_evidence:
        action_pool = [item for item in action_pool if item not in {"other_routine", "invalid_subfunc"}]
    action = rng.choice(action_pool)
    if action == "start":
        option = rng.choice(routine_option_pool) if routine_option_pool else rng.choice([b"", b"\x01", b"\x02"])
        mutated = bytes((0x31, 0x01, (routine_id >> 8) & 0xFF, routine_id & 0xFF)) + option
    elif action == "stop":
        mutated = bytes((0x31, 0x02, (routine_id >> 8) & 0xFF, routine_id & 0xFF))
    elif action == "result":
        mutated = bytes((0x31, 0x03, (routine_id >> 8) & 0xFF, routine_id & 0xFF))
    elif action == "known_positive_start":
        known_id = rng.choice(positive_ids) if positive_ids else rng.choice(routine_pool)
        option = rng.choice(positive_options) if positive_options else (rng.choice(routine_option_pool) if routine_option_pool else b"")
        mutated = bytes((0x31, 0x01, (known_id >> 8) & 0xFF, known_id & 0xFF)) + option
    elif action == "near_positive_option":
        known_id = rng.choice(positive_ids) if positive_ids else rng.choice(routine_pool)
        base = rng.choice(positive_options) if positive_options else (rng.choice(routine_option_pool) if routine_option_pool else b"\x01")
        candidate = _near_bytes_at_offsets(base or b"\x01", rng, runtime_variable_offsets)
        if candidate == (base or b"\x01") and not runtime_variable_offsets:
            candidate = _near_bytes(base or b"\x01", rng)
        mutated = bytes((0x31, 0x01, (known_id >> 8) & 0xFF, known_id & 0xFF)) + candidate
    elif action == "known_negative_option":
        known_id = rng.choice(positive_ids + negative_ids) if (positive_ids or negative_ids) else rng.choice(routine_pool)
        mutated = bytes((0x31, 0x01, (known_id >> 8) & 0xFF, known_id & 0xFF)) + rng.choice(negative_options)
    elif action == "known_positive_subfunc":
        known_id = rng.choice(positive_ids) if positive_ids else rng.choice(routine_pool)
        subfunction_pool = list(positive_subfunctions)
        if routine_running is True:
            subfunction_pool = [value for value in subfunction_pool if value in {0x02, 0x03}] or [0x03, 0x02]
        elif routine_running is False:
            subfunction_pool = [0x01]
        sub_function = rng.choice(subfunction_pool)
        mutated = bytes((0x31, sub_function & 0x7F, (known_id >> 8) & 0xFF, known_id & 0xFF))
    elif action == "known_negative_subfunc":
        sub_function = rng.choice(negative_subfunctions)
        known_id = rng.choice(routine_pool)
        mutated = bytes((0x31, sub_function & 0x7F, (known_id >> 8) & 0xFF, known_id & 0xFF))
    elif action == "bad_option":
        option = rng.choice([b"\x00", b"\x00\x00", b"\xFF\xFF", _random_bytes(rng, max(1, len(routine_option_pool[0]) if routine_option_pool else 1))])
        mutated = bytes((0x31, 0x01, (routine_id >> 8) & 0xFF, routine_id & 0xFF)) + option
    elif action == "other_routine":
        other_routine_pool = [value for value in routine_pool if value != routine_id]
        other_routine = rng.choice(other_routine_pool) if other_routine_pool else _near_routine_id(routine_id, routine_pool, rng)
        mutated = bytes((0x31, 0x01, (other_routine >> 8) & 0xFF, other_routine & 0xFF))
    else:
        sub_function = rng.choice([0x00, 0x04, 0x7F])
        mutated = bytes((0x31, sub_function, (routine_id >> 8) & 0xFF, routine_id & 0xFF))
    return mutated, {
        "type": "uds",
        "action": "semantic_routine_control",
        "sid": 0x31,
        "sub_function": mutated[1] if len(mutated) >= 2 else None,
        "routine_id": f"0x{_u16(mutated, 2) or 0:04X}",
        "length": len(mutated),
    }


def _mutate_session_control_request(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    session_pool = _session_candidate_pool(meta)
    action = rng.choice(["observed", "observed", "observed", "observed", "invalid"])
    if action == "observed":
        session = rng.choice(session_pool)
    else:
        session = rng.choice(_invalid_session_types(session_pool))
    mutated = bytes((0x10, session))
    return mutated, {
        "type": "uds",
        "action": "semantic_session_control",
        "sid": 0x10,
        "session": session,
    }


def _mutate_reset_request(
    data: bytes,
    rng: random.Random,
    *,
    meta: dict[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    reset_type = rng.choice(_valid_reset_types(meta, data))
    mutated = bytes((0x11, reset_type))
    return mutated, {
        "type": "uds",
        "action": "semantic_reset",
        "sid": 0x11,
        "reset_type": reset_type,
    }


def _mutate_tester_present_request(
    data: bytes,
    rng: random.Random,
) -> tuple[bytes, dict[str, Any]]:
    sub_function = rng.choice([0x00, 0x80])
    mutated = bytes((0x3E, sub_function))
    return mutated, {
        "type": "uds",
        "action": "semantic_tester_present",
        "sid": 0x3E,
        "sub_function": sub_function,
    }
