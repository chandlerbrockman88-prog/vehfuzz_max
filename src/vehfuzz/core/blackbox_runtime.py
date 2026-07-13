from __future__ import annotations

import hashlib
from typing import Any

from vehfuzz.core.genetic import FitnessResult
from vehfuzz.core.plugins import Message
from vehfuzz.core.reverse_analysis import analysis_group_key
from vehfuzz.protocols.parsed import summarize_parsed_message


def build_observation(parsed: dict[str, Any] | None) -> dict[str, Any] | None:
    return summarize_parsed_message(parsed)


def supports_transition_observation(protocol_type: str | None) -> bool:
    return str(protocol_type or "").strip().lower() == "uds"


def build_record_metadata(
    *,
    case_id: int | str | None = None,
    meta: dict[str, Any] | None = None,
    parsed: dict[str, Any] | None = None,
    observation: dict[str, Any] | None = None,
    parse_error: str | None = None,
    payload_hex: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    if case_id is not None:
        metadata["case_id"] = case_id
    if isinstance(meta, dict) and meta:
        metadata["meta"] = dict(meta)
    if isinstance(parsed, dict):
        metadata["parsed"] = parsed
    if isinstance(observation, dict):
        metadata["observation"] = observation
    if parse_error is not None:
        metadata["parse_error"] = parse_error
    if payload_hex is not None:
        metadata["payload_hex"] = payload_hex
    if isinstance(extra, dict) and extra:
        metadata.update(extra)
    return metadata


def build_testcase_metadata(
    *,
    base: dict[str, Any] | None = None,
    tx_observation: dict[str, Any] | None,
    response: Message | None = None,
    rx_observation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata = dict(base or {})
    if isinstance(tx_observation, dict):
        metadata["tx_observation"] = tx_observation
    if isinstance(response, Message):
        if isinstance(rx_observation, dict):
            metadata["rx_observation"] = rx_observation
    return metadata


def build_trace_metadata(trace: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    serialized: list[dict[str, Any]] = []
    for step in trace or []:
        if not isinstance(step, dict):
            continue
        item: dict[str, Any] = {}
        for key in ("case_id", "step_index", "group_key", "error_stage", "error_message"):
            value = step.get(key)
            if value is not None:
                item[key] = value
        for key in ("mutated", "target_step", "required_rx_timeout"):
            if key in step:
                item[key] = bool(step.get(key))
        tx_msg = step.get("tx_msg")
        if isinstance(tx_msg, Message):
            item["tx_hex"] = tx_msg.data.hex()
        response = step.get("response")
        if isinstance(response, Message):
            item["rx_hex"] = response.data.hex()
        serialized.append(item)
    return serialized


def extract_transition_target(
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if isinstance(sequence_case, dict) and isinstance(sequence_case.get("transition"), dict):
        transition = dict(sequence_case.get("transition") or {})
        transition["source"] = str(sequence_case.get("source") or transition.get("source") or "sequence_case")
        return transition
    derived = _derive_transition_target(sequence_case)
    if isinstance(derived, dict):
        return derived
    if isinstance(sequence_plan, dict) and isinstance(sequence_plan.get("transition"), dict):
        transition = dict(sequence_plan.get("transition") or {})
        transition["source"] = str(sequence_plan.get("source") or transition.get("source") or "sequence_plan")
        return transition
    derived = _derive_transition_target(sequence_plan)
    if isinstance(derived, dict):
        return derived
    return None


def _derive_transition_target(sequence_definition: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(sequence_definition, dict):
        return None
    target_group = sequence_definition.get("target_group")
    if not isinstance(target_group, str) or not target_group:
        return None
    source_group = ""
    steps = sequence_definition.get("steps")
    if isinstance(steps, list):
        for step in reversed(steps):
            if not isinstance(step, dict):
                continue
            candidate = str(step.get("group_key") or "").strip()
            if candidate:
                source_group = candidate
                break
    if not source_group:
        history = sequence_definition.get("history")
        if isinstance(history, list):
            source_group = next(
                (
                    str(item).strip()
                    for item in reversed(history)
                    if isinstance(item, str) and str(item).strip()
                ),
                "",
            )
    if not source_group:
        return None
    return {
        "from": source_group,
        "to": target_group,
        "count": int(sequence_definition.get("selected_count", 0)),
        "source": str(sequence_definition.get("source") or "sequence_definition"),
    }


def format_transition_target(transition: dict[str, Any] | None) -> str | None:
    if not isinstance(transition, dict):
        return None
    source = str(transition.get("from") or "").strip()
    target = str(transition.get("to") or "").strip()
    if not source or not target:
        return None
    return f"{source} -> {target}"


def build_transition_event_metadata(
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    transition = extract_transition_target(sequence_case=sequence_case, sequence_plan=sequence_plan)
    target = format_transition_target(transition)
    if not isinstance(transition, dict) or not target:
        return {}
    metadata = {
        "transition_source": str(transition.get("source") or "unknown"),
        "transition_target": target,
        "transition_from": str(transition.get("from") or "unknown"),
        "transition_to": str(transition.get("to") or "unknown"),
    }
    count = transition.get("count")
    if isinstance(count, int):
        metadata["transition_count"] = count
    return metadata


def count_matched_transitions(details: list[dict[str, Any]] | None) -> int:
    total = 0
    for item in details or []:
        if not isinstance(item, dict):
            continue
        if item.get("effective_change") is False:
            continue
        value = item.get("matched_transitions")
        try:
            total += max(0, int(value))
        except (TypeError, ValueError):
            continue
    return total


def evaluate_transition_observation(
    *,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
    precondition_trace: list[dict[str, Any]] | None = None,
    sequence_trace: list[dict[str, Any]] | None = None,
    tx_observation: dict[str, Any] | None = None,
    rx_observation: dict[str, Any] | None = None,
    error_stage: str | None = None,
    required_rx_timeout: bool = False,
) -> dict[str, Any] | None:
    transition = extract_transition_target(sequence_case=sequence_case, sequence_plan=sequence_plan)
    target = format_transition_target(transition)
    if not isinstance(transition, dict) or not target:
        return None

    source_key = str(transition.get("from") or "").strip()
    target_key = str(transition.get("to") or "").strip()
    transition_protocol = _transition_protocol(source_key=source_key, target_key=target_key)
    if not supports_transition_observation(transition_protocol):
        return {
            "protocol": transition_protocol or "unknown",
            "supported": False,
            "transition_source": str(transition.get("source") or "unknown"),
            "transition_target": target,
            "transition_from": source_key,
            "transition_to": target_key,
            "status": "unsupported_protocol",
            "source_status": "not_evaluated",
            "target_status": "not_evaluated",
            "observed_hit": False,
            "positive_hit": False,
            "negative_hit": False,
        }

    source_eval = _evaluate_uds_transition_source(
        expected_group=source_key,
        precondition_trace=precondition_trace,
        sequence_trace=sequence_trace,
    )
    target_eval = _evaluate_uds_transition_target(
        expected_group=target_key,
        sequence_trace=sequence_trace,
        tx_observation=tx_observation,
        rx_observation=rx_observation,
        error_stage=error_stage,
        required_rx_timeout=required_rx_timeout,
    )

    source_status = str(source_eval.get("status") or "unknown")
    target_status = str(target_eval.get("status") or "unknown")
    source_confirmed = source_status == "positive"
    target_positive = target_status == "positive"
    target_negative = target_status == "negative"
    observed_hit = source_confirmed and (target_positive or target_negative)

    if observed_hit:
        overall_status = "confirmed_positive" if target_positive else "confirmed_negative"
    elif source_confirmed:
        overall_status = f"target_{target_status}"
    else:
        overall_status = f"source_{source_status}"

    result = {
        "protocol": "uds",
        "supported": True,
        "transition_source": str(transition.get("source") or "unknown"),
        "transition_target": target,
        "transition_from": source_key,
        "transition_to": target_key,
        "status": overall_status,
        "source_status": source_status,
        "target_status": target_status,
        "observed_hit": observed_hit,
        "positive_hit": observed_hit and target_positive,
        "negative_hit": observed_hit and target_negative,
        "source_request_key": source_eval.get("request_key"),
        "source_response_key": source_eval.get("response_key"),
        "target_request_key": target_eval.get("request_key"),
        "target_response_key": target_eval.get("response_key"),
    }
    target_nrc = target_eval.get("nrc")
    if target_nrc is not None:
        result["target_nrc"] = int(target_nrc)
    return result


def _transition_protocol(*, source_key: str, target_key: str) -> str:
    for value in (source_key, target_key):
        prefix, _, _ = value.partition(":")
        normalized = prefix.strip().lower()
        if normalized:
            return normalized
    return ""


def _evaluate_uds_transition_source(
    *,
    expected_group: str,
    precondition_trace: list[dict[str, Any]] | None,
    sequence_trace: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    if isinstance(precondition_trace, list) and precondition_trace:
        for step in reversed(precondition_trace):
            if not isinstance(step, dict):
                continue
            tx_obs = _trace_observation(step, "tx")
            if _observation_group_key(tx_obs) == expected_group:
                return _evaluate_uds_exchange(
                    expected_group=expected_group,
                    tx_observation=tx_obs,
                    rx_observation=_trace_observation(step, "rx"),
                    error_stage=_string_or_none(step.get("error_stage")),
                    required_rx_timeout=bool(step.get("required_rx_timeout", False)),
                )
    if isinstance(sequence_trace, list) and sequence_trace:
        for step in sequence_trace:
            if not isinstance(step, dict):
                continue
            tx_obs = _trace_observation(step, "tx")
            if _observation_group_key(tx_obs) == expected_group:
                return _evaluate_uds_exchange(
                    expected_group=expected_group,
                    tx_observation=tx_obs,
                    rx_observation=_trace_observation(step, "rx"),
                    error_stage=_string_or_none(step.get("error_stage")),
                    required_rx_timeout=bool(step.get("required_rx_timeout", False)),
                )
    return {"status": "missing", "request_key": None, "response_key": None}


def _evaluate_uds_transition_target(
    *,
    expected_group: str,
    sequence_trace: list[dict[str, Any]] | None,
    tx_observation: dict[str, Any] | None,
    rx_observation: dict[str, Any] | None,
    error_stage: str | None,
    required_rx_timeout: bool,
) -> dict[str, Any]:
    if isinstance(sequence_trace, list) and sequence_trace:
        for step in reversed(sequence_trace):
            if not isinstance(step, dict):
                continue
            if not bool(step.get("target_step", False)):
                continue
            tx_obs = _trace_observation(step, "tx")
            return _evaluate_uds_exchange(
                expected_group=expected_group,
                tx_observation=tx_obs,
                rx_observation=_trace_observation(step, "rx"),
                error_stage=_string_or_none(step.get("error_stage")),
                required_rx_timeout=bool(step.get("required_rx_timeout", False)),
            )
    return _evaluate_uds_exchange(
        expected_group=expected_group,
        tx_observation=tx_observation,
        rx_observation=rx_observation,
        error_stage=error_stage,
        required_rx_timeout=required_rx_timeout,
    )


def _evaluate_uds_exchange(
    *,
    expected_group: str,
    tx_observation: dict[str, Any] | None,
    rx_observation: dict[str, Any] | None,
    error_stage: str | None,
    required_rx_timeout: bool,
) -> dict[str, Any]:
    tx_uds = _uds_observation(tx_observation)
    rx_uds = _uds_observation(rx_observation)
    request_key = _observation_group_key(tx_uds)
    response_key = _observation_group_key(rx_uds)
    expected_family = _group_family_key(expected_group)
    request_family = _observation_family_key(tx_uds)

    if request_key != expected_group:
        if not expected_family or request_family != expected_family:
            return {
                "status": "request_mismatch",
                "request_key": request_key,
                "request_family": request_family,
                "expected_family": expected_family,
                "response_key": response_key,
            }
    if error_stage:
        return {"status": "error", "request_key": request_key, "response_key": response_key}
    if required_rx_timeout or rx_uds is None:
        return {"status": "timeout", "request_key": request_key, "response_key": response_key}

    request_sid = tx_uds.get("sid") if isinstance(tx_uds, dict) else None
    response_kind = str(rx_uds.get("message_kind") or "").strip().lower() if isinstance(rx_uds, dict) else ""
    response_request_sid = rx_uds.get("request_sid") if isinstance(rx_uds, dict) else None
    response_sid = rx_uds.get("sid") if isinstance(rx_uds, dict) else None

    if request_sid is None:
        return {"status": "unparsed", "request_key": request_key, "response_key": response_key}

    if response_kind == "positive_response":
        if response_request_sid is not None and int(response_request_sid) == int(request_sid):
            return {"status": "positive", "request_key": request_key, "response_key": response_key}
        if response_sid is not None and int(response_sid) == ((int(request_sid) + 0x40) & 0xFF):
            return {"status": "positive", "request_key": request_key, "response_key": response_key}
    elif response_kind == "negative_response":
        if response_request_sid is not None and int(response_request_sid) == int(request_sid):
            result = {"status": "negative", "request_key": request_key, "response_key": response_key}
            nrc = rx_uds.get("nrc")
            if nrc is not None:
                result["nrc"] = int(nrc)
            return result

    return {"status": "unmatched", "request_key": request_key, "response_key": response_key}


def _trace_observation(step: dict[str, Any], direction: str) -> dict[str, Any] | None:
    parsed = step.get(f"{direction}_parsed")
    if isinstance(parsed, dict):
        return build_observation(parsed)
    return None


def _uds_observation(observation: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(observation, dict):
        return None
    protocol = str(observation.get("protocol") or "").strip().lower()
    if protocol == "uds":
        return observation
    embedded_uds = observation.get("embedded_uds")
    if isinstance(embedded_uds, dict):
        return embedded_uds
    return None


def _observation_group_key(observation: dict[str, Any] | None) -> str | None:
    if not isinstance(observation, dict):
        return None
    return analysis_group_key(observation)


def _observation_family_key(observation: dict[str, Any] | None) -> str | None:
    uds = _uds_observation(observation)
    if not isinstance(uds, dict):
        return None
    sid = uds.get("request_sid", uds.get("sid"))
    try:
        normalized_sid = int(sid)
    except (TypeError, ValueError):
        return None
    if normalized_sid <= 0:
        return None
    return f"uds:request:0x{normalized_sid:02x}"


def _group_family_key(group_key: str | None) -> str | None:
    text = str(group_key or "").strip().lower()
    if not text:
        return None
    parts = text.split(":")
    if len(parts) < 3 or parts[0] != "uds" or parts[1] != "request":
        return None
    sid_token = parts[2]
    if sid_token.startswith("0x"):
        try:
            return f"uds:request:0x{int(sid_token, 16):02x}"
        except ValueError:
            return None
    try:
        return f"uds:request:0x{int(sid_token, 16):02x}"
    except ValueError:
        return None


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def response_signature_ids_from_observation(observation: dict[str, Any] | None) -> set[int]:
    if not isinstance(observation, dict):
        return set()
    signature_ids: set[int] = set()
    for key in (
        "flow_key",
        "message_kind",
        "sid",
        "request_sid",
        "nrc",
        "service_id",
        "method_id",
        "payload_type",
        "return_code",
        "can_id",
        "diag_src",
        "diag_dst",
    ):
        value = observation.get(key)
        if value is not None:
            signature_ids.add(hash((key, value)) & 0xFFFF)
    embedded_uds = observation.get("embedded_uds")
    if isinstance(embedded_uds, dict):
        signature_ids.update(response_signature_ids_from_observation(embedded_uds))
    return signature_ids


def _request_variant_offsets(
    tx_data: bytes,
    details: list[dict[str, Any]] | None,
) -> list[int]:
    offsets: set[int] = set()
    for item in details or []:
        if not isinstance(item, dict):
            continue
        target_offsets = item.get("target_offsets")
        if isinstance(target_offsets, list):
            for offset in target_offsets:
                try:
                    normalized = int(offset)
                except (TypeError, ValueError):
                    continue
                if 0 <= normalized < len(tx_data):
                    offsets.add(normalized)

        ops = item.get("ops")
        if isinstance(ops, list):
            for op in ops:
                if not isinstance(op, dict):
                    continue
                if "offset" in op:
                    try:
                        start = int(op.get("offset", 0))
                    except (TypeError, ValueError):
                        start = -1
                    try:
                        length = max(1, int(op.get("length", 1)))
                    except (TypeError, ValueError):
                        length = 1
                    for offset in range(start, start + length):
                        if 0 <= offset < len(tx_data):
                            offsets.add(offset)
                if "idx" in op:
                    try:
                        index = int(op.get("idx", -1))
                    except (TypeError, ValueError):
                        index = -1
                    if 0 <= index < len(tx_data):
                        offsets.add(index)

        reference_hex = item.get("reference_hex")
        if isinstance(reference_hex, str) and reference_hex:
            try:
                reference_data = bytes.fromhex(reference_hex)
            except ValueError:
                reference_data = b""
            if reference_data:
                for index in range(min(len(reference_data), len(tx_data))):
                    if reference_data[index] != tx_data[index]:
                        offsets.add(index)
                for index in range(len(reference_data), len(tx_data)):
                    offsets.add(index)
    return sorted(offsets)


def _request_variant_key(
    tx_data: bytes | None,
    tx_observation: dict[str, Any] | None,
    mutation_details: list[dict[str, Any]] | None,
) -> str | None:
    if not isinstance(tx_data, (bytes, bytearray)) or not tx_data:
        return None
    group_key = _observation_group_key(tx_observation)
    if not group_key:
        group_key = _string_or_none(tx_observation.get("flow_key") if isinstance(tx_observation, dict) else None)
    if not group_key:
        return None
    offsets = _request_variant_offsets(bytes(tx_data), mutation_details)
    if offsets:
        values = ",".join(f"{offset}:{int(tx_data[offset]):02x}" for offset in offsets[:8])
        return f"{group_key}|{values}"
    if len(tx_data) <= 8:
        return f"{group_key}|raw:{bytes(tx_data).hex()}"
    return f"{group_key}|raw:{hashlib.sha256(bytes(tx_data)).hexdigest()[:16]}"


def _request_family_key(tx_observation: dict[str, Any] | None) -> str | None:
    if not isinstance(tx_observation, dict):
        return None
    protocol = _string_or_none(tx_observation.get("protocol"))
    if protocol == "uds":
        sid = tx_observation.get("request_sid")
        if sid is None:
            sid = tx_observation.get("sid")
        try:
            return f"uds:request_family:0x{int(sid):02x}"
        except (TypeError, ValueError):
            return None
    if protocol == "someip":
        service_id = tx_observation.get("service_id")
        try:
            return f"someip:service:0x{int(service_id):04x}"
        except (TypeError, ValueError):
            return None
    if protocol == "doip":
        payload_type = tx_observation.get("payload_type")
        try:
            return f"doip:payload_type:0x{int(payload_type):04x}"
        except (TypeError, ValueError):
            return None
    flow_key = _string_or_none(tx_observation.get("flow_key"))
    if flow_key:
        return flow_key
    return None


def response_to_fitness_result(
    *,
    response: Message | None,
    tx_data: bytes | None = None,
    tx_parsed: dict[str, Any] | None,
    rx_parsed: dict[str, Any] | None,
    error_stage: str | None,
    latency_s: float,
    sequence_trace: list[dict[str, Any]] | None = None,
    sequence_case: dict[str, Any] | None = None,
    sequence_plan: dict[str, Any] | None = None,
    mutation_details: list[dict[str, Any]] | None = None,
    transition_observation: dict[str, Any] | None = None,
) -> FitnessResult:
    response_signature_ids: set[int] = set()
    anomalies = 0
    nrc: int | None = None
    tx_observation = build_observation(tx_parsed)
    observation = build_observation(rx_parsed)
    embedded_uds = observation.get("embedded_uds") if isinstance(observation, dict) else None
    request_family_key = _request_family_key(tx_observation)
    request_variant_key = _request_variant_key(tx_data, tx_observation, mutation_details)
    state_parts: list[str] = []
    if isinstance(tx_observation, dict):
        for key in (
            "protocol",
            "message_kind",
            "flow_key",
            "sid",
            "request_sid",
            "did",
            "session_type",
            "can_id",
            "isotp_frame_type",
            "isotp_seq",
            "service_id",
            "method_id",
            "entry_type",
            "instance_id",
            "payload_type",
            "diag_src",
            "diag_dst",
        ):
            value = tx_observation.get(key)
            if value is not None:
                state_parts.append(f"tx.{key}={value}")
    if isinstance(observation, dict):
        for key in (
            "protocol",
            "message_kind",
            "flow_key",
            "sid",
            "request_sid",
            "nrc",
            "did",
            "session_type",
            "can_id",
            "isotp_frame_type",
            "isotp_seq",
            "service_id",
            "method_id",
            "entry_type",
            "instance_id",
            "payload_type",
            "diag_src",
            "diag_dst",
            "activation_response_code",
        ):
            value = observation.get(key)
            if value is not None:
                state_parts.append(f"{key}={value}")
    if isinstance(embedded_uds, dict):
        for key in ("message_kind", "sid", "request_sid", "nrc", "did"):
            value = embedded_uds.get(key)
            if value is not None:
                state_parts.append(f"uds.{key}={value}")
    transition = extract_transition_target(sequence_case=sequence_case, sequence_plan=sequence_plan)
    target_transition = format_transition_target(transition)
    transition_source = str(transition.get("source") or "") if isinstance(transition, dict) else None

    if target_transition:
        response_signature_ids.add(hash(("transition_target", target_transition)) & 0xFFFF)
        state_parts.append(f"transition_target={target_transition}")
    if transition_source:
        state_parts.append(f"transition_source={transition_source}")
    if isinstance(transition_observation, dict):
        transition_status = str(transition_observation.get("status") or "").strip()
        if transition_status:
            response_signature_ids.add(hash(("transition_status", transition_status)) & 0xFFFF)
            state_parts.append(f"transition_status={transition_status}")
        if bool(transition_observation.get("observed_hit", False)):
            response_signature_ids.add(hash("transition_hit") & 0xFFFF)
        if bool(transition_observation.get("positive_hit", False)):
            response_signature_ids.add(hash("transition_positive_hit") & 0xFFFF)

    if error_stage:
        response_signature_ids.add(hash(f"error:{error_stage}") & 0xFFFF)
        anomalies = 1
    elif response is not None and response.data:
        resp_hash = hash(response.data) & 0xFFFFFFFF
        response_signature_ids.add(resp_hash & 0xFFFF)
        first_byte = response.data[0]
        response_signature_ids.add(first_byte)
        if first_byte == 0x7F and len(response.data) >= 3:
            nrc = response.data[2]
            response_signature_ids.add(0x7F00 | nrc)
        response_signature_ids.add(0x10000 | (len(response.data) & 0xFFFF))
        response_signature_ids.update(response_signature_ids_from_observation(observation))
    if isinstance(tx_observation, dict):
        response_signature_ids.update(response_signature_ids_from_observation(tx_observation))

    if latency_s > 1.0:
        anomalies += 1
        response_signature_ids.add(hash("slow_response") & 0xFFFF)

    if isinstance(sequence_trace, list) and sequence_trace:
        response_signature_ids.add(hash(("sequence_len", len(sequence_trace))) & 0xFFFF)
        for step in sequence_trace:
            if not isinstance(step, dict):
                continue
            group_key = step.get("group_key")
            if isinstance(group_key, str) and group_key:
                response_signature_ids.add(hash(("sequence_group", group_key)) & 0xFFFF)
                state_parts.append(f"seq.group={group_key}")
            if bool(step.get("mutated", False)):
                state_parts.append(f"seq.mutated={step.get('step_index', 0)}")
            if bool(step.get("target_step", False)):
                state_parts.append(f"seq.target={step.get('step_index', 0)}")
            step_error = step.get("error_stage")
            if isinstance(step_error, str) and step_error:
                anomalies += 1
                response_signature_ids.add(hash(("sequence_error", step_error)) & 0xFFFF)
            step_tx_parsed = step.get("tx_parsed")
            if isinstance(step_tx_parsed, dict):
                response_signature_ids.update(response_signature_ids_from_observation(build_observation(step_tx_parsed)))
            step_rx_parsed = step.get("rx_parsed")
            if isinstance(step_rx_parsed, dict):
                response_signature_ids.update(response_signature_ids_from_observation(build_observation(step_rx_parsed)))

    state_signature = "|".join(state_parts) if state_parts else None

    return FitnessResult(
        response_signature_ids=response_signature_ids,
        anomalies=anomalies,
        response_time_ms=latency_s * 1000,
        error=error_stage,
        nrc=nrc,
        flow_key=observation.get("flow_key") if isinstance(observation, dict) else None,
        message_kind=observation.get("message_kind") if isinstance(observation, dict) else None,
        request_family_key=request_family_key,
        request_variant_key=request_variant_key,
        state_signature=state_signature,
    )
