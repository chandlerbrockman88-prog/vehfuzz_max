from __future__ import annotations

from typing import Any

from vehfuzz.core.mutators import mutate_bytes
from vehfuzz.core.plugins import Message
from vehfuzz.core.reverse_analysis import analysis_group_key, build_analysis_view
from vehfuzz.utils.utils import payload_hex, safe_parse


SUPPORTED_SEQUENCE_PROTOCOLS = {"uds", "can", "doip", "someip"}


def supports_template_sequences(protocol_type: str) -> bool:
    return str(protocol_type).strip().lower() in SUPPORTED_SEQUENCE_PROTOCOLS


def prioritize_runtime_seeds(
    *,
    protocol: Any,
    protocol_type: str,
    seeds: list[Message],
    template: dict[str, Any] | None,
) -> list[Message]:
    if len(seeds) <= 1:
        return list(seeds)
    if not isinstance(template, dict) or not template:
        return list(seeds)

    ranked: list[tuple[float, int, Message]] = []
    for index, seed in enumerate(seeds):
        seed_view = _build_seed_view(protocol, seed)
        target_group = analysis_group_key(seed_view)
        score = _target_group_priority_score(template, target_group)
        ranked.append((score, index, seed))

    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [seed for _, _, seed in ranked]


def build_template_execution_plan(
    *,
    protocol: Any,
    protocol_type: str,
    seed: Message,
    template: dict[str, Any] | None,
    selection_index: int = 0,
) -> dict[str, Any] | None:
    if not isinstance(template, dict) or not template:
        return None
    if not supports_template_sequences(protocol_type):
        return None
    seed_view = _build_seed_view(protocol, seed)
    target_group = analysis_group_key(seed_view)
    if not target_group:
        return None

    sequence_definition = _match_preconditions(
        protocol=protocol,
        seed=seed,
        target_group=target_group,
        template=template,
        selection_index=selection_index,
    )
    if not isinstance(sequence_definition, dict):
        sequence_definition = _match_transition_hint(
            protocol=protocol,
            seed=seed,
            target_group=target_group,
            template=template,
            selection_index=selection_index,
        )
    if not isinstance(sequence_definition, dict):
        return None

    target_index = int(sequence_definition.get("target_index", -1))
    steps = sequence_definition.get("steps")
    if not isinstance(steps, list) or target_index <= 0:
        return None

    history_steps: list[dict[str, Any]] = []
    for step in steps[:target_index]:
        if not isinstance(step, dict):
            continue
        history_steps.append(
            {
                "index": int(step.get("index", len(history_steps))),
                "group_key": str(step.get("group_key") or "unknown"),
                "sample_hex": str(step.get("sample_hex") or ""),
                "mutation_hex": str(step.get("payload_hex") or ""),
                "seed_meta_overrides": dict(step.get("seed_meta_overrides") or {}),
            }
        )
    if not history_steps:
        return None

    plan = {
        "source": sequence_definition.get("source"),
        "target_group": sequence_definition.get("target_group"),
        "selected_count": int(sequence_definition.get("selected_count", 0)),
        "history": list(sequence_definition.get("history", [])),
        "steps": history_steps,
    }
    sequence_id = sequence_definition.get("sequence_id")
    if isinstance(sequence_id, str) and sequence_id:
        plan["sequence_id"] = sequence_id
    transition = sequence_definition.get("transition")
    if isinstance(transition, dict) and transition:
        plan["transition"] = dict(transition)
    return plan


def build_template_sequence_definition(
    *,
    protocol: Any,
    protocol_type: str,
    seed: Message,
    template: dict[str, Any] | None,
    selection_index: int = 0,
) -> dict[str, Any] | None:
    if not isinstance(template, dict) or not template:
        return None
    if not supports_template_sequences(protocol_type):
        return None

    seed_view = _build_seed_view(protocol, seed)
    target_group = analysis_group_key(seed_view)
    if not target_group:
        return None

    sequence_definition = _match_sequence_template(
        protocol=protocol,
        seed=seed,
        target_group=target_group,
        template=template,
        selection_index=selection_index,
    )
    if isinstance(sequence_definition, dict):
        return sequence_definition

    return _match_transition_hint(
        protocol=protocol,
        seed=seed,
        target_group=target_group,
        template=template,
        selection_index=selection_index,
    )


def build_template_sequence_case(
    *,
    protocol: Any,
    protocol_type: str,
    seed: Message,
    template: dict[str, Any] | None,
    mutators: list[dict[str, Any]],
    rng: Any,
    case_index: int,
) -> dict[str, Any] | None:
    sequence_definition = build_template_sequence_definition(
        protocol=protocol,
        protocol_type=protocol_type,
        seed=seed,
        template=template,
        selection_index=case_index,
    )
    if not isinstance(sequence_definition, dict):
        return None

    steps = sequence_definition.get("steps")
    if not isinstance(steps, list) or len(steps) < 2:
        return None

    target_index = int(sequence_definition.get("target_index", len(steps) - 1))
    if target_index < 0 or target_index >= len(steps):
        return None
    mutation_index = target_index
    selected_step = steps[mutation_index]
    if not isinstance(selected_step, dict):
        return None
    payload_hex = str(selected_step.get("payload_hex") or "")
    if not payload_hex:
        return None
    mutation = mutate_bytes(
        bytes.fromhex(payload_hex),
        mutators,
        rng,
        protocol=protocol_type,
        meta={
            **(dict(seed.meta) if isinstance(seed.meta, dict) else {}),
            **({"protocol_template": template} if isinstance(template, dict) and template else {}),
        },
    )
    return materialize_sequence_case(
        sequence_definition=sequence_definition,
        mutation_index=mutation_index,
        mutation_bytes=mutation.mutated,
        mutation_ops=mutation.ops,
    )


def materialize_sequence_case(
    *,
    sequence_definition: dict[str, Any],
    mutation_index: int,
    mutation_bytes: bytes,
    mutation_ops: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    steps = sequence_definition.get("steps")
    if not isinstance(steps, list) or len(steps) < 2:
        return None

    target_index = int(sequence_definition.get("target_index", len(steps) - 1))
    if target_index < 0 or target_index >= len(steps):
        return None
    if mutation_index < 0 or mutation_index >= len(steps):
        return None

    sequence_steps: list[dict[str, Any]] = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        payload_hex = str(step.get("payload_hex") or "")
        if not payload_hex:
            return None
        mutated_payload = mutation_bytes if index == mutation_index else bytes.fromhex(payload_hex)
        sequence_steps.append(
            {
                "index": int(step.get("index", index)),
                "group_key": str(step.get("group_key") or "unknown"),
                "sample_hex": str(step.get("sample_hex") or ""),
                "payload_hex": payload_hex,
                "mutation_hex": mutated_payload.hex(),
                "seed_meta_overrides": dict(step.get("seed_meta_overrides") or {}),
                "mutated": index == mutation_index,
                "target_step": index == target_index,
            }
        )

    sequence_case = {
        "source": sequence_definition.get("source"),
        "target_group": sequence_definition.get("target_group"),
        "selected_count": int(sequence_definition.get("selected_count", 0)),
        "history": list(sequence_definition.get("history", [])),
        "target_index": target_index,
        "mutation_index": mutation_index,
        "mutation_ops": list(mutation_ops or []),
        "steps": sequence_steps,
    }
    sequence_id = sequence_definition.get("sequence_id")
    if isinstance(sequence_id, str) and sequence_id:
        sequence_case["sequence_id"] = sequence_id
    transition = sequence_definition.get("transition")
    if isinstance(transition, dict) and transition:
        sequence_case["transition"] = dict(transition)
    return sequence_case


def _build_seed_view(protocol: Any, seed: Message) -> dict[str, Any] | None:
    tx_msg = protocol.build_tx(seed, seed.data)
    parsed, _ = safe_parse(protocol, tx_msg)
    return build_analysis_view(parsed)


def _match_preconditions(
    *,
    protocol: Any,
    seed: Message,
    target_group: str,
    template: dict[str, Any],
    selection_index: int = 0,
) -> dict[str, Any] | None:
    candidates = template.get("preconditions")
    if not isinstance(candidates, list):
        return None

    ranked = sorted(
        (
            candidate
            for candidate in candidates
            if isinstance(candidate, dict) and str(candidate.get("target_group") or "") == target_group
        ),
        key=lambda item: (
            -_target_group_priority_score(template, target_group),
            -int(item.get("count", 0)),
            -len(item.get("history", [])),
        ),
    )
    if not ranked:
        return None

    ordered_candidates = _rotate_candidates(ranked, selection_index)
    for candidate in ordered_candidates:
        history_steps = _compile_steps(
            protocol=protocol,
            seed=seed,
            steps=candidate.get("history_steps"),
        )
        target_steps = _compile_steps(
            protocol=protocol,
            seed=seed,
            steps=[candidate.get("target_step")],
        )
        if history_steps and target_steps:
            return {
                "source": "preconditions",
                "target_group": target_group,
                "selected_count": int(candidate.get("count", 0)),
                "history": list(candidate.get("history", [])),
                "steps": [*history_steps, target_steps[0]],
                "target_index": len(history_steps),
            }
    return None


def _match_sequence_template(
    *,
    protocol: Any,
    seed: Message,
    target_group: str,
    template: dict[str, Any],
    selection_index: int = 0,
) -> dict[str, Any] | None:
    candidates = template.get("sequence_templates")
    if not isinstance(candidates, list):
        return None

    ranked = sorted(
        (candidate for candidate in candidates if isinstance(candidate, dict)),
        key=lambda item: (
            -_sequence_template_priority_score(item, template, target_group),
            -int(item.get("count", 0)),
            -int(item.get("length", 0)),
        ),
    )
    if not ranked:
        return None

    ordered_candidates = _rotate_candidates(ranked, selection_index)
    for candidate in ordered_candidates:
        raw_steps = candidate.get("steps")
        if not isinstance(raw_steps, list):
            continue
        request_steps: list[dict[str, Any]] = []
        target_index: int | None = None
        for step in raw_steps:
            if not isinstance(step, dict):
                continue
            role = str(step.get("role") or "").strip().lower()
            if role and role != "request":
                continue
            request_steps.append(step)
            group_key = str(step.get("group_key") or "")
            if group_key == target_group:
                target_index = len(request_steps) - 1
                break
        if target_index is None or target_index <= 0:
            continue
        steps = _compile_steps(
            protocol=protocol,
            seed=seed,
            steps=request_steps,
        )
        if steps and len(steps) > target_index:
            return {
                "source": "sequence_template",
                "target_group": target_group,
                "selected_count": int(candidate.get("count", 0)),
                "sequence_id": candidate.get("id"),
                "history": [step.get("group_key") for step in request_steps[:target_index] if isinstance(step, dict)],
                "steps": steps,
                "target_index": target_index,
            }
    return None


def _match_transition_hint(
    *,
    protocol: Any,
    seed: Message,
    target_group: str,
    template: dict[str, Any],
    selection_index: int = 0,
) -> dict[str, Any] | None:
    candidates = template.get("transition_hints")
    if not isinstance(candidates, list):
        return None

    ranked = sorted(
        (
            candidate
            for candidate in candidates
            if isinstance(candidate, dict) and _transition_step_group(candidate, "to_step") == target_group
        ),
        key=lambda item: (
            -_transition_hint_priority_score(item, template, target_group),
            -int(item.get("count", 0)),
        ),
    )
    if not ranked:
        return None

    ordered_candidates = _rotate_candidates(ranked, selection_index)
    for candidate in ordered_candidates:
        direct_steps = _compile_steps(
            protocol=protocol,
            seed=seed,
            steps=[candidate.get("from_step"), candidate.get("to_step")],
        )
        if len(direct_steps) != 2:
            continue
        source_group = str(candidate.get("from") or "").strip()
        steps = direct_steps
        if source_group:
            source_preconditions = _match_preconditions(
                protocol=protocol,
                seed=seed,
                target_group=source_group,
                template=template,
                selection_index=selection_index,
            )
            if isinstance(source_preconditions, dict):
                source_steps = source_preconditions.get("steps")
                if isinstance(source_steps, list) and source_steps:
                    last_step = source_steps[-1]
                    if isinstance(last_step, dict) and str(last_step.get("group_key") or "") == source_group:
                        steps = [*source_steps, direct_steps[-1]]
        target_index = len(steps) - 1
        return {
            "source": "transition_hint",
            "target_group": target_group,
            "selected_count": int(candidate.get("count", 0)),
            "history": [
                str(step.get("group_key") or "unknown")
                for step in steps[:target_index]
                if isinstance(step, dict)
            ],
            "steps": steps,
            "target_index": target_index,
            "transition": _build_transition_metadata(candidate),
        }
    return None


def _compile_steps(
    *,
    protocol: Any,
    seed: Message,
    steps: Any,
) -> list[dict[str, Any]]:
    if not isinstance(steps, list):
        return []

    compiled: list[dict[str, Any]] = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        role = str(step.get("role") or "").strip().lower()
        if role and role != "request":
            continue
        sample_hex = step.get("sample_hex")
        if not isinstance(sample_hex, str) or not sample_hex.strip():
            continue
        raw = bytes.fromhex(sample_hex)
        payload = _extract_mutation_payload(protocol, raw)
        if payload is None:
            continue
        compiled.append(
            {
                "index": index,
                "group_key": str(step.get("group_key") or "unknown"),
                "sample_hex": raw.hex(),
                "payload_hex": payload.hex(),
                "seed_meta_overrides": _seed_meta_overrides(step.get("observation")),
            }
        )
    return compiled


def _extract_mutation_payload(protocol: Any, raw: bytes) -> bytes | None:
    raw_msg = Message(data=raw, meta={})
    parsed, _ = safe_parse(protocol, raw_msg)
    extracted = payload_hex(raw_msg, parsed)
    if extracted:
        return bytes.fromhex(extracted)
    return raw


def _seed_meta_overrides(observation: Any) -> dict[str, Any]:
    if not isinstance(observation, dict):
        return {}

    protocol = str(observation.get("protocol") or "").strip().lower()
    if protocol == "can":
        overrides: dict[str, Any] = {}
        can_id = observation.get("can_id")
        if can_id is not None:
            overrides["can_id"] = int(can_id)
            overrides["is_extended"] = int(can_id) > 0x7FF
        is_fd = observation.get("is_fd")
        if is_fd is not None:
            overrides["is_fd"] = bool(is_fd)
        return overrides

    if protocol == "someip":
        someip: dict[str, Any] = {}
        for key in ("service_id", "method_id", "client_id", "session_id", "interface_version", "protocol_version"):
            value = observation.get(key)
            if value is not None:
                someip[key] = int(value)
        message_kind = str(observation.get("message_kind") or "").strip().lower()
        if message_kind == "request":
            someip["message_type"] = 0x00
        elif message_kind == "request_no_return":
            someip["message_type"] = 0x01
        elif message_kind == "notification":
            someip["message_type"] = 0x02
        if someip:
            return {"someip": someip}

    if protocol == "doip":
        doip: dict[str, Any] = {}
        payload_type = observation.get("payload_type")
        if payload_type is not None:
            doip["payload_type"] = int(payload_type)
        if doip:
            return {"doip": doip}
    return {}


def _sequence_template_priority_score(
    candidate: dict[str, Any],
    template: dict[str, Any],
    target_group: str,
) -> float:
    score = 0.0
    group_keys = candidate.get("group_keys")
    if isinstance(group_keys, list):
        if target_group in {str(item) for item in group_keys}:
            score += _target_group_priority_score(template, target_group)
        score += len(group_keys) * 0.1
    score += float(candidate.get("count", 0))
    return score


def _transition_hint_priority_score(
    candidate: dict[str, Any],
    template: dict[str, Any],
    target_group: str,
) -> float:
    score = _target_group_priority_score(template, target_group)
    score += float(candidate.get("count", 0))
    if _transition_step_group(candidate, "to_step") == target_group:
        score += 1.0
    return score


def _rotate_candidates(candidates: list[dict[str, Any]], selection_index: int) -> list[dict[str, Any]]:
    if len(candidates) <= 1:
        return list(candidates)
    index = max(0, int(selection_index)) % len(candidates)
    if index == 0:
        return list(candidates)
    return [*candidates[index:], *candidates[:index]]


def _target_group_priority_score(template: dict[str, Any], target_group: str | None) -> float:
    if not isinstance(target_group, str) or not target_group:
        return 0.0

    score = 0.0

    for feature in template.get("response_features", []):
        if not isinstance(feature, dict):
            continue
        if str(feature.get("request_key") or "") == target_group:
            score += float(feature.get("count", 0)) * 4.0
            response_types = feature.get("response_types")
            if isinstance(response_types, dict):
                score += sum(float(value) for value in response_types.values() if isinstance(value, (int, float))) * 0.2

    for rule in template.get("response_rules", []):
        if not isinstance(rule, dict):
            continue
        if str(rule.get("request_key") or "") == target_group:
            score += float(rule.get("count", 0) or 1.0) * 2.0

    for precondition in template.get("preconditions", []):
        if not isinstance(precondition, dict):
            continue
        if str(precondition.get("target_group") or "") == target_group:
            score += float(precondition.get("count", 0)) * 3.0

    for sequence_template in template.get("sequence_templates", []):
        if not isinstance(sequence_template, dict):
            continue
        group_keys = sequence_template.get("group_keys")
        if isinstance(group_keys, list) and target_group in {str(item) for item in group_keys}:
            score += float(sequence_template.get("count", 0)) * 2.5

    for hint in template.get("transition_hints", []):
        if not isinstance(hint, dict):
            continue
        if _transition_step_group(hint, "to_step") == target_group:
            score += float(hint.get("count", 0)) * 1.5
        if _transition_step_group(hint, "from_step") == target_group:
            score += float(hint.get("count", 0)) * 0.5

    return score


def _transition_step_group(candidate: dict[str, Any], key: str) -> str:
    step = candidate.get(key)
    if not isinstance(step, dict):
        return ""
    return str(step.get("group_key") or "").strip()


def _build_transition_metadata(candidate: dict[str, Any]) -> dict[str, Any]:
    source_group = _transition_step_group(candidate, "from_step")
    target_group = _transition_step_group(candidate, "to_step")
    transition = {
        "from": source_group or str(candidate.get("from") or "unknown"),
        "to": target_group or str(candidate.get("to") or "unknown"),
        "count": int(candidate.get("count", 0)),
    }
    if source_group:
        transition["state_from"] = str(candidate.get("from") or "")
    if target_group:
        transition["state_to"] = str(candidate.get("to") or "")
    for key in ("avg_gap_s", "min_gap_s", "max_gap_s"):
        value = candidate.get(key)
        if isinstance(value, (int, float)):
            transition[key] = float(value)
    return transition
