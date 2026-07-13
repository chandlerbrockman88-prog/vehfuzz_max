from __future__ import annotations

import json
from typing import Any

from vehfuzz.config.models import TestCase
from vehfuzz.core.plugins import Message


def update_runtime_seed_pool(
    current_seeds: list[Message],
    testcases: list[TestCase],
    *,
    max_pool_size: int,
    max_new_seeds: int,
) -> tuple[list[Message], dict[str, Any]]:
    pool = list(current_seeds)
    if max_pool_size <= 0 or max_new_seeds <= 0 or not testcases:
        return pool, {
            "candidate_cases": 0,
            "selected_cases": 0,
            "added_seeds": 0,
            "pool_size": len(pool),
        }

    ranked = sorted(
        (
            (score_runtime_seed_case(testcase), index, testcase)
            for index, testcase in enumerate(testcases)
            if testcase.request_data
        ),
        key=lambda item: (-item[0], item[1]),
    )

    seen = {_message_key(seed) for seed in pool}
    additions: list[Message] = []
    for score, _, testcase in ranked:
        if score <= 0:
            continue
        if len(additions) >= max_new_seeds:
            break
        candidate = _runtime_seed_from_testcase(testcase)
        key = _message_key(candidate)
        if key in seen:
            continue
        seen.add(key)
        additions.append(candidate)

    if additions:
        pool = additions + pool

    if len(pool) > max_pool_size:
        pool = pool[:max_pool_size]

    return pool, {
        "candidate_cases": len(ranked),
        "selected_cases": len(additions),
        "added_seeds": len(additions),
        "pool_size": len(pool),
    }


def score_runtime_seed_case(testcase: TestCase) -> float:
    score = 0.0
    if testcase.anomaly_detected:
        score += 100.0

    if testcase.response_type in {"positive", "negative"}:
        score += 40.0
    elif testcase.response_type == "timeout":
        score += 5.0

    if testcase.response_data:
        score += min(len(testcase.response_data), 32) * 0.5

    metadata = testcase.metadata if isinstance(testcase.metadata, dict) else {}
    if isinstance(metadata.get("sequence_trace"), list) and metadata["sequence_trace"]:
        score += 20.0
    if isinstance(metadata.get("precondition_trace"), list) and metadata["precondition_trace"]:
        score += 10.0

    tx_observation = metadata.get("tx_observation")
    if isinstance(tx_observation, dict):
        if tx_observation.get("flow_key"):
            score += 8.0
        if tx_observation.get("message_kind"):
            score += 4.0

    mutation_ops = metadata.get("mutation_ops")
    if isinstance(mutation_ops, list):
        priority_groups: set[str] = set()
        for op in mutation_ops:
            if not isinstance(op, dict):
                continue
            touched = op.get("touched_priority_groups")
            if not isinstance(touched, list):
                continue
            for item in touched:
                if isinstance(item, str) and item:
                    priority_groups.add(item)
        score += len(priority_groups) * 12.0

    return score


def _runtime_seed_from_testcase(testcase: TestCase) -> Message:
    metadata = testcase.metadata if isinstance(testcase.metadata, dict) else {}
    tx_meta = metadata.get("tx_meta")
    meta = dict(tx_meta) if isinstance(tx_meta, dict) else {}
    return Message(data=bytes(testcase.request_data), meta=meta)


def _message_key(message: Message) -> str:
    return json.dumps(
        {
            "data": message.data.hex(),
            "meta": message.meta,
        },
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )
