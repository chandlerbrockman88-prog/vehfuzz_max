from __future__ import annotations

import asyncio
import time
from typing import Any, Callable

from vehfuzz.analysis.metrics import MetricsCollector
from vehfuzz.config.models import TestCase
from vehfuzz.core.blackbox_runtime import (
    build_observation,
    build_transition_event_metadata,
    build_trace_metadata,
    build_testcase_metadata,
    evaluate_transition_observation,
    supports_transition_observation,
)
from vehfuzz.core.executor import CaseExecutor
from vehfuzz.core.mutators import (
    default_protocol_mutator,
    is_protocol_aware_mutator_type,
    mutate_bytes,
)
from vehfuzz.core.sequence_plan import (
    build_template_execution_plan,
    build_template_sequence_case,
    prioritize_runtime_seeds,
    supports_template_sequences,
)
from vehfuzz.core.mutators.template import summarize_template_dict
from vehfuzz.core.plugins import Message
from vehfuzz.core.scheduler import ScheduleMode, TestCase as ScheduledTestCase, create_scheduler, create_test_case
from vehfuzz.output.artifacts import ArtifactPaths, EventLogger
from vehfuzz.output.monitor import RealtimeMonitor
from vehfuzz.core.strategy_runtime import (
    event_base,
    record_error_runtime,
    record_rx_runtime,
    record_timeout_runtime,
    record_tx_runtime,
)
from vehfuzz.utils.replay import SessionRecorder


def _effective_mutators(
    mutators_cfg: list[Any],
    *,
    protocol_type: str,
    protocol_template: dict[str, Any] | None,
) -> list[Any]:
    generic_mutators: list[Any] = []
    protocol_mutators: list[Any] = []
    template_mutators: list[Any] = []

    for item in mutators_cfg:
        if not isinstance(item, dict):
            generic_mutators.append(item)
            continue
        mutator_type = str(item.get("type", "")).strip().lower()
        if mutator_type == "template":
            template_mutators.append(item)
        elif mutator_type == "auto" or is_protocol_aware_mutator_type(mutator_type):
            protocol_mutators.append(item)
        else:
            generic_mutators.append(item)

    if not protocol_mutators:
        default_mutator = default_protocol_mutator(protocol_type)
        if default_mutator is not None:
            protocol_mutators.append(default_mutator)

    effective = [*generic_mutators, *protocol_mutators, *template_mutators]
    if isinstance(protocol_template, dict) and protocol_template and not template_mutators:
        effective.append({"type": "template"})
    return effective


def _completed_latency_ms(test_case: ScheduledTestCase) -> float:
    if test_case.start_time is None or test_case.end_time is None:
        return 0.0
    return max(0.0, (test_case.end_time - test_case.start_time) * 1000.0)


def run_basic_strategy(
    *,
    run_id: str,
    campaign_name: str,
    protocol_type: str,
    protocol: Any,
    adapter_pool: Any,
    oracle: Any,
    paths: ArtifactPaths,
    cases: int,
    seeds: list[Message],
    mutators_cfg: list[Any],
    rng: Any,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    monitor_node_id: str,
    recorder: SessionRecorder,
    schedule_mode: ScheduleMode,
    max_parallel: int,
    default_timeout_s: float,
    rx_timeout_s: float,
    require_rx: bool,
    interval_s: float,
    stability_policy: Any,
    protocol_template: dict[str, Any] | None,
    testcase_builder: Callable[..., TestCase],
    case_offset: int = 0,
) -> tuple[int, int, int, list[TestCase]]:
    events = EventLogger(paths.events_path)
    tx = rx = errors = 0
    testcase_records: list[TestCase] = []
    template_summary = summarize_template_dict(protocol_template)
    ordered_seeds = prioritize_runtime_seeds(
        protocol=protocol,
        protocol_type=protocol_type,
        seeds=seeds,
        template=protocol_template,
    )
    effective_mutators = _effective_mutators(
        mutators_cfg,
        protocol_type=protocol_type,
        protocol_template=protocol_template,
    )

    effective_parallel = 1
    if schedule_mode == ScheduleMode.PARALLEL:
        effective_parallel = max(1, min(int(max_parallel), adapter_pool.size))
    else:
        effective_parallel = max(1, int(max_parallel))
    sequence_case_count = 0
    sequence_plan_count = 0

    executor = CaseExecutor(
        protocol=protocol,
        adapter_pool=adapter_pool,
        rx_timeout_s=rx_timeout_s,
        require_rx=require_rx,
        stability_policy=stability_policy,
    )
    scheduler = create_scheduler(
        {
            "mode": schedule_mode.value,
            "max_parallel": effective_parallel,
            "default_timeout_s": max(0.1, float(default_timeout_s)),
        }
    )
    scheduler.set_executor(executor)

    created_cases: list[tuple[ScheduledTestCase, Message, bytes]] = []
    for local_case_index in range(cases):
        case_id = case_offset + local_case_index
        seed = ordered_seeds[case_id % len(ordered_seeds)]
        sequence_case = build_template_sequence_case(
            protocol=protocol,
            protocol_type=protocol_type,
            seed=seed,
            template=protocol_template,
            mutators=effective_mutators,
            rng=rng,
            case_index=case_id,
        )
        sequence_plan = None
        if sequence_case:
            sequence_case_count += 1
            target_index = int(sequence_case.get("target_index", 0))
            sequence_steps = sequence_case.get("steps")
            if not isinstance(sequence_steps, list) or target_index < 0 or target_index >= len(sequence_steps):
                raise ValueError("invalid sequence_case target index")
            mutation_bytes = bytes.fromhex(str(sequence_steps[target_index].get("mutation_hex") or ""))
            mutation_ops = list(sequence_case.get("mutation_ops", []))
        else:
            mutation = mutate_bytes(
                seed.data,
                effective_mutators,
                rng,
                protocol=protocol_type,
                meta={
                    **(dict(seed.meta) if isinstance(seed.meta, dict) else {}),
                    **({"protocol_template": protocol_template} if protocol_template else {}),
                },
            )
            mutation_bytes = mutation.mutated
            mutation_ops = mutation.ops
            sequence_plan = build_template_execution_plan(
                protocol=protocol,
                protocol_type=protocol_type,
                seed=seed,
                template=protocol_template,
                selection_index=case_id,
            )
            if sequence_plan:
                sequence_plan_count += 1
        test_case = create_test_case(
            test_id=str(case_id),
            name=f"case-{case_id}",
            data=mutation_bytes,
            priority="medium",
            timeout_s=max(0.1, float(default_timeout_s)),
            max_retries=0,
            metadata={
                "case_id": case_id,
                "seed": seed,
                "mutation": mutation_bytes,
                "mutation_ops": mutation_ops,
                "sequence_case": sequence_case,
                "sequence_plan": sequence_plan,
            },
        )
        created_cases.append((test_case, seed, mutation_bytes))
        scheduler.add_test(test_case)

    execution_unit = "single_message"
    if sequence_case_count and sequence_plan_count:
        execution_unit = "mixed_sequence_modes"
    elif sequence_case_count:
        execution_unit = "message_sequence"
    elif sequence_plan_count:
        execution_unit = "message_with_preconditions"

    metrics.set_custom_metric(
        "strategy_profile",
        {
            "execution_unit": execution_unit,
            "template_enabled": bool(template_summary),
            "template_mode": "field_mutation" if template_summary else "none",
            "template_sequence_supported": supports_template_sequences(protocol_type),
            "transition_observation_supported": supports_transition_observation(protocol_type),
            "planned_sequence_cases": sequence_case_count,
            "planned_precondition_cases": sequence_plan_count,
            "sequence_templates_present": int(template_summary.get("sequence_template_count", 0)) if template_summary else 0,
            "preconditions_present": int(template_summary.get("precondition_count", 0)) if template_summary else 0,
            "transition_hints_present": int(template_summary.get("transition_hint_count", 0)) if template_summary else 0,
            "response_features_present": int(template_summary.get("response_feature_count", 0)) if template_summary else 0,
            "schedule_mode": schedule_mode.value,
            "max_parallel": effective_parallel,
        },
    )

    try:
        asyncio.run(scheduler.run())

        completed_by_case: dict[int, ScheduledTestCase] = {}
        for completed in getattr(scheduler, "_completed", []):
            if isinstance(completed, ScheduledTestCase):
                cid = int(completed.metadata.get("case_id", completed.test_id))
                completed_by_case[cid] = completed

        for test_case, seed, mutation_bytes in created_cases:
            cid = int(test_case.metadata.get("case_id", test_case.test_id))
            completed = completed_by_case.get(cid)
            if completed is None:
                continue

            result = completed.result if isinstance(completed.result, dict) else {}
            tx_msg = result.get("tx_msg")
            if not isinstance(tx_msg, Message):
                tx_msg = protocol.build_tx(seed, mutation_bytes)

            parsed_tx = result.get("tx_parsed") if isinstance(result.get("tx_parsed"), dict) else None
            tx_observation = build_observation(parsed_tx)
            parsed_tx_err = str(result.get("tx_parse_error")) if result.get("tx_parse_error") is not None else None
            tx_payload_hex = str(result.get("tx_payload_hex")) if result.get("tx_payload_hex") is not None else None
            sequence_plan = result.get("sequence_plan") if isinstance(result.get("sequence_plan"), dict) else None
            precondition_trace = result.get("precondition_trace") if isinstance(result.get("precondition_trace"), list) else []
            sequence_case = result.get("sequence_case") if isinstance(result.get("sequence_case"), dict) else None
            sequence_trace = result.get("sequence_trace") if isinstance(result.get("sequence_trace"), list) else []
            transition_event_meta = build_transition_event_metadata(
                sequence_case=sequence_case,
                sequence_plan=sequence_plan,
            )
            transition_observation = evaluate_transition_observation(
                sequence_case=sequence_case,
                sequence_plan=sequence_plan,
                precondition_trace=precondition_trace,
                sequence_trace=sequence_trace,
                tx_observation=tx_observation,
                rx_observation=build_observation(result.get("rx_parsed")) if isinstance(result.get("rx_parsed"), dict) else None,
                error_stage=str(result.get("error_stage")) if result.get("error_stage") is not None else None,
                required_rx_timeout=bool(result.get("required_rx_timeout", False)),
            )

            if precondition_trace:
                for step in precondition_trace:
                    if not isinstance(step, dict):
                        continue
                    step_evt = event_base(
                        run_id=run_id,
                        campaign_name=campaign_name,
                        case_id=cid,
                        protocol_type=protocol_type,
                        extra={
                            "sequence_stage": "precondition",
                            "sequence_index": int(step.get("step_index", 0)),
                            "sequence_group": str(step.get("group_key") or "unknown"),
                            **transition_event_meta,
                        },
                    )
                    step_tx = step.get("tx_msg")
                    if isinstance(step_tx, Message):
                        step_tx_parsed = step.get("tx_parsed") if isinstance(step.get("tx_parsed"), dict) else None
                        step_tx_observation = build_observation(step_tx_parsed)
                        step_tx_parse_error = str(step.get("tx_parse_error")) if step.get("tx_parse_error") is not None else None
                        record_tx_runtime(
                            recorder=recorder,
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            event_base=step_evt,
                            case_id=cid,
                            tx_msg=step_tx,
                            parsed=step_tx_parsed,
                            observation=step_tx_observation,
                            parse_error=step_tx_parse_error,
                            payload_hex=str(step.get("tx_payload_hex")) if step.get("tx_payload_hex") is not None else None,
                        )
                        tx += 1
                        oracle.on_tx(case_id=cid, msg=step_tx)

                    step_response = step.get("response")
                    if isinstance(step_response, Message):
                        step_rx_parsed = step.get("rx_parsed") if isinstance(step.get("rx_parsed"), dict) else None
                        step_rx_observation = build_observation(step_rx_parsed)
                        step_rx_parse_error = str(step.get("rx_parse_error")) if step.get("rx_parse_error") is not None else None
                        record_rx_runtime(
                            recorder=recorder,
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            event_base=step_evt,
                            case_id=cid,
                            response=step_response,
                            parsed=step_rx_parsed,
                            observation=step_rx_observation,
                            parse_error=step_rx_parse_error,
                            payload_hex=str(step.get("rx_payload_hex")) if step.get("rx_payload_hex") is not None else None,
                        )
                        rx += 1
                        oracle.on_rx(case_id=cid, msg=step_response)

            if sequence_trace:
                for step in sequence_trace:
                    if not isinstance(step, dict):
                        continue
                    step_evt = event_base(
                        run_id=run_id,
                        campaign_name=campaign_name,
                        case_id=cid,
                        protocol_type=protocol_type,
                        extra={
                            "sequence_stage": "sequence",
                            "sequence_index": int(step.get("step_index", 0)),
                            "sequence_group": str(step.get("group_key") or "unknown"),
                            "sequence_mutated": bool(step.get("mutated", False)),
                            "sequence_target": bool(step.get("target_step", False)),
                            **transition_event_meta,
                        },
                    )
                    step_tx = step.get("tx_msg")
                    if isinstance(step_tx, Message):
                        step_tx_parsed = step.get("tx_parsed") if isinstance(step.get("tx_parsed"), dict) else None
                        step_tx_observation = build_observation(step_tx_parsed)
                        step_tx_parse_error = str(step.get("tx_parse_error")) if step.get("tx_parse_error") is not None else None
                        mutation_event = None
                        if bool(step.get("mutated", False)):
                            mutation_event = {
                                "seed_len": len(bytes.fromhex(str(step.get("payload_hex") or ""))),
                                "mutated_len": len(bytes.fromhex(str(step.get("mutation_hex") or ""))),
                                "seed_hex": str(step.get("payload_hex") or ""),
                                "mutated_hex": str(step.get("mutation_hex") or ""),
                                "ops": list(test_case.metadata.get("mutation_ops", [])),
                                "tx_len": len(step_tx.data),
                                "tx_hex": step_tx.data.hex(),
                                "tx_meta": step_tx.meta,
                                "tx_parsed": step_tx_parsed,
                                "tx_parse_error": step_tx_parse_error,
                                "tx_payload_hex": str(step.get("tx_payload_hex") or ""),
                                "sequence_case": sequence_case,
                                **transition_event_meta,
                            }
                        record_tx_runtime(
                            recorder=recorder,
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            event_base=step_evt,
                            case_id=cid,
                            tx_msg=step_tx,
                            parsed=step_tx_parsed,
                            observation=step_tx_observation,
                            parse_error=step_tx_parse_error,
                            payload_hex=str(step.get("tx_payload_hex")) if step.get("tx_payload_hex") is not None else None,
                            mutation_event=mutation_event,
                        )
                        tx += 1
                        oracle.on_tx(case_id=cid, msg=step_tx)

                    step_response = step.get("response")
                    if isinstance(step_response, Message):
                        step_rx_parsed = step.get("rx_parsed") if isinstance(step.get("rx_parsed"), dict) else None
                        step_rx_observation = build_observation(step_rx_parsed)
                        step_rx_parse_error = str(step.get("rx_parse_error")) if step.get("rx_parse_error") is not None else None
                        record_rx_runtime(
                            recorder=recorder,
                            metrics=metrics,
                            monitor=monitor,
                            events=events,
                            node_id=monitor_node_id,
                            event_base=step_evt,
                            case_id=cid,
                            response=step_response,
                            parsed=step_rx_parsed,
                            observation=step_rx_observation,
                            parse_error=step_rx_parse_error,
                            payload_hex=str(step.get("rx_payload_hex")) if step.get("rx_payload_hex") is not None else None,
                        )
                        rx += 1
                        oracle.on_rx(case_id=cid, msg=step_response)
            else:
                evt_base = event_base(run_id=run_id, campaign_name=campaign_name, case_id=cid, protocol_type=protocol_type)
                if transition_event_meta:
                    evt_base.update(transition_event_meta)
                record_tx_runtime(
                    recorder=recorder,
                    metrics=metrics,
                    monitor=monitor,
                    events=events,
                    node_id=monitor_node_id,
                    event_base=evt_base,
                    case_id=cid,
                    tx_msg=tx_msg,
                    parsed=parsed_tx,
                    observation=tx_observation,
                    parse_error=parsed_tx_err,
                    payload_hex=tx_payload_hex,
                    mutation_event={
                        "seed_len": len(seed.data),
                        "mutated_len": len(mutation_bytes),
                        "seed_hex": seed.data.hex(),
                        "mutated_hex": mutation_bytes.hex(),
                        "ops": test_case.metadata.get("mutation_ops", []),
                        "tx_len": len(tx_msg.data),
                        "tx_hex": tx_msg.data.hex(),
                        "tx_meta": tx_msg.meta,
                        "tx_parsed": parsed_tx,
                        "tx_parse_error": parsed_tx_err,
                        "tx_payload_hex": tx_payload_hex,
                        **transition_event_meta,
                    },
                )
                tx += 1
                oracle.on_tx(case_id=cid, msg=tx_msg)

            error_stage = str(result.get("error_stage")) if result.get("error_stage") is not None else None
            error_message = str(result.get("error_message")) if result.get("error_message") is not None else None
            timed_out = bool(result.get("required_rx_timeout", False))
            evt_base = event_base(run_id=run_id, campaign_name=campaign_name, case_id=cid, protocol_type=protocol_type)
            if transition_event_meta:
                evt_base.update(transition_event_meta)
            if sequence_trace:
                last_step = sequence_trace[-1] if sequence_trace else {}
                evt_base = event_base(
                    run_id=run_id,
                    campaign_name=campaign_name,
                    case_id=cid,
                    protocol_type=protocol_type,
                    extra={
                        "sequence_stage": "sequence",
                        "sequence_index": int(last_step.get("step_index", 0)),
                        "sequence_group": str(last_step.get("group_key") or "unknown"),
                        **transition_event_meta,
                    },
                )

            if error_stage:
                errors += 1
                oracle.on_error(case_id=cid, error=error_message or error_stage)
                record_error_runtime(
                    metrics=metrics,
                    monitor=monitor,
                    events=events,
                    node_id=monitor_node_id,
                    event_base=evt_base,
                    error_stage=error_stage,
                    error_message=error_message,
                )
                testcase_records.append(
                    testcase_builder(
                        case_id=cid,
                        protocol_type=protocol_type,
                        request_data=tx_msg.data,
                        response_data=None,
                        timestamp=completed.start_time,
                        response_time_ms=_completed_latency_ms(completed),
                        error_stage=error_stage,
                        error_message=error_message,
                        metadata=build_testcase_metadata(
                            base={
                                "mutation_ops": list(test_case.metadata.get("mutation_ops", [])),
                                "sequence_plan": sequence_plan,
                                "precondition_trace": build_trace_metadata(precondition_trace),
                                "sequence_case": sequence_case,
                                "sequence_trace": build_trace_metadata(sequence_trace),
                                "transition_observation": transition_observation,
                            },
                            tx_observation=tx_observation,
                        ),
                    )
                )
                continue

            response = result.get("response")
            parsed_rx = result.get("rx_parsed") if isinstance(result.get("rx_parsed"), dict) else None
            rx_observation = build_observation(parsed_rx)
            parsed_rx_err = str(result.get("rx_parse_error")) if result.get("rx_parse_error") is not None else None
            rx_payload_hex = str(result.get("rx_payload_hex")) if result.get("rx_payload_hex") is not None else None

            if isinstance(response, Message):
                if not sequence_trace:
                    rx += 1
                    oracle.on_rx(case_id=cid, msg=response)
                    record_rx_runtime(
                        recorder=recorder,
                        metrics=metrics,
                        monitor=monitor,
                        events=events,
                        node_id=monitor_node_id,
                        event_base=evt_base,
                        case_id=cid,
                        response=response,
                        parsed=parsed_rx,
                        observation=rx_observation,
                        parse_error=parsed_rx_err,
                        payload_hex=rx_payload_hex,
                    )
            elif timed_out:
                oracle.on_error(case_id=cid, error="rx_timeout")
                record_timeout_runtime(
                    metrics=metrics,
                    monitor=monitor,
                    events=events,
                    node_id=monitor_node_id,
                    event_base=evt_base,
                    rx_timeout_s=rx_timeout_s,
                )
            else:
                metrics.record_execution(success=True)
                metrics.heartbeat()

            testcase_records.append(
                testcase_builder(
                    case_id=cid,
                    protocol_type=protocol_type,
                    request_data=tx_msg.data,
                    response_data=response.data if isinstance(response, Message) else None,
                    timestamp=completed.start_time,
                    response_time_ms=_completed_latency_ms(completed),
                    error_stage="rx_timeout" if timed_out and not isinstance(response, Message) else None,
                    error_message="rx_timeout" if timed_out and not isinstance(response, Message) else None,
                    metadata=build_testcase_metadata(
                        base={
                            "mutation_ops": list(test_case.metadata.get("mutation_ops", [])),
                            "sequence_plan": sequence_plan,
                            "precondition_trace": build_trace_metadata(precondition_trace),
                            "sequence_case": sequence_case,
                            "sequence_trace": build_trace_metadata(sequence_trace),
                            "transition_observation": transition_observation,
                        },
                        tx_observation=tx_observation,
                        response=response if isinstance(response, Message) else None,
                        rx_observation=rx_observation,
                    ),
                )
            )
            if interval_s > 0:
                time.sleep(interval_s)
    finally:
        events.close()

    return tx, rx, errors, testcase_records
