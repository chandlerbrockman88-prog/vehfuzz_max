from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from vehfuzz.config.models import Evidence, EvidenceSeverity, Finding, FindingSeverity, TestCase
from vehfuzz.core.blackbox_runtime import count_matched_transitions, extract_transition_target, format_transition_target
from vehfuzz.output.artifacts import ArtifactPaths
from vehfuzz.utils.replay import RecordedSession, build_case_replay_bundle


def build_blackbox_testcases(
    *,
    events_path: Path,
    testcase_builder: Callable[..., TestCase],
) -> list[TestCase]:
    per_case: dict[str, dict[str, Any]] = {}
    if not events_path.exists():
        return []
    for line in events_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        case_id = str(event.get("case_id", ""))
        if not case_id:
            continue
        item = per_case.setdefault(case_id, {"case_id": case_id})
        event_name = str(event.get("event") or "")
        if event_name == "mutation":
            item["timestamp"] = event.get("ts")
            item["request_data"] = bytes.fromhex(str(event.get("tx_hex") or ""))
            item["request_protocol"] = str(event.get("protocol") or "raw")
        elif event_name == "tx":
            item["tx_ts"] = event.get("ts")
            if "request_data" not in item:
                item["request_data"] = bytes.fromhex(str(event.get("hex") or ""))
                item["request_protocol"] = str(event.get("protocol") or "raw")
        elif event_name == "rx":
            item["rx_ts"] = event.get("ts")
            item["response_data"] = bytes.fromhex(str(event.get("hex") or ""))
        elif event_name in {"error", "rx_timeout"}:
            item["error_stage"] = event_name if event_name == "rx_timeout" else str(event.get("stage") or "error")
            item["error_message"] = str(event.get("error") or "")

    testcases: list[TestCase] = []
    for case_id in sorted(per_case.keys(), key=lambda x: int(x) if x.isdigit() else x):
        item = per_case[case_id]
        request_data = item.get("request_data")
        if not isinstance(request_data, (bytes, bytearray)):
            request_data = b""
        response_data = item.get("response_data")
        if not isinstance(response_data, (bytes, bytearray)):
            response_data = None
        tx_ts = item.get("tx_ts")
        rx_ts = item.get("rx_ts")
        response_time_ms = 0.0
        if isinstance(tx_ts, str) and isinstance(rx_ts, str):
            try:
                response_time_ms = max(
                    0.0,
                    (datetime.fromisoformat(rx_ts) - datetime.fromisoformat(tx_ts)).total_seconds() * 1000.0,
                )
            except ValueError:
                response_time_ms = 0.0
        timestamp_value = item.get("timestamp") or tx_ts or rx_ts or datetime.now(timezone.utc).isoformat()
        timestamp = None
        if timestamp_value:
            try:
                timestamp = datetime.fromisoformat(str(timestamp_value)).timestamp()
            except ValueError:
                timestamp = None
        testcases.append(
            testcase_builder(
                case_id=case_id,
                protocol_type=str(item.get("request_protocol") or "raw"),
                request_data=bytes(request_data),
                response_data=bytes(response_data) if isinstance(response_data, (bytes, bytearray)) else None,
                timestamp=timestamp,
                response_time_ms=response_time_ms,
                error_stage=str(item.get("error_stage")) if item.get("error_stage") else None,
                error_message=str(item.get("error_message")) if item.get("error_message") else None,
                metadata={},
            )
        )
    return testcases


def build_blackbox_evidences(
    *,
    run_id: str,
    oracle_summary: dict[str, Any],
    target_model: Any,
    testcases: list[TestCase] | None = None,
    replay_session: str | None = None,
    oracle_records: list[dict[str, Any]] | None = None,
    case_replay_paths: dict[str, str] | None = None,
) -> list[Evidence]:
    if not isinstance(oracle_summary, dict):
        return []

    target_id = target_model.target_id if hasattr(target_model, "target_id") else None
    evidences: list[Evidence] = []
    oracle_type = str(oracle_summary.get("type") or "oracle")
    seen_ids: set[str] = set()

    for evidence_id, category, severity, case_id, description, sample in _iter_oracle_anomaly_entries(
        oracle_summary=oracle_summary,
        oracle_records=oracle_records,
        default_severity=EvidenceSeverity.MEDIUM.value,
    ):
        if evidence_id in seen_ids:
            continue
        seen_ids.add(evidence_id)
        evidences.append(
            Evidence(
                evidence_id=evidence_id,
                timestamp=datetime.now(timezone.utc).timestamp(),
                evidence_type=category,
                description=description,
                data=json.dumps(sample, ensure_ascii=False).encode("utf-8", errors="replace"),
                severity=severity,
                metadata={
                    "run_id": run_id,
                    "case_id": case_id,
                    "target_id": target_id,
                    "source": oracle_type,
                    "repro_artifact": case_replay_paths.get(case_id) if isinstance(case_replay_paths, dict) else None,
                },
            )
        )
    evidences.extend(
        _build_testcase_evidences(
            run_id=run_id,
            target_id=target_id,
            testcases=testcases or [],
            replay_session=replay_session,
            case_replay_paths=case_replay_paths,
        )
    )
    return evidences


def build_blackbox_findings(
    *,
    run_id: str,
    oracle_summary: dict[str, Any],
    target_model: Any,
    case_map: dict[str, TestCase],
    replay_session: str | None = None,
    oracle_records: list[dict[str, Any]] | None = None,
    case_replay_paths: dict[str, str] | None = None,
) -> list[Finding]:
    if not isinstance(oracle_summary, dict):
        return []

    target_id = target_model.target_id if hasattr(target_model, "target_id") else None
    findings: list[Finding] = []
    seen_ids: set[str] = set()

    for finding_id, category, severity, case_id, title, sample in _iter_oracle_anomaly_entries(
        oracle_summary=oracle_summary,
        oracle_records=oracle_records,
        default_severity=FindingSeverity.MEDIUM.value,
        prefer_finding_id=True,
    ):
        if finding_id in seen_ids:
            continue
        seen_ids.add(finding_id)
        case_obj = case_map.get(case_id)
        findings.append(
            Finding(
                finding_id=finding_id,
                severity=severity,
                title=title,
                description=title,
                trigger_case_id=case_id,
                trigger_request=case_obj.request_data if case_obj is not None else b"",
                trigger_response=case_obj.response_data if case_obj is not None else None,
                category=category,
                metadata={
                    "run_id": run_id,
                    "target_id": target_id,
                    "repro_artifact": case_replay_paths.get(case_id) if isinstance(case_replay_paths, dict) else None,
                    "details": dict(sample),
                },
            )
        )
    findings.extend(
        _build_testcase_findings(
            run_id=run_id,
            target_id=target_id,
            case_map=case_map,
            replay_session=replay_session,
            case_replay_paths=case_replay_paths,
        )
    )
    return findings


def _build_testcase_evidences(
    *,
    run_id: str,
    target_id: str | None,
    testcases: list[TestCase],
    replay_session: str | None,
    case_replay_paths: dict[str, str] | None = None,
) -> list[Evidence]:
    evidences: list[Evidence] = []
    for testcase in testcases:
        if not testcase.anomaly_detected:
            continue
        evidence_type, severity = _classify_testcase_issue(testcase)
        case_payload = _build_testcase_payload(testcase)
        context_meta = _build_testcase_context_metadata(testcase)
        evidences.append(
            Evidence(
                evidence_id=f"case_{testcase.case_id}_{evidence_type}",
                timestamp=float(testcase.timestamp),
                evidence_type=evidence_type,
                description=_build_testcase_description(testcase, evidence_type),
                data=json.dumps(case_payload, ensure_ascii=False).encode("utf-8", errors="replace"),
                severity=severity,
                metadata={
                    "run_id": run_id,
                    "case_id": testcase.case_id,
                    "target_id": target_id,
                    "source": "testcase",
                    "request_protocol": testcase.request_protocol,
                    "response_type": testcase.response_type,
                    "replay_session": replay_session,
                    "repro_artifact": case_replay_paths.get(testcase.case_id) if isinstance(case_replay_paths, dict) else None,
                    **context_meta,
                },
            )
        )
    return evidences


def _iter_oracle_anomaly_entries(
    *,
    oracle_summary: dict[str, Any],
    oracle_records: list[dict[str, Any]] | None,
    default_severity: str,
    prefer_finding_id: bool = False,
):
    def _entry_id(sample: dict[str, Any], fallback: str) -> str:
        if prefer_finding_id:
            return str(sample.get("anomaly_id") or sample.get("finding_id") or fallback)
        return str(sample.get("anomaly_id") or fallback)

    def _entry_description(sample: dict[str, Any], category: str) -> str:
        return str(sample.get("description") or sample.get("error") or category)

    if isinstance(oracle_records, list):
        for index, sample in enumerate(oracle_records, start=1):
            if not isinstance(sample, dict):
                continue
            category = str(sample.get("category") or sample.get("type") or "anomaly")
            yield (
                _entry_id(sample, f"oracle_{index:04d}"),
                category,
                str(sample.get("severity") or default_severity),
                str(sample.get("case_id", "unknown")),
                _entry_description(sample, category),
                dict(sample),
            )

    samples = oracle_summary.get("anomaly_samples")
    if isinstance(samples, list):
        for index, sample in enumerate(samples, start=1):
            if not isinstance(sample, dict):
                continue
            category = str(sample.get("category") or sample.get("type") or "anomaly")
            yield (
                _entry_id(sample, f"sample_{index:04d}"),
                category,
                str(sample.get("severity") or default_severity),
                str(sample.get("case_id", "unknown")),
                _entry_description(sample, category),
                dict(sample),
            )

    detail_groups = oracle_summary.get("anomaly_details")
    if isinstance(detail_groups, dict):
        for category, items in detail_groups.items():
            if not isinstance(items, list):
                continue
            category_name = str(category)
            for index, sample in enumerate(items, start=1):
                if not isinstance(sample, dict):
                    continue
                yield (
                    _entry_id(sample, f"{category_name}_{index:04d}"),
                    category_name,
                    str(sample.get("severity") or default_severity),
                    str(sample.get("case_id", "unknown")),
                    _entry_description(sample, category_name),
                    dict(sample),
                )


def _build_testcase_findings(
    *,
    run_id: str,
    target_id: str | None,
    case_map: dict[str, TestCase],
    replay_session: str | None,
    case_replay_paths: dict[str, str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for testcase in case_map.values():
        if not testcase.anomaly_detected:
            continue
        category, severity = _classify_testcase_issue(testcase)
        context_meta = _build_testcase_context_metadata(testcase)
        findings.append(
            Finding(
                finding_id=f"case_{testcase.case_id}_{category}",
                severity=severity,
                title=_build_testcase_description(testcase, category),
                description=_build_testcase_description(testcase, category),
                trigger_case_id=testcase.case_id,
                trigger_request=testcase.request_data,
                trigger_response=testcase.response_data,
                category=category,
                metadata={
                    "run_id": run_id,
                    "target_id": target_id,
                    "response_type": testcase.response_type,
                    "anomaly_type": testcase.anomaly_type,
                    "replay_session": replay_session,
                    "repro_artifact": case_replay_paths.get(testcase.case_id) if isinstance(case_replay_paths, dict) else None,
                    **context_meta,
                    "details": _build_testcase_payload(testcase),
                },
            )
        )
    return findings


def _classify_testcase_issue(testcase: TestCase) -> tuple[str, str]:
    anomaly_type = str(testcase.anomaly_type or "").strip().lower()
    response_type = str(testcase.response_type or "").strip().lower()
    metadata = testcase.metadata if isinstance(testcase.metadata, dict) else {}
    error_stage = str(metadata.get("error_stage") or anomaly_type).strip().lower()

    if anomaly_type == "timeout" or response_type == "timeout" or error_stage == "rx_timeout":
        return "timeout", EvidenceSeverity.MEDIUM.value
    if anomaly_type == "connection_failure" or any(token in error_stage for token in ("disconnect", "reset", "restart", "crash")):
        return "connection_failure", EvidenceSeverity.HIGH.value
    if anomaly_type == "parse_error":
        return "parse_error", EvidenceSeverity.MEDIUM.value
    if anomaly_type == "precondition_failure":
        return "precondition_failure", EvidenceSeverity.MEDIUM.value
    if anomaly_type == "sequence_failure":
        return "sequence_failure", EvidenceSeverity.MEDIUM.value
    return "runtime_error", EvidenceSeverity.HIGH.value


def _build_testcase_description(testcase: TestCase, category: str) -> str:
    details = testcase.metadata if isinstance(testcase.metadata, dict) else {}
    error_stage = str(details.get("error_stage") or testcase.anomaly_type or category)
    error_message = str(details.get("error_message") or "").strip()
    if error_message:
        return f"{category} detected at case {testcase.case_id}: {error_message}"
    return f"{category} detected at case {testcase.case_id}: {error_stage}"


def _build_testcase_payload(testcase: TestCase) -> dict[str, Any]:
    metadata = testcase.metadata if isinstance(testcase.metadata, dict) else {}
    payload = {
        "case_id": testcase.case_id,
        "request_protocol": testcase.request_protocol,
        "request_hex": testcase.request_data.hex(),
        "response_hex": testcase.response_data.hex() if isinstance(testcase.response_data, (bytes, bytearray)) else None,
        "response_type": testcase.response_type,
        "response_time_ms": testcase.response_time_ms,
        "anomaly_type": testcase.anomaly_type,
        "error_stage": metadata.get("error_stage"),
        "error_message": metadata.get("error_message"),
        "tx_observation": metadata.get("tx_observation"),
        "rx_observation": metadata.get("rx_observation"),
        "transition_observation": metadata.get("transition_observation"),
        "precondition_trace": metadata.get("precondition_trace"),
        "sequence_trace": metadata.get("sequence_trace"),
    }
    return payload


def _build_testcase_context_metadata(testcase: TestCase) -> dict[str, Any]:
    metadata = testcase.metadata if isinstance(testcase.metadata, dict) else {}
    return _build_execution_context(metadata)


def _build_execution_context(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(metadata, dict) or not metadata:
        return {}

    sequence_plan = metadata.get("sequence_plan")
    precondition_trace = metadata.get("precondition_trace")
    sequence_trace = metadata.get("sequence_trace")
    transition_observation = metadata.get("transition_observation")
    compact: dict[str, Any] = {}
    if isinstance(sequence_plan, dict):
        source = str(sequence_plan.get("source") or "").strip()
        if source:
            compact["sequence_source"] = source
        target_group = str(sequence_plan.get("target_group") or "").strip()
        if target_group:
            compact["sequence_target"] = target_group
        selected_count = sequence_plan.get("selected_count")
        if isinstance(selected_count, int) and selected_count > 0:
            compact["sequence_selected_count"] = selected_count
    precondition_steps = len(precondition_trace) if isinstance(precondition_trace, list) else 0
    if precondition_steps > 0:
        compact["precondition_steps"] = precondition_steps
    sequence_steps = len(sequence_trace) if isinstance(sequence_trace, list) else 0
    if sequence_steps > 0:
        compact["sequence_steps"] = sequence_steps
    if isinstance(transition_observation, dict):
        status = str(transition_observation.get("status") or "").strip()
        if status:
            compact["transition_status"] = status
        transition_target = str(transition_observation.get("transition_target") or "").strip()
        if transition_target:
            compact["transition_target"] = transition_target
        target_nrc = transition_observation.get("target_nrc")
        if isinstance(target_nrc, int):
            compact["transition_target_nrc"] = target_nrc
    return compact


def _collect_mutation_op_types(ops: list[dict[str, Any]]) -> tuple[int, list[str]]:
    count = 0
    collected: list[str] = []

    def walk(entries: list[dict[str, Any]]) -> None:
        nonlocal count
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            count += 1
            op_name = str(entry.get("type") or entry.get("op") or "").strip().lower()
            if op_name and op_name not in collected:
                collected.append(op_name)
            nested = entry.get("ops")
            if isinstance(nested, list) and nested:
                walk([item for item in nested if isinstance(item, dict)])

    walk(ops)
    return count, collected


def _compact_mutation_detail(detail: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(detail, dict) or not detail:
        return None

    detail_type = str(detail.get("type") or detail.get("op") or "").strip()
    compact: dict[str, Any] = {}
    if detail_type:
        compact["type"] = detail_type

    for key in (
        "action",
        "strategy",
        "request_hex",
        "reason",
        "protocol_hint",
        "sid",
        "sub_function",
        "did",
        "routine_id",
        "length",
        "width",
        "idx",
        "value",
        "endian",
        "nrc",
        "mutations",
        "candidate_len",
        "projected_len",
        "reference_hex",
        "projected_hex",
        "context_mode",
        "group_preserved",
        "matched_response_features",
        "matched_preconditions",
        "matched_sequences",
        "matched_transitions",
    ):
        value = detail.get(key)
        if value is not None and value != "":
            compact[key] = value

    request_scope = (
        detail.get("request_key")
        or detail.get("request_profile")
        or detail.get("request_family")
    )
    if request_scope is not None and request_scope != "":
        compact["request_scope"] = request_scope

    for key in ("target_offsets", "touched_priority_groups", "locked_offsets"):
        value = detail.get(key)
        if isinstance(value, list) and value:
            compact[key] = list(value)

    raw_ops = detail.get("ops")
    if isinstance(raw_ops, int):
        compact["ops_count"] = int(raw_ops)
    elif isinstance(raw_ops, list) and raw_ops:
        ops_count, op_types = _collect_mutation_op_types([item for item in raw_ops if isinstance(item, dict)])
        if ops_count > 0:
            compact["ops_count"] = ops_count
        if op_types:
            compact["op_types"] = op_types[:10]

    return compact or None


def _compact_mutation_details(details: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    if not isinstance(details, list) or not details:
        return None
    compacted: list[dict[str, Any]] = []
    for item in details:
        compact = _compact_mutation_detail(item if isinstance(item, dict) else None)
        if compact:
            compacted.append(compact)
    return compacted or None


def _compact_testcase_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(metadata, dict) or not metadata:
        return {}

    compact: dict[str, Any] = {}
    for key in ("generation", "individual_id", "error_stage", "error_message", "mutation_history"):
        value = metadata.get(key)
        if value is not None and value != [] and value != {} and value != "":
            compact[key] = value

    mutation_details = _compact_mutation_details(metadata.get("mutation_details"))
    if mutation_details is not None:
        compact["mutation_details"] = mutation_details

    compact.update(_build_execution_context(metadata))

    return compact


def _serialize_testcase_for_artifact(testcase: TestCase) -> dict[str, Any]:
    payload = testcase.to_dict()
    metadata = payload.get("metadata")
    payload["metadata"] = _compact_testcase_metadata(metadata if isinstance(metadata, dict) else None)
    return payload


def _write_case_replay_artifacts(
    *,
    paths: ArtifactPaths,
    testcases: list[TestCase],
    replay_session_obj: RecordedSession | None,
    replay_session_file: str | None,
) -> dict[str, str]:
    if replay_session_obj is None:
        return {}

    repro_dir = paths.artifacts_dir / "repro"
    case_paths: dict[str, str] = {}
    index_items: list[dict[str, Any]] = []

    for testcase in testcases:
        if not testcase.anomaly_detected:
            continue
        bundle = build_case_replay_bundle(
            session=replay_session_obj,
            case_id=testcase.case_id,
            testcase=_build_testcase_payload(testcase),
            replay_session_file=replay_session_file,
        )
        if int(bundle.get("message_count", 0) or 0) <= 0:
            continue
        repro_dir.mkdir(parents=True, exist_ok=True)
        filename = f"case_{testcase.case_id}.json"
        output_path = repro_dir / filename
        output_path.write_text(
            json.dumps(bundle, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        relative_path = f"artifacts/repro/{filename}"
        case_paths[testcase.case_id] = relative_path
        index_items.append(
            {
                "case_id": testcase.case_id,
                "path": relative_path,
                "message_count": int(bundle.get("message_count", 0) or 0),
                "response_type": testcase.response_type,
                "anomaly_type": testcase.anomaly_type,
            }
        )

    if index_items:
        (repro_dir / "index.json").write_text(
            json.dumps({"count": len(index_items), "cases": index_items}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    return case_paths


def write_blackbox_model_artifacts(
    *,
    paths: ArtifactPaths,
    target_model: Any,
    testcases: list[TestCase],
    evidences: list[Evidence],
    findings: list[Finding],
) -> None:
    def _json_ready(value: Any) -> Any:
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, list):
            return [_json_ready(item) for item in value]
        if isinstance(value, dict):
            return {str(key): _json_ready(item) for key, item in value.items()}
        return value

    if hasattr(target_model, "to_dict"):
        paths.target_path.write_text(json.dumps(target_model.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    else:
        paths.target_path.write_text("{}", encoding="utf-8")

    testcase_lines = [json.dumps(_json_ready(_serialize_testcase_for_artifact(item)), ensure_ascii=False) for item in testcases]
    paths.testcases_path.write_text("\n".join(testcase_lines) + ("\n" if testcase_lines else ""), encoding="utf-8")

    evidence_lines = [json.dumps(_json_ready(item.to_dict()), ensure_ascii=False) for item in evidences]
    paths.evidences_path.write_text("\n".join(evidence_lines) + ("\n" if evidence_lines else ""), encoding="utf-8")

    paths.findings_path.write_text(
        json.dumps({"count": len(findings), "findings": [_json_ready(item.to_dict()) for item in findings]}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def summarize_blackbox_feedback(testcases: list[TestCase]) -> dict[str, Any]:
    response_types: dict[str, int] = {}
    anomaly_types: dict[str, int] = {}
    mutator_usage: dict[str, int] = {}
    unique_requests: set[bytes] = set()
    guided_cases = 0
    sequence_sources: dict[str, int] = {}
    cases_with_sequences = 0
    cases_with_preconditions = 0
    targeted_transition_cases = 0
    matched_transition_mutations = 0
    observed_transition_hits = 0
    positive_transition_hits = 0
    transition_statuses: dict[str, int] = {}

    for testcase in testcases:
        response_types[testcase.response_type] = response_types.get(testcase.response_type, 0) + 1
        unique_requests.add(bytes(testcase.request_data))
        if testcase.anomaly_detected:
            anomaly_key = str(testcase.anomaly_type or "anomaly")
            anomaly_types[anomaly_key] = anomaly_types.get(anomaly_key, 0) + 1

        metadata = testcase.metadata if isinstance(testcase.metadata, dict) else {}
        if _is_guided_case(metadata):
            guided_cases += 1
        sequence_case = metadata.get("sequence_case")
        sequence_plan = metadata.get("sequence_plan")
        sequence_source = _primary_sequence_source(
            sequence_case if isinstance(sequence_case, dict) else None,
            sequence_plan if isinstance(sequence_plan, dict) else None,
        )
        if sequence_source:
            sequence_sources[sequence_source] = sequence_sources.get(sequence_source, 0) + 1
        transition = extract_transition_target(
            sequence_case=sequence_case if isinstance(sequence_case, dict) else None,
            sequence_plan=sequence_plan if isinstance(sequence_plan, dict) else None,
        )
        if format_transition_target(transition):
            targeted_transition_cases += 1
        transition_observation = metadata.get("transition_observation")
        if isinstance(transition_observation, dict):
            status = str(transition_observation.get("status") or "unknown")
            transition_statuses[status] = transition_statuses.get(status, 0) + 1
            if bool(transition_observation.get("observed_hit", False)):
                observed_transition_hits += 1
            if bool(transition_observation.get("positive_hit", False)):
                positive_transition_hits += 1
        sequence_trace = metadata.get("sequence_trace")
        if isinstance(sequence_trace, list) and sequence_trace:
            cases_with_sequences += 1
        precondition_trace = metadata.get("precondition_trace")
        if isinstance(precondition_trace, list) and precondition_trace:
            cases_with_preconditions += 1

        mutation_details = metadata.get("mutation_details")
        mutation_ops = metadata.get("mutation_ops")
        usage_source = mutation_details if isinstance(mutation_details, list) else mutation_ops if isinstance(mutation_ops, list) else None
        if isinstance(usage_source, list):
            for mutator_type in _iter_effective_mutator_types(usage_source):
                mutator_usage[mutator_type] = mutator_usage.get(mutator_type, 0) + 1
        else:
            mutation_history = metadata.get("mutation_history")
            if isinstance(mutation_history, list):
                for item in mutation_history:
                    if not isinstance(item, str) or not item:
                        continue
                    mutator_key = item.split("+")[-1].strip() if "+" in item else item.strip()
                    if mutator_key:
                        mutator_usage[mutator_key] = mutator_usage.get(mutator_key, 0) + 1

        if isinstance(mutation_details, list):
            matched_transition_mutations += count_matched_transitions(mutation_details)
        elif isinstance(mutation_ops, list):
            matched_transition_mutations += count_matched_transitions(mutation_ops)

    def _sort_counts(counts: dict[str, int]) -> dict[str, int]:
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    return {
        "unique_request_count": len(unique_requests),
        "response_types": _sort_counts(response_types),
        "anomaly_types": _sort_counts(anomaly_types),
        "mutator_usage": _sort_counts(mutator_usage),
        "guided_cases": guided_cases,
        "cases_with_sequences": cases_with_sequences,
        "cases_with_preconditions": cases_with_preconditions,
        "targeted_transition_cases": targeted_transition_cases,
        "matched_transition_mutations": matched_transition_mutations,
        "observed_transition_hit_rate": round(observed_transition_hits / targeted_transition_cases, 4) if targeted_transition_cases else 0.0,
        "positive_transition_hit_rate": round(positive_transition_hits / targeted_transition_cases, 4) if targeted_transition_cases else 0.0,
        "sequence_sources": _sort_counts(sequence_sources),
        "transition_statuses": _sort_counts(transition_statuses),
    }


def _iter_effective_mutator_types(items: list[dict[str, Any]]) -> list[str]:
    collected: list[str] = []
    source_only_types = {
        "seed_bootstrap",
        "stateful_followup",
        "baseline_probe",
        "negative_feedback",
        "runtime_followup",
        "runtime_catalog_followup",
        "runtime_recovery",
        "runtime_object_probe",
        "lineage_replay",
    }
    high_level_mutator_types = {
        "bitflip",
        "byte_flip",
        "arith",
        "interesting",
        "havoc",
        "splice",
        "dictionary",
        "truncate",
        "append",
        "template",
        "uds",
        "can",
        "doip",
        "someip",
        "target_group_projection",
    }

    def walk(entries: list[dict[str, Any]]) -> None:
        for item in entries:
            if not isinstance(item, dict):
                continue
            if item.get("effective_change") is False:
                continue
            nested = item.get("ops")
            item_type = str(item.get("type") or item.get("op") or "").strip()
            normalized_type = item_type.lower()
            if not normalized_type or normalized_type in source_only_types:
                continue
            if normalized_type in high_level_mutator_types:
                collected.append(normalized_type)
                continue
            if isinstance(nested, list) and nested:
                walk([entry for entry in nested if isinstance(entry, dict)])
                continue
            collected.append(normalized_type)

    walk(items)
    return collected


def _is_guided_case(metadata: dict[str, Any]) -> bool:
    if not isinstance(metadata, dict):
        return False

    if isinstance(metadata.get("sequence_case"), dict):
        return True
    if isinstance(metadata.get("sequence_plan"), dict):
        return True

    for key in ("mutation_details", "mutation_ops"):
        items = metadata.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            item_type = str(item.get("type") or item.get("op") or "").strip().lower()
            if item_type in {"template", "target_group_projection"}:
                return True
            if int(item.get("matched_preconditions", 0) or 0) > 0:
                return True
            if int(item.get("matched_sequences", 0) or 0) > 0:
                return True
            if int(item.get("matched_transitions", 0) or 0) > 0:
                return True
            touched = item.get("touched_priority_groups")
            if isinstance(touched, list) and any(isinstance(group, str) and group for group in touched):
                return True

    return False


def _primary_sequence_source(
    sequence_case: dict[str, Any] | None,
    sequence_plan: dict[str, Any] | None,
) -> str | None:
    if isinstance(sequence_case, dict):
        source = str(sequence_case.get("source") or "").strip()
        if source:
            return source
    if isinstance(sequence_plan, dict):
        source = str(sequence_plan.get("source") or "").strip()
        if source:
            return source
    return None


def finalize_blackbox_outputs(
    *,
    paths: ArtifactPaths,
    run_id: str,
    oracle_summary: dict[str, Any],
    target_model: Any,
    testcase_builder: Callable[..., TestCase],
    runtime_report: dict[str, Any],
    testcases: list[TestCase] | None = None,
    oracle_evidence_records: list[dict[str, Any]] | None = None,
    oracle_finding_records: list[dict[str, Any]] | None = None,
    replay_session_obj: RecordedSession | None = None,
) -> tuple[list[TestCase], list[Evidence], list[Finding]]:
    effective_testcases = list(testcases or [])
    if not effective_testcases:
        effective_testcases = build_blackbox_testcases(
            events_path=paths.events_path,
            testcase_builder=testcase_builder,
        )

    replay_session = None
    artifacts = runtime_report.get("artifacts") if isinstance(runtime_report, dict) else None
    if isinstance(artifacts, dict):
        value = artifacts.get("replay_session")
        if isinstance(value, str) and value:
            replay_session = value

    case_replay_paths = _write_case_replay_artifacts(
        paths=paths,
        testcases=effective_testcases,
        replay_session_obj=replay_session_obj,
        replay_session_file=replay_session,
    )

    case_map = {item.case_id: item for item in effective_testcases}
    evidences = build_blackbox_evidences(
        run_id=run_id,
        oracle_summary=oracle_summary,
        target_model=target_model,
        testcases=effective_testcases,
        replay_session=replay_session,
        oracle_records=oracle_evidence_records,
        case_replay_paths=case_replay_paths,
    )
    findings = build_blackbox_findings(
        run_id=run_id,
        oracle_summary=oracle_summary,
        target_model=target_model,
        case_map=case_map,
        replay_session=replay_session,
        oracle_records=oracle_finding_records,
        case_replay_paths=case_replay_paths,
    )
    runtime_report["blackbox_feedback"] = summarize_blackbox_feedback(effective_testcases)
    if case_replay_paths:
        if isinstance(artifacts, dict):
            artifacts["repro_index"] = "artifacts/repro/index.json"
    write_blackbox_model_artifacts(
        paths=paths,
        target_model=target_model,
        testcases=effective_testcases,
        evidences=evidences,
        findings=findings,
    )
    return effective_testcases, evidences, findings
