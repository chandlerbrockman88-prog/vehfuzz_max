"""Composite oracle for combining multiple child oracles."""
from __future__ import annotations

from typing import Any

from vehfuzz.core.plugins import Message, Oracle, register_oracle
from vehfuzz.plugins.oracles.basic import _BasicOracle
from vehfuzz.plugins.oracles.anomaly import _AnomalyOracle
from vehfuzz.plugins.oracles.crash_classifier import _CrashClassifierOracle
from vehfuzz.plugins.oracles.ml import _MLOracle


def _record_key(oracle_type: str, record: dict[str, Any], ordinal: int) -> str:
    anomaly_id = record.get("anomaly_id")
    if anomaly_id is not None:
        return f"{oracle_type}:{anomaly_id}"

    finding_id = record.get("finding_id")
    if finding_id is not None:
        return f"{oracle_type}:{finding_id}"

    case_id = record.get("case_id")
    category = record.get("category") or record.get("type")
    description = record.get("description") or record.get("error")
    return f"{oracle_type}:{case_id}:{category}:{description}:{ordinal}"


def _tag_record(
    record: dict[str, Any],
    *,
    oracle_type: str,
    classification_basis: str,
) -> dict[str, Any]:
    tagged = dict(record)
    tagged.setdefault("oracle_type", oracle_type)
    if classification_basis:
        tagged.setdefault("classification_basis", classification_basis)
    return tagged


def _compact_child_summary(
    oracle_result: dict[str, Any],
    *,
    anomaly_count: int,
) -> dict[str, Any]:
    child_type = str(oracle_result.get("type") or "unknown")
    summary: dict[str, Any] = {
        "type": child_type,
        "anomalies": int(anomaly_count),
    }

    classification_basis = str(oracle_result.get("classification_basis") or "").strip()
    if classification_basis:
        summary["classification_basis"] = classification_basis

    if child_type == "anomaly":
        summary["by_category"] = dict(oracle_result.get("by_category", {}))
        summary["by_severity"] = dict(oracle_result.get("by_severity", {}))
        timing = oracle_result.get("timing")
        if isinstance(timing, dict) and timing:
            summary["timing"] = dict(timing)
        return summary

    if child_type == "crash_classifier":
        summary["unique_crashes"] = int(oracle_result.get("unique_crashes", 0) or 0)
        summary["total_crashes"] = int(oracle_result.get("total_crashes", 0) or 0)
        summary["by_category"] = dict(oracle_result.get("by_category", {}))
        summary["by_severity"] = dict(oracle_result.get("by_severity", {}))
        return summary

    if child_type == "ml":
        summary["ml_trained"] = bool(oracle_result.get("ml_trained", False))
        summary["training_samples"] = int(oracle_result.get("training_samples", 0) or 0)
        summary["score_threshold"] = float(oracle_result.get("score_threshold", 0.0) or 0.0)
        summary["sequence_anomalies"] = len(oracle_result.get("sequence_anomalies", []) or [])
        return summary

    return summary


class _CompositeOracle(Oracle):
    """Oracle that combines multiple detection strategies."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._oracles: list[Oracle] = []
        self._oracle_contexts: list[dict[str, str]] = []

        # Determine which oracles to include
        include = config.get("include", ["basic", "anomaly", "crash_classifier"])
        if isinstance(include, str):
            include = [include]

        oracle_config = config.get("oracle_config", {})

        for oracle_type in include:
            oracle_type = oracle_type.lower()
            cfg = oracle_config.get(oracle_type, {})

            if oracle_type == "basic":
                self._oracles.append(_BasicOracle(cfg))
            elif oracle_type == "anomaly":
                self._oracles.append(_AnomalyOracle(cfg))
            elif oracle_type == "crash_classifier":
                self._oracles.append(_CrashClassifierOracle(cfg))
            elif oracle_type == "ml":
                self._oracles.append(_MLOracle(cfg))

    def on_tx(self, *, case_id: int, msg: Message) -> None:
        for oracle in self._oracles:
            oracle.on_tx(case_id=case_id, msg=msg)

    def on_rx(self, *, case_id: int, msg: Message) -> None:
        for oracle in self._oracles:
            oracle.on_rx(case_id=case_id, msg=msg)

    def on_error(self, *, case_id: int, error: str) -> None:
        for oracle in self._oracles:
            oracle.on_error(case_id=case_id, error=error)

    def finalize(self) -> dict[str, Any]:
        self._oracle_contexts = []
        results: dict[str, Any] = {
            "type": "composite",
            "classification_basis": "child_oracle_finding_records",
            "oracles": [],
        }

        total_tx = 0
        total_rx = 0
        total_errors = 0
        total_anomalies = 0
        anomaly_samples: list[dict[str, Any]] = []
        anomaly_details: dict[str, list[dict[str, Any]]] = {}
        seen_sample_keys: set[str] = set()

        for oracle in self._oracles:
            oracle_result = oracle.finalize()
            oracle_type = str(oracle_result.get("type") or "unknown")
            classification_basis = str(oracle_result.get("classification_basis") or "").strip()
            finding_records = oracle.get_finding_records()
            anomaly_count = (
                len(finding_records)
                if isinstance(finding_records, list)
                else int(oracle_result.get("anomalies", 0) or 0)
            )
            self._oracle_contexts.append(
                {
                    "type": oracle_type,
                    "classification_basis": classification_basis,
                }
            )

            results["oracles"].append(
                _compact_child_summary(
                    oracle_result,
                    anomaly_count=anomaly_count,
                )
            )

            total_tx = max(total_tx, oracle_result.get("tx", 0))
            total_rx = max(total_rx, oracle_result.get("rx", 0))
            total_errors = max(total_errors, oracle_result.get("errors", 0))
            total_anomalies += anomaly_count

            if isinstance(finding_records, list):
                for index, record in enumerate(finding_records, start=1):
                    if not isinstance(record, dict):
                        continue
                    record_key = _record_key(oracle_type, record, index)
                    if record_key in seen_sample_keys:
                        continue
                    seen_sample_keys.add(record_key)
                    if len(anomaly_samples) < 20:
                        anomaly_samples.append(
                            _tag_record(
                                record,
                                oracle_type=oracle_type,
                                classification_basis=classification_basis,
                            )
                        )

            details = oracle_result.get("anomaly_details")
            if isinstance(details, dict):
                for category, items in details.items():
                    if not isinstance(items, list):
                        continue
                    bucket = anomaly_details.setdefault(str(category), [])
                    for item in items:
                        if isinstance(item, dict):
                            bucket.append(
                                _tag_record(
                                    item,
                                    oracle_type=oracle_type,
                                    classification_basis=classification_basis,
                                )
                            )

        results["tx"] = total_tx
        results["rx"] = total_rx
        results["errors"] = total_errors
        results["anomalies"] = total_anomalies
        results["anomaly_samples"] = anomaly_samples
        if anomaly_details:
            results["anomaly_details"] = anomaly_details

        return results

    def get_evidence_records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for index, oracle in enumerate(self._oracles):
            context = self._oracle_contexts[index] if index < len(self._oracle_contexts) else {}
            oracle_type = str(context.get("type") or "unknown")
            classification_basis = str(context.get("classification_basis") or "")
            for item in oracle.get_evidence_records():
                if isinstance(item, dict):
                    records.append(
                        _tag_record(
                            item,
                            oracle_type=oracle_type,
                            classification_basis=classification_basis,
                        )
                    )
        return records

    def get_finding_records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for index, oracle in enumerate(self._oracles):
            context = self._oracle_contexts[index] if index < len(self._oracle_contexts) else {}
            oracle_type = str(context.get("type") or "unknown")
            classification_basis = str(context.get("classification_basis") or "")
            for item in oracle.get_finding_records():
                if isinstance(item, dict):
                    records.append(
                        _tag_record(
                            item,
                            oracle_type=oracle_type,
                            classification_basis=classification_basis,
                        )
                    )
        return records


@register_oracle("composite")
def composite_oracle(config: dict[str, Any]) -> Oracle:
    """Create composite oracle combining multiple strategies."""
    return _CompositeOracle(config)


@register_oracle("full")
def full_oracle(config: dict[str, Any]) -> Oracle:
    """Create full oracle with the default black-box oracle set."""
    config = dict(config)
    config.setdefault("include", ["basic", "anomaly", "crash_classifier"])
    return _CompositeOracle(config)
