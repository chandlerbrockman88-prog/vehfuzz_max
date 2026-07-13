from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from vehfuzz.analysis.metrics import MetricsCollector
from vehfuzz.core.blackbox_runtime import build_record_metadata
from vehfuzz.core.plugins import Message
from vehfuzz.output.artifacts import EventLogger
from vehfuzz.output.monitor import RealtimeMonitor
from vehfuzz.utils.replay import SessionRecorder


def event_base(
    *,
    run_id: str,
    campaign_name: str,
    case_id: int,
    protocol_type: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = {
        "run_id": run_id,
        "campaign": campaign_name,
        "case_id": case_id,
        "ts": datetime.now(timezone.utc).isoformat(),
        "protocol": protocol_type,
    }
    if isinstance(extra, dict) and extra:
        base.update(extra)
    return base


def record_tx_runtime(
    *,
    recorder: SessionRecorder,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    events: EventLogger,
    node_id: str,
    event_base: dict[str, Any],
    case_id: int,
    tx_msg: Message,
    parsed: dict[str, Any] | None,
    observation: dict[str, Any] | None,
    parse_error: str | None,
    payload_hex: str | None = None,
    mutation_event: dict[str, Any] | None = None,
) -> None:
    metrics.record_parse(success=parse_error is None)
    recorder.record_tx(
        tx_msg.data,
        build_record_metadata(
            case_id=case_id,
            meta=tx_msg.meta,
            parsed=parsed,
            observation=observation,
            parse_error=parse_error,
            payload_hex=payload_hex,
        ),
    )
    if isinstance(mutation_event, dict) and mutation_event:
        events.log({**event_base, "event": "mutation", **mutation_event})
    monitor.record_tx(node_id=node_id, bus_id="main", size=len(tx_msg.data))
    events.log(
        {
            **event_base,
            "event": "tx",
            "len": len(tx_msg.data),
            "hex": tx_msg.data.hex(),
            "meta": tx_msg.meta,
            "parsed": parsed,
            "payload_hex": payload_hex,
        }
    )


def record_rx_runtime(
    *,
    recorder: SessionRecorder,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    events: EventLogger,
    node_id: str,
    event_base: dict[str, Any],
    case_id: int,
    response: Message,
    parsed: dict[str, Any] | None,
    observation: dict[str, Any] | None,
    parse_error: str | None,
    payload_hex: str | None = None,
) -> None:
    recorder.record_rx(
        response.data,
        build_record_metadata(
            case_id=case_id,
            meta=response.meta,
            parsed=parsed,
            observation=observation,
            parse_error=parse_error,
            payload_hex=payload_hex,
        ),
    )
    metrics.record_parse(success=parse_error is None)
    metrics.record_execution(success=True)
    monitor.record_rx(node_id=node_id, bus_id="main", size=len(response.data))
    metrics.heartbeat()
    events.log(
        {
            **event_base,
            "event": "rx",
            "len": len(response.data),
            "hex": response.data.hex(),
            "meta": response.meta,
            "parsed": parsed,
            "parse_error": parse_error,
            "payload_hex": payload_hex,
        }
    )


def record_error_runtime(
    *,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    events: EventLogger,
    node_id: str,
    event_base: dict[str, Any],
    error_stage: str,
    error_message: str | None,
) -> None:
    metrics.record_execution(success=False, is_error=True)
    metrics.record_error()
    monitor.record_error(error_stage, node_id=node_id, bus_id="main", error_message=error_message)
    events.log({**event_base, "event": "error", "stage": error_stage, "error": error_message})


def record_timeout_runtime(
    *,
    metrics: MetricsCollector,
    monitor: RealtimeMonitor,
    events: EventLogger,
    node_id: str,
    event_base: dict[str, Any],
    rx_timeout_s: float,
    error_message: str = "rx_timeout",
) -> None:
    metrics.record_execution(success=False, is_timeout=True)
    metrics.record_error()
    monitor.record_error("timeout", node_id=node_id, bus_id="main", error_message=error_message)
    events.log({**event_base, "event": "rx_timeout", "timeout_s": rx_timeout_s})
