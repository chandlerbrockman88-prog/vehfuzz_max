from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from vehfuzz.adapters.pool import AdapterPool
from vehfuzz.core.reverse_analysis import (
    analysis_group_key,
    analysis_role,
    build_analysis_view,
)
from vehfuzz.core.reverse_runtime import (
    build_reverse_outputs,
    build_reverse_summary as build_common_reverse_summary,
    create_reverse_pipeline,
    write_reverse_artifacts,
)
from vehfuzz.output.artifacts import ArtifactPaths, EventLogger
from vehfuzz.utils.utils import safe_parse, payload_hex

_RUNTIME_BOUNDARY_ERRORS = (RuntimeError, OSError, ValueError, TypeError)


def _event_base(*, run_id: str, campaign_name: str) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "campaign": campaign_name,
        "ts": datetime.now(timezone.utc).isoformat(),
    }


def _sorted_count_map(values: dict[str, int], *, limit: int | None = None) -> dict[str, int]:
    items = sorted(values.items(), key=lambda item: (-item[1], item[0]))
    if limit is not None:
        items = items[:limit]
    return dict(items)


def _build_reverse_summary(
    *,
    rx: int,
    parsed_ok: int,
    parsed_errors: int,
    analysis_result: dict[str, Any],
    correlator: Any,
    template_dict: dict[str, Any],
    template_summary: dict[str, Any],
    message_kind_counts: dict[str, int],
    analysis_group_counts: dict[str, int],
    flow_key_counts: dict[str, int],
    parsed_samples: list[dict[str, Any]],
) -> dict[str, Any]:
    return build_common_reverse_summary(
        total_tx=0,
        total_rx=rx,
        analysis_result=analysis_result,
        correlator=correlator,
        template_dict=template_dict,
        template_summary=template_summary,
        extra={
            "total_rx_analyzed": rx,
            "parsed_ok": parsed_ok,
            "parsed_errors": parsed_errors,
            "parsed_message_summary": {
                "message_kinds": _sorted_count_map(message_kind_counts),
                "analysis_groups": _sorted_count_map(analysis_group_counts),
                "top_flow_keys": _sorted_count_map(flow_key_counts, limit=20),
                "samples": parsed_samples,
            },
        },
    )


def run_discover_session(
    *,
    run_id: str,
    campaign_name: str,
    protocol_type: str,
    protocol: Any,
    adapter_pool: AdapterPool | None,
    paths: ArtifactPaths,
    duration_s: float,
    reverse_cfg: dict[str, Any],
    rx_timeout_s: float,
) -> tuple[int, int, dict[str, Any]]:
    events = EventLogger(paths.events_path)
    rx = 0
    errors = 0
    parsed_ok = 0
    parsed_errors = 0
    message_kind_counts: dict[str, int] = {}
    flow_key_counts: dict[str, int] = {}
    analysis_group_counts: dict[str, int] = {}
    parsed_samples: list[dict[str, Any]] = []

    analyzer, correlator, clusterer = create_reverse_pipeline(reverse_cfg)

    try:
        if adapter_pool is None:
            events.log({**_event_base(run_id=run_id, campaign_name=campaign_name), "event": "discover_skip", "reason": "offline_mode_no_adapter"})
        else:
            runtime = adapter_pool.runtime_for_case(0)
            deadline = time.time() + max(1.0, duration_s)
            recv_timeout = min(max(0.05, rx_timeout_s), 1.0)

            while time.time() < deadline:
                try:
                    with runtime.lock:
                        response = runtime.adapter.recv(recv_timeout)
                except _RUNTIME_BOUNDARY_ERRORS as exc:
                    errors += 1
                    events.log({**_event_base(run_id=run_id, campaign_name=campaign_name), "event": "discover_recv_error", "error": str(exc)})
                    continue

                if response is None or not response.data:
                    continue

                rx += 1
                ts_now = time.time()

                parsed_rx, parse_error = safe_parse(protocol, response)
                parsed_view = build_analysis_view(parsed_rx)
                rx_payload_hex = payload_hex(response, parsed_rx)
                group_key = analysis_group_key(parsed_view)
                role = analysis_role(parsed_view)

                reverse_meta = dict(response.meta)
                reverse_meta.setdefault("protocol", str(parsed_view.get("protocol") if isinstance(parsed_view, dict) else protocol_type))
                if isinstance(parsed_view, dict):
                    reverse_meta["analysis_view"] = dict(parsed_view)
                reverse_meta["analysis_role"] = role

                analyzer.add_message(
                    response.data,
                    group_key=group_key,
                    meta=reverse_meta,
                    timestamp=ts_now,
                )
                if role == "request":
                    correlator.add_tx(response.data, ts_now, parsed_view)
                else:
                    correlator.add_rx(response.data, ts_now, parsed_view)

                if parse_error:
                    parsed_errors += 1
                else:
                    parsed_ok += 1

                if isinstance(parsed_view, dict):
                    message_kind = parsed_view.get("message_kind")
                    if isinstance(message_kind, str) and message_kind:
                        message_kind_counts[message_kind] = message_kind_counts.get(message_kind, 0) + 1
                    flow_key = parsed_view.get("flow_key")
                    if isinstance(flow_key, str) and flow_key:
                        flow_key_counts[flow_key] = flow_key_counts.get(flow_key, 0) + 1
                    if isinstance(group_key, str) and group_key:
                        analysis_group_counts[group_key] = analysis_group_counts.get(group_key, 0) + 1
                    if len(parsed_samples) < 20:
                        parsed_samples.append(parsed_view)

                events.log(
                    {
                        **_event_base(run_id=run_id, campaign_name=campaign_name),
                        "event": "discover_rx",
                        "rx_hex": response.data.hex(),
                        "rx_len": len(response.data),
                        "rx_meta": response.meta,
                        "parsed": parsed_rx,
                        "parse_error": parse_error,
                        "payload_hex": rx_payload_hex,
                        "parsed_view": parsed_view,
                        "message_role": role,
                    }
                )
    finally:
        events.close()

    analysis_result, template_dict, template_summary = build_reverse_outputs(
        analyzer=analyzer,
        correlator=correlator,
        clusterer=clusterer,
        campaign_name=f"{campaign_name}_discovered",
        protocol_type=protocol_type,
    )
    write_reverse_artifacts(
        paths=paths,
        analysis_result=analysis_result,
        template_dict=template_dict,
    )

    reverse_summary = _build_reverse_summary(
        rx=rx,
        parsed_ok=parsed_ok,
        parsed_errors=parsed_errors,
        analysis_result=analysis_result,
        correlator=correlator,
        template_dict=template_dict,
        template_summary=template_summary,
        message_kind_counts=message_kind_counts,
        analysis_group_counts=analysis_group_counts,
        flow_key_counts=flow_key_counts,
        parsed_samples=parsed_samples,
    )

    return rx, errors, reverse_summary
