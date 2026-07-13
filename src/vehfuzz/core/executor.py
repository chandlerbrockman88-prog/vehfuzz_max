from __future__ import annotations

import asyncio
import time
from typing import Any

from vehfuzz.adapters.pool import AdapterPool, AdapterRuntime, AdapterStabilityPolicy
from vehfuzz.core.plugins import Message
from vehfuzz.core.scheduler import TestCase, TestExecutor
from vehfuzz.utils.utils import payload_hex, safe_parse

_RUNTIME_BOUNDARY_ERRORS = (RuntimeError, OSError, ValueError, TypeError)


class CaseExecutor(TestExecutor):
    def __init__(
        self,
        *,
        protocol: Any,
        adapter_pool: AdapterPool,
        rx_timeout_s: float,
        require_rx: bool,
        stability_policy: AdapterStabilityPolicy,
    ) -> None:
        self._protocol = protocol
        self._adapter_pool = adapter_pool
        self._rx_timeout_s = max(0.0, float(rx_timeout_s))
        self._require_rx = require_rx
        self._stability_policy = stability_policy

    def _build_result(
        self,
        *,
        case_id: int,
        tx_msg: Message,
        tx_parsed: dict[str, Any] | None,
        tx_parse_error: str | None,
        tx_payload_hex: str | None,
        passed: bool,
        response: Message | None,
        error_stage: str | None,
        error_message: str | None,
        required_rx_timeout: bool,
        precondition_trace: list[dict[str, Any]] | None = None,
        sequence_plan: dict[str, Any] | None = None,
        sequence_case: dict[str, Any] | None = None,
        sequence_trace: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        rx_parsed = None
        rx_parse_error = None
        rx_payload_hex = None
        if isinstance(response, Message):
            rx_parsed, rx_parse_error = safe_parse(self._protocol, response)
            rx_payload_hex = payload_hex(response, rx_parsed)

        return {
            "passed": passed,
            "case_id": case_id,
            "sequence_plan": dict(sequence_plan) if isinstance(sequence_plan, dict) else None,
            "precondition_trace": list(precondition_trace or []),
            "sequence_case": dict(sequence_case) if isinstance(sequence_case, dict) else None,
            "sequence_trace": list(sequence_trace or []),
            "tx_msg": tx_msg,
            "tx_parsed": tx_parsed,
            "tx_parse_error": tx_parse_error,
            "tx_payload_hex": tx_payload_hex,
            "response": response,
            "rx_parsed": rx_parsed,
            "rx_parse_error": rx_parse_error,
            "rx_payload_hex": rx_payload_hex,
            "error_stage": error_stage,
            "error_message": error_message,
            "required_rx_timeout": required_rx_timeout,
        }

    def _build_step_seed(self, base_seed: Message, step: dict[str, Any]) -> Message:
        mutation_hex = step.get("mutation_hex")
        if not isinstance(mutation_hex, str) or not mutation_hex:
            mutation_hex = step.get("payload_hex")
        if not isinstance(mutation_hex, str) or not mutation_hex:
            raise ValueError("sequence step missing payload")
        meta = dict(base_seed.meta)
        overrides = step.get("seed_meta_overrides")
        if isinstance(overrides, dict):
            meta.update(overrides)
        return Message(data=bytes.fromhex(mutation_hex), meta=meta)

    def _execute_preconditions(
        self,
        *,
        runtime: AdapterRuntime,
        seed: Message,
        steps: list[dict[str, Any]],
        case_id: int,
    ) -> tuple[list[dict[str, Any]], str | None, str | None]:
        trace: list[dict[str, Any]] = []
        for fallback_index, step in enumerate(steps):
            step_index = int(step.get("index", fallback_index))
            step_seed = self._build_step_seed(seed, step)
            tx_msg = self._protocol.build_tx(step_seed, step_seed.data)
            tx_parsed, tx_parse_error = safe_parse(self._protocol, tx_msg)
            tx_payload_hex = payload_hex(tx_msg, tx_parsed)

            response, error_stage, error_message = self.exchange_with_policy(
                runtime=runtime,
                tx_msg=tx_msg,
            )

            rx_parsed = None
            rx_parse_error = None
            rx_payload_hex = None
            if isinstance(response, Message):
                rx_parsed, rx_parse_error = safe_parse(self._protocol, response)
                rx_payload_hex = payload_hex(response, rx_parsed)

            trace.append(
                {
                    "case_id": case_id,
                    "step_index": step_index,
                    "group_key": str(step.get("group_key") or "unknown"),
                    "tx_msg": tx_msg,
                    "tx_parsed": tx_parsed,
                    "tx_parse_error": tx_parse_error,
                    "tx_payload_hex": tx_payload_hex,
                    "response": response,
                    "rx_parsed": rx_parsed,
                    "rx_parse_error": rx_parse_error,
                    "rx_payload_hex": rx_payload_hex,
                    "error_stage": f"precondition_{error_stage}" if error_stage else None,
                    "error_message": error_message,
                }
            )

            if error_stage is not None:
                return trace, f"precondition_{error_stage}", error_message

        return trace, None, None

    def _execute_sequence(
        self,
        *,
        runtime: AdapterRuntime,
        seed: Message,
        steps: list[dict[str, Any]],
        case_id: int,
    ) -> tuple[list[dict[str, Any]], str | None, str | None, bool]:
        trace: list[dict[str, Any]] = []
        for fallback_index, step in enumerate(steps):
            step_index = int(step.get("index", fallback_index))
            step_seed = self._build_step_seed(seed, step)
            tx_msg = self._protocol.build_tx(step_seed, step_seed.data)
            tx_parsed, tx_parse_error = safe_parse(self._protocol, tx_msg)
            tx_payload_hex = payload_hex(tx_msg, tx_parsed)

            response, error_stage, error_message = self.exchange_with_policy(
                runtime=runtime,
                tx_msg=tx_msg,
            )

            rx_parsed = None
            rx_parse_error = None
            rx_payload_hex = None
            if isinstance(response, Message):
                rx_parsed, rx_parse_error = safe_parse(self._protocol, response)
                rx_payload_hex = payload_hex(response, rx_parsed)

            required_rx_timeout = response is None and self._require_rx and self._rx_timeout_s > 0
            trace.append(
                {
                    "case_id": case_id,
                    "step_index": step_index,
                    "group_key": str(step.get("group_key") or "unknown"),
                    "mutated": bool(step.get("mutated", False)),
                    "target_step": bool(step.get("target_step", False)),
                    "tx_msg": tx_msg,
                    "tx_parsed": tx_parsed,
                    "tx_parse_error": tx_parse_error,
                    "tx_payload_hex": tx_payload_hex,
                    "response": response,
                    "rx_parsed": rx_parsed,
                    "rx_parse_error": rx_parse_error,
                    "rx_payload_hex": rx_payload_hex,
                    "error_stage": f"sequence_{error_stage}" if error_stage else None,
                    "error_message": error_message,
                    "required_rx_timeout": required_rx_timeout,
                }
            )

            if error_stage is not None:
                return trace, f"sequence_{error_stage}", error_message, False
            if required_rx_timeout:
                return trace, "sequence_rx_timeout", "rx_timeout", True

        return trace, None, None, False

    def _reconnect_runtime(self, runtime: AdapterRuntime) -> None:
        close_error: Exception | None = None
        try:
            runtime.adapter.close()
        except _RUNTIME_BOUNDARY_ERRORS as exc:
            close_error = exc

        try:
            runtime.adapter.open()
        except _RUNTIME_BOUNDARY_ERRORS as exc:
            if close_error is not None:
                raise RuntimeError(f"adapter reconnect failed (close={close_error}; open={exc})") from exc
            raise RuntimeError(f"adapter reconnect failed ({exc})") from exc

    def _call_with_retry(
        self,
        *,
        runtime: AdapterRuntime,
        action: str,
        retries: int,
        backoff_s: float,
        func: Any,
    ) -> tuple[Any, str | None]:
        last_error: Exception | None = None
        for attempt in range(retries + 1):
            try:
                return func(), None
            except _RUNTIME_BOUNDARY_ERRORS as exc:
                last_error = exc
                if self._stability_policy.reconnect_on_error:
                    try:
                        self._reconnect_runtime(runtime)
                    except _RUNTIME_BOUNDARY_ERRORS as reconnect_exc:
                        last_error = reconnect_exc
                if attempt < retries and backoff_s > 0:
                    time.sleep(backoff_s)
        return None, str(last_error or action)

    def exchange_with_policy(
        self,
        *,
        runtime: AdapterRuntime,
        tx_msg: Message,
    ) -> tuple[Message | None, str | None, str | None]:
        with runtime.lock:
            _, send_error = self._call_with_retry(
                runtime=runtime,
                action="send",
                retries=self._stability_policy.send_retries,
                backoff_s=self._stability_policy.send_retry_backoff_s,
                func=lambda: runtime.adapter.send(tx_msg),
            )
            if send_error is not None:
                return None, "send", send_error

            response: Message | None = None
            if self._rx_timeout_s > 0:
                response, recv_error = self._call_with_retry(
                    runtime=runtime,
                    action="recv",
                    retries=self._stability_policy.recv_retries,
                    backoff_s=self._stability_policy.recv_retry_backoff_s,
                    func=lambda: runtime.adapter.recv(self._rx_timeout_s),
                )
                if recv_error is not None:
                    return None, "recv", recv_error

            return response, None, None

    async def execute(self, test: TestCase) -> dict[str, Any]:
        seed = test.metadata["seed"]
        mutation_bytes = test.metadata["mutation"]
        case_id = int(test.metadata.get("case_id", test.test_id))
        sequence_case = test.metadata.get("sequence_case") if isinstance(test.metadata.get("sequence_case"), dict) else None
        sequence_plan = test.metadata.get("sequence_plan") if isinstance(test.metadata.get("sequence_plan"), dict) else None
        precondition_steps = sequence_plan.get("steps") if isinstance(sequence_plan, dict) else []
        if not isinstance(precondition_steps, list):
            precondition_steps = []

        sequence_steps = sequence_case.get("steps") if isinstance(sequence_case, dict) else []
        if not isinstance(sequence_steps, list):
            sequence_steps = []
        if sequence_steps:
            runtime = self._adapter_pool.runtime_for_case(case_id)
            sequence_trace, error_stage, error_message, required_rx_timeout = await asyncio.to_thread(
                self._execute_sequence,
                runtime=runtime,
                seed=seed,
                steps=sequence_steps,
                case_id=case_id,
            )
            if not sequence_trace:
                raise RuntimeError("sequence execution produced no trace")

            last_step = sequence_trace[-1]
            tx_msg = last_step["tx_msg"]
            tx_parsed = last_step.get("tx_parsed") if isinstance(last_step.get("tx_parsed"), dict) else None
            tx_parse_error = str(last_step.get("tx_parse_error")) if last_step.get("tx_parse_error") is not None else None
            tx_payload_hex = str(last_step.get("tx_payload_hex")) if last_step.get("tx_payload_hex") is not None else None
            response = last_step.get("response") if isinstance(last_step.get("response"), Message) else None

            if error_stage is not None:
                return self._build_result(
                    case_id=case_id,
                    tx_msg=tx_msg,
                    tx_parsed=tx_parsed,
                    tx_parse_error=tx_parse_error,
                    tx_payload_hex=tx_payload_hex,
                    passed=False,
                    response=response,
                    error_stage=error_stage,
                    error_message=error_message,
                    required_rx_timeout=required_rx_timeout,
                    sequence_case=sequence_case,
                    sequence_trace=sequence_trace,
                )

            return self._build_result(
                case_id=case_id,
                tx_msg=tx_msg,
                tx_parsed=tx_parsed,
                tx_parse_error=tx_parse_error,
                tx_payload_hex=tx_payload_hex,
                passed=not required_rx_timeout,
                response=response,
                error_stage=None,
                error_message=None,
                required_rx_timeout=required_rx_timeout,
                sequence_case=sequence_case,
                sequence_trace=sequence_trace,
            )

        tx_msg = self._protocol.build_tx(seed, mutation_bytes)
        tx_parsed, tx_parse_error = safe_parse(self._protocol, tx_msg)
        tx_payload_hex = payload_hex(tx_msg, tx_parsed)

        runtime = self._adapter_pool.runtime_for_case(case_id)
        precondition_trace: list[dict[str, Any]] = []
        if precondition_steps:
            precondition_trace, precondition_error_stage, precondition_error_message = await asyncio.to_thread(
                self._execute_preconditions,
                runtime=runtime,
                seed=seed,
                steps=precondition_steps,
                case_id=case_id,
            )
            if precondition_error_stage is not None:
                return self._build_result(
                    case_id=case_id,
                    tx_msg=tx_msg,
                    tx_parsed=tx_parsed,
                    tx_parse_error=tx_parse_error,
                    tx_payload_hex=tx_payload_hex,
                    passed=False,
                    response=None,
                    error_stage=precondition_error_stage,
                    error_message=precondition_error_message,
                    required_rx_timeout=False,
                    precondition_trace=precondition_trace,
                    sequence_plan=sequence_plan,
                    sequence_case=sequence_case,
                )
        response, error_stage, error_message = await asyncio.to_thread(
            self.exchange_with_policy,
            runtime=runtime,
            tx_msg=tx_msg,
        )

        if error_stage is not None:
            return self._build_result(
                case_id=case_id,
                tx_msg=tx_msg,
                tx_parsed=tx_parsed,
                tx_parse_error=tx_parse_error,
                tx_payload_hex=tx_payload_hex,
                passed=False,
                response=None,
                error_stage=error_stage,
                error_message=error_message,
                required_rx_timeout=False,
                precondition_trace=precondition_trace,
                sequence_plan=sequence_plan,
                sequence_case=sequence_case,
            )

        if response is None:
            return self._build_result(
                case_id=case_id,
                tx_msg=tx_msg,
                tx_parsed=tx_parsed,
                tx_parse_error=tx_parse_error,
                tx_payload_hex=tx_payload_hex,
                passed=not (self._require_rx and self._rx_timeout_s > 0),
                response=None,
                error_stage=None,
                error_message=None,
                required_rx_timeout=bool(self._require_rx and self._rx_timeout_s > 0),
                precondition_trace=precondition_trace,
                sequence_plan=sequence_plan,
                sequence_case=sequence_case,
            )

        return self._build_result(
            case_id=case_id,
            tx_msg=tx_msg,
            tx_parsed=tx_parsed,
            tx_parse_error=tx_parse_error,
            tx_payload_hex=tx_payload_hex,
            passed=True,
            response=response,
            error_stage=None,
            error_message=None,
            required_rx_timeout=False,
            precondition_trace=precondition_trace,
            sequence_plan=sequence_plan,
            sequence_case=sequence_case,
        )
