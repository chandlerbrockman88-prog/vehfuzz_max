"""Protocol-aware mutators for intelligent fuzzing."""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

from vehfuzz.core.mutators.base import (
    MutationResult,
    bitflip,
    havoc,
    truncate,
    append,
    interesting_values,
    dictionary,
)
from vehfuzz.core.mutators.uds import uds_mutate, uds_interesting_values
from vehfuzz.core.mutators.can import can_mutate
from vehfuzz.core.mutators.doip import doip_mutate
from vehfuzz.core.mutators.someip import someip_mutate
from vehfuzz.core.mutators.template import template_mutate


PROTOCOL_AWARE_MUTATOR_TYPES = {"uds", "can", "doip", "someip"}


__all__ = [
    "PROTOCOL_AWARE_MUTATOR_TYPES",
    "MutationResult",
    "default_protocol_mutator",
    "is_protocol_aware_mutator_type",
    "mutate_bytes",
    "bitflip",
    "havoc",
    "truncate",
    "append",
    "interesting_values",
    "dictionary",
    "uds_mutate",
    "uds_interesting_values",
    "can_mutate",
    "doip_mutate",
    "someip_mutate",
    "template_mutate",
]


def is_protocol_aware_mutator_type(mutator_type: str | None) -> bool:
    return str(mutator_type or "").strip().lower() in PROTOCOL_AWARE_MUTATOR_TYPES


def default_protocol_mutator(protocol: str | None) -> dict[str, Any] | None:
    normalized = str(protocol or "").strip().lower()
    if normalized in PROTOCOL_AWARE_MUTATOR_TYPES:
        return {"type": normalized}
    return None


def _record_effective_op(
    ops: list[dict[str, Any]],
    *,
    before: bytes,
    after: bytes,
    detail: dict[str, Any] | None,
) -> None:
    if before == after:
        return
    if isinstance(detail, dict):
        ops.append(detail)


def mutate_bytes(
    data: bytes,
    mutators: list[dict[str, Any]],
    rng: random.Random,
    *,
    protocol: str | None = None,
    meta: dict[str, Any] | None = None,
) -> MutationResult:
    """Apply a sequence of mutators to data.

    Args:
        data: Input bytes to mutate
        mutators: List of mutator configurations
        rng: Random number generator
        protocol: Optional protocol hint for protocol-aware mutation
        meta: Optional metadata for context-aware mutation

    Returns:
        MutationResult with mutated bytes and operation log
    """
    mutated = data
    ops: list[dict[str, Any]] = []
    meta = meta or {}

    for m in mutators:
        mtype = str(m.get("type", "")).lower()
        before = mutated

        # Basic mutators
        if mtype == "bitflip":
            p = float(m.get("probability", 0.01))
            mutated, detail = bitflip(mutated, p, rng)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "havoc":
            max_ops = int(m.get("max_ops", 4))
            mutated, detail = havoc(mutated, max_ops, rng)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "truncate":
            max_remove = int(m.get("max_remove", 8))
            mutated, detail = truncate(mutated, max_remove, rng)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "append":
            max_add = int(m.get("max_add", 16))
            mutated, detail = append(mutated, max_add, rng)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "interesting":
            if str(protocol or meta.get("protocol", "") or "").strip().lower() == "uds":
                candidate, detail = uds_interesting_values(mutated, rng, meta=meta)
                mutated = candidate if detail.get("replaced", True) or detail.get("width") else mutated
            else:
                mutated, detail = interesting_values(mutated, rng)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "dictionary":
            tokens = m.get("tokens", [])
            mutated, detail = dictionary(mutated, tokens, rng)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        # Protocol-aware mutators
        elif mtype == "uds":
            cfg = {k: v for k, v in m.items() if k != "type"}
            mutated, detail = uds_mutate(mutated, rng, meta=meta, **cfg)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "can":
            cfg = {k: v for k, v in m.items() if k != "type"}
            mutated, detail = can_mutate(mutated, rng, meta=meta, **cfg)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "doip":
            cfg = {k: v for k, v in m.items() if k != "type"}
            mutated, detail = doip_mutate(mutated, rng, meta=meta, **cfg)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        elif mtype == "someip":
            cfg = {k: v for k, v in m.items() if k != "type"}
            mutated, detail = someip_mutate(mutated, rng, meta=meta, **cfg)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        # Auto-detect protocol
        elif mtype == "auto":
            proto = protocol or meta.get("protocol", "")
            if proto == "uds":
                mutated, detail = uds_mutate(mutated, rng)
            elif proto == "can":
                mutated, detail = can_mutate(mutated, rng, meta=meta)
            elif proto == "doip":
                mutated, detail = doip_mutate(mutated, rng, meta=meta)
            elif proto == "someip":
                mutated, detail = someip_mutate(mutated, rng, meta=meta)
            else:
                mutated, detail = havoc(mutated, 4, rng)
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        # Structure-aware mutation via inferred ProtocolTemplate
        elif mtype == "template":
            tmpl = m.get("template") or meta.get("protocol_template")
            if tmpl and isinstance(tmpl, dict):
                max_muts = int(m.get("max_mutations", 3))
                mutated, detail = template_mutate(
                    mutated,
                    tmpl,
                    rng,
                    max_mutations=max_muts,
                    protocol_hint=protocol or str(meta.get("protocol", "") or ""),
                    reference_data=meta.get("reference_data") if isinstance(meta.get("reference_data"), (bytes, bytearray)) else data,
                )
            else:
                detail = {"type": "template", "applied": False, "reason": "no_template"}
            _record_effective_op(ops, before=before, after=mutated, detail=detail)

        else:
            raise ValueError(f"Unsupported mutator.type: {mtype}")

    return MutationResult(mutated=mutated, ops=ops)
