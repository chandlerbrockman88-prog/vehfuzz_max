"""Genetic Algorithm based Fuzzer.

Implements feedback-driven adaptive fuzzing using genetic algorithms:
- Fitness evaluation based on response signatures and anomaly detection
- Selection (tournament, roulette wheel)
- Crossover (single-point, two-point, uniform)
- Mutation (adaptive rate based on fitness)

Black-box adaptation: Uses response signatures from externally observed
responses, suitable for sealed automotive systems.
"""
from __future__ import annotations

import hashlib
import math
import random
import time
from dataclasses import dataclass, field
from typing import Any

from vehfuzz.core.mutators import default_protocol_mutator, mutate_bytes
from vehfuzz.core.mutators.uds import uds_interesting_values, uds_runtime_mutable_offsets
from vehfuzz.core.mutators.template import normalize_template_dict, template_mutate
from vehfuzz.core.plugins import Message
from vehfuzz.core.reverse_analysis import analysis_group_key, build_analysis_view
from vehfuzz.protocols.parsers.uds_parser import parse_uds_payload
from vehfuzz.protocols.uds_variant import UdsVariant, build_uds_variant

FITNESS_COMPONENT_KEYS = (
    "response_signature",
    "request_family",
    "request_variant",
    "state_signature",
    "outcome",
    "latency",
    "anomaly",
    "archive",
)

OBJECT_TRACKED_SIDS = frozenset({0x22, 0x2E, 0x31})
SESSION_BLOCK_NRCS = frozenset({0x7E, 0x7F})
SECURITY_BLOCK_NRCS = frozenset({0x33})
SEQUENCE_ERROR_NRCS = frozenset({0x24})
CONDITIONS_BLOCKED_NRCS = frozenset({0x22})
SECURITY_PAIR_SIGNAL_NRCS = frozenset({0x13, 0x35, 0x36, 0x37})
PRIVILEGED_SESSION_SIGNAL_NRCS = frozenset({0x12, 0x13, 0x24, 0x35, 0x36, 0x37})
UNSUPPORTED_REQUEST_NRCS = frozenset({0x11, 0x12})
OUT_OF_RANGE_NRCS = frozenset({0x31})
SECURITY_PENALTY_NRCS = frozenset({0x35, 0x36, 0x37})
EXHAUSTION_NEGATIVE_NRCS = frozenset({0x11, 0x12, 0x31, 0x72})
SECURITY_STAGE_REQUIRE_SEED = frozenset({"need_seed", "session_blocked", "bad_key_length"})
SECURITY_STAGE_BLOCK_PROBE = frozenset({"need_seed", "session_blocked", "locked_out", "bad_key_length"})
SECURITY_STAGE_SESSION_RECOVERY = frozenset({"session_blocked", "locked_out"})
OUTCOME_EXPLORATION_NRCS = frozenset().union(
    SESSION_BLOCK_NRCS,
    SECURITY_BLOCK_NRCS,
    SEQUENCE_ERROR_NRCS,
    OUT_OF_RANGE_NRCS,
)
SECURITY_STAGE_BY_NRC = {
    0x24: "need_seed",
    0x35: "need_seed",
    0x36: "locked_out",
    0x37: "locked_out",
    0x33: "session_blocked",
    0x7F: "session_blocked",
    0x13: "bad_key_length",
}
SECURITY_FAMILY_COUNTER_BY_NRC = {
    0x24: "need_seed_count",
    0x35: "invalid_key_count",
    0x36: "lockout_count",
    0x37: "delayed_count",
    0x33: "session_block_count",
    0x7F: "session_block_count",
    0x13: "bad_length_count",
}


def security_pair_evidence_for_nrc(nrc: int | None) -> int:
    if nrc is None:
        return 0
    normalized = int(nrc)
    if normalized in {0x35, 0x36, 0x37}:
        return 3
    if normalized == 0x13:
        return 2
    return 1


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _uds_request_keys(data: bytes) -> tuple[str | None, str | None]:
    if not data:
        return None, None
    parsed = parse_uds_payload(bytes(data), direction="request")
    sid = int(parsed.get("request_sid", parsed.get("sid", 0))) if isinstance(parsed, dict) else 0
    if sid <= 0:
        return None, None
    view = build_analysis_view({"protocol": "uds", "fields": parsed})
    request_key = analysis_group_key(view) if isinstance(view, dict) else None
    family_key = f"uds:request:0x{sid:02x}"
    return request_key, family_key


def _seed_record(seed: bytes | Message, index: int) -> dict[str, Any]:
    if isinstance(seed, Message):
        data = bytes(seed.data)
        meta = dict(seed.meta)
    else:
        data = bytes(seed)
        meta = {}
    seed_index = meta.get("seed_index")
    try:
        normalized_index = int(seed_index)
    except (TypeError, ValueError):
        normalized_index = index
    request_key, family_key = _uds_request_keys(data)
    return {
        "data": data,
        "reference_data": data,
        "seed_index": normalized_index,
        "seed_meta": meta,
        "group_key": request_key,
        "family_key": family_key,
    }


def _feedback_entry() -> dict[str, Any]:
    return {
        "positive_read_dids": set(),
        "negative_read_dids": set(),
        "positive_write_dids": set(),
        "negative_write_dids": set(),
        "successful_write_values": set(),
        "negative_write_values": set(),
        "positive_routine_ids": set(),
        "negative_routine_ids": set(),
        "positive_routine_subfunctions": set(),
        "negative_routine_subfunctions": set(),
        "positive_routine_options": set(),
        "negative_routine_options": set(),
        "positive_security_keys": set(),
        "negative_nrcs": set(),
        "active_session_type": None,
        "security_stage_hint": None,
    }


def _runtime_state_entry(
    seed_subfunction: int | None = None,
    key_subfunction: int | None = None,
) -> dict[str, Any]:
    try:
        normalized_seed = int(seed_subfunction) & 0x7F if seed_subfunction is not None else None
    except (TypeError, ValueError):
        normalized_seed = None
    try:
        normalized_key = int(key_subfunction) & 0x7F if key_subfunction is not None else None
    except (TypeError, ValueError):
        normalized_key = None
    return {
        "session_type": 0x01,
        "security_stage": None,
        "security_unlocked": False,
        "security_seed_subfunction": normalized_seed,
        "security_key_subfunction": normalized_key,
        "pending_security_seed_subfunction": None,
        "security_retry_at_monotonic": 0.0,
        "security_retry_delay_s": 0.0,
        "recent_preconditions": [],
    }


def _learned_session_order(evidence: dict[int, int]) -> list[int]:
    ranked: list[tuple[int, int]] = []
    for raw_session, raw_score in evidence.items():
        normalized = int(raw_session) & 0x7F
        if normalized <= 0 or normalized == 0x01:
            continue
        ranked.append((normalized, max(0, int(raw_score))))
    ranked.sort(key=lambda item: (item[1], item[0]), reverse=True)
    return [session for session, _ in ranked]


def _normalize_security_stage_hint(stage: Any, *, security_retry_allowed: bool) -> str | None:
    if not isinstance(stage, str):
        return None
    value = stage.strip()
    if not value:
        return None
    if value == "locked_out" and security_retry_allowed:
        return "need_seed"
    return value


def security_stage_from_nrc(nrc: int | None) -> str | None:
    if nrc is None:
        return None
    return SECURITY_STAGE_BY_NRC.get(int(nrc))


def security_family_counter_name(nrc: int | None) -> str | None:
    if nrc is None:
        return None
    return SECURITY_FAMILY_COUNTER_BY_NRC.get(int(nrc))


def security_stage_is_unlocked(stage: Any) -> bool:
    return isinstance(stage, str) and stage.strip() == "unlocked"


def security_stage_is_locked_out(stage: Any) -> bool:
    return isinstance(stage, str) and stage.strip() == "locked_out"


def security_stage_prefers_key(stage: Any) -> bool:
    return isinstance(stage, str) and stage.strip() == "seed_issued"


def security_stage_requires_seed_request(stage: Any) -> bool:
    return isinstance(stage, str) and stage.strip() in SECURITY_STAGE_REQUIRE_SEED


def security_stage_blocks_probe(stage: Any) -> bool:
    return isinstance(stage, str) and stage.strip() in SECURITY_STAGE_BLOCK_PROBE


def security_stage_needs_session_recovery(stage: Any) -> bool:
    return isinstance(stage, str) and stage.strip() in SECURITY_STAGE_SESSION_RECOVERY


def security_stage_blocks_request(stage: Any, *, security_retry_allowed: bool) -> bool:
    return security_stage_is_locked_out(stage) and not bool(security_retry_allowed)


def outcome_adjustment_for_nrc(nrc: int | None) -> float:
    if nrc is None:
        return 0.0
    normalized = int(nrc)
    if normalized in SESSION_BLOCK_NRCS or normalized in SECURITY_BLOCK_NRCS:
        return 0.6
    if normalized in SEQUENCE_ERROR_NRCS or normalized in CONDITIONS_BLOCKED_NRCS:
        return 0.45
    if normalized in {0x36, 0x37}:
        return -1.5
    if normalized in SECURITY_PENALTY_NRCS:
        return -1.0
    if normalized in UNSUPPORTED_REQUEST_NRCS or normalized in EXHAUSTION_NEGATIVE_NRCS:
        return -0.6
    if security_stage_from_nrc(normalized) == "bad_key_length":
        return -0.15
    return 0.0


def runtime_penalty_for_nrc(nrc: int | None) -> float:
    if nrc is None:
        return 0.0
    normalized = int(nrc)
    if normalized in {0x36, 0x37}:
        return 5.0
    if normalized == 0x35:
        return 2.0
    if normalized in SECURITY_BLOCK_NRCS or normalized in SESSION_BLOCK_NRCS:
        return 1.0
    return 0.25


def _security_family_key(seed_subfunction: int) -> str:
    return f"uds:security:0x{int(seed_subfunction) & 0x7F:02x}"


def _security_family_entry(seed_subfunction: int, *, key_subfunction: int | None = None) -> dict[str, Any]:
    normalized = int(seed_subfunction) & 0x7F
    resolved_key_subfunction = int(key_subfunction) & 0x7F if key_subfunction is not None else None
    return {
        "family_key": _security_family_key(normalized),
        "seed_subfunction": normalized,
        "key_subfunction": resolved_key_subfunction,
        "positive_keys": set(),
        "last_positive_key": None,
        "seed_positive_count": 0,
        "key_positive_count": 0,
        "invalid_key_count": 0,
        "lockout_count": 0,
        "delayed_count": 0,
        "session_block_count": 0,
        "bad_length_count": 0,
        "need_seed_count": 0,
        "exhausted": False,
    }


def _security_family_is_exhausted(entry: dict[str, Any]) -> bool:
    if int(entry.get("key_positive_count", 0) or 0) > 0:
        return False
    invalid_key_count = int(entry.get("invalid_key_count", 0) or 0)
    lockout_count = int(entry.get("lockout_count", 0) or 0)
    delayed_count = int(entry.get("delayed_count", 0) or 0)
    bad_length_count = int(entry.get("bad_length_count", 0) or 0)
    if invalid_key_count >= 2 and (lockout_count > 0 or delayed_count > 0):
        return True
    if lockout_count >= 2:
        return True
    if bad_length_count >= 3 and invalid_key_count > 0:
        return True
    return False


def _runtime_object_identity(tx_parsed: dict[str, Any]) -> tuple[str, str, int] | None:
    try:
        sid = int(tx_parsed.get("request_sid", tx_parsed.get("sid", 0)) or 0)
    except (TypeError, ValueError):
        return None
    if sid in {0x22, 0x2E}:
        did = tx_parsed.get("did")
        if did is None:
            dids = list(tx_parsed.get("dids") or [])
            if len(dids) == 1:
                did = dids[0]
        try:
            object_id = int(did)
        except (TypeError, ValueError):
            return None
        return f"did:0x{object_id:04X}", "did", object_id & 0xFFFF
    if sid == 0x31:
        routine_id = tx_parsed.get("routine_id")
        try:
            object_id = int(routine_id)
        except (TypeError, ValueError):
            return None
        return f"routine:0x{object_id:04X}", "routine", object_id & 0xFFFF
    return None


def _runtime_object_entry(*, object_key: str, object_kind: str, object_id: int) -> dict[str, Any]:
    return {
        "key": object_key,
        "kind": object_kind,
        "object_id": int(object_id) & 0xFFFF,
        "positive_count": 0,
        "negative_count": 0,
        "negative_nrcs": set(),
        "blocked_by_session": 0,
        "blocked_by_security": 0,
        "sequence_errors": 0,
        "conditions_blocked": 0,
        "preferred_session_types": set(),
        "preferred_security_seed_subfunctions": set(),
        "requires_security": None,
        "routine_running_hint": None,
        "successful_readback_values": set(),
        "last_request_hex": None,
        "last_positive_request_hex": None,
        "last_success_chain": [],
        "exhausted": False,
        "requests": {},
    }


def _runtime_object_is_exhausted(entry: dict[str, Any]) -> bool:
    if int(entry.get("positive_count", 0) or 0) > 0:
        return False
    negative_count = int(entry.get("negative_count", 0) or 0)
    if negative_count < 3:
        return False
    negative_nrcs = {
        int(item)
        for item in (entry.get("negative_nrcs") or set())
    }
    blocked_by_session = int(entry.get("blocked_by_session", 0) or 0)
    blocked_by_security = int(entry.get("blocked_by_security", 0) or 0)
    sequence_errors = int(entry.get("sequence_errors", 0) or 0)
    conditions_blocked = int(entry.get("conditions_blocked", 0) or 0)
    if blocked_by_session > 0 or blocked_by_security > 0:
        return False
    if sequence_errors > 0 or conditions_blocked > 0:
        return False
    if negative_nrcs and negative_nrcs.issubset(EXHAUSTION_NEGATIVE_NRCS):
        return True
    return False


def _new_request_family_runtime_entry() -> dict[str, Any]:
    return {
        "executions": 0,
        "positive": 0,
        "negative": 0,
        "timeouts": 0,
        "errors": 0,
        "distinct_outcomes": set(),
        "last_outcome": None,
        "repeat_streak": 0,
        "reward_ema": 0.0,
        "penalty_ema": 0.0,
    }

@dataclass
class Individual:
    """Represents a test case in the genetic population."""
    data: bytes
    seed_index: int | None = None
    group_key: str | None = None
    family_key: str | None = None
    seed_meta: dict[str, Any] = field(default_factory=dict)
    reference_data: bytes = b""
    fitness: float = 0.0
    generation: int = 0
    parent_ids: list[str] = field(default_factory=list)
    mutation_history: list[str] = field(default_factory=list)
    mutation_details: list[dict[str, Any]] = field(default_factory=list)
    response_signature_ids: set[int] = field(default_factory=set)
    anomalies_found: int = 0
    executions: int = 0

    @property
    def id(self) -> str:
        return hashlib.sha256(self.data).hexdigest()[:16]


@dataclass
class FitnessResult:
    """Result of fitness evaluation from black-box testing.

    Uses externally observed response signatures, since we cannot
    instrument sealed automotive ECUs.
    """
    response_signature_ids: set[int]  # Hashed response patterns
    anomalies: int
    response_time_ms: float
    error: str | None = None
    nrc: int | None = None
    flow_key: str | None = None
    message_kind: str | None = None
    request_family_key: str | None = None
    request_variant_key: str | None = None
    state_signature: str | None = None


class GeneticFuzzer:
    """Genetic algorithm based fuzzer with response signature feedback.

    Black-box adaptation: Uses response signature feedback from observed
    responses, suitable for sealed automotive systems.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config

        # Population settings
        self._population_size = int(config.get("population_size", 100))
        self._elite_ratio = float(config.get("elite_ratio", 0.1))
        self._tournament_size = int(config.get("tournament_size", 3))

        # Mutation settings
        self._mutation_rate = float(config.get("mutation_rate", 0.1))
        self._mutation_rate_min = float(config.get("mutation_rate_min", 0.01))
        self._mutation_rate_max = float(config.get("mutation_rate_max", 0.5))
        self._adaptive_mutation = bool(config.get("adaptive_mutation", True))

        # Crossover settings
        self._crossover_rate = float(config.get("crossover_rate", 0.7))
        self._crossover_method = str(config.get("crossover_method", "two_point"))

        # Selection settings
        self._selection_method = str(config.get("selection_method", "tournament"))
        self._mutation_attempts = max(1, int(config.get("mutation_attempts", 4)))

        # State
        self._population: list[Individual] = []
        self._generation = 0
        self._global_response_signatures: set[int] = set()
        self._response_signature_counts: dict[int, int] = {}
        self._request_family_counts: dict[str, int] = {}
        self._request_variant_counts: dict[str, int] = {}
        self._state_signature_counts: dict[str, int] = {}
        self._outcome_counts: dict[str, int] = {}
        self._latency_bucket_counts: dict[str, int] = {}
        self._request_family_runtime: dict[str, dict[str, Any]] = {}
        self._feedback_by_group: dict[str, dict[str, Any]] = {}
        self._feedback_by_family: dict[str, dict[str, Any]] = {}
        self._security_families: dict[str, dict[str, Any]] = {}
        protocol_config = config.get("protocol_config")
        protocol_config_map = protocol_config if isinstance(protocol_config, dict) else {}
        variant_config = protocol_config_map.get("uds_variant") if isinstance(protocol_config_map.get("uds_variant"), dict) else {}
        self._configured_uds_variant: UdsVariant = build_uds_variant(protocol_config if isinstance(protocol_config, dict) else None)
        raw_privileged_sessions = (
            variant_config.get("privileged_sessions")
            if isinstance(variant_config.get("privileged_sessions"), list)
            else protocol_config_map.get("privileged_sessions")
        )
        self._explicit_privileged_sessions = isinstance(raw_privileged_sessions, list)
        self._configured_privileged_sessions = tuple(self._configured_uds_variant.privileged_sessions) if self._explicit_privileged_sessions else ()
        self._configured_security_pairs = {
            int(seed_subfunction) & 0x7F: int(key_subfunction) & 0x7F
            for seed_subfunction, key_subfunction in self._configured_uds_variant.security_pairs.items()
        }
        self._learned_privileged_session_evidence: dict[int, int] = {}
        self._learned_security_pairs: dict[int, int] = {}
        self._learned_security_pair_evidence: dict[int, dict[int, int]] = {}
        self._uds_variant: UdsVariant = self._configured_uds_variant
        self._feedback_epoch = 0
        self._security_cooldown_window_s = max(
            0.25,
            float(
                config.get(
                    "security_cooldown_delay_s",
                    config.get("security_cooldown_window", 1.0),
                )
            ),
        )
        initial_seed_subfunction, initial_key_subfunction = self._runtime_security_pair()
        self._runtime_state = _runtime_state_entry(
            initial_seed_subfunction,
            initial_key_subfunction,
        )
        self._runtime_objects: dict[str, dict[str, Any]] = {}
        self._runtime_request_feedback: dict[str, dict[str, Any]] = {}
        self._successful_request_chains: dict[str, list[str]] = {}
        self._fitness_component_ema = {
            key: 0.0
            for key in FITNESS_COMPONENT_KEYS
        }
        self._fitness_component_weights = {
            key: 1.0
            for key in FITNESS_COMPONENT_KEYS
        }
        self._best_fitness = 0.0
        self._stagnation_count = 0
        self._rng = random.Random(config.get("seed", int(time.time())))
        self._protocol_template = normalize_template_dict(config.get("protocol_template"))
        self._has_protocol_template = bool(self._protocol_template.get("fields"))
        self._protocol_hint = str(
            self._protocol_template.get("protocol_hint")
            or self._cfg.get("protocol")
            or ""
        ).strip().lower() or None
        self._protocol_mutator = default_protocol_mutator(self._protocol_hint)
        self._has_protocol_mutator = self._protocol_mutator is not None
        self._configured_mutators = [
            dict(item)
            for item in config.get("mutators", [])
            if isinstance(item, dict)
        ]
        self._has_configured_mutators = bool(self._configured_mutators)

        self._generation_times: list[float] = []
        self._last_generation_elites = 0
        self._last_generation_children = 0
        self._last_generation_crossover_children = 0
        self._last_generation_mutated_children = 0
        self._last_generation_clone_fills = 0

    def _create_individual(
        self,
        *,
        data: bytes,
        generation: int,
        seed_index: int | None = None,
        group_key: str | None = None,
        family_key: str | None = None,
        seed_meta: dict[str, Any] | None = None,
        reference_data: bytes | None = None,
        fitness: float = 0.0,
        parent_ids: list[str] | None = None,
        mutation_history: list[str] | None = None,
        mutation_details: list[dict[str, Any]] | None = None,
        response_signature_ids: set[int] | None = None,
        anomalies_found: int = 0,
    ) -> Individual:
        derived_group_key = group_key
        derived_family_key = family_key
        if derived_group_key is None and derived_family_key is None:
            derived_group_key, derived_family_key = _uds_request_keys(reference_data or data)
        return Individual(
            data=bytes(data),
            seed_index=seed_index,
            group_key=derived_group_key,
            family_key=derived_family_key,
            seed_meta=dict(seed_meta or {}),
            reference_data=bytes(reference_data or data),
            fitness=fitness,
            generation=generation,
            parent_ids=list(parent_ids or []),
            mutation_history=list(mutation_history or []),
            mutation_details=list(mutation_details or []),
            response_signature_ids=set(response_signature_ids or set()),
            anomalies_found=anomalies_found,
        )

    def _build_population_from_seed_records(
        self,
        seed_records: list[dict[str, Any]],
        *,
        generation: int,
        mutation_prefix: str,
    ) -> list[Individual]:
        population: list[Individual] = []
        seen_data: set[bytes] = set()

        for record in seed_records[:self._population_size]:
            if record["data"] in seen_data:
                continue
            population.append(
                self._create_individual(
                    data=record["data"],
                    generation=generation,
                    seed_index=record["seed_index"],
                    group_key=record["group_key"],
                    family_key=record["family_key"],
                    seed_meta=record["seed_meta"],
                    reference_data=record["reference_data"],
                )
            )
            seen_data.add(record["data"])

        mutation_fill_attempts = 0
        mutation_fill_limit = max(self._population_size * max(2, self._mutation_attempts), 1)
        while (
            len(population) < self._population_size
            and seed_records
            and mutation_fill_attempts < mutation_fill_limit
        ):
            mutation_fill_attempts += 1
            record = self._rng.choice(seed_records)
            mutated, strategy_name, detail = self.mutate(
                record["data"],
                mutation_rate=1.0,
                reference_data=record["reference_data"],
                seed_meta=record["seed_meta"],
                group_key=record["group_key"],
                family_key=record["family_key"],
            )
            if mutated == record["data"]:
                continue
            if mutated in seen_data:
                continue
            population.append(
                self._create_individual(
                    data=mutated,
                    generation=generation,
                    seed_index=record["seed_index"],
                    group_key=record["group_key"],
                    family_key=record["family_key"],
                    seed_meta=record["seed_meta"],
                    reference_data=record["reference_data"],
                    mutation_history=[f"{mutation_prefix}+{strategy_name}"],
                    mutation_details=([detail] if isinstance(detail, dict) else []),
                )
            )
            seen_data.add(mutated)

        random_fill_attempts = 0
        random_fill_limit = max(self._population_size * 10, 1)
        while len(population) < self._population_size and random_fill_attempts < random_fill_limit:
            random_fill_attempts += 1
            size = self._rng.randint(1, 64)
            data = bytes(self._rng.randint(0, 255) for _ in range(size))
            if data in seen_data:
                continue
            population.append(
                self._create_individual(
                    data=data,
                    generation=generation,
                    mutation_history=[f"{mutation_prefix}+random"],
                )
            )
            seen_data.add(data)

        refill_index = 0
        while len(population) < self._population_size and seed_records:
            record = seed_records[refill_index % len(seed_records)]
            population.append(
                self._create_individual(
                    data=record["data"],
                    generation=generation,
                    seed_index=record["seed_index"],
                    group_key=record["group_key"],
                    family_key=record["family_key"],
                    seed_meta=record["seed_meta"],
                    reference_data=record["reference_data"],
                )
            )
            refill_index += 1

        self._rng.shuffle(population)
        return population

    def _learn_security_pairs_from_seed_records(
        self,
        seed_records: list[dict[str, Any]],
    ) -> None:
        pending_seed_subfunction: int | None = None
        observed_pairs: set[tuple[int, int]] = set()
        ordered_records = sorted(
            seed_records,
            key=lambda item: int(item.get("seed_index", 0) or 0),
        )
        for record in ordered_records:
            payload = bytes(record.get("data") or b"")
            if len(payload) < 2 or int(payload[0]) != 0x27:
                continue
            subfunction = int(payload[1]) & 0x7F
            if len(payload) == 2:
                pending_seed_subfunction = subfunction
                self._ensure_security_family(subfunction)
                continue
            if pending_seed_subfunction is None or pending_seed_subfunction == subfunction:
                continue
            observed_pairs.add((pending_seed_subfunction, subfunction))
            pending_seed_subfunction = None
        for seed_subfunction, key_subfunction in sorted(observed_pairs):
            self._learn_security_pair(
                seed_subfunction=seed_subfunction,
                key_subfunction=key_subfunction,
                evidence=1,
            )

    def _learn_privileged_sessions_from_seed_records(
        self,
        seed_records: list[dict[str, Any]],
    ) -> None:
        pending_session: int | None = None
        observed_sessions: set[int] = set()
        ordered_records = sorted(
            seed_records,
            key=lambda item: int(item.get("seed_index", 0) or 0),
        )
        for record in ordered_records:
            payload = bytes(record.get("data") or b"")
            if len(payload) < 2:
                continue
            sid = int(payload[0])
            if sid == 0x10:
                session_type = int(payload[1]) & 0x7F
                pending_session = session_type if session_type != 0x01 else None
                continue
            if sid == 0x11:
                pending_session = None
                continue
            if pending_session is None:
                continue
            if sid in {0x27, 0x2E, 0x31}:
                observed_sessions.add(pending_session)
            elif sid == 0x22:
                observed_sessions.add(pending_session)
        for session_type in sorted(observed_sessions):
            self._learn_privileged_session(session_type, evidence=1)

    def _learn_privileged_session(
        self,
        session_type: int | None,
        *,
        evidence: int,
    ) -> None:
        if session_type is None:
            return
        normalized = int(session_type) & 0x7F
        if normalized <= 0 or normalized == 0x01:
            return
        previous_total = int(self._learned_privileged_session_evidence.get(normalized, 0) or 0)
        total = previous_total + max(1, int(evidence))
        self._learned_privileged_session_evidence[normalized] = total
        if total < 2 and evidence < 3:
            return
        if normalized in self._configured_privileged_sessions:
            return
        if previous_total >= 2:
            return
        self._refresh_uds_variant()

    def initialize(self, seeds: list[bytes] | list[Message]) -> None:
        """Initialize population from seed corpus."""
        self._generation = 0
        self._global_response_signatures = set()
        self._response_signature_counts = {}
        self._request_family_counts = {}
        self._request_variant_counts = {}
        self._state_signature_counts = {}
        self._outcome_counts = {}
        self._latency_bucket_counts = {}
        self._request_family_runtime = {}
        self._feedback_by_group = {}
        self._feedback_by_family = {}
        self._learned_privileged_session_evidence = {}
        self._learned_security_pairs = {}
        self._learned_security_pair_evidence = {}
        self._uds_variant = self._configured_uds_variant
        self._feedback_epoch = 0
        self._runtime_state = _runtime_state_entry()
        self._runtime_objects = {}
        self._runtime_request_feedback = {}
        self._successful_request_chains = {}
        self._last_generation_elites = 0
        self._last_generation_children = 0
        self._last_generation_crossover_children = 0
        self._last_generation_mutated_children = 0
        self._last_generation_clone_fills = 0
        seed_records = [_seed_record(seed, index) for index, seed in enumerate(seeds)]
        if self._protocol_hint == "uds":
            self._learn_privileged_sessions_from_seed_records(seed_records)
            self._learn_security_pairs_from_seed_records(seed_records)
        initial_seed_subfunction, initial_key_subfunction = self._runtime_security_pair()
        self._runtime_state = _runtime_state_entry(
            initial_seed_subfunction,
            initial_key_subfunction,
        )
        self._population = self._build_population_from_seed_records(
            seed_records,
            generation=0,
            mutation_prefix="initial",
        )

    def rebuild_population(self, seeds: list[bytes] | list[Message]) -> int:
        """Rebuild current population from seeds under the current template.

        This replaces the active population in place and drops all previous
        individuals. Runtime observation history stays intact.
        """
        current_generation = self._generation
        seed_records = [_seed_record(seed, index) for index, seed in enumerate(seeds)]
        self._population = self._build_population_from_seed_records(
            seed_records,
            generation=current_generation,
            mutation_prefix="rebuild",
        )

        self._best_fitness = 0.0
        self._stagnation_count = 0
        self._last_generation_elites = 0
        self._last_generation_children = 0
        self._last_generation_crossover_children = 0
        self._last_generation_mutated_children = 0
        self._last_generation_clone_fills = 0
        return len(self._population)

    def update_protocol_template(self, template: dict[str, Any] | None) -> None:
        normalized = normalize_template_dict(template)
        self._protocol_template = normalized
        self._has_protocol_template = bool(normalized.get("fields"))
        self._protocol_hint = str(
            normalized.get("protocol_hint")
            or self._cfg.get("protocol")
            or ""
        ).strip().lower() or None
        self._protocol_mutator = default_protocol_mutator(self._protocol_hint)
        self._has_protocol_mutator = self._protocol_mutator is not None

    def _feedback_context_for_mutation(
        self,
        *,
        group_key: str | None,
        family_key: str | None,
    ) -> dict[str, Any]:
        merged: dict[str, set[Any]] = {}
        for key in (
            "positive_read_dids",
            "negative_read_dids",
            "positive_write_dids",
            "negative_write_dids",
            "successful_write_values",
            "negative_write_values",
            "positive_routine_ids",
            "negative_routine_ids",
            "positive_routine_subfunctions",
            "negative_routine_subfunctions",
            "positive_routine_options",
            "negative_routine_options",
            "positive_security_keys",
            "negative_nrcs",
        ):
            merged[key] = set()
        family_feedback = self._feedback_by_family.get(str(family_key or ""))
        group_feedback = self._feedback_by_group.get(str(group_key or ""))
        for source in (family_feedback, group_feedback):
            if not isinstance(source, dict):
                continue
            for key, values in source.items():
                if key in merged and isinstance(values, set):
                    merged[key].update(values)
        context: dict[str, Any] = {}
        for key, values in merged.items():
            if not values:
                continue
            context[key] = sorted(values)
        runtime_state = self._runtime_state_snapshot()
        security_retry_allowed = bool(runtime_state.get("security_retry_allowed", True))
        group_session = group_feedback.get("active_session_type") if isinstance(group_feedback, dict) else None
        family_session = family_feedback.get("active_session_type") if isinstance(family_feedback, dict) else None
        if isinstance(group_session, int):
            context["active_session_type"] = group_session
        elif isinstance(family_session, int):
            context["active_session_type"] = family_session
        group_security_stage = _normalize_security_stage_hint(
            group_feedback.get("security_stage_hint") if isinstance(group_feedback, dict) else None,
            security_retry_allowed=security_retry_allowed,
        )
        family_security_stage = _normalize_security_stage_hint(
            family_feedback.get("security_stage_hint") if isinstance(family_feedback, dict) else None,
            security_retry_allowed=security_retry_allowed,
        )
        if group_security_stage is not None:
            context["security_stage_hint"] = group_security_stage
        elif family_security_stage is not None:
            context["security_stage_hint"] = family_security_stage
        context["runtime_state"] = runtime_state
        if "active_session_type" not in context:
            context["active_session_type"] = runtime_state["active_session_type"]
        runtime_security_stage = _normalize_security_stage_hint(
            runtime_state.get("security_stage_hint"),
            security_retry_allowed=security_retry_allowed,
        )
        if "security_stage_hint" not in context and runtime_security_stage is not None:
            context["security_stage_hint"] = runtime_security_stage
        context["security_retry_allowed"] = security_retry_allowed
        context["security_cooldown_remaining"] = int(runtime_state.get("security_cooldown_remaining", 0) or 0)
        context["security_cooldown_remaining_s"] = float(runtime_state.get("security_cooldown_remaining_s", 0.0) or 0.0)
        if isinstance(runtime_state.get("security_seed_subfunction"), int):
            context["security_seed_subfunction"] = int(runtime_state["security_seed_subfunction"])
        if isinstance(runtime_state.get("security_key_subfunction"), int):
            context["security_key_subfunction"] = int(runtime_state["security_key_subfunction"])
        context["uds_variant"] = self._uds_variant.to_summary()
        security_family_catalog = self._security_family_catalog_summary()
        if security_family_catalog:
            context["security_family_catalog"] = security_family_catalog
            active_seed_subfunction = runtime_state.get("security_seed_subfunction")
            try:
                active_family_key = _security_family_key(int(active_seed_subfunction))
            except (TypeError, ValueError):
                active_family_key = None
            if active_family_key:
                for item in security_family_catalog:
                    if str(item.get("family_key") or "") == active_family_key:
                        context["active_security_family"] = dict(item)
                        break
        catalog = self._runtime_object_catalog_summary()
        if catalog:
            context["runtime_object_catalog"] = catalog
        if self._runtime_request_feedback:
            context["runtime_request_feedback"] = {
                request_hex: {
                    "request_hex": str(item.get("request_hex") or request_hex),
                    "sid": int(item.get("sid", 0) or 0),
                    "positive_count": int(item.get("positive_count", 0) or 0),
                    "negative_count": int(item.get("negative_count", 0) or 0),
                    "negative_nrcs": sorted(int(value) for value in (item.get("negative_nrcs") or set())),
                    "blocked_by_session": int(item.get("blocked_by_session", 0) or 0),
                    "blocked_by_security": int(item.get("blocked_by_security", 0) or 0),
                    "sequence_errors": int(item.get("sequence_errors", 0) or 0),
                    "conditions_blocked": int(item.get("conditions_blocked", 0) or 0),
                    "preferred_session_types": sorted(int(value) for value in (item.get("preferred_session_types") or set())),
                    "preferred_security_seed_subfunctions": sorted(
                        int(value) for value in (item.get("preferred_security_seed_subfunctions") or set())
                    ),
                    "last_success_chain": list(item.get("last_success_chain") or []),
                }
                for request_hex, item in self._runtime_request_feedback.items()
                if request_hex and isinstance(item, dict)
            }
        preferred_sessions: set[int] = set()
        for entry in self._runtime_objects.values():
            for item in entry.get("preferred_session_types") or set():
                try:
                    preferred_sessions.add(int(item))
                except (TypeError, ValueError):
                    continue
        if preferred_sessions:
            context["preferred_session_types"] = sorted(preferred_sessions)
        if self._successful_request_chains:
            context["successful_request_chains"] = {
                str(request_hex): list(chain)
                for request_hex, chain in self._successful_request_chains.items()
                if request_hex and chain
            }
        for key in (
            "object_request_samples",
            "session_blocked_requests",
            "security_blocked_requests",
            "sequence_blocked_requests",
            "conditional_object_requests",
            "successful_object_requests",
        ):
            values = self._runtime_request_hexes(key)
            if values:
                context[key] = values
        return context

    def feedback_context_for_mutation(
        self,
        *,
        group_key: str | None,
        family_key: str | None,
    ) -> dict[str, Any]:
        return self._feedback_context_for_mutation(
            group_key=group_key,
            family_key=family_key,
        )

    def _ensure_feedback_targets(
        self,
        *,
        group_key: str | None,
        family_key: str | None,
    ) -> list[dict[str, Any]]:
        targets: list[dict[str, Any]] = []
        if isinstance(group_key, str) and group_key:
            targets.append(self._feedback_by_group.setdefault(group_key, _feedback_entry()))
        if isinstance(family_key, str) and family_key:
            targets.append(self._feedback_by_family.setdefault(family_key, _feedback_entry()))
        return targets

    def _runtime_state_snapshot(self) -> dict[str, Any]:
        retry_at_monotonic = float(self._runtime_state.get("security_retry_at_monotonic", 0.0) or 0.0)
        cooldown_remaining_s = max(0.0, retry_at_monotonic - time.monotonic())
        snapshot = {
            "feedback_epoch": self._feedback_epoch,
            "active_session_type": int(self._runtime_state.get("session_type", 0x01) or 0x01),
            "security_unlocked": bool(self._runtime_state.get("security_unlocked", False)),
            "security_retry_allowed": cooldown_remaining_s <= 0.0,
            "security_cooldown_remaining": int(math.ceil(cooldown_remaining_s)),
            "security_cooldown_remaining_s": cooldown_remaining_s,
            "recent_preconditions": list(self._runtime_state.get("recent_preconditions") or []),
        }
        stage_hint = _normalize_security_stage_hint(
            self._runtime_state.get("security_stage"),
            security_retry_allowed=(cooldown_remaining_s <= 0.0),
        )
        if stage_hint is not None:
            snapshot["security_stage_hint"] = stage_hint
        seed_subfunction = self._runtime_state.get("security_seed_subfunction")
        if isinstance(seed_subfunction, int):
            snapshot["security_seed_subfunction"] = seed_subfunction
        key_subfunction = self._runtime_state.get("security_key_subfunction")
        if isinstance(key_subfunction, int):
            snapshot["security_key_subfunction"] = key_subfunction
        return snapshot

    def _refresh_uds_variant(self) -> None:
        merged_pairs = dict(self._configured_security_pairs)
        for seed_subfunction, key_subfunction in self._learned_security_pairs.items():
            if int(seed_subfunction) & 0x7F in merged_pairs:
                continue
            merged_pairs[int(seed_subfunction) & 0x7F] = int(key_subfunction) & 0x7F
        privileged_sessions: list[int] = [int(item) & 0x7F for item in self._configured_privileged_sessions]
        for session_type in _learned_session_order(self._learned_privileged_session_evidence):
            if session_type in privileged_sessions:
                continue
            privileged_sessions.append(session_type)
        variant_config: dict[str, Any] = {
            "security_pairs": merged_pairs,
        }
        if privileged_sessions:
            variant_config["privileged_sessions"] = privileged_sessions
        self._uds_variant = build_uds_variant(variant_config)

    def _runtime_security_pair(self) -> tuple[int | None, int | None]:
        pairs = self._uds_variant.security_pairs
        if not pairs:
            return None, None
        seed_subfunction = sorted(int(item) & 0x7F for item in pairs)[0]
        key_subfunction = int(pairs.get(seed_subfunction, 0) or 0) & 0x7F
        if seed_subfunction <= 0 or key_subfunction <= 0:
            return None, None
        return seed_subfunction, key_subfunction

    def _pending_security_seed_subfunction(self) -> int | None:
        value = self._runtime_state.get("pending_security_seed_subfunction")
        if not isinstance(value, int):
            return None
        normalized = int(value) & 0x7F
        return normalized if normalized > 0 else None

    def _recent_security_seed_subfunction(self) -> int | None:
        for payload_hex in reversed(list(self._runtime_state.get("recent_preconditions") or [])):
            try:
                payload = bytes.fromhex(str(payload_hex))
            except ValueError:
                continue
            if len(payload) != 2 or int(payload[0]) != 0x27:
                continue
            return int(payload[1]) & 0x7F
        return None

    def _learn_security_pair(
        self,
        *,
        seed_subfunction: int,
        key_subfunction: int,
        evidence: int,
    ) -> None:
        normalized_seed = int(seed_subfunction) & 0x7F
        normalized_key = int(key_subfunction) & 0x7F
        if normalized_seed <= 0 or normalized_key <= 0 or normalized_seed == normalized_key:
            return
        if normalized_seed in self._configured_security_pairs:
            return
        candidates = self._learned_security_pair_evidence.setdefault(normalized_seed, {})
        candidates[normalized_key] = int(candidates.get(normalized_key, 0) or 0) + max(1, int(evidence))
        ranked_key, ranked_score = max(
            candidates.items(),
            key=lambda item: (int(item[1]), int(item[0])),
        )
        if ranked_score < 2 and evidence < 3:
            return
        if self._learned_security_pairs.get(normalized_seed) == ranked_key:
            return
        self._learned_security_pairs[normalized_seed] = ranked_key
        self._refresh_uds_variant()
        entry = self._ensure_security_family(normalized_seed)
        entry["key_subfunction"] = ranked_key

    def _classify_security_access(
        self,
        *,
        tx_data: bytes,
        rx_data: bytes | None,
        subfunction: int,
        is_positive: bool,
        is_negative: bool,
        nrc: int | None,
    ) -> tuple[str, int]:
        normalized_subfunction = int(subfunction) & 0x7F
        pending_seed_subfunction = self._pending_security_seed_subfunction()
        if pending_seed_subfunction is None:
            pending_seed_subfunction = self._recent_security_seed_subfunction()
        configured_seed_subfunctions = set(self._uds_variant.security_pairs)
        configured_seed_for_key: int | None = None
        for seed_subfunction, key_subfunction in self._uds_variant.security_pairs.items():
            if (int(key_subfunction) & 0x7F) == normalized_subfunction:
                configured_seed_for_key = int(seed_subfunction) & 0x7F
                break

        if normalized_subfunction in configured_seed_subfunctions:
            return "seed", normalized_subfunction
        if configured_seed_for_key is not None:
            if pending_seed_subfunction is not None:
                return "key", pending_seed_subfunction
            return "key", configured_seed_for_key

        if normalized_subfunction > 0 and (normalized_subfunction % 2) == 1:
            return "seed", normalized_subfunction
        if normalized_subfunction > 0 and (normalized_subfunction % 2) == 0:
            guessed_seed_subfunction = normalized_subfunction - 1
            if pending_seed_subfunction is not None and pending_seed_subfunction > 0:
                return "key", pending_seed_subfunction
            if guessed_seed_subfunction > 0:
                return "key", guessed_seed_subfunction

        if len(tx_data) <= 2:
            return "seed", normalized_subfunction
        if pending_seed_subfunction is not None:
            return "key", pending_seed_subfunction
        return "key", 0

    def _compact_success_chain(
        self,
        *,
        request_data: bytes,
        chain: list[str],
    ) -> list[str]:
        if not request_data or not chain:
            return list(chain)
        request_parsed = parse_uds_payload(bytes(request_data), direction="request")
        if str(request_parsed.get("kind") or "") != "request":
            return list(chain)
        target_sid = int(request_parsed.get("request_sid", request_parsed.get("sid", 0)) or 0)
        target_subfunction = int(request_data[1]) & 0x7F if len(request_data) >= 2 else 0
        target_seed_subfunction: int | None = None
        target_is_seed_request = target_sid == 0x27 and len(request_data) <= 2
        if target_is_seed_request:
            target_seed_subfunction = target_subfunction
        elif target_sid == 0x27:
            for seed_subfunction, key_subfunction in self._uds_variant.security_pairs.items():
                if (int(key_subfunction) & 0x7F) == target_subfunction:
                    target_seed_subfunction = int(seed_subfunction) & 0x7F
                    break
        target_routine_id = bytes(request_data[2:4]) if target_sid == 0x31 and len(request_data) >= 4 else b""
        latest_matching_routine_start: bytes | None = None
        compacted: list[bytes] = []
        seen: set[bytes] = set()

        def add(payload: bytes) -> None:
            if not payload or payload in seen:
                return
            seen.add(payload)
            compacted.append(payload)

        for item in chain:
            try:
                payload = bytes.fromhex(str(item))
            except ValueError:
                continue
            if not payload:
                continue
            sid = int(payload[0])
            if sid == 0x10:
                add(payload)
                continue
            if sid == 0x27:
                if len(payload) < 2:
                    continue
                subfunction = int(payload[1]) & 0x7F
                if target_sid == 0x27:
                    if target_is_seed_request:
                        continue
                    if len(payload) == 2 and (
                        target_seed_subfunction is None or subfunction == target_seed_subfunction
                    ):
                        add(payload)
                    continue
                add(payload)
                continue
            if sid == 0x31:
                if target_sid == 0x31 and target_subfunction in {0x02, 0x03} and len(payload) >= 4:
                    if (int(payload[1]) & 0x7F) == 0x01 and bytes(payload[2:4]) == target_routine_id:
                        latest_matching_routine_start = payload
                continue
        if latest_matching_routine_start is not None:
            add(latest_matching_routine_start)
        return [payload.hex() for payload in compacted]

    def _ensure_security_family(self, seed_subfunction: int) -> dict[str, Any]:
        key = _security_family_key(seed_subfunction)
        entry = self._security_families.get(key)
        resolved_key_subfunction = self._uds_variant.key_subfunction(seed_subfunction)
        if isinstance(entry, dict):
            if resolved_key_subfunction is not None:
                entry["key_subfunction"] = resolved_key_subfunction
            return entry
        entry = _security_family_entry(
            seed_subfunction,
            key_subfunction=resolved_key_subfunction,
        )
        self._security_families[key] = entry
        return entry

    def _security_family_catalog_summary(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for entry in self._security_families.values():
            if not isinstance(entry, dict):
                continue
            items.append(
                {
                    "family_key": str(entry.get("family_key") or ""),
                    "seed_subfunction": int(entry.get("seed_subfunction", 0) or 0),
                    "key_subfunction": int(entry.get("key_subfunction", 0) or 0),
                    "positive_keys": sorted(str(item) for item in (entry.get("positive_keys") or set()) if item),
                    "last_positive_key": str(entry.get("last_positive_key") or ""),
                    "seed_positive_count": int(entry.get("seed_positive_count", 0) or 0),
                    "key_positive_count": int(entry.get("key_positive_count", 0) or 0),
                    "invalid_key_count": int(entry.get("invalid_key_count", 0) or 0),
                    "lockout_count": int(entry.get("lockout_count", 0) or 0),
                    "delayed_count": int(entry.get("delayed_count", 0) or 0),
                    "session_block_count": int(entry.get("session_block_count", 0) or 0),
                    "bad_length_count": int(entry.get("bad_length_count", 0) or 0),
                    "need_seed_count": int(entry.get("need_seed_count", 0) or 0),
                    "exhausted": bool(entry.get("exhausted", False)),
                }
            )
        items.sort(key=lambda item: (item["seed_subfunction"], item["family_key"]))
        return items

    def _runtime_request_score(self, request: dict[str, Any]) -> tuple[int, int, int, int, int]:
        return (
            int(request.get("blocked_by_security", 0) or 0),
            int(request.get("blocked_by_session", 0) or 0),
            int(request.get("sequence_errors", 0) or 0),
            int(request.get("conditions_blocked", 0) or 0),
            int(request.get("positive_count", 0) or 0),
        )

    def _runtime_request_hexes(self, category: str) -> list[str]:
        selectors = {
            "object_request_samples": lambda item: True,
            "session_blocked_requests": lambda item: int(item.get("blocked_by_session", 0) or 0) > 0,
            "security_blocked_requests": lambda item: int(item.get("blocked_by_security", 0) or 0) > 0,
            "sequence_blocked_requests": lambda item: int(item.get("sequence_errors", 0) or 0) > 0,
            "conditional_object_requests": lambda item: int(item.get("conditions_blocked", 0) or 0) > 0,
            "successful_object_requests": lambda item: int(item.get("positive_count", 0) or 0) > 0,
        }
        selector = selectors.get(category)
        if selector is None:
            return []
        ranked: list[tuple[tuple[int, int, int, int, int], str]] = []
        for entry in self._runtime_objects.values():
            if bool(entry.get("exhausted", False)):
                continue
            requests = entry.get("requests")
            if not isinstance(requests, dict):
                continue
            for request in requests.values():
                if not isinstance(request, dict) or not selector(request):
                    continue
                request_hex = str(request.get("request_hex") or "").strip().lower()
                if not request_hex:
                    continue
                ranked.append((self._runtime_request_score(request), request_hex))
        ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)
        seen: set[str] = set()
        result: list[str] = []
        for _, request_hex in ranked:
            if request_hex in seen:
                continue
            seen.add(request_hex)
            result.append(request_hex)
        return result

    def _runtime_object_catalog_summary(self) -> list[dict[str, Any]]:
        catalog: list[dict[str, Any]] = []
        entries = sorted(
            self._runtime_objects.values(),
            key=lambda item: (
                int(not bool(item.get("exhausted", False))),
                int(item.get("blocked_by_security", 0) or 0),
                int(item.get("blocked_by_session", 0) or 0),
                int(item.get("positive_count", 0) or 0),
                str(item.get("key") or ""),
            ),
            reverse=True,
        )
        for entry in entries:
            requests = entry.get("requests")
            request_items: list[dict[str, Any]] = []
            if isinstance(requests, dict):
                ranked_requests = sorted(
                    (item for item in requests.values() if isinstance(item, dict)),
                    key=lambda item: (self._runtime_request_score(item), str(item.get("group_key") or "")),
                    reverse=True,
                )
                for request in ranked_requests:
                    request_items.append(
                        {
                            "group_key": str(request.get("group_key") or ""),
                            "sid": int(request.get("sid", 0) or 0),
                            "request_hex": str(request.get("request_hex") or ""),
                            "positive_count": int(request.get("positive_count", 0) or 0),
                            "negative_count": int(request.get("negative_count", 0) or 0),
                            "negative_nrcs": sorted(
                                int(item)
                                for item in (request.get("negative_nrcs") or set())
                            ),
                            "blocked_by_session": int(request.get("blocked_by_session", 0) or 0),
                            "blocked_by_security": int(request.get("blocked_by_security", 0) or 0),
                            "sequence_errors": int(request.get("sequence_errors", 0) or 0),
                            "conditions_blocked": int(request.get("conditions_blocked", 0) or 0),
                            "preferred_session_types": sorted(
                                int(item) for item in (request.get("preferred_session_types") or set())
                            ),
                            "preferred_security_seed_subfunctions": sorted(
                                int(item) for item in (request.get("preferred_security_seed_subfunctions") or set())
                            ),
                            "successful_request_hexes": sorted(
                                str(item) for item in (request.get("successful_request_hexes") or set()) if item
                            ),
                            "success_chains_by_request_hex": {
                                str(key): list(value)
                                for key, value in (request.get("success_chains_by_request_hex") or {}).items()
                                if key
                            },
                            "last_success_chain": list(request.get("last_success_chain") or []),
                        }
                    )
            catalog.append(
                {
                    "key": str(entry.get("key") or ""),
                    "kind": str(entry.get("kind") or ""),
                    "object_id": int(entry.get("object_id", 0) or 0),
                    "exhausted": bool(entry.get("exhausted", False)),
                    "positive_count": int(entry.get("positive_count", 0) or 0),
                    "negative_count": int(entry.get("negative_count", 0) or 0),
                    "negative_nrcs": sorted(int(item) for item in (entry.get("negative_nrcs") or set())),
                    "blocked_by_session": int(entry.get("blocked_by_session", 0) or 0),
                    "blocked_by_security": int(entry.get("blocked_by_security", 0) or 0),
                    "sequence_errors": int(entry.get("sequence_errors", 0) or 0),
                    "conditions_blocked": int(entry.get("conditions_blocked", 0) or 0),
                    "preferred_session_types": sorted(
                        int(item) for item in (entry.get("preferred_session_types") or set())
                    ),
                    "preferred_security_seed_subfunctions": sorted(
                        int(item) for item in (entry.get("preferred_security_seed_subfunctions") or set())
                    ),
                    "requires_security": entry.get("requires_security"),
                    "routine_running_hint": entry.get("routine_running_hint")
                    if isinstance(entry.get("routine_running_hint"), bool)
                    else None,
                    "successful_readback_values": sorted(
                        str(item) for item in (entry.get("successful_readback_values") or set()) if item
                    ),
                    "last_request_hex": entry.get("last_request_hex"),
                    "last_positive_request_hex": entry.get("last_positive_request_hex"),
                    "last_success_chain": list(entry.get("last_success_chain") or []),
                    "requests": request_items,
                }
            )
        return catalog

    def _remember_precondition(self, tx_data: bytes, *, reset_chain: bool = False) -> None:
        chain = [] if reset_chain else list(self._runtime_state.get("recent_preconditions") or [])
        payload_hex = bytes(tx_data).hex()
        if not chain or chain[-1] != payload_hex:
            chain.append(payload_hex)
        self._runtime_state["recent_preconditions"] = chain[-4:]

    def _ensure_runtime_object_request(
        self,
        *,
        tx_parsed: dict[str, Any],
        tx_data: bytes,
        group_key: str | None,
        family_key: str | None,
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        identity = _runtime_object_identity(tx_parsed)
        if identity is None:
            return None
        object_key, object_kind, object_id = identity
        entry = self._runtime_objects.setdefault(
            object_key,
            _runtime_object_entry(object_key=object_key, object_kind=object_kind, object_id=object_id),
        )
        request_key = str(group_key or family_key or f"uds:request:0x{int(tx_parsed.get('sid', 0) or 0):02x}")
        requests = entry.setdefault("requests", {})
        request = requests.get(request_key)
        if not isinstance(request, dict):
            request = {
                "group_key": request_key,
                "sid": int(tx_parsed.get("request_sid", tx_parsed.get("sid", 0)) or 0),
                "request_hex": bytes(tx_data).hex(),
                "positive_count": 0,
                "negative_count": 0,
                "negative_nrcs": set(),
                "blocked_by_session": 0,
                "blocked_by_security": 0,
                "sequence_errors": 0,
                "conditions_blocked": 0,
                "preferred_session_types": set(),
                "preferred_security_seed_subfunctions": set(),
                "successful_request_hexes": set(),
                "success_chains_by_request_hex": {},
                "last_success_chain": [],
            }
            requests[request_key] = request
        request["request_hex"] = bytes(tx_data).hex()
        return entry, request

    def _ensure_runtime_request_feedback(
        self,
        *,
        tx_parsed: dict[str, Any],
        tx_data: bytes,
    ) -> dict[str, Any]:
        request_hex = bytes(tx_data).hex()
        entry = self._runtime_request_feedback.get(request_hex)
        if isinstance(entry, dict):
            return entry
        entry = {
            "request_hex": request_hex,
            "sid": int(tx_parsed.get("request_sid", tx_parsed.get("sid", 0)) or 0),
            "positive_count": 0,
            "negative_count": 0,
            "negative_nrcs": set(),
            "blocked_by_session": 0,
            "blocked_by_security": 0,
            "sequence_errors": 0,
            "conditions_blocked": 0,
            "preferred_session_types": set(),
            "preferred_security_seed_subfunctions": set(),
            "last_success_chain": [],
        }
        self._runtime_request_feedback[request_hex] = entry
        return entry

    def observe_runtime_feedback(
        self,
        *,
        tx_data: bytes,
        rx_data: bytes | None,
        precondition_trace: list[dict[str, Any]] | None = None,
        error: str | None = None,
    ) -> None:
        if self._protocol_hint != "uds" or not tx_data:
            return
        self._feedback_epoch += 1
        group_key, family_key = _uds_request_keys(tx_data)
        targets = self._ensure_feedback_targets(group_key=group_key, family_key=family_key)
        if not targets:
            return

        tx_parsed = parse_uds_payload(bytes(tx_data), direction="request")
        if str(tx_parsed.get("kind") or "") != "request":
            return
        rx_parsed = parse_uds_payload(bytes(rx_data)) if isinstance(rx_data, (bytes, bytearray)) and rx_data else None
        is_positive = isinstance(rx_parsed, dict) and str(rx_parsed.get("kind") or "") == "positive_response"
        is_negative = isinstance(rx_parsed, dict) and str(rx_parsed.get("kind") or "") == "negative_response"
        nrc = int(rx_parsed.get("nrc", 0)) if is_negative and rx_parsed.get("nrc") is not None else None
        sid = int(tx_parsed.get("request_sid", tx_parsed.get("sid", 0)) or 0)
        runtime_state = self._runtime_state
        request_feedback = self._ensure_runtime_request_feedback(
            tx_parsed=tx_parsed,
            tx_data=tx_data,
        )
        observed_precondition_chain: list[str] = []
        for step in precondition_trace or []:
            if not isinstance(step, dict):
                continue
            payload_hex = step.get("tx_payload_hex")
            if payload_hex is None:
                tx_msg = step.get("tx_msg")
                if isinstance(tx_msg, Message):
                    payload_hex = tx_msg.data.hex()
            if payload_hex is None:
                continue
            try:
                payload = bytes.fromhex(str(payload_hex))
            except ValueError:
                continue
            if payload:
                observed_precondition_chain.append(payload.hex())

        if sid == 0x10:
            session_type = tx_parsed.get("session_type")
            try:
                session_value = int(session_type) if session_type is not None else None
            except (TypeError, ValueError):
                session_value = None
            if is_positive and session_value is not None:
                runtime_state["session_type"] = session_value
                runtime_state["security_unlocked"] = False if session_value == 0x01 else bool(runtime_state.get("security_unlocked", False))
                runtime_state["pending_security_seed_subfunction"] = None
                if session_value != 0x01:
                    self._learn_privileged_session(session_value, evidence=4)
                self._remember_precondition(tx_data, reset_chain=True)
        elif sid == 0x11 and is_positive:
            initial_seed_subfunction, initial_key_subfunction = self._runtime_security_pair()
            self._runtime_state = _runtime_state_entry(
                initial_seed_subfunction,
                initial_key_subfunction,
            )
            runtime_state = self._runtime_state
            for object_entry in self._runtime_objects.values():
                if isinstance(object_entry, dict) and str(object_entry.get("kind") or "") == "routine":
                    object_entry["routine_running_hint"] = None
        elif sid == 0x27:
            subfunction = int(tx_parsed.get("security_subfunction", 0) or 0)
            role, seed_subfunction = self._classify_security_access(
                tx_data=tx_data,
                rx_data=rx_data if isinstance(rx_data, (bytes, bytearray)) else None,
                subfunction=subfunction,
                is_positive=is_positive,
                is_negative=is_negative,
                nrc=nrc,
            )
            if role == "key" and seed_subfunction > 0:
                if is_positive:
                    self._learn_security_pair(
                        seed_subfunction=seed_subfunction,
                        key_subfunction=subfunction,
                        evidence=3,
                    )
                elif nrc in SECURITY_PAIR_SIGNAL_NRCS:
                    self._learn_security_pair(
                        seed_subfunction=seed_subfunction,
                        key_subfunction=subfunction,
                        evidence=security_pair_evidence_for_nrc(nrc),
                    )
            current_session = runtime_state.get("session_type")
            if is_positive:
                self._learn_privileged_session(current_session, evidence=3)
            elif nrc in PRIVILEGED_SESSION_SIGNAL_NRCS:
                self._learn_privileged_session(current_session, evidence=2)
            if role == "seed":
                runtime_state["security_seed_subfunction"] = int(subfunction) & 0x7F
            elif seed_subfunction > 0:
                runtime_state["security_seed_subfunction"] = seed_subfunction
            resolved_key_subfunction = (
                int(subfunction) & 0x7F
                if role == "key"
                else self._uds_variant.key_subfunction(seed_subfunction)
            )
            runtime_state["security_key_subfunction"] = (
                int(resolved_key_subfunction) & 0x7F
                if isinstance(resolved_key_subfunction, int) and int(resolved_key_subfunction) > 0
                else None
            )
            security_family = self._ensure_security_family(seed_subfunction) if seed_subfunction > 0 else None
            if is_positive and role == "seed":
                runtime_state["security_stage"] = "seed_issued"
                runtime_state["security_unlocked"] = False
                runtime_state["pending_security_seed_subfunction"] = int(subfunction) & 0x7F
                if isinstance(security_family, dict):
                    security_family["seed_positive_count"] = int(security_family.get("seed_positive_count", 0) or 0) + 1
                self._remember_precondition(tx_data)
            elif is_positive and role == "key":
                runtime_state["security_stage"] = "unlocked"
                runtime_state["security_unlocked"] = True
                runtime_state["pending_security_seed_subfunction"] = None
                runtime_state["security_retry_at_monotonic"] = 0.0
                runtime_state["security_retry_delay_s"] = 0.0
                if isinstance(security_family, dict):
                    security_family["key_positive_count"] = int(security_family.get("key_positive_count", 0) or 0) + 1
                    if len(tx_data) > 2:
                        key_hex = bytes(tx_data[2:]).hex()
                        security_family.setdefault("positive_keys", set()).add(key_hex)
                        security_family["last_positive_key"] = key_hex
                    security_family["exhausted"] = False
                self._remember_precondition(tx_data)
            elif is_negative:
                runtime_state["security_unlocked"] = False
                if role == "key":
                    runtime_state["pending_security_seed_subfunction"] = None
                security_stage = security_stage_from_nrc(nrc)
                if security_stage is not None:
                    runtime_state["security_stage"] = security_stage
                counter_name = security_family_counter_name(nrc)
                if counter_name and isinstance(security_family, dict):
                    security_family[counter_name] = int(security_family.get(counter_name, 0) or 0) + 1
                if security_stage_is_locked_out(security_stage):
                    previous_delay = float(runtime_state.get("security_retry_delay_s", 0.0) or 0.0)
                    retry_delay_s = (
                        min(5.0, previous_delay * 2.0)
                        if previous_delay > 0.0
                        else self._security_cooldown_window_s
                    )
                    runtime_state["security_retry_delay_s"] = retry_delay_s
                    runtime_state["security_retry_at_monotonic"] = time.monotonic() + retry_delay_s
                if isinstance(security_family, dict):
                    security_family["exhausted"] = _security_family_is_exhausted(security_family)

        routine_running_hint: bool | None = None
        if sid == 0x31:
            try:
                routine_subfunction_value = int(tx_parsed.get("subfunction"))
            except (TypeError, ValueError):
                routine_subfunction_value = None
            if is_positive and routine_subfunction_value == 0x01:
                routine_running_hint = True
            elif is_positive and routine_subfunction_value == 0x02:
                routine_running_hint = False
            elif is_negative and nrc == 0x24 and routine_subfunction_value == 0x01:
                routine_running_hint = True

        for entry in targets:
            if nrc is not None:
                entry["negative_nrcs"].add(int(nrc))
            if sid == 0x22:
                dids = list(tx_parsed.get("dids") or [])
                did = tx_parsed.get("did")
                if did is not None and not dids:
                    dids = [did]
                target_key = "positive_read_dids" if is_positive else "negative_read_dids"
                for item in dids:
                    try:
                        entry[target_key].add(int(item))
                    except (TypeError, ValueError):
                        continue
            elif sid == 0x10:
                session_type = tx_parsed.get("session_type")
                try:
                    session_value = int(session_type) if session_type is not None else None
                except (TypeError, ValueError):
                    session_value = None
                if is_positive and session_value is not None:
                    entry["active_session_type"] = session_value
            elif sid == 0x11:
                if is_positive:
                    entry["active_session_type"] = 0x01
            elif sid == 0x2E:
                did = tx_parsed.get("did")
                normalized_did = _int_or_none(did)
                if normalized_did is not None:
                    target_key = "positive_write_dids" if is_positive else "negative_write_dids"
                    entry[target_key].add(normalized_did)
                value = bytes(tx_data[3:]) if len(tx_data) > 3 else b""
                if value:
                    value_key = "successful_write_values" if is_positive else "negative_write_values"
                    entry[value_key].add(value.hex())
            elif sid == 0x31:
                routine_id = tx_parsed.get("routine_id")
                subfunction = tx_parsed.get("subfunction")
                option_record = bytes(tx_data[4:]) if len(tx_data) > 4 else b""
                normalized_routine_id = _int_or_none(routine_id)
                if normalized_routine_id is not None:
                    target_key = "positive_routine_ids" if is_positive else "negative_routine_ids"
                    entry[target_key].add(normalized_routine_id)
                normalized_subfunction = _int_or_none(subfunction)
                if normalized_subfunction is not None:
                    target_key = "positive_routine_subfunctions" if is_positive else "negative_routine_subfunctions"
                    entry[target_key].add(normalized_subfunction)
                option_key = "positive_routine_options" if is_positive else "negative_routine_options"
                entry[option_key].add(option_record.hex())
            elif sid == 0x27:
                subfunction = int(tx_parsed.get("security_subfunction", 0) or 0)
                if is_positive and role == "seed" and isinstance(rx_data, (bytes, bytearray)) and len(rx_data) > 2:
                    entry["security_stage_hint"] = "seed_issued"
                elif is_positive and role == "key":
                    if len(tx_data) > 2:
                        entry["positive_security_keys"].add(bytes(tx_data[2:]).hex())
                    entry["security_stage_hint"] = "unlocked"
                elif is_negative:
                    security_stage = security_stage_from_nrc(nrc)
                    if security_stage is not None:
                        entry["security_stage_hint"] = security_stage

        if is_positive:
            chain = self._compact_success_chain(
                request_data=tx_data,
                chain=observed_precondition_chain or list(runtime_state.get("recent_preconditions") or []),
            )
            if chain:
                self._successful_request_chains[bytes(tx_data).hex()] = list(chain)
                request_feedback["last_success_chain"] = list(chain)
            request_feedback["positive_count"] = int(request_feedback.get("positive_count", 0) or 0) + 1
            session_type = runtime_state.get("session_type")
            if isinstance(session_type, int):
                request_feedback.setdefault("preferred_session_types", set()).add(int(session_type))
            active_security_subfunction = runtime_state.get("security_seed_subfunction")
            if isinstance(active_security_subfunction, int):
                request_feedback.setdefault("preferred_security_seed_subfunctions", set()).add(int(active_security_subfunction) & 0x7F)
        elif is_negative:
            request_feedback["negative_count"] = int(request_feedback.get("negative_count", 0) or 0) + 1
            if nrc is not None:
                request_feedback.setdefault("negative_nrcs", set()).add(int(nrc))
                if nrc in SESSION_BLOCK_NRCS:
                    request_feedback["blocked_by_session"] = int(request_feedback.get("blocked_by_session", 0) or 0) + 1
                elif nrc in SECURITY_BLOCK_NRCS:
                    request_feedback["blocked_by_security"] = int(request_feedback.get("blocked_by_security", 0) or 0) + 1
                elif nrc in SEQUENCE_ERROR_NRCS:
                    request_feedback["sequence_errors"] = int(request_feedback.get("sequence_errors", 0) or 0) + 1
                elif nrc in CONDITIONS_BLOCKED_NRCS:
                    request_feedback["conditions_blocked"] = int(request_feedback.get("conditions_blocked", 0) or 0) + 1

        object_request = self._ensure_runtime_object_request(
            tx_parsed=tx_parsed,
            tx_data=tx_data,
            group_key=group_key,
            family_key=family_key,
        )
        if object_request is None:
            return

        object_entry, request_entry = object_request
        object_entry["last_request_hex"] = bytes(tx_data).hex()
        if sid == 0x31 and routine_running_hint is not None:
            object_entry["routine_running_hint"] = routine_running_hint
        if is_positive:
            object_entry["positive_count"] = int(object_entry.get("positive_count", 0) or 0) + 1
            request_entry["positive_count"] = int(request_entry.get("positive_count", 0) or 0) + 1
            request_hex = bytes(tx_data).hex()
            object_entry["last_positive_request_hex"] = request_hex
            if sid == 0x22 and isinstance(rx_data, (bytes, bytearray)) and len(rx_data) > 3:
                object_entry.setdefault("successful_readback_values", set()).add(bytes(rx_data[3:]).hex())
            request_entry.setdefault("successful_request_hexes", set()).add(request_hex)
            object_entry["exhausted"] = False
            session_type = runtime_state.get("session_type")
            if isinstance(session_type, int):
                object_entry.setdefault("preferred_session_types", set()).add(int(session_type))
                request_entry.setdefault("preferred_session_types", set()).add(int(session_type))
                if sid in {0x2E, 0x31}:
                    self._learn_privileged_session(session_type, evidence=3)
                elif sid == 0x22 and session_type != 0x01:
                    self._learn_privileged_session(session_type, evidence=1)
            if int(object_entry.get("blocked_by_security", 0) or 0) > 0:
                object_entry["requires_security"] = True
            if int(request_entry.get("blocked_by_security", 0) or 0) > 0:
                object_entry["requires_security"] = True
            chain = self._compact_success_chain(
                request_data=tx_data,
                chain=observed_precondition_chain or list(runtime_state.get("recent_preconditions") or []),
            )
            if chain:
                self._successful_request_chains[request_hex] = list(chain)
                object_entry["last_success_chain"] = chain
                request_entry["last_success_chain"] = chain
                request_entry.setdefault("success_chains_by_request_hex", {})[request_hex] = list(chain)
                preferred_security_families = object_entry.setdefault("preferred_security_seed_subfunctions", set())
                request_security_families = request_entry.setdefault("preferred_security_seed_subfunctions", set())
                for payload_hex in chain:
                    try:
                        payload = bytes.fromhex(str(payload_hex))
                    except ValueError:
                        continue
                    if not payload or int(payload[0]) != 0x27 or len(payload) < 2:
                        continue
                    if len(payload) == 2:
                        seed_subfunction = int(payload[1]) & 0x7F
                        preferred_security_families.add(seed_subfunction)
                        request_security_families.add(seed_subfunction)
            active_security_subfunction = runtime_state.get("security_seed_subfunction")
            if isinstance(active_security_subfunction, int):
                normalized_seed = int(active_security_subfunction) & 0x7F
                object_entry.setdefault("preferred_security_seed_subfunctions", set()).add(normalized_seed)
                request_entry.setdefault("preferred_security_seed_subfunctions", set()).add(normalized_seed)
            return

        if not is_negative:
            return

        object_entry["negative_count"] = int(object_entry.get("negative_count", 0) or 0) + 1
        request_entry["negative_count"] = int(request_entry.get("negative_count", 0) or 0) + 1
        if nrc is not None:
            object_entry.setdefault("negative_nrcs", set()).add(int(nrc))
            request_entry.setdefault("negative_nrcs", set()).add(int(nrc))
        if nrc in SESSION_BLOCK_NRCS:
            object_entry["blocked_by_session"] = int(object_entry.get("blocked_by_session", 0) or 0) + 1
            request_entry["blocked_by_session"] = int(request_entry.get("blocked_by_session", 0) or 0) + 1
            preferred_sessions = object_entry.setdefault("preferred_session_types", set())
            request_sessions = request_entry.setdefault("preferred_session_types", set())
            session_candidates = self._configured_privileged_sessions if self._explicit_privileged_sessions else tuple(
                _learned_session_order(self._learned_privileged_session_evidence)
            )
            for session_type in session_candidates:
                normalized_session = int(session_type) & 0x7F
                preferred_sessions.add(normalized_session)
                request_sessions.add(normalized_session)
        elif nrc in SECURITY_BLOCK_NRCS:
            object_entry["blocked_by_security"] = int(object_entry.get("blocked_by_security", 0) or 0) + 1
            request_entry["blocked_by_security"] = int(request_entry.get("blocked_by_security", 0) or 0) + 1
            object_entry["requires_security"] = True
            session_type = runtime_state.get("session_type")
            if isinstance(session_type, int):
                self._learn_privileged_session(session_type, evidence=2)
            preferred_sessions = object_entry.setdefault("preferred_session_types", set())
            request_sessions = request_entry.setdefault("preferred_session_types", set())
            session_candidates = self._configured_privileged_sessions if self._explicit_privileged_sessions else tuple(
                _learned_session_order(self._learned_privileged_session_evidence)
            )
            for session_type in session_candidates:
                normalized_session = int(session_type) & 0x7F
                preferred_sessions.add(normalized_session)
                request_sessions.add(normalized_session)
            active_security_subfunction = runtime_state.get("security_seed_subfunction")
            if isinstance(active_security_subfunction, int):
                normalized_seed = int(active_security_subfunction) & 0x7F
                object_entry.setdefault("preferred_security_seed_subfunctions", set()).add(normalized_seed)
                request_entry.setdefault("preferred_security_seed_subfunctions", set()).add(normalized_seed)
        elif nrc in SEQUENCE_ERROR_NRCS:
            object_entry["sequence_errors"] = int(object_entry.get("sequence_errors", 0) or 0) + 1
            request_entry["sequence_errors"] = int(request_entry.get("sequence_errors", 0) or 0) + 1
        elif nrc in CONDITIONS_BLOCKED_NRCS:
            object_entry["conditions_blocked"] = int(object_entry.get("conditions_blocked", 0) or 0) + 1
            request_entry["conditions_blocked"] = int(request_entry.get("conditions_blocked", 0) or 0) + 1
        object_entry["exhausted"] = _runtime_object_is_exhausted(object_entry)

    def evaluate_fitness(
        self,
        individual: Individual,
        result: FitnessResult,
    ) -> float:
        """Calculate fitness from black-box novelty and information gain."""
        individual.response_signature_ids.update(result.response_signature_ids)
        individual.executions += 1

        individual.anomalies_found += result.anomalies

        component_gains = {
            "response_signature": sum(
            self._consume_rarity(self._response_signature_counts, signature_id)
            for signature_id in sorted(result.response_signature_ids)
            ),
        }
        self._global_response_signatures.update(result.response_signature_ids)

        component_gains["request_variant"] = self._consume_rarity(
            self._request_variant_counts,
            result.request_variant_key,
        )
        component_gains["request_family"] = self._consume_rarity(
            self._request_family_counts,
            result.request_family_key,
        )
        component_gains["state_signature"] = self._consume_rarity(
            self._state_signature_counts,
            result.state_signature,
        )
        component_gains["outcome"] = self._consume_rarity(
            self._outcome_counts,
            self._outcome_key(result),
        )
        component_gains["latency"] = self._consume_rarity(
            self._latency_bucket_counts,
            self._latency_bucket(result.response_time_ms),
        )
        component_gains["anomaly"] = math.log1p(max(0, int(result.anomalies)))
        component_gains["archive"] = math.log1p(len(individual.response_signature_ids))
        family_adjustment = self._request_family_adjustment(result)
        self._record_request_family_feedback(result)
        self._update_fitness_component_weights(component_gains)
        outcome_adjustment = self._outcome_adjustment(result)

        fitness = sum(
            float(component_gains.get(key, 0.0)) * float(self._fitness_component_weights.get(key, 1.0))
            for key in FITNESS_COMPONENT_KEYS
        )
        fitness += outcome_adjustment + family_adjustment

        individual.fitness = fitness
        return fitness

    def _family_runtime_entry(self, family_key: str | None) -> dict[str, Any] | None:
        if not isinstance(family_key, str) or not family_key:
            return None
        entry = self._request_family_runtime.get(family_key)
        if isinstance(entry, dict):
            return entry
        entry = _new_request_family_runtime_entry()
        self._request_family_runtime[family_key] = entry
        return entry

    def _request_family_adjustment(self, result: FitnessResult) -> float:
        entry = self._family_runtime_entry(result.request_family_key)
        if not isinstance(entry, dict):
            return 0.0
        executions = int(entry.get("executions", 0) or 0)
        if executions <= 0:
            return 0.0
        positive = int(entry.get("positive", 0) or 0)
        negative = int(entry.get("negative", 0) or 0)
        timeouts = int(entry.get("timeouts", 0) or 0)
        errors = int(entry.get("errors", 0) or 0)
        distinct_outcome_count = len(set(entry.get("distinct_outcomes", set()) or set()))
        repeat_streak = int(entry.get("repeat_streak", 0) or 0)
        reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
        penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)

        score = 0.0
        score += min(1.25, reward_ema * 0.8)
        score -= min(1.75, penalty_ema * 0.8)
        if positive > 0:
            score += min(1.0, math.log1p(float(positive)) * 0.45)
        if distinct_outcome_count > 1:
            score += min(0.75, float(distinct_outcome_count - 1) * 0.25)
        if positive == 0 and distinct_outcome_count <= 1 and executions >= 3:
            score -= 0.75
        if errors > 0:
            score -= min(1.0, float(errors) * 0.25)
        if timeouts > 0 and positive == 0:
            score -= min(1.25, float(timeouts) * 0.3)
        if negative > 0 and positive == 0 and distinct_outcome_count <= 1:
            score -= min(0.75, float(negative) * 0.1)
        if repeat_streak > 0 and penalty_ema >= reward_ema:
            score -= min(0.75, float(repeat_streak) * 0.15)
        return min(2.0, max(-2.5, score))

    def _record_request_family_feedback(self, result: FitnessResult) -> None:
        entry = self._family_runtime_entry(result.request_family_key)
        if not isinstance(entry, dict):
            return
        entry["executions"] = int(entry.get("executions", 0) or 0) + 1
        outcome_key = self._outcome_key(result)
        distinct_outcomes = set(entry.get("distinct_outcomes", set()) or set())
        novelty = outcome_key not in distinct_outcomes
        distinct_outcomes.add(outcome_key)
        entry["distinct_outcomes"] = distinct_outcomes
        last_outcome = entry.get("last_outcome")
        if outcome_key == last_outcome:
            entry["repeat_streak"] = int(entry.get("repeat_streak", 0) or 0) + 1
        else:
            entry["repeat_streak"] = 0
        entry["last_outcome"] = outcome_key

        reward = 0.0
        penalty = 0.0
        message_kind = str(result.message_kind or "")

        if novelty:
            reward += 1.0
        if result.error:
            entry["errors"] = int(entry.get("errors", 0) or 0) + 1
            penalty += 2.0
        elif message_kind == "positive_response":
            entry["positive"] = int(entry.get("positive", 0) or 0) + 1
            reward += 2.0
        elif message_kind == "negative_response":
            entry["negative"] = int(entry.get("negative", 0) or 0) + 1
            reward += 0.5 if novelty else 0.0
        else:
            entry["timeouts"] = int(entry.get("timeouts", 0) or 0) + 1
            penalty += 1.5

        if not novelty and outcome_key == last_outcome:
            penalty += min(2.0, float(int(entry.get("repeat_streak", 0) or 0)) * 0.35)

        reward_ema = float(entry.get("reward_ema", 0.0) or 0.0)
        penalty_ema = float(entry.get("penalty_ema", 0.0) or 0.0)
        entry["reward_ema"] = (reward_ema * 0.8) + (reward * 0.2)
        entry["penalty_ema"] = (penalty_ema * 0.8) + (penalty * 0.2)

    def _update_fitness_component_weights(
        self,
        component_gains: dict[str, float],
    ) -> None:
        raw_weights: dict[str, float] = {}
        for key in FITNESS_COMPONENT_KEYS:
            gain = max(0.0, float(component_gains.get(key, 0.0)))
            current = float(self._fitness_component_ema.get(key, 0.0))
            updated = (current * 0.85) + (min(gain, 4.0) * 0.15)
            self._fitness_component_ema[key] = updated
            raw_weights[key] = 1.0 / (0.5 + updated)

        average_weight = sum(raw_weights.values()) / max(1, len(raw_weights))
        for key, raw in raw_weights.items():
            normalized = raw / average_weight if average_weight > 0 else 1.0
            self._fitness_component_weights[key] = min(2.5, max(0.5, normalized))

    def _consume_rarity(self, counts: dict[Any, int], key: Any) -> float:
        if key is None:
            return 0.0
        if isinstance(key, str) and not key:
            return 0.0
        current = int(counts.get(key, 0) or 0)
        counts[key] = current + 1
        return 1.0 / math.sqrt(current + 1.0)

    def _outcome_key(self, result: FitnessResult) -> str:
        if result.error:
            return f"error:{result.error}"
        message_kind = str(result.message_kind or "no_response")
        flow_key = str(result.flow_key or "")
        nrc_text = f":nrc=0x{int(result.nrc):02x}" if result.nrc is not None else ""
        flow_text = f":flow={flow_key}" if flow_key else ""
        return f"{message_kind}{nrc_text}{flow_text}"

    def _latency_bucket(self, response_time_ms: float) -> str:
        latency = max(1.0, float(response_time_ms))
        return f"log2ms:{int(math.floor(math.log2(latency)))}"

    def _outcome_adjustment(self, result: FitnessResult) -> float:
        if result.anomalies > 0:
            return 1.5
        if result.error:
            return -0.25

        message_kind = str(result.message_kind or "")
        if message_kind == "positive_response":
            return 1.25

        nrc = result.nrc
        return outcome_adjustment_for_nrc(nrc)

    def select_parents(self) -> tuple[Individual, Individual]:
        """Select two parents for crossover."""
        selector = self._roulette_select if self._selection_method == "roulette" else self._tournament_select
        parent1 = selector()
        if len(self._population) <= 1:
            return parent1, parent1
        parent2 = self._select_diverse_mate(parent1, selector)
        return parent1, parent2

    def _select_diverse_mate(
        self,
        parent1: Individual,
        selector: Any,
    ) -> Individual:
        alternatives = [item for item in self._population if item.id != parent1.id]
        if not alternatives:
            return parent1
        if self._protocol_hint == "uds":
            same_group = [
                item
                for item in alternatives
                if bool(parent1.group_key) and item.group_key == parent1.group_key
            ]
            same_family = [
                item
                for item in alternatives
                if bool(parent1.family_key) and item.family_key == parent1.family_key
            ]
            candidate_pool = same_group or same_family or alternatives
            ranked_candidates = sorted(
                candidate_pool,
                key=lambda item: (
                    item.fitness,
                    len(item.response_signature_ids),
                    item.id,
                ),
                reverse=True,
            )
            shortlist = ranked_candidates[: min(8, len(ranked_candidates))]
            return max(
                shortlist,
                key=lambda item: (
                    self._mate_distance_score(parent1, item),
                    item.fitness,
                    item.id,
                ),
            )

        for _ in range(min(len(self._population), 8)):
            candidate = selector()
            if candidate.id != parent1.id:
                return candidate

        return self._rng.choice(alternatives)

    def _mate_distance_score(self, left: Individual, right: Individual) -> int:
        if left.id == right.id:
            return -1
        min_len = min(len(left.data), len(right.data))
        if min_len <= 0:
            return 0
        if self._protocol_hint == "uds":
            offsets = self._template_mutable_offsets(min_len)
            if offsets:
                return len(self._differing_offsets(left.data, right.data, offsets))
        return len(self._differing_offsets(left.data, right.data, list(range(min_len))))

    def _tournament_select(self) -> Individual:
        """Tournament selection."""
        candidates = self._rng.sample(
            self._population,
            min(self._tournament_size, len(self._population)),
        )
        return max(candidates, key=lambda x: x.fitness)

    def _roulette_select(self) -> Individual:
        """Roulette wheel selection."""
        total_fitness = sum(max(0.1, ind.fitness) for ind in self._population)
        if total_fitness <= 0:
            return self._rng.choice(self._population)

        pick = self._rng.uniform(0, total_fitness)
        current = 0.0
        for ind in self._population:
            current += max(0.1, ind.fitness)
            if current >= pick:
                return ind
        return self._population[-1]

    def _template_mutable_offsets(self, limit: int) -> list[int]:
        summary = self._protocol_template.get("blackbox_summary")
        if not isinstance(summary, dict):
            return [offset for offset in range(1, max(1, limit))]
        ranges = summary.get("mutable_ranges")
        if not isinstance(ranges, list):
            return [offset for offset in range(1, max(1, limit))]
        offsets: set[int] = set()
        for item in ranges:
            if not isinstance(item, dict):
                continue
            try:
                start = max(0, int(item.get("offset", 0)))
                length = max(0, int(item.get("length", 0)))
            except (TypeError, ValueError):
                continue
            for offset in range(start, min(limit, start + length)):
                if offset > 0:
                    offsets.add(offset)
        if offsets:
            return sorted(offsets)
        return [offset for offset in range(1, max(1, limit))]

    def _effective_uds_reference(self, data: bytes, reference_data: bytes) -> bytes:
        current = bytes(data or b"")
        reference = bytes(reference_data or b"")
        if not reference:
            return current
        if not current:
            return reference
        if int(current[0]) != int(reference[0]):
            return current
        return reference

    def _uds_runtime_mutable_offsets(
        self,
        data: bytes,
        *,
        reference_data: bytes,
        feedback_context: dict[str, Any],
    ) -> list[int] | None:
        reference = self._effective_uds_reference(data, reference_data)
        return uds_runtime_mutable_offsets(
            reference,
            meta={
                "reference_data": reference,
                "feedback_context": dict(feedback_context or {}),
            },
        )

    def _uds_structural_offsets(self, limit: int, entries: list[dict[str, Any]]) -> list[int]:
        offsets = set(self._template_mutable_offsets(limit))
        for entry in entries:
            reference = self._effective_uds_reference(
                bytes(entry.get("data") or b""),
                bytes(entry.get("reference_data") or b""),
            )
            if len(reference) >= 4 and int(reference[0]) == 0x31:
                subfunction = int(reference[1]) & 0x7F
                if subfunction in {0x02, 0x03}:
                    return []
                if subfunction == 0x01:
                    bounded = {offset for offset in range(4, min(limit, len(reference)))}
                    if not bounded:
                        return []
                    offsets &= bounded
                    if not offsets:
                        return []
                    continue
            runtime_offsets = self._uds_runtime_mutable_offsets(
                bytes(entry.get("data") or b""),
                reference_data=reference,
                feedback_context=dict(entry.get("feedback_context") or {}),
            )
            if runtime_offsets is None:
                continue
            bounded = {
                int(offset)
                for offset in runtime_offsets
                if 0 <= int(offset) < limit
            }
            if not bounded:
                return []
            offsets &= bounded
            if not offsets:
                return []
        return sorted(offsets)

    def _select_elites(self, elite_count: int) -> list[Individual]:
        if self._protocol_hint != "uds":
            return list(self._population[:elite_count])
        family_best: dict[str, Individual] = {}
        for individual in self._population:
            family_key = str(individual.family_key or "")
            if not family_key or family_key in family_best:
                continue
            family_best[family_key] = individual
        capped_count = max(
            elite_count,
            min(len(family_best), max(elite_count, self._population_size // 4)),
        )
        selected: list[Individual] = list(family_best.values())
        selected.sort(key=lambda item: item.fitness, reverse=True)
        if len(selected) < capped_count:
            selected_ids = {item.id for item in selected}
            for individual in self._population:
                if individual.id in selected_ids:
                    continue
                selected.append(individual)
                selected_ids.add(individual.id)
                if len(selected) >= capped_count:
                    break
        return selected[:capped_count]

    def _differing_offsets(self, left: bytes, right: bytes, offsets: list[int] | None = None) -> list[int]:
        limit = min(len(left), len(right))
        candidates = offsets if isinstance(offsets, list) else list(range(limit))
        return [offset for offset in candidates if 0 <= offset < limit and left[offset] != right[offset]]

    def _crossover_uds_family(self, parent1: Individual, parent2: Individual) -> tuple[bytes, bytes]:
        d1, d2 = bytes(parent1.data), bytes(parent2.data)
        min_len = min(len(d1), len(d2))
        if min_len < 2:
            return d1, d2

        mutable_offsets = self._uds_structural_offsets(
            min_len,
            [
                {
                    "data": d1,
                    "reference_data": parent1.reference_data or d1,
                    "feedback_context": self._feedback_context_for_mutation(
                        group_key=parent1.group_key,
                        family_key=parent1.family_key,
                    ),
                },
                {
                    "data": d2,
                    "reference_data": parent2.reference_data or d2,
                    "feedback_context": self._feedback_context_for_mutation(
                        group_key=parent2.group_key,
                        family_key=parent2.family_key,
                    ),
                },
            ],
        )
        if not mutable_offsets:
            return d1, d2
        differing_offsets = self._differing_offsets(d1, d2, mutable_offsets)
        if not differing_offsets:
            return d1, d2

        child1 = bytearray(d1)
        child2 = bytearray(d2)
        changed = False
        for offset in differing_offsets:
            if self._rng.random() < 0.5:
                if child1[offset] != d2[offset] or child2[offset] != d1[offset]:
                    changed = True
                child1[offset] = d2[offset]
                child2[offset] = d1[offset]
        if not changed:
            pivot = self._rng.choice(differing_offsets)
            child1[pivot] = d2[pivot]
            child2[pivot] = d1[pivot]
        return bytes(child1), bytes(child2)

    def _single_point_crossover(self, d1: bytes, d2: bytes, min_len: int) -> tuple[bytes, bytes]:
        point = self._rng.randint(1, min_len - 1)
        return d1[:point] + d2[point:], d2[:point] + d1[point:]

    def _two_point_crossover(self, d1: bytes, d2: bytes, min_len: int) -> tuple[bytes, bytes]:
        if min_len < 3:
            return self._single_point_crossover(d1, d2, min_len)
        p1 = self._rng.randint(0, min_len - 2)
        p2 = self._rng.randint(p1 + 1, min_len)
        return d1[:p1] + d2[p1:p2] + d1[p2:], d2[:p1] + d1[p1:p2] + d2[p2:]

    def _uniform_crossover(self, d1: bytes, d2: bytes, min_len: int) -> tuple[bytes, bytes]:
        differing_offsets = self._differing_offsets(d1, d2, list(range(min_len)))
        if not differing_offsets:
            return d1, d2
        child1_prefix = bytearray(d1[:min_len])
        child2_prefix = bytearray(d2[:min_len])
        changed = False
        for index in differing_offsets:
            if self._rng.random() < 0.5:
                child1_prefix[index] = d2[index]
                child2_prefix[index] = d1[index]
                changed = True
        if not changed:
            pivot = self._rng.choice(differing_offsets)
            child1_prefix[pivot] = d2[pivot]
            child2_prefix[pivot] = d1[pivot]
        return bytes(child1_prefix) + d1[min_len:], bytes(child2_prefix) + d2[min_len:]

    def _crossover_has_effect(
        self,
        parent1_data: bytes,
        parent2_data: bytes,
        child1_data: bytes,
        child2_data: bytes,
    ) -> bool:
        return child1_data != parent1_data or child2_data != parent2_data

    def crossover(self, parent1: Individual, parent2: Individual) -> tuple[bytes, bytes]:
        """Perform crossover between two parents."""
        if self._rng.random() > self._crossover_rate:
            return parent1.data, parent2.data

        d1, d2 = parent1.data, parent2.data
        min_len = min(len(d1), len(d2))

        if min_len < 2:
            return d1, d2
        if self._protocol_hint == "uds":
            same_group = bool(parent1.group_key) and parent1.group_key == parent2.group_key
            same_family = bool(parent1.family_key) and parent1.family_key == parent2.family_key
            if same_group or (same_family and (not parent1.group_key or not parent2.group_key)):
                return self._crossover_uds_family(parent1, parent2)
            return d1, d2

        if self._crossover_method == "single_point":
            child1, child2 = self._single_point_crossover(d1, d2, min_len)
        elif self._crossover_method == "two_point":
            child1, child2 = self._two_point_crossover(d1, d2, min_len)
        elif self._crossover_method == "uniform":
            child1, child2 = self._uniform_crossover(d1, d2, min_len)
        else:
            child1, child2 = self._two_point_crossover(d1, d2, min_len)

        if self._crossover_has_effect(d1, d2, child1, child2):
            return child1, child2

        return d1, d2

    def mutate(
        self,
        data: bytes,
        mutation_rate: float | None = None,
        *,
        reference_data: bytes | None = None,
        seed_meta: dict[str, Any] | None = None,
        group_key: str | None = None,
        family_key: str | None = None,
    ) -> tuple[bytes, str, dict[str, Any] | None]:
        """Mutate data with adaptive mutation rate."""
        if mutation_rate is None:
            mutation_rate = self._get_adaptive_mutation_rate()

        if self._rng.random() > mutation_rate:
            return data, "none", None

        context = {
            "reference_data": bytes(reference_data or data),
            "seed_meta": dict(seed_meta or {}),
            "group_key": group_key,
            "family_key": family_key,
            "feedback_context": self._feedback_context_for_mutation(
                group_key=group_key,
                family_key=family_key,
            ),
        }

        # Choose mutation strategy
        strategies = [
            ("bitflip", self._mutate_bitflip, 1.0),
            ("byte_flip", self._mutate_byte_flip, 1.0),
            ("arith", self._mutate_arithmetic, 1.0),
            ("interesting", self._mutate_interesting, 1.2),
            ("havoc", self._mutate_havoc, 1.0),
            ("splice", self._mutate_splice, 0.8),
        ]
        if self._has_protocol_mutator:
            strategies.append(("protocol", self._mutate_protocol_aware, 3.0))
        if self._has_protocol_template:
            strategies.append(("template", self._mutate_template, 8.0))
        if self._has_configured_mutators:
            strategies.append(("configured", self._mutate_configured_mutators, 2.5))

        remaining_strategies = list(strategies)
        attempt_budget = min(
            len(remaining_strategies),
            self._mutation_attempts + min(self._stagnation_count, 3),
        )
        for _ in range(attempt_budget):
            strategy_name, strategy_fn = self._weighted_strategy_choice(remaining_strategies)
            mutated, detail = strategy_fn(data, context)
            if mutated != data:
                return mutated, self._resolved_mutation_name(strategy_name, detail), detail
            remaining_strategies = [item for item in remaining_strategies if item[0] != strategy_name]
        return data, "none", None

    def _resolved_mutation_name(
        self,
        strategy_name: str,
        detail: dict[str, Any] | None,
    ) -> str:
        detail_type = self._resolved_mutation_detail_type(detail)
        if strategy_name in {"protocol", "configured"} and detail_type and detail_type != "configured":
            return detail_type
        return strategy_name

    def _resolved_mutation_detail_type(self, detail: dict[str, Any] | None) -> str:
        if not isinstance(detail, dict):
            return ""
        detail_type = str(detail.get("type") or "").strip().lower()
        if detail_type != "configured":
            return detail_type
        ops = detail.get("ops")
        if isinstance(ops, list):
            for item in ops:
                if not isinstance(item, dict):
                    continue
                op_type = str(item.get("type") or "").strip().lower()
                if op_type and op_type != "configured":
                    return op_type
        return detail_type

    def _weighted_strategy_choice(
        self,
        strategies: list[tuple[str, Any, float]],
    ) -> tuple[str, Any]:
        total = sum(max(0.0, float(weight)) for _, _, weight in strategies)
        if total <= 0:
            name, fn, _ = self._rng.choice(strategies)
            return name, fn

        pick = self._rng.uniform(0.0, total)
        acc = 0.0
        for name, fn, weight in strategies:
            acc += max(0.0, float(weight))
            if acc >= pick:
                return name, fn

        name, fn, _ = strategies[-1]
        return name, fn

    def _get_adaptive_mutation_rate(self) -> float:
        """Calculate adaptive mutation rate based on progress."""
        if not self._adaptive_mutation:
            return self._mutation_rate

        rate = self._mutation_rate * (1.0 + min(self._stagnation_count, 8) * 0.15)

        return max(self._mutation_rate_min, min(self._mutation_rate_max, rate))

    def _mutate_template(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        if not self._has_protocol_template:
            return data, None
        reference_data = bytes(context.get("reference_data") or data)
        if self._protocol_hint == "uds":
            reference_data = self._effective_uds_reference(data, reference_data)
        mutated, detail = template_mutate(
            data,
            self._protocol_template,
            self._rng,
            max_mutations=3,
            protocol_hint=self._protocol_hint,
            reference_data=reference_data,
        )
        if detail.get("applied"):
            return mutated, detail
        return data, detail

    def _mutate_protocol_aware(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        if not self._has_protocol_mutator or self._protocol_mutator is None:
            return data, None
        reference_data = bytes(context.get("reference_data") or data)
        if self._protocol_hint == "uds":
            reference_data = self._effective_uds_reference(data, reference_data)
        mutation = mutate_bytes(
            data,
            [self._protocol_mutator],
            self._rng,
            protocol=self._protocol_hint,
            meta={
                "protocol": self._protocol_hint,
                "protocol_template": self._protocol_template if self._has_protocol_template else None,
                "group_key": context.get("group_key"),
                "family_key": context.get("family_key"),
                "reference_data": reference_data,
                "feedback_context": dict(context.get("feedback_context") or {}),
            },
        )
        detail = mutation.ops[0] if mutation.ops else None
        return mutation.mutated, detail

    def _mutate_configured_mutators(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        if not self._has_configured_mutators:
            return data, None
        reference_data = bytes(context.get("reference_data") or data)
        if self._protocol_hint == "uds":
            reference_data = self._effective_uds_reference(data, reference_data)
        mutation = mutate_bytes(
            data,
            self._configured_mutators,
            self._rng,
            protocol=self._protocol_hint,
            meta={
                "protocol": self._protocol_hint,
                "protocol_template": self._protocol_template if self._has_protocol_template else None,
                "reference_data": reference_data,
                "group_key": context.get("group_key"),
                "family_key": context.get("family_key"),
                "feedback_context": dict(context.get("feedback_context") or {}),
            },
        )
        if mutation.mutated == data or not mutation.ops:
            return data, None
        if len(mutation.ops) == 1 and isinstance(mutation.ops[0], dict):
            return mutation.mutated, dict(mutation.ops[0])
        detail = {
            "type": "configured",
            "ops": list(mutation.ops),
        }
        return mutation.mutated, {
            "type": self._resolved_mutation_detail_type(detail) or "configured",
            "ops": list(mutation.ops),
        }

    def _mutate_bitflip(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        """Flip random bits."""
        if not data:
            return data, None
        arr = bytearray(data)
        mutable_offsets = self._uds_runtime_mutable_offsets(
            data,
            reference_data=bytes(context.get("reference_data") or data),
            feedback_context=dict(context.get("feedback_context") or {}),
        ) if self._protocol_hint == "uds" else None
        if mutable_offsets == []:
            return data, None
        offset_pool = (
            [offset for offset in mutable_offsets if 0 <= int(offset) < len(arr)]
            if isinstance(mutable_offsets, list) and mutable_offsets
            else list(range(len(arr)))
        )
        if not offset_pool:
            return data, None
        num_flips = self._rng.randint(1, 8)
        for _ in range(num_flips):
            pos = self._rng.choice(offset_pool)
            bit = self._rng.randint(0, 7)
            arr[pos] ^= (1 << bit)
        return bytes(arr), {"type": "bitflip", "flips": num_flips}

    def _mutate_byte_flip(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        """Flip entire bytes."""
        if not data:
            return data, None
        arr = bytearray(data)
        mutable_offsets = self._uds_runtime_mutable_offsets(
            data,
            reference_data=bytes(context.get("reference_data") or data),
            feedback_context=dict(context.get("feedback_context") or {}),
        ) if self._protocol_hint == "uds" else None
        if mutable_offsets == []:
            return data, None
        offset_pool = (
            [offset for offset in mutable_offsets if 0 <= int(offset) < len(arr)]
            if isinstance(mutable_offsets, list) and mutable_offsets
            else list(range(len(arr)))
        )
        if not offset_pool:
            return data, None
        num_flips = self._rng.randint(1, max(1, len(arr) // 8))
        for _ in range(num_flips):
            pos = self._rng.choice(offset_pool)
            arr[pos] ^= 0xFF
        return bytes(arr), {"type": "byte_flip", "flips": num_flips}

    def _mutate_arithmetic(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        """Add/subtract small values."""
        if not data:
            return data, None
        arr = bytearray(data)
        mutable_offsets = self._uds_runtime_mutable_offsets(
            data,
            reference_data=bytes(context.get("reference_data") or data),
            feedback_context=dict(context.get("feedback_context") or {}),
        ) if self._protocol_hint == "uds" else None
        if mutable_offsets == []:
            return data, None
        offset_pool = (
            [offset for offset in mutable_offsets if 0 <= int(offset) < len(arr)]
            if isinstance(mutable_offsets, list) and mutable_offsets
            else list(range(len(arr)))
        )
        if not offset_pool:
            return data, None
        pos = self._rng.choice(offset_pool)
        delta = self._rng.choice([-35, -1, 1, 35])
        arr[pos] = (arr[pos] + delta) & 0xFF
        return bytes(arr), {"type": "arith", "offset": pos, "delta": delta}

    def _mutate_interesting(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        """Insert interesting values."""
        if not data:
            return data, None
        if self._protocol_hint == "uds":
            mutated, detail = uds_interesting_values(
                data,
                self._rng,
                meta={
                    "reference_data": bytes(context.get("reference_data") or data),
                    "feedback_context": dict(context.get("feedback_context") or {}),
                },
            )
            if detail.get("width") or detail.get("replaced", False):
                return mutated, detail
            return data, None

        interesting_8 = [0, 1, 16, 32, 64, 100, 127, 128, 255]
        interesting_16 = [0, 128, 255, 256, 512, 1000, 1024, 4096, 32767, 65535]
        interesting_32 = [0, 1, 32768, 65535, 65536, 100663045, 2147483647, 4294967295]

        arr = bytearray(data)
        choice = self._rng.randint(0, 2)
        actual_width = 1
        if choice == 2 and len(arr) >= 4:
            pos = self._rng.randint(0, len(arr) - 4)
            val = self._rng.choice(interesting_32)
            arr[pos:pos+4] = val.to_bytes(4, self._rng.choice(["big", "little"]))
            actual_width = 4
        elif choice == 1 and len(arr) >= 2:
            pos = self._rng.randint(0, len(arr) - 2)
            val = self._rng.choice(interesting_16)
            arr[pos:pos+2] = val.to_bytes(2, self._rng.choice(["big", "little"]))
            actual_width = 2
        else:
            pos = self._rng.randint(0, len(arr) - 1)
            arr[pos] = self._rng.choice(interesting_8)

        return bytes(arr), {"type": "interesting", "offset": pos, "width": actual_width}

    def _mutate_havoc(self, data: bytes, context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        """AFL-style havoc mutation - multiple random operations."""
        if not data:
            return bytes([self._rng.randint(0, 255)]), {"type": "havoc", "ops": 1}

        arr = bytearray(data)
        mutable_offsets = self._uds_runtime_mutable_offsets(
            data,
            reference_data=bytes(context.get("reference_data") or data),
            feedback_context=dict(context.get("feedback_context") or {}),
        ) if self._protocol_hint == "uds" else None
        if mutable_offsets == []:
            return data, None
        bounded_offsets = (
            [offset for offset in mutable_offsets if 0 <= int(offset) < len(arr)]
            if isinstance(mutable_offsets, list) and mutable_offsets
            else None
        )
        if isinstance(mutable_offsets, list) and not bounded_offsets:
            return data, None
        num_ops = self._rng.randint(1, 16)

        for _ in range(num_ops):
            if bounded_offsets is not None:
                op = self._rng.choice([0, 1, 2, 3, 6, 7])
            else:
                op = self._rng.randint(0, 7)

            if op == 0:  # Flip bit
                if not arr:
                    continue
                pos = self._rng.choice(bounded_offsets) if bounded_offsets is not None else self._rng.randint(0, len(arr) - 1)
                arr[pos] ^= (1 << self._rng.randint(0, 7))

            elif op == 1:  # Set byte to interesting value
                if not arr:
                    continue
                pos = self._rng.choice(bounded_offsets) if bounded_offsets is not None else self._rng.randint(0, len(arr) - 1)
                arr[pos] = self._rng.choice([0, 1, 127, 128, 255])

            elif op == 2:  # Add/subtract
                if not arr:
                    continue
                pos = self._rng.choice(bounded_offsets) if bounded_offsets is not None else self._rng.randint(0, len(arr) - 1)
                arr[pos] = (arr[pos] + self._rng.randint(-35, 35)) & 0xFF

            elif op == 3:  # Random byte
                if not arr:
                    continue
                pos = self._rng.choice(bounded_offsets) if bounded_offsets is not None else self._rng.randint(0, len(arr) - 1)
                arr[pos] = self._rng.randint(0, 255)

            elif op == 4:  # Delete bytes
                if bounded_offsets is not None:
                    continue
                if len(arr) > 1:
                    pos = self._rng.randint(0, len(arr) - 1)
                    del_len = self._rng.randint(1, min(16, len(arr) - pos))
                    del arr[pos:pos + del_len]

            elif op == 5:  # Insert bytes
                if bounded_offsets is not None:
                    continue
                if len(arr) < 4096:
                    pos = self._rng.randint(0, len(arr))
                    ins_len = self._rng.randint(1, 16)
                    ins_data = bytes(self._rng.randint(0, 255) for _ in range(ins_len))
                    arr[pos:pos] = ins_data

            elif op == 6:  # Overwrite with random
                if len(arr) > 0:
                    pos = self._rng.choice(bounded_offsets) if bounded_offsets is not None else self._rng.randint(0, len(arr) - 1)
                    ow_len = 1 if bounded_offsets is not None else self._rng.randint(1, min(16, len(arr) - pos))
                    for i in range(ow_len):
                        arr[pos + i] = self._rng.randint(0, 255)

            elif op == 7:  # Clone/copy block
                if bounded_offsets is not None:
                    if len(bounded_offsets) < 2:
                        continue
                    src = self._rng.choice(bounded_offsets)
                    dst_candidates = [offset for offset in bounded_offsets if offset != src]
                    if not dst_candidates:
                        continue
                    dst = self._rng.choice(dst_candidates)
                    arr[dst] = arr[src]
                elif len(arr) > 4:
                    src = self._rng.randint(0, len(arr) - 2)
                    src_len = self._rng.randint(1, min(16, len(arr) - src))
                    dst = self._rng.randint(0, len(arr) - 1)
                    block = arr[src:src + src_len]
                    arr[dst:dst + len(block)] = block

        return bytes(arr), {"type": "havoc", "ops": num_ops}

    def _mutate_splice(self, data: bytes, _context: dict[str, Any]) -> tuple[bytes, dict[str, Any] | None]:
        """Splice with another individual from population."""
        if not self._population or not data:
            return data, None

        candidates = [item for item in self._population if item.data and item.data != data]
        if not candidates:
            return data, None
        if self._protocol_hint == "uds":
            group_key = str(_context.get("group_key") or "")
            family_key = str(_context.get("family_key") or "")
            same_group = [item for item in candidates if group_key and item.group_key == group_key]
            same_family = [item for item in candidates if family_key and item.family_key == family_key]
            candidates = same_group or same_family
            if not candidates:
                return data, None
        other = self._rng.choice(candidates)
        if not other.data:
            return data, None

        # Find a splice point
        min_len = min(len(data), len(other.data))
        if min_len < 2:
            return data, None
        if self._protocol_hint == "uds":
            mutable_offsets = self._uds_structural_offsets(
                min_len,
                [
                    {
                        "data": data,
                        "reference_data": bytes(_context.get("reference_data") or data),
                        "feedback_context": dict(_context.get("feedback_context") or {}),
                    },
                    {
                        "data": other.data,
                        "reference_data": other.reference_data or other.data,
                        "feedback_context": self._feedback_context_for_mutation(
                            group_key=other.group_key,
                            family_key=other.family_key,
                        ),
                    },
                ],
            )
            if not mutable_offsets:
                return data, None
            points = [
                point
                for point in mutable_offsets
                if 0 < point < min_len and data[point:] != other.data[point:]
            ]
            if not points:
                return data, None
            point = self._rng.choice(points)
            mutated = data[:point] + other.data[point:]
            if mutated == data:
                return data, None
            return mutated, {"type": "splice", "point": point}

        points = [
            point
            for point in range(1, min_len)
            if data[:point] != other.data[:point] or data[point:] != other.data[point:]
        ]
        if not points:
            return data, None
        point = self._rng.choice(points)
        if self._rng.random() < 0.5:
            mutated = data[:point] + other.data[point:]
        else:
            mutated = other.data[:point] + data[point:]
        if mutated == data:
            return data, None
        return mutated, {"type": "splice", "point": point}

    def _mutate_from_parent_context(
        self,
        parent: Individual,
        data: bytes,
        *,
        mutation_rate: float | None = None,
    ) -> tuple[bytes, str, dict[str, Any] | None]:
        return self.mutate(
            data,
            mutation_rate=mutation_rate,
            reference_data=parent.reference_data,
            seed_meta=parent.seed_meta,
            group_key=parent.group_key,
            family_key=parent.family_key,
        )

    def _resolve_child_variant(
        self,
        *,
        parent: Individual,
        crossover_data: bytes,
    ) -> tuple[bytes, bytes, str, dict[str, Any] | None]:
        child_data, mutation_name, mutation_detail = self._mutate_from_parent_context(parent, crossover_data)
        if child_data != parent.data:
            return child_data, crossover_data, mutation_name, mutation_detail
        for _ in range(max(1, self._mutation_attempts)):
            child_data, mutation_name, mutation_detail = self._mutate_from_parent_context(
                parent,
                parent.data,
                mutation_rate=1.0,
            )
            if child_data != parent.data:
                return child_data, parent.data, mutation_name, mutation_detail
        return parent.data, parent.data, "none", None

    def _build_child(
        self,
        *,
        parent: Individual,
        mate: Individual,
        data: bytes,
        mutation_history: list[str],
        mutation_detail: dict[str, Any] | None,
    ) -> Individual:
        return self._create_individual(
            data=data,
            seed_index=parent.seed_index,
            group_key=parent.group_key,
            family_key=parent.family_key,
            seed_meta=parent.seed_meta,
            reference_data=parent.reference_data,
            fitness=(parent.fitness + mate.fitness) / 2.0,
            generation=self._generation + 1,
            parent_ids=[parent.id, mate.id],
            mutation_history=list(mutation_history),
            mutation_details=([mutation_detail] if isinstance(mutation_detail, dict) else []),
        )

    def _clone_individual_for_generation(self, individual: Individual) -> Individual:
        return self._create_individual(
            data=individual.data,
            seed_index=individual.seed_index,
            group_key=individual.group_key,
            family_key=individual.family_key,
            seed_meta=individual.seed_meta,
            reference_data=individual.reference_data,
            fitness=individual.fitness,
            generation=self._generation + 1,
            parent_ids=[individual.id],
            mutation_history=[],
            mutation_details=[],
            response_signature_ids=individual.response_signature_ids.copy(),
            anomalies_found=individual.anomalies_found,
        )

    def _try_append_child(
        self,
        *,
        new_population: list[Individual],
        seen_data: set[bytes],
        parent: Individual,
        mate: Individual,
        child_data: bytes,
        history_source: bytes,
        mutation_name: str,
        mutation_detail: dict[str, Any] | None,
    ) -> bool:
        if child_data in seen_data:
            return False
        child = self._build_child(
            parent=parent,
            mate=mate,
            data=child_data,
            mutation_history=self._child_mutation_history(
                parent_data=parent.data,
                crossover_data=history_source,
                mutation_name=mutation_name,
            ),
            mutation_detail=mutation_detail,
        )
        new_population.append(child)
        seen_data.add(child.data)
        return True

    def _child_mutation_history(
        self,
        *,
        parent_data: bytes,
        crossover_data: bytes,
        mutation_name: str,
    ) -> list[str]:
        history: list[str] = []
        if crossover_data != parent_data:
            history.append("crossover")
        if mutation_name and mutation_name != "none":
            history.append(f"mutation+{mutation_name}")
        return history

    def evolve(self) -> list[Individual]:
        """Create next generation through selection, crossover, and mutation."""
        start_time = time.time()

        # Sort by fitness
        self._population.sort(key=lambda x: x.fitness, reverse=True)

        # Track best fitness for stagnation detection
        current_best = self._population[0].fitness if self._population else 0
        if current_best <= self._best_fitness:
            self._stagnation_count += 1
        else:
            self._stagnation_count = 0
            self._best_fitness = current_best

        # Elite selection - keep top performers
        elite_count = max(1, int(self._population_size * self._elite_ratio))
        elites = self._select_elites(elite_count)
        new_population = [self._clone_individual_for_generation(ind) for ind in elites]
        seen_data = {item.data for item in new_population}
        child_count = 0
        crossover_child_count = 0
        mutated_child_count = 0
        clone_fill_count = 0

        # Generate offspring
        attempts = 0
        attempt_limit = max(self._population_size * 10, 1)
        while len(new_population) < self._population_size and attempts < attempt_limit:
            attempts += 1
            parent1, parent2 = self.select_parents()
            child1_crossed, child2_crossed = self.crossover(parent1, parent2)
            child1_data, child1_history_source, mut1, mut1_detail = self._resolve_child_variant(
                parent=parent1,
                crossover_data=child1_crossed,
            )
            child2_data, child2_history_source, mut2, mut2_detail = self._resolve_child_variant(
                parent=parent2,
                crossover_data=child2_crossed,
            )

            appended = self._try_append_child(
                new_population=new_population,
                seen_data=seen_data,
                parent=parent1,
                mate=parent2,
                child_data=child1_data,
                history_source=child1_history_source,
                mutation_name=mut1,
                mutation_detail=mut1_detail,
            )
            if appended:
                child_count += 1
                if child1_history_source != parent1.data:
                    crossover_child_count += 1
                if mut1 and mut1 != "none":
                    mutated_child_count += 1

            if len(new_population) < self._population_size:
                appended = self._try_append_child(
                    new_population=new_population,
                    seen_data=seen_data,
                    parent=parent2,
                    mate=parent1,
                    child_data=child2_data,
                    history_source=child2_history_source,
                    mutation_name=mut2,
                    mutation_detail=mut2_detail,
                )
                if appended:
                    child_count += 1
                    if child2_history_source != parent2.data:
                        crossover_child_count += 1
                    if mut2 and mut2 != "none":
                        mutated_child_count += 1

        if len(new_population) < self._population_size:
            for ind in self._population:
                if len(new_population) >= self._population_size:
                    break
                if ind.data in seen_data:
                    continue
                clone = self._clone_individual_for_generation(ind)
                new_population.append(clone)
                seen_data.add(clone.data)
                clone_fill_count += 1

        refill_index = 0
        while len(new_population) < self._population_size and self._population:
            clone = self._clone_individual_for_generation(self._population[refill_index % len(self._population)])
            new_population.append(clone)
            refill_index += 1
            clone_fill_count += 1

        self._population = new_population[:self._population_size]
        self._generation += 1
        self._last_generation_elites = len(elites)
        self._last_generation_children = child_count
        self._last_generation_crossover_children = crossover_child_count
        self._last_generation_mutated_children = mutated_child_count
        self._last_generation_clone_fills = clone_fill_count

        # Record statistics
        gen_time = time.time() - start_time
        self._generation_times.append(gen_time)

        return self._population

    def get_statistics(self) -> dict[str, Any]:
        """Get fuzzer statistics."""
        unique_population_inputs = len({ind.data for ind in self._population})
        current_best_fitness = max((ind.fitness for ind in self._population), default=0.0)
        population_crossover_lineage = sum(1 for ind in self._population if "crossover" in ind.mutation_history)
        population_mutated_lineage = sum(
            1
            for ind in self._population
            if any(item.startswith("mutation+") for item in ind.mutation_history)
        )
        population_multi_parent = sum(1 for ind in self._population if len(ind.parent_ids) >= 2)
        return {
            "generation": self._generation,
            "population_size": len(self._population),
            "population_unique_inputs": unique_population_inputs,
            "population_multi_parent": population_multi_parent,
            "population_crossover_lineage": population_crossover_lineage,
            "population_mutated_lineage": population_mutated_lineage,
            "response_signature_count": len(self._global_response_signatures),
            "request_family_count": len(self._request_family_counts),
            "request_variant_count": len(self._request_variant_counts),
            "best_fitness": max(self._best_fitness, current_best_fitness),
            "stagnation_count": self._stagnation_count,
            "current_mutation_rate": self._get_adaptive_mutation_rate(),
            "last_generation_elites": self._last_generation_elites,
            "last_generation_children": self._last_generation_children,
            "last_generation_crossover_children": self._last_generation_crossover_children,
            "last_generation_mutated_children": self._last_generation_mutated_children,
            "last_generation_clone_fills": self._last_generation_clone_fills,
            "fitness_component_weights": dict(self._fitness_component_weights),
            "configured_security_pairs": {
                f"0x{int(seed_subfunction) & 0x7F:02x}": f"0x{int(key_subfunction) & 0x7F:02x}"
                for seed_subfunction, key_subfunction in sorted(self._configured_security_pairs.items())
            },
            "configured_privileged_sessions": [
                f"0x{int(session_type) & 0x7F:02x}"
                for session_type in self._configured_privileged_sessions
            ],
            "learned_privileged_sessions": [
                f"0x{int(session_type) & 0x7F:02x}"
                for session_type in _learned_session_order(self._learned_privileged_session_evidence)
            ],
            "learned_security_pairs": {
                f"0x{int(seed_subfunction) & 0x7F:02x}": f"0x{int(key_subfunction) & 0x7F:02x}"
                for seed_subfunction, key_subfunction in sorted(self._learned_security_pairs.items())
            },
            "runtime_object_count": len(self._runtime_objects),
            "runtime_state": self._runtime_state_snapshot(),
            "avg_generation_time": (
                sum(self._generation_times) / len(self._generation_times)
                if self._generation_times else 0
            ),
        }

def create_genetic_fuzzer(config: dict[str, Any]) -> GeneticFuzzer:
    """Factory function to create a genetic fuzzer."""
    return GeneticFuzzer(config)
