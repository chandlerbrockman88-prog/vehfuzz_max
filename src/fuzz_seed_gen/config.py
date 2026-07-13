from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

SeedStrategy = Literal["representative", "first_n_unique", "all_unique"]

VALID_SEED_STRATEGIES: set[str] = {
    "representative",
    "first_n_unique",
    "all_unique",
}


@dataclass(slots=True, frozen=True)
class PipelineConfig:
    interaction_window_ms: float = 500.0
    max_interaction_examples: int = 3
    seed_strategy: SeedStrategy = "representative"
    max_seeds_per_class: int = 3

    def __post_init__(self) -> None:
        if self.interaction_window_ms <= 0:
            raise ValueError("interaction_window_ms must be greater than 0")
        if self.max_interaction_examples <= 0:
            raise ValueError("max_interaction_examples must be greater than 0")
        if self.max_seeds_per_class <= 0:
            raise ValueError("max_seeds_per_class must be greater than 0")
        if self.seed_strategy not in VALID_SEED_STRATEGIES:
            raise ValueError(
                "seed_strategy must be one of: "
                + ", ".join(sorted(VALID_SEED_STRATEGIES))
            )

    def to_dict(self) -> dict[str, float | int | str]:
        return asdict(self)
