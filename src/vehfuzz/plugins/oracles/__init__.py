from __future__ import annotations

# Import built-in oracles to register them.
from vehfuzz.plugins.oracles.basic import basic_oracle  # noqa: F401
from vehfuzz.plugins.oracles.anomaly import anomaly_oracle  # noqa: F401
from vehfuzz.plugins.oracles.crash_classifier import crash_classifier_oracle  # noqa: F401
from vehfuzz.plugins.oracles.ml import ml_oracle  # noqa: F401
from vehfuzz.plugins.oracles.composite import composite_oracle, full_oracle  # noqa: F401
