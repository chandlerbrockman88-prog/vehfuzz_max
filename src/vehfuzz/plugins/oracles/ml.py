"""ML-based anomaly scoring oracle for response-side black-box feedback."""
from __future__ import annotations

import time
from typing import Any

from vehfuzz.analysis.ml_detector import create_ml_detector
from vehfuzz.core.plugins import Message, Oracle, register_oracle


class _MLOracle(Oracle):
    """Oracle using ML anomaly detection on response data."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._tx_count = 0
        self._rx_count = 0
        self._error_count = 0

        # ML detector
        ml_cfg = config.get("ml", {}) if isinstance(config, dict) else {}
        if not isinstance(ml_cfg, dict):
            ml_cfg = {}
        self._detector = create_ml_detector(ml_cfg)
        self._trained = False

        # Training warm-up: collect N samples before activating detection
        self._warmup_samples = int(config.get("warmup_samples", 20))
        self._sample_count = 0

        # Sequence tracking for Markov chain detection
        self._response_sequence: list[str] = []
        self._max_sequence_len = int(config.get("max_sequence_len", 200))

        # Anomaly threshold for reporting
        self._score_threshold = float(config.get("score_threshold", 0.5))

        # Results
        self._anomalies: list[dict[str, Any]] = []
        self._sequence_anomalies: list[dict[str, Any]] = []
        self._max_anomaly_samples = int(config.get("max_anomaly_samples", 50))

        # Timing
        self._last_tx_time: float = 0.0
        self._last_tx_data: bytes = b""

    def _severity_from_score(self, score: float) -> str:
        if score >= 0.9:
            return "high"
        if score >= 0.7:
            return "medium"
        return "low"

    def on_tx(self, *, case_id: int, msg: Message) -> None:
        self._tx_count += 1
        self._last_tx_time = time.time()
        self._last_tx_data = msg.data

    def on_rx(self, *, case_id: int, msg: Message) -> None:
        self._rx_count += 1
        if not msg.data:
            return

        response_time_s: float | None = None
        if self._last_tx_time > 0:
            response_time_s = max(0.0, time.time() - self._last_tx_time)

        # Sequence label for Markov chain
        label = f"0x{msg.data[0]:02X}" if msg.data else "empty"
        if len(msg.data) >= 3 and msg.data[0] == 0x7F:
            label = f"nrc:0x{msg.data[2]:02X}"
        self._response_sequence.append(label)
        if len(self._response_sequence) > self._max_sequence_len:
            self._response_sequence = self._response_sequence[-self._max_sequence_len:]

        # Training phase
        self._sample_count += 1
        if not self._trained:
            self._detector.add_training_sample(
                sequence_label=label,
                request_data=self._last_tx_data,
                response_data=msg.data,
                latency_s=response_time_s,
            )
            if self._sample_count >= self._warmup_samples:
                self._trained = self._detector.train()
            return

        anomaly = self._detector.detect(
            request_data=self._last_tx_data,
            response_data=msg.data,
            latency_s=response_time_s,
        )
        if anomaly is not None and anomaly.score >= self._score_threshold:
            if len(self._anomalies) < self._max_anomaly_samples:
                category = anomaly.category.value if anomaly.category is not None else "unknown"
                self._anomalies.append({
                    "case_id": case_id,
                    "anomaly_id": anomaly.anomaly_id,
                    "category": category,
                    "severity": self._severity_from_score(anomaly.score),
                    "type": anomaly.anomaly_type.value,
                    "description": anomaly.explanation,
                    "score": round(anomaly.score, 4),
                    "explanation": anomaly.explanation,
                    "response_hex": msg.data[:32].hex(),
                    "tx_hex": self._last_tx_data[:32].hex(),
                    "features": {k: round(v, 4) for k, v in anomaly.features.items()},
                })

        self._detector.add_training_sample(
            sequence_label=label,
            request_data=self._last_tx_data,
            response_data=msg.data,
            latency_s=response_time_s,
        )

    def on_error(self, *, case_id: int, error: str) -> None:
        self._error_count += 1
        self._response_sequence.append(f"error:{error[:20]}")
        if len(self._response_sequence) > self._max_sequence_len:
            self._response_sequence = self._response_sequence[-self._max_sequence_len:]

    def finalize(self) -> dict[str, Any]:
        self._sequence_anomalies = []
        if self._trained and len(self._response_sequence) >= 5:
            is_seq_anomaly, seq_score, anomaly_indices = self._detector.detect_sequence(
                self._response_sequence
            )
            if is_seq_anomaly:
                self._sequence_anomalies.append({
                    "anomaly_id": f"ml_sequence_{len(self._anomalies) + 1:04d}",
                    "category": "sequence",
                    "severity": self._severity_from_score(seq_score),
                    "type": "sequence",
                    "description": "response sequence anomaly",
                    "score": round(seq_score, 4),
                    "anomaly_positions": anomaly_indices[:20],
                    "sequence_length": len(self._response_sequence),
                })

        ml_stats = self._detector.get_statistics()
        anomaly_samples = self._anomalies[:20] + self._sequence_anomalies[: max(0, 20 - len(self._anomalies[:20]))]

        return {
            "type": "ml",
            "classification_basis": "response_context_features_and_sequence_labels",
            "tx": self._tx_count,
            "rx": self._rx_count,
            "errors": self._error_count,
            "anomalies": len(self._anomalies) + len(self._sequence_anomalies),
            "ml_trained": self._trained,
            "training_samples": self._sample_count,
            "ml_statistics": ml_stats,
            "anomaly_samples": anomaly_samples,
            "sequence_anomalies": list(self._sequence_anomalies),
            "score_threshold": self._score_threshold,
        }

    def get_evidence_records(self) -> list[dict[str, Any]]:
        return [dict(item) for item in self._anomalies] + [dict(item) for item in self._sequence_anomalies]

    def get_finding_records(self) -> list[dict[str, Any]]:
        return self.get_evidence_records()


@register_oracle("ml")
def ml_oracle(config: dict[str, Any]) -> Oracle:
    """Create ML anomaly detection oracle."""
    return _MLOracle(config)
