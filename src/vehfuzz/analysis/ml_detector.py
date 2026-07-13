"""Machine Learning based Anomaly Detection.

Implements ML-based anomaly detection:
- Statistical anomaly detection (Z-score, IQR) using scipy
- Isolation Forest for outlier detection using sklearn
- Clustering-based detection (K-means) using sklearn
- Sequence anomaly detection (Markov chains)
"""
from __future__ import annotations

import math
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AnomalyType(Enum):
    """Types of detected anomalies."""
    STATISTICAL = "statistical"
    ISOLATION = "isolation"
    CLUSTERING = "clustering"
    SEQUENCE = "sequence"
    TIMING = "timing"


class AnomalyCategory(Enum):
    """Anomaly categories for automotive security."""
    CRASH = "crash"  # ECU crash/restart
    DOS = "dos"  # Denial of service
    INFO_LEAK = "info_leak"  # Information leakage
    LOGIC_ERROR = "logic_error"  # Logic error
    PROTOCOL_VIOLATION = "protocol_violation"  # Protocol violation
    UNKNOWN = "unknown"  # Unclassified


@dataclass
class MLAnomaly:
    """A detected anomaly."""
    anomaly_id: str
    anomaly_type: AnomalyType
    score: float  # 0.0 - 1.0, higher = more anomalous
    timestamp: float
    data: bytes
    features: dict[str, float]
    explanation: str
    metadata: dict[str, Any] = field(default_factory=dict)
    # Enhanced: security category
    category: AnomalyCategory | None = None
    category_confidence: float = 0.0
    category_explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        result = {
            "anomaly_id": self.anomaly_id,
            "type": self.anomaly_type.value,
            "score": round(self.score, 4),
            "timestamp": self.timestamp,
            "data_hex": self.data.hex()[:64] + ("..." if len(self.data) > 32 else ""),
            "features": {k: round(v, 4) for k, v in self.features.items()},
            "explanation": self.explanation,
        }
        if self.category:
            result["category"] = self.category.value
            result["category_confidence"] = round(self.category_confidence, 4)
            result["category_explanation"] = self.category_explanation
        return result


class StatisticalDetector:
    """Statistical anomaly detection using Z-score and IQR (scipy wrapper)."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._window_size = int(config.get("window_size", 1000))
        self._z_threshold = float(config.get("z_threshold", 3.0))
        self._iqr_multiplier = float(config.get("iqr_multiplier", 1.5))
        self._history: dict[str, deque] = {}

    def _get_history(self, feature: str) -> deque:
        if feature not in self._history:
            self._history[feature] = deque(maxlen=self._window_size)
        return self._history[feature]

    def add_sample(self, features: dict[str, float]) -> None:
        for name, value in features.items():
            self._get_history(name).append(value)

    def detect(self, features: dict[str, float]) -> tuple[bool, float, str]:
        from scipy import stats
        import numpy as np

        anomaly_scores = []
        explanations = []

        for name, value in features.items():
            history = self._get_history(name)
            if len(history) < 10:
                continue

            arr = np.array(list(history))
            z_score = abs(stats.zscore([value], ddof=1)[0]) if len(arr) > 1 else 0.0

            if z_score > self._z_threshold:
                anomaly_scores.append(min(1.0, z_score / (self._z_threshold * 2)))
                explanations.append(f"{name}: z-score={z_score:.2f}")

            q1, q3 = np.percentile(arr, [25, 75])
            iqr = q3 - q1
            lower = q1 - self._iqr_multiplier * iqr
            upper = q3 + self._iqr_multiplier * iqr

            if value < lower or value > upper:
                deviation = max(abs(value - lower), abs(value - upper))
                iqr_score = min(1.0, deviation / (iqr + 1e-10))
                anomaly_scores.append(iqr_score)
                explanations.append(f"{name}: outside IQR [{lower:.2f}, {upper:.2f}]")

        if anomaly_scores:
            return True, sum(anomaly_scores) / len(anomaly_scores), "; ".join(explanations)
        return False, 0.0, ""


class IsolationForest:
    """Isolation Forest anomaly detection (sklearn wrapper)."""

    def __init__(self, config: dict[str, Any]) -> None:
        from sklearn.ensemble import IsolationForest as SklearnIF

        self._cfg = config
        self._n_trees = int(config.get("n_trees", 100))
        self._sample_size = int(config.get("sample_size", 256))
        self._max_depth = int(config.get("max_depth", 8))

        self._model = SklearnIF(
            n_estimators=self._n_trees,
            max_samples=self._sample_size,
            max_features=1.0,
            random_state=config.get("seed", 42),
        )
        self._trained = False
        self._feature_names: list[str] = []

    def fit(self, samples: list[dict[str, float]]) -> None:
        import numpy as np

        if not samples:
            return

        self._feature_names = list(samples[0].keys())
        X = np.array([[s[f] for f in self._feature_names] for s in samples])
        self._model.fit(X)
        self._trained = True

    def score(self, sample: dict[str, float]) -> float:
        import numpy as np

        if not self._trained:
            return 0.5

        X = np.array([[sample.get(f, 0) for f in self._feature_names]])
        raw_score = self._model.score_samples(X)[0]
        return max(0.0, min(1.0, (0.5 - raw_score) / 0.5))

    def detect(self, sample: dict[str, float], threshold: float = 0.6) -> tuple[bool, float]:
        score = self.score(sample)
        return score > threshold, score


class KMeansDetector:
    """K-means clustering based anomaly detection (sklearn wrapper)."""

    def __init__(self, config: dict[str, Any]) -> None:
        from sklearn.cluster import KMeans

        self._cfg = config
        self._k = int(config.get("k", 5))
        self._max_iter = int(config.get("max_iter", 100))
        self._distance_threshold = float(config.get("distance_threshold", 2.0))

        self._model = KMeans(
            n_clusters=self._k,
            max_iter=self._max_iter,
            random_state=config.get("seed", 42),
            n_init=10,
        )
        self._trained = False
        self._feature_names: list[str] = []

    def fit(self, samples: list[dict[str, float]]) -> None:
        import numpy as np

        if len(samples) < self._k:
            return

        self._feature_names = list(samples[0].keys())
        X = np.array([[s[f] for f in self._feature_names] for s in samples])
        self._model.fit(X)
        self._trained = True

    def detect(self, sample: dict[str, float]) -> tuple[bool, float, int]:
        import numpy as np

        if not self._trained:
            return False, 0.0, -1

        X = np.array([[sample.get(f, 0) for f in self._feature_names]])
        distances = self._model.transform(X)[0]
        min_distance = distances.min()
        nearest_cluster = distances.argmin()
        avg_distance = distances.mean()

        score = min(1.0, min_distance / (avg_distance + 1e-10))
        is_anomaly = min_distance > self._distance_threshold * avg_distance
        return is_anomaly, score, int(nearest_cluster)


class MarkovChainDetector:
    """Markov chain based sequence anomaly detection."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._order = int(config.get("order", 1))
        self._min_probability = float(config.get("min_probability", 0.01))

        # Transition counts
        self._transitions: dict[tuple, Counter] = {}
        self._state_counts: Counter = Counter()
        self._trained = False

    def fit(self, sequences: list[list[str]]) -> None:
        """Train Markov chain from sequences."""
        self._transitions.clear()
        self._state_counts.clear()

        for seq in sequences:
            for i in range(len(seq) - self._order):
                state = tuple(seq[i:i + self._order])
                next_state = seq[i + self._order]

                if state not in self._transitions:
                    self._transitions[state] = Counter()
                self._transitions[state][next_state] += 1
                self._state_counts[state] += 1

        self._trained = True

    def get_probability(self, state: tuple, next_state: str) -> float:
        """Get transition probability."""
        if state not in self._transitions:
            return 0.0

        total = self._state_counts[state]
        count = self._transitions[state].get(next_state, 0)
        return count / total if total > 0 else 0.0

    def detect_sequence(self, sequence: list[str]) -> tuple[bool, float, list[int]]:
        """Detect anomalies in a sequence."""
        if not self._trained or len(sequence) <= self._order:
            return False, 0.0, []

        anomaly_positions = []
        probabilities = []

        for i in range(len(sequence) - self._order):
            state = tuple(sequence[i:i + self._order])
            next_state = sequence[i + self._order]

            prob = self.get_probability(state, next_state)
            probabilities.append(prob)

            if prob < self._min_probability:
                anomaly_positions.append(i + self._order)

        if not probabilities:
            return False, 0.0, []

        # Overall anomaly score (inverse of average probability)
        avg_prob = sum(probabilities) / len(probabilities)
        score = 1.0 - avg_prob

        is_anomaly = len(anomaly_positions) > 0
        return is_anomaly, score, anomaly_positions


class AnomalyClassifier:
    """Classify anomalies into security-relevant categories."""

    def classify(
        self,
        anomaly: MLAnomaly,
        request_data: bytes | None = None,
        response_data: bytes | None = None,
        latency_s: float | None = None,
        error_stage: str | None = None,
    ) -> tuple[AnomalyCategory, float, str]:
        """Classify anomaly into security category.

        Args:
            anomaly: The detected anomaly
            request_data: Request message data
            response_data: Response message data
            latency_s: Response latency
            error_stage: Error stage (e.g., "connection_lost", "target_restarted")

        Returns:
            (category, confidence, explanation)
        """
        # CRASH: connection lost, target restarted
        if error_stage in ("connection_lost", "target_restarted"):
            return (AnomalyCategory.CRASH, 1.0, "Connection lost or target restarted")

        # DOS: timeout, no response
        if latency_s and latency_s > 5.0:
            return (AnomalyCategory.DOS, 0.9, f"Excessive latency: {latency_s:.2f}s")

        if not response_data:
            return (AnomalyCategory.DOS, 0.8, "No response received")

        # PROTOCOL_VIOLATION: UDS negative response
        if response_data and len(response_data) >= 3:
            if response_data[0] == 0x7F:
                nrc = response_data[2]
                # Certain NRCs indicate serious errors
                if nrc in (0x10, 0x11, 0x12, 0x13):  # General reject, busy, etc.
                    return (AnomalyCategory.PROTOCOL_VIOLATION, 0.7, f"UDS NRC: 0x{nrc:02X}")

        # INFO_LEAK: unusually large response
        if response_data and len(response_data) > 1000:
            return (AnomalyCategory.INFO_LEAK, 0.6, f"Unusually large response: {len(response_data)} bytes")

        # LOGIC_ERROR: other statistical anomalies
        if anomaly.anomaly_type == AnomalyType.STATISTICAL:
            return (AnomalyCategory.LOGIC_ERROR, 0.5, "Statistical anomaly")

        return (AnomalyCategory.UNKNOWN, 0.3, "Unclassified anomaly")


class AdaptiveThreshold:
    """Adaptive threshold adjustment based on false positive rate (P3)."""

    def __init__(self, target_fpr: float = 0.05, window_size: int = 1000):
        """Initialize adaptive threshold.

        Args:
            target_fpr: Target false positive rate (default 5%)
            window_size: Size of sliding window for FPR calculation
        """
        self._target_fpr = target_fpr
        self._detections: deque = deque(maxlen=window_size)
        self._false_positives = 0
        self._true_positives = 0

    def update(self, is_anomaly: bool, is_false_positive: bool) -> None:
        """Update threshold based on feedback.

        Args:
            is_anomaly: Whether an anomaly was detected
            is_false_positive: Whether it was a false positive
        """
        self._detections.append((is_anomaly, is_false_positive))
        if is_false_positive:
            self._false_positives += 1
        elif is_anomaly:
            self._true_positives += 1

    def get_adjusted_threshold(self, base_threshold: float) -> float:
        """Get adjusted threshold based on recent FPR.

        Args:
            base_threshold: Base threshold value

        Returns:
            Adjusted threshold
        """
        if len(self._detections) < 100:
            return base_threshold

        current_fpr = self._false_positives / len(self._detections)

        # If FPR too high, increase threshold (more conservative)
        if current_fpr > self._target_fpr * 1.5:
            return base_threshold * 1.2
        # If FPR too low, decrease threshold (more sensitive)
        elif current_fpr < self._target_fpr * 0.5:
            return base_threshold * 0.8

        return base_threshold

    def get_statistics(self) -> dict[str, Any]:
        """Get threshold statistics."""
        total = len(self._detections)
        if total == 0:
            return {
                "total_detections": 0,
                "false_positives": 0,
                "true_positives": 0,
                "fpr": 0.0,
                "target_fpr": self._target_fpr,
            }

        return {
            "total_detections": total,
            "false_positives": self._false_positives,
            "true_positives": self._true_positives,
            "fpr": round(self._false_positives / total, 4),
            "target_fpr": self._target_fpr,
        }


class MLAnomalyDetector:
    """Combined ML anomaly detector."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config

        # Initialize detectors
        self._statistical = StatisticalDetector(config.get("statistical", {}))
        self._isolation = IsolationForest(config.get("isolation", {}))
        self._clustering = KMeansDetector(config.get("clustering", {}))
        self._markov = MarkovChainDetector(config.get("markov", {}))

        # Enhanced: anomaly classifier
        self._classifier = AnomalyClassifier()

        # P3: Adaptive threshold
        self._adaptive_threshold = AdaptiveThreshold(
            target_fpr=float(config.get("target_fpr", 0.05)),
            window_size=int(config.get("adaptive_window_size", 1000)),
        )

        # Training data
        self._training_samples: list[dict[str, float]] = []
        self._training_sequences: list[list[str]] = []
        self._min_training_samples = int(config.get("min_training_samples", 100))

        # Detection state
        self._anomaly_count = 0
        self._anomalies: list[MLAnomaly] = []

        # P2: Message history for temporal features
        self._history: deque = deque(maxlen=int(config.get("history_size", 100)))

        # Weights for combining scores
        self._weights = {
            "statistical": float(config.get("weight_statistical", 1.0)),
            "isolation": float(config.get("weight_isolation", 1.0)),
            "clustering": float(config.get("weight_clustering", 0.5)),
        }

    def add_training_sample(
        self,
        *,
        features: dict[str, float] | None = None,
        sequence_label: str | None = None,
        request_data: bytes | None = None,
        response_data: bytes | None = None,
        latency_s: float | None = None,
        request_meta: dict[str, Any] | None = None,
        response_meta: dict[str, Any] | None = None,
    ) -> None:
        """Add a sample for training."""
        if features is None:
            if response_data is None:
                raise ValueError("response_data is required when features is not provided")
            features = extract_features_with_context(
                request_data=request_data,
                response_data=response_data,
                latency_s=latency_s,
                request_meta=request_meta,
                response_meta=response_meta,
                history=self._history,
            )

        self._training_samples.append(features)
        self._statistical.add_sample(features)

        if response_data is not None:
            self._history.append({
                "latency_s": latency_s if latency_s is not None else 0.0,
                "timestamp": time.time(),
                "response_length": len(response_data),
            })

        if sequence_label:
            if not self._training_sequences or len(self._training_sequences[-1]) > 100:
                self._training_sequences.append([])
            self._training_sequences[-1].append(sequence_label)

    def train(self) -> bool:
        """Train all ML models."""
        if len(self._training_samples) < self._min_training_samples:
            return False

        self._isolation.fit(self._training_samples)
        self._clustering.fit(self._training_samples)

        if self._training_sequences:
            self._markov.fit(self._training_sequences)

        return True

    def detect(
        self,
        *,
        features: dict[str, float] | None = None,
        request_data: bytes | None = None,
        response_data: bytes | None = None,
        latency_s: float | None = None,
        request_meta: dict[str, Any] | None = None,
        response_meta: dict[str, Any] | None = None,
    ) -> MLAnomaly | None:
        """Detect anomalies using all methods."""
        if response_data is None:
            raise ValueError("response_data is required")

        if features is None:
            features = extract_features_with_context(
                request_data=request_data,
                response_data=response_data,
                latency_s=latency_s,
                request_meta=request_meta,
                response_meta=response_meta,
                history=self._history,
            )

        if response_data is not None:
            self._history.append({
                "latency_s": latency_s if latency_s is not None else 0.0,
                "timestamp": time.time(),
                "response_length": len(response_data),
            })

        scores = {}
        explanations = []

        # Statistical detection
        is_stat, stat_score, stat_exp = self._statistical.detect(features)
        if is_stat:
            scores["statistical"] = stat_score
            explanations.append(f"Statistical: {stat_exp}")

        # Isolation forest
        is_iso, iso_score = self._isolation.detect(features)
        if is_iso:
            scores["isolation"] = iso_score
            explanations.append(f"Isolation: score={iso_score:.3f}")

        # Clustering
        is_cluster, cluster_score, cluster_id = self._clustering.detect(features)
        if is_cluster:
            scores["clustering"] = cluster_score
            explanations.append(f"Clustering: far from cluster {cluster_id}")

        if not scores:
            return None

        # Combine scores
        total_weight = sum(self._weights.get(k, 1.0) for k in scores.keys())
        combined_score = sum(
            scores[k] * self._weights.get(k, 1.0)
            for k in scores.keys()
        ) / total_weight

        # Determine anomaly type
        max_type = max(scores.keys(), key=lambda k: scores[k])
        anomaly_type = {
            "statistical": AnomalyType.STATISTICAL,
            "isolation": AnomalyType.ISOLATION,
            "clustering": AnomalyType.CLUSTERING,
        }.get(max_type, AnomalyType.STATISTICAL)

        self._anomaly_count += 1
        anomaly = MLAnomaly(
            anomaly_id=f"ml_anomaly_{self._anomaly_count:04d}",
            anomaly_type=anomaly_type,
            score=combined_score,
            timestamp=time.time(),
            data=response_data,
            features=features,
            explanation="; ".join(explanations),
        )

        # Enhanced: classify anomaly into security category
        category, confidence, cat_explanation = self._classifier.classify(
            anomaly=anomaly,
            request_data=request_data,
            response_data=response_data,
            latency_s=latency_s,
            error_stage=None,  # Can be passed from caller if available
        )
        anomaly.category = category
        anomaly.category_confidence = confidence
        anomaly.category_explanation = cat_explanation

        self._anomalies.append(anomaly)
        return anomaly

    def detect_sequence(self, sequence: list[str]) -> tuple[bool, float, list[int]]:
        """Detect sequence anomalies."""
        return self._markov.detect_sequence(sequence)

    def update_threshold_feedback(self, is_false_positive: bool) -> None:
        """Update adaptive threshold with feedback (P3).

        Args:
            is_false_positive: Whether the last detection was a false positive
        """
        if self._anomalies:
            self._adaptive_threshold.update(
                is_anomaly=True,
                is_false_positive=is_false_positive
            )

    def get_adjusted_threshold(self, base_threshold: float) -> float:
        """Get adjusted threshold based on recent FPR (P3).

        Args:
            base_threshold: Base threshold value

        Returns:
            Adjusted threshold
        """
        return self._adaptive_threshold.get_adjusted_threshold(base_threshold)

    def get_anomalies(self) -> list[MLAnomaly]:
        """Get all detected anomalies."""
        return list(self._anomalies)

    def get_statistics(self) -> dict[str, Any]:
        """Get detection statistics."""
        by_type = Counter(a.anomaly_type.value for a in self._anomalies)
        by_category = Counter(a.category.value for a in self._anomalies if a.category)
        scores = [a.score for a in self._anomalies]

        stats = {
            "total_anomalies": len(self._anomalies),
            "by_type": dict(by_type),
            "by_category": dict(by_category),
            "avg_score": round(sum(scores) / len(scores), 4) if scores else 0,
            "max_score": round(max(scores), 4) if scores else 0,
            "training_samples": len(self._training_samples),
            "models_trained": self._isolation._trained,
            "history_size": len(self._history),
        }

        # P3: Add adaptive threshold statistics
        stats["adaptive_threshold"] = self._adaptive_threshold.get_statistics()

        return stats


def create_ml_detector(config: dict[str, Any]) -> MLAnomalyDetector:
    """Factory function to create ML anomaly detector."""
    return MLAnomalyDetector(config)


def extract_features(data: bytes) -> dict[str, float]:
    """Extract features from raw data for ML detection."""
    if not data:
        return {"length": 0, "entropy": 0}

    # Basic features
    features = {
        "length": float(len(data)),
        "mean": sum(data) / len(data),
        "min": float(min(data)),
        "max": float(max(data)),
    }

    # Entropy
    freq = Counter(data)
    entropy = 0.0
    for count in freq.values():
        if count > 0:
            p = count / len(data)
            entropy -= p * math.log2(p)
    features["entropy"] = entropy

    # Byte distribution features
    features["unique_bytes"] = float(len(freq))
    features["zero_count"] = float(data.count(0))
    features["ff_count"] = float(data.count(0xFF))

    # First byte (often message type)
    features["first_byte"] = float(data[0])

    # Printable ratio
    printable = sum(1 for b in data if 32 <= b <= 126)
    features["printable_ratio"] = printable / len(data)

    return features


def extract_features_with_context(
    request_data: bytes | None,
    response_data: bytes,
    latency_s: float | None = None,
    request_meta: dict[str, Any] | None = None,
    response_meta: dict[str, Any] | None = None,
    history: deque | None = None,
) -> dict[str, float]:
    """Extract features considering request-response context.

    This is the enhanced feature extraction for black-box testing that considers:
    - Request data and metadata
    - Request-response correlation
    - Protocol-specific features (UDS, CAN)
    - Timing features
    - Temporal patterns from history (P2)

    Args:
        request_data: Request message data (None if not available)
        response_data: Response message data
        latency_s: Response latency in seconds (None if not available)
        request_meta: Request metadata (e.g., CAN ID, timestamp)
        response_meta: Response metadata
        history: Recent message history for temporal features (P2)
                 Each entry should have: latency_s, timestamp, response_length

    Returns:
        Dictionary of extracted features
    """
    # Start with basic response features
    features = extract_features(response_data)

    # Request features
    if request_data:
        features["request_length"] = float(len(request_data))
        features["request_first_byte"] = float(request_data[0]) if request_data else 0.0

        # Request-response correlation
        features["length_ratio"] = len(response_data) / max(len(request_data), 1)
    else:
        features["request_length"] = 0.0
        features["request_first_byte"] = 0.0
        features["length_ratio"] = 0.0

    # Latency features
    if latency_s is not None:
        features["latency_ms"] = latency_s * 1000
    else:
        features["latency_ms"] = 0.0

    # UDS protocol features
    if request_data and response_data:
        req_sid = request_data[0]
        resp_first = response_data[0]

        # UDS positive response: response SID = request SID + 0x40
        features["uds_positive_response"] = float(resp_first == ((req_sid + 0x40) & 0xFF))

        # UDS negative response: 0x7F
        features["uds_negative_response"] = float(resp_first == 0x7F)

        # NRC (Negative Response Code) if negative response
        if resp_first == 0x7F and len(response_data) >= 3:
            features["uds_nrc"] = float(response_data[2])
        else:
            features["uds_nrc"] = 0.0
    else:
        features["uds_positive_response"] = 0.0
        features["uds_negative_response"] = 0.0
        features["uds_nrc"] = 0.0

    # CAN features from metadata
    if request_meta:
        features["can_id"] = float(request_meta.get("can_id", 0))
        features["is_extended"] = float(request_meta.get("is_extended", False))
    else:
        features["can_id"] = 0.0
        features["is_extended"] = 0.0

    # P2: Enhanced automotive-specific features
    if request_data:
        sid = request_data[0]
        # UDS service categories
        features["uds_is_diagnostic"] = float(0x10 <= sid <= 0x3E)
        features["uds_is_data_transmission"] = float(0x20 <= sid <= 0x2F)
        features["uds_is_io_control"] = float(sid == 0x2F)
        features["uds_is_routine_control"] = float(sid == 0x31)
    else:
        features["uds_is_diagnostic"] = 0.0
        features["uds_is_data_transmission"] = 0.0
        features["uds_is_io_control"] = 0.0
        features["uds_is_routine_control"] = 0.0

    # P2: Temporal features from history
    if history and len(history) > 0:
        # Extract recent latencies
        recent_latencies = [h.get("latency_s", 0.0) for h in history if "latency_s" in h]
        if recent_latencies and latency_s is not None:
            mean_latency = sum(recent_latencies) / len(recent_latencies)
            variance = sum((x - mean_latency) ** 2 for x in recent_latencies) / len(recent_latencies)
            std_latency = math.sqrt(variance) if variance > 0 else 0.0

            features["latency_mean"] = mean_latency * 1000  # ms
            features["latency_std"] = std_latency * 1000  # ms
            features["latency_spike"] = float(latency_s > mean_latency + 2 * std_latency)
        else:
            features["latency_mean"] = 0.0
            features["latency_std"] = 0.0
            features["latency_spike"] = 0.0

        # Extract time intervals for burst rate
        timestamps = [h.get("timestamp", 0.0) for h in history if "timestamp" in h]
        if len(timestamps) >= 2:
            time_intervals = [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]
            avg_interval = sum(time_intervals) / len(time_intervals)
            features["burst_rate"] = 1.0 / avg_interval if avg_interval > 0 else 0.0
        else:
            features["burst_rate"] = 0.0

        # Response length variability
        response_lengths = [h.get("response_length", 0) for h in history if "response_length" in h]
        if response_lengths:
            mean_length = sum(response_lengths) / len(response_lengths)
            features["length_deviation"] = abs(len(response_data) - mean_length) / (mean_length + 1.0)
        else:
            features["length_deviation"] = 0.0
    else:
        features["latency_mean"] = 0.0
        features["latency_std"] = 0.0
        features["latency_spike"] = 0.0
        features["burst_rate"] = 0.0
        features["length_deviation"] = 0.0

    return features
