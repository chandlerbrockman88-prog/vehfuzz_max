"""Protocol Reverse Engineering Module.

Automatically infers protocol structure from traffic:
- Field boundary detection
- Data type inference
- Pattern recognition
- State machine extraction

Reference: Network protocol reverse engineering techniques
"""
from __future__ import annotations

import math
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class FieldType(Enum):
    """Inferred field types."""
    UNKNOWN = "unknown"
    CONSTANT = "constant"
    COUNTER = "counter"
    LENGTH = "length"
    CHECKSUM = "checksum"
    TIMESTAMP = "timestamp"
    FLAGS = "flags"
    ENUM = "enum"
    ASCII = "ascii"
    BINARY = "binary"
    PADDING = "padding"


@dataclass
class InferredField:
    """An inferred protocol field."""
    offset: int
    length: int
    name: str
    field_type: FieldType
    confidence: float  # 0.0 - 1.0
    values_seen: list[bytes] = field(default_factory=list)
    statistics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "length": self.length,
            "name": self.name,
            "type": self.field_type.value,
            "confidence": round(self.confidence, 2),
            "unique_values": len(set(self.values_seen)),
            "statistics": self.statistics,
        }


@dataclass
class InferredMessage:
    """An inferred message type."""
    message_id: str
    sample_count: int
    min_length: int
    max_length: int
    fields: list[InferredField]
    patterns: list[str] = field(default_factory=list)
    dependencies: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "sample_count": self.sample_count,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "fields": [f.to_dict() for f in self.fields],
            "patterns": self.patterns,
            "dependencies": self.dependencies,
        }


@dataclass
class StateTransition:
    """A state transition in the protocol state machine."""
    from_state: str
    to_state: str
    trigger_message: str
    count: int = 1
    conditions: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProtocolStateMachine:
    """Inferred protocol state machine."""
    states: set[str] = field(default_factory=set)
    initial_state: str = "INIT"
    transitions: list[StateTransition] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "states": list(self.states),
            "initial_state": self.initial_state,
            "transitions": [
                {
                    "from": t.from_state,
                    "to": t.to_state,
                    "trigger": t.trigger_message,
                    "count": t.count,
                }
                for t in self.transitions
            ],
        }


class CRCDetector:
    """CRC field detector supporting common CRC algorithms (using crcmod).

    Detects CRC-16 and CRC-32 fields by trying common algorithms
    and checking if calculated CRC matches the suspected field value.
    """

    # Map algorithm names to crcmod parameters (poly includes MSB)
    COMMON_CRC_ALGORITHMS = {
        # CRC-16 variants
        "CRC-16/CCITT-FALSE": (16, 0x11021, 0xFFFF, False, False, 0x0000),
        "CRC-16/XMODEM": (16, 0x11021, 0x0000, False, False, 0x0000),
        "CRC-16/KERMIT": (16, 0x11021, 0x0000, True, True, 0x0000),
        "CRC-16/IBM": (16, 0x18005, 0x0000, True, True, 0x0000),
        "CRC-16/MODBUS": (16, 0x18005, 0xFFFF, True, True, 0x0000),
        "CRC-16/USB": (16, 0x18005, 0xFFFF, True, True, 0xFFFF),
        "CRC-16/MAXIM": (16, 0x18005, 0x0000, True, True, 0xFFFF),
        # CRC-32 variants
        "CRC-32": (32, 0x104C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
        "CRC-32/BZIP2": (32, 0x104C11DB7, 0xFFFFFFFF, False, False, 0xFFFFFFFF),
        "CRC-32/MPEG-2": (32, 0x104C11DB7, 0xFFFFFFFF, False, False, 0x00000000),
        "CRC-32/POSIX": (32, 0x104C11DB7, 0x00000000, False, False, 0xFFFFFFFF),
    }

    @classmethod
    def detect_crc_field(
        cls,
        messages: list[bytes],
        suspected_offset: int,
        suspected_length: int,
    ) -> tuple[str | None, float, dict[str, Any]]:
        """Try common CRC algorithms on suspected field.

        Returns:
            (algorithm_name, confidence, algorithm_params)
            algorithm_name is None if no match found
        """
        import crcmod

        if not messages or suspected_length not in (2, 4):
            return (None, 0.0, {})

        best_algorithm = None
        best_confidence = 0.0
        best_params = {}

        for name, (width, poly, init, ref_in, ref_out, xor_out) in cls.COMMON_CRC_ALGORITHMS.items():
            if width // 8 != suspected_length:
                continue

            # Skip if ref_in != ref_out (crcmod doesn't support this)
            if ref_in != ref_out:
                continue

            matches = 0
            total = 0

            for msg in messages:
                if len(msg) < suspected_offset + suspected_length:
                    continue

                total += 1

                # Extract suspected CRC value
                suspected_crc_bytes = msg[suspected_offset:suspected_offset + suspected_length]

                # Try both endianness
                for endian in ["big", "little"]:
                    suspected_crc = int.from_bytes(suspected_crc_bytes, endian)

                    # Calculate CRC over data before the suspected field
                    data = msg[:suspected_offset]
                    crc_func = crcmod.Crc(poly, initCrc=init, rev=ref_in, xorOut=xor_out)
                    crc_func.update(data)
                    calculated_crc = crc_func.crcValue

                    if calculated_crc == suspected_crc:
                        matches += 1
                        break

            if total > 0:
                confidence = matches / total
                if confidence > best_confidence:
                    best_confidence = confidence
                    best_algorithm = name

                    if calculated_crc == suspected_crc:
                        matches += 1
                        break

            if total > 0:
                confidence = matches / total
                if confidence > best_confidence:
                    best_confidence = confidence
                    best_algorithm = name
                    best_params = {
                        "polynomial": hex(poly),
                        "init": hex(init),
                        "ref_in": ref_in,
                        "ref_out": ref_out,
                        "xor_out": hex(xor_out),
                        "width": width,
                    }

        # Only return if confidence is high enough
        if best_confidence >= 0.8:
            return (best_algorithm, best_confidence, best_params)

        return (None, 0.0, {})


class MessageClusterer:
    """DBSCAN-based message clustering using sklearn.

    Uses structural distance metric to group similar messages,
    replacing simple first-byte grouping with density-based clustering.
    """

    @staticmethod
    def structural_distance(msg1: bytes, msg2: bytes) -> float:
        """Compute structural distance between two messages.

        Combines:
        - Length difference (normalized)
        - Edit distance (Levenshtein, normalized)
        - Header similarity (first 4 bytes)

        Returns: distance in [0, 1], where 0 = identical
        """
        if not msg1 or not msg2:
            return 1.0

        # Length difference component
        len_diff = abs(len(msg1) - len(msg2)) / max(len(msg1), len(msg2))

        # Edit distance (simplified: count mismatches in overlapping region)
        min_len = min(len(msg1), len(msg2))
        mismatches = sum(1 for i in range(min_len) if msg1[i] != msg2[i])
        edit_dist = (mismatches + abs(len(msg1) - len(msg2))) / max(len(msg1), len(msg2))

        # Header similarity (first 4 bytes, weighted higher)
        header_len = min(4, min_len)
        header_diff = sum(1 for i in range(header_len) if msg1[i] != msg2[i]) / 4.0 if header_len > 0 else 0

        # Weighted combination
        return 0.3 * len_diff + 0.4 * edit_dist + 0.3 * header_diff

    @staticmethod
    def dbscan_cluster(messages: list[bytes], eps: float = 0.3, min_samples: int = 2) -> dict[int, list[int]]:
        """DBSCAN clustering using sklearn.

        Args:
            messages: List of message samples
            eps: Maximum distance for neighborhood
            min_samples: Minimum samples to form dense region

        Returns:
            Dict mapping cluster_id -> list of message indices
            cluster_id = -1 for noise points
        """
        from sklearn.cluster import DBSCAN
        from sklearn.metrics import pairwise_distances

        n = len(messages)
        if n == 0:
            return {}

        # Compute pairwise distance matrix
        distance_matrix = pairwise_distances(
            range(n), range(n),
            metric=lambda i, j: MessageClusterer.structural_distance(messages[i], messages[j])
        )

        # Apply DBSCAN
        clustering = DBSCAN(eps=eps, min_samples=min_samples, metric='precomputed')
        labels = clustering.fit_predict(distance_matrix)

        # Group by cluster
        clusters: dict[int, list[int]] = defaultdict(list)
        for idx, label in enumerate(labels):
            clusters[int(label)].append(idx)

        return dict(clusters)





@dataclass
class ReassemblySession:
    """Active reassembly session for multi-frame messages."""
    total_length: int
    data: bytearray
    next_seq: int
    timestamp: float
    timeout_s: float = 5.0

    def is_expired(self, current_time: float) -> bool:
        """Check if session has timed out."""
        return (current_time - self.timestamp) > self.timeout_s


class MultiFrameReassembler:
    """Reassemble multi-frame messages from CAN ISO-TP and SOME/IP fragments.

    Supports:
    - ISO-TP (CAN Transport Protocol): Single Frame, First Frame, Consecutive Frame
    - SOME/IP fragmentation (future extension)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        cfg = config or {}
        self._sessions: dict[str, ReassemblySession] = {}
        self._timeout_s = float(cfg.get("timeout_s", 5.0))
        self._max_sessions = int(cfg.get("max_sessions", 256))

    def add_frame(
        self,
        frame: bytes,
        meta: dict[str, Any],
        timestamp: float,
    ) -> bytes | None:
        """Add a frame, return complete message if reassembly done.

        Args:
            frame: Frame data
            meta: Metadata (protocol, can_id, etc.)
            timestamp: Frame timestamp

        Returns:
            Complete reassembled message or None if incomplete
        """
        protocol = meta.get("protocol", "unknown")

        # Clean up expired sessions
        self._cleanup_expired_sessions(timestamp)

        if protocol == "can" or protocol == "isotp":
            return self._reassemble_isotp(frame, meta, timestamp)
        elif protocol == "someip":
            return self._reassemble_someip(frame, meta, timestamp)

        return None

    def _cleanup_expired_sessions(self, current_time: float) -> None:
        """Remove expired reassembly sessions."""
        expired = [
            key for key, session in self._sessions.items()
            if session.is_expired(current_time)
        ]
        for key in expired:
            del self._sessions[key]

    def _reassemble_isotp(
        self,
        frame: bytes,
        meta: dict[str, Any],
        timestamp: float,
    ) -> bytes | None:
        """Reassemble ISO-TP multi-frame message.

        ISO-TP frame types:
        - Single Frame (SF): PCI = 0x0N, N = data length
        - First Frame (FF): PCI = 0x1N, N = high nibble of length
        - Consecutive Frame (CF): PCI = 0x2N, N = sequence number
        - Flow Control (FC): PCI = 0x3N (not handled here)
        """
        if not frame:
            return None

        pci = frame[0] >> 4  # Protocol Control Information
        can_id = meta.get("can_id", 0)
        session_key = f"isotp_{can_id}"

        if pci == 0:  # Single Frame
            length = frame[0] & 0x0F
            if length == 0 or length > len(frame) - 1:
                return None
            return frame[1:1 + length]

        elif pci == 1:  # First Frame
            # Length is 12 bits: 4 bits from PCI byte + 8 bits from next byte
            length = ((frame[0] & 0x0F) << 8) | frame[1]
            if length == 0:
                return None

            # Start new session
            self._sessions[session_key] = ReassemblySession(
                total_length=length,
                data=bytearray(frame[2:]),
                next_seq=1,
                timestamp=timestamp,
                timeout_s=self._timeout_s,
            )

            # Limit number of active sessions
            if len(self._sessions) > self._max_sessions:
                # Remove oldest session
                oldest_key = min(self._sessions.keys(), key=lambda k: self._sessions[k].timestamp)
                del self._sessions[oldest_key]

            return None

        elif pci == 2:  # Consecutive Frame
            seq = frame[0] & 0x0F
            session = self._sessions.get(session_key)

            if session is None:
                return None

            # Check sequence number
            if session.next_seq != seq:
                # Sequence mismatch, abort session
                del self._sessions[session_key]
                return None

            # Append data
            session.data.extend(frame[1:])
            session.next_seq = (seq + 1) % 16
            session.timestamp = timestamp

            # Check if complete
            if len(session.data) >= session.total_length:
                complete = bytes(session.data[:session.total_length])
                del self._sessions[session_key]
                return complete

            return None

        # Unknown PCI or Flow Control
        return None

    def _reassemble_someip(
        self,
        frame: bytes,
        meta: dict[str, Any],
        timestamp: float,
    ) -> bytes | None:
        """Reassemble SOME/IP-TP fragmented message.

        SOME/IP-TP header (4 bytes after SOME/IP header):
        - Offset (3 bytes): fragment offset in original message
        - More segments flag (1 bit in byte 4)
        """
        # SOME/IP header is 16 bytes
        if len(frame) < 20:  # 16 (SOME/IP) + 4 (TP header)
            return frame  # Not a TP message

        # Extract SOME/IP header fields
        service_id = int.from_bytes(frame[0:2], "big")
        method_id = int.from_bytes(frame[2:4], "big")
        length = int.from_bytes(frame[4:8], "big")
        client_id = int.from_bytes(frame[8:10], "big")
        session_id = int.from_bytes(frame[10:12], "big")
        message_type = frame[14]

        # Check if this is a TP message (bit 5 set in message_type)
        if not (message_type & 0x20):
            return frame  # Not a TP message

        # Parse TP header
        offset = int.from_bytes(frame[16:19], "big")
        more_segments = bool(frame[19] & 0x01)
        payload = frame[20:]

        # Session key
        session_key = f"someip_{service_id}_{method_id}_{client_id}_{session_id}"

        if offset == 0:
            # First fragment
            if more_segments:
                # Start new session
                self._sessions[session_key] = ReassemblySession(
                    total_length=0,  # Unknown until last fragment
                    data=bytearray(payload),
                    next_seq=len(payload),
                    timestamp=timestamp,
                    timeout_s=self._timeout_s,
                )
                return None
            else:
                # Single fragment (no reassembly needed)
                return frame[:16] + payload

        else:
            # Subsequent fragment
            session = self._sessions.get(session_key)
            if session is None:
                return None  # No session found

            # Check offset matches expected position
            if offset != session.next_seq:
                del self._sessions[session_key]
                return None  # Out of order

            # Append payload
            session.data.extend(payload)
            session.next_seq = offset + len(payload)
            session.timestamp = timestamp

            if not more_segments:
                # Last fragment - reassembly complete
                complete_payload = bytes(session.data)
                del self._sessions[session_key]
                # Return complete SOME/IP message
                return frame[:16] + complete_payload

            return None

    def get_active_sessions(self) -> dict[str, dict[str, Any]]:
        """Get information about active reassembly sessions."""
        return {
            key: {
                "total_length": session.total_length,
                "received_bytes": len(session.data),
                "next_seq": session.next_seq,
                "age_s": time.time() - session.timestamp,
            }
            for key, session in self._sessions.items()
        }


class ByteAnalyzer:
    """Analyze byte patterns in messages."""

    @staticmethod
    def align_sequences(seq1: bytes, seq2: bytes) -> tuple[list[int], float]:
        """Align two byte sequences using Needleman-Wunsch algorithm.

        Returns:
            (alignment_positions, score): Positions where sequences differ, and alignment score
        """
        m, n = len(seq1), len(seq2)
        if m == 0 or n == 0:
            return [], 0.0

        # DP matrix: dp[i][j] = best score for aligning seq1[:i] with seq2[:j]
        match_score, mismatch_score, gap_score = 2, -1, -1
        dp = [[0] * (n + 1) for _ in range(m + 1)]

        # Initialize gaps
        for i in range(1, m + 1):
            dp[i][0] = i * gap_score
        for j in range(1, n + 1):
            dp[0][j] = j * gap_score

        # Fill DP matrix
        for i in range(1, m + 1):
            for j in range(1, n + 1):
                match = dp[i-1][j-1] + (match_score if seq1[i-1] == seq2[j-1] else mismatch_score)
                delete = dp[i-1][j] + gap_score
                insert = dp[i][j-1] + gap_score
                dp[i][j] = max(match, delete, insert)

        # Backtrack to find variable positions
        i, j = m, n
        variable_positions = set()

        while i > 0 and j > 0:
            current = dp[i][j]
            diagonal = dp[i-1][j-1]
            up = dp[i-1][j]
            left = dp[i][j-1]

            if current == diagonal + (match_score if seq1[i-1] == seq2[j-1] else mismatch_score):
                if seq1[i-1] != seq2[j-1]:
                    variable_positions.add(i-1)
                i -= 1
                j -= 1
            elif current == up + gap_score:
                variable_positions.add(i-1)
                i -= 1
            else:
                j -= 1

        return sorted(variable_positions), dp[m][n] / max(m, n)

    @staticmethod
    def detect_field_boundaries(messages: list[bytes]) -> list[int]:
        """Detect field boundaries using sequence alignment.

        Returns:
            List of boundary positions (offsets where fields start)
        """
        if len(messages) < 2:
            return [0]

        min_len = min(len(m) for m in messages)
        if min_len == 0:
            return [0]

        # Count variation at each position across all message pairs
        variation_count = [0] * min_len

        # Sample pairs to avoid O(n²) complexity
        sample_size = min(10, len(messages))
        sampled = messages[:sample_size]

        for i in range(len(sampled)):
            for j in range(i + 1, len(sampled)):
                var_positions, _ = ByteAnalyzer.align_sequences(
                    sampled[i][:min_len],
                    sampled[j][:min_len]
                )
                for pos in var_positions:
                    if pos < min_len:
                        variation_count[pos] += 1

        # Normalize by number of comparisons
        num_comparisons = (sample_size * (sample_size - 1)) // 2
        if num_comparisons > 0:
            variation_rate = [c / num_comparisons for c in variation_count]
        else:
            return [0]

        # Find boundaries using improved logic
        boundaries = [0]  # Always start at 0
        threshold = 0.3

        i = 1
        while i < len(variation_rate):
            # Boundary if: transition from low to high variation
            if variation_rate[i] > threshold and variation_rate[i-1] <= threshold:
                boundaries.append(i)
                i += 1
            # Also detect: start of consecutive high-variation region (potential multi-byte field)
            elif variation_rate[i] > threshold and i > 0:
                # Check if this starts a new high-variation region
                if i >= 2 and variation_rate[i-2] <= threshold:
                    boundaries.append(i)
                i += 1
            else:
                i += 1

        return boundaries

    @staticmethod
    def entropy(data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0

        freq = Counter(data)
        length = len(data)
        entropy = 0.0

        for count in freq.values():
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)

        return entropy

    @staticmethod
    def is_printable_ascii(data: bytes) -> bool:
        """Check if data is printable ASCII."""
        try:
            text = data.decode("ascii")
            return all(c.isprintable() or c in "\r\n\t" for c in text)
        except (UnicodeDecodeError, AttributeError):
            return False

    @staticmethod
    def detect_length_field(
        messages: list[bytes],
        offset: int,
        field_len: int,
    ) -> tuple[bool, float]:
        """Detect if a field is a length field with offset tolerance."""
        if not messages or field_len not in (1, 2, 4):
            return False, 0.0

        best_matches = 0
        total = len([m for m in messages if offset + field_len <= len(m)])

        if total == 0:
            return False, 0.0

        # Try different interpretations with offset tolerance
        for endian in ("big", "little"):
            for offset_adjust in range(-8, 9):  # Try offsets from -8 to +8
                matches = 0
                for msg in messages:
                    if offset + field_len > len(msg):
                        continue

                    value = int.from_bytes(msg[offset:offset + field_len], endian)

                    # Check various length interpretations
                    actual_len = len(msg)
                    if value + offset_adjust == actual_len:  # Total length with offset
                        matches += 1
                    elif value + offset_adjust == actual_len - offset - field_len:  # Payload length
                        matches += 1
                    elif value + offset_adjust == actual_len - offset:  # Remaining length
                        matches += 1

                best_matches = max(best_matches, matches)

        confidence = best_matches / total if total > 0 else 0.0
        return confidence > 0.7, confidence

    @staticmethod
    def detect_counter(values: list[bytes]) -> tuple[bool, float]:
        """Detect if values form a counter sequence (monotonic, cyclic, jump, or decreasing)."""
        if len(values) < 3:
            return False, 0.0

        int_values = []
        for v in values:
            try:
                int_values.append(int.from_bytes(v, "big"))
            except (ValueError, OverflowError):
                return False, 0.0

        # Check monotonic increase
        inc_score = sum(1 for i in range(1, len(int_values)) if int_values[i] > int_values[i - 1]) / (len(int_values) - 1)

        # Check monotonic decrease
        dec_score = sum(1 for i in range(1, len(int_values)) if int_values[i] < int_values[i - 1]) / (len(int_values) - 1)

        # Check cyclic pattern (wraps around max value)
        max_val = (1 << (len(values[0]) * 8)) - 1
        cyclic_matches = sum(1 for i in range(1, len(int_values))
                            if int_values[i] > int_values[i - 1] or (int_values[i - 1] == max_val and int_values[i] == 0))
        cyclic_score = cyclic_matches / (len(int_values) - 1)

        # Check jump pattern (fixed step size)
        if len(int_values) >= 3:
            diffs = [int_values[i] - int_values[i - 1] for i in range(1, len(int_values))]
            most_common_diff = Counter(diffs).most_common(1)[0][1] if diffs else 0
            jump_score = most_common_diff / len(diffs) if diffs else 0.0
        else:
            jump_score = 0.0

        best_score = max(inc_score, dec_score, cyclic_score, jump_score)
        return best_score > 0.7, best_score

    @staticmethod
    def detect_enum(values: list[bytes], max_unique_ratio: float = 0.3) -> tuple[bool, float, dict[str, Any]]:
        """Detect if values form an enumeration (limited set of discrete values)."""
        if len(values) < 5:
            return False, 0.0, {}

        unique_values = set(values)
        unique_ratio = len(unique_values) / len(values)

        # Enum characteristics: few unique values, repeated occurrences
        if unique_ratio < max_unique_ratio and 2 <= len(unique_values) <= 20:
            value_counts = Counter(values)
            # Calculate distribution uniformity (higher = more uniform)
            expected_count = len(values) / len(unique_values)
            uniformity = 1.0 - sum(abs(count - expected_count) for count in value_counts.values()) / (len(values) * 2)

            confidence = (1 - unique_ratio) * (0.5 + 0.5 * uniformity)

            return True, confidence, {
                "unique_count": len(unique_values),
                "values": sorted([v.hex() for v in unique_values]),
                "most_common": value_counts.most_common(3)
            }

        return False, 0.0, {}

    @staticmethod
    def detect_timestamp(
        values: list[bytes],
        message_timestamps: list[float] | None = None
    ) -> tuple[bool, float, dict[str, Any]]:
        """Detect timestamp fields (Unix, relative, or counter-based)."""
        if len(values) < 3:
            return False, 0.0, {}

        int_values = []
        for v in values:
            try:
                int_values.append(int.from_bytes(v, "big"))
            except (ValueError, OverflowError):
                return False, 0.0, {}

        # Check Unix timestamp
        unix_sec_matches = sum(1 for v in int_values if 1_000_000_000 <= v <= 2_000_000_000)
        unix_ms_matches = sum(1 for v in int_values if 1_000_000_000_000 <= v <= 2_000_000_000_000)

        if unix_sec_matches / len(int_values) > 0.8:
            return True, 0.9, {"type": "unix_seconds"}
        if unix_ms_matches / len(int_values) > 0.8:
            return True, 0.9, {"type": "unix_milliseconds"}

        # Check relative timestamp characteristics
        mono_score = sum(1 for i in range(1, len(int_values))
                        if int_values[i] >= int_values[i - 1]) / (len(int_values) - 1)

        if mono_score > 0.8:
            # Calculate change rate stability (timestamps change at relatively constant rate)
            diffs = [int_values[i] - int_values[i-1] for i in range(1, len(int_values)) if int_values[i] > int_values[i-1]]

            if diffs:
                avg_diff = sum(diffs) / len(diffs)
                # Check if changes are relatively stable (coefficient of variation < 0.5)
                variance = sum((d - avg_diff) ** 2 for d in diffs) / len(diffs)
                std_dev = variance ** 0.5
                cv = std_dev / avg_diff if avg_diff > 0 else 1.0

                if cv < 0.5:  # Stable change rate
                    confidence = mono_score * (1 - cv)
                    return True, confidence, {"type": "relative", "avg_increment": int(avg_diff)}

        return False, 0.0, {}

    @staticmethod
    def detect_flags(values: list[bytes]) -> tuple[bool, float, dict[str, Any]]:
        """Detect if values form a flags/bitmask field."""
        if len(values) < 5:
            return False, 0.0, {}

        int_values = []
        for v in values:
            try:
                int_values.append(int.from_bytes(v, "big"))
            except (ValueError, OverflowError):
                return False, 0.0, {}

        # Calculate bit change rate for each bit position
        num_bits = len(values[0]) * 8
        bit_changes = [0] * num_bits

        for i in range(1, len(int_values)):
            xor = int_values[i] ^ int_values[i - 1]
            for bit in range(num_bits):
                if xor & (1 << bit):
                    bit_changes[bit] += 1

        bit_change_rates = [changes / (len(int_values) - 1) for changes in bit_changes]

        # Flags characteristic: some bits change frequently, some rarely
        active_bits = [i for i, rate in enumerate(bit_change_rates) if rate > 0.2]
        stable_bits = [i for i, rate in enumerate(bit_change_rates) if rate < 0.1]

        if len(active_bits) >= 1 and len(stable_bits) >= 1:
            confidence = len(active_bits) / (len(active_bits) + len(stable_bits))

            return True, confidence, {
                "active_bits": active_bits,
                "stable_bits": stable_bits,
                "bit_change_rates": [round(r, 2) for r in bit_change_rates]
            }

        return False, 0.0, {}

    @staticmethod
    def detect_checksum(
        messages: list[bytes],
        offset: int,
        field_len: int,
    ) -> tuple[bool, float, dict[str, Any]]:
        """Detect if a field is a checksum.

        Returns:
            (is_checksum, confidence, algorithm_info)
        """
        if not messages or field_len not in (1, 2, 4):
            return False, 0.0, {}

        # First try CRC detection for 2 and 4 byte fields
        if field_len in (2, 4):
            crc_name, crc_conf, crc_params = CRCDetector.detect_crc_field(
                messages, offset, field_len
            )
            if crc_name is not None:
                return True, crc_conf, {"algorithm": crc_name, "params": crc_params}

        # Fall back to simple checksums
        matches = 0
        total = 0
        algorithm_info = {}

        for msg in messages:
            if offset + field_len > len(msg):
                continue

            total += 1
            field_bytes = msg[offset:offset + field_len]
            data_before = msg[:offset]
            data_after = msg[offset + field_len:]
            data = data_before + data_after

            # Try simple sum checksum
            simple_sum = sum(data) & ((1 << (field_len * 8)) - 1)
            if field_bytes == simple_sum.to_bytes(field_len, "big"):
                matches += 1
                algorithm_info = {"algorithm": "sum", "endian": "big"}
                continue
            if field_bytes == simple_sum.to_bytes(field_len, "little"):
                matches += 1
                algorithm_info = {"algorithm": "sum", "endian": "little"}
                continue

            # Try XOR checksum
            xor_sum = 0
            for b in data:
                xor_sum ^= b
            if field_len == 1 and field_bytes[0] == xor_sum:
                matches += 1
                algorithm_info = {"algorithm": "xor"}
                continue

        confidence = matches / total if total > 0 else 0.0
        return confidence > 0.7, confidence, algorithm_info


class ProtocolSemanticAnalyzer:
    """Identify protocol-specific semantic fields."""

    def __init__(self, protocol_hint: str | None = None):
        self.protocol_hint = protocol_hint

    def identify_semantic_fields(
        self,
        fields: list[InferredField],
        messages: list[bytes],
    ) -> list[InferredField]:
        """Identify semantic fields based on protocol hint."""
        if not self.protocol_hint:
            return fields

        if self.protocol_hint.lower() == "uds":
            return self._identify_uds_fields(fields, messages)
        elif self.protocol_hint.lower() == "doip":
            return self._identify_doip_fields(fields, messages)
        elif self.protocol_hint.lower() == "someip":
            return self._identify_someip_fields(fields, messages)

        return fields

    def _identify_uds_fields(
        self,
        fields: list[InferredField],
        messages: list[bytes],
    ) -> list[InferredField]:
        """Identify UDS-specific fields (SID, DID, etc.)."""
        if not fields or not messages:
            return fields

        # First byte is usually SID
        if fields[0].offset == 0 and fields[0].length == 1:
            values = [msg[0] for msg in messages if len(msg) > 0]
            if self._is_uds_sid(values):
                fields[0].name = "sid"
                fields[0].field_type = FieldType.ENUM
                fields[0].statistics["semantic"] = "UDS_SID"

        # Check for DID (2-byte at offset 1)
        for field in fields:
            if field.offset == 1 and field.length == 2:
                int_values = [
                    int.from_bytes(v, "big")
                    for v in field.values_seen
                    if len(v) == 2
                ]
                if self._is_uds_did(int_values):
                    field.name = "did"
                    field.statistics["semantic"] = "UDS_DID"

        return fields

    def _is_uds_sid(self, values: list[int]) -> bool:
        """Check if values match UDS service IDs."""
        # Complete UDS service ID list (ISO 14229)
        uds_sids = {
            # Diagnostic and Communication Management
            0x10,  # DiagnosticSessionControl
            0x11,  # ECUReset
            0x27,  # SecurityAccess
            0x28,  # CommunicationControl
            0x29,  # Authentication
            0x3E,  # TesterPresent
            0x83,  # AccessTimingParameter
            0x84,  # SecuredDataTransmission
            0x85,  # ControlDTCSetting
            0x86,  # ResponseOnEvent
            0x87,  # LinkControl
            # Data Transmission
            0x22,  # ReadDataByIdentifier
            0x23,  # ReadMemoryByAddress
            0x24,  # ReadScalingDataByIdentifier
            0x2A,  # ReadDataByPeriodicIdentifier
            0x2C,  # DynamicallyDefineDataIdentifier
            0x2E,  # WriteDataByIdentifier
            0x2F,  # InputOutputControlByIdentifier
            0x3D,  # WriteMemoryByAddress
            # Stored Data Transmission
            0x14,  # ClearDiagnosticInformation
            0x19,  # ReadDTCInformation
            # Input/Output Control
            0x31,  # RoutineControl
            # Remote Activation
            0x34,  # RequestDownload
            0x35,  # RequestUpload
            0x36,  # TransferData
            0x37,  # RequestTransferExit
            0x38,  # RequestFileTransfer
        }
        # Check for positive responses (SID + 0x40)
        matches = sum(1 for v in values if v in uds_sids or (v >= 0x40 and (v - 0x40) in uds_sids))
        return matches / len(values) > 0.5 if values else False

    def _is_uds_did(self, values: list[int]) -> bool:
        """Check if values match UDS data identifiers."""
        if not values:
            return False
        # Extended DID ranges (ISO 14229-1)
        did_ranges = [
            (0x0000, 0x00FF),  # ISOSAEReservedStandardizedDataIdentifier
            (0xF000, 0xF0FF),  # VehicleManufacturerSpecific
            (0xF100, 0xF18F),  # NetworkConfigurationDataIdentifier
            (0xF190, 0xF19F),  # VehicleManufacturerSpecific
            (0xF1A0, 0xF1EF),  # VehicleOBDDataIdentifier
            (0xF1F0, 0xF1FF),  # SystemSupplierSpecific
            (0xF200, 0xF2FF),  # ECUSoftwareNumber
            (0xF300, 0xF3FF),  # ECUManufacturingDateAndTime
            (0xF400, 0xF4FF),  # SystemSupplierSpecific
        ]
        matches = sum(
            1 for v in values
            if any(start <= v <= end for start, end in did_ranges)
        )
        return matches / len(values) > 0.3

    def _identify_doip_fields(
        self,
        fields: list[InferredField],
        messages: list[bytes],
    ) -> list[InferredField]:
        """Identify DoIP-specific fields (ISO 13400)."""
        if len(fields) < 2:
            return fields

        # DoIP header: protocol_version(1) + inverse_protocol_version(1) + payload_type(2) + payload_length(4) + ...
        if fields[0].offset == 0 and fields[0].length == 1:
            values = [int.from_bytes(v, "big") for v in fields[0].values_seen if len(v) == 1]
            # DoIP versions: 0x02 (ISO 13400-2:2012), 0x03 (ISO 13400-2:2019), 0xFF (default)
            if values and all(v in (0x02, 0x03, 0xFF) for v in values):
                fields[0].name = "protocol_version"
                fields[0].statistics["semantic"] = "DoIP_VERSION"

        # Payload type at offset 2-3 (common types: 0x0001-0x8003)
        for field in fields:
            if field.offset == 2 and field.length == 2:
                int_values = [int.from_bytes(v, "big") for v in field.values_seen if len(v) == 2]
                # Check if values are valid DoIP payload types
                valid_types = {0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008,
                              0x4001, 0x4002, 0x4003, 0x4004, 0x8001, 0x8002, 0x8003}
                if int_values and sum(1 for v in int_values if v in valid_types) / len(int_values) > 0.5:
                    field.name = "payload_type"
                    field.statistics["semantic"] = "DoIP_PAYLOAD_TYPE"

        return fields

    def _identify_someip_fields(
        self,
        fields: list[InferredField],
        messages: list[bytes],
    ) -> list[InferredField]:
        """Identify SOME/IP-specific fields (AUTOSAR)."""
        if len(fields) < 4:
            return fields

        # SOME/IP header structure (16 bytes):
        # service_id(2) + method_id(2) + length(4) + client_id(2) + session_id(2) +
        # protocol_version(1) + interface_version(1) + message_type(1) + return_code(1)

        if fields[0].offset == 0 and fields[0].length == 2:
            fields[0].name = "service_id"
            fields[0].statistics["semantic"] = "SOMEIP_SERVICE_ID"

        if len(fields) > 1 and fields[1].offset == 2 and fields[1].length == 2:
            fields[1].name = "method_id"
            fields[1].statistics["semantic"] = "SOMEIP_METHOD_ID"

        # Length field at offset 4-7
        for field in fields:
            if field.offset == 4 and field.length == 4:
                field.name = "length"
                field.field_type = FieldType.LENGTH
                field.statistics["semantic"] = "SOMEIP_LENGTH"

        # Message type at offset 14
        for field in fields:
            if field.offset == 14 and field.length == 1:
                values = [int.from_bytes(v, "big") for v in field.values_seen if len(v) == 1]
                # Message types: 0x00 (REQUEST), 0x01 (REQUEST_NO_RETURN), 0x02 (NOTIFICATION),
                #                0x80 (RESPONSE), 0x81 (ERROR)
                if values and all(v in (0x00, 0x01, 0x02, 0x80, 0x81) for v in values):
                    field.name = "message_type"
                    field.statistics["semantic"] = "SOMEIP_MESSAGE_TYPE"

        return fields


class FieldDependencyAnalyzer:
    """Analyze dependencies between fields."""

    def analyze_dependencies(
        self,
        fields: list[InferredField],
        messages: list[bytes],
    ) -> dict[str, list[str]]:
        """Analyze field dependencies."""
        dependencies = {}

        # Analyze length field dependencies
        length_deps = self._analyze_length_dependencies(fields, messages)
        dependencies.update(length_deps)

        # Analyze checksum field dependencies
        checksum_deps = self._analyze_checksum_dependencies(fields, messages)
        dependencies.update(checksum_deps)

        return dependencies

    def _analyze_length_dependencies(
        self,
        fields: list[InferredField],
        messages: list[bytes],
    ) -> dict[str, list[str]]:
        """Analyze which fields are controlled by length fields."""
        deps = {}
        length_fields = [f for f in fields if f.field_type == FieldType.LENGTH]

        for lf in length_fields:
            target_fields = []

            # Find fields after the length field
            for field in fields:
                if field.offset > lf.offset + lf.length:
                    # Check if this field's presence correlates with length value
                    present_count = 0
                    total_count = 0

                    for msg in messages:
                        if lf.offset + lf.length > len(msg):
                            continue

                        total_count += 1
                        length_value = int.from_bytes(
                            msg[lf.offset:lf.offset + lf.length],
                            "big",
                        )

                        # Check if field is present when length indicates it should be
                        expected_end = lf.offset + lf.length + length_value
                        if field.offset < expected_end and field.offset + field.length <= len(msg):
                            present_count += 1

                    if total_count > 0 and present_count / total_count > 0.7:
                        target_fields.append(field.name)

            if target_fields:
                deps[lf.name] = target_fields

        return deps

    def _analyze_checksum_dependencies(
        self,
        fields: list[InferredField],
        messages: list[bytes],
    ) -> dict[str, list[str]]:
        """Analyze which fields are covered by checksum fields."""
        deps = {}
        checksum_fields = [f for f in fields if f.field_type == FieldType.CHECKSUM]

        for cf in checksum_fields:
            # Checksum typically covers all fields before it
            covered_fields = [
                f.name for f in fields
                if f.offset < cf.offset
            ]

            if covered_fields:
                deps[cf.name] = covered_fields

        return deps


class ProtocolAnalyzer:
    """Analyze protocol structure from message samples."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._messages: list[bytes] = []
        self._message_groups: dict[str, list[bytes]] = defaultdict(list)
        self._message_sequence: list[dict[str, Any]] = []
        self._byte_analyzer = ByteAnalyzer()

        # Multi-frame reassembly
        self._enable_reassembly = bool(config.get("enable_reassembly", True))
        self._reassembler = MultiFrameReassembler(config) if self._enable_reassembly else None

        # Analysis parameters
        self._min_samples = int(config.get("min_samples", 10))
        self._max_field_len = int(config.get("max_field_len", 8))
        self._constant_threshold = float(config.get("constant_threshold", 0.95))

        # Semantic and dependency analysis
        protocol_hint = config.get("protocol_hint")
        self._semantic_analyzer = ProtocolSemanticAnalyzer(protocol_hint)
        self._dependency_analyzer = FieldDependencyAnalyzer()

    def add_message(
        self,
        data: bytes,
        group_key: str | None = None,
        meta: dict[str, Any] | None = None,
        timestamp: float | None = None,
    ) -> None:
        """Add a message sample for analysis.

        Args:
            data: Message data
            group_key: Optional grouping key
            meta: Optional metadata (protocol, can_id, etc.)
            timestamp: Optional timestamp for reassembly
        """
        explicit_group_key = group_key is not None

        # Try reassembly if enabled and metadata provided
        if self._reassembler and meta and timestamp is not None:
            reassembled = self._reassembler.add_frame(data, meta, timestamp)
            if reassembled is not None:
                # Use reassembled message instead
                data = reassembled

        self._messages.append(data)

        # Auto-group by first byte if no key provided
        if group_key is None and data:
            group_key = f"type_{data[0]:02x}"

        if group_key:
            self._message_groups[group_key].append(data)
            self._message_sequence.append(
                {
                    "group_key": group_key,
                    "explicit_group_key": explicit_group_key,
                    "timestamp": timestamp,
                    "meta": dict(meta) if isinstance(meta, dict) else None,
                    "data": data,
                }
            )

    def add_messages(self, messages: list[bytes]) -> None:
        """Add multiple message samples."""
        for msg in messages:
            self.add_message(msg)

    def _cluster_messages(self) -> dict[str, list[bytes]]:
        """Cluster messages using DBSCAN with sampling for performance."""
        if len(self._messages) < 2:
            return {"cluster_0": self._messages.copy()}

        # Sample messages if too many (performance optimization)
        max_cluster_size = 1000
        if len(self._messages) > max_cluster_size:
            import random
            sampled_indices = random.sample(range(len(self._messages)), max_cluster_size)
            sampled_messages = [self._messages[i] for i in sampled_indices]
        else:
            sampled_indices = list(range(len(self._messages)))
            sampled_messages = self._messages

        # Apply DBSCAN clustering
        clusters = MessageClusterer.dbscan_cluster(
            sampled_messages,
            eps=0.3,
            min_samples=max(2, self._min_samples // 2)
        )

        # Map back to original messages
        groups = {}
        for cluster_id, indices in clusters.items():
            if cluster_id == -1:
                # Noise points - group by first byte as fallback
                for idx in indices:
                    original_idx = sampled_indices[idx]
                    msg = self._messages[original_idx]
                    key = f"noise_{msg[0]:02x}" if msg else "noise_empty"
                    if key not in groups:
                        groups[key] = []
                    groups[key].append(msg)
            else:
                key = f"cluster_{cluster_id}"
                groups[key] = [self._messages[sampled_indices[idx]] for idx in indices]

        return groups

    def analyze(self) -> dict[str, Any]:
        """Perform full protocol analysis."""
        if len(self._messages) < self._min_samples:
            return {
                "error": f"Need at least {self._min_samples} samples",
                "samples": len(self._messages),
            }

        grouped_messages, grouping_strategy = self._select_analysis_groups()

        results = {
            "total_samples": len(self._messages),
            "message_groups": len(grouped_messages),
            "grouping_strategy": grouping_strategy,
            "length_statistics": self._analyze_lengths(),
            "byte_patterns": self._analyze_byte_patterns(),
            "inferred_messages": [],
            "state_machine": None,
        }

        min_group_samples = 1 if grouping_strategy == "semantic_groups" else max(1, self._min_samples // 2)

        # Analyze each message group
        for group_key, messages in grouped_messages.items():
            if len(messages) >= min_group_samples:
                inferred = self._infer_message_structure(group_key, messages)
                results["inferred_messages"].append(inferred.to_dict())

        results["inferred_messages"].sort(
            key=lambda item: (-int(item.get("sample_count", 0)), str(item.get("message_id", "")))
        )

        # Infer state machine
        if len(grouped_messages) > 1:
            sm = self._infer_state_machine()
            results["state_machine"] = sm.to_dict()

        return results

    def _select_analysis_groups(self) -> tuple[dict[str, list[bytes]], str]:
        explicit_group_count = sum(
            1 for item in self._message_sequence if bool(item.get("explicit_group_key"))
        )
        if explicit_group_count > 0 and self._message_groups:
            return dict(self._message_groups), "semantic_groups"
        return self._cluster_messages(), "dbscan_clusters"

    def _analyze_lengths(self) -> dict[str, Any]:
        """Analyze message length distribution."""
        lengths = [len(m) for m in self._messages]
        if not lengths:
            return {}

        return {
            "min": min(lengths),
            "max": max(lengths),
            "mean": round(sum(lengths) / len(lengths), 2),
            "distribution": dict(Counter(lengths).most_common(10)),
        }

    def _analyze_byte_patterns(self) -> dict[str, Any]:
        """Analyze byte-level patterns across all messages."""
        if not self._messages:
            return {}

        min_len = min(len(m) for m in self._messages)
        patterns = []

        for offset in range(min(min_len, 32)):
            byte_values = [m[offset] for m in self._messages if len(m) > offset]
            if not byte_values:
                continue

            unique = len(set(byte_values))
            entropy = self._byte_analyzer.entropy(bytes(byte_values))

            pattern = {
                "offset": offset,
                "unique_values": unique,
                "entropy": round(entropy, 3),
                "most_common": Counter(byte_values).most_common(3),
            }

            # Classify pattern
            if unique == 1:
                pattern["classification"] = "constant"
            elif unique <= 4:
                pattern["classification"] = "enum"
            elif entropy < 2.0:
                pattern["classification"] = "low_entropy"
            elif entropy > 7.0:
                pattern["classification"] = "high_entropy"
            else:
                pattern["classification"] = "variable"

            patterns.append(pattern)

        return {
            "byte_patterns": patterns,
            "overall_entropy": round(
                self._byte_analyzer.entropy(b"".join(self._messages[:100])),
                3,
            ),
        }

    def _infer_message_structure(
        self,
        group_key: str,
        messages: list[bytes],
    ) -> InferredMessage:
        """Infer structure of a message type using alignment-guided boundary detection."""
        min_len = min(len(m) for m in messages)
        max_len = max(len(m) for m in messages)

        # Use alignment to detect field boundaries
        boundaries = self._byte_analyzer.detect_field_boundaries(messages)

        fields = []

        # Detect field types at each boundary
        for i, offset in enumerate(boundaries):
            if offset >= min_len:
                break

            # Determine field length: distance to next boundary or end of message
            if i + 1 < len(boundaries):
                max_field_len = min(boundaries[i + 1] - offset, self._max_field_len)
            else:
                max_field_len = min(min_len - offset, self._max_field_len)

            if max_field_len <= 0:
                continue

            best_field = None
            best_confidence = 0.0

            for field_len in range(1, max_field_len + 1):
                field_values = [m[offset:offset + field_len] for m in messages]

                # Check for constant
                unique_values = set(field_values)
                if len(unique_values) == 1:
                    field = InferredField(
                        offset=offset,
                        length=field_len,
                        name=f"const_{offset}",
                        field_type=FieldType.CONSTANT,
                        confidence=1.0,
                        values_seen=list(unique_values),
                        statistics={"value_hex": list(unique_values)[0].hex()},
                    )
                    if field_len > best_confidence:
                        best_field = field
                        best_confidence = field_len
                    continue

                # Check for length field
                is_length, conf = self._byte_analyzer.detect_length_field(
                    messages, offset, field_len
                )
                if is_length and conf > best_confidence:
                    best_field = InferredField(
                        offset=offset,
                        length=field_len,
                        name=f"length_{offset}",
                        field_type=FieldType.LENGTH,
                        confidence=conf,
                        values_seen=field_values[:10],
                    )
                    best_confidence = conf

                # Check for counter
                is_counter, conf = self._byte_analyzer.detect_counter(field_values)
                if is_counter and conf > best_confidence:
                    best_field = InferredField(
                        offset=offset,
                        length=field_len,
                        name=f"counter_{offset}",
                        field_type=FieldType.COUNTER,
                        confidence=conf,
                        values_seen=field_values[:10],
                    )
                    best_confidence = conf

                # Check for checksum
                is_checksum, conf, checksum_info = self._byte_analyzer.detect_checksum(
                    messages, offset, field_len
                )
                if is_checksum and conf > best_confidence:
                    best_field = InferredField(
                        offset=offset,
                        length=field_len,
                        name=f"checksum_{offset}",
                        field_type=FieldType.CHECKSUM,
                        confidence=conf,
                        values_seen=field_values[:10],
                        statistics=checksum_info,
                    )
                    best_confidence = conf

                # Check for enum
                is_enum, conf, enum_info = self._byte_analyzer.detect_enum(field_values)
                if is_enum and conf > best_confidence:
                    best_field = InferredField(
                        offset=offset,
                        length=field_len,
                        name=f"enum_{offset}",
                        field_type=FieldType.ENUM,
                        confidence=conf,
                        values_seen=field_values[:10],
                        statistics=enum_info,
                    )
                    best_confidence = conf

                # Check for timestamp
                is_timestamp, conf, ts_info = self._byte_analyzer.detect_timestamp(field_values)
                if is_timestamp and conf > best_confidence:
                    best_field = InferredField(
                        offset=offset,
                        length=field_len,
                        name=f"timestamp_{offset}",
                        field_type=FieldType.TIMESTAMP,
                        confidence=conf,
                        values_seen=field_values[:10],
                        statistics=ts_info,
                    )
                    best_confidence = conf

                # Check for flags
                is_flags, conf, flags_info = self._byte_analyzer.detect_flags(field_values)
                if is_flags and conf > best_confidence:
                    best_field = InferredField(
                        offset=offset,
                        length=field_len,
                        name=f"flags_{offset}",
                        field_type=FieldType.FLAGS,
                        confidence=conf,
                        values_seen=field_values[:10],
                        statistics=flags_info,
                    )
                    best_confidence = conf

            # If no specific type detected, classify by entropy
            if best_field is None:
                field_values = [m[offset:offset + 1] for m in messages]
                entropy = self._byte_analyzer.entropy(b"".join(field_values))

                if self._byte_analyzer.is_printable_ascii(b"".join(field_values[:10])):
                    field_type = FieldType.ASCII
                elif entropy < 2.0:
                    field_type = FieldType.ENUM
                elif entropy > 7.5:
                    field_type = FieldType.BINARY
                else:
                    field_type = FieldType.UNKNOWN

                best_field = InferredField(
                    offset=offset,
                    length=1,
                    name=f"field_{offset}",
                    field_type=field_type,
                    confidence=0.5,
                    values_seen=field_values[:10],
                    statistics={"entropy": round(entropy, 3)},
                )

            fields.append(best_field)

        # Merge adjacent fields of same type
        fields = self._merge_adjacent_fields(fields)

        # Apply semantic analysis
        fields = self._semantic_analyzer.identify_semantic_fields(fields, messages)

        # Analyze field dependencies
        dependencies = self._dependency_analyzer.analyze_dependencies(fields, messages)

        # Detect patterns
        patterns = self._detect_patterns(messages)

        return InferredMessage(
            message_id=group_key,
            sample_count=len(messages),
            min_length=min_len,
            max_length=max_len,
            fields=fields,
            patterns=patterns,
            dependencies=dependencies,
        )

    def _merge_adjacent_fields(
        self,
        fields: list[InferredField],
    ) -> list[InferredField]:
        """Merge adjacent fields of the same type."""
        if not fields:
            return fields

        merged = [fields[0]]

        for f in fields[1:]:
            last = merged[-1]

            # Merge if same type and adjacent
            if (
                f.field_type == last.field_type
                and f.offset == last.offset + last.length
                and f.field_type in (FieldType.UNKNOWN, FieldType.BINARY, FieldType.ASCII)
            ):
                # Create merged field
                merged[-1] = InferredField(
                    offset=last.offset,
                    length=last.length + f.length,
                    name=last.name,
                    field_type=last.field_type,
                    confidence=min(last.confidence, f.confidence),
                    values_seen=last.values_seen,
                    statistics=last.statistics,
                )
            else:
                merged.append(f)

        return merged

    def _detect_patterns(self, messages: list[bytes]) -> list[str]:
        """Detect common patterns in messages."""
        patterns = []

        # Check for common prefixes
        if messages:
            prefix_len = 0
            for i in range(min(len(m) for m in messages)):
                if len(set(m[i] for m in messages)) == 1:
                    prefix_len = i + 1
                else:
                    break

            if prefix_len > 0:
                patterns.append(f"common_prefix_{prefix_len}_bytes")

        # Check for common suffixes
        if messages:
            suffix_len = 0
            for i in range(1, min(len(m) for m in messages) + 1):
                if len(set(m[-i] for m in messages)) == 1:
                    suffix_len = i
                else:
                    break

            if suffix_len > 0:
                patterns.append(f"common_suffix_{suffix_len}_bytes")

        # Check for fixed length
        lengths = set(len(m) for m in messages)
        if len(lengths) == 1:
            patterns.append(f"fixed_length_{list(lengths)[0]}")

        return patterns

    def _infer_state_machine(self) -> ProtocolStateMachine:
        """Infer protocol state machine from message sequences."""
        sm = ProtocolStateMachine()
        sm.states.add("INIT")

        # Build transitions from message sequence
        prev_group = "INIT"
        transition_counts: dict[tuple[str, str], int] = defaultdict(int)

        sequence = self._message_sequence
        if not sequence:
            sequence = [
                {"group_key": f"type_{msg[0]:02x}" if msg else "empty", "timestamp": None, "data": msg}
                for msg in self._messages
            ]

        for item in sequence:
            group_key = str(item.get("group_key") or "unknown")
            sm.states.add(group_key)

            # Record transition
            transition_counts[(prev_group, group_key)] += 1
            prev_group = group_key

        # Create transitions
        for (from_state, to_state), count in transition_counts.items():
            sm.transitions.append(StateTransition(
                from_state=from_state,
                to_state=to_state,
                trigger_message=to_state,
                count=count,
            ))

        return sm

    def get_summary(self) -> dict[str, Any]:
        """Get analysis summary."""
        return {
            "total_messages": len(self._messages),
            "message_groups": len(self._message_groups),
            "group_sizes": {k: len(v) for k, v in self._message_groups.items()},
        }


class RequestResponseCorrelator:
    """Correlate request-response pairs from bidirectional traffic.

    Identifies matching request-response pairs based on timing,
    sequence number fields, and content similarity, then extracts
    the mapping between request types and their expected responses.
    """

    @dataclass
    class Pair:
        request: bytes
        response: bytes
        latency_s: float
        correlation_score: float
        request_observation: dict[str, Any] | None = None
        response_observation: dict[str, Any] | None = None

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self._max_latency_s: float = float(cfg.get("max_latency_s", 1.0))
        self._tx_messages: list[tuple[float, bytes, dict[str, Any] | None]] = []
        self._rx_messages: list[tuple[float, bytes, dict[str, Any] | None]] = []
        self._pairs: list[RequestResponseCorrelator.Pair] = []

    def add_tx(self, data: bytes, timestamp: float, observation: dict[str, Any] | None = None) -> None:
        self._tx_messages.append((timestamp, data, dict(observation) if isinstance(observation, dict) else None))

    def add_rx(self, data: bytes, timestamp: float, observation: dict[str, Any] | None = None) -> None:
        self._rx_messages.append((timestamp, data, dict(observation) if isinstance(observation, dict) else None))

    def correlate(self) -> list[Pair]:
        """Find request-response pairs using timing and content heuristics."""
        self._pairs = []
        used_rx: set[int] = set()

        for tx_ts, tx_data, tx_observation in self._tx_messages:
            best_rx_idx: int | None = None
            best_score: float = 0.0
            best_latency: float = 0.0

            for rx_idx, (rx_ts, rx_data, rx_observation) in enumerate(self._rx_messages):
                if rx_idx in used_rx:
                    continue
                latency = rx_ts - tx_ts
                if latency < 0 or latency > self._max_latency_s:
                    continue

                score = self._correlation_score(tx_data, rx_data, latency, tx_observation, rx_observation)
                if score > best_score:
                    best_score = score
                    best_rx_idx = rx_idx
                    best_latency = latency

            if best_rx_idx is not None and best_score > 0.3:
                used_rx.add(best_rx_idx)
                _, _, best_rx_observation = self._rx_messages[best_rx_idx]
                self._pairs.append(self.Pair(
                    request=tx_data,
                    response=self._rx_messages[best_rx_idx][1],
                    latency_s=best_latency,
                    correlation_score=best_score,
                    request_observation=tx_observation,
                    response_observation=best_rx_observation,
                ))

        return self._pairs

    def _correlation_score(
        self,
        tx: bytes,
        rx: bytes,
        latency: float,
        tx_observation: dict[str, Any] | None = None,
        rx_observation: dict[str, Any] | None = None,
    ) -> float:
        """Score how likely rx is a response to tx."""
        score = 0.0

        # Timing score: closer responses score higher
        if latency <= 0.01:
            score += 0.4
        elif latency <= 0.1:
            score += 0.3
        elif latency <= 0.5:
            score += 0.2
        else:
            score += 0.1

        # Semantic correlation using parsed observations
        if isinstance(tx_observation, dict) and isinstance(rx_observation, dict):
            score += self._observation_correlation_score(tx_observation, rx_observation)

        # Content correlation: check for echo/transform patterns
        if tx and rx:
            # UDS-style: response SID = request SID + 0x40
            if len(rx) >= 1 and len(tx) >= 1 and rx[0] == (tx[0] + 0x40) & 0xFF:
                score += 0.4
            # UDS negative response referencing the request SID
            elif len(rx) >= 3 and rx[0] == 0x7F and len(tx) >= 1 and rx[1] == tx[0]:
                score += 0.4
            # Shared bytes in first N positions
            shared = sum(1 for a, b in zip(tx[:8], rx[:8]) if a == b)
            score += 0.2 * (shared / max(min(len(tx), len(rx), 8), 1))

        return min(score, 1.0)

    def _observation_correlation_score(
        self,
        tx_observation: dict[str, Any],
        rx_observation: dict[str, Any],
    ) -> float:
        score = 0.0

        tx_protocol = str(tx_observation.get("protocol") or "")
        rx_protocol = str(rx_observation.get("protocol") or "")
        if tx_protocol and rx_protocol and tx_protocol == rx_protocol:
            score += 0.1

        tx_flow = tx_observation.get("flow_key")
        rx_flow = rx_observation.get("flow_key")
        if isinstance(tx_flow, str) and isinstance(rx_flow, str) and tx_flow and tx_flow == rx_flow:
            score += 0.25

        if tx_protocol == "uds" and rx_protocol == "uds":
            tx_sid = tx_observation.get("sid")
            rx_request_sid = rx_observation.get("request_sid")
            if tx_sid is not None and rx_request_sid is not None and int(tx_sid) == int(rx_request_sid):
                score += 0.35
            rx_sid = rx_observation.get("sid")
            if tx_sid is not None and rx_sid is not None and int(rx_sid) == ((int(tx_sid) + 0x40) & 0xFF):
                score += 0.25

        if tx_protocol == "doip" and rx_protocol == "doip":
            tx_src = tx_observation.get("diag_src")
            tx_dst = tx_observation.get("diag_dst")
            rx_src = rx_observation.get("diag_src")
            rx_dst = rx_observation.get("diag_dst")
            if None not in (tx_src, tx_dst, rx_src, rx_dst):
                if int(tx_src) == int(rx_dst) and int(tx_dst) == int(rx_src):
                    score += 0.35
            tx_payload = tx_observation.get("payload_type")
            rx_payload = rx_observation.get("payload_type")
            if tx_payload is not None and rx_payload is not None and int(tx_payload) == int(rx_payload):
                score += 0.1

        if tx_protocol == "someip" and rx_protocol == "someip":
            keys = ("service_id", "method_id", "client_id", "session_id")
            matches = 0
            for key in keys:
                tx_val = tx_observation.get(key)
                rx_val = rx_observation.get(key)
                if tx_val is not None and rx_val is not None and int(tx_val) == int(rx_val):
                    matches += 1
            if matches:
                score += 0.1 * matches

        if tx_protocol == "can" and rx_protocol == "can":
            tx_can_id = tx_observation.get("can_id")
            rx_can_id = rx_observation.get("can_id")
            if tx_can_id is not None and rx_can_id is not None and int(tx_can_id) == int(rx_can_id):
                score += 0.15

            tx_embedded = tx_observation.get("embedded_uds")
            rx_embedded = rx_observation.get("embedded_uds")
            if isinstance(tx_embedded, dict) and isinstance(rx_embedded, dict):
                score += self._observation_correlation_score(tx_embedded, rx_embedded)

        return score

    def get_response_map(self) -> dict[str, list[dict[str, Any]]]:
        """Get a mapping from request type to observed response patterns."""
        rmap: dict[str, dict[tuple[str, str], dict[str, Any]]] = defaultdict(dict)
        for pair in self._pairs:
            req_observation = pair.request_observation
            if isinstance(req_observation, dict):
                protocol = str(req_observation.get("protocol") or "unknown")
                message_kind = str(req_observation.get("message_kind") or "message")
                if req_observation.get("sid") is not None:
                    req_type = f"{protocol}:{message_kind}:0x{int(req_observation['sid']):02x}"
                elif req_observation.get("service_id") is not None and req_observation.get("method_id") is not None:
                    req_type = (
                        f"{protocol}:{message_kind}:"
                        f"{int(req_observation['service_id']):04x}:{int(req_observation['method_id']):04x}"
                    )
                elif req_observation.get("payload_type") is not None:
                    req_type = f"{protocol}:{message_kind}:0x{int(req_observation['payload_type']):04x}"
                else:
                    req_type = f"{protocol}:{message_kind}"
            else:
                req_type = f"0x{pair.request[0]:02x}" if pair.request else "empty"
            request_hex = pair.request[:16].hex()
            response_hex = pair.response[:16].hex()
            pair_key = (request_hex, response_hex)
            entry = rmap[req_type].get(pair_key)
            if entry is None:
                rmap[req_type][pair_key] = {
                    "request_hex": request_hex,
                    "response_hex": response_hex,
                    "response_first_byte": f"0x{pair.response[0]:02x}" if pair.response else None,
                    "count": 1,
                    "avg_latency_s": round(pair.latency_s, 6),
                    "min_latency_s": round(pair.latency_s, 6),
                    "max_latency_s": round(pair.latency_s, 6),
                    "score": round(pair.correlation_score, 3),
                    "request_observation": pair.request_observation,
                    "response_observation": pair.response_observation,
                }
                continue
            count = int(entry.get("count", 0) or 0) + 1
            prev_avg = float(entry.get("avg_latency_s", 0.0) or 0.0)
            next_avg = ((prev_avg * (count - 1)) + float(pair.latency_s)) / count
            entry["count"] = count
            entry["avg_latency_s"] = round(next_avg, 6)
            entry["min_latency_s"] = round(min(float(entry.get("min_latency_s", pair.latency_s) or pair.latency_s), float(pair.latency_s)), 6)
            entry["max_latency_s"] = round(max(float(entry.get("max_latency_s", pair.latency_s) or pair.latency_s), float(pair.latency_s)), 6)
            entry["score"] = round(max(float(entry.get("score", 0.0) or 0.0), float(pair.correlation_score)), 3)
        return {
            request_key: sorted(
                bucket.values(),
                key=lambda item: (-int(item.get("count", 0) or 0), str(item.get("response_hex") or "")),
            )
            for request_key, bucket in rmap.items()
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_tx": len(self._tx_messages),
            "total_rx": len(self._rx_messages),
            "correlated_pairs": len(self._pairs),
            "response_map": self.get_response_map(),
            "avg_latency_s": round(
                sum(p.latency_s for p in self._pairs) / max(len(self._pairs), 1), 6
            ),
        }


class SimilarityCluster:
    """Cluster messages by structural similarity, not just first byte.

    Uses byte-level Jaccard similarity and length-based grouping
    to produce more meaningful clusters than simple first-byte grouping.
    """

    @dataclass
    class Cluster:
        cluster_id: int
        members: list[bytes]
        centroid: bytes
        avg_similarity: float

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self._threshold: float = float(cfg.get("similarity_threshold", 0.6))
        self._max_clusters: int = int(cfg.get("max_clusters", 50))

    @staticmethod
    def _ngram_set(data: bytes, n: int = 2) -> set[tuple[int, ...]]:
        """Extract n-gram set from data for similarity comparison."""
        if len(data) < n:
            return {tuple(data)}
        return {tuple(data[i:i + n]) for i in range(len(data) - n + 1)}

    @staticmethod
    def _jaccard(a: set, b: set) -> float:
        if not a and not b:
            return 1.0
        union = len(a | b)
        return len(a & b) / union if union > 0 else 0.0

    def _similarity(self, a: bytes, b: bytes) -> float:
        """Combined similarity score using length, n-grams, and byte distribution."""
        if not a and not b:
            return 1.0
        if not a or not b:
            return 0.0

        # Length similarity
        len_sim = 1.0 - abs(len(a) - len(b)) / max(len(a), len(b))

        # N-gram Jaccard similarity
        ngram_sim = self._jaccard(self._ngram_set(a), self._ngram_set(b))

        # Byte-value distribution similarity
        counter_a = Counter(a)
        counter_b = Counter(b)
        all_bytes = set(counter_a.keys()) | set(counter_b.keys())
        if all_bytes:
            total_a = max(len(a), 1)
            total_b = max(len(b), 1)
            dist_sim = sum(
                min(counter_a.get(b_val, 0) / total_a, counter_b.get(b_val, 0) / total_b)
                for b_val in all_bytes
            )
        else:
            dist_sim = 1.0

        return 0.3 * len_sim + 0.4 * ngram_sim + 0.3 * dist_sim

    def cluster(self, messages: list[bytes]) -> list[Cluster]:
        """Cluster messages using sklearn AgglomerativeClustering with precomputed distances."""
        if not messages:
            return []

        from sklearn.cluster import AgglomerativeClustering
        import numpy as np

        # Precompute similarity matrix
        n = len(messages)
        similarity_matrix = np.zeros((n, n))
        for i in range(n):
            for j in range(i + 1, n):
                sim = self._similarity(messages[i], messages[j])
                similarity_matrix[i, j] = sim
                similarity_matrix[j, i] = sim
            similarity_matrix[i, i] = 1.0

        # Convert to distance matrix
        distance_matrix = 1.0 - similarity_matrix

        # Cluster using AgglomerativeClustering
        clustering = AgglomerativeClustering(
            n_clusters=None,
            distance_threshold=1.0 - self._threshold,
            metric='precomputed',
            linkage='average'
        )
        labels = clustering.fit_predict(distance_matrix)

        # Convert sklearn labels to Cluster objects
        clusters_dict: dict[int, list[bytes]] = {}
        for idx, label in enumerate(labels):
            if label not in clusters_dict:
                clusters_dict[label] = []
            clusters_dict[label].append(messages[idx])

        # Limit to max_clusters
        if len(clusters_dict) > self._max_clusters:
            # Keep largest clusters
            sorted_clusters = sorted(clusters_dict.items(), key=lambda x: len(x[1]), reverse=True)
            clusters_dict = dict(sorted_clusters[:self._max_clusters])

        # Build Cluster objects
        clusters = []
        for cluster_id, members in clusters_dict.items():
            # Find centroid (most representative member)
            if len(members) == 1:
                centroid = members[0]
                avg_sim = 1.0
            else:
                best_cent = members[0]
                best_sim = 0.0
                for m in members:
                    avg = sum(self._similarity(m, o) for o in members) / len(members)
                    if avg > best_sim:
                        best_sim = avg
                        best_cent = m
                centroid = best_cent
                avg_sim = best_sim

            clusters.append(self.Cluster(
                cluster_id=len(clusters),
                members=members,
                centroid=centroid,
                avg_similarity=avg_sim,
            ))

        return clusters

    def to_dict(self, clusters: list[Cluster]) -> dict[str, Any]:
        return {
            "num_clusters": len(clusters),
            "clusters": [
                {
                    "id": cl.cluster_id,
                    "size": len(cl.members),
                    "centroid_hex": cl.centroid[:32].hex(),
                    "avg_similarity": round(cl.avg_similarity, 3),
                    "min_length": min(len(m) for m in cl.members),
                    "max_length": max(len(m) for m in cl.members),
                }
                for cl in clusters
            ],
        }


@dataclass
class ProtocolTemplate:
    """A protocol template inferred from traffic analysis.

    Can be serialized and fed back to the mutation pipeline
    for protocol-aware fuzzing.
    """
    name: str
    fields: list[dict[str, Any]]
    constraints: list[dict[str, Any]]
    response_map: dict[str, list[dict[str, Any]]]
    response_rules: list[dict[str, Any]]
    clusters: list[dict[str, Any]]
    state_machine: dict[str, Any] | None
    sequence_templates: list[dict[str, Any]]
    preconditions: list[dict[str, Any]]
    transition_hints: list[dict[str, Any]]
    response_features: list[dict[str, Any]]

    def infer_protocol_hint(self) -> str:
        name_l = self.name.lower()
        if "uds" in name_l:
            return "uds"
        if "doip" in name_l:
            return "doip"
        if "someip_sd" in name_l:
            return "someip_sd"
        if "someip" in name_l:
            return "someip"
        if "can" in name_l:
            return "can"

        field_names = " ".join(str(field.get("name", "")).lower() for field in self.fields)
        field_semantics = " ".join(
            str(field.get("statistics", {}).get("semantic", "")).lower()
            for field in self.fields
            if isinstance(field.get("statistics"), dict)
        )
        if "uds_" in field_semantics:
            return "uds"
        if any(token in field_names for token in ("did", "sid", "subfunction", "session_type")):
            return "uds"
        if any(token in field_names for token in ("service_id", "method_id", "session_id")):
            return "someip"
        if any(token in field_names for token in ("payload_type", "diag_src", "diag_dst", "tester_addr")):
            return "doip"
        return "raw"

    def build_priority_groups(self) -> list[dict[str, Any]]:
        protocol_hint = self.infer_protocol_hint()
        mutable_fields = [
            field
            for field in self.fields
            if str(field.get("type")) not in {"constant", "checksum", "length", "padding"}
        ]
        if not mutable_fields:
            return []

        def _matches(field: dict[str, Any], *, offsets: set[int], names: tuple[str, ...]) -> bool:
            offset = int(field.get("offset", -1))
            name = str(field.get("name", "")).lower()
            return offset in offsets or any(token in name for token in names)

        groups: list[tuple[str, list[dict[str, Any]]]] = []
        if protocol_hint == "uds":
            groups = [
                (
                    "service",
                    [
                        f
                        for f in mutable_fields
                        if _matches(
                            f,
                            offsets={0, 1, 2, 3},
                            names=("sid", "subfunction", "did", "service_id", "data_identifier"),
                        )
                    ],
                ),
                ("payload", [f for f in mutable_fields if int(f.get("offset", 0)) >= 2]),
            ]
        elif protocol_hint == "doip":
            groups = [
                ("header", [f for f in mutable_fields if _matches(f, offsets=set(range(0, 8)), names=("type", "length", "addr"))]),
                ("routing", [f for f in mutable_fields if _matches(f, offsets=set(range(8, 16)), names=("tester", "entity", "diag_src", "diag_dst"))]),
            ]
        elif protocol_hint in {"someip", "someip_sd"}:
            groups = [
                ("header", [f for f in mutable_fields if _matches(f, offsets=set(range(0, 16)), names=("service", "method", "session", "client", "type"))]),
                ("service_discovery", [f for f in mutable_fields if _matches(f, offsets=set(range(16, 32)), names=("entry", "instance", "ttl", "option"))]),
            ]
        elif protocol_hint == "can":
            groups = [
                ("frame_control", [f for f in mutable_fields if _matches(f, offsets={0, 1}, names=("seq", "counter", "pci"))]),
                ("payload", [f for f in mutable_fields if int(f.get("offset", 0)) >= 1]),
            ]
        else:
            groups = [("payload", mutable_fields)]

        result: list[dict[str, Any]] = []
        for group_name, group_fields in groups:
            if not group_fields:
                continue
            result.append(
                {
                    "name": group_name,
                    "field_count": len(group_fields),
                    "offsets": [int(field.get("offset", 0)) for field in group_fields[:16]],
                }
            )
        return result

    def build_blackbox_summary(self) -> dict[str, Any]:
        protocol_hint = self.infer_protocol_hint()
        field_types = Counter(str(field.get("type", "unknown")) for field in self.fields)
        mutable_ranges = self.get_mutable_ranges()
        response_keys = sorted(self.response_map.keys())
        return {
            "name": self.name,
            "protocol_hint": protocol_hint,
            "field_count": len(self.fields),
            "field_types": dict(sorted(field_types.items())),
            "mutable_field_count": len(mutable_ranges),
            "mutable_ranges": [
                {"offset": int(offset), "length": int(length), "type": str(field_type)}
                for offset, length, field_type in mutable_ranges
            ],
            "constraint_count": len(self.constraints),
            "checksum_field_count": len(self.get_checksum_fields()),
            "length_field_count": len(self.get_length_fields()),
            "response_rule_count": len(self.response_rules),
            "response_keys": response_keys[:20],
            "cluster_count": len(self.clusters),
            "has_state_machine": self.state_machine is not None,
            "state_count": len(self.state_machine.get("states", [])) if isinstance(self.state_machine, dict) else 0,
            "transition_count": (
                len(self.state_machine.get("transitions", [])) if isinstance(self.state_machine, dict) else 0
            ),
            "sequence_template_count": len(self.sequence_templates),
            "precondition_count": len(self.preconditions),
            "transition_hint_count": len(self.transition_hints),
            "response_feature_count": len(self.response_features),
            "priority_groups": self.build_priority_groups(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "fields": self.fields,
            "constraints": self.constraints,
            "response_map": self.response_map,
            "response_rules": self.response_rules,
            "clusters": self.clusters,
            "state_machine": self.state_machine,
            "sequence_templates": self.sequence_templates,
            "preconditions": self.preconditions,
            "transition_hints": self.transition_hints,
            "response_features": self.response_features,
            "blackbox_summary": self.build_blackbox_summary(),
        }

    def get_mutable_ranges(self) -> list[tuple[int, int, str]]:
        """Return (offset, length, field_type) for fields safe to mutate.

        Skips constant fields and checksums (which should be recalculated).
        """
        ranges = []
        skip_types = {"constant", "checksum", "length", "padding"}
        for f in self.fields:
            if f.get("type") not in skip_types:
                ranges.append((f["offset"], f["length"], f.get("type", "unknown")))
        return ranges

    def get_checksum_fields(self) -> list[dict[str, Any]]:
        """Return checksum fields that need recalculation after mutation."""
        return [f for f in self.fields if f.get("type") == "checksum"]

    def get_length_fields(self) -> list[dict[str, Any]]:
        """Return length fields that need updating after mutation."""
        return [f for f in self.fields if f.get("type") == "length"]


def _compact_observation(observation: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(observation, dict):
        return None

    keys = (
        "protocol",
        "message_kind",
        "flow_key",
        "sid",
        "request_sid",
        "nrc",
        "service_id",
        "method_id",
        "client_id",
        "session_id",
        "payload_type",
        "diag_src",
        "diag_dst",
        "can_id",
        "entry_type",
        "isotp_frame_type",
    )
    compact: dict[str, Any] = {}
    for key in keys:
        value = observation.get(key)
        if value is None:
            continue
        if isinstance(value, (str, int, float, bool)):
            compact[key] = value

    embedded_uds = observation.get("embedded_uds")
    if isinstance(embedded_uds, dict):
        embedded = _compact_observation(embedded_uds)
        if embedded:
            compact["embedded_uds"] = embedded

    return compact or None


def _sequence_step_from_item(index: int, item: dict[str, Any]) -> dict[str, Any]:
    meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
    data = item.get("data") if isinstance(item.get("data"), bytes) else b""
    observation = _compact_observation(meta.get("analysis_view")) if isinstance(meta, dict) else None
    role = str(meta.get("analysis_role") or "").strip().lower() if isinstance(meta, dict) else ""

    step = {
        "index": index,
        "group_key": str(item.get("group_key") or "unknown"),
        "sample_hex": data[:32].hex(),
    }
    if role:
        step["role"] = role
    runtime_stage = str(meta.get("runtime_stage") or meta.get("sequence_stage") or "").strip()
    if runtime_stage:
        step["stage"] = runtime_stage
    for key in (
        "sequence_index",
        "sequence_group",
        "transition_source",
        "transition_target",
        "transition_from",
        "transition_to",
        "transition_count",
    ):
        value = meta.get(key)
        if isinstance(value, (str, int, float, bool)):
            step[key] = value
    if observation:
        step["observation"] = observation
    return step


def _window_span_s(window: list[dict[str, Any]]) -> float | None:
    timestamps: list[float] = []
    for item in window:
        timestamp = item.get("timestamp")
        if timestamp is None:
            continue
        try:
            timestamps.append(float(timestamp))
        except (TypeError, ValueError):
            continue
    if len(timestamps) < 2:
        return None
    return max(0.0, timestamps[-1] - timestamps[0])


def _request_message_sequence(analyzer: ProtocolAnalyzer) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in analyzer._message_sequence:
        if not item.get("group_key"):
            continue
        meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
        role = str(meta.get("analysis_role") or "").strip().lower()
        if role != "request":
            continue
        result.append(item)
    return result


def _entry_observation_count(entry: dict[str, Any]) -> int:
    try:
        return max(1, int(entry.get("count", 1) or 1))
    except (TypeError, ValueError):
        return 1


def _entries_observation_count(entries: list[dict[str, Any]]) -> int:
    total = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        total += _entry_observation_count(entry)
    return total


def _entry_latency_value(entry: dict[str, Any], key: str) -> float | None:
    try:
        value = entry.get(key)
        if value is None:
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _request_group_counts(sequence: list[dict[str, Any]]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for item in sequence:
        group_key = str(item.get("group_key") or "").strip()
        if group_key:
            counts[group_key] += 1
    return counts


def _reduce_sequence_templates(
    templates: list[dict[str, Any]],
    *,
    max_entries: int,
    min_count: int = 2,
) -> list[dict[str, Any]]:
    reduced: list[dict[str, Any]] = []
    for template in templates:
        count = int(template.get("count", 0) or 0)
        if count < min_count:
            continue
        candidate_keys = _normalized_group_key_list(template.get("group_keys"))
        if not candidate_keys:
            continue
        covered = False
        for kept in reduced:
            kept_keys = _normalized_group_key_list(kept.get("group_keys"))
            kept_count = int(kept.get("count", 0) or 0)
            if kept_count >= count and _contains_group_subsequence(kept_keys, candidate_keys):
                covered = True
                break
        if covered:
            continue
        reduced.append(template)
        if len(reduced) >= max_entries:
            break
    if reduced:
        return reduced

    fallback: list[dict[str, Any]] = []
    for template in templates:
        candidate_keys = _normalized_group_key_list(template.get("group_keys"))
        if not candidate_keys:
            continue
        covered = False
        for kept in fallback:
            kept_keys = _normalized_group_key_list(kept.get("group_keys"))
            kept_count = int(kept.get("count", 0) or 0)
            count = int(template.get("count", 0) or 0)
            if kept_count >= count and _contains_group_subsequence(kept_keys, candidate_keys):
                covered = True
                break
        if covered:
            continue
        fallback.append(template)
        if len(fallback) >= 1:
            break
    if fallback:
        return fallback
    return reduced


def _reduce_preconditions(
    preconditions: list[dict[str, Any]],
    *,
    target_counts: Counter[str],
    max_entries: int,
    support_threshold: float = 0.5,
    max_per_target: int = 1,
) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in preconditions:
        if not isinstance(item, dict):
            continue
        target_group = str(item.get("target_group") or "").strip()
        if not target_group:
            continue
        grouped[target_group].append(item)

    reduced: list[dict[str, Any]] = []
    for target_group, items in grouped.items():
        target_count = max(1, int(target_counts.get(target_group, 0) or 0))
        ranked = sorted(
            items,
            key=lambda item: (
                -(int(item.get("count", 0) or 0) / target_count),
                -int(item.get("count", 0) or 0),
                -len(_normalized_group_key_list(item.get("history"))),
                str(item.get("target_group") or ""),
            ),
        )
        kept_for_target: list[dict[str, Any]] = []
        for item in ranked:
            item_count = int(item.get("count", 0) or 0)
            if (item_count / target_count) < support_threshold:
                continue
            item_history = _normalized_group_key_list(item.get("history"))
            if not item_history:
                continue
            covered = False
            for kept in kept_for_target:
                kept_count = int(kept.get("count", 0) or 0)
                kept_history = _normalized_group_key_list(kept.get("history"))
                if kept_count >= item_count and _history_suffix_of(item_history, kept_history):
                    covered = True
                    break
            if covered:
                continue
            kept_for_target.append(item)
            if len(kept_for_target) >= max_per_target:
                break
        reduced.extend(kept_for_target)

    reduced.sort(
        key=lambda item: (
            -int(item.get("count", 0) or 0),
            -len(_normalized_group_key_list(item.get("history"))),
            str(item.get("target_group") or ""),
            tuple(_normalized_group_key_list(item.get("history"))),
        ),
    )
    return reduced[:max_entries]


def _reduce_transition_hints(
    hints: list[dict[str, Any]],
    *,
    target_counts: Counter[str],
    max_entries: int,
    support_threshold: float = 0.5,
    max_per_target: int = 1,
) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in hints:
        if not isinstance(item, dict):
            continue
        target_group = str(item.get("to") or "").strip()
        if not target_group:
            continue
        grouped[target_group].append(item)

    reduced: list[dict[str, Any]] = []
    for target_group, items in grouped.items():
        target_count = max(1, int(target_counts.get(target_group, 0) or 0))
        ranked = sorted(
            items,
            key=lambda item: (
                -(int(item.get("count", 0) or 0) / target_count),
                -int(item.get("count", 0) or 0),
                str(item.get("from") or ""),
            ),
        )
        kept = 0
        for item in ranked:
            item_count = int(item.get("count", 0) or 0)
            if (item_count / target_count) < support_threshold:
                continue
            reduced.append(item)
            kept += 1
            if kept >= max_per_target:
                break

    reduced.sort(
        key=lambda item: (
            -int(item.get("count", 0) or 0),
            str(item.get("to") or ""),
            str(item.get("from") or ""),
        ),
    )
    return reduced[:max_entries]


def _normalized_group_key_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    result: list[str] = []
    for item in value:
        text = str(item or "").strip()
        if text:
            result.append(text)
    return result


def _contains_group_subsequence(container: list[str], candidate: list[str]) -> bool:
    if not candidate or len(candidate) > len(container):
        return False
    max_start = len(container) - len(candidate)
    for start in range(max_start + 1):
        if container[start:start + len(candidate)] == candidate:
            return True
    return False


def _history_suffix_of(candidate: list[str], container: list[str]) -> bool:
    if not candidate or len(candidate) > len(container):
        return False
    return container[-len(candidate):] == candidate


def _build_sequence_templates(
    analyzer: ProtocolAnalyzer,
    *,
    max_sequences: int = 16,
    window_sizes: tuple[int, ...] = (2, 3, 4),
) -> list[dict[str, Any]]:
    sequence = _request_message_sequence(analyzer)
    if len(sequence) < 2:
        return []

    windows: dict[tuple[str, ...], list[list[dict[str, Any]]]] = defaultdict(list)
    for window_size in window_sizes:
        if len(sequence) < window_size:
            continue
        for start in range(len(sequence) - window_size + 1):
            window = sequence[start:start + window_size]
            key = tuple(str(item.get("group_key") or "unknown") for item in window)
            windows[key].append(window)

    ranked = sorted(
        windows.items(),
        key=lambda item: (-len(item[1]), -len(item[0]), item[0]),
    )

    templates: list[dict[str, Any]] = []
    for index, (group_keys, occurrences) in enumerate(ranked[:max_sequences]):
        sample_window = occurrences[0]
        spans = [span for span in (_window_span_s(window) for window in occurrences) if span is not None]
        template = {
            "id": f"seq_{index:03d}",
            "count": len(occurrences),
            "length": len(group_keys),
            "group_keys": list(group_keys),
            "steps": [_sequence_step_from_item(step_index, item) for step_index, item in enumerate(sample_window)],
        }
        if spans:
            template["avg_span_s"] = round(sum(spans) / len(spans), 6)
            template["min_span_s"] = round(min(spans), 6)
            template["max_span_s"] = round(max(spans), 6)
        templates.append(template)

    return _reduce_sequence_templates(templates, max_entries=max_sequences)


def _build_preconditions(
    analyzer: ProtocolAnalyzer,
    *,
    max_history: int = 3,
    max_entries: int = 24,
) -> list[dict[str, Any]]:
    sequence = _request_message_sequence(analyzer)
    if len(sequence) < 2:
        return []
    target_counts = _request_group_counts(sequence)

    histories: dict[tuple[str, tuple[str, ...]], list[tuple[list[dict[str, Any]], dict[str, Any]]]] = defaultdict(list)
    for index, item in enumerate(sequence):
        for history_length in range(1, min(max_history, index) + 1):
            history_items = sequence[index - history_length:index]
            history_keys = tuple(str(prev.get("group_key") or "unknown") for prev in history_items)
            target_group = str(item.get("group_key") or "unknown")
            histories[(target_group, history_keys)].append((history_items, item))

    ranked = sorted(
        histories.items(),
        key=lambda item: (-len(item[1]), -len(item[0][1]), item[0][0], item[0][1]),
    )

    preconditions: list[dict[str, Any]] = []
    for (target_group, history_keys), occurrences in ranked[:max_entries]:
        sample_history, sample_target = occurrences[0]
        preconditions.append(
            {
                "target_group": target_group,
                "count": len(occurrences),
                "history": list(history_keys),
                "history_steps": [
                    _sequence_step_from_item(step_index, history_item)
                    for step_index, history_item in enumerate(sample_history)
                ],
                "target_step": _sequence_step_from_item(len(sample_history), sample_target),
            }
        )

    return _reduce_preconditions(preconditions, target_counts=target_counts, max_entries=max_entries)


def _build_transition_hints(
    analyzer: ProtocolAnalyzer,
    *,
    max_entries: int = 32,
) -> list[dict[str, Any]]:
    sequence = _request_message_sequence(analyzer)
    if len(sequence) < 2:
        return []
    target_counts = _request_group_counts(sequence)

    transitions: dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    for previous, current in zip(sequence, sequence[1:]):
        source = str(previous.get("group_key") or "unknown")
        target = str(current.get("group_key") or "unknown")
        transitions[(source, target)].append((previous, current))

    ranked = sorted(
        transitions.items(),
        key=lambda item: (-len(item[1]), item[0][0], item[0][1]),
    )

    hints: list[dict[str, Any]] = []
    for (source, target), occurrences in ranked[:max_entries]:
        gaps: list[float] = []
        for previous, current in occurrences:
            prev_ts = previous.get("timestamp")
            curr_ts = current.get("timestamp")
            if prev_ts is None or curr_ts is None:
                continue
            try:
                gaps.append(max(0.0, float(curr_ts) - float(prev_ts)))
            except (TypeError, ValueError):
                continue

        sample_previous, sample_current = occurrences[0]
        hint = {
            "from": source,
            "to": target,
            "count": len(occurrences),
            "from_step": _sequence_step_from_item(0, sample_previous),
            "to_step": _sequence_step_from_item(1, sample_current),
        }
        if gaps:
            hint["avg_gap_s"] = round(sum(gaps) / len(gaps), 6)
            hint["min_gap_s"] = round(min(gaps), 6)
            hint["max_gap_s"] = round(max(gaps), 6)
        hints.append(hint)

    return _reduce_transition_hints(hints, target_counts=target_counts, max_entries=max_entries)


def _build_response_features(
    response_map: dict[str, list[dict[str, Any]]],
    response_rules: list[dict[str, Any]],
    *,
    max_entries: int = 32,
    max_examples: int = 3,
) -> list[dict[str, Any]]:
    if not isinstance(response_map, dict):
        return []

    rules_by_key = {
        str(rule.get("request_key")): rule
        for rule in response_rules
        if isinstance(rule, dict) and rule.get("request_key") is not None
    }

    ranked = sorted(
        response_map.items(),
        key=lambda item: (-_entries_observation_count(item[1]), str(item[0])),
    )

    response_features: list[dict[str, Any]] = []
    for request_key, entries in ranked[:max_entries]:
        if not isinstance(entries, list) or not entries:
            continue

        weighted_latency_total = 0.0
        weighted_latency_count = 0
        min_latency: float | None = None
        max_latency: float | None = None
        examples: list[dict[str, Any]] = []
        request_observation: dict[str, Any] | None = None

        example_entries = sorted(
            (entry for entry in entries if isinstance(entry, dict)),
            key=lambda entry: (-_entry_observation_count(entry), str(entry.get("response_hex") or "")),
        )
        for entry in example_entries[:max_examples]:
            if not isinstance(entry, dict):
                continue

            current_request_observation = entry.get("request_observation")
            if request_observation is None and isinstance(current_request_observation, dict):
                request_observation = current_request_observation

            example = {
                "request_hex": str(entry.get("request_hex") or ""),
                "response_hex": str(entry.get("response_hex") or ""),
            }
            latency = _entry_latency_value(entry, "avg_latency_s")
            if latency is not None:
                try:
                    example["latency_s"] = round(float(latency), 6)
                except (TypeError, ValueError):
                    pass
            occurrence_count = _entry_observation_count(entry)
            if occurrence_count > 1:
                example["count"] = occurrence_count

            response_observation = _compact_observation(entry.get("response_observation"))
            if response_observation:
                example["response"] = response_observation
            examples.append(example)

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            occurrence_count = _entry_observation_count(entry)
            avg_latency = _entry_latency_value(entry, "avg_latency_s")
            if avg_latency is not None and occurrence_count > 0:
                weighted_latency_total += avg_latency * occurrence_count
                weighted_latency_count += occurrence_count
            entry_min = _entry_latency_value(entry, "min_latency_s")
            if entry_min is not None:
                min_latency = entry_min if min_latency is None else min(min_latency, entry_min)
            entry_max = _entry_latency_value(entry, "max_latency_s")
            if entry_max is not None:
                max_latency = entry_max if max_latency is None else max(max_latency, entry_max)

        rule = rules_by_key.get(str(request_key), {})
        feature = {
            "request_key": str(request_key),
            "count": _entries_observation_count(entries),
            "protocol": str(rule.get("protocol") or str(request_key).split(":", 1)[0] or "raw"),
            "rule_family": str(rule.get("rule_family") or "generic_response"),
            "response_types": dict(rule.get("response_types", {})) if isinstance(rule.get("response_types"), dict) else {},
            "response_keys": dict(rule.get("response_keys", {})) if isinstance(rule.get("response_keys"), dict) else {},
            "examples": examples,
        }
        request_view = _compact_observation(request_observation)
        if request_view:
            feature["request"] = request_view
        if weighted_latency_count > 0:
            feature["avg_latency_s"] = round(weighted_latency_total / weighted_latency_count, 6)
        if min_latency is not None:
            feature["min_latency_s"] = round(min_latency, 6)
        if max_latency is not None:
            feature["max_latency_s"] = round(max_latency, 6)
        response_features.append(feature)

    return response_features


def build_protocol_template(
    *,
    analyzer: ProtocolAnalyzer,
    correlator: RequestResponseCorrelator | None = None,
    clusterer: SimilarityCluster | None = None,
    name: str = "inferred_protocol",
) -> ProtocolTemplate:
    """Build a ProtocolTemplate from analyzer results.

    Combines field inference, request-response mapping, clustering,
    and state machine into a single template usable by the mutation pipeline.
    """
    analysis = analyzer.analyze()

    # Extract fields from the most common message type
    all_fields: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    inferred = analysis.get("inferred_messages", [])
    if inferred:
        # Use the message type with most samples
        best_msg = max(inferred, key=lambda m: m.get("sample_count", 0))
        all_fields = best_msg.get("fields", [])

        # Build constraints from field types
        for f in all_fields:
            ftype = f.get("type", "unknown")
            if ftype == "constant":
                constraints.append({
                    "type": "fixed_value",
                    "offset": f["offset"],
                    "length": f["length"],
                    "value_hex": f.get("statistics", {}).get("value_hex"),
                })
            elif ftype == "length":
                constraints.append({
                    "type": "length_field",
                    "offset": f["offset"],
                    "length": f["length"],
                })
            elif ftype == "checksum":
                constraints.append({
                    "type": "checksum_field",
                    "offset": f["offset"],
                    "length": f["length"],
                })

    # Response mapping
    response_map: dict[str, list[dict[str, Any]]] = {}
    response_rules: list[dict[str, Any]] = []
    if correlator is not None:
        correlator.correlate()
        response_map = correlator.get_response_map()
        response_rules = _build_response_rules(response_map)

    # Clustering
    cluster_info: list[dict[str, Any]] = []
    if clusterer is not None:
        all_msgs = [m for msgs in analyzer._message_groups.values() for m in msgs]
        if all_msgs:
            clusters = clusterer.cluster(all_msgs)
            cluster_info = clusterer.to_dict(clusters).get("clusters", [])

    # State machine
    sm = analysis.get("state_machine")
    sequence_templates = _build_sequence_templates(analyzer)
    preconditions = _build_preconditions(analyzer)
    transition_hints = _build_transition_hints(analyzer)
    response_features = _build_response_features(response_map, response_rules)

    return ProtocolTemplate(
        name=name,
        fields=all_fields,
        constraints=constraints,
        response_map=response_map,
        response_rules=response_rules,
        clusters=cluster_info,
        state_machine=sm,
        sequence_templates=sequence_templates,
        preconditions=preconditions,
        transition_hints=transition_hints,
        response_features=response_features,
    )


def _build_response_rules(response_map: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    if not isinstance(response_map, dict):
        return rules

    for request_key, entries in response_map.items():
        if not isinstance(entries, list) or not entries:
            continue
        rule = _summarize_response_rule(str(request_key), entries)
        if rule:
            rules.append(rule)

    rules.sort(key=lambda item: (-int(item.get("count", 0)), str(item.get("request_key", ""))))
    return rules


def _summarize_response_rule(request_key: str, entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    latency_total = 0.0
    latency_count = 0
    min_latency: float | None = None
    max_latency: float | None = None
    response_types = Counter()
    response_keys = Counter()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_count = _entry_observation_count(entry)
        latency_value = _entry_latency_value(entry, "avg_latency_s")
        if latency_value is not None and entry_count > 0:
            latency_total += latency_value * entry_count
            latency_count += entry_count
        entry_min = _entry_latency_value(entry, "min_latency_s")
        if entry_min is not None:
            min_latency = entry_min if min_latency is None else min(min_latency, entry_min)
        entry_max = _entry_latency_value(entry, "max_latency_s")
        if entry_max is not None:
            max_latency = entry_max if max_latency is None else max(max_latency, entry_max)

        request_observation = entry.get("request_observation")
        response_observation = entry.get("response_observation")
        if not isinstance(request_observation, dict):
            request_observation = {}
        if not isinstance(response_observation, dict):
            response_observation = {}

        request_protocol = str(request_observation.get("protocol") or "unknown")
        response_protocol = str(response_observation.get("protocol") or "unknown")

        protocol = request_protocol
        if protocol == "unknown" and response_protocol != "unknown":
            protocol = response_protocol

        if protocol == "uds":
            rx_sid = response_observation.get("sid")
            rx_request_sid = response_observation.get("request_sid")
            rx_nrc = response_observation.get("nrc")
            if rx_sid is not None:
                response_keys[f"sid:0x{int(rx_sid):02X}"] += entry_count
                response_types["positive"] += entry_count
            elif rx_request_sid is not None and rx_nrc is not None:
                response_keys[f"nrc:0x{int(rx_request_sid):02X}:0x{int(rx_nrc):02X}"] += entry_count
                response_types["negative"] += entry_count
            else:
                response_types[str(response_observation.get("message_kind") or "unknown")] += entry_count

        elif protocol == "doip":
            rx_payload = response_observation.get("payload_type")
            if rx_payload is not None:
                response_keys[f"payload_type:0x{int(rx_payload):04X}"] += entry_count
            response_types[str(response_observation.get("message_kind") or "unknown")] += entry_count

        elif protocol == "someip":
            rx_service = response_observation.get("service_id")
            rx_method = response_observation.get("method_id")
            if rx_service is not None and rx_method is not None:
                response_keys[f"service:0x{int(rx_service):04X}:method:0x{int(rx_method):04X}"] += entry_count
            response_types[str(response_observation.get("message_kind") or "unknown")] += entry_count

        elif protocol == "someip_sd":
            entry_type = response_observation.get("entry_type")
            if entry_type is not None:
                response_keys[f"entry:{entry_type}"] += entry_count
            response_types[str(entry_type or response_observation.get("message_kind") or "unknown")] += entry_count

        elif protocol == "can":
            rx_can_id = response_observation.get("can_id")
            if rx_can_id is not None:
                response_keys[f"can_id:0x{int(rx_can_id):03X}"] += entry_count
            response_types[str(response_observation.get("message_kind") or "unknown")] += entry_count
        else:
            response_types[str(response_observation.get("message_kind") or "unknown")] += entry_count

    count = _entries_observation_count(entries)
    if count <= 0:
        return None

    protocol = request_key.split(":", 1)[0] if ":" in request_key else "raw"
    rule_family = _infer_rule_family(protocol, response_types)

    rule: dict[str, Any] = {
        "request_key": request_key,
        "protocol": protocol,
        "count": count,
        "avg_latency_s": round(latency_total / latency_count, 6) if latency_count > 0 else 0.0,
        "rule_family": rule_family,
        "response_keys": dict(response_keys.most_common(8)),
        "response_types": dict(sorted(response_types.items())),
    }
    if min_latency is not None:
        rule["min_latency_s"] = round(min_latency, 6)
    if max_latency is not None:
        rule["max_latency_s"] = round(max_latency, 6)

    return rule


def _infer_rule_family(protocol: str, response_types: Counter[str]) -> str:
    normalized_protocol = str(protocol or "raw").lower()
    if normalized_protocol == "uds":
        if response_types.get("negative_response", 0):
            return "diagnostic_negative"
        if response_types.get("positive_response", 0):
            return "diagnostic_positive"
        return "diagnostic_mixed"
    if normalized_protocol == "doip":
        return "transport_diagnostic"
    if normalized_protocol == "someip":
        return "rpc_response"
    if normalized_protocol == "someip_sd":
        return "service_discovery"
    if normalized_protocol == "can":
        return "frame_exchange"
    return "generic_response"

def create_analyzer(config: dict[str, Any]) -> ProtocolAnalyzer:
    """Factory function to create a protocol analyzer."""
    return ProtocolAnalyzer(config)


def create_correlator(config: dict[str, Any] | None = None) -> RequestResponseCorrelator:
    """Factory function to create a request-response correlator."""
    return RequestResponseCorrelator(config)


def create_clusterer(config: dict[str, Any] | None = None) -> SimilarityCluster:
    """Factory function to create a similarity clusterer."""
    return SimilarityCluster(config)


def export_to_dbc(template: ProtocolTemplate, output_path: str, bus_name: str = "CAN") -> None:
    """Export protocol template to DBC format for CANoe/CANalyzer.

    Args:
        template: Protocol template from analysis
        output_path: Path to output .dbc file
        bus_name: CAN bus name (default: "CAN")
    """
    with open(output_path, "w", encoding="utf-8") as f:
        # DBC header
        f.write("VERSION \"\"\n\n")
        f.write("NS_ :\n")
        f.write("\tNS_DESC_\n\tCM_\n\tBA_DEF_\n\tBA_\n\tVAL_\n\tCAT_DEF_\n\tCAT_\n")
        f.write("\tFILTER\n\tBA_DEF_DEF_\n\tEV_DATA_\n\tENVVAR_DATA_\n\tSGTYPE_\n")
        f.write("\tSGTYPE_VAL_\n\tBA_DEF_SGTYPE_\n\tBA_SGTYPE_\n\tSIG_TYPE_REF_\n")
        f.write("\tVAL_TABLE_\n\tSIG_GROUP_\n\tSIG_VALTYPE_\n\tSIGTYPE_VALTYPE_\n")
        f.write("\tBO_TX_BU_\n\tBA_DEF_REL_\n\tBA_REL_\n\tBA_SGTYPE_REL_\n\tSG_MUL_VAL_\n\n")

        # Bit timing (optional)
        f.write("BS_:\n\n")

        # Network nodes
        f.write("BU_: ECU1 ECU2 Gateway\n\n")

        # Generate messages from template
        # Group fields by message type (using first byte or explicit grouping)
        messages_dict: dict[str, list[dict[str, Any]]] = {}
        
        for field in template.fields:
            # Use offset 0 value as message ID if it's a constant
            if field.get("offset") == 0 and field.get("type") == "constant":
                msg_id_hex = field.get("statistics", {}).get("value_hex", "0x00")
                msg_id = int(msg_id_hex, 16) if isinstance(msg_id_hex, str) else 0
            else:
                msg_id = 0x100  # Default message ID
            
            msg_key = f"0x{msg_id:03X}"
            if msg_key not in messages_dict:
                messages_dict[msg_key] = []
            messages_dict[msg_key].append(field)

        # If no fields, create a default message
        if not messages_dict:
            messages_dict["0x100"] = []

        # Write messages
        for msg_id_str, fields in sorted(messages_dict.items()):
            msg_id = int(msg_id_str, 16)
            msg_name = f"{template.name}_{msg_id:03X}"
            dlc = 8  # Default CAN DLC
            
            # Calculate DLC from fields
            if fields:
                max_offset = max(f.get("offset", 0) + f.get("length", 1) for f in fields)
                dlc = min(64, max(8, max_offset))  # CAN: 8, CAN-FD: up to 64
            
            f.write(f"BO_ {msg_id} {msg_name}: {dlc} ECU1\n")

            # Write signals
            if fields:
                for field in fields:
                    signal_name = field.get("name", f"Signal_{field.get('offset', 0)}")
                    # Clean signal name (DBC doesn't allow certain characters)
                    signal_name = signal_name.replace("-", "_").replace(".", "_")
                    
                    start_bit = field.get("offset", 0) * 8  # Byte offset to bit offset
                    length = field.get("length", 1) * 8  # Byte length to bit length
                    
                    # DBC signal format: SG_ name : start_bit|length@byte_order value_type (factor,offset) [min|max] "unit" receivers
                    # byte_order: 1=little endian (Intel), 0=big endian (Motorola)
                    # value_type: + = unsigned, - = signed
                    f.write(f" SG_ {signal_name} : {start_bit}|{length}@1+ (1,0) [0|0] \"\" ECU2\n")
            else:
                # Empty message, add a placeholder signal
                f.write(f" SG_ Data : 0|64@1+ (1,0) [0|0] \"\" ECU2\n")

            f.write("\n")

        # Comments (optional)
        f.write("\n")
        for msg_id_str in sorted(messages_dict.keys()):
            msg_id = int(msg_id_str, 16)
            msg_name = f"{template.name}_{msg_id:03X}"
            f.write(f"CM_ BO_ {msg_id} \"Auto-generated from protocol analysis\";\n")

        # Attribute definitions (optional)
        f.write("\n")
        f.write("BA_DEF_ \"BusType\" STRING;\n")
        f.write("BA_DEF_DEF_ \"BusType\" \"{}\";\n".format(bus_name))


def export_to_wireshark_dissector(
    template: ProtocolTemplate,
    output_path: str,
    protocol_name: str | None = None,
    port: int = 12345,
) -> None:
    """Export protocol template to Wireshark Lua dissector.

    Args:
        template: Protocol template from analysis
        output_path: Path to output .lua file
        protocol_name: Protocol name (default: template.name)
        port: UDP/TCP port to register dissector on
    """
    if protocol_name is None:
        protocol_name = template.name

    # Clean protocol name for Lua variable
    proto_var = protocol_name.replace("-", "_").replace(".", "_").lower()

    with open(output_path, "w", encoding="utf-8") as f:
        # Lua dissector header
        f.write(f"-- {protocol_name} protocol dissector\n")
        f.write(f"-- Auto-generated from protocol analysis\n")
        f.write(f"-- Protocol: {protocol_name}\n\n")

        # Create protocol object
        f.write(f"{proto_var}_proto = Proto(\"{proto_var}\", \"{protocol_name} Protocol\")\n\n")

        # Define fields
        f.write("-- Protocol fields\n")
        for i, field in enumerate(template.fields):
            field_name = field.get("name", f"field_{field.get('offset', i)}")
            field_var = field_name.replace("-", "_").replace(".", "_").lower()
            field_type = field.get("type", "unknown")
            
            # Map field types to Wireshark field types
            if field_type == "checksum":
                ws_type = "bytes"
            elif field_type == "length":
                ws_type = "uint" + str(field.get("length", 1) * 8)
            elif field_type == "counter":
                ws_type = "uint" + str(field.get("length", 1) * 8)
            else:
                ws_type = "bytes"
            
            f.write(f"local f_{field_var} = ProtoField.{ws_type}(\"{proto_var}.{field_var}\", \"{field_name}\")\n")

        # Register fields
        f.write(f"\n{proto_var}_proto.fields = {{")
        for i, field in enumerate(template.fields):
            field_name = field.get("name", f"field_{field.get('offset', i)}")
            field_var = field_name.replace("-", "_").replace(".", "_").lower()
            f.write(f"f_{field_var}")
            if i < len(template.fields) - 1:
                f.write(", ")
        f.write("}\n\n")

        # Dissector function
        f.write(f"function {proto_var}_proto.dissector(buffer, pinfo, tree)\n")
        f.write(f"    pinfo.cols.protocol = \"{protocol_name}\"\n")
        f.write(f"    local subtree = tree:add({proto_var}_proto, buffer(), \"{protocol_name} Protocol\")\n\n")

        # Add fields to tree
        for field in template.fields:
            field_name = field.get("name", f"field_{field.get('offset', 0)}")
            field_var = field_name.replace("-", "_").replace(".", "_").lower()
            offset = field.get("offset", 0)
            length = field.get("length", 1)
            
            f.write(f"    -- {field_name} ({field.get('type', 'unknown')})\n")
            f.write(f"    if buffer:len() >= {offset + length} then\n")
            f.write(f"        subtree:add(f_{field_var}, buffer({offset}, {length}))\n")
            f.write(f"    end\n\n")

        f.write("end\n\n")

        # Register dissector on UDP port
        f.write("-- Register dissector\n")
        f.write("local udp_table = DissectorTable.get(\"udp.port\")\n")
        f.write(f"udp_table:add({port}, {proto_var}_proto)\n\n")

        # Also register on TCP port
        f.write("local tcp_table = DissectorTable.get(\"tcp.port\")\n")
        f.write(f"tcp_table:add({port}, {proto_var}_proto)\n")
