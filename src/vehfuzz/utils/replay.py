"""Test Case Replay and Root Cause Analysis.

Provides:
- Test case recording and replay
- Crash reproduction
- Root cause analysis helpers
- Minimization of failing test cases

Reference: Delta debugging, test case reduction
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Awaitable


@dataclass
class RecordedMessage:
    """A recorded message in a test session."""
    sequence_id: int
    timestamp: float
    direction: str  # "tx" or "rx"
    data: bytes
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence_id": self.sequence_id,
            "timestamp": self.timestamp,
            "direction": self.direction,
            "data_hex": self.data.hex(),
            "data_len": len(self.data),
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RecordedMessage":
        return cls(
            sequence_id=data["sequence_id"],
            timestamp=data["timestamp"],
            direction=data["direction"],
            data=bytes.fromhex(data["data_hex"]),
            metadata=data.get("metadata", {}),
        )


@dataclass
class RecordedSession:
    """A recorded test session."""
    session_id: str
    start_time: float
    end_time: float | None
    messages: list[RecordedMessage]
    config: dict[str, Any]
    result: dict[str, Any]
    error: str | None = None
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_s": (self.end_time - self.start_time) if self.end_time else None,
            "message_count": len(self.messages),
            "messages": [m.to_dict() for m in self.messages],
            "config": self.config,
            "result": self.result,
            "error": self.error,
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RecordedSession":
        return cls(
            session_id=data["session_id"],
            start_time=data["start_time"],
            end_time=data.get("end_time"),
            messages=[RecordedMessage.from_dict(m) for m in data.get("messages", [])],
            config=data.get("config", {}),
            result=data.get("result", {}),
            error=data.get("error"),
            tags=data.get("tags", []),
        )

    def get_tx_messages(self) -> list[RecordedMessage]:
        """Get all transmitted messages."""
        return [m for m in self.messages if m.direction == "tx"]

    def get_rx_messages(self) -> list[RecordedMessage]:
        """Get all received messages."""
        return [m for m in self.messages if m.direction == "rx"]


class SessionRecorder:
    """Records test sessions for replay."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._cfg = config
        self._storage_path = Path(config.get("storage_path", "./recordings"))
        self._max_sessions = int(config.get("max_sessions", 1000))
        self._max_messages_per_session = int(config.get("max_messages", 10000))

        # Current session
        self._current_session: RecordedSession | None = None
        self._sequence_counter = 0

        # Ensure storage directory exists
        self._storage_path.mkdir(parents=True, exist_ok=True)

    def start_session(self, session_id: str, config: dict[str, Any]) -> None:
        """Start recording a new session."""
        self._current_session = RecordedSession(
            session_id=session_id,
            start_time=time.time(),
            end_time=None,
            messages=[],
            config=config,
            result={},
        )
        self._sequence_counter = 0

    def record_tx(self, data: bytes, metadata: dict[str, Any] | None = None) -> None:
        """Record a transmitted message."""
        if self._current_session is None:
            return

        if len(self._current_session.messages) >= self._max_messages_per_session:
            return

        msg = RecordedMessage(
            sequence_id=self._sequence_counter,
            timestamp=time.time(),
            direction="tx",
            data=data,
            metadata=metadata or {},
        )
        self._current_session.messages.append(msg)
        self._sequence_counter += 1

    def record_rx(self, data: bytes, metadata: dict[str, Any] | None = None) -> None:
        """Record a received message."""
        if self._current_session is None:
            return

        if len(self._current_session.messages) >= self._max_messages_per_session:
            return

        msg = RecordedMessage(
            sequence_id=self._sequence_counter,
            timestamp=time.time(),
            direction="rx",
            data=data,
            metadata=metadata or {},
        )
        self._current_session.messages.append(msg)
        self._sequence_counter += 1

    def record_error(self, error: str) -> None:
        """Record an error in the current session."""
        if self._current_session:
            self._current_session.error = error
            self._current_session.tags.append("error")

    def end_session(self, result: dict[str, Any] | None = None) -> RecordedSession | None:
        """End the current session and save it."""
        if self._current_session is None:
            return None

        self._current_session.end_time = time.time()
        self._current_session.result = result or {}

        # Save to disk
        self._save_session(self._current_session)

        session = self._current_session
        self._current_session = None
        return session

    def _save_session(self, session: RecordedSession) -> None:
        """Save session to disk."""
        filename = f"{session.session_id}.json"
        filepath = self._storage_path / filename

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(session.to_dict(), f, indent=2)

        # Cleanup old sessions if needed
        self._cleanup_old_sessions()

    def _cleanup_old_sessions(self) -> None:
        """Remove old sessions if over limit."""
        sessions = sorted(self._storage_path.glob("*.json"), key=lambda p: p.stat().st_mtime)

        while len(sessions) > self._max_sessions:
            oldest = sessions.pop(0)
            oldest.unlink()

    def load_session(self, session_id: str) -> RecordedSession | None:
        """Load a session from disk."""
        filepath = self._storage_path / f"{session_id}.json"
        if not filepath.exists():
            return None

        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        return RecordedSession.from_dict(data)

    def list_sessions(self, tag: str | None = None) -> list[str]:
        """List available session IDs."""
        sessions = []
        for filepath in self._storage_path.glob("*.json"):
            session_id = filepath.stem

            if tag:
                # Load and check tag
                session = self.load_session(session_id)
                if session and tag in session.tags:
                    sessions.append(session_id)
            else:
                sessions.append(session_id)

        return sessions

    def get_error_sessions(self) -> list[str]:
        """Get sessions that had errors."""
        return self.list_sessions(tag="error")


def create_recorder(config: dict[str, Any]) -> SessionRecorder:
    """Factory function to create a session recorder."""
    return SessionRecorder(config)


def extract_case_messages(session: RecordedSession, case_id: str | int) -> list[RecordedMessage]:
    """Return recorded messages that belong to one runtime case."""
    target = str(case_id)
    return [
        message
        for message in session.messages
        if str(message.metadata.get("case_id", "")) == target
    ]


def build_case_replay_bundle(
    *,
    session: RecordedSession,
    case_id: str | int,
    testcase: dict[str, Any] | None = None,
    replay_session_file: str | None = None,
) -> dict[str, Any]:
    """Build a minimal per-case replay bundle from a full recorded session."""
    messages = extract_case_messages(session, case_id)
    first_ts = messages[0].timestamp if messages else None
    last_ts = messages[-1].timestamp if messages else None
    return {
        "session_id": session.session_id,
        "case_id": str(case_id),
        "replay_session": replay_session_file,
        "message_count": len(messages),
        "start_time": first_ts,
        "end_time": last_ts,
        "duration_s": (last_ts - first_ts) if first_ts is not None and last_ts is not None else None,
        "testcase": dict(testcase or {}),
        "messages": [message.to_dict() for message in messages],
    }
