from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class StopCondition:
    stop_after_consecutive_timeout: int
    consecutive_timeouts: int = 0

    def record_success(self) -> bool:
        self.consecutive_timeouts = 0
        return self.should_stop()

    def record_timeout(self) -> bool:
        self.consecutive_timeouts += 1
        return self.should_stop()

    def record_result(self, status: str) -> bool:
        if status == "timeout":
            return self.record_timeout()
        if status == "success":
            return self.record_success()
        return self.should_stop()

    def should_stop(self) -> bool:
        if self.stop_after_consecutive_timeout <= 0:
            return False
        return self.consecutive_timeouts >= self.stop_after_consecutive_timeout
