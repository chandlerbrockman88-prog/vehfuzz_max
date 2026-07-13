from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable


@dataclass(slots=True)
class RateLimiter:
    max_per_second: float
    _last_allowed_at: float | None = None
    sleep_func: Callable[[float], None] = time.sleep

    def allow_now(self, now: float | None = None) -> bool:
        if self.max_per_second <= 0:
            return True
        current = time.monotonic() if now is None else now
        min_interval = 1.0 / self.max_per_second
        if self._last_allowed_at is None or current - self._last_allowed_at >= min_interval:
            self._last_allowed_at = current
            return True
        return False

    def wait_if_needed(self) -> None:
        if self.max_per_second <= 0:
            return
        current = time.monotonic()
        min_interval = 1.0 / self.max_per_second
        if self._last_allowed_at is not None:
            elapsed = current - self._last_allowed_at
            if elapsed < min_interval:
                self.sleep_func(min_interval - elapsed)
        self._last_allowed_at = time.monotonic()
