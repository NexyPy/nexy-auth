"""A bounded fixed-window rate limiter."""

from __future__ import annotations

from datetime import datetime, timedelta

from nexy_auth.ports import Clock

DEFAULT_LIMIT = 5
DEFAULT_WINDOW = timedelta(minutes=1)
DEFAULT_MAX_KEYS = 10_000


class FixedWindowRateLimiter:
    """Allow at most a number of attempts per key in each window.

    The map of windows is bounded: when it is full, the oldest key is dropped,
    so an attacker cannot grow memory without limit by inventing keys.
    """

    def __init__(
        self,
        clock: Clock,
        limit: int = DEFAULT_LIMIT,
        window: timedelta = DEFAULT_WINDOW,
        max_keys: int = DEFAULT_MAX_KEYS,
    ) -> None:
        self._clock = clock
        self._limit = limit
        self._window = window
        self._max_keys = max_keys
        self._windows: dict[str, tuple[datetime, int]] = {}

    def allow(self, key: str) -> bool:
        """Count one attempt and say whether it is within the limit."""
        now = self._clock.now()
        started_at, count = self._windows.get(key, (now, 0))
        if now - started_at >= self._window:
            started_at, count = now, 0
        if count >= self._limit:
            return False
        self._remember(key, (started_at, count + 1))
        return True

    def _remember(self, key: str, window: tuple[datetime, int]) -> None:
        if key not in self._windows and len(self._windows) >= self._max_keys:
            del self._windows[next(iter(self._windows))]
        self._windows[key] = window
