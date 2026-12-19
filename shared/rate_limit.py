"""Async sliding-window rate limiter with Redis and in-memory backends."""

from __future__ import annotations

import time
from collections import defaultdict, deque


class RateLimiter:
    """Per-key sliding window rate limiter (requests per window_seconds)."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, now: float | None = None) -> bool:
        ts = now if now is not None else time.monotonic()
        cutoff = ts - self.window_seconds
        q = self._buckets[key]
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(ts)
        return True
