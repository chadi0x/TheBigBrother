"""Per-source token-bucket rate limiting.

Tools declare a ``rate_limit`` string such as ``"30/min"`` or ``"1/sec"``.
The governor keeps one bucket per key and refuses (rather than blocking) when
the budget is exhausted; callers can surface a ``degraded`` result.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, Optional, Tuple


class RateLimitExceeded(RuntimeError):
    pass


def parse_rate(value: Optional[str]) -> Tuple[float, float]:
    """Return ``(rate_per_second, burst)`` from ``"30/min"`` style strings."""
    if not value:
        return (0.0, 0.0)
    text = str(value).strip().lower().replace(" ", "")
    try:
        amount_text, unit = text.split("/", 1)
        amount = float(amount_text)
    except ValueError:
        return (0.0, 0.0)
    per_second = {
        "s": 1.0,
        "sec": 1.0,
        "second": 1.0,
        "m": 60.0,
        "min": 60.0,
        "minute": 60.0,
        "h": 3600.0,
        "hr": 3600.0,
        "hour": 3600.0,
        "d": 86400.0,
        "day": 86400.0,
    }.get(unit, 0.0)
    if amount <= 0 or per_second <= 0:
        return (0.0, 0.0)
    rate = amount / per_second
    return (rate, max(1.0, amount))


class RateLimiter:
    def __init__(self) -> None:
        self._buckets: Dict[str, Tuple[float, float, float]] = {}  # key -> (tokens, last, rate)
        self._bursts: Dict[str, float] = {}
        self._lock = threading.Lock()

    def configure(self, key: str, rate_per_second: float, burst: float) -> None:
        with self._lock:
            self._buckets[key] = (float(burst), time.monotonic(), float(rate_per_second))
            self._bursts[key] = float(burst)

    def try_acquire(self, key: str, tokens: float = 1.0) -> bool:
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                return True
            available, last, rate = bucket
            now = time.monotonic()
            available = min(self._bursts.get(key, available), available + (now - last) * rate)
            if available < tokens:
                self._buckets[key] = (available, now, rate)
                return False
            self._buckets[key] = (available - tokens, now, rate)
            return True

    def acquire(self, key: str, tokens: float = 1.0) -> None:
        if not self.try_acquire(key, tokens):
            raise RateLimitExceeded(f"rate limit exceeded for {key}")

    def remaining(self, key: str) -> Optional[float]:
        with self._lock:
            bucket = self._buckets.get(key)
            return bucket[0] if bucket else None
