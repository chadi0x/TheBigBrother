"""Tiny TTL cache used by the core runtime.

Single-process and dependency-free by default. A Redis-backed implementation
can be dropped in later behind the same ``get``/``set``/``delete`` interface.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from typing import Any, Dict, Optional, Tuple


def make_key(*parts: Any) -> str:
    raw = json.dumps(parts, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class TTLCache:
    def __init__(self, default_ttl: int = 300, max_entries: int = 4096) -> None:
        self.default_ttl = max(0, int(default_ttl))
        self.max_entries = max(1, int(max_entries))
        self._data: Dict[str, Tuple[float, Any]] = {}
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def _purge_locked(self, now: float) -> None:
        expired = [key for key, (expires, _) in self._data.items() if expires <= now]
        for key in expired:
            self._data.pop(key, None)
        if len(self._data) > self.max_entries:
            oldest = sorted(self._data.items(), key=lambda item: item[1][0])[: len(self._data) - self.max_entries]
            for key, _ in oldest:
                self._data.pop(key, None)

    def get(self, key: str) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            if not item:
                self.misses += 1
                return None
            expires, value = item
            if expires <= now:
                self._data.pop(key, None)
                self.misses += 1
                return None
            self.hits += 1
            return value

    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        ttl = self.default_ttl if ttl is None else int(ttl)
        if ttl <= 0:
            return
        now = time.monotonic()
        with self._lock:
            self._purge_locked(now)
            self._data[key] = (now + ttl, value)

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "entries": len(self._data),
                "hits": self.hits,
                "misses": self.misses,
                "max_entries": self.max_entries,
                "default_ttl": self.default_ttl,
            }
