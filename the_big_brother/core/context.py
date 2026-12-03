"""Execution context passed to every tool.

Tools never build their own HTTP client, cache, or logger. They receive a
``ToolContext`` so the runtime can enforce timeouts, rate limits, caching,
authorization, and observability in one place.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .cache import TTLCache
from .http import HTTPClient
from .ratelimit import RateLimiter


@dataclass
class ToolContext:
    http: HTTPClient = field(default_factory=HTTPClient)
    cache: TTLCache = field(default_factory=TTLCache)
    limits: RateLimiter = field(default_factory=RateLimiter)
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger("the_big_brother.tools"))
    authorized: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    def require_authorization(self) -> None:
        if not self.authorized:
            raise PermissionError(
                "This tool targets a person or actively probes a service. "
                "Re-run with authorized=true only when you have explicit permission."
            )

    def cache_get(self, key: str) -> Optional[Any]:
        return self.cache.get(key)

    def cache_set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        self.cache.set(key, value, ttl=ttl)
