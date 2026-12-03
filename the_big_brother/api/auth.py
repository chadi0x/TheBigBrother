"""API guard: optional API-key auth and per-client rate limiting.

Local installs work with no configuration. Set ``BB_REQUIRE_AUTH=true`` and
``BB_API_KEYS=key1,key2`` before exposing the API to a network.
"""
from __future__ import annotations

import hmac
from typing import Optional

from fastapi import Header, HTTPException, Request

from ..core.config import get_settings
from ..core.ratelimit import RateLimiter

_limiter = RateLimiter()
_configured: set[str] = set()


def reset_auth_state() -> None:
    global _limiter, _configured
    _limiter = RateLimiter()
    _configured = set()


def _client_key(request: Request, api_key: Optional[str]) -> str:
    if api_key:
        return f"key:{api_key}"
    client = request.client.host if request.client else "unknown"
    return f"ip:{client}"


async def guard(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> None:
    settings = get_settings()
    path = request.url.path.rstrip("/")

    if settings.require_auth:
        # Health is always public so Docker/Kubernetes probes work without a key.
        public_health = path.endswith("/health")
        if not public_health:
            if not settings.api_keys:
                raise HTTPException(
                    status_code=503,
                    detail="Authentication is enabled but BB_API_KEYS is empty.",
                )
            if not x_api_key or not any(
                hmac.compare_digest(str(x_api_key), str(expected)) for expected in settings.api_keys
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Missing or invalid X-API-Key.",
                    headers={"WWW-Authenticate": "ApiKey"},
                )

    rpm = max(0, int(settings.requests_per_minute or 0))
    if rpm > 0:
        bucket = _client_key(request, x_api_key)
        if bucket not in _configured:
            _limiter.configure(bucket, rate_per_second=rpm / 60.0, burst=float(rpm))
            _configured.add(bucket)
        if not _limiter.try_acquire(bucket):
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded ({rpm}/min).",
                headers={"Retry-After": "60"},
            )
