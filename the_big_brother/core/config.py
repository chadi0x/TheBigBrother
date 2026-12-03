"""Runtime configuration from environment variables.

All settings are optional; the defaults are safe for a local single-user
install. Production deployments should set ``BB_ENV=production`` and
``BB_REQUIRE_AUTH=true`` with ``BB_API_KEYS``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from typing import List


def _bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _list(name: str, default: List[str] | None = None) -> List[str]:
    raw = os.environ.get(name)
    if not raw:
        return list(default or [])
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    env: str = field(default_factory=lambda: os.environ.get("BB_ENV", "development"))
    database_path: str = field(default_factory=lambda: os.environ.get("BB_DATABASE_PATH", "data/bb.db"))
    require_auth: bool = field(default_factory=lambda: _bool("BB_REQUIRE_AUTH", False))
    api_keys: List[str] = field(default_factory=lambda: _list("BB_API_KEYS"))
    requests_per_minute: int = field(default_factory=lambda: _int("BB_RATE_LIMIT", 120))
    cors_origins: List[str] = field(default_factory=lambda: _list("BB_CORS_ORIGINS", ["*"]))
    allow_active: bool = field(default_factory=lambda: _bool("BB_ALLOW_ACTIVE", False))
    max_scan_seconds: int = field(default_factory=lambda: _int("BB_MAX_SCAN_SECONDS", 180))

    @property
    def is_production(self) -> bool:
        return self.env.strip().lower() in ("production", "prod")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reset_settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()
