"""Watchlist scheduler.

A dependency-free polling loop for self-hosted deployments. It runs due
watchlists, stores snapshots, computes diffs and sends alerts. The same
``run_due`` function is exposed through the API for external cron.
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .http import HTTPClient
from .storage import CaseStore
from .watchlist import run_watchlist


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def is_due(watchlist: Dict[str, Any], now: Optional[datetime] = None) -> bool:
    if not watchlist.get("enabled"):
        return False
    interval = max(60, int(watchlist.get("interval_seconds") or 86400))
    last = _parse_timestamp(watchlist.get("last_run_at"))
    if last is None:
        return True
    current = now or datetime.now(timezone.utc)
    return (current - last).total_seconds() >= interval


def due_watchlists(store: CaseStore, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    return [watchlist for watchlist in store.list_watchlists() if is_due(watchlist, now=now)]


async def run_due(store: CaseStore, *, http: Optional[HTTPClient] = None) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for watchlist in due_watchlists(store):
        try:
            results.append(await run_watchlist(store, watchlist["id"], http=http))
        except Exception as exc:  # noqa: BLE001 - one bad watchlist must not stop the loop
            results.append(
                {
                    "watchlist": watchlist,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    return results


def daemon(
    store: CaseStore,
    *,
    poll_seconds: int = 60,
    once: bool = False,
) -> List[Dict[str, Any]]:
    """Blocking polling loop. ``once=True`` is useful for cron/CI."""
    last_results: List[Dict[str, Any]] = []
    while True:
        last_results = asyncio.run(run_due(store))
        for result in last_results:
            watchlist = result.get("watchlist", {})
            if "error" in result:
                print(f"[watch] {watchlist.get('name', watchlist.get('id', '?'))}: {result['error']}")
            else:
                diff = result.get("diff", {})
                print(
                    f"[watch] {watchlist.get('name', watchlist.get('id', '?'))}: "
                    f"{diff.get('summary', 'no changes')}"
                )
        if once:
            return last_results
        try:
            time.sleep(max(5, int(poll_seconds)))
        except KeyboardInterrupt:
            return last_results
