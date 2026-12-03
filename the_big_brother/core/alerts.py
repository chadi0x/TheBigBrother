"""Alert delivery for watchlists and other events.

Webhook-only in this slice (Slack, Discord, Teams and generic automation all
accept an incoming webhook URL). Delivery failures never fail the scan.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from .http import HTTPClient


def _channel_url(channel: Any) -> str:
    if isinstance(channel, str):
        return channel.strip()
    if isinstance(channel, dict):
        return str(channel.get("url") or "").strip()
    return ""


async def send_alerts(
    channels: List[Any],
    payload: Dict[str, Any],
    *,
    http: Optional[HTTPClient] = None,
) -> List[Dict[str, Any]]:
    if not channels:
        return []
    client = http or HTTPClient()
    results: List[Dict[str, Any]] = []
    for channel in channels:
        url = _channel_url(channel)
        if not url:
            continue
        try:
            response = await asyncio.to_thread(
                client.post,
                url,
                json_body=payload,
                timeout=10.0,
            )
            results.append(
                {
                    "channel": url,
                    "ok": response.ok,
                    "status": response.status,
                    "error": response.error,
                }
            )
        except Exception as exc:  # noqa: BLE001 - alerts are best effort
            results.append(
                {
                    "channel": url,
                    "ok": False,
                    "status": 0,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    return results
