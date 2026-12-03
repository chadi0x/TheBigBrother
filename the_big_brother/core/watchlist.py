"""Run a watchlist: execute its tool, diff against the last snapshot, alert."""
from __future__ import annotations

from typing import Any, Dict, Optional

from .alerts import send_alerts
from .bootstrap import bootstrap
from .diff import diff_envelopes
from .http import HTTPClient
from .models import ResultEnvelope
from .registry import registry
from .storage import CaseStore


async def run_watchlist(
    store: CaseStore,
    watchlist_id: str,
    *,
    http: Optional[HTTPClient] = None,
) -> Dict[str, Any]:
    bootstrap()
    watchlist = store.get_watchlist(watchlist_id)
    if not watchlist:
        raise KeyError(watchlist_id)

    params = dict(watchlist.get("params") or {})
    result: ResultEnvelope = await registry.run(
        str(watchlist.get("tool") or ""),
        target=str(watchlist.get("target") or ""),
        params=params,
    )
    previous = store.latest_watchlist_snapshot(watchlist_id)
    diff = diff_envelopes(previous.get("envelope") if previous else None, result.to_dict())
    snapshot = store.add_watchlist_snapshot(watchlist_id, result, diff)

    alerts = []
    should_alert = bool(diff.get("has_changes")) and not diff.get("first_snapshot")
    if should_alert and watchlist.get("channels"):
        payload = {
            "event": "watchlist.change",
            "watchlist": {
                "id": watchlist.get("id"),
                "name": watchlist.get("name"),
                "target": watchlist.get("target"),
                "tool": watchlist.get("tool"),
            },
            "summary": diff.get("summary"),
            "risk_before": diff.get("risk_before"),
            "risk_after": diff.get("risk_after"),
            "added": diff.get("added"),
            "removed": diff.get("removed"),
            "changed_data_keys": diff.get("changed_data_keys"),
        }
        alerts = await send_alerts(watchlist["channels"], payload, http=http)

    return {
        "watchlist": watchlist,
        "run": result.to_dict(),
        "diff": diff,
        "snapshot": snapshot,
        "alerts": alerts,
    }
