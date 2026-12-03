"""In-process runtime health counters.

This is deliberately small: it tracks tool runs, failures and latency so the
health endpoint and CLI can show whether the platform is actually working.
Persistent metrics belong in Prometheus/OpenTelemetry later.
"""
from __future__ import annotations

import threading
from typing import Any, Dict

_lock = threading.Lock()
_tools: Dict[str, Dict[str, Any]] = {}


def record_tool_run(tool_id: str, status: str, elapsed_ms: int) -> None:
    with _lock:
        entry = _tools.setdefault(
            tool_id,
            {
                "runs": 0,
                "success": 0,
                "degraded": 0,
                "errors": 0,
                "total_ms": 0,
                "last_status": None,
                "last_elapsed_ms": 0,
            },
        )
        entry["runs"] += 1
        entry["last_status"] = status
        entry["last_elapsed_ms"] = int(elapsed_ms)
        entry["total_ms"] += int(elapsed_ms)
        if status == "error":
            entry["errors"] += 1
        elif status == "degraded":
            entry["degraded"] += 1
        else:
            entry["success"] += 1


def tool_health() -> Dict[str, Any]:
    with _lock:
        tools = {
            tool_id: {
                **entry,
                "avg_ms": int(entry["total_ms"] / entry["runs"]) if entry["runs"] else 0,
                "error_rate": round(entry["errors"] / entry["runs"], 3) if entry["runs"] else 0.0,
            }
            for tool_id, entry in _tools.items()
        }
    total_runs = sum(item["runs"] for item in tools.values())
    total_errors = sum(item["errors"] for item in tools.values())
    return {
        "tools": tools,
        "total_runs": total_runs,
        "total_errors": total_errors,
        "error_rate": round(total_errors / total_runs, 3) if total_runs else 0.0,
    }


def reset_health() -> None:
    with _lock:
        _tools.clear()
