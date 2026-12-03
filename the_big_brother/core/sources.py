"""Source registry loader.

The JSON file at ``resources/sources.json`` documents every upstream provider,
its auth model, rate limit and which tools use it. It is the single place to
review provenance before adding or changing a tool.
"""
from __future__ import annotations

import json
import pathlib
from typing import Any, Dict, List, Optional


def sources_path() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent / "resources" / "sources.json"


def load_source_registry() -> Dict[str, Any]:
    path = sources_path()
    if not path.exists():
        return {"version": "unknown", "sources": []}
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        return {"version": "unknown", "sources": []}
    data.setdefault("sources", [])
    return data


def load_sources() -> List[Dict[str, Any]]:
    return list(load_source_registry().get("sources", []))


def get_source(source_id: str) -> Optional[Dict[str, Any]]:
    for source in load_sources():
        if source.get("id") == source_id:
            return source
    return None


def source_stats() -> Dict[str, Any]:
    sources = load_sources()
    by_auth: Dict[str, int] = {}
    by_mode: Dict[str, int] = {}
    for source in sources:
        auth = str(source.get("auth", "unknown"))
        mode = str(source.get("mode", "unknown"))
        by_auth[auth] = by_auth.get(auth, 0) + 1
        by_mode[mode] = by_mode.get(mode, 0) + 1
    return {
        "total": len(sources),
        "by_auth": by_auth,
        "by_mode": by_mode,
        "keyless": sum(1 for source in sources if source.get("auth") == "none"),
    }
