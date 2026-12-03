"""VX.2 API router.

Mounted by the legacy FastAPI app at ``/api/v2``. It is intentionally thin:
routers validate HTTP input and delegate to the core registry.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Response

from ..core.bootstrap import bootstrap
from ..core.config import get_settings
from ..core.health import tool_health
from ..core.models import CORE_VERSION
from ..core.registry import normalize_tool_id
from ..core.reporting import render_case
from ..core.scheduler import due_watchlists, run_due
from ..core.sources import get_source, load_sources, source_stats
from ..core.storage import get_store
from ..core.watchlist import run_watchlist
from .auth import guard

router = APIRouter(prefix="/api/v2", tags=["v2"], dependencies=[Depends(guard)])


@router.get("/health")
async def health() -> Dict[str, Any]:
    reg = bootstrap()
    return {
        "status": "ok",
        "product": "The Big Brother",
        "core_version": CORE_VERSION,
        "tools": reg.stats(),
        "runtime": tool_health(),
    }


@router.get("/packs")
async def packs() -> Dict[str, Any]:
    reg = bootstrap()
    return {"packs": reg.packs()}


@router.get("/tools")
async def list_tools(pack: Optional[str] = None, mode: Optional[str] = None) -> Dict[str, Any]:
    reg = bootstrap()
    specs = reg.specs()
    if pack:
        specs = [s for s in specs if s["pack"] == pack]
    if mode:
        specs = [s for s in specs if s["mode"] == mode]
    return {"total": len(specs), "tools": specs, "stats": reg.stats()}


_mcp_server = None


def _get_mcp_server():
    global _mcp_server
    if _mcp_server is None:
        from ..mcp.server import MCPServer

        _mcp_server = MCPServer(allow_active=get_settings().allow_active)
    return _mcp_server


@router.get("/mcp")
async def mcp_info() -> Dict[str, Any]:
    return {
        "transport": "http-jsonrpc",
        "endpoint": "/api/v2/mcp",
        "method": "POST",
        "protocols": ["2025-06-18", "2025-03-26", "2024-11-05"],
        "note": "Send JSON-RPC 2.0 initialize, then tools/list or tools/call.",
    }


@router.post("/mcp")
async def mcp_http(payload: Any = Body(default=None)):  # noqa: B008
    server = _get_mcp_server()
    if isinstance(payload, list):
        responses = []
        for item in payload:
            if isinstance(item, dict):
                response = await server.dispatch(item)
                if response:
                    responses.append(response)
        return responses
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON-RPC payload must be an object")
    response = await server.dispatch(payload)
    if response is None:
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {}}
    return response


@router.post("/watchlists")
async def create_watchlist(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    body = dict(payload or {})
    try:
        return get_store().create_watchlist(
            name=str(body.get("name") or ""),
            target=str(body.get("target") or ""),
            tool=str(body.get("tool") or ""),
            params=body.get("params") or {},
            interval_seconds=int(body.get("interval_seconds") or 86400),
            channels=body.get("channels") or [],
            enabled=bool(body.get("enabled", True)),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/watchlists/due")
async def list_due_watchlists() -> Dict[str, Any]:
    due = due_watchlists(get_store())
    return {"total": len(due), "watchlists": due}


@router.post("/watchlists/run-due")
async def run_due_watchlists() -> Dict[str, Any]:
    results = await run_due(get_store())
    return {"total": len(results), "results": results}


@router.get("/watchlists")
async def list_watchlists() -> Dict[str, Any]:
    watchlists = get_store().list_watchlists()
    return {"total": len(watchlists), "watchlists": watchlists}


@router.get("/watchlists/{watchlist_id}")
async def get_watchlist(watchlist_id: str) -> Dict[str, Any]:
    watchlist = get_store().get_watchlist(watchlist_id)
    if not watchlist:
        raise HTTPException(status_code=404, detail=f"Unknown watchlist: {watchlist_id}")
    return watchlist


@router.patch("/watchlists/{watchlist_id}")
async def update_watchlist(watchlist_id: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    body = dict(payload or {})
    try:
        watchlist = get_store().update_watchlist(watchlist_id, **body)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not watchlist:
        raise HTTPException(status_code=404, detail=f"Unknown watchlist: {watchlist_id}")
    return watchlist


@router.delete("/watchlists/{watchlist_id}")
async def delete_watchlist(watchlist_id: str) -> Dict[str, Any]:
    if not get_store().delete_watchlist(watchlist_id):
        raise HTTPException(status_code=404, detail=f"Unknown watchlist: {watchlist_id}")
    return {"deleted": True, "watchlist_id": watchlist_id}


@router.post("/watchlists/{watchlist_id}/run")
async def run_watchlist_endpoint(watchlist_id: str) -> Dict[str, Any]:
    try:
        return await run_watchlist(get_store(), watchlist_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Unknown watchlist: {watchlist_id}") from exc


@router.get("/watchlists/{watchlist_id}/history")
async def watchlist_history(watchlist_id: str, limit: int = 50) -> Dict[str, Any]:
    store = get_store()
    if not store.get_watchlist(watchlist_id):
        raise HTTPException(status_code=404, detail=f"Unknown watchlist: {watchlist_id}")
    snapshots = store.list_watchlist_snapshots(watchlist_id, limit=limit)
    return {"watchlist_id": watchlist_id, "total": len(snapshots), "snapshots": snapshots}


@router.get("/sources")
async def list_sources() -> Dict[str, Any]:
    return {"stats": source_stats(), "sources": load_sources()}


@router.get("/sources/health")
async def sources_health() -> Dict[str, Any]:
    return {"stats": source_stats(), "runtime": tool_health(), "sources": load_sources()}


@router.get("/sources/{source_id}")
async def get_source_detail(source_id: str) -> Dict[str, Any]:
    source = get_source(source_id)
    if not source:
        raise HTTPException(status_code=404, detail=f"Unknown source: {source_id}")
    return source


@router.get("/tools/{tool_id}")
async def get_tool(tool_id: str) -> Dict[str, Any]:
    reg = bootstrap()
    tool = reg.get(tool_id)
    if not tool:
        raise HTTPException(status_code=404, detail=f"Unknown tool: {tool_id}")
    return tool.spec.to_dict()


@router.post("/tools/{tool_id}/run")
async def run_tool(tool_id: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    reg = bootstrap()
    body = dict(payload or {})
    target = str(
        body.get("target")
        or body.get("query")
        or body.get("value")
        or body.get("input")
        or ""
    )
    authorized = bool(body.pop("authorized", False))
    case_id = body.pop("case_id", None) or body.pop("case", None)
    result = await reg.run(tool_id, target=target, params=body, authorized=authorized)
    payload = result.to_dict()
    if case_id:
        try:
            run = get_store().add_run(str(case_id), result)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        payload["case_id"] = case_id
        payload["run_id"] = run.get("id")
    return payload


@router.post("/cases")
async def create_case(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    body = dict(payload or {})
    name = str(body.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=422, detail="name is required")
    try:
        return get_store().create_case(
            name=name,
            description=str(body.get("description") or ""),
            target=str(body.get("target") or ""),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/cases")
async def list_cases(limit: int = 100) -> Dict[str, Any]:
    cases = get_store().list_cases(limit=limit)
    return {"total": len(cases), "cases": cases}


@router.get("/cases/{case_id}")
async def get_case(case_id: str) -> Dict[str, Any]:
    case = get_store().get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Unknown case: {case_id}")
    case["notes"] = get_store().list_notes(case_id)
    return case


@router.delete("/cases/{case_id}")
async def delete_case(case_id: str) -> Dict[str, Any]:
    if not get_store().delete_case(case_id):
        raise HTTPException(status_code=404, detail=f"Unknown case: {case_id}")
    return {"deleted": True, "case_id": case_id}


@router.get("/cases/{case_id}/runs")
async def list_case_runs(case_id: str, limit: int = 100) -> Dict[str, Any]:
    if not get_store().get_case(case_id):
        raise HTTPException(status_code=404, detail=f"Unknown case: {case_id}")
    runs = get_store().list_runs(case_id, limit=limit)
    return {"case_id": case_id, "total": len(runs), "runs": runs}


@router.get("/cases/{case_id}/report")
async def case_report(case_id: str, format: str = "md") -> Response:
    try:
        content, media_type, filename = render_case(get_store(), case_id, format)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Unknown case: {case_id}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/cases/{case_id}/graph")
async def case_graph(case_id: str) -> Dict[str, Any]:
    if not get_store().get_case(case_id):
        raise HTTPException(status_code=404, detail=f"Unknown case: {case_id}")
    return get_store().get_graph(case_id)


@router.post("/cases/{case_id}/notes")
async def add_case_note(case_id: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if not get_store().get_case(case_id):
        raise HTTPException(status_code=404, detail=f"Unknown case: {case_id}")
    body = str((payload or {}).get("body") or "").strip()
    if not body:
        raise HTTPException(status_code=422, detail="body is required")
    return get_store().add_note(case_id, body)


@router.get("/cases/{case_id}/notes")
async def list_case_notes(case_id: str) -> Dict[str, Any]:
    if not get_store().get_case(case_id):
        raise HTTPException(status_code=404, detail=f"Unknown case: {case_id}")
    notes = get_store().list_notes(case_id)
    return {"case_id": case_id, "total": len(notes), "notes": notes}


@router.get("/tools/{tool_id}/schema")
async def tool_schema(tool_id: str) -> Dict[str, Any]:
    reg = bootstrap()
    tool = reg.get(tool_id)
    if not tool:
        raise HTTPException(status_code=404, detail=f"Unknown tool: {tool_id}")
    from ..mcp.server import _schema_for

    return {"tool": normalize_tool_id(tool_id), "inputSchema": _schema_for(tool.spec)}
