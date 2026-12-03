"""VX.2 command-line interface.

Usage:
    bb version
    bb packs
    bb tools list [--pack network] [--mode passive] [--json]
    bb tools show dns_intel
    bb run dns_intel example.com
    bb run exposed_files https://example.com --authorized
    bb mcp serve
    bb serve --host 0.0.0.0 --port 8000

The CLI is deliberately standard-library only (argparse) so it works on a bare
install and in CI without Typer/Rich.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import sys
from typing import Any, Dict, List, Optional

from .. import __version__ as LEGACY_VERSION
from ..core.bootstrap import bootstrap
from ..core.models import CORE_VERSION, ResultEnvelope
from ..core.reporting import render_case
from ..core.sources import load_sources, source_stats
from ..core.storage import get_store
from ..core.watchlist import run_watchlist


def _print(obj: Any, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(obj, indent=2, ensure_ascii=False))
        return
    if isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2, ensure_ascii=False))


def _color(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def _status_color(status: str) -> str:
    return {
        "success": "32",
        "degraded": "33",
        "error": "31",
    }.get(status, "0")


def _severity_color(severity: str) -> str:
    return {
        "critical": "31",
        "high": "31",
        "medium": "33",
        "low": "36",
        "info": "0",
    }.get(severity, "0")


def cmd_version(args: argparse.Namespace) -> int:
    reg = bootstrap()
    stats = reg.stats()
    if args.json:
        _print(
            {
                "product": "The Big Brother",
                "core_version": CORE_VERSION,
                "legacy_version": LEGACY_VERSION,
                "tools": stats,
            },
            as_json=True,
        )
        return 0
    print("The Big Brother VX.2 alpha")
    print(f"  core:    {CORE_VERSION}")
    print(f"  legacy:  {LEGACY_VERSION}")
    print(f"  tools:   {stats['total']} across {stats['packs']} packs")
    print(f"  keyless: {stats['keyless']}")
    return 0


def cmd_packs(args: argparse.Namespace) -> int:
    reg = bootstrap()
    packs = reg.packs()
    if args.json:
        _print(packs, as_json=True)
        return 0
    print(f"{'PACK':<24} {'TOOLS':>5}")
    print("-" * 30)
    for pack in packs:
        print(f"{pack['id']:<24} {pack['tools']:>5}")
    return 0


def cmd_sources(args: argparse.Namespace) -> int:
    from ..core.health import tool_health

    if getattr(args, "action", "list") == "health":
        health = tool_health()
        if args.json:
            _print({"stats": source_stats(), "runtime": health, "sources": load_sources()}, as_json=True)
            return 0
        print(f"runs: {health['total_runs']}   errors: {health['total_errors']}   error rate: {health['error_rate']}")
        if health["tools"]:
            print(f"{'TOOL':<32} {'RUNS':>5} {'ERR':>4} {'AVG ms':>7} LAST")
            print("-" * 70)
            for tool_id, entry in sorted(health["tools"].items()):
                print(
                    f"{tool_id:<32} {entry['runs']:>5} {entry['errors']:>4} "
                    f"{entry['avg_ms']:>7} {entry.get('last_status', '')}"
                )
        else:
            print("No tool runs recorded in this process yet.")
        return 0

    sources = load_sources()
    if args.auth:
        sources = [s for s in sources if s.get("auth") == args.auth]
    if args.mode:
        sources = [s for s in sources if s.get("mode") == args.mode]
    if args.json:
        _print({"stats": source_stats(), "sources": sources}, as_json=True)
        return 0
    print(f"{'ID':<24} {'AUTH':<9} {'MODE':<8} NAME")
    print("-" * 90)
    for source in sources:
        print(
            f"{source.get('id', ''):<24} {source.get('auth', ''):<9} "
            f"{source.get('mode', ''):<8} {source.get('name', '')}"
        )
    print(f"\n{len(sources)} source(s)")
    return 0


def cmd_cases_create(args: argparse.Namespace) -> int:
    store = get_store()
    try:
        case = store.create_case(args.name, description=args.description or "", target=args.target or "")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        _print(case, as_json=True)
    else:
        print(f"created {case['id']}  {case['name']}")
    return 0


def cmd_cases_list(args: argparse.Namespace) -> int:
    store = get_store()
    cases = store.list_cases(limit=args.limit)
    if args.json:
        _print({"total": len(cases), "cases": cases}, as_json=True)
        return 0
    print(f"{'CASE ID':<28} {'RUNS':>4} {'ENT':>4}  NAME")
    print("-" * 80)
    for case in cases:
        print(f"{case['id']:<28} {case['run_count']:>4} {case['entity_count']:>4}  {case['name']}")
    print(f"\n{len(cases)} case(s)")
    return 0


def cmd_cases_show(args: argparse.Namespace) -> int:
    store = get_store()
    case = store.get_case(args.case_id)
    if not case:
        print(f"Unknown case: {args.case_id}", file=sys.stderr)
        return 2
    case["runs"] = store.list_runs(args.case_id)
    case["notes"] = store.list_notes(args.case_id)
    if args.json:
        _print(case, as_json=True)
        return 0
    print(f"{case['name']}  [{case['id']}]")
    if case.get("target"):
        print(f"target: {case['target']}")
    print(f"runs: {case['run_count']}   entities: {case['entity_count']}   findings: {case['finding_count']}")
    if case["runs"]:
        print("\nRUNS")
        for run in case["runs"]:
            print(f"  {run['id']}  {run['tool']:<20} {run['status']:<8} {run['risk_score']:>3}  {run['target']}")
    if case["notes"]:
        print("\nNOTES")
        for note in case["notes"]:
            print(f"  {note['created_at']}  {note['body']}")
    print()
    return 0


def cmd_cases_graph(args: argparse.Namespace) -> int:
    store = get_store()
    graph = store.get_graph(args.case_id)
    if args.json:
        _print(graph, as_json=True)
        return 0
    print(f"case {graph['case_id']}: {graph['node_count']} nodes, {graph['edge_count']} edges")
    for node in graph["nodes"]:
        print(f"  [{node['type']:<12}] {node['label']}")
    if graph["edges"]:
        labels = {node["id"]: node["label"] for node in graph["nodes"]}
        print("\nEDGES")
        for edge in graph["edges"]:
            print(
                f"  {labels.get(edge['source'], edge['source'])} "
                f"--{edge['relation']}--> {labels.get(edge['target'], edge['target'])}"
            )
    return 0


def cmd_watch_create(args: argparse.Namespace) -> int:
    store = get_store()
    try:
        params = _parse_params(args.param)
        watchlist = store.create_watchlist(
            args.name,
            target=args.target,
            tool=args.tool,
            params=params,
            interval_seconds=args.interval,
            channels=args.channel or [],
            enabled=not args.disabled,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        _print(watchlist, as_json=True)
    else:
        print(f"created {watchlist['id']}  {watchlist['name']}  -> {watchlist['tool']} {watchlist['target']}")
    return 0


def cmd_watch_list(args: argparse.Namespace) -> int:
    watchlists = get_store().list_watchlists()
    if args.json:
        _print({"total": len(watchlists), "watchlists": watchlists}, as_json=True)
        return 0
    print(f"{'WATCH ID':<28} {'SNAPS':>5} {'STATE':<8} {'TOOL':<20} NAME")
    print("-" * 100)
    for watchlist in watchlists:
        print(
            f"{watchlist['id']:<28} {watchlist.get('snapshot_count', 0):>5} "
            f"{'on' if watchlist.get('enabled') else 'off':<8} "
            f"{watchlist.get('tool', ''):<20} {watchlist.get('name', '')}"
        )
    print(f"\n{len(watchlists)} watchlist(s)")
    return 0


def cmd_watch_show(args: argparse.Namespace) -> int:
    store = get_store()
    watchlist = store.get_watchlist(args.watchlist_id)
    if not watchlist:
        print(f"Unknown watchlist: {args.watchlist_id}", file=sys.stderr)
        return 2
    watchlist["latest_snapshot"] = store.latest_watchlist_snapshot(args.watchlist_id)
    if args.json:
        _print(watchlist, as_json=True)
        return 0
    print(f"{watchlist['name']}  [{watchlist['id']}]")
    print(f"tool: {watchlist['tool']}   target: {watchlist['target']}")
    print(f"interval: {watchlist['interval_seconds']}s   enabled: {watchlist['enabled']}")
    print(f"snapshots: {watchlist.get('snapshot_count', 0)}   last: {watchlist.get('last_run_at') or 'never'}")
    latest = watchlist.get("latest_snapshot")
    if latest:
        print(f"latest diff: {latest.get('diff', {}).get('summary', '')}")
    return 0


def cmd_watch_run(args: argparse.Namespace) -> int:
    try:
        result = asyncio.run(run_watchlist(get_store(), args.watchlist_id))
    except KeyError:
        print(f"Unknown watchlist: {args.watchlist_id}", file=sys.stderr)
        return 2
    if args.json:
        _print(result, as_json=True)
        return 0
    watchlist = result["watchlist"]
    diff = result["diff"]
    print(f"{watchlist['name']}  [{watchlist['id']}]")
    print(f"status: {result['run']['status']}   risk: {result['run']['risk_score']}/100")
    print(f"diff: {diff.get('summary')}")
    if result["alerts"]:
        print(f"alerts: {len(result['alerts'])} sent")
    return 0


def cmd_watch_history(args: argparse.Namespace) -> int:
    store = get_store()
    if not store.get_watchlist(args.watchlist_id):
        print(f"Unknown watchlist: {args.watchlist_id}", file=sys.stderr)
        return 2
    snapshots = store.list_watchlist_snapshots(args.watchlist_id, limit=args.limit)
    if args.json:
        _print({"watchlist_id": args.watchlist_id, "total": len(snapshots), "snapshots": snapshots}, as_json=True)
        return 0
    print(f"{'SNAPSHOT':<28} {'CREATED':<22} SUMMARY")
    print("-" * 110)
    for snapshot in snapshots:
        print(
            f"{snapshot['id']:<28} {snapshot.get('created_at', ''):<22} "
            f"{snapshot.get('diff', {}).get('summary', '')}"
        )
    print(f"\n{len(snapshots)} snapshot(s)")
    return 0


def cmd_watch_daemon(args: argparse.Namespace) -> int:
    from ..core.scheduler import daemon

    try:
        results = daemon(get_store(), poll_seconds=args.poll, once=args.once)
    except KeyboardInterrupt:
        return 130
    if args.json:
        _print({"total": len(results), "results": results}, as_json=True)
    elif args.once:
        print(f"ran {len(results)} due watchlist(s)")
    return 0


def cmd_watch_delete(args: argparse.Namespace) -> int:
    if not get_store().delete_watchlist(args.watchlist_id):
        print(f"Unknown watchlist: {args.watchlist_id}", file=sys.stderr)
        return 2
    print(f"deleted {args.watchlist_id}")
    return 0


def cmd_cases_report(args: argparse.Namespace) -> int:
    store = get_store()
    try:
        content, _media_type, _filename = render_case(store, args.case_id, args.format)
    except KeyError:
        print(f"Unknown case: {args.case_id}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.output:
        if isinstance(content, bytes):
            with open(args.output, "wb") as handle:
                handle.write(content)
        else:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(content)
        print(f"wrote {args.output}")
    elif isinstance(content, bytes):
        sys.stdout.buffer.write(content)
        sys.stdout.buffer.flush()
    else:
        print(content, end="")
    return 0


def cmd_cases_note(args: argparse.Namespace) -> int:
    store = get_store()
    if not store.get_case(args.case_id):
        print(f"Unknown case: {args.case_id}", file=sys.stderr)
        return 2
    note = store.add_note(args.case_id, args.body)
    if args.json:
        _print(note, as_json=True)
    else:
        print(f"note added to {args.case_id}: {note['id']}")
    return 0


def cmd_tools_list(args: argparse.Namespace) -> int:
    reg = bootstrap()
    specs = reg.specs()
    if args.pack:
        specs = [s for s in specs if s["pack"] == args.pack]
    if args.mode:
        specs = [s for s in specs if s["mode"] == args.mode]
    if args.json:
        _print(specs, as_json=True)
        return 0
    print(f"{'ID':<32} {'PACK':<14} {'MODE':<8} {'AUTH':<6} NAME")
    print("-" * 100)
    for spec in specs:
        print(
            f"{spec['id']:<32} {spec['pack']:<14} {spec['mode']:<8} "
            f"{spec['auth']:<6} {spec['name']}"
        )
    print(f"\n{len(specs)} tool(s)")
    return 0


def cmd_tools_show(args: argparse.Namespace) -> int:
    reg = bootstrap()
    tool = reg.get(args.tool)
    if not tool:
        print(f"Unknown tool: {args.tool}", file=sys.stderr)
        return 2
    spec = tool.spec.to_dict()
    if args.json:
        _print(spec, as_json=True)
        return 0
    print(f"{spec['name']}  [{spec['id']}]")
    print(f"  pack:  {spec['pack']}")
    print(f"  mode:  {spec['mode']}")
    print(f"  auth:  {spec['auth']}")
    print(f"  risk:  {spec['risk']}")
    print(f"  cache: {spec['cache_ttl']}s")
    if spec.get("requires_authorization"):
        print("  authz: authorization required (--authorized)")
    print()
    print(spec["description"])
    print("\nINPUTS")
    for field in spec["inputs"]:
        required = "required" if field.get("required") else "optional"
        print(f"  {field['name']:<16} {field['type']:<10} {required:<9} {field.get('hint', '')}")
    if spec.get("sources"):
        print("\nSOURCES")
        for source in spec["sources"]:
            print(f"  - {source}")
    if spec.get("sample"):
        print(f"\nSAMPLE\n  bb run {spec['id']} {spec['sample']}")
    return 0


def _parse_params(values: Optional[List[str]]) -> Dict[str, Any]:
    params: Dict[str, Any] = {}
    for item in values or []:
        if "=" not in item:
            raise SystemExit(f"Invalid --param '{item}'. Use KEY=VALUE.")
        key, value = item.split("=", 1)
        params[key.strip()] = value
    return params


def cmd_run(args: argparse.Namespace) -> int:
    reg = bootstrap()
    tool = reg.get(args.tool)
    if not tool:
        print(f"Unknown tool: {args.tool}", file=sys.stderr)
        return 2
    params = _parse_params(args.param)
    target = args.target or ""
    if getattr(args, "file", None):
        with open(args.file, "rb") as handle:
            params["target"] = base64.b64encode(handle.read()).decode("ascii")
        params.setdefault("filename", os.path.basename(args.file))
        target = ""
    try:
        result: ResultEnvelope = asyncio.run(
            reg.run(
                args.tool,
                target=target,
                params=params,
                authorized=bool(args.authorized),
            )
        )
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130

    payload = result.to_dict()
    if getattr(args, "case", None):
        try:
            run = get_store().add_run(args.case, result)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        payload["case_id"] = args.case
        payload["run_id"] = run.get("id")
    if args.json:
        _print(payload, as_json=True)
        return 0 if result.status != "error" else 2

    use_color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    status = _color(result.status.upper(), _status_color(result.status), use_color)
    print()
    print(f"{_color(result.tool, '1', use_color)}  ->  {result.target}")
    print(f"status: {status}   risk: {result.risk.score}/100   grade: {result.risk.grade}   {result.elapsed_ms}ms")
    if result.summary:
        print(f"\n{result.summary}")
    if result.findings:
        print("\nFINDINGS")
        for finding in result.findings[:12]:
            sev = _color(finding.severity.upper(), _severity_color(finding.severity), use_color)
            print(f"  [{sev}] {finding.title}")
            if finding.detail:
                print(f"        {finding.detail[:240]}")
            if finding.recommendation:
                print(f"        fix: {finding.recommendation[:200]}")
    if result.sources:
        print("\nSOURCES")
        for source in result.sources:
            print(f"  - {source.name} ({source.status})")
    if result.error:
        print(f"\nERROR: {result.error}", file=sys.stderr)
    if result.data:
        keys = ", ".join(list(result.data.keys())[:12])
        print(f"\nDATA KEYS: {keys}")
    if payload.get("case_id"):
        print(f"\nCASE: {payload['case_id']}   RUN: {payload.get('run_id', '')}")
    print()
    return 0 if result.status != "error" else 2


def cmd_mcp(args: argparse.Namespace) -> int:
    from ..mcp.server import main as mcp_main

    argv: List[str] = []
    if args.allow_active:
        argv.append("--allow-active")
    if args.verbose:
        argv.append("--verbose")
    return mcp_main(argv)


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("uvicorn is not installed. Install the server extras: pip install '.[server]'", file=sys.stderr)
        return 2
    uvicorn.run(
        "the_big_brother.gui.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bb",
        description="The Big Brother VX.2 — keyless OSINT from your terminal.",
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    sub = parser.add_subparsers(dest="command")

    version = sub.add_parser("version", help="Show versions and registry stats")
    version.add_argument("--json", action="store_true")
    version.set_defaults(func=cmd_version)

    packs = sub.add_parser("packs", help="List tool packs")
    packs.add_argument("--json", action="store_true")
    packs.set_defaults(func=cmd_packs)

    sources = sub.add_parser("sources", help="List upstream data sources or runtime health")
    sources.add_argument("action", nargs="?", choices=["list", "health"], default="list")
    sources.add_argument("--auth", choices=["none", "optional", "byok", "account"])
    sources.add_argument("--mode", choices=["passive", "active", "local"])
    sources.add_argument("--json", action="store_true")
    sources.set_defaults(func=cmd_sources)

    watch = sub.add_parser("watch", help="Manage monitoring watchlists")
    watch_sub = watch.add_subparsers(dest="watch_command")
    watch_create = watch_sub.add_parser("create", help="Create a watchlist")
    watch_create.add_argument("name")
    watch_create.add_argument("--tool", required=True)
    watch_create.add_argument("--target", required=True)
    watch_create.add_argument("--param", action="append", default=[])
    watch_create.add_argument("--interval", type=int, default=86400, help="Seconds between runs")
    watch_create.add_argument("--channel", action="append", default=[], help="Webhook URL (repeatable)")
    watch_create.add_argument("--disabled", action="store_true")
    watch_create.add_argument("--json", action="store_true")
    watch_create.set_defaults(func=cmd_watch_create)
    watch_list = watch_sub.add_parser("list", help="List watchlists")
    watch_list.add_argument("--json", action="store_true")
    watch_list.set_defaults(func=cmd_watch_list)
    watch_show = watch_sub.add_parser("show", help="Show one watchlist")
    watch_show.add_argument("watchlist_id")
    watch_show.add_argument("--json", action="store_true")
    watch_show.set_defaults(func=cmd_watch_show)
    watch_run = watch_sub.add_parser("run", help="Run a watchlist now")
    watch_run.add_argument("watchlist_id")
    watch_run.add_argument("--json", action="store_true")
    watch_run.set_defaults(func=cmd_watch_run)
    watch_history = watch_sub.add_parser("history", help="Show snapshots and diffs")
    watch_history.add_argument("watchlist_id")
    watch_history.add_argument("--limit", type=int, default=50)
    watch_history.add_argument("--json", action="store_true")
    watch_history.set_defaults(func=cmd_watch_history)
    watch_delete = watch_sub.add_parser("delete", help="Delete a watchlist")
    watch_delete.add_argument("watchlist_id")
    watch_delete.set_defaults(func=cmd_watch_delete)
    watch_daemon = watch_sub.add_parser("daemon", help="Poll and run due watchlists")
    watch_daemon.add_argument("--poll", type=int, default=60, help="Seconds between checks")
    watch_daemon.add_argument("--once", action="store_true", help="Run due watchlists once and exit")
    watch_daemon.add_argument("--json", action="store_true")
    watch_daemon.set_defaults(func=cmd_watch_daemon)

    tools = sub.add_parser("tools", help="Browse tools")
    tools_sub = tools.add_subparsers(dest="tools_command")
    tools_list = tools_sub.add_parser("list", help="List tools")
    tools_list.add_argument("--pack")
    tools_list.add_argument("--mode", choices=["passive", "active", "local"])
    tools_list.add_argument("--json", action="store_true")
    tools_list.set_defaults(func=cmd_tools_list)
    tools_show = tools_sub.add_parser("show", help="Show one tool")
    tools_show.add_argument("tool")
    tools_show.add_argument("--json", action="store_true")
    tools_show.set_defaults(func=cmd_tools_show)

    run = sub.add_parser("run", help="Run one tool")
    run.add_argument("tool")
    run.add_argument("target", nargs="?")
    run.add_argument("--file", help="Read a file as base64 and pass it as the tool target")
    run.add_argument("--param", action="append", default=[], help="Extra KEY=VALUE parameter")
    run.add_argument("--authorized", action="store_true", help="Confirm authorization for active tools")
    run.add_argument("--case", help="Persist this run into a case")
    run.add_argument("--json", action="store_true")
    run.set_defaults(func=cmd_run)

    cases = sub.add_parser("cases", help="Manage investigation cases")
    cases_sub = cases.add_subparsers(dest="cases_command")
    cases_create = cases_sub.add_parser("create", help="Create a case")
    cases_create.add_argument("name")
    cases_create.add_argument("--target", default="")
    cases_create.add_argument("--description", default="")
    cases_create.add_argument("--json", action="store_true")
    cases_create.set_defaults(func=cmd_cases_create)
    cases_list = cases_sub.add_parser("list", help="List cases")
    cases_list.add_argument("--limit", type=int, default=100)
    cases_list.add_argument("--json", action="store_true")
    cases_list.set_defaults(func=cmd_cases_list)
    cases_show = cases_sub.add_parser("show", help="Show a case")
    cases_show.add_argument("case_id")
    cases_show.add_argument("--json", action="store_true")
    cases_show.set_defaults(func=cmd_cases_show)
    cases_graph = cases_sub.add_parser("graph", help="Show the evidence graph")
    cases_graph.add_argument("case_id")
    cases_graph.add_argument("--json", action="store_true")
    cases_graph.set_defaults(func=cmd_cases_graph)
    cases_note = cases_sub.add_parser("note", help="Add a note")
    cases_note.add_argument("case_id")
    cases_note.add_argument("body")
    cases_note.add_argument("--json", action="store_true")
    cases_note.set_defaults(func=cmd_cases_note)
    cases_report = cases_sub.add_parser("report", help="Render a case report")
    cases_report.add_argument("case_id")
    cases_report.add_argument(
        "--format",
        choices=["md", "markdown", "html", "json", "csv", "stix", "misp", "pdf"],
        default="md",
    )
    cases_report.add_argument("--output", "-o")
    cases_report.set_defaults(func=cmd_cases_report)

    mcp = sub.add_parser("mcp", help="MCP server commands")
    mcp_sub = mcp.add_subparsers(dest="mcp_command")
    mcp_serve = mcp_sub.add_parser("serve", help="Serve MCP over stdio")
    mcp_serve.add_argument("--allow-active", action="store_true")
    mcp_serve.add_argument("--verbose", action="store_true")
    mcp_serve.set_defaults(func=cmd_mcp)

    serve = sub.add_parser("serve", help="Run the web console (FastAPI)")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true")
    serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    func = getattr(args, "func", None)
    if not func:
        parser.print_help()
        return 0
    return int(func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
