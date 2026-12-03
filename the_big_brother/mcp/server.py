"""Minimal, dependency-free MCP server for The Big Brother.

Implements the Model Context Protocol over stdio using JSON-RPC 2.0. Every
registered VX.2 tool is exposed with a JSON Schema generated from its
``ToolSpec``. Works with Claude Desktop/Code, Cursor, Codex, and any MCP client.

Run:
    bb mcp serve
    python -m the_big_brother.mcp.server
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from typing import Any, Dict, List, Optional

from ..core.bootstrap import bootstrap
from ..core.models import CORE_VERSION, ResultEnvelope, ToolSpec
from ..core.registry import registry

LOG = logging.getLogger("the_big_brother.mcp")

SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")
LATEST_PROTOCOL = "2025-06-18"


def _schema_for(spec: ToolSpec) -> Dict[str, Any]:
    properties: Dict[str, Any] = {}
    required: List[str] = []
    for field in spec.inputs:
        prop: Dict[str, Any] = {
            "type": "string",
            "description": field.hint or field.label,
        }
        if field.type == "number":
            prop["type"] = "number"
        elif field.type == "toggle":
            prop["type"] = "boolean"
        if field.options:
            prop["enum"] = list(field.options)
        if field.default is not None:
            prop["default"] = field.default
        properties[field.name] = prop
        if field.required:
            required.append(field.name)
    if spec.requires_authorization:
        properties["authorized"] = {
            "type": "boolean",
            "description": (
                "Set to true only when you have explicit permission to test this "
                "target. Required for active or person-targeting tools."
            ),
            "default": False,
        }
    return {"type": "object", "properties": properties, "required": required}


def _tool_descriptor(spec: ToolSpec) -> Dict[str, Any]:
    tags = ", ".join(spec.tags)
    description = f"{spec.description} [pack: {spec.pack}; mode: {spec.mode}; auth: {spec.auth}]"
    if tags:
        description += f" [tags: {tags}]"
    if spec.requires_authorization:
        description += " [authorization required]"
    return {
        "name": spec.id,
        "description": description,
        "inputSchema": _schema_for(spec),
        "annotations": {
            "readOnlyHint": spec.mode != "active",
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    }


def _jsonrpc_result(request_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _jsonrpc_error(request_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


class MCPServer:
    def __init__(self, *, allow_active: bool = False) -> None:
        self.allow_active = allow_active
        bootstrap()

    async def _call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        tool = registry.get(name)
        if tool is None:
            return {
                "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
                "isError": True,
            }
        if tool.spec.mode == "active" and not self.allow_active:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            f"Tool '{name}' is active. Restart the MCP server with "
                            "--allow-active and pass authorized=true to run it."
                        ),
                    }
                ],
                "isError": True,
            }
        target = str(arguments.get("target") or "")
        authorized = bool(arguments.get("authorized", False))
        result: ResultEnvelope = await registry.run(
            name,
            target=target,
            params=arguments,
            authorized=authorized,
        )
        payload = result.to_dict()
        text = json.dumps(payload, indent=2, ensure_ascii=False)
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": payload,
            "isError": payload.get("status") == "error",
        }

    async def dispatch(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = message.get("method")
        request_id = message.get("id")
        is_notification = "id" not in message or request_id is None
        params = message.get("params") or {}

        try:
            if method == "initialize":
                requested = str(params.get("protocolVersion") or "")
                protocol = requested if requested in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL
                result = {
                    "protocolVersion": protocol,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"listChanged": False},
                        "prompts": {"listChanged": False},
                        "logging": {},
                    },
                    "serverInfo": {
                        "name": "the-big-brother",
                        "title": "The Big Brother VX.2",
                        "version": CORE_VERSION,
                    },
                    "instructions": (
                        "Keyless-first OSINT and attack-surface tools. Prefer passive tools. "
                        "Active and person-targeting tools require authorized=true and explicit permission."
                    ),
                }
                return None if is_notification else _jsonrpc_result(request_id, result)

            if method in ("notifications/initialized", "notifications/cancelled"):
                return None

            if method == "ping":
                return None if is_notification else _jsonrpc_result(request_id, {})

            if method == "tools/list":
                tools = [_tool_descriptor(tool.spec) for tool in registry.all()]
                return None if is_notification else _jsonrpc_result(request_id, {"tools": tools})

            if method == "tools/call":
                name = str(params.get("name") or "")
                arguments = params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    return _jsonrpc_error(request_id, -32602, "arguments must be an object")
                result = await self._call_tool(name, arguments)
                return None if is_notification else _jsonrpc_result(request_id, result)

            if method == "resources/list":
                return None if is_notification else _jsonrpc_result(request_id, {"resources": []})

            if method == "prompts/list":
                return None if is_notification else _jsonrpc_result(request_id, {"prompts": []})

            if method == "logging/setLevel":
                return None if is_notification else _jsonrpc_result(request_id, {})

            if method == "roots/list":
                return None if is_notification else _jsonrpc_result(request_id, {"roots": []})

            if method == "completion/complete":
                return None if is_notification else _jsonrpc_result(
                    request_id,
                    {"completion": {"values": [], "hasMore": False}},
                )

            if is_notification:
                return None
            return _jsonrpc_error(request_id, -32601, f"Method not found: {method}")
        except Exception as exc:  # noqa: BLE001
            LOG.exception("MCP dispatch failed")
            if is_notification:
                return None
            return _jsonrpc_error(request_id, -32603, f"Internal error: {type(exc).__name__}: {exc}")

    def serve_stdio(self) -> int:
        LOG.info("The Big Brother MCP server listening on stdio")
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                response = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
                _write(response)
                continue
            if isinstance(message, list):
                responses = []
                for item in message:
                    if isinstance(item, dict):
                        response = asyncio.run(self.dispatch(item))
                        if response:
                            responses.append(response)
                if responses:
                    _write_batch(responses)
                continue
            if not isinstance(message, dict):
                _write(_jsonrpc_error(None, -32600, "Invalid Request"))
                continue
            response = asyncio.run(self.dispatch(message))
            if response:
                _write(response)
        return 0


def _write(payload: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _write_batch(payload: List[Dict[str, Any]]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="The Big Brother MCP server")
    parser.add_argument("--allow-active", action="store_true", help="Allow active tools when authorized=true")
    parser.add_argument("--verbose", action="store_true", help="Log to stderr")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    server = MCPServer(allow_active=args.allow_active)
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
