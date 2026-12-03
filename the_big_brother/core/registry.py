"""Tool registry and runner.

A tool is any object with a ``spec: ToolSpec`` attribute and an async
``run(ctx, params) -> ResultEnvelope`` method. Registration is explicit for the
first VX.2 slice; later phases add entry-point and YAML discovery on top of the
same registry.
"""
from __future__ import annotations

import asyncio
import time
import traceback
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable

from .context import ToolContext
from .health import record_tool_run
from .models import (
    STATUS_DEGRADED,
    STATUS_ERROR,
    ResultEnvelope,
    ToolSpec,
    degraded_envelope,
    error_envelope,
)
from .ratelimit import parse_rate


@runtime_checkable
class Tool(Protocol):
    spec: ToolSpec

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        ...


def normalize_tool_id(value: str) -> str:
    key = (value or "").strip().lower().replace("-", "_")
    for prefix in ("vx_", "arsenal_", "v11_", "v10_", "v9_", "v8_", "v7_", "v6_", "v5_", "v4_", "v3_", "v2_", "v1_"):
        if key.startswith(prefix):
            key = key[len(prefix):]
            break
    return key


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: Dict[str, Tool] = {}

    def register(self, tool: Tool, *, replace: bool = False) -> Tool:
        if not isinstance(tool, Tool) or not getattr(tool, "spec", None):
            raise TypeError("tool must expose a ToolSpec on .spec and an async run()")
        key = normalize_tool_id(tool.spec.id)
        if not key:
            raise ValueError("tool id cannot be empty")
        tool.spec.id = key
        if key in self._tools and not replace:
            raise ValueError(f"duplicate tool id: {key}")
        self._tools[key] = tool
        return tool

    def get(self, tool_id: str) -> Optional[Tool]:
        return self._tools.get(normalize_tool_id(tool_id))

    def all(self) -> List[Tool]:
        return sorted(self._tools.values(), key=lambda t: (t.spec.pack, t.spec.name))

    def specs(self) -> List[Dict[str, Any]]:
        return [tool.spec.to_dict() for tool in self.all()]

    def packs(self) -> List[Dict[str, Any]]:
        counts: Dict[str, int] = {}
        for tool in self._tools.values():
            counts[tool.spec.pack] = counts.get(tool.spec.pack, 0) + 1
        return [
            {"id": pack, "name": pack.replace("_", " ").title(), "tools": count}
            for pack, count in sorted(counts.items())
        ]

    def stats(self) -> Dict[str, Any]:
        tools = list(self._tools.values())
        return {
            "total": len(tools),
            "packs": len({t.spec.pack for t in tools}),
            "keyless": sum(1 for t in tools if t.spec.auth == "none"),
            "active": sum(1 for t in tools if t.spec.mode == "active"),
            "local": sum(1 for t in tools if t.spec.mode == "local"),
            "legacy": sum(1 for t in tools if t.spec.legacy),
        }

    async def run(
        self,
        tool_id: str,
        target: str = "",
        params: Optional[Dict[str, Any]] = None,
        *,
        authorized: bool = False,
        context: Optional[ToolContext] = None,
    ) -> ResultEnvelope:
        tool = self.get(tool_id)
        key = normalize_tool_id(tool_id)
        if tool is None:
            return error_envelope(key, target, f"Unknown tool '{tool_id}'.")

        spec = tool.spec
        merged: Dict[str, Any] = dict(params or {})
        if target:
            merged["target"] = target
        if merged.get("authorized"):
            authorized = True
        merged.pop("authorized", None)

        first = spec.first_input()
        value = merged.get(first.name, merged.get("target", ""))
        if first.required and not str(value or "").strip():
            return error_envelope(spec.id, str(value or ""), f"Input required: {first.label}")

        if spec.requires_authorization and not authorized:
            return error_envelope(
                spec.id,
                str(value or ""),
                "Authorization confirmation required. Re-run with authorized=true only when you have permission.",
            )

        ctx = context or ToolContext()
        ctx.authorized = authorized

        if spec.rate_limit:
            rate, burst = parse_rate(spec.rate_limit)
            if rate > 0:
                ctx.limits.configure(spec.id, rate, burst)
                if not ctx.limits.try_acquire(spec.id):
                    return degraded_envelope(
                        spec.id,
                        str(value or ""),
                        f"Rate limit exceeded for {spec.id} ({spec.rate_limit}).",
                    )

        started = time.perf_counter()
        try:
            result = await asyncio.wait_for(tool.run(ctx, merged), timeout=float(spec.timeout_seconds))
        except PermissionError as exc:
            return error_envelope(spec.id, str(value or ""), str(exc), elapsed_ms=_ms(started))
        except asyncio.TimeoutError:
            return error_envelope(
                spec.id,
                str(value or ""),
                f"Tool timed out after {spec.timeout_seconds:.0f}s.",
                elapsed_ms=_ms(started),
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - tools must never crash the runtime
            ctx.logger.error("tool %s failed: %s\n%s", spec.id, exc, traceback.format_exc())
            return error_envelope(
                spec.id,
                str(value or ""),
                f"{type(exc).__name__}: {exc}",
                elapsed_ms=_ms(started),
            )

        if isinstance(result, dict):
            # Allow simple tools to return the serialised shape.
            result = ResultEnvelope(**{k: v for k, v in result.items() if k in ResultEnvelope.__dataclass_fields__})
        if not isinstance(result, ResultEnvelope):
            return error_envelope(
                spec.id,
                str(value or ""),
                f"Tool returned {type(result).__name__}, expected ResultEnvelope.",
                elapsed_ms=_ms(started),
            )
        result.tool = spec.id
        if not result.target:
            result.target = str(value or "")
        result.elapsed_ms = result.elapsed_ms or _ms(started)
        if result.status not in (STATUS_ERROR, STATUS_DEGRADED):
            result.status = result.status or "success"
        record_tool_run(spec.id, result.status, result.elapsed_ms)
        return result.sort_findings()


def _ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)


registry = ToolRegistry()
