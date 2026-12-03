"""Native VX.2 plugin: likely corporate email patterns.

Given a person's name and a domain, generate the common mailbox formats used
by organisations. Local only; optionally MX-checking can be added later.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _ascii(value: str) -> str:
    normalised = unicodedata.normalize("NFKD", value or "")
    return normalised.encode("ascii", "ignore").decode("ascii")


def _clean_name(value: str) -> List[str]:
    text = _ascii(value).lower()
    text = re.sub(r"[^a-z0-9\s.'-]", " ", text)
    parts = [part.strip(" .'-") for part in re.split(r"\s+", text) if part.strip(" .'-")]
    return parts


def _clean_domain(value: str) -> str:
    domain = _ascii(value).lower().strip()
    domain = re.sub(r"^[a-z][a-z0-9+.-]*://", "", domain)
    domain = domain.split("/")[0].split("?")[0].split(":")[0]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain.strip(".")


def generate_patterns(name: str, domain: str) -> List[Dict[str, str]]:
    parts = _clean_name(name)
    domain = _clean_domain(domain)
    if not parts or not domain:
        return []
    first = parts[0]
    last = parts[-1] if len(parts) > 1 else ""
    middle = parts[1] if len(parts) > 2 else ""
    fi = first[0] if first else ""
    li = last[0] if last else ""

    candidates = [
        ("first.last", f"{first}.{last}"),
        ("firstlast", f"{first}{last}"),
        ("first_last", f"{first}_{last}"),
        ("first-last", f"{first}-{last}"),
        ("flast", f"{fi}{last}"),
        ("firstl", f"{first}{li}"),
        ("f.last", f"{fi}.{last}"),
        ("first.l", f"{first}.{li}"),
        ("first", first),
        ("last", last),
        ("last.first", f"{last}.{first}"),
        ("lastfirst", f"{last}{first}"),
        ("firstmiddlelast", f"{first}{middle}{last}"),
        ("first.middle.last", f"{first}.{middle}.{last}" if middle else ""),
        ("firstmlast", f"{first}{middle[:1]}{last}" if middle else ""),
    ]
    seen = set()
    patterns: List[Dict[str, str]] = []
    for label, local in candidates:
        local = re.sub(r"[^a-z0-9._-]", "", local)
        if not local or local in seen:
            continue
        seen.add(local)
        patterns.append({"label": label, "email": f"{local}@{domain}"})
    return patterns


class EmailPatternTool:
    spec = ToolSpec(
        id="email_pattern_guess",
        name="Email Pattern Generator",
        pack="identity",
        description=(
            "Generate the most common corporate mailbox patterns from a name and "
            "domain (first.last, flast, firstl, etc.). Local only; no SMTP probing."
        ),
        inputs=[
            InputField(name="name", label="FULL NAME", placeholder="John Doe", hint="Person name."),
            InputField(name="domain", label="DOMAIN", placeholder="example.com", hint="Company domain."),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["local", "email", "identity", "patterns"],
        cache_ttl=0,
        sample="John Doe",
        sources=["Local pattern model"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        name = str(params.get("name") or params.get("target") or "")
        domain = str(params.get("domain") or "")
        patterns = generate_patterns(name, domain)
        data = {
            "name": name,
            "domain": _clean_domain(domain),
            "count": len(patterns),
            "patterns": patterns,
        }
        if not patterns:
            return ResultEnvelope(
                tool=self.spec.id,
                target=name,
                summary="Provide a name and a domain to generate patterns.",
                data=data,
            )
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{name} @ {_clean_domain(domain)}",
            risk=make_risk(0),
            summary=f"Generated {len(patterns)} likely mailbox patterns for {name} at {_clean_domain(domain)}.",
            data=data,
            notes=["Validate any candidate through an authorized channel before use."],
        )


_TOOL = EmailPatternTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
