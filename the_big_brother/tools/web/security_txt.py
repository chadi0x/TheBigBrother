"""Native VX.2 plugin: security.txt / well-known posture.

Fetches ``/.well-known/security.txt`` (with a ``/security.txt`` fallback),
``robots.txt``, ``sitemap.xml`` and ``/.well-known/change-password`` and grades
the disclosure posture.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def normalize_base(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if not re.match(r"^[a-z][a-z0-9+.-]*://", text, re.I):
        text = "https://" + text
    parsed = urlsplit(text)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}".rstrip("/")


def parse_security_txt(text: str) -> Dict[str, Any]:
    fields: Dict[str, List[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key and value:
            fields.setdefault(key, []).append(value)
    expires = (fields.get("Expires") or [""])[0]
    expired = False
    if expires:
        try:
            expires_dt = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=timezone.utc)
            expired = expires_dt < datetime.now(timezone.utc)
        except ValueError:
            expired = False
    return {
        "fields": fields,
        "contacts": fields.get("Contact", []),
        "expires": expires,
        "expired": expired,
        "canonical": (fields.get("Canonical") or [""])[0],
        "policy": (fields.get("Policy") or [""])[0],
        "preferred_languages": fields.get("Preferred-Languages", []),
        "hiring": fields.get("Hiring", []),
    }


def parse_robots(text: str) -> Dict[str, Any]:
    disallow: List[str] = []
    sitemaps: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.lower().startswith("disallow:"):
            path = line.split(":", 1)[1].strip()
            if path:
                disallow.append(path)
        elif line.lower().startswith("sitemap:"):
            sitemaps.append(line.split(":", 1)[1].strip())
    return {"disallow": disallow, "sitemaps": sitemaps}


class SecurityTxtTool:
    spec = ToolSpec(
        id="security_txt",
        name="security.txt & Well-Known Audit",
        pack="web",
        description=(
            "Check security.txt, robots.txt, sitemap.xml and change-password "
            "well-known files for disclosure and hygiene signals."
        ),
        inputs=[
            InputField(
                name="target",
                label="URL / DOMAIN",
                placeholder="https://example.com",
                hint="Scheme optional; https is assumed.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["web", "security-txt", "robots", "hygiene", "passive"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live HTTP files"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        base = normalize_base(str(params.get("target") or ""))
        if not base:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Enter a valid URL or domain.",
                risk=make_risk(0),
            )

        paths = {
            "security_txt": "/.well-known/security.txt",
            "security_txt_fallback": "/security.txt",
            "robots": "/robots.txt",
            "sitemap": "/sitemap.xml",
            "change_password": "/.well-known/change-password",
        }
        responses = await asyncio.gather(
            *[
                asyncio.to_thread(ctx.http.get, urljoin(base + "/", path.lstrip("/")))
                for path in paths.values()
            ]
        )
        by_key = dict(zip(paths.keys(), responses))

        findings: List[Finding] = []
        score = 0

        security_key = None
        security_response = None
        for key in ("security_txt", "security_txt_fallback"):
            response = by_key[key]
            if response.status == 200 and response.text.strip():
                security_key = key
                security_response = response
                break

        security: Dict[str, Any] = {"found": bool(security_response), "url": "", "fields": {}}
        if security_response:
            parsed = parse_security_txt(security_response.text)
            security.update(parsed)
            security["url"] = security_response.final_url or urljoin(
                base + "/", paths[security_key].lstrip("/")
            )
            if not parsed["contacts"]:
                score += 15
                findings.append(
                    Finding(
                        severity="medium",
                        title="security.txt has no Contact field",
                        detail="Researchers cannot tell where to report a vulnerability.",
                        recommendation="Add at least one Contact: mailto: or https:// entry.",
                        confidence=0.9,
                    )
                )
            if parsed["expired"]:
                score += 20
                findings.append(
                    Finding(
                        severity="medium",
                        title="security.txt is expired",
                        detail=f"Expires is in the past ({parsed['expires']}).",
                        recommendation="Refresh the Expires field and republish the file.",
                        confidence=0.9,
                    )
                )
            elif not parsed["expires"]:
                score += 5
                findings.append(
                    Finding(
                        severity="low",
                        title="security.txt has no Expires field",
                        detail="Consumers cannot tell when the file should be re-checked.",
                        recommendation="Add an Expires field less than a year in the future.",
                        confidence=0.8,
                    )
                )
        else:
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="No security.txt published",
                    detail="The domain does not expose /.well-known/security.txt or /security.txt.",
                    recommendation="Publish a security.txt with Contact, Expires and Policy.",
                    confidence=0.9,
                )
            )

        robots_response = by_key["robots"]
        robots = {"found": False, "disallow": [], "sitemaps": []}
        if robots_response.status == 200 and robots_response.text.strip():
            parsed_robots = parse_robots(robots_response.text)
            robots.update(parsed_robots)
            robots["found"] = True
            sensitive = [
                path
                for path in parsed_robots["disallow"]
                if re.search(r"(admin|backup|config|private|secret|internal|db|sql|git)", path, re.I)
            ]
            if sensitive:
                score += 6
                findings.append(
                    Finding(
                        severity="low",
                        title="robots.txt advertises sensitive paths",
                        detail=(
                            "Disallow entries can point researchers (and attackers) at interesting paths: "
                            + ", ".join(sensitive[:8])
                        ),
                        recommendation="Do not rely on robots.txt for secrecy; remove sensitive path hints.",
                        tags=["robots", "disclosure"],
                        confidence=0.8,
                    )
                )

        sitemap_response = by_key["sitemap"]
        sitemap = {"found": False, "url_count": 0}
        if sitemap_response.status == 200 and sitemap_response.text.strip():
            urls = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap_response.text, re.I)
            sitemap = {"found": True, "url_count": len(urls)}

        change_password = {
            "found": by_key["change_password"].status == 200
            and bool(by_key["change_password"].text.strip())
        }

        score = max(0, min(100, score))
        summary_bits = [
            f"security.txt {'found' if security['found'] else 'missing'}",
            f"robots.txt {'found' if robots['found'] else 'missing'}",
            f"sitemap {'found' if sitemap['found'] else 'missing'}",
        ]
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(score, confidence=0.8),
            summary=f"Well-known posture for {base}: " + ", ".join(summary_bits) + ".",
            findings=findings,
            data={
                "security_txt": security,
                "robots": robots,
                "sitemap": sitemap,
                "change_password": change_password,
            },
            sources=["Live HTTP files"],
        ).sort_findings()


_TOOL = SecurityTxtTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
