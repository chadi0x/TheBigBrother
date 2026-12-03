"""Native VX.2 plugin: CMS exposure audit.

Detects WordPress, Drupal, Joomla and Magento from page artifacts and probes a
small set of high-signal endpoints (user enumeration, XML-RPC, changelog,
administrator manifest). Read-only.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


def _base(value: str) -> str:
    url = normalize_url(value)
    parsed = urlsplit(url)
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


class CmsAuditTool:
    spec = ToolSpec(
        id="cms_audit",
        name="CMS Audit",
        pack="web",
        description=(
            "Detect WordPress, Drupal, Joomla or Magento and check high-signal "
            "endpoints: user enumeration, XML-RPC, changelog and administrator manifest."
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
        tags=["web", "cms", "wordpress", "drupal", "joomla", "magento", "passive"],
        cache_ttl=600,
        sample="https://example.com",
        sources=["Live page + well-known CMS endpoints"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        base = _base(str(params.get("target") or ""))
        if not base:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Enter a valid URL or domain.",
                risk=make_risk(0),
            )

        paths = {
            "page": "",
            "wp_json": "wp-json/",
            "wp_users": "wp-json/wp/v2/users",
            "xmlrpc": "xmlrpc.php",
            "drupal_changelog": "CHANGELOG.txt",
            "joomla_xml": "administrator/manifests/files/joomla.xml",
            "magento_version": "magento_version",
        }
        responses = await asyncio.gather(
            *[
                asyncio.to_thread(ctx.http.get, urljoin(base + "/", path), timeout=12.0)
                for path in paths.values()
            ]
        )
        by_key = dict(zip(paths.keys(), responses))
        page = by_key["page"]
        html = page.text.lower() if page.status == 200 else ""
        generator = (page.headers.get("x-generator") or "").lower()

        detected: List[Dict[str, Any]] = []
        findings: List[Finding] = []
        users: List[Dict[str, Any]] = []
        score = 0

        wp_json = by_key["wp_json"].json if by_key["wp_json"].status == 200 else None
        wp_users = by_key["wp_users"].json if by_key["wp_users"].status == 200 else None
        is_wordpress = (
            isinstance(wp_json, dict) and any("wp/" in str(ns) for ns in wp_json.get("namespaces", []) or [])
        ) or "wp-content" in html or "wp-includes" in html
        if is_wordpress:
            detected.append({"cms": "WordPress", "evidence": "wp-json / wp-content"})
            score += 5
            findings.append(
                Finding(
                    severity="info",
                    title="WordPress detected",
                    detail="The site exposes WordPress artifacts.",
                    recommendation="Keep WordPress core, themes and plugins patched.",
                    tags=["cms", "wordpress"],
                    confidence=0.9,
                )
            )
            if isinstance(wp_users, list) and wp_users:
                users = [
                    {"id": item.get("id"), "name": item.get("name"), "slug": item.get("slug")}
                    for item in wp_users
                    if isinstance(item, dict)
                ]
                if users:
                    score += 15
                    findings.append(
                        Finding(
                            severity="medium",
                            title="WordPress user enumeration",
                            detail="The REST API exposes user records: "
                            + ", ".join(str(user.get("slug") or user.get("name")) for user in users[:8]),
                            recommendation="Restrict /wp-json/wp/v2/users and disable public user enumeration.",
                            tags=["cms", "wordpress", "enumeration"],
                            confidence=0.9,
                        )
                    )

        xmlrpc = by_key["xmlrpc"]
        xmlrpc_enabled = xmlrpc.status == 405 or "xml-rpc server accepts post requests" in xmlrpc.text.lower()
        if xmlrpc_enabled:
            score += 10
            findings.append(
                Finding(
                    severity="medium",
                    title="WordPress XML-RPC enabled",
                    detail="xmlrpc.php responds; it is a common brute-force and pingback abuse vector.",
                    recommendation="Disable XML-RPC if it is not required, or restrict it at the edge.",
                    tags=["cms", "wordpress", "xmlrpc"],
                    confidence=0.8,
                )
            )

        changelog = by_key["drupal_changelog"]
        drupal_version = ""
        if changelog.status == 200 and "drupal" in changelog.text.lower():
            match = re.search(r"Drupal\s+([0-9][^\s,]+)", changelog.text, re.I)
            drupal_version = match.group(1) if match else "unknown"
            detected.append({"cms": "Drupal", "evidence": f"CHANGELOG.txt ({drupal_version})"})
            score += 8
            findings.append(
                Finding(
                    severity="low",
                    title="Drupal CHANGELOG.txt exposed",
                    detail=f"Version information disclosed: {drupal_version}.",
                    recommendation="Block CHANGELOG.txt and other version-disclosure files at the web server.",
                    tags=["cms", "drupal", "disclosure"],
                    confidence=0.85,
                )
            )
        elif "drupal" in generator or "sites/default" in html:
            detected.append({"cms": "Drupal", "evidence": "generator / sites/default"})

        joomla = by_key["joomla_xml"]
        joomla_version = ""
        if joomla.status == 200 and "<extension" in joomla.text.lower():
            match = re.search(r"<version>\s*([^<]+)\s*</version>", joomla.text, re.I)
            joomla_version = match.group(1) if match else "unknown"
            detected.append({"cms": "Joomla", "evidence": f"joomla.xml ({joomla_version})"})
            score += 6
            findings.append(
                Finding(
                    severity="low",
                    title="Joomla administrator manifest exposed",
                    detail=f"Version information disclosed: {joomla_version}.",
                    recommendation="Restrict /administrator and version-disclosure files.",
                    tags=["cms", "joomla", "disclosure"],
                    confidence=0.85,
                )
            )
        elif "com_content" in html:
            detected.append({"cms": "Joomla", "evidence": "com_content"})

        magento = by_key["magento_version"]
        magento_version = ""
        if magento.status == 200 and "magento" in magento.text.lower():
            magento_version = magento.text.strip()[:80]
            detected.append({"cms": "Magento", "evidence": f"magento_version ({magento_version})"})
            score += 6
            findings.append(
                Finding(
                    severity="low",
                    title="Magento version endpoint exposed",
                    detail=f"Version information disclosed: {magento_version}.",
                    recommendation="Block /magento_version at the web server.",
                    tags=["cms", "magento", "disclosure"],
                    confidence=0.85,
                )
            )

        if not detected:
            findings.append(
                Finding(
                    severity="info",
                    title="No CMS fingerprint identified",
                    detail="Page artifacts and probes did not match WordPress, Drupal, Joomla or Magento.",
                    confidence=0.5,
                )
            )

        score = min(100, score)
        summary = (
            f"CMS audit for {base}: "
            + (", ".join(item["cms"] for item in detected) if detected else "no CMS detected")
            + (f"; {len(users)} WordPress user(s) enumerated" if users else "")
            + "."
        )
        return ResultEnvelope(
            tool=self.spec.id,
            target=base,
            risk=make_risk(score, confidence=0.8),
            summary=summary,
            findings=findings,
            data={
                "base": base,
                "detected": detected,
                "wordpress_users": users,
                "xmlrpc_enabled": xmlrpc_enabled,
                "drupal_version": drupal_version,
                "joomla_version": joomla_version,
                "magento_version": magento_version,
            },
            sources=[{"name": "Live page + CMS endpoints", "url": base, "status": "ok"}],
        ).sort_findings()


_TOOL = CmsAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
