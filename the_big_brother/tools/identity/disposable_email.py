"""Native VX.2 plugin: disposable, role and alias email detection.

Local heuristics for triage: is the address a throwaway provider, a role
mailbox, or a plus/alias tag? No network calls, no mailbox probing.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

DISPOSABLE_DOMAINS = {
    "10minutemail.com", "10minutemail.net", "20minutemail.com", "33mail.com",
    "anonbox.net", "antispam.de", "boun.cr", "burnermail.io", "byom.de",
    "dispostable.com", "dropmail.me", "emailondeck.com", "fakeinbox.com",
    "fakemail.net", "getairmail.com", "getnada.com", "guerrillamail.biz",
    "guerrillamail.com", "guerrillamail.de", "guerrillamail.info",
    "guerrillamail.net", "guerrillamail.org", "harakirimail.com",
    "incognitomail.com", "jetable.org", "mailcatch.com", "maildrop.cc",
    "mailinator.com", "mailinator.net", "mailnesia.com", "mintemail.com",
    "mohmal.com", "mytemp.email", "nada.email", "sharklasers.com",
    "spam4.me", "spamgourmet.com", "temp-mail.io", "temp-mail.org",
    "tempail.com", "tempmail.com", "tempmail.net", "tempmailo.com",
    "throwawaymail.com", "trashmail.com", "trashmail.de", "yopmail.com",
    "yopmail.fr", "yopmail.net", "zetmail.com",
}

ROLE_LOCALPARTS = {
    "admin", "administrator", "abuse", "billing", "contact", "devnull",
    "dns", "ftp", "help", "hostmaster", "info", "inquiries", "it",
    "jobs", "legal", "mail", "marketing", "noreply", "no-reply", "office",
    "postmaster", "press", "privacy", "root", "sales", "security",
    "support", "sysadmin", "team", "webmaster", "www",
}


def analyze_email(value: str) -> Dict[str, Any]:
    text = (value or "").strip().lower()
    if "@" in text:
        local, domain = text.rsplit("@", 1)
    else:
        local, domain = "", text
    domain = domain.strip().strip(".")
    reasons: List[str] = []
    disposable = domain in DISPOSABLE_DOMAINS
    if disposable:
        reasons.append("domain is a known disposable/throwaway provider")
    role = local in ROLE_LOCALPARTS
    if role:
        reasons.append("local part is a role mailbox, not a person")
    plus = "+" in local
    if plus:
        reasons.append("plus/alias tag present")
    subdomain_alias = local.count(".") >= 2 and "noreply" in local
    if subdomain_alias:
        reasons.append("alias-like local part")

    score = 0
    if disposable:
        score += 45
    if role:
        score += 20
    if plus:
        score += 8
    if subdomain_alias:
        score += 5

    return {
        "input": value,
        "local": local,
        "domain": domain,
        "is_disposable": disposable,
        "is_role_account": role,
        "has_plus_tag": plus,
        "reasons": reasons,
        "risk_score": min(100, score),
    }


class DisposableEmailTool:
    spec = ToolSpec(
        id="disposable_email",
        name="Disposable / Role Email Check",
        pack="identity",
        description=(
            "Flag throwaway providers, role mailboxes, plus tags and alias-like "
            "addresses. Local heuristic; no mailbox probing."
        ),
        inputs=[
            InputField(
                name="target",
                label="EMAIL OR DOMAIN",
                placeholder="user@example.com",
                hint="An email address or a bare domain.",
            )
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["local", "email", "triage", "identity"],
        cache_ttl=0,
        sample="test@mailinator.com",
        sources=["Local disposable-domain registry", "Role-mailbox heuristics"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        value = str(params.get("target") or "")
        analysis = analyze_email(value)
        findings = []
        if analysis["is_disposable"]:
            findings.append(
                Finding(
                    severity="medium",
                    title="Disposable email provider",
                    detail=f"{analysis['domain']} is a known throwaway provider.",
                    recommendation="Do not treat the address as a durable identity.",
                    confidence=0.9,
                )
            )
        if analysis["is_role_account"]:
            findings.append(
                Finding(
                    severity="low",
                    title="Role mailbox",
                    detail=f"'{analysis['local']}' is a shared role address, not an individual.",
                    confidence=0.8,
                )
            )
        summary = "No disposable or role signals found."
        if analysis["reasons"]:
            summary = "; ".join(analysis["reasons"]).capitalize() + "."
        return ResultEnvelope(
            tool=self.spec.id,
            target=value,
            risk=make_risk(analysis["risk_score"], confidence=0.7),
            summary=summary,
            findings=findings,
            data=analysis,
        )


_TOOL = DisposableEmailTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
