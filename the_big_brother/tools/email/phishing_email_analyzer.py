"""Native VX.2 plugin: phishing email analysis.

Parses a raw email and scores authentication results, header mismatches,
suspicious attachments, urgency language, URL mismatches and reply-to anomalies.
Local only.
"""
from __future__ import annotations

import email
import re
from email import policy
from typing import Any, Dict, List
from urllib.parse import urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
URGENCY = (
    "urgent", "immediately", "within 24 hours", "account suspended", "verify your account",
    "password expires", "final notice", "payment failed", "click here", "confirm your identity",
    "unusual sign-in", "locked", "act now",
)
BRANDS = ("microsoft", "office365", "google", "apple", "paypal", "amazon", "docusign", "dropbox", "adobe")
SUSPICIOUS_EXTS = (".exe", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".scr", ".jar", ".lnk", ".iso", ".img")


def _address(value: str) -> str:
    match = re.search(r"<([^>]+)>", value or "")
    return (match.group(1) if match else value or "").strip().lower()


def _domain(value: str) -> str:
    address = _address(value)
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


class PhishingEmailTool:
    spec = ToolSpec(
        id="phishing_email_analyzer",
        name="Phishing Email Analyzer",
        pack="email",
        description=(
            "Analyze a raw email for auth failures, header mismatches, suspicious "
            "attachments, urgency language and URL deception. Local only."
        ),
        inputs=[
            InputField(
                name="target",
                label="RAW EMAIL",
                placeholder="Paste the full .eml / headers + body…",
                type="textarea",
                hint="Local only; nothing is transmitted.",
            )
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["email", "phishing", "forensics", "local"],
        cache_ttl=0,
        sample="From: Security <security@example.com>\nSubject: Urgent: verify your account",
        sources=["Local email parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "")
        if not raw.strip():
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Paste a raw email.",
                risk=make_risk(0),
            )
        try:
            message = email.message_from_string(raw, policy=policy.default)
        except Exception as exc:
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary=f"Could not parse the email: {type(exc).__name__}: {exc}",
                risk=make_risk(0),
            )

        from_header = str(message.get("From", ""))
        reply_to = str(message.get("Reply-To", ""))
        return_path = str(message.get("Return-Path", ""))
        subject = str(message.get("Subject", ""))
        auth_results = str(message.get("Authentication-Results", ""))
        received = message.get_all("Received") or []
        body = ""
        attachments: List[Dict[str, Any]] = []
        if message.is_multipart():
            for part in message.walk():
                filename = part.get_filename()
                content_type = (part.get_content_type() or "").lower()
                if filename:
                    attachments.append({"filename": filename, "content_type": content_type, "size": len(part.get_payload(decode=True) or b"")})
                elif content_type.startswith("text/"):
                    try:
                        body += "\n" + part.get_content()
                    except Exception:
                        pass
        else:
            try:
                body = message.get_content()
            except Exception:
                body = str(message.get_payload())

        urls = sorted(set(URL_RE.findall(body)))
        link_domains = sorted({(urlsplit(url).hostname or "").lower() for url in urls if urlsplit(url).hostname})
        from_domain = _domain(from_header)
        reply_domain = _domain(reply_to)
        return_domain = _domain(return_path)
        brand_hits = [brand for brand in BRANDS if brand in (subject + " " + body).lower()]
        urgency_hits = [word for word in URGENCY if word in (subject + " " + body).lower()]
        bad_attachments = [item for item in attachments if item["filename"].lower().endswith(SUSPICIOUS_EXTS)]

        auth_lower = auth_results.lower()
        spf_fail = "spf=fail" in auth_lower or "spf=softfail" in auth_lower
        dkim_fail = "dkim=fail" in auth_lower
        dmarc_fail = "dmarc=fail" in auth_lower

        findings: List[Finding] = []
        score = 0
        if spf_fail or dkim_fail or dmarc_fail:
            score += 35
            findings.append(
                Finding(
                    severity="high",
                    title="Email authentication failure",
                    detail=", ".join(name for name, hit in (("SPF", spf_fail), ("DKIM", dkim_fail), ("DMARC", dmarc_fail)) if hit),
                    recommendation="Treat as spoofed unless the sending infrastructure is explained.",
                    tags=["email", "spoofing", "authentication"],
                    confidence=0.9,
                )
            )
        if reply_domain and from_domain and reply_domain != from_domain:
            score += 20
            findings.append(
                Finding(
                    severity="medium",
                    title="Reply-To differs from From",
                    detail=f"From domain {from_domain}; Reply-To domain {reply_domain}.",
                    recommendation="Verify the reply destination out of band.",
                    tags=["email", "header"],
                    confidence=0.8,
                )
            )
        if return_domain and from_domain and return_domain != from_domain:
            score += 12
            findings.append(
                Finding(
                    severity="low",
                    title="Return-Path differs from From",
                    detail=f"From domain {from_domain}; Return-Path domain {return_domain}.",
                    recommendation="Inspect the envelope sender and SPF alignment.",
                    tags=["email", "header"],
                    confidence=0.7,
                )
            )
        if bad_attachments:
            score += 35
            findings.append(
                Finding(
                    severity="high",
                    title="Suspicious attachment",
                    detail=", ".join(item["filename"] for item in bad_attachments[:8]),
                    recommendation="Do not open the attachment; detonate in a sandbox.",
                    tags=["email", "attachment"],
                    confidence=0.9,
                )
            )
        if urgency_hits:
            score += 15
            findings.append(
                Finding(
                    severity="medium",
                    title="Urgency or pressure language",
                    detail=", ".join(urgency_hits[:8]),
                    recommendation="Slow down; verify the request through a separate channel.",
                    tags=["email", "social-engineering"],
                    confidence=0.75,
                )
            )
        if brand_hits and from_domain and not any(brand in from_domain for brand in brand_hits):
            score += 20
            findings.append(
                Finding(
                    severity="medium",
                    title="Brand impersonation signal",
                    detail=f"Body/subject mentions {', '.join(brand_hits[:5])}, but From domain is {from_domain}.",
                    recommendation="Check the sender domain carefully; brand names in the body are not proof of origin.",
                    tags=["email", "brand"],
                    confidence=0.7,
                )
            )
        if len(link_domains) > 3:
            score += 8
            findings.append(
                Finding(
                    severity="low",
                    title="Many distinct link domains",
                    detail=", ".join(link_domains[:10]),
                    recommendation="Review the destinations and block any that are unrelated to the sender.",
                    tags=["email", "links"],
                    confidence=0.7,
                )
            )
        if not received:
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="No Received headers",
                    detail="The message may be a draft, a paste, or stripped of transit metadata.",
                    confidence=0.6,
                )
            )

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No strong phishing indicators",
                    detail="This is not a clean verdict; it only reflects the checks above.",
                    confidence=0.5,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=from_header or subject[:80],
            risk=make_risk(score, confidence=0.8),
            summary=(
                f"Phishing analysis: auth failures={spf_fail or dkim_fail or dmarc_fail}, "
                f"attachments={len(attachments)}, urls={len(urls)}, urgency={len(urgency_hits)}, risk {score}/100."
            ),
            findings=findings,
            data={
                "from": from_header,
                "reply_to": reply_to,
                "return_path": return_path,
                "subject": subject,
                "from_domain": from_domain,
                "reply_domain": reply_domain,
                "return_domain": return_domain,
                "received_hops": len(received),
                "auth_results": auth_results,
                "attachments": attachments,
                "urls": urls[:50],
                "link_domains": link_domains,
                "urgency": urgency_hits,
                "brands": brand_hits,
            },
            sources=[{"name": "Local email parser", "status": "ok"}],
        ).sort_findings()


_TOOL = PhishingEmailTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
