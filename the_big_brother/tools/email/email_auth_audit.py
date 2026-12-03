"""Native VX.2 plugin: email authentication posture.

Checks SPF, DMARC, DKIM selectors, MTA-STS, BIMI, CAA, MX and NS via DNS-over-
HTTPS and turns the result into an explainable score with quick wins.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from ...core.context import ToolContext
from ...core.dns import doh_caa, doh_mx, doh_ns, doh_txt
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "mail",
    "smtp", "s1", "s2", "mandrill", "everlytics", "protonmail", "zoho",
)


def normalize_domain(value: str) -> str:
    text = (value or "").strip().lower()
    if "://" in text:
        text = urlsplit(text).hostname or text
    else:
        text = text.split("/")[0].split("?")[0]
    text = text.strip().strip(".").split(":")[0]
    if text.startswith("www."):
        text = text[4:]
    return text


def is_domain(value: str) -> bool:
    return bool(re.match(r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", value or "", re.I))


def _safe_call(fn, *args) -> Any:
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001
        return exc


def _first(records: List[str], prefix: str) -> Optional[str]:
    for record in records:
        if record.lower().startswith(prefix.lower()):
            return record
    return None


def _parse_mx(records: List[str]) -> List[Dict[str, Any]]:
    parsed = []
    for record in records:
        bits = record.split()
        if len(bits) == 2:
            try:
                parsed.append({"priority": int(bits[0]), "host": bits[1].rstrip(".")})
            except ValueError:
                parsed.append({"priority": 0, "host": bits[1].rstrip(".")})
        elif bits:
            parsed.append({"priority": 0, "host": bits[0].rstrip(".")})
    parsed.sort(key=lambda item: item["priority"])
    return parsed


def _analyse(
    domain: str,
    txt: List[str],
    dmarc_txt: List[str],
    mx: List[str],
    ns: List[str],
    caa: List[str],
    mta_sts: List[str],
    bimi: List[str],
    dkim: Dict[str, str],
) -> Tuple[int, List[Finding], Dict[str, Any], str]:
    findings: List[Finding] = []
    score = 0

    spf = _first(txt, "v=spf1")
    spf_all = ""
    if spf:
        match = re.search(r"([+\-~?]all)\b", spf, re.I)
        spf_all = match.group(1).lower() if match else ""
        if spf_all == "+all":
            score += 35
            findings.append(
                Finding(
                    severity="critical",
                    title="SPF allows every sender",
                    detail="The SPF record ends in +all, which authorises any server to send as this domain.",
                    recommendation="Replace +all with -all and list only authorised senders.",
                    confidence=0.95,
                )
            )
        elif spf_all == "?all":
            score += 15
            findings.append(
                Finding(
                    severity="medium",
                    title="SPF uses neutral ?all",
                    detail="Neutral results give receivers no guidance and weaken spoofing protection.",
                    recommendation="Use -all after validating all legitimate senders.",
                    confidence=0.9,
                )
            )
        elif spf_all == "~all":
            score += 5
            findings.append(
                Finding(
                    severity="low",
                    title="SPF uses soft fail ~all",
                    detail="Soft fail marks unauthorised senders as suspicious but does not reject them.",
                    recommendation="Move to -all once the sender inventory is complete.",
                    confidence=0.8,
                )
            )
    else:
        score += 20
        findings.append(
            Finding(
                severity="high",
                title="No SPF record",
                detail="Without SPF, receivers cannot tell which hosts are authorised to send mail.",
                recommendation="Publish a v=spf1 record listing every legitimate sender and end with -all.",
                confidence=0.95,
            )
        )

    dmarc = _first(dmarc_txt, "v=dmarc1")
    dmarc_policy = ""
    dmarc_pct = None
    dmarc_rua = ""
    if dmarc:
        policy_match = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", dmarc, re.I)
        dmarc_policy = policy_match.group(1).lower() if policy_match else ""
        pct_match = re.search(r"\bpct\s*=\s*(\d{1,3})\b", dmarc, re.I)
        dmarc_pct = int(pct_match.group(1)) if pct_match else 100
        rua_match = re.search(r"\brua\s*=\s*([^;]+)", dmarc, re.I)
        dmarc_rua = rua_match.group(1).strip() if rua_match else ""
        if dmarc_policy in ("", "none"):
            score += 20
            findings.append(
                Finding(
                    severity="high",
                    title="DMARC is not enforcing",
                    detail="DMARC is present but p=none (or missing), so spoofed mail is only monitored.",
                    recommendation="Move to p=quarantine, then p=reject, after reviewing reports.",
                    confidence=0.9,
                )
            )
        elif dmarc_policy == "quarantine":
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="DMARC uses quarantine",
                    detail="Quarantine is a good step; reject is the stronger end state.",
                    recommendation="Move to p=reject when the report data is clean.",
                    confidence=0.8,
                )
            )
        if dmarc_pct is not None and dmarc_pct < 100:
            score += 5
            findings.append(
                Finding(
                    severity="low",
                    title="DMARC applies to only part of the mail stream",
                    detail=f"pct={dmarc_pct} leaves the rest unprotected.",
                    recommendation="Raise pct to 100 once you have confidence in the alignment.",
                    confidence=0.8,
                )
            )
        if not dmarc_rua:
            score += 3
            findings.append(
                Finding(
                    severity="low",
                    title="DMARC has no reporting address",
                    detail="Without rua, you cannot see who is sending as your domain.",
                    recommendation="Add a rua=mailto: aggregate report address.",
                    confidence=0.8,
                )
            )
    else:
        score += 25
        findings.append(
            Finding(
                severity="high",
                title="No DMARC record",
                detail="Without DMARC, receivers have no policy for failed SPF/DKIM alignment.",
                recommendation="Publish _dmarc TXT with v=DMARC1; p=reject; rua=mailto:...",
                confidence=0.95,
            )
        )

    if not dkim:
        score += 10
        findings.append(
            Finding(
                severity="medium",
                title="No DKIM selector found",
                detail="None of the common selectors returned a DKIM key.",
                recommendation="Confirm the active selector with your mail provider and publish the public key.",
                confidence=0.7,
            )
        )

    if not mta_sts:
        score += 5
        findings.append(
            Finding(
                severity="low",
                title="MTA-STS not published",
                detail="SMTP TLS is not pinned for inbound mail.",
                recommendation="Publish _mta-sts TXT and the HTTPS policy file.",
                confidence=0.7,
            )
        )

    if not caa:
        score += 3
        findings.append(
            Finding(
                severity="low",
                title="No CAA record",
                detail="Any public CA may issue certificates for this domain.",
                recommendation="Publish CAA records restricted to your CA(s).",
                confidence=0.7,
            )
        )

    checks = {
        "spf": {"present": bool(spf), "all": spf_all, "record": spf or ""},
        "dmarc": {
            "present": bool(dmarc),
            "policy": dmarc_policy,
            "pct": dmarc_pct,
            "rua": dmarc_rua,
            "record": dmarc or "",
        },
        "dkim": {"found": sorted(dkim.keys()), "selectors": dkim},
        "mta_sts": {"present": bool(mta_sts), "record": mta_sts[0] if mta_sts else ""},
        "bimi": {"present": bool(bimi), "record": bimi[0] if bimi else ""},
        "caa": caa,
        "mx": _parse_mx(mx),
        "ns": [value.rstrip(".") for value in ns],
    }

    score = max(0, min(100, score))
    parts = []
    parts.append(f"SPF {'present' if spf else 'missing'}{f' ({spf_all})' if spf_all else ''}")
    parts.append(f"DMARC {'present' if dmarc else 'missing'}{f' ({dmarc_policy})' if dmarc_policy else ''}")
    parts.append(f"DKIM {len(dkim)} selector(s)")
    parts.append(f"MTA-STS {'present' if mta_sts else 'missing'}")
    parts.append(f"BIMI {'present' if bimi else 'missing'}")
    summary = f"Email authentication for {domain}: " + ", ".join(parts) + "."
    return score, findings, checks, summary


class EmailAuthAuditTool:
    spec = ToolSpec(
        id="email_auth_audit",
        name="Email Authentication Audit",
        pack="email",
        description=(
            "Audit SPF, DMARC, DKIM selectors, MTA-STS, BIMI, CAA, MX and NS via "
            "DNS-over-HTTPS, with an explainable score and quick wins."
        ),
        inputs=[
            InputField(
                name="target",
                label="DOMAIN",
                placeholder="example.com",
                hint="Bare domain; no scheme required.",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["dns", "email-auth", "spf", "dmarc", "dkim", "passive"],
        cache_ttl=600,
        sample="example.com",
        sources=["Cloudflare DoH", "Google DoH"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        domain = normalize_domain(str(params.get("target") or ""))
        if not is_domain(domain):
            return ResultEnvelope(
                tool=self.spec.id,
                target=domain,
                status="error",
                summary="Enter a valid domain, e.g. example.com",
                risk=make_risk(0),
            )

        txt, dmarc_txt, mx, ns, caa, mta_sts, bimi = await asyncio.gather(
            asyncio.to_thread(_safe_call, doh_txt, ctx.http, domain),
            asyncio.to_thread(_safe_call, doh_txt, ctx.http, f"_dmarc.{domain}"),
            asyncio.to_thread(_safe_call, doh_mx, ctx.http, domain),
            asyncio.to_thread(_safe_call, doh_ns, ctx.http, domain),
            asyncio.to_thread(_safe_call, doh_caa, ctx.http, domain),
            asyncio.to_thread(_safe_call, doh_txt, ctx.http, f"_mta-sts.{domain}"),
            asyncio.to_thread(_safe_call, doh_txt, ctx.http, f"default._bimi.{domain}"),
        )

        def _list(value: Any) -> List[str]:
            return value if isinstance(value, list) else []

        dkim_results = await asyncio.gather(
            *[
                asyncio.to_thread(_safe_call, doh_txt, ctx.http, f"{selector}._domainkey.{domain}")
                for selector in DKIM_SELECTORS
            ]
        )
        dkim: Dict[str, str] = {}
        for selector, records in zip(DKIM_SELECTORS, dkim_results):
            for record in _list(records):
                if "v=dkim1" in record.lower() or "p=" in record.lower():
                    dkim[selector] = record
                    break

        score, findings, checks, summary = _analyse(
            domain,
            _list(txt),
            _list(dmarc_txt),
            _list(mx),
            _list(ns),
            _list(caa),
            _list(mta_sts),
            _list(bimi),
            dkim,
        )
        return ResultEnvelope(
            tool=self.spec.id,
            target=domain,
            risk=make_risk(score, confidence=0.85),
            summary=summary,
            findings=findings,
            data=checks,
            sources=["Cloudflare DoH", "Google DoH"],
        ).sort_findings()


_TOOL = EmailAuthAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
