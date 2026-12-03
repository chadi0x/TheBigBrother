"""Native VX.2 plugin: AWS S3 bucket permission audit.

Keyless checks for public object listing, public ACLs, public bucket policies,
website hosting and region. Only reads public endpoints; no credentials.
"""
from __future__ import annotations

import asyncio
import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _bucket(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if text.startswith("s3://"):
        return text[5:].split("/")[0].strip().lower()
    if "://" in text:
        host = urllib.parse.urlsplit(text).hostname or ""
        if ".s3." in host:
            return host.split(".s3.")[0].strip().lower()
        if host.endswith(".amazonaws.com"):
            return host.split(".")[0].strip().lower()
        return host.split(".")[0].strip().lower()
    return text.strip("/").split("/")[0].strip().lower()


def _xml_text(response, tag: str) -> str:
    if response.status != 200 or not response.text:
        return ""
    try:
        root = ET.fromstring(response.text)
    except ET.ParseError:
        return ""
    for element in root.iter():
        if element.tag.endswith(tag):
            return (element.text or "").strip()
    return ""


class S3BucketAuditTool:
    spec = ToolSpec(
        id="s3_bucket_audit",
        name="S3 Bucket Audit",
        pack="cloud",
        description=(
            "Audit an AWS S3 bucket for public listing, public ACLs, public policies, "
            "website hosting and region. Keyless and read-only."
        ),
        inputs=[
            InputField(
                name="target",
                label="BUCKET / URL",
                placeholder="my-bucket or https://my-bucket.s3.amazonaws.com",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "aws", "s3", "exposure", "keyless"],
        cache_ttl=600,
        sample="example-bucket",
        sources=["AWS S3 REST endpoints"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        bucket = _bucket(str(params.get("target") or ""))
        if not bucket or not re.match(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$", bucket):
            return ResultEnvelope(
                tool=self.spec.id,
                target=bucket,
                status="error",
                summary="Enter a valid S3 bucket name.",
                risk=make_risk(0),
            )
        base = f"https://{bucket}.s3.amazonaws.com/"
        probes = {
            "list": base + "?list-type=2",
            "acl": base + "?acl",
            "policy": base + "?policy",
            "website": base + "?website",
            "location": base + "?location",
            "head": base,
        }
        responses = await asyncio.gather(
            *[asyncio.to_thread(ctx.http.get, url, timeout=12.0) for url in probes.values()]
        )
        by_key = dict(zip(probes.keys(), responses))
        findings: List[Finding] = []
        score = 0
        public_list = by_key["list"].status == 200 and "ListBucketResult" in by_key["list"].text
        acl_text = by_key["acl"].text if by_key["acl"].status == 200 else ""
        public_acl = bool(
            acl_text
            and ("AllUsers" in acl_text or "AuthenticatedUsers" in acl_text)
            and ("READ" in acl_text or "WRITE" in acl_text)
        )
        policy = by_key["policy"].json if isinstance(by_key["policy"].json, dict) else None
        public_policy = False
        if policy:
            public_policy = any(
                str(statement.get("Principal", "")) == "*"
                for statement in policy.get("Statement", []) or []
                if isinstance(statement, dict)
            )
        website = by_key["website"].status == 200 and "WebsiteConfiguration" in by_key["website"].text
        region = _xml_text(by_key["location"], "LocationConstraint")
        if not region:
            region = (by_key["head"].headers or {}).get("x-amz-bucket-region", "")

        if public_list:
            score += 50
            findings.append(
                Finding(
                    severity="critical",
                    title="S3 bucket allows public object listing",
                    detail=f"https://{bucket}.s3.amazonaws.com/?list-type=2 returned a ListBucketResult.",
                    recommendation="Enable Block Public Access and restrict the bucket policy.",
                    tags=["s3", "exposure"],
                    confidence=0.95,
                )
            )
        if public_acl:
            score += 40
            
            findings.append(
                Finding(
                    severity="critical",
                    title="S3 bucket ACL grants public access",
                    detail="The ACL references AllUsers/AuthenticatedUsers with READ/WRITE.",
                    recommendation="Remove public grants and enable Block Public Access.",
                    tags=["s3", "acl"],
                    confidence=0.9,
                )
            )
        if public_policy:
            score += 40
            findings.append(
                Finding(
                    severity="critical",
                    title="S3 bucket policy allows everyone",
                    detail="A bucket policy statement uses Principal \"*\".",
                    recommendation="Restrict the principal and actions; enable Block Public Access.",
                    tags=["s3", "policy"],
                    confidence=0.9,
                )
            )
        if website:
            score += 10
            findings.append(
                Finding(
                    severity="low",
                    title="S3 static website hosting enabled",
                    detail="The bucket has a website configuration.",
                    recommendation="Confirm the content is intentionally public and monitored.",
                    tags=["s3", "website"],
                    confidence=0.8,
                    )
            )
        if not any((public_list, public_acl, public_policy)):
            findings.append(
                Finding(
                    severity="info",
                    title="No public S3 access detected",
                    detail="Public listing, ACL and policy probes did not return a public configuration.",
                    confidence=0.6,
                )
            )

        score = min(100, score)
        hits = [
            name
            for name, hit in (
                ("public list", public_list),
                ("public ACL", public_acl),
                ("public policy", public_policy),
                ("website", website),
            )
            if hit
        ]
        return ResultEnvelope(
            tool=self.spec.id,
            target=bucket,
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"S3 audit for {bucket}: "
                + (", ".join(hits) if hits else "no public access detected")
                + f"; region {region or 'unknown'}."
            ),
            findings=findings,
            data={
                "bucket": bucket,
                "region": region,
                "public_list": public_list,
                "public_acl": public_acl,
                "public_policy": public_policy,
                "website": website,
                "probes": {key: response.status for key, response in by_key.items()},
            },
            sources=[{"name": "AWS S3 REST endpoints", "url": base, "status": "ok"}],
        ).sort_findings()


_TOOL = S3BucketAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
