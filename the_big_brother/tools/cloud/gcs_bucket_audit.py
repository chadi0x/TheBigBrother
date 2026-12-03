"""Native VX.2 plugin: Google Cloud Storage bucket audit.

Checks bucket metadata, public object listing, uniform bucket-level access and
public access prevention. Keyless and read-only.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _bucket(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if text.startswith("gs://"):
        return text[5:].split("/")[0].strip().lower()
    return text.strip("/").split("/")[0].strip().lower()


class GcsBucketAuditTool:
    spec = ToolSpec(
        id="gcs_bucket_audit",
        name="GCS Bucket Audit",
        pack="cloud",
        description=(
            "Audit a Google Cloud Storage bucket for public object listing, "
            "uniform bucket-level access and public access prevention."
        ),
        inputs=[
            InputField(
                name="target",
                label="BUCKET",
                placeholder="my-bucket or gs://my-bucket",
            )
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "gcp", "gcs", "storage", "exposure", "keyless"],
        cache_ttl=600,
        sample="example-bucket",
        sources=["Google Cloud Storage API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        bucket = _bucket(str(params.get("target") or ""))
        if not bucket or not re.match(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$", bucket):
            return ResultEnvelope(
                tool=self.spec.id,
                target=bucket,
                status="error",
                summary="Enter a valid GCS bucket name.",
                risk=make_risk(0),
            )
        metadata_url = f"https://storage.googleapis.com/storage/v1/b/{bucket}"
        objects_url = f"https://storage.googleapis.com/storage/v1/b/{bucket}/o?maxResults=5"
        metadata_response, objects_response = await asyncio.gather(
            asyncio.to_thread(ctx.http.get, metadata_url, timeout=12.0),
            asyncio.to_thread(ctx.http.get, objects_url, timeout=12.0),
        )
        metadata = metadata_response.json if isinstance(metadata_response.json, dict) else {}
        objects = objects_response.json if isinstance(objects_response.json, dict) else {}
        items = objects.get("items") if isinstance(objects.get("items"), list) else []
        public_list = objects_response.status == 200 and bool(items)
        iam = metadata.get("iamConfiguration") if isinstance(metadata.get("iamConfiguration"), dict) else {}
        uniform = bool((iam.get("uniformBucketLevelAccess") or {}).get("enabled")) if isinstance(iam.get("uniformBucketLevelAccess"), dict) else False
        pap = str((iam.get("publicAccessPrevention") or "") if isinstance(iam.get("publicAccessPrevention"), str) else iam.get("publicAccessPrevention", ""))

        findings: List[Finding] = []
        score = 0
        bucket_exists = metadata_response.status == 200
        if bucket_exists:
            findings.append(
                Finding(
                    severity="info",
                    title="GCS bucket metadata readable",
                    detail=f"Location: {metadata.get('location', 'unknown')}.",
                    confidence=0.8,
                )
            )
        else:
            findings.append(
                Finding(
                    severity="info",
                    title="GCS bucket metadata not accessible",
                    detail=f"Metadata query returned HTTP {metadata_response.status}; the bucket may not exist or may be private.",
                    confidence=0.6,
                )
            )
        if public_list:
            score += 50
            findings.append(
                Finding(
                    severity="critical",
                    title="GCS bucket allows public object listing",
                    detail=f"{len(items)} object(s) returned without authentication.",
                    recommendation="Remove allUsers/allAuthenticatedUsers IAM bindings and enforce public access prevention.",
                    tags=["gcs", "exposure"],
                    confidence=0.95,
                )
            )
        if bucket_exists and not uniform:
            score += 10
            findings.append(
                Finding(
                    severity="medium",
                    title="Uniform bucket-level access is not enabled",
                    detail="Object ACLs may grant access independently of IAM.",
                    recommendation="Enable uniform bucket-level access and review object ACLs.",
                    tags=["gcs", "iam"],
                    confidence=0.8,
                )
            )
        if bucket_exists and pap.lower() != "enforced":
            score += 15
            findings.append(
                Finding(
                    severity="medium",
                    title="Public access prevention is not enforced",
                    detail=f"publicAccessPrevention={pap or 'unset'}.",
                    recommendation="Set publicAccessPrevention to enforced.",
                    tags=["gcs", "iam"],
                    confidence=0.8,
                )
            )
        if not public_list:
            findings.append(
                Finding(
                    severity="info",
                    title="No public GCS object listing detected",
                    detail="The object listing endpoint did not return public items.",
                    confidence=0.6,
                )
            )

        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=bucket,
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"GCS audit for {bucket}: public-list={'yes' if public_list else 'no'}, "
                f"uniform-access={'yes' if uniform else 'no'}, public-access-prevention={pap or 'unset'}."
            ),
            findings=findings,
            data={
                "bucket": bucket,
                "location": metadata.get("location", ""),
                "public_list": public_list,
                "sample_objects": items[:5],
                "uniform_bucket_level_access": uniform,
                "public_access_prevention": pap,
                "metadata_status": metadata_response.status,
                "objects_status": objects_response.status,
            },
            sources=[{"name": "Google Cloud Storage API", "url": metadata_url, "status": "ok" if metadata_response.status == 200 else "degraded"}],
        ).sort_findings()


_TOOL = GcsBucketAuditTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
