"""Native VX.2 plugin: IaC misconfiguration scan.

Local rules for Terraform, Kubernetes, Docker Compose and CloudFormation text.
Covers public storage, open ingress, privileged pods, host namespaces, plaintext
secrets and disabled encryption.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

RULES = (
    (
        "critical",
        35,
        re.compile(r"(acl\s*=\s*[\"']public-read(?:-write)?[\"']|public_read\s*=\s*true|publicly_accessible\s*=\s*true)", re.I),
        "Public storage or database",
        "A resource is explicitly public.",
        "Set the bucket/database to private and front it with an authenticated endpoint.",
        ("iac", "cloud", "exposure"),
    ),
    (
        "high",
        25,
        re.compile(r"(0\.0\.0\.0/0|::/0)"),
        "Open ingress from anywhere",
        "A CIDR of 0.0.0.0/0 or ::/0 allows the whole internet.",
        "Restrict ingress to known networks or a bastion/load balancer.",
        ("iac", "network"),
    ),
    (
        "critical",
        35,
        re.compile(r"privileged\s*[:=]\s*true", re.I),
        "Privileged container",
        "A container runs with privileged: true.",
        "Remove privileged mode and grant only the required capabilities.",
        ("iac", "kubernetes", "privilege"),
    ),
    (
        "high",
        25,
        re.compile(r"(runAsUser\s*[:=]\s*0|runAsNonRoot\s*[:=]\s*false)", re.I),
        "Container may run as root",
        "The workload explicitly allows UID 0.",
        "Set runAsNonRoot: true and a non-zero runAsUser.",
        ("iac", "kubernetes", "privilege"),
    ),
    (
        "high",
        20,
        re.compile(r"(hostNetwork\s*[:=]\s*true|hostPID\s*[:=]\s*true|hostIPC\s*[:=]\s*true)", re.I),
        "Host namespace shared",
        "The pod shares a host namespace.",
        "Remove hostNetwork/hostPID/hostIPC unless strictly required.",
        ("iac", "kubernetes"),
    ),
    (
        "high",
        20,
        re.compile(r"(password|secret|token|api_key)\s*[:=]\s*[\"'][^\"']{8,}[\"']", re.I),
        "Plaintext secret in IaC",
        "A credential-looking value is hard-coded.",
        "Use a secret manager or environment injection; never commit plaintext secrets.",
        ("iac", "secrets"),
    ),
    (
        "medium",
        12,
        re.compile(r"(encrypted\s*[:=]\s*false|encryption\s*[:=]\s*false|storage_encrypted\s*[:=]\s*false)", re.I),
        "Encryption disabled",
        "A storage resource disables encryption.",
        "Enable encryption at rest for the resource.",
        ("iac", "encryption"),
    ),
    (
        "low",
        6,
        re.compile(r"image\s*[:=]\s*[\"']?[^\"'\s]+:latest", re.I),
        "Latest image tag",
        "A workload uses the mutable latest tag.",
        "Pin images to a version or digest.",
        ("iac", "supply-chain"),
    ),
    (
        "medium",
        12,
        re.compile(r"allow_privilege_escalation\s*[:=]\s*true", re.I),
        "Privilege escalation allowed",
        "A workload allows privilege escalation.",
        "Set allowPrivilegeEscalation: false.",
        ("iac", "kubernetes", "privilege"),
    ),
)


class IacScanTool:
    spec = ToolSpec(
        id="iac_scan",
        name="IaC Misconfiguration Scan",
        pack="appsec",
        description=(
            "Local rules for Terraform, Kubernetes, Docker Compose and "
            "CloudFormation: public storage, open ingress, privileged pods, "
            "plaintext secrets and disabled encryption."
        ),
        inputs=[
            InputField(
                name="target",
                label="IaC TEXT",
                placeholder="Paste Terraform / Kubernetes / Compose / CloudFormation…",
                type="textarea",
                hint="Local only; nothing is transmitted.",
            )
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["appsec", "iac", "terraform", "kubernetes", "cloudformation", "local"],
        cache_ttl=0,
        sample="resource \"aws_s3_bucket\" \"x\" { acl = \"public-read\" }",
        sources=["Local rule engine"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        text = str(params.get("target") or "")
        if not text.strip():
            return ResultEnvelope(
                tool=self.spec.id,
                target="",
                status="error",
                summary="Paste some IaC text.",
                risk=make_risk(0),
            )
        findings: List[Finding] = []
        score = 0
        matched: List[Dict[str, Any]] = []
        for severity, weight, pattern, title, detail, recommendation, tags in RULES:
            matches = pattern.findall(text)
            if not matches:
                continue
            score += weight
            matched.append({"rule": title, "matches": len(matches), "severity": severity})
            findings.append(
                Finding(
                    severity=severity,
                    title=title,
                    detail=f"{detail} Matched {len(matches)} occurrence(s).",
                    recommendation=recommendation,
                    tags=list(tags),
                    confidence=0.85,
                )
            )
        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No known IaC misconfigurations detected",
                    detail="The local rule set did not match this input. This is not a full audit.",
                    confidence=0.5,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"iac ({len(text)} chars)",
            risk=make_risk(score, confidence=0.8),
            summary=f"IaC scan: {len(matched)} rule(s) matched, risk {score}/100.",
            findings=findings,
            data={"matched_rules": matched, "characters": len(text)},
            sources=[{"name": "Local rule engine", "status": "ok"}],
        ).sort_findings()


_TOOL = IacScanTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
