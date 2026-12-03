"""Typed contracts shared by every VX.2 interface (web, CLI, SDK, MCP, API).

These are plain dataclasses rather than Pydantic models on purpose:

* the new core stays importable on a bare Python install;
* the same objects serialise identically across CLI, API and MCP;
* the legacy envelope can be adapted into this shape without a dependency.

Nothing here performs network I/O or imports an optional package.
"""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

CORE_VERSION = "11.0.0a1"

STATUS_SUCCESS = "success"
STATUS_DEGRADED = "degraded"
STATUS_ERROR = "error"

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_WEIGHT = {"critical": 32, "high": 20, "medium": 11, "low": 4, "info": 0}


def now_iso() -> str:
    """UTC timestamp with a trailing ``Z`` so it is unambiguous in JSON."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def short_id(prefix: str = "") -> str:
    value = uuid.uuid4().hex[:12]
    return f"{prefix}_{value}" if prefix else value


def json_safe(value: Any) -> Any:
    """Recursively make a value JSON-serialisable."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    try:
        return str(value)
    except Exception:
        return None


def risk_grade(score: int) -> str:
    """Letter grade used by the VX result surface (A is best)."""
    score = max(0, min(100, int(score or 0)))
    if score >= 85:
        return "F"
    if score >= 70:
        return "E"
    if score >= 55:
        return "D"
    if score >= 35:
        return "C"
    if score >= 18:
        return "B"
    return "A"


def risk_tier(score: int) -> str:
    score = max(0, min(100, int(score or 0)))
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "ELEVATED"
    if score >= 15:
        return "GUARDED"
    return "NOMINAL"


@dataclass
class InputField:
    name: str
    label: str
    placeholder: str = ""
    type: str = "text"  # text | textarea | password | number | file | select | toggle
    required: bool = True
    default: Any = None
    options: List[str] = field(default_factory=list)
    hint: str = ""
    monospace: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ToolSpec:
    id: str
    name: str
    pack: str
    description: str
    inputs: List[InputField] = field(default_factory=list)
    mode: str = "passive"  # passive | active | local
    auth: str = "none"  # none | byok | account
    risk: str = "low"  # low | medium | high (operational risk, not target risk)
    tags: List[str] = field(default_factory=list)
    cache_ttl: int = 300
    rate_limit: Optional[str] = None
    timeout_seconds: float = 60.0
    requires_authorization: bool = False
    sample: str = ""
    sources: List[str] = field(default_factory=list)
    version: str = "1.0.0"
    legacy: bool = False

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["inputs"] = [i.to_dict() if isinstance(i, InputField) else i for i in self.inputs]
        return data

    def first_input(self) -> InputField:
        return self.inputs[0] if self.inputs else InputField("target", "TARGET")


@dataclass
class SourceRef:
    name: str
    url: str = ""
    status: str = "ok"  # ok | degraded | error | skipped
    latency_ms: int = 0
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Evidence:
    id: str = field(default_factory=lambda: short_id("ev"))
    kind: str = "observation"
    source: str = ""
    collected_at: str = field(default_factory=now_iso)
    sha256: str = ""
    summary: str = ""
    raw_ref: Optional[str] = None
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    id: str = field(default_factory=lambda: short_id("fnd"))
    severity: str = "info"
    title: str = ""
    detail: str = ""
    recommendation: str = ""
    confidence: float = 0.0
    evidence_ids: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity if self.severity in SEVERITIES else "info"
        data["confidence"] = round(float(self.confidence or 0.0), 3)
        return data


@dataclass
class IOC:
    type: str = "unknown"
    value: str = ""
    confidence: float = 0.0
    first_seen: Optional[str] = None
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["confidence"] = round(float(self.confidence or 0.0), 3)
        return data


@dataclass
class Entity:
    id: str = field(default_factory=lambda: short_id("ent"))
    type: str = "unknown"
    value: str = ""
    label: str = ""
    confidence: float = 0.0
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["confidence"] = round(float(self.confidence or 0.0), 3)
        return data


@dataclass
class Risk:
    score: int = 0
    tier: str = "NOMINAL"
    grade: str = "A"
    contributors: List[Dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": int(self.score),
            "tier": self.tier,
            "grade": self.grade,
            "contributors": list(self.contributors),
            "confidence": round(float(self.confidence or 0.0), 3),
        }


@dataclass
class ResultEnvelope:
    status: str = STATUS_SUCCESS
    tool: str = ""
    target: str = ""
    generated_at: str = field(default_factory=now_iso)
    elapsed_ms: int = 0
    risk: Risk = field(default_factory=Risk)
    summary: str = ""
    findings: List[Finding] = field(default_factory=list)
    iocs: List[IOC] = field(default_factory=list)
    entities: List[Entity] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    sources: List[SourceRef] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    error: Optional[str] = None
    schema_version: str = "2.0"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "tool": self.tool,
            "target": self.target,
            "generated_at": self.generated_at,
            "elapsed_ms": int(self.elapsed_ms),
            "risk": self.risk.to_dict(),
            # VX.1 compatibility aliases (kept for two minor releases)
            "risk_score": int(self.risk.score),
            "score": int(self.risk.score),
            "risk_tier": self.risk.tier,
            "grade": self.risk.grade,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "iocs": [i.to_dict() for i in self.iocs],
            "entities": [e.to_dict() for e in self.entities],
            "evidence": [e.to_dict() for e in self.evidence],
            "sources": [s.to_dict() if isinstance(s, SourceRef) else s for s in self.sources],
            "data": json_safe(self.data),
            "notes": list(self.notes),
            "error": self.error,
            "schema_version": self.schema_version,
        }

    def sort_findings(self) -> "ResultEnvelope":
        self.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        return self


def make_risk(
    score: int,
    *,
    contributors: Optional[List[Dict[str, Any]]] = None,
    confidence: float = 0.0,
) -> Risk:
    score = max(0, min(100, int(score or 0)))
    return Risk(
        score=score,
        tier=risk_tier(score),
        grade=risk_grade(score),
        contributors=list(contributors or []),
        confidence=confidence,
    )


def error_envelope(tool: str, target: str, message: str, *, elapsed_ms: int = 0) -> ResultEnvelope:
    return ResultEnvelope(
        status=STATUS_ERROR,
        tool=tool,
        target=target,
        elapsed_ms=elapsed_ms,
        risk=Risk(score=0, tier="UNKNOWN", grade="?"),
        summary=message,
        error=message,
    )


def degraded_envelope(
    tool: str,
    target: str,
    message: str,
    *,
    data: Optional[Dict[str, Any]] = None,
    elapsed_ms: int = 0,
) -> ResultEnvelope:
    return ResultEnvelope(
        status=STATUS_DEGRADED,
        tool=tool,
        target=target,
        elapsed_ms=elapsed_ms,
        risk=Risk(score=0, tier="UNKNOWN", grade="?"),
        summary=message,
        data=dict(data or {}),
    )
