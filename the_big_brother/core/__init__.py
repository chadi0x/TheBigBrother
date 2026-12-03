"""VX.2 core runtime.

This package is intentionally dependency-free (standard library only) so the
new engine platform can be tested and used without FastAPI, Pydantic, or any
optional OSINT package installed.

The existing VX.1 engines are adapted into this runtime without being
rewritten; new tools can implement the :class:`Tool` protocol directly.
"""

from .models import (  # noqa: F401
    CORE_VERSION,
    IOC,
    Entity,
    Evidence,
    Finding,
    InputField,
    ResultEnvelope,
    Risk,
    SourceRef,
    ToolSpec,
    degraded_envelope,
    error_envelope,
    make_risk,
    risk_grade,
    risk_tier,
)
from .registry import ToolRegistry, registry  # noqa: F401

__all__ = [
    "CORE_VERSION",
    "Entity",
    "Evidence",
    "Finding",
    "InputField",
    "IOC",
    "ResultEnvelope",
    "Risk",
    "SourceRef",
    "ToolSpec",
    "degraded_envelope",
    "error_envelope",
    "make_risk",
    "risk_grade",
    "risk_tier",
    "ToolRegistry",
    "registry",
]
