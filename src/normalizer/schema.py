"""Common finding format. Every engine converts its native output into `Finding`."""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: Any) -> Severity:
        """Map engine-specific severity labels onto our scale."""
        if isinstance(value, Severity):
            return value
        key = str(value).strip().lower()
        return _ALIASES.get(key, cls.INFO)

    def at_least(self, other: Severity | str) -> bool:
        return self.rank >= Severity.parse(other).rank


_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
_ALIASES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH, "error": Severity.HIGH, "3": Severity.HIGH,
    "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM, "warning": Severity.MEDIUM, "2": Severity.MEDIUM,
    "low": Severity.LOW, "1": Severity.LOW,
    "info": Severity.INFO, "informational": Severity.INFO, "note": Severity.INFO,
    "unknown": Severity.INFO, "0": Severity.INFO,
}


class FixSuggestion(BaseModel):
    explanation: str
    patch: str
    language: str


class AIEnrichment(BaseModel):
    summary: str
    risk_explanation: str
    adjusted_severity: Severity
    severity_reason: str


class Finding(BaseModel):
    engine: str
    rule_id: str
    title: str
    description: str = ""
    severity: Severity = Severity.INFO
    confidence: str = "medium"
    location: str                     # URL (DAST) or file path (SAST)
    line: int | None = None
    parameter: str | None = None
    evidence: str = ""
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)

    # Filled in by the AI layer
    ai: AIEnrichment | None = None
    fix: FixSuggestion | None = None
    false_positive: bool = False
    false_positive_reason: str | None = None

    raw: dict[str, Any] = Field(default_factory=dict, exclude=True, repr=False)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        key = "|".join([self.engine, self.rule_id, self.location, str(self.line or ""), self.parameter or ""])
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @property
    def effective_severity(self) -> Severity:
        return self.ai.adjusted_severity if self.ai else self.severity


class ScanReport(BaseModel):
    model_config = ConfigDict(use_enum_values=False)

    target: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    engines_run: list[str] = Field(default_factory=list)
    engine_errors: dict[str, str] = Field(default_factory=dict)
    site_map: dict[str, Any] | None = None
    ai_used: bool = False
    findings: list[Finding] = Field(default_factory=list)

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.false_positive]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def stats(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.active_findings:
            counts[f.effective_severity.value] += 1
        counts["false_positives"] = sum(f.false_positive for f in self.findings)
        counts["total"] = len(self.findings)
        return counts

    def exceeds(self, threshold: Severity | str) -> bool:
        return any(f.effective_severity.at_least(threshold) for f in self.active_findings)


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Drop exact duplicates (same fingerprint), keeping the first occurrence."""
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        if f.id not in seen:
            seen.add(f.id)
            out.append(f)
    return out
