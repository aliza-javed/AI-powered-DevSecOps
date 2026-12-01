"""Reduce noise: cheap rules first, then Claude triage. Findings are flagged, never deleted."""
from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field

from config.settings import get_settings
from src.ai.llm import LLM, batched, finding_block
from src.ai.prompts import load_prompt
from src.normalizer.schema import Finding, Severity
from src.utils.logger import get_logger

log = get_logger("false_positive")

TEST_PATH = re.compile(r"(^|[\\/])(tests?|__tests__|spec|fixtures?|examples?|node_modules|vendor)([\\/]|$)", re.I)


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    is_false_positive: bool
    confidence: float = Field(ge=0, le=1)
    reason: str


class Verdicts(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdicts: list[Verdict]


def rule_based_filter(findings: list[Finding]) -> None:
    """Deterministic, explainable filters applied before any AI call."""
    for f in findings:
        if f.false_positive:
            continue
        if f.engine == "semgrep" and TEST_PATH.search(f.location) and f.severity.rank <= Severity.MEDIUM.rank:
            f.false_positive = True
            f.false_positive_reason = "Rule: medium/low SAST finding in test, example or vendored code"
        elif f.engine == "zap" and f.confidence == "low" and f.severity == Severity.INFO:
            f.false_positive = True
            f.false_positive_reason = "Rule: informational ZAP alert with low confidence"


def ai_filter(findings: list[Finding], llm: LLM | None = None) -> int:
    """Ask Claude to triage remaining findings. Returns how many were flagged."""
    llm = llm or LLM()
    settings = get_settings()
    candidates = [f for f in findings if not f.false_positive]
    by_id = {f.id: f for f in candidates}
    flagged = 0
    system = load_prompt("false_positive")
    for batch in batched(candidates, settings.ai_batch_size):
        if not llm.enabled:
            break
        user = "Triage these findings:\n\n" + "\n\n".join(finding_block(f) for f in batch)
        result = llm.structured(system, user, Verdicts)
        if result is None:
            continue
        for v in result.verdicts:
            f = by_id.get(v.id)
            if f and v.is_false_positive and v.confidence >= settings.ai_fp_confidence_threshold:
                f.false_positive = True
                f.false_positive_reason = f"AI ({v.confidence:.0%}): {v.reason}"
                flagged += 1
    log.info("AI triage flagged %d of %d findings as likely false positives", flagged, len(candidates))
    return flagged
