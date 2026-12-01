"""Explain findings in plain language and re-assess severity with site context."""
from __future__ import annotations

import json

from pydantic import BaseModel, ConfigDict

from config.settings import get_settings
from src.ai.llm import LLM, batched, finding_block, redact
from src.ai.prompts import load_prompt
from src.normalizer.schema import AIEnrichment, Finding, Severity
from src.utils.logger import get_logger

log = get_logger("analyzer")


class Analysis(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    summary: str
    risk_explanation: str
    adjusted_severity: Severity
    severity_reason: str


class Analyses(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analyses: list[Analysis]


def _site_context(site_map: dict | None) -> str:
    if not site_map:
        return "<site_context>No crawl data (source-code scan).</site_context>"
    ctx = {
        "page_count": site_map.get("page_count"),
        "forms": site_map.get("forms", [])[:20],
        "api_endpoints": site_map.get("api_endpoints", [])[:40],
        "attack_surface_hotspots": site_map.get("attack_surface_hotspots", [])[:40],
    }
    return f"<site_context>\n{redact(json.dumps(ctx, indent=1), 6000)}\n</site_context>"


def analyze(findings: list[Finding], site_map: dict | None = None, llm: LLM | None = None) -> int:
    """Attach AIEnrichment to each non-false-positive finding. Returns count enriched."""
    llm = llm or LLM()
    settings = get_settings()
    todo = [f for f in findings if not f.false_positive]
    by_id = {f.id: f for f in todo}
    system = load_prompt("analyzer")
    context = _site_context(site_map)   # identical per batch, so it sits first in the prompt
    enriched = 0
    for batch in batched(todo, settings.ai_batch_size):
        if not llm.enabled:
            break
        user = f"{context}\n\nAnalyze these findings:\n\n" + "\n\n".join(finding_block(f) for f in batch)
        result = llm.structured(system, user, Analyses)
        if result is None:
            continue
        for a in result.analyses:
            f = by_id.get(a.id)
            if f:
                f.ai = AIEnrichment(summary=a.summary, risk_explanation=a.risk_explanation,
                                    adjusted_severity=a.adjusted_severity, severity_reason=a.severity_reason)
                enriched += 1
    log.info("AI analyzed %d of %d findings", enriched, len(todo))
    return enriched
