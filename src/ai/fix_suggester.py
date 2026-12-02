"""Suggest (never apply) a fix for each serious finding."""
from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from config.settings import get_settings
from src.ai.llm import LLM, finding_block, redact
from src.ai.prompts import load_prompt
from src.normalizer.schema import Finding, FixSuggestion
from src.utils.logger import get_logger

log = get_logger("fix_suggester")
CONTEXT_LINES = 12


class FixOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    explanation: str
    patch: str
    language: str


def code_context(f: Finding, source_root: Path | None) -> str | None:
    """Return numbered lines around a SAST finding, if the file is readable."""
    if f.line is None or not f.location:
        return None
    path = Path(f.location)
    if not path.is_absolute() and source_root is not None:
        path = source_root / path
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    start = max(0, f.line - 1 - CONTEXT_LINES)
    end = min(len(lines), f.line + CONTEXT_LINES)
    return "\n".join(f"{i + 1:>5} | {lines[i]}" for i in range(start, end))


def suggest_fixes(findings: list[Finding], source_root: Path | None = None, llm: LLM | None = None) -> int:
    """One AI call per distinct issue: web findings sharing a rule (e.g. the same missing header
    on 90 URLs) share one fix; code findings each get their own, since the code differs."""
    llm = llm or LLM()
    settings = get_settings()
    todo = [f for f in findings
            if not f.false_positive and f.effective_severity.at_least(settings.ai_fix_min_severity)]
    groups: dict[str, list[Finding]] = {}
    for f in sorted(todo, key=lambda x: -x.effective_severity.rank):
        key = f.id if f.line is not None else f"{f.engine}:{f.rule_id}"
        groups.setdefault(key, []).append(f)

    done = 0
    system = load_prompt("fix_suggester")
    for members in list(groups.values())[: settings.ai_max_fix_suggestions]:
        if not llm.enabled:
            break
        f = members[0]
        parts = [finding_block(f)]
        if (code := code_context(f, source_root)) is not None:
            parts.append(f"<code file=\"{f.location}\">\n{redact(code, 6000)}\n</code>")
        result = llm.structured(system, "Suggest a fix:\n\n" + "\n\n".join(parts), FixOut)
        if result:
            fix = FixSuggestion(**result.model_dump())
            for m in members:
                m.fix = fix
            done += len(members)
    log.info("AI suggested fixes for %d of %d findings (%d distinct issues)", done, len(todo), len(groups))
    return done
