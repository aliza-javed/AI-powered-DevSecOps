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
    llm = llm or LLM()
    min_sev = get_settings().ai_fix_min_severity
    todo = [f for f in findings if not f.false_positive and f.effective_severity.at_least(min_sev)]
    done = 0
    system = load_prompt("fix_suggester")
    for f in todo:
        if not llm.enabled:
            break
        parts = [finding_block(f)]
        if (code := code_context(f, source_root)) is not None:
            parts.append(f"<code file=\"{f.location}\">\n{redact(code, 6000)}\n</code>")
        result = llm.structured(system, "Suggest a fix:\n\n" + "\n\n".join(parts), FixOut)
        if result:
            f.fix = FixSuggestion(**result.model_dump())
            done += 1
    log.info("AI suggested fixes for %d of %d findings", done, len(todo))
    return done
