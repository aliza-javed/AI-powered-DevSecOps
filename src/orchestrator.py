"""End-to-end pipeline: permission -> crawl -> engines -> normalize -> AI -> report."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime

from src.ai.analyzer import analyze
from src.ai.false_positive import ai_filter, rule_based_filter
from src.ai.fix_suggester import suggest_fixes
from src.ai.llm import LLM
from src.engines import ENGINES, EngineContext, EngineError
from src.normalizer.schema import Finding, ScanReport, deduplicate
from src.utils.logger import get_logger
from src.utils.permission_guard import Target, check_permission

log = get_logger("orchestrator")
Progress = Callable[[str, int], None]   # (message, percent)


def _noop(msg: str, pct: int) -> None:
    log.info("[%3d%%] %s", pct, msg)


async def run_scan(target_name: str, engines: list[str] | None = None, use_ai: bool = True,
                   crawl_site: bool = True, progress: Progress = _noop) -> ScanReport:
    target: Target = check_permission(target_name)          # raises PermissionDenied
    report = ScanReport(target=target.name)
    ctx = EngineContext(target=target)

    # 1. Crawl (DAST targets only)
    if target.url and crawl_site:
        progress("Crawling site", 5)
        try:
            from src.scanner.asset_mapper import build_site_map, urls_for_engines
            from src.scanner.crawler import crawl
            result = await crawl(target)
            report.site_map = build_site_map(result)
            ctx.urls = urls_for_engines(result)
        except Exception as exc:   # crawler problems shouldn't kill the scan
            report.engine_errors["crawler"] = str(exc)
            log.warning("Crawler failed, continuing with base URL only: %s", exc)

    # 2. Engines, in parallel
    selected = engines or list(ENGINES)
    runnable = []
    for name in selected:
        cls = ENGINES.get(name)
        if cls is None:
            report.engine_errors[name] = "unknown engine"
            continue
        engine = cls()
        if not engine.applies_to(ctx):
            continue
        if not engine.is_available():
            report.engine_errors[name] = f"{name} is not installed or not reachable"
            continue
        runnable.append(engine)

    progress(f"Running engines: {', '.join(e.name for e in runnable) or 'none'}", 20)
    results = await asyncio.gather(*(e.run(ctx) for e in runnable), return_exceptions=True)
    findings: list[Finding] = []
    for engine, res in zip(runnable, results):
        if isinstance(res, BaseException):
            msg = str(res) if isinstance(res, EngineError) else f"{type(res).__name__}: {res}"
            report.engine_errors[engine.name] = msg
            log.error("Engine %s failed: %s", engine.name, msg)
        else:
            report.engines_run.append(engine.name)
            findings.extend(res)

    # 3. Normalize
    progress("Normalizing results", 60)
    report.findings = deduplicate(findings)
    rule_based_filter(report.findings)

    # 4. AI (each step degrades gracefully)
    if use_ai and report.findings:
        llm = LLM()
        if llm.enabled:
            progress("AI: filtering false positives", 65)
            await asyncio.to_thread(ai_filter, report.findings, llm)
            progress("AI: analyzing findings", 75)
            await asyncio.to_thread(analyze, report.findings, report.site_map, llm)
            progress("AI: suggesting fixes", 88)
            await asyncio.to_thread(suggest_fixes, report.findings, target.resolved_source(), llm)
            report.ai_used = llm.enabled

    report.findings.sort(key=lambda f: (f.false_positive, -f.effective_severity.rank))
    report.finished_at = datetime.now(UTC)
    progress("Done", 100)
    return report
