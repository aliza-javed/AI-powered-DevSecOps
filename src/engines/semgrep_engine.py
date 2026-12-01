"""Semgrep wrapper: SAST on the target's source code."""
from __future__ import annotations

import json

from config.settings import get_settings
from src.engines.base_engine import BaseEngine, EngineContext, EngineError
from src.normalizer.schema import Finding, Severity
from src.utils.logger import get_logger

log = get_logger("semgrep")


class SemgrepEngine(BaseEngine):
    name = "semgrep"
    kind = "sast"

    def __init__(self) -> None:
        self.settings = get_settings()

    def is_available(self) -> bool:
        return self.binary_exists(self.settings.semgrep_bin)

    async def run(self, ctx: EngineContext) -> list[Finding]:
        path = ctx.target.resolved_source()
        if path is None or not path.exists():
            raise EngineError(f"source_path does not exist: {ctx.target.source_path}")
        cmd = [self.settings.semgrep_bin, "scan", "--json", "--quiet", "--metrics=off",
               "--config", self.settings.semgrep_config, str(path)]
        log.info("Running semgrep (%s) on %s", self.settings.semgrep_config, path)
        proc = await self.run_command(cmd)
        # semgrep exits 1 when findings exist; >1 is a real error
        if proc.returncode > 1:
            raise EngineError(f"semgrep failed ({proc.returncode}): {proc.stderr.strip()[:500]}")
        return parse_semgrep_output(proc.stdout)


def parse_semgrep_output(stdout: str) -> list[Finding]:
    try:
        data = json.loads(stdout or "{}")
    except json.JSONDecodeError as exc:
        raise EngineError(f"semgrep returned invalid JSON: {exc}") from exc
    findings: list[Finding] = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe") or []
        owasp = meta.get("owasp") or []
        findings.append(Finding(
            engine="semgrep",
            rule_id=r.get("check_id", "unknown"),
            title=r.get("check_id", "semgrep").rsplit(".", 1)[-1].replace("-", " ").capitalize(),
            description=extra.get("message", ""),
            severity=Severity.parse(meta.get("impact") or extra.get("severity", "info")),
            confidence=str(meta.get("confidence", "medium")).lower(),
            location=r.get("path", ""),
            line=(r.get("start") or {}).get("line"),
            evidence=extra.get("lines", "") if extra.get("lines") != "requires login" else "",
            cwe=[c.split(":")[0].strip() for c in (cwe if isinstance(cwe, list) else [cwe])],
            owasp=owasp if isinstance(owasp, list) else [owasp],
            references=list(meta.get("references") or []),
            raw=r,
        ))
    return findings
