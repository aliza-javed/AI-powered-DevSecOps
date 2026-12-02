"""Nuclei wrapper: known CVEs, misconfigurations, exposed panels."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from config.settings import get_settings
from src.engines.base_engine import BaseEngine, EngineContext, EngineError
from src.normalizer.schema import Finding, Severity
from src.utils.logger import get_logger

log = get_logger("nuclei")

# Template tags that send intrusive payloads; excluded when active scanning is not allowed.
INTRUSIVE_TAGS = "intrusive,dos,fuzz,bruteforce"


class NucleiEngine(BaseEngine):
    name = "nuclei"
    kind = "dast"

    def __init__(self) -> None:
        self.settings = get_settings()

    def is_available(self) -> bool:
        return self.binary_exists(self.settings.nuclei_bin)

    async def run(self, ctx: EngineContext) -> list[Finding]:
        urls = sorted({u for u in (ctx.urls or [ctx.target.url]) if ctx.target.in_scope(u)})
        if not urls:
            return []
        with tempfile.TemporaryDirectory() as tmp:
            url_file = Path(tmp) / "targets.txt"
            url_file.write_text("\n".join(urls), encoding="utf-8")
            cmd = [
                self.settings.nuclei_bin, "-jsonl", "-silent", "-no-color", "-disable-update-check",
                "-severity", self.settings.nuclei_severity,
                # Be gentle with live sites: passive targets get a lower request rate.
                "-rate-limit", str(self.settings.nuclei_rate_limit if ctx.target.allow_active_scan
                                   else min(self.settings.nuclei_rate_limit, 10)),
                "-list", str(url_file),
            ]
            if not ctx.target.allow_active_scan:
                cmd += ["-exclude-tags", INTRUSIVE_TAGS]
            log.info("Running nuclei on %d URL(s)", len(urls))
            proc = await self.run_command(cmd)
        # A scanner that dies must never look like "no findings".
        if "[FTL]" in proc.stderr or (proc.returncode != 0 and not proc.stdout.strip()):
            raise EngineError(f"nuclei failed (exit {proc.returncode}): {proc.stderr.strip()[-500:]}")
        return parse_nuclei_output(proc.stdout)


def parse_nuclei_output(stdout: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {})
        classification = info.get("classification") or {}
        evidence = item.get("extracted-results") or item.get("matcher-name") or ""
        findings.append(Finding(
            engine="nuclei",
            rule_id=item.get("template-id", "unknown"),
            title=info.get("name", item.get("template-id", "Nuclei finding")),
            description=info.get("description", "") or "",
            severity=Severity.parse(info.get("severity", "info")),
            confidence="high",
            location=item.get("matched-at") or item.get("host", ""),
            evidence=json.dumps(evidence) if isinstance(evidence, list) else str(evidence),
            cwe=[c.upper() for c in (classification.get("cwe-id") or [])],
            references=list(info.get("reference") or []),
            raw=item,
        ))
    return findings
