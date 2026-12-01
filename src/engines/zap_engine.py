"""OWASP ZAP wrapper (DAST) using ZAP's JSON API. ZAP runs as a daemon (see docker-compose)."""
from __future__ import annotations

import asyncio
import time

import httpx

from config.settings import get_settings
from src.engines.base_engine import BaseEngine, EngineContext, EngineError
from src.normalizer.schema import Finding, Severity
from src.utils.logger import get_logger

log = get_logger("zap")

_CONFIDENCE = {"0": "false-positive", "1": "low", "2": "medium", "3": "high", "4": "confirmed"}


class ZapEngine(BaseEngine):
    name = "zap"
    kind = "dast"

    def __init__(self) -> None:
        self.settings = get_settings()
        self.base = self.settings.zap_url.rstrip("/")

    def _params(self, **kw: str) -> dict[str, str]:
        if self.settings.zap_api_key:
            kw["apikey"] = self.settings.zap_api_key
        return kw

    def is_available(self) -> bool:
        try:
            r = httpx.get(f"{self.base}/JSON/core/view/version/", params=self._params(), timeout=5)
            return r.status_code == 200
        except httpx.HTTPError:
            return False

    async def _get(self, client: httpx.AsyncClient, path: str, **params: str) -> dict:
        r = await client.get(f"{self.base}{path}", params=self._params(**params))
        if r.status_code != 200:
            raise EngineError(f"ZAP {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    async def _wait(self, client: httpx.AsyncClient, status_path: str, scan_id: str, label: str) -> None:
        deadline = time.monotonic() + self.settings.zap_max_minutes * 60
        while time.monotonic() < deadline:
            status = int((await self._get(client, status_path, scanId=scan_id)).get("status", 0))
            log.info("ZAP %s progress: %d%%", label, status)
            if status >= 100:
                return
            await asyncio.sleep(self.settings.zap_poll_seconds)
        raise EngineError(f"ZAP {label} did not finish in {self.settings.zap_max_minutes} min")

    async def run(self, ctx: EngineContext) -> list[Finding]:
        target_url = ctx.target.url
        async with httpx.AsyncClient(timeout=60) as client:
            # Seed ZAP with crawler-discovered URLs so it knows about JS-rendered pages.
            for url in ctx.urls:
                if ctx.target.in_scope(url):
                    await self._get(client, "/JSON/core/action/accessUrl/", url=url, followRedirects="false")

            spider = await self._get(client, "/JSON/spider/action/scan/", url=target_url, subtreeOnly="true")
            await self._wait(client, "/JSON/spider/view/status/", spider["scan"], "spider")

            if ctx.target.allow_active_scan:
                ascan = await self._get(client, "/JSON/ascan/action/scan/", url=target_url, recurse="true")
                await self._wait(client, "/JSON/ascan/view/status/", ascan["scan"], "active scan")
            else:
                log.info("Active scan not allowed for '%s'; passive results only", ctx.target.name)

            # Let the passive scanner drain its queue.
            for _ in range(60):
                left = int((await self._get(client, "/JSON/pscan/view/recordsToScan/")).get("recordsToScan", 0))
                if left == 0:
                    break
                await asyncio.sleep(2)

            alerts = (await self._get(client, "/JSON/core/view/alerts/", baseurl=target_url, start="0", count="5000"))
        return [f for f in parse_zap_alerts(alerts.get("alerts", [])) if ctx.target.in_scope(f.location)]


def parse_zap_alerts(alerts: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for a in alerts:
        conf = _CONFIDENCE.get(str(a.get("confidence", "2")), str(a.get("confidence", "medium")).lower())
        cwe = str(a.get("cweid", "") or "")
        findings.append(Finding(
            engine="zap",
            rule_id=str(a.get("pluginId", a.get("alertRef", "unknown"))),
            title=a.get("alert") or a.get("name", "ZAP alert"),
            description=a.get("description", ""),
            severity=Severity.parse(a.get("risk", "info")),
            confidence=conf,
            location=a.get("url", ""),
            parameter=a.get("param") or None,
            evidence=a.get("evidence", ""),
            cwe=[f"CWE-{cwe}"] if cwe and cwe not in ("0", "-1") else [],
            references=[r for r in (a.get("reference") or "").split("\n") if r.strip()],
            false_positive=(conf == "false-positive"),
            false_positive_reason="ZAP marked confidence as false positive" if conf == "false-positive" else None,
            raw=a,
        ))
    return findings
