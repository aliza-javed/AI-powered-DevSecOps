"""Headless-browser crawler (Playwright). Discovers pages, forms and API endpoints,
including ones only visible after JavaScript runs. Never leaves the target's scope."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlparse

from config.settings import get_settings
from src.utils.logger import get_logger
from src.utils.permission_guard import Target

log = get_logger("crawler")

SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".mp4")
# Links we never follow, so the crawl can't log itself out or trigger destructive actions.
SKIP_WORDS = ("logout", "signout", "sign-out", "delete", "remove")


@dataclass
class FormInfo:
    page: str
    action: str
    method: str
    inputs: list[dict[str, str]]


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    endpoints: dict[str, set[str]] = field(default_factory=dict)   # url -> {methods}
    errors: list[str] = field(default_factory=list)


def _normalize(url: str) -> str:
    return urldefrag(url)[0].rstrip("/") or url


def _should_visit(url: str, target: Target) -> bool:
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not target.in_scope(url):
        return False
    low = p.path.lower()
    return not low.endswith(SKIP_EXT) and not any(w in low for w in SKIP_WORDS)


async def crawl(target: Target, max_pages: int | None = None) -> CrawlResult:
    from playwright.async_api import Error as PWError  # imported lazily: heavy
    from playwright.async_api import async_playwright

    settings = get_settings()
    max_pages = max_pages or settings.crawl_max_pages
    result = CrawlResult()
    queue: deque[str] = deque([_normalize(target.url)])
    seen: set[str] = set()

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        context = await browser.new_context(user_agent="SentinelAI-Crawler/0.1 (+authorized security scan)")
        page = await context.new_page()

        def on_request(req) -> None:  # capture XHR/fetch API calls
            if req.resource_type in ("xhr", "fetch") and target.in_scope(req.url):
                result.endpoints.setdefault(_normalize(req.url.split("?")[0]), set()).add(req.method)

        page.on("request", on_request)

        while queue and len(result.pages) < max_pages:
            url = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            try:
                resp = await page.goto(url, wait_until="networkidle", timeout=settings.crawl_timeout_ms)
            except PWError as exc:
                result.errors.append(f"{url}: {exc.message[:200]}")
                continue
            if resp is None or "text/html" not in (resp.headers.get("content-type") or ""):
                continue
            result.pages.append(url)

            hrefs = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
            for href in hrefs:
                nxt = _normalize(urljoin(url, href))
                if nxt not in seen and _should_visit(nxt, target):
                    queue.append(nxt)

            forms = await page.eval_on_selector_all(
                "form",
                """fs => fs.map(f => ({
                    action: f.action || location.href,
                    method: (f.method || 'get').toUpperCase(),
                    inputs: [...f.querySelectorAll('input,textarea,select')]
                        .map(i => ({name: i.name || i.id || '', type: i.type || i.tagName.toLowerCase()}))
                }))""",
            )
            for f in forms:
                result.forms.append(FormInfo(page=url, action=f["action"], method=f["method"], inputs=f["inputs"]))

        await browser.close()

    log.info("Crawl finished: %d pages, %d forms, %d endpoints",
             len(result.pages), len(result.forms), len(result.endpoints))
    return result
