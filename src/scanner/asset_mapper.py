"""Turns raw crawl data into a site map used by engines, the AI and the report."""
from __future__ import annotations

from collections import defaultdict
from urllib.parse import urlparse

from src.scanner.crawler import CrawlResult

SENSITIVE_HINTS = ("admin", "login", "auth", "api", "upload", "account", "password", "token", "config", "debug")


def build_site_map(crawl: CrawlResult) -> dict:
    tree: dict[str, list[str]] = defaultdict(list)
    for url in crawl.pages:
        p = urlparse(url)
        first = "/" + (p.path.strip("/").split("/")[0] if p.path.strip("/") else "")
        tree[first].append(url)

    endpoints = [{"url": u, "methods": sorted(m)} for u, m in sorted(crawl.endpoints.items())]
    forms = [
        {"page": f.page, "action": f.action, "method": f.method,
         "inputs": [i["name"] for i in f.inputs if i.get("name")],
         "has_password": any(i.get("type") == "password" for i in f.inputs),
         "has_file_upload": any(i.get("type") == "file" for i in f.inputs)}
        for f in crawl.forms
    ]
    interesting = sorted({
        u for u in [*crawl.pages, *crawl.endpoints]
        if any(h in u.lower() for h in SENSITIVE_HINTS)
    })
    return {
        "page_count": len(crawl.pages),
        "sections": {k: sorted(v) for k, v in sorted(tree.items())},
        "forms": forms,
        "api_endpoints": endpoints,
        "attack_surface_hotspots": interesting,
        "crawl_errors": crawl.errors[:50],
    }


def urls_for_engines(crawl: CrawlResult) -> list[str]:
    """Every distinct in-scope URL worth handing to DAST engines."""
    actions = [f.action for f in crawl.forms]
    return sorted({*crawl.pages, *crawl.endpoints.keys(), *actions})
