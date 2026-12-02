"""Refuse any scan that is not explicitly authorized in config/targets.yaml."""
from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx
import yaml
from pydantic import BaseModel, Field

from config.settings import ROOT_DIR, get_settings
from src.utils.logger import get_logger

log = get_logger("permission")


class PermissionDenied(Exception):
    pass


class Target(BaseModel):
    name: str
    url: str | None = None
    source_path: str | None = None
    authorized: bool = False
    owner: str = ""
    scope: list[str] = Field(default_factory=list)
    allow_active_scan: bool = False
    verify_token: str | None = None

    @property
    def host(self) -> str | None:
        return urlparse(self.url).hostname if self.url else None

    def resolved_source(self) -> Path | None:
        if not self.source_path:
            return None
        p = Path(self.source_path)
        return p if p.is_absolute() else (ROOT_DIR / p).resolve()

    def in_scope(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        return any(host == s or host.endswith("." + s) for s in self.scope)


def load_targets(path: Path | None = None) -> dict[str, Target]:
    """Targets from targets.yaml plus user-added ones in targets.local.yaml (git-ignored)."""
    files = [Path(path)] if path else [get_settings().targets_file, get_settings().targets_local_file]
    targets: dict[str, Target] = {}
    for f in files:
        if f.exists():
            data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            for t in data.get("targets", []):
                target = Target(**t)
                targets[target.name] = target
    return targets


def add_target(url: str, owner: str, owner_confirmed: bool, allow_active_scan: bool = False) -> Target:
    """Register a website the user says they own. Saved to targets.local.yaml (never committed)."""
    if not owner_confirmed:
        raise PermissionDenied("You must confirm you own this site or have written permission to test it")
    parsed = urlparse(url if "://" in url else f"https://{url}")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Not a valid website URL: {url}")
    host = parsed.hostname.lower()
    base = host.removeprefix("www.")
    target = Target(
        name=re.sub(r"[^a-z0-9-]+", "-", base).strip("-"),
        url=f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else ""),
        authorized=True,
        owner=f"{owner or 'user'} (confirmed {datetime.now(UTC):%Y-%m-%d %H:%M} UTC)",
        scope=[base],   # covers base domain and its subdomains (www.)
        allow_active_scan=allow_active_scan,
    )
    local = get_settings().targets_local_file
    data = (yaml.safe_load(local.read_text(encoding="utf-8")) if local.exists() else None) or {"targets": []}
    data["targets"] = [t for t in data["targets"] if t.get("name") != target.name] + [target.model_dump()]
    local.write_text("# Websites added from the dashboard. Git-ignored: keep real domains private.\n"
                     + yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    log.info("Target '%s' added by %s (active=%s)", target.name, target.owner, allow_active_scan)
    return target


def check_permission(name: str, targets: dict[str, Target] | None = None, *, verify_remote: bool = True) -> Target:
    """Return the Target if scanning is allowed, else raise PermissionDenied."""
    targets = targets if targets is not None else load_targets()
    target = targets.get(name)
    if target is None:
        raise PermissionDenied(f"Target '{name}' is not listed in targets.yaml")
    if not target.authorized:
        raise PermissionDenied(f"Target '{name}' is not marked authorized: true")
    if not target.url and not target.source_path:
        raise PermissionDenied(f"Target '{name}' has neither url nor source_path")
    if target.url:
        if not target.scope:
            raise PermissionDenied(f"Target '{name}' has a url but an empty scope list")
        if not target.in_scope(target.url):
            raise PermissionDenied(f"Target '{name}' url host '{target.host}' is not in its own scope")
        if target.verify_token and verify_remote:
            _verify_ownership(target)
    log.info("Permission granted for '%s' (owner: %s, active=%s)", name, target.owner or "?", target.allow_active_scan)
    return target


def _verify_ownership(target: Target) -> None:
    url = target.url.rstrip("/") + "/.well-known/sentinel-ai.txt"
    try:
        resp = httpx.get(url, timeout=10, follow_redirects=False)
    except httpx.HTTPError as exc:
        raise PermissionDenied(f"Could not fetch ownership token at {url}: {exc}") from exc
    if resp.status_code != 200 or resp.text.strip() != target.verify_token:
        raise PermissionDenied(f"Ownership token at {url} missing or does not match")
