"""Thin wrapper around the Anthropic SDK: one structured-output call with safe failure.

Every AI step is optional. If credentials are missing or the call fails, callers get
`None` and the pipeline keeps the raw scanner results instead of crashing.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import TypeVar

import anthropic
import httpx
from pydantic import BaseModel, ValidationError

from config.settings import get_settings
from src.utils.logger import get_logger

log = get_logger("ai")
T = TypeVar("T", bound=BaseModel)

_SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._\-]+"),
    re.compile(r"(?i)((?:api[_-]?key|secret|password|passwd|token|session(?:id)?)\s*[=:]\s*[\"']?)[^\s\"'&;]{4,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),   # JWT
]


def redact(text: str, limit: int = 1500) -> str:
    """Strip obvious secrets and cap length before anything leaves the machine."""
    for pat in _SECRET_PATTERNS:
        text = pat.sub(lambda m: (m.group(1) if m.groups() else "") + "[REDACTED]", text)
    return text if len(text) <= limit else text[:limit] + " …[cut]"


def finding_block(f) -> str:
    """Render a Finding as a tagged, redacted block for a prompt."""
    from html import escape
    fields = {
        "id": f.id, "engine": f.engine, "rule_id": f.rule_id, "title": f.title,
        "scanner_severity": f.severity.value, "scanner_confidence": f.confidence,
        "location": f.location, "line": f.line, "parameter": f.parameter,
        "cwe": ", ".join(f.cwe), "description": redact(f.description, 800),
        "evidence": redact(f.evidence, 800),
    }
    body = "\n".join(f"{k}: {escape(str(v))}" for k, v in fields.items() if v not in (None, ""))
    return f"<finding>\n{body}\n</finding>"


def batched(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def resolve_provider(settings) -> str:
    """'anthropic' or 'gemini'. In 'auto' mode, use whichever key is configured (Claude first)."""
    if settings.ai_provider != "auto":
        return settings.ai_provider
    if settings.anthropic_api_key or os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    if settings.gemini_api_key:
        return "gemini"
    return "anthropic"


class LLM:
    def __init__(self, client: anthropic.Anthropic | None = None) -> None:
        self.settings = get_settings()
        self._client = client
        self.enabled = self.settings.ai_enabled
        self.provider = "anthropic" if client is not None else resolve_provider(self.settings)
        self._last_call = 0.0

    @property
    def client(self) -> anthropic.Anthropic:
        if self._client is None:
            # Key from .env if present; otherwise the SDK resolves env vars / `ant auth login` profile.
            key = self.settings.anthropic_api_key or None
            self._client = anthropic.Anthropic(api_key=key) if key else anthropic.Anthropic()
        return self._client

    def structured(self, system: str, user: str, schema: type[T], max_tokens: int = 16000) -> T | None:
        if not self.enabled:
            return None
        if self.provider == "gemini":
            return self._gemini(system, user, schema, max_tokens)
        return self._anthropic(system, user, schema, max_tokens)

    # ------------------------------------------------------------------ Gemini
    def _gemini(self, system: str, user: str, schema: type[T], max_tokens: int) -> T | None:
        """Google Gemini via its REST API (free tier friendly: paced calls, retries, model fallback)."""
        if not self.settings.gemini_api_key:
            log.warning("No GEMINI_API_KEY set; AI features disabled for this run")
            self.enabled = False
            return None
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": schema.model_json_schema(),
                "maxOutputTokens": max_tokens,
            },
        }
        headers = {"x-goog-api-key": self.settings.gemini_api_key}
        models = [m.strip() for m in self.settings.gemini_models.split(",") if m.strip()]
        for attempt in range(3):
            for model in models:
                wait = self.settings.gemini_min_interval_s - (time.monotonic() - self._last_call)
                if wait > 0:
                    time.sleep(wait)   # stay under the free tier's requests-per-minute limit
                self._last_call = time.monotonic()
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
                try:
                    r = httpx.post(url, json=body, headers=headers, timeout=120)
                except httpx.HTTPError as exc:
                    log.warning("Gemini (%s) connection error: %s", model, exc)
                    continue
                if r.status_code in (401, 403):
                    log.warning("Gemini rejected the API key (%s); AI features disabled", r.status_code)
                    self.enabled = False
                    return None
                if r.status_code in (429, 500, 503):
                    log.info("Gemini %s busy (HTTP %s); trying next model", model, r.status_code)
                    continue
                if r.status_code != 200:
                    log.error("Gemini error %s: %s", r.status_code, r.text[:300])
                    return None
                data = r.json()
                cand = (data.get("candidates") or [{}])[0]
                if cand.get("finishReason") not in (None, "STOP"):
                    log.warning("Gemini stopped early (%s); skipping this batch", cand.get("finishReason"))
                    return None
                text = "".join(p.get("text", "") for p in cand.get("content", {}).get("parts", []))
                try:
                    return schema.model_validate_json(text)
                except (ValidationError, json.JSONDecodeError) as exc:
                    log.error("Gemini output does not match %s: %s", schema.__name__, exc)
                    return None
            time.sleep(10 * (attempt + 1))   # all models busy: back off, then retry
        log.warning("Gemini unavailable after retries; skipping this batch")
        return None

    # --------------------------------------------------------------- Anthropic
    def _anthropic(self, system: str, user: str, schema: type[T], max_tokens: int) -> T | None:
        try:
            resp = self.client.beta.messages.create(
                model=self.settings.ai_model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": self.settings.ai_effort,
                    "format": {"type": "json_schema", "schema": schema.model_json_schema()},
                },
                # If a safety classifier declines (security content can trip it),
                # the API retries on a suitable fallback model inside the same call.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.AuthenticationError:
            log.warning("Anthropic credentials rejected; AI features disabled for this run")
            self.enabled = False
            return None
        except TypeError as exc:
            # The SDK raises TypeError when no credentials are configured at all.
            if "authentication method" not in str(exc):
                raise
            log.warning("No Anthropic credentials (set ANTHROPIC_API_KEY); AI features disabled for this run")
            self.enabled = False
            return None
        except anthropic.RateLimitError as exc:
            log.warning("Claude rate limit hit after retries: %s", exc)
            return None
        except anthropic.APIStatusError as exc:
            log.error("Claude API error %s: %s", exc.status_code, exc.message)
            return None
        except anthropic.APIConnectionError as exc:
            log.error("Could not reach Claude API: %s", exc)
            return None

        if resp.stop_reason == "refusal":
            category = getattr(resp.stop_details, "category", None)
            log.warning("Claude declined this request (%s); keeping raw results", category)
            return None
        if resp.stop_reason == "max_tokens":
            log.warning("Claude response hit max_tokens; skipping this batch")
            return None

        text = "".join(b.text for b in resp.content if b.type == "text")
        try:
            return schema.model_validate_json(text)
        except (ValidationError, json.JSONDecodeError) as exc:
            log.error("Claude returned output that does not match %s: %s", schema.__name__, exc)
            return None
