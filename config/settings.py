"""Central configuration, loaded from environment variables / .env via pydantic-settings."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        env_prefix="SENTINEL_",
        extra="ignore",
    )

    # --- General ---
    env: str = "dev"
    log_level: str = "INFO"
    targets_file: Path = ROOT_DIR / "config" / "targets.yaml"
    targets_local_file: Path = ROOT_DIR / "config" / "targets.local.yaml"   # dashboard-added sites, git-ignored
    reports_dir: Path = ROOT_DIR / "reports"

    # --- AI ---
    # Provider: "auto" picks Claude if ANTHROPIC_API_KEY is set, else Gemini if GEMINI_API_KEY is set.
    # The Anthropic SDK reads ANTHROPIC_API_KEY itself; we never store that key here.
    ai_enabled: bool = True
    ai_provider: str = Field(default="auto", pattern="^(auto|anthropic|gemini)$")
    anthropic_api_key: str = Field(default="", validation_alias=AliasChoices("ANTHROPIC_API_KEY"))
    gemini_api_key: str = Field(default="", validation_alias=AliasChoices("GEMINI_API_KEY", "SENTINEL_GEMINI_API_KEY"))
    gemini_models: str = "gemini-2.5-flash,gemini-flash-lite-latest"   # tried in order; free tier
    gemini_min_interval_s: float = 4.0     # free tier allows ~10-15 requests/minute
    ai_max_fix_suggestions: int = 25       # cap fix calls per scan (one per distinct rule)
    ai_model: str = "claude-opus-5-5"
    ai_effort: str = Field(default="medium", pattern="^(low|medium|high|xhigh|max)$")
    ai_batch_size: int = 15
    ai_fp_confidence_threshold: float = 0.8   # only flag as false positive above this
    ai_fix_min_severity: str = "medium"       # suggest fixes for this severity and above

    # --- Scanner ---
    crawl_max_pages: int = 50
    crawl_timeout_ms: int = 15000

    # --- Engines ---
    zap_url: str = "http://localhost:8080"
    zap_api_key: str = ""
    zap_poll_seconds: float = 3.0
    zap_max_minutes: int = 30
    nuclei_bin: str = "nuclei"
    nuclei_severity: str = "low,medium,high,critical"
    nuclei_rate_limit: int = 50
    semgrep_bin: str = "semgrep"
    semgrep_config: str = "p/default"

    # --- CI gate ---
    fail_on: str = "high"   # exit non-zero if any non-FP finding is at/above this severity


@lru_cache
def get_settings() -> Settings:
    return Settings()
