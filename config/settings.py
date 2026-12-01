"""Central configuration, loaded from environment variables / .env via pydantic-settings."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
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
    reports_dir: Path = ROOT_DIR / "reports"

    # --- AI (Claude) ---
    # The Anthropic SDK reads ANTHROPIC_API_KEY itself; we never store the key here.
    ai_enabled: bool = True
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
