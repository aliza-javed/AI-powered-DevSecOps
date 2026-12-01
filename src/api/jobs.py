"""In-memory job store. Fine for a single instance; swap for Redis/Postgres to scale out."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from src.normalizer.schema import ScanReport


@dataclass
class Job:
    target: str
    engines: list[str]
    use_ai: bool
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    status: str = "queued"            # queued | running | done | failed
    progress: int = 0
    message: str = "Queued"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    report: ScanReport | None = None
    files: dict[str, Path] = field(default_factory=dict)
    error: str | None = None

    def public(self) -> dict:
        return {
            "id": self.id, "target": self.target, "engines": self.engines, "use_ai": self.use_ai,
            "status": self.status, "progress": self.progress, "message": self.message,
            "created_at": self.created_at.isoformat(), "error": self.error,
            "stats": self.report.stats if self.report else None,
            "formats": sorted(self.files),
        }


JOBS: dict[str, Job] = {}
