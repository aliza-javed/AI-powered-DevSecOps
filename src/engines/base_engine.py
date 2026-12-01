"""Common interface every security engine implements."""
from __future__ import annotations

import asyncio
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from src.normalizer.schema import Finding
from src.utils.permission_guard import Target


class EngineError(Exception):
    pass


@dataclass
class EngineContext:
    """Everything an engine needs for one run."""
    target: Target
    urls: list[str] = field(default_factory=list)   # discovered by the crawler (DAST engines)


class BaseEngine(ABC):
    name: str = "base"
    kind: str = "dast"   # "dast" or "sast"

    @abstractmethod
    def is_available(self) -> bool:
        """True if the underlying tool is installed / reachable."""

    def applies_to(self, ctx: EngineContext) -> bool:
        return bool(ctx.target.url) if self.kind == "dast" else bool(ctx.target.source_path)

    @abstractmethod
    async def run(self, ctx: EngineContext) -> list[Finding]:
        """Run the tool and return normalized findings."""

    # --- helpers for CLI-based engines ---
    @staticmethod
    def binary_exists(binary: str) -> bool:
        return shutil.which(binary) is not None

    @staticmethod
    async def run_command(cmd: list[str], timeout: int = 1800, stdin: str | None = None) -> subprocess.CompletedProcess:
        def _run() -> subprocess.CompletedProcess:
            return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout,
                                  encoding="utf-8", errors="replace")
        try:
            return await asyncio.to_thread(_run)
        except subprocess.TimeoutExpired as exc:
            raise EngineError(f"{cmd[0]} timed out after {timeout}s") from exc
        except FileNotFoundError as exc:
            raise EngineError(f"{cmd[0]} is not installed") from exc
