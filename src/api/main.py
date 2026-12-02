"""FastAPI entry point:  uvicorn src.api.main:app --reload   then open http://localhost:8000"""
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from config.settings import get_settings
from src.ai.llm import resolve_provider
from src.api.routes import report, scan, status
from src.engines import ENGINES

STATIC = Path(__file__).parent / "static"

app = FastAPI(
    title="Sentinel AI",
    version="0.1.0",
    description="AI-assisted DevSecOps scanner. Only scans targets authorized in config/targets.yaml.",
)
app.include_router(scan.router)
app.include_router(status.router)
app.include_router(report.router)


@app.get("/", include_in_schema=False)
def frontend() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/health", tags=["meta"])
def health() -> dict:
    s = get_settings()
    provider = resolve_provider(s)
    configured = s.ai_enabled and bool(s.gemini_api_key if provider == "gemini" else s.anthropic_api_key)
    return {
        "status": "ok",
        "engines": {name: cls().is_available() for name, cls in ENGINES.items()},
        "ai": {"provider": provider, "configured": configured},
    }
