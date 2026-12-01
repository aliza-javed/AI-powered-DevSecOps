"""FastAPI entry point:  uvicorn src.api.main:app --reload"""
from fastapi import FastAPI

from src.api.routes import report, scan, status
from src.engines import ENGINES

app = FastAPI(
    title="Sentinel AI",
    version="0.1.0",
    description="AI-assisted DevSecOps scanner. Only scans targets authorized in config/targets.yaml.",
)
app.include_router(scan.router)
app.include_router(status.router)
app.include_router(report.router)


@app.get("/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok", "engines": {name: cls().is_available() for name, cls in ENGINES.items()}}
