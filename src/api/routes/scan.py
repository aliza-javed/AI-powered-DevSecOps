from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, HTTPException, status
from pydantic import BaseModel, Field

from src.api.jobs import JOBS, Job
from src.engines import ENGINES
from src.orchestrator import run_scan
from src.reporting.report_builder import write_all
from src.utils.logger import get_logger
from src.utils.permission_guard import PermissionDenied, add_target, check_permission, load_targets

router = APIRouter(tags=["scan"])
log = get_logger("api")


class ScanRequest(BaseModel):
    target: str = Field(description="Target name from config/targets.yaml")
    engines: list[str] = Field(default_factory=lambda: list(ENGINES))
    use_ai: bool = True


@router.get("/targets")
def list_targets() -> list[dict]:
    return [
        {"name": t.name, "url": t.url, "source_path": t.source_path,
         "authorized": t.authorized, "allow_active_scan": t.allow_active_scan}
        for t in load_targets().values()
    ]


class NewTarget(BaseModel):
    url: str = Field(description="Website address, e.g. https://example.com")
    owner: str = Field(default="", description="Who is responsible / gave permission")
    owner_confirmed: bool = Field(description="I own this site or have written permission to test it")
    allow_active_scan: bool = Field(default=False, description="Send attack payloads (test/staging only)")


@router.post("/targets", status_code=status.HTTP_201_CREATED)
def create_target(req: NewTarget) -> dict:
    try:
        t = add_target(req.url, req.owner, req.owner_confirmed, req.allow_active_scan)
    except PermissionDenied as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"name": t.name, "url": t.url, "authorized": t.authorized, "allow_active_scan": t.allow_active_scan}


async def _execute(job: Job) -> None:
    def progress(msg: str, pct: int) -> None:
        job.message, job.progress = msg, pct

    job.status = "running"
    try:
        job.report = await run_scan(job.target, job.engines, job.use_ai, progress=progress)
        job.files = write_all(job.report)
        job.status = "done"
    except Exception as exc:
        log.exception("Scan job %s failed", job.id)
        job.status, job.error, job.message = "failed", str(exc), "Failed"


@router.post("/scan", status_code=status.HTTP_202_ACCEPTED)
async def start_scan(req: ScanRequest, background: BackgroundTasks) -> dict:
    unknown = [e for e in req.engines if e not in ENGINES]
    if unknown:
        raise HTTPException(400, f"Unknown engine(s): {unknown}. Available: {list(ENGINES)}")
    try:
        check_permission(req.target)   # fail fast, before queuing
    except PermissionDenied as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
    job = Job(target=req.target, engines=req.engines, use_ai=req.use_ai)
    JOBS[job.id] = job
    background.add_task(_execute, job)
    return job.public()
