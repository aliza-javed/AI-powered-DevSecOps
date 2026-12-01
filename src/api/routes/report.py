from typing import Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, JSONResponse

from src.api.jobs import JOBS

router = APIRouter(tags=["report"])
MEDIA = {"json": "application/json", "html": "text/html", "pdf": "application/pdf"}


@router.get("/report/{job_id}")
def get_report(job_id: str, format: Literal["json", "html", "pdf"] = "json"):
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    if job.status != "done" or job.report is None:
        raise HTTPException(409, f"Report not ready (status: {job.status})")
    if format == "json":
        return JSONResponse(job.report.model_dump(mode="json"))
    path = job.files.get(format)
    if path is None:
        raise HTTPException(404, f"{format} report not available (PDF needs weasyprint)")
    return FileResponse(path, media_type=MEDIA[format], filename=path.name)
