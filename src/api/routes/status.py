from fastapi import APIRouter, HTTPException

from src.api.jobs import JOBS

router = APIRouter(tags=["status"])


@router.get("/status")
def list_jobs() -> list[dict]:
    return [j.public() for j in sorted(JOBS.values(), key=lambda j: j.created_at, reverse=True)]


@router.get("/status/{job_id}")
def job_status(job_id: str) -> dict:
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    return job.public()
