"""Analysis endpoints: upload, list, fetch, delete, export."""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

import repository
from config import settings
from database import SessionLocal, get_db
from schemas import AnalysisList, AnalysisResult
from services.explain import build_explanation
from services.export import export_analysis
from services.ingestion import IngestionError, validate_filename
from services.pipeline import analyze_email

log = logging.getLogger(__name__)
router = APIRouter()

_VERDICT_FILTERS = ("clean", "suspicious", "malicious", "unknown")


async def _read_limited(file: UploadFile) -> bytes:
    """Read the upload in chunks, aborting with 413 as soon as the limit is exceeded."""
    limit, size, chunks = settings.max_upload_bytes, 0, []
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, f"File too large (limit {settings.max_upload_mb} MB)")
        chunks.append(chunk)
    return b"".join(chunks)


def _with_explanation(result: dict) -> dict:
    """Analyses stored before the explanation feature existed get one built on the fly."""
    if result is not None and not result.get("explanation"):
        try:
            result["explanation"] = build_explanation(result)
        except Exception as exc:  # pragma: no cover - defensive
            log.warning("explanation failed: %s", type(exc).__name__)
    return result


def _save(result: dict) -> dict:
    with SessionLocal() as db:
        return repository.save_analysis(db, result)


@router.post("/analyze", response_model=AnalysisResult, status_code=201)
async def analyze(file: UploadFile = File(...)) -> dict:
    """Upload a .eml / .msg file and receive the full forensic analysis (201)."""
    try:
        validate_filename(file.filename)  # cheap 400/415 before reading the body
        data = await _read_limited(file)
        result = await analyze_email(file.filename or "", data)
    except IngestionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    result = await run_in_threadpool(_save, result)
    log.info("analysis stored", extra={"analysis_id": result["id"], "score": result["risk"]["score"],
                                       "verdict": result["risk"]["verdict"]})
    return result


@router.get("/analyses", response_model=AnalysisList)
def list_analyses(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    verdict: str = Query(""),
    q: str = Query(""),
    db: Session = Depends(get_db),
) -> dict:
    """Paginated history. Empty ``verdict`` / ``q`` mean 'no filter'."""
    if verdict and verdict not in _VERDICT_FILTERS:
        raise HTTPException(422, f"verdict must be one of: {', '.join(_VERDICT_FILTERS)}")
    return repository.list_analyses(db, page, limit, verdict, q)


@router.get("/analyses/{analysis_id}", response_model=AnalysisResult)
def get_analysis(analysis_id: str, db: Session = Depends(get_db)) -> dict:
    """Return one stored analysis."""
    result = repository.get_analysis(db, analysis_id)
    if result is None:
        raise HTTPException(404, "Analysis not found")
    return _with_explanation(result)


@router.delete("/analyses/{analysis_id}", status_code=204, response_class=Response)
def delete_analysis(analysis_id: str, db: Session = Depends(get_db)) -> Response:
    """Delete one analysis (204)."""
    if not repository.delete_analysis(db, analysis_id):
        raise HTTPException(404, "Analysis not found")
    return Response(status_code=204)


@router.get("/analyses/{analysis_id}/export")
async def export(
    analysis_id: str,
    fmt: str = Query("json", alias="format"),
) -> Response:
    """Download the analysis as JSON, IOC CSV or PDF."""
    if fmt not in ("json", "csv", "pdf"):
        raise HTTPException(422, "format must be one of: json, csv, pdf")

    def load() -> dict | None:
        with SessionLocal() as db:
            return repository.get_analysis(db, analysis_id)

    result = await run_in_threadpool(load)
    if result is None:
        raise HTTPException(404, "Analysis not found")
    content, media_type, filename = await run_in_threadpool(export_analysis, _with_explanation(result), fmt)
    return Response(content=content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})
