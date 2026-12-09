"""Health endpoint."""
from fastapi import APIRouter

from config import settings
from schemas import Health

router = APIRouter()


@router.get("/health", response_model=Health)
def health() -> dict:
    """Liveness probe."""
    return {"status": "ok", "version": settings.app_version}
