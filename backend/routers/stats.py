"""Dashboard statistics endpoint."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

import repository
from database import get_db
from schemas import Stats

router = APIRouter()


@router.get("/stats", response_model=Stats)
def stats(db: Session = Depends(get_db)) -> dict:
    """Totals, verdict distribution and a zero-filled 14-day time series."""
    return repository.compute_stats(db)
