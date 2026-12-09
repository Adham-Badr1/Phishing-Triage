"""Database access for analyses (kept separate from the HTTP layer)."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from models import Analysis
from services.pipeline import new_id

VERDICTS = ("clean", "suspicious", "malicious", "unknown")


def _naive_utc(iso: str) -> datetime:
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ")


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def save_analysis(db: Session, result: dict) -> dict:
    """Persist a result (regenerating the id on the rare collision) and return it."""
    while db.get(Analysis, result["id"]) is not None:
        result["id"] = new_id()
    env = result.get("envelope") or {}
    db.add(Analysis(
        id=result["id"], filename=(result.get("filename") or "")[:255], sender=(env.get("from") or "")[:512] or None,
        subject=(env.get("subject") or "")[:1024] or None, score=int(result["risk"]["score"]),
        verdict=result["risk"]["verdict"], analyzed_at=_naive_utc(result["analyzed_at"]),
        result_json=json.dumps(result, ensure_ascii=False),
    ))
    db.commit()
    return result


def get_analysis(db: Session, analysis_id: str) -> Optional[dict]:
    """Return the full stored result or ``None``."""
    row = db.get(Analysis, analysis_id)
    return json.loads(row.result_json) if row else None


def delete_analysis(db: Session, analysis_id: str) -> bool:
    """Delete one analysis; ``False`` if it did not exist."""
    row = db.get(Analysis, analysis_id)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_analyses(db: Session, page: int, limit: int, verdict: str = "", q: str = "") -> dict:
    """Paginated summaries, newest first, optionally filtered by verdict and a text query."""
    stmt = select(Analysis)
    if verdict:
        stmt = stmt.where(Analysis.verdict == verdict)
    if q.strip():
        like = f"%{_escape_like(q.strip())}%"
        stmt = stmt.where(or_(Analysis.filename.ilike(like, escape="\\"), Analysis.sender.ilike(like, escape="\\"),
                              Analysis.subject.ilike(like, escape="\\"), Analysis.id.ilike(like, escape="\\")))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(Analysis.analyzed_at.desc(), Analysis.id).offset((page - 1) * limit).limit(limit)).all()
    return {"items": [{"id": r.id, "filename": r.filename, "sender": r.sender, "subject": r.subject,
                       "risk_score": r.score, "verdict": r.verdict, "analyzed_at": _iso(r.analyzed_at)} for r in rows],
            "total": total}


def compute_stats(db: Session, now: Optional[datetime] = None) -> dict:
    """Dashboard statistics (last 14 days for ``over_time``, zero-filled)."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    total = db.scalar(select(func.count(Analysis.id))) or 0
    high_risk = db.scalar(select(func.count(Analysis.id)).where(Analysis.score >= 70)) or 0
    avg = db.scalar(select(func.avg(Analysis.score)))
    last_24h = db.scalar(select(func.count(Analysis.id)).where(Analysis.analyzed_at >= now - timedelta(hours=24))) or 0
    distribution = {v: 0 for v in VERDICTS}
    for verdict, count in db.execute(select(Analysis.verdict, func.count()).group_by(Analysis.verdict)):
        if verdict in distribution:
            distribution[verdict] = count

    start = (now - timedelta(days=13)).replace(hour=0, minute=0, second=0, microsecond=0)
    per_day = Counter(d.strftime("%Y-%m-%d") for d in db.scalars(select(Analysis.analyzed_at).where(Analysis.analyzed_at >= start)))
    over_time = [{"date": (start + timedelta(days=i)).strftime("%Y-%m-%d"),
                  "count": per_day.get((start + timedelta(days=i)).strftime("%Y-%m-%d"), 0)} for i in range(14)]
    return {"total": total, "high_risk": high_risk, "avg_score": round(float(avg or 0), 1), "last_24h": last_24h,
            "verdict_distribution": distribution, "over_time": over_time}
