"""ORM models."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from database import Base


class Analysis(Base):
    """One stored analysis: the full result as JSON plus indexed summary columns."""

    __tablename__ = "analyses"

    id: Mapped[str] = mapped_column(String(8), primary_key=True)
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sender: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    subject: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    score: Mapped[int] = mapped_column(Integer, index=True)
    verdict: Mapped[str] = mapped_column(String(16), index=True)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime, index=True)  # naive UTC
    result_json: Mapped[str] = mapped_column(Text)
