"""Pydantic v2 response models. Field names and enum values follow the frontend API contract.

A few *additive* optional fields (``return_path``, ``delay_seconds``, ``is_origin``, ``flags``,
``sha1``, ``threat_intel``, ``threat_label``, ``explanation``) carry forensic detail the contract does
not name; clients may ignore them.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

Verdict = Literal["clean", "suspicious", "malicious", "unknown"]
AuthValue = Literal["pass", "fail", "softfail", "neutral", "none"]


class RiskFactor(BaseModel):
    factor: str
    points: int


class Risk(BaseModel):
    score: int
    verdict: Verdict
    breakdown: list[RiskFactor] = []


class Envelope(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: Optional[str] = Field(None, alias="from")
    reply_to: Optional[str] = None
    to: Optional[str] = None
    subject: Optional[str] = None
    date: Optional[str] = None
    message_id: Optional[str] = None
    body_text: Optional[str] = None
    return_path: Optional[str] = None


class Authentication(BaseModel):
    spf: AuthValue = "none"
    dkim: AuthValue = "none"
    dmarc: AuthValue = "none"
    spoofing_indicators: list[str] = []


class Hop(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    hop: int
    from_: Optional[str] = Field(None, alias="from")
    by: Optional[str] = None
    ip: Optional[str] = None
    timestamp: Optional[str] = None
    country: Optional[str] = None
    delay_seconds: Optional[int] = None
    is_origin: bool = False


class UrlResult(BaseModel):
    url: str
    domain: Optional[str] = None
    verdict: Verdict = "unknown"
    detections: int = 0
    total_engines: int = 0
    source: Optional[str] = None
    flags: list[str] = []


class HashIntel(BaseModel):
    """Reputation of an attachment hash on one threat-intel source."""

    source: str
    status: Literal["malicious", "suspicious", "clean", "known_good", "not_found", "error", "not_configured"] = "not_configured"
    verdict: Verdict = "unknown"
    detections: int = 0
    total_engines: int = 0
    label: Optional[str] = None
    link: Optional[str] = None


class AttachmentResult(BaseModel):
    filename: Optional[str] = None
    extension: Optional[str] = None
    size_bytes: int = 0
    md5: Optional[str] = None
    sha256: Optional[str] = None
    dangerous_extension: bool = False
    verdict: Verdict = "unknown"
    detections: int = 0
    total_engines: int = 0
    flags: list[str] = []
    sha1: Optional[str] = None
    source: Optional[str] = None
    threat_label: Optional[str] = None
    threat_intel: list[HashIntel] = []


class Finding(BaseModel):
    """One piece of evidence behind the verdict, explained in plain language."""

    category: str
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    title: str
    detail: str
    evidence: list[str] = []
    points: int = 0


class Explanation(BaseModel):
    """Why the e-mail got its verdict."""

    headline: str
    summary: str
    attack_types: list[str] = []
    findings: list[Finding] = []
    positives: list[str] = []
    recommendations: list[str] = []


class AnalysisResult(BaseModel):
    id: str
    filename: Optional[str] = None
    analyzed_at: str
    risk: Risk
    envelope: Envelope
    authentication: Authentication
    routing: list[Hop] = []
    urls: list[UrlResult] = []
    attachments: list[AttachmentResult] = []
    explanation: Optional[Explanation] = None


class AnalysisSummary(BaseModel):
    id: str
    filename: Optional[str] = None
    sender: Optional[str] = None
    subject: Optional[str] = None
    risk_score: int
    verdict: Verdict
    analyzed_at: str


class AnalysisList(BaseModel):
    items: list[AnalysisSummary]
    total: int


class VerdictDistribution(BaseModel):
    clean: int = 0
    suspicious: int = 0
    malicious: int = 0
    unknown: int = 0


class DayCount(BaseModel):
    date: str
    count: int


class Stats(BaseModel):
    total: int
    high_risk: int
    avg_score: float
    last_24h: int
    verdict_distribution: VerdictDistribution
    over_time: list[DayCount]


class Health(BaseModel):
    status: str
    version: str
