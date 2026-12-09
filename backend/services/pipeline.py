"""Orchestrates one full analysis. Independent steps run concurrently with ``asyncio.gather``;
every step is isolated so a failure degrades to empty/null fields instead of a crash."""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from services import scoring
from services.attachments import AttachmentInfo, inspect_attachments
from services.authentication import AuthResult, analyze_authentication
from services.envelope import EnvelopeData, extract_envelope
from services.explain import build_explanation
from services.ingestion import NormalizedEmail, load_email
from services.routing import enrich_countries, is_public_ip, parse_routing
from services.threat_intel import UNKNOWN, IntelResult, ThreatIntel
from services.urls import UrlInfo, extract_urls

log = logging.getLogger(__name__)


def new_id() -> str:
    """Short unique analysis id (first 8 hex chars of a uuid4)."""
    return uuid.uuid4().hex[:8]


def _merge_url(info: UrlInfo, intel: IntelResult) -> dict:
    verdict, source = intel.verdict, intel.source
    if info.flags and verdict != "malicious":
        source = f"{intel.source}+heuristic" if verdict != "unknown" and intel.source else "heuristic"
        verdict = "suspicious"
    if verdict == "unknown":
        source = None
    return {
        "url": info.url, "domain": info.domain, "verdict": verdict, "detections": intel.detections,
        "total_engines": intel.total_engines, "source": source, "flags": list(info.flags),
        "reasons": dict(info.reasons),  # internal: used by scoring, stripped before returning
    }


def _merge_attachment(info: AttachmentInfo, report: tuple[IntelResult, list[dict]]) -> dict:
    intel, per_source = report
    detections, total, verdict = intel.detections, intel.total_engines, intel.verdict
    if info.local_malicious:
        verdict, detections, total = "malicious", max(detections, 1), max(total, 1)
    elif verdict != "malicious" and (info.flags or info.dangerous_extension):
        verdict = "suspicious"
    return {
        "filename": info.filename, "extension": info.extension, "size_bytes": info.size_bytes, "md5": info.md5,
        "sha256": info.sha256, "sha1": info.sha1, "dangerous_extension": info.dangerous_extension,
        "verdict": verdict, "detections": detections, "total_engines": total, "flags": list(info.flags),
        "source": intel.source if intel.verdict != "unknown" else None,
        "threat_label": next((e["label"] for e in per_source
                              if e["status"] in ("malicious", "suspicious") and e.get("label")), None),
        "threat_intel": per_source,  # hash reputation, one entry per threat-intel source
    }


_NO_HASH_REPORT: tuple[IntelResult, list[dict]] = (UNKNOWN, [])


async def _ti_attachments(ti: ThreatIntel, items: list[AttachmentInfo]) -> list[tuple[IntelResult, list[dict]]]:
    """Hash every attachment and look the SHA-256 up on all threat-intel hash sources."""
    async def one(info: AttachmentInfo) -> tuple[IntelResult, list[dict]]:
        return await ti.hash_report(info.sha256) if info.size_bytes else _NO_HASH_REPORT

    out = await asyncio.gather(*(one(i) for i in items), return_exceptions=True)
    return [r if isinstance(r, tuple) else _NO_HASH_REPORT for r in out]


async def _ti_urls(ti: ThreatIntel, items: list[UrlInfo]) -> list[IntelResult]:
    # flagged URLs first so they get the scarce VirusTotal quota
    order = sorted(range(len(items)), key=lambda i: (not items[i].flags, i))
    results: list[IntelResult] = [UNKNOWN] * len(items)
    answers = await _gather_results([ti.check_url(items[i].url, items[i].domain) for i in order])
    for position, answer in zip(order, answers):
        results[position] = answer
    return results


async def _ti_origin(ti: ThreatIntel, ip: Optional[str]) -> IntelResult:
    return await ti.check_ip(ip) if is_public_ip(ip) else UNKNOWN


async def _gather_results(coros: list) -> list[IntelResult]:
    out = await asyncio.gather(*coros, return_exceptions=True)
    return [r if isinstance(r, IntelResult) else UNKNOWN for r in out]


def _unwrap(value: Any, default: Any, step: str) -> Any:
    if isinstance(value, BaseException):
        log.warning("analysis step failed", extra={"step": step, "error": type(value).__name__})
        return default
    return value


async def analyze_email(filename: str, data: bytes) -> dict:
    """Analyse one uploaded e-mail and return the full result dictionary (API contract shape).

    Raises ``IngestionError`` for unusable uploads (wrong type, empty, unparseable); everything
    after parsing degrades gracefully.
    """
    email: NormalizedEmail = await asyncio.to_thread(load_email, filename, data)
    for warning in email.warnings:
        log.info("ingestion warning", extra={"warning": warning})

    try:
        env = extract_envelope(email)
    except Exception as exc:
        log.warning("envelope extraction failed: %s", type(exc).__name__)
        env = EnvelopeData()
    try:
        hops, origin_ip = parse_routing(email.headers)
    except Exception as exc:
        log.warning("routing parse failed: %s", type(exc).__name__)
        hops, origin_ip = [], None
    try:
        url_infos, url_total = await asyncio.to_thread(extract_urls, email.text_parts, email.html_parts)
        if url_total > len(url_infos):
            log.info("url cap applied", extra={"found": url_total, "analyzed": len(url_infos)})
    except Exception as exc:
        log.warning("url extraction failed: %s", type(exc).__name__)
        url_infos = []
    att_infos = await inspect_attachments(email.attachments)

    async with ThreatIntel() as ti:
        att_res, url_res, ip_res, auth_res, _geo = await asyncio.gather(
            _ti_attachments(ti, att_infos),          # attachments first: they get VT quota priority
            _ti_urls(ti, url_infos),
            _ti_origin(ti, origin_ip),
            analyze_authentication(email.headers, env, email.raw_bytes, origin_ip),
            enrich_countries(hops),
            return_exceptions=True,
        )
    att_res = _unwrap(att_res, [_NO_HASH_REPORT] * len(att_infos), "attachment_intel")
    url_res = _unwrap(url_res, [UNKNOWN] * len(url_infos), "url_intel")
    ip_res = _unwrap(ip_res, UNKNOWN, "ip_intel")
    auth: AuthResult = _unwrap(auth_res, AuthResult(), "authentication")
    _unwrap(_geo, None, "geoip")

    urls = [_merge_url(i, r) for i, r in zip(url_infos, url_res)]
    attachments = [_merge_attachment(i, r) for i, r in zip(att_infos, att_res)]

    risk = scoring.compute_risk(
        spf=auth.spf, dkim=auth.dkim, dmarc=auth.dmarc,
        indicators=[(i.kind, i.text) for i in auth.indicators],
        urls=urls, attachments=attachments, subject=env.subject, body=env.body_text,
        origin_ip=origin_ip, origin_ip_verdict=ip_res.verdict,
    )

    result = {
        "id": new_id(),
        "filename": email.filename,
        "analyzed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "risk": risk,
        "envelope": env.to_contract(),
        "authentication": auth.to_contract(),
        "routing": [h.to_contract() for h in hops],
        "urls": urls,
        "attachments": attachments,
    }
    try:  # plain-language "why" behind the verdict (needs the URL reasons, so before they are stripped)
        result["explanation"] = build_explanation(result, [i.kind for i in auth.indicators])
    except Exception as exc:  # pragma: no cover - never let the explanation break an analysis
        log.warning("explanation failed: %s", type(exc).__name__)
    for url in urls:
        url.pop("reasons", None)
    return result
