"""Async threat-intelligence clients with timeouts, retries, caching and graceful degradation.

Sources: VirusTotal v3 (hash / URL / domain), URLhaus (URL), MalwareBazaar (hash), CIRCL hashlookup
(hash, known-good files, no key needed), AbuseIPDB (IP).
Every lookup returns an :class:`IntelResult`; missing keys, rate limits, timeouts or errors yield
``unknown`` and never raise. API keys are only ever sent as headers/form data and never logged.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Optional

import httpx

from config import Settings, settings as default_settings

log = logging.getLogger(__name__)

VT_BASE = "https://www.virustotal.com/api/v3"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
HASHLOOKUP_URL = "https://hashlookup.circl.lu/lookup/sha256/"

# Public report pages, so an analyst can open the full report for a hash in one click.
HASH_REPORT_LINKS = {
    "VirusTotal": "https://www.virustotal.com/gui/file/{sha256}",
    "MalwareBazaar": "https://bazaar.abuse.ch/sample/{sha256}/",
    "CIRCL hashlookup": "https://hashlookup.circl.lu/lookup/sha256/{sha256}",
}

_RANK = {"malicious": 3, "suspicious": 2, "clean": 1, "unknown": 0}


@dataclass
class IntelResult:
    """Unified verdict from a threat-intel source."""

    verdict: str = "unknown"  # clean | suspicious | malicious | unknown
    detections: int = 0
    total_engines: int = 0
    source: Optional[str] = None
    not_found: bool = False
    label: Optional[str] = None  # malware family / threat label / known file name, when the source gives one


UNKNOWN = IntelResult()


def worst(results: list[IntelResult]) -> IntelResult:
    """Pick the most severe result (ties: more detections)."""
    if not results:
        return UNKNOWN
    return max(results, key=lambda r: (_RANK[r.verdict], r.detections))


class TTLCache:
    """Small in-memory LRU cache with per-entry expiry."""

    def __init__(self, max_items: int = 2000) -> None:
        self._data: OrderedDict[str, tuple[float, IntelResult]] = OrderedDict()
        self._max = max_items

    def get(self, key: str) -> Optional[IntelResult]:
        entry = self._data.get(key)
        if not entry:
            return None
        if entry[0] < time.monotonic():
            self._data.pop(key, None)
            return None
        self._data.move_to_end(key)
        return entry[1]

    def set(self, key: str, value: IntelResult, ttl: float) -> None:
        self._data[key] = (time.monotonic() + ttl, value)
        self._data.move_to_end(key)
        while len(self._data) > self._max:
            self._data.popitem(last=False)


class SlidingWindowLimiter:
    """Reserve request slots so that at most ``max_calls`` happen per ``period`` seconds.

    ``reserve`` returns how long the caller must sleep, or ``None`` when the wait would exceed
    ``max_wait`` (the caller then skips the lookup instead of hanging the whole analysis).
    """

    def __init__(self, max_calls: int, period: float = 60.0) -> None:
        self.max_calls = max(1, max_calls)
        self.period = period
        self._slots: deque[float] = deque()

    def reserve(self, max_wait: float) -> Optional[float]:
        now = time.monotonic()
        while self._slots and self._slots[0] <= now - self.period:
            self._slots.popleft()
        if len(self._slots) < self.max_calls:
            slot = now
        else:
            slot = max(self._slots[-self.max_calls] + self.period, self._slots[-1])
        if slot - now > max_wait:
            return None
        self._slots.append(slot)
        return max(0.0, slot - now)

    def penalize(self, seconds: float) -> None:
        """After an HTTP 429: block further slots for ``seconds``."""
        until = time.monotonic() + seconds
        for _ in range(self.max_calls):
            self._slots.append(until - self.period)


# process-wide state shared by all analyses
_cache = TTLCache()
_vt_limiter = SlidingWindowLimiter(default_settings.vt_requests_per_min)
_disabled_sources: set[str] = set()


def vt_verdict(stats: dict[str, Any], malicious_threshold: int) -> IntelResult:
    """Map VirusTotal ``last_analysis_stats`` to a unified verdict."""
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    total = sum(int(stats.get(k, 0) or 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
    if total == 0:
        return IntelResult("unknown", 0, 0, "VirusTotal")
    detections = malicious + suspicious
    if malicious >= malicious_threshold:
        verdict = "malicious"
    elif detections > 0:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return IntelResult(verdict, detections, total, "VirusTotal")


class ThreatIntel:
    """Per-analysis threat-intel session (owns one lazily created ``httpx.AsyncClient``)."""

    def __init__(self, cfg: Optional[Settings] = None) -> None:
        self.cfg = cfg or default_settings
        self._client: Optional[httpx.AsyncClient] = None
        self._sem = asyncio.Semaphore(self.cfg.ti_concurrency)
        self._deadline = time.monotonic() + self.cfg.ti_budget_seconds
        self._vt_url_budget = self.cfg.vt_max_url_lookups

    # -- lifecycle ------------------------------------------------------------
    async def __aenter__(self) -> "ThreatIntel":
        return self

    async def __aexit__(self, *exc) -> None:
        if self._client is not None:
            await self._client.aclose()

    # -- availability -----------------------------------------------------------
    @property
    def vt_enabled(self) -> bool:
        return bool(self.cfg.vt_api_key) and "virustotal" not in _disabled_sources

    @property
    def urlhaus_enabled(self) -> bool:
        return self.cfg.urlhaus_enabled and "urlhaus" not in _disabled_sources

    @property
    def malwarebazaar_enabled(self) -> bool:
        # an abuse.ch Auth-Key is only ever configured to be used, so it enables the lookup by itself
        on = self.cfg.malwarebazaar_enabled or bool(self.cfg.abusech_auth_key)
        return on and "malwarebazaar" not in _disabled_sources

    @property
    def hashlookup_enabled(self) -> bool:
        return self.cfg.hashlookup_enabled and "hashlookup" not in _disabled_sources

    @property
    def abuseipdb_enabled(self) -> bool:
        return bool(self.cfg.abuseipdb_key) and "abuseipdb" not in _disabled_sources

    # -- HTTP core ---------------------------------------------------------------
    def _remaining(self) -> float:
        return self._deadline - time.monotonic()

    async def _request(self, method: str, url: str, source: str, limiter: Optional[SlidingWindowLimiter] = None,
                       **kwargs: Any) -> Optional[httpx.Response]:
        """HTTP call with rate-limit slot, retries and a global time budget. Returns ``None`` on failure."""
        if self._client is None:
            self._client = httpx.AsyncClient(follow_redirects=False)
        for attempt in range(self.cfg.ti_retries + 1):
            remaining = self._remaining()
            if remaining <= 0.5:
                return None
            if limiter is not None:
                delay = limiter.reserve(min(self.cfg.vt_max_wait_seconds, remaining - 0.5))
                if delay is None:
                    log.debug("rate limit: skipping lookup", extra={"source": source})
                    return None
                if delay:
                    await asyncio.sleep(delay)
            try:
                async with self._sem:
                    timeout = max(1.0, min(self.cfg.ti_http_timeout, self._remaining()))
                    resp = await self._client.request(method, url, timeout=timeout, **kwargs)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                log.warning("threat-intel request failed", extra={"source": source, "error": type(exc).__name__})
                if attempt < self.cfg.ti_retries:
                    await asyncio.sleep(0.5 * 2 ** attempt)
                    continue
                return None
            except Exception as exc:  # pragma: no cover - defensive
                log.warning("threat-intel unexpected error", extra={"source": source, "error": type(exc).__name__})
                return None
            if resp.status_code in (500, 502, 503, 504) and attempt < self.cfg.ti_retries:
                await asyncio.sleep(0.5 * 2 ** attempt)
                continue
            if resp.status_code in (401, 403):
                log.warning("threat-intel source rejected credentials; disabling it", extra={"source": source})
                _disabled_sources.add(source)
                return None
            if resp.status_code == 429:
                log.warning("threat-intel rate limited", extra={"source": source})
                if limiter is not None:
                    limiter.penalize(60)
                return None
            return resp
        return None

    @staticmethod
    def _json(resp: Optional[httpx.Response]) -> Optional[dict]:
        if resp is None:
            return None
        try:
            data = resp.json()
            return data if isinstance(data, dict) else None
        except ValueError:
            return None

    def _cached(self, key: str) -> Optional[IntelResult]:
        return _cache.get(key)

    def _store(self, key: str, result: IntelResult) -> IntelResult:
        _cache.set(key, result, self.cfg.ti_cache_ttl_seconds if result.verdict != "unknown" else 600)
        return result

    # -- VirusTotal -----------------------------------------------------------------
    async def _vt_get(self, kind: str, ident: str) -> IntelResult:
        if not self.vt_enabled:
            return UNKNOWN
        key = f"vt:{kind}:{ident}"
        if (hit := self._cached(key)) is not None:
            return hit
        resp = await self._request("GET", f"{VT_BASE}/{kind}/{ident}", "virustotal", _vt_limiter,
                                   headers={"x-apikey": self.cfg.vt_api_key})
        if resp is None:
            return UNKNOWN
        if resp.status_code == 404:
            return self._store(key, IntelResult("unknown", 0, 0, "VirusTotal", not_found=True))
        data = self._json(resp)
        try:
            attributes = data["data"]["attributes"]  # type: ignore[index]
            stats = attributes["last_analysis_stats"]
        except (TypeError, KeyError):
            return UNKNOWN
        result = vt_verdict(stats, self.cfg.vt_malicious_threshold)
        try:
            label = (attributes.get("popular_threat_classification") or {}).get("suggested_threat_label")
            result.label = str(label)[:120] if label else None
        except AttributeError:
            pass
        return self._store(key, result)

    async def vt_hash(self, sha256: str) -> IntelResult:
        """VirusTotal file report for a SHA-256."""
        return await self._vt_get("files", sha256)

    async def vt_url(self, url: str, domain: Optional[str]) -> IntelResult:
        """VirusTotal URL report; falls back to the domain report when the URL was never scanned."""
        if self._vt_url_budget <= 0:
            return UNKNOWN
        self._vt_url_budget -= 1
        ident = base64.urlsafe_b64encode(url.encode("utf-8", "ignore")).decode().rstrip("=")
        result = await self._vt_get("urls", ident)
        if result.not_found and domain:
            result = await self._vt_get("domains", domain)
        return result

    # -- abuse.ch ---------------------------------------------------------------------
    def _abusech_headers(self) -> dict[str, str]:
        return {"Auth-Key": self.cfg.abusech_auth_key} if self.cfg.abusech_auth_key else {}

    async def urlhaus_url(self, url: str) -> IntelResult:
        """URLhaus lookup (listed => malicious)."""
        if not self.urlhaus_enabled:
            return UNKNOWN
        key = f"urlhaus:{url}"
        if (hit := self._cached(key)) is not None:
            return hit
        data = self._json(await self._request("POST", URLHAUS_URL, "urlhaus", data={"url": url},
                                              headers=self._abusech_headers()))
        if data is None:
            return UNKNOWN
        if data.get("query_status") == "ok":
            return self._store(key, IntelResult("malicious", 1, 1, "URLhaus"))
        return self._store(key, IntelResult("unknown", 0, 0, "URLhaus", not_found=True))

    async def malwarebazaar_hash(self, sha256: str) -> IntelResult:
        """MalwareBazaar lookup (found => malicious)."""
        if not self.malwarebazaar_enabled:
            return UNKNOWN
        key = f"mb:{sha256}"
        if (hit := self._cached(key)) is not None:
            return hit
        data = self._json(await self._request("POST", MALWAREBAZAAR_URL, "malwarebazaar",
                                              data={"query": "get_info", "hash": sha256},
                                              headers=self._abusech_headers()))
        if data is None:
            return UNKNOWN
        if data.get("query_status") == "ok":
            label = None
            try:
                label = data["data"][0].get("signature")  # malware family, e.g. "AgentTesla"
            except (KeyError, IndexError, TypeError, AttributeError):
                pass
            return self._store(key, IntelResult("malicious", 1, 1, "MalwareBazaar",
                                                label=str(label)[:120] if label else None))
        return self._store(key, IntelResult("unknown", 0, 0, "MalwareBazaar", not_found=True))

    # -- CIRCL hashlookup (no key) --------------------------------------------------------
    async def hashlookup_hash(self, sha256: str) -> IntelResult:
        """CIRCL hashlookup: is this a known *legitimate* file (NSRL & co.)? Found => ``clean``."""
        if not self.hashlookup_enabled:
            return UNKNOWN
        key = f"hashlookup:{sha256}"
        if (hit := self._cached(key)) is not None:
            return hit
        resp = await self._request("GET", HASHLOOKUP_URL + sha256, "hashlookup", headers={"Accept": "application/json"})
        if resp is None:
            return UNKNOWN
        if resp.status_code == 404:
            return self._store(key, IntelResult("unknown", 0, 0, "CIRCL hashlookup", not_found=True))
        data = self._json(resp)
        if resp.status_code != 200 or data is None:
            return UNKNOWN
        name = data.get("FileName") or data.get("ProductName")
        return self._store(key, IntelResult("clean", 0, 0, "CIRCL hashlookup", label=str(name)[:120] if name else None))

    # -- AbuseIPDB ----------------------------------------------------------------------
    async def abuseipdb_ip(self, ip: str) -> IntelResult:
        """AbuseIPDB confidence score: >=75 malicious, >=25 suspicious, else clean."""
        if not self.abuseipdb_enabled:
            return UNKNOWN
        key = f"abuseipdb:{ip}"
        if (hit := self._cached(key)) is not None:
            return hit
        resp = await self._request("GET", ABUSEIPDB_URL, "abuseipdb",
                                   params={"ipAddress": ip, "maxAgeInDays": 90},
                                   headers={"Key": self.cfg.abuseipdb_key, "Accept": "application/json"})
        data = self._json(resp)
        try:
            payload = data["data"]  # type: ignore[index]
            score = int(payload.get("abuseConfidenceScore", 0))
        except (TypeError, KeyError, ValueError):
            return UNKNOWN
        verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
        return self._store(key, IntelResult(verdict, score, 100, "AbuseIPDB"))

    # -- composite lookups -----------------------------------------------------------------
    async def hash_report(self, sha256: str) -> tuple[IntelResult, list[dict]]:
        """Look the hash up on every hash source concurrently.

        Returns the most severe verdict plus one entry per source (also the ones that are not configured,
        so the report shows *where* the hash was checked and with which outcome)::

            {"source", "status", "verdict", "detections", "total_engines", "label", "link"}

        ``status`` is malicious | suspicious | clean | known_good | not_found | error | not_configured.
        """
        sources = [("VirusTotal", self.vt_enabled, self.vt_hash),
                   ("MalwareBazaar", self.malwarebazaar_enabled, self.malwarebazaar_hash),
                   ("CIRCL hashlookup", self.hashlookup_enabled, self.hashlookup_hash)]
        answers = await asyncio.gather(*(fn(sha256) for _, on, fn in sources if on), return_exceptions=True)
        answers_iter = iter(answers)
        results: list[IntelResult] = []
        entries: list[dict] = []
        for name, enabled, _ in sources:
            entry = {"source": name, "status": "not_configured", "verdict": "unknown", "detections": 0,
                     "total_engines": 0, "label": None, "link": HASH_REPORT_LINKS[name].format(sha256=sha256)}
            if enabled:
                res = next(answers_iter)
                res = res if isinstance(res, IntelResult) else UNKNOWN
                results.append(res)
                if res.verdict == "unknown":
                    entry["status"] = "not_found" if res.not_found else "error"
                elif name == "CIRCL hashlookup" and res.verdict == "clean":
                    entry["status"] = "known_good"
                else:
                    entry["status"] = res.verdict
                entry.update(verdict=res.verdict, detections=res.detections, total_engines=res.total_engines,
                             label=res.label)
            entries.append(entry)
        return worst(results), entries

    async def check_hash(self, sha256: str) -> IntelResult:
        """Query every enabled hash source concurrently and return the most severe verdict."""
        return (await self.hash_report(sha256))[0]

    async def check_url(self, url: str, domain: Optional[str]) -> IntelResult:
        """URLhaus first (cheap); VirusTotal only if URLhaus did not already say malicious."""
        urlhaus = await self.urlhaus_url(url)
        if urlhaus.verdict == "malicious":
            return urlhaus
        vt = await self.vt_url(url, domain)
        return worst([urlhaus, vt]) if (urlhaus.verdict != "unknown" or vt.verdict != "unknown") else UNKNOWN

    async def check_ip(self, ip: str) -> IntelResult:
        """Reputation of the origin IP."""
        return await self.abuseipdb_ip(ip)
