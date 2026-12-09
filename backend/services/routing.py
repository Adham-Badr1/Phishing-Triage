"""Received-header parsing: hop chain (oldest -> newest), per-hop delay, origin IP, country."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional

from config import settings
from services.utils import Headers, clean_str, get_headers

log = logging.getLogger(__name__)

_FROM_BY_RE = re.compile(r"^\s*from\s+(?P<from>.*?)\s+by\s+(?P<by>\S+)", re.I | re.S)
_FROM_ONLY_RE = re.compile(r"^\s*from\s+(?P<from>[^;]*)", re.I | re.S)
_BY_ONLY_RE = re.compile(r"^\s*by\s+(?P<by>\S+)", re.I)
_BRACKET_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_TOKEN_RE = re.compile(r"[0-9A-Fa-f:.]{3,}")

_geo_cache: dict[str, tuple[float, Optional[str]]] = {}
_GEO_TTL = 6 * 3600


@dataclass
class Hop:
    """One Received header."""

    hop: int
    from_: Optional[str]
    by: Optional[str]
    ip: Optional[str]
    timestamp: Optional[str]
    dt: Optional[datetime]
    delay_seconds: Optional[int] = None
    country: Optional[str] = None
    is_origin: bool = False

    def to_contract(self) -> dict:
        """Dictionary using the API field names."""
        return {"hop": self.hop, "from": self.from_, "by": self.by, "ip": self.ip, "timestamp": self.timestamp,
                "country": self.country, "delay_seconds": self.delay_seconds, "is_origin": self.is_origin}


def is_public_ip(value: Optional[str]) -> bool:
    """True for globally routable addresses (not private, loopback, link-local, reserved...)."""
    try:
        return bool(value) and ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _valid_ip(token: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(token.strip(".:")))
    except ValueError:
        return None


def _extract_ip(from_clause: str) -> Optional[str]:
    """Pick the connecting IP out of the ``from`` clause (last bracketed IP, else any valid token)."""
    bracketed = [ip for ip in (_valid_ip(m) for m in _BRACKET_IP_RE.findall(from_clause)) if ip]
    if bracketed:
        return bracketed[-1]
    for token in _TOKEN_RE.findall(from_clause):
        if "." in token or ":" in token:
            ip = _valid_ip(token)
            if ip:
                return ip
    return None


def _first_token(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    token = text.strip().split()[0].strip("[]();,")
    return clean_str(token, 255) or None


def parse_received(value: str) -> dict:
    """Parse one Received header value into ``from``/``by``/``ip``/``timestamp``/``dt``."""
    from_host = by_host = ip = None
    match = _FROM_BY_RE.match(value)
    if match:
        clause = match.group("from")
        from_host, by_host, ip = _first_token(clause), _first_token(match.group("by")), _extract_ip(clause)
    else:
        only_from = _FROM_ONLY_RE.match(value)
        only_by = _BY_ONLY_RE.match(value)
        if only_from:
            from_host, ip = _first_token(only_from.group("from")), _extract_ip(only_from.group("from"))
        if only_by:
            by_host = _first_token(only_by.group("by"))
    dt = None
    if ";" in value:
        try:
            dt = parsedate_to_datetime(value.rsplit(";", 1)[1].strip())
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)
        except (TypeError, ValueError, IndexError, OverflowError):
            dt = None
    return {"from": from_host, "by": by_host, "ip": ip, "dt": dt,
            "timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None}


def parse_routing(headers: Headers) -> tuple[list[Hop], Optional[str]]:
    """Return ``(hops oldest->newest, origin_ip)``. The origin is the first public IP in the chain."""
    received = get_headers(headers, "Received")[: settings.max_received_headers]
    hops: list[Hop] = []
    for number, value in enumerate(reversed(received), 1):  # top header is the newest hop
        try:
            parsed = parse_received(value)
        except Exception:  # never let one odd header break the chain
            parsed = {"from": None, "by": None, "ip": None, "dt": None, "timestamp": None}
        hops.append(Hop(hop=number, from_=parsed["from"], by=parsed["by"], ip=parsed["ip"],
                        timestamp=parsed["timestamp"], dt=parsed["dt"]))

    last_dt: Optional[datetime] = None
    for hop in hops:
        if hop.dt is not None:
            if last_dt is not None:
                hop.delay_seconds = max(0, int((hop.dt - last_dt).total_seconds()))
            last_dt = hop.dt

    origin_ip = None
    for hop in hops:
        if is_public_ip(hop.ip):
            hop.is_origin = True
            origin_ip = hop.ip
            break
    return hops, origin_ip


async def _lookup_country(ip: str, client) -> Optional[str]:
    cached = _geo_cache.get(ip)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    country = None
    try:  # ip-api.com free tier is HTTP-only
        resp = await client.get(f"http://ip-api.com/json/{ip}", params={"fields": "status,countryCode"})
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                country = clean_str(data.get("countryCode"), 8)
    except Exception as exc:
        log.debug("geoip lookup failed: %s", type(exc).__name__)
        return None
    _geo_cache[ip] = (time.monotonic() + _GEO_TTL, country)
    return country


async def enrich_countries(hops: list[Hop], enabled: Optional[bool] = None) -> None:
    """Fill ``Hop.country`` for public IPs (best effort, skipped when disabled or unreachable)."""
    if enabled is None:
        enabled = settings.geoip_enabled
    if not enabled:
        return
    ips = list(dict.fromkeys(h.ip for h in hops if is_public_ip(h.ip)))[:10]
    if not ips:
        return
    try:
        import httpx
    except ImportError:  # pragma: no cover
        return
    async with httpx.AsyncClient(timeout=4.0) as client:
        results = await asyncio.gather(*(_lookup_country(ip, client) for ip in ips), return_exceptions=True)
    by_ip = {ip: (r if isinstance(r, str) else None) for ip, r in zip(ips, results)}
    for hop in hops:
        if hop.ip in by_ip:
            hop.country = by_ip[hop.ip]
