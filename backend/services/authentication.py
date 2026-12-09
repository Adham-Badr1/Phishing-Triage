"""SPF / DKIM / DMARC results and spoofing indicators.

Results are read from ``Authentication-Results`` (topmost header = the receiving MTA) and
``Received-SPF``. When they are missing and ``USE_LIVE_DNS`` is on, SPF and DMARC are evaluated
with real DNS lookups and DKIM is verified with dkimpy. Live SPF uses the *origin IP* as the
connecting IP, which is an approximation when the message crossed several relays.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Optional

from config import settings
from services import brands
from services.envelope import EnvelopeData
from services.utils import Headers, addr_domain, clean_str, get_header, get_headers, parse_address

log = logging.getLogger(__name__)

_RESULT_MAP = {
    "pass": "pass", "bestguesspass": "pass", "fail": "fail", "hardfail": "fail", "softfail": "softfail",
    "neutral": "neutral", "none": "none", "temperror": "neutral", "permerror": "neutral",
    "policy": "neutral", "unknown": "none",
}
_AR_RE = re.compile(r"(?i)(?<![\w.\-])(spf|dkim|dmarc)\s*=\s*([a-z]+)")
_SEVERITY = {"pass": 4, "fail": 3, "softfail": 2, "neutral": 1, "none": 0}


@dataclass
class Indicator:
    """A spoofing indicator: ``kind`` drives scoring, ``text`` is shown to the analyst."""

    kind: str
    text: str


@dataclass
class AuthResult:
    """Authentication outcome plus spoofing indicators."""

    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    indicators: list[Indicator] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_contract(self) -> dict:
        """Dictionary using the API field names."""
        return {"spf": self.spf, "dkim": self.dkim, "dmarc": self.dmarc,
                "spoofing_indicators": [i.text for i in self.indicators]}


# --------------------------------------------------------------------------- header parsing
def parse_authentication_results(headers: Headers) -> dict[str, str]:
    """Return ``{spf|dkim|dmarc: value}`` from the topmost ``Authentication-Results`` header carrying each.

    Lower headers may have been forged by the sender, so only the first header that mentions a
    mechanism is trusted. When several DKIM signatures are reported, ``pass`` wins.
    """
    found: dict[str, list[str]] = {}
    for value in get_headers(headers, "Authentication-Results"):
        local: dict[str, list[str]] = {}
        for method, result in _AR_RE.findall(value):
            local.setdefault(method.lower(), []).append(_RESULT_MAP.get(result.lower(), "neutral"))
        for method, results in local.items():
            found.setdefault(method, results)
    return {m: max(r, key=lambda x: _SEVERITY[x]) if m == "dkim" else r[0] for m, r in found.items()}


def parse_received_spf(headers: Headers) -> Optional[str]:
    """Return the verdict from the first ``Received-SPF`` header, if any."""
    value = get_header(headers, "Received-SPF")
    if not value:
        return None
    match = re.match(r"\s*([A-Za-z]+)", value)
    return _RESULT_MAP.get(match.group(1).lower()) if match else None


def _dkim_domain(headers: Headers) -> str:
    match = re.search(r"(?i)\bd\s*=\s*([^;\s]+)", get_header(headers, "DKIM-Signature") or "")
    return match.group(1).lower() if match else ""


# --------------------------------------------------------------------------- live DNS
def _resolver():
    import dns.asyncresolver

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = settings.dns_timeout_seconds
    resolver.timeout = min(2.0, settings.dns_timeout_seconds)
    return resolver


async def _txt(name: str, resolver) -> list[str]:
    try:
        answers = await resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]
    except Exception:
        return []


async def _addresses(name: str, resolver, version: int) -> list[str]:
    try:
        answers = await resolver.resolve(name, "A" if version == 4 else "AAAA")
        return [r.to_text() for r in answers]
    except Exception:
        return []


async def _mx_hosts(name: str, resolver) -> list[str]:
    try:
        answers = await resolver.resolve(name, "MX")
        return [str(r.exchange).rstrip(".") for r in answers][:10]
    except Exception:
        return []


def _in_network(ip, text: str, cidr: Optional[str]) -> bool:
    try:
        prefix = int(cidr) if cidr else (32 if ip.version == 4 else 128)
        return ip in ipaddress.ip_network(f"{text}/{prefix}", strict=False)
    except ValueError:
        return False


class _SpfBudget:
    """RFC 7208 limits DNS-mechanism lookups to 10."""

    def __init__(self) -> None:
        self.lookups = 0


async def _spf_eval(domain: str, ip, resolver, budget: _SpfBudget, depth: int = 0) -> Optional[str]:
    """Evaluate one SPF record. Returns pass/fail/softfail/neutral, 'none' (no record) or None (no match)."""
    if depth > 5 or budget.lookups > 10:
        return None
    budget.lookups += 1
    records = [r for r in await _txt(domain, resolver) if r.lower().startswith("v=spf1")]
    if not records:
        return "none"
    qualifiers = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
    redirect = None
    for term in records[0].split()[1:]:
        qualifier = "+"
        if term and term[0] in qualifiers:
            qualifier, term = term[0], term[1:]
        parsed = re.match(r"(?i)^([a-z0-9]+)([:=/].*)?$", term)
        if not parsed:
            continue
        name, rest = parsed.group(1).lower(), parsed.group(2) or ""
        if name == "redirect" and rest.startswith("="):
            redirect = rest[1:]
            continue
        arg = rest[1:] if rest.startswith(":") else ""
        cidr = rest[1:].split("/")[0] if rest.startswith("/") else None
        matched = False
        if name == "all":
            matched = True
        elif name in ("ip4", "ip6"):
            addr, _, mask = arg.partition("/")
            matched = ip.version == (4 if name == "ip4" else 6) and _in_network(ip, addr, mask or None)
        elif name in ("a", "mx"):
            if "/" in arg:
                arg, _, mask = arg.partition("/")
                cidr = mask.split("/")[0]
            target = arg or domain
            budget.lookups += 1
            hosts = await _mx_hosts(target, resolver) if name == "mx" else [target]
            for host in hosts:
                budget.lookups += 1
                if any(_in_network(ip, addr, cidr) for addr in await _addresses(host, resolver, ip.version)):
                    matched = True
                    break
        elif name == "include" and arg:
            matched = await _spf_eval(arg, ip, resolver, budget, depth + 1) == "pass"
        if matched:
            return qualifiers[qualifier]
    if redirect:
        inner = await _spf_eval(redirect, ip, resolver, budget, depth + 1)
        return "neutral" if inner in (None, "none") else inner
    return "neutral"


async def evaluate_spf(domain: str, ip_text: str) -> str:
    """Real SPF evaluation for ``ip_text`` sending as ``domain`` (needs dnspython)."""
    try:
        ip = ipaddress.ip_address(ip_text)
        result = await _spf_eval(domain, ip, _resolver(), _SpfBudget())
        return result or "neutral"
    except Exception as exc:
        log.debug("live SPF failed: %s", type(exc).__name__)
        return "none"


async def lookup_dmarc_record(domain: str) -> Optional[str]:
    """Return the DMARC TXT record for ``domain`` (falling back to the organisational domain)."""
    try:
        resolver = _resolver()
        for name in dict.fromkeys([domain, brands.registered_domain(domain)]):
            for record in await _txt(f"_dmarc.{name}", resolver):
                if record.lower().startswith("v=dmarc1"):
                    return record
    except Exception as exc:
        log.debug("live DMARC failed: %s", type(exc).__name__)
    return None


def _verify_dkim_sync(raw: bytes) -> Optional[bool]:
    try:
        import dkim

        return bool(dkim.verify(raw))
    except Exception:
        return None


async def verify_dkim(raw: bytes) -> str:
    """Cryptographically verify the first DKIM signature using dkimpy (live DNS for the key)."""
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(_verify_dkim_sync, raw), timeout=10)
    except Exception:
        ok = None
    return "neutral" if ok is None else ("pass" if ok else "fail")


# --------------------------------------------------------------------------- spoofing detection
def detect_spoofing(env: EnvelopeData) -> list[Indicator]:
    """Return spoofing indicators derived from From / Reply-To / Return-Path and the display name."""
    out: list[Indicator] = []
    display, from_addr = parse_address(env.from_)
    from_domain = addr_domain(from_addr)
    _, reply_addr = parse_address(env.reply_to)
    reply_domain = addr_domain(reply_addr)
    _, rp_addr = parse_address(env.return_path)
    rp_domain = addr_domain(rp_addr)
    reg_from = brands.registered_domain(from_domain) if from_domain else ""

    if rp_domain and from_domain and brands.registered_domain(rp_domain) != reg_from:
        out.append(Indicator("return_path", f"Return-Path domain mismatch ({rp_domain} vs From {from_domain})"))
    if reply_domain and from_domain and brands.registered_domain(reply_domain) != reg_from:
        out.append(Indicator("reply_to", f"Reply-To domain mismatch ({reply_domain} vs From {from_domain})"))

    if display and from_domain:
        brand = brands.find_brand_in_text(display)
        if brand and not brands.is_legit_for_brand(brand, from_domain):
            out.append(Indicator(
                "display_name", f"Display name impersonates '{brand}' but sender domain is '{from_domain}'"))
        shown = re.search(r"[\w.+\-']+@([\w.\-]+\.[A-Za-z]{2,})", display)
        if shown and brands.registered_domain(shown.group(1).lower()) != reg_from:
            out.append(Indicator(
                "display_name", f"Display name shows address '{shown.group(0).lower()}' that differs from the real sender"))
        if brands.is_free_mail(from_domain):
            words = set(re.sub(r"[^a-z ]+", " ", display.lower()).split())
            lowered = display.lower()
            corporate = bool(words & brands.CORPORATE_WORDS) or any(
                " " in w and w in lowered for w in brands.CORPORATE_WORDS)
            if corporate or brand:
                out.append(Indicator(
                    "freemail_company", f"Free-mail domain '{from_domain}' used with a company-style name '{display}'"))

    seen: set[str] = set()
    for label, domain in (("sender", from_domain), ("Reply-To", reply_domain), ("Return-Path", rp_domain)):
        if not domain or domain in seen:
            continue
        seen.add(domain)
        match = brands.check_lookalike(domain)
        if match:
            out.append(Indicator("lookalike", match.describe(domain) + f" ({label})"))
        if brands.is_idn(domain):
            out.append(Indicator("punycode", f"Punycode / non-ASCII {label} domain '{clean_str(domain, 100)}'"))
    return out


# --------------------------------------------------------------------------- orchestration
async def analyze_authentication(
    headers: Headers,
    env: EnvelopeData,
    raw_bytes: Optional[bytes] = None,
    origin_ip: Optional[str] = None,
    use_live_dns: Optional[bool] = None,
) -> AuthResult:
    """Compute SPF/DKIM/DMARC and spoofing indicators for one message."""
    live = settings.use_live_dns if use_live_dns is None else use_live_dns
    result = AuthResult()
    ar = parse_authentication_results(headers)

    spf = ar.get("spf") or parse_received_spf(headers)
    dkim = ar.get("dkim")
    dmarc = ar.get("dmarc")
    has_signature = bool(get_headers(headers, "DKIM-Signature"))

    _, from_addr = parse_address(env.from_)
    from_domain = addr_domain(from_addr)
    _, rp_addr = parse_address(env.return_path)
    mail_from_domain = addr_domain(rp_addr) or from_domain

    tasks: dict[str, asyncio.Future] = {}
    if live:
        if spf is None and mail_from_domain and origin_ip:
            tasks["spf"] = asyncio.ensure_future(evaluate_spf(mail_from_domain, origin_ip))
        if dkim is None and has_signature and raw_bytes:
            tasks["dkim"] = asyncio.ensure_future(verify_dkim(raw_bytes))
        if dmarc is None and from_domain:
            tasks["dmarc_record"] = asyncio.ensure_future(lookup_dmarc_record(from_domain))
    live_values = dict(zip(tasks, await asyncio.gather(*tasks.values(), return_exceptions=True))) if tasks else {}

    def live_value(key: str):
        value = live_values.get(key)
        return None if isinstance(value, BaseException) else value

    spf = spf or live_value("spf")
    if dkim is None:
        dkim = live_value("dkim") or ("neutral" if has_signature else "none")
        if has_signature and "dkim" not in live_values:
            result.notes.append("DKIM-Signature present but not verified (no Authentication-Results, live DNS off)")
    if dmarc is None:
        record = live_value("dmarc_record")
        if live and from_domain:
            if not record:
                dmarc = "none"
            else:
                spf_aligned = spf == "pass" and brands.registered_domain(mail_from_domain) == brands.registered_domain(from_domain)
                dkim_d = _dkim_domain(headers)
                dkim_aligned = dkim == "pass" and bool(dkim_d) and brands.registered_domain(dkim_d) == brands.registered_domain(from_domain)
                dmarc = "pass" if (spf_aligned or dkim_aligned) else "fail"

    result.spf, result.dkim, result.dmarc = spf or "none", dkim or "none", dmarc or "none"
    try:
        result.indicators = detect_spoofing(env)
    except Exception as exc:  # heuristics must never break the analysis
        log.warning("spoofing detection failed: %s", type(exc).__name__)
    return result
