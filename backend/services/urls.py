"""URL extraction from text and HTML, defang resolution, normalisation and heuristic flags.

Nothing here ever fetches a URL; it only parses strings.
"""
from __future__ import annotations

import html as html_lib
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from bs4 import BeautifulSoup

from config import settings
from services import brands
from services.utils import INVISIBLE_RE, clean_str

log = logging.getLogger(__name__)

MAX_URL_LEN = 2048
MAX_CANDIDATES = 1000
MAX_HTML_ELEMENTS = 20_000

FLAG_LABELS = {
    "ip_based": "IP-address host",
    "shortener": "URL shortener",
    "suspicious_tld": "suspicious TLD",
    "anchor_mismatch": "link text does not match destination",
    "punycode": "punycode / non-ASCII host",
    "userinfo": "credentials ('@') in URL",
    "lookalike": "brand lookalike domain",
    "form_action": "form posts to this URL",
}

_URL_RE = re.compile(r"""(?i)\b(?:https?|ftp)://[^\s<>"'`\\^{|}]+""")
_WWW_RE = re.compile(r"""(?i)(?<![\w/@.\-])www\.[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?:[/?#][^\s<>"'`\\^{|}]*)?""")
_TEXT_URL_RE = re.compile(r"(?i)^\s*(?:https?://)?(?:www\.)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,})(?:[/\s?#:].*)?$")
_ATTR_MAP = {
    "a": ("href",), "area": ("href",), "link": ("href",), "base": ("href",), "img": ("src",),
    "script": ("src",), "iframe": ("src",), "frame": ("src",), "embed": ("src",), "source": ("src",),
    "video": ("src", "poster"), "audio": ("src",), "form": ("action",), "object": ("data",),
    "body": ("background",), "input": ("src",), "button": ("formaction",),
}
_OBFUSCATED_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.I)


@dataclass
class UrlInfo:
    """An extracted URL with its heuristic findings."""

    url: str
    domain: str
    flags: list[str] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)


def refang(text: str) -> str:
    """Resolve common defanging (``hxxp``, ``[.]``, ``(dot)``, ``[:]//`` ...)."""
    text = text.replace("[://]", "://").replace("[:]", ":").replace("(:)", ":")
    text = re.sub(r"(?i)\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}", ".", text)
    return re.sub(r"(?i)\bhxxp(s?)(?=://)", lambda m: "http" + m.group(1), text)


def _trim(url: str) -> str:
    url = INVISIBLE_RE.sub("", url).strip()
    while url:
        last = url[-1]
        if last in ".,;:!?'\"":
            url = url[:-1]
        elif last == ")" and url.count(")") > url.count("("):
            url = url[:-1]
        elif last == "]" and url.count("]") > url.count("["):
            url = url[:-1]
        else:
            break
    return re.sub(r"[\x00-\x20\x7f-\x9f]", "", url)


def normalize_url(url: str) -> Optional[str]:
    """Lower-case scheme and host, keep everything else; ``None`` if the URL is unusable."""
    url = _trim(html_lib.unescape(refang(url)))
    if url.startswith("//"):
        url = "http:" + url
    if len(url) > MAX_URL_LEN:
        url = url[:MAX_URL_LEN]
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if parts.scheme.lower() not in ("http", "https", "ftp") or not host:
            return None
        userinfo = parts.netloc.rpartition("@")[0] if "@" in parts.netloc else ""
        port = parts.port
    except ValueError:
        return None
    host_part = f"[{host}]" if ":" in host else host
    netloc = (f"{userinfo}@" if userinfo else "") + host_part + (f":{port}" if port else "")
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_OBFUSCATED_IP_RE.match(host)) and not host.replace(".", "").isalpha()


def _candidates_from_text(text: str) -> list[str]:
    text = refang(html_lib.unescape(text))
    found = [m.group(0) for m in _URL_RE.finditer(text)]
    found += ["http://" + m.group(0) for m in _WWW_RE.finditer(text)]
    return found


def _candidates_from_html(html: str) -> tuple[list[tuple[str, str, Optional[str]]], str]:
    """Return ``([(url, kind, anchor_text)], visible_text)`` for an HTML document."""
    items: list[tuple[str, str, Optional[str]]] = []
    try:
        soup = BeautifulSoup(html, "html.parser")
        for index, tag in enumerate(soup.find_all(True)):
            if index >= MAX_HTML_ELEMENTS:
                break
            for attr in _ATTR_MAP.get(tag.name, ()):
                value = tag.get(attr)
                if isinstance(value, str) and value.strip():
                    kind = {"form": "form"}.get(tag.name, "href" if attr in ("href", "action") else "src")
                    anchor = tag.get_text(" ", strip=True) if tag.name == "a" else None
                    items.append((value.strip(), kind, anchor))
            if tag.name == "meta" and str(tag.get("http-equiv", "")).lower() == "refresh":
                match = re.search(r"(?i)url\s*=\s*['\"]?([^'\";\s]+)", str(tag.get("content", "")))
                if match:
                    items.append((match.group(1), "href", None))
            style = tag.get("style")
            if isinstance(style, str):
                items += [(m, "src", None) for m in re.findall(r"url\(\s*['\"]?([^'\")\s]+)", style)]
        for tag in soup(["script", "style", "head", "title"]):
            tag.decompose()
        visible = soup.get_text("\n")
    except Exception:  # RecursionError on pathological nesting etc.
        visible = re.sub(r"<[^>]*>", " ", html)
        items += [(u, "href", None) for u in re.findall(r"(?i)(?:href|src|action)\s*=\s*[\"']([^\"']+)", html)]
    return items, visible


def analyze_url(url: str, kinds: set[str], anchors: list[str]) -> Optional[UrlInfo]:
    """Compute heuristic flags for one normalised URL."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not host:
        return None
    info = UrlInfo(url=url, domain=host)

    def flag(name: str, reason: str) -> None:
        if name not in info.flags:
            info.flags.append(name)
            info.reasons[name] = reason

    if _is_ip_host(host):
        flag("ip_based", f"IP-address host {host}")
    else:
        registered = brands.registered_domain(host)
        _, _, suffix = brands.split_domain(host)
        if registered in brands.SHORTENERS:
            flag("shortener", f"URL shortener {registered}")
        if suffix.rsplit(".", 1)[-1] in brands.SUSPICIOUS_TLDS:
            flag("suspicious_tld", f"suspicious TLD .{suffix.rsplit('.', 1)[-1]}")
        if brands.is_idn(host):
            flag("punycode", f"punycode / non-ASCII host {clean_str(host, 100)}")
        match = brands.check_lookalike(host)
        if match:
            flag("lookalike", match.describe(registered))
    if "@" in parts.netloc:
        flag("userinfo", "credentials ('@') embedded in the URL")
    for text in anchors:
        shown = _TEXT_URL_RE.match(text or "")
        if shown and brands.registered_domain(shown.group(1).lower()) != brands.registered_domain(host):
            flag("anchor_mismatch", f"link text shows {clean_str(shown.group(1).lower(), 80)} but points to {host}")
            break
    if "form" in kinds:
        flag("form_action", "HTML form submits to this URL")
    return info


def extract_urls(text_parts: list[str], html_parts: list[str]) -> tuple[list[UrlInfo], int]:
    """Extract, refang, normalise and dedupe every URL; return ``(urls up to MAX_URLS, total_found)``.

    Flagged URLs are prioritised when the cap is hit; discovery order is otherwise preserved.
    """
    order: list[str] = []
    kinds: dict[str, set[str]] = {}
    anchors: dict[str, list[str]] = {}

    def add(raw: str, kind: str, anchor: Optional[str] = None) -> None:
        normalized = normalize_url(raw)
        if not normalized:
            return
        key = urlsplit(normalized)._replace(fragment="").geturl()
        if key not in kinds:
            if len(order) >= MAX_CANDIDATES:
                return
            order.append(key)
            kinds[key] = set()
            anchors[key] = []
        kinds[key].add(kind)
        if anchor:
            anchors[key].append(anchor)

    visible_texts = list(text_parts)
    for html in html_parts:
        items, visible = _candidates_from_html(html)
        for raw, kind, anchor in items:
            add(raw, kind, anchor)
        visible_texts.append(visible)
    for text in visible_texts:
        for raw in _candidates_from_text(text):
            add(raw, "text")

    analyzed = [i for i in (analyze_url(u, kinds[u], anchors[u]) for u in order) if i]
    total = len(analyzed)
    if total > settings.max_urls:
        flagged = [i for i in analyzed if i.flags]
        keep = {id(i) for i in (flagged + [i for i in analyzed if not i.flags])[: settings.max_urls]}
        analyzed = [i for i in analyzed if id(i) in keep]
    return analyzed, total
