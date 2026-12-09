"""Shared helpers: string sanitisation, header access and address parsing."""
from __future__ import annotations

import re
from email.utils import parseaddr
from typing import Optional, Sequence

Headers = Sequence[tuple[str, str]]

_CTRL_KEEP_NL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_CTRL_ALL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# zero-width characters and bidirectional overrides (used for display spoofing)
INVISIBLE_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-']+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def clean_str(value: object, max_len: int = 1000, multiline: bool = False) -> Optional[str]:
    """Strip control / invisible characters from untrusted text and cap its length.

    ``None`` stays ``None``. With ``multiline=True`` newlines and tabs are preserved.
    """
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    text = INVISIBLE_RE.sub("", text)
    if multiline:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = _CTRL_KEEP_NL.sub("", text)
    else:
        text = re.sub(r"\s+", " ", _CTRL_ALL.sub(" ", text))
    return text.strip()[:max_len]


def get_header(headers: Headers, name: str) -> Optional[str]:
    """Return the first value of header ``name`` (case-insensitive), or ``None``."""
    lname = name.lower()
    for key, value in headers:
        if key.lower() == lname:
            return value
    return None


def get_headers(headers: Headers, name: str) -> list[str]:
    """Return every value of header ``name`` in file order (top of message first)."""
    lname = name.lower()
    return [value for key, value in headers if key.lower() == lname]


def parse_address(value: Optional[str]) -> tuple[str, str]:
    """Split a header value into ``(display_name, lower-case address)``; never raises."""
    if not value:
        return "", ""
    try:
        display, addr = parseaddr(value)
    except Exception:  # pragma: no cover - parseaddr is lenient
        display, addr = "", ""
    if not addr:
        match = EMAIL_RE.search(value)
        addr = match.group(0) if match else ""
    return clean_str(display, 200) or "", addr.strip().lower()


def addr_domain(addr: str) -> str:
    """Return the lower-case domain part of an e-mail address ('' if none)."""
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip(" <>.;,").lower()
