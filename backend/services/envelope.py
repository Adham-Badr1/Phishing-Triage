"""Envelope extraction: From, Reply-To, To, Subject, Date, Message-ID, Return-Path and body text."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from bs4 import BeautifulSoup

from services.ingestion import NormalizedEmail
from services.utils import clean_str, get_header

MAX_BODY_CHARS = 50_000


@dataclass
class EnvelopeData:
    """Cleaned envelope fields (``None`` when the header is missing)."""

    from_: Optional[str] = None
    reply_to: Optional[str] = None
    to: Optional[str] = None
    subject: Optional[str] = None
    date: Optional[str] = None
    message_id: Optional[str] = None
    return_path: Optional[str] = None
    body_text: Optional[str] = None

    def to_contract(self) -> dict:
        """Dictionary using the API field names."""
        return {
            "from": self.from_, "reply_to": self.reply_to, "to": self.to, "subject": self.subject,
            "date": self.date, "message_id": self.message_id, "body_text": self.body_text,
            "return_path": self.return_path,
        }


def html_to_text(html: str) -> str:
    """Convert HTML to plain text (scripts/styles removed); never returns markup."""
    try:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["script", "style", "head", "title", "noscript"]):
            tag.decompose()
        for br in soup.find_all("br"):
            br.replace_with("\n")
        for block in soup.find_all(["p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote"]):
            block.append("\n")  # newline only at block boundaries, never inside a sentence
        text = soup.get_text("")
    except Exception:  # deep nesting etc. -> crude regex fallback
        text = re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", html, flags=re.I)
        text = re.sub(r"<[^>]*>", " ", text)
    text = re.sub(r"[ \t\xa0]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def extract_envelope(email: NormalizedEmail) -> EnvelopeData:
    """Build :class:`EnvelopeData`; body prefers text/plain, falling back to HTML stripped to text."""
    h = email.headers

    def field(name: str, limit: int = 1000) -> Optional[str]:
        value = get_header(h, name)
        return clean_str(value, limit) if value is not None else None

    body: Optional[str] = None
    plain = next((t for t in email.text_parts if t and t.strip()), None)
    if plain is not None:
        body = plain
    else:
        html = next((t for t in email.html_parts if t and t.strip()), None)
        if html is not None:
            body = html_to_text(html)

    return EnvelopeData(
        from_=field("From"), reply_to=field("Reply-To"), to=field("To", 2000), subject=field("Subject", 1000),
        date=field("Date", 200), message_id=field("Message-ID", 500), return_path=field("Return-Path", 500),
        body_text=clean_str(body, MAX_BODY_CHARS, multiline=True) if body is not None else None,
    )
