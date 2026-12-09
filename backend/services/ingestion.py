"""Safe loading of .eml / .msg files into one normalised in-memory structure.

Everything here treats the input as hostile: sizes are capped, parsing errors become
``IngestionError`` (never a crash), and attachments stay in memory - nothing is written to
disk, executed or decompressed.
"""
from __future__ import annotations

import io
import logging
import mimetypes
import os
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from typing import Optional

from config import settings
from services.utils import INVISIBLE_RE, clean_str

log = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {".eml", ".msg"}
OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")  # .msg is an OLE2 compound file
MAX_HEADER_VALUE = 20_000
MAX_PARTS = 500
MAX_TEXT_PART = 2_000_000
MAX_ATTACHMENT_BYTES = 30 * 1024 * 1024
_IGNORED_PART_TYPES = {
    "message/delivery-status", "message/disposition-notification", "text/rfc822-headers",
    "application/pgp-signature", "application/pkcs7-signature", "application/x-pkcs7-signature",
}
_BINARY_SIGNATURES = (b"MZ", b"%PDF", b"PK\x03\x04", b"\x7fELF", b"Rar!", b"7z\xbc\xaf", b"\x89PNG", b"\xff\xd8\xff")
_HEADER_LINE_RE = re.compile(r"(?m)^[A-Za-z0-9-]{2,40}:")


class IngestionError(Exception):
    """Raised for client errors; carries the HTTP status to return."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


@dataclass
class RawAttachment:
    """An attachment held in memory."""

    filename: Optional[str]
    content_type: str
    data: bytes


@dataclass
class NormalizedEmail:
    """Format-independent view of an e-mail."""

    filename: str
    source_format: str  # "eml" | "msg"
    headers: list[tuple[str, str]] = field(default_factory=list)
    text_parts: list[str] = field(default_factory=list)
    html_parts: list[str] = field(default_factory=list)
    attachments: list[RawAttachment] = field(default_factory=list)
    attachments_total: int = 0
    raw_bytes: Optional[bytes] = None  # original .eml bytes (needed for DKIM verification)
    warnings: list[str] = field(default_factory=list)


def safe_filename(name: Optional[str]) -> str:
    """Return a sanitised base name (no path, control chars or bidi overrides)."""
    base = os.path.basename((name or "").replace("\\", "/"))
    return INVISIBLE_RE.sub("", clean_str(base, 255) or "")


def validate_filename(filename: Optional[str]) -> tuple[str, str]:
    """Check the upload name; return ``(safe_name, extension)`` or raise ``IngestionError``."""
    name = safe_filename(filename)
    if not name:
        raise IngestionError(400, "Uploaded file has no filename")
    ext = os.path.splitext(name)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise IngestionError(415, "Unsupported file type: only .eml and .msg files are accepted")
    return name, ext


def check_magic(ext: str, data: bytes) -> None:
    """Verify the content really looks like the declared type (magic-byte check)."""
    if not data:
        raise IngestionError(400, "Uploaded file is empty")
    if len(data) > settings.max_upload_bytes:
        raise IngestionError(413, f"File too large (limit {settings.max_upload_mb} MB)")
    if ext == ".msg":
        if not data.startswith(OLE_MAGIC):
            raise IngestionError(415, "File content is not a valid .msg (OLE2) file")
        return
    head = data[:8192]
    if data.startswith(OLE_MAGIC) or head.startswith(_BINARY_SIGNATURES) or b"\x00" in head:
        raise IngestionError(415, "File content is binary, not an RFC 5322 .eml message")
    if not _HEADER_LINE_RE.search(head.decode("latin-1")):
        raise IngestionError(415, "File content does not look like an e-mail (no header lines found)")


def load_email(filename: str, data: bytes) -> NormalizedEmail:
    """Validate and parse an uploaded e-mail into a :class:`NormalizedEmail`."""
    name, ext = validate_filename(filename)
    check_magic(ext, data)
    return _parse_msg(name, data) if ext == ".msg" else _parse_eml(name, data)


# --------------------------------------------------------------------------- .eml
def _part_text(part) -> str:
    try:
        text = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        try:
            text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            text = payload.decode("utf-8", errors="replace")
    return text[:MAX_TEXT_PART] if isinstance(text, str) else ""


def _parse_eml(name: str, data: bytes) -> NormalizedEmail:
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except RecursionError:
        raise IngestionError(422, "Could not parse .eml: MIME structure nested too deeply")
    except Exception as exc:
        raise IngestionError(422, f"Could not parse .eml: {type(exc).__name__}")

    email = NormalizedEmail(filename=name, source_format="eml", raw_bytes=data)
    try:
        for index, (key, raw) in enumerate(msg.raw_items()):
            if index >= settings.max_headers:
                email.warnings.append("Header count limit reached; remaining headers ignored")
                break
            try:
                value = str(msg.policy.header_fetch_parse(key, raw))
            except Exception:
                value = str(raw)
            email.headers.append((clean_str(key, 100) or "", clean_str(value, MAX_HEADER_VALUE) or ""))
    except Exception as exc:  # malformed header block: keep what we have
        email.warnings.append(f"Header parsing stopped early: {type(exc).__name__}")
    if not email.headers:
        raise IngestionError(422, "Could not parse .eml: no headers found")

    try:
        _walk_eml_parts(msg, email)
    except RecursionError:
        email.warnings.append("MIME structure nested too deeply; body/attachments partially parsed")
    except Exception as exc:
        email.warnings.append(f"MIME parsing stopped early: {type(exc).__name__}")
    return email


def _walk_eml_parts(msg, email: NormalizedEmail) -> None:
    for count, part in enumerate(msg.walk(), 1):
        if count > MAX_PARTS:
            email.warnings.append("MIME part limit reached; remaining parts ignored")
            return
        ctype = part.get_content_type()
        if part.is_multipart() and ctype != "message/rfc822":
            continue
        if ctype in _IGNORED_PART_TYPES:
            continue
        try:
            filename = part.get_filename()
        except Exception:
            filename = None
        disposition = (part.get_content_disposition() or "") if hasattr(part, "get_content_disposition") else ""

        if ctype in ("text/plain", "text/html") and not filename and disposition != "attachment":
            (email.html_parts if ctype == "text/html" else email.text_parts).append(_part_text(part))
            continue

        email.attachments_total += 1
        if len(email.attachments) >= settings.max_attachments:
            continue
        if ctype == "message/rfc822":
            try:
                payload = part.get_payload()
                data = payload[0].as_bytes() if payload else b""
            except Exception:
                data = b""
            filename = filename or "attached-message.eml"
        else:
            try:
                data = part.get_payload(decode=True) or b""
            except Exception:
                data = b""
        if len(data) > MAX_ATTACHMENT_BYTES:
            email.warnings.append("An attachment exceeded the analysis size limit and was skipped")
            continue
        if not filename:
            ext = mimetypes.guess_extension(ctype) or ""
            filename = f"unnamed-{email.attachments_total}{ext}"
        email.attachments.append(RawAttachment(filename=filename, content_type=ctype, data=data))
    if email.attachments_total > len(email.attachments):
        email.warnings.append(
            f"Only the first {settings.max_attachments} of {email.attachments_total} attachments were analyzed")


# --------------------------------------------------------------------------- .msg
def _parse_msg(name: str, data: bytes) -> NormalizedEmail:
    try:
        import extract_msg  # imported lazily: only needed for .msg uploads
    except ImportError:
        raise IngestionError(415, ".msg support is unavailable (extract_msg is not installed)")

    msg = None
    try:
        msg = extract_msg.openMsg(io.BytesIO(data))
        email = NormalizedEmail(filename=name, source_format="msg")

        header_obj = getattr(msg, "header", None)
        items = []
        if header_obj is not None and hasattr(header_obj, "items"):
            try:
                items = list(header_obj.items())
            except Exception:
                items = []
        for index, (key, value) in enumerate(items):
            if index >= settings.max_headers:
                email.warnings.append("Header count limit reached; remaining headers ignored")
                break
            email.headers.append((clean_str(key, 100) or "", clean_str(str(value), MAX_HEADER_VALUE) or ""))

        present = {k.lower() for k, _ in email.headers}
        for hname, attr in (("From", "sender"), ("To", "to"), ("Cc", "cc"), ("Subject", "subject"), ("Date", "date")):
            value = getattr(msg, attr, None)
            if hname.lower() not in present and value:
                email.headers.append((hname, clean_str(str(value), MAX_HEADER_VALUE) or ""))
        if not email.headers:
            raise IngestionError(422, "Could not parse .msg: no headers found")

        body = getattr(msg, "body", None)
        if isinstance(body, str) and body.strip():
            email.text_parts.append(body[:MAX_TEXT_PART])
        html = getattr(msg, "htmlBody", None)
        if isinstance(html, (bytes, bytearray)):
            html = bytes(html).decode("utf-8", errors="replace")
        if isinstance(html, str) and html.strip():
            email.html_parts.append(html[:MAX_TEXT_PART])

        for att in list(getattr(msg, "attachments", []) or []):
            email.attachments_total += 1
            if len(email.attachments) >= settings.max_attachments:
                continue
            payload = getattr(att, "data", None)
            att_name = (getattr(att, "longFilename", None) or getattr(att, "shortFilename", None)
                        or getattr(att, "name", None) or f"unnamed-{email.attachments_total}")
            if not isinstance(payload, (bytes, bytearray)):
                email.warnings.append("An embedded message attachment was not analyzed")
                continue
            if len(payload) > MAX_ATTACHMENT_BYTES:
                email.warnings.append("An attachment exceeded the analysis size limit and was skipped")
                continue
            ctype = getattr(att, "mimetype", None) or mimetypes.guess_type(str(att_name))[0] or "application/octet-stream"
            email.attachments.append(RawAttachment(filename=str(att_name), content_type=str(ctype), data=bytes(payload)))
        return email
    except IngestionError:
        raise
    except Exception as exc:
        log.warning("msg parse failed: %s", type(exc).__name__)
        raise IngestionError(422, f"Could not parse .msg: {type(exc).__name__}")
    finally:
        try:
            if msg is not None:
                msg.close()
        except Exception:
            pass
