"""Attachment inspection performed entirely in memory (never written to disk, never executed).

Archives are only *listed* (central directory); nothing is ever decompressed, so zip bombs cannot hurt.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import os
import re
import zipfile
from dataclasses import dataclass, field
from typing import Optional

from services.ingestion import RawAttachment
from services.utils import INVISIBLE_RE, clean_str

log = logging.getLogger(__name__)

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".jar", ".bat", ".cmd", ".ps1", ".psm1", ".lnk",
    ".iso", ".img", ".hta", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".com", ".pif", ".msi",
    ".msp", ".dll", ".wsf", ".wsh", ".reg", ".cpl", ".chm", ".sh", ".apk", ".application", ".gadget",
    ".inf", ".jnlp", ".vhd", ".vhdx", ".one", ".iqy", ".slk", ".xll", ".wll", ".sys", ".scf", ".url",
}
_DOCLIKE = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".gif",
            ".txt", ".rtf", ".csv", ".zip", ".htm", ".html", ".mp3", ".mp4", ".bmp"}
_BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
EICAR_SIGNATURE = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
_ZIP_EXTS = {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".jar", ".apk", ".odt", ".ods", ".xlam"}
_EXPECTED_KINDS = {
    ".pdf": {"pdf"}, ".png": {"png"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".gif": {"gif"},
    ".rtf": {"rtf"}, ".rar": {"rar"}, ".7z": {"7z"}, ".gz": {"gzip"},
    ".doc": {"ole", "rtf", "zip"}, ".xls": {"ole", "zip"}, ".ppt": {"ole", "zip"}, ".msi": {"ole"},
    ".exe": {"pe"}, ".dll": {"pe"}, ".scr": {"pe"}, ".sys": {"pe"}, ".com": {"pe"},
    **{ext: {"zip"} for ext in _ZIP_EXTS},
}


@dataclass
class AttachmentInfo:
    """Static analysis of one attachment."""

    filename: str
    extension: str
    size_bytes: int
    md5: str
    sha256: str
    dangerous_extension: bool
    content_type: str = ""
    flags: list[str] = field(default_factory=list)
    local_malicious: bool = False  # e.g. EICAR test string
    sha1: str = ""


def sniff_kind(data: bytes) -> Optional[str]:
    """Identify a file type from its leading bytes."""
    head = data[:16]
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(bytes.fromhex("D0CF11E0A1B11AE1")):
        return "ole"
    if head.startswith(b"\x89PNG"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"GIF8"):
        return "gif"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.lstrip().startswith(b"{\\rtf"):
        return "rtf"
    if len(data) > 32774 and data[32769:32774] == b"CD001":
        return "iso"
    return None


def _split_extension(name: str) -> str:
    return os.path.splitext(name)[1].lower()


def _inspect_sync(raw: RawAttachment) -> AttachmentInfo:
    original = raw.filename or "unnamed"
    flags: list[str] = []
    if _BIDI_RE.search(original):
        flags.append("rtlo_spoof")
    name = INVISIBLE_RE.sub("", clean_str(os.path.basename(original.replace("\\", "/")), 255) or "unnamed")
    name = name.rstrip(" .") or "unnamed"
    ext = _split_extension(name)
    data = raw.data or b""

    stem_ext = _split_extension(name[: -len(ext)]) if ext else ""
    if ext in DANGEROUS_EXTENSIONS and stem_ext in _DOCLIKE:
        flags.append("double_extension")
    if re.search(r"\s{2,}\.[a-z0-9]{2,5}$", original, re.I):
        flags.append("padded_extension")

    kind = sniff_kind(data) if data else None
    if data and kind in ("pe", "elf") and ext not in (".exe", ".dll", ".scr", ".sys", ".com"):
        flags.append("disguised_executable")
    elif data and ext in _EXPECTED_KINDS and kind not in _EXPECTED_KINDS[ext]:
        flags.append("magic_mismatch")

    if data and (kind == "zip" or ext == ".zip") and len(data) <= 25 * 1024 * 1024:
        try:  # central directory only: nothing is decompressed
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                infos = archive.infolist()[:2000]
            if any(i.flag_bits & 0x1 for i in infos):
                flags.append("encrypted_archive")
            inner = [_split_extension(i.filename) for i in infos]
            if ext == ".zip" and any(e in DANGEROUS_EXTENSIONS for e in inner):
                flags.append("archive_dangerous_content")
            if any(i.filename.lower().endswith("vbaproject.bin") for i in infos):
                flags.append("contains_macros")
        except Exception:
            pass

    local_malicious = EICAR_SIGNATURE in data[:65536]
    if local_malicious:
        flags.append("eicar_test_file")

    return AttachmentInfo(
        filename=name, extension=ext, size_bytes=len(data),
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(), sha256=hashlib.sha256(data).hexdigest(),
        dangerous_extension=ext in DANGEROUS_EXTENSIONS, content_type=clean_str(raw.content_type, 100) or "",
        flags=flags, local_malicious=local_malicious, sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
    )


async def inspect_attachments(raws: list[RawAttachment]) -> list[AttachmentInfo]:
    """Inspect all attachments concurrently (hashing runs in worker threads)."""
    results = await asyncio.gather(*(asyncio.to_thread(_inspect_sync, r) for r in raws), return_exceptions=True)
    out: list[AttachmentInfo] = []
    for raw, result in zip(raws, results):
        if isinstance(result, AttachmentInfo):
            out.append(result)
        else:
            log.warning("attachment inspection failed: %s", type(result).__name__)
    return out
