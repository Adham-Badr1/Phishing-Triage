"""Deterministic, explainable phishing risk score (0-100).

Every factor adds points and is listed in ``risk.breakdown``. Tune the numbers in ``WEIGHTS`` /
``CAPS`` below; nothing else in the code base contains scoring constants.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Optional

# ---------------------------------------------------------------------------- tunable weights
WEIGHTS: dict[str, int] = {
    "spf_fail": 10,
    "spf_softfail": 5,
    "dkim_fail": 8,
    "dkim_none": 8,
    "dmarc_fail": 15,
    # spoofing indicators (8-12 each, capped by CAPS["spoofing"])
    "spoof_return_path": 10,
    "spoof_reply_to": 8,
    "spoof_display_name": 12,
    "spoof_freemail_company": 8,
    "spoof_lookalike": 12,
    "spoof_punycode": 10,
    # URLs
    "url_malicious": 25,
    "url_suspicious": 10,
    # attachments
    "attachment_malicious": 30,
    "attachment_dangerous_extension": 15,
    "attachment_double_extension": 15,
    "attachment_magic_mismatch": 15,
    "attachment_macros": 12,
    "attachment_archive_dangerous": 10,
    "attachment_encrypted_archive": 5,
    # content
    "keywords_urgency_low": 5,       # 1-2 urgency phrases
    "keywords_urgency_high": 8,      # 3+ urgency phrases
    "keywords_credentials_low": 7,   # 1 credential-harvesting phrase
    "keywords_credentials_high": 10, # 2+ credential-harvesting phrases
    # reputation
    "origin_ip_flagged": 10,
}

CAPS: dict[str, int] = {"spoofing": 30, "url_malicious": 50, "url_suspicious": 20, "attachment_malicious": 60,
                        "attachment_dangerous_extension": 30, "attachment_double_extension": 30,
                        "attachment_magic_mismatch": 30}

THRESHOLDS = {"suspicious": 30, "malicious": 70}  # score >= value => that verdict

URGENCY_PHRASES = [
    "urgent", "immediately", "act now", "action required", "within 24 hours", "within 48 hours",
    "final notice", "last warning", "account suspended", "account will be closed", "will be suspended",
    "expires today", "limited time", "unusual activity", "suspicious activity", "security alert",
    "failure to comply", "respond immediately", "verify within",
]
CREDENTIAL_PHRASES = [
    "verify your account", "verify your identity", "confirm your identity", "confirm your password",
    "update your password", "reset your password", "enter your password", "login credentials",
    "sign in to", "log in to", "update your payment", "update your billing", "credit card", "card number",
    "social security", "ssn", "bank account", "account number", "one-time code", "verification code",
    "gift card", "wire transfer", "click the link below", "click here to verify",
]

_SPOOF_KEYS = {"return_path": "spoof_return_path", "reply_to": "spoof_reply_to", "display_name": "spoof_display_name",
               "freemail_company": "spoof_freemail_company", "lookalike": "spoof_lookalike", "punycode": "spoof_punycode"}


class _Accumulator:
    def __init__(self) -> None:
        self.items: list[dict] = []
        self._group_total: dict[str, int] = {}

    def add(self, factor: str, points: int, group: Optional[str] = None, cap: Optional[int] = None) -> None:
        """Add a factor; when the group cap is reached the points are trimmed (and dropped at zero)."""
        if group and cap is not None:
            room = cap - self._group_total.get(group, 0)
            points = min(points, max(room, 0))
        if points <= 0:
            return
        if group:
            self._group_total[group] = self._group_total.get(group, 0) + points
        self.items.append({"factor": factor[:300], "points": int(points)})


def _find_phrases(text: str, phrases: Sequence[str]) -> list[str]:
    lowered = re.sub(r"\s+", " ", text.lower())
    return [p for p in phrases if p in lowered]


def verdict_for(score: int) -> str:
    """Map a 0-100 score to clean / suspicious / malicious."""
    if score >= THRESHOLDS["malicious"]:
        return "malicious"
    if score >= THRESHOLDS["suspicious"]:
        return "suspicious"
    return "clean"


def compute_risk(
    *,
    spf: str,
    dkim: str,
    dmarc: str,
    indicators: Sequence[tuple[str, str]] = (),
    urls: Sequence[Mapping] = (),
    attachments: Sequence[Mapping] = (),
    subject: Optional[str] = None,
    body: Optional[str] = None,
    origin_ip: Optional[str] = None,
    origin_ip_verdict: Optional[str] = None,
) -> dict:
    """Return ``{"score", "verdict", "breakdown": [{"factor", "points"}]}``.

    ``indicators`` are ``(kind, text)`` pairs; ``urls`` need ``verdict``/``domain``/``flags``/``reasons``/
    ``detections``/``total_engines``/``source``; ``attachments`` need ``filename``/``verdict``/
    ``dangerous_extension``/``flags``.
    """
    acc = _Accumulator()

    if spf == "fail":
        acc.add("SPF fail", WEIGHTS["spf_fail"])
    elif spf == "softfail":
        acc.add("SPF softfail", WEIGHTS["spf_softfail"])
    if dkim == "fail":
        acc.add("DKIM fail", WEIGHTS["dkim_fail"])
    elif dkim == "none":
        acc.add("DKIM missing", WEIGHTS["dkim_none"])
    if dmarc == "fail":
        acc.add("DMARC fail", WEIGHTS["dmarc_fail"])

    for kind, text in indicators:
        acc.add(text, WEIGHTS[_SPOOF_KEYS.get(kind, "spoof_display_name")], "spoofing", CAPS["spoofing"])

    for url in urls:
        label = url.get("domain") or url.get("url")
        verdict = url.get("verdict")
        if verdict == "malicious":
            detail = f"{url.get('detections', 0)}/{url.get('total_engines', 0)} detections" if url.get("total_engines") else "listed"
            acc.add(f"Malicious URL: {label} ({detail}, {url.get('source')})", WEIGHTS["url_malicious"],
                    "url_malicious", CAPS["url_malicious"])
        elif verdict == "suspicious":
            reasons = "; ".join((url.get("reasons") or {}).values()) or f"{url.get('detections', 0)} detections"
            acc.add(f"Suspicious URL: {label} ({reasons})", WEIGHTS["url_suspicious"],
                    "url_suspicious", CAPS["url_suspicious"])

    for att in attachments:
        name, flags = att.get("filename") or "attachment", set(att.get("flags") or [])
        if att.get("verdict") == "malicious":
            acc.add(f"Malicious attachment: {name}", WEIGHTS["attachment_malicious"],
                    "attachment_malicious", CAPS["attachment_malicious"])
        if att.get("dangerous_extension"):
            acc.add(f"Dangerous attachment extension: {name}", WEIGHTS["attachment_dangerous_extension"],
                    "attachment_dangerous_extension", CAPS["attachment_dangerous_extension"])
        if flags & {"double_extension", "rtlo_spoof", "padded_extension"}:
            acc.add(f"Double extension / filename spoofing: {name}", WEIGHTS["attachment_double_extension"],
                    "attachment_double_extension", CAPS["attachment_double_extension"])
        if flags & {"magic_mismatch", "disguised_executable"}:
            acc.add(f"File content does not match extension: {name}", WEIGHTS["attachment_magic_mismatch"],
                    "attachment_magic_mismatch", CAPS["attachment_magic_mismatch"])
        if "contains_macros" in flags:
            acc.add(f"Attachment contains VBA macros: {name}", WEIGHTS["attachment_macros"], "attachment_macros", 12)
        if "archive_dangerous_content" in flags:
            acc.add(f"Archive contains executable/script files: {name}", WEIGHTS["attachment_archive_dangerous"],
                    "attachment_archive", 10)
        if "encrypted_archive" in flags:
            acc.add(f"Password-protected archive: {name}", WEIGHTS["attachment_encrypted_archive"],
                    "attachment_encrypted", 5)

    text = f"{subject or ''}\n{body or ''}"
    urgent = _find_phrases(text, URGENCY_PHRASES)
    if urgent:
        acc.add("Urgency language: " + ", ".join(f"'{p}'" for p in urgent[:4]),
                WEIGHTS["keywords_urgency_high" if len(urgent) >= 3 else "keywords_urgency_low"])
    creds = _find_phrases(text, CREDENTIAL_PHRASES)
    if creds:
        acc.add("Credential-harvesting language: " + ", ".join(f"'{p}'" for p in creds[:4]),
                WEIGHTS["keywords_credentials_high" if len(creds) >= 2 else "keywords_credentials_low"])

    if origin_ip_verdict in ("suspicious", "malicious"):
        acc.add(f"Origin IP {origin_ip} flagged by threat intel ({origin_ip_verdict})", WEIGHTS["origin_ip_flagged"])

    breakdown = sorted(acc.items, key=lambda i: -i["points"])
    score = max(0, min(100, sum(i["points"] for i in breakdown)))
    return {"score": score, "verdict": verdict_for(score), "breakdown": breakdown}
