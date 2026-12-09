"""Human-readable explanation of a verdict ("why is this e-mail phishing?").

Builds, from an analysis result, a plain-language summary plus one finding per piece of evidence
(authentication, spoofing, URLs, attachments + hash threat intel, content, origin IP). Every finding
says *what* was observed, *why it matters* and how many risk points it contributed, so an analyst can
defend the verdict without reverse-engineering the score. Purely deterministic, no network.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Optional

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# --- what each technical signal means, in analyst language ----------------------------------
_AUTH_TEXT = {
    ("spf", "fail"): ("SPF failed",
                      "The server that delivered this message is NOT authorised by the sender's domain to send its "
                      "mail. Forged senders typically fail SPF."),
    ("spf", "softfail"): ("SPF soft-fail",
                          "The sending server is probably not authorised by the sender's domain (~all). Weak sign of "
                          "spoofing on its own, stronger together with other failures."),
    ("dkim", "fail"): ("DKIM signature invalid",
                       "The message carries a DKIM signature that does not verify: it was altered in transit or the "
                       "signature was forged."),
    ("dkim", "none"): ("No DKIM signature",
                       "The message is not cryptographically signed, so nothing proves it really came from the "
                       "domain shown in From."),
    ("dmarc", "fail"): ("DMARC failed",
                        "The From domain's own policy says this message is not legitimate: neither SPF nor DKIM "
                        "aligns with the visible sender. This is the strongest header sign of a spoofed sender."),
}

_SPOOF_TEXT = {
    "return_path": "The bounce address (Return-Path) belongs to a different domain than the visible sender, "
                   "a common sign that the From address was forged.",
    "reply_to": "Replies would go to a different domain than the visible sender, so the attacker receives the "
                "victim's answer while impersonating someone else (typical in BEC / invoice fraud).",
    "display_name": "The display name claims to be a person or brand that the actual sending address does not "
                    "belong to; most mail clients only show the display name.",
    "freemail_company": "A company or brand name is used with a free webmail address, which a real organisation "
                        "would not do for official mail.",
    "lookalike": "The sender domain imitates a well-known brand with swapped or added characters to fool the "
                 "reader at a glance.",
    "punycode": "The domain uses non-ASCII (punycode) characters that can render identically to a trusted domain "
                "(homograph attack).",
}

_URL_FLAG_TEXT = {
    "ip_based": "the link points to a raw IP address instead of a domain; legitimate services almost never do this",
    "shortener": "the real destination is hidden behind a URL shortener",
    "suspicious_tld": "the domain uses a top-level domain that is heavily abused for phishing",
    "punycode": "the host uses punycode / look-alike Unicode characters",
    "lookalike": "the domain imitates a known brand (typosquatting)",
    "userinfo": "the URL contains an '@' trick so the visible part before '@' is not the real host",
    "anchor_mismatch": "the visible link text shows a different domain than where the link really goes",
    "form_action": "an HTML form in the e-mail posts data directly to this address (credential harvesting)",
}

_ATT_FLAG_TEXT = {
    "double_extension": "double extension (e.g. invoice.pdf.exe) to look like a document while being executable",
    "rtlo_spoof": "a hidden right-to-left Unicode character reverses part of the filename to disguise the real "
                  "extension",
    "padded_extension": "spaces pad the filename so the real extension is pushed out of view",
    "disguised_executable": "the file content is a Windows/Linux executable although the name says otherwise",
    "magic_mismatch": "the file content (magic bytes) does not match its extension",
    "encrypted_archive": "password-protected archive, used to stop mail gateways from scanning the content",
    "archive_dangerous_content": "the archive contains executable or script files",
    "contains_macros": "the Office document contains VBA macros, a classic malware-delivery technique",
    "eicar_test_file": "the file contains the EICAR anti-virus test signature",
}

_RECOMMENDATIONS = {
    "malicious": [
        "Do not click any link, open any attachment or reply to this message.",
        "Block the sender address/domain and the malicious URLs/hashes (see IOCs) on the mail gateway, proxy and EDR.",
        "Search mailboxes for other copies (same sender, subject, URLs or attachment hashes) and purge them.",
        "If anyone clicked or entered credentials: reset the password, revoke sessions and check for MFA changes.",
    ],
    "suspicious": [
        "Treat the message as untrusted until verified: do not use its links or attachments.",
        "Verify the request with the supposed sender through a known, separate channel (phone, official site).",
        "Review the flagged indicators below; escalate if any is confirmed malicious.",
    ],
    "clean": [
        "No strong phishing indicators were found. Normal caution still applies.",
        "If the user reported it, check whether the request itself is unusual (payments, credentials, urgency).",
    ],
    "unknown": ["Not enough evidence for a verdict; review the message manually."],
}


def _points(breakdown: Sequence[Mapping], match) -> int:
    return sum(int(b.get("points", 0) or 0) for b in breakdown if match(str(b.get("factor", ""))))


def _sev_from_points(points: int, default: str = "low") -> str:
    if points >= 25:
        return "critical"
    if points >= 15:
        return "high"
    if points >= 8:
        return "medium"
    return default if points == 0 else "low"


def _intel_sentence(entries: Sequence[Mapping]) -> list[str]:
    """One evidence line per threat-intel source that returned something meaningful."""
    lines = []
    for e in entries or []:
        status, src = e.get("status"), e.get("source") or "threat intel"
        label = f" ({e['label']})" if e.get("label") else ""
        if status in ("malicious", "suspicious"):
            ratio = f"{e.get('detections', 0)}/{e.get('total_engines', 0)} engines" if e.get("total_engines", 0) > 1 \
                else "listed as malware"
            lines.append(f"{src}: {status.upper()} - {ratio}{label}")
        elif status == "clean":
            lines.append(f"{src}: no detections{label}")
        elif status == "known_good":
            lines.append(f"{src}: hash is a known legitimate file{label}")
        elif status == "not_found":
            lines.append(f"{src}: hash never seen before")
    return lines


def _attack_types(result: Mapping, signals: set[str]) -> list[str]:
    types = []
    if "credential_language" in signals or "form_action" in signals or "lookalike_url" in signals:
        types.append("Credential phishing (fake login / account-verification page)")
    if "bad_attachment" in signals:
        types.append("Malware delivery via attachment")
    if "reply_to" in signals and "bad_attachment" not in signals and "bad_url" not in signals:
        types.append("Business e-mail compromise / reply-chain fraud (attacker wants a reply)")
    if "spoofed" in signals and not types:
        types.append("Sender impersonation (spoofing)")
    return types


def build_explanation(result: Mapping[str, Any], indicator_kinds: Optional[Sequence[str]] = None) -> dict:
    """Return ``{"headline", "summary", "attack_types", "findings": [...], "positives", "recommendations"}``.

    ``result`` is the analysis dictionary (URLs may still carry the internal ``reasons`` dict);
    ``indicator_kinds`` are the spoofing-indicator kinds in the same order as
    ``authentication.spoofing_indicators`` (guessed from the wording when absent, e.g. for old results).
    Findings are sorted most severe first.
    """
    risk = result.get("risk") or {}
    verdict = str(risk.get("verdict") or "unknown")
    score = int(risk.get("score") or 0)
    breakdown = risk.get("breakdown") or []
    auth = result.get("authentication") or {}
    env = result.get("envelope") or {}
    findings: list[dict] = []
    positives: list[str] = []
    signals: set[str] = set()

    def add(category: str, title: str, detail: str, evidence: Optional[list[str]] = None, points: int = 0,
            severity: Optional[str] = None) -> None:
        findings.append({"category": category, "severity": severity or _sev_from_points(points),
                         "title": title, "detail": detail, "evidence": [str(e) for e in (evidence or []) if e][:10],
                         "points": int(points)})

    # -- 1. sender authentication -----------------------------------------------------------------
    for proto in ("spf", "dkim", "dmarc"):
        value = str(auth.get(proto) or "none")
        if (proto, value) in _AUTH_TEXT:
            title, detail = _AUTH_TEXT[(proto, value)]
            pts = _points(breakdown, lambda f, p=proto.upper(): f.startswith(p + " "))
            add("authentication", title, detail, [f"{proto.upper()} result: {value}"], pts)
            if value == "fail":
                signals.add("spoofed")
        elif value == "pass":
            positives.append(f"{proto.upper()} passed")

    # -- 2. spoofing indicators ---------------------------------------------------------------------
    indicators = list(auth.get("spoofing_indicators") or [])
    kinds = list(indicator_kinds or [])
    for i, text in enumerate(indicators):
        kind = kinds[i] if i < len(kinds) else None
        if kind is None:  # older results: guess the kind from the wording
            low = text.lower()
            kind = next((k for k, w in (("return_path", "return-path"), ("reply_to", "reply-to"),
                                        ("punycode", "punycode"), ("freemail_company", "free"),
                                        ("display_name", "display name"), ("lookalike", "")) if w in low), "lookalike")
        signals.add("spoofed")
        if kind == "reply_to":
            signals.add("reply_to")
        pts = _points(breakdown, lambda f, t=text: f == t[:300])
        add("spoofing", "Sender impersonation: " + kind.replace("_", " "), _SPOOF_TEXT.get(kind, _SPOOF_TEXT["lookalike"]),
            [text], pts, _sev_from_points(pts, default="medium"))
    if not indicators and env.get("from"):
        positives.append("No sender-spoofing indicators")

    # -- 3. URLs (one finding per host, all its links as evidence) ----------------------------------------
    by_host: dict[str, list[Mapping]] = {}
    for url in result.get("urls") or []:
        if url.get("verdict") in ("malicious", "suspicious"):
            by_host.setdefault(str(url.get("domain") or url.get("url")), []).append(url)
    for label, group in by_host.items():
        v = "malicious" if any(u.get("verdict") == "malicious" for u in group) else "suspicious"
        flags: list[str] = []
        reasons: dict = {}
        evidence = [f"URL: {u.get('url')}" for u in group]
        for u in group:
            for f in u.get("flags") or []:
                if f not in flags:
                    flags.append(f)
                    reasons.setdefault(f, (u.get("reasons") or {}).get(f))
            if u.get("source") and u.get("total_engines"):
                evidence.append(f"Threat intel ({u.get('source')}): {u.get('detections', 0)}/"
                                f"{u.get('total_engines')} detections")
        evidence += [f"{reasons.get(f) or f.replace('_', ' ')}: {_URL_FLAG_TEXT[f]}" if f in _URL_FLAG_TEXT
                     else reasons.get(f) or f for f in flags]
        pts = _points(breakdown, lambda f, l=label: ("URL: " + l + " (") in f)
        signals.add("bad_url")
        if "lookalike" in flags or "anchor_mismatch" in flags:
            signals.add("lookalike_url")
        if "form_action" in flags:
            signals.add("form_action")
        if v == "malicious":
            detail = (f"Threat-intelligence sources report {label} as malicious. Clicking it would take the user to a "
                      "known phishing or malware site.")
        else:
            detail = (f"The link to {label} shows typical phishing-link tricks. It is where the victim is meant to "
                      "click, so it is the payload of this e-mail.")
        add("url", f"{'Malicious' if v == 'malicious' else 'Suspicious'} link: {label}", detail, evidence, pts,
            "critical" if v == "malicious" else None)

    # -- 4. attachments + hash reputation -----------------------------------------------------------------
    for att in result.get("attachments") or []:
        name = att.get("filename") or "attachment"
        flags = list(att.get("flags") or [])
        intel = att.get("threat_intel") or []
        evidence = [f"SHA-256: {att.get('sha256')}", f"MD5: {att.get('md5')}"]
        evidence += [_ATT_FLAG_TEXT[f] for f in flags if f in _ATT_FLAG_TEXT]
        if att.get("dangerous_extension"):
            evidence.append(f"'{att.get('extension')}' files can execute code when opened")
        evidence += _intel_sentence(intel)
        if intel and all(e.get("status") == "not_configured" for e in intel):
            evidence.append("Hash reputation not checked: no threat-intel API key configured "
                            "(set VT_API_KEY / ABUSECH_AUTH_KEY) - use the report links to check it manually")
        pts = _points(breakdown, lambda f, n=name: f.endswith(": " + n))
        v = att.get("verdict")
        hits = [e for e in intel if e.get("status") in ("malicious", "suspicious")]
        if v == "malicious":
            signals.add("bad_attachment")
            if hits:
                families = sorted({e["label"] for e in hits if e.get("label")})
                detail = (f"The hash of '{name}' is known to threat-intelligence sources as malicious"
                          + (f" ({', '.join(families)})" if families else "") + ". Opening it would infect the device.")
            else:
                detail = (f"Static analysis of '{name}' found malicious content or a file built to trick the user "
                          "into running it.")
            add("attachment", f"Malicious attachment: {name}", detail, evidence, pts, "critical")
        elif v == "suspicious":
            signals.add("bad_attachment")
            add("attachment", f"Suspicious attachment: {name}",
                f"'{name}' uses techniques to disguise what it really is or to run code. No legitimate business "
                "reason requires sending files like this by e-mail.", evidence, pts)
        elif intel:
            looked_up = [e.get("source") for e in intel if e.get("status") not in ("not_configured", "error")]
            if looked_up:
                positives.append(f"Attachment '{name}' hash checked on {', '.join(looked_up)}: no detections")

    # -- 5. content -------------------------------------------------------------------------------------------
    for b in breakdown:
        factor = str(b.get("factor", ""))
        if factor.startswith("Urgency language"):
            add("content", "Pressure / urgency wording",
                "The text pushes the reader to act immediately (deadlines, threats of suspension). Urgency is used "
                "to stop the victim from thinking or verifying.", [factor.split(": ", 1)[-1]], int(b.get("points", 0)))
        elif factor.startswith("Credential-harvesting"):
            signals.add("credential_language")
            add("content", "Asks for credentials or payment data",
                "The text asks the reader to log in, verify an account or provide sensitive data. Legitimate "
                "organisations do not ask for this through an e-mail link.", [factor.split(": ", 1)[-1]],
                int(b.get("points", 0)))
        elif factor.startswith("Origin IP"):
            add("reputation", "Sending server has a bad reputation",
                "The IP address that injected this message into the mail system is reported for abuse.",
                [factor], int(b.get("points", 0)))

    findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), -f["points"]))
    attack_types = _attack_types(result, signals)

    # -- headline + summary -------------------------------------------------------------------------------------
    if verdict == "malicious":
        headline = f"Phishing - MALICIOUS ({score}/100)"
    elif verdict == "suspicious":
        headline = f"Likely phishing - SUSPICIOUS ({score}/100)"
    elif verdict == "clean":
        headline = f"No phishing detected - CLEAN ({score}/100)"
    else:
        headline = f"Undetermined ({score}/100)"

    if findings:
        top = [f["title"] for f in findings[:4]]
        summary = (f"This e-mail was classified as {verdict.upper()} with a risk score of {score}/100 because of "
                   f"{len(findings)} finding(s). The most important: " + "; ".join(top) + ".")
        if attack_types:
            summary += " The pattern matches: " + "; ".join(attack_types) + "."
    else:
        summary = (f"This e-mail was classified as {verdict.upper()} (score {score}/100): no phishing indicators were "
                   "found in the sender authentication, links, attachments or wording.")

    return {"headline": headline, "summary": summary, "attack_types": attack_types, "findings": findings,
            "positives": positives, "recommendations": list(_RECOMMENDATIONS.get(verdict, _RECOMMENDATIONS["unknown"]))}
