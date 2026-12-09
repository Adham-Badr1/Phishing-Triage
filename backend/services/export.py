"""Report builders: JSON, IOC-oriented CSV and PDF (reportlab).

URLs are defanged in the PDF and in the CSV ``value_defanged`` column so a report can be opened
or pasted without anybody accidentally following a link. CSV cells that start with ``= + - @`` are
prefixed with an apostrophe to neutralise spreadsheet formula injection.
"""
from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Optional
from xml.sax.saxutils import escape

from services.routing import is_public_ip
from services.utils import addr_domain, parse_address

MEDIA_TYPES = {"json": "application/json", "csv": "text/csv; charset=utf-8", "pdf": "application/pdf"}


def defang(value: str) -> str:
    """``http://evil.com/x`` -> ``hxxp://evil[.]com/x`` (also defangs bare domains / IPs)."""
    value = re.sub(r"(?i)^(h)tt(ps?)://", r"\1xx\2://", value)
    match = re.match(r"^((?:hxxps?|ftp)://)([^/?#]*)(.*)$", value, re.I | re.S)
    if match:
        return match.group(1) + match.group(2).replace(".", "[.]") + match.group(3)
    return value.replace(".", "[.]")


def build_json(result: dict) -> bytes:
    """Pretty-printed JSON of the stored analysis."""
    return json.dumps(result, indent=2, ensure_ascii=False).encode("utf-8")


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def build_csv(result: dict) -> bytes:
    """One row per indicator of compromise (sender, IPs, URLs, domains, attachment hashes)."""
    rows: list[list[Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(ioc_type: str, value: Optional[str], verdict: str = "", detections: Any = "", engines: Any = "",
            source: Any = "", context: str = "") -> None:
        if not value or (ioc_type, value) in seen:
            return
        seen.add((ioc_type, value))
        defanged = defang(value) if ioc_type in ("url", "domain", "ip") else value
        rows.append([result.get("id"), ioc_type, value, defanged, verdict, detections, engines, source, context])

    env = result.get("envelope") or {}
    for header, label in (("from", "sender"), ("reply_to", "reply_to"), ("return_path", "return_path")):
        _, addr = parse_address(env.get(header))
        if addr:
            add("email", addr, context=f"{label} address")
            add("domain", addr_domain(addr), context=f"{label} domain")
    for hop in result.get("routing") or []:
        if is_public_ip(hop.get("ip")):
            add("ip", hop["ip"], context=("origin IP, " if hop.get("is_origin") else "") + f"hop {hop.get('hop')}")
    for url in result.get("urls") or []:
        add("url", url.get("url"), url.get("verdict", ""), url.get("detections", ""), url.get("total_engines", ""),
            url.get("source") or "", ",".join(url.get("flags") or []))
        add("domain", url.get("domain"), context="URL domain")
    for att in result.get("attachments") or []:
        name, ctx = att.get("filename") or "", ",".join(att.get("flags") or [])
        if att.get("threat_label"):
            ctx = f"{ctx} family={att['threat_label']}".strip()
        for kind in ("sha256", "sha1", "md5"):
            add(kind, att.get(kind), att.get("verdict", ""), att.get("detections", ""), att.get("total_engines", ""),
                att.get("source") or "", f"attachment {name} {ctx}".strip())
        add("filename", name, att.get("verdict", ""), context=ctx)

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(["analysis_id", "ioc_type", "value", "value_defanged", "verdict", "detections",
                     "total_engines", "source", "context"])
    for row in rows:
        writer.writerow([_cell(c) for c in row])
    return buffer.getvalue().encode("utf-8-sig")


def build_pdf(result: dict) -> bytes:
    """Human-readable PDF report."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=8, leading=10, wordWrap="CJK")
    head = ParagraphStyle("head", parent=body, fontName="Helvetica-Bold")
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], spaceBefore=10, spaceAfter=4)
    verdict_colors = {"clean": "#198754", "suspicious": "#b58100", "malicious": "#c62828", "unknown": "#6c757d"}

    def p(text: Any, style=body, multiline: bool = False) -> Paragraph:
        raw = "" if text is None else str(text)
        raw = raw.encode("latin-1", "replace").decode("latin-1")  # core PDF fonts are Latin-1 only
        markup = escape(raw)
        return Paragraph(markup.replace("\n", "<br/>") if multiline else markup, style)

    def table(data: list[list[Any]], widths: list[float], header: bool = True) -> Table:
        cells = [[p(c, head if header and r == 0 else body) for c in row] for r, row in enumerate(data)]
        t = Table(cells, colWidths=widths, repeatRows=1 if header else 0)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]
        if header:
            style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")))
        t.setStyle(TableStyle(style))
        return t

    width = A4[0] - 30 * mm
    risk, env = result.get("risk") or {}, result.get("envelope") or {}
    auth = result.get("authentication") or {}
    verdict = str(risk.get("verdict", "unknown"))

    story: list[Any] = [
        p("Phishing Triage - Analysis Report", styles["Title"]),
        table([["Analysis ID", result.get("id")], ["File", result.get("filename")],
               ["Analyzed at", result.get("analyzed_at")]], [35 * mm, width - 35 * mm], header=False),
        Spacer(1, 6),
        Paragraph(f'Risk score: <b>{int(risk.get("score", 0))}/100</b> - verdict: '
                  f'<font color="{verdict_colors.get(verdict, "#000000")}"><b>{escape(verdict.upper())}</b></font>',
                  styles["Heading3"]),
        table([["Factor", "Points"]] + [[b.get("factor"), b.get("points")] for b in risk.get("breakdown") or []]
              or [["Factor", "Points"]], [width - 20 * mm, 20 * mm]),
    ]
    explanation = result.get("explanation") or {}
    if explanation:
        story += [p("Why this verdict", h2), p(explanation.get("summary"))]
        if explanation.get("attack_types"):
            story.append(p("Attack pattern: " + "; ".join(explanation["attack_types"])))
        rows = [["Severity", "Finding", "Why it matters / evidence", "Pts"]]
        for f in explanation.get("findings") or []:
            rows.append([str(f.get("severity", "")).upper(), f.get("title"),
                         "\n".join([f.get("detail") or ""] + ["- " + ("URL: " + defang(e[5:]) if e.startswith("URL: ") else e) for e in f.get("evidence") or []]), f.get("points")])
        if len(rows) > 1:
            story.append(Spacer(1, 4))
            cells = [[p(c, head if r == 0 else body, multiline=True) for c in row] for r, row in enumerate(rows)]
            t = Table(cells, colWidths=[18 * mm, 42 * mm, width - 70 * mm, 10 * mm], repeatRows=1)
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                   ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee"))]))
            story.append(t)
        if explanation.get("recommendations"):
            story += [p("Recommended actions", head)] + [p(f"- {r}") for r in explanation["recommendations"]]
    story += [
        p("Envelope", h2),
        table([[k, env.get(k)] for k in ("from", "reply_to", "to", "subject", "date", "message_id", "return_path")],
              [30 * mm, width - 30 * mm], header=False),
        p("Authentication", h2),
        table([["SPF", "DKIM", "DMARC"], [auth.get("spf"), auth.get("dkim"), auth.get("dmarc")]], [width / 3] * 3),
    ]
    if auth.get("spoofing_indicators"):
        story += [Spacer(1, 4)] + [p(f"- {i}") for i in auth["spoofing_indicators"]]

    story.append(p("Routing (oldest to newest)", h2))
    hops = result.get("routing") or []
    story.append(table([["#", "From", "By", "IP", "Timestamp", "Country"]] + [
        [h.get("hop"), h.get("from"), h.get("by"), h.get("ip"), h.get("timestamp"), h.get("country")] for h in hops],
        [8 * mm, 40 * mm, 40 * mm, 30 * mm, 38 * mm, width - 156 * mm]) if hops else p("No Received headers found."))

    story.append(p("URLs (defanged)", h2))
    urls = result.get("urls") or []
    story.append(table([["URL", "Verdict", "Det.", "Source"]] + [
        [defang(u.get("url") or ""), u.get("verdict"), f"{u.get('detections', 0)}/{u.get('total_engines', 0)}",
         u.get("source")] for u in urls],
        [width - 70 * mm, 22 * mm, 16 * mm, 32 * mm]) if urls else p("No URLs found."))

    story.append(p("Attachments", h2))
    atts = result.get("attachments") or []
    story.append(table([["File", "Size", "SHA-256 / MD5", "Verdict", "Flags"]] + [
        [a.get("filename"), a.get("size_bytes"), f"{a.get('sha256')}\n{a.get('md5')}", a.get("verdict"),
         ", ".join(a.get("flags") or []) + (" dangerous-ext" if a.get("dangerous_extension") else "")] for a in atts],
        [34 * mm, 14 * mm, width - 112 * mm, 18 * mm, 46 * mm]) if atts else p("No attachments."))
    intel_rows = [[a.get("filename"), e.get("source"), str(e.get("status", "")).replace("_", " "),
                   f"{e.get('detections', 0)}/{e.get('total_engines', 0)}" if e.get("total_engines") else "-",
                   e.get("label") or "-"] for a in atts for e in a.get("threat_intel") or []]
    if intel_rows:
        story += [p("Attachment hash reputation (threat intelligence)", h2),
                  table([["File", "Source", "Result", "Det.", "Family / label"]] + intel_rows,
                        [40 * mm, 32 * mm, 26 * mm, 16 * mm, width - 114 * mm])]

    story += [p("Body text (excerpt)", h2), p((env.get("body_text") or "")[:1500], body, multiline=True)]

    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                      bottomMargin=15 * mm, title=f"Phishing Triage {result.get('id')}").build(story)
    return out.getvalue()


def export_analysis(result: dict, fmt: str) -> tuple[bytes, str, str]:
    """Return ``(content, media_type, filename)`` for ``fmt`` in json | csv | pdf."""
    builders = {"json": build_json, "csv": build_csv, "pdf": build_pdf}
    if fmt not in builders:
        raise ValueError(f"unsupported export format: {fmt}")
    return builders[fmt](result), MEDIA_TYPES[fmt], f"phishing-triage-{result.get('id')}.{fmt}"
