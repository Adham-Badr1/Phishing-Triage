"""Unit tests for the analysis services (no network, no FastAPI needed)."""
from helpers import analyze, fixture_bytes, run
from services import attachments, brands, scoring, urls
from services.authentication import parse_authentication_results, detect_spoofing
from services.envelope import EnvelopeData, extract_envelope, html_to_text
from services.export import build_csv, build_json, build_pdf, defang
from services.ingestion import IngestionError, NormalizedEmail, RawAttachment, load_email
from services.routing import parse_routing
from services.utils import clean_str


def _raises(status, func, *args):
    try:
        func(*args)
    except IngestionError as exc:
        assert exc.status_code == status, (exc.status_code, exc.message)
        return
    raise AssertionError("IngestionError not raised")


# ---- ingestion / envelope -------------------------------------------------
def test_ingestion_validation():
    _raises(415, load_email, "x.txt", b"hello")
    _raises(400, load_email, "x.eml", b"")
    _raises(415, load_email, "x.eml", b"%PDF-1.4 binary")
    _raises(415, load_email, "x.msg", b"From: a@b.c\n\nbody")
    _raises(415, load_email, "x.eml", b"just some text without headers at all")
    _raises(413, load_email, "x.eml", b"From: a@b.c\n" + b"A" * (2 * 1024 * 1024))


def test_envelope_clean():
    email = load_email("clean.eml", fixture_bytes("clean.eml"))
    env = extract_envelope(email)
    assert "alice@example.org" in env.from_ and env.subject == "Meeting notes from Tuesday"
    assert env.message_id == "<clean-001@example.org>" and "team wiki" in env.body_text


def test_html_only_body_is_text():
    raw = b"From: a@b.co\nSubject: s\nContent-Type: text/html\n\n<html><script>x()</script><p>Hi <b>there</b></p></html>"
    env = extract_envelope(load_email("h.eml", raw))
    assert env.body_text == "Hi there" and "<" not in env.body_text


def test_clean_str_strips_control_chars():
    assert clean_str("a\x00b\x1b[31mc\u202e") == "a b [31mc"


def test_malformed_email_gives_partial_result():
    raw = b"Subject: only a subject\nX-Broken\n\x01\x02 garbage"
    env = extract_envelope(load_email("m.eml", raw))
    assert env.subject == "only a subject" and env.from_ is None


# ---- routing ---------------------------------------------------------------
def test_routing_order_delay_origin():
    email = load_email("p.eml", fixture_bytes("phishing_spoofed.eml"))
    hops, origin = parse_routing(email.headers)
    assert [h.hop for h in hops] == [1, 2] and origin == "45.9.148.12"
    assert hops[0].is_origin and hops[1].delay_seconds == 28 and hops[1].ip == "198.18.0.9"


def test_routing_private_ip_not_origin():
    email = load_email("c.eml", fixture_bytes("clean.eml"))
    hops, origin = parse_routing(email.headers)
    assert hops[0].ip == "10.1.1.5" and origin == "93.184.216.34"


# ---- authentication ----------------------------------------------------------
def test_parse_authentication_results():
    headers = [("Authentication-Results", "mx; spf=softfail smtp.mailfrom=x; dkim=pass header.d=a; dkim=fail header.d=b; dmarc=bestguesspass"),
               ("Authentication-Results", "forged; spf=pass")]
    assert parse_authentication_results(headers) == {"spf": "softfail", "dkim": "pass", "dmarc": "pass"}


def test_spoofing_indicators():
    env = EnvelopeData(from_='"PayPal" <x@gmail.com>', reply_to="a@paypa1.com", return_path="<b@other.org>")
    kinds = {i.kind for i in detect_spoofing(env)}
    assert {"display_name", "reply_to", "return_path", "lookalike", "freemail_company"} <= kinds
    assert detect_spoofing(EnvelopeData(from_="Bob <bob@example.org>", return_path="<bob@example.org>")) == []
    punycode = detect_spoofing(EnvelopeData(from_="x <a@xn--pypal-4ve.com>"))
    assert any(i.kind == "punycode" for i in punycode)


def test_lookalike_heuristics():
    assert brands.check_lookalike("paypa1.com").kind == "homoglyph"
    assert brands.check_lookalike("paypal-secure.xyz").brand == "paypal"
    assert brands.check_lookalike("login.paypal.evil.net").kind == "brand-in-subdomain"
    for ok in ("paypal.com", "mail.google.com", "pineapple.com", "amazon.de", "example.org"):
        assert brands.check_lookalike(ok) is None, ok


# ---- urls ---------------------------------------------------------------------
def test_url_extraction_defang_dedupe_flags():
    text = "see hxxps://evil[.]example[.]xyz/login. and http://192.168.1.9/a and https://bit.ly/abc, https://bit.ly/abc"
    html = "<a href='http://paypal.com.evil.top/x'>https://www.paypal.com</a><img src='http://t.example.org/p.gif'>"
    found, total = urls.extract_urls([text], [html])
    by_url = {u.url: u for u in found}
    assert "https://evil.example.xyz/login" in by_url and "suspicious_tld" in by_url["https://evil.example.xyz/login"].flags
    assert "ip_based" in by_url["http://192.168.1.9/a"].flags
    assert sum(1 for u in found if u.domain == "bit.ly") == 1 and "shortener" in by_url["https://bit.ly/abc"].flags
    mismatch = by_url["http://paypal.com.evil.top/x"]
    assert "anchor_mismatch" in mismatch.flags and "lookalike" in mismatch.flags


def test_url_cap_prefers_flagged():
    links = " ".join(f"https://site{i}.example.org/p" for i in range(80)) + " http://10.0.0.1/evil"
    found, total = urls.extract_urls([links], [])
    assert total == 81 and len(found) == 50 and any(u.domain == "10.0.0.1" for u in found)


def test_non_http_schemes_ignored():
    found, _ = urls.extract_urls([], ["<a href='javascript:alert(1)'>x</a><a href='mailto:a@b.co'>m</a>"])
    assert found == []


# ---- attachments -----------------------------------------------------------------
def test_attachment_flags_and_hashes():
    pdf_exe = RawAttachment("invoice.pdf.exe", "application/octet-stream", b"MZ" + b"\x00" * 10)
    fake_pdf = RawAttachment("report.pdf", "application/pdf", b"MZ\x90\x00")
    eicar = RawAttachment("t.txt", "text/plain", fixture_bytes("malicious_attachment.eml")[:0] + b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    rlo = RawAttachment("photo\u202egpj.exe", "image/jpeg", b"x")
    a, b, c, d = run(attachments.inspect_attachments([pdf_exe, fake_pdf, eicar, rlo]))
    assert a.dangerous_extension and "double_extension" in a.flags and len(a.md5) == 32 and len(a.sha256) == 64
    assert "disguised_executable" in b.flags and not b.dangerous_extension
    assert c.local_malicious and "eicar_test_file" in c.flags
    assert "rtlo_spoof" in d.flags and d.filename == "photogpj.exe"


def test_zip_inspection_never_extracts():
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("setup.exe", b"x")
    [info] = run(attachments.inspect_attachments([RawAttachment("a.zip", "application/zip", buf.getvalue())]))
    assert "archive_dangerous_content" in info.flags


# ---- scoring ------------------------------------------------------------------------
def test_scoring_clean_and_caps():
    clean = scoring.compute_risk(spf="pass", dkim="pass", dmarc="pass")
    assert clean["score"] == 0 and clean["verdict"] == "clean"
    many = [("lookalike", f"i{n}") for n in range(6)]
    risk = scoring.compute_risk(spf="pass", dkim="pass", dmarc="pass", indicators=many)
    assert risk["score"] == scoring.CAPS["spoofing"] and risk["verdict"] == "suspicious"
    full = scoring.compute_risk(spf="fail", dkim="fail", dmarc="fail", indicators=many,
                                urls=[{"verdict": "malicious", "domain": "x", "url": "x"}] * 3,
                                attachments=[{"verdict": "malicious", "filename": "a", "dangerous_extension": True,
                                              "flags": ["double_extension"]}])
    assert full["score"] == 100 and sum(b["points"] for b in full["breakdown"]) >= 100


def test_scoring_thresholds():
    assert [scoring.verdict_for(s) for s in (0, 29, 30, 69, 70, 100)] == \
        ["clean", "clean", "suspicious", "suspicious", "malicious", "malicious"]


# ---- full pipeline on fixtures ----------------------------------------------------------
def test_pipeline_clean():
    r = analyze("clean.eml")
    assert r["risk"]["verdict"] == "clean" and r["risk"]["score"] < 30
    assert len(r["id"]) == 8 and r["analyzed_at"].endswith("Z")
    assert r["authentication"]["spf"] == "pass"


def test_pipeline_phishing():
    r = analyze("phishing_spoofed.eml")
    assert r["risk"]["verdict"] == "malicious" and r["authentication"]["dmarc"] == "fail"
    assert r["authentication"]["spoofing_indicators"] and any(u["verdict"] == "suspicious" for u in r["urls"])
    assert all(not u["url"].startswith("hxxp") for u in r["urls"])
    assert "<" not in r["envelope"]["body_text"]
    assert "reasons" not in r["urls"][0]


def test_pipeline_attachment():
    r = analyze("malicious_attachment.eml")
    att = r["attachments"][0]
    assert att["verdict"] == "malicious" and att["dangerous_extension"] and att["extension"] == ".exe"
    assert r["risk"]["verdict"] == "malicious"


# ---- export ---------------------------------------------------------------------------------
def test_exports():
    r = analyze("phishing_spoofed.eml")
    import json
    assert json.loads(build_json(r))["id"] == r["id"]
    csv_text = build_csv(r).decode("utf-8-sig")
    assert csv_text.startswith("analysis_id,ioc_type") and "hxxp://paypa1-secure-login[.]xyz" in csv_text
    pdf = build_pdf(r)
    assert pdf.startswith(b"%PDF") and len(pdf) > 1500
    assert defang("http://a.b/c.d") == "hxxp://a[.]b/c.d"


def test_csv_formula_injection_neutralised():
    r = {"id": "x", "attachments": [{"filename": "=cmd|' /C calc'!A0", "sha256": "a" * 64, "md5": "b" * 32}]}
    assert "'=cmd" in build_csv(r).decode("utf-8-sig")


# ---- verdict explanation & hash threat intel ------------------------------------------------
def test_explanation_phishing_says_why():
    r = analyze("phishing_spoofed.eml")
    exp = r["explanation"]
    assert "MALICIOUS" in exp["headline"] and exp["findings"] and exp["recommendations"]
    cats = {f["category"] for f in exp["findings"]}
    assert {"authentication", "spoofing", "url"} <= cats
    assert any("Credential phishing" in t for t in exp["attack_types"])
    assert all(f["title"] and f["detail"] for f in exp["findings"])
    severities = ["critical", "high", "medium", "low", "info"]
    ranks = [severities.index(f["severity"]) for f in exp["findings"]]
    assert ranks == sorted(ranks)


def test_explanation_clean_and_attachment():
    clean = analyze("clean.eml")["explanation"]
    assert "CLEAN" in clean["headline"] and not clean["findings"] and "SPF passed" in clean["positives"]
    att = analyze("malicious_attachment.eml")
    finding = next(f for f in att["explanation"]["findings"] if f["category"] == "attachment")
    assert finding["severity"] == "critical" and any(att["attachments"][0]["sha256"] in e for e in finding["evidence"])


def test_attachment_hash_report_shape_offline():
    att = analyze("malicious_attachment.eml")["attachments"][0]
    assert len(att["sha1"]) == 40
    sources = {e["source"]: e for e in att["threat_intel"]}
    assert set(sources) == {"VirusTotal", "MalwareBazaar", "CIRCL hashlookup"}
    assert all(e["status"] == "not_configured" for e in sources.values())  # no keys in tests
    assert sources["VirusTotal"]["link"].endswith(att["sha256"])


def test_hash_report_merges_sources(monkeypatch):
    from services import threat_intel as ti_mod

    async def vt(self, sha):
        return ti_mod.IntelResult("malicious", 40, 70, "VirusTotal", label="trojan.agenttesla")

    async def mb(self, sha):
        return ti_mod.IntelResult("unknown", 0, 0, "MalwareBazaar", not_found=True)

    async def circl(self, sha):
        return ti_mod.IntelResult("unknown")  # e.g. timeout

    monkeypatch.setattr(ti_mod.ThreatIntel, "vt_enabled", property(lambda self: True))
    monkeypatch.setattr(ti_mod.ThreatIntel, "malwarebazaar_enabled", property(lambda self: True))
    monkeypatch.setattr(ti_mod.ThreatIntel, "hashlookup_enabled", property(lambda self: True))
    monkeypatch.setattr(ti_mod.ThreatIntel, "vt_hash", vt)
    monkeypatch.setattr(ti_mod.ThreatIntel, "malwarebazaar_hash", mb)
    monkeypatch.setattr(ti_mod.ThreatIntel, "hashlookup_hash", circl)

    async def go():
        async with ti_mod.ThreatIntel() as ti:
            return await ti.hash_report("a" * 64)

    best, entries = run(go())
    assert best.verdict == "malicious" and best.detections == 40
    status = {e["source"]: e["status"] for e in entries}
    assert status == {"VirusTotal": "malicious", "MalwareBazaar": "not_found", "CIRCL hashlookup": "error"}
    assert entries[0]["label"] == "trojan.agenttesla"
