"""End-to-end API tests (need fastapi, httpx, sqlalchemy installed)."""
import pytest
from fastapi.testclient import TestClient

from helpers import fixture_bytes


@pytest.fixture(scope="module")
def client():
    from main import app

    with TestClient(app) as c:
        yield c


def _upload(client, name, content=None, filename=None):
    return client.post("/api/analyze", files={"file": (filename or name, content if content is not None else fixture_bytes(name), "message/rfc822")})


def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok", "version": "1.0.0"}


def test_analyze_contract(client):
    r = _upload(client, "phishing_spoofed.eml")
    assert r.status_code == 201
    body = r.json()
    assert set(["id", "filename", "analyzed_at", "risk", "envelope", "authentication", "routing", "urls", "attachments"]) <= set(body)
    assert "from" in body["envelope"] and "from" in body["routing"][0]
    assert body["risk"]["verdict"] in ("clean", "suspicious", "malicious", "unknown")
    assert body["authentication"]["spf"] in ("pass", "fail", "softfail", "neutral", "none")


def test_get_list_filter_export_delete(client):
    clean = _upload(client, "clean.eml").json()
    mal = _upload(client, "malicious_attachment.eml").json()
    got = client.get(f"/api/analyses/{clean['id']}")
    assert got.status_code == 200 and got.json()["id"] == clean["id"]

    listing = client.get("/api/analyses?page=1&limit=10&verdict=&q=").json()
    assert listing["total"] >= 2 and {"id", "filename", "sender", "subject", "risk_score", "verdict", "analyzed_at"} <= set(listing["items"][0])
    assert all(i["verdict"] == "malicious" for i in client.get("/api/analyses?verdict=malicious").json()["items"])
    assert client.get("/api/analyses?q=Meeting").json()["total"] >= 1
    assert client.get("/api/analyses?verdict=bogus").status_code == 422

    for fmt, ctype in (("json", "application/json"), ("csv", "text/csv"), ("pdf", "application/pdf")):
        r = client.get(f"/api/analyses/{mal['id']}/export?format={fmt}")
        assert r.status_code == 200 and r.headers["content-type"].startswith(ctype)
        assert f"{mal['id']}.{fmt}" in r.headers["content-disposition"]
    assert client.get(f"/api/analyses/{mal['id']}/export?format=xml").status_code == 422

    assert client.delete(f"/api/analyses/{clean['id']}").status_code == 204
    r = client.get(f"/api/analyses/{clean['id']}")
    assert r.status_code == 404 and isinstance(r.json()["detail"], str)
    assert client.delete(f"/api/analyses/{clean['id']}").status_code == 404


def test_stats(client):
    _upload(client, "clean.eml")
    s = client.get("/api/stats").json()
    assert s["total"] >= 1 and set(s["verdict_distribution"]) == {"clean", "suspicious", "malicious", "unknown"}
    assert len(s["over_time"]) == 14 and s["last_24h"] >= 1 and isinstance(s["avg_score"], float)


def test_upload_errors(client):
    assert _upload(client, "x", b"hello", "notes.txt").status_code == 415
    assert _upload(client, "x", b"", "empty.eml").status_code == 400
    assert _upload(client, "x", b"%PDF-1.4\x00\x01", "fake.eml").status_code == 415
    assert _upload(client, "x", b"From: a@b.co\n" + b"A" * (2 * 1024 * 1024), "big.eml").status_code == 413
    r = client.post("/api/analyze")
    assert r.status_code == 422 and isinstance(r.json()["detail"], str)
