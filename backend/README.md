# Phishing Triage - Backend

FastAPI backend for SOC analysts: upload a suspicious `.eml` / `.msg`, get a full forensic analysis
(envelope, SPF/DKIM/DMARC, spoofing indicators, routing, URLs, attachments, threat intel) and an
explainable 0-100 phishing risk score. The API follows the frontend contract exactly; the frontend
folder is served at `/` and the API lives under `/api`.

```
backend/
  main.py  config.py  database.py  models.py  schemas.py  repository.py  middleware.py  logging_config.py
  services/  ingestion envelope routing authentication urls attachments threat_intel scoring export
             pipeline (orchestrator)  brands (brand/TLD heuristics)  utils
  routers/   analyses stats health
  scripts/make_samples.py     tests/ (pytest + fixtures)     requirements.txt   .env.example
```

## Setup
```bash
cd backend
python3.11 -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                        # edit as needed (all keys optional)
```

## Run
```bash
uvicorn main:app --reload            # http://127.0.0.1:8000  (API docs: /api/docs)
```
The frontend is auto-detected at `../frontend`, `../FRONTEND/frontend` or `./frontend` (or set `FRONTEND_DIR`). Without it, `/` returns a small JSON notice.

## Connect the frontend
The frontend ships with `USE_MOCK = false` and `API_BASE_URL = "/api"` (same origin, served by this app), so no change is needed.
To run the frontend elsewhere, use `API_BASE_URL = "http://127.0.0.1:8000/api"` and add its origin to `CORS_ORIGINS`.

## curl examples
```bash
python scripts/make_samples.py                      # creates tests/fixtures/*.eml
curl -s localhost:8000/api/health
curl -s -F "file=@tests/fixtures/phishing_spoofed.eml" localhost:8000/api/analyze          # 201, full JSON
curl -s "localhost:8000/api/analyses?page=1&limit=10&verdict=malicious&q=invoice"
curl -s localhost:8000/api/analyses/<id>
curl -s -OJ "localhost:8000/api/analyses/<id>/export?format=pdf"                            # json | csv | pdf
curl -s -X DELETE -i localhost:8000/api/analyses/<id>                                       # 204
curl -s localhost:8000/api/stats
```
Errors are always `{"detail": "message"}`: 400 empty/no filename, 413 too large, 415 wrong type or content, 422 unparseable/invalid parameters.

## Tests
```bash
pytest -q
```
`tests/test_services.py` exercises every service and the full pipeline on the three fixtures (no network).
`tests/test_api.py` drives every endpoint through FastAPI's `TestClient`. Tests force offline mode (no DNS, geo-IP or threat-intel calls).

## Free API keys (all optional - missing keys give verdict `unknown`, never an error)
| Service | Used for | Get a key | Setting |
|---|---|---|---|
| VirusTotal v3 | file hashes, URLs, domains | https://www.virustotal.com/gui/join-us (free: 4 req/min) | `VT_API_KEY` |
| abuse.ch URLhaus / MalwareBazaar | known-malicious URLs / hashes | https://auth.abuse.ch/ (free Auth-Key) | `URLHAUS_ENABLED`, `MALWAREBAZAAR_ENABLED`, `ABUSECH_AUTH_KEY` |
| AbuseIPDB | origin-IP reputation | https://www.abuseipdb.com/register | `ABUSEIPDB_KEY` |

If a source answers 401/403 it is disabled until restart (one warning logged). VirusTotal calls pass through a
sliding-window limiter (default 4/min, burst allowed); a lookup that would have to wait longer than
`VT_MAX_WAIT_SECONDS` is skipped, so one upload never hangs for minutes. Attachment hashes get quota priority,
then flagged URLs. Results are cached in memory for an hour. `TI_BUDGET_SECONDS` caps total intel time per analysis.

## Behaviour notes
- **Scoring** weights live in `WEIGHTS` / `CAPS` / `THRESHOLDS` at the top of `services/scoring.py`. Verdict: 0-29 clean, 30-69 suspicious, 70-100 malicious. Every point appears in `risk.breakdown`.
- **Heuristic URL verdicts**: with no intel hit, a URL that is IP-based, a lookalike, has mismatched link text, etc. is reported `suspicious` with `source` `heuristic` (or `VirusTotal+heuristic`); URLs with nothing to report are `unknown`.
- **Live DNS** (`USE_LIVE_DNS=true`): only used when headers carry no result. SPF is evaluated for the *origin IP* (an approximation when several relays were involved), DMARC from `_dmarc.<domain>`, DKIM verified with dkimpy (needs the original `.eml` bytes, so not for `.msg`).
- **Geo-IP** uses ip-api.com (free, plain HTTP). Set `GEOIP_ENABLED=false` to stay fully offline.
- **Additive response fields** beyond the contract (safe to ignore): `envelope.return_path`, `routing[].delay_seconds`, `routing[].is_origin`, `urls[].flags`, `attachments[].flags`.
- **Hostile input**: size/type/magic-byte validation, body-size middleware (413 before buffering), header/part/attachment/URL caps, no HTML returned (text only), control and bidi characters stripped, attachments held in memory only and never executed; archives are listed (central directory), never decompressed. Links are never fetched. Starlette may spool the *uploaded .eml itself* to a temp file when it is larger than 1 MB; attachments are never written.
- Logs are JSON lines; configured secrets and key-like values are masked.
- Data is stored in SQLite (`DB_URL`); each analysis is the full JSON plus indexed summary columns.
