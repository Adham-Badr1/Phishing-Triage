# Phishing Triage

SOC platform for email forensics: upload a suspicious `.eml` / `.msg`, get parsed headers, SPF/DKIM/DMARC
results, spoofing indicators, the Received-hop path, extracted URLs, attachment hashes, threat-intel verdicts
and an explainable 0-100 phishing risk score. Reports can be exported as JSON, CSV and PDF.

```
Phishing-Triage/
  start.bat / start.sh     one-click start (creates the venv, installs, runs the server)
  backend/                 FastAPI app (API under /api, also serves the frontend at /)
  FRONTEND/frontend/       HTML + Bootstrap + vanilla JS dashboard (all libraries bundled in vendor/, works offline)
```

## Run it

**Windows:** double-click `start.bat` (or run it from PowerShell).
**Linux / macOS:** `./start.sh`

Then open **http://127.0.0.1:8000** (API docs: http://127.0.0.1:8000/api/docs).

Manual way (what the script does):

```powershell
cd backend
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env        # optional, every setting has a default
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

No configuration is needed: the backend finds the frontend folder by itself and the frontend talks to the
backend on the same address (`/api`). API keys are optional (see `backend/.env.example`).

## Test it

### 1. Automated backend tests (31 tests, offline)
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest -q
```

### 2. Manual test in the browser
Open http://127.0.0.1:8000/analyze.html, drop one of the files from `backend/tests/fixtures/`, click
**Start Forensic Triage**. Expected results with no API keys configured:

| File | Expected score | Verdict | What you should see |
|---|---|---|---|
| `clean.eml` | 0 | Clean | SPF/DKIM/DMARC pass, no indicators |
| `phishing_spoofed.eml` | 100 | Malicious | SPF/DMARC fail, 5 spoofing indicators, lookalike `paypa1-secure-login.xyz`, IP-based URL, 2 hops |
| `malicious_attachment.eml` | 75 | Malicious | `invoice.pdf.exe`: double extension, magic-byte mismatch, EICAR test string, MD5/SHA-256 |

Then check: the dashboard KPIs and charts update, History filters/search/delete work, and
**Export Report** downloads JSON, CSV and PDF files.

### 3. Command line
```powershell
curl.exe -s http://127.0.0.1:8000/api/health
curl.exe -X POST http://127.0.0.1:8000/api/analyze -F "file=@backend/tests/fixtures/phishing_spoofed.eml"
curl.exe -s http://127.0.0.1:8000/api/stats
curl.exe -s "http://127.0.0.1:8000/api/analyses?verdict=malicious"
```

To get more test emails: `python backend/scripts/make_samples.py`.

## Mock / demo mode
The frontend runs against the real backend by default. To use built-in demo data instead, open **Settings**
and switch on "Mock mode" (the top bar then shows "Demo Mode (mock data)"). Switch it off to return to live data.

## Real threat intelligence (optional)
Without keys, URL/attachment verdicts come from local heuristics only. Add free keys to `backend/.env` to enable
VirusTotal (`VT_API_KEY`), AbuseIPDB (`ABUSEIPDB_KEY`) and abuse.ch (`ABUSECH_AUTH_KEY`), then restart the server.
Note: with `GEOIP_ENABLED=true` (default) the origin IPs of routing hops are sent to ip-api.com for the country
lookup. Set it to `false` for fully offline analysis.

## What changed in this version
**Fixed (blocking):**
- Dashboard and History expected a different data shape than the backend sends (`total_analyses`,
  `analyses_over_time`, `item.envelope.from`, `item.risk.score`, ...), so against the real API the KPIs,
  charts and tables were empty or broken. The frontend (and the mock data) now use the real API contract.
- `USE_MOCK` was `true`, so the app never contacted the backend. It is now `false`.
- Error messages from the API (`{"detail": "..."}`) were not displayed; they are now.
- The backend did not find the `FRONTEND/frontend` folder automatically; it now does.
- `pytest` failed with `No module named 'helpers'` and one test had a bug; added `pytest.ini` and fixed it (27/27 pass).
- Bootstrap, icons, Chart.js and fonts were loaded from CDNs; any blocked/offline network broke uploads
  (`bootstrap is not defined`). They are now bundled in `FRONTEND/frontend/vendor/`.

**Improved:**
- The Settings page "API base URL" and "Mock mode" now actually take effect.
- Export > **PDF Report** downloads the backend PDF (the browser print view is a separate "Print view" item).
- Routing timeline uses the backend's origin flag and shows the delay between hops; URLs show why they were flagged
  (lookalike, IP-based, anchor mismatch, ...).
- Removed remaining `innerHTML` use with data coming from emails/the API; IOC copy now extracts the plain
  sender address.
- The fake "Re-analyze" button (it only reloaded the page) is now an honest "Refresh".
- Opening `report.html` without an id sends you to History instead of requesting a non-existent report.
- Added `start.bat` / `start.sh`.

## Verdict explanation & hash threat intel
- **"Why is this e-mail phishing?"** - every report now has a section right under the score that explains the
  verdict in plain language: a summary, the attack pattern (credential phishing, malware delivery, BEC/spoofing),
  one finding per piece of evidence (what was seen, why it matters, the evidence itself and its points),
  what looks legitimate, and recommended actions. It is also in the PDF export and the JSON (`explanation`).
  Older stored analyses get the explanation built on the fly when opened.
- **Attachment hashes are checked on threat-intel sources.** After MD5 / SHA-1 / SHA-256 are computed, the
  SHA-256 is looked up on VirusTotal (`VT_API_KEY`), MalwareBazaar (`ABUSECH_AUTH_KEY`, enabled automatically
  when the key is set) and CIRCL hashlookup (no key, known-good files). The report shows the result of each
  source under the attachment (detections, malware family, "not found", "not enabled") with a link to the full
  report, plus one-click links to check the hash on Hybrid Analysis and AlienVault OTX. Per-source results are
  in `attachments[].threat_intel` and in the PDF/CSV exports. Without API keys only the links (and CIRCL) work.

## Known limitations
- The original email is not stored, so a report cannot be re-analysed later with fresh threat-intel results;
  upload the file again.
- History can be filtered by verdict and text but not by date (the API contract has no date filter).
- Never open attachments from real phishing emails on your own machine; use the EICAR test files provided.
