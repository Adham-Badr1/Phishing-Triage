# Changes: Verdict Explanation & Hash Threat Intelligence

This update adds two features requested in review:

1. **A detailed explanation of the verdict.** After an e-mail is scanned, the report explains *why* it was
   classified as phishing (or suspicious, or clean).
2. **Threat-intel lookups for attachment hashes.** After the hashes are computed, the SHA-256 is checked
   on threat-intelligence sources and every result is shown in the report.

The project structure, the existing API fields and the existing UI sections are unchanged. Everything new is
**additive**: new optional JSON fields, one new backend module and one new report section.

---

## 1. Verdict explanation ("Why is this e-mail phishing?")

### What the analyst sees
A new card appears in the report directly under the risk score. It contains:

| Part | Content |
|---|---|
| **Summary** | Plain-language sentence: verdict, score, number of findings and the most important ones |
| **Attack pattern** | e.g. *Credential phishing*, *Malware delivery via attachment*, *BEC / reply-chain fraud*, *Sender impersonation* |
| **Findings** | One card per piece of evidence, sorted by severity (critical → low). Each card shows **what was observed**, **why it matters**, the **evidence** and the **risk points** it added |
| **What looks legitimate** | Positive signals (e.g. *SPF passed*, *no spoofing indicators*, *hash checked with no detections*) |
| **Recommended actions** | Next steps that depend on the verdict (block IOCs, purge copies, reset credentials, ...) |

Findings cover every part of the analysis:

- **Authentication:** SPF fail/softfail, DKIM fail/missing, DMARC fail, each with a plain-language explanation.
- **Spoofing:** Return-Path/Reply-To mismatch, display-name impersonation, free-mail with a company name,
  lookalike and punycode domains.
- **URLs:** grouped per host, with every flag explained (IP-based host, shortener, suspicious TLD, lookalike,
  `@` userinfo trick, anchor-text mismatch, form posting to the URL) plus threat-intel detections.
- **Attachments:** double extension, RTLO filename spoofing, disguised executables, magic-byte mismatch,
  macros, encrypted archives, dangerous content inside archives, plus hash reputation per source.
- **Content:** urgency and credential-harvesting wording, with the phrases that were matched.
- **Reputation:** origin IP flagged by AbuseIPDB.

URLs inside the explanation are always shown **defanged** (`hxxp://evil[.]com`) so that nobody opens them by
accident.

### Where it is available
- Report page (`report.html`): new section *"Why is this e-mail phishing?"*
- PDF export: new *"Why this verdict"* section with a findings table and recommended actions
- JSON API: new `explanation` object (see below)
- **Older analyses:** results stored before this update get an explanation built automatically when they are
  opened or exported, so no migration is needed.

### Implementation
- New module `backend/services/explain.py` with `build_explanation(result, indicator_kinds)`. It is
  deterministic and needs no network.
- Points per finding are taken from the same `risk.breakdown` the score uses, so the explanation always
  matches the score.

---

## 2. Attachment hash threat intelligence

### What happens now
1. Every attachment is hashed in memory: **MD5, SHA-1 (new) and SHA-256**.
2. The SHA-256 is looked up **concurrently** on:

| Source | What it tells us | Needs |
|---|---|---|
| **VirusTotal** | Detections / engines and suggested threat label (malware family) | `VT_API_KEY` |
| **MalwareBazaar** (abuse.ch) | Known malware sample and its signature (family) | `ABUSECH_AUTH_KEY` (enables the lookup automatically) |
| **CIRCL hashlookup** | Hash belongs to a *known legitimate* file (NSRL etc.) | Nothing (free, no key) |

3. The worst result decides the attachment verdict, as before.
4. The result of **each** source is stored and shown, including when a source was not configured.

### What the analyst sees
A new **"Hash threat intel"** line under every attachment in the attachments table, with one chip per
source:

- `VirusTotal: 61/72 engines (trojan.agenttesla)`
- `MalwareBazaar: Malicious (AgentTesla)`
- `CIRCL hashlookup: Not found` / `Known legitimate file`
- `... : Not enabled` when no key is configured, and `Lookup failed` on timeout or rate limit

Each chip links to that source's full report for the hash. Extra one-click links,
**Check on Hybrid Analysis** and **Check on AlienVault OTX**, allow a manual check even without API keys.

The per-source results are also in the **PDF** (*"Attachment hash reputation"* table), in the **CSV**
(SHA-1 rows, source column, malware family in the context) and in **Copy IOCs** (SHA-1 added).

### Robustness
The lookups reuse the existing threat-intel client, so they get the same protections: timeouts, retries,
caching, VirusTotal rate limiting, a global time budget, and automatic disabling of a source that rejects its
key. A failing source never breaks the analysis; it is shown as `Lookup failed`.

---

## API changes (all additive)

**`attachments[]`**: new optional fields

```json
{
  "sha1": "3395856ce81f2b7382dee72602f798b642f14140",
  "source": "VirusTotal",
  "threat_label": "trojan.agenttesla/msil",
  "threat_intel": [
    {
      "source": "VirusTotal",
      "status": "malicious",
      "verdict": "malicious",
      "detections": 61,
      "total_engines": 72,
      "label": "trojan.agenttesla/msil",
      "link": "https://www.virustotal.com/gui/file/<sha256>"
    }
  ]
}
```

`status` is one of: `malicious`, `suspicious`, `clean`, `known_good`, `not_found`, `error`, `not_configured`.

**Top level**: new optional `explanation`

```json
{
  "explanation": {
    "headline": "Phishing - MALICIOUS (100/100)",
    "summary": "This e-mail was classified as MALICIOUS ... because of 12 finding(s) ...",
    "attack_types": ["Credential phishing (fake login / account-verification page)"],
    "findings": [
      {
        "category": "authentication",
        "severity": "high",
        "title": "DMARC failed",
        "detail": "The From domain's own policy says this message is not legitimate ...",
        "evidence": ["DMARC result: fail"],
        "points": 15
      }
    ],
    "positives": [],
    "recommendations": ["Do not click any link, open any attachment or reply to this message."]
  }
}
```

`category` is one of: `authentication`, `spoofing`, `url`, `attachment`, `content`, `reputation`.
`severity` is one of: `critical`, `high`, `medium`, `low`, `info`.

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `VT_API_KEY` | empty | Enables VirusTotal hash and URL lookups |
| `ABUSECH_AUTH_KEY` | empty | Enables MalwareBazaar hash lookups automatically (no need to also set `MALWAREBAZAAR_ENABLED`) |
| `HASHLOOKUP_ENABLED` | `true` | CIRCL hashlookup (free, no key). Set to `false` for fully offline analysis |

Only the **SHA-256 hash** is sent to these services; the file itself is never uploaded.
After changing `.env`, restart the server.

---

## Files changed

**Backend**

| File | Change |
|---|---|
| `services/explain.py` | **New**: builds the verdict explanation |
| `services/threat_intel.py` | New `hash_report()` (per-source results), CIRCL hashlookup client, malware-family labels from VirusTotal and MalwareBazaar, report links |
| `services/attachments.py` | Adds SHA-1 |
| `services/pipeline.py` | Uses `hash_report()` for attachments and attaches `threat_intel`, `threat_label`, `source` and `explanation` |
| `services/export.py` | PDF: *Why this verdict* and *Attachment hash reputation* sections. CSV: SHA-1, source and malware family |
| `schemas.py` | New models `HashIntel`, `Finding`, `Explanation`, plus the new optional fields |
| `routers/analyses.py` | Builds the explanation on the fly for analyses stored before this update |
| `config.py`, `.env.example` | `HASHLOOKUP_ENABLED`; MalwareBazaar is switched on by `ABUSECH_AUTH_KEY` |
| `tests/test_services.py`, `tests/conftest.py` | 4 new tests; tests stay fully offline |

**Frontend**

| File | Change |
|---|---|
| `report.html` | New *Why this verdict?* section under the score |
| `js/report.js` | Renders the explanation and the per-attachment hash threat-intel chips and links |
| `js/utils.js` | Copy IOCs includes SHA-1 |
| `js/mock-data.js` | Demo data includes an explanation and hash intel, so Mock mode shows the new features |
| `css/components.css` | Styles for the new section and chips (existing design tokens) |

`README.md` was updated with a short section about these features and the new test count.

---

## Testing

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest -q          # expected: 31 passed (27 existing + 4 new), no network needed
```

New tests:
- `test_explanation_phishing_says_why`: the phishing sample produces authentication, spoofing and URL
  findings, a credential-phishing attack type and severity-sorted findings.
- `test_explanation_clean_and_attachment`: the clean sample has no findings and has positives. The
  attachment sample has a critical attachment finding that contains the hash.
- `test_attachment_hash_report_shape_offline`: SHA-1 is present and all three sources are reported with
  links.
- `test_hash_report_merges_sources`: per-source status mapping (`malicious`, `not_found`, `error`) and
  worst-verdict selection.

Manual check: upload `backend/tests/fixtures/phishing_spoofed.eml` and `malicious_attachment.eml`, open the
report and look at the new *Why this e-mail is phishing* section and the *Hash threat intel* line under the
attachment.

## Rollback
The original versions of all modified files are kept in `../_backup_before_changes/` (next to the project
folder). Copy them back to undo the update. `services/explain.py` is new and can simply be removed.
