"""Test configuration: isolated DB, no network, deterministic settings (set BEFORE importing the app)."""
import os
import sys
import tempfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

_tmp = tempfile.mkdtemp(prefix="phishing_triage_tests_")
os.environ.update({
    "DB_URL": f"sqlite:///{Path(_tmp, 'test.db').as_posix()}",
    "USE_LIVE_DNS": "false", "GEOIP_ENABLED": "false", "VT_API_KEY": "", "ABUSEIPDB_KEY": "",
    "URLHAUS_ENABLED": "false", "MALWAREBAZAAR_ENABLED": "false",
    "ABUSECH_AUTH_KEY": "", "HASHLOOKUP_ENABLED": "false", "MAX_UPLOAD_MB": "1",
    "FRONTEND_DIR": "", "LOG_LEVEL": "WARNING",
})
