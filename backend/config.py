"""Application settings, loaded from environment variables / a ``.env`` file."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent

_DEFAULT_CORS = (
    "http://localhost:3000,http://localhost:5173,http://localhost:5500,"
    "http://127.0.0.1:5500,http://localhost:8000,http://127.0.0.1:8000"
)


class Settings(BaseSettings):
    """All runtime configuration. Every field can be overridden through the environment."""

    model_config = SettingsConfigDict(
        env_file=(str(BASE_DIR / ".env"), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_version: str = "1.0.0"
    log_level: str = "INFO"

    # --- threat intel -------------------------------------------------------
    vt_api_key: str = ""
    urlhaus_enabled: bool = False
    malwarebazaar_enabled: bool = False  # also switched on automatically when abusech_auth_key is set
    hashlookup_enabled: bool = True  # CIRCL hashlookup (free, no key): flags known-legitimate files
    abusech_auth_key: str = ""
    abuseipdb_key: str = ""
    vt_requests_per_min: int = 4
    vt_max_wait_seconds: float = 20.0
    vt_max_url_lookups: int = 8
    vt_malicious_threshold: int = 3
    ti_budget_seconds: float = 30.0
    ti_http_timeout: float = 8.0
    ti_retries: int = 2
    ti_concurrency: int = 6
    ti_cache_ttl_seconds: int = 3600

    # --- behaviour ----------------------------------------------------------
    max_upload_mb: int = 10
    cors_origins: str = _DEFAULT_CORS
    db_url: str = f"sqlite:///{(BASE_DIR / 'phishing_triage.db').as_posix()}"
    use_live_dns: bool = False
    dns_timeout_seconds: float = 3.0
    geoip_enabled: bool = True
    frontend_dir: str = ""

    # --- hard limits (hostile input) ---------------------------------------
    max_urls: int = 50
    max_attachments: int = 20
    max_received_headers: int = 100
    max_headers: int = 400

    @property
    def max_upload_bytes(self) -> int:
        """Upload limit in bytes."""
        return self.max_upload_mb * 1024 * 1024

    @property
    def cors_origin_list(self) -> list[str]:
        """CORS origins as a clean list."""
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def secrets(self) -> list[str]:
        """Secret values that must never appear in logs."""
        return [s for s in (self.vt_api_key, self.abuseipdb_key, self.abusech_auth_key) if s]

    def resolve_frontend_dir(self) -> Path | None:
        """Locate the frontend folder (explicit setting, ``../frontend`` or ``./frontend``)."""
        candidates = []
        if self.frontend_dir:
            candidates.append(Path(self.frontend_dir).expanduser())
        # Supported layouts: <root>/frontend, <root>/FRONTEND/frontend, <root>/FRONTEND, backend/frontend
        candidates += [
            BASE_DIR.parent / "frontend",
            BASE_DIR.parent / "FRONTEND" / "frontend",
            BASE_DIR.parent / "FRONTEND",
            BASE_DIR / "frontend",
        ]
        for path in candidates:
            if path.is_dir() and (path / "index.html").is_file():
                return path.resolve()
        return None


@lru_cache
def get_settings() -> Settings:
    """Return the cached settings instance."""
    return Settings()


settings = get_settings()
