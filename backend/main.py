"""Phishing Triage backend - FastAPI application.

Run with:  uvicorn main:app --reload
The API lives under ``/api``; the frontend folder (if found) is served at ``/``.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from config import settings
from database import init_db
from logging_config import setup_logging
from middleware import BodySizeLimitMiddleware
from routers import analyses, health, stats

setup_logging(settings.log_level, settings.secrets)
log = logging.getLogger("phishing_triage")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create tables on startup and log which optional integrations are active."""
    init_db()
    log.info("startup", extra={
        "version": settings.app_version, "virustotal": bool(settings.vt_api_key), "urlhaus": settings.urlhaus_enabled,
        "malwarebazaar": settings.malwarebazaar_enabled, "abuseipdb": bool(settings.abuseipdb_key),
        "live_dns": settings.use_live_dns, "geoip": settings.geoip_enabled,
    })
    yield


app = FastAPI(title="Phishing Triage API", version=settings.app_version, lifespan=lifespan,
              docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")

# Added first => inner. CORS is added last so it wraps everything (including 413 responses).
app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_upload_bytes + 1024 * 1024)
app.add_middleware(
    CORSMiddleware, allow_origins=settings.cors_origin_list, allow_methods=["*"], allow_headers=["*"],
    allow_credentials=False, expose_headers=["Content-Disposition"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Defensive headers for every response."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Always answer validation errors as ``{"detail": "message"}`` (422)."""
    parts = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err.get("loc", ()) if p not in ("body", "query", "path"))
        parts.append(f"{loc}: {err.get('msg')}" if loc else str(err.get("msg")))
    return JSONResponse(status_code=422, content={"detail": "; ".join(parts) or "Invalid request"})


@app.exception_handler(Exception)
async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Last-resort handler: log the traceback, return a generic JSON error."""
    log.exception("unhandled error", extra={"path": request.url.path})
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


app.include_router(health.router, prefix="/api")
app.include_router(analyses.router, prefix="/api")
app.include_router(stats.router, prefix="/api")

_frontend = settings.resolve_frontend_dir()
if _frontend is not None:
    app.mount("/", StaticFiles(directory=str(_frontend), html=True), name="frontend")
    log.info("serving frontend", extra={"dir": str(_frontend)})
else:

    @app.get("/", include_in_schema=False)
    def root() -> dict:
        """Fallback when no frontend folder exists next to the backend."""
        return {"name": "Phishing Triage API", "docs": "/api/docs", "frontend": "not found - set FRONTEND_DIR"}

    log.warning("frontend folder not found; set FRONTEND_DIR or place it at ../frontend")
