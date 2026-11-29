"""OfferTrust — Verified Recruitment Intelligence Platform (FastAPI Application Entrypoint)."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.core.config import PROJECT_ROOT, PUBLIC_BASE_URL
from app.core.migrations import run_migrations
from app.routers import (
    analytics,
    auth,
    compensation,
    credentials,
    documents,
    fraud,
    issuer,
    offers,
    organizations,
    placement,
    registry,
    security_router,
)
from app.services.seed_demo import seed_demo_data


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize schema migrations and synthetic demo records on application startup."""
    run_migrations()
    if os.getenv("OFFERTRUST_AUTO_SEED", "1") == "1":
        seed_demo_data()
    yield


app = FastAPI(
    title="OfferTrust — Verified Recruitment Intelligence API",
    description="Proof over PDFs. Secure offers. Verified compensation. Accountable recruitment. (PromptWars 2026 Edition)",
    version="1.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

_cors_origins = list(dict.fromkeys([
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    PUBLIC_BASE_URL.rstrip("/"),
]))

app.add_middleware(GZipMiddleware, minimum_size=500)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next: Any) -> Response:
    """Attach security, isolation, and static caching headers to HTTP responses."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    path = str(request.url.path)
    if path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "public, max-age=3600")
    if not path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        )
    return response


API_PREFIX = "/api/v1"
app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(organizations.router, prefix=API_PREFIX)
app.include_router(offers.router, prefix=API_PREFIX)
app.include_router(documents.router, prefix=API_PREFIX)
app.include_router(issuer.router, prefix=API_PREFIX)
app.include_router(credentials.router, prefix=API_PREFIX)
app.include_router(compensation.router, prefix=API_PREFIX)
app.include_router(placement.router, prefix=API_PREFIX)
app.include_router(fraud.router, prefix=API_PREFIX)
app.include_router(registry.router, prefix=API_PREFIX)
app.include_router(analytics.router, prefix=API_PREFIX)
app.include_router(security_router.router, prefix=API_PREFIX)


@app.get("/api/v1/health", tags=["System"])
def health_check() -> dict[str, Any]:
    """Return service health, version metadata, and core trust principles."""
    return {
        "status": "healthy",
        "service": "OfferTrust API",
        "version": "1.1.0",
        "edition": "PromptWars 2026",
        "principles": ["Proof over PDFs", "Privacy over Exposure", "Evidence over Allegations"],
    }


FRONTEND_DIR = PROJECT_ROOT / "frontend"
if (FRONTEND_DIR / "static").exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR / "static")), name="static")


@app.get("/", include_in_schema=False)
def serve_index() -> Response:
    """Serve the zero-build SPA entry HTML or JSON fallback status."""
    idx = FRONTEND_DIR / "index.html"
    if idx.exists():
        return FileResponse(str(idx))
    return JSONResponse({"message": "OfferTrust API running. Open /docs for OpenAPI documentation."})
