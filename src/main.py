"""
SSDLC RSA Encryption Service — Application Entry Point

Assembles all middleware, routes, and lifecycle hooks.
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.middleware import RequestLoggingMiddleware, SecurityHeadersMiddleware
from src.api.routes_auth import router as auth_router
from src.api.routes_files import router as files_router
from src.auth.models import Base
from src.config import get_settings
from src.database import get_engine
from src.utils.logging_config import setup_logging


# ── Lifecycle ────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown hooks."""
    settings = get_settings()
    setup_logging(settings.log_level, settings.log_file)

    # Create database tables
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield  # Application runs here

    # Cleanup
    await engine.dispose()


# ── App Factory ──────────────────────────────────────────────────────────────

def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="SSDLC RSA Encryption Service",
        description="Secure RESTful service for RSA-based file encryption",
        version="1.0.0",
        docs_url="/docs" if settings.app_env != "production" else None,  # Disable Swagger in prod
        redoc_url=None,
        lifespan=lifespan,
    )

    # ── Middleware (order matters — outermost first) ─────────────────────
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[],  # No origins allowed by default (configure per deployment)
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=3600,
    )

    # ── Routes ──────────────────────────────────────────────────────────
    app.include_router(auth_router)
    app.include_router(files_router)

    # ── Health check (unauthenticated) ──────────────────────────────────
    @app.get("/health", tags=["System"])
    async def health_check():
        return {"status": "healthy", "version": "1.0.0"}

    return app


app = create_app()

# ── Run ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "src.main:app",
        host=settings.app_host,
        port=settings.app_port,
        reload=settings.app_env == "development",
        ssl_certfile=settings.tls_cert_path or None,
        ssl_keyfile=settings.tls_key_path or None,
    )
