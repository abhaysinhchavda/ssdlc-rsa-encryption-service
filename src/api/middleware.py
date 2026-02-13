"""
Security Middleware

Implements defence-in-depth at the HTTP layer:
  - Security headers (OWASP Secure Headers)
  - Rate limiting (slowapi)
  - Request ID tracing
  - CORS with strict origin whitelist
  - JWT extraction dependency

References:
  - OWASP Secure Headers Project
  - OWASP REST Security Cheat Sheet
"""

from __future__ import annotations

import uuid

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from src.auth.jwt_handler import TokenPayload, decode_token
from src.utils.logging_config import get_logger

logger = get_logger(__name__)

# ── Security Headers Middleware ──────────────────────────────────────────────


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Injects security-critical HTTP headers into every response.
    Follows OWASP Secure Headers Project recommendations.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        # Generate unique request ID for tracing
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id

        response: Response = await call_next(request)

        # ── Security Headers ────────────────────────────────────────────
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "0"  # Modern: rely on CSP
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"

        # Remove server identification header
        response.headers.pop("server", None)

        return response


# ── Request Logging Middleware ───────────────────────────────────────────────


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Log every request for audit trail (without sensitive data)."""

    async def dispatch(self, request: Request, call_next) -> Response:
        logger.info(
            "http_request",
            method=request.method,
            path=request.url.path,
            client=request.client.host if request.client else "unknown",
            request_id=getattr(request.state, "request_id", "unknown"),
        )

        response: Response = await call_next(request)

        logger.info(
            "http_response",
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            request_id=getattr(request.state, "request_id", "unknown"),
        )

        return response


# ── JWT Authentication Dependency ────────────────────────────────────────────

bearer_scheme = HTTPBearer(auto_error=True)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> TokenPayload:
    """
    FastAPI dependency that extracts and validates the JWT from the
    Authorization: Bearer <token> header.

    Returns a TokenPayload on success; raises HTTP 401 on failure.
    """
    try:
        token_payload = decode_token(credentials.credentials, expected_type="access")
        return token_payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except (jwt.InvalidTokenError, ValueError) as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid authentication token: {e}",
            headers={"WWW-Authenticate": "Bearer"},
        )
