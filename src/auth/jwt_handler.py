"""
JWT Authentication Handler

Implements stateless JWT-based authentication with:
  - Short-lived access tokens (30 min default)
  - Refresh token rotation
  - Claims include: sub (user_id), tenant_id, role, exp, iat, jti
  - Tokens are signed with HMAC-SHA256

Security controls:
  - Token expiry strictly enforced
  - JTI (JWT ID) for token revocation / replay prevention
  - No sensitive data in token payload
  - Constant-time signature verification (handled by PyJWT)

References:
  - RFC 7519 (JSON Web Token)
  - OWASP ASVS V3 (Session Management)
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from passlib.context import CryptContext

from src.config import get_settings
from src.utils.logging_config import get_logger

logger = get_logger(__name__)

# ── Password Hashing ────────────────────────────────────────────────────────
pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=12,  # OWASP recommended minimum
)


def hash_password(password: str) -> str:
    """Hash a password with bcrypt (cost factor 12)."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its bcrypt hash (constant-time)."""
    return pwd_context.verify(plain_password, hashed_password)


# ── JWT Token Operations ────────────────────────────────────────────────────

class TokenPayload:
    """Typed representation of JWT claims."""

    def __init__(
        self,
        sub: str,           # user_id
        tenant_id: str,
        role: str,
        exp: datetime,
        iat: datetime,
        jti: str,
        token_type: str = "access",
    ) -> None:
        self.sub = sub
        self.tenant_id = tenant_id
        self.role = role
        self.exp = exp
        self.iat = iat
        self.jti = jti
        self.token_type = token_type


# In-memory revoked token store (production: use Redis / database)
_revoked_jtis: set[str] = set()


def create_access_token(
    user_id: str,
    tenant_id: str,
    role: str,
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create a short-lived JWT access token."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.jwt_access_token_expire_minutes))

    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "role": role,
        "exp": expire,
        "iat": now,
        "jti": str(uuid.uuid4()),
        "type": "access",
    }

    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    logger.info("access_token_created", user_id=user_id, tenant_id=tenant_id)
    return token


def create_refresh_token(
    user_id: str,
    tenant_id: str,
    role: str,
) -> str:
    """Create a longer-lived refresh token."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=settings.jwt_refresh_token_expire_minutes)

    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "role": role,
        "exp": expire,
        "iat": now,
        "jti": str(uuid.uuid4()),
        "type": "refresh",
    }

    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token


def decode_token(token: str, expected_type: str = "access") -> TokenPayload:
    """
    Decode and validate a JWT token.

    Raises:
        jwt.ExpiredSignatureError: Token has expired.
        jwt.InvalidTokenError:     Token is malformed or invalid.
        ValueError:                Token type mismatch or revoked.
    """
    settings = get_settings()

    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "iat", "sub", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        logger.warning("token_expired", token_type=expected_type)
        raise
    except jwt.InvalidTokenError as e:
        logger.warning("token_invalid", error=str(e))
        raise

    # Type check
    if payload.get("type") != expected_type:
        raise ValueError(f"Expected token type '{expected_type}', got '{payload.get('type')}'")

    # Revocation check
    jti = payload.get("jti", "")
    if jti in _revoked_jtis:
        logger.warning("token_revoked", jti=jti)
        raise ValueError("Token has been revoked")

    return TokenPayload(
        sub=payload["sub"],
        tenant_id=payload.get("tenant_id", ""),
        role=payload.get("role", "user"),
        exp=datetime.fromtimestamp(payload["exp"], tz=timezone.utc),
        iat=datetime.fromtimestamp(payload["iat"], tz=timezone.utc),
        jti=jti,
        token_type=payload.get("type", "access"),
    )


def revoke_token(jti: str) -> None:
    """Add a JTI to the revocation list."""
    _revoked_jtis.add(jti)
    logger.info("token_revoked_by_admin", jti=jti)
