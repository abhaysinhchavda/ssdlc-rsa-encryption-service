"""
Authentication API Routes

Endpoints:
  POST /api/v1/auth/register   — Register a new user (+ tenant provisioning)
  POST /api/v1/auth/login      — Authenticate and receive JWT tokens
  POST /api/v1/auth/refresh    — Refresh an expired access token
  POST /api/v1/auth/logout     — Revoke the current token

Security:
  - Passwords hashed with bcrypt (cost 12)
  - Account lockout after 5 failed attempts
  - Generic error messages to prevent user enumeration
  - Rate limited (see middleware)
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth.jwt_handler import (
    TokenPayload,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    revoke_token,
    verify_password,
)
from src.auth.models import AuditLog, Tenant, User
from src.api.middleware import get_current_user
from src.database import get_db
from src.utils.logging_config import get_logger
from src.utils.validators import validate_email, validate_password_strength

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

MAX_FAILED_ATTEMPTS = 5


# ── Request / Response Schemas ───────────────────────────────────────────────


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    tenant_name: str = Field(min_length=2, max_length=255)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class MessageResponse(BaseModel):
    message: str


# ── Endpoints ────────────────────────────────────────────────────────────────


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(
    body: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Register a new user and provision a tenant."""

    # Validate inputs at service layer (defence-in-depth)
    validate_email(body.email)
    validate_password_strength(body.password)

    # Check if tenant already exists
    result = await db.execute(select(Tenant).where(Tenant.name == body.tenant_name))
    existing_tenant = result.scalar_one_or_none()

    if existing_tenant:
        # Check if user exists within tenant
        result = await db.execute(
            select(User).where(User.email == body.email, User.tenant_id == existing_tenant.id)
        )
        if result.scalar_one_or_none():
            # Generic error to prevent user enumeration
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Registration failed — please check your details",
            )
        tenant = existing_tenant
    else:
        tenant = Tenant(name=body.tenant_name)
        db.add(tenant)
        await db.flush()

    # Create user with hashed password
    user = User(
        tenant_id=tenant.id,
        email=body.email,
        password_hash=hash_password(body.password),
        role="admin" if not existing_tenant else "user",  # First user is admin
    )
    db.add(user)
    await db.flush()

    # Audit log
    audit = AuditLog(
        user_id=user.id,
        tenant_id=tenant.id,
        action="user_registered",
        ip_address=request.client.host if request.client else None,
        status="success",
    )
    db.add(audit)

    # Issue tokens
    access_token = create_access_token(user.id, tenant.id, user.role)
    refresh_token = create_refresh_token(user.id, tenant.id, user.role)

    logger.info("user_registered", user_id=user.id, tenant_id=tenant.id)

    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Authenticate user and issue JWT tokens."""

    # Find user (query by email across all tenants — email is unique per tenant)
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()

    # Generic error message for invalid credentials (prevents user enumeration)
    auth_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid email or password",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not user:
        # Run password hash anyway to prevent timing attacks
        verify_password("dummy", hash_password("dummy"))
        raise auth_error

    # Account lockout check
    failed_attempts = int(user.failed_login_attempts or "0")
    if failed_attempts >= MAX_FAILED_ATTEMPTS:
        logger.warning("account_locked", user_id=user.id, attempts=failed_attempts)
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account locked due to too many failed attempts. Contact support.",
        )

    if not user.is_active:
        raise auth_error

    # Verify password
    if not verify_password(body.password, user.password_hash):
        user.failed_login_attempts = str(failed_attempts + 1)
        await db.flush()

        # Audit failed login
        audit = AuditLog(
            user_id=user.id,
            tenant_id=user.tenant_id,
            action="login_failed",
            ip_address=request.client.host if request.client else None,
            status="failure",
            details=f"Failed attempt {failed_attempts + 1}",
        )
        db.add(audit)

        raise auth_error

    # Successful login — reset failed attempts
    user.failed_login_attempts = "0"
    user.last_login = datetime.now(timezone.utc)
    await db.flush()

    # Audit
    audit = AuditLog(
        user_id=user.id,
        tenant_id=user.tenant_id,
        action="login_success",
        ip_address=request.client.host if request.client else None,
        status="success",
    )
    db.add(audit)

    access_token = create_access_token(user.id, user.tenant_id, user.role)
    refresh_token = create_refresh_token(user.id, user.tenant_id, user.role)

    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(body: RefreshRequest):
    """Issue a new access token from a valid refresh token."""
    try:
        payload = decode_token(body.refresh_token, expected_type="refresh")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    # Revoke old refresh token (rotation)
    revoke_token(payload.jti)

    access_token = create_access_token(payload.sub, payload.tenant_id, payload.role)
    new_refresh_token = create_refresh_token(payload.sub, payload.tenant_id, payload.role)

    return TokenResponse(access_token=access_token, refresh_token=new_refresh_token)


@router.post("/logout", response_model=MessageResponse)
async def logout(current_user: TokenPayload = Depends(get_current_user)):
    """Revoke the current access token."""
    revoke_token(current_user.jti)
    logger.info("user_logged_out", user_id=current_user.sub)
    return MessageResponse(message="Logged out successfully")
