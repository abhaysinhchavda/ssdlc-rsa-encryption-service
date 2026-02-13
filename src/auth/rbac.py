"""
Role-Based Access Control (RBAC) Module

Implements the authorization layer with:
  - Role hierarchy: admin > user > auditor
  - Resource-level ownership checks (anti horizontal privilege escalation)
  - Tenant isolation enforcement
  - Fail-secure: deny by default

References:
  - OWASP ASVS V4 (Access Control)
  - NIST SP 800-162 (ABAC Guide)
  - CWE-639 (Authorization Bypass Through User-Controlled Key)
"""

from __future__ import annotations

from enum import IntEnum
from functools import wraps
from typing import Callable

from fastapi import HTTPException, status

from src.auth.jwt_handler import TokenPayload
from src.utils.logging_config import get_logger

logger = get_logger(__name__)


# ── Role Hierarchy ───────────────────────────────────────────────────────────

class RoleLevel(IntEnum):
    """Numeric role levels for comparison (higher = more privileged)."""
    AUDITOR = 10
    USER = 20
    ADMIN = 30


ROLE_MAP: dict[str, RoleLevel] = {
    "auditor": RoleLevel.AUDITOR,
    "user": RoleLevel.USER,
    "admin": RoleLevel.ADMIN,
}


# ── Permission Definitions ──────────────────────────────────────────────────

class Permission:
    """Named permissions for the encryption service."""
    FILE_UPLOAD = "file:upload"
    FILE_DOWNLOAD = "file:download"
    FILE_ENCRYPT = "file:encrypt"
    FILE_DECRYPT = "file:decrypt"
    FILE_DELETE = "file:delete"
    KEY_GENERATE = "key:generate"
    KEY_REVOKE = "key:revoke"
    KEY_LIST = "key:list"
    USER_MANAGE = "user:manage"
    AUDIT_READ = "audit:read"


# Role → permissions mapping
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        Permission.FILE_UPLOAD,
        Permission.FILE_DOWNLOAD,
        Permission.FILE_ENCRYPT,
        Permission.FILE_DECRYPT,
        Permission.FILE_DELETE,
        Permission.KEY_GENERATE,
        Permission.KEY_REVOKE,
        Permission.KEY_LIST,
        Permission.USER_MANAGE,
        Permission.AUDIT_READ,
    },
    "user": {
        Permission.FILE_UPLOAD,
        Permission.FILE_DOWNLOAD,
        Permission.FILE_ENCRYPT,
        Permission.FILE_DECRYPT,
        Permission.KEY_GENERATE,
        Permission.KEY_LIST,
    },
    "auditor": {
        Permission.AUDIT_READ,
        Permission.KEY_LIST,
    },
}


# ── Authorization Checks ────────────────────────────────────────────────────

def has_permission(token: TokenPayload, permission: str) -> bool:
    """Check if the token's role grants the given permission."""
    role_perms = ROLE_PERMISSIONS.get(token.role, set())
    return permission in role_perms


def check_permission(token: TokenPayload, permission: str) -> None:
    """
    Assert that the token has the required permission.
    Raises HTTP 403 on failure (fail-secure).
    """
    if not has_permission(token, permission):
        logger.warning(
            "authorization_denied",
            user_id=token.sub,
            tenant_id=token.tenant_id,
            role=token.role,
            required_perm=permission,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        )


def enforce_tenant_isolation(token: TokenPayload, resource_tenant_id: str) -> None:
    """
    Prevent cross-tenant data access (horizontal privilege escalation).

    Even admins may only operate within their own tenant boundary unless
    a super-admin role is defined in the future.
    """
    if token.tenant_id != resource_tenant_id:
        logger.warning(
            "tenant_isolation_violation",
            user_id=token.sub,
            user_tenant=token.tenant_id,
            resource_tenant=resource_tenant_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied — resource belongs to a different tenant",
        )


def enforce_resource_ownership(
    token: TokenPayload,
    resource_owner_id: str,
    resource_tenant_id: str,
) -> None:
    """
    Enforce that the requesting user either owns the resource or is an admin
    within the same tenant. Prevents IDOR / horizontal privilege escalation.
    """
    enforce_tenant_isolation(token, resource_tenant_id)

    if token.role == "admin":
        return  # Admin can access all resources within their tenant

    if token.sub != resource_owner_id:
        logger.warning(
            "ownership_violation",
            user_id=token.sub,
            resource_owner=resource_owner_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied — you do not own this resource",
        )


# ── Decorator ────────────────────────────────────────────────────────────────

def require_permission(permission: str) -> Callable:
    """
    Decorator that enforces a specific permission on a route handler.

    Usage:
        @require_permission(Permission.FILE_ENCRYPT)
        async def encrypt_endpoint(token: TokenPayload = Depends(get_current_user)):
            ...
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(*args, **kwargs):
            # Look for 'current_user' or 'token' in kwargs
            token = kwargs.get("current_user") or kwargs.get("token")
            if token is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required",
                )
            check_permission(token, permission)
            return await func(*args, **kwargs)
        return wrapper
    return decorator
