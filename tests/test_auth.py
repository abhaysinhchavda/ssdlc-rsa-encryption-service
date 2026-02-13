"""
Authentication & Authorization Tests

Tests cover:
  - Password hashing and verification
  - JWT token creation and validation
  - Token expiry enforcement
  - Token revocation
  - RBAC permission checks
  - Tenant isolation enforcement
  - Resource ownership enforcement
"""

from __future__ import annotations

import os
from datetime import timedelta

import pytest
from fastapi import HTTPException

# Ensure test env is set
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-chars-long-for-testing")
os.environ.setdefault("APP_ENV", "development")

from src.auth.jwt_handler import (
    TokenPayload,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    revoke_token,
    verify_password,
)
from src.auth.rbac import (
    Permission,
    check_permission,
    enforce_resource_ownership,
    enforce_tenant_isolation,
    has_permission,
)


# ── Password Tests ───────────────────────────────────────────────────────────


class TestPasswordHashing:

    def test_hash_and_verify(self):
        """Password should verify against its hash."""
        password = "SecurePassword!123"
        hashed = hash_password(password)
        assert verify_password(password, hashed)

    def test_wrong_password_rejected(self):
        """Wrong password should fail verification."""
        hashed = hash_password("CorrectPassword!123")
        assert not verify_password("WrongPassword!123", hashed)

    def test_hash_is_unique(self):
        """Two hashes of the same password should differ (random salt)."""
        pw = "SamePassword!123"
        h1 = hash_password(pw)
        h2 = hash_password(pw)
        assert h1 != h2  # Different salts

    def test_hash_is_bcrypt_format(self):
        """Hash should be in bcrypt format."""
        hashed = hash_password("Test!Password123")
        assert hashed.startswith("$2b$")


# ── JWT Tests ────────────────────────────────────────────────────────────────


class TestJWT:

    def test_create_and_decode_access_token(self):
        """Access token should round-trip correctly."""
        token = create_access_token("user-1", "tenant-1", "user")
        payload = decode_token(token, expected_type="access")
        assert payload.sub == "user-1"
        assert payload.tenant_id == "tenant-1"
        assert payload.role == "user"

    def test_create_and_decode_refresh_token(self):
        """Refresh token should round-trip with type='refresh'."""
        token = create_refresh_token("user-2", "tenant-2", "admin")
        payload = decode_token(token, expected_type="refresh")
        assert payload.sub == "user-2"
        assert payload.token_type == "refresh"

    def test_expired_token_rejected(self):
        """Expired tokens must raise ExpiredSignatureError."""
        import jwt as pyjwt

        token = create_access_token("user-3", "tenant-3", "user", expires_delta=timedelta(seconds=-1))
        with pytest.raises(pyjwt.ExpiredSignatureError):
            decode_token(token)

    def test_wrong_type_rejected(self):
        """Access token must not be accepted as refresh token."""
        token = create_access_token("user-4", "tenant-4", "user")
        with pytest.raises(ValueError, match="Expected token type"):
            decode_token(token, expected_type="refresh")

    def test_token_revocation(self):
        """Revoked tokens must be rejected."""
        token = create_access_token("user-5", "tenant-5", "user")
        payload = decode_token(token)
        revoke_token(payload.jti)

        with pytest.raises(ValueError, match="revoked"):
            decode_token(token)


# ── RBAC Tests ───────────────────────────────────────────────────────────────


class TestRBAC:

    def _make_token(self, role="user", tenant="t1", user="u1") -> TokenPayload:
        token = create_access_token(user, tenant, role)
        return decode_token(token)

    def test_admin_has_all_permissions(self):
        """Admin role should have all permissions."""
        token = self._make_token(role="admin")
        assert has_permission(token, Permission.FILE_UPLOAD)
        assert has_permission(token, Permission.FILE_DECRYPT)
        assert has_permission(token, Permission.USER_MANAGE)
        assert has_permission(token, Permission.AUDIT_READ)

    def test_user_permissions(self):
        """User role should have file ops but not admin permissions."""
        token = self._make_token(role="user")
        assert has_permission(token, Permission.FILE_UPLOAD)
        assert has_permission(token, Permission.FILE_ENCRYPT)
        assert not has_permission(token, Permission.USER_MANAGE)
        assert not has_permission(token, Permission.AUDIT_READ)

    def test_auditor_limited_permissions(self):
        """Auditor should only have read-only permissions."""
        token = self._make_token(role="auditor")
        assert has_permission(token, Permission.AUDIT_READ)
        assert has_permission(token, Permission.KEY_LIST)
        assert not has_permission(token, Permission.FILE_UPLOAD)
        assert not has_permission(token, Permission.FILE_ENCRYPT)

    def test_check_permission_denies(self):
        """check_permission should raise 403 for unauthorized actions."""
        token = self._make_token(role="auditor")
        with pytest.raises(HTTPException) as exc_info:
            check_permission(token, Permission.FILE_ENCRYPT)
        assert exc_info.value.status_code == 403

    def test_tenant_isolation(self):
        """Cross-tenant access must be denied."""
        token = self._make_token(tenant="tenant-a")
        with pytest.raises(HTTPException) as exc_info:
            enforce_tenant_isolation(token, "tenant-b")
        assert exc_info.value.status_code == 403

    def test_resource_ownership_owner(self):
        """Owner should access their own resources."""
        token = self._make_token(user="user-1", tenant="t1")
        # Should not raise
        enforce_resource_ownership(token, "user-1", "t1")

    def test_resource_ownership_admin(self):
        """Admin should access any resource within their tenant."""
        token = self._make_token(role="admin", user="admin-1", tenant="t1")
        # Should not raise — admin can access other users' resources in same tenant
        enforce_resource_ownership(token, "user-2", "t1")

    def test_resource_ownership_violation(self):
        """Non-owner, non-admin user must be denied."""
        token = self._make_token(role="user", user="user-1", tenant="t1")
        with pytest.raises(HTTPException) as exc_info:
            enforce_resource_ownership(token, "user-2", "t1")
        assert exc_info.value.status_code == 403
