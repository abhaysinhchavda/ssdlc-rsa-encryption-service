"""
API Integration Tests

Tests cover:
  - Health check endpoint
  - User registration flow
  - User login flow
  - File upload, encrypt, decrypt, download, delete
  - Unauthorized access rejection
  - Input validation at API boundary
"""

from __future__ import annotations

import os

import pytest
import pytest_asyncio

# Ensure test env is set
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-chars-long-for-testing")
os.environ.setdefault("APP_ENV", "development")


@pytest.mark.asyncio
class TestHealthEndpoint:

    async def test_health_check(self, client):
        """Health endpoint should return 200."""
        response = await client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"


@pytest.mark.asyncio
class TestAuthAPI:

    async def test_register_user(self, client):
        """Registration should return JWT tokens."""
        response = await client.post("/api/v1/auth/register", json={
            "email": "test@example.com",
            "password": "SecureP@ssw0rd!123",
            "tenant_name": "TestCorp",
        })
        assert response.status_code == 201
        data = response.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"

    async def test_register_weak_password_rejected(self, client):
        """Weak passwords should be rejected at registration."""
        response = await client.post("/api/v1/auth/register", json={
            "email": "weak@example.com",
            "password": "short",
            "tenant_name": "TestCorp2",
        })
        assert response.status_code == 422  # Pydantic validation

    async def test_login_and_access(self, client):
        """Registered user should be able to login."""
        # Register
        await client.post("/api/v1/auth/register", json={
            "email": "login@example.com",
            "password": "SecureP@ssw0rd!123",
            "tenant_name": "LoginCorp",
        })

        # Login
        response = await client.post("/api/v1/auth/login", json={
            "email": "login@example.com",
            "password": "SecureP@ssw0rd!123",
        })
        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data

    async def test_login_wrong_password(self, client):
        """Wrong password should return 401."""
        # Register
        await client.post("/api/v1/auth/register", json={
            "email": "wrongpw@example.com",
            "password": "SecureP@ssw0rd!123",
            "tenant_name": "WrongPWCorp",
        })

        # Login with wrong password
        response = await client.post("/api/v1/auth/login", json={
            "email": "wrongpw@example.com",
            "password": "TotallyWrongPassword!123",
        })
        assert response.status_code == 401

    async def test_unauthenticated_access_denied(self, client):
        """Endpoints requiring auth should reject unauthenticated requests."""
        response = await client.get("/api/v1/keys")
        assert response.status_code in (401, 403)


@pytest.mark.asyncio
class TestSecurityHeaders:

    async def test_security_headers_present(self, client):
        """All OWASP-recommended security headers should be present."""
        response = await client.get("/health")
        headers = response.headers

        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("x-frame-options") == "DENY"
        assert "strict-transport-security" in headers
        assert "content-security-policy" in headers
        assert headers.get("cache-control") == "no-store, no-cache, must-revalidate"
        assert "x-request-id" in headers


@pytest.mark.asyncio
class TestFileEncryptionFlow:

    async def _register_and_get_token(self, client, email="flow@example.com"):
        """Helper: register a user and return the access token."""
        resp = await client.post("/api/v1/auth/register", json={
            "email": email,
            "password": "SecureP@ssw0rd!123",
            "tenant_name": f"FlowCorp-{email}",
        })
        return resp.json()["access_token"]

    async def test_full_encryption_flow(self, client):
        """End-to-end: upload → generate key → encrypt → decrypt → delete."""
        token = await self._register_and_get_token(client, "e2e@example.com")
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Generate RSA key
        resp = await client.post("/api/v1/keys/generate", json={
            "passphrase": "MyKeyPassphrase!123",
            "key_size": 2048,
        }, headers=headers)
        assert resp.status_code == 201
        key_id = resp.json()["key_id"]

        # 2. Upload file
        resp = await client.post(
            "/api/v1/files/upload",
            files={"file": ("test.txt", b"Hello, encrypted world!", "text/plain")},
            headers=headers,
        )
        assert resp.status_code == 201
        file_id = resp.json()["id"]
        assert resp.json()["is_encrypted"] is False

        # 3. Encrypt file
        resp = await client.post(f"/api/v1/files/{file_id}/encrypt", json={
            "key_id": key_id,
        }, headers=headers)
        assert resp.status_code == 200
        assert resp.json()["is_encrypted"] is True

        # 4. Download encrypted file
        resp = await client.get(f"/api/v1/files/{file_id}", headers=headers)
        assert resp.status_code == 200
        encrypted_data = resp.content
        assert encrypted_data != b"Hello, encrypted world!"

        # 5. Decrypt file
        resp = await client.post(f"/api/v1/files/{file_id}/decrypt", json={
            "key_id": key_id,
            "passphrase": "MyKeyPassphrase!123",
        }, headers=headers)
        assert resp.status_code == 200
        assert resp.content == b"Hello, encrypted world!"

        # 6. Delete file
        resp = await client.delete(f"/api/v1/files/{file_id}", headers=headers)
        assert resp.status_code == 200
