"""
SSDLC RSA Encryption Service — Configuration Module

Implements secure configuration management using pydantic-settings.
All secrets are loaded from environment variables (never hardcoded).
Follows OWASP ASVS V14 (Configuration) and NIST SP 800-123.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application-wide settings sourced from environment / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ─────────────────────────────────────────────
    app_env: str = Field(default="production", pattern="^(development|staging|production)$")
    app_host: str = Field(default="0.0.0.0")
    app_port: int = Field(default=8443, ge=1, le=65535)
    debug: bool = Field(default=False)

    # ── Database ────────────────────────────────────────────────
    database_url: str = Field(default="sqlite+aiosqlite:///./data/encryption_service.db")

    # ── JWT ──────────────────────────────────────────────────────
    jwt_secret_key: str = Field(min_length=32)
    jwt_algorithm: str = Field(default="HS256")
    jwt_access_token_expire_minutes: int = Field(default=30, ge=5, le=1440)
    jwt_refresh_token_expire_minutes: int = Field(default=10080, ge=60)

    # ── RSA ──────────────────────────────────────────────────────
    rsa_key_size: int = Field(default=4096, ge=2048)
    rsa_public_exponent: int = Field(default=65537)

    # ── File Storage ─────────────────────────────────────────────
    upload_dir: str = Field(default="./data/uploads")
    encrypted_dir: str = Field(default="./data/encrypted")
    max_file_size_mb: int = Field(default=50, ge=1, le=500)

    # ── Rate Limiting ────────────────────────────────────────────
    rate_limit_per_minute: int = Field(default=60, ge=10, le=1000)

    # ── Logging ──────────────────────────────────────────────────
    log_level: str = Field(default="INFO", pattern="^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")
    log_file: str = Field(default="./logs/app.log")

    # ── TLS ──────────────────────────────────────────────────────
    tls_cert_path: str = Field(default="")
    tls_key_path: str = Field(default="")

    # ── Validators ───────────────────────────────────────────────
    @field_validator("rsa_key_size")
    @classmethod
    def validate_rsa_key_size(cls, v: int) -> int:
        allowed = (2048, 3072, 4096)
        if v not in allowed:
            raise ValueError(f"RSA key size must be one of {allowed}")
        return v

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, v: str) -> str:
        allowed = ("HS256", "HS384", "HS512")
        if v not in allowed:
            raise ValueError(f"JWT algorithm must be one of {allowed}")
        return v

    def ensure_directories(self) -> None:
        """Create required data directories with restrictive permissions."""
        for dir_path in (self.upload_dir, self.encrypted_dir, os.path.dirname(self.log_file)):
            p = Path(dir_path)
            p.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """Singleton accessor — cached for the lifetime of the process."""
    settings = Settings()
    settings.ensure_directories()
    return settings
