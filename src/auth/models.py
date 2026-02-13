"""
User & Tenant Data Models

Uses SQLAlchemy ORM with async support.
Passwords are stored as bcrypt hashes (cost factor 12).

References:
  - OWASP ASVS V2 (Authentication)
  - NIST SP 800-63B (Digital Identity — Authentication)
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    """Declarative base for all models."""
    pass


class Role(str, Enum):
    """Role-based access control roles."""
    ADMIN = "admin"
    USER = "user"
    AUDITOR = "auditor"  # Read-only access to logs / metadata


class Tenant(Base):
    """
    Multi-tenant isolation boundary.
    Each tenant has its own users, keys, and files.
    """

    __tablename__ = "tenants"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(255), nullable=False, unique=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    users = relationship("User", back_populates="tenant", cascade="all, delete-orphan")


class User(Base):
    """
    User account scoped to a tenant.
    Passwords are hashed with bcrypt — never stored in plaintext.
    """

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("email", "tenant_id", name="uq_user_email_tenant"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False)
    email = Column(String(320), nullable=False)
    password_hash = Column(String(128), nullable=False)
    role = Column(String(20), nullable=False, default=Role.USER.value)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_login = Column(DateTime, nullable=True)
    failed_login_attempts = Column(String(10), default="0")  # Track for lockout

    # Relationships
    tenant = relationship("Tenant", back_populates="users")
    file_records = relationship("FileRecord", back_populates="owner", cascade="all, delete-orphan")


class FileRecord(Base):
    """
    Metadata record for an uploaded / encrypted file.
    Actual file content is stored on disk, not in the database.
    """

    __tablename__ = "file_records"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id = Column(String(36), ForeignKey("users.id"), nullable=False)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False)
    original_filename = Column(String(255), nullable=False)
    stored_filename = Column(String(255), nullable=False)  # UUID-based on disk
    file_size = Column(String(20), nullable=False)
    content_type = Column(String(100), nullable=True)
    sha256_hash = Column(String(64), nullable=False)  # Integrity verification
    is_encrypted = Column(Boolean, default=False)
    encrypted_filename = Column(String(255), nullable=True)
    key_id = Column(String(36), nullable=True)  # RSA key used for encryption
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    # Relationships
    owner = relationship("User", back_populates="file_records")


class AuditLog(Base):
    """
    Immutable audit trail for security-relevant events.
    Supports forensic analysis and compliance (ISO 27001 A.12.4).
    """

    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    user_id = Column(String(36), nullable=True)  # Null for unauthenticated events
    tenant_id = Column(String(36), nullable=True)
    action = Column(String(100), nullable=False)
    resource = Column(String(255), nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(500), nullable=True)
    status = Column(String(20), nullable=False)  # success / failure
    details = Column(Text, nullable=True)
