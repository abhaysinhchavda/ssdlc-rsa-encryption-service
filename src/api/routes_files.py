"""
File & Encryption API Routes

Endpoints:
  POST   /api/v1/files/upload            — Upload a file
  GET    /api/v1/files/{file_id}          — Download a file
  POST   /api/v1/files/{file_id}/encrypt  — Encrypt an uploaded file
  POST   /api/v1/files/{file_id}/decrypt  — Decrypt an encrypted file
  DELETE /api/v1/files/{file_id}          — Delete a file
  POST   /api/v1/keys/generate            — Generate RSA key pair
  GET    /api/v1/keys                     — List user's keys
  POST   /api/v1/keys/{key_id}/revoke     — Revoke a key

Security:
  - Every endpoint checks authentication + authorisation
  - Tenant isolation enforced on every resource access
  - File ownership verified before operations
  - All crypto operations use hybrid RSA + AES-GCM
"""

from __future__ import annotations

import io
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.middleware import get_current_user
from src.auth.jwt_handler import TokenPayload
from src.auth.models import AuditLog, FileRecord
from src.auth.rbac import (
    Permission,
    check_permission,
    enforce_resource_ownership,
)
from src.config import get_settings
from src.crypto.key_manager import KeyManager
from src.crypto.rsa_service import RSAEncryptionService
from src.database import get_db
from src.storage.file_store import SecureFileStore
from src.utils.logging_config import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1", tags=["Files & Encryption"])


# ── Singletons (injected via dependency) ─────────────────────────────────────


def get_file_store() -> SecureFileStore:
    settings = get_settings()
    return SecureFileStore(settings.upload_dir, settings.encrypted_dir, settings.max_file_size_mb)


def get_key_manager() -> KeyManager:
    settings = get_settings()
    return KeyManager(default_key_size=settings.rsa_key_size, public_exponent=settings.rsa_public_exponent)


def get_rsa_service() -> RSAEncryptionService:
    return RSAEncryptionService()


# ── Schemas ──────────────────────────────────────────────────────────────────


class FileResponse(BaseModel):
    id: str
    original_filename: str
    file_size: str
    sha256_hash: str
    is_encrypted: bool
    key_id: Optional[str] = None
    created_at: str


class KeyResponse(BaseModel):
    key_id: str
    key_size: int
    algorithm: str
    created_at: str
    revoked: bool


class KeyGenerateRequest(BaseModel):
    passphrase: str = Field(min_length=12, description="Passphrase to encrypt private key at rest")
    key_size: Optional[int] = Field(default=None, description="RSA key size (2048, 3072, 4096)")


class EncryptRequest(BaseModel):
    key_id: str
    passphrase: Optional[str] = None  # Not needed for encryption (public key)


class DecryptRequest(BaseModel):
    key_id: str
    passphrase: str = Field(min_length=1, description="Passphrase to unlock private key")


class MessageResponse(BaseModel):
    message: str


# ── File Endpoints ───────────────────────────────────────────────────────────


@router.post("/files/upload", response_model=FileResponse, status_code=status.HTTP_201_CREATED)
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    current_user: TokenPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    store: SecureFileStore = Depends(get_file_store),
):
    """Upload a file. The file is stored with integrity hash."""
    check_permission(current_user, Permission.FILE_UPLOAD)

    file_data = await file.read()

    try:
        stored_filename, sha256_hash, full_path = store.store_upload(
            tenant_id=current_user.tenant_id,
            original_filename=file.filename or "unnamed",
            file_data=file_data,
        )
    except Exception as e:
        logger.error("file_upload_failed", error=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    # Create database record
    record = FileRecord(
        owner_id=current_user.sub,
        tenant_id=current_user.tenant_id,
        original_filename=file.filename or "unnamed",
        stored_filename=stored_filename,
        file_size=str(len(file_data)),
        content_type=file.content_type,
        sha256_hash=sha256_hash,
    )
    db.add(record)

    # Audit
    audit = AuditLog(
        user_id=current_user.sub,
        tenant_id=current_user.tenant_id,
        action="file_uploaded",
        resource=record.id,
        ip_address=request.client.host if request.client else None,
        status="success",
    )
    db.add(audit)
    await db.flush()

    return FileResponse(
        id=record.id,
        original_filename=record.original_filename,
        file_size=record.file_size,
        sha256_hash=record.sha256_hash,
        is_encrypted=record.is_encrypted,
        created_at=record.created_at.isoformat() if record.created_at else "",
    )


@router.get("/files/{file_id}")
async def download_file(
    file_id: str,
    current_user: TokenPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    store: SecureFileStore = Depends(get_file_store),
):
    """Download a file (original or encrypted)."""
    check_permission(current_user, Permission.FILE_DOWNLOAD)

    record = await _get_file_record(file_id, db)
    enforce_resource_ownership(current_user, record.owner_id, record.tenant_id)

    try:
        if record.is_encrypted and record.encrypted_filename:
            data = store.read_encrypted(record.tenant_id, record.encrypted_filename)
            filename = f"encrypted_{record.original_filename}.enc"
            media_type = "application/octet-stream"
        else:
            data = store.read_upload(record.tenant_id, record.stored_filename)
            filename = record.original_filename
            media_type = record.content_type or "application/octet-stream"
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found on storage")

    return Response(
        content=data,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/files/{file_id}/encrypt", response_model=FileResponse)
async def encrypt_file(
    file_id: str,
    body: EncryptRequest,
    request: Request,
    current_user: TokenPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    store: SecureFileStore = Depends(get_file_store),
    key_mgr: KeyManager = Depends(get_key_manager),
    rsa_svc: RSAEncryptionService = Depends(get_rsa_service),
):
    """Encrypt an uploaded file using the specified RSA key."""
    check_permission(current_user, Permission.FILE_ENCRYPT)

    record = await _get_file_record(file_id, db)
    enforce_resource_ownership(current_user, record.owner_id, record.tenant_id)

    if record.is_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File is already encrypted")

    # Load public key
    try:
        public_key = key_mgr.load_public_key(current_user.sub, body.key_id)
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="RSA key not found")
    except PermissionError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))

    # Read plaintext
    try:
        plaintext = store.read_upload(record.tenant_id, record.stored_filename)
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source file not found")

    # Encrypt
    encrypted_data = rsa_svc.encrypt_file(io.BytesIO(plaintext), public_key)

    # Store encrypted file
    encrypted_filename = store.store_encrypted(
        record.tenant_id, encrypted_data, record.stored_filename
    )

    # Update record
    record.is_encrypted = True
    record.encrypted_filename = encrypted_filename
    record.key_id = body.key_id
    await db.flush()

    # Audit
    audit = AuditLog(
        user_id=current_user.sub,
        tenant_id=current_user.tenant_id,
        action="file_encrypted",
        resource=record.id,
        ip_address=request.client.host if request.client else None,
        status="success",
        details=f"key_id={body.key_id}",
    )
    db.add(audit)

    return FileResponse(
        id=record.id,
        original_filename=record.original_filename,
        file_size=record.file_size,
        sha256_hash=record.sha256_hash,
        is_encrypted=record.is_encrypted,
        key_id=record.key_id,
        created_at=record.created_at.isoformat() if record.created_at else "",
    )


@router.post("/files/{file_id}/decrypt")
async def decrypt_file(
    file_id: str,
    body: DecryptRequest,
    request: Request,
    current_user: TokenPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    store: SecureFileStore = Depends(get_file_store),
    key_mgr: KeyManager = Depends(get_key_manager),
    rsa_svc: RSAEncryptionService = Depends(get_rsa_service),
):
    """Decrypt an encrypted file. Requires the private key passphrase."""
    check_permission(current_user, Permission.FILE_DECRYPT)

    record = await _get_file_record(file_id, db)
    enforce_resource_ownership(current_user, record.owner_id, record.tenant_id)

    if not record.is_encrypted or not record.encrypted_filename:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File is not encrypted")

    # Load private key
    try:
        private_key = key_mgr.load_private_key(
            current_user.sub, body.key_id, body.passphrase.encode("utf-8")
        )
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="RSA key not found")
    except PermissionError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid passphrase")

    # Read encrypted data
    try:
        encrypted_data = store.read_encrypted(record.tenant_id, record.encrypted_filename)
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Encrypted file not found")

    # Decrypt
    try:
        plaintext = rsa_svc.decrypt_file(encrypted_data, private_key)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    # Audit
    audit = AuditLog(
        user_id=current_user.sub,
        tenant_id=current_user.tenant_id,
        action="file_decrypted",
        resource=record.id,
        ip_address=request.client.host if request.client else None,
        status="success",
        details=f"key_id={body.key_id}",
    )
    db.add(audit)

    return Response(
        content=plaintext,
        media_type=record.content_type or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{record.original_filename}"'},
    )


@router.delete("/files/{file_id}", response_model=MessageResponse)
async def delete_file(
    file_id: str,
    request: Request,
    current_user: TokenPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    store: SecureFileStore = Depends(get_file_store),
):
    """Securely delete a file and its encrypted counterpart."""
    check_permission(current_user, Permission.FILE_DELETE)

    record = await _get_file_record(file_id, db)
    enforce_resource_ownership(current_user, record.owner_id, record.tenant_id)

    # Delete from storage
    try:
        store.delete_file(record.tenant_id, record.stored_filename)
    except Exception:
        pass  # File may already be gone

    if record.encrypted_filename:
        try:
            store.delete_file(record.tenant_id, record.encrypted_filename, encrypted=True)
        except Exception:
            pass

    # Delete database record
    await db.delete(record)

    # Audit
    audit = AuditLog(
        user_id=current_user.sub,
        tenant_id=current_user.tenant_id,
        action="file_deleted",
        resource=file_id,
        ip_address=request.client.host if request.client else None,
        status="success",
    )
    db.add(audit)

    return MessageResponse(message="File deleted successfully")


# ── Key Management Endpoints ─────────────────────────────────────────────────


@router.post("/keys/generate", response_model=KeyResponse, status_code=status.HTTP_201_CREATED)
async def generate_key(
    body: KeyGenerateRequest,
    request: Request,
    current_user: TokenPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    key_mgr: KeyManager = Depends(get_key_manager),
):
    """Generate a new RSA key pair for the authenticated user."""
    check_permission(current_user, Permission.KEY_GENERATE)

    meta = key_mgr.generate_key_pair(
        owner_id=current_user.sub,
        passphrase=body.passphrase.encode("utf-8"),
        key_size=body.key_size,
    )

    # Audit
    audit = AuditLog(
        user_id=current_user.sub,
        tenant_id=current_user.tenant_id,
        action="key_generated",
        resource=meta.key_id,
        ip_address=request.client.host if request.client else None,
        status="success",
        details=f"key_size={meta.key_size}",
    )
    db.add(audit)

    return KeyResponse(
        key_id=meta.key_id,
        key_size=meta.key_size,
        algorithm=meta.algorithm,
        created_at=meta.created_at,
        revoked=meta.revoked,
    )


@router.get("/keys", response_model=list[KeyResponse])
async def list_keys(
    current_user: TokenPayload = Depends(get_current_user),
    key_mgr: KeyManager = Depends(get_key_manager),
):
    """List all RSA keys belonging to the authenticated user."""
    check_permission(current_user, Permission.KEY_LIST)

    keys = key_mgr.list_keys(current_user.sub)
    return [
        KeyResponse(
            key_id=k.key_id,
            key_size=k.key_size,
            algorithm=k.algorithm,
            created_at=k.created_at,
            revoked=k.revoked,
        )
        for k in keys
    ]


@router.post("/keys/{key_id}/revoke", response_model=MessageResponse)
async def revoke_key(
    key_id: str,
    request: Request,
    current_user: TokenPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    key_mgr: KeyManager = Depends(get_key_manager),
):
    """Revoke an RSA key — it can no longer be used for operations."""
    check_permission(current_user, Permission.KEY_REVOKE)

    try:
        key_mgr.revoke_key(current_user.sub, key_id)
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Key not found")

    # Audit
    audit = AuditLog(
        user_id=current_user.sub,
        tenant_id=current_user.tenant_id,
        action="key_revoked",
        resource=key_id,
        ip_address=request.client.host if request.client else None,
        status="success",
    )
    db.add(audit)

    return MessageResponse(message=f"Key {key_id} has been revoked")


# ── Internal Helpers ─────────────────────────────────────────────────────────


async def _get_file_record(file_id: str, db: AsyncSession) -> FileRecord:
    """Fetch a file record or raise 404."""
    result = await db.execute(select(FileRecord).where(FileRecord.id == file_id))
    record = result.scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    return record
