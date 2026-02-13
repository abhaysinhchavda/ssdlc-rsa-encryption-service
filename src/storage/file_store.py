"""
Secure File Storage Service

Handles file persistence with:
  - UUID-based stored filenames (prevents path traversal)
  - SHA-256 integrity hashes computed on upload
  - Tenant-isolated directory structure
  - File size validation pre-write
  - Secure deletion support

References:
  - OWASP File Upload Cheat Sheet
  - CWE-434 (Unrestricted Upload of File with Dangerous Type)
"""

from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

from src.utils.logging_config import get_logger
from src.utils.validators import validate_file_size, validate_filename

logger = get_logger(__name__)


class SecureFileStore:
    """
    Manages file storage with tenant isolation and integrity verification.

    Directory layout:
      <base_dir>/<tenant_id>/<uuid-filename>
    """

    def __init__(self, upload_dir: str, encrypted_dir: str, max_file_size_mb: int) -> None:
        self.upload_dir = Path(upload_dir)
        self.encrypted_dir = Path(encrypted_dir)
        self.max_file_size_mb = max_file_size_mb
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.encrypted_dir.mkdir(parents=True, exist_ok=True)

    # ── Upload ───────────────────────────────────────────────────────────────

    def store_upload(
        self,
        tenant_id: str,
        original_filename: str,
        file_data: bytes,
    ) -> tuple[str, str, str]:
        """
        Store an uploaded file securely.

        Args:
            tenant_id:         Tenant isolation boundary.
            original_filename: User-provided filename (validated & sanitised).
            file_data:         Raw file bytes.

        Returns:
            Tuple of (stored_filename, sha256_hash, full_path).
        """
        # Validate
        safe_name = validate_filename(original_filename)
        validate_file_size(len(file_data), self.max_file_size_mb)

        # Generate safe stored name (UUID + extension)
        _, ext = os.path.splitext(safe_name)
        stored_filename = f"{uuid.uuid4()}{ext}"

        # Compute integrity hash
        sha256_hash = hashlib.sha256(file_data).hexdigest()

        # Ensure tenant directory
        tenant_dir = self.upload_dir / tenant_id
        tenant_dir.mkdir(parents=True, exist_ok=True)

        # Write file
        file_path = tenant_dir / stored_filename
        file_path.write_bytes(file_data)

        logger.info(
            "file_stored",
            tenant_id=tenant_id,
            stored_filename=stored_filename,
            size=len(file_data),
            sha256=sha256_hash,
        )

        return stored_filename, sha256_hash, str(file_path)

    # ── Encrypted File Storage ───────────────────────────────────────────────

    def store_encrypted(
        self,
        tenant_id: str,
        encrypted_data: bytes,
        original_stored_filename: str,
    ) -> str:
        """
        Store an encrypted file.

        Returns:
            The encrypted file's stored filename.
        """
        encrypted_filename = f"{uuid.uuid4()}.enc"

        tenant_dir = self.encrypted_dir / tenant_id
        tenant_dir.mkdir(parents=True, exist_ok=True)

        file_path = tenant_dir / encrypted_filename
        file_path.write_bytes(encrypted_data)

        logger.info(
            "encrypted_file_stored",
            tenant_id=tenant_id,
            encrypted_filename=encrypted_filename,
            size=len(encrypted_data),
        )

        return encrypted_filename

    # ── Read ─────────────────────────────────────────────────────────────────

    def read_upload(self, tenant_id: str, stored_filename: str) -> bytes:
        """Read an uploaded file, verifying tenant isolation."""
        file_path = self._safe_path(self.upload_dir, tenant_id, stored_filename)
        return file_path.read_bytes()

    def read_encrypted(self, tenant_id: str, encrypted_filename: str) -> bytes:
        """Read an encrypted file, verifying tenant isolation."""
        file_path = self._safe_path(self.encrypted_dir, tenant_id, encrypted_filename)
        return file_path.read_bytes()

    # ── Delete ───────────────────────────────────────────────────────────────

    def delete_file(self, tenant_id: str, stored_filename: str, encrypted: bool = False) -> None:
        """Securely delete a file (overwrite with zeros before unlinking)."""
        base_dir = self.encrypted_dir if encrypted else self.upload_dir
        file_path = self._safe_path(base_dir, tenant_id, stored_filename)

        # Overwrite with zeros (best-effort secure delete)
        size = file_path.stat().st_size
        with open(file_path, "wb") as f:
            f.write(b"\x00" * size)
            f.flush()
            os.fsync(f.fileno())

        file_path.unlink()
        logger.info("file_deleted", tenant_id=tenant_id, filename=stored_filename)

    # ── Integrity Verification ───────────────────────────────────────────────

    def verify_integrity(self, tenant_id: str, stored_filename: str, expected_hash: str) -> bool:
        """Verify file integrity by comparing SHA-256 hashes."""
        file_data = self.read_upload(tenant_id, stored_filename)
        actual_hash = hashlib.sha256(file_data).hexdigest()
        # Constant-time comparison to prevent timing attacks
        import hmac
        return hmac.compare_digest(actual_hash, expected_hash)

    # ── Internal ─────────────────────────────────────────────────────────────

    def _safe_path(self, base_dir: Path, tenant_id: str, filename: str) -> Path:
        """
        Construct a file path with path-traversal protection.
        Ensures the resolved path stays within the tenant's directory.
        """
        # Strip any path components from filename
        safe_filename = os.path.basename(filename)
        file_path = (base_dir / tenant_id / safe_filename).resolve()
        allowed_base = (base_dir / tenant_id).resolve()

        if not str(file_path).startswith(str(allowed_base)):
            logger.error("path_traversal_attempt", tenant_id=tenant_id, filename=filename)
            raise PermissionError("Path traversal detected")

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {safe_filename}")

        return file_path
