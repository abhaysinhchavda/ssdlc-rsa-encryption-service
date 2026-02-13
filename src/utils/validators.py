"""
Input Validation & Sanitization Utilities

Centralised validators following OWASP Input Validation Cheat Sheet.
Defence-in-depth: validation is applied at API boundary AND service layer.
"""

from __future__ import annotations

import os
import re
from pathlib import PurePosixPath

ALLOWED_EXTENSIONS = {".txt", ".pdf", ".docx", ".xlsx", ".csv", ".json", ".xml", ".png", ".jpg", ".zip"}
MAX_FILENAME_LENGTH = 255
FILENAME_REGEX = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.\-() ]{0,253}[a-zA-Z0-9]$")


class ValidationError(Exception):
    """Raised when input validation fails."""

    def __init__(self, field: str, reason: str) -> None:
        self.field = field
        self.reason = reason
        super().__init__(f"Validation failed for '{field}': {reason}")


def validate_filename(filename: str) -> str:
    """
    Validate and sanitise an uploaded filename.

    Defends against:
      - Path traversal (../ or absolute paths)
      - Null-byte injection
      - Disallowed extensions
      - Excessively long names
    """
    if not filename or not isinstance(filename, str):
        raise ValidationError("filename", "Filename must be a non-empty string")

    # Strip null bytes
    filename = filename.replace("\x00", "")

    # Prevent path traversal — take only the basename
    filename = PurePosixPath(filename).name
    filename = os.path.basename(filename)

    if len(filename) > MAX_FILENAME_LENGTH:
        raise ValidationError("filename", f"Filename exceeds {MAX_FILENAME_LENGTH} characters")

    if not FILENAME_REGEX.match(filename):
        raise ValidationError("filename", "Filename contains disallowed characters")

    # Extension whitelist
    _, ext = os.path.splitext(filename)
    if ext.lower() not in ALLOWED_EXTENSIONS:
        raise ValidationError("filename", f"Extension '{ext}' is not allowed. Allowed: {ALLOWED_EXTENSIONS}")

    return filename


def validate_file_size(size_bytes: int, max_mb: int) -> None:
    """Reject files that exceed the configured maximum size."""
    max_bytes = max_mb * 1024 * 1024
    if size_bytes > max_bytes:
        raise ValidationError("file_size", f"File exceeds maximum size of {max_mb} MB")
    if size_bytes == 0:
        raise ValidationError("file_size", "File is empty")


def validate_user_id(user_id: str) -> str:
    """Validate that a user ID is a safe UUID-like string."""
    uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
    if not uuid_re.match(user_id):
        raise ValidationError("user_id", "Invalid user ID format")
    return user_id


def validate_email(email: str) -> str:
    """Basic email format validation (structural check only)."""
    email_re = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
    if not email_re.match(email) or len(email) > 320:
        raise ValidationError("email", "Invalid email format")
    return email.lower()


def validate_password_strength(password: str) -> None:
    """
    Enforce NIST SP 800-63B password guidelines:
      - Minimum 12 characters
      - At least one uppercase, one lowercase, one digit, one special character
      - No more than 128 characters
    """
    if len(password) < 12:
        raise ValidationError("password", "Password must be at least 12 characters")
    if len(password) > 128:
        raise ValidationError("password", "Password must not exceed 128 characters")
    if not re.search(r"[A-Z]", password):
        raise ValidationError("password", "Password must contain at least one uppercase letter")
    if not re.search(r"[a-z]", password):
        raise ValidationError("password", "Password must contain at least one lowercase letter")
    if not re.search(r"\d", password):
        raise ValidationError("password", "Password must contain at least one digit")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        raise ValidationError("password", "Password must contain at least one special character")
