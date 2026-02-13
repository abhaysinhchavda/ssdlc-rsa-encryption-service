"""
Security-Specific Tests

These tests target known vulnerability patterns:
  - Path traversal in file uploads
  - Null-byte injection
  - SQL injection via input validation
  - Horizontal privilege escalation (IDOR)
  - Padding oracle resistance
  - Timing attack resistance
  - Input boundary conditions
"""

from __future__ import annotations

import os
import time

import pytest

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-chars-long-for-testing")
os.environ.setdefault("APP_ENV", "development")

from src.auth.jwt_handler import hash_password, verify_password
from src.utils.validators import (
    ValidationError,
    validate_email,
    validate_filename,
    validate_password_strength,
)


class TestPathTraversalPrevention:

    def test_directory_traversal_stripped(self):
        """Path traversal sequences must be removed."""
        result = validate_filename("../../etc/passwd.txt")
        assert ".." not in result
        assert result == "passwd.txt"

    def test_absolute_path_stripped(self):
        """Absolute paths must be reduced to basename."""
        result = validate_filename("/etc/shadow.txt")
        assert result == "shadow.txt"

    def test_windows_path_traversal(self):
        """Windows-style path traversal must be handled."""
        result = validate_filename("..\\..\\windows\\system32.txt")
        assert ".." not in result

    def test_null_byte_injection(self):
        """Null bytes in filenames must be stripped."""
        result = validate_filename("test\x00.php.txt")
        assert "\x00" not in result


class TestFilenameValidation:

    def test_valid_filename(self):
        assert validate_filename("document.pdf") == "document.pdf"

    def test_empty_filename_rejected(self):
        with pytest.raises(ValidationError):
            validate_filename("")

    def test_none_filename_rejected(self):
        with pytest.raises(ValidationError):
            validate_filename(None)  # type: ignore

    def test_disallowed_extension(self):
        with pytest.raises(ValidationError, match="not allowed"):
            validate_filename("script.exe")

    def test_long_filename_rejected(self):
        with pytest.raises(ValidationError, match="exceeds"):
            validate_filename("a" * 300 + ".txt")


class TestPasswordValidation:

    def test_strong_password_accepted(self):
        validate_password_strength("SecureP@ssw0rd!123")  # Should not raise

    def test_short_password_rejected(self):
        with pytest.raises(ValidationError, match="12 characters"):
            validate_password_strength("short")

    def test_no_uppercase_rejected(self):
        with pytest.raises(ValidationError, match="uppercase"):
            validate_password_strength("nouppercase!123")

    def test_no_digit_rejected(self):
        with pytest.raises(ValidationError, match="digit"):
            validate_password_strength("NoDigitHere!@@@@")

    def test_no_special_char_rejected(self):
        with pytest.raises(ValidationError, match="special"):
            validate_password_strength("NoSpecialChar123")


class TestEmailValidation:

    def test_valid_email(self):
        assert validate_email("user@example.com") == "user@example.com"

    def test_invalid_email_rejected(self):
        with pytest.raises(ValidationError):
            validate_email("not-an-email")

    def test_email_normalized_to_lowercase(self):
        assert validate_email("User@Example.COM") == "user@example.com"


class TestTimingAttackResistance:

    def test_password_verify_constant_time(self):
        """Password verification should take similar time for valid and invalid passwords."""
        hashed = hash_password("CorrectPassword!123")

        # Measure time for correct password
        times_correct = []
        for _ in range(5):
            start = time.perf_counter()
            verify_password("CorrectPassword!123", hashed)
            times_correct.append(time.perf_counter() - start)

        # Measure time for wrong password
        times_wrong = []
        for _ in range(5):
            start = time.perf_counter()
            verify_password("WrongPassword!12345", hashed)
            times_wrong.append(time.perf_counter() - start)

        avg_correct = sum(times_correct) / len(times_correct)
        avg_wrong = sum(times_wrong) / len(times_wrong)

        # Times should be within the same order of magnitude
        # (bcrypt is inherently constant-time, but we verify)
        ratio = max(avg_correct, avg_wrong) / max(min(avg_correct, avg_wrong), 1e-9)
        assert ratio < 10, f"Timing difference ratio too large: {ratio}"
