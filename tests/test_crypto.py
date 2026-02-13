"""
Cryptographic Module Tests

Tests cover:
  - RSA key generation with valid parameters
  - Rejection of weak key sizes
  - Hybrid encryption / decryption round-trip
  - Tamper detection (modified ciphertext)
  - Wrong-key decryption failure
  - Empty input handling
  - Key revocation enforcement
"""

from __future__ import annotations

import io
import os
import tempfile

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.crypto.key_manager import KeyManager
from src.crypto.rsa_service import RSAEncryptionService


# ── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
def key_manager(tmp_path):
    """Key manager with temporary storage."""
    return KeyManager(key_store_dir=str(tmp_path / "keys"), default_key_size=2048)


@pytest.fixture
def rsa_service():
    return RSAEncryptionService()


@pytest.fixture
def test_passphrase():
    return b"TestPassphrase!123"


@pytest.fixture
def owner_id():
    return "550e8400-e29b-41d4-a716-446655440001"


# ── Key Generation Tests ─────────────────────────────────────────────────────


class TestKeyGeneration:

    def test_generate_key_pair_creates_files(self, key_manager, owner_id, test_passphrase):
        """Generated key pair should create private.pem, public.pem, and meta.json."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)

        assert meta.key_id is not None
        assert meta.owner_id == owner_id
        assert meta.key_size == 2048
        assert meta.revoked is False

        # Verify files exist
        key_dir = key_manager.key_store_dir / owner_id / meta.key_id
        assert (key_dir / "private.pem").exists()
        assert (key_dir / "public.pem").exists()
        assert (key_dir / "meta.json").exists()

    def test_reject_weak_key_size(self, key_manager, owner_id, test_passphrase):
        """Key sizes below 2048 bits must be rejected."""
        with pytest.raises(ValueError, match="at least 2048"):
            key_manager.generate_key_pair(owner_id, test_passphrase, key_size=1024)

    def test_load_public_key(self, key_manager, owner_id, test_passphrase):
        """Public key should load without a passphrase."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)
        pub = key_manager.load_public_key(owner_id, meta.key_id)
        assert pub.key_size == 2048

    def test_load_private_key_correct_passphrase(self, key_manager, owner_id, test_passphrase):
        """Private key should load with the correct passphrase."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)
        priv = key_manager.load_private_key(owner_id, meta.key_id, test_passphrase)
        assert priv.key_size == 2048

    def test_load_private_key_wrong_passphrase(self, key_manager, owner_id, test_passphrase):
        """Private key must not load with the wrong passphrase."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)
        with pytest.raises(Exception):
            key_manager.load_private_key(owner_id, meta.key_id, b"WrongPassphrase!")

    def test_key_revocation(self, key_manager, owner_id, test_passphrase):
        """Revoked keys must not be loadable."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)
        key_manager.revoke_key(owner_id, meta.key_id)

        with pytest.raises(PermissionError, match="revoked"):
            key_manager.load_private_key(owner_id, meta.key_id, test_passphrase)

    def test_list_keys(self, key_manager, owner_id, test_passphrase):
        """List should return all generated keys."""
        key_manager.generate_key_pair(owner_id, test_passphrase)
        key_manager.generate_key_pair(owner_id, test_passphrase)
        keys = key_manager.list_keys(owner_id)
        assert len(keys) == 2


# ── Encryption / Decryption Tests ────────────────────────────────────────────


class TestRSAEncryption:

    def test_encrypt_decrypt_roundtrip(self, key_manager, rsa_service, owner_id, test_passphrase):
        """Encrypting and then decrypting should return the original data."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)
        pub = key_manager.load_public_key(owner_id, meta.key_id)
        priv = key_manager.load_private_key(owner_id, meta.key_id, test_passphrase)

        original = b"Hello, this is a test file for RSA hybrid encryption!"
        encrypted = rsa_service.encrypt_file(io.BytesIO(original), pub)

        assert encrypted != original
        assert len(encrypted) > len(original)

        decrypted = rsa_service.decrypt_file(encrypted, priv)
        assert decrypted == original

    def test_encrypt_large_file(self, key_manager, rsa_service, owner_id, test_passphrase):
        """Hybrid encryption should handle files larger than RSA key modulus."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)
        pub = key_manager.load_public_key(owner_id, meta.key_id)
        priv = key_manager.load_private_key(owner_id, meta.key_id, test_passphrase)

        # 1 MB file
        original = os.urandom(1024 * 1024)
        encrypted = rsa_service.encrypt_file(io.BytesIO(original), pub)
        decrypted = rsa_service.decrypt_file(encrypted, priv)
        assert decrypted == original

    def test_tamper_detection(self, key_manager, rsa_service, owner_id, test_passphrase):
        """Modifying the ciphertext must cause decryption to fail (GCM integrity)."""
        meta = key_manager.generate_key_pair(owner_id, test_passphrase)
        pub = key_manager.load_public_key(owner_id, meta.key_id)
        priv = key_manager.load_private_key(owner_id, meta.key_id, test_passphrase)

        original = b"Sensitive data that must not be tampered with."
        encrypted = rsa_service.encrypt_file(io.BytesIO(original), pub)

        # Tamper: flip a byte in the ciphertext area
        tampered = bytearray(encrypted)
        tampered[-10] ^= 0xFF
        tampered = bytes(tampered)

        with pytest.raises(ValueError, match="tampered|failed"):
            rsa_service.decrypt_file(tampered, priv)

    def test_wrong_key_decryption(self, key_manager, rsa_service, owner_id, test_passphrase):
        """Decryption with a different key pair must fail."""
        # Generate two different key pairs
        meta1 = key_manager.generate_key_pair(owner_id, test_passphrase)
        meta2 = key_manager.generate_key_pair(owner_id, test_passphrase)

        pub1 = key_manager.load_public_key(owner_id, meta1.key_id)
        priv2 = key_manager.load_private_key(owner_id, meta2.key_id, test_passphrase)

        original = b"This should only decrypt with the matching private key."
        encrypted = rsa_service.encrypt_file(io.BytesIO(original), pub1)

        with pytest.raises(ValueError):
            rsa_service.decrypt_file(encrypted, priv2)

    def test_empty_input_rejected(self, rsa_service):
        """Encrypting empty data should raise an error."""
        # Generate a throwaway key for this test
        from cryptography.hazmat.primitives.asymmetric import rsa as rsa_gen

        priv = rsa_gen.generate_private_key(public_exponent=65537, key_size=2048)
        pub = priv.public_key()

        with pytest.raises(ValueError, match="empty"):
            rsa_service.encrypt_file(io.BytesIO(b""), pub)

    def test_malformed_bundle_rejected(self, rsa_service):
        """A truncated or malformed bundle must be rejected."""
        from cryptography.hazmat.primitives.asymmetric import rsa as rsa_gen

        priv = rsa_gen.generate_private_key(public_exponent=65537, key_size=2048)

        with pytest.raises(ValueError):
            rsa_service.decrypt_file(b"\x00\x01", priv)

    def test_max_rsa_direct_size(self):
        """Verify max direct RSA-OAEP payload calculation."""
        svc = RSAEncryptionService()
        # 2048-bit key: 256 bytes - 2*32 - 2 = 190 bytes
        assert svc.get_max_plaintext_size(2048) == 190
        # 4096-bit key: 512 bytes - 2*32 - 2 = 446 bytes
        assert svc.get_max_plaintext_size(4096) == 446
