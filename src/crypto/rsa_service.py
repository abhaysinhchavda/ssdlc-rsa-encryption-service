"""
RSA Encryption / Decryption Service

Implements hybrid encryption (RSA + AES-GCM) — the industry-standard approach
for encrypting files with RSA. Pure RSA can only encrypt data smaller than the
key modulus, so we:

  1. Generate a random AES-256 session key (32 bytes from CSPRNG)
  2. Encrypt the file payload with AES-256-GCM (authenticated encryption)
  3. Encrypt the AES session key with RSA-OAEP (SHA-256 + MGF1-SHA-256)
  4. Package: [RSA-encrypted session key | GCM nonce | GCM tag | ciphertext]

Decryption reverses this process.

Security controls:
  - OAEP padding prevents padding oracle attacks (no PKCS#1 v1.5)
  - AES-GCM provides confidentiality + integrity (authenticated encryption)
  - Unique nonce per encryption operation (96-bit from os.urandom)
  - Constant-time comparison where applicable
  - No ECB mode, no CBC without HMAC

References:
  - NIST SP 800-56B Rev 2 (RSA Key Transport)
  - NIST SP 800-38D (AES-GCM)
  - OWASP Cryptographic Failures
"""

from __future__ import annotations

import os
import struct
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.utils.logging_config import get_logger

logger = get_logger(__name__)

# ── Constants ────────────────────────────────────────────────────────────────
AES_KEY_SIZE = 32  # 256 bits
GCM_NONCE_SIZE = 12  # 96 bits (recommended by NIST)
GCM_TAG_SIZE = 16  # 128 bits

# Header format: <encrypted_key_length (2 bytes)><encrypted_key><nonce><tag><ciphertext>
HEADER_FORMAT = ">H"  # unsigned short, big-endian


class RSAEncryptionService:
    """
    Hybrid RSA + AES-GCM encryption service.

    Thread-safe and stateless — all crypto state is passed per-call.
    """

    # ── RSA OAEP Padding Configuration ───────────────────────────────────────
    _OAEP_PADDING = asym_padding.OAEP(
        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    # ── Encryption ───────────────────────────────────────────────────────────

    def encrypt_file(
        self,
        plaintext_stream: BinaryIO,
        public_key: rsa.RSAPublicKey,
    ) -> bytes:
        """
        Encrypt file data using hybrid RSA + AES-GCM.

        Args:
            plaintext_stream: Readable binary stream of the plaintext file.
            public_key:       RSA public key to wrap the AES session key.

        Returns:
            Encrypted bundle as bytes.
        """
        plaintext = plaintext_stream.read()
        if not plaintext:
            raise ValueError("Cannot encrypt empty data")

        # 1. Generate ephemeral AES-256 key (CSPRNG)
        aes_key = os.urandom(AES_KEY_SIZE)
        nonce = os.urandom(GCM_NONCE_SIZE)

        # 2. Encrypt payload with AES-256-GCM
        aesgcm = AESGCM(aes_key)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)
        # cryptography library appends tag to ciphertext
        ciphertext = ciphertext_with_tag[:-GCM_TAG_SIZE]
        tag = ciphertext_with_tag[-GCM_TAG_SIZE:]

        # 3. Encrypt AES key with RSA-OAEP
        encrypted_aes_key = public_key.encrypt(aes_key, self._OAEP_PADDING)

        # 4. Assemble encrypted bundle
        #    Format: [enc_key_len (2B) | encrypted_aes_key | nonce (12B) | tag (16B) | ciphertext]
        header = struct.pack(HEADER_FORMAT, len(encrypted_aes_key))
        encrypted_bundle = header + encrypted_aes_key + nonce + tag + ciphertext

        logger.info(
            "file_encrypted",
            plaintext_size=len(plaintext),
            ciphertext_size=len(encrypted_bundle),
            aes_key_size=AES_KEY_SIZE * 8,
        )

        # Wipe the AES key from memory (best-effort in Python)
        aes_key = b"\x00" * AES_KEY_SIZE

        return encrypted_bundle

    # ── Decryption ───────────────────────────────────────────────────────────

    def decrypt_file(
        self,
        encrypted_bundle: bytes,
        private_key: rsa.RSAPrivateKey,
    ) -> bytes:
        """
        Decrypt a file encrypted with encrypt_file().

        Args:
            encrypted_bundle: The encrypted bundle produced by encrypt_file().
            private_key:      RSA private key corresponding to the public key
                              used during encryption.

        Returns:
            Decrypted plaintext bytes.

        Raises:
            ValueError: If the bundle is malformed or tampered with.
        """
        if len(encrypted_bundle) < struct.calcsize(HEADER_FORMAT):
            raise ValueError("Encrypted bundle is too short")

        offset = 0

        # 1. Read encrypted AES key length
        key_len_size = struct.calcsize(HEADER_FORMAT)
        (enc_key_len,) = struct.unpack(HEADER_FORMAT, encrypted_bundle[offset:offset + key_len_size])
        offset += key_len_size

        # 2. Extract encrypted AES key
        if offset + enc_key_len > len(encrypted_bundle):
            raise ValueError("Malformed bundle: encrypted key length exceeds data")
        encrypted_aes_key = encrypted_bundle[offset:offset + enc_key_len]
        offset += enc_key_len

        # 3. Extract nonce
        if offset + GCM_NONCE_SIZE > len(encrypted_bundle):
            raise ValueError("Malformed bundle: missing nonce")
        nonce = encrypted_bundle[offset:offset + GCM_NONCE_SIZE]
        offset += GCM_NONCE_SIZE

        # 4. Extract GCM tag
        if offset + GCM_TAG_SIZE > len(encrypted_bundle):
            raise ValueError("Malformed bundle: missing GCM tag")
        tag = encrypted_bundle[offset:offset + GCM_TAG_SIZE]
        offset += GCM_TAG_SIZE

        # 5. Extract ciphertext
        ciphertext = encrypted_bundle[offset:]
        if not ciphertext:
            raise ValueError("Malformed bundle: missing ciphertext")

        # 6. Decrypt AES session key with RSA-OAEP
        try:
            aes_key = private_key.decrypt(encrypted_aes_key, self._OAEP_PADDING)
        except Exception as e:
            logger.error("rsa_decryption_failed", error=str(e))
            raise ValueError("RSA decryption failed — wrong key or corrupted data") from e

        # 7. Decrypt payload with AES-GCM (tag verification included)
        try:
            aesgcm = AESGCM(aes_key)
            # Re-assemble ciphertext + tag as cryptography library expects
            plaintext = aesgcm.decrypt(nonce, ciphertext + tag, None)
        except Exception as e:
            logger.error("aes_gcm_decryption_failed", error=str(e))
            raise ValueError(
                "AES-GCM decryption/authentication failed — data may be tampered"
            ) from e
        finally:
            # Best-effort key wipe
            aes_key = b"\x00" * AES_KEY_SIZE

        logger.info(
            "file_decrypted",
            ciphertext_size=len(encrypted_bundle),
            plaintext_size=len(plaintext),
        )

        return plaintext

    # ── Utility ──────────────────────────────────────────────────────────────

    @staticmethod
    def get_max_plaintext_size(key_size_bits: int) -> int:
        """
        Maximum bytes that RSA-OAEP with SHA-256 can encrypt directly.
        With hybrid encryption this is irrelevant for file size, but useful
        for understanding the session-key wrapping limit.

        Formula: (key_size_bytes) - 2*hash_size - 2
        """
        key_size_bytes = key_size_bits // 8
        hash_size = 32  # SHA-256
        return key_size_bytes - 2 * hash_size - 2
