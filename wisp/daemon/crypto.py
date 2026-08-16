"""Cryptographic primitives for Wisp: X25519 ECDH, HKDF-SHA256, and AES-256-GCM."""

from __future__ import annotations

import os
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from wisp.daemon.hygiene import SecureBuffer, zeroize

HKDF_SALT = b"wisp-v1-key-exchange"
HKDF_INFO = b"wisp-aes-256-gcm-session"
NONCE_LENGTH_BYTES = 12  # Standard 96-bit nonce for AES-GCM
KEY_LENGTH_BYTES = 32    # 256-bit AES key


class EphemeralKeyPair:
    """Ephemeral X25519 keypair regenerated on daemon startup and kept purely in memory."""

    def __init__(self) -> None:
        self._private_key: x25519.X25519PrivateKey = x25519.X25519PrivateKey.generate()
        self._public_key: x25519.X25519PublicKey = self._private_key.public_key()
        self._public_bytes: bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def public_bytes(self) -> bytes:
        """Raw 32-byte public key."""
        return self._public_bytes

    def derive_shared_secret(self, peer_public_bytes: bytes) -> bytearray:
        """Perform ECDH exchange to compute shared secret, then HKDF-derive 32-byte AES key."""
        if len(peer_public_bytes) != 32:
            raise ValueError(f"Expected 32-byte X25519 public key, got {len(peer_public_bytes)} bytes")

        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
        raw_shared = self._private_key.exchange(peer_pub)

        try:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=KEY_LENGTH_BYTES,
                salt=HKDF_SALT,
                info=HKDF_INFO,
            )
            derived_key = hkdf.derive(raw_shared)
            return bytearray(derived_key)
        finally:
            # Wipe raw shared secret immediately
            if isinstance(raw_shared, (bytearray, memoryview)):
                zeroize(raw_shared)


def encrypt(
    plaintext: bytes | bytearray | str,
    key: bytes | bytearray,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """
    Encrypt plaintext using AES-256-GCM with a fresh random 96-bit nonce.

    Returns:
        bytes: nonce (12 bytes) + ciphertext_with_tag (len + 16 bytes)
    """
    if isinstance(plaintext, str):
        pt_bytes = plaintext.encode("utf-8")
    else:
        pt_bytes = bytes(plaintext)

    nonce = os.urandom(NONCE_LENGTH_BYTES)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, pt_bytes, associated_data)
    return nonce + ciphertext


def decrypt(
    payload: bytes,
    key: bytes | bytearray,
    associated_data: Optional[bytes] = None,
) -> SecureBuffer:
    """
    Decrypt payload using AES-256-GCM and return result inside a SecureBuffer.

    Raises:
        InvalidTag: If the ciphertext or nonce has been altered or tampered with.
        ValueError: If the payload is too short.
    """
    if len(payload) < NONCE_LENGTH_BYTES + 16:
        raise ValueError("Payload too short to contain nonce and GCM authentication tag")

    nonce = payload[:NONCE_LENGTH_BYTES]
    ciphertext = payload[NONCE_LENGTH_BYTES:]
    aesgcm = AESGCM(bytes(key))
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, associated_data)

    return SecureBuffer(plaintext_bytes)
