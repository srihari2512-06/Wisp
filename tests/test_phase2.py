"""Phase 2 unit and integration tests: Cryptography, Pairing, and Memory Hygiene."""

from __future__ import annotations

import asyncio
import os
import pytest
from cryptography.exceptions import InvalidTag

from wisp.daemon.core import WispDaemon
from wisp.daemon.crypto import EphemeralKeyPair, decrypt, encrypt
from wisp.daemon.hygiene import SecureBuffer, zeroize
from wisp.daemon.pairing import PairingManager, compute_pairing_code
from wisp.daemon.peer import Peer


def test_memory_hygiene_zeroize() -> None:
    """Test that zeroize and SecureBuffer overwrite raw memory with 0x00."""
    secret = b"SUPER_SECRET_API_KEY_12345"
    sbuf = SecureBuffer(secret)
    assert sbuf.as_bytes() == secret

    # Access raw bytearray before wipe
    raw_arr = sbuf.raw
    assert bytes(raw_arr) == secret

    # Wipe buffer
    sbuf.wipe()

    # Verify all bytes were overwritten with zeros
    assert all(b == 0 for b in raw_arr)

    # Accessing wiped buffer should raise ValueError
    with pytest.raises(ValueError, match="wiped"):
        _ = sbuf.as_bytes()


def test_secure_buffer_context_manager() -> None:
    """Test SecureBuffer context manager zeroizes memory upon exit."""
    raw_ref = None
    with SecureBuffer(b"EPHEMERAL_CLIPBOARD_DATA") as sbuf:
        raw_ref = sbuf.raw
        assert bytes(raw_ref) == b"EPHEMERAL_CLIPBOARD_DATA"

    # Outside context manager, raw_ref underlying bytes must be 0
    assert raw_ref is not None
    assert all(b == 0 for b in raw_ref)


def test_ecdh_key_derivation_and_pairing_code() -> None:
    """Test that two independent keypairs derive identical shared AES keys and pairing codes."""
    alice_kp = EphemeralKeyPair()
    bob_kp = EphemeralKeyPair()

    # Public keys are 32 bytes
    assert len(alice_kp.public_bytes) == 32
    assert len(bob_kp.public_bytes) == 32

    # Deterministic pairing code
    code_alice = compute_pairing_code(alice_kp.public_bytes, bob_kp.public_bytes)
    code_bob = compute_pairing_code(bob_kp.public_bytes, alice_kp.public_bytes)
    assert len(code_alice) == 6
    assert code_alice.isdigit()
    assert code_alice == code_bob

    # Derive shared session key via ECDH + HKDF
    alice_derived = alice_kp.derive_shared_secret(bob_kp.public_bytes)
    bob_derived = bob_kp.derive_shared_secret(alice_kp.public_bytes)

    assert bytes(alice_derived) == bytes(bob_derived)
    assert len(alice_derived) == 32


def test_aes_gcm_tamper_detection() -> None:
    """Test that tampering with even a single byte of ciphertext causes GCM authentication failure."""
    kp_a = EphemeralKeyPair()
    kp_b = EphemeralKeyPair()
    key = kp_a.derive_shared_secret(kp_b.public_bytes)

    original_plaintext = b"sk-live-wisp-secret-api-token-998877"
    ciphertext = encrypt(original_plaintext, key)

    # Verify correct decryption
    with decrypt(ciphertext, key) as decrypted:
        assert decrypted.as_bytes() == original_plaintext

    # 1. Tamper with ciphertext payload body
    tampered_bytes = bytearray(ciphertext)
    tampered_bytes[-1] ^= 0x01  # Flip one bit in the MAC tag or ciphertext
    with pytest.raises(InvalidTag):
        decrypt(bytes(tampered_bytes), key)

    # 2. Tamper with nonce
    tampered_nonce = bytearray(ciphertext)
    tampered_nonce[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt(bytes(tampered_nonce), key)

    # 3. Decrypt with wrong key (simulating eavesdropper or wrong peer)
    wrong_key = os.urandom(32)
    with pytest.raises(InvalidTag):
        decrypt(ciphertext, wrong_key)


@pytest.mark.asyncio
async def test_two_daemons_encrypted_pairing_and_transfer() -> None:
    """Integration test: Two daemons establish ECDH handshake, verify pairing code, and transfer encrypted payload."""
    received_payloads_b = []

    def on_b_payload(sender_id: str, sender_name: str, secure_buf: SecureBuffer, meta: dict) -> None:
        received_payloads_b.append(secure_buf.as_str())

    daemon_a = WispDaemon(device_name="Daemon-Alice", p2p_port=0, control_port=0)
    daemon_b = WispDaemon(
        device_name="Daemon-Bob",
        p2p_port=0,
        control_port=0,
        on_payload_callback=on_b_payload,
    )

    await daemon_a.start()
    await daemon_b.start()

    try:
        # Register peers directly for test determinism
        daemon_a.discovery.peers[daemon_b.session_id] = Peer(
            id=daemon_b.session_id,
            name=daemon_b.device_name,
            ip="127.0.0.1",
            port=daemon_b.transport.actual_port,
            public_key=daemon_b.keypair.public_bytes,
        )
        daemon_b.discovery.peers[daemon_a.session_id] = Peer(
            id=daemon_a.session_id,
            name=daemon_a.device_name,
            ip="127.0.0.1",
            port=daemon_a.transport.actual_port,
            public_key=daemon_a.keypair.public_bytes,
        )

        # 1. Attempt sending payload BEFORE pairing -> MUST fail
        unpaired_res = await daemon_a.send_message("Daemon-Bob", "Top secret data")
        assert unpaired_res["success"] is False
        assert unpaired_res.get("pairing_required") is True

        # 2. Both nodes confirm pairing
        conf_a = await daemon_a.confirm_pairing("Daemon-Bob")
        conf_b = await daemon_b.confirm_pairing("Daemon-Alice")

        assert conf_a["success"] is True
        assert conf_b["success"] is True
        # Both must compute the identical 6-digit SAS code
        assert conf_a["code"] == conf_b["code"]
        assert len(conf_a["code"]) == 6

        # 3. Send encrypted payload from Alice -> Bob
        secret_msg = "Zero-Knowledge Secret API Token #77123"
        send_res = await daemon_a.send_message("Daemon-Bob", secret_msg, is_clipboard=True)
        assert send_res["success"] is True

        # Allow async processing
        await asyncio.sleep(0.2)

        # Verify Bob received the plaintext
        assert len(received_payloads_b) == 1
        assert received_payloads_b[0] == secret_msg

    finally:
        await daemon_a.stop()
        await daemon_b.stop()
