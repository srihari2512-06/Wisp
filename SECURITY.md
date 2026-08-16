# Security Model & Threat Assessment

Wisp is designed as a **zero-knowledge, ephemeral local synchronization daemon**. This document outlines the security architecture, threat model, cryptographic primitives, and deliberate limitations.

---

## 🔒 Cryptographic Architecture

### 1. Ephemeral Key Exchange (X25519 ECDH)
- Upon daemon launch, an ephemeral X25519 keypair is generated in volatile RAM using `cryptography.hazmat.primitives.asymmetric.x25519`.
- Keys are never persisted to disk, configuration files, or non-volatile storage.
- Restarting the daemon destroys the private key and necessitates a new pairing handshake.

### 2. Session Key Derivation (HKDF-SHA256)
- Shared secrets computed via `private_key.exchange(peer_public_key)` are passed through HKDF (`HKDF-SHA256`) with fixed domain separation salt (`b"wisp-v1-key-exchange"`) and info context (`b"wisp-aes-256-gcm-session"`).
- The raw shared secret is immediately zeroized in memory following key derivation.

### 3. Transport Encryption (AES-256-GCM)
- Payloads are encrypted using Authenticated Encryption with Associated Data (AEAD) via AES-256-GCM.
- A fresh, cryptographically secure 96-bit (12-byte) pseudo-random nonce (`os.urandom(12)`) is generated for every single transmitted frame. Nonces are never reused with the same session key.
- Tampered frames, modified ciphertexts, or corrupted nonces trigger authentication failure (`InvalidTag`) and are dropped immediately without processing.

### 4. Short Authentication String (SAS) Pairing
- To eliminate Man-In-The-Middle (MITM) attacks on unauthenticated local networks, Wisp computes a deterministic 6-digit numeric verification code:
  $$\text{Code} = \text{SHA-256}\left(\min(\text{pk}_A, \text{pk}_B) \mathbin{\Vert} \max(\text{pk}_A, \text{pk}_B)\right) \pmod{10^6}$$
- Both endpoints must confirm this code matches before any payload traffic is permitted.

---

## 🧹 Memory Hygiene & CPython Limitations

### What Wisp Does:
1. All secret keys, derived shared keys, and decrypted clipboard contents are contained within mutable `bytearray` buffers (`SecureBuffer`).
2. Upon completion of use (or context manager exit), `ctypes.memset` overwrites the underlying contiguous C memory buffer with `0x00`.
3. Payloads are never passed to loggers, exception messages, disk storage, or history files.

### CPython Interpreter Limitations:
- **Immutability**: Python `str` and `bytes` are immutable heap objects. Intermediate conversions before buffer loading cannot be guaranteed to be instantly overwritten without C-level memory allocators, relying on Garbage Collection (GC) sweeps.
- **OS Paging**: Under heavy RAM exhaustion, the operating system may swap memory pages containing transient strings to disk swap space.
- **Memory Compaction**: Python's `pymalloc` allocator does not guarantee zeroing of freed heap arenas.

---

## 🎯 Threat Model & Boundaries

| Threat Scenario | Defense Status | Mechanism |
|---|---|---|
| **Passive LAN Sniffer (Wireshark)** | ✅ Protected | Payload encrypted with AES-256-GCM. Observer sees only random ciphertext frames. |
| **Active LAN MITM Attacker** | ✅ Protected | Attacker cannot forge identical 6-digit SAS pairing codes without key compromise. |
| **Cloud Surveillance / Server Leak** | ✅ Protected | Zero cloud dependency. Discovery is 100% mDNS multicast on LAN. |
| **Replay Attacks** | ✅ Protected | Fresh random nonce per frame, ephemeral session keys per process lifecycle. |
| **Malware on Host Endpoint** | ❌ Out of Scope | An attacker with root, debugger, or keylogger access to the host machine can inspect memory or the system clipboard. |
| **Router AP Client Isolation** | ⚠️ Network Block | Some corporate/guest Wi-Fi routers block multicast/mDNS between clients. |

---

## 🛡 Responsible Disclosure

If you identify a security vulnerability or cryptographic flaw in Wisp, please open a private security advisory or contact the maintainers directly.
