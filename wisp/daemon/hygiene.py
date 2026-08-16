"""Memory hygiene and buffer zeroization utilities for Wisp.

NOTE ON CPYTHON MEMORY HYGIENE GUARANTEES & LIMITATIONS:
======================================================
In Python (specifically CPython), true guaranteed zero-knowledge memory wiping
faces fundamental interpreter-level limitations:
1. Immutable Types: Python `str` and `bytes` objects are immutable. Any conversion
   or slicing creates new objects in heap memory that cannot be directly modified
   without unsafe pointer manipulation, leaving temporary copies until collected
   by the Garbage Collector (GC).
2. Memory Compaction & Moving GC: The OS or Python pymalloc allocator may move,
   reallocate, or page memory to swap.
3. String Interning: Small strings or dictionary keys might be interned globally.

HOW WISP MITIGATES THIS:
1. All secret keys, ECDH derived shared secrets, and unencrypted clipboard payloads
   are converted into mutable `bytearray` objects as early as possible.
2. `SecureBuffer` and `zeroize()` use `ctypes.memset` to explicitly overwrite the
   raw C-level contiguous memory buffer of the `bytearray` with `0x00`.
3. `SecureBuffer` acts as a context manager to ensure `.wipe()` is called deterministically
   in a `finally` block even if exceptions occur.
4. Payload text is NEVER passed to `logging.*`, `print()`, or written to disk.
"""

from __future__ import annotations

import ctypes
from typing import Any, Optional, Union


def zeroize(buffer: Union[bytearray, memoryview]) -> None:
    """Explicitly zero out the raw memory backing a bytearray or memoryview."""
    if not isinstance(buffer, (bytearray, memoryview)):
        return

    buf_len = len(buffer)
    if buf_len == 0:
        return

    try:
        # Obtain direct pointer to the underlying buffer and memset to 0
        c_char_array = (ctypes.c_char * buf_len).from_buffer(buffer)
        ctypes.memset(ctypes.addressof(c_char_array), 0, buf_len)
    except Exception:
        # Fallback in-place overwrite if ctypes buffer fails
        for i in range(buf_len):
            buffer[i] = 0


class SecureBuffer:
    """Context manager and container for sensitive in-memory byte buffers."""

    def __init__(self, data: Union[bytes, bytearray, str]) -> None:
        if isinstance(data, str):
            raw = data.encode("utf-8")
        else:
            raw = data
        self._buffer: bytearray = bytearray(raw)
        self._wiped: bool = False

    @property
    def raw(self) -> bytearray:
        """Access the underlying mutable bytearray."""
        if self._wiped:
            raise ValueError("Attempted to access wiped SecureBuffer")
        return self._buffer

    def as_bytes(self) -> bytes:
        """Return a read-only bytes snapshot (use carefully to limit lingering copies)."""
        if self._wiped:
            raise ValueError("Attempted to read wiped SecureBuffer")
        return bytes(self._buffer)

    def as_str(self) -> str:
        """Decode buffer as UTF-8 string."""
        if self._wiped:
            raise ValueError("Attempted to read wiped SecureBuffer")
        return self._buffer.decode("utf-8", errors="replace")

    def wipe(self) -> None:
        """Zero out the memory buffer immediately."""
        if not self._wiped:
            zeroize(self._buffer)
            self._wiped = True

    def __len__(self) -> int:
        return len(self._buffer)

    def __enter__(self) -> SecureBuffer:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.wipe()

    def __del__(self) -> None:
        self.wipe()
