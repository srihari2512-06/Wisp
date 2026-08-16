"""Peer data structures and registry for Wisp."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class Peer:
    """Represents a discovered or connected Wisp peer on the local network."""

    id: str
    name: str
    ip: str
    port: int
    last_seen: float = field(default_factory=time.time)
    public_key: Optional[bytes] = None
    is_paired: bool = False
    pairing_code: Optional[str] = None
    state: str = "discovered"  # discovered | pairing | paired | rejected

    @property
    def address(self) -> tuple[str, int]:
        """Return the (ip, port) tuple for networking connections."""
        return self.ip, self.port

    @property
    def ws_url(self) -> str:
        """Return the WebSocket URL for this peer."""
        return f"ws://{self.ip}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        """Serialize peer metadata for API/Dashboard usage (never leaks secrets)."""
        return {
            "id": self.id,
            "name": self.name,
            "ip": self.ip,
            "port": self.port,
            "last_seen": self.last_seen,
            "is_paired": self.is_paired,
            "pairing_code": self.pairing_code,
            "state": self.state,
            "has_public_key": self.public_key is not None,
        }

    def update_seen(self) -> None:
        """Update the timestamp when this peer was last observed."""
        self.last_seen = time.time()
