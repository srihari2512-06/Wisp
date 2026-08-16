"""Pairing management and Short Authentication String (SAS) verification."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from typing import Dict, Optional

from wisp.daemon.crypto import EphemeralKeyPair
from wisp.daemon.hygiene import zeroize

logger = logging.getLogger("wisp.pairing")


def compute_pairing_code(pub_a: bytes, pub_b: bytes) -> str:
    """
    Compute a deterministic 6-digit verification code from two X25519 public keys.
    Sorting the keys ensures identical output on both endpoints.
    """
    ordered = min(pub_a, pub_b) + max(pub_a, pub_b)
    digest = hashlib.sha256(ordered).digest()
    num = int.from_bytes(digest[:4], byteorder="big") % 1000000
    return f"{num:06d}"


@dataclass
class PairingSession:
    """State for an active pairing with a peer."""

    peer_id: str
    peer_name: str
    peer_public_key: bytes
    pairing_code: str
    session_key: bytearray
    local_confirmed: bool = False
    remote_confirmed: bool = False
    state: str = "pending"  # pending | confirmed_local | confirmed_remote | paired | rejected

    @property
    def is_paired(self) -> bool:
        """Pairing is complete only when both local user and remote peer confirm."""
        return self.local_confirmed and self.remote_confirmed and self.state == "paired"

    def mark_local_confirmed(self) -> None:
        """Mark that the local human has verified and confirmed the pairing code."""
        self.local_confirmed = True
        if self.remote_confirmed:
            self.state = "paired"
        else:
            self.state = "confirmed_local"

    def mark_remote_confirmed(self) -> None:
        """Mark that the remote peer confirmed the pairing code."""
        self.remote_confirmed = True
        if self.local_confirmed:
            self.state = "paired"
        else:
            self.state = "confirmed_remote"

    def reject(self) -> None:
        """Reject and abort pairing."""
        self.state = "rejected"
        self.local_confirmed = False
        self.remote_confirmed = False
        self.wipe()

    def wipe(self) -> None:
        """Securely wipe the derived session key from memory."""
        if self.session_key:
            zeroize(self.session_key)


class PairingManager:
    """Manages ephemeral in-memory pairing sessions with peers."""

    def __init__(self, keypair: EphemeralKeyPair) -> None:
        self.keypair: EphemeralKeyPair = keypair
        self._sessions: Dict[str, PairingSession] = {}

    def initiate_or_get_session(
        self,
        peer_id: str,
        peer_name: str,
        peer_public_key: bytes,
    ) -> PairingSession:
        """Create or return an existing pairing session for the given peer."""
        if peer_id in self._sessions:
            session = self._sessions[peer_id]
            # If public key changed, invalidate old session and start fresh
            if session.peer_public_key == peer_public_key:
                return session
            session.wipe()

        derived_key = self.keypair.derive_shared_secret(peer_public_key)
        code = compute_pairing_code(self.keypair.public_bytes, peer_public_key)

        session = PairingSession(
            peer_id=peer_id,
            peer_name=peer_name,
            peer_public_key=peer_public_key,
            pairing_code=code,
            session_key=derived_key,
        )
        self._sessions[peer_id] = session
        logger.info(
            "Initiated pairing session with %s (%s). Verification code: %s",
            peer_name,
            peer_id,
            code,
        )
        return session

    def get_session(self, peer_id: str) -> Optional[PairingSession]:
        """Get the active pairing session for a peer."""
        return self._sessions.get(peer_id)

    def is_peer_paired(self, peer_id: str) -> bool:
        """Check if a peer has completed pairing on both sides."""
        session = self._sessions.get(peer_id)
        return session is not None and session.is_paired

    def confirm_local(self, peer_id: str) -> Optional[PairingSession]:
        """Confirm pairing for a peer on the local side."""
        session = self._sessions.get(peer_id)
        if session:
            session.mark_local_confirmed()
            return session
        return None

    def confirm_remote(self, peer_id: str, code: str) -> Optional[PairingSession]:
        """Process remote confirmation from a peer."""
        session = self._sessions.get(peer_id)
        if session and session.pairing_code == code:
            session.mark_remote_confirmed()
            return session
        return None

    def reject(self, peer_id: str) -> Optional[PairingSession]:
        """Reject pairing with a peer."""
        session = self._sessions.get(peer_id)
        if session:
            session.reject()
            return session
        return None

    def wipe_all(self) -> None:
        """Wipe all session keys on shutdown."""
        for s in self._sessions.values():
            s.wipe()
        self._sessions.clear()
