"""Core orchestrator daemon for Wisp with zero-knowledge encryption & pairing."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pyperclip

from wisp.daemon.control import ControlServer
from wisp.daemon.crypto import EphemeralKeyPair
from wisp.daemon.discovery import DiscoveryService
from wisp.daemon.hygiene import SecureBuffer
from wisp.daemon.pairing import PairingManager, PairingSession
from wisp.daemon.peer import Peer
from wisp.daemon.transport import TransportService

logger = logging.getLogger("wisp.core")


def get_runtime_dir() -> Path:
    """Return user runtime directory for Wisp state files."""
    path = Path.home() / ".wisp"
    path.mkdir(parents=True, exist_ok=True)
    return path


class WispDaemon:
    """Coordinates mDNS discovery, X25519 ECDH pairing, AES-256-GCM transport, and local control."""

    def __init__(
        self,
        device_name: Optional[str] = None,
        p2p_port: int = 0,
        control_port: int = 9477,
        static_dir: Optional[Path] = None,
        on_payload_callback: Optional[Callable[[str, str, SecureBuffer, Dict[str, Any]], None]] = None,
        on_message_callback: Optional[Callable[[str, str, str, Dict[str, Any]], None]] = None,
    ) -> None:
        self.session_id: str = uuid.uuid4().hex[:8]
        self.device_name: str = device_name or socket.gethostname()
        self.p2p_port: int = p2p_port
        self.control_port: int = control_port
        if static_dir is None:
            pkg_dir = Path(__file__).resolve().parent.parent
            dash_path = pkg_dir / "dashboard"
            if dash_path.exists():
                static_dir = dash_path
        self.static_dir: Optional[Path] = static_dir
        self.on_payload_callback = on_payload_callback
        self.on_message_callback = on_message_callback

        # 1. Ephemeral cryptographic keypair & pairing manager (regenerated each startup)
        self.keypair = EphemeralKeyPair()
        self.pairing_manager = PairingManager(self.keypair)

        # 2. Discovery
        self.discovery = DiscoveryService(
            session_id=self.session_id,
            device_name=self.device_name,
            port=self.p2p_port,
            public_key=self.keypair.public_bytes,
            on_peer_added=self._on_peer_added,
            on_peer_removed=self._on_peer_removed,
            on_peer_updated=self._on_peer_updated,
        )

        # 3. Transport
        self.transport = TransportService(
            session_id=self.session_id,
            device_name=self.device_name,
            keypair=self.keypair,
            pairing_manager=self.pairing_manager,
            port=self.p2p_port,
            on_payload_received=self._on_payload_received,
            on_message_received=self._on_legacy_message_received,
            on_pairing_event=self._on_pairing_event,
        )

        # 4. Local Control
        self.control = ControlServer(
            daemon=self,
            port=self.control_port,
            static_dir=self.static_dir,
        )

        self._running: bool = False
        self._runtime_file = get_runtime_dir() / "daemon.json"

    def get_status(self) -> Dict[str, Any]:
        """Return runtime status information."""
        return {
            "session_id": self.session_id,
            "device_name": self.device_name,
            "p2p_port": self.transport.actual_port,
            "control_port": self.control.actual_port,
            "peer_count": len(self.discovery.peers),
            "status": "running" if self._running else "stopped",
            "public_key_preview": self.keypair.public_bytes[:4].hex(),
        }

    async def start(self) -> None:
        """Start transport, discovery, and control services."""
        if self._running:
            return

        bound_p2p_port = await self.transport.start()
        self.discovery.port = bound_p2p_port

        await self.discovery.start()
        bound_control_port = await self.control.start()

        self._running = True
        self._write_runtime_file()

        logger.info(
            "Wisp Daemon online. Session=%s, Port=%d, Control=http://127.0.0.1:%d",
            self.session_id,
            bound_p2p_port,
            bound_control_port,
        )

    async def stop(self) -> None:
        """Stop all services and securely zero in-memory keys."""
        if not self._running:
            return
        self._running = False

        self._remove_runtime_file()
        self.pairing_manager.wipe_all()

        await self.discovery.stop()
        await self.transport.stop()
        await self.control.stop()
        logger.info("Wisp Daemon stopped and memory wiped.")

    async def send_message(
        self,
        target: str,
        text: str,
        is_clipboard: bool = False,
        encrypted: bool = True,
    ) -> Dict[str, Any]:
        """Send message or encrypted payload to a peer."""
        peer = self.discovery.get_peer(target)
        if not peer:
            return {
                "success": False,
                "error": f"Peer '{target}' not found in active registry.",
            }

        # If encrypted zero-knowledge mode (default)
        if encrypted:
            if not self.pairing_manager.is_peer_paired(peer.id):
                if not peer.public_key:
                    await self.transport.initiate_handshake_with_peer(peer)
                session = self.pairing_manager.get_session(peer.id)
                code_msg = f" Verification code: {session.pairing_code}" if session else ""
                return {
                    "success": False,
                    "error": f"Peer '{peer.name}' is not paired. Run 'wisp confirm {peer.name}' to approve.{code_msg}",
                    "pairing_required": True,
                    "pairing_code": session.pairing_code if session else peer.pairing_code,
                }

            meta = {"is_clipboard": is_clipboard}
            res = await self.transport.send_encrypted_payload(peer, text, meta=meta)
        else:
            # Fallback unencrypted for tests
            res = await self.transport.send_text_to_peer(peer, text, meta={"is_clipboard": is_clipboard})

        if res.get("success"):
            await self.control.broadcast_event(
                "message_sent",
                {
                    "to_id": peer.id,
                    "to_name": peer.name,
                    "bytes": len(text.encode("utf-8")),
                    "is_clipboard": is_clipboard,
                },
            )
        return res

    async def confirm_pairing(self, target: str) -> Dict[str, Any]:
        """Confirm pairing with a peer and notify remote."""
        peer = self.discovery.get_peer(target)
        if not peer:
            return {"success": False, "error": f"Peer '{target}' not found"}

        session = self.pairing_manager.get_session(peer.id)
        if not session and peer.public_key:
            session = self.pairing_manager.initiate_or_get_session(
                peer_id=peer.id,
                peer_name=peer.name,
                peer_public_key=peer.public_key,
            )
        elif not session:
            session = await self.transport.initiate_handshake_with_peer(peer)

        if not session:
            return {"success": False, "error": "Could not establish cryptographic handshake with peer"}

        self.pairing_manager.confirm_local(peer.id)
        await self.transport.send_pairing_confirmation(peer, session.pairing_code)

        peer.is_paired = session.is_paired
        peer.pairing_code = session.pairing_code
        peer.state = session.state

        await self.control.broadcast_event(
            "pairing_confirmed",
            {
                "peer_id": peer.id,
                "peer_name": peer.name,
                "code": session.pairing_code,
                "is_paired": session.is_paired,
                "state": session.state,
            },
        )
        return {"success": True, "peer": peer.to_dict(), "code": session.pairing_code, "is_paired": session.is_paired}

    async def reject_pairing(self, target: str) -> Dict[str, Any]:
        """Reject and abort pairing with a peer."""
        peer = self.discovery.get_peer(target)
        if not peer:
            return {"success": False, "error": f"Peer '{target}' not found"}

        session = self.pairing_manager.reject(peer.id)
        peer.is_paired = False
        peer.state = "rejected"

        await self.control.broadcast_event(
            "pairing_rejected",
            {"peer_id": peer.id, "peer_name": peer.name},
        )
        return {"success": True, "peer": peer.to_dict()}

    def _on_peer_added(self, peer: Peer) -> None:
        """Handle peer discovery event."""
        logger.info("[+] Discovered peer: %s (%s)", peer.name, peer.id)
        if peer.public_key:
            session = self.pairing_manager.initiate_or_get_session(
                peer_id=peer.id,
                peer_name=peer.name,
                peer_public_key=peer.public_key,
            )
            peer.pairing_code = session.pairing_code
            peer.state = session.state

        if asyncio.get_event_loop().is_running():
            asyncio.create_task(self.control.broadcast_event("peer_joined", peer.to_dict()))

    def _on_peer_removed(self, peer_id: str) -> None:
        """Handle peer departure event."""
        logger.info("[-] Peer disconnected: %s", peer_id)
        self.pairing_manager.reject(peer_id)
        if asyncio.get_event_loop().is_running():
            asyncio.create_task(self.control.broadcast_event("peer_left", {"id": peer_id}))

    def _on_peer_updated(self, peer: Peer) -> None:
        """Handle peer update event."""
        if peer.public_key and not self.pairing_manager.get_session(peer.id):
            session = self.pairing_manager.initiate_or_get_session(
                peer_id=peer.id,
                peer_name=peer.name,
                peer_public_key=peer.public_key,
            )
            peer.pairing_code = session.pairing_code
            peer.state = session.state

        if asyncio.get_event_loop().is_running():
            asyncio.create_task(self.control.broadcast_event("peer_updated", peer.to_dict()))

    async def _on_pairing_event(self, event_name: str, peer_id: str, session: PairingSession) -> None:
        """Handle incoming pairing handshake or confirmation events."""
        peer = self.discovery.get_peer(peer_id)
        if peer:
            peer.pairing_code = session.pairing_code
            peer.is_paired = session.is_paired
            peer.state = session.state
            peer.public_key = session.peer_public_key

        await self.control.broadcast_event(
            "pairing_event",
            {
                "event": event_name,
                "peer_id": peer_id,
                "peer_name": session.peer_name,
                "code": session.pairing_code,
                "is_paired": session.is_paired,
                "state": session.state,
            },
        )

    async def _on_payload_received(
        self,
        sender_id: str,
        sender_name: str,
        secure_buffer: SecureBuffer,
        meta: Dict[str, Any],
    ) -> None:
        """Handle decrypted in-memory payload with zero disk write and instant memory wipe."""
        is_clipboard = meta.get("is_clipboard", True)

        if is_clipboard:
            try:
                pyperclip.copy(secure_buffer.as_str())
                logger.info("Encrypted clipboard payload received from %s and copied to clipboard.", sender_name)
            except Exception as e:
                logger.warning("Failed copying payload to clipboard: %s", e)

        if self.on_payload_callback:
            self.on_payload_callback(sender_id, sender_name, secure_buffer, meta)
        if self.on_message_callback:
            self.on_message_callback(sender_id, sender_name, secure_buffer.as_str(), meta)

        await self.control.broadcast_event(
            "message_received",
            {
                "sender_id": sender_id,
                "sender_name": sender_name,
                "bytes": len(secure_buffer),
                "is_clipboard": is_clipboard,
            },
        )

    async def _on_legacy_message_received(
        self,
        sender_id: str,
        sender_name: str,
        payload: str,
        meta: Dict[str, Any],
    ) -> None:
        """Handle unencrypted messages (for legacy tests)."""
        if self.on_message_callback:
            self.on_message_callback(sender_id, sender_name, payload, meta)
        if self.on_payload_callback:
            with SecureBuffer(payload) as sbuf:
                self.on_payload_callback(sender_id, sender_name, sbuf, meta)

    def _write_runtime_file(self) -> None:
        """Write current runtime state to user directory for CLI queries."""
        data = {
            "session_id": self.session_id,
            "device_name": self.device_name,
            "p2p_port": self.transport.actual_port,
            "control_port": self.control.actual_port,
            "pid": os.getpid(),
        }
        try:
            with open(self._runtime_file, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except Exception as e:
            logger.debug("Could not write runtime file: %s", e)

    def _remove_runtime_file(self) -> None:
        """Remove runtime state file on exit."""
        try:
            if self._runtime_file.exists():
                self._runtime_file.unlink()
        except Exception:
            pass
