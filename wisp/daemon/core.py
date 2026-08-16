"""Core orchestrator daemon for Wisp."""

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

from wisp.daemon.control import ControlServer
from wisp.daemon.discovery import DiscoveryService
from wisp.daemon.peer import Peer
from wisp.daemon.transport import TransportService

logger = logging.getLogger("wisp.core")


def get_runtime_dir() -> Path:
    """Return the user runtime directory for Wisp state files."""
    path = Path.home() / ".wisp"
    path.mkdir(parents=True, exist_ok=True)
    return path


class WispDaemon:
    """Coordinates mDNS discovery, P2P transport, pairing, and local control."""

    def __init__(
        self,
        device_name: Optional[str] = None,
        p2p_port: int = 0,
        control_port: int = 9477,
        static_dir: Optional[Path] = None,
        on_message_callback: Optional[Callable[[str, str, str, Dict[str, Any]], None]] = None,
    ) -> None:
        self.session_id: str = uuid.uuid4().hex[:8]
        self.device_name: str = device_name or socket.gethostname()
        self.p2p_port: int = p2p_port
        self.control_port: int = control_port
        self.static_dir: Optional[Path] = static_dir
        self.on_message_callback = on_message_callback

        self.discovery = DiscoveryService(
            session_id=self.session_id,
            device_name=self.device_name,
            port=self.p2p_port,
            on_peer_added=self._on_peer_added,
            on_peer_removed=self._on_peer_removed,
            on_peer_updated=self._on_peer_updated,
        )

        self.transport = TransportService(
            session_id=self.session_id,
            device_name=self.device_name,
            port=self.p2p_port,
            on_message_received=self._on_message_received,
        )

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
        }

    async def start(self) -> None:
        """Start all daemon services (transport, discovery, control)."""
        if self._running:
            return

        # 1. Start Transport WebSocket server
        bound_p2p_port = await self.transport.start()
        self.discovery.port = bound_p2p_port

        # 2. Start mDNS Discovery & Advertise
        await self.discovery.start()

        # 3. Start Local Control Server
        bound_control_port = await self.control.start()

        self._running = True

        # 4. Write runtime state file for CLI discovery
        self._write_runtime_file()

        logger.info(
            "Wisp daemon initialized. Session=%s, P2P=%d, Control=http://127.0.0.1:%d",
            self.session_id,
            bound_p2p_port,
            bound_control_port,
        )

    async def stop(self) -> None:
        """Gracefully stop all daemon services."""
        if not self._running:
            return
        self._running = False

        self._remove_runtime_file()
        await self.discovery.stop()
        await self.transport.stop()
        await self.control.stop()
        logger.info("Wisp daemon shutdown complete.")

    async def send_message(
        self,
        target: str,
        text: str,
        is_clipboard: bool = False,
    ) -> Dict[str, Any]:
        """Send message or clipboard payload to a peer by name or ID."""
        peer = self.discovery.get_peer(target)
        if not peer:
            return {
                "success": False,
                "error": f"Peer '{target}' not found in active peer registry",
            }

        meta = {"is_clipboard": is_clipboard}
        res = await self.transport.send_text_to_peer(peer, text, meta=meta)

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
        """Pairing confirmation hook (extended in Phase 2)."""
        peer = self.discovery.get_peer(target)
        if not peer:
            return {"success": False, "error": f"Peer '{target}' not found"}
        peer.is_paired = True
        peer.state = "paired"
        await self.control.broadcast_event("pairing_confirmed", {"peer_id": peer.id, "peer_name": peer.name})
        return {"success": True, "peer": peer.to_dict()}

    async def reject_pairing(self, target: str) -> Dict[str, Any]:
        """Pairing rejection hook (extended in Phase 2)."""
        peer = self.discovery.get_peer(target)
        if not peer:
            return {"success": False, "error": f"Peer '{target}' not found"}
        peer.is_paired = False
        peer.state = "rejected"
        await self.control.broadcast_event("pairing_rejected", {"peer_id": peer.id, "peer_name": peer.name})
        return {"success": True, "peer": peer.to_dict()}

    def _on_peer_added(self, peer: Peer) -> None:
        """Handle peer discovery event."""
        logger.info("[+] Discovered peer: %s (%s)", peer.name, peer.id)
        if asyncio.get_event_loop().is_running():
            asyncio.create_task(self.control.broadcast_event("peer_joined", peer.to_dict()))

    def _on_peer_removed(self, peer_id: str) -> None:
        """Handle peer removal event."""
        logger.info("[-] Peer disconnected: %s", peer_id)
        if asyncio.get_event_loop().is_running():
            asyncio.create_task(self.control.broadcast_event("peer_left", {"id": peer_id}))

    def _on_peer_updated(self, peer: Peer) -> None:
        """Handle peer update event."""
        if asyncio.get_event_loop().is_running():
            asyncio.create_task(self.control.broadcast_event("peer_updated", peer.to_dict()))

    async def _on_message_received(
        self,
        sender_id: str,
        sender_name: str,
        payload: str,
        meta: Dict[str, Any],
    ) -> None:
        """Handle received message from peer."""
        logger.info("Received message from %s (%s): %d chars", sender_name, sender_id, len(payload))
        if self.on_message_callback:
            self.on_message_callback(sender_id, sender_name, payload, meta)

        await self.control.broadcast_event(
            "message_received",
            {
                "sender_id": sender_id,
                "sender_name": sender_name,
                "bytes": len(payload.encode("utf-8")),
                "is_clipboard": meta.get("is_clipboard", False),
            },
        )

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
