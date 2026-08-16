"""WebSocket transport layer with X25519 ECDH handshakes and AES-256-GCM encryption."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from typing import Any, Awaitable, Callable, Dict, Optional, Set

import websockets
from cryptography.exceptions import InvalidTag
from websockets.server import WebSocketServer, WebSocketServerProtocol
from websockets.client import WebSocketClientProtocol

from wisp.daemon.crypto import EphemeralKeyPair, decrypt, encrypt
from wisp.daemon.hygiene import SecureBuffer, zeroize
from wisp.daemon.pairing import PairingManager, PairingSession
from wisp.daemon.peer import Peer

logger = logging.getLogger("wisp.transport")


class TransportService:
    """Manages secure encrypted peer-to-peer WebSocket communication."""

    def __init__(
        self,
        session_id: str,
        device_name: str,
        keypair: Optional[EphemeralKeyPair] = None,
        pairing_manager: Optional[PairingManager] = None,
        host: str = "0.0.0.0",
        port: int = 0,
        on_payload_received: Optional[
            Callable[[str, str, SecureBuffer, Dict[str, Any]], Awaitable[None] | None]
        ] = None,
        on_message_received: Optional[
            Callable[[str, str, str, Dict[str, Any]], Awaitable[None] | None]
        ] = None,
        on_pairing_event: Optional[
            Callable[[str, str, PairingSession], Awaitable[None] | None]
        ] = None,
    ) -> None:
        self.session_id: str = session_id
        self.device_name: str = device_name
        self.keypair: EphemeralKeyPair = keypair or EphemeralKeyPair()
        self.pairing_manager: PairingManager = pairing_manager or PairingManager(self.keypair)
        self.host: str = host
        self.requested_port: int = port
        self.actual_port: int = 0

        self.on_payload_received = on_payload_received
        self.on_message_received = on_message_received
        self.on_pairing_event = on_pairing_event

        self._server: Optional[WebSocketServer] = None
        self._active_connections: Set[WebSocketServerProtocol] = set()
        self._running: bool = False

    async def start(self) -> int:
        """Start the WebSocket server and return the bound port."""
        if self._running and self._server:
            return self.actual_port

        self._server = await websockets.serve(
            self._handle_incoming_connection,
            self.host,
            self.requested_port,
        )

        for sock in self._server.sockets:
            self.actual_port = sock.getsockname()[1]
            break

        self._running = True
        logger.info(
            "Transport server listening on %s:%d (session: %s)",
            self.host,
            self.actual_port,
            self.session_id,
        )
        return self.actual_port

    async def stop(self) -> None:
        """Close the WebSocket server and wipe active sessions."""
        if not self._running:
            return
        self._running = False

        close_tasks = []
        for ws in list(self._active_connections):
            try:
                close_tasks.append(ws.close())
            except Exception:
                pass
        if close_tasks:
            await asyncio.gather(*close_tasks, return_exceptions=True)
        self._active_connections.clear()

        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

        logger.info("Transport server stopped.")

    async def _handle_incoming_connection(
        self,
        websocket: WebSocketServerProtocol,
    ) -> None:
        """Handle an incoming WebSocket connection from a peer."""
        self._active_connections.add(websocket)
        try:
            async for raw_message in websocket:
                await self._process_incoming_frame(websocket, raw_message)
        except websockets.exceptions.ConnectionClosed:
            pass
        except Exception as e:
            logger.debug("Error in peer connection handler: %s", e)
        finally:
            self._active_connections.discard(websocket)

    async def _process_incoming_frame(
        self,
        websocket: WebSocketServerProtocol,
        raw_message: str | bytes,
    ) -> None:
        """Process incoming frames (handshake, pairing confirmation, encrypted payload, or raw msg)."""
        try:
            if isinstance(raw_message, bytes):
                msg_str = raw_message.decode("utf-8")
            else:
                msg_str = raw_message
            data = json.loads(msg_str)
        except Exception as e:
            logger.debug("Failed to decode message JSON: %s", e)
            return

        msg_type = data.get("type", "")

        # 1. Ping / Pong
        if msg_type == "ping":
            await websocket.send(json.dumps({"type": "pong", "session_id": self.session_id}))
            return
        if msg_type == "pong":
            return

        # 2. Key Exchange Handshake
        if msg_type == "handshake":
            sender_id = data.get("sender_id", "")
            sender_name = data.get("sender_name", "")
            raw_pk_b64 = data.get("public_key", "")
            if not (sender_id and raw_pk_b64):
                return
            try:
                peer_pub = base64.b64decode(raw_pk_b64)
                session = self.pairing_manager.initiate_or_get_session(
                    peer_id=sender_id,
                    peer_name=sender_name,
                    peer_public_key=peer_pub,
                )
                if self.on_pairing_event:
                    res = self.on_pairing_event("handshake_received", sender_id, session)
                    if asyncio.iscoroutine(res):
                        await res

                if data.get("reply_expected", True):
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "handshake",
                                "sender_id": self.session_id,
                                "sender_name": self.device_name,
                                "public_key": base64.b64encode(self.keypair.public_bytes).decode("ascii"),
                                "reply_expected": False,
                            }
                        )
                    )
            except Exception as e:
                logger.warning("Handshake error with peer %s: %s", sender_id, e)
            return

        # 3. Pairing Confirmation
        if msg_type == "pairing_confirm":
            sender_id = data.get("sender_id", "")
            code = data.get("code", "")
            session = self.pairing_manager.confirm_remote(sender_id, code)
            if session and self.on_pairing_event:
                res = self.on_pairing_event("pairing_updated", sender_id, session)
                if asyncio.iscoroutine(res):
                    await res
            return

        # 4. Pairing Rejection
        if msg_type == "pairing_reject":
            sender_id = data.get("sender_id", "")
            session = self.pairing_manager.reject(sender_id)
            if session and self.on_pairing_event:
                res = self.on_pairing_event("pairing_rejected", sender_id, session)
                if asyncio.iscoroutine(res):
                    await res
            return

        # 5. Raw Message Support (for direct unencrypted testing / backward compatibility)
        if msg_type == "msg":
            sender_id = data.get("sender_id", "unknown")
            sender_name = data.get("sender_name", "Unknown")
            payload = data.get("payload", "")
            meta = data.get("meta", {})

            if self.on_message_received:
                res = self.on_message_received(sender_id, sender_name, payload, meta)
                if asyncio.iscoroutine(res):
                    await res
            elif self.on_payload_received:
                with SecureBuffer(payload) as sbuf:
                    res = self.on_payload_received(sender_id, sender_name, sbuf, meta)
                    if asyncio.iscoroutine(res):
                        await res

            try:
                await websocket.send(
                    json.dumps(
                        {
                            "type": "ack",
                            "msg_id": data.get("msg_id"),
                            "status": "delivered",
                        }
                    )
                )
            except Exception:
                pass
            return

        # 6. Encrypted Payload (Zero-Knowledge AES-256-GCM)
        if msg_type == "encrypted_payload":
            sender_id = data.get("sender_id", "")
            sender_name = data.get("sender_name", "")
            ciphertext_b64 = data.get("ciphertext", "")
            meta = data.get("meta", {})
            msg_id = data.get("msg_id", "")

            if not self.pairing_manager.is_peer_paired(sender_id):
                logger.warning("Rejected payload from unpaired peer %s", sender_id)
                await websocket.send(
                    json.dumps(
                        {
                            "type": "error",
                            "msg_id": msg_id,
                            "error": "UNPAIRED_DEVICE",
                            "message": "Peer is not paired. Complete verification first.",
                        }
                    )
                )
                return

            session = self.pairing_manager.get_session(sender_id)
            if not session:
                return

            try:
                raw_ciphertext = base64.b64decode(ciphertext_b64)
                with decrypt(raw_ciphertext, session.session_key) as secure_buf:
                    if self.on_payload_received:
                        res = self.on_payload_received(
                            sender_id,
                            sender_name,
                            secure_buf,
                            meta,
                        )
                        if asyncio.iscoroutine(res):
                            await res
                    elif self.on_message_received:
                        res = self.on_message_received(
                            sender_id,
                            sender_name,
                            secure_buf.as_str(),
                            meta,
                        )
                        if asyncio.iscoroutine(res):
                            await res

                await websocket.send(
                    json.dumps(
                        {
                            "type": "ack",
                            "msg_id": msg_id,
                            "status": "delivered",
                        }
                    )
                )
            except InvalidTag:
                logger.warning("Decryption failed: Tampered ciphertext or invalid MAC tag from %s", sender_id)
                await websocket.send(
                    json.dumps(
                        {
                            "type": "error",
                            "msg_id": msg_id,
                            "error": "INTEGRITY_CHECK_FAILED",
                            "message": "Payload ciphertext authentication tag failed.",
                        }
                    )
                )
            except Exception as e:
                logger.warning("Error processing encrypted payload from %s: %s", sender_id, e)
                await websocket.send(
                    json.dumps(
                        {
                            "type": "error",
                            "msg_id": msg_id,
                            "error": "DECRYPTION_ERROR",
                            "message": "Failed to process payload.",
                        }
                    )
                )

    async def initiate_handshake_with_peer(
        self,
        peer: Peer,
        timeout: float = 3.0,
    ) -> Optional[PairingSession]:
        """Connect to peer and exchange X25519 public keys."""
        url = peer.ws_url
        msg = {
            "type": "handshake",
            "sender_id": self.session_id,
            "sender_name": self.device_name,
            "public_key": base64.b64encode(self.keypair.public_bytes).decode("ascii"),
            "reply_expected": True,
        }

        try:
            async with websockets.connect(url, open_timeout=timeout) as ws:
                await ws.send(json.dumps(msg))
                resp_raw = await asyncio.wait_for(ws.recv(), timeout=timeout)
                resp = json.loads(resp_raw)
                if resp.get("type") == "handshake":
                    peer_pk = base64.b64decode(resp["public_key"])
                    session = self.pairing_manager.initiate_or_get_session(
                        peer_id=peer.id,
                        peer_name=peer.name,
                        peer_public_key=peer_pk,
                    )
                    return session
        except Exception as e:
            logger.debug("Failed handshake with %s: %s", peer.name, e)
        return None

    async def send_pairing_confirmation(
        self,
        peer: Peer,
        code: str,
        timeout: float = 3.0,
    ) -> bool:
        """Send pairing confirmation code to peer."""
        url = peer.ws_url
        msg = {
            "type": "pairing_confirm",
            "sender_id": self.session_id,
            "code": code,
        }
        try:
            async with websockets.connect(url, open_timeout=timeout) as ws:
                await ws.send(json.dumps(msg))
                return True
        except Exception as e:
            logger.debug("Failed sending pairing confirm to %s: %s", peer.name, e)
            return False

    async def send_text_to_peer(
        self,
        peer: Peer,
        text: str,
        meta: Optional[Dict[str, Any]] = None,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Send unencrypted text message directly (used for direct test communication)."""
        url = peer.ws_url
        msg_id = f"msg-{int(asyncio.get_event_loop().time() * 1000)}"
        message = {
            "type": "msg",
            "msg_id": msg_id,
            "sender_id": self.session_id,
            "sender_name": self.device_name,
            "payload": text,
            "meta": meta or {},
        }

        try:
            async with websockets.connect(url, open_timeout=timeout) as ws:
                await ws.send(json.dumps(message))
                try:
                    response_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
                    resp = json.loads(response_raw)
                    return {"success": True, "ack": resp, "msg_id": msg_id}
                except (asyncio.TimeoutError, json.JSONDecodeError):
                    return {"success": True, "ack": None, "msg_id": msg_id}
        except Exception as e:
            logger.warning("Failed to send message to %s (%s): %s", peer.name, url, e)
            return {"success": False, "error": str(e), "msg_id": msg_id}

    async def send_encrypted_payload(
        self,
        peer: Peer,
        plaintext: str | bytes | bytearray,
        meta: Optional[Dict[str, Any]] = None,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Encrypt payload with AES-256-GCM and send to peer over WebSocket."""
        if not self.pairing_manager.is_peer_paired(peer.id):
            return {
                "success": False,
                "error": f"Peer '{peer.name}' is not paired. Please confirm the 6-digit code on both devices first.",
                "pairing_required": True,
            }

        session = self.pairing_manager.get_session(peer.id)
        if not session:
            return {"success": False, "error": "No active session for peer"}

        with SecureBuffer(plaintext) as sbuf:
            ciphertext = encrypt(sbuf.raw, session.session_key)

        msg_id = f"msg-{int(asyncio.get_event_loop().time() * 1000)}"
        msg = {
            "type": "encrypted_payload",
            "msg_id": msg_id,
            "sender_id": self.session_id,
            "sender_name": self.device_name,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "meta": meta or {},
        }

        try:
            async with websockets.connect(peer.ws_url, open_timeout=timeout) as ws:
                await ws.send(json.dumps(msg))
                try:
                    resp_raw = await asyncio.wait_for(ws.recv(), timeout=4.0)
                    resp = json.loads(resp_raw)
                    if resp.get("type") == "ack":
                        return {"success": True, "ack": resp, "msg_id": msg_id}
                    elif resp.get("type") == "error":
                        return {"success": False, "error": resp.get("message", "Error from peer"), "msg_id": msg_id}
                except (asyncio.TimeoutError, json.JSONDecodeError):
                    return {"success": True, "ack": None, "msg_id": msg_id}
        except Exception as e:
            return {"success": False, "error": str(e), "msg_id": msg_id}

        return {"success": True, "msg_id": msg_id}
