"""WebSocket transport layer for peer-to-peer communication in Wisp."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Awaitable, Callable, Dict, Optional, Set

import websockets
from websockets.server import WebSocketServer, WebSocketServerProtocol
from websockets.client import WebSocketClientProtocol

from wisp.daemon.peer import Peer

logger = logging.getLogger("wisp.transport")


class TransportService:
    """Manages incoming and outgoing WebSocket peer connections."""

    def __init__(
        self,
        session_id: str,
        device_name: str,
        host: str = "0.0.0.0",
        port: int = 0,
        on_message_received: Optional[
            Callable[[str, str, str, Dict[str, Any]], Awaitable[None] | None]
        ] = None,
        on_peer_connected: Optional[Callable[[WebSocketServerProtocol], None]] = None,
    ) -> None:
        self.session_id: str = session_id
        self.device_name: str = device_name
        self.host: str = host
        self.requested_port: int = port
        self.actual_port: int = 0

        self.on_message_received = on_message_received
        self.on_peer_connected = on_peer_connected

        self._server: Optional[WebSocketServer] = None
        self._active_connections: Set[WebSocketServerProtocol] = set()
        self._running: bool = False

    async def start(self) -> int:
        """Start the WebSocket server on the host:port and return the bound port."""
        if self._running and self._server:
            return self.actual_port

        self._server = await websockets.serve(
            self._handle_incoming_connection,
            self.host,
            self.requested_port,
        )

        # Retrieve the bound port (useful when requested_port was 0)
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
        """Close the WebSocket server and all active connections."""
        if not self._running:
            return
        self._running = False

        # Close all active incoming sockets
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
        """Handle an incoming WebSocket connection from a remote peer."""
        self._active_connections.add(websocket)
        logger.debug("New incoming connection from %s", websocket.remote_address)
        if self.on_peer_connected:
            self.on_peer_connected(websocket)

        try:
            async for raw_message in websocket:
                await self._process_incoming_frame(websocket, raw_message)
        except websockets.exceptions.ConnectionClosed:
            logger.debug("Peer connection closed: %s", websocket.remote_address)
        except Exception as e:
            logger.debug("Error in peer connection handler: %s", e)
        finally:
            self._active_connections.discard(websocket)

    async def _process_incoming_frame(
        self,
        websocket: WebSocketServerProtocol,
        raw_message: str | bytes,
    ) -> None:
        """Process incoming frame from a peer."""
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

        if msg_type == "ping":
            await websocket.send(json.dumps({"type": "pong", "session_id": self.session_id}))
            return

        if msg_type == "pong":
            return

        if msg_type == "msg":
            sender_id = data.get("sender_id", "unknown")
            sender_name = data.get("sender_name", "Unknown")
            payload = data.get("payload", "")
            meta = data.get("meta", {})

            if self.on_message_received:
                res = self.on_message_received(sender_id, sender_name, payload, meta)
                if asyncio.iscoroutine(res):
                    await res

            # Acknowledge receipt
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

    async def send_text_to_peer(
        self,
        peer: Peer,
        text: str,
        meta: Optional[Dict[str, Any]] = None,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Open a connection to a peer, send unencrypted text (Phase 1), and return result."""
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
                # Wait for acknowledgement or short timeout
                try:
                    response_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
                    resp = json.loads(response_raw)
                    return {"success": True, "ack": resp, "msg_id": msg_id}
                except (asyncio.TimeoutError, json.JSONDecodeError):
                    return {"success": True, "ack": None, "msg_id": msg_id}
        except Exception as e:
            logger.warning("Failed to send message to %s (%s): %s", peer.name, url, e)
            return {"success": False, "error": str(e), "msg_id": msg_id}
