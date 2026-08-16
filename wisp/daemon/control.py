"""Local-only control server (HTTP + WebSocket) on 127.0.0.1 for CLI and Dashboard."""

from __future__ import annotations

import asyncio
import http
import json
import logging
import os
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Optional, Set

import websockets
from websockets.server import WebSocketServer, WebSocketServerProtocol

if TYPE_CHECKING:
    from wisp.daemon.core import WispDaemon

logger = logging.getLogger("wisp.control")


class ControlServer:
    """Local-only (127.0.0.1) HTTP and WebSocket control server."""

    def __init__(
        self,
        daemon: "WispDaemon",
        host: str = "127.0.0.1",
        port: int = 9477,
        static_dir: Optional[Path] = None,
    ) -> None:
        self.daemon: "WispDaemon" = daemon
        self.host: str = host
        self.requested_port: int = port
        self.actual_port: int = 0
        self.static_dir: Optional[Path] = static_dir

        self._server: Optional[WebSocketServer] = None
        self._event_subscribers: Set[WebSocketServerProtocol] = set()
        self._running: bool = False

    async def start(self) -> int:
        """Start the control server on 127.0.0.1 and return the bound port."""
        if self._running and self._server:
            return self.actual_port

        # Ensure we only ever bind to localhost / 127.0.0.1
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Control server MUST bind to 127.0.0.1 only, got {self.host}")

        # Try requested port, fallback to automatic port if busy
        try:
            self._server = await websockets.serve(
                self._handle_ws_connection,
                self.host,
                self.requested_port,
                process_request=self._handle_http_request,
            )
        except OSError:
            # Fallback to random free port
            self._server = await websockets.serve(
                self._handle_ws_connection,
                self.host,
                0,
                process_request=self._handle_http_request,
            )

        for sock in self._server.sockets:
            self.actual_port = sock.getsockname()[1]
            break

        self._running = True
        logger.info("Local control server listening on http://127.0.0.1:%d", self.actual_port)
        return self.actual_port

    async def stop(self) -> None:
        """Stop the control server."""
        if not self._running:
            return
        self._running = False

        for ws in list(self._event_subscribers):
            try:
                await ws.close()
            except Exception:
                pass
        self._event_subscribers.clear()

        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        logger.info("Local control server stopped.")

    async def broadcast_event(self, event_type: str, data: Dict[str, Any]) -> None:
        """Broadcast an event to all connected dashboard / CLI websocket subscribers."""
        if not self._event_subscribers:
            return
        payload = json.dumps({"event": event_type, "data": data, "timestamp": asyncio.get_event_loop().time()})
        dead_sockets = set()
        for ws in self._event_subscribers:
            try:
                await ws.send(payload)
            except Exception:
                dead_sockets.add(ws)
        self._event_subscribers.difference_update(dead_sockets)

    async def _handle_ws_connection(self, websocket: WebSocketServerProtocol) -> None:
        """Handle incoming WebSocket connection from dashboard or CLI streaming."""
        self._event_subscribers.add(websocket)
        logger.debug("Dashboard/CLI subscriber connected to event stream")
        try:
            # Send initial state immediately
            initial_state = {
                "event": "init",
                "data": {
                    "daemon": self.daemon.get_status(),
                    "peers": [p.to_dict() for p in self.daemon.discovery.list_peers()],
                },
                "timestamp": asyncio.get_event_loop().time(),
            }
            await websocket.send(json.dumps(initial_state))

            async for message in websocket:
                try:
                    msg = json.loads(message)
                    action = msg.get("action")
                    if action == "send":
                        target = msg.get("to")
                        text = msg.get("text", "")
                        clipboard = msg.get("clipboard", False)
                        res = await self.daemon.send_message(target, text, is_clipboard=clipboard)
                        await websocket.send(json.dumps({"event": "send_result", "data": res}))
                    elif action == "confirm":
                        target = msg.get("to")
                        res = await self.daemon.confirm_pairing(target)
                        await websocket.send(json.dumps({"event": "confirm_result", "data": res}))
                    elif action == "reject":
                        target = msg.get("to")
                        res = await self.daemon.reject_pairing(target)
                        await websocket.send(json.dumps({"event": "reject_result", "data": res}))
                    elif action == "get_peers":
                        peers = [p.to_dict() for p in self.daemon.discovery.list_peers()]
                        await websocket.send(json.dumps({"event": "peers", "data": peers}))
                except Exception as e:
                    logger.debug("Error processing WS command: %s", e)
        except websockets.exceptions.ConnectionClosed:
            pass
        finally:
            self._event_subscribers.discard(websocket)

    async def _handle_http_request(
        self,
        path: str,
        headers: Any,
    ) -> Optional[tuple[http.HTTPStatus, list[tuple[str, str]], bytes]]:
        """Intercept HTTP requests before WebSocket upgrade."""
        # Check if this is a WebSocket upgrade request (e.g. for /ws/events or /ws)
        if headers.get("Upgrade", "").lower() == "websocket":
            # Allow WebSocket upgrade to proceed
            return None

        parsed_url = urllib.parse.urlparse(path)
        req_path = parsed_url.path

        # Handle REST API Endpoints
        cors_headers = [
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
            ("Access-Control-Allow-Headers", "Content-Type"),
        ]

        if req_path == "/api/status":
            body = json.dumps(self.daemon.get_status()).encode("utf-8")
            return (
                http.HTTPStatus.OK,
                [("Content-Type", "application/json"), ("Content-Length", str(len(body))), ("Connection", "close")] + cors_headers,
                body,
            )

        if req_path == "/api/peers":
            peers_list = [p.to_dict() for p in self.daemon.discovery.list_peers()]
            body = json.dumps({"peers": peers_list}).encode("utf-8")
            return (
                http.HTTPStatus.OK,
                [("Content-Type", "application/json"), ("Content-Length", str(len(body))), ("Connection", "close")] + cors_headers,
                body,
            )

        # Static file serving for Dashboard (Phase 3)
        if self.static_dir and self.static_dir.exists():
            file_path = self.static_dir / (req_path.lstrip("/") or "index.html")
            # Protect against directory traversal
            try:
                resolved = file_path.resolve()
                if resolved.is_file() and resolved.is_relative_to(self.static_dir.resolve()):
                    content_type = "text/plain"
                    suffix = resolved.suffix.lower()
                    if suffix == ".html":
                        content_type = "text/html; charset=utf-8"
                    elif suffix == ".css":
                        content_type = "text/css; charset=utf-8"
                    elif suffix == ".js":
                        content_type = "application/javascript; charset=utf-8"
                    elif suffix == ".svg":
                        content_type = "image/svg+xml"
                    elif suffix == ".png":
                        content_type = "image/png"
                    elif suffix == ".ico":
                        content_type = "image/x-icon"

                    with open(resolved, "rb") as f:
                        file_data = f.read()
                    return (
                        http.HTTPStatus.OK,
                        [("Content-Type", content_type), ("Content-Length", str(len(file_data))), ("Connection", "close")],
                        file_data,
                    )
            except Exception as e:
                logger.debug("Error serving static file: %s", e)

        # Fallback default response
        fallback_body = json.dumps({"status": "running", "daemon": self.daemon.session_id}).encode("utf-8")
        return (
            http.HTTPStatus.OK,
            [("Content-Type", "application/json"), ("Content-Length", str(len(fallback_body))), ("Connection", "close")] + cors_headers,
            fallback_body,
        )
