"""mDNS discovery and advertisement for Wisp daemon."""

from __future__ import annotations

import asyncio
import base64
import logging
import socket
from typing import Callable, Dict, List, Optional

from zeroconf import IPVersion, ServiceInfo, ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from wisp.daemon.peer import Peer

logger = logging.getLogger("wisp.discovery")

SERVICE_TYPE = "_wisp._tcp.local."


def get_local_ip() -> str:
    """Determine the primary local IPv4 address of this machine."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


class DiscoveryService:
    """Manages mDNS advertisement and browsing for Wisp peers."""

    def __init__(
        self,
        session_id: str,
        device_name: str,
        port: int,
        public_key: Optional[bytes] = None,
        ip: Optional[str] = None,
        on_peer_added: Optional[Callable[[Peer], None]] = None,
        on_peer_removed: Optional[Callable[[str], None]] = None,
        on_peer_updated: Optional[Callable[[Peer], None]] = None,
    ) -> None:
        self.session_id: str = session_id
        self.device_name: str = device_name
        self.port: int = port
        self.public_key: Optional[bytes] = public_key
        self.ip: str = ip or get_local_ip()
        self.peers: Dict[str, Peer] = {}

        self.on_peer_added: Optional[Callable[[Peer], None]] = on_peer_added
        self.on_peer_removed: Optional[Callable[[str], None]] = on_peer_removed
        self.on_peer_updated: Optional[Callable[[Peer], None]] = on_peer_updated

        self._azc: Optional[AsyncZeroconf] = None
        self._browser: Optional[AsyncServiceBrowser] = None
        self._service_info: Optional[ServiceInfo] = None
        self._running: bool = False
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    @property
    def service_name(self) -> str:
        """Fully qualified mDNS service name."""
        return f"{self.session_id}.{SERVICE_TYPE}"

    async def start(self) -> None:
        """Start advertising this daemon and browsing for other peers."""
        if self._running:
            return

        self._loop = asyncio.get_running_loop()
        self._azc = AsyncZeroconf(ip_version=IPVersion.V4Only)

        try:
            packed_ip = socket.inet_aton(self.ip)
        except OSError:
            packed_ip = socket.inet_aton("127.0.0.1")

        properties: Dict[bytes, bytes] = {
            b"name": self.device_name.encode("utf-8"),
            b"id": self.session_id.encode("utf-8"),
            b"v": b"1",
        }
        if self.public_key:
            properties[b"pk"] = base64.b64encode(self.public_key)

        self._service_info = ServiceInfo(
            type_=SERVICE_TYPE,
            name=self.service_name,
            addresses=[packed_ip],
            port=self.port,
            properties=properties,
        )

        logger.info(
            "Advertising service %s on %s:%d (device: %s)",
            self.service_name,
            self.ip,
            self.port,
            self.device_name,
        )
        await self._azc.async_register_service(self._service_info)

        self._browser = AsyncServiceBrowser(
            self._azc.zeroconf,
            SERVICE_TYPE,
            handlers=[self._on_service_state_change],
        )
        self._running = True

    async def stop(self) -> None:
        """Stop advertising and browsing."""
        if not self._running:
            return
        self._running = False

        if self._browser:
            await self._browser.async_cancel()
            self._browser = None

        if self._azc and self._service_info:
            try:
                await self._azc.async_unregister_service(self._service_info)
            except Exception as e:
                logger.debug("Error unregistering service: %s", e)
            await self._azc.async_close()
            self._azc = None

        self.peers.clear()
        logger.info("mDNS discovery stopped.")

    def get_peer(self, peer_id_or_name: str) -> Optional[Peer]:
        """Find a peer by its ID or device name (case-insensitive)."""
        if peer_id_or_name in self.peers:
            return self.peers[peer_id_or_name]
        lower_query = peer_id_or_name.lower()
        for peer in self.peers.values():
            if peer.name.lower() == lower_query or peer.id.lower().startswith(lower_query):
                return peer
        return None

    def list_peers(self) -> List[Peer]:
        """Return a copy of the list of currently visible peers."""
        return list(self.peers.values())

    def _on_service_state_change(
        self,
        zeroconf: Any,
        service_type: str,
        name: str,
        state_change: ServiceStateChange,
    ) -> None:
        """Handle synchronous callback from zeroconf browser."""
        if self._loop and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(
                self._async_handle_state_change(service_type, name, state_change),
                self._loop,
            )

    async def _async_handle_state_change(
        self,
        service_type: str,
        name: str,
        state_change: ServiceStateChange,
    ) -> None:
        """Process peer arrival, update, or departure asynchronously."""
        if not self._azc:
            return

        if state_change in (ServiceStateChange.Added, ServiceStateChange.Updated):
            info = AsyncServiceInfo(service_type, name)
            success = await info.async_request(self._azc.zeroconf, 3000)
            if not success:
                return

            properties = info.properties
            raw_id = properties.get(b"id")
            raw_name = properties.get(b"name")
            raw_pk = properties.get(b"pk")

            if not raw_id:
                return

            peer_id = raw_id.decode("utf-8", errors="replace")
            if peer_id == self.session_id:
                return

            peer_name = (
                raw_name.decode("utf-8", errors="replace")
                if raw_name
                else f"Wisp-{peer_id[:6]}"
            )

            peer_pk = None
            if raw_pk:
                try:
                    peer_pk = base64.b64decode(raw_pk)
                except Exception:
                    pass

            addresses = info.parsed_scoped_addresses()
            if not addresses:
                return
            peer_ip = addresses[0]
            peer_port = info.port

            if peer_id in self.peers:
                peer = self.peers[peer_id]
                peer.name = peer_name
                peer.ip = peer_ip
                peer.port = peer_port
                if peer_pk:
                    peer.public_key = peer_pk
                peer.update_seen()
                if self.on_peer_updated:
                    self.on_peer_updated(peer)
            else:
                peer = Peer(
                    id=peer_id,
                    name=peer_name,
                    ip=peer_ip,
                    port=peer_port,
                    public_key=peer_pk,
                )
                self.peers[peer_id] = peer
                logger.info("Discovered peer: %s (%s at %s:%d)", peer.name, peer.id, peer.ip, peer.port)
                if self.on_peer_added:
                    self.on_peer_added(peer)

        elif state_change == ServiceStateChange.Removed:
            prefix = name.split(".")[0]
            if prefix in self.peers:
                removed_peer = self.peers.pop(prefix)
                logger.info("Peer left: %s (%s)", removed_peer.name, prefix)
                if self.on_peer_removed:
                    self.on_peer_removed(prefix)
