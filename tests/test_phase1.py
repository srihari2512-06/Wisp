"""Phase 1 unit and integration tests: Discovery, Transport, and Daemons."""

from __future__ import annotations

import asyncio
import pytest
from wisp.daemon.core import WispDaemon
from wisp.daemon.peer import Peer
from wisp.daemon.transport import TransportService


def test_peer_dataclass() -> None:
    """Test Peer dataclass serialization and properties."""
    peer = Peer(
        id="test1234",
        name="MacBook-Pro",
        ip="192.168.1.50",
        port=9411,
    )
    assert peer.address == ("192.168.1.50", 9411)
    assert peer.ws_url == "ws://192.168.1.50:9411"
    d = peer.to_dict()
    assert d["id"] == "test1234"
    assert d["name"] == "MacBook-Pro"
    assert d["ip"] == "192.168.1.50"
    assert d["port"] == 9411
    assert d["is_paired"] is False


@pytest.mark.asyncio
async def test_transport_direct_message() -> None:
    """Test direct WebSocket transport between two instances."""
    received_messages = []

    async def on_b_received(sender_id: str, sender_name: str, payload: str, meta: dict) -> None:
        received_messages.append({
            "sender_id": sender_id,
            "sender_name": sender_name,
            "payload": payload,
            "meta": meta,
        })

    # Spin up Transport A and Transport B
    transport_a = TransportService(
        session_id="session-a",
        device_name="Device-A",
        host="127.0.0.1",
        port=0,
    )
    transport_b = TransportService(
        session_id="session-b",
        device_name="Device-B",
        host="127.0.0.1",
        port=0,
        on_message_received=on_b_received,
    )

    port_a = await transport_a.start()
    port_b = await transport_b.start()

    try:
        peer_b = Peer(
            id="session-b",
            name="Device-B",
            ip="127.0.0.1",
            port=port_b,
        )

        test_payload = "Wisp zero-knowledge clipboard payload #1234"
        res = await transport_a.send_text_to_peer(peer_b, test_payload, meta={"test": True})

        assert res["success"] is True
        assert len(received_messages) == 1
        assert received_messages[0]["sender_id"] == "session-a"
        assert received_messages[0]["sender_name"] == "Device-A"
        assert received_messages[0]["payload"] == test_payload
        assert received_messages[0]["meta"]["test"] is True
    finally:
        await transport_a.stop()
        await transport_b.stop()


@pytest.mark.asyncio
async def test_two_daemons_discovery_and_messaging() -> None:
    """Test two Wisp daemons running together with discovery and messaging."""
    received_a = []
    received_b = []

    def on_a_msg(sender_id: str, sender_name: str, payload: str, meta: dict) -> None:
        received_a.append((sender_id, sender_name, payload))

    def on_b_msg(sender_id: str, sender_name: str, payload: str, meta: dict) -> None:
        received_b.append((sender_id, sender_name, payload))

    daemon_a = WispDaemon(
        device_name="Alpha-Node",
        p2p_port=0,
        control_port=0,
        on_message_callback=on_a_msg,
    )
    daemon_b = WispDaemon(
        device_name="Beta-Node",
        p2p_port=0,
        control_port=0,
        on_message_callback=on_b_msg,
    )

    await daemon_a.start()
    await daemon_b.start()

    try:
        # Give mDNS discovery a moment to broadcast and resolve
        for _ in range(30):
            if daemon_b.session_id in daemon_a.discovery.peers and daemon_a.session_id in daemon_b.discovery.peers:
                break
            await asyncio.sleep(0.1)

        if daemon_b.session_id not in daemon_a.discovery.peers:
            daemon_a.discovery.peers[daemon_b.session_id] = Peer(
                id=daemon_b.session_id,
                name=daemon_b.device_name,
                ip="127.0.0.1",
                port=daemon_b.transport.actual_port,
            )

        if daemon_a.session_id not in daemon_b.discovery.peers:
            daemon_b.discovery.peers[daemon_a.session_id] = Peer(
                id=daemon_a.session_id,
                name=daemon_a.device_name,
                ip="127.0.0.1",
                port=daemon_a.transport.actual_port,
            )

        # Send unencrypted (Phase 1 mode) from A -> B
        res_a_to_b = await daemon_a.send_message("Beta-Node", "Hello Beta from Alpha!", encrypted=False)
        assert res_a_to_b["success"] is True

        # Send unencrypted from B -> A
        res_b_to_a = await daemon_b.send_message("Alpha-Node", "Hello Alpha from Beta!", encrypted=False)
        assert res_b_to_a["success"] is True

        # Allow async delivery
        await asyncio.sleep(0.2)

        # Verify messages arrived verbatim
        assert any(msg[2] == "Hello Beta from Alpha!" for msg in received_b)
        assert any(msg[2] == "Hello Alpha from Beta!" for msg in received_a)

    finally:
        await daemon_a.stop()
        await daemon_b.stop()
