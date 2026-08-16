"""Phase 3 unit and integration tests: Dashboard serving, Control Server, and Tray Icon."""

from __future__ import annotations

import asyncio
import json
import urllib.request
import pytest
import websockets

from wisp.daemon.core import WispDaemon
from wisp.daemon.tray import create_tray_icon_image


def test_tray_icon_generation() -> None:
    """Test dynamic PIL tray icon creation."""
    img = create_tray_icon_image(64, 64)
    assert img.size == (64, 64)
    assert img.mode == "RGBA"


def _http_get(url: str) -> tuple[int, bytes]:
    """Helper to perform HTTP GET synchronously in thread."""
    req = urllib.request.Request(url, headers={"Connection": "close"})
    with urllib.request.urlopen(req, timeout=3.0) as resp:
        return resp.status, resp.read()


@pytest.mark.asyncio
async def test_dashboard_static_files_and_api_serving() -> None:
    """Test that the local 127.0.0.1 control server serves dashboard HTML, assets, and REST endpoints."""
    daemon = WispDaemon(
        device_name="Test-Dashboard-Node",
        p2p_port=0,
        control_port=0,
    )
    await daemon.start()

    try:
        control_port = daemon.control.actual_port
        base_url = f"http://127.0.0.1:{control_port}"

        # 1. Test GET / (index.html)
        status, body = await asyncio.to_thread(_http_get, f"{base_url}/")
        assert status == 200
        content = body.decode("utf-8")
        assert "WISP" in content
        assert "radar-canvas" in content

        # 2. Test GET /style.css
        status, body = await asyncio.to_thread(_http_get, f"{base_url}/style.css")
        assert status == 200
        css_content = body.decode("utf-8")
        assert "--signal-green" in css_content

        # 3. Test GET /radar.js
        status, body = await asyncio.to_thread(_http_get, f"{base_url}/radar.js")
        assert status == 200
        js_content = body.decode("utf-8")
        assert "WispRadar" in js_content

        # 4. Test GET /api/status
        status, body = await asyncio.to_thread(_http_get, f"{base_url}/api/status")
        assert status == 200
        data = json.loads(body.decode("utf-8"))
        assert data["device_name"] == "Test-Dashboard-Node"
        assert data["status"] == "running"
        assert data["session_id"] == daemon.session_id

        # 5. Test WebSocket control event stream
        ws_url = f"ws://127.0.0.1:{control_port}/ws/events"
        async with websockets.connect(ws_url) as ws:
            initial_msg_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
            initial_msg = json.loads(initial_msg_raw)
            assert initial_msg["event"] == "init"
            assert initial_msg["data"]["daemon"]["session_id"] == daemon.session_id

            # Request peers list over WS
            await ws.send(json.dumps({"action": "get_peers"}))
            peers_resp_raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
            peers_resp = json.loads(peers_resp_raw)
            assert peers_resp["event"] == "peers"

    finally:
        await daemon.stop()
