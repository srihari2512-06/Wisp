"""Command-line interface for Wisp daemon and client."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional

from wisp.daemon.core import WispDaemon, get_runtime_dir
from wisp.daemon.tray import TrayIconManager


def read_runtime_info() -> Optional[Dict[str, Any]]:
    """Read running daemon runtime state from ~/.wisp/daemon.json."""
    runtime_file = get_runtime_dir() / "daemon.json"
    if not runtime_file.exists():
        return None
    try:
        with open(runtime_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def call_daemon_api(
    endpoint: str,
    method: str = "GET",
    data: Optional[Dict[str, Any]] = None,
    timeout: float = 3.0,
) -> Optional[Dict[str, Any]]:
    """Make a local HTTP call to the running Wisp daemon on 127.0.0.1."""
    runtime = read_runtime_info()
    if not runtime:
        return None

    control_port = runtime.get("control_port")
    if not control_port:
        return None

    url = f"http://127.0.0.1:{control_port}{endpoint}"
    req = urllib.request.Request(url, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
        body_bytes = json.dumps(data).encode("utf-8")
    else:
        body_bytes = None

    try:
        with urllib.request.urlopen(req, data=body_bytes, timeout=timeout) as response:
            res_body = response.read().decode("utf-8")
            return json.loads(res_body)
    except Exception:
        return None


async def run_daemon(
    device_name: Optional[str] = None,
    p2p_port: int = 0,
    control_port: int = 9477,
    static_dir: Optional[Path] = None,
    use_tray: bool = True,
) -> None:
    """Run the Wisp daemon in the foreground with optional system tray icon."""
    daemon = WispDaemon(
        device_name=device_name,
        p2p_port=p2p_port,
        control_port=control_port,
        static_dir=static_dir,
    )

    stop_event = asyncio.Event()

    def signal_handler() -> None:
        print("\n[*] Shutting down Wisp daemon...")
        stop_event.set()

    if sys.platform != "win32":
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, signal_handler)

    print("==================================================")
    print("  WISP - Ephemeral Zero-Knowledge Sync Daemon     ")
    print("==================================================")
    await daemon.start()

    tray = None
    if use_tray:
        try:
            tray = TrayIconManager(daemon)
            tray.start(asyncio.get_running_loop())
        except Exception as e:
            logging.debug("Could not start tray icon: %s", e)

    print(f"[*] Device Name : {daemon.device_name}")
    print(f"[*] Session ID  : {daemon.session_id}")
    print(f"[*] P2P Port    : {daemon.transport.actual_port}")
    print(f"[*] Dashboard   : http://127.0.0.1:{daemon.control.actual_port}")
    print(f"[*] Public Key  : {daemon.keypair.public_bytes[:8].hex()}... (ephemeral X25519)")
    print("[*] Status      : Listening for peers on local network...")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        while not stop_event.is_set() and daemon._running:
            await asyncio.sleep(0.5)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        if tray:
            tray.stop()
        await daemon.stop()
        print("[*] Wisp daemon stopped.")


def cmd_start(args: argparse.Namespace) -> None:
    """Handle `wisp start`."""
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    pkg_dir = Path(__file__).resolve().parent.parent
    dashboard_dir = pkg_dir / "dashboard"
    static_dir = dashboard_dir if dashboard_dir.exists() else None

    try:
        asyncio.run(
            run_daemon(
                device_name=args.name,
                p2p_port=args.port,
                control_port=args.control_port,
                static_dir=static_dir,
                use_tray=not args.no_tray,
            )
        )
    except KeyboardInterrupt:
        pass


def cmd_peers(args: argparse.Namespace) -> None:
    """Handle `wisp peers`."""
    res = call_daemon_api("/api/peers")
    if not res:
        print("[!] No active Wisp daemon found. Start one with: wisp start")
        sys.exit(1)

    peers: List[Dict[str, Any]] = res.get("peers", [])
    if not peers:
        print("[*] No peers discovered on local network yet.")
        return

    print(f"\n--- Discovered Peers ({len(peers)}) ---")
    header = f"{'DEVICE NAME':<20} {'SESSION ID':<12} {'ADDRESS':<22} {'CODE':<10} {'STATUS':<14}"
    print(header)
    print("-" * len(header))
    for p in peers:
        code_str = p.get("pairing_code") or "------"
        status = p.get("state", "discovered").upper()
        if p.get("is_paired"):
            status = "PAIRED"
        addr = f"{p.get('ip')}:{p.get('port')}"
        print(f"{p.get('name', 'Unknown'):<20} {p.get('id', ''):<12} {addr:<22} {code_str:<10} {status:<14}")
    print()


def cmd_confirm(args: argparse.Namespace) -> None:
    """Handle `wisp confirm <peer-name>`."""
    runtime = read_runtime_info()
    if not runtime:
        print("[!] No active Wisp daemon found. Start one with: wisp start")
        sys.exit(1)

    async def _confirm_via_ws() -> None:
        import websockets

        control_port = runtime["control_port"]
        ws_url = f"ws://127.0.0.1:{control_port}"
        try:
            async with websockets.connect(ws_url) as ws:
                await ws.recv()
                req = {"action": "confirm", "to": args.peer}
                await ws.send(json.dumps(req))
                resp_raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
                resp = json.loads(resp_raw)
                data = resp.get("data", {})
                if data.get("success"):
                    code = data.get("code", "")
                    if data.get("is_paired"):
                        print(f"[+] Pair verified! Code: {code}. Connection with '{args.peer}' is now SECURE and PAIRED.")
                    else:
                        print(f"[*] Pairing confirmed locally. Code: {code}. Waiting for confirmation on '{args.peer}'...")
                else:
                    print(f"[!] Pairing failed: {data.get('error', 'Unknown error')}")
        except Exception as e:
            print(f"[!] Error: {e}")
            sys.exit(1)

    asyncio.run(_confirm_via_ws())


def cmd_reject(args: argparse.Namespace) -> None:
    """Handle `wisp reject <peer-name>`."""
    runtime = read_runtime_info()
    if not runtime:
        print("[!] No active Wisp daemon found. Start one with: wisp start")
        sys.exit(1)

    async def _reject_via_ws() -> None:
        import websockets

        control_port = runtime["control_port"]
        ws_url = f"ws://127.0.0.1:{control_port}"
        try:
            async with websockets.connect(ws_url) as ws:
                await ws.recv()
                req = {"action": "reject", "to": args.peer}
                await ws.send(json.dumps(req))
                resp_raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
                resp = json.loads(resp_raw)
                data = resp.get("data", {})
                if data.get("success"):
                    print(f"[*] Pairing with '{args.peer}' rejected.")
                else:
                    print(f"[!] Error: {data.get('error')}")
        except Exception as e:
            print(f"[!] Error: {e}")
            sys.exit(1)

    asyncio.run(_reject_via_ws())


def cmd_send(args: argparse.Namespace) -> None:
    """Handle `wisp send`."""
    runtime = read_runtime_info()
    if not runtime:
        print("[!] No active Wisp daemon found. Start one with: wisp start")
        sys.exit(1)

    text_to_send = args.text
    is_clipboard = args.clipboard

    if is_clipboard and not text_to_send:
        try:
            import pyperclip

            text_to_send = pyperclip.paste()
            if not text_to_send:
                print("[!] Clipboard is empty. Nothing to send.")
                sys.exit(1)
        except Exception as e:
            print(f"[!] Failed to read clipboard: {e}")
            sys.exit(1)

    if not text_to_send:
        print("[!] Error: You must provide text or use --clipboard")
        sys.exit(1)

    async def _send_via_ws() -> None:
        import websockets

        control_port = runtime["control_port"]
        ws_url = f"ws://127.0.0.1:{control_port}"
        try:
            async with websockets.connect(ws_url) as ws:
                await ws.recv()
                req = {
                    "action": "send",
                    "to": args.to,
                    "text": text_to_send,
                    "clipboard": is_clipboard,
                }
                await ws.send(json.dumps(req))
                resp_raw = await asyncio.wait_for(ws.recv(), timeout=6.0)
                resp = json.loads(resp_raw)
                data = resp.get("data", {})
                if data.get("success"):
                    print(f"[+] Encrypted payload delivered securely to '{args.to}'.")
                else:
                    print(f"[!] Send failed: {data.get('error', 'Unknown error')}")
                    if data.get("pairing_required"):
                        print(f"[*] Run: wisp confirm {args.to}")
        except Exception as e:
            print(f"[!] Error communicating with daemon: {e}")
            sys.exit(1)

    asyncio.run(_send_via_ws())


def cmd_status(args: argparse.Namespace) -> None:
    """Handle `wisp status`."""
    res = call_daemon_api("/api/status")
    if not res:
        print("[*] Daemon status: NOT RUNNING")
        return
    print("\n--- Wisp Daemon Status ---")
    print(f"Device Name  : {res.get('device_name')}")
    print(f"Session ID   : {res.get('session_id')}")
    print(f"P2P Port     : {res.get('p2p_port')}")
    print(f"Control Port : {res.get('control_port')}")
    print(f"Active Peers : {res.get('peer_count')}")
    print(f"Status       : {res.get('status')}")
    print()


def cmd_ui(args: argparse.Namespace) -> None:
    """Handle `wisp ui`."""
    runtime = read_runtime_info()
    if not runtime:
        print("[!] No active Wisp daemon found. Start one with: wisp start")
        sys.exit(1)
    control_port = runtime.get("control_port", 9477)
    url = f"http://127.0.0.1:{control_port}"
    print(f"[*] Opening Wisp Radar Dashboard in browser: {url}")
    webbrowser.open(url)


def main() -> None:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="wisp",
        description="Wisp - Ephemeral Local-Net Zero-Knowledge Clipboard Sync",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # wisp start
    p_start = subparsers.add_parser("start", help="Start the Wisp background daemon")
    p_start.add_argument("--name", type=str, default=None, help="Custom device name")
    p_start.add_argument("--port", type=int, default=0, help="P2P transport port (0 for auto)")
    p_start.add_argument("--control-port", type=int, default=9477, help="Local control port (default: 9477)")
    p_start.add_argument("--no-tray", action="store_true", help="Disable system tray icon")
    p_start.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logging")

    # wisp peers
    subparsers.add_parser("peers", help="List discovered peers on local network")

    # wisp confirm <peer>
    p_conf = subparsers.add_parser("confirm", help="Confirm pairing verification code with a peer")
    p_conf.add_argument("peer", help="Peer device name or session ID")

    # wisp reject <peer>
    p_rej = subparsers.add_parser("reject", help="Reject pairing with a peer")
    p_rej.add_argument("peer", help="Peer device name or session ID")

    # wisp send
    p_send = subparsers.add_parser("send", help="Send text or clipboard payload to a peer")
    p_send.add_argument("text", nargs="?", default="", help="Text payload to send")
    p_send.add_argument("--to", required=True, help="Target peer device name or session ID")
    p_send.add_argument("-c", "--clipboard", action="store_true", help="Send contents of local clipboard")

    # wisp status
    subparsers.add_parser("status", help="Show local daemon runtime status")

    # wisp ui
    subparsers.add_parser("ui", help="Open the local Radar Dashboard in web browser")

    args = parser.parse_args()

    if args.command == "start":
        cmd_start(args)
    elif args.command == "peers":
        cmd_peers(args)
    elif args.command == "confirm":
        cmd_confirm(args)
    elif args.command == "reject":
        cmd_reject(args)
    elif args.command == "send":
        cmd_send(args)
    elif args.command == "status":
        cmd_status(args)
    elif args.command == "ui":
        cmd_ui(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
