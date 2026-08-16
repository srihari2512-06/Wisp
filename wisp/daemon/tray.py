"""System tray and menu bar integration for Wisp using pystray."""

from __future__ import annotations

import asyncio
import logging
import threading
import webbrowser
from typing import TYPE_CHECKING, Optional

from PIL import Image, ImageDraw

if TYPE_CHECKING:
    from wisp.daemon.core import WispDaemon

logger = logging.getLogger("wisp.tray")


def create_tray_icon_image(width: int = 64, height: int = 64) -> Image.Image:
    """Dynamically generate a high-contrast dark radar icon with signal green glow."""
    image = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    # Dark background circle
    draw.ellipse((2, 2, width - 3, height - 3), fill=(12, 18, 23, 255), outline=(57, 255, 136, 180), width=3)

    # Concentric inner ring
    cx, cy = width // 2, height // 2
    r_inner = width // 4
    draw.ellipse((cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner), outline=(57, 255, 136, 100), width=2)

    # Crosshairs
    draw.line((cx, 6, cx, height - 7), fill=(57, 255, 136, 70), width=1)
    draw.line((6, cy, width - 7, cy), fill=(57, 255, 136, 70), width=1)

    # Green radar sweep arc / blip
    draw.pieslice((8, 8, width - 9, height - 9), start=300, end=360, fill=(57, 255, 136, 90))

    # Center glowing core dot
    draw.ellipse((cx - 4, cy - 4, cx + 4, cy + 4), fill=(57, 255, 136, 255))

    return image


class TrayIconManager:
    """Manages system tray lifecycle and menu actions."""

    def __init__(self, daemon: "WispDaemon") -> None:
        self.daemon: "WispDaemon" = daemon
        self._icon: Optional[Any] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        """Start the system tray icon in a dedicated background thread."""
        try:
            import pystray
        except ImportError:
            logger.warning("pystray is not installed. System tray icon disabled.")
            return

        def _open_dashboard() -> None:
            url = f"http://127.0.0.1:{self.daemon.control.actual_port}"
            webbrowser.open(url)

        def _on_quit(icon: Any, item: Any) -> None:
            icon.stop()
            # Trigger daemon stop on main asyncio loop
            asyncio.run_coroutine_threadsafe(self.daemon.stop(), loop)

        menu = pystray.Menu(
            pystray.MenuItem(f"Wisp // {self.daemon.device_name}", None, enabled=False),
            pystray.MenuItem(
                lambda item: f"Peers: {len(self.daemon.discovery.peers)} active",
                None,
                enabled=False,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Open Radar Dashboard", _open_dashboard, default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit Wisp", _on_quit),
        )

        icon_img = create_tray_icon_image()
        self._icon = pystray.Icon("wisp", icon_img, "Wisp LAN Sync", menu)

        self._thread = threading.Thread(target=self._icon.run, daemon=True)
        self._thread.start()
        logger.info("System tray icon started.")

    def stop(self) -> None:
        """Stop and remove system tray icon."""
        if self._icon:
            try:
                self._icon.stop()
            except Exception:
                pass
            self._icon = None
