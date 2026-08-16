# 📡 Wisp

> **Ephemeral Local-Net Zero-Knowledge Clipboard Sync**  
> Lightweight background daemon to instantly send text, code snippets, or secrets between devices on the same local Wi-Fi network with **zero cloud involvement**, **zero disk storage**, and **radar-sweep visual feedback**.

---

## ⚡ Key Highlights & Security Guarantees

- **Zero Cloud / Local-Only Discovery**: All peer discovery runs over local mDNS multicast (`_wisp._tcp.local.`) via `zeroconf`. No internet requests, external servers, accounts, or telemetry ever.
- **Zero-Knowledge AES-256-GCM Encryption**: Payloads are encrypted in memory using AES-256-GCM with a fresh random 96-bit nonce per message.
- **Ephemeral X25519 ECDH Handshake**: Keys are generated in volatile memory upon daemon startup and regenerated every session — no static shared secrets or private keys ever touch disk.
- **Signal/AirDrop-Style 6-Digit Verification**: Defeats LAN Man-In-The-Middle (MITM) attacks using a deterministic Short Authentication String (SAS) numeric pairing code derived from public keys, confirmed by human interaction on both devices.
- **Strict In-Memory Hygiene**: Clipboard payloads never touch disk, logs, or persistent stores. Memory buffers are explicitly zeroed out (`ctypes.memset` / `zeroize`) immediately after decryption and clipboard ingestion.
- **Signature Radar/Signal-Sweep Dashboard**: Minimalist canvas-driven dark radar interface with rotating sweep, phosphorescent blip contacts, traveling energy pulse arcs, decaying activity logs, and glowing hexagonal pairing tokens.
- **Native Tray Integration**: Runs silently in the background with system tray access for quick sync and dashboard launching.

---

## 🛰 Architecture Overview

```
                          ┌──────────────────────────┐
                          │   Local Wi-Fi Network    │
                          │   (mDNS: _wisp._tcp)     │
                          └─────────────┬────────────┘
                                        │
                 ┌──────────────────────┴──────────────────────┐
                 ▼                                             ▼
       ┌───────────────────┐                         ┌───────────────────┐
       │   Device Alpha    │                         │    Device Beta    │
       │  (Ephemeral Priv) │                         │  (Ephemeral Priv) │
       └─────────┬─────────┘                         └─────────┬─────────┘
                 │                                             │
                 │ 1. X25519 ECDH Key Exchange Handshake       │
                 │◄───────────────────────────────────────────►│
                 │                                             │
                 │ 2. SAS Numeric Verification (6-Digit Code)  │
                 │    [ 4 8 2 · 9 1 0 ]  ==  [ 4 8 2 · 9 1 0 ] │
                 │◄── (Explicit Human Local Confirmation) ────►│
                 │                                             │
                 │ 3. Derived AES-256-GCM Session Key (HKDF)   │
                 │                                             │
                 │ 4. Zero-Knowledge Encrypted Payload         │
                 ├────────────────────────────────────────────►│
                 │   [ Nonce || Ciphertext || AuthTag ]        │
                 │                                             │
                 ▼                                             ▼
          [SecureBuffer]                                [SecureBuffer]
          (zeroized in RAM)                             (written to clipboard
                                                         & zeroized in RAM)
```

---

## 📦 Installation

Requires **Python 3.11+**.

```bash
# Clone the repository
git clone https://github.com/your-username/wisp.git
cd wisp

# Install package and dependencies
pip install .

# Or install in editable development mode with test tools:
pip install -e ".[dev]"
```

---

## 🚀 Quickstart & Usage

### 1. Start the Background Daemon

Run on each machine connected to the same Wi-Fi network:

```bash
# Start Wisp with system tray integration and radar dashboard
wisp start

# Custom device name & headless mode (no system tray)
wisp start --name "Workstation-Alpha" --no-tray
```

### 2. Open the Radar Dashboard

Open the signature canvas interface in your default browser:

```bash
wisp ui
```

Or navigate to `http://127.0.0.1:9477`.

### 3. Pair Devices

When a new peer is discovered, a **6-digit verification code** appears in the glowing hexagonal token modal on both screens.

Confirm the code on both devices:

```bash
# CLI confirmation
wisp confirm "Workstation-Alpha"

# Or click [ CONFIRM PAIRING ] in the Radar UI
```

### 4. Transmit Clipboard & Secrets

```bash
# Send text to a paired peer
wisp send "sk-live-prod-secret-api-key-9988" --to "Workstation-Alpha"

# Send current local clipboard to peer
wisp send --clipboard --to "Workstation-Alpha"

# List visible LAN peers and status
wisp peers

# Check daemon health & ports
wisp status
```

**In the Radar Dashboard:**
- Click on any peer blip to open the quick transmission drawer.
- Drag and drop text or code snippets directly onto a blip.
- Press <kbd>SPACE</kbd> anywhere in the dashboard to instantly broadcast the clipboard to the nearest paired peer.

---

## 🎨 Radar/Signal-Sweep Design Language

Wisp avoids standard SaaS card-shadow dashboards in favor of a specialized low-level networking visualizer:

- **Deep Void Background**: Near-black (`#070b0e`) high-contrast viewport.
- **Concentric Grid & Coordinate Crosshairs**: Azimuth bearings and signal radius rings.
- **Rotational Sweep Wedge**: 3-second phosphor beam illuminating contacts.
- **Deterministic Blip Positioning**: Polar coordinates computed from session ID hash.
- **Signal Pulse Arcs**: Dynamic energy vectors traveling from origin to destination.
- **Decaying Ephemeral Log**: Contact and sync events visibly decay, fade, and dissolve over 12 seconds.
- **Hexagonal Pairing Geometry**: Glowing SVG security token for SAS confirmation.
- **Monospace Typography**: `JetBrains Mono` / `IBM Plex Mono` throughout.

---

## 🖥 Platform Notes

- **Windows**: Full clipboard sync (via `pyperclip`), system tray support (`pystray`), and async networking out of the box.
- **macOS**: Full native pasteboard and menu bar tray icon support. If prompted, allow terminal / Python access to the local network in Privacy Settings.
- **Linux**: Requires `xclip` or `xsel` (for X11) or `wl-clipboard` (for Wayland) for system clipboard access. System tray requires `libappindicator` or standard Freedesktop tray extension.

---

## 🧪 Running Tests

```bash
pytest tests/ -v
```

---

## 📄 License

MIT License. See [LICENSE](LICENSE) for details.
