<p align="center">
  <img src="assets/rmule-app-icon.png" width="128" height="128" alt="rMule Icon" />
</p>

<h1 align="center">rMule</h1>

<p align="center">
  <strong>A lightweight, cross-platform eD2K &amp; Kademlia2 P2P client built with Rust and GPUI Kit.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg" alt="Platforms" />
  <img src="https://img.shields.io/badge/rust-1.88%2B-orange.svg" alt="Rust 1.88+" />
</p>

---

## Overview

**rMule** is a modern eD2K and Kademlia2 (Kad) peer-to-peer client built upon the architecture, protocol design, and desktop workflow of **[aMule](https://www.amule.org/)** and **[eMule](https://www.emule-project.com/)**, reimplemented in **Rust** with a **GPUI Kit** desktop frontend and a lightweight headless daemon (`rmuled`) with targeted modernizations:

- **`rmuled`** — Lightweight headless P2P daemon (~1.6 MB stripped release binary, ~5 MB idle RSS measured on macOS Apple Silicon) with zero GUI dependencies.
- **`rmule`** — GPU-accelerated desktop client built with [GPUI Kit](https://crates.io/crates/gpui-kit) and native system tray support on **macOS**, **Windows**, and **Linux** (including an **Only rmuled** mode to exit the GUI while keeping transfers running in the background).
- **`rmule-cli`** — Standalone command-line controller and interactive console UI for searching and managing transfers.

## Key Features

- **eD2K & Kademlia2 Networking**
  - Persistent eD2K TCP server sessions, Local Server / Global Servers UDP / Kademlia2 DHT search with multi-tab results, file-type & size/source filtering, and duplicate/downloaded/cancelled status highlights.
  - Concurrent multi-peer block downloads, inbound TCP P2P uploading, configurable download/upload bandwidth limits, and **SOCKS5 proxy** support (RFC 1928 & RFC 1929 authentication).
  - Embedded `nodes.dat` for zero-config Kademlia2 bootstrap and live routing table updates.
- **aMule-Style Transfers & Context Menus**
  - Sortable download columns (`File Name`, `Size`, `Completed`, `Speed`, `Progress`, `Sources`, `Priority`, `Status`, `Remaining`), inline expandable source trees, and a bottom `File Sources` / `Uploads` / `Details & Chunks` inspector showing peer names, versions, origins, available part bars, and remote filename mismatch warnings.
  - Full right-click context menus (`Resume/Pause`, `Priority`, `Category`, `Copy eD2K Link`, `Copy Magnet URI`, `File Details`, `Client Details`, `Add to Friends`, `Send Message`, `Drop Source`, `Clear Completed`).
- **Crash-Safe Storage (RMDF v1.2) & Disk Guard**
  - Atomic `.rmdl` + `.rmpart` native transfer storage with timed durable flushes, configurable write coalescing, MD4 chunk verification, and automatic low-disk-space protection. See the [RMDF v1.2 Storage Protocol Specification](docs/rmdf-protocol.md).
- **Read-Only aMule/eMule Migration**
  - Non-destructive import of existing aMule/eMule profiles: `server.met`, `staticservers.dat`, `*.part.met`, `nodes.dat`, `clients.met`, `canceled.met`, `emfriends.met`, `shareddir.dat`, `addresses.dat`, and `ipfilter.dat`.
  - rMule uses its own `rmule.toml` configuration. The legacy file databases `known.met`, `known2.met`, and `known2_64.met` are excluded from import.
- **Remote RPC & MCP Automation**
  - Native `rmule.toml` configuration and authenticated remote TCP RPC (`rmuled --listen` / `rmule --remote`).
  - Built-in **Model Context Protocol (MCP)** JSON-RPC 2.0 stdio server (`rmuled --mcp`) and agent skill in [`skills/rmule-cli/SKILL.md`](skills/rmule-cli/SKILL.md).

## System Requirements & Release Packages

| Platform | Architecture | Package | Minimum OS / Runtime Requirements |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64`) | `rmule-macos-arm64.dmg` | macOS 11.0 (Big Sur)+ with Metal |
| **macOS** | Intel (`x64`, experimental) | `rmule-macos-x64.dmg` | macOS 11.0 (Big Sur)+ with Metal *(cross-compiled; pending CI runner verification)* |
| **Windows** | 64-bit (`x64`) | `rmule-windows-x64.zip` | Windows 10 (1809+) / Windows 11 (DirectX 11 + DirectWrite) |
| **Windows** | 32-bit (`x86`) | `rmule-windows-x86.zip` | Windows 10 (1809+) / Windows 11 (DirectX 11 + DirectWrite) |
| **Linux (Desktop)** | 64-bit (`x64`) | `rmule-linux-x64.tar.gz` | Wayland or X11 with Vulkan driver, glibc 2.35+ (Ubuntu 22.04+, Debian 12+, Fedora, Arch) |
| **Linux (CLI / Headless)** | 64-bit (`x64`) | `rmule-linux-x64-cli.tar.gz` | Any 64-bit Linux (kernel 3.2+, static musl build, **zero external runtime dependencies** — ideal for servers, Docker, and NAS) |

> **Release Notes:**
> - `v0.1.0` shipped the initial 3 archives (`rmule-macos-arm64.tar.gz`, `rmule-windows-x64.zip`, `rmule-linux-x64.tar.gz`). The expanded 6-package matrix above (including macOS `.dmg`, Windows `x86`, and Linux static CLI) applies starting from the next tagged release.
> - Desktop archives for macOS, Windows, and Linux already include `rmule` (GUI), `rmuled` (headless daemon), and `rmule-cli`. A dedicated headless CLI-only archive is provided exclusively for 64-bit Linux (`rmuled` + `rmule-cli`).
> - **macOS Gatekeeper**: Release `.dmg` bundles are ad-hoc signed and not Apple-notarized. If macOS blocks launching `rMule.app`, remove the quarantine attribute after copying it to `/Applications`:
>   ```bash
>   xattr -dr com.apple.quarantine /Applications/rMule.app
>   ```
> - **Linux System Tray**: The desktop tray requires `libayatana-appindicator3` (or `libappindicator3`) and GTK3 at runtime (e.g. `sudo apt install libayatana-appindicator3-1`). If not installed, rMule runs normally and exits when the main window is closed.

## Building from Source

### Prerequisites
- **Rust 1.88+** (Edition 2024; uses `let` chains)
- **Linux GUI build dependencies** (Ubuntu/Debian):
  ```bash
  sudo apt-get install -y pkg-config libssl-dev libfontconfig1-dev \
    libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libvulkan-dev \
    libxcb1-dev libxcb-shape0-dev libxcb-xfixes0-dev libasound2-dev
  ```

### Compile

```bash
# 1. Headless daemon & CLI (zero GUI dependencies)
cargo build --release --bin rmuled --bin rmule-cli --no-default-features

# 2. Desktop GUI (GPUI Kit)
cargo build --release --bin rmule
```

### Run

```bash
# Launch desktop GUI (auto-spawns sibling rmuled in background)
./target/release/rmule

# Connect GUI to a remote rmuled instance
./target/release/rmule --remote 192.168.1.50:4712 --password <secret>

# Run headless daemon with remote TCP RPC enabled
./target/release/rmuled --listen 0.0.0.0:4712 --password <secret>

# Use CLI or interactive console UI
./target/release/rmule-cli status
./target/release/rmule-cli search "ubuntu"
./target/release/rmule-cli console

# Start MCP stdio server for AI agents
./target/release/rmuled --mcp
```

> **Security Notice (Remote RPC):** `--listen` / `--remote` transmits the RPC password/token in plaintext over TCP without TLS. Only expose it on a trusted LAN or tunnel it over SSH / WireGuard / VPN.

## Running Tests

```bash
cargo test --no-default-features
```

This suite includes loopback eD2K search and download tests. To test a real eD2K
server, choose a file with active sources and provide its expected file link.
The test searches the configured server, downloads the matching result, and
checks the completed file against the link. It uses a temporary profile and
runs only when selected explicitly.

```bash
RMULE_LIVE_ED2K_SERVER='<IPv4>:<port>' \
RMULE_LIVE_ED2K_QUERY='<search query>' \
RMULE_LIVE_ED2K_LINK='ed2k://|file|<name>|<size>|<MD4>|/' \
cargo test --locked --no-default-features --test headless_commands \
  ed2k_live_local_server_search_downloads_file -- --ignored --exact --nocapture
```

Set `RMULE_LIVE_ED2K_TIMEOUT_SECS` to override the 120-second download timeout.

## Configuration, Ports & Directories

- **Configuration (`rmule.toml`)**:
  - **macOS**: `~/Library/Application Support/rMule/rmule.toml`
  - **Windows**: `%APPDATA%\rMule\rmule.toml`
  - **Linux**: `$XDG_CONFIG_HOME/rmule/rmule.toml` (defaults to `~/.config/rmule/rmule.toml`)
- **Default Download Directories**:
  - `~/Downloads/rMule/Incoming` (completed files)
  - `~/Downloads/rMule/Temp` (active `.rmdl` / `.rmpart` transfer files)
- **Default Network Ports**:
  - **TCP `4662`**: Inbound eD2K P2P listener (for HighID & uploading)
  - **TCP `4712`**: Remote External Connect (RPC) listener when enabled

## Acknowledgments

rMule is deeply inspired by and built upon the work of **[aMule](https://www.amule.org/)** and **[eMule](https://www.emule-project.com/)**. Most of rMule's eD2K/Kademlia2 protocol behavior, data compatibility, and user experience directly follow aMule's design, with adjustments for Rust, GPUI Kit, RMDF v1.2 storage, native TOML configuration, CLI/MCP automation, and lightweight headless operation. Huge thanks to the aMule and eMule developers and community for decades of open-source P2P engineering.

## License

Licensed under the [MIT License](LICENSE).
