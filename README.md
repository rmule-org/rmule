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
  <img src="https://img.shields.io/badge/rust-2024-orange.svg" alt="Rust 2024" />
</p>

---

## Overview

**rMule** is a modern eD2K and Kademlia2 (Kad) peer-to-peer client built upon the architecture, protocol design, and desktop workflow of **[aMule](https://www.amule.org/)** and **[eMule](https://www.emule-project.com/)**, reimplemented in **Rust** with a **GPUI Kit** desktop frontend and a lightweight headless daemon (`rmuled`) with targeted modernizations:

- **`rmuled`** — Ultra-lightweight headless P2P daemon (~1.6 MB binary, ~5 MB RSS) with zero GUI dependencies.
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
- **Read-Only aMule Migration**
  - Non-destructive import of existing aMule profiles (`server.met`, `*.part.met`, `known.met`, `nodes.dat`, `clients.met`, `cancelled.met`, `emfriends.met`, `ipfilter.dat`).
- **Remote RPC & MCP Automation**
  - Native `rmule.toml` configuration and authenticated remote TCP RPC (`rmuled --listen` / `rmule --remote`).
  - Built-in **Model Context Protocol (MCP)** JSON-RPC 2.0 stdio server (`rmuled --mcp`) and agent skill in [`skills/rmule-cli/SKILL.md`](skills/rmule-cli/SKILL.md).

## System Requirements & Release Packages

| Platform | Architecture | Package | Minimum OS / Runtime Requirements |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64`) | `rmule-macos-arm64.tar.gz` | macOS 11.0 (Big Sur)+ with Metal |
| **macOS** | Intel (`x64`) | `rmule-macos-x64.tar.gz` | macOS 11.0 (Big Sur)+ with Metal |
| **Windows** | 64-bit (`x64`) | `rmule-windows-x64.zip` | Windows 10 (1809+) / Windows 11 (DirectX 11 + DirectWrite) |
| **Windows** | 32-bit (`x86`) | `rmule-windows-x86.zip` | Windows 10 (1809+) / Windows 11 (DirectX 11 + DirectWrite) |
| **Linux (Desktop)** | 64-bit (`x64`) | `rmule-linux-x64.tar.gz` | Wayland or X11 with Vulkan driver, glibc 2.35+ (Ubuntu 22.04+, Debian 12+, Fedora, Arch) |
| **Linux (CLI / Headless)** | 64-bit (`x64`) | `rmule-linux-x64-cli.tar.gz` | Any 64-bit Linux (kernel 3.2+, static musl build, **zero external runtime dependencies** — ideal for servers, Docker, and NAS) |

> **Note:** Desktop archives for macOS, Windows, and Linux already include `rmule` (GUI), `rmuled` (headless daemon), and `rmule-cli`. A dedicated headless CLI-only archive is provided exclusively for 64-bit Linux (`rmuled` + `rmule-cli`).

## Building from Source

### Prerequisites
- Rust toolchain (Edition 2024 / stable)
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

## Running Tests

```bash
cargo test --no-default-features
```

## Configuration

rMule stores its configuration in native TOML format (`rmule.toml`):
- **macOS**: `~/Library/Application Support/rMule/rmule.toml`
- **Windows**: `%APPDATA%\rMule\rmule.toml`
- **Linux**: `~/.config/rmule/rmule.toml` (or `~/.rmule/rmule.toml`)

## Acknowledgments

rMule is deeply inspired by and built upon the work of **[aMule](https://www.amule.org/)** and **[eMule](https://www.emule-project.com/)**. Most of rMule's eD2K/Kademlia2 protocol behavior, data compatibility, and user experience directly follow aMule's design, with adjustments for Rust, GPUI Kit, RMDF v1.2 storage, native TOML configuration, CLI/MCP automation, and lightweight headless operation. Huge thanks to the aMule and eMule developers and community for decades of open-source P2P engineering.

## License

Licensed under the [MIT License](LICENSE).
