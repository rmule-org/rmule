---
name: rmule-cli
description: Search and download files on eD2K / Kademlia using rMule (`rmule-cli` or `rmuled --mcp`). Use when the user wants to search eD2K/Kad files, download a file by keyword or ed2k:// link, or check/pause/resume/remove active rMule transfers (local or remote).
---

# rMule CLI Skill (Search & Download)

Use `rmule-cli` to search and download files through the lightweight headless `rmuled` daemon (local or remote).

## Binary Location
- Local workspace release build: `./target/release/rmule-cli` (and sibling `./target/release/rmuled`)
- If installed on `PATH`: `rmule-cli`

## Remote Daemon Option (Optional)
Add `--remote <HOST:PORT> --password <SECRET>` before any command to control a remote `rmuled` instance:
```bash
rmule-cli --remote 192.168.1.50:4712 --password <SECRET> status
```

## Core Workflow: Search & Download

1. **Check status (auto-starts local `rmuled` if needed)**:
   ```bash
   rmule-cli status
   ```

2. **Connect to eD2K / Kad2 (if disconnected and using `server` or `kad` scope)**:
   ```bash
   rmule-cli connect
   ```

3. **Search files** (`global` is recommended and works over UDP across all servers):
   ```bash
   rmule-cli search global "<keyword>"
   rmule-cli search server "<keyword>"
   rmule-cli search kad "<keyword>"
   rmule-cli search local "<keyword>"
   ```
   Results are printed with a 0-based `#` index, filename (color-coded for `[DL]`, `[Q]`, `[OK]`, `[CAN]`), size, source count, and origin.

4. **Download a search result by `#` index** (or add an `ed2k://` link directly):
   ```bash
   rmule-cli download 0
   rmule-cli add "ed2k://|file|...|"
   ```

5. **Monitor or manage transfers**:
   ```bash
   rmule-cli transfers
   rmule-cli pause <ID>
   rmule-cli resume <ID>
   rmule-cli remove <ID>
   ```

## MCP Server Alternative (`rmuled --mcp`)
For MCP-enabled AI clients, register `rmuled --mcp` directly as a stdio MCP server:
```json
{
  "mcpServers": {
    "rmule": {
      "command": "/Volumes/socrates/project/rmule/target/release/rmuled",
      "args": ["--mcp"]
    }
  }
}
```
Exposed MCP tools: `rmule_status`, `rmule_connect`, `rmule_search`, `rmule_download`, `rmule_transfers`.
