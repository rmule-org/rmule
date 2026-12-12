# AGENTS.md

Operational guardrails for AI coding agents working on **rMule**. Keep this file short and high-signal—if a rule can be enforced by `rustc`, `clippy`, or unit tests, enforce it there instead of adding prose here.

## 1. Commands (Always Verify Before Claiming Done)

```bash
# Headless unit tests (must pass on every PR; requires loopback TCP / Unix socket bind)
cargo test --no-default-features

# Headless daemon & CLI release build (zero GUI dependencies)
cargo build --release --bin rmuled --bin rmule-cli --no-default-features

# Full desktop GUI build (GPUI Kit)
cargo build --release --bin rmule

# Lint check (headless)
cargo clippy --all-targets --no-default-features
```

- Minimum Supported Rust Version: **Rust 1.88+** (Edition 2024).
- Never claim a fix works without running the relevant build/test command and citing actual observed output.

## 2. Architecture & Interface Isolation

Respect strict module boundaries; do not leak concerns across layers:

- **Headless core vs. GUI**: `rmuled`, `rmule-cli`, and everything outside `src/rmule/ui/` and `src/main.rs` MUST compile and pass tests with `--no-default-features` (zero `gpui-kit` imports).
- **UI ↔ Daemon contract**: `src/rmule/ui/` talks to `rmuled` exclusively through `src/rmule/ipc/protocol.rs` (`RpcRequest` / `RpcResponse`). Do not duplicate daemon networking, downloading, or storage logic in the GUI.
- **OS & transport isolation**: Platform-specific syscalls, paths, syncs, and disk guards belong in `src/rmule/storage/platform.rs`; local IPC transport differences (Unix socket vs. Windows loopback) belong in `src/rmule/ipc/transport.rs`; OS tray/window shells belong in `src/main.rs`. Do not scatter `#[cfg(target_os = ...)]` across business logic.
- **Storage & legacy import isolation**: `src/rmule/emule/` is strictly read-only import of legacy aMule/eMule files (`amule.conf` is intentionally not imported). Native RMDF v1.2 persistence lives exclusively in `src/rmule/storage/` and must stay consistent with `docs/rmdf-protocol.md`.
- **Protocol modules**: Wire framing and parsing live in `network.rs`, `kad.rs`, and `ed2k.rs` as pure/testable functions; orchestration lives in `ipc/server.rs`.

## 3. Narrow PR Discipline

- **Align before coding**: For non-trivial changes, restate the exact problem and scope in 2–3 sentences before editing.
- **Minimal diff**: One focused issue per PR. Touch **only** files directly required for the task. Do not reformat unrelated code, rename unrelated symbols, or bundle drive-by refactors.
- **No new crates without asking**: Do not add dependencies to `Cargo.toml` unless explicitly approved.
- **Minimal comments**: Never add narrating comments or defensive comments justifying hacks. Comment only non-obvious protocol wire quirks, concurrency invariants, or crash-safety ordering.

## 4. Testing & Verification Rules

- **Regression tests required**: Every bug fix or protocol/storage/RPC behavior change must include a deterministic unit test that reproduces the failure mode and passes with the fix.
- **No circular self-tests for external formats**: When fixing eD2K/Kad/aMule/eMule wire or file parsers, test against real byte vectors from the protocol spec—not only bytes produced by rMule's own encoder.
- **Panic safety**: Release builds use `panic = "abort"`. Never use unchecked indexing, slicing on non-ASCII string indices, or untrusted `Vec::with_capacity` on network/file inputs.
- **No secrets or local paths**: Never commit tokens, passwords, or machine-specific paths (e.g. `/Users/...`, `/Volumes/...`).

## 5. Git & PR Workflow

- Branch off an up-to-date `main` (`fix/...`, `feat/...`, `docs/...`).
- Keep commits atomic with conventional prefixes (`fix:`, `feat:`, `docs:`, `ci:`, `refactor:`).
- Open PRs against `main` with a concise summary and exact test commands run.
