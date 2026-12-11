# RMDF v1.2 (`.rmdl` / `.rmpart`) Storage Protocol Specification

**RMDF (rMule Download Format) v1.2** is rMule's native, crash-safe transfer storage format designed to replace legacy aMule `001.part.met` / `001.part` files while remaining 100% lossless when migrating existing aMule downloads.

---

## 1. Design Goals

- **Zero in-place metadata corruption**: `.rmdl` files are never mutated in place. Every durable checkpoint writes `<HASH>.rmdl.tmp`, flushes it to non-volatile media (`F_FULLFSYNC` on macOS, `fdatasync` on Linux, `FlushFileBuffers` on Windows), and atomically renames it over `<HASH>.rmdl`.
- **Collision-free naming**: Files are addressed by the uppercase hex eD2K MD4 root hash (`<MD4_HEX>.rmdl` + `<MD4_HEX>.rmpart`), eliminating legacy numeric collisions (`001.part.met`).
- **Compact bitmaps instead of unbounded gap lists**: Progress is stored as a 2-bit per-chunk state table (`9.28 MiB` eD2K chunks) plus a 1-bit per-block bitmap (`180 KiB` eD2K protocol blocks) and a small residual byte-span list for non-aligned aMule imports.
- **No external WAL or global index required**: Write coalescing lives in memory (default `1024 KiB`, configurable), and durable flushes happen on a timer (default `15s`) and on every completed `9.28 MiB` chunk boundary.
- **End-to-end integrity**: Every header, section payload, and whole `.rmdl` file is protected by **CRC32C (Castagnoli)**.

---

## 2. File Layout on Disk

For each active download in `TempDir`:

| File | Purpose |
| :--- | :--- |
| `<MD4_HEX>.rmdl` | Atomic metadata & progress snapshot (RMDF v1.2) |
| `<MD4_HEX>.rmdl.tmp` | Transient write target used during atomic replace (cleaned on startup) |
| `<MD4_HEX>.rmpart` | Sparse payload file written via positional I/O (`pwrite` / `seek_write`) |

Once all chunks pass MD4 verification, `<MD4_HEX>.rmpart` is durably synced and atomically moved (or copied + synced + removed across volumes) to `<IncomingDir>/<file_name>`, and `<MD4_HEX>.rmdl` is removed.

---

## 3. Binary Format (`.rmdl`, Little-Endian)

```
+---------------------------------------------------+
| Fixed File Header (64 bytes, includes Header CRC) |
+---------------------------------------------------+
| Section Directory (N × 24 bytes)                  |
+---------------------------------------------------+
| Section 0 Payload                                 |
| Section 1 Payload                                 |
| ...                                               |
+---------------------------------------------------+
| Whole-File Footer CRC32C (4 bytes)                |
+---------------------------------------------------+
```

### 3.1 Fixed File Header (64 bytes)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 8 | `[u8; 8]` | `magic` | `RMDL\x01\x02\r\n` |
| `0x08` | 2 | `u16` | `version` | `0x0102` (v1.2) |
| `0x0A` | 2 | `u16` | `flags` | Bitmask: `0x01` prealloc, `0x02` has AICH, `0x04` has BLAKE3, `0x08` imported from aMule |
| `0x0C` | 4 | `u32` | `chunk_size` | Default `9_728_000` bytes (9.28 MiB eD2K chunk) |
| `0x10` | 4 | `u32` | `block_size` | Default `184_320` bytes (180 KiB eD2K block) |
| `0x14` | 1 | `u8` | `status` | `0` Waiting, `1` Downloading, `2` Paused, `3` Stopped, `4` Completing, `5` Complete, `6` Error |
| `0x15` | 1 | `u8` | `priority` | `0` Low, `1` Normal, `2` High, `3` Release, `4` Auto |
| `0x16` | 2 | `u16` | `category` | Download category ID (`0` = Uncategorized) |
| `0x18` | 8 | `u64` | `file_size` | Exact target file size in bytes |
| `0x20` | 16 | `[u8; 16]` | `ed2k_md4` | eD2K MD4 root hash |
| `0x30` | 8 | `u64` | `completed_bytes` | Summary completed byte count |
| `0x38` | 4 | `u32` | `section_count` | Number of entries in the Section Directory |
| `0x3C` | 4 | `u32` | `header_crc32c` | CRC32C of bytes `0x00..0x3C` |

### 3.2 Section Directory Entry (24 bytes each)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 2 | `u16` | `section_type` | Section identifier (see table below) |
| `0x02` | 2 | `u16` | `section_flags` | `0x0001` = `REQUIRED` (decoders must fail if unknown and required) |
| `0x04` | 4 | `u32` | `aux` | Section-specific item count / auxiliary metadata |
| `0x08` | 8 | `u64` | `offset` | Byte offset of section payload from start of file |
| `0x10` | 4 | `u32` | `length` | Byte length of section payload |
| `0x14` | 4 | `u32` | `crc32c` | CRC32C of the section payload bytes |

### 3.3 Section Types

| Type ID | Name | Required | Contents |
| :--- | :--- | :--- | :--- |
| `0x0001` | `STATIC_META` | Yes | Timestamps (`created_at`, `updated_at`, `last_seen_complete`), `transferred_bytes`, UTF-8 `file_name`, `target_dir`, `file_type`, optional legacy `part_file_alias`, and preserved key-value tags. |
| `0x0002` | `HASH_TABLE` | Yes | Optional AICH Base32 root hash, optional 32-byte BLAKE3 root, `ed2k_part_hashes` (`N × 16` bytes), and optional `blake3_chunk_hashes` (`M × 32` bytes). |
| `0x0003` | `PROGRESS_BITMAP` | Yes | `chunk_count` (`u32`), `block_count` (`u32`), packed 2-bit chunk state array (`0` Missing, `1` Partial, `2` Unverified, `3` Verified), and packed 1-bit completed block bitmap. |
| `0x0004` | `RESIDUAL_SPANS` | No | Optional sorted list of `(start: u64, end: u64)` byte ranges for sub-block progress (ensures 100% lossless round-trip of non-180-KiB-aligned aMule `.part.met` gaps). |
| `0x0005` | `PEER_CACHE` | No | Optional cached peer endpoints (`ip: u32`, `port: u16`, `flags: u16`, `last_seen: u32`) for faster resume. |

### 3.4 Whole-File Footer (4 bytes)

- Appended immediately after the last section payload: `CRC32C` over all preceding bytes (`0..file_len - 4`).

---

## 4. Durability, Write Coalescing & Recovery

1. **Write Coalescing**: Incoming P2P data blocks are buffered in memory per download up to `rmdf_coalesce_kb` (default `1024 KiB`) and flushed in contiguous sorted runs via positional I/O (`pwrite` / `seek_write`).
2. **Timed & Chunk-Boundary Checkpoints**: `PartStore::maybe_flush_durable` flushes coalesced writes, syncs `.rmpart`, and atomically replaces `.rmdl` every `rmdf_flush_interval_secs` (default `15s`) or whenever a `9.28 MiB` chunk completes.
3. **Chunk Verification & Rescue**: Completed `Unverified` chunks are hashed with MD4 against `ed2k_part_hashes` (or root MD4 for single-chunk files). Valid chunks transition to `Verified`; corrupt chunks are automatically reset to `Missing` so their blocks are re-downloaded.
4. **Disk-Full Protection**: Before starting/resuming downloads and periodically during active transfers, rMule checks free space on `TempDir` and `IncomingDir` volumes (`statvfs` / `GetDiskFreeSpaceExW`). If free space falls below `min_free_disk_mb` (default `512 MiB`) or an `ENOSPC` / `ERROR_DISK_FULL` I/O error occurs, active downloads pause immediately to protect metadata integrity.

---

## 5. Reference Implementation

- Binary encoder/decoder & atomic save: [`src/rmule/storage/rmdf.rs`](../src/rmule/storage/rmdf.rs)
- 4-state chunk & 180 KiB block bitmap: [`src/rmule/storage/bitmap.rs`](../src/rmule/storage/bitmap.rs)
- Coalesced positional I/O, timed flush & finalize: [`src/rmule/storage/part_store.rs`](../src/rmule/storage/part_store.rs)
- Cross-platform sync & disk guard: [`src/rmule/storage/platform.rs`](../src/rmule/storage/platform.rs)
