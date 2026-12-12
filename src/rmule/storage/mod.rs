//! rMule native download storage engine (RMDF v1.2: `.rmdl` + `.rmpart`).
//!
//! Designed for macOS, Linux, and Windows:
//! - Zero in-place overwrites of `.rmdl` (atomic `.tmp` -> durable sync -> `rename`)
//! - Strict Data-Before-Metadata flush ordering
//! - Two-level compact bitmap (9.28 MiB Chunk 2-bit + 180 KiB Block 1-bit) + lossless ResidualSpans
//! - In-memory 180 KiB / 1 MiB write coalescing to minimize SSD/APFS/NTFS extent fragmentation

pub mod bitmap;
pub mod crc32c;
pub(crate) mod daemon_state;
pub mod part_store;
pub mod platform;
pub mod rmdf;

#[cfg(test)]
mod tests;
