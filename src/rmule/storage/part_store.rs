//! `.rmpart` data file store with in-memory write coalescing (180 KiB / 1 MiB),
//! Data-Before-Metadata flush ordering, MD4 chunk verification, crash-tail recovery,
//! and cross-platform same-volume / cross-volume atomic finalization.

use crate::rmule::ed2k::Md4;
use crate::rmule::model::DownloadStatus;
use crate::rmule::storage::bitmap::RmdfChunkState;
use crate::rmule::storage::platform;
use crate::rmule::storage::rmdf::{RmdfError, RmdfResult, RmdlSnapshot, save_rmdl_atomic};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Flush write-coalescing buffer to `.rmpart` once pending bytes reach 1 MiB.
const DEFAULT_COALESCE_FLUSH_BYTES: usize = 1024 * 1024;
/// Maximum interval between durable Data-Before-Metadata flushes (`.rmpart` fsync + `.rmdl` atomic replace).
pub const DEFAULT_DURABLE_FLUSH_INTERVAL: Duration = Duration::from_secs(15);

/// Manages a single `<md4_hex>.rmpart` data file + `<md4_hex>.rmdl` snapshot pair.
pub struct PartStore {
    part_path: PathBuf,
    rmdl_path: PathBuf,
    file: File,
    /// In-memory coalesced write buffer keyed by starting byte offset.
    pending_writes: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
    coalesce_limit: usize,
    last_durable_flush: Instant,
    durable_flush_interval: Duration,
    dirty_since_durable: bool,
    chunk_completed_since_flush: bool,
}

impl PartStore {
    /// Opens or creates the `.rmpart` data file in `temp_dir` for `snap`.
    pub fn open(temp_dir: &Path, snap: &RmdlSnapshot) -> RmdfResult<Self> {
        fs::create_dir_all(temp_dir)?;
        let part_path = temp_dir.join(snap.rmpart_file_name());
        let rmdl_path = temp_dir.join(snap.rmdl_file_name());

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&part_path)?;

        Ok(Self {
            part_path,
            rmdl_path,
            file,
            pending_writes: BTreeMap::new(),
            pending_bytes: 0,
            coalesce_limit: DEFAULT_COALESCE_FLUSH_BYTES,
            last_durable_flush: Instant::now(),
            durable_flush_interval: DEFAULT_DURABLE_FLUSH_INTERVAL,
            dirty_since_durable: false,
            chunk_completed_since_flush: false,
        })
    }

    pub fn set_durable_flush_interval(&mut self, interval: Duration) {
        self.durable_flush_interval = interval;
    }

    pub fn set_coalesce_limit(&mut self, bytes: usize) {
        self.coalesce_limit = bytes.clamp(64 * 1024, 16 * 1024 * 1024);
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty_since_durable
    }

    pub fn part_path(&self) -> &Path {
        &self.part_path
    }

    pub fn rmdl_path(&self) -> &Path {
        &self.rmdl_path
    }

    /// Buffers a received slice `[offset, offset + data.len())` in memory and updates
    /// the in-memory `snap.bitmap`. Contiguous regions are coalesced before hitting disk
    /// to avoid APFS/ext4/NTFS extent fragmentation.
    pub fn write_slice(
        &mut self,
        offset: u64,
        data: &[u8],
        snap: &mut RmdlSnapshot,
    ) -> RmdfResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > snap.file_size {
            return Err(RmdfError::Corrupted(format!(
                "Write range {offset}..{end} exceeds file_size {}",
                snap.file_size
            )));
        }

        // Merge with an immediately preceding buffered slice if contiguous
        if let Some((&prev_off, prev_buf)) = self.pending_writes.range(..=offset).next_back()
            && prev_off + prev_buf.len() as u64 == offset
        {
            let prev_buf = self.pending_writes.get_mut(&prev_off).unwrap();
            prev_buf.extend_from_slice(data);
        } else {
            self.pending_writes.insert(offset, data.to_vec());
        }
        self.pending_bytes += data.len();

        let chunk_idx = if snap.bitmap.chunk_size > 0 {
            Some((offset / snap.bitmap.chunk_size) as usize)
        } else {
            None
        };
        let prev_chunk_state = chunk_idx.map(|c| snap.bitmap.chunk_state(c));

        snap.transferred_bytes = snap.transferred_bytes.saturating_add(data.len() as u64);
        snap.bitmap.add_downloaded_range(offset, end);
        self.dirty_since_durable = true;

        if let (Some(c), Some(prev)) = (chunk_idx, prev_chunk_state)
            && !matches!(prev, RmdfChunkState::Unverified | RmdfChunkState::Verified)
            && snap.bitmap.chunk_state(c) == RmdfChunkState::Unverified
        {
            self.chunk_completed_since_flush = true;
        }

        if self.pending_bytes >= self.coalesce_limit {
            self.flush_data_only()?;
        }
        Ok(())
    }

    /// Writes a full 180 KiB aligned eD2K block into the coalescing buffer.
    pub fn write_block(
        &mut self,
        block_idx: usize,
        data: &[u8],
        snap: &mut RmdlSnapshot,
    ) -> RmdfResult<()> {
        let Some((start, end)) = snap.bitmap.block_byte_range(block_idx) else {
            return Err(RmdfError::Corrupted(format!(
                "Block index {block_idx} out of range"
            )));
        };
        let expected_len = (end - start) as usize;
        if data.len() != expected_len {
            return Err(RmdfError::Corrupted(format!(
                "Block {block_idx} length mismatch: expected {expected_len}, got {}",
                data.len()
            )));
        }
        self.write_slice(start, data, snap)
    }

    /// Flushes all coalesced writes to `.rmpart` via positional I/O (does not fsync yet).
    pub fn flush_data_only(&mut self) -> RmdfResult<()> {
        let pending = std::mem::take(&mut self.pending_writes);
        self.pending_bytes = 0;
        for (offset, buf) in pending {
            platform::write_all_at(&self.file, offset, &buf)?;
        }
        Ok(())
    }

    /// Enforces the **Data-Before-Metadata** invariant:
    /// 1. Flushes coalesced writes to `.rmpart` and durably syncs `.rmpart`.
    /// 2. Atomically writes and renames `<md4_hex>.rmdl.tmp` -> `<md4_hex>.rmdl`.
    pub fn flush_durable(&mut self, snap: &mut RmdlSnapshot) -> RmdfResult<()> {
        self.flush_data_only()?;
        platform::sync_file_durable(&self.file)?;
        snap.updated_at = chrono::Utc::now().timestamp().max(0) as u32;
        save_rmdl_atomic(&self.rmdl_path, snap)?;
        self.dirty_since_durable = false;
        self.chunk_completed_since_flush = false;
        self.last_durable_flush = Instant::now();
        Ok(())
    }

    /// Performs a durable Data-Before-Metadata flush if there are dirty writes AND either:
    /// - `durable_flush_interval` (default 15s) has elapsed since the last durable flush, OR
    /// - a full 9.28 MiB eD2K chunk just completed.
    /// Returns `Ok(true)` if a durable flush occurred.
    pub fn maybe_flush_durable(&mut self, snap: &mut RmdlSnapshot) -> RmdfResult<bool> {
        if !self.dirty_since_durable {
            return Ok(false);
        }
        if self.chunk_completed_since_flush
            || self.last_durable_flush.elapsed() >= self.durable_flush_interval
        {
            self.flush_durable(snap)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Verifies a single 9.28 MiB chunk against its expected MD4 hash.
    /// Automatically marks the chunk `Verified` on match or `Missing` (corrupt) on mismatch.
    pub fn verify_chunk(&mut self, chunk_idx: usize, snap: &mut RmdlSnapshot) -> RmdfResult<bool> {
        self.flush_data_only()?;
        if chunk_idx >= snap.bitmap.chunk_count {
            return Ok(false);
        }
        let expected = if snap.bitmap.chunk_count == 1 {
            snap.ed2k_md4
        } else if let Some(&h) = snap.ed2k_part_hashes.get(chunk_idx) {
            h
        } else {
            return Ok(false);
        };

        let chunk_start = chunk_idx as u64 * snap.bitmap.chunk_size;
        let chunk_end = (chunk_start + snap.bitmap.chunk_size).min(snap.file_size);
        let chunk_len = (chunk_end - chunk_start) as usize;

        let mut hasher = Md4::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut pos = 0usize;
        while pos < chunk_len {
            let to_read = (chunk_len - pos).min(buf.len());
            platform::read_exact_or_zero_at(
                &self.file,
                chunk_start + pos as u64,
                &mut buf[..to_read],
            )?;
            hasher.update(&buf[..to_read]);
            pos += to_read;
        }
        let actual = hasher.finalize();

        if actual == expected {
            snap.bitmap.mark_chunk_verified(chunk_idx);
            Ok(true)
        } else {
            snap.bitmap.mark_chunk_corrupt(chunk_idx);
            Ok(false)
        }
    }

    /// Crash-tail recovery: scans non-verified chunks on `.rmpart` and rescues any chunk
    /// whose bytes were already flushed to disk before an abrupt power loss.
    pub fn rescue_completed_chunks(&mut self, snap: &mut RmdlSnapshot) -> RmdfResult<usize> {
        self.flush_data_only()?;
        let disk_len = self.file.metadata()?.len();
        let mut rescued = 0usize;

        for chunk_idx in 0..snap.bitmap.chunk_count {
            if snap.bitmap.chunk_state(chunk_idx) == RmdfChunkState::Verified {
                continue;
            }
            let chunk_start = chunk_idx as u64 * snap.bitmap.chunk_size;
            let chunk_end = (chunk_start + snap.bitmap.chunk_size).min(snap.file_size);
            if disk_len < chunk_end {
                continue;
            }
            let expected = if snap.bitmap.chunk_count == 1 {
                Some(snap.ed2k_md4)
            } else {
                snap.ed2k_part_hashes.get(chunk_idx).copied()
            };
            let Some(expected_md4) = expected else {
                continue;
            };

            let chunk_len = (chunk_end - chunk_start) as usize;
            let mut hasher = Md4::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut pos = 0usize;
            while pos < chunk_len {
                let to_read = (chunk_len - pos).min(buf.len());
                platform::read_exact_or_zero_at(
                    &self.file,
                    chunk_start + pos as u64,
                    &mut buf[..to_read],
                )?;
                hasher.update(&buf[..to_read]);
                pos += to_read;
            }
            if hasher.finalize() == expected_md4 {
                snap.bitmap.mark_chunk_verified(chunk_idx);
                rescued += 1;
            }
        }

        Ok(rescued)
    }

    /// Atomically finalizes a completed download into `incoming_dir`:
    /// - Same volume: zero-copy `rename(.rmpart -> <incoming_dir>/<file_name>)`
    /// - Cross volume: streams to `<incoming_dir>/.<file_name>.rmtmp` -> durable sync -> atomic rename -> cleans up `.rmpart` & `.rmdl`
    pub fn finalize(
        mut self,
        snap: &mut RmdlSnapshot,
        incoming_dir: &Path,
    ) -> RmdfResult<PathBuf> {
        self.flush_data_only()?;
        self.file.set_len(snap.file_size)?;
        platform::sync_file_durable(&self.file)?;

        fs::create_dir_all(incoming_dir)?;
        let safe_name = sanitize_file_name(&snap.file_name);
        let target_path = reserve_unique_target_path(incoming_dir, &safe_name)?;

        // Close handle before rename (required on Windows!)
        drop(self.file);

        let move_res: RmdfResult<()> = match fs::rename(&self.part_path, &target_path) {
            Ok(()) => {
                platform::sync_parent_dir(&target_path)?;
                Ok(())
            }
            Err(e) if platform::is_cross_device_error(&e) => {
                if let Ok(avail) = platform::available_disk_space_bytes(incoming_dir)
                    && avail < snap.file_size.saturating_add(16 * 1024 * 1024)
                {
                    Err(RmdfError::Io(io::Error::new(
                        io::ErrorKind::StorageFull,
                        format!(
                            "Insufficient free space on incoming volume ({} bytes free, need {})",
                            avail, snap.file_size
                        ),
                    )))
                } else {
                    copy_file_atomic(&self.part_path, &target_path)?;
                    let _ = fs::remove_file(&self.part_path);
                    Ok(())
                }
            }
            Err(e) => Err(RmdfError::Io(e)),
        };

        if let Err(e) = move_res {
            let _ = fs::remove_file(&target_path);
            return Err(e);
        }

        let _ = fs::remove_file(&self.rmdl_path);
        snap.status = DownloadStatus::Complete;
        Ok(target_path)
    }
}

fn copy_file_atomic(src: &Path, dest: &Path) -> io::Result<()> {
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    let tmp = dest.with_file_name(format!(".{file_name}.rmtmp"));

    let write_res: io::Result<()> = (|| {
        let mut reader = File::open(src)?;
        let mut writer = File::create(&tmp)?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        platform::sync_file_durable(&writer)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = platform::atomic_replace(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Atomically reserves a non-existing path in `dir`, appending `(1)`, `(2)`, ... before the
/// extension on collision so an existing completed file is never overwritten.
fn reserve_unique_target_path(dir: &Path, safe_name: &str) -> io::Result<PathBuf> {
    let (stem, ext) = split_stem_and_ext(safe_name);
    for idx in 0u32..10_000 {
        let candidate = if idx == 0 {
            dir.join(safe_name)
        } else if ext.is_empty() {
            dir.join(format!("{stem}({idx})"))
        } else {
            dir.join(format!("{stem}({idx}).{ext}"))
        };
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("Too many filename collisions for {safe_name}"),
    ))
}

fn split_stem_and_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => (&name[..dot], &name[dot + 1..]),
        _ => (name, ""),
    }
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Sanitizes an untrusted remote filename for macOS, Linux, and Windows filesystems.
pub(crate) fn sanitize_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_start().trim_end_matches([' ', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "rmule_download.bin".to_string();
    }

    let first_stem = trimmed.split('.').next().unwrap_or(trimmed);
    let mut safe = if is_windows_reserved_stem(first_stem) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    };

    if safe.len() > 255 {
        let (stem, ext) = split_stem_and_ext(&safe);
        let ext_bytes = if ext.is_empty() || ext.len() > 32 {
            0
        } else {
            ext.len() + 1
        };
        let max_stem = 255 - ext_bytes;
        let mut end = 0usize;
        for (i, ch) in stem.char_indices() {
            if i + ch.len_utf8() > max_stem {
                break;
            }
            end = i + ch.len_utf8();
        }
        let truncated_stem = stem[..end].trim_end_matches([' ', '.']);
        safe = if ext_bytes > 0 {
            format!("{truncated_stem}.{ext}")
        } else {
            truncated_stem.to_string()
        };
        if safe.is_empty() {
            return "rmule_download.bin".to_string();
        }
    }

    safe
}
