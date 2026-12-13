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

        let mut options = OpenOptions::new();
        options.read(true).write(true);
        let file = match options.open(&part_path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let file = options.create_new(true).open(&part_path)?;
                platform::sync_parent_dir(&part_path)?;
                file
            }
            Err(e) => return Err(e.into()),
        };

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

    pub(crate) fn migrate_legacy_part(
        temp_dir: &Path,
        met_path: &Path,
        snap: &mut RmdlSnapshot,
    ) -> RmdfResult<()> {
        if snap.status == DownloadStatus::Complete {
            return Ok(());
        }
        let name = met_path.file_name().and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".met.bak").or_else(|| name.strip_suffix(".met")))
            .filter(|name| name.ends_with(".part"))
            .ok_or_else(|| RmdfError::Corrupted("Invalid legacy part.met filename".to_owned()))?;
        let source = match File::open(met_path.with_file_name(name)) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                snap.bitmap.clip_to_file_len(0);
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        snap.bitmap.clip_to_file_len(source.metadata()?.len());
        if snap.bitmap.completed_bytes() == 0 {
            return Ok(());
        }
        fs::create_dir_all(temp_dir)?;
        let dest = temp_dir.join(snap.rmpart_file_name());
        let existing = match OpenOptions::new().read(true).write(true).open(&dest) {
            Ok(file) => Some(file),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        let mut random = [0u8; 8];
        platform::fill_os_random(&mut random)?;
        let staging = dest.with_extension(format!("rmpart.{:016x}.tmp", u64::from_le_bytes(random)));
        let creating_part = existing.is_none();
        let target = match existing {
            Some(file) => file,
            None => OpenOptions::new().write(true).create_new(true).open(&staging)?,
        };
        let result = (|| -> RmdfResult<()> {
            let mut comparison = vec![0u8; 256 * 1024];
            let mut cursor = 0;
            let mut buffer = vec![0u8; 256 * 1024];
            for gap in snap.bitmap.to_emule_gaps().into_iter().chain(std::iter::once(
                crate::rmule::model::GapRange { start: snap.file_size, end: snap.file_size },
            )) {
                while cursor < gap.start {
                    let len = (gap.start - cursor).min(buffer.len() as u64) as usize;
                    if platform::read_exact_or_zero_at(&source, cursor, &mut buffer[..len])? != len {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                    if creating_part {
                        platform::write_all_at(&target, cursor, &buffer[..len])?;
                    } else if platform::read_exact_or_zero_at(&target, cursor, &mut comparison[..len])? != len
                        || comparison[..len] != buffer[..len]
                    {
                        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "Existing native part differs from the legacy data").into());
                    }
                    cursor += len as u64;
                }
                cursor = gap.end;
            }
            platform::sync_file_durable(&target)?;
            drop(target);
            if creating_part {
                platform::atomic_replace(&staging, &dest)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&staging);
        }
        result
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
        if snap.bitmap.chunk_size > 0 {
            let first_chunk = (offset / snap.bitmap.chunk_size) as usize;
            let last_chunk = ((end - 1) / snap.bitmap.chunk_size) as usize;
            for c in first_chunk..=last_chunk {
                if snap.bitmap.chunk_state(c) == RmdfChunkState::Verified {
                    return Err(RmdfError::Corrupted(format!(
                        "Refusing to overwrite already-verified chunk {c}"
                    )));
                }
            }
        }

        // Merge with all overlapping or contiguous buffered slices so a shorter or overlapping
        // write at the same offset never drops previously buffered bytes.
        let mut overlapping_keys: Vec<u64> = Vec::new();
        if let Some((&prev_off, prev_buf)) = self.pending_writes.range(..offset).next_back()
            && prev_off.saturating_add(prev_buf.len() as u64) >= offset
        {
            overlapping_keys.push(prev_off);
        }
        for (&k, _) in self.pending_writes.range(offset..=end) {
            overlapping_keys.push(k);
        }

        if overlapping_keys.is_empty() {
            self.pending_writes.insert(offset, data.to_vec());
            self.pending_bytes += data.len();
        } else if overlapping_keys.len() == 1
            && overlapping_keys[0] < offset
            && overlapping_keys[0]
                .saturating_add(self.pending_writes[&overlapping_keys[0]].len() as u64)
                == offset
        {
            // Fast path: purely contiguous append to preceding buffer
            let prev_buf = self.pending_writes.get_mut(&overlapping_keys[0]).unwrap();
            prev_buf.extend_from_slice(data);
            self.pending_bytes += data.len();
        } else {
            let mut merged_start = offset;
            let mut merged_end = end;
            let mut removed: Vec<(u64, Vec<u8>)> = Vec::with_capacity(overlapping_keys.len());
            for k in overlapping_keys {
                if let Some(buf) = self.pending_writes.remove(&k) {
                    self.pending_bytes = self.pending_bytes.saturating_sub(buf.len());
                    merged_start = merged_start.min(k);
                    merged_end = merged_end.max(k.saturating_add(buf.len() as u64));
                    removed.push((k, buf));
                }
            }
            let merged_len = (merged_end - merged_start) as usize;
            let mut merged = vec![0u8; merged_len];
            for (k, buf) in removed {
                let dst = (k - merged_start) as usize;
                merged[dst..dst + buf.len()].copy_from_slice(&buf);
            }
            let new_dst = (offset - merged_start) as usize;
            merged[new_dst..new_dst + data.len()].copy_from_slice(data);
            self.pending_bytes += merged.len();
            self.pending_writes.insert(merged_start, merged);
        }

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
        while let Some((offset, buf)) = self.pending_writes.first_key_value() {
            platform::write_all_at(&self.file, *offset, buf)?;
            self.pending_bytes -= buf.len();
            self.pending_writes.pop_first();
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

        let mut buf = vec![0u8; 64 * 1024];
        let Some(matches) = chunk_matches(&self.file, snap, chunk_idx, &mut buf)? else {
            return Ok(false);
        };

        if matches {
            snap.bitmap.mark_chunk_verified(chunk_idx);
            Ok(true)
        } else {
            snap.bitmap.mark_chunk_corrupt(chunk_idx);
            Ok(false)
        }
    }

    /// Computes the eMule/aMule AICH SHA-1 Merkle root over 180 KiB (184,320-byte) blocks.
    pub fn compute_aich_root_sha1(&mut self, file_size: u64) -> RmdfResult<[u8; 20]> {
        self.flush_data_only()?;
        const AICH_BLOCK_SIZE: u64 = 184_320;
        if file_size == 0 {
            return Ok(sha1_digest(&[]));
        }
        let mut level: Vec<[u8; 20]> = Vec::new();
        let mut offset = 0u64;
        let mut buf = vec![0u8; AICH_BLOCK_SIZE as usize];
        while offset < file_size {
            let len = (file_size - offset).min(AICH_BLOCK_SIZE) as usize;
            platform::read_exact_or_zero_at(&self.file, offset, &mut buf[..len])?;
            level.push(sha1_digest(&buf[..len]));
            offset += len as u64;
        }
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                if i + 1 < level.len() {
                    let mut pair = [0u8; 40];
                    pair[0..20].copy_from_slice(&level[i]);
                    pair[20..40].copy_from_slice(&level[i + 1]);
                    next.push(sha1_digest(&pair));
                } else {
                    next.push(level[i]);
                }
                i += 2;
            }
            level = next;
        }
        Ok(level[0])
    }

    /// Verifies `snap.aich_hash` (Base32-encoded 20-byte SHA-1 AICH master root) if present.
    /// Returns `Ok(None)` when no AICH hash is set, `Ok(Some(true))` on match, `Ok(Some(false))` on mismatch.
    pub fn verify_aich_root(&mut self, snap: &RmdlSnapshot) -> RmdfResult<Option<bool>> {
        let Some(ref expected_b32) = snap.aich_hash else {
            return Ok(None);
        };
        let Some(expected) = decode_base32_20(expected_b32) else {
            return Ok(None);
        };
        let actual = self.compute_aich_root_sha1(snap.file_size)?;
        Ok(Some(actual == expected))
    }

    /// Crash-tail recovery: scans non-verified chunks on `.rmpart` and rescues any chunk
    /// whose bytes were already flushed to disk before an abrupt power loss.
    pub fn rescue_completed_chunks(&mut self, snap: &mut RmdlSnapshot) -> RmdfResult<usize> {
        self.flush_data_only()?;
        recover_progress(Some(&self.file), snap)
    }

    pub(crate) fn recover_snapshot(temp_dir: &Path, snap: &mut RmdlSnapshot) -> RmdfResult<()> {
        match File::open(temp_dir.join(snap.rmpart_file_name())) {
            Ok(file) => recover_progress(Some(&file), snap)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => recover_progress(None, snap)?,
            Err(e) => return Err(e.into()),
        };
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn replace_file_for_test(&mut self, file: File) {
        self.file = file;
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

fn recover_progress(file: Option<&File>, snap: &mut RmdlSnapshot) -> RmdfResult<usize> {
    let disk_len = match file {
        Some(file) => file.metadata()?.len(),
        None => 0,
    };
    snap.bitmap.clip_to_file_len(disk_len);
    let Some(file) = file else {
        return Ok(0);
    };
    if snap.bitmap.chunk_count > 1
        && !crate::rmule::ed2k::verify_ed2k_hashset(
            snap.file_size,
            &snap.ed2k_md4,
            &snap.ed2k_part_hashes,
        )
    {
        return Ok(0);
    }

    let mut rescued = 0;
    let mut buf = vec![0u8; 64 * 1024];
    for chunk in 0..snap.bitmap.chunk_count {
        let end = (chunk as u64 * snap.bitmap.chunk_size)
            .saturating_add(snap.bitmap.chunk_size)
            .min(snap.file_size);
        if end > disk_len {
            break;
        }
        let state = snap.bitmap.chunk_state(chunk);
        if state == RmdfChunkState::Verified {
            continue;
        }
        match chunk_matches(file, snap, chunk, &mut buf)? {
            Some(true) => {
                snap.bitmap.mark_chunk_verified(chunk);
                rescued += 1;
            }
            Some(false) if state == RmdfChunkState::Unverified => {
                snap.bitmap.mark_chunk_corrupt(chunk);
            }
            _ => {}
        }
    }
    Ok(rescued)
}

fn chunk_matches(
    file: &File,
    snap: &RmdlSnapshot,
    chunk: usize,
    buf: &mut [u8],
) -> RmdfResult<Option<bool>> {
    let start = chunk as u64 * snap.bitmap.chunk_size;
    let end = start.saturating_add(snap.bitmap.chunk_size).min(snap.file_size);
    let mut hasher = Md4::new();
    let mut offset = start;
    while offset < end {
        let len = (end - offset).min(buf.len() as u64) as usize;
        if platform::read_exact_or_zero_at(file, offset, &mut buf[..len])? != len {
            return Ok(Some(false));
        }
        hasher.update(&buf[..len]);
        offset += len as u64;
    }
    let actual = hasher.finalize();
    if snap.bitmap.chunk_count == 1 {
        if snap.file_size < snap.bitmap.chunk_size {
            return Ok(Some(actual == snap.ed2k_md4));
        }
        // An exact chunk-size file has a trailing empty part in the eD2K root.
        let mut root = Md4::new();
        root.update(&actual);
        root.update(&crate::rmule::ed2k::md4_digest(&[]));
        return Ok(Some(root.finalize() == snap.ed2k_md4));
    }
    Ok(snap.ed2k_part_hashes.get(chunk).map(|expected| actual == *expected))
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

/// Pure-Rust FIPS 180-4 SHA-1 digest (used for AICH 180 KiB Merkle tree verification).
pub fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Decodes a 32-character RFC 4648 Base32 AICH master hash into 20 bytes.
pub fn decode_base32_20(s: &str) -> Option<[u8; 20]> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=')
        .collect();
    if clean.len() != 32 {
        return None;
    }
    let mut out = [0u8; 20];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for b in clean.bytes() {
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => (b.to_ascii_uppercase() - b'A') as u32,
            b'2'..=b'7' => (b - b'2' + 26) as u32,
            _ => return None,
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if idx < 20 {
                out[idx] = ((acc >> bits) & 0xFF) as u8;
                idx += 1;
            }
        }
    }
    if idx == 20 { Some(out) } else { None }
}
