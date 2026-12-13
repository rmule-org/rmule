//! RMDF v1.2 (`.rmdl`) binary encoder, decoder, and crash-safe atomic persistence.
//!
//! `.rmdl` files are NEVER modified in place: every flush writes `<hash>.rmdl.tmp`,
//! durably syncs it (`F_FULLFSYNC` / `fdatasync` / `FlushFileBuffers`), and atomically
//! renames it over `<hash>.rmdl`.

use crate::rmule::model::{
    DownloadItem, DownloadStatus, ED2K_CHUNK_SIZE, Priority, encode_hex_upper,
};
use crate::rmule::storage::bitmap::{ByteSpan, ED2K_BLOCK_SIZE, RmdfChunkState, TransferBitmap};
use crate::rmule::storage::crc32c::crc32c;
use crate::rmule::storage::platform;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

static RMDL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub const RMDL_MAGIC: &[u8; 8] = b"RMDL\x01\x02\r\n";
pub const RMDL_VERSION: u16 = 0x0102;
pub const HEADER_SIZE: usize = 64;
pub const SECTION_ENTRY_SIZE: usize = 24;

// Header flags
pub const FLAG_PREALLOC: u16 = 1 << 0;
pub const FLAG_HAS_AICH: u16 = 1 << 1;
pub const FLAG_HAS_BLAKE3: u16 = 1 << 2;
pub const FLAG_FROM_EMULE: u16 = 1 << 3;

// Section types
pub const SEC_STATIC_META: u16 = 0x0001;
pub const SEC_HASH_TABLE: u16 = 0x0002;
pub const SEC_PROGRESS_BITMAP: u16 = 0x0003;
pub const SEC_RESIDUAL_SPANS: u16 = 0x0004;
pub const SEC_PEER_CACHE: u16 = 0x0005;

// Section flags
pub const SEC_FLAG_REQUIRED: u16 = 1 << 0;

#[derive(Debug, Error)]
pub enum RmdfError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid .rmdl magic bytes")]
    InvalidMagic,
    #[error("Unsupported RMDF version: 0x{0:04X}")]
    UnsupportedVersion(u16),
    #[error("CRC32C mismatch in {0} (expected 0x{1:08X}, got 0x{2:08X})")]
    ChecksumMismatch(&'static str, u32, u32),
    #[error("Unknown required section type: 0x{0:04X}")]
    UnknownRequiredSection(u16),
    #[error("Corrupted .rmdl structure: {0}")]
    Corrupted(String),
}

pub type RmdfResult<T> = Result<T, RmdfError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedPeer {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub flags: u16,
    pub last_seen: u32,
}

/// Complete in-memory representation of a single RMDF v1.2 `.rmdl` task snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RmdlSnapshot {
    pub flags: u16,
    pub status: DownloadStatus,
    pub priority: Priority,
    pub category: u16,
    pub file_size: u64,
    pub ed2k_md4: [u8; 16],
    pub created_at: u32,
    pub updated_at: u32,
    pub last_seen_complete: u32,
    pub transferred_bytes: u64,
    pub file_name: String,
    pub target_dir: String,
    pub file_type: String,
    pub part_file_alias: Option<String>,
    pub aich_hash: Option<String>,
    pub blake3_root: Option<[u8; 32]>,
    pub ed2k_part_hashes: Vec<[u8; 16]>,
    pub blake3_chunk_hashes: Vec<[u8; 32]>,
    pub bitmap: TransferBitmap,
    pub cached_peers: Vec<CachedPeer>,
    pub raw_tags: Vec<(String, String)>,
}

impl RmdlSnapshot {
    /// Canonical collision-free `.rmdl` filename derived from the eD2K MD4 hash.
    pub fn rmdl_file_name(&self) -> String {
        format!("{}.rmdl", encode_hex_upper(&self.ed2k_md4))
    }

    /// Canonical collision-free `.rmpart` filename derived from the eD2K MD4 hash.
    pub(crate) fn needs_ed2k_hashset(&self) -> bool {
        self.bitmap.chunk_count > 1 && self.ed2k_part_hashes.is_empty()
    }

    pub(crate) fn ready_for_verification(&self) -> bool {
        self.bitmap.completed_bytes() >= self.file_size && !self.needs_ed2k_hashset()
    }

    pub fn rmpart_file_name(&self) -> String {
        format!("{}.rmpart", encode_hex_upper(&self.ed2k_md4))
    }

    /// Converts an in-memory `DownloadItem` (e.g. imported from aMule/eMule `.part.met`) into RMDF v1.2.
    pub fn from_download_item(item: &DownloadItem, from_emule: bool) -> Self {
        let mut flags = 0u16;
        if item.aich_hash.is_some() {
            flags |= FLAG_HAS_AICH;
        }
        if from_emule {
            flags |= FLAG_FROM_EMULE;
        }
        let bitmap = item
            .bitmap
            .clone()
            .unwrap_or_else(|| TransferBitmap::from_emule_gaps(item.file_size, &item.gaps));
        let now = chrono::Utc::now().timestamp().max(0) as u32;
        Self {
            flags,
            status: item.status.clone(),
            priority: item.priority,
            category: item.category.min(u16::MAX as u32) as u16,
            file_size: item.file_size,
            ed2k_md4: item.file_hash,
            created_at: if item.added_timestamp > 0 {
                item.added_timestamp
            } else {
                now
            },
            updated_at: now,
            last_seen_complete: item.last_seen_complete.unwrap_or(0),
            transferred_bytes: item.transferred,
            file_name: item.file_name.clone(),
            target_dir: String::new(),
            file_type: item.file_type.clone(),
            part_file_alias: item.part_file_name.clone(),
            aich_hash: item.aich_hash.clone(),
            blake3_root: None,
            ed2k_part_hashes: item.part_hashes.clone(),
            blake3_chunk_hashes: Vec::new(),
            bitmap,
            cached_peers: Vec::new(),
            raw_tags: item.raw_tags.clone(),
        }
    }

    /// Converts this RMDF v1.2 snapshot into a UI-ready `DownloadItem`.
    pub fn to_download_item(&self, id: u64, rmdl_path: Option<PathBuf>) -> DownloadItem {
        let gaps = self.bitmap.to_emule_gaps();
        let completed_bytes = self.bitmap.completed_bytes();
        DownloadItem {
            id,
            file_name: self.file_name.clone(),
            part_file_name: Some(self.rmpart_file_name()),
            source_met_path: rmdl_path,
            file_hash: self.ed2k_md4,
            part_hashes: self.ed2k_part_hashes.clone(),
            aich_hash: self.aich_hash.clone(),
            file_size: self.file_size,
            transferred: self.transferred_bytes,
            completed_bytes,
            gaps,
            status: self.status.clone(),
            priority: self.priority,
            category: u32::from(self.category),
            file_type: self.file_type.clone(),
            speed_bps: 0,
            sources_total: self.cached_peers.len() as u32,
            sources_active: 0,
            active_peers: Vec::new(),
            last_seen_complete: if self.last_seen_complete > 0 {
                Some(self.last_seen_complete)
            } else {
                None
            },
            added_timestamp: self.created_at,
            raw_tags: self.raw_tags.clone(),
            bitmap: Some(self.bitmap.clone()),
            is_native_rmdl: true,
        }
    }
}

/// Encodes an `RmdlSnapshot` into the RMDF v1.2 binary format with per-section and footer CRC32C.
pub fn encode_rmdl(snap: &RmdlSnapshot) -> RmdfResult<Vec<u8>> {
    let static_meta_bytes = encode_static_meta(snap)?;
    let hash_table_bytes = encode_hash_table(snap)?;
    let bitmap_bytes = encode_progress_bitmap(&snap.bitmap)?;

    let mut sections: Vec<(u16, u16, u32, Vec<u8>)> = vec![
        (SEC_STATIC_META, SEC_FLAG_REQUIRED, 0, static_meta_bytes),
        (
            SEC_HASH_TABLE,
            SEC_FLAG_REQUIRED,
            snap.ed2k_part_hashes.len() as u32,
            hash_table_bytes,
        ),
        (
            SEC_PROGRESS_BITMAP,
            SEC_FLAG_REQUIRED,
            snap.bitmap.block_count as u32,
            bitmap_bytes,
        ),
    ];

    if !snap.bitmap.residual_spans.is_empty() {
        let span_bytes = encode_residual_spans(&snap.bitmap.residual_spans)?;
        sections.push((
            SEC_RESIDUAL_SPANS,
            0,
            snap.bitmap.residual_spans.len() as u32,
            span_bytes,
        ));
    }

    if !snap.cached_peers.is_empty() {
        let peer_bytes = encode_peer_cache(&snap.cached_peers)?;
        sections.push((
            SEC_PEER_CACHE,
            0,
            snap.cached_peers.len() as u32,
            peer_bytes,
        ));
    }

    let dir_size = sections.len() * SECTION_ENTRY_SIZE;
    let payload_start = HEADER_SIZE + dir_size;
    let total_payload: usize = sections.iter().map(|s| s.3.len()).sum();

    let mut out = Vec::with_capacity(payload_start + total_payload + 4);

    // 1. Fixed File Header (64 bytes)
    let mut header = [0u8; HEADER_SIZE];
    header[0x00..0x08].copy_from_slice(RMDL_MAGIC);
    header[0x08..0x0A].copy_from_slice(&RMDL_VERSION.to_le_bytes());
    let mut flags = snap.flags;
    if snap.aich_hash.is_some() {
        flags |= FLAG_HAS_AICH;
    }
    if snap.blake3_root.is_some() || !snap.blake3_chunk_hashes.is_empty() {
        flags |= FLAG_HAS_BLAKE3;
    }
    header[0x0A..0x0C].copy_from_slice(&flags.to_le_bytes());
    header[0x0C..0x10].copy_from_slice(&(snap.bitmap.chunk_size as u32).to_le_bytes());
    header[0x10..0x14].copy_from_slice(&(snap.bitmap.block_size as u32).to_le_bytes());
    header[0x14] = status_to_u8(&snap.status);
    header[0x15] = priority_to_u8(snap.priority);
    header[0x16..0x18].copy_from_slice(&snap.category.to_le_bytes());
    header[0x18..0x20].copy_from_slice(&snap.file_size.to_le_bytes());
    header[0x20..0x30].copy_from_slice(&snap.ed2k_md4);
    header[0x30..0x38].copy_from_slice(&snap.bitmap.completed_bytes().to_le_bytes());
    header[0x38..0x3C].copy_from_slice(&(sections.len() as u32).to_le_bytes());
    let header_crc = crc32c(&header[0x00..0x3C]);
    header[0x3C..0x40].copy_from_slice(&header_crc.to_le_bytes());
    out.extend_from_slice(&header);

    // 2. Section Directory
    let mut cur_offset = payload_start as u64;
    for (sec_type, sec_flags, aux, bytes) in &sections {
        out.write_all(&sec_type.to_le_bytes())?;
        out.write_all(&sec_flags.to_le_bytes())?;
        out.write_all(&aux.to_le_bytes())?;
        out.write_all(&cur_offset.to_le_bytes())?;
        out.write_all(&(bytes.len() as u32).to_le_bytes())?;
        out.write_all(&crc32c(bytes).to_le_bytes())?;
        cur_offset += bytes.len() as u64;
    }

    // 3. Section payloads
    for (_, _, _, bytes) in sections {
        out.extend_from_slice(&bytes);
    }

    // 4. Whole-file footer CRC32C
    let footer_crc = crc32c(&out);
    out.write_all(&footer_crc.to_le_bytes())?;

    Ok(out)
}

/// Decodes and validates an RMDF v1.2 `.rmdl` byte buffer.
pub fn decode_rmdl(data: &[u8]) -> RmdfResult<RmdlSnapshot> {
    if data.len() < HEADER_SIZE + 4 {
        return Err(RmdfError::Corrupted("File shorter than header + footer".into()));
    }

    // Verify whole-file footer CRC32C first
    let body_len = data.len() - 4;
    let expected_footer = u32::from_le_bytes(data[body_len..].try_into().unwrap());
    let actual_footer = crc32c(&data[..body_len]);
    if expected_footer != actual_footer {
        return Err(RmdfError::ChecksumMismatch(
            "footer",
            expected_footer,
            actual_footer,
        ));
    }

    // Parse and verify 64-byte header
    let header = &data[..HEADER_SIZE];
    if &header[0x00..0x08] != RMDL_MAGIC {
        return Err(RmdfError::InvalidMagic);
    }
    let version = u16::from_le_bytes(header[0x08..0x0A].try_into().unwrap());
    if version != RMDL_VERSION {
        return Err(RmdfError::UnsupportedVersion(version));
    }
    let expected_hcrc = u32::from_le_bytes(header[0x3C..0x40].try_into().unwrap());
    let actual_hcrc = crc32c(&header[0x00..0x3C]);
    if expected_hcrc != actual_hcrc {
        return Err(RmdfError::ChecksumMismatch(
            "header",
            expected_hcrc,
            actual_hcrc,
        ));
    }

    let flags = u16::from_le_bytes(header[0x0A..0x0C].try_into().unwrap());
    let chunk_size = u32::from_le_bytes(header[0x0C..0x10].try_into().unwrap()) as u64;
    let block_size = u32::from_le_bytes(header[0x10..0x14].try_into().unwrap()) as u64;
    let status = u8_to_status(header[0x14]);
    let priority = u8_to_priority(header[0x15]);
    let category = u16::from_le_bytes(header[0x16..0x18].try_into().unwrap());
    let file_size = u64::from_le_bytes(header[0x18..0x20].try_into().unwrap());
    let mut ed2k_md4 = [0u8; 16];
    ed2k_md4.copy_from_slice(&header[0x20..0x30]);
    let section_count = u32::from_le_bytes(header[0x38..0x3C].try_into().unwrap()) as usize;

    if section_count > (body_len - HEADER_SIZE) / SECTION_ENTRY_SIZE {
        return Err(RmdfError::Corrupted("Section directory exceeds file bounds".into()));
    }
    let dir_end = HEADER_SIZE + section_count * SECTION_ENTRY_SIZE;

    const MAX_RMDL_FILE_SIZE: u64 = 16 * 1024 * 1024 * 1024 * 1024; // 16 TiB
    const MIN_CHUNK_SIZE: u64 = 64 * 1024;
    const MIN_BLOCK_SIZE: u64 = 16 * 1024;
    const MAX_CHUNK_COUNT: u64 = 2_000_000;
    const MAX_BLOCK_COUNT: u64 = 100_000_000;

    let eff_chunk_size = if chunk_size > 0 { chunk_size } else { ED2K_CHUNK_SIZE };
    let eff_block_size = if block_size > 0 { block_size } else { ED2K_BLOCK_SIZE };
    if file_size > MAX_RMDL_FILE_SIZE
        || eff_chunk_size < MIN_CHUNK_SIZE
        || eff_block_size < MIN_BLOCK_SIZE
        || file_size.div_ceil(eff_chunk_size) > MAX_CHUNK_COUNT
        || file_size.div_ceil(eff_block_size) > MAX_BLOCK_COUNT
    {
        return Err(RmdfError::Corrupted(format!(
            "Invalid RMDF geometry: file_size={file_size}, chunk_size={eff_chunk_size}, block_size={eff_block_size}"
        )));
    }

    let mut snap = RmdlSnapshot {
        flags,
        status,
        priority,
        category,
        file_size,
        ed2k_md4,
        created_at: 0,
        updated_at: 0,
        last_seen_complete: 0,
        transferred_bytes: 0,
        file_name: String::new(),
        target_dir: String::new(),
        file_type: String::new(),
        part_file_alias: None,
        aich_hash: None,
        blake3_root: None,
        ed2k_part_hashes: Vec::new(),
        blake3_chunk_hashes: Vec::new(),
        bitmap: TransferBitmap::with_geometry(file_size, eff_chunk_size, eff_block_size),
        cached_peers: Vec::new(),
        raw_tags: Vec::new(),
    };

    let mut seen_static = false;
    let mut seen_bitmap = false;

    for i in 0..section_count {
        let off = HEADER_SIZE + i * SECTION_ENTRY_SIZE;
        let entry = &data[off..off + SECTION_ENTRY_SIZE];
        let sec_type = u16::from_le_bytes(entry[0x00..0x02].try_into().unwrap());
        let sec_flags = u16::from_le_bytes(entry[0x02..0x04].try_into().unwrap());
        let sec_offset = u64::from_le_bytes(entry[0x08..0x10].try_into().unwrap());
        let sec_len = u32::from_le_bytes(entry[0x10..0x14].try_into().unwrap()) as usize;
        let sec_crc = u32::from_le_bytes(entry[0x14..0x18].try_into().unwrap());

        let sec_bytes = usize::try_from(sec_offset)
            .ok()
            .filter(|&start| start >= dir_end)
            .and_then(|start| data[..body_len].get(start..)?.get(..sec_len))
            .ok_or_else(|| RmdfError::Corrupted(format!("Section 0x{sec_type:04X} out of bounds")))?;
        let actual_scrc = crc32c(sec_bytes);
        if actual_scrc != sec_crc {
            return Err(RmdfError::ChecksumMismatch(
                "section",
                sec_crc,
                actual_scrc,
            ));
        }

        match sec_type {
            SEC_STATIC_META => {
                decode_static_meta(sec_bytes, &mut snap)?;
                seen_static = true;
            }
            SEC_HASH_TABLE => {
                decode_hash_table(sec_bytes, &mut snap)?;
            }
            SEC_PROGRESS_BITMAP => {
                decode_progress_bitmap(sec_bytes, &mut snap.bitmap)?;
                seen_bitmap = true;
            }
            SEC_RESIDUAL_SPANS => {
                snap.bitmap.residual_spans = decode_residual_spans(sec_bytes)?;
            }
            SEC_PEER_CACHE => {
                snap.cached_peers = decode_peer_cache(sec_bytes)?;
            }
            unknown => {
                if sec_flags & SEC_FLAG_REQUIRED != 0 {
                    return Err(RmdfError::UnknownRequiredSection(unknown));
                }
                // Forward-compatible: safely ignore unknown OPTIONAL sections
            }
        }
    }

    if !seen_static || !seen_bitmap {
        return Err(RmdfError::Corrupted(
            "Missing required StaticMeta or ProgressBitmap section".into(),
        ));
    }

    Ok(snap)
}

/// Crash-safe atomic save of `<path>`: writes `<path>.tmp`, durably syncs it,
/// and atomically renames it into place (zero in-place overwrites!).
pub fn save_rmdl_atomic(path: &Path, snap: &RmdlSnapshot) -> RmdfResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let bytes = encode_rmdl(snap)?;
    let seq = RMDL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = PathBuf::from(format!(
        "{}.{}.{}.tmp",
        path.display(),
        std::process::id(),
        seq
    ));
    {
        let mut file = File::create(&tmp_path)?;
        file.write_all(&bytes)?;
        platform::sync_file_durable(&file)?;
    }
    if let Err(e) = platform::atomic_replace(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(RmdfError::Io(e));
    }
    Ok(())
}

/// Loads and validates a single `.rmdl` file from disk.
pub fn load_rmdl(path: &Path) -> RmdfResult<RmdlSnapshot> {
    let bytes = fs::read(path)?;
    decode_rmdl(&bytes)
}

/// Scans `dir` for all `*.rmdl` snapshots, automatically cleaning up any stale `*.rmdl.tmp`
/// left behind by an interrupted power loss.
pub fn load_rmdl_directory(dir: &Path) -> (Vec<(PathBuf, RmdlSnapshot)>, Vec<String>) {
    let mut loaded = Vec::new();
    let mut warnings = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return (loaded, warnings);
    };

    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".rmdl.tmp")
            || (name.contains(".rmdl.") && name.ends_with(".tmp"))
        {
            let _ = fs::remove_file(&path);
            continue;
        }
        if name.ends_with(".rmdl") {
            match load_rmdl(&path) {
                Ok(snap) => loaded.push((path, snap)),
                Err(e) => warnings.push(format!("Failed to load {name}: {e}")),
            }
        }
    }

    (loaded, warnings)
}

// --- Section encoders & decoders ---

fn encode_static_meta(snap: &RmdlSnapshot) -> RmdfResult<Vec<u8>> {
    let mut out = Vec::new();
    out.write_all(&snap.created_at.to_le_bytes())?;
    out.write_all(&snap.updated_at.to_le_bytes())?;
    out.write_all(&snap.last_seen_complete.to_le_bytes())?;
    out.write_all(&snap.transferred_bytes.to_le_bytes())?;
    out.write_all(&snap.bitmap.verified_bytes().to_le_bytes())?;
    write_str_u16(&mut out, &snap.file_name)?;
    write_str_u16(&mut out, &snap.target_dir)?;
    write_str_u16(&mut out, &snap.file_type)?;
    write_str_u16(&mut out, snap.part_file_alias.as_deref().unwrap_or(""))?;
    write_str_u16(&mut out, snap.aich_hash.as_deref().unwrap_or(""))?;
    match snap.blake3_root {
        Some(root) => {
            out.write_all(&[1u8])?;
            out.write_all(&root)?;
        }
        None => out.write_all(&[0u8])?,
    }
    out.write_all(&(snap.raw_tags.len().min(u16::MAX as usize) as u16).to_le_bytes())?;
    for (k, v) in snap.raw_tags.iter().take(u16::MAX as usize) {
        write_str_u16(&mut out, k)?;
        write_str_u16(&mut out, v)?;
    }
    Ok(out)
}

fn decode_static_meta(bytes: &[u8], snap: &mut RmdlSnapshot) -> RmdfResult<()> {
    let mut cur = Cursor::new(bytes);
    snap.created_at = read_u32(&mut cur)?;
    snap.updated_at = read_u32(&mut cur)?;
    snap.last_seen_complete = read_u32(&mut cur)?;
    snap.transferred_bytes = read_u64(&mut cur)?;
    let _verified_bytes = read_u64(&mut cur)?;
    snap.file_name = read_str_u16(&mut cur)?;
    snap.target_dir = read_str_u16(&mut cur)?;
    snap.file_type = read_str_u16(&mut cur)?;
    let alias = read_str_u16(&mut cur)?;
    snap.part_file_alias = if alias.is_empty() { None } else { Some(alias) };
    let aich = read_str_u16(&mut cur)?;
    snap.aich_hash = if aich.is_empty() { None } else { Some(aich) };
    let has_b3 = read_u8(&mut cur)?;
    if has_b3 != 0 {
        let mut root = [0u8; 32];
        cur.read_exact(&mut root)?;
        snap.blake3_root = Some(root);
    }
    let tag_count = read_u16(&mut cur)? as usize;
    snap.raw_tags = Vec::with_capacity(tag_count.min(256));
    for _ in 0..tag_count {
        let k = read_str_u16(&mut cur)?;
        let v = read_str_u16(&mut cur)?;
        snap.raw_tags.push((k, v));
    }
    Ok(())
}

fn encode_hash_table(snap: &RmdlSnapshot) -> RmdfResult<Vec<u8>> {
    let mut out = Vec::with_capacity(8 + snap.ed2k_part_hashes.len() * 16 + snap.blake3_chunk_hashes.len() * 32);
    out.write_all(&(snap.ed2k_part_hashes.len() as u32).to_le_bytes())?;
    for h in &snap.ed2k_part_hashes {
        out.write_all(h)?;
    }
    out.write_all(&(snap.blake3_chunk_hashes.len() as u32).to_le_bytes())?;
    for h in &snap.blake3_chunk_hashes {
        out.write_all(h)?;
    }
    Ok(out)
}

fn decode_hash_table(bytes: &[u8], snap: &mut RmdlSnapshot) -> RmdfResult<()> {
    let mut cur = Cursor::new(bytes);
    let md4_count = read_u32(&mut cur)? as usize;
    snap.ed2k_part_hashes = Vec::with_capacity(md4_count.min(65_536));
    for _ in 0..md4_count {
        let mut h = [0u8; 16];
        cur.read_exact(&mut h)?;
        snap.ed2k_part_hashes.push(h);
    }
    let b3_count = read_u32(&mut cur)? as usize;
    snap.blake3_chunk_hashes = Vec::with_capacity(b3_count.min(65_536));
    for _ in 0..b3_count {
        let mut h = [0u8; 32];
        cur.read_exact(&mut h)?;
        snap.blake3_chunk_hashes.push(h);
    }
    Ok(())
}

fn encode_progress_bitmap(bm: &TransferBitmap) -> RmdfResult<Vec<u8>> {
    let mut out = Vec::with_capacity(8 + bm.chunk_bits.len() + bm.block_bits.len());
    out.write_all(&(bm.chunk_count as u32).to_le_bytes())?;
    out.write_all(&bm.chunk_bits)?;
    out.write_all(&(bm.block_count as u32).to_le_bytes())?;
    out.write_all(&bm.block_bits)?;
    Ok(out)
}

fn decode_progress_bitmap(bytes: &[u8], bm: &mut TransferBitmap) -> RmdfResult<()> {
    let mut cur = Cursor::new(bytes);
    let chunk_count = read_u32(&mut cur)? as usize;
    if chunk_count != bm.chunk_count {
        return Err(RmdfError::Corrupted("chunk_count differs from RMDF geometry".into()));
    }
    let chunk_bytes = chunk_count
        .checked_mul(2)
        .map(|b| b.div_ceil(8))
        .ok_or_else(|| RmdfError::Corrupted("chunk_count overflow".into()))?;
    let rem_after_chunk = bytes.len().saturating_sub(cur.position() as usize);
    if chunk_bytes > rem_after_chunk {
        return Err(RmdfError::Corrupted(format!(
            "chunk_bits length {chunk_bytes} exceeds section size {rem_after_chunk}"
        )));
    }
    let mut chunk_bits = vec![0u8; chunk_bytes];
    cur.read_exact(&mut chunk_bits)?;

    let block_count = read_u32(&mut cur)? as usize;
    if block_count != bm.block_count {
        return Err(RmdfError::Corrupted("block_count differs from RMDF geometry".into()));
    }
    let block_bytes = block_count.div_ceil(8);
    let rem_after_block = bytes.len().saturating_sub(cur.position() as usize);
    if block_bytes > rem_after_block {
        return Err(RmdfError::Corrupted(format!(
            "block_bits length {block_bytes} exceeds section size {rem_after_block}"
        )));
    }
    let mut block_bits = vec![0u8; block_bytes];
    cur.read_exact(&mut block_bits)?;

    bm.chunk_count = chunk_count;
    bm.chunk_bits = chunk_bits;
    bm.block_count = block_count;
    bm.block_bits = block_bits;
    Ok(())
}

fn encode_residual_spans(spans: &[ByteSpan]) -> RmdfResult<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + spans.len() * 16);
    out.write_all(&(spans.len() as u32).to_le_bytes())?;
    for sp in spans {
        out.write_all(&sp.start.to_le_bytes())?;
        out.write_all(&sp.len.to_le_bytes())?;
    }
    Ok(out)
}

fn decode_residual_spans(bytes: &[u8]) -> RmdfResult<Vec<ByteSpan>> {
    let mut cur = Cursor::new(bytes);
    let count = read_u32(&mut cur)? as usize;
    let mut spans = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let start = read_u64(&mut cur)?;
        let len = read_u64(&mut cur)?;
        spans.push(ByteSpan { start, len });
    }
    Ok(spans)
}

fn encode_peer_cache(peers: &[CachedPeer]) -> RmdfResult<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + peers.len() * 12);
    let count = peers.len().min(u16::MAX as usize);
    out.write_all(&(count as u16).to_le_bytes())?;
    for p in peers.iter().take(count) {
        out.write_all(&p.ip.octets())?;
        out.write_all(&p.port.to_le_bytes())?;
        out.write_all(&p.flags.to_le_bytes())?;
        out.write_all(&p.last_seen.to_le_bytes())?;
    }
    Ok(out)
}

fn decode_peer_cache(bytes: &[u8]) -> RmdfResult<Vec<CachedPeer>> {
    let mut cur = Cursor::new(bytes);
    let count = read_u16(&mut cur)? as usize;
    let mut peers = Vec::with_capacity(count.min(512));
    for _ in 0..count {
        let mut octets = [0u8; 4];
        cur.read_exact(&mut octets)?;
        let port = read_u16(&mut cur)?;
        let flags = read_u16(&mut cur)?;
        let last_seen = read_u32(&mut cur)?;
        peers.push(CachedPeer {
            ip: Ipv4Addr::from(octets),
            port,
            flags,
            last_seen,
        });
    }
    Ok(peers)
}

fn write_str_u16<W: Write>(w: &mut W, s: &str) -> RmdfResult<()> {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    w.write_all(&(len as u16).to_le_bytes())?;
    w.write_all(&bytes[..len])?;
    Ok(())
}

fn read_str_u16(cur: &mut Cursor<&[u8]>) -> RmdfResult<String> {
    let len = read_u16(cur)? as usize;
    let mut buf = vec![0u8; len];
    cur.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn read_u8(cur: &mut Cursor<&[u8]>) -> RmdfResult<u8> {
    let mut b = [0u8; 1];
    cur.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u16(cur: &mut Cursor<&[u8]>) -> RmdfResult<u16> {
    let mut b = [0u8; 2];
    cur.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32(cur: &mut Cursor<&[u8]>) -> RmdfResult<u32> {
    let mut b = [0u8; 4];
    cur.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(cur: &mut Cursor<&[u8]>) -> RmdfResult<u64> {
    let mut b = [0u8; 8];
    cur.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn status_to_u8(s: &DownloadStatus) -> u8 {
    match s {
        DownloadStatus::Waiting => 0,
        DownloadStatus::Downloading => 1,
        DownloadStatus::Paused => 2,
        DownloadStatus::Stopped => 3,
        DownloadStatus::Completing => 5,
        DownloadStatus::Complete => 6,
        DownloadStatus::Error(_) => 7,
    }
}

fn u8_to_status(v: u8) -> DownloadStatus {
    match v {
        0 => DownloadStatus::Waiting,
        1 => DownloadStatus::Downloading,
        2 => DownloadStatus::Paused,
        3 => DownloadStatus::Stopped,
        5 => DownloadStatus::Completing,
        6 => DownloadStatus::Complete,
        7 => DownloadStatus::Error("Stored error".to_string()),
        _ => DownloadStatus::Waiting,
    }
}

fn priority_to_u8(p: Priority) -> u8 {
    match p {
        Priority::Auto => 0,
        Priority::Low => 1,
        Priority::Normal => 2,
        Priority::High => 3,
        Priority::Release => 4,
    }
}

fn u8_to_priority(v: u8) -> Priority {
    match v {
        0 => Priority::Auto,
        1 => Priority::Low,
        2 => Priority::Normal,
        3 => Priority::High,
        4 => Priority::Release,
        _ => Priority::Auto,
    }
}

/// Helper to inspect chunk states without duplicating bitmap math.
pub fn chunk_states_summary(bm: &TransferBitmap) -> (usize, usize, usize, usize) {
    let mut verified = 0;
    let mut unverified = 0;
    let mut partial = 0;
    let mut missing = 0;
    for c in 0..bm.chunk_count {
        match bm.chunk_state(c) {
            RmdfChunkState::Verified => verified += 1,
            RmdfChunkState::Unverified => unverified += 1,
            RmdfChunkState::Partial => partial += 1,
            RmdfChunkState::Missing => missing += 1,
        }
    }
    (verified, unverified, partial, missing)
}
