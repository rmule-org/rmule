//! Hierarchical two-level bitmap (9.28 MiB Chunk 2-bit + 180 KiB Block 1-bit)
//! plus lossless `ResidualSpans` for non-aligned aMule/eMule `.part.met` gap interoperability.

use crate::rmule::model::{ED2K_CHUNK_SIZE, GapRange};
use serde::{Deserialize, Serialize};

/// Standard eD2K protocol block size: 180 KiB = 184,320 bytes.
/// Each 9.28 MiB eD2K chunk contains exactly 53 blocks (52 × 184,320 + 1 × 143,360 = 9,728,000).
pub const ED2K_BLOCK_SIZE: u64 = 184_320;
pub const BLOCKS_PER_CHUNK: usize = 53;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RmdfChunkState {
    Missing = 0,
    Partial = 1,
    Unverified = 2,
    Verified = 3,
}

impl RmdfChunkState {
    pub fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Missing,
            1 => Self::Partial,
            2 => Self::Unverified,
            _ => Self::Verified,
        }
    }
}

/// A downloaded byte interval `[start, start + len)` that does not cover a full 180 KiB block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteSpan {
    pub start: u64,
    pub len: u64,
}

impl ByteSpan {
    pub fn end(self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// Compact two-level transfer progress representation for RMDF v1.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferBitmap {
    pub file_size: u64,
    pub chunk_size: u64,
    pub block_size: u64,
    pub chunk_count: usize,
    pub block_count: usize,
    /// 2 bits per chunk (`ceil(chunk_count * 2 / 8)` bytes).
    pub chunk_bits: Vec<u8>,
    /// 1 bit per 180 KiB block (`ceil(block_count / 8)` bytes).
    pub block_bits: Vec<u8>,
    /// Sorted, non-overlapping sub-block downloaded spans (empty during aligned rMule downloads;
    /// used for 100% byte-lossless import of arbitrary aMule/eMule `.part.met` gap offsets).
    pub residual_spans: Vec<ByteSpan>,
}

impl TransferBitmap {
    /// Creates an empty (all-missing) bitmap for `file_size`.
    pub fn new(file_size: u64) -> Self {
        Self::with_geometry(file_size, ED2K_CHUNK_SIZE, ED2K_BLOCK_SIZE)
    }

    pub fn with_geometry(file_size: u64, chunk_size: u64, block_size: u64) -> Self {
        let chunk_size = chunk_size.max(1);
        let block_size = block_size.max(1);
        let chunk_count = if file_size == 0 {
            0
        } else {
            file_size.div_ceil(chunk_size) as usize
        };
        let block_count = Self::compute_total_blocks(file_size, chunk_size, block_size);
        Self {
            file_size,
            chunk_size,
            block_size,
            chunk_count,
            block_count,
            chunk_bits: vec![0u8; (chunk_count * 2).div_ceil(8)],
            block_bits: vec![0u8; block_count.div_ceil(8)],
            residual_spans: Vec::new(),
        }
    }

    /// Blocks are indexed chunk-by-chunk (up to `blocks_per_chunk` per full chunk, truncated on last chunk).
    pub fn blocks_per_chunk(&self) -> usize {
        self.chunk_size.div_ceil(self.block_size) as usize
    }

    fn compute_total_blocks(file_size: u64, chunk_size: u64, block_size: u64) -> usize {
        if file_size == 0 {
            return 0;
        }
        let bpc = chunk_size.div_ceil(block_size) as usize;
        let full_chunks = (file_size / chunk_size) as usize;
        let rem = file_size % chunk_size;
        let tail_blocks = if rem == 0 {
            0
        } else {
            rem.div_ceil(block_size) as usize
        };
        full_chunks * bpc + tail_blocks
    }

    /// Returns the `[start, end)` byte range of block `block_idx`.
    pub fn block_byte_range(&self, block_idx: usize) -> Option<(u64, u64)> {
        if block_idx >= self.block_count {
            return None;
        }
        let bpc = self.blocks_per_chunk();
        let chunk_idx = block_idx / bpc;
        let in_chunk = block_idx % bpc;
        let chunk_start = chunk_idx as u64 * self.chunk_size;
        let chunk_end = (chunk_start + self.chunk_size).min(self.file_size);
        let start = chunk_start + in_chunk as u64 * self.block_size;
        let end = (start + self.block_size).min(chunk_end);
        if end > start { Some((start, end)) } else { None }
    }

    /// Returns the inclusive block index range `start_block..end_block` belonging to `chunk_idx`.
    pub fn chunk_block_range(&self, chunk_idx: usize) -> std::ops::Range<usize> {
        if chunk_idx >= self.chunk_count {
            return 0..0;
        }
        let bpc = self.blocks_per_chunk();
        let start = chunk_idx * bpc;
        let end = ((chunk_idx + 1) * bpc).min(self.block_count);
        start..end
    }

    pub fn chunk_state(&self, chunk_idx: usize) -> RmdfChunkState {
        if chunk_idx >= self.chunk_count {
            return RmdfChunkState::Missing;
        }
        let bit_pos = chunk_idx * 2;
        let byte_idx = bit_pos / 8;
        let shift = bit_pos % 8;
        RmdfChunkState::from_bits((self.chunk_bits[byte_idx] >> shift) & 0x03)
    }

    pub fn set_chunk_state(&mut self, chunk_idx: usize, state: RmdfChunkState) {
        if chunk_idx >= self.chunk_count {
            return;
        }
        let bit_pos = chunk_idx * 2;
        let byte_idx = bit_pos / 8;
        let shift = bit_pos % 8;
        self.chunk_bits[byte_idx] &= !(0x03 << shift);
        self.chunk_bits[byte_idx] |= ((state as u8) & 0x03) << shift;
    }

    pub fn is_block_done(&self, block_idx: usize) -> bool {
        if block_idx >= self.block_count {
            return false;
        }
        (self.block_bits[block_idx / 8] & (1 << (block_idx % 8))) != 0
    }

    pub fn set_block_done(&mut self, block_idx: usize, done: bool) {
        if block_idx >= self.block_count {
            return;
        }
        let byte_idx = block_idx / 8;
        let mask = 1u8 << (block_idx % 8);
        if done {
            self.block_bits[byte_idx] |= mask;
        } else {
            self.block_bits[byte_idx] &= !mask;
        }
    }

    /// Marks a 180 KiB block as completed and updates its parent chunk state (`Partial` / `Unverified`).
    pub fn mark_block_done(&mut self, block_idx: usize) {
        if block_idx >= self.block_count {
            return;
        }
        self.set_block_done(block_idx, true);
        // Remove any residual spans now subsumed by this completed block
        if let Some((b_start, b_end)) = self.block_byte_range(block_idx) {
            self.subtract_residual_range(b_start, b_end);
        }
        let chunk_idx = block_idx / self.blocks_per_chunk();
        self.refresh_chunk_state(chunk_idx);
    }

    /// Marks a chunk as MD4/BLAKE3 verified (sets all its blocks done and clears subsumed spans).
    pub fn mark_chunk_verified(&mut self, chunk_idx: usize) {
        if chunk_idx >= self.chunk_count {
            return;
        }
        for b in self.chunk_block_range(chunk_idx) {
            self.set_block_done(b, true);
        }
        let c_start = chunk_idx as u64 * self.chunk_size;
        let c_end = (c_start + self.chunk_size).min(self.file_size);
        self.subtract_residual_range(c_start, c_end);
        self.set_chunk_state(chunk_idx, RmdfChunkState::Verified);
    }

    /// Resets a chunk after MD4 verification failure so it will be re-downloaded.
    pub fn mark_chunk_corrupt(&mut self, chunk_idx: usize) {
        if chunk_idx >= self.chunk_count {
            return;
        }
        for b in self.chunk_block_range(chunk_idx) {
            self.set_block_done(b, false);
        }
        let c_start = chunk_idx as u64 * self.chunk_size;
        let c_end = (c_start + self.chunk_size).min(self.file_size);
        self.subtract_residual_range(c_start, c_end);
        self.set_chunk_state(chunk_idx, RmdfChunkState::Missing);
    }

    pub(crate) fn clip_to_file_len(&mut self, disk_len: u64) {
        if disk_len >= self.file_size {
            return;
        }
        if disk_len == 0 {
            self.chunk_bits.fill(0);
            self.block_bits.fill(0);
            self.residual_spans.clear();
            return;
        }

        self.subtract_residual_range(disk_len, u64::MAX);
        let first_chunk = (disk_len / self.chunk_size) as usize;
        for chunk in first_chunk..self.chunk_count {
            for block in self.chunk_block_range(chunk) {
                if self.is_block_done(block)
                    && let Some((start, end)) = self.block_byte_range(block)
                    && end > disk_len
                {
                    self.set_block_done(block, false);
                    if start < disk_len {
                        self.insert_residual_span(start, disk_len);
                    }
                }
            }
            self.refresh_chunk_state(chunk);
        }
    }

    pub fn completed_block_count(&self) -> usize {
        self.block_bits
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum()
    }

    pub fn verified_chunk_count(&self) -> usize {
        (0..self.chunk_count)
            .filter(|&i| self.chunk_state(i) == RmdfChunkState::Verified)
            .count()
    }

    pub fn all_chunk_states(&self) -> Vec<RmdfChunkState> {
        (0..self.chunk_count).map(|i| self.chunk_state(i)).collect()
    }

    /// Computes exact downloaded bytes (blocks + residual spans).
    pub fn completed_bytes(&self) -> u64 {
        let mut total = 0u64;
        for b in 0..self.block_count {
            if self.is_block_done(b)
                && let Some((s, e)) = self.block_byte_range(b)
            {
                total += e - s;
            }
        }
        for sp in &self.residual_spans {
            total = total.saturating_add(sp.len);
        }
        total.min(self.file_size)
    }

    /// Computes exact bytes inside `Verified` chunks.
    pub fn verified_bytes(&self) -> u64 {
        let mut total = 0u64;
        for c in 0..self.chunk_count {
            if self.chunk_state(c) == RmdfChunkState::Verified {
                let s = c as u64 * self.chunk_size;
                let e = (s + self.chunk_size).min(self.file_size);
                total += e - s;
            }
        }
        total
    }

    /// Losslessly builds a `TransferBitmap` from an aMule/eMule `.part.met` gap list.
    /// Any full 180 KiB blocks covered by downloaded intervals become bits in `block_bits`;
    /// partial block edges become `residual_spans` with zero byte loss.
    pub fn from_emule_gaps(file_size: u64, gaps: &[GapRange]) -> Self {
        let mut bm = Self::new(file_size);
        if file_size == 0 {
            return bm;
        }

        // aMule/eMule part.met FT_GAPSTART..FT_GAPEND are half-open [start, end)
        let mut norm_gaps: Vec<(u64, u64)> = gaps
            .iter()
            .filter_map(|g| {
                let s = g.start.min(file_size);
                let e = g.end.min(file_size);
                if e > s { Some((s, e)) } else { None }
            })
            .collect();
        norm_gaps.sort_by_key(|&(s, _)| s);
        let merged_gaps = merge_half_open(norm_gaps);

        // Complement of gaps = downloaded intervals [start, end)
        let mut downloaded = Vec::new();
        let mut cursor = 0u64;
        for (gs, ge) in merged_gaps {
            if gs > cursor {
                downloaded.push((cursor, gs));
            }
            cursor = cursor.max(ge);
        }
        if cursor < file_size {
            downloaded.push((cursor, file_size));
        }

        // Map downloaded intervals onto 180 KiB blocks + residual spans
        for (ds, de) in downloaded {
            bm.add_downloaded_range(ds, de);
        }
        bm
    }

    /// Converts this `TransferBitmap` back into eMule-compatible inclusive `GapRange` intervals.
    pub fn to_emule_gaps(&self) -> Vec<GapRange> {
        if self.file_size == 0 {
            return Vec::new();
        }
        let mut downloaded = Vec::new();
        for b in 0..self.block_count {
            if self.is_block_done(b)
                && let Some((s, e)) = self.block_byte_range(b)
            {
                downloaded.push((s, e));
            }
        }
        for sp in &self.residual_spans {
            if sp.len > 0 {
                downloaded.push((sp.start, sp.end().min(self.file_size)));
            }
        }
        downloaded.sort_by_key(|&(s, _)| s);
        let merged = merge_half_open(downloaded);

        let mut gaps = Vec::new();
        let mut cursor = 0u64;
        for (ds, de) in merged {
            if ds > cursor {
                gaps.push(GapRange {
                    start: cursor,
                    end: ds,
                });
            }
            cursor = cursor.max(de);
        }
        if cursor < self.file_size {
            gaps.push(GapRange {
                start: cursor,
                end: self.file_size,
            });
        }
        gaps
    }

    /// Records an arbitrary half-open downloaded range `[start, end)`, automatically
    /// promoting any completely covered 180 KiB blocks into `block_bits` and storing
    /// only non-aligned edges in `residual_spans`.
    pub fn add_downloaded_range(&mut self, start: u64, end: u64) {
        let start = start.min(self.file_size);
        let end = end.min(self.file_size);
        if end <= start {
            return;
        }

        let start_chunk = (start / self.chunk_size) as usize;
        let end_chunk = ((end - 1) / self.chunk_size) as usize;

        for c in start_chunk..=end_chunk.min(self.chunk_count.saturating_sub(1)) {
            for b in self.chunk_block_range(c) {
                let Some((bs, be)) = self.block_byte_range(b) else {
                    continue;
                };
                if be <= start || bs >= end {
                    continue;
                }
                if self.is_block_done(b) {
                    continue;
                }
                let ov_s = bs.max(start);
                let ov_e = be.min(end);
                if ov_s == bs && ov_e == be {
                    self.set_block_done(b, true);
                    self.subtract_residual_range(bs, be);
                } else {
                    self.insert_residual_span(ov_s, ov_e);
                    // Check if residual spans now completely cover this block -> promote!
                    if self.is_range_covered_by_residuals(bs, be) {
                        self.set_block_done(b, true);
                        self.subtract_residual_range(bs, be);
                    }
                }
            }
            self.refresh_chunk_state(c);
        }
    }

    fn refresh_chunk_state(&mut self, chunk_idx: usize) {
        if chunk_idx >= self.chunk_count {
            return;
        }
        let range = self.chunk_block_range(chunk_idx);
        let total = range.len();
        let done = range.clone().filter(|&b| self.is_block_done(b)).count();

        if done == total && total > 0 {
            if self.chunk_state(chunk_idx) != RmdfChunkState::Verified {
                self.set_chunk_state(chunk_idx, RmdfChunkState::Unverified);
            }
            return;
        }

        let c_start = chunk_idx as u64 * self.chunk_size;
        let c_end = (c_start + self.chunk_size).min(self.file_size);
        let has_residual = self
            .residual_spans
            .iter()
            .any(|sp| sp.start < c_end && sp.end() > c_start);

        if done > 0 || has_residual {
            self.set_chunk_state(chunk_idx, RmdfChunkState::Partial);
        } else {
            self.set_chunk_state(chunk_idx, RmdfChunkState::Missing);
        }
    }

    fn insert_residual_span(&mut self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        let mut intervals: Vec<(u64, u64)> = self
            .residual_spans
            .iter()
            .map(|sp| (sp.start, sp.end()))
            .collect();
        intervals.push((start, end));
        intervals.sort_by_key(|&(s, _)| s);
        self.residual_spans = merge_half_open(intervals)
            .into_iter()
            .map(|(s, e)| ByteSpan { start: s, len: e - s })
            .collect();
    }

    fn subtract_residual_range(&mut self, cut_s: u64, cut_e: u64) {
        if self.residual_spans.is_empty() || cut_e <= cut_s {
            return;
        }
        let mut next = Vec::with_capacity(self.residual_spans.len());
        for sp in &self.residual_spans {
            let s = sp.start;
            let e = sp.end();
            if e <= cut_s || s >= cut_e {
                next.push(*sp);
            } else {
                if s < cut_s {
                    next.push(ByteSpan {
                        start: s,
                        len: cut_s - s,
                    });
                }
                if e > cut_e {
                    next.push(ByteSpan {
                        start: cut_e,
                        len: e - cut_e,
                    });
                }
            }
        }
        self.residual_spans = next;
    }

    fn is_range_covered_by_residuals(&self, start: u64, end: u64) -> bool {
        self.residual_spans
            .iter()
            .any(|sp| sp.start <= start && sp.end() >= end)
    }
}

fn merge_half_open(sorted: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, e) in sorted {
        if e <= s {
            continue;
        }
        if let Some(last) = out.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
            continue;
        }
        out.push((s, e));
    }
    out
}
