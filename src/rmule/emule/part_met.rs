use crate::rmule::emule::tag::{
    MetError, MetResult, MetTag, read_hash16, read_tag, read_u8, read_u16_le, read_u32_le,
    write_tag,
};
use crate::rmule::model::{DownloadItem, DownloadStatus, GapRange, Priority, infer_file_type};
use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::path::PathBuf;

pub const PARTFILE_VERSION: u8 = 0xE0;
pub const PARTFILE_VERSION_LARGEFILE: u8 = 0xE2;

const FT_FILENAME: u8 = 0x01;
const FT_FILESIZE: u8 = 0x02;
const FT_FILETYPE: u8 = 0x03;
const FT_AICH_HASH: u8 = 0x27;
const FT_FILESIZE_HI: u8 = 0x3A;

pub const FT_TRANSFERRED: u8 = 0x08;
pub const FT_GAPSTART: u8 = 0x09;
pub const FT_GAPEND: u8 = 0x0A;
pub const FT_PARTFILENAME: u8 = 0x12;
pub const FT_DLPRIORITY: u8 = 0x18;
pub const FT_STATUS: u8 = 0x14;
pub const FT_LASTSEENCOMPLETE: u8 = 0x05;
pub const FT_TRANSFERRED_HI: u8 = 0x3B;
pub const FT_CATEGORY: u8 = 0x53;

pub fn parse_part_met(
    data: &[u8],
    id: u64,
    source_path: Option<PathBuf>,
) -> MetResult<DownloadItem> {
    let mut cur = Cursor::new(data);
    let version = read_u8(&mut cur)?;
    if version != PARTFILE_VERSION && version != PARTFILE_VERSION_LARGEFILE {
        return Err(MetError::InvalidHeader(version));
    }

    let date = read_u32_le(&mut cur)?;
    let file_hash = read_hash16(&mut cur)?;
    let part_count = read_u16_le(&mut cur)? as usize;
    let mut part_hashes = Vec::with_capacity(part_count);
    for _ in 0..part_count {
        part_hashes.push(read_hash16(&mut cur)?);
    }

    let tag_count = read_u32_le(&mut cur)? as usize;
    if tag_count > 100_000 {
        return Err(MetError::Corrupted(format!(
            "Unreasonable part.met tag count: {tag_count}"
        )));
    }

    let mut file_name = String::new();
    let mut part_file_name = None;
    let mut file_size_lo = 0u64;
    let mut file_size_hi = 0u64;
    let mut transferred_lo = 0u64;
    let mut transferred_hi = 0u64;
    let mut file_type = String::new();
    let mut priority = Priority::Auto;
    let mut status = DownloadStatus::Waiting;
    let mut category = 0u32;
    let mut aich_hash = None;
    let mut last_seen_complete = None;

    let mut gap_starts: BTreeMap<String, u64> = BTreeMap::new();
    let mut gap_ends: BTreeMap<String, u64> = BTreeMap::new();
    let mut raw_tags: Vec<(String, String)> = Vec::new();

    for _ in 0..tag_count {
        let tag = read_tag(&mut cur)?;
        raw_tags.push((tag.key.display_name(), tag.value.display_value()));

        if let Some(id_byte) = tag.key.as_id() {
            match id_byte {
                FT_FILENAME => {
                    if let Some(s) = tag.value.as_str() {
                        file_name = s.to_string();
                    }
                }
                FT_FILESIZE => {
                    if let Some(v) = tag.value.as_u64() {
                        file_size_lo = v;
                    }
                }
                FT_FILESIZE_HI => {
                    if let Some(v) = tag.value.as_u64() {
                        file_size_hi = v;
                    }
                }
                FT_FILETYPE => {
                    if let Some(s) = tag.value.as_str() {
                        file_type = s.to_string();
                    }
                }
                FT_TRANSFERRED => {
                    if let Some(v) = tag.value.as_u64() {
                        transferred_lo = v;
                    }
                }
                FT_TRANSFERRED_HI => {
                    if let Some(v) = tag.value.as_u64() {
                        transferred_hi = v;
                    }
                }
                FT_PARTFILENAME => {
                    if let Some(s) = tag.value.as_str() {
                        part_file_name = Some(s.to_string());
                    }
                }
                FT_DLPRIORITY => {
                    if let Some(v) = tag.value.as_u32() {
                        priority = Priority::from_ed2k_dl(v);
                    }
                }
                FT_STATUS => {
                    if let Some(v) = tag.value.as_u32() {
                        status = DownloadStatus::from_part_status(v);
                    }
                }
                FT_LASTSEENCOMPLETE => {
                    if let Some(v) = tag.value.as_u32()
                        && v > 0
                    {
                        last_seen_complete = Some(v);
                    }
                }
                FT_AICH_HASH => {
                    if let Some(s) = tag.value.as_str() {
                        aich_hash = Some(s.to_string());
                    }
                }
                FT_CATEGORY => {
                    if let Some(v) = tag.value.as_u32() {
                        category = v;
                    }
                }
                _ => {}
            }
        } else if let Some(raw) = tag.key.raw_bytes()
            && raw.len() >= 2
        {
            let prefix = raw[0];
            let suffix = String::from_utf8_lossy(&raw[1..]).into_owned();
            if prefix == FT_GAPSTART
                && let Some(v) = tag.value.as_u64()
            {
                gap_starts.insert(suffix, v);
            } else if prefix == FT_GAPEND
                && let Some(v) = tag.value.as_u64()
            {
                gap_ends.insert(suffix, v);
            }
        }
    }

    let file_size = if file_size_lo > u32::MAX as u64 {
        file_size_lo
    } else {
        file_size_lo | (file_size_hi << 32)
    };
    let transferred = if transferred_lo > u32::MAX as u64 {
        transferred_lo
    } else {
        transferred_lo | (transferred_hi << 32)
    };

    let mut gaps = Vec::new();
    for (idx, start) in gap_starts {
        if let Some(&end) = gap_ends.get(&idx)
            && end >= start
        {
            gaps.push(GapRange { start, end });
        }
    }
    gaps.sort_by_key(|g| g.start);

    if file_name.is_empty() {
        file_name = part_file_name.clone().unwrap_or_else(|| {
            format!(
                "part_{}.dat",
                &crate::rmule::model::encode_hex_upper(&file_hash)[..8]
            )
        });
    }
    if file_type.is_empty() {
        file_type = infer_file_type(&file_name);
    }

    let mut item = DownloadItem {
        id,
        file_name,
        part_file_name,
        source_met_path: source_path,
        file_hash,
        part_hashes,
        aich_hash,
        file_size,
        transferred,
        completed_bytes: 0,
        gaps,
        status,
        priority,
        category,
        file_type,
        speed_bps: 0,
        sources_total: 0,
        sources_active: 0,
        active_peers: Vec::new(),
        last_seen_complete,
        added_timestamp: date,
        raw_tags,
        bitmap: None,
        is_native_rmdl: false,
    };
    item.recompute_completed_from_gaps();
    item.bitmap = Some(crate::rmule::storage::bitmap::TransferBitmap::from_emule_gaps(
        item.file_size,
        &item.gaps,
    ));
    if item.file_size > 0 && item.completed_bytes >= item.file_size {
        item.status = DownloadStatus::Complete;
    }

    Ok(item)
}

pub fn write_part_met(item: &DownloadItem) -> MetResult<Vec<u8>> {
    let mut out = Vec::new();
    let is_large = item.file_size > u32::MAX as u64;
    out.write_all(&[if is_large {
        PARTFILE_VERSION_LARGEFILE
    } else {
        PARTFILE_VERSION
    }])?;
    out.write_all(&item.added_timestamp.to_le_bytes())?;
    out.write_all(&item.file_hash)?;
    out.write_all(&(item.part_hashes.len() as u16).to_le_bytes())?;
    for ph in &item.part_hashes {
        out.write_all(ph)?;
    }

    let mut tags = Vec::new();
    tags.push(MetTag::id_string(FT_FILENAME, &item.file_name));
    if is_large {
        tags.push(MetTag::id_u64(FT_FILESIZE, item.file_size));
    } else {
        tags.push(MetTag::id_u32(FT_FILESIZE, item.file_size as u32));
    }
    tags.push(MetTag::id_string(FT_FILETYPE, &item.file_type));
    if item.transferred > u32::MAX as u64 {
        tags.push(MetTag::id_u64(FT_TRANSFERRED, item.transferred));
    } else {
        tags.push(MetTag::id_u32(FT_TRANSFERRED, item.transferred as u32));
    }
    if let Some(ref pfn) = item.part_file_name {
        tags.push(MetTag::id_string(FT_PARTFILENAME, pfn));
    }
    tags.push(MetTag::id_u32(FT_DLPRIORITY, item.priority.to_ed2k_dl()));
    tags.push(MetTag::id_u32(FT_STATUS, item.status.to_part_status()));
    if let Some(lsc) = item.last_seen_complete {
        tags.push(MetTag::id_u32(FT_LASTSEENCOMPLETE, lsc));
    }
    if let Some(ref aich) = item.aich_hash {
        tags.push(MetTag::id_string(FT_AICH_HASH, aich));
    }
    if item.category > 0 {
        tags.push(MetTag::id_u32(FT_CATEGORY, item.category));
    }

    for (idx, gap) in item.gaps.iter().enumerate() {
        let mut s_key = vec![FT_GAPSTART];
        s_key.extend_from_slice(idx.to_string().as_bytes());
        let mut e_key = vec![FT_GAPEND];
        e_key.extend_from_slice(idx.to_string().as_bytes());
        if is_large {
            tags.push(MetTag::raw_u64(s_key, gap.start));
            tags.push(MetTag::raw_u64(e_key, gap.end));
        } else {
            tags.push(MetTag::raw_u32(s_key, gap.start as u32));
            tags.push(MetTag::raw_u32(e_key, gap.end as u32));
        }
    }

    out.write_all(&(tags.len() as u32).to_le_bytes())?;
    for tag in &tags {
        write_tag(&mut out, tag)?;
    }
    Ok(out)
}
