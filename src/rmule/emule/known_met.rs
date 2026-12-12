use crate::rmule::emule::tag::{
    MetError, MetResult, MetTag, read_hash16, read_tag, read_u8, read_u16_le, read_u32_le,
    write_tag,
};
use crate::rmule::model::{Priority, SharedFile, infer_file_type};
use std::io::{Cursor, Write};

pub const MET_HEADER: u8 = 0x0E;
pub const MET_HEADER_I64TAGS: u8 = 0x0F;

pub const FT_FILENAME: u8 = 0x01;
pub const FT_FILESIZE: u8 = 0x02;
pub const FT_FILETYPE: u8 = 0x03;
pub const FT_ULPRIORITY: u8 = 0x19;
pub const FT_AICH_HASH: u8 = 0x27;
pub const FT_FILESIZE_HI: u8 = 0x3A;
pub const FT_ATTRANSFERRED: u8 = 0x50;
pub const FT_ATREQUESTED: u8 = 0x51;
pub const FT_ATACCEPTED: u8 = 0x52;
pub const FT_ATTRANSFERREDHI: u8 = 0x54;

pub fn parse_known_met(data: &[u8], start_id: u64) -> MetResult<Vec<SharedFile>> {
    let mut cur = Cursor::new(data);
    let header = read_u8(&mut cur)?;
    if header != MET_HEADER && header != MET_HEADER_I64TAGS {
        return Err(MetError::InvalidHeader(header));
    }

    let count = read_u32_le(&mut cur)? as usize;
    if count > 500_000 {
        return Err(MetError::Corrupted(format!(
            "Unreasonable known.met record count: {count}"
        )));
    }

    let mut files = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let date = read_u32_le(&mut cur)?;
        let file_hash = read_hash16(&mut cur)?;
        let part_count = read_u16_le(&mut cur)? as usize;
        let mut part_hashes = Vec::with_capacity(part_count);
        for _ in 0..part_count {
            part_hashes.push(read_hash16(&mut cur)?);
        }
        let tag_count = read_u32_le(&mut cur)? as usize;

        let mut file_name = String::new();
        let mut file_size_lo: u64 = 0;
        let mut file_size_hi: u64 = 0;
        let mut file_type = String::new();
        let mut priority = Priority::Auto;
        let mut aich_hash = None;
        let mut transferred_lo: u64 = 0;
        let mut transferred_hi: u64 = 0;
        let mut requests = 0u32;
        let mut accepted_requests = 0u32;

        for _ in 0..tag_count {
            let tag = read_tag(&mut cur)?;
            if let Some(id) = tag.key.as_id() {
                match id {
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
                    FT_ULPRIORITY => {
                        if let Some(v) = tag.value.as_u32() {
                            priority = Priority::from_ed2k_ul(v);
                        }
                    }
                    FT_AICH_HASH => {
                        if let Some(s) = tag.value.as_str() {
                            aich_hash = Some(s.to_string());
                        }
                    }
                    FT_ATTRANSFERRED => {
                        if let Some(v) = tag.value.as_u64() {
                            transferred_lo = v;
                        }
                    }
                    FT_ATTRANSFERREDHI => {
                        if let Some(v) = tag.value.as_u64() {
                            transferred_hi = v;
                        }
                    }
                    FT_ATREQUESTED => {
                        if let Some(v) = tag.value.as_u32() {
                            requests = v;
                        }
                    }
                    FT_ATACCEPTED => {
                        if let Some(v) = tag.value.as_u32() {
                            accepted_requests = v;
                        }
                    }
                    _ => {}
                }
            }
        }

        let file_size = if file_size_lo > u32::MAX as u64 {
            file_size_lo
        } else {
            file_size_lo | (file_size_hi << 32)
        };
        let transferred_total = if transferred_lo > u32::MAX as u64 {
            transferred_lo
        } else {
            transferred_lo | (transferred_hi << 32)
        };

        if file_name.is_empty() {
            file_name = format!(
                "known_{}.bin",
                &crate::rmule::model::encode_hex_upper(&file_hash)[..8]
            );
        }
        if file_type.is_empty() {
            file_type = infer_file_type(&file_name);
        }

        files.push(SharedFile {
            id: start_id + i as u64,
            file_name,
            file_path: None,
            file_hash,
            part_hashes,
            aich_hash,
            file_size,
            file_type,
            priority,
            requests,
            accepted_requests,
            transferred_total,
            last_modified: date,
        });
    }

    Ok(files)
}

pub fn write_known_met(files: &[SharedFile]) -> MetResult<Vec<u8>> {
    let mut out = Vec::new();
    let has_large = files.iter().any(|f| f.file_size > u32::MAX as u64);
    out.write_all(&[if has_large {
        MET_HEADER_I64TAGS
    } else {
        MET_HEADER
    }])?;
    out.write_all(&(files.len() as u32).to_le_bytes())?;

    for f in files {
        out.write_all(&f.last_modified.to_le_bytes())?;
        out.write_all(&f.file_hash)?;
        out.write_all(&(f.part_hashes.len() as u16).to_le_bytes())?;
        for ph in &f.part_hashes {
            out.write_all(ph)?;
        }

        let mut tags = Vec::new();
        tags.push(MetTag::id_string(FT_FILENAME, &f.file_name));
        if f.file_size > u32::MAX as u64 {
            tags.push(MetTag::id_u64(FT_FILESIZE, f.file_size));
        } else {
            tags.push(MetTag::id_u32(FT_FILESIZE, f.file_size as u32));
        }
        tags.push(MetTag::id_string(FT_FILETYPE, &f.file_type));
        tags.push(MetTag::id_u32(FT_ULPRIORITY, f.priority.to_ed2k_dl()));
        if let Some(ref aich) = f.aich_hash {
            tags.push(MetTag::id_string(FT_AICH_HASH, aich));
        }
        tags.push(MetTag::id_u32(
            FT_ATTRANSFERRED,
            (f.transferred_total & 0xFFFF_FFFF) as u32,
        ));
        if f.transferred_total > u32::MAX as u64 {
            tags.push(MetTag::id_u32(
                FT_ATTRANSFERREDHI,
                (f.transferred_total >> 32) as u32,
            ));
        }
        tags.push(MetTag::id_u32(FT_ATREQUESTED, f.requests));
        tags.push(MetTag::id_u32(FT_ATACCEPTED, f.accepted_requests));

        out.write_all(&(tags.len() as u32).to_le_bytes())?;
        for tag in &tags {
            write_tag(&mut out, tag)?;
        }
    }

    Ok(out)
}
