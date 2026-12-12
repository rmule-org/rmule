//! Parser & writer for aMule/eMule `cancelled.met` (previously cancelled MD4 file hashes).

use crate::rmule::emule::tag::{
    MetError, MetResult, read_hash16, read_tag, read_u8, read_u32_le,
};
use std::io::{Cursor, Write};

pub const CANCELLED_HEADER_OLD: u8 = 0x21;
pub const CANCELLED_HEADER: u8 = 0x22;

pub fn parse_cancelled_met(data: &[u8]) -> MetResult<Vec<[u8; 16]>> {
    let mut cur = Cursor::new(data);
    let header = read_u8(&mut cur)?;
    if header != CANCELLED_HEADER_OLD && header != CANCELLED_HEADER {
        return Err(MetError::InvalidHeader(header));
    }

    let count = read_u32_le(&mut cur)? as usize;
    if count > 500_000 {
        return Err(MetError::Corrupted(format!(
            "Unreasonable cancelled.met count: {count}"
        )));
    }

    let mut hashes = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let hash = read_hash16(&mut cur)?;
        if header == CANCELLED_HEADER {
            let tag_count = read_u8(&mut cur)? as usize;
            for _ in 0..tag_count {
                let _ = read_tag(&mut cur)?;
            }
        }
        hashes.push(hash);
    }

    Ok(hashes)
}

pub fn write_cancelled_met(hashes: &[[u8; 16]]) -> MetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(5 + hashes.len() * 17);
    out.write_all(&[CANCELLED_HEADER])?;
    out.write_all(&(hashes.len() as u32).to_le_bytes())?;
    for h in hashes {
        out.write_all(h)?;
        out.write_all(&[0u8])?; // 0 tags
    }
    Ok(out)
}
