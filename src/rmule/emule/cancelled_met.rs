//! aMule `canceled.met` and the tagged format used by older rMule sample profiles.

use crate::rmule::emule::tag::{
    MetError, MetResult, read_hash16, read_tag, read_u8, read_u32_le,
};
use std::io::{Cursor, Write};

const CANCELED_HEADER: u8 = 0x21;
const LEGACY_RMULE_HEADER: u8 = 0x22;

pub(super) fn parse_cancelled_met(data: &[u8], allow_legacy_rmule: bool) -> MetResult<Vec<[u8; 16]>> {
    let mut cur = Cursor::new(data);
    let header = read_u8(&mut cur)?;
    let legacy = allow_legacy_rmule && header == LEGACY_RMULE_HEADER;
    if header != CANCELED_HEADER && !legacy {
        return Err(MetError::InvalidHeader(header));
    }

    let count = read_u32_le(&mut cur)? as usize;
    let remaining = data.len() - 5;
    let record_size = if legacy { 17 } else { 16 };
    if count > 500_000 || count > remaining / record_size {
        return Err(MetError::Corrupted(format!(
            "Invalid canceled.met hash count: {count}"
        )));
    }

    let mut hashes = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let hash = read_hash16(&mut cur)?;
        if legacy {
            let tag_count = read_u8(&mut cur)? as usize;
            for _ in 0..tag_count {
                let _ = read_tag(&mut cur)?;
            }
        }
        hashes.push(hash);
    }

    if cur.position() != data.len() as u64 {
        return Err(MetError::Corrupted("Trailing bytes in canceled.met".into()));
    }
    Ok(hashes)
}

pub fn write_cancelled_met(hashes: &[[u8; 16]]) -> MetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(5 + hashes.len() * 16);
    out.write_all(&[CANCELED_HEADER])?;
    out.write_all(&(hashes.len() as u32).to_le_bytes())?;
    for h in hashes {
        out.write_all(h)?;
    }
    Ok(out)
}
