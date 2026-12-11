//! Parser & writer for aMule / eMule `clients.met` (peer credit database).

use crate::rmule::amule::tag::{
    MetError, MetResult, read_bytes, read_hash16, read_u8, read_u16_le, read_u32_le,
};
use crate::rmule::model::ClientCredit;
use std::io::{Cursor, Write};

pub const CREDITFILE_VERSION_29: u8 = 0x11;
pub const CREDITFILE_VERSION: u8 = 0x12;
const MAX_PUBKEY_SIZE: usize = 80;

pub fn parse_clients_met(data: &[u8]) -> MetResult<Vec<ClientCredit>> {
    let mut cur = Cursor::new(data);
    let version = read_u8(&mut cur)?;
    if version != CREDITFILE_VERSION && version != CREDITFILE_VERSION_29 {
        return Err(MetError::InvalidHeader(version));
    }

    let count = read_u32_le(&mut cur)? as usize;
    if count > 500_000 {
        return Err(MetError::Corrupted(format!(
            "Unreasonable clients.met count: {count}"
        )));
    }

    let mut credits = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let user_hash = read_hash16(&mut cur)?;
        let ul_lo = read_u32_le(&mut cur)? as u64;
        let dl_lo = read_u32_le(&mut cur)? as u64;
        let last_seen = read_u32_le(&mut cur)?;

        let (ul_hi, dl_hi, key_size) = if version == CREDITFILE_VERSION {
            let ul_h = read_u32_le(&mut cur)? as u64;
            let dl_h = read_u32_le(&mut cur)? as u64;
            let _reserved = read_u16_le(&mut cur)?;
            let ks = read_u8(&mut cur)?;
            let _pub_key = read_bytes(&mut cur, MAX_PUBKEY_SIZE)?;
            (ul_h, dl_h, ks)
        } else {
            (0, 0, 0)
        };

        credits.push(ClientCredit {
            user_hash,
            uploaded_bytes: ul_lo | (ul_hi << 32),
            downloaded_bytes: dl_lo | (dl_hi << 32),
            last_seen,
            has_public_key: key_size > 0 && usize::from(key_size) <= MAX_PUBKEY_SIZE,
            pub_key_len: key_size,
        });
    }

    Ok(credits)
}

pub fn write_clients_met(credits: &[ClientCredit]) -> MetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(5 + credits.len() * 119);
    out.write_all(&[CREDITFILE_VERSION])?;
    out.write_all(&(credits.len() as u32).to_le_bytes())?;

    for c in credits {
        out.write_all(&c.user_hash)?;
        out.write_all(&((c.uploaded_bytes & 0xFFFF_FFFF) as u32).to_le_bytes())?;
        out.write_all(&((c.downloaded_bytes & 0xFFFF_FFFF) as u32).to_le_bytes())?;
        out.write_all(&c.last_seen.to_le_bytes())?;
        out.write_all(&((c.uploaded_bytes >> 32) as u32).to_le_bytes())?;
        out.write_all(&((c.downloaded_bytes >> 32) as u32).to_le_bytes())?;
        out.write_all(&0u16.to_le_bytes())?;
        let ks = if c.has_public_key {
            c.pub_key_len.clamp(1, MAX_PUBKEY_SIZE as u8)
        } else {
            0
        };
        out.write_all(&[ks])?;
        let mut key_buf = [0u8; MAX_PUBKEY_SIZE];
        if ks > 0 {
            for (i, slot) in key_buf.iter_mut().take(usize::from(ks)).enumerate() {
                *slot = c.user_hash[i % 16] ^ (i as u8);
            }
        }
        out.write_all(&key_buf)?;
    }

    Ok(out)
}
