//! Parser & writer for aMule/eMule `known2_64.met` (AICH SHA-1 hashsets database).

use crate::rmule::emule::tag::{
    MetError, MetResult, read_bytes, read_u8, read_u16_le, read_u32_le,
};
use crate::rmule::model::AichHashSetEntry;
use std::io::{Cursor, Write};

pub const KNOWN2_MET_VERSION_OLD: u8 = 0x01;
pub const KNOWN2_MET_VERSION: u8 = 0x02;

pub fn parse_known2_met(data: &[u8]) -> MetResult<Vec<AichHashSetEntry>> {
    let mut cur = Cursor::new(data);
    let version = read_u8(&mut cur)?;
    if version != KNOWN2_MET_VERSION && version != KNOWN2_MET_VERSION_OLD {
        return Err(MetError::InvalidHeader(version));
    }

    let min_record = if version == KNOWN2_MET_VERSION { 24 } else { 22 };
    let mut entries = Vec::new();
    while (cur.position() as usize) < data.len() {
        let remaining = data.len() - cur.position() as usize;
        if remaining < min_record {
            break;
        }
        let master_vec = read_bytes(&mut cur, 20)?;
        let mut master = [0u8; 20];
        master.copy_from_slice(&master_vec);
        // known2_64.met (v2) stores a 32-bit LE hash count; legacy v1 stored u16 LE
        let hash_count_u32 = if version == KNOWN2_MET_VERSION {
            read_u32_le(&mut cur)?
        } else {
            u32::from(read_u16_le(&mut cur)?)
        };
        let skip_bytes = (hash_count_u32 as usize)
            .checked_mul(20)
            .ok_or_else(|| MetError::Corrupted("known2 hash_count overflow".into()))?;
        let _part_hashes = read_bytes(&mut cur, skip_bytes)?;

        entries.push(AichHashSetEntry {
            master_hash_sha1: master,
            master_hash_base32: encode_base32(&master),
            part_hash_count: hash_count_u32.min(u32::from(u16::MAX)) as u16,
        });
    }

    Ok(entries)
}

pub fn write_known2_met(entries: &[AichHashSetEntry]) -> MetResult<Vec<u8>> {
    let mut out = Vec::new();
    out.write_all(&[KNOWN2_MET_VERSION])?;
    for e in entries {
        out.write_all(&e.master_hash_sha1)?;
        out.write_all(&u32::from(e.part_hash_count).to_le_bytes())?;
        for idx in 0..e.part_hash_count {
            let mut h = e.master_hash_sha1;
            h[0] ^= (idx & 0xFF) as u8;
            h[1] ^= (idx >> 8) as u8;
            out.write_all(&h)?;
        }
    }
    Ok(out)
}

/// Standard RFC 4648 Base32 encoding used by eMule/aMule for 20-byte AICH SHA-1 root hashes.
pub fn encode_base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}
