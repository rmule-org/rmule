//! Parser & writer for aMule client identity files:
//! - `preferences.dat` (1-byte version 0x0E + 16-byte permanent eD2K UserHash)
//! - `cryptkey.dat` (RSA-384 private key used for Secure User Identification / credit verification)

use crate::rmule::amule::tag::{MetError, MetResult, read_hash16, read_u8};
use crate::rmule::ed2k::md4_digest;
use crate::rmule::model::{ClientIdentity, encode_hex_upper};
use std::io::{Cursor, Write};

pub const PREFERENCES_DAT_VERSION: u8 = 0x0E;

pub fn parse_preferences_dat(data: &[u8]) -> MetResult<[u8; 16]> {
    let mut cur = Cursor::new(data);
    let version = read_u8(&mut cur)?;
    if version != PREFERENCES_DAT_VERSION {
        return Err(MetError::InvalidHeader(version));
    }
    read_hash16(&mut cur)
}

pub fn write_preferences_dat(user_hash: &[u8; 16]) -> MetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(17);
    out.write_all(&[PREFERENCES_DAT_VERSION])?;
    out.write_all(user_hash)?;
    Ok(out)
}

pub fn parse_identity(prefs_bytes: Option<&[u8]>, cryptkey_bytes: Option<&[u8]>) -> MetResult<Option<ClientIdentity>> {
    if prefs_bytes.is_none() && cryptkey_bytes.is_none() {
        return Ok(None);
    }
    let user_hash = match prefs_bytes {
        Some(b) => parse_preferences_dat(b)?,
        None => [0u8; 16],
    };
    let (has_key, key_len, fingerprint) = match cryptkey_bytes {
        Some(k) if !k.is_empty() => (true, k.len(), Some(encode_hex_upper(&md4_digest(k)))),
        _ => (false, 0, None),
    };
    Ok(Some(ClientIdentity {
        user_hash,
        has_rsa_private_key: has_key,
        rsa_key_bytes: key_len,
        rsa_key_fingerprint: fingerprint,
    }))
}
