use std::io::{Cursor, Read, Write};
use thiserror::Error;

/// eMule / aMule tag value type constants
pub const TAGTYPE_HASH16: u8 = 0x01;
pub const TAGTYPE_STRING: u8 = 0x02;
pub const TAGTYPE_UINT32: u8 = 0x03;
pub const TAGTYPE_FLOAT32: u8 = 0x04;
pub const TAGTYPE_BOOL: u8 = 0x05;
pub const TAGTYPE_BOOLARRAY: u8 = 0x06;
pub const TAGTYPE_BLOB: u8 = 0x07;
pub const TAGTYPE_UINT16: u8 = 0x08;
pub const TAGTYPE_UINT8: u8 = 0x09;
pub const TAGTYPE_BSOB: u8 = 0x0A;
pub const TAGTYPE_UINT64: u8 = 0x0B;
pub const TAGTYPE_STR1: u8 = 0x11;
pub const TAGTYPE_STR16: u8 = 0x20;

#[derive(Debug, Error)]
pub enum MetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid file header byte: 0x{0:02X}")]
    InvalidHeader(u8),
    #[error("Unsupported tag type: 0x{0:02X}")]
    UnsupportedTagType(u8),
    #[error("Corrupted or truncated data: {0}")]
    Corrupted(String),
}

pub type MetResult<T> = Result<T, MetError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagKey {
    Id(u8),
    Name(String),
    RawName(Vec<u8>),
}

impl TagKey {
    pub fn as_id(&self) -> Option<u8> {
        match self {
            TagKey::Id(id) => Some(*id),
            TagKey::Name(s) if s.len() == 1 => Some(s.as_bytes()[0]),
            TagKey::RawName(b) if b.len() == 1 => Some(b[0]),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            TagKey::Name(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn raw_bytes(&self) -> Option<&[u8]> {
        match self {
            TagKey::RawName(b) => Some(b.as_slice()),
            TagKey::Name(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            TagKey::Id(id) => format!("0x{id:02X}"),
            TagKey::Name(s) => s.clone(),
            TagKey::RawName(b) => {
                if let Some((&first, rest)) = b.split_first()
                    && let Ok(suffix) = std::str::from_utf8(rest)
                {
                    return format!("0x{first:02X}:{suffix}");
                }
                format!("{b:02X?}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TagValue {
    Hash16([u8; 16]),
    String(String),
    UInt32(u32),
    Float32(f32),
    Bool(bool),
    BoolArray(Vec<u8>),
    Blob(Vec<u8>),
    UInt16(u16),
    UInt8(u8),
    Bsob(Vec<u8>),
    UInt64(u64),
}

impl TagValue {
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            TagValue::UInt8(v) => Some(u64::from(v)),
            TagValue::UInt16(v) => Some(u64::from(v)),
            TagValue::UInt32(v) => Some(u64::from(v)),
            TagValue::UInt64(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match *self {
            TagValue::UInt8(v) => Some(u32::from(v)),
            TagValue::UInt16(v) => Some(u32::from(v)),
            TagValue::UInt32(v) => Some(v),
            TagValue::UInt64(v) => u32::try_from(v).ok(),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            TagValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn display_value(&self) -> String {
        match self {
            TagValue::Hash16(h) => crate::rmule::model::encode_hex_upper(h),
            TagValue::String(s) => s.clone(),
            TagValue::UInt32(v) => v.to_string(),
            TagValue::Float32(v) => format!("{v:.3}"),
            TagValue::Bool(v) => v.to_string(),
            TagValue::BoolArray(b) => format!("BoolArray({} bytes)", b.len()),
            TagValue::Blob(b) => format!("Blob({} bytes)", b.len()),
            TagValue::UInt16(v) => v.to_string(),
            TagValue::UInt8(v) => v.to_string(),
            TagValue::Bsob(b) => format!("Bsob({} bytes)", b.len()),
            TagValue::UInt64(v) => v.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetTag {
    pub key: TagKey,
    pub value: TagValue,
}

impl MetTag {
    pub fn id_string(id: u8, s: impl Into<String>) -> Self {
        Self {
            key: TagKey::Id(id),
            value: TagValue::String(s.into()),
        }
    }

    pub fn id_u32(id: u8, v: u32) -> Self {
        Self {
            key: TagKey::Id(id),
            value: TagValue::UInt32(v),
        }
    }

    pub fn id_u64(id: u8, v: u64) -> Self {
        Self {
            key: TagKey::Id(id),
            value: TagValue::UInt64(v),
        }
    }

    pub fn name_u32(name: impl Into<String>, v: u32) -> Self {
        Self {
            key: TagKey::Name(name.into()),
            value: TagValue::UInt32(v),
        }
    }

    pub fn raw_u64(raw: Vec<u8>, v: u64) -> Self {
        Self {
            key: TagKey::RawName(raw),
            value: TagValue::UInt64(v),
        }
    }

    pub fn raw_u32(raw: Vec<u8>, v: u32) -> Self {
        Self {
            key: TagKey::RawName(raw),
            value: TagValue::UInt32(v),
        }
    }
}

pub fn read_u8(cur: &mut Cursor<&[u8]>) -> MetResult<u8> {
    let mut b = [0u8; 1];
    cur.read_exact(&mut b)?;
    Ok(b[0])
}

pub fn read_u16_le(cur: &mut Cursor<&[u8]>) -> MetResult<u16> {
    let mut b = [0u8; 2];
    cur.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

pub fn read_u32_le(cur: &mut Cursor<&[u8]>) -> MetResult<u32> {
    let mut b = [0u8; 4];
    cur.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

pub fn read_u64_le(cur: &mut Cursor<&[u8]>) -> MetResult<u64> {
    let mut b = [0u8; 8];
    cur.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

pub fn read_f32_le(cur: &mut Cursor<&[u8]>) -> MetResult<f32> {
    let mut b = [0u8; 4];
    cur.read_exact(&mut b)?;
    Ok(f32::from_le_bytes(b))
}

pub fn read_bytes(cur: &mut Cursor<&[u8]>, len: usize) -> MetResult<Vec<u8>> {
    let remaining = cur.get_ref().len().saturating_sub(cur.position() as usize);
    if len > remaining {
        return Err(MetError::Corrupted(format!(
            "Requested {len} bytes, only {remaining} remaining"
        )));
    }
    let mut buf = vec![0u8; len];
    cur.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn read_hash16(cur: &mut Cursor<&[u8]>) -> MetResult<[u8; 16]> {
    let mut buf = [0u8; 16];
    cur.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn read_tag(cur: &mut Cursor<&[u8]>) -> MetResult<MetTag> {
    let raw_type = read_u8(cur)?;
    let (tag_type, key) = if raw_type & 0x80 != 0 {
        let id = read_u8(cur)?;
        (raw_type & 0x7F, TagKey::Id(id))
    } else {
        let name_len = read_u16_le(cur)? as usize;
        let key = if name_len == 1 {
            TagKey::Id(read_u8(cur)?)
        } else if name_len == 0 {
            TagKey::Name(String::new())
        } else {
            let raw = read_bytes(cur, name_len)?;
            if raw.iter().all(|&b| b >= 0x20) {
                TagKey::Name(String::from_utf8_lossy(&raw).into_owned())
            } else {
                TagKey::RawName(raw)
            }
        };
        (raw_type, key)
    };

    let value = match tag_type {
        TAGTYPE_HASH16 => TagValue::Hash16(read_hash16(cur)?),
        TAGTYPE_STRING => {
            let len = read_u16_le(cur)? as usize;
            let bytes = read_bytes(cur, len)?;
            TagValue::String(decode_met_string(&bytes))
        }
        TAGTYPE_UINT32 => TagValue::UInt32(read_u32_le(cur)?),
        TAGTYPE_FLOAT32 => TagValue::Float32(read_f32_le(cur)?),
        TAGTYPE_BOOL => TagValue::Bool(read_u8(cur)? != 0),
        TAGTYPE_BOOLARRAY => {
            let bit_len = read_u16_le(cur)? as usize;
            let byte_len = (bit_len / 8) + 1;
            TagValue::BoolArray(read_bytes(cur, byte_len)?)
        }
        TAGTYPE_BLOB => {
            let len = read_u32_le(cur)? as usize;
            TagValue::Blob(read_bytes(cur, len)?)
        }
        TAGTYPE_UINT16 => TagValue::UInt16(read_u16_le(cur)?),
        TAGTYPE_UINT8 => TagValue::UInt8(read_u8(cur)?),
        TAGTYPE_BSOB => {
            let len = read_u8(cur)? as usize;
            TagValue::Bsob(read_bytes(cur, len)?)
        }
        TAGTYPE_UINT64 => TagValue::UInt64(read_u64_le(cur)?),
        TAGTYPE_STR1..=TAGTYPE_STR16 => {
            let len = (tag_type - TAGTYPE_STR1 + 1) as usize;
            let bytes = read_bytes(cur, len)?;
            TagValue::String(decode_met_string(&bytes))
        }
        other => return Err(MetError::UnsupportedTagType(other)),
    };

    Ok(MetTag { key, value })
}

pub fn write_tag<W: Write>(w: &mut W, tag: &MetTag) -> MetResult<()> {
    let type_byte = match &tag.value {
        TagValue::Hash16(_) => TAGTYPE_HASH16,
        TagValue::String(_) => TAGTYPE_STRING,
        TagValue::UInt32(_) => TAGTYPE_UINT32,
        TagValue::Float32(_) => TAGTYPE_FLOAT32,
        TagValue::Bool(_) => TAGTYPE_BOOL,
        TagValue::BoolArray(_) => TAGTYPE_BOOLARRAY,
        TagValue::Blob(_) => TAGTYPE_BLOB,
        TagValue::UInt16(_) => TAGTYPE_UINT16,
        TagValue::UInt8(_) => TAGTYPE_UINT8,
        TagValue::Bsob(_) => TAGTYPE_BSOB,
        TagValue::UInt64(_) => TAGTYPE_UINT64,
    };

    w.write_all(&[type_byte])?;
    match &tag.key {
        TagKey::Id(id) => {
            w.write_all(&1u16.to_le_bytes())?;
            w.write_all(&[*id])?;
        }
        TagKey::Name(name) => {
            let bytes = name.as_bytes();
            w.write_all(&(bytes.len() as u16).to_le_bytes())?;
            w.write_all(bytes)?;
        }
        TagKey::RawName(raw) => {
            w.write_all(&(raw.len() as u16).to_le_bytes())?;
            w.write_all(raw)?;
        }
    }

    match &tag.value {
        TagValue::Hash16(h) => w.write_all(h)?,
        TagValue::String(s) => {
            let bytes = s.as_bytes();
            w.write_all(&(bytes.len() as u16).to_le_bytes())?;
            w.write_all(bytes)?;
        }
        TagValue::UInt32(v) => w.write_all(&v.to_le_bytes())?,
        TagValue::Float32(v) => w.write_all(&v.to_le_bytes())?,
        TagValue::Bool(v) => w.write_all(&[u8::from(*v)])?,
        TagValue::BoolArray(b) => {
            let bits = (b.len().saturating_sub(1) * 8) as u16;
            w.write_all(&bits.to_le_bytes())?;
            w.write_all(b)?;
        }
        TagValue::Blob(b) => {
            w.write_all(&(b.len() as u32).to_le_bytes())?;
            w.write_all(b)?;
        }
        TagValue::UInt16(v) => w.write_all(&v.to_le_bytes())?,
        TagValue::UInt8(v) => w.write_all(&[*v])?,
        TagValue::Bsob(b) => {
            w.write_all(&[b.len() as u8])?;
            w.write_all(b)?;
        }
        TagValue::UInt64(v) => w.write_all(&v.to_le_bytes())?,
    }
    Ok(())
}

fn decode_met_string(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}
