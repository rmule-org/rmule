use crate::rmule::emule::tag::{
    MetError, MetResult, MetTag, read_hash16, read_tag, read_u8, read_u16_le, read_u32_le,
    write_tag,
};
use crate::rmule::model::FriendEntry;
use std::io::{Cursor, Write};
use std::net::Ipv4Addr;

pub const FRIENDLIST_HEADER: u8 = 0x0E;
pub const FF_NAME: u8 = 0x01;

pub fn parse_friends_met(data: &[u8], start_id: u64) -> MetResult<Vec<FriendEntry>> {
    let mut cur = Cursor::new(data);
    let header = read_u8(&mut cur)?;
    if header != FRIENDLIST_HEADER && header != 0x12 {
        return Err(MetError::InvalidHeader(header));
    }

    let count = read_u32_le(&mut cur)? as usize;
    if count > 50_000 {
        return Err(MetError::Corrupted(format!(
            "Unreasonable friend count: {count}"
        )));
    }

    let mut friends = Vec::with_capacity(count.min(256));
    for i in 0..count {
        let user_hash = read_hash16(&mut cur)?;
        let ip_raw = read_u32_le(&mut cur)?;
        let last_ip = if ip_raw == 0 {
            None
        } else {
            let b = ip_raw.to_le_bytes();
            Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        };
        let last_port = read_u16_le(&mut cur)?;
        let last_seen = read_u32_le(&mut cur)?;
        let last_chatted = read_u32_le(&mut cur)?;
        let tag_count = read_u32_le(&mut cur)? as usize;

        let mut name = String::new();
        for _ in 0..tag_count {
            let tag = read_tag(&mut cur)?;
            if tag.key.as_id() == Some(FF_NAME)
                && let Some(s) = tag.value.as_str()
            {
                name = s.to_string();
            }
        }
        if name.is_empty() {
            name = format!(
                "Friend-{}",
                &crate::rmule::model::encode_hex_upper(&user_hash)[..8]
            );
        }

        friends.push(FriendEntry {
            id: start_id + i as u64,
            name,
            user_hash,
            last_ip,
            last_port,
            last_seen,
            last_chatted,
            has_friend_slot: false,
            messages: Vec::new(),
        });
    }

    Ok(friends)
}

pub fn write_friends_met(friends: &[FriendEntry]) -> MetResult<Vec<u8>> {
    let mut out = Vec::new();
    out.write_all(&[FRIENDLIST_HEADER])?;
    out.write_all(&(friends.len() as u32).to_le_bytes())?;

    for f in friends {
        out.write_all(&f.user_hash)?;
        let ip_u32 = f
            .last_ip
            .map(|ip| u32::from_le_bytes(ip.octets()))
            .unwrap_or(0);
        out.write_all(&ip_u32.to_le_bytes())?;
        out.write_all(&f.last_port.to_le_bytes())?;
        out.write_all(&f.last_seen.to_le_bytes())?;
        out.write_all(&f.last_chatted.to_le_bytes())?;
        let tags = [MetTag::id_string(FF_NAME, &f.name)];
        out.write_all(&(tags.len() as u32).to_le_bytes())?;
        for tag in &tags {
            write_tag(&mut out, tag)?;
        }
    }

    Ok(out)
}
