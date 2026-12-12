use crate::rmule::emule::tag::{
    MetError, MetResult, MetTag, read_tag, read_u8, read_u16_le, read_u32_le, write_tag,
};
use crate::rmule::model::{Priority, ServerEntry};
use std::io::{Cursor, Write};
use std::net::Ipv4Addr;

pub const MET_HEADER: u8 = 0x0E;
pub const MET_HEADER_OLD: u8 = 0xE0;

pub const ST_SERVERNAME: u8 = 0x01;
pub const ST_DESCRIPTION: u8 = 0x0B;
pub const ST_PING: u8 = 0x0C;
pub const ST_FAIL: u8 = 0x0D;
pub const ST_PREFERENCE: u8 = 0x0E;
pub const ST_DYNIP: u8 = 0x85;
pub const ST_MAXUSERS: u8 = 0x87;
pub const ST_SOFTFILES: u8 = 0x88;
pub const ST_HARDFILES: u8 = 0x89;
pub const ST_LASTPING: u8 = 0x90;
pub const ST_VERSION: u8 = 0x91;
pub const ST_UDPFLAGS: u8 = 0x92;
pub const ST_AUXPORTSLIST: u8 = 0x93;
pub const ST_LOWIDUSERS: u8 = 0x94;

pub fn parse_server_met(data: &[u8], start_id: u64) -> MetResult<Vec<ServerEntry>> {
    let mut cur = Cursor::new(data);
    let version = read_u8(&mut cur)?;
    if version != MET_HEADER && version != MET_HEADER_OLD {
        return Err(MetError::InvalidHeader(version));
    }

    let count = read_u32_le(&mut cur)? as usize;
    if count > 100_000 {
        return Err(MetError::Corrupted(format!(
            "Unreasonable server count: {count}"
        )));
    }

    let mut servers = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let ip_raw = read_u32_le(&mut cur)?;
        let octets = ip_raw.to_le_bytes();
        let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        let port = read_u16_le(&mut cur)?;
        let tag_count = read_u32_le(&mut cur)? as usize;

        let mut entry = ServerEntry {
            id: start_id + i as u64,
            name: format!("{ip}:{port}"),
            description: String::new(),
            ip,
            port,
            dyn_ip: None,
            users: 0,
            max_users: 0,
            low_id_users: 0,
            files: 0,
            soft_files: 0,
            hard_files: 0,
            ping_ms: None,
            fail_count: 0,
            priority: Priority::Normal,
            version: String::new(),
            is_static: false,
            connected: false,
            udp_flags: 0,
            aux_ports: None,
        };

        for _ in 0..tag_count {
            let tag = read_tag(&mut cur)?;
            apply_server_tag(&mut entry, tag);
        }

        servers.push(entry);
    }

    Ok(servers)
}

fn apply_server_tag(entry: &mut ServerEntry, tag: MetTag) {
    if let Some(id) = tag.key.as_id() {
        match id {
            ST_SERVERNAME => {
                if let Some(s) = tag.value.as_str()
                    && !s.is_empty()
                {
                    entry.name = s.to_string();
                }
            }
            ST_DESCRIPTION => {
                if let Some(s) = tag.value.as_str() {
                    entry.description = s.to_string();
                }
            }
            ST_PING => {
                if let Some(v) = tag.value.as_u32() {
                    entry.ping_ms = if v > 0 { Some(v) } else { None };
                }
            }
            ST_FAIL => {
                if let Some(v) = tag.value.as_u32() {
                    entry.fail_count = v;
                }
            }
            ST_PREFERENCE => {
                if let Some(v) = tag.value.as_u32() {
                    entry.priority = Priority::from_server_pref(v);
                }
            }
            ST_DYNIP => {
                if let Some(s) = tag.value.as_str()
                    && !s.is_empty()
                {
                    entry.dyn_ip = Some(s.to_string());
                }
            }
            ST_MAXUSERS => {
                if let Some(v) = tag.value.as_u32() {
                    entry.max_users = v;
                }
            }
            ST_SOFTFILES => {
                if let Some(v) = tag.value.as_u32() {
                    entry.soft_files = v;
                }
            }
            ST_HARDFILES => {
                if let Some(v) = tag.value.as_u32() {
                    entry.hard_files = v;
                }
            }
            ST_VERSION => {
                if let Some(s) = tag.value.as_str() {
                    entry.version = s.to_string();
                } else if let Some(v) = tag.value.as_u32() {
                    entry.version = format!("{}.{}", v >> 16, v & 0xFFFF);
                }
            }
            ST_UDPFLAGS => {
                if let Some(v) = tag.value.as_u32() {
                    entry.udp_flags = v;
                }
            }
            ST_AUXPORTSLIST => {
                if let Some(s) = tag.value.as_str() {
                    entry.aux_ports = Some(s.to_string());
                }
            }
            ST_LOWIDUSERS => {
                if let Some(v) = tag.value.as_u32() {
                    entry.low_id_users = v;
                }
            }
            ST_LASTPING => {}
            _ => {}
        }
    } else if let Some(name) = tag.key.as_str() {
        match name.to_ascii_lowercase().as_str() {
            "users" => {
                if let Some(v) = tag.value.as_u32() {
                    entry.users = v;
                }
            }
            "files" => {
                if let Some(v) = tag.value.as_u32() {
                    entry.files = v;
                }
            }
            _ => {}
        }
    }
}

pub fn write_server_met(servers: &[ServerEntry]) -> MetResult<Vec<u8>> {
    let mut out = Vec::new();
    out.write_all(&[MET_HEADER])?;
    out.write_all(&(servers.len() as u32).to_le_bytes())?;

    for s in servers {
        let ip_u32 = u32::from_le_bytes(s.ip.octets());
        out.write_all(&ip_u32.to_le_bytes())?;
        out.write_all(&s.port.to_le_bytes())?;

        let mut tags = Vec::new();
        tags.push(MetTag::id_string(ST_SERVERNAME, &s.name));
        if !s.description.is_empty() {
            tags.push(MetTag::id_string(ST_DESCRIPTION, &s.description));
        }
        if let Some(ping) = s.ping_ms {
            tags.push(MetTag::id_u32(ST_PING, ping));
        }
        tags.push(MetTag::id_u32(ST_FAIL, s.fail_count));
        tags.push(MetTag::id_u32(ST_PREFERENCE, s.priority.to_server_pref()));
        if let Some(ref dyn_ip) = s.dyn_ip {
            tags.push(MetTag::id_string(ST_DYNIP, dyn_ip));
        }
        if s.users > 0 {
            tags.push(MetTag::name_u32("users", s.users));
        }
        if s.files > 0 {
            tags.push(MetTag::name_u32("files", s.files));
        }
        if s.max_users > 0 {
            tags.push(MetTag::id_u32(ST_MAXUSERS, s.max_users));
        }
        if s.low_id_users > 0 {
            tags.push(MetTag::id_u32(ST_LOWIDUSERS, s.low_id_users));
        }
        if s.soft_files > 0 {
            tags.push(MetTag::id_u32(ST_SOFTFILES, s.soft_files));
        }
        if s.hard_files > 0 {
            tags.push(MetTag::id_u32(ST_HARDFILES, s.hard_files));
        }
        if !s.version.is_empty() {
            tags.push(MetTag::id_string(ST_VERSION, &s.version));
        }
        if s.udp_flags > 0 {
            tags.push(MetTag::id_u32(ST_UDPFLAGS, s.udp_flags));
        }

        out.write_all(&(tags.len() as u32).to_le_bytes())?;
        for tag in &tags {
            write_tag(&mut out, tag)?;
        }
    }

    Ok(out)
}
