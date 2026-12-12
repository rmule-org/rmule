use crate::rmule::emule::tag::{
    MetError, MetResult, read_hash16, read_u8, read_u16_le, read_u32_le,
};
use crate::rmule::model::KadNode;
use std::io::{Cursor, Write};
use std::net::Ipv4Addr;

pub fn parse_nodes_dat(data: &[u8]) -> MetResult<(u32, Vec<KadNode>)> {
    let mut cur = Cursor::new(data);
    let first_u32 = read_u32_le(&mut cur)?;

    let (version, count, bootstrap_edition) = if first_u32 == 0 {
        let version = read_u32_le(&mut cur)?;
        if version > 3 {
            return Err(MetError::Corrupted(format!(
                "Unsupported nodes.dat version: {version}"
            )));
        }
        if version == 3 {
            let bs = read_u32_le(&mut cur)?;
            let cnt = read_u32_le(&mut cur)?;
            (version, cnt as usize, bs != 0)
        } else {
            let cnt = read_u32_le(&mut cur)?;
            (version, cnt as usize, false)
        }
    } else {
        (0u32, first_u32 as usize, false)
    };

    if count > 200_000 {
        return Err(MetError::Corrupted(format!(
            "Unreasonable Kad node count: {count}"
        )));
    }

    let mut nodes = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let kad_id = read_hash16(&mut cur)?;
        let ip_u32 = read_u32_le(&mut cur)?;
        let ip = Ipv4Addr::from(ip_u32);
        let udp_port = read_u16_le(&mut cur)?;
        let tcp_port = read_u16_le(&mut cur)?;
        let kad_version = read_u8(&mut cur)?;

        let (udp_key, udp_key_ip, verified) = if version >= 2 && !bootstrap_edition {
            let key = read_u32_le(&mut cur)?;
            let key_ip = Ipv4Addr::from(read_u32_le(&mut cur)?);
            let ver = read_u8(&mut cur)? != 0;
            (key, key_ip, ver)
        } else {
            (0, Ipv4Addr::UNSPECIFIED, false)
        };

        nodes.push(KadNode {
            kad_id,
            ip,
            udp_port,
            tcp_port,
            kad_version,
            udp_key,
            udp_key_ip,
            verified,
        });
    }

    Ok((version, nodes))
}

pub fn write_nodes_dat_v2(nodes: &[KadNode]) -> MetResult<Vec<u8>> {
    let mut out = Vec::new();
    out.write_all(&0u32.to_le_bytes())?;
    out.write_all(&2u32.to_le_bytes())?;
    out.write_all(&(nodes.len() as u32).to_le_bytes())?;

    for n in nodes {
        out.write_all(&n.kad_id)?;
        out.write_all(&u32::from(n.ip).to_le_bytes())?;
        out.write_all(&n.udp_port.to_le_bytes())?;
        out.write_all(&n.tcp_port.to_le_bytes())?;
        out.write_all(&[n.kad_version])?;
        out.write_all(&n.udp_key.to_le_bytes())?;
        out.write_all(&u32::from(n.udp_key_ip).to_le_bytes())?;
        out.write_all(&[u8::from(n.verified)])?;
    }

    Ok(out)
}
